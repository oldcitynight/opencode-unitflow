// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { canonical, digest } from 'unitflow-core/graph'
import { located } from 'unitflow-core/validation'
import { DIRECTORY_HASH_SCHEME, directoryDigest } from 'unitflow-core/engine/evidence/directory-digest.mjs'
import { isAuditReference } from 'unitflow-core/engine/evidence/audit-artifacts.mjs'
import { workspacePath, isRealPath, openNoFollow, relativeWithin, withinWorkspace } from '../platform/fs.mjs'
import { workspacePrivacy } from './privacy.mjs'
import { realProjectPath, readArtifactIdentity } from '../platform/evidence.mjs'
import { maxArchiveBytes, isZipBuffer, zipInventoryBuffer } from './zip-stream.mjs'
const TEXT_BYTES = 16 * 1024 * 1024

const inside = (root, target, platform = process.platform) =>
  withinWorkspace(workspacePath(root), workspacePath(target), platform)

const relativePosix = (root, file, platform = process.platform) => {
  const rel = relativeWithin(root, file, platform)
  if (rel !== null) {
    const sep = platform === 'win32' && !file.startsWith('/') ? '\\' : '/'
    return (sep === '/' ? rel : rel.split(sep).join('/')) || '.'
  }
  return path.relative(root, file).split(path.sep).join('/') || '.'
}

const sameStat = (a, b) =>
  ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs', 'nlink', 'mode'].every(key => a[key] === b[key])

const rejectLocated = (code, at, reason, extra = {}) => {
  throw located(code, { path: at, reason, ...extra })
}

const slash = value => value.split(path.sep).join('/')
const comparePathEntry = (a, b) => Buffer.compare(Buffer.from(a.path), Buffer.from(b.path))
const dirStatFields = ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs', 'mode', 'nlink']
const dirStatIdentity = value => Object.fromEntries(dirStatFields.map(key => [key, String(value[key])]))
/** Read-only POSIX directory snapshot with O_NOFOLLOW/TOCTOU pinning. */
export function snapshotDirectory(config, requested, signal, pathGuard) {
  const reject = (code, file, reason, extra = {}) => {
    throw located(code, { path: '/path', item: file, reason, ...extra })
  }
  if (typeof requested !== 'string' || !requested.trim()) {
    reject('DIRECTORY_PATH_REQUIRED', requested, 'Provide one nonempty project-relative directory path.')
  }
  const platform = config.platform ?? process.platform
  const projectRoot = fs.realpathSync(config.projectRoot)
  const root = realProjectPath(projectRoot, path.resolve(projectRoot, requested), { directory: true, platform })
  const privacy = workspacePrivacy(config)
  const allowedRoot = fs.realpathSync(path.resolve(projectRoot, config.direct?.runtime?.cwd ?? '.'))
  if (!inside(allowedRoot, root, platform)) {
    reject('DIRECTORY_OUTSIDE_WORKSPACE', requested, 'The directory is outside this worker workspace.', { workspace: allowedRoot })
  }
  const checkGuard = typeof pathGuard === 'function' ? pathGuard : file => pathGuard?.assertPath?.(file)
  const ensurePublic = file => {
    checkGuard(file)
    if (privacy.isPrivate(file)) {
      reject('DIRECTORY_PRIVATE_ENTRY_DENIED', slash(path.relative(projectRoot, file)), 'This protected entry cannot be included. Select the authorized deliverable subtree; it will not be silently excluded.')
    }
  }
  const entries = [], pins = [], files = [], subdirectories = []
  const walk = folder => {
    signal?.throwIfAborted(); ensurePublic(folder)
    const before = fs.lstatSync(folder, { bigint: true })
    if (!before.isDirectory() || before.isSymbolicLink()) {
      reject('DIRECTORY_NONREGULAR_ENTRY', folder, 'A real directory is required; symbolic links are not followed.')
    }
    entries.push({ path: slash(path.relative(root, folder)), kind: 'directory', mode: Number(before.mode & 0o7777n) })
    pins.push({ file: folder, stat: dirStatIdentity(before) })
    for (const entry of fs.readdirSync(folder, { withFileTypes: true })) {
      const file = path.join(folder, entry.name); ensurePublic(file); signal?.throwIfAborted()
      if (entry.isDirectory()) { subdirectories.push(slash(path.relative(projectRoot, file))); walk(file); continue }
      if (!entry.isFile()) {
        reject('DIRECTORY_NONREGULAR_ENTRY', slash(path.relative(projectRoot, file)), 'Symbolic links and special filesystem entries are not supported; no entry is skipped.')
      }
      const beforeFile = fs.lstatSync(file, { bigint: true })
      if (beforeFile.nlink !== 1n) {
        reject('DIRECTORY_HARDLINK_DENIED', slash(path.relative(projectRoot, file)), 'Hard-linked files cannot be isolated as deliverable evidence.')
      }
      const relative = slash(path.relative(projectRoot, file))
      const identity = readArtifactIdentity(projectRoot, { kind: 'artifact', ref: relative }, signal, { platform })
      const after = fs.lstatSync(file, { bigint: true })
      if (canonical(dirStatIdentity(beforeFile)) !== canonical(dirStatIdentity(after))) {
        reject('DIRECTORY_CHANGED_DURING_SNAPSHOT', relative, 'The file changed while its snapshot was being calculated; wait for writers to finish.')
      }
      entries.push({ path: slash(path.relative(root, file)), kind: 'file', mode: Number(after.mode & 0o7777n), sha256: identity.sha256 })
      files.push({ path: relative, sha256: identity.sha256 }); pins.push({ file, stat: dirStatIdentity(after) })
    }
  }
  walk(root)
  for (const pin of pins) {
    signal?.throwIfAborted()
    if (canonical(pin.stat) !== canonical(dirStatIdentity(fs.lstatSync(pin.file, { bigint: true })))) {
      reject('DIRECTORY_CHANGED_DURING_SNAPSHOT', slash(path.relative(projectRoot, pin.file)), 'Directory membership or file identity changed while the snapshot was being calculated.')
    }
  }
  entries.sort(comparePathEntry); files.sort(comparePathEntry); subdirectories.sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)))
  return {
    path: slash(path.relative(projectRoot, root)) || '.',
    hashScheme: DIRECTORY_HASH_SCHEME,
    sha256: directoryDigest(entries),
    entries,
    files,
    subdirectories,
  }
}

function pageText(text, start, endArg, maxLimit) {
  const count = text.length
  const split = n =>
    n > 0 && n < count
    && /[\uD800-\uDBFF]/.test(text[n - 1])
    && /[\uDC00-\uDFFF]/.test(text[n])
  if (!Number.isSafeInteger(maxLimit) || maxLimit < 1) {
    rejectLocated('WORKSPACE_PAGE_RANGE_INVALID', '/limit', 'Use a positive integer page limit.', { count })
  }
  if (start < 0 || start > count || split(start) || (endArg !== undefined && (endArg <= start || split(endArg)))) {
    rejectLocated(
      'WORKSPACE_PAGE_RANGE_INVALID',
      endArg !== undefined && (endArg <= start || split(endArg)) ? '/end' : '/start',
      'Use an in-range start and a greater end; do not split a UTF-16 character.',
      { count },
    )
  }
  let end = Math.min(endArg ?? start + maxLimit, start + maxLimit, count)
  if (split(end)) end = end - 1 > start ? end - 1 : Math.min(end + 1, count)
  return {
    start,
    end,
    count,
    totalLength: count,
    next: end < count ? end : null,
    text: text.slice(start, end),
    offsets: 'UTF-16',
  }
}

export function createWorkspace(config) {
  const platform = config.platform ?? process.platform
  const root = workspacePath(fs.realpathSync(config.projectRoot))
  const allowedRoot = realProjectPath(root, path.resolve(root, config.direct?.runtime?.cwd ?? '.'), { platform })
  function ensurePublic(requested, signal, privacy) {
    signal?.throwIfAborted()
    privacy ??= workspacePrivacy(config)
    const requestedPath = path.resolve(root, requested)
    function checkPrivate(file) {
      if (privacy.isPrivate(file)) rejectLocated('WORKSPACE_PRIVATE_PATH_DENIED', '/path', 'Private workspace entry.')
    }
    checkPrivate(requestedPath)
    const target = workspacePath(requestedPath)
    if (!inside(root, target, platform) || !inside(allowedRoot, target, platform)) {
      rejectLocated('WORKSPACE_PATH_OUTSIDE_PROJECT', '/path', 'Choose a path inside this workflow workspace.', {
        item: requested,
        workspace: relativePosix(root, allowedRoot, platform),
      })
    }
    if (target !== requestedPath) checkPrivate(target)
    return target
  }

  function publicFileResolver(requested, signal) {
    signal?.throwIfAborted()
    const privacy = workspacePrivacy(config)
    return () => realProjectPath(root, ensurePublic(requested, signal, privacy), { directory: false, platform })
  }

  function observePinnedFile(resolveFile, identityPath, includeBytes = false, maxBytes = Infinity, expectedHash, signal) {
    signal?.throwIfAborted()
    const file = resolveFile()
    const fd = openNoFollow(file, fs.constants.O_RDONLY)
    try {
      const before = fs.fstatSync(fd, { bigint: true })
      if (!before.isFile() || before.nlink !== 1n) {
        rejectLocated('WORKSPACE_FILE_TYPE_DENIED', '/path', 'Only regular files with one link can be inspected.', {
          item: identityPath,
        })
      }
      if (Number.isFinite(maxBytes) && before.size > BigInt(maxBytes)) {
        rejectLocated('WORKSPACE_FILE_TOO_LARGE', '/path', 'The file exceeds the byte limit for this read.', {
          item: identityPath,
          maxBytes,
          bytes: Number(before.size),
        })
      }
      const hash = createHash('sha256')
      const parts = []
      const buffer = Buffer.alloc(65536)
      let total = 0
      for (;;) {
        signal?.throwIfAborted()
        const size = fs.readSync(fd, buffer, 0, buffer.length, null)
        if (!size) break
        total += size
        if (total > Number(before.size)) {
          rejectLocated('WORKSPACE_CHANGED_DURING_READ', '/path', 'The file changed while being read; repeat this read.', {
            item: identityPath,
          })
        }
        hash.update(buffer.subarray(0, size))
        if (includeBytes) parts.push(Buffer.from(buffer.subarray(0, size)))
      }
      const after = fs.fstatSync(fd, { bigint: true })
      const outside = fs.lstatSync(resolveFile(), { bigint: true })
      if (total !== Number(before.size) || !sameStat(before, after) || !sameStat(before, outside) || !isRealPath(file, platform)) {
        rejectLocated('WORKSPACE_CHANGED_DURING_READ', '/path', 'The file changed while being read; repeat this read.', {
          item: identityPath,
        })
      }
      const fileSha256 = hash.digest('hex')
      if (expectedHash && fileSha256 !== expectedHash) {
        rejectLocated(
          'AUDIT_EVIDENCE_CHANGED',
          '/file_path',
          'The file differs from its issued evidence reference. Obtain a new observation.',
          { item: identityPath },
        )
      }
      const identity = {
        path: identityPath,
        kind: 'file',
        fileSha256,
        sha256: fileSha256,
        bytes: total,
        size: total,
        mode: Number(before.mode & 0o7777n),
      }
      return {
        stat: before,
        ref: file,
        identity,
        ...(includeBytes ? { bytes: Buffer.concat(parts) } : {}),
      }
    } finally {
      fs.closeSync(fd)
    }
  }

  function identityPathFor(requested) {
    const name = relativePosix(root, path.resolve(root, requested), platform)
    return isAuditReference(name) ? './' + name : name
  }

  return {
    resolvePublicPath(relPath, { fileOnly = false } = {}) {
      const target = ensurePublic(relPath)
      const directory = !fileOnly && Boolean(fs.lstatSync(target, { throwIfNoEntry: false })?.isDirectory())
      return realProjectPath(root, target, { directory, allowMissing: true, singleLink: fileOnly, platform })
    },

    isDirectory(relPath) {
      try {
        const target = ensurePublic(relPath)
        const st = fs.lstatSync(target, { throwIfNoEntry: false })
        return Boolean(st && !st.isSymbolicLink() && st.isDirectory())
      } catch {
        return false
      }
    },

    statFile(relPath) {
      const identityPath = identityPathFor(relPath)
      const { identity, ref } = observePinnedFile(publicFileResolver(relPath), identityPath, false)
      return { ...identity, ref }
    },

    readTextPage(relPath, options = {}) {
      const start = options.start ?? options.offset ?? 0
      const endArg = options.end
      const maxLimit = options.limit ?? 16000
      const paginationRequested = Boolean(options.paginationRequested)
      const signal = options.signal
      const resolveFile = publicFileResolver(relPath, signal)
      const file = resolveFile()
      const identityPath = identityPathFor(relPath)
      const small = fs.statSync(file).size <= TEXT_BYTES
      const { identity, bytes, ref } = observePinnedFile(
        resolveFile,
        identityPath,
        small,
        small ? TEXT_BYTES : Infinity,
        undefined,
        signal,
      )
      let text
      if (bytes && !bytes.includes(0)) {
        try {
          text = new TextDecoder('utf-8', { fatal: true }).decode(bytes)
        } catch {}
      }
      if (text === undefined) {
        return {
          ...identity,
          ref,
          content: small ? 'binary-identity-only' : 'large-file-identity-only',
          next: null,
          ...(paginationRequested
            ? {
                pagination: {
                  applied: false,
                  reason: 'Text pagination is unavailable for this file. Only the whole-file SHA-256 and byte size were verified.',
                },
              }
            : {}),
        }
      }
      return {
        ...identity,
        ref,
        ...pageText(text, start, endArg, maxLimit),
      }
    },

    listDirectory(relPath, options = {}) {
      const privacy = workspacePrivacy(config)
      const folder = realProjectPath(root, ensurePublic(relPath, undefined, privacy), { platform })
      const before = fs.lstatSync(folder, { bigint: true })
      const entries = []
      let excluded = 0
      const handle = fs.opendirSync(folder)
      try {
        for (;;) {
          const entry = handle.readSync()
          if (!entry) break
          const child = path.join(folder, entry.name)
          try {
            if (entry.isSymbolicLink()) {
              if (privacy.isPrivate(child)) { excluded++; continue }
            } else ensurePublic(child, undefined, privacy)
          } catch (error) {
            if (['WORKSPACE_PRIVATE_PATH_DENIED', 'DIRECT_RUNTIME_PRIVATE_PATH_DENIED'].includes(error.code)) {
              excluded++
              continue
            }
            throw error
          }
          const st = fs.lstatSync(child)
          entries.push({
            name: entry.name,
            kind: st.isSymbolicLink()
              ? 'symlink-not-followed'
              : st.isDirectory()
                ? 'directory'
                : st.isFile()
                  ? 'file'
                  : 'special-not-readable',
            bytes: st.size,
          })
          if (entries.length > 100000) {
            rejectLocated(
              'WORKSPACE_DIRECTORY_TOO_LARGE',
              '/path',
              'Choose a more specific directory; this shallow listing exceeds 100000 entries.',
            )
          }
        }
      } finally {
        handle.closeSync()
      }
      if (!sameStat(before, fs.lstatSync(ensurePublic(relPath, undefined, privacy), { bigint: true })) || !isRealPath(folder, platform)) {
        rejectLocated('WORKSPACE_CHANGED_DURING_READ', '/path', 'Directory membership changed while listing; repeat this read.')
      }
      entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
      const identity = {
        path: relativePosix(root, folder, platform),
        kind: 'directory',
        listingSha256: digest(entries),
        excludedPrivateEntries: excluded,
        coverage: 'shallow-visible-entry-names-types-sizes-not-recursive-file-content',
      }
      if (options.start !== undefined || options.end !== undefined) {
        const start = options.start ?? 0
        const count = entries.length
        if (start > count || (options.end !== undefined && options.end <= start)) {
          rejectLocated(
            'WORKSPACE_PAGE_RANGE_INVALID',
            options.end !== undefined && options.end <= start ? '/end' : '/start',
            'Use an in-range start and a greater end.',
            { count },
          )
        }
        const end = Math.min(options.end ?? start + 200, start + 200, count)
        return {
          ...identity,
          start,
          end,
          count,
          next: end < count ? end : null,
          entries: entries.slice(start, end),
        }
      }
      return { ...identity, entries }
    },

    async snapshotDirectory(relPath, signal) {
      return snapshotDirectory(config, relPath, signal)
    },

    async inspectZip(relPath, signal) {
      const identityPath = identityPathFor(relPath)
      const { identity, bytes, ref } = observePinnedFile(
        publicFileResolver(relPath, signal),
        identityPath,
        true,
        maxArchiveBytes,
        undefined,
        signal,
      )
      const buf = bytes
      const fileSha256 = identity.fileSha256
      if (!isZipBuffer(buf)) {
        return {
          isZip: false,
          identity,
          ...identity,
          path: identityPath,
          ref,
          sha256: fileSha256,
          size: buf.byteLength,
          entries: [],
        }
      }
      const entries = await zipInventoryBuffer(buf, signal)
      return {
        isZip: true,
        identity,
        ...identity,
        path: identityPath,
        ref,
        sha256: fileSha256,
        size: buf.byteLength,
        entries,
      }
    },

  }
}
