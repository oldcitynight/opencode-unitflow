// SPDX-License-Identifier: GPL-3.0-only
import {
  workspacePath,
  ordinaryPath,
  isRealPath,
  openNoFollow,
  relativeWithin,
  isDirectoryCaseInsensitive,
  isDirectoryUnicodeNormalizing,
} from './fs.mjs'
import fs from 'node:fs'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { digest, GraphError } from 'unitflow-core/graph'


const fail = (code, detail = code) => { throw new GraphError(code, detail) }
// Preserve the standalone pre-extension default. Callers may opt into a policy.
export function realProjectPath(root, requested, { directory = true, allowMissing = false, singleLink = false, canonicalizeCase = true, platform = process.platform } = {}) {
  const isPosixShaped = typeof root === 'string' && root.startsWith('/') && typeof requested === 'string' && requested.startsWith('/')
  const api = platform === 'win32' && !isPosixShaped ? path.win32 : path
  if (typeof requested !== 'string' || !api.isAbsolute(requested)) fail('ABSOLUTE_PROJECT_PATH_REQUIRED')
  root = workspacePath(root)
  const resolvedRaw = api.resolve(isPosixShaped ? requested : ordinaryPath(requested, platform))
  const value = workspacePath(resolvedRaw)
  const rel = relativeWithin(root, value, platform)
  if (rel === null) fail('PATH_OUTSIDE_OWN_PROJECT')
  const rawRel = canonicalizeCase ? rel : (relativeWithin(root, resolvedRaw, platform) ?? rel)
  const parsedRoot = api.parse(root)
  const parsedValue = api.parse(value)
  const sepRe = platform === 'win32' ? /[\\/]+/ : /\/+/
  const rSegs = parsedRoot.root ? root.slice(parsedRoot.root.length).split(sepRe).filter(Boolean) : []
  const vSegs = parsedValue.root ? value.slice(parsedValue.root.length).split(sepRe).filter(Boolean) : []
  const valuePrefix = parsedValue.root
    ? (rSegs.length ? api.join(parsedValue.root, ...vSegs.slice(0, rSegs.length)) : parsedValue.root)
    : root
  if (valuePrefix !== root && parsedValue.root) {
    let prefixCursor = parsedValue.root
    let rootCursor = parsedRoot.root
    for (let i = 0; i < rSegs.length; i++) {
      prefixCursor = api.join(prefixCursor, vSegs[i])
      rootCursor = api.join(rootCursor, rSegs[i])
      const st = fs.lstatSync(prefixCursor, { throwIfNoEntry: false, bigint: true })
      const rst = fs.lstatSync(rootCursor, { throwIfNoEntry: false, bigint: true })
      if (st?.isSymbolicLink() || rst?.isSymbolicLink()) fail('PROJECT_SYMLINK_REJECTED')
      if (!st && !rst) {
        if (!allowMissing) fail('PROJECT_SYMLINK_REJECTED')
        break
      }
      if (!st || !rst || st.dev !== rst.dev || st.ino !== rst.ino) {
        fail('PROJECT_PATH_TYPE_OR_IDENTITY')
      }
    }
    const rootStat = fs.lstatSync(root, { throwIfNoEntry: false, bigint: true })
    const prefixStat = fs.lstatSync(valuePrefix, { throwIfNoEntry: false, bigint: true })
    if (rootStat || prefixStat) {
      if (!rootStat || !prefixStat || rootStat.dev !== prefixStat.dev || rootStat.ino !== prefixStat.ino) {
        fail('PROJECT_PATH_TYPE_OR_IDENTITY')
      }
    }
  }
  const relParts = rel ? rel.split(api.sep).filter(Boolean) : []
  const canonicalTarget = relParts.length ? api.join(root, ...relParts) : root
  const resultTarget = canonicalizeCase
    ? canonicalTarget
    : (() => {
        const rawParts = rawRel ? rawRel.split(api.sep).filter(Boolean) : []
        return rawParts.length ? api.join(root, ...rawParts) : root
      })()
  let cursor = root
  for (const part of relParts) {
    cursor = api.join(cursor, part)
    const entry = fs.lstatSync(cursor, { throwIfNoEntry: false })
    if (!entry) {
      const parent = api.dirname(cursor)
      const parentStat = fs.lstatSync(parent, { throwIfNoEntry: false })
      if (parentStat) {
        if (parentStat.isSymbolicLink()) fail('PROJECT_SYMLINK_REJECTED')
        if (!parentStat.isDirectory() || !isRealPath(parent, platform)) fail('PROJECT_PATH_TYPE_OR_IDENTITY')
      } else {
        // OC R11 #7: `root` itself does not exist yet (e.g. a never-created
        // read-only ledger). Verify the deepest existing ancestor is a real
        // non-symlink directory before accepting missing paths (allowMissing)
        // or throwing ENOENT (!allowMissing).
        let ancestor = api.dirname(parent)
        let ancestorStat = null
        while (true) {
          const st = fs.lstatSync(ancestor, { throwIfNoEntry: false })
          if (st) {
            ancestorStat = st
            break
          }
          const nextParent = api.dirname(ancestor)
          if (nextParent === ancestor) break
          ancestor = nextParent
        }
        if (!ancestorStat) fail('PROJECT_PATH_TYPE_OR_IDENTITY')
        if (ancestorStat.isSymbolicLink()) fail('PROJECT_SYMLINK_REJECTED')
        if (!ancestorStat.isDirectory() || !isRealPath(ancestor, platform)) fail('PROJECT_PATH_TYPE_OR_IDENTITY')
      }
      if (!allowMissing) {
        throw Object.assign(new Error(`ENOENT: no such file or directory, lstat '${cursor}'`), { code: 'ENOENT' })
      }
      return resultTarget
    }
    if (entry.isSymbolicLink()) fail('PROJECT_SYMLINK_REJECTED')
  }
  const info = fs.lstatSync(canonicalTarget)
  if (singleLink && info.nlink !== 1) fail('WORKSPACE_FILE_TYPE_DENIED')
  if (!isRealPath(canonicalTarget, platform) || (directory ? !info.isDirectory() : !info.isFile())) fail('PROJECT_PATH_TYPE_OR_IDENTITY')
  return resultTarget
}

function lstatAllowMissing(filePath) {
  try {
    return fs.lstatSync(filePath, { throwIfNoEntry: false, bigint: true })
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return undefined
    throw error
  }
}

function samePhysicalInode(a, b) {
  return Boolean(
    a && b
    && !a.isSymbolicLink() && !b.isSymbolicLink()
    && a.dev !== undefined && a.ino !== undefined && a.ino !== 0n
    && b.dev !== undefined && b.ino !== undefined && b.ino !== 0n
    && a.dev === b.dev && a.ino === b.ino,
  )
}

function swapAsciiCase(str) {
  let out = ''
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i)
    if (code >= 65 && code <= 90) {
      out += String.fromCharCode(code + 32)
    } else if (code >= 97 && code <= 122) {
      out += String.fromCharCode(code - 32)
    } else {
      out += str[i]
    }
  }
  return out
}

/**
 * DSH R15 #8: On `win32`, NTFS supports per-directory case sensitivity
 * (`fsutil file setCaseSensitiveInfo <dir> enable`). NEVER climb out of an
 * existing empty directory `Box` to its parent to infer `Box`'s case sensitivity!
 * Strictly inspect entries INSIDE `dir` itself (read-only, zero probe writes),
 * propagating non-ENOENT OS/FS errors (`EACCES`, `EIO`, `ESTALE`, etc.), and
 * return `false` conservatively whenever `dir` cannot be proven case-insensitive
 * inside `dir` itself.
 */
function isWin32DirectoryProvenCaseInsensitiveReadOnly(dir, api) {
  if (typeof dir !== 'string' || !dir) return false
  const dirStat = lstatAllowMissing(dir)
  if (!dirStat || !dirStat.isDirectory() || dirStat.isSymbolicLink()) return false
  let entries
  try {
    entries = fs.readdirSync(dir)
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return false
    throw error
  }
  if (!entries.length) return false
  const foldedSeen = new Map()
  for (const name of entries) {
    const folded = name.toLowerCase()
    const prev = foldedSeen.get(folded)
    if (prev !== undefined && prev !== name) return false
    foldedSeen.set(folded, name)
  }
  const entrySet = new Set(entries)
  for (const name of entries) {
    if (!/[a-zA-Z]/.test(name)) continue
    const swapped = swapAsciiCase(name)
    if (swapped === name || entrySet.has(swapped)) continue
    const origStat = lstatAllowMissing(api.join(dir, name))
    if (!origStat) continue
    const swapStat = lstatAllowMissing(api.join(dir, swapped))
    if (swapStat && samePhysicalInode(origStat, swapStat)) return true
    if (!swapStat) return false
  }
  return false
}

/**
 * Pi R13 #9 + DSH R14 #7 + DSH R15 #8: Compare two already-validated evidence paths under `root`.
 * On `darwin` and `win32`, accounts for physical `(dev, ino)` equality of existing
 * single-link regular files AND dynamic per-parent case-insensitivity / Unicode
 * normalization (strictly `readOnly: true` so NO probe files are ever written).
 * On `win32`, never climbs out of an existing empty directory to its parent to infer
 * case sensitivity. Propagates all transient OS/FS errors (`ESTALE`, `EIO`, `EACCES`, `EPERM`, etc.).
 */
export function sameEvidencePath(root, pathA, pathB, { platform = process.platform, existingOnly = false } = {}) {
  if (pathA === pathB) return true
  if (typeof pathA !== 'string' || typeof pathB !== 'string' || !pathA || !pathB) return false
  if (platform !== 'darwin' && platform !== 'win32') return false

  const statA = lstatAllowMissing(pathA)
  const statB = lstatAllowMissing(pathB)
  if (statA && statB) {
    return Boolean(
      statA.isFile() && statB.isFile()
      && statA.nlink === 1n && statB.nlink === 1n
      && samePhysicalInode(statA, statB),
    )
  }
  if (statA || statB) return false
  if (existingOnly) return false

  const isPosixShaped = typeof root === 'string' && root.startsWith('/') && pathA.startsWith('/') && pathB.startsWith('/')
  const api = platform === 'win32' && !isPosixShaped ? path.win32 : path.posix
  const resolvedRoot = workspacePath(api.resolve(isPosixShaped ? root : ordinaryPath(root, platform)))
  const relA = relativeWithin(resolvedRoot, pathA, platform)
  const relB = relativeWithin(resolvedRoot, pathB, platform)
  if (relA === null || relB === null) return false
  if (relA === relB) return true

  const sepRe = platform === 'win32' ? /[\\/]+/ : /\/+/
  const segsA = relA ? relA.split(sepRe).filter(Boolean) : []
  const segsB = relB ? relB.split(sepRe).filter(Boolean) : []
  if (segsA.length !== segsB.length) return false

  let cursorA = resolvedRoot
  let cursorB = resolvedRoot
  let parentExists = true
  let deepestExistingParent = null
  const rootStat = lstatAllowMissing(resolvedRoot)
  if (rootStat && rootStat.isDirectory() && !rootStat.isSymbolicLink()) {
    deepestExistingParent = resolvedRoot
  } else {
    parentExists = false
  }

  for (let i = 0; i < segsA.length; i++) {
    const segA = segsA[i]
    const segB = segsB[i]
    const nextA = api.join(cursorA, segA)
    const nextB = api.join(cursorB, segB)
    if (segA === segB) {
      if (parentExists) {
        const st = lstatAllowMissing(nextA)
        if (st && st.isDirectory() && !st.isSymbolicLink()) {
          deepestExistingParent = nextA
        } else {
          parentExists = false
        }
      }
      cursorA = nextA
      cursorB = nextB
      continue
    }
    if (parentExists) {
      const stA = lstatAllowMissing(nextA)
      const stB = lstatAllowMissing(nextB)
      if (stA && stB) {
        if (!samePhysicalInode(stA, stB)) return false
        if (stA.isDirectory() && stB.isDirectory()) {
          deepestExistingParent = nextA
        } else {
          parentExists = false
        }
        cursorA = nextA
        cursorB = nextB
        continue
      }
      if (stA || stB) return false
      parentExists = false
    }
    const probeParent = deepestExistingParent ?? resolvedRoot
    const ci = platform === 'win32'
      ? isWin32DirectoryProvenCaseInsensitiveReadOnly(probeParent, api)
      : isDirectoryCaseInsensitive(probeParent, { platform, readOnly: true })
    const aHasAccent = segA.normalize('NFC') !== segA.normalize('NFD')
    const bHasAccent = segB.normalize('NFC') !== segB.normalize('NFD')
    const uniNorm = platform === 'darwin' && (aHasAccent || bHasAccent)
      && isDirectoryUnicodeNormalizing(probeParent, aHasAccent ? segA : segB, { platform, readOnly: true })
    let normA = segA
    let normB = segB
    if (uniNorm) {
      normA = normA.normalize('NFC')
      normB = normB.normalize('NFC')
    }
    if (ci) {
      normA = normA.toLowerCase()
      normB = normB.toLowerCase()
    }
    if (normA !== normB) return false
    cursorA = nextA
    cursorB = nextB
  }
  return true
}
export function artifactProof(projectRoot, ref, signal, { maxBytes = null, canonicalizeCase = true, platform = process.platform } = {}) {
  if (!ref.sha256) fail('ARTIFACT_SHA_REQUIRED')
  const identity = readArtifactIdentity(projectRoot, ref, signal, { maxBytes, canonicalizeCase, platform })
  if (identity.sha256 !== ref.sha256) fail('ARTIFACT_CHANGED_OR_HASH_MISMATCH', { path: '/sha256', item: ref.ref, reason: 'The declared SHA-256 differs from current file bytes.', expected: ref.sha256, observed: identity.sha256, repair: 'Check the existing evidence and the intended file identity; do not fabricate a hash or silently change the acceptance criterion.' })
  return identity
}
/** Observation of a historically verified deliverable, never current acceptance. */
export function artifactCurrentIdentity(projectRoot, ref, signal, options) {
  if (!ref.sha256) fail('ARTIFACT_SHA_REQUIRED')
  try {
    const identity = readArtifactIdentity(projectRoot, ref, signal, options)
    return { ref: identity.path, acceptedSha256: ref.sha256, currentSha256: identity.sha256,
      status: identity.sha256 === ref.sha256 ? 'UNCHANGED' : 'CHANGED', stat: identity.stat }
  } catch (error) {
    if (error.code !== 'ENOENT') throw error
    return { ref: ref.ref, acceptedSha256: ref.sha256, currentSha256: null, status: 'MISSING' }
  }
}
/** Host-only current-byte identity, without an asserted prior hash or acceptance. */
export function readArtifactIdentity(projectRoot, ref, signal, { maxBytes = null, canonicalizeCase = true, platform = process.platform } = {}) {
  if (maxBytes !== null && (!Number.isSafeInteger(maxBytes) || maxBytes < 1)) fail('ARTIFACT_BYTE_POLICY_INVALID')
  const requested = path.isAbsolute(ref.ref) ? ref.ref : path.resolve(projectRoot, ref.ref)
  const file = realProjectPath(projectRoot, requested, { directory: false, canonicalizeCase, platform })
  if (file.toLowerCase().endsWith('.gguf')) fail('MODEL_CONTENT_IS_NOT_TRANSACTION_ARTIFACT')
  const fd = openNoFollow(file, fs.constants.O_RDONLY)
  try {
    const before = fs.fstatSync(fd, { bigint: true })
    if (!before.isFile() || before.nlink !== 1n || maxBytes !== null && before.size > BigInt(maxBytes)) fail('ARTIFACT_BYTE_LIMIT')
    const hash = createHash('sha256'), buffer = Buffer.alloc(65536)
    let total = 0n
    while (true) {
      signal?.throwIfAborted()
      const bytes = fs.readSync(fd, buffer, 0, buffer.length, null)
      if (!bytes) break
      total += BigInt(bytes); if (total > before.size) fail('ARTIFACT_GREW_DURING_READ')
      hash.update(buffer.subarray(0, bytes))
    }
    const after = fs.fstatSync(fd, { bigint: true }), outside = fs.lstatSync(file, { bigint: true })
    const keys = ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs']
    if (total !== before.size || keys.some(key => before[key] !== after[key] || before[key] !== outside[key])
        || !isRealPath(file, platform)) fail('ARTIFACT_CHANGED_OR_HASH_MISMATCH')
    return { kind: 'artifact', refDigest: digest(ref), path: file, sha256: hash.digest('hex'),
      stat: Object.fromEntries(keys.map(key => [key, String(before[key])])) }
  } finally { fs.closeSync(fd) }
}

