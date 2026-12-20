// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import path from 'node:path'
import { digest, GraphError } from 'unitflow-core/graph'
import { readArtifactIdentity as readIdentity, realProjectPath as realPath } from '../platform/evidence.mjs'
import { ordinaryPath, relativeWithin, withinWorkspace, workspacePath } from '../platform/fs.mjs'
import { isReservedLedgerFile } from '../platform/store.mjs'
import { assertLogicalStorageKey, statFromInfo, workflowLocation } from './workflow-io.mjs'
import { storageError } from './workflow-database.mjs'
import { isManagedRecord } from './workflow-record-paths.mjs'

function hasTombstonedPhysicalAncestor(loc) {
  if (!loc?.db?.hasTombstone || !loc?.db?.directory) return false
  const parts = loc.name.split('/').slice(0, -1)
  let cursor = loc.db.directory
  for (let i = 0; i < parts.length; i++) {
    cursor = path.join(cursor, parts[i])
    const st = fs.lstatSync(cursor, { throwIfNoEntry: false })
    if (!st) return false
    if (st.isSymbolicLink()) return false
    if (!st.isDirectory()) {
      const ancestorKey = parts.slice(0, i + 1).join('/')
      if (st.isFile() && loc.db.hasTombstone(ancestorKey)) return true
      return false
    }
  }
  return false
}

function assertNotReservedFilesLedger(root, file, { readOnly = false, platform = process.platform } = {}) {
  const rootStat = fs.lstatSync(root, { throwIfNoEntry: false })
  const realRoot = rootStat && !rootStat.isSymbolicLink() ? fs.realpathSync(root) : path.resolve(root)
  const resolved = path.resolve(root, file)
  const rel = relativeWithin(realRoot, resolved, platform)
  const sep = platform === 'win32' && !resolved.startsWith('/') ? '\\' : '/'
  let canonicalResolved = resolved
  if (rel) {
    const parts = rel.split(sep).filter(Boolean)
    const topSeg = parts[0]
    if (topSeg && isReservedLedgerFile(realRoot, topSeg, { readOnly: true, platform })) {
      storageError('WORKFLOW_STORAGE_RESERVED_PATH')
    }
    canonicalResolved = path.join(realRoot, ...parts)
  }
  const parentDir = path.dirname(canonicalResolved)
  const baseName = path.basename(canonicalResolved)
  if (parentDir && baseName && parentDir !== realRoot && isReservedLedgerFile(parentDir, baseName, { projectRoot: realRoot, readOnly: true, platform })) {
    storageError('WORKFLOW_STORAGE_RESERVED_PATH')
  }
}

function verifyVirtualParent(root, requested, loc, platform = process.platform) {
  try {
    realPath(root, path.dirname(requested), { directory: true, allowMissing: true, platform })
  } catch (error) {
    // Allow a tombstoned physical regular file ancestor while STILL rejecting symlinks/escapes.
    if (
      (error?.code !== 'PROJECT_PATH_TYPE_OR_IDENTITY' && error?.code !== 'ENOTDIR')
      || !loc?.db?.hasTombstone
    ) {
      throw error
    }
    realPath(root, root, { directory: true, platform })
    const parts = loc.name.split('/').slice(0, -1)
    let cursor = loc.db.directory
    let matchedTombstone = false
    for (let i = 0; i < parts.length; i++) {
      cursor = path.join(cursor, parts[i])
      const st = fs.lstatSync(cursor, { throwIfNoEntry: false })
      if (!st) break
      if (st.isSymbolicLink()) throw error
      if (!st.isDirectory()) {
        const ancestorKey = parts.slice(0, i + 1).join('/')
        if (st.isFile() && loc.db.hasTombstone(ancestorKey)) {
          matchedTombstone = true
          break
        }
        throw error
      }
    }
    if (!matchedTombstone) throw error
  }
}

export function realProjectPath(root, requested, options) {
  const platform = options?.platform ?? process.platform
  const readOnly = Boolean(options?.readOnly)
  const filesMode = Boolean(options?.filesMode)
  const isPosixShaped = typeof root === 'string' && root.startsWith('/') && typeof requested === 'string' && requested.startsWith('/')
  const api = platform === 'win32' && !isPosixShaped ? path.win32 : path
  if (typeof requested === 'string' && api.isAbsolute(requested)) {
    const wsRoot = workspacePath(root)
    const wsTarget = workspacePath(api.resolve(isPosixShaped ? requested : ordinaryPath(requested, platform)))
    if (!withinWorkspace(wsRoot, wsTarget, platform)) {
      throw new GraphError('PATH_OUTSIDE_OWN_PROJECT')
    }
  }
  if (options?.directory === false) {
    // OC R10 #1: In explicit filesMode without a bound SQLite db, NEVER consult
    // the global SQLite writer registry!
    const loc = filesMode && !options?.db
      ? null
      : workflowLocation(
          requested,
          options?.db ? { db: options.db, directory: options.storageDirectory ?? options.db.directory, platform } : { platform },
        )
    if (loc) {
      assertLogicalStorageKey(loc.name, { platform })
      // A committed public SQLite row ALWAYS takes precedence over a tombstoned
      // physical regular-file ancestor (e.g. `prior/child` committed while physical
      // `prior` survived post-commit unlink EBUSY).
      if (loc.db.info(loc.name, { publicOnly: true })) {
        verifyVirtualParent(root, requested, loc, platform)
        return loc.file
      }
      // Otherwise check SQLite tombstones (key OR physical ancestor) BEFORE touching
      // any physical shadow file (e.g. a 2-link shadow surviving EBUSY), even with allowMissing: true.
      const isTombstoned = Boolean(loc.db.hasTombstone?.(loc.name) || hasTombstonedPhysicalAncestor(loc))
      if (isTombstoned) {
        verifyVirtualParent(root, requested, loc, platform)
        if (!options?.allowMissing) {
          throw Object.assign(new Error(`ENOENT: no such file or directory, lstat '${requested}'`), { code: 'ENOENT' })
        }
        return loc.file
      }
    } else {
      assertNotReservedFilesLedger(root, requested, { readOnly, platform })
    }
  }
  return realPath(root, requested, options)
}

export function readArtifactIdentity(root, ref, signal, options) {
  const { maxBytes = null, db = null, storageDirectory = null, directory = null, readOnly = false, filesMode = false, platform = process.platform } = options ?? {}
  if (maxBytes !== null && (!Number.isSafeInteger(maxBytes) || maxBytes < 1)) {
    throw new GraphError('ARTIFACT_BYTE_POLICY_INVALID')
  }
  const file = path.resolve(root, ref.ref)
  if (!withinWorkspace(workspacePath(root), workspacePath(ordinaryPath(file, platform)), platform)) {
    throw new GraphError('PATH_OUTSIDE_OWN_PROJECT')
  }
  // OC R10 #1: In explicit filesMode without a bound SQLite db, NEVER consult
  // the global SQLite writer registry!
  const loc = filesMode && !db
    ? null
    : workflowLocation(file, db ? { db, directory: storageDirectory ?? directory ?? db.directory, platform } : { platform })
  if (loc) {
    assertLogicalStorageKey(loc.name, { platform })
    const readAtomic = () => {
      signal?.throwIfAborted()
      const info = loc.db.info(loc.name, { publicOnly: true })
      if (!info) {
        if (loc.db.hasTombstone?.(loc.name) || hasTombstonedPhysicalAncestor(loc)) {
          throw Object.assign(new Error(`ENOENT: no such file or directory, open '${file}'`), { code: 'ENOENT' })
        }
        if (isManagedRecord(loc.name) && fs.lstatSync(loc.file, { throwIfNoEntry: false })) {
          storageError('WORKFLOW_STORAGE_UNTRACKED_FILE')
        }
        return null
      }
      verifyVirtualParent(root, file, loc, platform)
      // Apply the exact same model-content rejection policy as platform/evidence.mjs
      // so SQLite-mode and files-mode artifact verification enforce identical rules!
      if (file.toLowerCase().endsWith('.gguf') || loc.name.toLowerCase().endsWith('.gguf')) {
        throw new GraphError('MODEL_CONTENT_IS_NOT_TRANSACTION_ARTIFACT')
      }
      if (maxBytes !== null && info.size > maxBytes) throw new GraphError('ARTIFACT_BYTE_LIMIT')
      // Verify backing bytes AND derive metadata from the EXACT SAME SQLite read
      // snapshot so sha256, size, ino, and timestamps can never combine two revisions.
      loc.db.range(info)
      const meta = statFromInfo(info, { bigint: true })
      return {
        kind: 'artifact',
        refDigest: digest(ref),
        path: file,
        sha256: info.sha,
        stat: Object.fromEntries(['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs'].map(key => [key, String(meta[key])])),
      }
    }
    const snapshotIdentity = typeof loc.db.withReadSnapshot === 'function'
      ? loc.db.withReadSnapshot(readAtomic)
      : readAtomic()
    if (snapshotIdentity) return snapshotIdentity
  } else {
    assertNotReservedFilesLedger(root, file, { readOnly, platform })
  }
  return readIdentity(root, ref, signal, { maxBytes, platform })
}

export function artifactProof(root, ref, signal, options) {
  if (!ref.sha256) throw new GraphError('ARTIFACT_SHA_REQUIRED')
  const identity = readArtifactIdentity(root, ref, signal, options)
  if (ref.sha256 !== identity.sha256) {
    throw new GraphError('ARTIFACT_CHANGED_OR_HASH_MISMATCH', {
      path: '/sha256',
      item: ref.ref,
      expected: ref.sha256,
      observed: identity.sha256,
    })
  }
  return identity
}

export function artifactCurrentIdentity(root, ref, signal, options) {
  if (!ref.sha256) throw new GraphError('ARTIFACT_SHA_REQUIRED')
  try {
    const id = readArtifactIdentity(root, ref, signal, options)
    return {
      ref: id.path,
      acceptedSha256: ref.sha256,
      currentSha256: id.sha256,
      status: id.sha256 === ref.sha256 ? 'UNCHANGED' : 'CHANGED',
      stat: id.stat,
    }
  } catch (error) {
    if (error.code !== 'ENOENT') throw error
    return { ref: ref.ref, acceptedSha256: ref.sha256, currentSha256: null, status: 'MISSING' }
  }
}
