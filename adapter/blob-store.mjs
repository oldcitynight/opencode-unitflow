// SPDX-License-Identifier: GPL-3.0-only
/**
 * OpenCode Host Protocol v1 BlobStore implementation.
 *
 * Anchored at config.directory and works seamlessly over BOTH:
 * - workflow.sqlite (via workflow-io.mjs / WorkflowDatabase)
 * - POSIX private files mode (O_NOFOLLOW, 0o600/0o700, atomic temp+fsync+rename,
 *   symlink-escape rejection via realpathSync)
 */
import {
  openNoFollow,
  ordinaryPath,
  relativeWithin,
  syncDirectory as syncDir,
  atomicRename,
  publishExclusiveFile,
  isWindowsDevice,
  isDirectoryCaseInsensitive,
  isDirectoryUnicodeNormalizing,
} from '../platform/fs.mjs'
import { acquireFileLease, hasLiveFileLeaseOwner } from '../platform/lease.mjs'
import {
  activeFilesBlobsLocks,
  activeFilesReadLocks,
  assertBlobsTxEpochClean,
  beginBlobsTxEpoch,
  filesBlobsLockKey,
  flushPendingReleaseMap,
  hasReentrantFilesReadContext,
  isReadOnlyLockError,
  isReservedLedgerFile,
  openBlobsRwGuard,
  readBlobsTxEpoch,
  releaseOrRetainPendingLease,
  retainPendingLease,
} from '../platform/store.mjs'
import { AsyncLocalStorage } from 'node:async_hooks'
import fs from 'node:fs'
import path from 'node:path'
import { createHash, randomUUID } from 'node:crypto'
import {
  hasStored,
  isReservedPhysicalStorageKey,
  namesStored,
  statStored,
  unlinkStored,
  workflowLocation,
} from './workflow-io.mjs'
import { storageError } from './workflow-database.mjs'

const encoder = new TextEncoder()
const decoder = new TextDecoder('utf-8')
const filesTxAsyncStorage = new AsyncLocalStorage()
const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER)

function toJsonSafeInode(value) {
  if (value === undefined || value === null) return undefined
  if (typeof value === 'bigint') {
    return value >= 0n && value <= MAX_SAFE_BIGINT ? Number(value) : value.toString()
  }
  if (typeof value === 'number') {
    return Number.isSafeInteger(value) ? value : String(value)
  }
  return String(value)
}

function sha256Hex(bytes) {
  return createHash('sha256').update(bytes).digest('hex')
}

function isOutsideRoot(rel) {
  return rel === '..' || rel.startsWith('..' + path.sep) || path.isAbsolute(rel)
}

function normalizeKey(raw, { allowEmpty = false, platform = process.platform } = {}) {
  if (typeof raw !== 'string') storageError('BLOB_KEY_INVALID')
  // OC R10 #9: Convert `\` -> `/` ONLY on Windows (`platform === 'win32'`).
  // On POSIX, `\` is a literal filename character so `finance\weekly/report.txt`
  // and `finance/weekly/report.txt` remain completely distinct!
  const replaced = platform === 'win32' ? raw.replaceAll('\\', '/') : raw
  const trimmed = replaced.replace(/^\/+|\/+$/g, '')
  if (!trimmed) {
    if (allowEmpty) return ''
    storageError('BLOB_KEY_INVALID')
  }
  const parts = trimmed.split('/')
  for (const part of parts) {
    if (!part || isWindowsDevice(part) || part.includes(':') || part === '.' || part === '..' || part.includes('\0')) {
      storageError('BLOB_KEY_ESCAPE')
    }
  }
  return parts.join('/')
}

function ensurePrivateDirectoryChain(rootDir, targetDir, onDirCreated = null) {
  fs.mkdirSync(rootDir, { recursive: true, mode: 0o700 })
  const rootReal = fs.realpathSync(rootDir)
  const rel = path.relative(rootDir, targetDir)
  if (isOutsideRoot(rel)) storageError('BLOB_KEY_ESCAPE')
  let cursor = rootDir
  let realCursor = rootReal
  for (const segment of rel ? rel.split(path.sep) : []) {
    cursor = path.join(cursor, segment)
    let st = fs.lstatSync(cursor, { throwIfNoEntry: false })
    if (!st) {
      let created = false
      try {
        fs.mkdirSync(cursor, { mode: 0o700 })
        created = true
      } catch (error) {
        if (error.code !== 'EEXIST') throw error
      }
      if (created) {
        if (typeof onDirCreated === 'function') onDirCreated(cursor)
        else if (Array.isArray(onDirCreated)) onDirCreated.push(cursor)
        syncDir(path.dirname(cursor))
      }
      st = fs.lstatSync(cursor, { throwIfNoEntry: false })
      if (!st) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    }
    if (st.isSymbolicLink()) {
      storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    } else if (!st.isDirectory()) {
      storageError(st.isFile() ? 'ENOTDIR' : 'WORKFLOW_STORAGE_UNSAFE_FILE')
    }
    const nextReal = fs.realpathSync(cursor)
    if (nextReal !== path.join(realCursor, segment)) {
      storageError('BLOB_KEY_ESCAPE')
    }
    realCursor = nextReal
  }
  return rootReal
}

function verifyNoSymlinkEscape(rootDir, fullPath, { allowMissingLeaf = false, isTombstonedAncestor = null } = {}) {
  const rootReal = fs.existsSync(rootDir) ? fs.realpathSync(rootDir) : path.resolve(rootDir)
  const rel = path.relative(rootDir, fullPath)
  if (isOutsideRoot(rel)) storageError('BLOB_KEY_ESCAPE')
  if (!rel) return rootReal
  const segments = rel.split(path.sep)
  let cursor = rootDir
  for (let i = 0; i < segments.length; i++) {
    cursor = path.join(cursor, segments[i])
    const isLeaf = i === segments.length - 1
    const st = fs.lstatSync(cursor, { throwIfNoEntry: false })
    if (!st) {
      if (allowMissingLeaf) return rootReal
      return rootReal
    }
    if (st.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    if (!isLeaf && !st.isDirectory()) {
      const ancestorKey = segments.slice(0, i + 1).join('/')
      if (st.isFile() && isTombstonedAncestor?.(ancestorKey)) {
        return rootReal
      }
      storageError(st.isFile() ? 'ENOTDIR' : 'WORKFLOW_STORAGE_UNSAFE_FILE')
    }
    const real = fs.realpathSync(cursor)
    const expectedPrefix = rootReal + path.sep
    if (real !== rootReal && !real.startsWith(expectedPrefix)) {
      storageError('BLOB_KEY_ESCAPE')
    }
  }
  return rootReal
}

function openPinnedReadFd(fullPath) {
  let fd = openNoFollow(fullPath, fs.constants.O_RDONLY)
  try {
    const stat = fs.fstatSync(fd)
    if (!stat.isFile()) {
      storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    }
    const owned = fd
    fd = null
    return { fd: owned, stat }
  } finally {
    if (fd !== null) {
      const cur = fd
      fd = null
      fs.closeSync(cur)
    }
  }
}

function acquireExclusivePublishLease(lockPath, timeoutMs = 5000) {
  const deadline = Date.now() + timeoutMs
  const waitBuf = new Int32Array(new SharedArrayBuffer(4))
  for (let attempt = 0; ; attempt++) {
    try {
      return acquireFileLease(lockPath, {
        busy: 'EBUSY',
        invalid: 'LOCK_OWNERSHIP_CHANGED',
        unavailable: 'DIRECT_EXECUTION_LEASE_UNAVAILABLE',
      })
    } catch (err) {
      if (err?.code !== 'EBUSY') throw err
      if (Date.now() >= deadline) {
        throw Object.assign(new Error(`EBUSY: exclusive blob publish lock busy: ${lockPath}`), { code: 'EBUSY' })
      }
      Atomics.wait(waitBuf, 0, 0, Math.min(50, 5 * (attempt + 1)))
    }
  }
}

export function exclusivePublishLockKey(keyOrBasename, platform = process.platform) {
  const str = String(keyOrBasename)
  return (platform === 'win32' ? str.replaceAll('\\', '/') : str).normalize('NFC').toLowerCase()
}

export function exclusivePublishLockPath(fullPath, rootDir = null, platform = process.platform) {
  if (rootDir) {
    const rel = path.relative(rootDir, fullPath)
    if (rel && !isOutsideRoot(rel)) {
      const normalizedRel = platform === 'win32' ? rel.split(path.sep).join('/') : rel
      const folded = exclusivePublishLockKey(normalizedRel, platform)
      return path.join(
        rootDir,
        `.exclusive-publish-${sha256Hex(Buffer.from(folded, 'utf8')).slice(0, 16)}.lock`,
      )
    }
  }
  const folded = exclusivePublishLockKey(path.basename(fullPath), platform)
  return path.join(
    path.dirname(fullPath),
    `.exclusive-publish-${sha256Hex(Buffer.from(folded, 'utf8')).slice(0, 16)}.lock`,
  )
}

function unlinkPhysicalRegularFileIfPresent(rootDir, fullPath, normKey, db = null, ledgerOptions = undefined) {
  if (
    !normKey
    || isReservedPhysicalStorageKey(normKey, { platform: ledgerOptions?.platform ?? process.platform })
    || (!db && isReservedLedgerFile(rootDir, normKey.split('/')[0], ledgerOptions))
  ) {
    storageError('WORKFLOW_STORAGE_RESERVED_PATH')
  }
  verifyNoSymlinkEscape(rootDir, fullPath, { allowMissingLeaf: true })
  const st = fs.lstatSync(fullPath, { throwIfNoEntry: false })
  if (!st) return false
  if (st.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
  if (!st.isFile()) return false
  try {
    fs.unlinkSync(fullPath)
    syncDir(path.dirname(fullPath))
    return true
  } catch (error) {
    if (error.code === 'ENOENT') return false
    throw error
  }
}

function writeAtomicPosixFile(rootDir, fullPath, buf, {
  exclusive = false,
  mode = 0o600,
  onDirCreated = null,
  onPublished = null,
  leaseTracker = null,
} = {}) {
  const parent = path.dirname(fullPath)
  ensurePrivateDirectoryChain(rootDir, parent, onDirCreated)
  const existing = fs.lstatSync(fullPath, { throwIfNoEntry: false })
  if (existing) {
    if (existing.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    if (existing.isDirectory()) storageError(exclusive ? 'EEXIST' : 'EISDIR')
    if (!existing.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    if (exclusive) {
      const error = Object.assign(new Error(`EEXIST: blob already exists: ${fullPath}`), { code: 'EEXIST' })
      throw error
    }
  }
  const tmp = path.join(parent, `.tmp-${process.pid}-${randomUUID()}`)
  // Create staged file with 0o600 first so partial bytes are never world-readable,
  // then apply exact target POSIX mode via fchmodSync (independent of process.umask()).
  let fd = openNoFollow(
    tmp,
    fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY,
    0o600,
  )
  let tmpRemoved = false
  try {
    const targetMode = process.platform !== 'win32' && typeof mode === 'number' ? (mode & 0o7777) : null
    try {
      fs.writeFileSync(fd, buf)
      if (targetMode !== null) {
        fs.fchmodSync(fd, targetMode)
      }
      fs.fsyncSync(fd)
    } finally {
      const cur = fd
      fd = null
      fs.closeSync(cur)
    }
    const ensureSpecialModeBits = () => {
      if (targetMode !== null && (targetMode & 0o7000) !== 0) {
        const afterStat = fs.lstatSync(fullPath, { throwIfNoEntry: false })
        if (afterStat && afterStat.isFile() && (afterStat.mode & 0o7777) !== targetMode) {
          fs.chmodSync(fullPath, targetMode)
        }
      }
    }
    // Acquire the per-key case-folded exclusive publish lease UNIFORMLY for ALL
    // POSIX writes — exclusive linkSync/renameat2 AND ordinary replace path — so
    // mixed writers and case-folded aliases strictly serialize with at most ONE winner.
    const lockPath = exclusivePublishLockPath(fullPath, rootDir)
    leaseTracker?.flush(lockPath)
    const lease = acquireExclusivePublishLease(lockPath)
    let publishThrew = false
    try {
      lease.check()
      verifyNoSymlinkEscape(rootDir, fullPath, { allowMissingLeaf: true })
      const current = fs.lstatSync(fullPath, { throwIfNoEntry: false })
      if (current) {
        if (current.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
        if (current.isDirectory()) storageError(exclusive ? 'EEXIST' : 'EISDIR')
        if (!current.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
        if (exclusive) {
          throw Object.assign(new Error(`EEXIST: blob already exists: ${fullPath}`), { code: 'EEXIST' })
        }
      }
      if (exclusive) {
        // NEVER use replace-existing renameSync for exclusive publication!
        // publishExclusiveFile uses Tier 1 (linkSync -> onPublished -> unlinkSync),
        // Tier 2 (kernel renameat2(RENAME_NOREPLACE) / renamex_np(RENAME_EXCL) / MoveFileExW),
        // and Tier 3 fail-closed ENOTSUP.
        lease.check()
        publishExclusiveFile(tmp, fullPath, {
          syncDir,
          onPublished: () => {
            ensureSpecialModeBits()
            onPublished?.()
          },
        })
        tmpRemoved = true
        return
      }
      lease.check()
      atomicRename(tmp, fullPath)
      tmpRemoved = true
      ensureSpecialModeBits()
      onPublished?.()
      syncDir(parent)
    } catch (error) {
      publishThrew = true
      throw error
    } finally {
      if (leaseTracker) {
        leaseTracker.release(lockPath, lease, { suppressThrow: publishThrew })
      } else {
        lease.release()
      }
    }
  } finally {
    try {
      if (fd !== null) {
        const cur = fd
        fd = null
        try { fs.closeSync(cur) } catch {}
      }
    } finally {
      if (!tmpRemoved) {
        try { fs.unlinkSync(tmp) } catch {}
      }
    }
  }
}

function normalizeStat(raw) {
  if (!raw) return null
  const isDir = typeof raw.isDirectory === 'function' ? raw.isDirectory() : Boolean(raw.isDirectory)
  const isSym = typeof raw.isSymbolicLink === 'function' ? raw.isSymbolicLink() : Boolean(raw.isSymbolicLink)
  return {
    size: Number(raw.size ?? 0),
    mtimeMs: raw.mtimeMs !== undefined ? Number(raw.mtimeMs) : undefined,
    mtimeNs: raw.mtimeNs !== undefined ? raw.mtimeNs : undefined,
    ctimeNs: raw.ctimeNs !== undefined ? raw.ctimeNs : undefined,
    dev: raw.dev !== undefined ? raw.dev : undefined,
    ino: toJsonSafeInode(raw.ino),
    nlink: raw.nlink !== undefined ? Number(raw.nlink) : 1,
    isDirectory: isDir,
    isSymbolicLink: isSym,
  }
}

function hasDbTombstone(db, norm) {
  if (!db) return false
  if (typeof db.hasTombstone === 'function') return Boolean(db.hasTombstone(norm))
  if (typeof db.q === 'function') {
    try {
      return Boolean(db.q('SELECT 1 FROM blob_tombstones WHERE name=?').get(norm))
    } catch {
      return false
    }
  }
  return false
}

function hasVirtualDir(db, norm) {
  if (!db) return false
  if (typeof db.hasPublicDirectory === 'function') return Boolean(db.hasPublicDirectory(norm))
  if (typeof db.q !== 'function') return false
  return Boolean(
    db.q('SELECT 1 FROM files WHERE parent = ? OR (parent >= ? AND parent < ?) LIMIT 1')
      .get(norm, norm + '/', norm + '0'),
  )
}

function readDbKeyRange(db, norm, from, to) {
  const execRead = () => {
    const bytes = typeof db.readFileRange === 'function'
      ? db.readFileRange(norm, from, to, undefined, { publicOnly: true })
      : (() => {
          const info = db.info(norm, { publicOnly: true })
          if (!info) return null
          if (from === Infinity || from >= info.size) return Buffer.alloc(0)
          const clampedEnd = to === undefined || to === Infinity ? info.size : Math.min(info.size, to)
          const length = Math.max(0, clampedEnd - from)
          return length === 0 ? Buffer.alloc(0) : db.range(info, from, length)
        })()
    if (bytes !== null) return { found: true, bytes, tombstoned: false }
    return { found: false, bytes: null, tombstoned: hasDbTombstone(db, norm) }
  }
  return typeof db.withReadSnapshot === 'function' ? db.withReadSnapshot(execRead) : execRead()
}

function hasTombstonedPhysicalAncestor(rootDir, norm, db) {
  if (!db || !norm) return false
  const parts = norm.split('/')
  if (parts.length < 2) return false
  let cursor = rootDir
  for (let i = 0; i < parts.length - 1; i++) {
    cursor = path.join(cursor, parts[i])
    const st = fs.lstatSync(cursor, { throwIfNoEntry: false })
    if (!st) return false
    if (st.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    if (!st.isDirectory()) {
      const ancestorKey = parts.slice(0, i + 1).join('/')
      if (st.isFile() && hasDbTombstone(db, ancestorKey)) return true
      return false
    }
  }
  return false
}

function sameDeviceInode(devA, inoA, devB, inoB) {
  return devA !== null && devA !== undefined && inoA !== null && inoA !== undefined
    && devB !== null && devB !== undefined && inoB !== null && inoB !== undefined
    && devA === devB && inoA === inoB
}

function canonicalPreImageKey(rootDir, norm) {
  // OC R7 #4 + Pi R6 #3, #4 + DSH R9 #1 + Pi R7 #6 + OC R8 #5:
  // Compute each relative path's canonical pre-image key component-by-component
  // probing case-insensitivity and Unicode normalization INDEPENDENTLY:
  // - apply `.normalize('NFC')` ONLY when parent `curDir` is dynamically proven
  //   Unicode-normalizing (NOT unconditionally whenever case-insensitive, because
  //   NTFS is case-insensitive while keeping NFC & NFD filenames distinct!);
  // - apply `.toLowerCase()` ONLY when parent `curDir` is dynamically proven
  //   case-insensitive!
  const segments = norm.split('/')
  const canonicalSegments = []
  let curDir = rootDir
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i]
    const ci = isDirectoryCaseInsensitive(curDir)
    const uniNorm = seg.normalize('NFC') !== seg.normalize('NFD')
      && isDirectoryUnicodeNormalizing(curDir, seg)
    let keySeg = seg
    if (uniNorm) keySeg = keySeg.normalize('NFC')
    if (ci) keySeg = keySeg.toLowerCase()
    canonicalSegments.push(keySeg)
    if (i < segments.length - 1) {
      curDir = path.join(curDir, seg)
    }
  }
  return {
    mapKey: canonicalSegments.join('/'),
    canonicalDir: canonicalSegments.slice(0, -1).join('/'),
  }
}

function findOrLookupPreImage(txFrame, rootDir, norm, full, existingBigStat) {
  const foldedKey = exclusivePublishLockKey(norm)
  const { mapKey, canonicalDir } = canonicalPreImageKey(rootDir, norm)
  const direct = txFrame.preImages.get(mapKey)
  // Pi R5 #6: NEVER reuse an unmutated (`mutated === false`) pre-image entry!
  if (direct && direct.mutated) return { mapKey, canonicalDir, foldedKey, entry: direct }
  // NEVER merge two distinct canonical keys solely because their historical
  // pre-image (dev, ino) matches (hard links `report` & `REPORT` on a
  // case-sensitive dir MUST stay two separate entries!). Only merge across
  // distinct keys if `existingBigStat` is a single-link (nlink === 1n) live
  // alias matching an active entry's current inode in the same canonical dir.
  if (existingBigStat && existingBigStat.nlink === 1n) {
    for (const entry of txFrame.preImages.values()) {
      if (!entry.mutated) continue
      if (entry.normKey === norm) {
        return { mapKey: entry.mapKey, canonicalDir: entry.canonicalDir, foldedKey, entry }
      }
      if (entry.canonicalDir !== canonicalDir || entry.foldedKey !== foldedKey) continue
      if (sameDeviceInode(entry.currentDev, entry.currentIno, existingBigStat.dev, existingBigStat.ino)) {
        return { mapKey: entry.mapKey, canonicalDir: entry.canonicalDir, foldedKey, entry }
      }
    }
  }
  return { mapKey, canonicalDir, foldedKey, entry: null }
}

function findParentMergeTarget(parentFrame, childEntry) {
  const exact = parentFrame.preImages.get(childEntry.mapKey)
  if (exact && exact.mutated) return exact
  for (const parentEntry of parentFrame.preImages.values()) {
    if (!parentEntry.mutated) continue
    if (parentEntry.normKey === childEntry.normKey) return parentEntry
    if (parentEntry.canonicalDir !== childEntry.canonicalDir) continue
    if (parentEntry.foldedKey !== childEntry.foldedKey) continue
    // NEVER merge by historical pre-image (dev, ino) across distinct canonical keys
    // (preserves hard links `report` & `REPORT` independently). Only merge a
    // single-link live alias whose pre-image inode equals the parent's current inode.
    if (
      childEntry.preNlink === 1n
      && sameDeviceInode(childEntry.preDev, childEntry.preIno, parentEntry.currentDev, parentEntry.currentIno)
    ) {
      return parentEntry
    }
  }
  return null
}

function restoreHardLinkFromTarget(rootDir, sourcePath, targetPath, { leaseTracker = null } = {}) {
  const parent = path.dirname(targetPath)
  ensurePrivateDirectoryChain(rootDir, parent)
  const srcStat = fs.lstatSync(sourcePath, { bigint: true })
  if (!srcStat.isFile() || srcStat.isSymbolicLink()) {
    storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
  }
  const lockPath = exclusivePublishLockPath(targetPath, rootDir)
  leaseTracker?.flush(lockPath)
  const lease = acquireExclusivePublishLease(lockPath)
  const tmp = path.join(parent, `.tmp-${process.pid}-${randomUUID()}`)
  let tmpCreated = false
  let renamed = false
  let restoreThrew = false
  try {
    lease.check()
    verifyNoSymlinkEscape(rootDir, targetPath, { allowMissingLeaf: true })
    const current = fs.lstatSync(targetPath, { throwIfNoEntry: false, bigint: true })
    if (current) {
      if (current.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      if (current.isDirectory()) storageError('EISDIR')
      if (!current.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      if (sameDeviceInode(current.dev, current.ino, srcStat.dev, srcStat.ino)) {
        return
      }
    }
    fs.linkSync(sourcePath, tmp)
    tmpCreated = true
    lease.check()
    atomicRename(tmp, targetPath)
    renamed = true
    syncDir(parent)
  } catch (error) {
    restoreThrew = true
    throw error
  } finally {
    try {
      if (tmpCreated && !renamed) {
        try { fs.unlinkSync(tmp) } catch {}
      }
    } finally {
      if (leaseTracker) {
        leaseTracker.release(lockPath, lease, { suppressThrow: restoreThrew })
      } else {
        lease.release()
      }
    }
  }
}

// OC R11 #8: Strictly RFC 4122 lowercase UUIDv4 (version = 4, variant = [89ab])
// matching `crypto.randomUUID().toLowerCase()`. Non-UUIDv4 directories are NEVER touched.
const BLOBS_TX_PIN_DIR_RE = /^\.blobs-tx-pins-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
const BLOBS_TX_PIN_FILE_RE = /^pin-\d+$/

function createPinSession() {
  return {
    rootReal: null,
    pinDir: null,
    dirCreated: false,
    seq: 0,
    txId: randomUUID().toLowerCase(),
    inodePins: new Map(),
  }
}

function ensureHardLinkPin(pinSession, rootDir, targetPath, existingStat, preBytes, origInodeKey) {
  if (!pinSession || !existingStat || !origInodeKey) {
    return { pinRecord: null, createdPin: false }
  }
  const nlink = typeof existingStat.nlink === 'bigint' ? existingStat.nlink : BigInt(Number(existingStat.nlink) || 0)
  if (nlink <= 1n) {
    return { pinRecord: null, createdPin: false }
  }
  const existing = pinSession.inodePins.get(origInodeKey)
  if (existing) {
    return { pinRecord: existing, createdPin: false }
  }
  if (!pinSession.dirCreated) {
    const rootReal = fs.realpathSync(rootDir)
    pinSession.rootReal = rootReal
    pinSession.pinDir = path.join(rootReal, `.blobs-tx-pins-${pinSession.txId}`)
    fs.mkdirSync(pinSession.pinDir, { mode: 0o700 })
    syncDir(rootReal)
    pinSession.dirCreated = true
  }
  const pinPath = path.join(pinSession.pinDir, `pin-${++pinSession.seq}`)
  try {
    fs.linkSync(targetPath, pinPath)
  } catch (error) {
    if (['EXDEV', 'ENOTSUP', 'EOPNOTSUPP', 'ENOSYS', 'EPERM', 'EMLINK'].includes(error?.code)) {
      return { pinRecord: null, createdPin: false }
    }
    throw error
  }
  syncDir(pinSession.pinDir)
  const pinRecord = {
    pinPath,
    origInodeKey,
    dev: existingStat.dev,
    ino: existingStat.ino,
    bytes: preBytes,
  }
  pinSession.inodePins.set(origInodeKey, pinRecord)
  return { pinRecord, createdPin: true }
}

function isInodeReferencedInFrameChain(startFrame, store, origInodeKey) {
  let cursor = startFrame
  while (cursor) {
    if (cursor.store === store) {
      for (const entry of cursor.preImages.values()) {
        if (entry.kind !== 'file') continue
        const key = entry.origInodeKey
          ?? (entry.preDev !== null && entry.preDev !== undefined && entry.preIno !== null && entry.preIno !== undefined
            ? `${entry.preDev}:${entry.preIno}`
            : null)
        if (key === origInodeKey) return true
      }
    }
    cursor = cursor.parent
  }
  return false
}

function releasePinIfUnreferenced(startFrame, store, pinSession, origInodeKey) {
  if (!pinSession || !origInodeKey) return
  const rec = pinSession.inodePins.get(origInodeKey)
  if (!rec) return
  if (isInodeReferencedInFrameChain(startFrame, store, origInodeKey)) return
  try {
    fs.unlinkSync(rec.pinPath)
  } catch (error) {
    if (error?.code !== 'ENOENT') return
  }
  pinSession.inodePins.delete(origInodeKey)
  if (pinSession.dirCreated && pinSession.pinDir) {
    try { syncDir(pinSession.pinDir) } catch {}
    if (pinSession.inodePins.size === 0) {
      try {
        fs.rmdirSync(pinSession.pinDir)
        pinSession.dirCreated = false
        if (pinSession.rootReal) syncDir(pinSession.rootReal)
      } catch {}
    }
  }
}

function cleanupPinSession(pinSession) {
  if (!pinSession) return
  for (const rec of pinSession.inodePins.values()) {
    try {
      fs.unlinkSync(rec.pinPath)
    } catch (error) {
      if (error?.code !== 'ENOENT') {
        // Best-effort cleanup of remaining pins; stale sweep handles leftovers on next clean tx.
      }
    }
  }
  pinSession.inodePins.clear()
  if (pinSession.dirCreated && pinSession.pinDir) {
    try {
      for (const name of fs.readdirSync(pinSession.pinDir)) {
        if (!BLOBS_TX_PIN_FILE_RE.test(name)) continue
        const childPath = path.join(pinSession.pinDir, name)
        try {
          const cst = fs.lstatSync(childPath, { throwIfNoEntry: false })
          if (cst && !cst.isSymbolicLink() && cst.isFile()) {
            fs.unlinkSync(childPath)
          }
        } catch {}
      }
    } catch {}
    try {
      fs.rmdirSync(pinSession.pinDir)
      pinSession.dirCreated = false
      if (pinSession.rootReal) {
        try { syncDir(pinSession.rootReal) } catch {}
      }
    } catch {}
  }
}

function sweepStaleBlobsTxPins(rootReal) {
  let entries
  try {
    entries = fs.readdirSync(rootReal, { withFileTypes: true })
  } catch {
    return
  }
  let removedAny = false
  for (const entry of entries) {
    // OC R10 #2: Match ONLY non-symlink directories with strict 36-char lowercase UUID!
    if (!BLOBS_TX_PIN_DIR_RE.test(entry.name)) continue
    const full = path.join(rootReal, entry.name)
    let st
    try {
      st = fs.lstatSync(full, { throwIfNoEntry: false })
    } catch {
      continue
    }
    if (!st || st.isSymbolicLink() || !st.isDirectory()) continue
    try {
      const children = fs.readdirSync(full)
      // OC R10 #2: Inspect ALL children BEFORE unlinking anything!
      // If ANY child is NOT a regular non-symlink file matching /^pin-\d+$/,
      // skip this directory without unlinking ANY child!
      const verifiedPinPaths = []
      let allValidPins = true
      for (const child of children) {
        if (!BLOBS_TX_PIN_FILE_RE.test(child)) {
          allValidPins = false
          break
        }
        const childPath = path.join(full, child)
        const cst = fs.lstatSync(childPath, { throwIfNoEntry: false })
        if (!cst || cst.isSymbolicLink() || !cst.isFile()) {
          allValidPins = false
          break
        }
        verifiedPinPaths.push(childPath)
      }
      if (!allValidPins) continue
      for (const childPath of verifiedPinPaths) {
        try {
          fs.unlinkSync(childPath)
        } catch (err) {
          if (err?.code !== 'ENOENT') throw err
        }
      }
      fs.rmdirSync(full)
      removedAny = true
    } catch {}
  }
  if (removedAny) {
    try { syncDir(rootReal) } catch {}
  }
}

function verifyInodeCandidate(candidatePath, expectedBytes, expectedDev, expectedIno, rollbackErrors) {
  let fd = null
  try {
    fd = openNoFollow(candidatePath, fs.constants.O_RDONLY)
    const st = fs.fstatSync(fd, { bigint: true })
    if (!st.isFile()) return false
    if (expectedDev !== null && expectedDev !== undefined && expectedIno !== null && expectedIno !== undefined) {
      if (!sameDeviceInode(st.dev, st.ino, expectedDev, expectedIno)) return false
    }
    if (st.size !== BigInt(expectedBytes.length)) return false
    const actual = fs.readFileSync(fd)
    return Buffer.compare(actual, expectedBytes) === 0
  } catch (error) {
    if (error?.code !== 'ENOENT') rollbackErrors.push(error)
    return false
  } finally {
    if (fd !== null) {
      try { fs.closeSync(fd) } catch {}
    }
  }
}

function verifyPinCandidate(pinRec, group, rollbackErrors) {
  if (!pinRec) return { ok: false, corruptedInPlace: false }
  let fd = null
  try {
    fd = openNoFollow(pinRec.pinPath, fs.constants.O_RDONLY)
    const st = fs.fstatSync(fd, { bigint: true })
    if (!st.isFile()) return { ok: false, corruptedInPlace: true }
    if (
      pinRec.dev !== null && pinRec.dev !== undefined
      && pinRec.ino !== null && pinRec.ino !== undefined
      && !sameDeviceInode(st.dev, st.ino, pinRec.dev, pinRec.ino)
    ) {
      return { ok: false, corruptedInPlace: true }
    }
    // DSH R13 #7: Always read the pin's ACTUAL bytes via pinned O_NOFOLLOW fd and
    // verify exact byte equality (Buffer.compare === 0) against BOTH the initial
    // pin capture AND every member's captured pre-image bytes, NOT just size, so
    // an outside writer modifying the shared inode in-place (AAAA -> BBBB) ALWAYS
    // fails closed!
    const actual = fs.readFileSync(fd)
    if (pinRec.bytes && Buffer.compare(actual, pinRec.bytes) !== 0) {
      return { ok: false, corruptedInPlace: true }
    }
    if (Array.isArray(group) && group.some(member => Buffer.compare(actual, member.bytes) !== 0)) {
      return { ok: false, corruptedInPlace: true }
    }
    return { ok: true, corruptedInPlace: false }
  } catch (error) {
    if (error?.code !== 'ENOENT') rollbackErrors.push(error)
    return { ok: false, corruptedInPlace: false }
  } finally {
    if (fd !== null) {
      try { fs.closeSync(fd) } catch {}
    }
  }
}

function resolveOriginalInodeKey(frame, dev, ino) {
  if (dev === null || dev === undefined || ino === null || ino === undefined) return null
  const rawKey = `${dev}:${ino}`
  return frame?.restoredInodeOrigin?.get(rawKey) ?? rawKey
}

function recordRestoredInode(frame, origInodeKey, rootDir, fullPath, rollbackErrors) {
  if (!origInodeKey || !frame?.restoredHardLinks) return
  try {
    const st = fs.lstatSync(fullPath, { throwIfNoEntry: false, bigint: true })
    if (st && st.isFile() && !st.isSymbolicLink() && st.dev !== undefined && st.ino !== undefined) {
      frame.restoredHardLinks.set(origInodeKey, {
        rootDir,
        path: fullPath,
        dev: st.dev,
        ino: st.ino,
      })
      frame.restoredInodeOrigin?.set(`${st.dev}:${st.ino}`, origInodeKey)
    }
  } catch (error) {
    rollbackErrors.push(error)
  }
}

function findRestoredHardLinkAnchor(frame, origInodeKey, expectedRootDir, expectedBytes, excludedFullPaths, rollbackErrors) {
  const rec = origInodeKey ? frame?.restoredHardLinks?.get(origInodeKey) : null
  if (!rec || rec.rootDir !== expectedRootDir) return null
  if (excludedFullPaths?.has(path.resolve(rec.path))) return null
  if (verifyInodeCandidate(rec.path, expectedBytes, rec.dev, rec.ino, rollbackErrors)) {
    return rec.path
  }
  return null
}

function collectSurvivingInodesInRoot(rootDir, neededByKey, excludedFullPaths, rollbackErrors, platform = process.platform) {
  const found = new Map()
  let hadScanError = false
  if (!neededByKey.size) return { found, hadScanError }
  const walk = (dirPath, relPrefix) => {
    if (found.size >= neededByKey.size) return
    let dirEntries
    try {
      dirEntries = fs.readdirSync(dirPath, { withFileTypes: true })
    } catch (error) {
      // OC R8 #4: NEVER silently swallow readdirSync EIO/EACCES errors during
      // hard-link rollback scanning — only ignore ENOENT on subdirectories!
      if (error?.code === 'ENOENT' && dirPath !== rootDir) return
      hadScanError = true
      rollbackErrors.push(error)
      return
    }
    for (const dirent of dirEntries) {
      if (found.size >= neededByKey.size) return
      const childRel = relPrefix ? `${relPrefix}/${dirent.name}` : dirent.name
      if (isReservedPhysicalStorageKey(childRel, { platform })) continue
      const childFull = path.join(dirPath, dirent.name)
      let st
      try {
        st = fs.lstatSync(childFull, { throwIfNoEntry: false, bigint: true })
      } catch (error) {
        // OC R8 #4: Record lstatSync EIO/EACCES in rollbackErrors instead of
        // letting it escape unhandled and publish a clean even epoch!
        if (error?.code !== 'ENOENT') {
          hadScanError = true
          rollbackErrors.push(error)
        }
        continue
      }
      if (!st || st.isSymbolicLink()) continue
      if (st.isDirectory()) {
        walk(childFull, childRel)
      } else if (st.isFile()) {
        if (excludedFullPaths?.has(path.resolve(childFull))) continue
        const key = `${st.dev}:${st.ino}`
        const expected = neededByKey.get(key)
        if (expected && !found.has(key)) {
          // OC R9 #3 defense-in-depth: NEVER accept a file whose bytes do not
          // match the exact pre-image bytes (defeats recycled inode numbers!).
          if (verifyInodeCandidate(childFull, expected.bytes, expected.preDev, expected.preIno, rollbackErrors)) {
            found.set(key, childFull)
          }
        }
      }
    }
  }
  walk(rootDir, '')
  return { found, hadScanError }
}

function rollbackFilesTx(frame) {
  // Strict 3-phase reverse rollback so turning file 'a' into directory 'a/b'
  // (or arbitrarily nested file <-> dir transitions) restores cleanly without EISDIR:
  //   Phase 1: remove newly created files that THIS transaction actually published
  //   Phase 2: remove newly created directories deepest-first (ignoring ONLY ENOENT)
  //   Phase 3: restore mutated pre-image files, exact POSIX modes, & hard-link inode identity
  // Collect ALL non-benign rollback errors (never silently swallow EIO/EBUSY/ENOTEMPTY!).
  const rollbackErrors = []
  const preEntries = [...frame.preImages.values()]
  for (let i = preEntries.length - 1; i >= 0; i--) {
    const entry = preEntries[i]
    if (entry.kind !== 'absent' || !entry.mutated) continue
    try {
      unlinkPhysicalRegularFileIfPresent(entry.rootDir, entry.fullPath, entry.normKey, null, entry.ledgerOptions)
    } catch (error) {
      if (error?.code !== 'ENOENT') rollbackErrors.push(error)
    }
  }
  const dirsDeepestFirst = [...frame.createdDirs].sort((a, b) => {
    const depthDiff = b.split(path.sep).length - a.split(path.sep).length
    return depthDiff !== 0 ? depthDiff : b.length - a.length
  })
  for (const dirPath of dirsDeepestFirst) {
    try {
      fs.rmdirSync(dirPath)
      syncDir(path.dirname(dirPath))
    } catch (error) {
      // Pi R7 P2 #10: Ignore ONLY ENOENT — record EBUSY/ENOTEMPTY/EEXIST/EIO!
      if (error?.code !== 'ENOENT') rollbackErrors.push(error)
    }
  }
  const fileEntries = []
  for (let i = preEntries.length - 1; i >= 0; i--) {
    const entry = preEntries[i]
    if (entry.kind === 'file' && entry.mutated) fileEntries.push(entry)
  }
  // OC R9 #3: Paths mutated in this tx frame are NEVER eligible to be treated
  // as unmutated surviving original siblings during Phase 3 rollback.
  const mutatedTargetPaths = new Set(fileEntries.map(e => path.resolve(e.fullPath)))
  // DSH R10 P2 #7 + DSH R11 #6 + OC R9 #3 & #8: Group pre-images sharing an
  // original (dev, ino) (including across nested tx frames via `origInodeKey`)
  // so hard-linked files preserve exact original inode identity & nlink on rollback.
  const entryInodeKey = entry => (
    entry.origInodeKey
    ?? (entry.preDev !== null && entry.preDev !== undefined && entry.preIno !== null && entry.preIno !== undefined
      ? `${entry.preDev}:${entry.preIno}`
      : null)
  )
  const inodeGroups = new Map()
  for (const entry of fileEntries) {
    const key = entryInodeKey(entry)
    if (key) {
      let list = inodeGroups.get(key)
      if (!list) inodeGroups.set(key, (list = []))
      list.push(entry)
    }
  }
  const hardLinkGroupKeys = new Set()
  const verifiedPinByKey = new Map()
  const corruptedPinKeys = new Set()
  const neededByRoot = new Map()
  for (const [key, group] of inodeGroups) {
    const restoredRec = frame.restoredHardLinks?.get(key)
    const hasExternalRestoredAnchor = Boolean(restoredRec && !group.some(e => e.fullPath === restoredRec.path))
    const pinRec = frame.pinSession?.inodePins.get(key) ?? null
    const hasHardLinks = group.length > 1
      || hasExternalRestoredAnchor
      || Boolean(pinRec)
      || group.some(e => (
        typeof e.preNlink === 'bigint' ? e.preNlink > 1n : Number(e.preNlink) > 1
      ))
    if (!hasHardLinks) continue
    hardLinkGroupKeys.add(key)
    // OC R10 #7 + DSH R13 #7: Verify our private pin FIRST (before scanning
    // directories!), reading actual bytes via O_NOFOLLOW fd and checking exact
    // Buffer.compare === 0. Only scan `rootDir` for groups that LACK a valid pin!
    if (pinRec) {
      const pinCheck = verifyPinCandidate(pinRec, group, rollbackErrors)
      if (pinCheck.ok) {
        verifiedPinByKey.set(key, pinRec.pinPath)
        continue
      }
      if (pinCheck.corruptedInPlace) {
        corruptedPinKeys.add(key)
        rollbackErrors.push(Object.assign(
          new Error(`WORKFLOW_STORAGE_HARDLINK_ROLLBACK_UNAVAILABLE: pinned inode bytes changed for ${group[0].normKey}`),
          { code: 'WORKFLOW_STORAGE_HARDLINK_ROLLBACK_UNAVAILABLE' },
        ))
        continue
      }
    }
    if (group.length > 1 && group.some(m => Buffer.compare(m.bytes, group[0].bytes) !== 0)) {
      corruptedPinKeys.add(key)
      rollbackErrors.push(Object.assign(
        new Error(`WORKFLOW_STORAGE_HARDLINK_ROLLBACK_UNAVAILABLE: shared inode bytes diverged mid-tx for ${group[0].normKey}`),
        { code: 'WORKFLOW_STORAGE_HARDLINK_ROLLBACK_UNAVAILABLE' },
      ))
      continue
    }
    for (const entry of group) {
      let map = neededByRoot.get(entry.rootDir)
      if (!map) neededByRoot.set(entry.rootDir, (map = new Map()))
      if (!map.has(key)) {
        map.set(key, { bytes: entry.bytes, preDev: entry.preDev, preIno: entry.preIno })
      }
    }
  }
  const survivingByRoot = new Map()
  for (const [rootDir, neededMap] of neededByRoot) {
    survivingByRoot.set(rootDir, collectSurvivingInodesInRoot(rootDir, neededMap, mutatedTargetPaths, rollbackErrors))
  }
  const handledHardLinkGroups = new Set()
  for (const entry of fileEntries) {
    const key = entryInodeKey(entry)
    if (key && hardLinkGroupKeys.has(key)) {
      if (handledHardLinkGroups.has(key)) continue
      handledHardLinkGroups.add(key)
      if (corruptedPinKeys.has(key)) {
        // DSH R13 #7: Shared original inode was mutated in-place (e.g. AAAA -> BBBB);
        // fail closed with ODD rollback_failed epoch instead of relinking corrupted bytes!
        continue
      }
      const group = inodeGroups.get(key)
      const verifiedPinPath = verifiedPinByKey.get(key) ?? null
      const scanResult = verifiedPinPath ? null : survivingByRoot.get(group[0].rootDir)
      const expectsExternalSibling = group.some(e => (
        (typeof e.preNlink === 'bigint' ? e.preNlink : BigInt(Number(e.preNlink) || 0)) > BigInt(group.length)
      ))
      if (!verifiedPinPath && scanResult?.hadScanError && expectsExternalSibling) {
        // OC R8 #4: Hard-link scan failed with I/O error while an unmutated
        // sibling is expected on disk — do NOT fabricate a detached copy; the
        // scan error in rollbackErrors fails rollback and keeps epoch ODD.
        continue
      }
      // OC R9 #3 & #8 + OC R10 #7: Use verified private pin FIRST, then verified
      // in-root sibling from fallback scan, then verified restored-inode anchor.
      let anchorPath = verifiedPinPath
        ?? scanResult?.found.get(key)
        ?? findRestoredHardLinkAnchor(frame, key, group[0].rootDir, group[0].bytes, mutatedTargetPaths, rollbackErrors)
        ?? null
      if (!anchorPath && expectsExternalSibling) {
        // OC R9 #8 defense-in-depth: When preNlink > group.length (external
        // sibling exists, e.g. outside blob root) AND neither a hard-link pin
        // (e.g. EMLINK/EPERM) nor a verified surviving original inode can be
        // linked, FAIL rollback so `.blobs-tx.epoch` stays ODD `rollback_failed`
        // instead of silently detaching links under a clean even epoch!
        rollbackErrors.push(Object.assign(
          new Error(`WORKFLOW_STORAGE_HARDLINK_ROLLBACK_UNAVAILABLE: cannot preserve hard-link inode identity for ${group[0].normKey}`),
          { code: 'WORKFLOW_STORAGE_HARDLINK_ROLLBACK_UNAVAILABLE' },
        ))
        continue
      }
      const leaseTracker = frame.store?._leaseTracker ?? null
      for (const member of group) {
        try {
          if (anchorPath) {
            try {
              restoreHardLinkFromTarget(member.rootDir, anchorPath, member.fullPath, { leaseTracker })
              mutatedTargetPaths.delete(path.resolve(member.fullPath))
              continue
            } catch (linkError) {
              if (expectsExternalSibling || !['EXDEV', 'ENOTSUP', 'EOPNOTSUPP', 'ENOSYS'].includes(linkError?.code)) {
                throw linkError
              }
            }
          }
          writeAtomicPosixFile(member.rootDir, member.fullPath, member.bytes, {
            exclusive: false,
            mode: member.mode ?? 0o600,
            leaseTracker,
          })
          mutatedTargetPaths.delete(path.resolve(member.fullPath))
          if (!anchorPath) {
            anchorPath = member.fullPath
            recordRestoredInode(frame, key, member.rootDir, member.fullPath, rollbackErrors)
          }
        } catch (error) {
          rollbackErrors.push(error)
        }
      }
      continue
    }
    try {
      writeAtomicPosixFile(entry.rootDir, entry.fullPath, entry.bytes, {
        exclusive: false,
        mode: entry.mode ?? 0o600,
        leaseTracker: frame.store?._leaseTracker ?? null,
      })
      mutatedTargetPaths.delete(path.resolve(entry.fullPath))
      if (key) {
        recordRestoredInode(frame, key, entry.rootDir, entry.fullPath, rollbackErrors)
      }
    } catch (error) {
      rollbackErrors.push(error)
    }
  }
  frame.preImages.clear()
  frame.createdDirs.clear()
  if (rollbackErrors.length === 0 && frame.pinSession) {
    if (!frame.parentFrame) {
      try { cleanupPinSession(frame.pinSession) } catch {}
    } else {
      for (const key of hardLinkGroupKeys) {
        try { releasePinIfUnreferenced(frame.parentFrame, frame.store, frame.pinSession, key) } catch {}
      }
    }
  }
  return rollbackErrors
}

export class OpencodeBlobStore {
  #rootDir
  #projectRoot
  #storageRoot
  #storage
  #readOnly
  #filesMode
  #platform
  #assertOpenCallback = null
  #onFlushPendingCallback = null
  #filesLease = null
  #filesLeaseDepth = 0
  #filesLeaseKey = null
  #pendingReleaseLeases = new Map()
  #filesReadDepth = 0
  #filesTxRollbackFailed = false

  constructor(config, storage = null) {
    const dir = typeof config === 'string' ? config : config?.directory
    if (typeof dir !== 'string' || !dir.trim()) storageError('BLOB_ROOT_REQUIRED')
    this.#platform = (typeof config === 'object' && config?.platform) || process.platform
    const resolveForPlatform = raw => (
      this.#platform === 'win32' && typeof raw === 'string' && !raw.startsWith('/')
        ? ordinaryPath(path.win32.resolve(ordinaryPath(raw, 'win32')), 'win32')
        : path.resolve(raw)
    )
    this.#rootDir = resolveForPlatform(dir)
    this.#projectRoot = typeof config === 'object' && typeof config?.projectRoot === 'string' && config.projectRoot
      ? resolveForPlatform(config.projectRoot)
      : null
    this.#storageRoot = typeof config === 'object' && typeof config?.storageRoot === 'string' && config.storageRoot
      ? resolveForPlatform(config.storageRoot)
      : this.#projectRoot
    this.#storage = storage ?? null
    this.#filesMode = Boolean(typeof config === 'object' && config?.filesMode)
    this.#assertOpenCallback = typeof config === 'object' && typeof config?.assertOpen === 'function'
      ? config.assertOpen
      : null
    this.#onFlushPendingCallback = typeof config === 'object' && typeof config?.onFlushPending === 'function'
      ? config.onFlushPending
      : null
    this.#readOnly = Boolean(
      (typeof config === 'object' && config?.readOnly)
      || storage?.readOnly
      || storage?.db?.readOnly
    )
  }

  #assertOpen() {
    this.#assertOpenCallback?.()
  }

  get directory() {
    return this.#rootDir
  }

  get _leaseTracker() {
    return {
      flush: lockPath => this.#flushPendingReleaseLeases(lockPath),
      release: (lockPath, lease, opts) => this.#releaseOrRetainPendingLease(lockPath, { release: () => lease.release() }, opts),
    }
  }

  #ledgerOptions({ readOnly = this.#readOnly } = {}) {
    return {
      ...(this.#storageRoot ? { storageRoot: this.#storageRoot } : {}),
      ...(this.#projectRoot ? { projectRoot: this.#projectRoot } : {}),
      platform: this.#platform,
      ...(readOnly ? { readOnly: true } : {}),
    }
  }

  #db() {
    if (this.#storage && typeof this.#storage.put === 'function' && typeof this.#storage.info === 'function') {
      return this.#storage
    }
    if (this.#storage?.db && typeof this.#storage.db.put === 'function' && typeof this.#storage.db.info === 'function') {
      return this.#storage.db
    }
    // OC R10 #1: In explicit filesMode without a bound SQLite db (including
    // `auto, readOnly: true` on an uninitialized dir), NEVER consult the global
    // SQLite writer registry!
    if (this.#filesMode) return null
    const loc = workflowLocation(path.join(this.#rootDir, '.probe'), { platform: this.#platform })
    return loc?.db ?? null
  }

  #isReservedKey(norm, { readOnly = this.#readOnly } = {}) {
    if (!norm) return false
    if (isReservedPhysicalStorageKey(norm, { platform: this.#platform })) return true
    if (!this.#db()) {
      const topSegment = norm.split('/')[0]
      if (isReservedLedgerFile(this.#rootDir, topSegment, this.#ledgerOptions({ readOnly }))) return true
    }
    return false
  }

  #resolveNormalizedPath(key, opts) {
    const norm = normalizeKey(key, { ...opts, platform: this.#platform })
    const isWinStyle = this.#platform === 'win32' && !this.#rootDir.startsWith('/')
    const api = isWinStyle ? path.win32 : path
    const full = norm ? api.join(this.#rootDir, ...norm.split('/')) : this.#rootDir
    return { norm, full }
  }

  #assertNotReservedKey(norm, opts) {
    if (norm && this.#isReservedKey(norm, opts)) {
      storageError('WORKFLOW_STORAGE_RESERVED_PATH')
    }
  }

  #fullPath(key, opts) {
    const { norm, full } = this.#resolveNormalizedPath(key, opts)
    this.#assertNotReservedKey(norm)
    return { norm, full }
  }

  refFor(key) {
    this.#assertOpen()
    this.#findFilesTxFrame()
    const norm = normalizeKey(key, { allowEmpty: true, platform: this.#platform })
    const db = this.#db()
    const check = () => { this.#assertNotReservedKey(norm, { readOnly: true }) }
    if (db) check()
    else this.#withFilesReadIsolation(check)
    const isWinStyle = this.#platform === 'win32' && !this.#rootDir.startsWith('/')
    const api = isWinStyle ? path.win32 : path
    return norm ? api.join(this.#rootDir, ...norm.split('/')) : this.#rootDir
  }

  keyFromRef(ref) {
    this.#assertOpen()
    this.#findFilesTxFrame()
    if (typeof ref !== 'string' || !ref.trim()) return null
    const checkReserved = norm => {
      if (!norm) return false
      const db = this.#db()
      return db
        ? this.#isReservedKey(norm, { readOnly: true })
        : this.#withFilesReadIsolation(() => this.#isReservedKey(norm, { readOnly: true }))
    }
    const isWinStyle = this.#platform === 'win32' && !this.#rootDir.startsWith('/')
    const isAbs = isWinStyle
      ? path.win32.isAbsolute(ordinaryPath(ref, 'win32'))
      : path.isAbsolute(ref)
    if (!isAbs) {
      let norm
      try {
        norm = normalizeKey(ref, { allowEmpty: true, platform: this.#platform })
      } catch {
        return null
      }
      if (checkReserved(norm)) return null
      return norm
    }
    const api = isWinStyle ? path.win32 : path.posix
    const resolved = isWinStyle
      ? ordinaryPath(path.win32.resolve(ordinaryPath(ref, 'win32')), 'win32')
      : path.resolve(ref)
    // OC R10 #9: Use hardened relativeWithin() so Windows CS siblings (`Jobs` vs `jobs`)
    // are rejected, darwin NFC/NFD aliases resolve cleanly, and POSIX `\` stays distinct!
    const rel = relativeWithin(this.#rootDir, resolved, this.#platform)
    if (rel === null) return null
    if (rel === '') return ''
    const rawKey = isWinStyle ? rel.split(api.sep).join('/') : rel
    let norm
    try {
      norm = normalizeKey(rawKey, { allowEmpty: true, platform: this.#platform })
    } catch {
      return null
    }
    if (checkReserved(norm)) return null
    return norm
  }

  #assertFilesTxChain(startFrame) {
    if (this.#filesTxRollbackFailed) {
      storageError('WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION')
    }
    let frame = startFrame
    let activeForThis = null
    let closedFrame = null
    while (frame) {
      if (frame.store === this) {
        if (frame.poisoned) storageError('WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION')
        if (frame.aborted) storageError('WORKFLOW_STORAGE_ASYNC_TRANSACTION')
        if (!frame.active) closedFrame ??= frame
        else activeForThis ??= frame
      }
      frame = frame.parent
    }
    if (closedFrame) storageError('WORKFLOW_STORAGE_TRANSACTION_CLOSED')
    return activeForThis
  }

  #findFilesTxFrame() {
    return this.#assertFilesTxChain(filesTxAsyncStorage.getStore())
  }

  #createFilesTxScope(frame) {
    let proxy
    proxy = new Proxy(this, {
      get(target, prop) {
        if (prop === 'valueOf') {
          return () => {
            target.#assertFilesTxChain(frame)
            target.#findFilesTxFrame()
            return proxy
          }
        }
        const value = Reflect.get(target, prop, target)
        if (typeof value !== 'function') return value === target ? proxy : value
        return (...args) => {
          target.#assertFilesTxChain(frame)
          target.#findFilesTxFrame()
          const result = value.apply(target, args)
          return result === target ? proxy : result
        }
      },
    })
    return proxy
  }

  #flushPendingReleaseLeases(lockPath = null) {
    const errors = []
    try {
      flushPendingReleaseMap(this.#pendingReleaseLeases, lockPath)
    } catch (error) {
      errors.push(error)
    }
    if (this.#onFlushPendingCallback) {
      try {
        this.#onFlushPendingCallback(lockPath)
      } catch (error) {
        errors.push(error)
      }
    }
    if (errors.length === 1) throw errors[0]
    if (errors.length > 1) {
      throw new AggregateError(errors, errors.map(error => error?.message ?? String(error)).join('; '))
    }
  }

  #releaseOrRetainPendingLease(lockPath, entry, opts = {}) {
    releaseOrRetainPendingLease(this.#pendingReleaseLeases, lockPath, entry, opts)
  }

  flushPendingReleaseLease(lockPath = null) {
    this.#flushPendingReleaseLeases(lockPath)
  }

  _hasPendingReleaseLease() {
    return this.#pendingReleaseLeases.size > 0 || this.#filesLeaseDepth > 0
  }

  close() {
    if (this.#filesLeaseDepth > 0) {
      throw Object.assign(
        new Error('WORKFLOW_STORAGE_TRANSACTION_ACTIVE: cannot close blob store during active transaction'),
        { code: 'WORKFLOW_STORAGE_TRANSACTION_ACTIVE' },
      )
    }
    this.#flushPendingReleaseLeases()
  }

  #withFilesMutationLease(fn) {
    if (this.#filesLeaseDepth > 0) {
      this.#filesLease.check()
      this.#filesLeaseDepth++
      try {
        return fn()
      } finally {
        this.#filesLeaseDepth--
      }
    }
    // Pi R13 #6 + OC R12 #2 & #5: Retry completing any unfinished epoch and
    // releasing any prior lease whose `release()` threw transient EIO before
    // attempting to re-acquire `.blobs-tx.lock`.
    this.#flushPendingReleaseLeases()
    fs.mkdirSync(this.#rootDir, { recursive: true, mode: 0o700 })
    const rootReal = fs.realpathSync(this.#rootDir)
    const lockKey = filesBlobsLockKey(rootReal)
    const inProcessHolder = activeFilesBlobsLocks.get(lockKey)
    if (inProcessHolder && inProcessHolder !== this) {
      throw Object.assign(
        new Error(`EBUSY: files-mode blob mutation lock held by another handle: ${rootReal}`),
        { code: 'EBUSY' },
      )
    }
    const activeReaders = activeFilesReadLocks.get(lockKey)
    if (activeReaders && activeReaders.size > 0) {
      throw Object.assign(
        new Error(`EBUSY: files-mode blob read lock held on same thread: ${rootReal}`),
        { code: 'EBUSY' },
      )
    }
    const lockPath = path.join(rootReal, '.blobs-tx.lock')
    this.#flushPendingReleaseLeases(lockPath)
    const lease = acquireExclusivePublishLease(lockPath)
    let rwGuard = null
    let epoch = null
    try {
      rwGuard = openBlobsRwGuard(rootReal, { shared: false, timeoutMs: 5000 })
      // Atomically write `.blobs-tx.epoch` to ODD seq BEFORE any mutation.
      epoch = beginBlobsTxEpoch(rootReal, lease)
      // Safe to sweep stale `.blobs-tx-pins-*` dirs ONLY after beginBlobsTxEpoch
      // confirmed the prior epoch was clean/EVEN and we hold exclusive lock!
      sweepStaleBlobsTxPins(rootReal)
    } catch (error) {
      const strandedEpochToken = error?.strandedEpochToken ?? null
      if (strandedEpochToken && !strandedEpochToken.finished) {
        // DSH R16 #4: Keep `rwGuard`, `.blobs-tx.lock`, and `activeFilesBlobsLocks`
        // held in `#pendingReleaseLeases` so retry or `close()` restores `prevEven`
        // (or unlinks initial odd epoch) BEFORE releasing the lock!
        let rwGuardReleased = false
        let setupLeaseReleased = false
        const self = this
        activeFilesBlobsLocks.set(lockKey, self)
        retainPendingLease(this.#pendingReleaseLeases, lockPath, {
          release() {
            if (!strandedEpochToken.finished) {
              strandedEpochToken.restorePreviousEpoch(lease)
            }
            if (!rwGuardReleased) {
              rwGuard?.release()
              rwGuardReleased = true
            }
            if (!setupLeaseReleased) {
              lease.release()
              setupLeaseReleased = true
            }
            if (activeFilesBlobsLocks.get(lockKey) === self) {
              activeFilesBlobsLocks.delete(lockKey)
            }
          },
        })
        throw error
      }
      try { rwGuard?.release() } catch {}
      let setupLeaseReleased = false
      const self = this
      this.#releaseOrRetainPendingLease(
        lockPath,
        {
          release() {
            if (!setupLeaseReleased) {
              try {
                lease.release()
                setupLeaseReleased = true
              } catch (releaseErr) {
                activeFilesBlobsLocks.set(lockKey, self)
                throw releaseErr
              }
            }
            if (activeFilesBlobsLocks.get(lockKey) === self) {
              activeFilesBlobsLocks.delete(lockKey)
            }
          },
        },
        { suppressThrow: true },
      )
      throw error
    }
    let rollbackFailed = false
    let postCommitCleanups = []
    let epochDone = false
    let rwGuardReleased = false
    let leaseReleased = false
    const self = this
    this.#filesLease = {
      check() { lease.check() },
      markRollbackFailed() {
        rollbackFailed = true
        epoch?.markRollbackFailed()
      },
      isRollbackFailed() {
        return rollbackFailed || Boolean(epoch?.isFailed())
      },
      addPostCommitCleanup(cb) {
        if (typeof cb === 'function') postCommitCleanups.push(cb)
      },
      release({ leaveOdd = false } = {}) {
        // OC R12 #2: NEVER release `rwGuard`, `.blobs-tx.lock`, or `activeFilesBlobsLocks`
        // until `.blobs-tx.epoch` advances cleanly to EVEN (or is explicitly marked
        // `rollback_failed`). If `epoch.finish()` throws EIO, keep the unfinished
        // epoch completion attached to `#pendingReleaseLeases` so `close()` / next
        // `tx()` retries publishing the even epoch FIRST and then releases the lease!
        if (!epochDone) {
          if (leaveOdd || rollbackFailed || epoch?.isFailed()) {
            epoch?.markRollbackFailed()
            epochDone = true
            postCommitCleanups = []
          } else {
            epoch?.finish()
            epochDone = true
            // Pi R10 #10: Run post-commit pin removal ONLY AFTER `.blobs-tx.epoch`
            // is cleanly EVEN, wrapped in try/catch (best-effort; stale UUID pin
            // dirs are swept on the next clean-epoch write) so cleanup EIO NEVER
            // causes an already-committed `blobs.tx()` to throw!
            const cleanups = postCommitCleanups
            postCommitCleanups = []
            for (const cb of cleanups) {
              try { cb() } catch {}
            }
          }
        }
        if (!rwGuardReleased) {
          rwGuard?.release()
          rwGuardReleased = true
        }
        if (!leaseReleased) {
          lease.release()
          leaseReleased = true
        }
        if (activeFilesBlobsLocks.get(lockKey) === self) {
          activeFilesBlobsLocks.delete(lockKey)
        }
      },
    }
    this.#filesLeaseKey = lockKey
    this.#filesLeaseDepth = 1
    activeFilesBlobsLocks.set(lockKey, this)
    let bodyThrew = false
    try {
      return fn()
    } catch (error) {
      bodyThrew = true
      throw error
    } finally {
      this.#filesLeaseDepth--
      if (this.#filesLeaseDepth === 0) {
        const curLease = this.#filesLease
        const curKey = this.#filesLeaseKey
        const leaveOdd = Boolean(curLease?.isRollbackFailed())
        this.#filesLease = null
        this.#filesLeaseKey = null
        this.#filesTxRollbackFailed = false
        if (curLease) {
          // Pi R13 #6 + OC R12 #2: Retain `curLease` in `#pendingReleaseLeases`
          // (and keep `activeFilesBlobsLocks` entry) UNTIL both even-epoch
          // completion AND `lease.release()` complete cleanly!
          this.#releaseOrRetainPendingLease(
            lockPath,
            { release: () => curLease.release({ leaveOdd }) },
            { suppressThrow: bodyThrew },
          )
        } else if (activeFilesBlobsLocks.get(curKey) === this) {
          activeFilesBlobsLocks.delete(curKey)
        }
      }
    }
  }

  #withFilesReadIsolation(fn) {
    if (this.#filesLeaseDepth > 0) {
      this.#filesLease.check()
      this.#filesLeaseDepth++
      try {
        return fn()
      } finally {
        this.#filesLeaseDepth--
      }
    }
    if (this.#filesReadDepth > 0) {
      this.#filesReadDepth++
      try {
        return fn()
      } finally {
        this.#filesReadDepth--
      }
    }
    this.#flushPendingReleaseLeases()
    const MAX_MISSING_DIR_ATTEMPTS = 12
    for (let missingAttempt = 0; missingAttempt < MAX_MISSING_DIR_ATTEMPTS; missingAttempt++) {
      const dirStatBefore = fs.lstatSync(this.#rootDir, { throwIfNoEntry: false })
      if (!dirStatBefore) {
        // DSH R9 #7: NEVER short-circuit unguarded when this.#rootDir does not exist yet!
        // Run fn() speculatively and RE-VERIFY this.#rootDir is STILL ENOENT afterwards;
        // if this.#rootDir appeared concurrently, discard speculative output and loop
        // into the lock/seqlock path!
        this.#filesReadDepth++
        let result
        let fnError = null
        let threw = false
        try {
          result = fn()
        } catch (err) {
          fnError = err
          threw = true
        } finally {
          this.#filesReadDepth--
        }
        const dirStatAfter = fs.lstatSync(this.#rootDir, { throwIfNoEntry: false })
        if (!dirStatAfter) {
          if (threw) throw fnError
          return result
        }
        continue
      }
      let rootReal
      try {
        rootReal = fs.realpathSync(this.#rootDir)
      } catch (error) {
        if (error?.code === 'ENOENT') continue
        throw error
      }
      const lockKey = filesBlobsLockKey(rootReal, { platform: this.#platform, readOnly: this.#readOnly })
      // DSH R9 #9: Same-thread reentrant read context registered by FileGraphStore.#commit
      // while holding `.blobs-tx.lock` prevents synchronous `compareAndSwapPrepared` callbacks
      // calling `adapter.evidence.verify('ledger', ref)` from self-deadlocking.
      if (hasReentrantFilesReadContext(lockKey)) {
        this.#filesReadDepth++
        try {
          return fn()
        } finally {
          this.#filesReadDepth--
        }
      }
      // OC R12 #5 + Pi R14 #6 + Pi R15 #7/#8: Drain any retained pending lease/epoch
      // releases on writable handles BEFORE checking `activeFilesBlobsLocks` or
      // acquiring `.blobs-tx.lock`!
      if (!this.#readOnly) {
        this.#flushPendingReleaseLeases()
      }
      const inProcessHolder = activeFilesBlobsLocks.get(lockKey)
      if (inProcessHolder && inProcessHolder !== this) {
        const ep = readBlobsTxEpoch(rootReal)
        if (ep.seq % 2 !== 0 && ep.state === 'rollback_failed') {
          throw Object.assign(
            new Error(`WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION: failed rollback left odd epoch ${ep.seq} in ${rootReal}`),
            { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION', epoch: ep },
          )
        }
        throw Object.assign(
          new Error(`EBUSY: files-mode blob transaction lock held by another handle: ${rootReal}`),
          { code: 'EBUSY' },
        )
      }
      const lockPath = path.join(rootReal, '.blobs-tx.lock')
      const ownerSentinel = lockPath + '.owner'
      const readToken = Symbol('files-read')
      const registerReader = () => {
        let set = activeFilesReadLocks.get(lockKey)
        if (!set) activeFilesReadLocks.set(lockKey, (set = new Set()))
        set.add(readToken)
      }
      const unregisterReader = () => {
        const set = activeFilesReadLocks.get(lockKey)
        if (!set) return
        set.delete(readToken)
        if (set.size === 0) activeFilesReadLocks.delete(lockKey)
      }
      const epochsMatch = (a, b) => (
        a.present === b.present
        && a.seq === b.seq
        && a.txId === b.txId
        && a.raw === b.raw
        && a.dev === b.dev
        && a.ino === b.ino
      )
      const throwIncompleteEpoch = epoch => {
        throw Object.assign(
          new Error(`WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION: stranded odd transaction epoch ${epoch.seq} in ${rootReal}`),
          { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION', epoch },
        )
      }
      // Pi R13 #7: Immediately fail closed with WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION
      // when an odd `.blobs-tx.epoch` is explicitly `rollback_failed` OR confirmed to
      // have no live writer holding `.blobs-tx.lock` and a re-read sees the exact same
      // odd epoch; only return `'busy'` when a live writer genuinely holds the lock.
      const classifyOddEpoch = epoch => {
        if (epoch.seq % 2 === 0) return 'even'
        if (epoch.state === 'rollback_failed') {
          throwIncompleteEpoch(epoch)
        }
        const inProc = activeFilesBlobsLocks.get(lockKey)
        if (inProc && inProc !== this) return 'busy'
        const liveExternalWriter = hasLiveFileLeaseOwner(lockPath, {
          invalid: 'LOCK_OWNERSHIP_CHANGED',
          platform: this.#platform,
        })
        if (!liveExternalWriter) {
          const recheck = readBlobsTxEpoch(rootReal)
          if (recheck.seq % 2 === 0) return 'recheck_even'
          if (recheck.state === 'rollback_failed' || epochsMatch(epoch, recheck)) {
            throwIncompleteEpoch(recheck)
          }
          return 'busy'
        }
        return 'busy'
      }
      const runReadOnlySeqlock = () => {
        // Lock-free filesystem Seqlock fallback for read-only (EROFS/EACCES/EPERM/
        // SQLITE_READONLY/SQLITE_CANTOPEN) stores: detects ABA via `.blobs-tx.epoch`
        // seq + raw payload + (dev, ino), fails closed IMMEDIATELY on failed rollback
        // or confirmed stranded odd epoch (`WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION`),
        // returns committed bytes immediately when a dead writer left a stale `.owner`
        // sentinel on a committed EVEN epoch (OC R12 #4), retries bounded times on
        // live writers, then fails closed with WORKFLOW_STORAGE_BUSY.
        const MAX_SEQLOCK_ATTEMPTS = 12
        const waitBuf = new Int32Array(new SharedArrayBuffer(4))
        for (let attempt = 0; attempt < MAX_SEQLOCK_ATTEMPTS; attempt++) {
          const holderBefore = activeFilesBlobsLocks.get(lockKey)
          const ownerBefore = fs.lstatSync(ownerSentinel, { throwIfNoEntry: false })
          const epochBefore = readBlobsTxEpoch(rootReal)
          const oddBefore = classifyOddEpoch(epochBefore)
          if (oddBefore === 'recheck_even') {
            continue
          }
          if (holderBefore && holderBefore !== this) {
            throw Object.assign(
              new Error(`WORKFLOW_STORAGE_BUSY: files-mode blob transaction lock held by another handle: ${rootReal}`),
              { code: 'WORKFLOW_STORAGE_BUSY' },
            )
          }
          // OC R12 #4: If `.blobs-tx.lock.owner` is present on a committed EVEN epoch,
          // check whether a live owner actually holds the lease; a dead PID's stale
          // sentinel on committed even epoch MUST NOT stall read-only readers into BUSY!
          const liveOwnerBefore = ownerBefore
            ? hasLiveFileLeaseOwner(lockPath, { invalid: 'LOCK_OWNERSHIP_CHANGED', platform: this.#platform })
            : false
          if (liveOwnerBefore || oddBefore === 'busy') {
            if (attempt + 1 < MAX_SEQLOCK_ATTEMPTS) {
              Atomics.wait(waitBuf, 0, 0, Math.min(50, 5 * (attempt + 1)))
              continue
            }
            throw Object.assign(
              new Error(`WORKFLOW_STORAGE_BUSY: files-mode read-only seqlock writer active: ${rootReal}`),
              { code: 'WORKFLOW_STORAGE_BUSY' },
            )
          }
          registerReader()
          this.#filesReadDepth++
          let result
          let fnError = null
          let threw = false
          try {
            result = fn()
          } catch (err) {
            fnError = err
            threw = true
          } finally {
            this.#filesReadDepth--
            unregisterReader()
          }
          const holderAfter = activeFilesBlobsLocks.get(lockKey)
          const ownerAfter = fs.lstatSync(ownerSentinel, { throwIfNoEntry: false })
          const epochAfter = readBlobsTxEpoch(rootReal)
          const oddAfter = classifyOddEpoch(epochAfter)
          const liveOwnerAfter = ownerAfter
            ? hasLiveFileLeaseOwner(lockPath, { invalid: 'LOCK_OWNERSHIP_CHANGED', platform: this.#platform })
            : false
          const consistent = (
            !(holderAfter && holderAfter !== this)
            && !liveOwnerAfter
            && oddAfter === 'even'
            && epochsMatch(epochBefore, epochAfter)
          )
          if (consistent) {
            if (threw) throw fnError
            return result
          }
          if (attempt + 1 < MAX_SEQLOCK_ATTEMPTS) {
            if (oddAfter !== 'recheck_even') {
              Atomics.wait(waitBuf, 0, 0, Math.min(50, 5 * (attempt + 1)))
            }
            continue
          }
          throw Object.assign(
            new Error(`WORKFLOW_STORAGE_BUSY: files-mode read-only seqlock observed concurrent write: ${rootReal}`),
            { code: 'WORKFLOW_STORAGE_BUSY' },
          )
        }
        throw Object.assign(
          new Error(`WORKFLOW_STORAGE_BUSY: files-mode read-only seqlock exhausted: ${rootReal}`),
          { code: 'WORKFLOW_STORAGE_BUSY' },
        )
      }
      if (this.#readOnly) {
        return runReadOnlySeqlock()
      }
      // If an external holder currently holds .blobs-tx.lock.owner, wait for it via
      // acquireExclusivePublishLease before proceeding (failing closed with
      // WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION on rollback_failed/stranded odd epoch,
      // returning committed bytes via seqlock when a dead owner left a stale sentinel
      // on a read-only store at an even epoch, or EBUSY when a live writer holds the lock).
      if (fs.lstatSync(ownerSentinel, { throwIfNoEntry: false })) {
        this.#flushPendingReleaseLeases(lockPath)
        let extLease = null
        try {
          extLease = acquireExclusivePublishLease(lockPath)
        } catch (error) {
          if (isReadOnlyLockError(error)) {
            const ep = readBlobsTxEpoch(rootReal)
            classifyOddEpoch(ep)
            if (!hasLiveFileLeaseOwner(lockPath, { invalid: 'LOCK_OWNERSHIP_CHANGED', platform: this.#platform })) {
              return runReadOnlySeqlock()
            }
            throw Object.assign(
              new Error(`EBUSY: files-mode blob transaction active on read-only store: ${rootReal}`),
              { code: 'EBUSY' },
            )
          }
          throw error
        }
        const self = this
        let extLeaseReleased = false
        const extReleaseEntry = {
          release() {
            if (!extLeaseReleased) {
              try {
                extLease.release()
                extLeaseReleased = true
              } catch (releaseErr) {
                activeFilesBlobsLocks.set(lockKey, self)
                throw releaseErr
              }
            }
            if (activeFilesBlobsLocks.get(lockKey) === self) {
              activeFilesBlobsLocks.delete(lockKey)
            }
          },
        }
        let rwGuard = null
        try {
          rwGuard = openBlobsRwGuard(rootReal, { shared: true, timeoutMs: 5000 })
        } catch (error) {
          this.#releaseOrRetainPendingLease(lockPath, extReleaseEntry, { suppressThrow: true })
          throw error
        }
        registerReader()
        this.#filesReadDepth++
        let readThrew = false
        try {
          extLease.check()
          // OC R7 #3 / DSH R9 #3: Fail closed if stranded ODD epoch remains after acquiring lock!
          assertBlobsTxEpochClean(rootReal)
          return fn()
        } catch (error) {
          readThrew = true
          throw error
        } finally {
          this.#filesReadDepth--
          unregisterReader()
          try {
            rwGuard.release()
          } finally {
            // OC R12 #5: Retain `extLease` in `#pendingReleaseLeases` if `release()` throws EIO!
            this.#releaseOrRetainPendingLease(lockPath, extReleaseEntry, { suppressThrow: readThrew })
          }
        }
      }
      let rwGuard = null
      try {
        rwGuard = openBlobsRwGuard(rootReal, { shared: true, timeoutMs: 5000 })
      } catch (error) {
        if (!isReadOnlyLockError(error)) throw error
        return runReadOnlySeqlock()
      }
      registerReader()
      this.#filesReadDepth++
      try {
        // OC R7 #3 / DSH R9 #3: Fail closed if stranded ODD epoch remains after acquiring lock!
        assertBlobsTxEpochClean(rootReal)
        return fn()
      } finally {
        this.#filesReadDepth--
        unregisterReader()
        rwGuard.release()
      }
    }
    throw Object.assign(
      new Error(`WORKFLOW_STORAGE_BUSY: files-mode store directory creation race exhausted: ${this.#rootDir}`),
      { code: 'WORKFLOW_STORAGE_BUSY' },
    )
  }

  withReadIsolation(fn) {
    this.#assertOpen()
    if (typeof fn !== 'function') storageError('INVALID_CALLBACK')
    this.#findFilesTxFrame()
    const db = this.#db()
    if (db) {
      return typeof db.withReadSnapshot === 'function' ? db.withReadSnapshot(fn) : fn()
    }
    return this.#withFilesReadIsolation(fn)
  }

  exists(key) {
    this.#assertOpen()
    this.#findFilesTxFrame()
    const { norm, full } = this.#resolveNormalizedPath(key, { allowEmpty: true })
    const db = this.#db()
    const exec = () => {
      this.#assertNotReservedKey(norm, { readOnly: true })
      if (!norm) return fs.existsSync(this.#rootDir)
      try {
        verifyNoSymlinkEscape(this.#rootDir, full, {
          allowMissingLeaf: true,
          isTombstonedAncestor: db ? ancestorKey => hasDbTombstone(db, ancestorKey) : null,
        })
      } catch (error) {
        if (error?.code === 'ENOTDIR') return false
        throw error
      }
      if (db) {
        if (db.info(norm, { publicOnly: true })) return true
        if (hasVirtualDir(db, norm)) return true
        if (hasDbTombstone(db, norm) || hasTombstonedPhysicalAncestor(this.#rootDir, norm, db)) return false
        return hasStored(full, { db, directory: this.#rootDir, platform: this.#platform })
      }
      return this.#filesMode ? fs.existsSync(full) : hasStored(full, { platform: this.#platform })
    }
    return db ? exec() : this.#withFilesReadIsolation(exec)
  }

  stat(key) {
    this.#assertOpen()
    this.#findFilesTxFrame()
    const { norm, full } = this.#resolveNormalizedPath(key, { allowEmpty: true })
    const db = this.#db()
    const exec = () => {
      this.#assertNotReservedKey(norm, { readOnly: true })
      verifyNoSymlinkEscape(this.#rootDir, full, {
        allowMissingLeaf: true,
        isTombstonedAncestor: db ? ancestorKey => hasDbTombstone(db, ancestorKey) : null,
      })
      if (!norm) {
        const st = fs.lstatSync(this.#rootDir, { throwIfNoEntry: false, bigint: true })
        return st ? normalizeStat(st) : null
      }
      if (db) {
        const info = db.info(norm, { publicOnly: true })
        if (info) {
          const ns = BigInt(info.updated) * 1000000n + BigInt(info.generation)
          return {
            size: Number(info.size),
            mtimeMs: Number(info.updated),
            mtimeNs: ns,
            ctimeNs: ns,
            dev: 0n,
            ino: toJsonSafeInode(info.doc),
            nlink: 1,
            isDirectory: false,
            isSymbolicLink: false,
          }
        }
        if (hasDbTombstone(db, norm) || hasTombstonedPhysicalAncestor(this.#rootDir, norm, db)) {
          if (hasVirtualDir(db, norm)) {
            return { size: 0, isDirectory: true, isSymbolicLink: false, nlink: 1 }
          }
          return null
        }
      }
      try {
        const st = !db && this.#filesMode
          ? fs.lstatSync(full, { bigint: true })
          : statStored(full, { bigint: true, ...(db ? { db, directory: this.#rootDir, platform: this.#platform } : {}) })
        if (st.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
        return normalizeStat(st)
      } catch (error) {
        if (error.code !== 'ENOENT') throw error
      }
      if (db && hasVirtualDir(db, norm)) {
        return { size: 0, isDirectory: true, isSymbolicLink: false, nlink: 1 }
      }
      return null
    }
    return db ? exec() : this.#withFilesReadIsolation(exec)
  }

  list(prefix = '') {
    this.#assertOpen()
    this.#findFilesTxFrame()
    const { norm, full } = this.#resolveNormalizedPath(prefix, { allowEmpty: true })
    const db = this.#db()
    const exec = () => {
      this.#assertNotReservedKey(norm, { readOnly: true })
      verifyNoSymlinkEscape(this.#rootDir, full, {
        allowMissingLeaf: true,
        isTombstonedAncestor: db ? ancestorKey => hasDbTombstone(db, ancestorKey) : null,
      })
      const names = new Set()
      if (db) {
        const parentKey = norm || '.'
        for (const name of db.list(parentKey, { publicOnly: true })) {
          const childKey = norm ? `${norm}/${name}` : name
          if (!this.#isReservedKey(childKey, { readOnly: true })) names.add(name)
        }
      }
      const blockedByTombstonedAncestor = db && hasTombstonedPhysicalAncestor(this.#rootDir, norm, db)
      if (!blockedByTombstonedAncestor && fs.existsSync(full)) {
        const st = fs.lstatSync(full)
        if (st.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
        if (st.isDirectory()) {
          const entries = !db && this.#filesMode
            ? fs.readdirSync(full)
            : namesStored(full, db ? { db, directory: this.#rootDir, platform: this.#platform } : undefined)
          for (const name of entries) {
            const childKey = norm ? `${norm}/${name}` : name
            if (this.#isReservedKey(childKey, { readOnly: true })) continue
            if (db && !db.info(childKey, { publicOnly: true }) && hasDbTombstone(db, childKey) && !hasVirtualDir(db, childKey)) {
              continue
            }
            names.add(name)
          }
        }
      }
      return [...names].sort()
    }
    return db ? exec() : this.#withFilesReadIsolation(exec)
  }

  readBytes(key) {
    this.#assertOpen()
    this.#findFilesTxFrame()
    const { norm, full } = this.#resolveNormalizedPath(key)
    const db = this.#db()
    const exec = () => {
      this.#assertNotReservedKey(norm, { readOnly: true })
      verifyNoSymlinkEscape(this.#rootDir, full, {
        isTombstonedAncestor: db ? ancestorKey => hasDbTombstone(db, ancestorKey) : null,
      })
      if (db) {
        const { found, bytes, tombstoned } = readDbKeyRange(db, norm, 0, undefined)
        if (found) {
          return new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength)
        }
        if (tombstoned || hasTombstonedPhysicalAncestor(this.#rootDir, norm, db)) {
          throw Object.assign(new Error(`ENOENT: no such file or directory, open '${full}'`), { code: 'ENOENT' })
        }
      } else if (!this.#filesMode) {
        const loc = workflowLocation(full, { platform: this.#platform })
        if (loc) {
          const { found, bytes, tombstoned } = readDbKeyRange(loc.db, loc.name, 0, undefined)
          if (found) {
            return new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength)
          }
          if (tombstoned || hasTombstonedPhysicalAncestor(this.#rootDir, loc.name, loc.db)) {
            throw Object.assign(new Error(`ENOENT: no such file or directory, open '${full}'`), { code: 'ENOENT' })
          }
        }
      }
      const { fd } = openPinnedReadFd(full)
      try {
        const buf = fs.readFileSync(fd)
        return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength)
      } finally {
        fs.closeSync(fd)
      }
    }
    return db ? exec() : this.#withFilesReadIsolation(exec)
  }

  readText(key) {
    return decoder.decode(this.readBytes(key))
  }

  readJson(key) {
    return JSON.parse(this.readText(key))
  }

  readRange(key, start = 0, end = undefined) {
    this.#assertOpen()
    this.#findFilesTxFrame()
    const rawStart = start === undefined || start === null ? 0 : Number(start)
    const from = rawStart === Infinity ? Infinity : (Number.isFinite(rawStart) ? Math.max(0, Math.trunc(rawStart)) : 0)
    const rawEnd = end === undefined || end === null ? undefined : Number(end)
    const to = rawEnd === undefined || rawEnd === Infinity
      ? undefined
      : (Number.isNaN(rawEnd) ? from : Math.max(from, Math.trunc(rawEnd)))
    const { norm, full } = this.#resolveNormalizedPath(key)
    const db = this.#db()
    const exec = () => {
      this.#assertNotReservedKey(norm, { readOnly: true })
      verifyNoSymlinkEscape(this.#rootDir, full, {
        isTombstonedAncestor: db ? ancestorKey => hasDbTombstone(db, ancestorKey) : null,
      })
      if (db) {
        const { found, bytes, tombstoned } = readDbKeyRange(db, norm, from, to)
        if (found) {
          return new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength)
        }
        if (tombstoned || hasTombstonedPhysicalAncestor(this.#rootDir, norm, db)) {
          throw Object.assign(new Error(`ENOENT: no such file or directory, open '${full}'`), { code: 'ENOENT' })
        }
      } else if (!this.#filesMode) {
        const loc = workflowLocation(full, { platform: this.#platform })
        if (loc) {
          const { found, bytes, tombstoned } = readDbKeyRange(loc.db, loc.name, from, to)
          if (found) {
            return new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength)
          }
          if (tombstoned || hasTombstonedPhysicalAncestor(this.#rootDir, loc.name, loc.db)) {
            throw Object.assign(new Error(`ENOENT: no such file or directory, open '${full}'`), { code: 'ENOENT' })
          }
        }
      }
      const { fd, stat } = openPinnedReadFd(full)
      try {
        if (from >= stat.size) return new Uint8Array(0)
        const clampedEnd = to === undefined ? stat.size : Math.min(stat.size, to)
        const length = Math.max(0, clampedEnd - from)
        if (length === 0) return new Uint8Array(0)
        const buf = Buffer.allocUnsafe(length)
        let offset = 0
        while (offset < length) {
          const n = fs.readSync(fd, buf, offset, length - offset, from + offset)
          if (n <= 0) break
          offset += n
        }
        return new Uint8Array(buf.buffer, buf.byteOffset, offset)
      } finally {
        fs.closeSync(fd)
      }
    }
    return db ? exec() : this.#withFilesReadIsolation(exec)
  }

  writeBytes(key, bytes, options = {}) {
    this.#assertOpen()
    if (this.#readOnly) storageError('WORKFLOW_STORAGE_READ_ONLY')
    const { norm, full } = this.#resolveNormalizedPath(key)
    const buf = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes)
    const exclusive = Boolean(options.exclusive && !options.replace)

    const db = this.#db()
    if (db) {
      this.#assertNotReservedKey(norm)
      verifyNoSymlinkEscape(this.#rootDir, full, {
        allowMissingLeaf: true,
        isTombstonedAncestor: ancestorKey => hasDbTombstone(db, ancestorKey),
      })
      const parts = norm.split('/')
      const runPut = () => {
        const deferredAncestorUnlinks = []
        let ancestorCursor = this.#rootDir
        for (let i = 1; i < parts.length; i++) {
          const ancestor = parts.slice(0, i).join('/')
          if (db.info(ancestor, { publicOnly: true })) storageError('ENOTDIR')
          ancestorCursor = path.join(ancestorCursor, parts[i - 1])
          const st = fs.lstatSync(ancestorCursor, { throwIfNoEntry: false })
          if (st) {
            if (st.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
            if (!st.isDirectory()) {
              if (st.isFile() && hasDbTombstone(db, ancestor)) {
                deferredAncestorUnlinks.push({ path: ancestorCursor, key: ancestor })
                break
              }
              storageError(st.isFile() ? 'ENOTDIR' : 'WORKFLOW_STORAGE_UNSAFE_FILE')
            }
          }
        }
        if (hasVirtualDir(db, norm)) {
          storageError(exclusive ? 'EEXIST' : 'EISDIR')
        }
        const tombstoned = hasDbTombstone(db, norm)
        const physical = deferredAncestorUnlinks.length ? null : fs.lstatSync(full, { throwIfNoEntry: false })
        if (physical) {
          if (physical.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
          if (physical.isDirectory()) storageError(exclusive ? 'EEXIST' : 'EISDIR')
          if (!physical.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
          if (exclusive && !tombstoned) {
            throw Object.assign(new Error(`EEXIST: blob already exists: ${full}`), { code: 'EEXIST' })
          }
        }
        const putRes = db.put(norm, buf, { exclusive, publicBlob: true })
        if (typeof db.hasTombstone !== 'function' && typeof db.q === 'function') {
          try { db.q('DELETE FROM blob_tombstones WHERE name=?').run(norm) } catch {}
        }
        for (const item of deferredAncestorUnlinks) {
          if (typeof db.onCommit === 'function') {
            db.onCommit(() => unlinkPhysicalRegularFileIfPresent(this.#rootDir, item.path, item.key, db))
          } else if (!db.inTransaction) {
            unlinkPhysicalRegularFileIfPresent(this.#rootDir, item.path, item.key, db)
          }
        }
        if (!deferredAncestorUnlinks.length && (!exclusive || tombstoned)) {
          if (typeof db.onCommit === 'function') {
            db.onCommit(() => unlinkPhysicalRegularFileIfPresent(this.#rootDir, full, norm, db))
          } else if (!db.inTransaction) {
            unlinkPhysicalRegularFileIfPresent(this.#rootDir, full, norm, db)
          }
        }
        return { ref: full, sha: putRes.sha }
      }
      // Outside an active transaction, retry physical unlink on any tombstoned regular-file
      // ancestor BEFORE writing 'x/y'; if unlink still fails (e.g. EBUSY), fail with ENOTDIR.
      if (!db.inTransaction && parts.length > 1) {
        let ancestorCursor = this.#rootDir
        for (let i = 1; i < parts.length; i++) {
          const ancestor = parts.slice(0, i).join('/')
          ancestorCursor = path.join(ancestorCursor, parts[i - 1])
          const st = fs.lstatSync(ancestorCursor, { throwIfNoEntry: false })
          if (!st) break
          if (st.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
          if (!st.isDirectory()) {
            if (st.isFile() && hasDbTombstone(db, ancestor)) {
              try {
                unlinkPhysicalRegularFileIfPresent(this.#rootDir, ancestorCursor, ancestor, db)
              } catch {
                storageError('ENOTDIR')
              }
              break
            }
            storageError(st.isFile() ? 'ENOTDIR' : 'WORKFLOW_STORAGE_UNSAFE_FILE')
          }
        }
      }
      const result = typeof db.transaction === 'function' ? db.transaction(runPut) : runPut()
      return { kind: 'artifact', ref: result.ref, sha256: result.sha }
    }
    const txFrame = this.#findFilesTxFrame()
    if (norm && isReservedPhysicalStorageKey(norm, { platform: this.#platform })) {
      storageError('WORKFLOW_STORAGE_RESERVED_PATH')
    }
    return this.#withFilesMutationLease(() => {
      // ALWAYS check reserved/named ledger paths AFTER acquiring .blobs-tx.lock!
      this.#assertNotReservedKey(norm)
      verifyNoSymlinkEscape(this.#rootDir, full, { allowMissingLeaf: true })
      const existingStat = fs.lstatSync(full, { throwIfNoEntry: false, bigint: true })
      if (existingStat) {
        if (existingStat.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
        if (existingStat.isDirectory()) storageError(exclusive ? 'EEXIST' : 'EISDIR')
        if (!existingStat.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
        if (exclusive) {
          throw Object.assign(new Error(`EEXIST: blob already exists: ${full}`), { code: 'EEXIST' })
        }
      }
      // Record the pre-image BEFORE calling mkdirSync / writeAtomicPosixFile / syncDir
      // so a post-mutation directorySync EIO still rolls back cleanly, while keeping
      // `mutated: false` until `onPublished` fires (so a lost exclusive-create race
      // NEVER unlinks an independent creator's winning file!) and removing any
      // unmutated entry in `finally` if the write fails before publishing.
      let preEntry = null
      let createdNewPreEntry = false
      let createdMapKey = null
      let createdPin = false
      let createdPinInodeKey = null
      if (txFrame) {
        const lookup = findOrLookupPreImage(txFrame, this.#rootDir, norm, full, existingStat)
        if (lookup.entry) {
          preEntry = lookup.entry
        } else if (!existingStat) {
          preEntry = {
            mapKey: lookup.mapKey,
            canonicalDir: lookup.canonicalDir,
            foldedKey: lookup.foldedKey,
            kind: 'absent',
            rootDir: this.#rootDir,
            fullPath: full,
            normKey: norm,
            preDev: null,
            preIno: null,
            preNlink: null,
            currentDev: null,
            currentIno: null,
            ledgerOptions: this.#ledgerOptions(),
            mutated: false,
          }
          txFrame.preImages.set(lookup.mapKey, preEntry)
          createdNewPreEntry = true
          createdMapKey = lookup.mapKey
        } else {
          const { fd, stat } = openPinnedReadFd(full)
          let preBytes
          let mode
          try {
            preBytes = fs.readFileSync(fd)
            mode = typeof stat.mode === 'number' ? (stat.mode & 0o7777) : 0o600
          } finally {
            fs.closeSync(fd)
          }
          const origInodeKey = resolveOriginalInodeKey(txFrame, existingStat.dev, existingStat.ino)
          // OC R9 #3 & #8: Pin any pre-existing multi-link regular file (nlink > 1n)
          // BEFORE mutating it so the OS can NEVER free/recycle its inode number
          // and outside-blob-root hard links restore to the exact original inode!
          const pinRes = ensureHardLinkPin(txFrame.pinSession, this.#rootDir, full, existingStat, preBytes, origInodeKey)
          createdPin = pinRes.createdPin
          createdPinInodeKey = origInodeKey
          preEntry = {
            mapKey: lookup.mapKey,
            canonicalDir: lookup.canonicalDir,
            foldedKey: lookup.foldedKey,
            kind: 'file',
            rootDir: this.#rootDir,
            fullPath: full,
            normKey: norm,
            bytes: preBytes,
            sha256: sha256Hex(preBytes),
            mode,
            preDev: existingStat.dev,
            preIno: existingStat.ino,
            preNlink: existingStat.nlink,
            origInodeKey,
            pinPath: pinRes.pinRecord?.pinPath ?? null,
            currentDev: existingStat.dev,
            currentIno: existingStat.ino,
            ledgerOptions: this.#ledgerOptions(),
            mutated: false,
          }
          txFrame.preImages.set(lookup.mapKey, preEntry)
          createdNewPreEntry = true
          createdMapKey = lookup.mapKey
        }
      }
      try {
        writeAtomicPosixFile(this.#rootDir, full, buf, {
          exclusive,
          leaseTracker: this._leaseTracker,
          onDirCreated: txFrame ? dirPath => txFrame.createdDirs.add(dirPath) : null,
          onPublished: preEntry ? () => {
            preEntry.mutated = true
            const afterStat = fs.lstatSync(full, { throwIfNoEntry: false, bigint: true })
            if (afterStat && afterStat.isFile()) {
              preEntry.currentDev = afterStat.dev
              preEntry.currentIno = afterStat.ino
            } else {
              preEntry.currentDev = null
              preEntry.currentIno = null
            }
          } : null,
        })
      } finally {
        if (createdNewPreEntry && preEntry && !preEntry.mutated && txFrame) {
          if (txFrame.preImages.get(createdMapKey) === preEntry) {
            txFrame.preImages.delete(createdMapKey)
          }
          if (createdPin && createdPinInodeKey) {
            releasePinIfUnreferenced(txFrame, this, txFrame.pinSession, createdPinInodeKey)
          }
        }
      }
      return { kind: 'artifact', ref: full, sha256: sha256Hex(buf) }
    })
  }

  writeJson(key, value, options = {}) {
    const bytes = encoder.encode(JSON.stringify(value) + '\n')
    return this.writeBytes(key, bytes, options)
  }

  delete(key) {
    this.#assertOpen()
    if (this.#readOnly) storageError('WORKFLOW_STORAGE_READ_ONLY')
    const { norm, full } = this.#resolveNormalizedPath(key)
    const db = this.#db()
    if (db) {
      this.#assertNotReservedKey(norm)
      verifyNoSymlinkEscape(this.#rootDir, full, {
        allowMissingLeaf: true,
        isTombstonedAncestor: ancestorKey => hasDbTombstone(db, ancestorKey),
      })
      const tombstonedAncestor = hasTombstonedPhysicalAncestor(this.#rootDir, norm, db)
      const physical = tombstonedAncestor ? null : fs.lstatSync(full, { throwIfNoEntry: false })
      if (physical?.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      if (physical?.isDirectory()) storageError('EISDIR')
      const runDelete = () => {
        if (hasVirtualDir(db, norm)) {
          storageError('EISDIR')
        }
        const hasRow = Boolean(db.info(norm, { publicOnly: true }))
        const alreadyTombstoned = hasDbTombstone(db, norm)
        const hasPhysicalFile = Boolean(physical?.isFile())
        if (!hasRow && !hasPhysicalFile) return
        // Atomically delete any SQLite row AND record a durable SQLite tombstone
        // inside the transaction so in-tx reads immediately see ENOENT, rollbacks
        // leave physical files untouched, and post-commit EBUSY unlink failures can
        // never resurrect the shadow file. If the key was ALREADY tombstoned while a
        // physical file survived a prior EBUSY, still retry physical unlink via onCommit!
        if (hasRow || !alreadyTombstoned) {
          db.remove(norm, { publicOnly: true })
          if (typeof db.hasTombstone !== 'function' && typeof db.q === 'function') {
            try {
              db.q('CREATE TABLE IF NOT EXISTS blob_tombstones(name TEXT PRIMARY KEY)').run()
              db.q('INSERT OR IGNORE INTO blob_tombstones(name) VALUES(?)').run(norm)
            } catch {}
          }
        }
        if (hasPhysicalFile) {
          if (typeof db.onCommit === 'function') {
            db.onCommit(() => unlinkPhysicalRegularFileIfPresent(this.#rootDir, full, norm, db, this.#ledgerOptions()))
          } else if (!db.inTransaction) {
            unlinkPhysicalRegularFileIfPresent(this.#rootDir, full, norm, db, this.#ledgerOptions())
          }
        }
      }
      if (typeof db.transaction === 'function') db.transaction(runDelete)
      else runDelete()
      return
    }
    const txFrame = this.#findFilesTxFrame()
    if (norm && isReservedPhysicalStorageKey(norm, { platform: this.#platform })) {
      storageError('WORKFLOW_STORAGE_RESERVED_PATH')
    }
    const dirMissing = this.#withFilesReadIsolation(() => {
      if (!fs.lstatSync(this.#rootDir, { throwIfNoEntry: false })) {
        this.#assertNotReservedKey(norm)
        return true
      }
      return false
    })
    if (dirMissing) return
    this.#withFilesMutationLease(() => {
      // ALWAYS check reserved/named ledger paths AFTER acquiring .blobs-tx.lock!
      this.#assertNotReservedKey(norm)
      verifyNoSymlinkEscape(this.#rootDir, full, { allowMissingLeaf: true })
      const curPhysical = fs.lstatSync(full, { throwIfNoEntry: false, bigint: true })
      if (!curPhysical) return
      if (curPhysical.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      if (curPhysical.isDirectory()) storageError('EISDIR')
      if (!curPhysical.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      if (txFrame) {
        // Record the pre-image BEFORE calling unlinkSync / syncDir so a
        // post-unlink directorySync EIO still rolls back cleanly!
        let preEntry = null
        let createdNewPreEntry = false
        let createdMapKey = null
        let createdPin = false
        let createdPinInodeKey = null
        const lookup = findOrLookupPreImage(txFrame, this.#rootDir, norm, full, curPhysical)
        if (lookup.entry) {
          preEntry = lookup.entry
        } else {
          const { fd, stat } = openPinnedReadFd(full)
          let preBytes
          let mode
          try {
            preBytes = fs.readFileSync(fd)
            mode = typeof stat.mode === 'number' ? (stat.mode & 0o7777) : 0o600
          } finally {
            fs.closeSync(fd)
          }
          const origInodeKey = resolveOriginalInodeKey(txFrame, curPhysical.dev, curPhysical.ino)
          // OC R9 #3 & #8: Pin multi-link regular file BEFORE unlinking!
          const pinRes = ensureHardLinkPin(txFrame.pinSession, this.#rootDir, full, curPhysical, preBytes, origInodeKey)
          createdPin = pinRes.createdPin
          createdPinInodeKey = origInodeKey
          preEntry = {
            mapKey: lookup.mapKey,
            canonicalDir: lookup.canonicalDir,
            foldedKey: lookup.foldedKey,
            kind: 'file',
            rootDir: this.#rootDir,
            fullPath: full,
            normKey: norm,
            bytes: preBytes,
            sha256: sha256Hex(preBytes),
            mode,
            preDev: curPhysical.dev,
            preIno: curPhysical.ino,
            preNlink: curPhysical.nlink,
            origInodeKey,
            pinPath: pinRes.pinRecord?.pinPath ?? null,
            currentDev: curPhysical.dev,
            currentIno: curPhysical.ino,
            ledgerOptions: this.#ledgerOptions(),
            mutated: false,
          }
          txFrame.preImages.set(lookup.mapKey, preEntry)
          createdNewPreEntry = true
          createdMapKey = lookup.mapKey
        }
        try {
          fs.unlinkSync(full)
          preEntry.mutated = true
          preEntry.currentDev = null
          preEntry.currentIno = null
          syncDir(path.dirname(full))
        } catch (error) {
          if (error.code === 'ENOENT') return
          throw error
        } finally {
          if (createdNewPreEntry && preEntry && !preEntry.mutated) {
            if (txFrame.preImages.get(createdMapKey) === preEntry) {
              txFrame.preImages.delete(createdMapKey)
            }
            if (createdPin && createdPinInodeKey) {
              releasePinIfUnreferenced(txFrame, this, txFrame.pinSession, createdPinInodeKey)
            }
          }
        }
        return
      }
      try {
        if (this.#filesMode) fs.unlinkSync(full)
        else unlinkStored(full, { platform: this.#platform })
        syncDir(path.dirname(full))
      } catch (error) {
        if (error.code !== 'ENOENT') throw error
      }
    })
  }

  usageBytes(prefix = '') {
    this.#assertOpen()
    this.#findFilesTxFrame()
    const { norm, full } = this.#resolveNormalizedPath(prefix, { allowEmpty: true })
    const db = this.#db()
    const exec = () => {
      this.#assertNotReservedKey(norm, { readOnly: true })
      verifyNoSymlinkEscape(this.#rootDir, full, {
        allowMissingLeaf: true,
        isTombstonedAncestor: db ? ancestorKey => hasDbTombstone(db, ancestorKey) : null,
      })
      let total = 0
      const seenKeys = new Set()
      if (db) {
        const rows = typeof db.publicFileSizes === 'function'
          ? db.publicFileSizes(norm)
          : (norm
            ? db.q(
              `SELECT f.name, d.size FROM files f JOIN documents d ON d.id = f.doc
               WHERE f.name = ? OR (f.name >= ? AND f.name < ?)`,
            ).all(norm, norm + '/', norm + '0')
            : db.q('SELECT f.name, d.size FROM files f JOIN documents d ON d.id = f.doc').all())
        for (const row of rows) {
          if (norm && row.name !== norm && !row.name.startsWith(norm + '/')) continue
          if (this.#isReservedKey(row.name, { readOnly: true })) continue
          seenKeys.add(row.name)
          total += Number(row.size ?? 0)
        }
      }
      if (db && hasTombstonedPhysicalAncestor(this.#rootDir, norm, db)) {
        return total
      }
      const walkDisk = (dirPath, relPrefix) => {
        if (relPrefix && this.#isReservedKey(relPrefix, { readOnly: true })) return
        const st = fs.lstatSync(dirPath, { throwIfNoEntry: false })
        if (!st) return
        if (st.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
        if (st.isFile()) {
          if (!seenKeys.has(relPrefix) && !(db && hasDbTombstone(db, relPrefix))) total += st.size
          return
        }
        if (!st.isDirectory()) return
        for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
          const childFull = path.join(dirPath, entry.name)
          const childRel = relPrefix ? `${relPrefix}/${entry.name}` : entry.name
          if (this.#isReservedKey(childRel, { readOnly: true })) continue
          const childStat = fs.lstatSync(childFull, { throwIfNoEntry: false })
          if (!childStat) continue
          if (childStat.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
          if (childStat.isDirectory()) walkDisk(childFull, childRel)
          else if (childStat.isFile() && !seenKeys.has(childRel) && !(db && hasDbTombstone(db, childRel))) {
            total += childStat.size
          }
        }
      }
      walkDisk(full, norm)
      return total
    }
    return db ? exec() : this.#withFilesReadIsolation(exec)
  }

  generation() {
    this.#assertOpen()
    const db = this.#db()
    if (!db) return null
    const dataVersion = db.q('PRAGMA data_version').get()?.data_version ?? 0
    const totalChanges = db.q('SELECT total_changes() AS n').get()?.n ?? 0
    const writeGen = Number.isSafeInteger(db.writeGeneration) ? db.writeGeneration : db.generation
    return `${dataVersion}:${totalChanges}:${writeGen}`
  }

  tx(fn) {
    this.#assertOpen()
    if (this.#readOnly) storageError('WORKFLOW_STORAGE_READ_ONLY')
    const tag = typeof fn === 'function' ? Object.prototype.toString.call(fn) : ''
    if (tag === '[object AsyncFunction]' || tag === '[object AsyncGeneratorFunction]') {
      storageError('WORKFLOW_STORAGE_ASYNC_TRANSACTION')
    }
    const db = this.#db()
    if (db && typeof db.transaction === 'function') {
      return db.transaction(fn)
    }
    this.#flushPendingReleaseLeases()
    const parentFrame = this.#findFilesTxFrame()
    return this.#withFilesMutationLease(() => {
      const frame = {
        store: this,
        active: true,
        aborted: false,
        poisoned: false,
        preImages: new Map(),
        createdDirs: new Set(),
        // DSH R11 #6 + OC R9 #3 & #8: Share restored hard-link inode maps AND
        // private hard-link pin session across nested tx frames so original inodes
        // can never be recycled during tx and outside-root links restore cleanly!
        restoredHardLinks: parentFrame ? parentFrame.restoredHardLinks : new Map(),
        restoredInodeOrigin: parentFrame ? parentFrame.restoredInodeOrigin : new Map(),
        pinSession: parentFrame ? parentFrame.pinSession : createPinSession(),
        parentFrame: parentFrame ?? null,
        parent: filesTxAsyncStorage.getStore() ?? null,
      }
      const txScope = this.#createFilesTxScope(frame)
      let rolledBack = false
      const poisonEnclosingFrames = () => {
        this.#filesTxRollbackFailed = true
        let cursor = frame
        while (cursor) {
          if (cursor.store === this) cursor.poisoned = true
          cursor = cursor.parent
        }
      }
      const runRollbackOrThrow = origError => {
        if (rolledBack) throw origError
        rolledBack = true
        let rollbackErrors
        try {
          rollbackErrors = rollbackFilesTx(frame)
        } catch (unexpectedRollbackError) {
          rollbackErrors = [unexpectedRollbackError]
        }
        if (rollbackErrors.length > 0) {
          // Pi R6 #2 / DSH R9 #2 / Pi R7 P1 #4 / OC R8 #4: Failed rollback MUST leave
          // `.blobs-tx.epoch` ODD (`{ seq: oddSeq, state: 'rollback_failed', txId }`)
          // AND poison any enclosing outer transaction so neither subsequent ops
          // nor outer tx commit can ever succeed!
          poisonEnclosingFrames()
          this.#filesLease?.markRollbackFailed()
          throw new AggregateError(
            [origError, ...rollbackErrors],
            `Transaction rollback failed with ${rollbackErrors.length} error(s): ${origError?.message ?? String(origError)}`,
          )
        }
        throw origError
      }
      try {
        const res = filesTxAsyncStorage.run(frame, () => fn(txScope))
        if (res && typeof res.then === 'function') {
          frame.aborted = true
          frame.active = false
          try { res.then(() => {}, () => {}) } catch {}
          const asyncErr = Object.assign(new Error('WORKFLOW_STORAGE_ASYNC_TRANSACTION'), {
            code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION',
          })
          runRollbackOrThrow(asyncErr)
        }
        if (this.#filesTxRollbackFailed || frame.poisoned) {
          storageError('WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION')
        }
        frame.active = false
        if (parentFrame) {
          for (const [k, entry] of frame.preImages) {
            if (!entry.mutated) continue
            const existing = findParentMergeTarget(parentFrame, entry)
            if (!existing) {
              parentFrame.preImages.set(k, entry)
            } else {
              existing.mutated = true
              existing.currentDev = entry.currentDev
              existing.currentIno = entry.currentIno
            }
          }
          for (const dirPath of frame.createdDirs) {
            parentFrame.createdDirs.add(dirPath)
          }
        } else {
          // Pi R10 #10: Defer post-commit pin removal until AFTER `.blobs-tx.epoch`
          // advances to clean EVEN, wrapped in try/catch (best-effort) so cleanup
          // EIO NEVER causes an already-committed `blobs.tx()` to throw!
          if (this.#filesLease?.addPostCommitCleanup) {
            this.#filesLease.addPostCommitCleanup(() => cleanupPinSession(frame.pinSession))
          } else {
            try { cleanupPinSession(frame.pinSession) } catch {}
          }
        }
        return res
      } catch (error) {
        frame.active = false
        runRollbackOrThrow(error)
      } finally {
        frame.active = false
      }
    })
  }
}

export function createOpencodeBlobStore(config, storage = null) {
  return new OpencodeBlobStore(config, storage)
}
