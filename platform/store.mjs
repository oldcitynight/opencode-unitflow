// SPDX-License-Identifier: GPL-3.0-only
import {
  isRealPath,
  openNoFollow,
  ordinaryPath,
  relativeWithin,
  syncDirectory,
  atomicRename,
  publishExclusiveFile,
  assertDirectoryChain,
  assertNoReparse,
  isWindowsDevice,
  isDirectoryCaseInsensitive,
  canonicalDirectoryPathKey,
  storePathKey,
  windowsLegacyPathVariants,
} from './fs.mjs'
import { AsyncLocalStorage } from 'node:async_hooks'
import fs from 'node:fs'
import path from 'node:path'
import { createHash, randomUUID } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { acquireFileLease, hasLiveFileLeaseOwner } from './lease.mjs'
export { acquireFileLease, hasLiveFileLeaseOwner } from './lease.mjs'
import { GraphError, copy, digest } from 'unitflow-core/graph'

const reject = (code, message = code) => { throw new GraphError(code, message) }
const sameFile = (a, b) => a.dev === b.dev && a.ino === b.ino
// Map<realDir, Set<fileName>> — preserves exact casing on case-sensitive dirs while
// allowing dynamic case-folded and (dev, ino) lookup on case-insensitive volumes.
const openedLedgerFiles = new Map()
const LEDGERS_MANIFEST_FILE = '.workflow-ledgers.json'
const BLOBS_TX_LOCK_FILE = '.blobs-tx.lock'
const BLOBS_TX_RW_LOCK_FILE = '.blobs-tx.lock.rw'
const BLOBS_TX_EPOCH_FILE = '.blobs-tx.epoch'
const filesReentrantReadStorage = new AsyncLocalStorage()

export const activeFilesBlobsLocks = new Map()
export const activeFilesReadLocks = new Map()

export function runWithReentrantFilesReadContext(lockKey, fn) {
  const frame = { lockKey, active: true, parent: filesReentrantReadStorage.getStore() ?? null }
  try {
    return filesReentrantReadStorage.run(frame, fn)
  } finally {
    frame.active = false
  }
}

export function hasReentrantFilesReadContext(lockKey) {
  let frame = filesReentrantReadStorage.getStore()
  while (frame) {
    if (frame.active && frame.lockKey === lockKey) return true
    frame = frame.parent
  }
  return false
}

export function readBlobsTxEpoch(realDir, { platform = process.platform, getFileAttributes } = {}) {
  const isWinStyle = platform === 'win32' && typeof realDir === 'string' && !realDir.startsWith('/')
  const epochPath = (isWinStyle ? path.win32 : path).join(realDir, BLOBS_TX_EPOCH_FILE)
  let fd
  try {
    fd = (getFileAttributes || platform !== process.platform)
      ? openNoFollow(epochPath, fs.constants.O_RDONLY, 0o600, { platform, getFileAttributes })
      : openNoFollow(epochPath, fs.constants.O_RDONLY)
  } catch (error) {
    if (error?.code === 'ENOENT') {
      return { present: false, seq: 0, txId: null, state: null, raw: null, dev: null, ino: null }
    }
    throw error
  }
  try {
    const stat = fs.fstatSync(fd, { bigint: true })
    if (!stat.isFile()) {
      throw Object.assign(new Error('WORKFLOW_STORAGE_UNSAFE_FILE'), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
    }
    const raw = fs.readFileSync(fd, 'utf8')
    let parsed
    try {
      parsed = JSON.parse(raw)
    } catch {
      throw Object.assign(new Error('WORKFLOW_STORAGE_INVALID_EPOCH'), { code: 'WORKFLOW_STORAGE_INVALID_EPOCH' })
    }
    if (
      !parsed
      || typeof parsed !== 'object'
      || !Number.isSafeInteger(parsed.seq)
      || parsed.seq < 0
      || typeof parsed.txId !== 'string'
      || !parsed.txId
    ) {
      throw Object.assign(new Error('WORKFLOW_STORAGE_INVALID_EPOCH'), { code: 'WORKFLOW_STORAGE_INVALID_EPOCH' })
    }
    return {
      present: true,
      seq: parsed.seq,
      txId: parsed.txId,
      state: typeof parsed.state === 'string' ? parsed.state : null,
      raw,
      dev: stat.dev,
      ino: stat.ino,
    }
  } finally {
    fs.closeSync(fd)
  }
}

export function assertBlobsTxEpochClean(realDir) {
  const epoch = readBlobsTxEpoch(realDir)
  if (epoch.seq % 2 !== 0) {
    throw Object.assign(
      new Error(`WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION: stranded odd transaction epoch ${epoch.seq} in ${realDir}`),
      { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION', epoch },
    )
  }
  return epoch
}

/**
 * Pi R12 #6: Determine whether a live writer currently holds `.blobs-tx.lock`
 * (in-process `other_owner` registry OR live on-disk lease holder).
 */
export function hasActiveBlobsTxWriter(
  realDir,
  { lockKey, platform = process.platform, readOnly = false } = {},
) {
  const key = lockKey ?? filesBlobsLockKey(realDir, { platform, readOnly })
  if (hasReentrantFilesReadContext(key)) return false
  if (activeFilesBlobsLocks.has(key)) return true
  const isWinStyle = platform === 'win32' && typeof realDir === 'string' && !realDir.startsWith('/')
  const lockPath = (isWinStyle ? path.win32 : path).join(realDir, BLOBS_TX_LOCK_FILE)
  return hasLiveFileLeaseOwner(lockPath, {
    invalid: 'LOCK_OWNERSHIP_CHANGED',
    platform,
  })
}

/**
 * Pi R12 #6: Wait boundedly for `.blobs-tx.epoch` to become even while a live
 * writer holds `.blobs-tx.lock` (throwing `WORKFLOW_STORAGE_BUSY` if the wait
 * budget expires while a live writer is confirmed). Throw
 * `WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION` ONLY when `epoch.state === 'rollback_failed'`
 * OR no live writer holds the lock.
 */
export function waitForCleanBlobsTxEpoch(
  realDir,
  { lockKey, platform = process.platform, readOnly = false, timeoutMs = 250, getFileAttributes } = {},
) {
  const key = lockKey ?? filesBlobsLockKey(realDir, { platform, readOnly })
  if (hasReentrantFilesReadContext(key)) {
    return readBlobsTxEpoch(realDir, { platform, getFileAttributes })
  }
  const throwIncomplete = epoch => {
    throw Object.assign(
      new Error(`WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION: stranded odd transaction epoch ${epoch.seq} in ${realDir}`),
      { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION', epoch },
    )
  }
  const throwBusy = epoch => {
    throw Object.assign(
      new Error(`WORKFLOW_STORAGE_BUSY: active writer holds odd transaction epoch ${epoch.seq} in ${realDir}`),
      { code: 'WORKFLOW_STORAGE_BUSY', epoch },
    )
  }
  const isWinStyle = platform === 'win32' && typeof realDir === 'string' && !realDir.startsWith('/')
  const lockPath = (isWinStyle ? path.win32 : path).join(realDir, BLOBS_TX_LOCK_FILE)
  const deadline = Date.now() + Math.max(0, timeoutMs)
  let waitBuf = null
  for (let attempt = 0; ; attempt++) {
    const epoch = readBlobsTxEpoch(realDir, { platform, getFileAttributes })
    if (epoch.seq % 2 === 0) return epoch
    if (epoch.state === 'rollback_failed') throwIncomplete(epoch)
    // In-process `other_owner` on the same JS thread cannot make progress while blocked.
    if (activeFilesBlobsLocks.has(key)) throwBusy(epoch)
    const liveExternalWriter = hasLiveFileLeaseOwner(lockPath, {
      invalid: 'LOCK_OWNERSHIP_CHANGED',
      platform,
    })
    if (!liveExternalWriter) {
      // OC R12 #3: Re-read epoch AFTER confirming no live writer to rule out BOTH
      // commit-then-unlock AND writer A -> writer B handoff races! Only declare an
      // odd epoch stranded when `recheck` matches `epoch` (SAME `seq` AND SAME
      // `txId`!) or `state === 'rollback_failed'`. If `recheck` moved to a newer
      // odd epoch (e.g. odd 1 -> odd 3), treat it as forward progress by a live writer!
      const recheck = readBlobsTxEpoch(realDir, { platform, getFileAttributes })
      if (recheck.seq % 2 === 0) return recheck
      if (recheck.state === 'rollback_failed') throwIncomplete(recheck)
      const sameOddEpoch = (
        recheck.present === epoch.present
        && recheck.seq === epoch.seq
        && recheck.txId === epoch.txId
      )
      if (sameOddEpoch) {
        throwIncomplete(recheck)
      }
      const remaining = deadline - Date.now()
      if (remaining <= 0) throwBusy(recheck)
      waitBuf ??= new Int32Array(new SharedArrayBuffer(4))
      Atomics.wait(waitBuf, 0, 0, Math.min(remaining, Math.min(50, 5 * (attempt + 1))))
      continue
    }
    const remaining = deadline - Date.now()
    if (remaining <= 0) throwBusy(epoch)
    waitBuf ??= new Int32Array(new SharedArrayBuffer(4))
    Atomics.wait(waitBuf, 0, 0, Math.min(remaining, Math.min(50, 5 * (attempt + 1))))
  }
}

function writeBlobsTxEpochAtomically(realDir, seq, txId, state = undefined, { onRenamed } = {}) {
  const epochPath = path.join(realDir, BLOBS_TX_EPOCH_FILE)
  const tmpPath = path.join(realDir, `.blobs-tx.epoch-${process.pid}-${randomUUID()}.tmp`)
  const body = state ? { seq, state, txId } : { seq, txId }
  const payload = JSON.stringify(body) + '\n'
  let fd = openNoFollow(tmpPath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600)
  let renamed = false
  try {
    try {
      fs.writeFileSync(fd, payload)
      fs.fsyncSync(fd)
    } finally {
      const cur = fd
      fd = null
      fs.closeSync(cur)
    }
    atomicRename(tmpPath, epochPath)
    renamed = true
    onRenamed?.()
    syncDirectory(realDir)
  } finally {
    if (!renamed) {
      try { fs.unlinkSync(tmpPath) } catch {}
    }
  }
}

export function rollbackStrandedBeginEpoch(realDir, token, lease = null) {
  if (!token || token.finished) return
  const epochPath = path.join(realDir, BLOBS_TX_EPOCH_FILE)
  if (!token.prevEpoch || !token.prevEpoch.present) {
    lease?.check?.()
    try {
      fs.unlinkSync(epochPath)
    } catch (unlinkErr) {
      if (unlinkErr?.code !== 'ENOENT') throw unlinkErr
    }
    syncDirectory(realDir)
    token.finished = true
    return
  }
  if (token.restoredRenamed) {
    lease?.check?.()
    syncDirectory(realDir)
    token.finished = true
    return
  }
  lease?.check?.()
  writeBlobsTxEpochAtomically(
    realDir,
    token.prevEpoch.seq,
    token.prevEpoch.txId,
    token.prevEpoch.state ?? undefined,
    { onRenamed: () => { token.restoredRenamed = true } },
  )
  token.finished = true
}

export function beginBlobsTxEpoch(realDir, lease = null) {
  const prev = assertBlobsTxEpochClean(realDir)
  const oddSeq = prev.seq + 1
  const evenSeq = oddSeq + 1
  const txId = randomUUID()
  let oddRenamed = false
  try {
    writeBlobsTxEpochAtomically(realDir, oddSeq, txId, undefined, {
      onRenamed: () => { oddRenamed = true },
    })
  } catch (error) {
    if (oddRenamed) {
      // Pi R7 P1 #3 + DSH R16 #4: Zero user mutations have started yet; if
      // syncDirectory threw after renaming oddSeq (e.g. ENOSPC/EIO), restore
      // `.blobs-tx.epoch` to its exact prior state (unlink if first, or restore
      // prevEven). If restoring the prior clean state ALSO fails, attach an
      // unfinished `strandedEpochToken` onto `error` so lock-holding callers
      // keep `.blobs-tx.lock` in `#pendingReleaseLeases` to restore `prevEven`
      // BEFORE releasing the lock on retry or `close()`!
      let restoredRenamed = false
      try {
        if (!prev.present) {
          lease?.check?.()
          try {
            fs.unlinkSync(path.join(realDir, BLOBS_TX_EPOCH_FILE))
          } catch (unlinkErr) {
            if (unlinkErr?.code !== 'ENOENT') throw unlinkErr
          }
          syncDirectory(realDir)
        } else {
          lease?.check?.()
          writeBlobsTxEpochAtomically(realDir, prev.seq, prev.txId, prev.state ?? undefined, {
            onRenamed: () => { restoredRenamed = true },
          })
        }
      } catch (rollbackError) {
        if (error && typeof error === 'object') {
          const strandedEpochToken = {
            seq: oddSeq,
            oddSeq,
            evenSeq,
            txId,
            prevEpoch: prev,
            rollbackError,
            restoredRenamed,
            finished: false,
            restorePreviousEpoch(retryLease = lease) {
              rollbackStrandedBeginEpoch(realDir, strandedEpochToken, retryLease)
            },
          }
          try {
            error.strandedEpochToken = strandedEpochToken
          } catch {}
        }
      }
    }
    throw error
  }
  let evenRenamed = false
  let finished = false
  let failed = false
  return {
    oddSeq,
    evenSeq,
    txId,
    isFailed() {
      return failed
    },
    isFinished() {
      return finished
    },
    markRollbackFailed() {
      if (finished) return
      failed = true
      try {
        writeBlobsTxEpochAtomically(realDir, oddSeq, txId, 'rollback_failed')
      } catch {}
    },
    finish() {
      if (finished || failed) return
      // OC R12 #2: Set `finished = true` ONLY AFTER the even-epoch write/rename
      // AND directory sync succeed so any transient EIO keeps `finish()` retryable!
      if (!evenRenamed) {
        writeBlobsTxEpochAtomically(realDir, evenSeq, txId, undefined, {
          onRenamed: () => { evenRenamed = true },
        })
      } else {
        syncDirectory(realDir)
      }
      finished = true
    },
  }
}

function isSqliteLockContention(error) {
  const code = Number.isInteger(error?.errcode) ? error.errcode & 255 : null
  return code === 5 || code === 6
}

export function isReadOnlyLockError(error) {
  if (!error) return false
  if (['EACCES', 'EPERM', 'EROFS'].includes(error.code)) return true
  if (error.code === 'ERR_SQLITE_ERROR' && Number.isInteger(error.errcode)) {
    const primary = error.errcode & 255
    return primary === 8 || primary === 14 // SQLITE_READONLY | SQLITE_CANTOPEN
  }
  return false
}

export function openBlobsRwGuard(realDir, { shared = false, timeoutMs = 5000 } = {}) {
  const rwFile = path.join(realDir, BLOBS_TX_RW_LOCK_FILE)
  assertDirectoryChain(realDir)
  const prior = fs.lstatSync(rwFile, { throwIfNoEntry: false, bigint: true })
  const verify = () => {
    const cur = fs.lstatSync(rwFile, { bigint: true })
    assertNoReparse(rwFile)
    if (!cur.isFile() || cur.isSymbolicLink() || cur.nlink !== 1n) {
      throw Object.assign(new Error('WORKFLOW_STORAGE_UNSAFE_FILE'), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
    }
    if (prior && !sameFile(prior, cur)) {
      throw Object.assign(new Error('WORKFLOW_STORAGE_IDENTITY_CHANGED'), { code: 'WORKFLOW_STORAGE_IDENTITY_CHANGED' })
    }
    if (cur.size !== 0n) {
      throw Object.assign(new Error('WORKFLOW_STORAGE_INVALID_LOCK'), { code: 'WORKFLOW_STORAGE_INVALID_LOCK' })
    }
  }
  if (prior) verify()
  const sqliteRwFile = process.platform === 'win32' && rwFile.length >= 240 && !rwFile.startsWith('\\\\?\\')
    ? path.win32.toNamespacedPath(rwFile)
    : rwFile
  const guard = new DatabaseSync(sqliteRwFile)
  try {
    verify()
    if (!prior) fs.chmodSync(rwFile, 0o600)
    guard.exec('PRAGMA busy_timeout=' + timeoutMs)
    guard.exec('PRAGMA journal_mode=MEMORY')
    guard.exec(shared ? 'BEGIN' : 'BEGIN EXCLUSIVE')
    guard.prepare('PRAGMA schema_version').get()
    // OC R13 #4: Track `closed` so if `ROLLBACK` throws EIO and `finally` closes
    // the SQLite handle (releasing the OS file lock), any subsequent retry of
    // `rwGuard.release()` is a clean idempotent no-op instead of throwing
    // `ERR_INVALID_STATE: database is not open` forever!
    let closed = false
    return {
      release() {
        if (closed || guard.isOpen === false) {
          closed = true
          return
        }
        try {
          if (guard.isTransaction) guard.exec('ROLLBACK')
        } finally {
          if (guard.isOpen !== false) {
            guard.close()
          }
          closed = true
        }
      },
    }
  } catch (error) {
    try {
      if (guard.isTransaction) guard.exec('ROLLBACK')
    } catch {}
    try { guard.close() } catch {}
    if (isSqliteLockContention(error)) {
      throw Object.assign(new Error(`EBUSY: files-mode blob rw lock busy: ${rwFile}`), { code: 'EBUSY' })
    }
    throw error
  }
}

const RESERVED_LEDGER_FILE_NAMES = new Set([
  'workflow.sqlite',
  'flow-journal.sqlite',
  'recovery',
  'media-pins',
  'backups',
  'native-sessions',
  '.blobs-tx.lock',
  '.blobs-tx.epoch',
  '.workflow-ledgers.json',
  '.workflow-format-v1',
  '.workflow-storage-v1',
  '.workflow-file-release-pending',
  '.workflow-init-v1',
  '.workflow-ledger',
  '.private-empty',
  '.empty-mask',
])

export function isReservedLedgerFileName(fileName, options = {}) {
  if (typeof fileName !== 'string' || !fileName) return false
  const platform = typeof options === 'string' ? options : (options?.platform ?? process.platform)
  // Pi R11 #11: Only treat `\` as a path separator on Windows; on POSIX a
  // single basename containing literal `\` (e.g. `backups\weekly.txt` or
  // `dynamic-context.json\notes.txt`) is NOT a reserved directory/file path.
  if (
    fileName.includes('/')
    || (platform === 'win32' && fileName.includes('\\'))
    || fileName.includes('..')
    || fileName.includes('\0')
    || isWindowsDevice(fileName)
  ) {
    return true
  }
  const lower = fileName.toLowerCase()
  if (RESERVED_LEDGER_FILE_NAMES.has(lower)) return true
  if (lower.endsWith('.lock') || lower.includes('.lock.')) return true
  if (lower.includes('.sqlite')) return true
  if (
    lower.startsWith('.blobs-tx.lock')
    || lower.startsWith('.blobs-tx.epoch')
    || lower.startsWith('.blobs-tx-pins-')
    || lower.startsWith('.workflow-')
    || lower.startsWith('.private-empty')
    || lower.startsWith('.empty-mask')
    || lower.startsWith('.direct-execution.lock')
    || lower.startsWith('.transaction-graph')
    || lower.startsWith('.exclusive-publish')
    || lower.startsWith('.restore-')
    || lower.startsWith('.backup.lock')
    || lower.startsWith('.unitflow-')
    || lower.startsWith('damaged-graph-')
    || lower.startsWith('.damaged-graph-')
    || /^\.(?:tmp-|convert-.*\.tmp$|manifest-|snapshot-|pending-)/.test(lower)
    || /^\.workflow(?:-.*)?\.lease(?:\.|$)/.test(lower)
  ) {
    return true
  }
  return false
}

function canonicalRealDir(dir) {
  const resolved = path.resolve(dir)
  const st = fs.lstatSync(resolved, { throwIfNoEntry: false })
  if (st) {
    try {
      return fs.realpathSync(resolved)
    } catch (error) {
      if (error?.code !== 'ENOENT' && error?.code !== 'ENOTDIR') throw error
    }
  }
  return resolved
}

function hasValidInode(st) {
  return Boolean(
    st
    && st.isDirectory()
    && !st.isSymbolicLink()
    && st.dev !== undefined && st.dev !== null
    && st.ino !== undefined && st.ino !== null
    && st.ino !== 0n && st.ino !== 0
  )
}

function isSameStoreDirectory(dirA, dirB, platform = process.platform, { readOnly = false } = {}) {
  if (dirA === dirB) return true
  const statA = fs.lstatSync(dirA, { throwIfNoEntry: false, bigint: true })
  const statB = fs.lstatSync(dirB, { throwIfNoEntry: false, bigint: true })
  if (hasValidInode(statA) && hasValidInode(statB)) {
    return sameFile(statA, statB)
  }
  return canonicalDirectoryPathKey(dirA, { platform, readOnly }) === canonicalDirectoryPathKey(dirB, { platform, readOnly })
}

export function filesBlobsLockKey(realDir, { platform = process.platform, readOnly = false } = {}) {
  // OC R8 #6: Key lock/reentrant context by resolved (dev, ino) when the store
  // directory exists, and otherwise by component-by-component parent-aware
  // canonical path — NEVER fold a store's own name using its child sensitivity!
  const resolved = canonicalRealDir(realDir)
  const st = fs.lstatSync(resolved, { throwIfNoEntry: false, bigint: true })
  if (hasValidInode(st)) {
    return `ino:${st.dev}:${st.ino}`
  }
  return `path:${canonicalDirectoryPathKey(resolved, { platform, readOnly })}`
}

export function registerOpenedLedgerFile(filePath) {
  if (typeof filePath !== 'string' || !filePath) return
  const resolved = path.resolve(filePath)
  const realDir = canonicalRealDir(path.dirname(resolved))
  const baseName = path.basename(resolved)
  if (!baseName) return
  let names = openedLedgerFiles.get(realDir)
  if (!names) openedLedgerFiles.set(realDir, (names = new Set()))
  names.add(baseName)
}

export function isRegisteredLedgerFile(filePath, { caseInsensitive, platform = process.platform, candidateStat = null, readOnly = false } = {}) {
  if (typeof filePath !== 'string' || !filePath) return false
  const resolved = path.resolve(filePath)
  const dir = path.dirname(resolved)
  const realDir = canonicalRealDir(dir)
  const baseName = path.basename(resolved)
  if (!baseName) return false
  const lowerBase = baseName.toLowerCase()
  const fold = caseInsensitive ?? isDirectoryCaseInsensitive(realDir, { platform, readOnly })
  const exactDirSet = openedLedgerFiles.get(realDir)
  if (exactDirSet?.has(baseName)) return true
  const statForCompare = candidateStat ?? fs.lstatSync(resolved, { throwIfNoEntry: false, bigint: true })
  for (const [regDir, regNames] of openedLedgerFiles) {
    // OC R8 #6: Match store directories by (dev, ino) / parent-aware canonical
    // path ONLY — never fold sibling directories via child `fold` sensitivity!
    if (!isSameStoreDirectory(regDir, realDir, platform, { readOnly })) continue
    for (const regName of regNames) {
      if (regName === baseName) return true
      if (regName.toLowerCase() !== lowerBase) continue
      if (fold) return true
      if (statForCompare) {
        const regStat = fs.lstatSync(path.join(regDir, regName), { throwIfNoEntry: false, bigint: true })
        if (regStat && sameFile(regStat, statForCompare)) return true
      }
    }
  }
  return false
}

export function readPersistedLedgerFiles(directory, { platform = process.platform, caseInsensitive, readOnly = false } = {}) {
  const manifestPath = path.join(directory, LEDGERS_MANIFEST_FILE)
  let fd
  try {
    fd = openNoFollow(manifestPath, fs.constants.O_RDONLY)
  } catch (error) {
    if (error?.code === 'ENOENT') return null
    // Fail closed on EIO, EACCES, ELOOP, WORKFLOW_STORAGE_UNSAFE_FILE, etc.
    throw error
  }
  let raw
  try {
    const stat = fs.fstatSync(fd)
    if (!stat.isFile()) {
      throw Object.assign(new Error('WORKFLOW_STORAGE_UNSAFE_FILE'), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
    }
    raw = fs.readFileSync(fd, 'utf8')
  } finally {
    fs.closeSync(fd)
  }
  // Fail closed on malformed JSON or invalid schema (never treat as empty).
  let parsed
  try {
    parsed = JSON.parse(raw)
  } catch (error) {
    if (error && typeof error === 'object' && !error.code) {
      error.code = 'WORKFLOW_STORAGE_INVALID_LEDGER_MANIFEST'
    }
    throw error
  }
  if (!parsed || typeof parsed !== 'object' || parsed.version !== 1 || !Array.isArray(parsed.ledgers)) {
    throw Object.assign(new Error('WORKFLOW_STORAGE_INVALID_LEDGER_MANIFEST'), {
      code: 'WORKFLOW_STORAGE_INVALID_LEDGER_MANIFEST',
    })
  }
  const fold = caseInsensitive ?? isDirectoryCaseInsensitive(directory, { platform, readOnly })
  const names = new Set()
  const exactNames = new Set()
  const lowerNames = new Set()
  const rawNames = []
  for (const name of parsed.ledgers) {
    if (typeof name !== 'string' || !name) {
      throw Object.assign(new Error('WORKFLOW_STORAGE_INVALID_LEDGER_MANIFEST'), {
        code: 'WORKFLOW_STORAGE_INVALID_LEDGER_MANIFEST',
      })
    }
    exactNames.add(name)
    lowerNames.add(name.toLowerCase())
    names.add(fold ? name.toLowerCase() : name)
    rawNames.push(name)
  }
  return { names, exactNames, lowerNames, rawNames }
}

const standalonePendingReleaseLeases = new Map()

function normalizePendingLockPath(lockPath) {
  return typeof lockPath === 'string' && lockPath ? path.resolve(lockPath) : String(lockPath ?? '')
}

/**
 * OC R12 #5 + Pi R14 #6: Flush either a single matching lock path or ALL entries
 * in a pending-release lease map. Each entry is removed ONLY AFTER its `release()`
 * completes cleanly without throwing.
 */
export function flushPendingReleaseMap(map, lockPath = null) {
  if (!map || map.size === 0) return
  if (lockPath !== null && lockPath !== undefined) {
    const key = normalizePendingLockPath(lockPath)
    const entry = map.get(key)
    if (!entry) return
    entry.release()
    if (map.get(key) === entry) {
      map.delete(key)
    }
    return
  }
  const errors = []
  for (const [key, entry] of [...map.entries()]) {
    try {
      entry.release()
      if (map.get(key) === entry) {
        map.delete(key)
      }
    } catch (error) {
      errors.push(error)
    }
  }
  if (errors.length === 1) throw errors[0]
  if (errors.length > 1) {
    throw new AggregateError(errors, errors.map(error => error?.message ?? String(error)).join('; '))
  }
}

/**
 * OC R12 #5 + Pi R14 #6: Attempt `entry.release()`, retaining `entry` in `map`
 * (keyed by canonical lock path) whenever `release()` throws (e.g. transient EIO)
 * so the next acquisition of the same lock or `close()` retries cleanly.
 */
export function releaseOrRetainPendingLease(map, lockPath, entry, { suppressThrow = false } = {}) {
  const key = normalizePendingLockPath(lockPath)
  if (map) {
    map.set(key, entry)
  }
  try {
    entry.release()
    if (map && map.get(key) === entry) {
      map.delete(key)
    }
  } catch (error) {
    if (!suppressThrow) throw error
  }
}

export function retainPendingLease(map, lockPath, entry) {
  if (!map) return
  map.set(normalizePendingLockPath(lockPath), entry)
}

export function acquireBlobsTxLease(realDir, ownerToken, timeoutMs = 5000, { pendingLeases = null } = {}) {
  const lockKey = filesBlobsLockKey(realDir)
  const lockPath = path.join(realDir, BLOBS_TX_LOCK_FILE)
  flushPendingReleaseMap(pendingLeases ?? standalonePendingReleaseLeases, lockPath)
  const holder = activeFilesBlobsLocks.get(lockKey)
  if (holder && holder !== ownerToken) {
    throw Object.assign(
      new Error(`EBUSY: files-mode blob transaction lock held by another handle: ${realDir}`),
      { code: 'EBUSY' },
    )
  }
  const readers = activeFilesReadLocks.get(lockKey)
  if (readers && readers.size > 0) {
    throw Object.assign(
      new Error(`EBUSY: files-mode blob read lock held on same thread: ${realDir}`),
      { code: 'EBUSY' },
    )
  }
  const deadline = Date.now() + timeoutMs
  const waitBuf = new Int32Array(new SharedArrayBuffer(4))
  let lease = null
  for (let attempt = 0; ; attempt++) {
    try {
      lease = acquireFileLease(lockPath, {
        busy: 'EBUSY',
        invalid: 'LOCK_OWNERSHIP_CHANGED',
        unavailable: 'DIRECT_EXECUTION_LEASE_UNAVAILABLE',
      })
      break
    } catch (error) {
      if (error?.code !== 'EBUSY') throw error
      if (Date.now() >= deadline) {
        throw Object.assign(new Error(`EBUSY: files-mode blob transaction lock busy: ${lockPath}`), { code: 'EBUSY' })
      }
      Atomics.wait(waitBuf, 0, 0, Math.min(50, 5 * (attempt + 1)))
    }
  }
  let rwGuard = null
  let epoch = null
  try {
    rwGuard = openBlobsRwGuard(realDir, { shared: false, timeoutMs })
    epoch = beginBlobsTxEpoch(realDir, lease)
  } catch (error) {
    const strandedEpochToken = error?.strandedEpochToken ?? null
    if (strandedEpochToken && !strandedEpochToken.finished) {
      // DSH R16 #4: `.blobs-tx.epoch` is still stranded at ODD because BOTH
      // post-rename sync AND rollback failed! Retain `rwGuard`, `.blobs-tx.lock`,
      // and `activeFilesBlobsLocks` in `pendingLeases` so retry or `close()`
      // restores `prevEven` (or removes initial odd epoch) BEFORE releasing!
      let rwGuardReleased = false
      let setupReleased = false
      activeFilesBlobsLocks.set(lockKey, ownerToken)
      retainPendingLease(pendingLeases ?? standalonePendingReleaseLeases, lockPath, {
        release() {
          if (!strandedEpochToken.finished) {
            strandedEpochToken.restorePreviousEpoch(lease)
          }
          if (!rwGuardReleased) {
            rwGuard?.release()
            rwGuardReleased = true
          }
          if (!setupReleased) {
            lease.release()
            setupReleased = true
          }
          if (activeFilesBlobsLocks.get(lockKey) === ownerToken) {
            activeFilesBlobsLocks.delete(lockKey)
          }
        },
      })
      throw error
    }
    try { rwGuard?.release() } catch {}
    let setupReleased = false
    try {
      lease.release()
      setupReleased = true
    } catch {
      if (pendingLeases) {
        activeFilesBlobsLocks.set(lockKey, ownerToken)
        pendingLeases.set(normalizePendingLockPath(lockPath), {
          release() {
            if (!setupReleased) {
              lease.release()
              setupReleased = true
            }
            if (activeFilesBlobsLocks.get(lockKey) === ownerToken) {
              activeFilesBlobsLocks.delete(lockKey)
            }
          },
        })
      }
    }
    throw error
  }
  activeFilesBlobsLocks.set(lockKey, ownerToken)
  let rollbackFailed = false
  let epochDone = false
  let rwGuardReleased = false
  let leaseReleased = false
  return {
    lockKey,
    lockPath,
    check() { lease.check() },
    markRollbackFailed() {
      rollbackFailed = true
      epoch?.markRollbackFailed()
    },
    isRollbackFailed() {
      return rollbackFailed || Boolean(epoch?.isFailed())
    },
    release({ leaveOdd = false } = {}) {
      // OC R12 #2: NEVER release `rwGuard`, `.blobs-tx.lock`, or `activeFilesBlobsLocks`
      // until `.blobs-tx.epoch` advances cleanly to EVEN (or is explicitly marked
      // `rollback_failed`). If `epoch.finish()` or `lease.release()` throws EIO,
      // retaining this object lets the caller retry `release()` cleanly!
      if (!epochDone) {
        if (leaveOdd || rollbackFailed || epoch?.isFailed()) {
          epoch?.markRollbackFailed()
        } else {
          epoch?.finish()
        }
        epochDone = true
      }
      if (!rwGuardReleased) {
        rwGuard?.release()
        rwGuardReleased = true
      }
      if (!leaseReleased) {
        lease.release()
        leaseReleased = true
      }
      if (activeFilesBlobsLocks.get(lockKey) === ownerToken) {
        activeFilesBlobsLocks.delete(lockKey)
      }
    },
  }
}

function readRawLedgerManifestFile(realDir) {
  const manifestPath = path.join(realDir, LEDGERS_MANIFEST_FILE)
  let fd
  try {
    fd = openNoFollow(manifestPath, fs.constants.O_RDONLY)
  } catch (error) {
    if (error?.code === 'ENOENT') return null
    throw error
  }
  try {
    const stat = fs.fstatSync(fd)
    if (!stat.isFile()) {
      throw Object.assign(new Error('WORKFLOW_STORAGE_UNSAFE_FILE'), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
    }
    return fs.readFileSync(fd)
  } finally {
    fs.closeSync(fd)
  }
}

function writeRawLedgerManifestAtomically(realDir, payloadBytes, { onRenamed } = {}) {
  const manifestPath = path.join(realDir, LEDGERS_MANIFEST_FILE)
  const tmp = path.join(realDir, `.workflow-ledgers-${process.pid}-${randomUUID()}.tmp`)
  let fd = openNoFollow(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600)
  let renamed = false
  try {
    try {
      fs.writeFileSync(fd, payloadBytes)
      fs.fsyncSync(fd)
    } finally {
      const cur = fd
      fd = null
      fs.closeSync(cur)
    }
    atomicRename(tmp, manifestPath)
    renamed = true
    onRenamed?.()
    syncDirectory(realDir)
  } finally {
    if (!renamed) {
      try { fs.unlinkSync(tmp) } catch {}
    }
  }
}

function stagePersistedLedgerManifestLocked(realDir, fileName) {
  const fold = isDirectoryCaseInsensitive(realDir)
  const existing = readPersistedLedgerFiles(realDir, { caseInsensitive: fold })
  if (existing && (existing.exactNames.has(fileName) || (fold && existing.lowerNames.has(fileName.toLowerCase())))) {
    return null
  }
  const priorRawBytes = readRawLedgerManifestFile(realDir)
  const nextList = [...new Set([...(existing?.rawNames ?? []), fileName])].sort()
  const payloadBytes = JSON.stringify({ version: 1, ledgers: nextList }) + '\n'
  const manifestPath = path.join(realDir, LEDGERS_MANIFEST_FILE)
  const tmp = path.join(realDir, `.workflow-ledgers-${process.pid}-${randomUUID()}.tmp`)
  let fd = openNoFollow(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600)
  let tmpIdentity = null
  try {
    tmpIdentity = fs.fstatSync(fd, { bigint: true })
    fs.writeFileSync(fd, payloadBytes)
    fs.fsyncSync(fd)
  } catch (error) {
    try { fs.closeSync(fd) } catch {}
    fd = null
    try { fs.unlinkSync(tmp) } catch {}
    throw error
  } finally {
    if (fd !== null) {
      const cur = fd
      fd = null
      fs.closeSync(cur)
    }
  }
  return {
    tmp,
    tmpIdentity,
    manifestPath,
    priorRawBytes,
    renamed: false,
  }
}

function publishStagedLedgerManifestLocked(realDir, staged) {
  if (!staged) return false
  atomicRename(staged.tmp, staged.manifestPath)
  // DSH R10 P2 #8: Mark renamed IMMEDIATELY after atomicRename succeeds and
  // BEFORE syncDirectory(realDir) so a post-rename syncDirectory EIO still
  // rolls back `.workflow-ledgers.json` cleanly without leaving the name reserved.
  staged.renamed = true
  syncDirectory(realDir)
  return true
}

function cleanupStagedLedgerManifestLocked(staged) {
  if (!staged || staged.renamed || !staged.tmp) return
  const target = staged.tmp
  const identity = staged.tmpIdentity
  staged.tmp = null
  staged.tmpIdentity = null
  try {
    if (!identity || sameFile(identity, fs.lstatSync(target, { bigint: true }))) {
      fs.unlinkSync(target)
    }
  } catch (error) {
    if (error?.code !== 'ENOENT') throw error
  }
}

function restorePersistedLedgerManifestLocked(realDir, priorRawBytes) {
  const manifestPath = path.join(realDir, LEDGERS_MANIFEST_FILE)
  if (priorRawBytes === null) {
    try {
      fs.unlinkSync(manifestPath)
      syncDirectory(realDir)
    } catch (error) {
      if (error?.code !== 'ENOENT') throw error
    }
    return
  }
  writeRawLedgerManifestAtomically(realDir, priorRawBytes)
}

function writePersistedLedgerManifestLocked(realDir, fileName, options = {}) {
  const fold = isDirectoryCaseInsensitive(realDir)
  const existing = readPersistedLedgerFiles(realDir, { caseInsensitive: fold })
  if (existing && (existing.exactNames.has(fileName) || (fold && existing.lowerNames.has(fileName.toLowerCase())))) {
    return false
  }
  const nextList = [...new Set([...(existing?.rawNames ?? []), fileName])].sort()
  writeRawLedgerManifestAtomically(realDir, JSON.stringify({ version: 1, ledgers: nextList }) + '\n', options)
  return true
}

export function persistLedgerReservation(directory, fileName) {
  const realDir = fs.realpathSync(directory)
  const token = Symbol('ledger-reservation')
  const lease = acquireBlobsTxLease(realDir, token, 5000, { pendingLeases: standalonePendingReleaseLeases })
  let bodyThrew = false
  try {
    lease.check()
    writePersistedLedgerManifestLocked(realDir, fileName)
  } catch (error) {
    bodyThrew = true
    throw error
  } finally {
    releaseOrRetainPendingLease(
      standalonePendingReleaseLeases,
      lease.lockPath,
      { release: () => lease.release({ leaveOdd: lease.isRollbackFailed() }) },
      { suppressThrow: bodyThrew },
    )
  }
}

function hasSealedWitnessForLedger(
  directory,
  fileName,
  { storageRoot, projectRoot, platform = process.platform, caseInsensitive = false, candidateStat = null, readOnly = false } = {},
) {
  if (typeof fileName !== 'string' || !fileName) return false
  const resolvedDir = path.resolve(directory)
  let realDir = resolvedDir
  try {
    if (fs.existsSync(resolvedDir)) realDir = fs.realpathSync(resolvedDir)
  } catch {}
  const candidateNames = new Set([fileName])
  const lowerName = fileName.toLowerCase()
  if (caseInsensitive || platform === 'win32') candidateNames.add(lowerName)
  // Even if directory-wide probing was not folded, if `fileName` aliases an existing
  // lowercase on-disk file via (dev, ino), include that on-disk name and lowercase form.
  if (candidateStat && !candidateNames.has(lowerName)) {
    try {
      for (const entry of fs.readdirSync(realDir)) {
        if (entry.toLowerCase() !== lowerName) continue
        const entryStat = fs.lstatSync(path.join(realDir, entry), { throwIfNoEntry: false, bigint: true })
        if (entryStat && sameFile(entryStat, candidateStat)) {
          candidateNames.add(entry)
          candidateNames.add(entry.toLowerCase())
        }
      }
    } catch {}
  }
  const validCandidates = [...candidateNames].filter(n => /^[a-z][a-z0-9.-]{0,63}$/.test(n))
  if (!validCandidates.length) return false

  const witnessRoots = []
  const seenRoots = new Set()
  const addRoot = (root, strict = false) => {
    if (typeof root !== 'string' || !root) return
    const resolved = path.resolve(root)
    for (const candidateRoot of [resolved, (() => {
      try { return fs.existsSync(resolved) ? fs.realpathSync(resolved) : null } catch { return null }
    })()]) {
      if (!candidateRoot) continue
      const key = canonicalDirectoryPathKey(candidateRoot, { platform, readOnly })
      if (seenRoots.has(key)) continue
      seenRoots.add(key)
      const witnessBase = path.join(candidateRoot, '.opencode', 'workflow-witnesses-v1')
      let st = null
      try {
        st = fs.lstatSync(witnessBase, { throwIfNoEntry: false })
      } catch (error) {
        if (strict) throw error
        continue
      }
      if (st && st.isDirectory() && !st.isSymbolicLink()) {
        witnessRoots.push({ root: candidateRoot, witnessBase })
      }
    }
  }

  if (storageRoot || projectRoot) {
    if (storageRoot) addRoot(storageRoot, true)
    if (projectRoot) addRoot(projectRoot, true)
  } else {
    let cursor = path.dirname(realDir)
    while (true) {
      addRoot(cursor, false)
      const parent = path.dirname(cursor)
      if (parent === cursor) break
      cursor = parent
    }
  }

  if (!witnessRoots.length) return false

  // OC R8 #1 & #6: Never fold store root or directory paths using `directory`'s
  // child `caseInsensitive` flag; use component-by-component parent-aware keys!
  const canonicalDir = canonicalDirectoryPathKey(realDir, { platform, readOnly })
  const dirCandidates = new Set([realDir, resolvedDir])
  if (isSameStoreDirectory(canonicalDir, realDir, platform, { readOnly })) {
    dirCandidates.add(canonicalDir)
  }
  for (const { root, witnessBase } of witnessRoots) {
    const canonicalRoot = canonicalDirectoryPathKey(root, { platform, readOnly })
    const rootCandidates = new Set([root])
    if (isSameStoreDirectory(canonicalRoot, root, platform, { readOnly })) {
      rootCandidates.add(canonicalRoot)
    }
    for (const rootCandidate of rootCandidates) {
      for (const dirCandidate of dirCandidates) {
        const pairs = windowsLegacyPathVariants(rootCandidate, dirCandidate, platform, { readOnly })
        const normRoot = (platform === 'win32' || platform === 'darwin')
          ? storePathKey(rootCandidate, platform, { readOnly })
          : rootCandidate
        const normDir = (platform === 'win32' || platform === 'darwin')
          ? storePathKey(dirCandidate, platform, { readOnly })
          : dirCandidate
        for (const name of validCandidates) {
          const bindings = new Set([digest({ projectRoot: normRoot, directory: normDir, file: name })])
          for (const [r, d] of pairs) {
            bindings.add(digest({ projectRoot: r, directory: d, file: name }))
          }
          for (const bindingHash of bindings) {
            const witnessFile = path.join(witnessBase, bindingHash, 'witness.json')
            const st = fs.lstatSync(witnessFile, { throwIfNoEntry: false })
            if (st) return true
          }
        }
      }
    }
  }
  return false
}

export function isReservedLedgerFile(directory, fileName, options = {}) {
  if (typeof directory !== 'string' || !directory || typeof fileName !== 'string' || !fileName) {
    return false
  }
  const platform = options.platform ?? process.platform
  const readOnly = Boolean(options.readOnly)
  const fullPath = path.join(directory, fileName)
  const caseInsensitive = options.caseInsensitive ?? isDirectoryCaseInsensitive(directory, { platform, readOnly })
  const candidateStat = fs.lstatSync(fullPath, { throwIfNoEntry: false, bigint: true })
  const lowerName = fileName.toLowerCase()
  // 1. Check persisted .workflow-ledgers.json FIRST so any corrupt/EIO manifest
  //    always fails closed even if this isolate happens to have cached entries.
  const persisted = readPersistedLedgerFiles(directory, { platform, caseInsensitive, readOnly })
  if (lowerName.startsWith('damaged-graph-') || lowerName.startsWith('.damaged-graph-')) return true
  if (persisted) {
    if (persisted.exactNames.has(fileName)) return true
    if (caseInsensitive && persisted.lowerNames.has(lowerName)) return true
    if (candidateStat) {
      for (const rawName of persisted.rawNames) {
        if (rawName.toLowerCase() !== lowerName) continue
        const regStat = fs.lstatSync(path.join(directory, rawName), { throwIfNoEntry: false, bigint: true })
        if (regStat && sameFile(regStat, candidateStat)) return true
      }
    }
  }
  // 2. Check in-isolate opened ledger registry (exact, case-folded on CI dir, or matching dev/ino).
  if (isRegisteredLedgerFile(fullPath, { caseInsensitive, platform, candidateStat, readOnly })) return true
  // 3. Detect pre-upgrade files-mode named ledgers via their sealed witness file.
  if (hasSealedWitnessForLedger(directory, fileName, { ...options, caseInsensitive, candidateStat, readOnly })) return true
  return false
}
function checkRevision(expectedRevision, previous) {
  if (!Number.isSafeInteger(expectedRevision) || expectedRevision < 0) reject('INVALID_REVISION')
  if ((previous?.revision ?? 0) !== expectedRevision) reject('CAS_CONFLICT')
}
function regularBytes(file) {
  let fd
  try { fd = openNoFollow(file, fs.constants.O_RDONLY) }
  catch (error) { if (error.code === 'ENOENT') return null; throw error }
  try {
    const before = fs.fstatSync(fd, { bigint: true })
    if (!before.isFile() || before.size < 1) reject('INVALID_STORE_FILE')
    const buffer = Buffer.alloc(Number(before.size) + 1)
    let count = 0
    while (count < buffer.length) {
      const read = fs.readSync(fd, buffer, count, buffer.length - count, null)
      if (!read) break
      count += read
    }
    const after = fs.fstatSync(fd, { bigint: true })
    if (!sameFile(before, after) || BigInt(count) !== before.size || after.size !== BigInt(count) || before.mtimeNs !== after.mtimeNs)
      reject('STORE_CHANGED_DURING_READ')
    return buffer.subarray(0, count)
  } finally { fs.closeSync(fd) }
}
export class FileGraphStore {
  #validatedRead = null
  #pendingReleaseLeases = new Map()
  constructor({ projectRoot, directory, fileName = 'dynamic-context.json',
    codec, validator, updateValidator, readOnly = false, reuseValidatedReads = false,
    isWitness = false, registerFilesLedger = true, platform = process.platform }) {
    if (typeof fileName === 'string' && isReservedLedgerFileName(fileName, { platform })) reject('WORKFLOW_STORAGE_RESERVED_PATH')
    if (!/^[a-z][a-z0-9.-]{0,63}$/.test(fileName) || typeof validator !== 'function' || typeof updateValidator !== 'function') reject('INVALID_STORE_POLICY')
    this.validator = validator; this.updateValidator = updateValidator
    this.codec = codec
    this.readOnly = readOnly
    this.reuseValidatedReads = reuseValidatedReads
    this.fileName = fileName
    this.isWitness = Boolean(isWitness)
    this.registerFilesLedger = registerFilesLedger !== false && !this.isWitness
    this.platform = platform
    const isPosixShaped = typeof projectRoot === 'string' && projectRoot.startsWith('/') && typeof directory === 'string' && directory.startsWith('/')
    const pathApi = platform === 'win32' && !isPosixShaped ? path.win32 : path
    if (typeof projectRoot !== 'string' || typeof directory !== 'string'
        || !pathApi.isAbsolute(projectRoot) || !pathApi.isAbsolute(directory)) reject('EXPLICIT_ABSOLUTE_STORE_ROOT_REQUIRED')
    this.projectRoot = platform === 'win32' && !isPosixShaped
      ? ordinaryPath(pathApi.resolve(ordinaryPath(projectRoot, 'win32')), 'win32')
      : pathApi.resolve(projectRoot)
    this.directory = platform === 'win32' && !isPosixShaped
      ? ordinaryPath(pathApi.resolve(ordinaryPath(directory, 'win32')), 'win32')
      : pathApi.resolve(directory)
    const rootStat = fs.lstatSync(this.projectRoot, { throwIfNoEntry: false, bigint: true })
    let rootMissing = false
    if (!rootStat) {
      if (!readOnly) reject('INVALID_PROJECT_ROOT')
      // OC R10 #10: Read-only open on an absent storageRoot MUST NOT fail or
      // mkdirSync; verify existing ancestors contain no symlinks.
      let ancestor = pathApi.dirname(this.projectRoot)
      while (true) {
        const aStat = fs.lstatSync(ancestor, { throwIfNoEntry: false })
        if (aStat) {
          if (aStat.isSymbolicLink() || !aStat.isDirectory() || !isRealPath(ancestor, this.platform)) {
            reject('INVALID_PROJECT_ROOT')
          }
          break
        }
        const parent = pathApi.dirname(ancestor)
        if (parent === ancestor) break
        ancestor = parent
      }
      rootMissing = true
    } else if (!isRealPath(this.projectRoot, this.platform) || !rootStat.isDirectory()) {
      reject('INVALID_PROJECT_ROOT')
    }
    const relative = relativeWithin(this.projectRoot, this.directory, this.platform)
    if (!relative) reject('STORE_OUTSIDE_PROJECT')
    const pr = pathApi.parse(this.projectRoot)
    const pd = pathApi.parse(this.directory)
    const sepRe = this.platform === 'win32' ? /[\\/]+/ : /\/+/
    const rSegs = pr.root ? this.projectRoot.slice(pr.root.length).split(sepRe).filter(Boolean) : []
    const dSegs = pd.root ? this.directory.slice(pd.root.length).split(sepRe).filter(Boolean) : []
    this._dirRootPrefix = pd.root
      ? (rSegs.length ? pathApi.join(pd.root, ...dSegs.slice(0, rSegs.length)) : pd.root)
      : this.projectRoot
    this._relativeParts = relative.split(pathApi.sep).filter(Boolean)
    this._pathApi = pathApi
    let directoryMissing = rootMissing
    if (!rootMissing) {
      if (this._dirRootPrefix !== this.projectRoot) {
        const prefixStat = fs.lstatSync(this._dirRootPrefix, { throwIfNoEntry: false, bigint: true })
        if (!prefixStat || prefixStat.isSymbolicLink() || !prefixStat.isDirectory() || !isRealPath(this._dirRootPrefix, this.platform) || !sameFile(prefixStat, rootStat)) {
          reject('STORE_OUTSIDE_PROJECT')
        }
      }
      let cursor = this._dirRootPrefix
      for (const component of this._relativeParts) {
        cursor = pathApi.join(cursor, component)
        if (!readOnly) {
          try { fs.mkdirSync(cursor, { mode: 0o700 }); syncDirectory(pathApi.dirname(cursor)) }
          catch (error) { if (error.code !== 'EEXIST') throw error }
          const info = fs.lstatSync(cursor)
          if (info.isSymbolicLink() || !info.isDirectory()) reject('STORE_SYMLINK_OR_NOT_DIRECTORY')
        } else {
          const info = fs.lstatSync(cursor, { throwIfNoEntry: false })
          if (!info) {
            directoryMissing = true
            break
          }
          if (info.isSymbolicLink() || !info.isDirectory()) reject('STORE_SYMLINK_OR_NOT_DIRECTORY')
        }
      }
    }
    this.rootIdentity = rootMissing ? null : rootStat
    this.directoryIdentity = directoryMissing ? null : fs.lstatSync(this.directory, { bigint: true })
    this.file = pathApi.join(this.directory, fileName)
    this.lock = pathApi.join(this.directory, '.transaction-graph.lock')
    this.checkDirectory()
    if (this.registerFilesLedger && this.directoryIdentity) {
      // Fail closed if an existing .workflow-ledgers.json is corrupt or unreadable (EIO),
      // WITHOUT eagerly persisting .workflow-ledgers.json or hiding existing public blobs
      // before a valid first CAS succeeds (DSH R9 #8).
      readPersistedLedgerFiles(this.directory, { readOnly: this.readOnly, platform: this.platform })
    }
  }
  checkDirectory() {
    const pathApi = this._pathApi ?? path
    if (this.readOnly && !this.rootIdentity) {
      const appearedRoot = fs.lstatSync(this.projectRoot, { throwIfNoEntry: false, bigint: true })
      if (!appearedRoot) {
        // Pi R11 #8: While projectRoot remains absent on a read-only open,
        // verify the deepest existing ancestor is still a real non-symlink directory.
        let ancestor = pathApi.dirname(this.projectRoot)
        while (true) {
          const aStat = fs.lstatSync(ancestor, { throwIfNoEntry: false })
          if (aStat) {
            if (aStat.isSymbolicLink() || !aStat.isDirectory() || !isRealPath(ancestor, this.platform)) {
              reject('STORE_DIRECTORY_IDENTITY_CHANGED')
            }
            break
          }
          const parent = pathApi.dirname(ancestor)
          if (parent === ancestor) break
          ancestor = parent
        }
        return
      }
      if (!appearedRoot.isDirectory() || appearedRoot.isSymbolicLink() || !isRealPath(this.projectRoot, this.platform)) {
        reject('STORE_DIRECTORY_IDENTITY_CHANGED')
      }
      this.rootIdentity = appearedRoot
    }
    const root = fs.lstatSync(this.projectRoot, { bigint: true })
    if (!sameFile(root, this.rootIdentity) || !root.isDirectory() || !isRealPath(this.projectRoot, this.platform)) {
      reject('STORE_DIRECTORY_IDENTITY_CHANGED')
    }
    const baseCursor = this._dirRootPrefix ?? this.projectRoot
    const parts = this._relativeParts ?? pathApi.relative(this.projectRoot, this.directory).split(pathApi.sep).filter(Boolean)
    if (this.readOnly && !this.directoryIdentity) {
      if (baseCursor !== this.projectRoot) {
        const prefixStat = fs.lstatSync(baseCursor, { throwIfNoEntry: false, bigint: true })
        if (!prefixStat) return
        if (prefixStat.isSymbolicLink() || !prefixStat.isDirectory() || !sameFile(prefixStat, root)) {
          reject('STORE_SYMLINK_OR_NOT_DIRECTORY')
        }
      }
      let cursor = baseCursor
      for (const part of parts) {
        cursor = pathApi.join(cursor, part)
        const info = fs.lstatSync(cursor, { throwIfNoEntry: false })
        if (!info) return
        if (info.isSymbolicLink() || !info.isDirectory()) reject('STORE_SYMLINK_OR_NOT_DIRECTORY')
      }
      const appeared = fs.lstatSync(this.directory, { throwIfNoEntry: false, bigint: true })
      if (appeared) {
        if (!appeared.isDirectory() || appeared.isSymbolicLink() || !isRealPath(this.directory, this.platform)) {
          reject('STORE_DIRECTORY_IDENTITY_CHANGED')
        }
        this.directoryIdentity = appeared
      }
      return
    }
    const directory = fs.lstatSync(this.directory, { bigint: true })
    if (!sameFile(directory, this.directoryIdentity)
        || !directory.isDirectory() || directory.isSymbolicLink()
        || !isRealPath(this.directory, this.platform))
      reject('STORE_DIRECTORY_IDENTITY_CHANGED')
    let cursor = baseCursor
    for (const part of parts) {
      cursor = pathApi.join(cursor, part)
      const info = fs.lstatSync(cursor)
      if (info.isSymbolicLink() || !info.isDirectory()) reject('STORE_SYMLINK_OR_NOT_DIRECTORY')
    }
  }
  #readSnapshot() {
    this.checkDirectory()
    if (this.readOnly && !this.directoryIdentity) {
      this.#validatedRead = null
      return { document: null, sha: null }
    }
    const bytes = regularBytes(this.file)
    this.checkDirectory()
    if (!bytes) { this.#validatedRead = null; return { document: null, sha: null } }
    const sha = createHash('sha256').update(bytes).digest('hex')
    const stored = JSON.parse(bytes.toString('utf8'))
    const document = this.codec ? this.codec.decode(stored) : stored
    // Always validate whenever the file EXISTS on disk — EVEN when decoded is
    // null, false, 0, "", or [] (OC R7 #1). Only skip validation on ENOENT above.
    const hash = this.reuseValidatedReads ? sha : null
    if (!hash || this.#validatedRead?.hash !== hash || this.#validatedRead.validator !== this.validator) {
      this.#validatedRead = null
      this.validator(document)
      this.#validatedRead = hash ? { hash, validator: this.validator } : null
    }
    return { document, sha }
  }
  read() {
    if (!this.readOnly) this.flushPendingReleaseLease()
    return this.#readSnapshot().document
  }
  compareAndSwap(expectedRevision, update, options) {
    return this.#commit(expectedRevision, update, undefined, undefined, options)
  }
  // An extension can durably prepare its own commit record after the generic
  // compare-and-swap has checked both the candidate and its transition, and
  // optionally finalize it while still holding the exclusive graph lease.
  compareAndSwapPrepared(expectedRevision, update, prepare, finalize, options) {
    if (typeof prepare !== 'function') reject('INVALID_STORE_COMMIT_PREPARATION')
    if (finalize !== undefined && typeof finalize !== 'function') reject('INVALID_STORE_COMMIT_FINALIZATION')
    return this.#commit(expectedRevision, update, prepare, finalize, options)
  }
  flushPendingReleaseLease(lockPath = null) {
    flushPendingReleaseMap(this.#pendingReleaseLeases, lockPath)
  }
  _hasPendingReleaseLease() {
    return this.#pendingReleaseLeases.size > 0
  }
  close() {
    this.flushPendingReleaseLease()
  }
  #commit(expectedRevision, update, prepare, finalize, options = {}) {
    if (this.readOnly) reject('READ_ONLY_TRANSACTION_STORE')
    this.checkDirectory()
    const onPrePublishAbort = typeof options?.onPrePublishAbort === 'function' ? options.onPrePublishAbort : null
    const onPublished = typeof options?.onPublished === 'function'
      ? options.onPublished
      : (typeof options?.onRenamed === 'function' ? options.onRenamed : null)
    // Pi R14 #6 + Pi R15 #7/#8: Drain ALL pending lease/epoch releases (including
    // `.transaction-graph.lock` AND `.blobs-tx.lock`) BEFORE acquiring any new lock!
    this.flushPendingReleaseLease()
    const lease = acquireFileLease(this.lock, { busy: 'CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL',
      invalid: 'LOCK_OWNERSHIP_CHANGED', unavailable: 'CAS_LOCK_UNAVAILABLE' })
    let temporary = null, temporaryIdentity = null
    const cleanupTemporary = () => {
      if (!temporary) return
      const target = temporary
      const identity = temporaryIdentity
      temporary = null
      temporaryIdentity = null
      try {
        if (!identity || sameFile(identity, fs.lstatSync(target, { bigint: true }))) {
          fs.unlinkSync(target)
        }
      } catch (unlinkErr) {
        if (unlinkErr?.code !== 'ENOENT') throw unlinkErr
      }
    }
    let commitThrew = false
    try {
      const { document: previous, sha: previousBytesSha } = this.#readSnapshot()
      checkRevision(expectedRevision, previous)
      const next = update(previous ? copy(previous) : null)
      if (next && typeof next.then === 'function') {
        try { next.then(() => {}, () => {}) } catch {}
        reject('ASYNC_STORE_UPDATE_FORBIDDEN')
      }
      this.validator(next)
      this.updateValidator(previous, next)
      const content = JSON.stringify(this.codec ? this.codec.encode(next) : next) + '\n'
      let published = false
      let prepareRan = false
      const assertNoSqliteFormatConflict = targetDir => {
        if (this.isWitness) return
        if (
          fs.lstatSync(path.join(targetDir, 'workflow.sqlite'), { throwIfNoEntry: false })
          || fs.lstatSync(path.join(targetDir, '.workflow-init-v1'), { throwIfNoEntry: false })
        ) {
          reject('WORKFLOW_STORAGE_FORMAT_CONFLICT')
        }
      }
      const verifyPreImage = () => {
        if (previous === null) {
          if (fs.lstatSync(this.file, { throwIfNoEntry: false })) {
            reject('CAS_CONFLICT')
          }
        } else {
          const liveBytes = regularBytes(this.file)
          if (!liveBytes || createHash('sha256').update(liveBytes).digest('hex') !== previousBytesSha) {
            reject('CAS_CONFLICT')
          }
        }
      }
      const runPrepare = () => {
        if (!prepare) return
        prepareRan = true
        const prepared = prepare(copy(previous), copy(next))
        if (prepared && typeof prepared.then === 'function') {
          try { prepared.then(() => {}, () => {}) } catch {}
          reject('ASYNC_STORE_COMMIT_PREPARATION')
        }
      }
      const stageTemporary = () => {
        const tmpPath = path.join(this.directory, '.transaction-graph-' + randomUUID() + '.tmp')
        const fd = openNoFollow(tmpPath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600)
        temporary = tmpPath
        try {
          temporaryIdentity = fs.fstatSync(fd, { bigint: true })
          fs.writeFileSync(fd, content)
          fs.fsyncSync(fd)
        } finally {
          fs.closeSync(fd)
        }
      }
      if (this.registerFilesLedger) {
        const realDir = fs.realpathSync(this.directory)
        const blobsLease = acquireBlobsTxLease(realDir, this, 5000, { pendingLeases: this.#pendingReleaseLeases })
        let publishThrew = false
        let stagedManifest = null
        try {
          blobsLease.check()
          this.checkDirectory()
          lease.check()
          // Pi R7 P1 #1: Never publish a files-mode ledger into a directory that
          // contains a SQLite database or staging directory!
          assertNoSqliteFormatConflict(realDir)
          // Pi R6 #1: Verify on-disk CAS pre-image INSIDE .blobs-tx.lock BEFORE
          // staging or calling prepare() (writing PREPARED witness) so a lost race
          // against a winning public blob never leaves a stranded PREPARED witness.
          verifyPreImage()
          // DSH R10 P1 #1: Stage BOTH .transaction-graph-*.tmp (write + fsyncSync)
          // AND .workflow-ledgers-*.tmp BEFORE calling prepare() so ENOSPC/I/O
          // staging errors NEVER strand a committed ledger in PREPARED!
          stageTemporary()
          stagedManifest = stagePersistedLedgerManifestLocked(realDir, this.fileName)
          this.checkDirectory()
          lease.check()
          blobsLease.check()
          // DSH R9 #9: Register the store directory in a same-thread reentrant read
          // context while holding .blobs-tx.lock so synchronous prepare callbacks
          // calling adapter.evidence.verify('ledger', ref) never self-deadlock.
          runWithReentrantFilesReadContext(blobsLease.lockKey, runPrepare)
          this.checkDirectory()
          lease.check()
          blobsLease.check()
          // Re-verify no SQLite conflict and on-disk CAS pre-image AFTER prepare()
          // before publishing manifest reservation or graph file.
          assertNoSqliteFormatConflict(realDir)
          verifyPreImage()
          if (previous === null) {
            publishStagedLedgerManifestLocked(realDir, stagedManifest)
            this.checkDirectory()
            lease.check()
            blobsLease.check()
            try {
              publishExclusiveFile(temporary, this.file, {
                syncDir: syncDirectory,
                onPublished: () => {
                  temporary = null
                  temporaryIdentity = null
                  published = true
                  registerOpenedLedgerFile(this.file)
                  onPublished?.(copy(next))
                },
              })
            } catch (publishError) {
              if (publishError?.code === 'EEXIST') reject('CAS_CONFLICT')
              throw publishError
            }
          } else {
            publishStagedLedgerManifestLocked(realDir, stagedManifest)
            this.checkDirectory()
            lease.check()
            blobsLease.check()
            // One rename commits plan, state and events together; no separate stale snapshot.
            atomicRename(temporary, this.file)
            temporary = null
            temporaryIdentity = null
            published = true
            registerOpenedLedgerFile(this.file)
            onPublished?.(copy(next))
            syncDirectory(this.directory)
          }
        } catch (error) {
          publishThrew = true
          const cleanupErrors = []
          if (!published) {
            try { cleanupTemporary() } catch {}
            try { cleanupStagedLedgerManifestLocked(stagedManifest) } catch {}
            if (stagedManifest?.renamed) {
              try {
                restorePersistedLedgerManifestLocked(realDir, stagedManifest.priorRawBytes)
              } catch (restoreError) {
                blobsLease.markRollbackFailed()
                cleanupErrors.push(restoreError)
              }
            }
            if (prepareRan && onPrePublishAbort) {
              try {
                onPrePublishAbort(error)
              } catch (abortError) {
                cleanupErrors.push(abortError)
              }
            }
          }
          if (cleanupErrors.length > 0) {
            throw new AggregateError(
              [error, ...cleanupErrors],
              `Ledger pre-publish rollback failed with ${cleanupErrors.length} error(s): ${error?.message ?? String(error)}`,
            )
          }
          throw error
        } finally {
          try { cleanupStagedLedgerManifestLocked(stagedManifest) } catch {}
          releaseOrRetainPendingLease(
            this.#pendingReleaseLeases,
            blobsLease.lockPath,
            { release: () => blobsLease.release({ leaveOdd: blobsLease.isRollbackFailed() }) },
            { suppressThrow: publishThrew },
          )
        }
      } else {
        try {
          assertNoSqliteFormatConflict(this.directory)
          stageTemporary()
          this.checkDirectory()
          lease.check()
          runPrepare()
          this.checkDirectory()
          lease.check()
          assertNoSqliteFormatConflict(this.directory)
          // One rename commits plan, state and events together; no separate stale snapshot.
          atomicRename(temporary, this.file)
          temporary = null
          temporaryIdentity = null
          published = true
          // OC R8 #3: Notify caller IMMEDIATELY after atomicRename and BEFORE
          // syncDirectory so post-rename syncDirectory errors still run abort rollback.
          onPublished?.(copy(next))
          syncDirectory(this.directory)
        } catch (error) {
          if (!published) {
            try { cleanupTemporary() } catch {}
          }
          if (!published && prepareRan && onPrePublishAbort) {
            try {
              onPrePublishAbort(error)
            } catch (abortError) {
              throw new AggregateError(
                [error, abortError],
                `Ledger pre-publish rollback failed: ${error?.message ?? String(error)}`,
              )
            }
          }
          throw error
        }
      }
      const committed = copy(next)
      if (finalize) {
        const finalized = finalize(copy(committed))
        if (finalized && typeof finalized.then === 'function') {
          try { finalized.then(() => {}, () => {}) } catch {}
          reject('ASYNC_STORE_COMMIT_FINALIZATION')
        }
      }
      return committed
    } catch (error) {
      commitThrew = true
      throw error
    } finally {
      try {
        cleanupTemporary()
      } finally {
        releaseOrRetainPendingLease(
          this.#pendingReleaseLeases,
          this.lock,
          { release: () => lease.release() },
          { suppressThrow: commitThrew },
        )
      }
    }
  }
}
