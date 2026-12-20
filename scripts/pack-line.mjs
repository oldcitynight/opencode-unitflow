// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import path from 'node:path'
import os from 'node:os'
import { fileURLToPath } from 'node:url'
import { execFileSync } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { gunzipSync } from 'node:zlib'
import assert from 'node:assert/strict'
import manifest from '../package.json' with { type: 'json' }
import lines from '../compat/lines.json' with { type: 'json' }
import { compatibility, peerPackageForLine } from '../compat/opencode-shims.mjs'
import { syncDirectory } from '../platform/fs.mjs'
import { acquireFileLease } from '../platform/lease.mjs'

const root = fileURLToPath(new URL('../', import.meta.url))
const sleepBuffer = new Int32Array(new SharedArrayBuffer(4))
const utf8FatalDecoder = new TextDecoder('utf-8', { fatal: true })
const COMPAT_NAME = 'OPENCODE-COMPATIBILITY.json'
const SUMS_NAME = 'SHA256SUMS.json'
const TX_JOURNAL_NAME = '.pack-tx.json'
const TX_EPOCH_NAME = '.pack-tx.epoch'
const LOCK_FILE_NAME = '.pack-manifest.lock'
const LOCK_OWNER_NAME = '.pack-manifest.lock.owner'
const STAGE_DIR_PREFIX = '.pack-stage-'
const BACKUP_DIR_PREFIX = '.pack-backup-'
const RESTORE_TMP_PREFIX = '.pack-restore-'
const ARCHIVE_PREFIX = `${manifest.name}-`
const READ_ONLY_LOCK_ERRORS = new Set(['EROFS', 'EACCES', 'EPERM'])
const READONLY_SEQLOCK_MAX_ATTEMPTS = 5
const CORE_LINE_FIELDS = [
  'slot',
  'packageVersion',
  'minor',
  'era',
  'minimum',
  'verified',
  'patches',
  'features',
  'upstream',
  'peer',
  'protocol',
  'platforms',
]
const NODE_ESM_RUNTIME_CONDITIONS = new Set(['node', 'import', 'node-addons', 'module-sync', 'default'])
const OUTER_COMPAT_DIGEST_FIELDS = new Set(['size', 'sha256', 'sha512'])
const VALID_TAR_TYPE_FLAGS = new Set(['0', '\0', '1', '2', '5', 'g', 'x', 'L', 'K'])
const lineBySlot = new Map(lines.map(row => [row.slot, row]))
const json = (dir, name, data) => {
  const target = path.join(dir, name)
  fs.writeFileSync(target, JSON.stringify(data, null, 2) + '\n', { mode: 0o644 })
  if (process.platform !== 'win32') fs.chmodSync(target, 0o644)
}
const sum = bytes => createHash('sha256').update(bytes).digest('hex')
const sum512 = bytes => createHash('sha512').update(bytes).digest('hex')
const jsonBytes = data => Buffer.from(JSON.stringify(data, null, 2) + '\n', 'utf8')
const archiveName = row => `${manifest.name}-${row.packageVersion}.tgz`

function deepEqualJson(a, b) {
  if (a === b) return true
  if (a === null || b === null || typeof a !== typeof b) return false
  if (typeof a !== 'object') return false
  if (Array.isArray(a) !== Array.isArray(b)) return false
  if (Array.isArray(a)) {
    if (a.length !== b.length) return false
    for (let i = 0; i < a.length; i++) {
      if (!deepEqualJson(a[i], b[i])) return false
    }
    return true
  }
  const keysA = Object.keys(a)
  const keysB = Object.keys(b)
  if (keysA.length !== keysB.length) return false
  for (const key of keysA) {
    if (!Object.hasOwn(b, key) || !deepEqualJson(a[key], b[key])) return false
  }
  return true
}

function digestBytes(bytes) {
  return {
    size: bytes.byteLength,
    sha256: sum(bytes),
    sha512: sum512(bytes),
  }
}

function isSafeEntryName(name) {
  return (
    typeof name === 'string'
    && name.length > 0
    && name !== '.'
    && name !== '..'
    && path.basename(name) === name
    && !name.includes('/')
    && !name.includes('\\')
    && !name.includes('\0')
  )
}

function isSafeTargetName(name) {
  return (
    isSafeEntryName(name)
    && name !== TX_JOURNAL_NAME
    && name !== TX_EPOCH_NAME
    && !name.startsWith(LOCK_FILE_NAME)
    && !name.startsWith(STAGE_DIR_PREFIX)
    && !name.startsWith(BACKUP_DIR_PREFIX)
    && !name.startsWith(RESTORE_TMP_PREFIX)
  )
}

function statPathOrNull(target, { followSymlinks = false } = {}) {
  try {
    return followSymlinks ? fs.statSync(target) : fs.lstatSync(target)
  } catch (error) {
    if (error?.code === 'ENOENT') return null
    throw error
  }
}

function mkdirNormalizedSync(dir, mode = 0o755, { recursive = true } = {}) {
  const resolved = path.resolve(dir)
  if (!recursive) {
    fs.mkdirSync(resolved, { mode })
    if (process.platform !== 'win32') {
      fs.chmodSync(resolved, mode)
    }
    return resolved
  }
  const missing = []
  let cur = resolved
  while (true) {
    const st = statPathOrNull(cur, { followSymlinks: true })
    if (st) {
      if (!st.isDirectory()) {
        fs.mkdirSync(cur, { mode })
      }
      break
    }
    missing.push(cur)
    const parent = path.dirname(cur)
    if (parent === cur) break
    cur = parent
  }
  for (let i = missing.length - 1; i >= 0; i--) {
    const part = missing[i]
    try {
      fs.mkdirSync(part, { mode })
    } catch (err) {
      if (err?.code === 'EEXIST') {
        const st = statPathOrNull(part, { followSymlinks: true })
        if (st?.isDirectory()) continue
      }
      throw err
    }
    if (process.platform !== 'win32') {
      fs.chmodSync(part, mode)
    }
  }
  return resolved
}

function mkdtempNormalizedSync(prefix, mode = 0o700) {
  const dir = fs.mkdtempSync(prefix)
  if (process.platform !== 'win32') {
    fs.chmodSync(dir, mode)
  }
  return dir
}

function copyTreeNormalizedSync(src, dst) {
  const st = fs.lstatSync(src)
  if (st.isSymbolicLink()) {
    mkdirNormalizedSync(path.dirname(dst), 0o755)
    fs.symlinkSync(fs.readlinkSync(src), dst)
    return
  }
  if (st.isDirectory()) {
    mkdirNormalizedSync(dst, 0o755)
    for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
      copyTreeNormalizedSync(path.join(src, entry.name), path.join(dst, entry.name))
    }
    return
  }
  mkdirNormalizedSync(path.dirname(dst), 0o755)
  fs.copyFileSync(src, dst)
  if (process.platform !== 'win32') {
    fs.chmodSync(dst, (st.mode & 0o100) !== 0 ? 0o755 : 0o644)
  }
}

function execWithNormalizedUmaskSync(cmd, args, options) {
  if (process.platform !== 'win32') {
    return execFileSync('/bin/sh', ['-c', 'umask 022 && exec "$@"', '--', cmd, ...args], options)
  }
  return execFileSync(cmd, args, options)
}

function statManifestSnapshot(filePath) {
  try {
    const st = fs.statSync(filePath, { bigint: true })
    return {
      exists: true,
      dev: st.dev,
      ino: st.ino,
      mtimeNs: st.mtimeNs,
      size: st.size,
    }
  } catch (error) {
    if (error?.code === 'ENOENT') {
      return { exists: false, dev: null, ino: null, mtimeNs: null, size: null }
    }
    throw error
  }
}

function manifestSnapshotEquals(a, b) {
  return (
    a.exists === b.exists
    && a.dev === b.dev
    && a.ino === b.ino
    && a.mtimeNs === b.mtimeNs
    && a.size === b.size
  )
}

function readPackEpochSnapshot(out, { corruptCode = 'PACK_LOCK_BUSY' } = {}) {
  const epochPath = path.join(out, TX_EPOCH_NAME)
  let lstat
  try {
    lstat = fs.lstatSync(epochPath, { bigint: true })
  } catch (error) {
    if (error?.code === 'ENOENT') {
      return { exists: false, changed: false, dev: null, ino: null, raw: null, data: null }
    }
    throw error
  }
  if (lstat.isSymbolicLink() || !lstat.isFile()) {
    throw Object.assign(
      new Error(`Invalid pack epoch sentinel: ${TX_EPOCH_NAME} is not a regular file`),
      { code: corruptCode, file: TX_EPOCH_NAME },
    )
  }
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0)
  let fd
  let fstat
  let raw
  try {
    fd = fs.openSync(epochPath, flags)
    fstat = fs.fstatSync(fd, { bigint: true })
    if (!fstat.isFile() || fstat.dev !== lstat.dev || fstat.ino !== lstat.ino) {
      return { exists: true, changed: true, dev: fstat.dev, ino: fstat.ino, raw: null, data: null }
    }
    raw = fs.readFileSync(fd, 'utf8')
  } catch (error) {
    if (error?.code === 'ENOENT') {
      return { exists: true, changed: true, dev: null, ino: null, raw: null, data: null }
    }
    if (error?.code === 'ELOOP') {
      throw Object.assign(
        new Error(`Invalid pack epoch sentinel: ${TX_EPOCH_NAME} is a symlink`),
        { code: corruptCode, file: TX_EPOCH_NAME, cause: error },
      )
    }
    throw error
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd) } catch {}
    }
  }
  let data
  try {
    data = JSON.parse(raw)
  } catch (parseErr) {
    throw Object.assign(
      new Error(`Corrupt pack epoch sentinel JSON in ${TX_EPOCH_NAME}: ${parseErr?.message ?? parseErr}`),
      { code: corruptCode, file: TX_EPOCH_NAME, cause: parseErr },
    )
  }
  if (
    !data || typeof data !== 'object' || Array.isArray(data)
    || !Number.isSafeInteger(data.seq) || data.seq < 0
    || typeof data.txId !== 'string' || !/^[a-zA-Z0-9_-]+$/.test(data.txId)
  ) {
    throw Object.assign(
      new Error(`Invalid pack epoch sentinel payload in ${TX_EPOCH_NAME}`),
      { code: corruptCode, file: TX_EPOCH_NAME },
    )
  }
  return {
    exists: true,
    changed: false,
    dev: fstat.dev,
    ino: fstat.ino,
    raw,
    data,
  }
}

function epochSnapshotEquals(a, b) {
  if (a.changed || b.changed) return false
  if (a.exists !== b.exists) return false
  if (!a.exists) return true
  return (
    a.dev === b.dev
    && a.ino === b.ino
    && a.raw === b.raw
    && a.data?.seq === b.data?.seq
    && a.data?.txId === b.data?.txId
  )
}

function writePackEpochAtomic(out, seq, txId, { onRenamed } = {}) {
  const epochPath = path.join(out, TX_EPOCH_NAME)
  const st = statPathOrNull(epochPath, { followSymlinks: false })
  if (st !== null && (st.isSymbolicLink() || !st.isFile())) {
    throw Object.assign(
      new Error(`Invalid pack epoch sentinel: ${TX_EPOCH_NAME} is not a regular file`),
      { code: 'PACK_WAL_CORRUPT', file: TX_EPOCH_NAME },
    )
  }
  writeFileAtomic(epochPath, jsonBytes({ seq, txId }), { onRenamed })
}

function beginPackEpoch(out, txId, { onRenamed } = {}) {
  const current = readPackEpochSnapshot(out, { corruptCode: 'PACK_WAL_CORRUPT' })
  let oddSeq = 1
  if (current.exists && current.data) {
    oddSeq = current.data.seq % 2 === 0 ? current.data.seq + 1 : current.data.seq + 2
  }
  writePackEpochAtomic(out, oddSeq, txId, {
    onRenamed: typeof onRenamed === 'function' ? () => onRenamed(oddSeq) : undefined,
  })
  return oddSeq
}

function endPackEpoch(out, oddSeq, txId, { onRenamed } = {}) {
  writePackEpochAtomic(out, oddSeq + 1, txId, { onRenamed })
}

function readJsonFileOrAbsent(filePath) {
  let raw
  try {
    raw = fs.readFileSync(filePath, 'utf8')
  } catch (error) {
    if (error?.code === 'ENOENT') return { exists: false, data: undefined }
    throw error
  }
  try {
    return { exists: true, data: JSON.parse(raw) }
  } catch (parseErr) {
    throw Object.assign(
      new Error(`Invalid JSON in ${path.basename(filePath)}: ${parseErr?.message ?? parseErr}`),
      { code: 'PACK_INTEGRITY_MISMATCH', file: path.basename(filePath), cause: parseErr },
    )
  }
}

function readWalIfExists(txPath) {
  let lstat
  try {
    lstat = fs.lstatSync(txPath)
  } catch (error) {
    if (error?.code === 'ENOENT') return { exists: false, tx: null }
    throw error
  }
  if (lstat.isSymbolicLink() || !lstat.isFile()) {
    throw Object.assign(
      new Error(`Invalid pack transaction journal: ${TX_JOURNAL_NAME} is not a regular file`),
      { code: 'PACK_WAL_CORRUPT' },
    )
  }
  const raw = fs.readFileSync(txPath, 'utf8')
  let parsed
  try {
    parsed = JSON.parse(raw)
  } catch (parseErr) {
    throw Object.assign(
      new Error(`Invalid pack transaction journal JSON: ${parseErr?.message ?? parseErr}`),
      { code: 'PACK_WAL_CORRUPT', cause: parseErr },
    )
  }
  validateTxJournal(parsed)
  return { exists: true, tx: parsed }
}

function existingArchiveKind(out, file) {
  if (!isSafeEntryName(file)) return 'invalid'
  const fullPath = path.join(out, file)
  const lstat = statPathOrNull(fullPath, { followSymlinks: false })
  if (!lstat) return 'absent'
  if (lstat.isSymbolicLink()) return 'symlink'
  const stat = statPathOrNull(fullPath, { followSymlinks: true })
  return stat?.isFile() ? 'file' : 'other'
}

function readRegularFileWithDigest(filePath) {
  const lstat = statPathOrNull(filePath, { followSymlinks: false })
  if (!lstat || lstat.isSymbolicLink() || !lstat.isFile()) return null
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0)
  let fd
  try {
    fd = fs.openSync(filePath, flags)
    const stat = fs.fstatSync(fd)
    if (!stat.isFile() || stat.dev !== lstat.dev || stat.ino !== lstat.ino) return null
    const bytes = fs.readFileSync(fd)
    return { bytes, mode: stat.mode & 0o7777, ...digestBytes(bytes) }
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ELOOP') return null
    throw error
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd) } catch {}
    }
  }
}

function matchesDigest(record, expected) {
  if (!record || !expected) return false
  if (typeof expected.sha256 !== 'string' || !expected.sha256 || record.sha256 !== expected.sha256) return false
  if (!Number.isSafeInteger(expected.size) || record.size !== expected.size) return false
  if (expected.sha512 !== undefined && record.sha512 !== expected.sha512) return false
  return true
}

function writeFileExclusiveFsync(target, bytes, { mode = 0o600 } = {}) {
  const effectiveMode = mode ?? 0o600
  const fd = fs.openSync(target, 'wx', 0o600)
  let completed = false
  try {
    try {
      fs.writeFileSync(fd, bytes)
      // [OC R10 #17] Always normalize file mode via fchmodSync BEFORE closing
      // so restrictive umasks (e.g. 0400 stripping owner-read) never create
      // unreadable staged/backup files.
      if (process.platform !== 'win32') {
        fs.fchmodSync(fd, effectiveMode)
      }
      fs.fsyncSync(fd)
    } finally {
      fs.closeSync(fd)
    }
    completed = true
  } finally {
    if (!completed) {
      try { fs.unlinkSync(target) } catch {}
    }
  }
}

function writeFileAtomic(target, bytes, { mode = 0o600, onRenamed } = {}) {
  const effectiveMode = mode ?? 0o600
  const tmp = path.join(path.dirname(target), `.${path.basename(target)}.${process.pid}.${randomUUID()}.tmp`)
  const fd = fs.openSync(tmp, 'wx', 0o600)
  let renamed = false
  try {
    try {
      fs.writeFileSync(fd, bytes)
      // Apply full POSIX mode bits (including setuid/setgid/sticky) AFTER write
      // so kernel write-privilege clearing does not strip special bits and
      // restrictive umasks (e.g. 0400) never create unreadable WAL/epoch/target
      // files — without ever mutating process.umask().
      if (process.platform !== 'win32') {
        fs.fchmodSync(fd, effectiveMode)
      }
      fs.fsyncSync(fd)
    } finally {
      fs.closeSync(fd)
    }
    fs.renameSync(tmp, target)
    renamed = true
    if (typeof onRenamed === 'function') {
      onRenamed()
    }
  } finally {
    if (!renamed) {
      try { fs.rmSync(tmp, { force: true }) } catch {}
    }
  }
}

function restoreSymlinkAtomic(target, linkTarget, txId) {
  const current = statPathOrNull(target, { followSymlinks: false })
  if (current?.isSymbolicLink()) {
    try {
      if (fs.readlinkSync(target) === linkTarget) return
    } catch (err) {
      if (err?.code !== 'ENOENT') throw err
    }
  }
  const tmpLink = path.join(path.dirname(target), `${RESTORE_TMP_PREFIX}${txId}.${process.pid}.${randomUUID()}.tmp`)
  let renamed = false
  try {
    fs.symlinkSync(linkTarget, tmpLink)
    try {
      fs.renameSync(tmpLink, target)
      renamed = true
    } catch (renameErr) {
      if (process.platform === 'win32' && ['EPERM', 'EEXIST', 'EACCES'].includes(renameErr?.code)) {
        fs.rmSync(target, { force: true })
        fs.symlinkSync(linkTarget, target)
        return
      }
      throw renameErr
    }
  } finally {
    if (!renamed) {
      try { fs.unlinkSync(tmpLink) } catch {}
    }
  }
}

function validateTxJournal(tx) {
  const invalid = detail => Object.assign(new Error(`Invalid pack transaction journal: ${detail}`), { code: 'PACK_WAL_CORRUPT' })
  if (!tx || typeof tx !== 'object' || Array.isArray(tx)) throw invalid('root')
  if (tx.version !== 1) throw invalid('version')
  if (typeof tx.txId !== 'string' || !/^[a-zA-Z0-9_-]+$/.test(tx.txId)) throw invalid('txId')
  if (!['STAGING', 'PREPARING', 'COMMITTING', 'COMMITTED', 'ABORTING', 'ABORTED'].includes(tx.phase)) throw invalid('phase')
  const expectedStageDir = `${STAGE_DIR_PREFIX}${tx.txId}`
  const expectedBackupDir = `${BACKUP_DIR_PREFIX}${tx.txId}`
  if (!isSafeEntryName(tx.stageDir) || tx.stageDir !== expectedStageDir) throw invalid('stageDir')
  if (!isSafeEntryName(tx.backupDir) || tx.backupDir !== expectedBackupDir) throw invalid('backupDir')
  if (!Array.isArray(tx.entries)) throw invalid('entries')
  if (tx.phase === 'STAGING') {
    if (tx.entries.length !== 0) throw invalid('staging entries must be empty')
    return
  }
  if (tx.entries.length === 0) throw invalid('entries')
  const seenTargets = new Set()
  const seenBackupNames = new Set()
  const caseInsensitive = process.platform === 'win32' || process.platform === 'darwin'
  for (const entry of tx.entries) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) throw invalid('entry')
    if (!isSafeTargetName(entry.name)) throw invalid('entry.name')
    const targetKey = caseInsensitive ? entry.name.toLowerCase() : entry.name
    if (seenTargets.has(targetKey)) throw invalid('duplicate entry.name')
    seenTargets.add(targetKey)
    if (typeof entry.stagedSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(entry.stagedSha256)) throw invalid('entry.stagedSha256')
    if (entry.stagedSha512 !== undefined && (typeof entry.stagedSha512 !== 'string' || !/^[a-f0-9]{128}$/.test(entry.stagedSha512))) {
      throw invalid('entry.stagedSha512')
    }
    if (!Number.isSafeInteger(entry.stagedSize) || entry.stagedSize < 0) {
      throw invalid('entry.stagedSize')
    }
    const pre = entry.preImage
    if (!pre || typeof pre !== 'object' || Array.isArray(pre)) throw invalid('entry.preImage')
    if (Object.hasOwn(entry, 'prior') && entry.prior !== undefined && !deepEqualJson(entry.prior, pre)) {
      throw invalid('entry.prior')
    }
    if (pre.kind === 'absent') continue
    if (pre.kind === 'symlink') {
      if (typeof pre.target !== 'string' || pre.target.length === 0 || pre.target.includes('\0')) throw invalid('entry.preImage.target')
      continue
    }
    if (pre.kind === 'file') {
      if (!isSafeEntryName(pre.backupName)) throw invalid('entry.preImage.backupName')
      const backupKey = caseInsensitive ? pre.backupName.toLowerCase() : pre.backupName
      if (seenBackupNames.has(backupKey)) throw invalid('duplicate entry.preImage.backupName')
      seenBackupNames.add(backupKey)
      if (typeof pre.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(pre.sha256)) throw invalid('entry.preImage.sha256')
      if (pre.sha512 !== undefined && (typeof pre.sha512 !== 'string' || !/^[a-f0-9]{128}$/.test(pre.sha512))) {
        throw invalid('entry.preImage.sha512')
      }
      if (!Number.isSafeInteger(pre.size) || pre.size < 0) {
        throw invalid('entry.preImage.size')
      }
      if (pre.mode !== undefined && (!Number.isSafeInteger(pre.mode) || pre.mode < 0 || pre.mode > 0o7777)) {
        throw invalid('entry.preImage.mode')
      }
      continue
    }
    throw invalid('entry.preImage.kind')
  }
}

function assertSafeWalDirectory(out, dirName, label) {
  const dirPath = path.join(out, dirName)
  const st = statPathOrNull(dirPath, { followSymlinks: false })
  if (st !== null && (st.isSymbolicLink() || !st.isDirectory())) {
    throw Object.assign(
      new Error(`Invalid pack WAL ${label} (not a real directory): ${dirName}`),
      { code: 'PACK_WAL_CORRUPT', dir: dirName },
    )
  }
  return { dirPath, exists: st !== null }
}

function cleanupWalEntries(out, tx, { finalizeEpoch = null } = {}) {
  const txPath = path.join(out, TX_JOURNAL_NAME)
  const backup = assertSafeWalDirectory(out, tx.backupDir, 'backupDir')
  const stage = assertSafeWalDirectory(out, tx.stageDir, 'stageDir')
  // Step (2): Remove backupDir & stageDir and durably sync out/ FIRST.
  // If removal fails (e.g. EBUSY), do NOT unlink .pack-tx.json so the
  // COMMITTED/ABORTED WAL remains on disk for clean retry on next recovery.
  if (backup.exists) fs.rmSync(backup.dirPath, { recursive: true, force: true })
  if (stage.exists) fs.rmSync(stage.dirPath, { recursive: true, force: true })
  if (
    statPathOrNull(backup.dirPath, { followSymlinks: false }) !== null
    || statPathOrNull(stage.dirPath, { followSymlinks: false }) !== null
  ) {
    throw Object.assign(
      new Error(`Pack WAL cleanup incomplete for transaction ${tx.txId}`),
      { code: 'EBUSY', txId: tx.txId },
    )
  }
  syncDirectory(out)
  // Step (3): ONLY after backupDir & stageDir are completely gone and synced,
  // unlink .pack-tx.json, finalize .pack-tx.epoch to EVEN (when active), and sync out/.
  fs.rmSync(txPath, { force: true })
  if (finalizeEpoch) {
    endPackEpoch(out, finalizeEpoch.oddSeq, finalizeEpoch.txId)
  }
  syncDirectory(out)
}

function rollbackTransaction(out, tx, { finalizeEpoch = null } = {}) {
  const backupDir = path.join(out, tx.backupDir)
  const txPath = path.join(out, TX_JOURNAL_NAME)

  // Verify EVERY backup pre-image (regular non-symlink file, byte length, sha256,
  // and sha512 if recorded) BEFORE mutating any published target or removing WAL.
  const hasFilePreImages = tx.entries.some(entry => entry.preImage.kind === 'file')
  if (hasFilePreImages) {
    const backupDirStat = statPathOrNull(backupDir, { followSymlinks: false })
    if (!backupDirStat || backupDirStat.isSymbolicLink() || !backupDirStat.isDirectory()) {
      throw Object.assign(
        new Error(`Pack rollback backup directory missing or unsafe: ${tx.backupDir}`),
        { code: 'PACK_WAL_CORRUPT', backupDir: tx.backupDir },
      )
    }
  }
  const backupBytesByName = new Map()
  for (const entry of tx.entries) {
    if (entry.preImage.kind !== 'file') continue
    const expectedPre = {
      sha256: entry.preImage.sha256,
      sha512: entry.preImage.sha512,
      size: entry.preImage.size,
    }
    const backupPath = path.join(backupDir, entry.preImage.backupName)
    const backup = readRegularFileWithDigest(backupPath)
    if (!matchesDigest(backup, expectedPre)) {
      throw Object.assign(
        new Error(`Pack rollback backup missing, symlinked, or corrupted for ${entry.name}`),
        { code: 'PACK_WAL_CORRUPT', file: entry.name },
      )
    }
    backupBytesByName.set(entry.name, backup.bytes)
  }

  let effectiveFinalizeEpoch = finalizeEpoch
  const rollbackErrors = []
  if (!effectiveFinalizeEpoch) {
    let epochOpened = false
    try {
      beginPackEpoch(out, tx.txId, {
        onRenamed: oddSeq => {
          epochOpened = true
          effectiveFinalizeEpoch = { oddSeq, txId: tx.txId }
        },
      })
      syncDirectory(out)
    } catch (epochErr) {
      if (epochOpened && effectiveFinalizeEpoch) {
        try {
          endPackEpoch(out, effectiveFinalizeEpoch.oddSeq, effectiveFinalizeEpoch.txId)
          syncDirectory(out)
        } catch {}
      }
      rollbackErrors.push(epochErr)
      return rollbackErrors
    }
  }
  for (let i = tx.entries.length - 1; i >= 0; i--) {
    const entry = tx.entries[i]
    const targetPath = path.join(out, entry.name)
    try {
      if (entry.preImage.kind === 'file') {
        const expectedPre = {
          sha256: entry.preImage.sha256,
          sha512: entry.preImage.sha512,
          size: entry.preImage.size,
        }
        const expectedMode = entry.preImage.mode
        const current = readRegularFileWithDigest(targetPath)
        if (!matchesDigest(current, expectedPre)) {
          // Always restore via atomic sibling temp + write + fchmod + fsync + rename; NEVER truncate target with 'w'.
          writeFileAtomic(targetPath, backupBytesByName.get(entry.name), { mode: expectedMode })
        } else if (process.platform !== 'win32' && expectedMode !== undefined && current.mode !== expectedMode) {
          fs.chmodSync(targetPath, expectedMode)
        }
      } else if (entry.preImage.kind === 'symlink') {
        restoreSymlinkAtomic(targetPath, entry.preImage.target, tx.txId)
      } else if (entry.preImage.kind === 'absent') {
        const current = statPathOrNull(targetPath, { followSymlinks: false })
        if (current) fs.unlinkSync(targetPath)
      }
    } catch (rbErr) {
      rollbackErrors.push(rbErr)
    }
  }

  if (rollbackErrors.length === 0) {
    try { syncDirectory(out) } catch (syncErr) { rollbackErrors.push(syncErr) }
  }

  // Only remove the durable WAL journal and backup/stage directories once rollback
  // has completely succeeded and synced. Persist ABORTED before deleting backupDir
  // so a crash during cleanup remains idempotent without requiring backup files.
  if (rollbackErrors.length === 0) {
    try {
      writeFileAtomic(txPath, jsonBytes({ ...tx, phase: 'ABORTED' }))
      syncDirectory(out)
    } catch (abortDoneErr) {
      rollbackErrors.push(abortDoneErr)
    }
  }

  if (rollbackErrors.length === 0) {
    try {
      cleanupWalEntries(out, tx, { finalizeEpoch: effectiveFinalizeEpoch })
    } catch (cleanupErr) {
      rollbackErrors.push(cleanupErr)
    }
  }

  return rollbackErrors
}

const ORPHAN_TX_DIR_RE = /^\.pack-(?:stage|backup)-[a-f0-9]{32}$/

function sweepOrphanPackDirsUnlocked(out) {
  const removed = []
  let entries
  try {
    entries = fs.readdirSync(out)
  } catch (error) {
    if (error?.code === 'ENOENT') return removed
    throw error
  }
  for (const name of entries) {
    // Only sweep exact publisher-generated txId directories (.pack-stage-<32hex>
    // / .pack-backup-<32hex>), preserving unrelated loose-pattern entries ([Pi R5 #2]).
    if (!ORPHAN_TX_DIR_RE.test(name)) continue
    const fullPath = path.join(out, name)
    const st = statPathOrNull(fullPath, { followSymlinks: false })
    if (!st) continue
    // NEVER follow or delete symlinks or non-directory entries.
    if (st.isSymbolicLink() || !st.isDirectory()) continue
    fs.rmSync(fullPath, { recursive: true, force: true })
    if (statPathOrNull(fullPath, { followSymlinks: false }) !== null) {
      throw Object.assign(
        new Error(`Failed to remove orphan pack directory: ${name}`),
        { code: 'EBUSY', file: name },
      )
    }
    removed.push(name)
  }
  if (removed.length > 0) {
    removed.sort()
    syncDirectory(out)
  }
  return removed
}

function recoverPackPublicationUnlocked(out, { readOnly = false } = {}) {
  const txPath = path.join(out, TX_JOURNAL_NAME)
  const wal = readWalIfExists(txPath)
  if (!wal.exists) {
    // No WAL present: stay 100% read-only on read-only distributions.
    // When holding the exclusive write lock, heal any stranded ODD
    // .pack-tx.epoch AND sweep any untracked orphan .pack-stage-* /
    // .pack-backup-* directories left by a crash before WAL creation.
    if (!readOnly) {
      const curEpoch = readPackEpochSnapshot(out, { corruptCode: 'PACK_WAL_CORRUPT' })
      if (curEpoch.exists && curEpoch.data && (curEpoch.data.seq % 2 !== 0)) {
        endPackEpoch(out, curEpoch.data.seq, curEpoch.data.txId)
        syncDirectory(out)
      }
      const removed = sweepOrphanPackDirsUnlocked(out)
      if (removed.length > 0) {
        return { status: 'recovered', action: 'cleaned_orphans', removed }
      }
    }
    return { status: 'clean', action: 'none' }
  }
  const tx = wal.tx
  const stageDir = path.join(out, tx.stageDir)

  if (tx.phase === 'STAGING') {
    syncDirectory(out)
    const curEpoch = readPackEpochSnapshot(out, { corruptCode: 'PACK_WAL_CORRUPT' })
    const finalizeEpoch = curEpoch.exists && curEpoch.data && (curEpoch.data.seq % 2 !== 0)
      ? { oddSeq: curEpoch.data.seq, txId: tx.txId }
      : null
    cleanupWalEntries(out, tx, { finalizeEpoch })
    const orphans = sweepOrphanPackDirsUnlocked(out)
    return {
      status: 'recovered',
      action: 'cleaned_staging',
      txId: tx.txId,
      ...(orphans.length > 0 ? { removed: orphans } : {}),
    }
  }

  if (tx.phase === 'COMMITTED') {
    // [DSH R10 P1 #6] Prove the COMMITTED WAL entry is durable on disk BEFORE
    // deleting backupDir or stageDir!
    syncDirectory(out)
    const curEpoch = readPackEpochSnapshot(out, { corruptCode: 'PACK_WAL_CORRUPT' })
    const finalizeEpoch = curEpoch.exists && curEpoch.data && (curEpoch.data.seq % 2 !== 0)
      ? { oddSeq: curEpoch.data.seq, txId: tx.txId }
      : null
    cleanupWalEntries(out, tx, { finalizeEpoch })
    sweepOrphanPackDirsUnlocked(out)
    return { status: 'recovered', action: 'cleaned_committed', txId: tx.txId }
  }

  if (tx.phase === 'ABORTED') {
    syncDirectory(out)
    const curEpoch = readPackEpochSnapshot(out, { corruptCode: 'PACK_WAL_CORRUPT' })
    const finalizeEpoch = curEpoch.exists && curEpoch.data && (curEpoch.data.seq % 2 !== 0)
      ? { oddSeq: curEpoch.data.seq, txId: tx.txId }
      : null
    cleanupWalEntries(out, tx, { finalizeEpoch })
    sweepOrphanPackDirsUnlocked(out)
    return { status: 'recovered', action: 'rolled_back', txId: tx.txId }
  }

  if (tx.phase === 'COMMITTING') {
    let canRollForward = true
    const pendingRenames = []
    let stageDirChecked = false
    for (const entry of tx.entries) {
      const expectedStaged = {
        sha256: entry.stagedSha256,
        sha512: entry.stagedSha512,
        size: entry.stagedSize,
      }
      const targetPath = path.join(out, entry.name)
      const current = readRegularFileWithDigest(targetPath)
      if (matchesDigest(current, expectedStaged)) continue
      if (!stageDirChecked) {
        stageDirChecked = true
        const stageDirStat = statPathOrNull(stageDir, { followSymlinks: false })
        if (!stageDirStat || stageDirStat.isSymbolicLink() || !stageDirStat.isDirectory()) {
          canRollForward = false
          break
        }
      }
      const stagedPath = path.join(stageDir, entry.name)
      const staged = readRegularFileWithDigest(stagedPath)
      if (matchesDigest(staged, expectedStaged)) {
        pendingRenames.push({ stagedPath, targetPath })
        continue
      }
      canRollForward = false
      break
    }

    if (canRollForward) {
      let epochOpened = false
      let finalizeEpoch = null
      let commitFinalized = false
      try {
        beginPackEpoch(out, tx.txId, {
          onRenamed: oddSeq => {
            epochOpened = true
            finalizeEpoch = { oddSeq, txId: tx.txId }
          },
        })
        syncDirectory(out)
        for (const { stagedPath, targetPath } of pendingRenames) {
          fs.renameSync(stagedPath, targetPath)
        }
        for (const entry of tx.entries) {
          const expectedStaged = {
            sha256: entry.stagedSha256,
            sha512: entry.stagedSha512,
            size: entry.stagedSize,
          }
          const current = readRegularFileWithDigest(path.join(out, entry.name))
          if (!matchesDigest(current, expectedStaged)) {
            throw Object.assign(
              new Error(`Roll-forward verification failed for ${entry.name}`),
              { code: 'PACK_WAL_CORRUPT', file: entry.name },
            )
          }
        }
        syncDirectory(out)
        commitFinalized = true
      } catch (rfErr) {
        if (!commitFinalized) {
          try {
            writeFileAtomic(txPath, jsonBytes({ ...tx, phase: 'ABORTING' }))
            syncDirectory(out)
          } catch {}
          const rbErrors = rollbackTransaction(out, tx, { finalizeEpoch: epochOpened ? finalizeEpoch : null })
          if (rbErrors.length) {
            rfErr.rollbackErrors = rbErrors
            throw rfErr
          }
          sweepOrphanPackDirsUnlocked(out)
          return { status: 'recovered', action: 'rolled_back', txId: tx.txId }
        }
        throw rfErr
      }

      writeFileAtomic(txPath, jsonBytes({ ...tx, phase: 'COMMITTED' }))
      syncDirectory(out)
      cleanupWalEntries(out, tx, { finalizeEpoch })
      sweepOrphanPackDirsUnlocked(out)
      return { status: 'recovered', action: 'rolled_forward', txId: tx.txId }
    }

    writeFileAtomic(txPath, jsonBytes({ ...tx, phase: 'ABORTING' }))
    syncDirectory(out)
  }

  const rbErrors = rollbackTransaction(out, tx)
  if (rbErrors.length) {
    throw Object.assign(new Error('Pack publication rollback recovery failed'), {
      code: 'PACK_RECOVERY_FAILED',
      rollbackErrors: rbErrors,
    })
  }
  sweepOrphanPackDirsUnlocked(out)
  return { status: 'recovered', action: 'rolled_back', txId: tx.txId }
}

function assertReadOnlyPackQuiescent(out, lockErr) {
  const txPath = path.join(out, TX_JOURNAL_NAME)
  const txStat = statPathOrNull(txPath, { followSymlinks: false })
  if (txStat !== null) {
    readWalIfExists(txPath)
    throw Object.assign(
      new Error(`Pending ${TX_JOURNAL_NAME} cannot be recovered on read-only distribution: ${out}`),
      { code: 'PACK_READONLY_RECOVERY_REQUIRED', file: TX_JOURNAL_NAME, cause: lockErr },
    )
  }
  const ownerPath = path.join(out, LOCK_OWNER_NAME)
  const ownerStat = statPathOrNull(ownerPath, { followSymlinks: false })
  if (ownerStat !== null) {
    throw Object.assign(
      new Error(`Active lock sentinel ${LOCK_OWNER_NAME} present in read-only distribution: ${out}`),
      { code: 'PACK_LOCK_BUSY', file: LOCK_OWNER_NAME, cause: lockErr },
    )
  }
  const epoch = readPackEpochSnapshot(out, { corruptCode: 'PACK_LOCK_BUSY' })
  if (epoch.changed || (epoch.exists && epoch.data.seq % 2 !== 0)) {
    throw Object.assign(
      new Error(`Active pack publication epoch (${TX_EPOCH_NAME}) in progress in read-only distribution: ${out}`),
      { code: 'PACK_LOCK_BUSY', file: TX_EPOCH_NAME, cause: lockErr },
    )
  }
}

const pendingPackLeaseReleases = new Map()

function normalizePackLockKey(lockFile) {
  const dir = path.dirname(lockFile)
  const base = path.basename(lockFile)
  try {
    return path.join(fs.realpathSync(dir), base)
  } catch {
    return path.resolve(lockFile)
  }
}

function retainPendingPackLease(lockKey, lease) {
  if (!lease) return
  let pending = pendingPackLeaseReleases.get(lockKey)
  if (!pending) {
    pending = new Set()
    pendingPackLeaseReleases.set(lockKey, pending)
  }
  pending.add(lease)
}

// [Pi R16 #11] Drain any previously retained pack lock leases whose release()
// threw a transient error (e.g. EIO unlinking .pack-manifest.lock.owner) before
// acquiring a new lock, so a one-shot release EIO never strands subsequent
// healthy reads/publishes in PACK_MANIFEST_LOCK_HELD / PACK_LOCK_BUSY.
function drainPendingPackLeases(lockKey, { allowReadOnly = false } = {}) {
  const pending = pendingPackLeaseReleases.get(lockKey)
  if (!pending || pending.size === 0) return
  for (const pendingLease of [...pending]) {
    try {
      pendingLease.release()
      pending.delete(pendingLease)
    } catch (error) {
      if (allowReadOnly && READ_ONLY_LOCK_ERRORS.has(error?.code)) {
        return
      }
      throw error
    }
  }
  if (pending.size === 0) {
    pendingPackLeaseReleases.delete(lockKey)
  }
}

function withPackManifestLock(out, fn, { timeoutMs = 30_000, retryDelayMs = 20, allowReadOnly = false, manageReadOnly = false } = {}) {
  const lockFile = path.join(out, LOCK_FILE_NAME)
  const lockKey = normalizePackLockKey(lockFile)
  drainPendingPackLeases(lockKey, { allowReadOnly })
  const deadline = Date.now() + timeoutMs
  let lease = null
  let readOnlyLockErr = null
  for (let attempt = 0; ; attempt++) {
    try {
      lease = acquireFileLease(lockFile, { busy: 'PACK_MANIFEST_LOCK_HELD' })
      break
    } catch (error) {
      if (allowReadOnly && READ_ONLY_LOCK_ERRORS.has(error?.code)) {
        readOnlyLockErr = error
        break
      }
      if (error?.code !== 'PACK_MANIFEST_LOCK_HELD' || Date.now() >= deadline) throw error
      const delay = Math.min(100, retryDelayMs + attempt * 5) + Math.floor(Math.random() * 15)
      Atomics.wait(sleepBuffer, 0, 0, Math.min(delay, Math.max(1, deadline - Date.now())))
    }
  }
  if (readOnlyLockErr) {
    if (manageReadOnly) {
      return fn(null, readOnlyLockErr)
    }
    assertReadOnlyPackQuiescent(out, readOnlyLockErr)
    const result = fn(null, readOnlyLockErr)
    assertReadOnlyPackQuiescent(out, readOnlyLockErr)
    return result
  }
  try {
    return fn(lease, null)
  } finally {
    try {
      lease.release()
    } catch (releaseErr) {
      retainPendingPackLease(lockKey, lease)
      throw releaseErr
    }
  }
}

export function recoverPackPublication(outDir, { alreadyLocked = false } = {}) {
  if (!outDir) return { status: 'clean', action: 'none' }
  const dirStat = statPathOrNull(outDir, { followSymlinks: true })
  if (!dirStat) return { status: 'clean', action: 'none' }
  if (!dirStat.isDirectory()) {
    throw Object.assign(new Error(`Pack output path is not a directory: ${outDir}`), { code: 'ENOTDIR' })
  }
  if (alreadyLocked) return recoverPackPublicationUnlocked(outDir, { readOnly: false })
  return withPackManifestLock(
    outDir,
    lease => recoverPackPublicationUnlocked(outDir, { readOnly: lease === null }),
    { allowReadOnly: true },
  )
}

function parseTarArchive(tgzBytes, file) {
  const invalidTar = (detail, cause) => Object.assign(
    new Error(`Published archive ${file} failed tarball validation: ${detail}`),
    { code: 'PACK_INTEGRITY_MISMATCH', file, ...(cause ? { cause } : {}) },
  )
  if (!Buffer.isBuffer(tgzBytes) || tgzBytes.length < 2 || tgzBytes[0] !== 0x1f || tgzBytes[1] !== 0x8b) {
    throw invalidTar('not a valid gzip archive')
  }
  let tar
  try {
    tar = gunzipSync(tgzBytes)
  } catch (err) {
    throw invalidTar(`corrupt gzip stream (${err?.message ?? err})`, err)
  }
  if (!Buffer.isBuffer(tar) || tar.length < 1024 || (tar.length % 512) !== 0) {
    throw invalidTar('unpacked tar stream is empty, truncated, or not 512-byte aligned')
  }
  const wanted = new Set(['package/package.json', 'package/OPENCODE-COMPATIBILITY.json'])
  const found = new Map()
  const regularFiles = new Set()
  const foldTarPath = p => p.normalize('NFC').toLowerCase().normalize('NFC')
  const createTarTreeTracker = label => {
    const seen = new Set()
    const seenFolded = new Map()
    const nonDirs = new Set()
    const foldedNonDirs = new Map()
    const dirs = new Set()
    const foldedDirs = new Map()
    return (memberPath, segments, isDir) => {
      const folded = foldTarPath(memberPath)
      if (seen.has(memberPath)) {
        throw invalidTar(`duplicate ${label} member ${memberPath}`)
      }
      if (seenFolded.has(folded)) {
        throw invalidTar(`case- or Unicode-colliding duplicate ${label} member ${memberPath} (conflicts with ${seenFolded.get(folded)})`)
      }
      // [OC R9 #13 / Pi R10 #13 / Pi R11 #14] Reject non-extractable file/directory
      // tree collisions and case-/NFC-NFD-colliding paths in any order across BOTH
      // the full archive path and the npm/pacote strip:1 extracted path.
      let ancestor = ''
      for (let i = 0; i < segments.length - 1; i++) {
        ancestor = ancestor ? `${ancestor}/${segments[i]}` : segments[i]
        const foldedAncestor = foldTarPath(ancestor)
        if (nonDirs.has(ancestor)) {
          throw invalidTar(`${label} member ${memberPath} collides with non-directory member ${ancestor}`)
        }
        if (foldedNonDirs.has(foldedAncestor)) {
          throw invalidTar(`${label} member ${memberPath} collides case- or Unicode-insensitively with non-directory member ${foldedNonDirs.get(foldedAncestor)}`)
        }
        const existingDirSpelling = foldedDirs.get(foldedAncestor)
        if (existingDirSpelling !== undefined && existingDirSpelling !== ancestor) {
          throw invalidTar(`${label} member ${memberPath} has conflicting directory spelling ${ancestor} (conflicts with ${existingDirSpelling})`)
        }
        dirs.add(ancestor)
        if (existingDirSpelling === undefined) {
          foldedDirs.set(foldedAncestor, ancestor)
        }
      }
      if (isDir) {
        if (nonDirs.has(memberPath)) {
          throw invalidTar(`directory ${label} member ${memberPath} collides with non-directory member`)
        }
        if (foldedNonDirs.has(folded)) {
          throw invalidTar(`directory ${label} member ${memberPath} collides case- or Unicode-insensitively with non-directory member ${foldedNonDirs.get(folded)}`)
        }
        const existingDirSpelling = foldedDirs.get(folded)
        if (existingDirSpelling !== undefined && existingDirSpelling !== memberPath) {
          throw invalidTar(`directory ${label} member ${memberPath} has conflicting spelling (conflicts with ${existingDirSpelling})`)
        }
        dirs.add(memberPath)
        if (existingDirSpelling === undefined) {
          foldedDirs.set(folded, memberPath)
        }
      } else {
        if (dirs.has(memberPath)) {
          throw invalidTar(`${label} member ${memberPath} collides with directory prefix`)
        }
        if (foldedDirs.has(folded)) {
          throw invalidTar(`${label} member ${memberPath} collides case- or Unicode-insensitively with directory prefix ${foldedDirs.get(folded)}`)
        }
        nonDirs.add(memberPath)
        foldedNonDirs.set(folded, memberPath)
      }
      seen.add(memberPath)
      seenFolded.set(folded, memberPath)
    }
  }
  const recordFullMember = createTarTreeTracker('archive')
  const recordStrippedMember = createTarTreeTracker('strip:1 extracted archive')
  let offset = 0
  let entryCount = 0
  let zeroBlockCount = 0
  let sawEof = false
  let nextLongName = null
  let paxPath = null
  let paxSize = null
  while (offset + 512 <= tar.length) {
    const header = tar.subarray(offset, offset + 512)
    let allZero = true
    for (let i = 0; i < 512; i++) {
      if (header[i] !== 0) {
        allZero = false
        break
      }
    }
    if (allZero) {
      for (let i = offset; i < tar.length; i++) {
        if (tar[i] !== 0) {
          throw invalidTar('unexpected non-zero trailing data after tar EOF block')
        }
      }
      zeroBlockCount = (tar.length - offset) / 512
      if (zeroBlockCount < 2) {
        throw invalidTar('truncated tar EOF termination (requires at least two 512-byte zero blocks)')
      }
      sawEof = true
      break
    }
    const rawChecksum = header.subarray(148, 156).toString('ascii').replace(/\0.*$/, '').trim()
    if (!/^[0-7]+$/.test(rawChecksum)) {
      throw invalidTar('malformed tar header checksum field')
    }
    const expectedChecksum = Number.parseInt(rawChecksum, 8)
    let unsignedSum = 0
    for (let i = 0; i < 512; i++) {
      unsignedSum += (i >= 148 && i < 156) ? 0x20 : header[i]
    }
    if (unsignedSum !== expectedChecksum) {
      throw invalidTar('tar header checksum mismatch')
    }
    let size
    if ((header[124] & 0x80) !== 0) {
      if (header[124] !== 0x80) throw invalidTar('unsupported negative or overflow GNU tar size')
      let n = 0n
      for (let i = 125; i < 136; i++) n = (n << 8n) | BigInt(header[i])
      if (n > BigInt(Number.MAX_SAFE_INTEGER)) throw invalidTar('tar entry size exceeds safe integer')
      size = Number(n)
    } else {
      const rawSize = header.subarray(124, 136).toString('ascii').replace(/\0.*$/, '').trim()
      if (rawSize && !/^[0-7]+$/.test(rawSize)) {
        throw invalidTar('malformed octal tar entry size')
      }
      size = rawSize ? Number.parseInt(rawSize, 8) : 0
    }
    if (paxSize !== null) {
      size = paxSize
    }
    if (!Number.isSafeInteger(size) || size < 0) {
      throw invalidTar('invalid tar entry size')
    }
    const paddedSize = Math.ceil(size / 512) * 512
    if (!Number.isSafeInteger(paddedSize) || offset + 512 + paddedSize > tar.length) {
      throw invalidTar('truncated tar entry payload')
    }
    for (let i = offset + 512 + size; i < offset + 512 + paddedSize; i++) {
      if (tar[i] !== 0) {
        throw invalidTar('non-zero padding byte in tar entry data block')
      }
    }
    const rawName = header.subarray(0, 100).toString('utf8').replace(/\0.*$/, '')
    const rawPrefix = header.subarray(345, 500).toString('utf8').replace(/\0.*$/, '')
    const typeFlag = String.fromCharCode(header[156])
    if (!VALID_TAR_TYPE_FLAGS.has(typeFlag)) {
      throw invalidTar(`unsupported tar entry typeflag ${JSON.stringify(typeFlag)}`)
    }
    const content = tar.subarray(offset + 512, offset + 512 + size)
    const entryName = paxPath ?? nextLongName ?? (rawPrefix ? `${rawPrefix}/${rawName}` : rawName)
    paxPath = null
    paxSize = null
    nextLongName = null

    if (typeFlag === 'L') {
      nextLongName = content.toString('utf8').replace(/\0+$/, '')
    } else if (typeFlag === 'K' || typeFlag === 'g') {
      // GNU longlink or PAX global extended header: checksum/size/padding already verified above.
    } else if (typeFlag === 'x') {
      let p = 0
      while (p < content.length) {
        const sp = content.indexOf(0x20, p)
        if (sp === -1) throw invalidTar('malformed PAX extended header record')
        const lenStr = content.subarray(p, sp).toString('ascii')
        if (!/^[1-9]\d*$/.test(lenStr)) throw invalidTar('malformed PAX extended header length')
        const recLen = Number.parseInt(lenStr, 10)
        if (!Number.isSafeInteger(recLen) || recLen <= (sp - p) + 1 || p + recLen > content.length) {
          throw invalidTar('PAX extended header record length out of bounds')
        }
        const record = content.subarray(sp + 1, p + recLen).toString('utf8').replace(/\n$/, '')
        const eq = record.indexOf('=')
        if (eq !== -1) {
          const k = record.slice(0, eq)
          const v = record.slice(eq + 1)
          if (k === 'path') paxPath = v
          else if (k === 'size') {
            if (!/^\d+$/.test(v)) throw invalidTar('malformed PAX size override')
            const parsedSize = Number.parseInt(v, 10)
            if (!Number.isSafeInteger(parsedSize) || parsedSize < 0) throw invalidTar('invalid PAX size override')
            paxSize = parsedSize
          }
        }
        p += recLen
      }
    } else {
      // [Pi R8 #15] Reject non-canonical paths (internal /./, trailing /., //, ..,
      // NUL bytes, backslashes, or absolute paths) and track EVERY canonical member path.
      if (
        typeof entryName !== 'string'
        || entryName.length === 0
        || entryName.includes('\0')
        || entryName.includes('\\')
        || entryName.startsWith('/')
        || entryName.includes('//')
      ) {
        throw invalidTar(`invalid or non-canonical tar member path: ${JSON.stringify(entryName)}`)
      }
      const normalized = entryName.replace(/^(\.\/)+/, '')
      const canonicalPath = typeFlag === '5' ? normalized.replace(/\/$/, '') : normalized
      if (
        !canonicalPath
        || canonicalPath === '.'
        || canonicalPath.endsWith('/')
        || canonicalPath.includes('/./')
        || canonicalPath.endsWith('/.')
      ) {
        throw invalidTar(`non-canonical tar member path: ${entryName}`)
      }
      const checkSegments = canonicalPath.split('/')
      if (checkSegments.some(seg => seg === '' || seg === '.' || seg === '..')) {
        throw invalidTar(`unsafe or non-canonical tar member path: ${entryName}`)
      }
      const isDir = typeFlag === '5'
      // [Pi R11 #14] Enforce npm/pacote archive layout: every member must be
      // either the explicit `package/` root directory (typeFlag '5') or reside
      // strictly under `package/`, and enforce BOTH full-path and `strip: 1`
      // extraction collision checks.
      if (canonicalPath === 'package') {
        if (!isDir) {
          throw invalidTar(`top-level archive member "package" must be a directory`)
        }
      } else if (!canonicalPath.startsWith('package/')) {
        throw invalidTar(`archive member ${canonicalPath} must reside under package/`)
      }
      recordFullMember(canonicalPath, checkSegments, isDir)
      if (checkSegments.length > 1) {
        const strippedSegments = checkSegments.slice(1)
        const strippedPath = strippedSegments.join('/')
        recordStrippedMember(strippedPath, strippedSegments, isDir)
      }
      if (typeFlag === '0' || typeFlag === '\0') {
        if (canonicalPath.startsWith('package/')) {
          const rel = canonicalPath.slice('package/'.length)
          if (rel) regularFiles.add(rel)
        }
        if (wanted.has(canonicalPath)) {
          if (found.has(canonicalPath)) {
            throw invalidTar(`duplicate archive member ${canonicalPath}`)
          }
          let text
          try {
            text = utf8FatalDecoder.decode(content)
          } catch (err) {
            throw invalidTar(`invalid UTF-8 in archive member ${canonicalPath}`, err)
          }
          let parsed
          try {
            parsed = JSON.parse(text)
          } catch (err) {
            throw invalidTar(`invalid JSON in archive member ${canonicalPath}: ${err?.message ?? err}`, err)
          }
          if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
            throw invalidTar(`archive member ${canonicalPath} must be a JSON object`)
          }
          found.set(canonicalPath, parsed)
        }
      }
    }
    entryCount++
    offset += 512 + paddedSize
  }
  if (entryCount === 0) {
    throw invalidTar('tar archive contains zero entries')
  }
  if (!sawEof || zeroBlockCount < 2) {
    throw invalidTar('tar archive is missing two terminating 512-byte EOF zero blocks')
  }
  if (nextLongName !== null || paxPath !== null || paxSize !== null) {
    throw invalidTar('dangling tar extended header before EOF')
  }
  return { manifests: found, regularFiles }
}

function normalizeDeclaredPackagePath(raw, { requireDotSlash = false, allowDirectory = false, allowWildcard = false, field, file, slot } = {}) {
  const fail = detail => Object.assign(
    new Error(`Published archive ${file} has invalid ${field}: ${detail}`),
    { code: 'PACK_INTEGRITY_MISMATCH', file, field, ...(slot !== undefined ? { slot } : {}) },
  )
  if (typeof raw !== 'string' || raw.length === 0 || raw.includes('\0') || raw.includes('\\')) {
    throw fail(String(raw))
  }
  if (!allowWildcard && raw.includes('*')) {
    throw fail(`wildcards are disallowed: ${raw}`)
  }
  if (requireDotSlash && !raw.startsWith('./')) {
    throw fail(`target must start with "./": ${raw}`)
  }
  if (raw.startsWith('/')) {
    throw fail(`absolute target disallowed: ${raw}`)
  }
  let rel = raw.startsWith('./') ? raw.slice(2) : raw
  if (allowDirectory) {
    rel = rel.replace(/\/+$/, '')
  }
  if (!rel || rel.endsWith('/')) {
    throw fail(`empty or directory-only target: ${raw}`)
  }
  const segments = rel.split('/')
  if (segments.some(seg => seg === '' || seg === '.' || seg === '..')) {
    throw fail(`unsafe relative path segments: ${raw}`)
  }
  return segments.join('/')
}

const NODE_ESM_JS_EXTENSIONS = new Set(['.mjs', '.js', '.cjs'])
const NODE_EXPORT_TYPE_EXTENSIONS = ['.d.ts', '.d.mts', '.d.cts']
const ASCII_CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/
const TRAILING_URL_ASCII_WS_RE = /[\x00-\x20]+$/
const URL_IGNORABLE_TAB_CRLF_RE = /[\t\n\r]/g
const URL_IGNORABLE_CHARS = ['\t', '\n', '\r']
const TRAILING_URL_STRIP_CHARS = [
  ' ',
  ...Array.from({ length: 0x20 }, (_, i) => String.fromCharCode(i)),
]
const SINGLE_CHAR_SEAM_CANDIDATES = '0123456789abcdefABCDEF%'

function isNodeEsmJsExtension(rel) {
  return NODE_ESM_JS_EXTENSIONS.has(path.posix.extname(rel))
}

function isTypeDeclarationExtension(rel) {
  return NODE_EXPORT_TYPE_EXTENSIONS.some(ext => rel.endsWith(ext))
}

function isAllowedExportTargetExtension(rel, { isJsonSubpath = false, inTypesBranch = false } = {}) {
  if (inTypesBranch) {
    return isJsonSubpath
      ? path.posix.extname(rel) === '.json'
      : (isNodeEsmJsExtension(rel) || isTypeDeclarationExtension(rel))
  }
  if (isJsonSubpath) {
    return path.posix.extname(rel) === '.json'
  }
  return isNodeEsmJsExtension(rel)
}

const HEX_CHAR_RE = /^[0-9a-fA-F]$/
const BASE_SAFE_QUERY_CHARS = '1234567890abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_~'

function isHexChar(ch) {
  return ch !== undefined && HEX_CHAR_RE.test(ch)
}

function parseRawExportFragmentToBytes(rawPart, { allowTrailingIncomplete = false } = {}) {
  const bytes = []
  let trailingHex = null
  for (let i = 0; i < rawPart.length; ) {
    const ch = rawPart[i]
    if (ch === '\\') return null
    const code = rawPart.charCodeAt(i)
    if (code <= 0x1f || code === 0x7f) return null
    if (ch === '%') {
      if (i + 2 < rawPart.length && isHexChar(rawPart[i + 1]) && isHexChar(rawPart[i + 2])) {
        const b = Number.parseInt(rawPart.slice(i + 1, i + 3), 16)
        if (b === 0x2f || b === 0x5c) return null
        bytes.push(b)
        i += 3
        continue
      }
      if (allowTrailingIncomplete) {
        if (i === rawPart.length - 1) {
          trailingHex = ''
          break
        }
        if (i === rawPart.length - 2 && isHexChar(rawPart[i + 1])) {
          trailingHex = rawPart[i + 1]
          break
        }
      }
      return null
    }
    const cp = rawPart.codePointAt(i)
    const cpStr = String.fromCodePoint(cp)
    const cpBytes = Buffer.from(cpStr, 'utf8')
    for (const b of cpBytes) bytes.push(b)
    i += cpStr.length
  }
  return { bytes: Buffer.from(bytes), trailingHex }
}

// [OC R10 #15 / Pi R15 #14] Exact Node.js 24 isArrayIndex(key) parity:
// Node rejects ANY canonical numeric condition key in [0, 0xffffffff) where
// String(+key) === key — including canonical decimals and scientific notation
// such as "0.5", "1.5", "0.000001", "1e-7", "4294967294.999999" (while
// allowing "4294967295", "01", "-1", "1.0", "Infinity", "NaN").
function isArrayIndexKey(key) {
  if (typeof key !== 'string') return false
  const n = +key
  if (`${n}` !== key) return false
  return n >= 0 && n < 0xffffffff
}

function isInvalidRawExportSegment(seg) {
  if (seg === '.' || seg === '..') return true
  const decoded = seg
    .replace(/%([0-9a-fA-F]{2})/g, (_, hex) => String.fromCharCode(Number.parseInt(hex, 16)))
    .toLowerCase()
  return decoded === '.' || decoded === '..' || decoded === 'node_modules'
}

function isDisallowedExportTargetSegment(seg) {
  return seg === '' || isInvalidRawExportSegment(seg)
}

function splitExportTargetPathname(raw) {
  // [OC R12 #11 / OC R14 #8] Node 24's WHATWG URL parser trims trailing raw
  // ASCII C0 controls and space (U+0000..U+0020 — NOT percent-encoded %20) and
  // removes ASCII tab/LF/CR (\x09, \x0a, \x0d) from ANY position in the URL
  // string BEFORE splitting #fragment and ?query.
  // Strip #fragment FIRST, then ?query, matching Node 24 URL resolution.
  const trimmed = raw
    .replace(TRAILING_URL_ASCII_WS_RE, '')
    .replace(URL_IGNORABLE_TAB_CRLF_RE, '')
  const hashIdx = trimmed.indexOf('#')
  const beforeHash = hashIdx === -1 ? trimmed : trimmed.slice(0, hashIdx)
  const queryIdx = beforeHash.indexOf('?')
  const pathname = queryIdx === -1 ? beforeHash : beforeHash.slice(0, queryIdx)
  return { trimmed, pathname, suffix: trimmed.slice(pathname.length) }
}

function normalizePatternTargetStage1(raw) {
  // Match Node 24's first-stage `new URL(target, packageJSONUrl)` encoding of
  // non-trailing ASCII C0 controls and space (U+0000..U+0020) in pathname
  // BEFORE wildcard '*' substitution so interior spaces/C0 (e.g. "./index.mjs* *",
  // "./index.mjs *") become %20/%01 and are NOT stripped in Stage 2.
  const { pathname, suffix } = splitExportTargetPathname(raw)
  let encodedPathname = ''
  for (let i = 0; i < pathname.length; i++) {
    const code = pathname.charCodeAt(i)
    if (code <= 0x20) {
      encodedPathname += `%${code.toString(16).toUpperCase().padStart(2, '0')}`
    } else {
      encodedPathname += pathname[i]
    }
  }
  return `${encodedPathname}${suffix}`
}

// [OC R10 #15 / Pi R11 #12 / DSH R14 #5 / Pi R13 #12 / OC R12 #10-11 / DSH R15 #9 / Pi R14 #13 / Pi R16 #10 / DSH R16 #10-11 / OC R14 #7-#8]
// Decode and validate package.json#exports string targets with Node 24 URL resolution parity:
//   - Validate target starts with "./" and contains no invalid raw path segments
//     (., .., node_modules, including percent-encoded variants) across '/' or '\'
//     separators anywhere in raw.slice(2) (matching Node 24's pre-URL invalidSegmentRegEx).
//   - Trim trailing raw ASCII C0/space (\x00-\x20) and strip ASCII tab/LF/CR
//     (\t, \n, \r) matching WHATWG URL parsing, strip #fragment FIRST then ?query
//     BEFORE rejecting '\' or remaining control chars in the URL pathname
//     (so '\' and C0 inside safe ?query/#fragment succeed while '\' or non-tab
//     C0 in pathname fails).
//   - For non-pattern keys (allowWildcardTarget === false), '*' in the pathname
//     is treated as a LITERAL '*' filename character (matching Node 24, e.g.
//     "./fixed": "./session*.mjs" resolves literal package/session*.mjs).
//   - For pattern keys (allowWildcardTarget === true) with >= 1 raw '*' BEFORE
//     #/? (while %2A / %2a always remains literal '*'), validate the prefix
//     before the first '*' at the UTF-8 byte level — allowing trailing '%' /
//     '%<hex>' / partial UTF-8 bytes immediately before '*' to complete a valid
//     UTF-8 percent-escape post-substitution — and defer full post-substitution
//     URL/percent-decoding validation to the exact reachability solver.
function decodeAndValidateExportTarget(raw, {
  allowWildcardTarget = false,
  field = 'package.json#exports',
  targetLabel = raw,
  file,
  slot,
} = {}) {
  const fail = detail => Object.assign(
    new Error(`Published archive ${file} failed ${field} validation at ${targetLabel}: ${detail}`),
    { code: 'PACK_INTEGRITY_MISMATCH', file, field, target: targetLabel, ...(slot !== undefined ? { slot } : {}) },
  )
  if (typeof raw !== 'string' || !raw.startsWith('./')) {
    throw fail(`invalid export target ${JSON.stringify(raw)}`)
  }
  if (raw.slice(2).split(/[\/\\]/).some(isInvalidRawExportSegment)) {
    throw fail(`unsafe export target ${JSON.stringify(raw)}`)
  }
  const { trimmed, pathname, suffix } = splitExportTargetPathname(raw)
  if (!pathname.startsWith('./')) {
    throw fail(`invalid export target pathname ${JSON.stringify(raw)}`)
  }
  const rawPathBody = pathname.slice(2)
  const hasPathWildcard = allowWildcardTarget && rawPathBody.includes('*')
  if (hasPathWildcard) {
    const rawPrefixBeforeStar = rawPathBody.slice(0, rawPathBody.indexOf('*'))
    if (ASCII_CONTROL_CHAR_RE.test(rawPrefixBeforeStar)) {
      throw fail(`invalid wildcard export target prefix ${JSON.stringify(raw)}`)
    }
    const stage1Template = normalizePatternTargetStage1(raw)
    const stage1Split = splitExportTargetPathname(stage1Template)
    const rawPatternParts = stage1Split.pathname.slice(2).split('*')
    const pathStarCount = rawPatternParts.length - 1
    const rawPrefix = rawPatternParts[0]
    if (
      rawPrefix.startsWith('/')
      || rawPrefix.includes('//')
      || rawPrefix.includes('\\')
      || /%(?:2f|5c)/i.test(rawPrefix)
      || rawPrefix.split('/').slice(0, -1).some(isInvalidRawExportSegment)
    ) {
      throw fail(`invalid wildcard export target prefix ${JSON.stringify(raw)}`)
    }
    const prefixSpec = parseRawExportFragmentToBytes(rawPrefix, { allowTrailingIncomplete: true })
    if (!prefixSpec) {
      throw fail(`malformed percent-encoding in export target ${JSON.stringify(raw)}`)
    }
    return {
      isWildcard: true,
      starCount: pathStarCount,
      raw,
      stage1Template,
      trimmed: stage1Split.trimmed,
      pathname: stage1Split.pathname,
      suffix: stage1Split.suffix,
      rawPatternParts,
      prefixSpec,
    }
  }
  if (
    pathname === './'
    || pathname.endsWith('/')
    || pathname.includes('\\')
    || ASCII_CONTROL_CHAR_RE.test(pathname)
  ) {
    throw fail(`invalid export target pathname ${JSON.stringify(raw)}`)
  }
  if (/%(?:2f|5c)/i.test(pathname)) {
    throw fail(`disallowed encoded path separator in export target ${JSON.stringify(raw)}`)
  }
  const rawPathSegments = rawPathBody.split('/')
  if (rawPathSegments.some(isDisallowedExportTargetSegment)) {
    throw fail(`unsafe export target pathname ${JSON.stringify(raw)}`)
  }
  let decodedRel
  try {
    decodedRel = decodeURIComponent(rawPathBody)
  } catch (err) {
    throw Object.assign(
      fail(`malformed percent-encoding in export target ${JSON.stringify(raw)}`),
      { cause: err },
    )
  }
  if (
    !decodedRel
    || decodedRel.endsWith('/')
    || decodedRel.includes('\\')
    || ASCII_CONTROL_CHAR_RE.test(decodedRel)
  ) {
    throw fail(`unsafe decoded export target ${JSON.stringify(raw)}`)
  }
  const decodedSegments = decodedRel.split('/')
  if (decodedSegments.some(seg => seg === '' || seg === '.' || seg === '..' || seg.toLowerCase() === 'node_modules')) {
    throw fail(`unsafe decoded export target segments ${JSON.stringify(raw)}`)
  }
  return {
    isWildcard: false,
    starCount: 0,
    decodedRel,
  }
}

// [OC R9 #14 / OC R10 #15 / Pi R10 #12] Faithful Node.js 24 ESM conditional
// export target resolution under default runtime conditions
// ['node', 'import', 'node-addons', 'module-sync', 'default'].
// Three-state return matching Node.js PACKAGE_TARGET_RESOLVE:
//   - string: resolved package target
//   - null: explicitly blocked (null, empty array [], or fallback array where
//           an item returned null and no later item resolved to a string) ->
//           stops sibling condition-key lookup in an enclosing condition
//           object, while an enclosing fallback array continues trying entries
//   - undefined: no condition matched -> enclosing condition object continues
//           checking sibling keys
function resolveExportEntry(target, conditions = NODE_ESM_RUNTIME_CONDITIONS) {
  if (target === null) return null
  if (typeof target === 'string') return target
  if (Array.isArray(target)) {
    if (target.length === 0) return null
    let sawNull = false
    for (const item of target) {
      const resolved = resolveExportEntry(item, conditions)
      if (typeof resolved === 'string') return resolved
      if (resolved === null) sawNull = true
    }
    return sawNull ? null : undefined
  }
  if (target && typeof target === 'object') {
    for (const [key, value] of Object.entries(target)) {
      if (!conditions.has(key)) continue
      const resolved = resolveExportEntry(value, conditions)
      if (resolved !== undefined) return resolved
    }
    return undefined
  }
  return undefined
}

// [OC R11 #13] Exact Node.js PATTERN_KEY_COMPARE: longest prefix before '*',
// then longest total length (equivalently longest suffix after '*').
function patternKeyCompare(keyA, keyB) {
  const baseLengthA = keyA.indexOf('*')
  const baseLengthB = keyB.indexOf('*')
  if (baseLengthA > baseLengthB) return -1
  if (baseLengthB > baseLengthA) return 1
  if (keyA.length > keyB.length) return -1
  if (keyB.length > keyA.length) return 1
  return 0
}

function resolveSubpathExportWithKey(exportsMap, subpath, conditions = NODE_ESM_RUNTIME_CONDITIONS) {
  if (exportsMap === null || exportsMap === undefined || typeof subpath !== 'string' || subpath.length === 0) {
    return null
  }
  if (typeof exportsMap === 'string' || Array.isArray(exportsMap)) {
    if (subpath !== '.') return null
    const resolved = resolveExportEntry(exportsMap, conditions)
    return typeof resolved === 'string' ? { key: '.', target: resolved } : null
  }
  if (typeof exportsMap !== 'object') return null

  const keys = Object.keys(exportsMap)
  if (keys.length === 0) return null

  const hasDotKey = keys.some(k => k.startsWith('.'))
  const hasNonDotKey = keys.some(k => !k.startsWith('.'))
  if (hasDotKey && hasNonDotKey) return null

  // Condition-map shorthand applies exclusively to the package root '.'
  if (!hasDotKey) {
    if (subpath !== '.') return null
    const resolved = resolveExportEntry(exportsMap, conditions)
    return typeof resolved === 'string' ? { key: '.', target: resolved } : null
  }

  // 1. Exact non-pattern, non-trailing-slash subpath key (short-circuits even
  //    on null/unmatched condition; Node 24 ignores exact keys ending in '/').
  if (!subpath.includes('*') && !subpath.endsWith('/') && Object.hasOwn(exportsMap, subpath)) {
    const resolved = resolveExportEntry(exportsMap[subpath], conditions)
    return typeof resolved === 'string' ? { key: subpath, target: resolved } : null
  }

  // 2. Single-'*' pattern keys sorted by Node.js PATTERN_KEY_COMPARE
  const patternKeys = []
  for (const key of keys) {
    const firstStar = key.indexOf('*')
    if (firstStar !== -1 && key.indexOf('*', firstStar + 1) === -1) {
      patternKeys.push(key)
    }
  }
  patternKeys.sort(patternKeyCompare)

  for (const patternKey of patternKeys) {
    const starIdx = patternKey.indexOf('*')
    const patternBase = patternKey.slice(0, starIdx)
    const patternTrailer = patternKey.slice(starIdx + 1)
    if (
      subpath.startsWith(patternBase)
      && subpath.length >= patternKey.length
      && (patternTrailer.length === 0 || subpath.endsWith(patternTrailer))
    ) {
      const patternMatch = subpath.slice(
        patternBase.length,
        patternTrailer.length === 0 ? subpath.length : subpath.length - patternTrailer.length,
      )
      const resolved = resolveExportEntry(exportsMap[patternKey], conditions)
      if (typeof resolved !== 'string') return null
      // Literal replacement (avoids '$' special replacement semantics) applied
      // BEFORE any '#' / '?' URL splitting, matching Node 24.
      return { key: patternKey, target: resolved.replaceAll('*', () => patternMatch) }
    }
  }

  return null
}

// [OC R11 #13] Faithful Node.js 24 PACKAGE_EXPORTS_RESOLVE subpath lookup
// supporting exact subpath keys, explicit null/unmatched-condition short-circuiting,
// and single-'*' wildcard pattern keys ordered by PATTERN_KEY_COMPARE.
// Returns the resolved target string (with '*' substituted by the matched
// non-empty substring), or null when the subpath is not exported under conditions.
export function resolveSubpathExport(exportsMap, subpath, conditions = NODE_ESM_RUNTIME_CONDITIONS) {
  return resolveSubpathExportWithKey(exportsMap, subpath, conditions)?.target ?? null
}

function validateExportSubpathKey(subpath, { file, slot }) {
  const fail = detail => Object.assign(
    new Error(`Published archive ${file} has invalid package.json exports subpath ${JSON.stringify(subpath)}: ${detail}`),
    { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'package.json#exports', target: subpath, ...(slot !== undefined ? { slot } : {}) },
  )
  if (typeof subpath !== 'string' || subpath.length === 0 || subpath.includes('\\')) {
    throw fail('invalid subpath key')
  }
  if (subpath === '.') return false
  if (!subpath.startsWith('./')) {
    throw fail('top-level exports keys must start with "." or "./"')
  }
  // [Pi R13 #13] Reject unimportable non-pattern trailing-slash export subpath
  // keys (e.g. "./unused/": "./index.mjs", "./unused/": "./adapter/",
  // "./unused/": null, "./") which Node 24 rejects/ignores. Single-'*' pattern
  // keys ending with '/' (e.g. "./role/*/": "./*/index.mjs", "./blocked/*/": null)
  // remain matchable in Node 24 PACKAGE_EXPORTS_RESOLVE and are permitted.
  if (!subpath.includes('*') && subpath.endsWith('/')) {
    throw fail('trailing-slash exports subpath keys are not supported in Node.js 24')
  }
  const starCount = (subpath.match(/\*/g) ?? []).length
  if (starCount > 1) {
    throw fail('subpath pattern may contain at most one "*"')
  }
  const normalizedSubpath = (starCount === 1 && subpath.endsWith('/')) ? subpath.slice(0, -1) : subpath
  const segments = normalizedSubpath.slice(2).split('/')
  if (segments.some(seg => seg === '' || seg === '.' || seg === '..')) {
    throw fail('unsafe subpath segments')
  }
  return starCount === 1
}

function isValidPatternMatch(subpath, patternMatch) {
  if (
    typeof patternMatch !== 'string'
    || patternMatch.length === 0
    || patternMatch.includes('\\')
  ) {
    return false
  }
  if (patternMatch.split(/[\/\\]/).some(isInvalidRawExportSegment)) {
    return false
  }
  return true
}

function hexNibbleVariants(nibble) {
  const lower = nibble.toString(16)
  const upper = lower.toUpperCase()
  return lower === upper ? [lower] : [lower, upper]
}

function hexByteVariants(byte, prefix = '%') {
  const hi = hexNibbleVariants((byte >> 4) & 0xf)
  const lo = hexNibbleVariants(byte & 0xf)
  const out = []
  for (const h of hi) {
    for (const l of lo) {
      out.push(`${prefix}${h}${l}`)
    }
  }
  return out
}

function utf8ExpectedLength(leadByte) {
  if (leadByte < 0x80) return 1
  if (leadByte >= 0xc2 && leadByte <= 0xdf) return 2
  if (leadByte >= 0xe0 && leadByte <= 0xef) return 3
  if (leadByte >= 0xf0 && leadByte <= 0xf4) return 4
  return 0
}

function tokenizeUtf8ByteSlice(coreBytes, { allowLiteralTrailingSpace = true } = {}) {
  const tokens = []
  let i = 0
  // Leading UTF-8 continuation bytes completing a code point started in rawPrefix
  while (i < coreBytes.length && (coreBytes[i] & 0xc0) === 0x80) {
    tokens.push({ kind: 'choices', options: hexByteVariants(coreBytes[i], '%') })
    i++
  }
  while (i < coreBytes.length) {
    const b = coreBytes[i]
    if (b < 0x80) {
      if (b <= 0x1f || b === 0x7f || b === 0x5c) return null
      if (b === 0x2f) {
        tokens.push({ kind: 'choices', options: ['/'] })
      } else if (b === 0x25 || b === 0x3f || b === 0x23) {
        tokens.push({ kind: 'choices', options: hexByteVariants(b, '%') })
      } else if (b === 0x20 && i === coreBytes.length - 1 && !allowLiteralTrailingSpace) {
        tokens.push({ kind: 'choices', options: hexByteVariants(b, '%') })
      } else {
        tokens.push({ kind: 'choices', options: [String.fromCharCode(b), ...hexByteVariants(b, '%')] })
      }
      i++
      continue
    }
    const seqLen = utf8ExpectedLength(b)
    if (seqLen >= 2 && i + seqLen <= coreBytes.length) {
      const slice = coreBytes.subarray(i, i + seqLen)
      let literal = null
      try {
        literal = utf8FatalDecoder.decode(slice)
      } catch {
        literal = null
      }
      if (literal !== null) {
        const byteOptions = []
        for (let k = 0; k < seqLen; k++) {
          byteOptions.push(hexByteVariants(slice[k], '%'))
        }
        tokens.push({ kind: 'utf8cp', literal, byteOptions })
        i += seqLen
        continue
      }
    }
    // Incomplete trailing UTF-8 lead/continuation byte completed by rawSuffix
    tokens.push({ kind: 'choices', options: hexByteVariants(b, '%') })
    i++
  }
  return tokens
}

function buildTokensForByteSlice(midBytes, {
  trailingHex = null,
  suffixLeadHex = '',
  allowLiteralTrailingSpace = true,
} = {}) {
  const tokens = []
  let start = 0
  let end = midBytes.length

  // Single byte split across BOTH rawPrefix trailing '%'/'%<hex>' and rawSuffix leading hex
  // (e.g., "./mods/item-%*1.mjs" -> M="3" -> "./mods/item-%31.mjs" -> "mods/item-1.mjs",
  //  or "./mods/item-%3*1.mjs" / "./mods/item-%*31.mjs" -> M="\t" -> "mods/item-1.mjs")
  if (trailingHex !== null && suffixLeadHex.length > 0 && midBytes.length === 1) {
    const b = midBytes[0]
    if (b === 0x2f || b === 0x5c) return null
    if (trailingHex.length === 0 && suffixLeadHex.length === 1) {
      const lo = (b & 0xf).toString(16)
      if (lo !== suffixLeadHex[0].toLowerCase()) return null
      tokens.push({ kind: 'choices', options: hexNibbleVariants((b >> 4) & 0xf) })
      return tokens
    }
    if (trailingHex.length === 1 && suffixLeadHex.length === 1) {
      const hi = ((b >> 4) & 0xf).toString(16)
      const lo = (b & 0xf).toString(16)
      return (hi === trailingHex.toLowerCase() && lo === suffixLeadHex.toLowerCase()) ? [] : null
    }
    if (trailingHex.length === 0 && suffixLeadHex.length === 2) {
      const hex = b.toString(16).padStart(2, '0')
      return hex === suffixLeadHex.toLowerCase() ? [] : null
    }
    return null
  }

  if (trailingHex !== null) {
    if (start >= end) return null
    const firstByte = midBytes[start++]
    if (firstByte === 0x2f || firstByte === 0x5c) return null
    if (trailingHex.length === 0) {
      tokens.push({ kind: 'choices', options: hexByteVariants(firstByte, '') })
    } else {
      const hi = ((firstByte >> 4) & 0xf).toString(16)
      if (hi !== trailingHex.toLowerCase()) return null
      tokens.push({ kind: 'choices', options: hexNibbleVariants(firstByte & 0xf) })
    }
  }

  let endToken = null
  if (suffixLeadHex.length > 0) {
    if (start >= end) return null
    const lastByte = midBytes[--end]
    if (lastByte === 0x2f || lastByte === 0x5c) return null
    if (suffixLeadHex.length === 2) {
      const hex = lastByte.toString(16).padStart(2, '0')
      if (hex !== suffixLeadHex.toLowerCase()) return null
      endToken = { kind: 'choices', options: ['%'] }
    } else if (suffixLeadHex.length === 1) {
      const lo = (lastByte & 0xf).toString(16)
      if (lo !== suffixLeadHex.toLowerCase()) return null
      endToken = { kind: 'choices', options: hexNibbleVariants((lastByte >> 4) & 0xf).map(h => `%${h}`) }
    } else {
      return null
    }
  }

  const middle = midBytes.subarray(start, end)
  const midTokens = tokenizeUtf8ByteSlice(middle, {
    allowLiteralTrailingSpace: allowLiteralTrailingSpace || endToken !== null,
  })
  if (!midTokens) return null
  tokens.push(...midTokens)
  if (endToken) tokens.push(endToken)
  return tokens
}

function firstSpellingFromTokens(tokens) {
  let out = ''
  for (const tok of tokens) {
    if (tok.kind === 'choices') {
      out += tok.options[0]
    } else {
      out += tok.literal
    }
  }
  return out
}

function pickSafeQueryChar(forbidden) {
  for (let i = 0; i < BASE_SAFE_QUERY_CHARS.length; i++) {
    const ch = BASE_SAFE_QUERY_CHARS[i]
    if (!forbidden.has(ch)) return ch
  }
  for (let cp = 0x00c0; cp <= 0xd7ff; cp++) {
    const ch = String.fromCharCode(cp)
    if (!forbidden.has(ch)) return ch
  }
  return null
}

// [OC R13 #9 / Pi R16 #9] Exact blocker automaton (Prefix Trie + Aho-Corasick
// Suffix Automaton) for a pattern export key `subpath = keyPrefix + '*' + keySuffix`.
// Captures EVERY exact blocker key and EVERY higher-priority pattern key
// (patternKeyCompare(P, subpath) < 0) so wildcard reachability search is
// provably exact, deterministic, and polynomial with ZERO arbitrary caps.
function buildPatternBlockerAutomaton(exportsMap, subpath) {
  const keyStarIdx = subpath.indexOf('*')
  const keyPrefix = subpath.slice(0, keyStarIdx)
  const keySuffix = subpath.slice(keyStarIdx + 1)

  const exactBlockers = new Set()
  const patternBlockers = []
  for (const key of Object.keys(exportsMap)) {
    if (!key.includes('*')) {
      if (
        !key.endsWith('/')
        && key.startsWith(keyPrefix)
        && key.endsWith(keySuffix)
        && key.length > keyPrefix.length + keySuffix.length
      ) {
        exactBlockers.add(key.slice(keyPrefix.length, key.length - keySuffix.length))
      }
      continue
    }
    const star = key.indexOf('*')
    if (key.indexOf('*', star + 1) !== -1) continue
    if (patternKeyCompare(key, subpath) >= 0) continue
    const pBase = key.slice(0, star)
    const pTrailer = key.slice(star + 1)
    let needP = ''
    if (pBase.length <= keyPrefix.length) {
      if (!keyPrefix.startsWith(pBase)) continue
    } else {
      if (!pBase.startsWith(keyPrefix)) continue
      needP = pBase.slice(keyPrefix.length)
    }
    let needS = ''
    if (pTrailer.length <= keySuffix.length) {
      if (!keySuffix.endsWith(pTrailer)) continue
    } else {
      if (!pTrailer.endsWith(keySuffix)) continue
      needS = pTrailer.slice(0, pTrailer.length - keySuffix.length)
    }
    const minLen = Math.max(1, pBase.length + pTrailer.length + 1 - keyPrefix.length - keySuffix.length)
    patternBlockers.push({ needP, needS, minLen })
  }

  // 1. Prefix trie over exactBlockers and patternBlockers[*].needP
  const prefNodes = [{
    id: 0,
    str: '',
    children: new Map(),
    isExact: false,
    needPIds: [],
    ancNeedPIds: [],
    shortOverlapPatternIds: [],
    deepestNeedPNode: 0,
    purePrefixMinLen: Infinity,
    ancMaxMinLen: 0,
  }]
  const insertPref = str => {
    let cur = 0
    for (let k = 0; k < str.length; k++) {
      const ch = str[k]
      let next = prefNodes[cur].children.get(ch)
      if (next === undefined) {
        next = prefNodes.length
        prefNodes.push({
          id: next,
          str: str.slice(0, k + 1),
          children: new Map(),
          isExact: false,
          needPIds: [],
          ancNeedPIds: [],
          shortOverlapPatternIds: [],
          deepestNeedPNode: 0,
          purePrefixMinLen: Infinity,
          ancMaxMinLen: 0,
        })
        prefNodes[cur].children.set(ch, next)
      }
      cur = next
    }
    return cur
  }
  for (const exactStr of exactBlockers) {
    prefNodes[insertPref(exactStr)].isExact = true
  }
  for (let r = 0; r < patternBlockers.length; r++) {
    prefNodes[insertPref(patternBlockers[r].needP)].needPIds.push(r)
  }

  // Top-down BFS propagation on prefix trie
  const prefQueue = [0]
  prefNodes[0].ancNeedPIds = [...prefNodes[0].needPIds]
  for (const r of prefNodes[0].ancNeedPIds) {
    const b = patternBlockers[r]
    if (b.needS === '' && b.minLen < prefNodes[0].purePrefixMinLen) prefNodes[0].purePrefixMinLen = b.minLen
    if (b.minLen > prefNodes[0].ancMaxMinLen) prefNodes[0].ancMaxMinLen = b.minLen
  }
  for (let head = 0; head < prefQueue.length; head++) {
    const u = prefNodes[prefQueue[head]]
    if (keySuffix.length > 0) {
      for (let r = 0; r < patternBlockers.length; r++) {
        const needP = patternBlockers[r].needP
        if (
          needP.length > u.str.length
          && needP.startsWith(u.str)
          && keySuffix.startsWith(needP.slice(u.str.length))
        ) {
          u.shortOverlapPatternIds.push(r)
        }
      }
    }
    for (const childId of u.children.values()) {
      const v = prefNodes[childId]
      v.ancNeedPIds = u.ancNeedPIds.length === 0 && v.needPIds.length === 0
        ? []
        : [...u.ancNeedPIds, ...v.needPIds]
      v.deepestNeedPNode = v.needPIds.length > 0 ? v.id : u.deepestNeedPNode
      v.purePrefixMinLen = u.purePrefixMinLen
      v.ancMaxMinLen = u.ancMaxMinLen
      for (const r of v.needPIds) {
        const b = patternBlockers[r]
        if (b.needS === '' && b.minLen < v.purePrefixMinLen) v.purePrefixMinLen = b.minLen
        if (b.minLen > v.ancMaxMinLen) v.ancMaxMinLen = b.minLen
      }
      prefQueue.push(childId)
    }
  }

  // 2. Aho-Corasick suffix automaton over all non-empty patternBlockers[*].needS
  const sufNodes = [{ children: new Map(), fail: 0, matchedPatternIds: [], matchedPatternIdSet: new Set() }]
  const blockedLastChars = new Set()
  for (let r = 0; r < patternBlockers.length; r++) {
    const needS = patternBlockers[r].needS
    if (!needS) continue
    blockedLastChars.add(needS[needS.length - 1])
    let cur = 0
    for (let k = 0; k < needS.length; k++) {
      const ch = needS[k]
      let next = sufNodes[cur].children.get(ch)
      if (next === undefined) {
        next = sufNodes.length
        sufNodes.push({ children: new Map(), fail: 0, matchedPatternIds: [], matchedPatternIdSet: new Set() })
        sufNodes[cur].children.set(ch, next)
      }
      cur = next
    }
    sufNodes[cur].matchedPatternIds.push(r)
    sufNodes[cur].matchedPatternIdSet.add(r)
  }
  const sufQueue = []
  for (const child of sufNodes[0].children.values()) {
    sufNodes[child].fail = 0
    sufQueue.push(child)
  }
  for (let head = 0; head < sufQueue.length; head++) {
    const u = sufQueue[head]
    for (const [ch, v] of sufNodes[u].children.entries()) {
      let f = sufNodes[u].fail
      while (f !== 0 && !sufNodes[f].children.has(ch)) {
        f = sufNodes[f].fail
      }
      const failTarget = sufNodes[f].children.get(ch) ?? 0
      sufNodes[v].fail = failTarget
      for (const r of sufNodes[failTarget].matchedPatternIds) {
        if (!sufNodes[v].matchedPatternIdSet.has(r)) {
          sufNodes[v].matchedPatternIds.push(r)
          sufNodes[v].matchedPatternIdSet.add(r)
        }
      }
      sufQueue.push(v)
    }
  }

  const stepSuf = (nodeId, ch) => {
    let cur = nodeId
    while (cur !== 0 && !sufNodes[cur].children.has(ch)) {
      cur = sufNodes[cur].fail
    }
    return sufNodes[cur].children.get(ch) ?? 0
  }
  let initSufNode = 0
  if (sufNodes.length > 1) {
    for (let k = 0; k < keyPrefix.length; k++) {
      initSufNode = stepSuf(initSufNode, keyPrefix[k])
    }
  }

  let maxRelevantMinLen = 1
  for (const b of patternBlockers) {
    if (b.minLen > maxRelevantMinLen) maxRelevantMinLen = b.minLen
  }

  const advancePref = (inTrie, prefNode, str) => {
    let curInTrie = inTrie
    let curNode = prefNode
    for (let k = 0; k < str.length; k++) {
      if (!curInTrie) break
      const next = prefNodes[curNode].children.get(str[k])
      if (next !== undefined) {
        curNode = next
      } else {
        curInTrie = false
        curNode = prefNodes[curNode].deepestNeedPNode
      }
    }
    return { inTrie: curInTrie, prefNode: curNode }
  }

  const advanceSuf = (sufNode, str) => {
    if (sufNodes.length === 1) return 0
    let cur = sufNode
    for (let k = 0; k < str.length; k++) {
      cur = stepSuf(cur, str[k])
    }
    return cur
  }

  const isLeafBlocked = (inTrie, prefNode, sufNode, clampedLen) => {
    const pNode = prefNodes[prefNode]
    if (inTrie && pNode.isExact) return true
    if (clampedLen >= pNode.purePrefixMinLen) return true
    const matchedSuf = sufNodes[sufNode].matchedPatternIdSet
    for (const r of pNode.ancNeedPIds) {
      const b = patternBlockers[r]
      if (clampedLen < b.minLen) continue
      if (b.needS === '' || matchedSuf.has(r)) return true
    }
    if (inTrie && pNode.shortOverlapPatternIds.length > 0) {
      for (const r of pNode.shortOverlapPatternIds) {
        const b = patternBlockers[r]
        if (clampedLen < b.minLen) continue
        if (b.needS === '' || matchedSuf.has(r)) return true
      }
    }
    return false
  }

  // Deterministic O(m) Mode-B query/fragment suffix constructor: avoids ALL
  // exact, prefix, and suffix blockers over an unbounded safe query alphabet.
  const constructModeBTail = (mPath, inTrie, prefNode, sufNode, len, delim, verifyMatch) => {
    const dPref = advancePref(inTrie, prefNode, delim)
    const dSuf = advanceSuf(sufNode, delim)
    const dLen = len + 1

    // 1. Empty tail (e.g. "./p/?" when "./p/?*" is blocked but "./p/?" is not)
    if (!isLeafBlocked(dPref.inTrie, dPref.prefNode, dSuf, Math.min(dLen, maxRelevantMinLen))) {
      const hit = verifyMatch(`${mPath}${delim}`)
      if (hit !== null) return hit
    }

    // 2. If a pure-prefix blocker (needS === '') is already triggered at dPref,
    //    every non-empty tail has length >= dLen + 1 >= purePrefixMinLen, so
    //    no non-empty tail can escape it for this (mPath, delim).
    const pNode = prefNodes[dPref.prefNode]
    if (pNode.purePrefixMinLen < Infinity) return null

    // 3. Pick cHead exiting prefNodes (if still inside) and cTail avoiding all
    //    suffix blockers' last characters.
    let cHead = ''
    if (dPref.inTrie) {
      const forbiddenHead = new Set(pNode.children.keys())
      const preferred = pickSafeQueryChar(new Set([...forbiddenHead, ...blockedLastChars]))
      if (preferred !== null) {
        const hit = verifyMatch(`${mPath}${delim}${preferred}`)
        if (hit !== null) return hit
      }
      cHead = pickSafeQueryChar(forbiddenHead)
      if (cHead === null) return null
    }
    const cTail = pickSafeQueryChar(blockedLastChars)
    if (cTail === null) return null
    const tailStr = (cHead === '' || cHead === cTail && !blockedLastChars.has(cHead)) ? cTail : `${cHead}${cTail}`
    return verifyMatch(`${mPath}${delim}${tailStr}`)
  }

  return {
    keyPrefix,
    keySuffix,
    prefNodes,
    sufNodes,
    initSufNode,
    maxRelevantMinLen,
    advancePref,
    advanceSuf,
    isLeafBlocked,
    constructModeBTail,
  }
}

function addAsciiChoiceTrie(nodes, startNode, options, endNode) {
  const localChildren = new Map()
  const directSeen = new Set()
  for (const opt of options) {
    if (opt.length === 0) continue
    if (opt.length === 1) {
      if (!directSeen.has(opt)) {
        directSeen.add(opt)
        nodes[startNode].push({ str: opt, next: endNode })
      }
      continue
    }
    let cur = startNode
    for (let k = 0; k < opt.length - 1; k++) {
      const ch = opt[k]
      const key = `${cur}:${ch}`
      let mid = localChildren.get(key)
      if (mid === undefined) {
        mid = nodes.length
        nodes.push([])
        localChildren.set(key, mid)
        nodes[cur].push({ str: ch, next: mid })
      }
      cur = mid
    }
    const lastCh = opt[opt.length - 1]
    const endKey = `${cur}:END:${lastCh}`
    if (!localChildren.has(endKey)) {
      localChildren.set(endKey, endNode)
      nodes[cur].push({ str: lastCh, next: endNode })
    }
  }
}

function buildCharDag(tokens, mode) {
  const nodes = [[]]
  const tokenRanges = []
  let curStart = 0
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i]
    const nextStart = nodes.length
    nodes.push([])
    const midStart = nodes.length
    if (tok.kind === 'choices') {
      addAsciiChoiceTrie(nodes, curStart, tok.options, nextStart)
    } else {
      // Literal UTF-8 codepoint stays atomic so UTF-16 surrogate pairs are never split
      nodes[curStart].push({ str: tok.literal, next: nextStart })
      let byteStart = curStart
      for (let b = 0; b < tok.byteOptions.length; b++) {
        const isLastByte = b === tok.byteOptions.length - 1
        let byteEnd = nextStart
        if (!isLastByte) {
          byteEnd = nodes.length
          nodes.push([])
        }
        addAsciiChoiceTrie(nodes, byteStart, tok.byteOptions[b], byteEnd)
        byteStart = byteEnd
      }
    }
    const midEnd = nodes.length
    tokenRanges.push({ start: curStart, midStart, midEnd })
    curStart = nextStart
  }
  const acceptPos = curStart
  const minRemLen = new Array(nodes.length).fill(Infinity)
  minRemLen[acceptPos] = mode === 'B' ? 1 : 0
  // Each token's intermediate nodes point either to higher-ID intermediate nodes
  // (within the same byte) or to a byteEnd / nextStart allocated earlier in the
  // token; iterating in reverse-topological order via explicit relaxation handles
  // multi-byte utf8cp chains cleanly with zero recursion.
  for (let t = tokenRanges.length - 1; t >= 0; t--) {
    const { start, midStart, midEnd } = tokenRanges[t]
    // Relax intermediate nodes until fixed point (at most 3 passes for 4-byte UTF-8)
    let changed = true
    while (changed) {
      changed = false
      for (let u = midEnd - 1; u >= midStart; u--) {
        let best = minRemLen[u]
        for (const edge of nodes[u]) {
          const cand = edge.str.length + minRemLen[edge.next]
          if (cand < best) best = cand
        }
        if (best < minRemLen[u]) {
          minRemLen[u] = best
          changed = true
        }
      }
    }
    let bestStart = minRemLen[start]
    for (const edge of nodes[start]) {
      const cand = edge.str.length + minRemLen[edge.next]
      if (cand < bestStart) bestStart = cand
    }
    minRemLen[start] = bestStart
  }
  return { nodes, acceptPos, minRemLen }
}

function reconstructBfsSpelling(state) {
  const parts = []
  for (let cur = state; cur.parent !== null; cur = cur.parent) {
    parts.push(cur.edgeStr)
  }
  parts.reverse()
  return parts.join('')
}

// [OC R14 #8] Exact unbounded 0-1 BFS over Char-DAG × BlockerDFA supporting:
//   - ASCII tab/LF/CR (\t, \n, \r) self-loops at EVERY character position
//     (matching WHATWG URL stripping everywhere in a URL, including inside %XX),
//   - Trailing U+0000..U+0020 self-loops at acceptPos when allowTrailingStrip
//     is true (matching WHATWG URL trailing trim on patterns ending in '*').
// Guaranteed finite & polynomial: every (pos, inTrie, prefNode, sufNode, effLen)
// product state is expanded at most once at its minimum perturbation cost.
function findUnblockedSpellingWithUrlIgnorables(tokens, automaton, {
  mode,
  verifyMatch,
  allowTrailingStrip = false,
}) {
  const { nodes, acceptPos, minRemLen } = buildCharDag(tokens, mode)
  const startNode = automaton.prefNodes[0]
  if (minRemLen[0] >= startNode.purePrefixMinLen) return null

  const stateKeyOf = (pos, inTrie, prefNode, sufNode, len) => {
    const effLen = inTrie ? 0 : Math.min(len, automaton.prefNodes[prefNode].ancMaxMinLen)
    return `${pos}:${inTrie ? 1 : 0}:${prefNode}:${sufNode}:${effLen}`
  }

  let curQueue = [{
    pos: 0,
    inTrie: true,
    prefNode: 0,
    sufNode: automaton.initSufNode,
    len: 0,
    cost: 0,
    parent: null,
    edgeStr: '',
  }]
  let nextQueue = []
  const bestCost = new Map()
  bestCost.set(stateKeyOf(0, true, 0, automaton.initSufNode, 0), 0)

  while (curQueue.length > 0) {
    for (let head = 0; head < curQueue.length; head++) {
      const state = curQueue[head]
      const sKey = stateKeyOf(state.pos, state.inTrie, state.prefNode, state.sufNode, state.len)
      if (state.cost > (bestCost.get(sKey) ?? Infinity)) continue

      if (state.pos === acceptPos) {
        if (mode === 'A') {
          if (
            state.len > 0
            && !automaton.isLeafBlocked(
              state.inTrie,
              state.prefNode,
              state.sufNode,
              Math.min(state.len, automaton.maxRelevantMinLen),
            )
          ) {
            const hit = verifyMatch(reconstructBfsSpelling(state))
            if (hit !== null) return hit
          }
        } else {
          const mPath = reconstructBfsSpelling(state)
          for (const delim of ['?', '#']) {
            const hit = automaton.constructModeBTail(
              mPath,
              state.inTrie,
              state.prefNode,
              state.sufNode,
              state.len,
              delim,
              verifyMatch,
            )
            if (hit !== null) return hit
          }
        }
      }

      // Cost-0 Char-DAG forward edges
      for (const edge of nodes[state.pos]) {
        const nextPref = automaton.advancePref(state.inTrie, state.prefNode, edge.str)
        const nextLen = state.len + edge.str.length
        if (nextLen + minRemLen[edge.next] >= automaton.prefNodes[nextPref.prefNode].purePrefixMinLen) {
          continue
        }
        const nextSuf = automaton.advanceSuf(state.sufNode, edge.str)
        const nextKey = stateKeyOf(edge.next, nextPref.inTrie, nextPref.prefNode, nextSuf, nextLen)
        if (state.cost < (bestCost.get(nextKey) ?? Infinity)) {
          bestCost.set(nextKey, state.cost)
          curQueue.push({
            pos: edge.next,
            inTrie: nextPref.inTrie,
            prefNode: nextPref.prefNode,
            sufNode: nextSuf,
            len: nextLen,
            cost: state.cost,
            parent: state,
            edgeStr: edge.str,
          })
        }
      }

      // Cost-1 self-loops for WHATWG URL ignorable / trailing-strippable chars
      const loopChars = (state.pos === acceptPos && allowTrailingStrip)
        ? TRAILING_URL_STRIP_CHARS
        : URL_IGNORABLE_CHARS
      const nextCost = state.cost + 1
      for (const ch of loopChars) {
        const nextPref = automaton.advancePref(state.inTrie, state.prefNode, ch)
        const nextLen = state.len + 1
        if (nextLen + minRemLen[state.pos] >= automaton.prefNodes[nextPref.prefNode].purePrefixMinLen) {
          continue
        }
        const nextSuf = automaton.advanceSuf(state.sufNode, ch)
        const nextKey = stateKeyOf(state.pos, nextPref.inTrie, nextPref.prefNode, nextSuf, nextLen)
        if (nextCost < (bestCost.get(nextKey) ?? Infinity)) {
          bestCost.set(nextKey, nextCost)
          nextQueue.push({
            pos: state.pos,
            inTrie: nextPref.inTrie,
            prefNode: nextPref.prefNode,
            sufNode: nextSuf,
            len: nextLen,
            cost: nextCost,
            parent: state,
            edgeStr: ch,
          })
        }
      }
    }
    curQueue = nextQueue
    nextQueue = []
  }

  return null
}

function findUnblockedSpelling(tokens, automaton, { mode, verifyMatch, allowTrailingStrip = false }) {
  const n = tokens.length

  // Fast path: normal printable spellings without inserted \t/\n/\r or trailing 0x00..0x20
  if (!(mode === 'A' && n === 0)) {
    const minRemLen = new Array(n + 1).fill(0)
    minRemLen[n] = mode === 'B' ? 1 : 0
    for (let i = n - 1; i >= 0; i--) {
      const tok = tokens[i]
      let tokMin = Infinity
      if (tok.kind === 'choices') {
        for (const opt of tok.options) {
          if (opt.length < tokMin) tokMin = opt.length
        }
      } else {
        tokMin = Math.min(tok.literal.length, tok.byteOptions.length * 3)
      }
      minRemLen[i] = minRemLen[i + 1] + tokMin
    }

    const deadStates = new Set()
    const chosenParts = []

    const dfs = (i, subIdx, inTrie, prefNode, sufNode, len) => {
      const pNode = automaton.prefNodes[prefNode]
      const remMin = subIdx === 0
        ? minRemLen[i]
        : minRemLen[i + 1] + (tokens[i].byteOptions.length - subIdx) * 3
      if (len + remMin >= pNode.purePrefixMinLen) return null

      const effLen = inTrie ? 0 : Math.min(len, pNode.ancMaxMinLen)
      const stateKey = `${i}:${subIdx}:${inTrie ? 1 : 0}:${prefNode}:${sufNode}:${effLen}`
      if (deadStates.has(stateKey)) return null

      if (i === n) {
        if (mode === 'A') {
          if (len > 0 && !automaton.isLeafBlocked(inTrie, prefNode, sufNode, Math.min(len, automaton.maxRelevantMinLen))) {
            const hit = verifyMatch(chosenParts.join(''))
            if (hit !== null) return hit
          }
        } else {
          const mPath = chosenParts.join('')
          for (const delim of ['?', '#']) {
            const hit = automaton.constructModeBTail(mPath, inTrie, prefNode, sufNode, len, delim, verifyMatch)
            if (hit !== null) return hit
          }
        }
        deadStates.add(stateKey)
        return null
      }

      const tok = tokens[i]
      if (tok.kind === 'choices') {
        for (const opt of tok.options) {
          const nextPref = automaton.advancePref(inTrie, prefNode, opt)
          const nextSuf = automaton.advanceSuf(sufNode, opt)
          chosenParts.push(opt)
          const hit = dfs(i + 1, 0, nextPref.inTrie, nextPref.prefNode, nextSuf, len + opt.length)
          chosenParts.pop()
          if (hit !== null) return hit
        }
      } else if (subIdx === 0) {
        // Literal UTF-8 codepoint branch
        {
          const lit = tok.literal
          const nextPref = automaton.advancePref(inTrie, prefNode, lit)
          const nextSuf = automaton.advanceSuf(sufNode, lit)
          chosenParts.push(lit)
          const hit = dfs(i + 1, 0, nextPref.inTrie, nextPref.prefNode, nextSuf, len + lit.length)
          chosenParts.pop()
          if (hit !== null) return hit
        }
        // Per-byte %XX mixed-case UTF-8 branch
        for (const byteOpt of tok.byteOptions[0]) {
          const nextPref = automaton.advancePref(inTrie, prefNode, byteOpt)
          const nextSuf = automaton.advanceSuf(sufNode, byteOpt)
          chosenParts.push(byteOpt)
          const nextI = tok.byteOptions.length === 1 ? i + 1 : i
          const nextSub = tok.byteOptions.length === 1 ? 0 : 1
          const hit = dfs(nextI, nextSub, nextPref.inTrie, nextPref.prefNode, nextSuf, len + byteOpt.length)
          chosenParts.pop()
          if (hit !== null) return hit
        }
      } else {
        const nextI = subIdx + 1 === tok.byteOptions.length ? i + 1 : i
        const nextSub = subIdx + 1 === tok.byteOptions.length ? 0 : subIdx + 1
        for (const byteOpt of tok.byteOptions[subIdx]) {
          const nextPref = automaton.advancePref(inTrie, prefNode, byteOpt)
          const nextSuf = automaton.advanceSuf(sufNode, byteOpt)
          chosenParts.push(byteOpt)
          const hit = dfs(nextI, nextSub, nextPref.inTrie, nextPref.prefNode, nextSuf, len + byteOpt.length)
          chosenParts.pop()
          if (hit !== null) return hit
        }
      }

      deadStates.add(stateKey)
      return null
    }

    const fastHit = dfs(0, 0, true, 0, automaton.initSufNode, 0)
    if (fastHit !== null) return fastHit
  }

  // Fallback exact product automaton: allows arbitrary \t/\n/\r insertions and
  // (when allowTrailingStrip is true in Mode A) arbitrary trailing U+0000..U+0020.
  return findUnblockedSpellingWithUrlIgnorables(tokens, automaton, {
    mode,
    verifyMatch,
    allowTrailingStrip: mode === 'A' && allowTrailingStrip,
  })
}

function constrainLeadingHexTokens(tokens, requiredHexChars) {
  if (requiredHexChars <= 0) return tokens
  const out = tokens.slice()
  let remaining = requiredHexChars
  for (let i = 0; i < out.length && remaining > 0; i++) {
    const tok = out[i]
    if (tok.kind !== 'choices') return null
    const filtered = tok.options.filter(opt => {
      if (opt.length === 0) return false
      const checkLen = Math.min(opt.length, remaining)
      for (let k = 0; k < checkLen; k++) {
        if (!isHexChar(opt[k])) return false
      }
      return true
    })
    if (filtered.length === 0) return null
    out[i] = { kind: 'choices', options: filtered }
    remaining -= Math.min(remaining, filtered[0].length)
  }
  return remaining === 0 ? out : null
}

function constrainLeadingExactPrefix(tokens, requiredPrefix) {
  if (!requiredPrefix) return tokens
  const out = tokens.slice()
  let pos = 0
  for (let i = 0; i < out.length && pos < requiredPrefix.length; i++) {
    const tok = out[i]
    if (tok.kind !== 'choices') return null
    const rem = requiredPrefix.slice(pos)
    const filtered = tok.options.filter(opt => {
      if (opt.length === 0) return false
      const checkLen = Math.min(opt.length, rem.length)
      return opt.slice(0, checkLen) === rem.slice(0, checkLen)
    })
    if (filtered.length === 0) return null
    const stepLen = Math.min(filtered[0].length, rem.length)
    const uniform = filtered.filter(opt => Math.min(opt.length, rem.length) === stepLen)
    if (uniform.length === 0) return null
    out[i] = { kind: 'choices', options: uniform }
    pos += stepLen
  }
  return pos === requiredPrefix.length ? out : null
}

// [OC R12 #9 / Pi R14 #11-#12 / Pi R15 #12 / OC R13 #9 / Pi R16 #9-#10 / DSH R16 #11 / OC R14 #7-#8]
// Exact unbounded wildcard reachability solver matching Node 24.22.2:
//   - Mode A: direct post-substitution match (single-'*' and repeated-'*'),
//     including trailing '%'/'%<hex>'/adjacent-'**'/partial-UTF-8 percent-escape
//     completion across '*' boundaries, exact unbounded per-byte mixed-case
//     UTF-8 percent-encoding avoidance, interior \t/\n/\r stripping, and
//     unbounded trailing U+0000..U+0020 stripping when stars are at URL end.
//   - Mode B: post-substitution URL query/fragment truncation ('?1', '?2', ...,
//     '#1', ...) for ANY loadable regular file F matching the target prefix
//     before the first '*' (including F === prefix where rest === ''), with
//     deterministic O(m) blocker avoidance and interior \t/\n/\r stripping.
function findReachableWildcardTargets(subpath, parsedTarget, regularFiles, exportsMap, evalConditions, {
  isJsonSubpath,
  inTypesBranch,
  file,
  slot,
}) {
  if (resolveExportEntry(exportsMap[subpath], evalConditions) !== parsedTarget.raw) {
    return []
  }

  const automaton = buildPatternBlockerAutomaton(exportsMap, subpath)
  const { starCount, stage1Template, pathname, suffix, rawPatternParts, prefixSpec } = parsedTarget
  const prefixBytes = prefixSpec.bytes
  const rawEndsWithStar = suffix === '' && pathname.endsWith('*')
  const allStarsContiguousAtEnd = rawEndsWithStar && pathname.endsWith('*'.repeat(starCount))

  // Precompute zero-payload decoded target (when every '*' is replaced by '' /
  // ignorable \t/\n/\r or trailing 0x00..0x20, e.g. "./in*dex.mjs",
  // "./index.mjs*", "./index.mjs**", "./adapter/arti%6*6acts.mjs").
  let zeroPayloadDecodedRel = null
  try {
    const zeroDecoded = decodeAndValidateExportTarget(stage1Template.replaceAll('*', ''), {
      allowWildcardTarget: false,
      field: 'package.json#exports',
      targetLabel: subpath,
      file,
      slot,
    })
    zeroPayloadDecodedRel = zeroDecoded.decodedRel
  } catch {
    zeroPayloadDecodedRel = null
  }

  // [OC R14 #7] Precompute single-char seam matches for starCount >= 2 across
  // all 22 ASCII hex chars + '%' (handles %**, %***, %**6, %*6*, %**66, %c3%**,
  // *66*66, etc. for arbitrary star counts in O(1) per pattern!).
  const singleCharSeamMatches = new Map()
  if (starCount >= 2) {
    for (const ch of SINGLE_CHAR_SEAM_CANDIDATES) {
      let decoded
      try {
        decoded = decodeAndValidateExportTarget(stage1Template.replaceAll('*', () => ch), {
          allowWildcardTarget: false,
          field: 'package.json#exports',
          targetLabel: subpath,
          file,
          slot,
        })
      } catch {
        continue
      }
      let list = singleCharSeamMatches.get(decoded.decodedRel)
      if (!list) {
        list = []
        singleCharSeamMatches.set(decoded.decodedRel, list)
      }
      list.push(ch)
    }
  }

  // Precompute Mode A suffix specs for starCount === 1
  const singleStarSuffixSpecs = []
  if (starCount === 1) {
    const rawSuffix = rawPatternParts[1]
    for (let consumeHex = 0; consumeHex <= 2; consumeHex++) {
      if (rawSuffix.length < consumeHex) break
      let allHex = true
      for (let k = 0; k < consumeHex; k++) {
        if (!isHexChar(rawSuffix[k])) {
          allHex = false
          break
        }
      }
      if (!allHex) break
      const tailSpec = parseRawExportFragmentToBytes(rawSuffix.slice(consumeHex), { allowTrailingIncomplete: false })
      if (!tailSpec) continue
      singleStarSuffixSpecs.push({
        suffixLeadHex: rawSuffix.slice(0, consumeHex),
        suffixTailBytes: tailSpec.bytes,
        allowLiteralTrailingSpace: rawSuffix.length > 0,
      })
    }
  }

  // Precompute Mode A specs for starCount >= 2
  let cleanMultiStarDecodedParts = null
  let cleanMultiStarLiteralLen = 0
  let laterPartRequiredHex = 0
  if (starCount >= 2) {
    let allClean = true
    const decoded = []
    for (const part of rawPatternParts) {
      if (part.includes('\\') || /%(?:2f|5c)/i.test(part)) {
        allClean = false
        break
      }
      try {
        const dec = decodeURIComponent(part)
        if (dec.includes('\\') || ASCII_CONTROL_CHAR_RE.test(dec)) {
          allClean = false
          break
        }
        decoded.push(dec)
      } catch {
        allClean = false
        break
      }
    }
    if (allClean) {
      cleanMultiStarDecodedParts = decoded
      for (const p of decoded) cleanMultiStarLiteralLen += p.length
    }
    for (let j = 1; j < starCount; j++) {
      const part = rawPatternParts[j]
      if (part.endsWith('%')) {
        laterPartRequiredHex = Math.max(laterPartRequiredHex, 2)
      } else if (part.length >= 2 && part[part.length - 2] === '%' && isHexChar(part[part.length - 1])) {
        laterPartRequiredHex = Math.max(laterPartRequiredHex, 1)
      }
    }
  }

  const importableTargets = []

  for (const relPath of regularFiles) {
    if (!isAllowedExportTargetExtension(relPath, { isJsonSubpath, inTypesBranch })) continue
    if (relPath.split('/').some(seg => seg === '' || seg === '.' || seg === '..' || seg.toLowerCase() === 'node_modules')) {
      continue
    }
    const targetBytes = Buffer.from(relPath, 'utf8')
    if (targetBytes.length < prefixBytes.length || !targetBytes.subarray(0, prefixBytes.length).equals(prefixBytes)) {
      continue
    }

    const verifyMatch = matchSpelling => {
      if (!isValidPatternMatch(subpath, matchSpelling)) return null
      const concreteSubpath = `${automaton.keyPrefix}${matchSpelling}${automaton.keySuffix}`
      const hit = resolveSubpathExportWithKey(exportsMap, concreteSubpath, evalConditions)
      if (!hit || hit.key !== subpath) return null
      let resolvedTarget
      try {
        resolvedTarget = decodeAndValidateExportTarget(stage1Template.replaceAll('*', () => matchSpelling), {
          allowWildcardTarget: false,
          field: 'package.json#exports',
          targetLabel: concreteSubpath,
          file,
          slot,
        })
      } catch {
        return null
      }
      if (resolvedTarget.decodedRel !== relPath) return null
      if (!regularFiles.has(resolvedTarget.decodedRel)) return null
      if (!isAllowedExportTargetExtension(resolvedTarget.decodedRel, { isJsonSubpath, inTypesBranch })) {
        return null
      }
      return resolvedTarget.decodedRel
    }

    let resolvedRel = null

    // Mode A: Direct post-substitution match (non-truncating)
    if (starCount === 1) {
      for (const sufSpec of singleStarSuffixSpecs) {
        const sufLen = sufSpec.suffixTailBytes.length
        if (prefixBytes.length + sufLen > targetBytes.length) continue
        if (sufLen > 0 && !targetBytes.subarray(targetBytes.length - sufLen).equals(sufSpec.suffixTailBytes)) {
          continue
        }
        const midBytes = targetBytes.subarray(prefixBytes.length, targetBytes.length - sufLen)
        const tokens = buildTokensForByteSlice(midBytes, {
          trailingHex: prefixSpec.trailingHex,
          suffixLeadHex: sufSpec.suffixLeadHex,
          allowLiteralTrailingSpace: sufSpec.allowLiteralTrailingSpace,
        })
        if (!tokens) continue
        resolvedRel = findUnblockedSpelling(tokens, automaton, {
          mode: 'A',
          verifyMatch,
          allowTrailingStrip: allStarsContiguousAtEnd,
        })
        if (resolvedRel !== null) break
      }
    } else {
      // starCount >= 2: fast exact path for clean literal parts
      if (cleanMultiStarDecodedParts !== null) {
        const firstPart = cleanMultiStarDecodedParts[0]
        const lastPart = cleanMultiStarDecodedParts[starCount]
        const rem = relPath.length - cleanMultiStarLiteralLen
        if (
          rem > 0
          && rem % starCount === 0
          && (firstPart.length === 0 || relPath.startsWith(firstPart))
          && (lastPart.length === 0 || relPath.endsWith(lastPart))
        ) {
          const matchLen = rem / starCount
          const decodedM = relPath.slice(firstPart.length, firstPart.length + matchLen)
          if (cleanMultiStarDecodedParts.join(decodedM) === relPath) {
            const tokens = tokenizeUtf8ByteSlice(Buffer.from(decodedM, 'utf8'), {
              allowLiteralTrailingSpace: true,
            })
            if (tokens && tokens.length > 0) {
              resolvedRel = findUnblockedSpelling(tokens, automaton, {
                mode: 'A',
                verifyMatch,
                allowTrailingStrip: false,
              })
            }
          }
        }
      }
      // [OC R14 #7] starCount >= 2: single-char hex/'%' seam matches (%**, %***, %**6, %*6*, %**66, etc.)
      if (resolvedRel === null) {
        const singleChars = singleCharSeamMatches.get(relPath)
        if (singleChars && singleChars.length > 0) {
          resolvedRel = findUnblockedSpelling([{ kind: 'choices', options: singleChars }], automaton, {
            mode: 'A',
            verifyMatch,
            allowTrailingStrip: false,
          })
        }
      }
      // starCount >= 2: general percent-escape seam scan across '*' boundaries
      // (including adjacent '**' where M ends in '%' or '%<hex>' completed by M[0..1]
      //  or '*<1hex>*' where M ends in '%' completed by rawPatternParts[1][0] + M[0])
      if (
        resolvedRel === null
        && (
          prefixSpec.trailingHex !== null
          || cleanMultiStarDecodedParts === null
          || rawPatternParts[1].length === 0
          || rawEndsWithStar
          || isHexChar(rawPatternParts[1][0])
        )
      ) {
        const secondRaw = rawPatternParts[1]
        for (let endByteIdx = prefixBytes.length + 1; endByteIdx <= targetBytes.length && resolvedRel === null; endByteIdx++) {
          const firstSlice = targetBytes.subarray(prefixBytes.length, endByteIdx)
          const lastByte = firstSlice[firstSlice.length - 1]
          for (let consumeNextHex = 0; consumeNextHex <= 2 && resolvedRel === null; consumeNextHex++) {
            const seamEndOptions = []
            if (consumeNextHex === 0) {
              seamEndOptions.push({ suffixLeadHex: '', requiredLeadPrefix: '' })
            } else if (consumeNextHex === 1) {
              if (secondRaw.length >= 1) {
                if (isHexChar(secondRaw[0])) {
                  seamEndOptions.push({ suffixLeadHex: secondRaw[0], requiredLeadPrefix: '' })
                }
              } else {
                // Adjacent '**': M ends in '%<hi>', next '*' supplies M[0] = <lo>
                for (const lo of hexNibbleVariants(lastByte & 0xf)) {
                  seamEndOptions.push({ suffixLeadHex: lo, requiredLeadPrefix: lo })
                }
              }
            } else if (secondRaw.length >= 2) {
              if (isHexChar(secondRaw[0]) && isHexChar(secondRaw[1])) {
                seamEndOptions.push({ suffixLeadHex: secondRaw.slice(0, 2), requiredLeadPrefix: '' })
              }
            } else if (secondRaw.length === 1) {
              // '*<1hex>*': M ends in '%', secondRaw[0] = <hi>, next '*' supplies M[0] = <lo>
              if (
                isHexChar(secondRaw[0])
                && ((lastByte >> 4) & 0xf).toString(16) === secondRaw[0].toLowerCase()
              ) {
                for (const lo of hexNibbleVariants(lastByte & 0xf)) {
                  seamEndOptions.push({ suffixLeadHex: `${secondRaw[0]}${lo}`, requiredLeadPrefix: lo })
                }
              }
            } else {
              // Adjacent '**': M ends in '%', next '*' supplies M[0..1] = <hi><lo>
              for (const hex2 of hexByteVariants(lastByte, '')) {
                seamEndOptions.push({ suffixLeadHex: hex2, requiredLeadPrefix: hex2 })
              }
            }

            for (const { suffixLeadHex, requiredLeadPrefix } of seamEndOptions) {
              let tokens = buildTokensForByteSlice(firstSlice, {
                trailingHex: prefixSpec.trailingHex,
                suffixLeadHex,
                allowLiteralTrailingSpace: true,
              })
              if (!tokens || tokens.length === 0) continue
              if (requiredLeadPrefix.length > 0) {
                tokens = constrainLeadingExactPrefix(tokens, requiredLeadPrefix)
                if (!tokens) continue
              }
              if (laterPartRequiredHex > 0) {
                tokens = constrainLeadingHexTokens(tokens, laterPartRequiredHex)
                if (!tokens) continue
              }
              // [Pi R17 #7 / Pi R17 #8] Leading hex-case variants on a '%' seam
              // (e.g., '6a' vs '6A' in "./api/%*/*.mjs" -> "api/jA/6AA.mjs") decode
              // identically at the '%' seam but produce distinct literal characters
              // at non-'%' '*' occurrences. Test each seam-boundary case variant.
              const firstVariants = (prefixSpec.trailingHex !== null && tokens[0].kind === 'choices')
                ? tokens[0].options
                : [null]
              const lastIdx = tokens.length - 1
              const lastVariants = (consumeNextHex > 0 && lastIdx > 0 && tokens[lastIdx].kind === 'choices')
                ? tokens[lastIdx].options
                : [null]
              for (const v0 of firstVariants) {
                for (const vLast of lastVariants) {
                  const variantTokens = (v0 === null && vLast === null) ? tokens : tokens.slice()
                  if (v0 !== null) variantTokens[0] = { kind: 'choices', options: [v0] }
                  if (vLast !== null) variantTokens[lastIdx] = { kind: 'choices', options: [vLast] }
                  const m0 = firstSpellingFromTokens(variantTokens)
                  let canonicalCheck
                  try {
                    canonicalCheck = decodeAndValidateExportTarget(stage1Template.replaceAll('*', () => m0), {
                      allowWildcardTarget: false,
                      field: 'package.json#exports',
                      targetLabel: subpath,
                      file,
                      slot,
                    })
                  } catch {
                    continue
                  }
                  if (canonicalCheck.decodedRel !== relPath) continue
                  resolvedRel = findUnblockedSpelling(variantTokens, automaton, {
                    mode: 'A',
                    verifyMatch,
                    allowTrailingStrip: false,
                  })
                  if (resolvedRel !== null) break
                }
                if (resolvedRel !== null) break
              }
              if (resolvedRel !== null) break
            }
          }
        }
      }
    }

    // Zero-payload Mode A fallback (e.g. "./in*dex.mjs", "./in**dex.mjs",
    // "./index.mjs*", "./index.mjs**", "./adapter/arti%**66acts.mjs") where
    // match consists solely of \t/\n/\r or trailing U+0000..U+0020.
    if (resolvedRel === null && zeroPayloadDecodedRel === relPath) {
      resolvedRel = findUnblockedSpelling([], automaton, {
        mode: 'A',
        verifyMatch,
        allowTrailingStrip: allStarsContiguousAtEnd,
      })
    }

    // Mode B: Post-substitution URL query/fragment truncation ('?1', '#1', ...)
    if (resolvedRel === null) {
      const remBytes = targetBytes.subarray(prefixBytes.length)
      const modeBTokens = buildTokensForByteSlice(remBytes, {
        trailingHex: prefixSpec.trailingHex,
        suffixLeadHex: '',
        allowLiteralTrailingSpace: true,
      })
      if (modeBTokens !== null) {
        resolvedRel = findUnblockedSpelling(modeBTokens, automaton, {
          mode: 'B',
          verifyMatch,
          allowTrailingStrip: false,
        })
      }
    }

    if (resolvedRel !== null) {
      importableTargets.push(resolvedRel)
    }
  }

  return importableTargets
}

function validateDeclaredExportsNode(node, keyPath, regularFiles, collectedTargets, {
  file,
  slot,
  exportsMap,
  subpath = '.',
  allowWildcardTarget = false,
  isJsonSubpath = false,
  inTypesBranch = false,
  branchConditions = [],
}) {
  const fail = detail => Object.assign(
    new Error(`Published archive ${file} failed package.json exports validation at ${keyPath}: ${detail}`),
    { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'package.json#exports', target: keyPath, ...(slot !== undefined ? { slot } : {}) },
  )
  if (node === null) return
  if (typeof node === 'string') {
    const parsedTarget = decodeAndValidateExportTarget(node, {
      allowWildcardTarget,
      field: 'package.json#exports',
      targetLabel: keyPath,
      file,
      slot,
    })
    if (parsedTarget.isWildcard) {
      const evalConditions = branchConditions.length === 0
        ? NODE_ESM_RUNTIME_CONDITIONS
        : new Set(branchConditions.includes('default') ? branchConditions : [...branchConditions, 'default'])
      const importableTargets = findReachableWildcardTargets(
        subpath,
        parsedTarget,
        regularFiles,
        exportsMap,
        evalConditions,
        { isJsonSubpath, inTypesBranch, file, slot },
      )
      if (importableTargets.length === 0) {
        throw fail(`wildcard export target ${JSON.stringify(node)} has zero importable archived regular files`)
      }
      collectedTargets.push(...importableTargets)
      return
    }
    const { decodedRel } = parsedTarget
    // [Pi R11 #13] Reject unloadable non-JS code export targets (e.g., .md, .txt,
    // .bpf, .MJS) that fail Node 24 ESM loading with ERR_UNKNOWN_FILE_EXTENSION.
    if (!isAllowedExportTargetExtension(decodedRel, { isJsonSubpath, inTypesBranch })) {
      if (inTypesBranch) {
        throw fail(`unsupported types export target extension ${JSON.stringify(node)}`)
      }
      if (isJsonSubpath) {
        throw fail(`JSON subpath export target must end with ".json": ${JSON.stringify(node)}`)
      }
      throw fail(`code export target must have a Node-ESM-loadable JS extension (.mjs, .js, .cjs): ${JSON.stringify(node)}`)
    }
    if (!regularFiles.has(decodedRel)) {
      throw fail(`missing regular file member package/${decodedRel}`)
    }
    collectedTargets.push(decodedRel)
    return
  }
  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i++) {
      validateDeclaredExportsNode(node[i], `${keyPath}[${i}]`, regularFiles, collectedTargets, {
        file,
        slot,
        exportsMap,
        subpath,
        allowWildcardTarget,
        isJsonSubpath,
        inTypesBranch,
        branchConditions,
      })
    }
    return
  }
  if (typeof node === 'object') {
    const entries = Object.entries(node)
    for (const [k, v] of entries) {
      if (!k || k.startsWith('.') || isArrayIndexKey(k)) {
        throw fail(`invalid condition key ${JSON.stringify(k)}`)
      }
      validateDeclaredExportsNode(v, `${keyPath}.${k}`, regularFiles, collectedTargets, {
        file,
        slot,
        exportsMap,
        subpath,
        allowWildcardTarget,
        isJsonSubpath,
        inTypesBranch: inTypesBranch || k === 'types',
        branchConditions: [...branchConditions, k],
      })
    }
    return
  }
  throw fail(`unsupported exports value type ${typeof node}`)
}

function validateTarballDeclaredFiles(embeddedPkg, embeddedCompat, regularFiles, row, file) {
  const slot = row ? row.slot : embeddedCompat.slot
  const slotLine = lineBySlot.get(slot)
  if (!slotLine) {
    throw Object.assign(
      new Error(`Published archive ${file} references unknown slot ${slot}`),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'slot' },
    )
  }
  const expectedEntryRel = slotLine.era <= 1 ? 'server.mjs' : 'index.mjs'

  // 1. Validate package.json#main (must exist, be a safe relative path, have a
  //    Node JS extension, match era entry point, and exist as a regular file)
  if (!Object.hasOwn(embeddedPkg, 'main') || typeof embeddedPkg.main !== 'string' || !embeddedPkg.main) {
    throw Object.assign(
      new Error(`Published archive ${file} embedded package.json is missing valid main entry point`),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'package.json#main' },
    )
  }
  const mainRel = normalizeDeclaredPackagePath(embeddedPkg.main, { field: 'package.json#main', file, slot })
  if (!isNodeEsmJsExtension(mainRel)) {
    throw Object.assign(
      new Error(`Published archive ${file} main entry point (${embeddedPkg.main}) must have a Node JS extension (.mjs, .js, .cjs)`),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'package.json#main', target: mainRel },
    )
  }
  if (!regularFiles.has(mainRel)) {
    throw Object.assign(
      new Error(`Published archive ${file} is missing declared main entry point package/${mainRel}`),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'package.json#main', target: mainRel },
    )
  }
  if (mainRel !== expectedEntryRel) {
    throw Object.assign(
      new Error(`Published archive ${file} main entry point (${embeddedPkg.main}) contradicts slot ${slot} era ${slotLine.era} (expected ./${expectedEntryRel})`),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'package.json#main', expected: `./${expectedEntryRel}`, actual: embeddedPkg.main },
    )
  }

  // 2. Validate package.json#exports recursively (never skipping wildcard keys)
  //    and verify required slot subpaths actually resolve under Node ESM runtime conditions.
  if (!Object.hasOwn(embeddedPkg, 'exports') || !embeddedPkg.exports || typeof embeddedPkg.exports !== 'object' || Array.isArray(embeddedPkg.exports)) {
    throw Object.assign(
      new Error(`Published archive ${file} embedded package.json is missing valid exports map`),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'package.json#exports' },
    )
  }
  const topLevelExports = Object.entries(embeddedPkg.exports)
  if (topLevelExports.length === 0) {
    throw Object.assign(
      new Error(`Published archive ${file} embedded package.json exports map is empty`),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'package.json#exports' },
    )
  }
  const allExportTargets = []
  for (const [subpath, target] of topLevelExports) {
    const allowWildcardTarget = validateExportSubpathKey(subpath, { file, slot })
    const isJsonSubpath = subpath.endsWith('.json')
    validateDeclaredExportsNode(
      target,
      `exports[${JSON.stringify(subpath)}]`,
      regularFiles,
      allExportTargets,
      { file, slot, exportsMap: embeddedPkg.exports, subpath, allowWildcardTarget, isJsonSubpath, inTypesBranch: false },
    )
  }

  const assertSubpathTargets = (subpath, expectedRel) => {
    const resolved = resolveSubpathExport(embeddedPkg.exports, subpath, NODE_ESM_RUNTIME_CONDITIONS)
    if (typeof resolved !== 'string') {
      throw Object.assign(
        new Error(`Published archive ${file} embedded package.json exports[${JSON.stringify(subpath)}] is missing or not loadable under Node ESM runtime conditions`),
        { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'package.json#exports', target: subpath, expected: `./${expectedRel}` },
      )
    }
    const { decodedRel: resolvedRel } = decodeAndValidateExportTarget(resolved, {
      allowWildcardTarget: false,
      field: 'package.json#exports',
      targetLabel: subpath,
      file,
      slot,
    })
    if (subpath.endsWith('.json')) {
      if (path.posix.extname(resolvedRel) !== '.json') {
        throw Object.assign(
          new Error(`Published archive ${file} embedded package.json exports[${JSON.stringify(subpath)}] must resolve to a .json file`),
          { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'package.json#exports', target: subpath, actual: `./${resolvedRel}` },
        )
      }
    } else if (!isNodeEsmJsExtension(resolvedRel)) {
      throw Object.assign(
        new Error(`Published archive ${file} embedded package.json exports[${JSON.stringify(subpath)}] resolves to non-JS target ./${resolvedRel}`),
        { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'package.json#exports', target: subpath, actual: `./${resolvedRel}` },
      )
    }
    if (resolvedRel !== expectedRel || !regularFiles.has(resolvedRel)) {
      throw Object.assign(
        new Error(`Published archive ${file} embedded package.json exports[${JSON.stringify(subpath)}] resolves to ./${resolvedRel} instead of ./${expectedRel}`),
        { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'package.json#exports', target: subpath, expected: `./${expectedRel}`, actual: `./${resolvedRel}` },
      )
    }
    allExportTargets.push(resolvedRel)
  }
  assertSubpathTargets('.', expectedEntryRel)
  assertSubpathTargets('./host', 'adapter/opencode-host.mjs')
  assertSubpathTargets('./package.json', 'package.json')
  if (slotLine.era < 4) {
    assertSubpathTargets('./tui', 'tui.mjs')
  } else {
    // [OC R11 #13] Use full Node 24 PACKAGE_EXPORTS_RESOLVE subpath lookup so
    // wildcard patterns (e.g. "./*": "./index.mjs", "./t*": "./index.mjs") cannot
    // expose prohibited ./tui on era 4, while honoring explicit "./tui": null blocks.
    const resolvedTui = resolveSubpathExport(embeddedPkg.exports, './tui', NODE_ESM_RUNTIME_CONDITIONS)
    if (resolvedTui !== null) {
      throw Object.assign(
        new Error(`Published archive ${file} for era ${slotLine.era} slot ${slot} must not export ./tui (resolved to ${resolvedTui})`),
        { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'package.json#exports', target: './tui', actual: resolvedTui },
      )
    }
  }

  // 3. Validate package.json#bin (if present: no wildcards, every target must exist as regular file)
  const allBinTargets = []
  if (Object.hasOwn(embeddedPkg, 'bin') && embeddedPkg.bin !== undefined) {
    if (typeof embeddedPkg.bin === 'string') {
      const binRel = normalizeDeclaredPackagePath(embeddedPkg.bin, { field: 'package.json#bin', file, slot })
      if (!regularFiles.has(binRel)) {
        throw Object.assign(
          new Error(`Published archive ${file} is missing declared bin target package/${binRel}`),
          { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'package.json#bin', target: binRel },
        )
      }
      allBinTargets.push(binRel)
    } else if (embeddedPkg.bin && typeof embeddedPkg.bin === 'object' && !Array.isArray(embeddedPkg.bin)) {
      const binEntries = Object.entries(embeddedPkg.bin)
      if (binEntries.length === 0) {
        throw Object.assign(
          new Error(`Published archive ${file} embedded package.json bin object is empty`),
          { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'package.json#bin' },
        )
      }
      for (const [binName, binTarget] of binEntries) {
        if (!isSafeEntryName(binName)) {
          throw Object.assign(
            new Error(`Published archive ${file} embedded package.json has invalid bin command name ${JSON.stringify(binName)}`),
            { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'package.json#bin' },
          )
        }
        const binRel = normalizeDeclaredPackagePath(binTarget, { field: `package.json#bin.${binName}`, file, slot })
        if (!regularFiles.has(binRel)) {
          throw Object.assign(
            new Error(`Published archive ${file} is missing declared bin.${binName} target package/${binRel}`),
            { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'package.json#bin', target: binRel },
          )
        }
        allBinTargets.push(binRel)
      }
    } else {
      throw Object.assign(
        new Error(`Published archive ${file} embedded package.json has invalid bin field`),
        { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'package.json#bin' },
      )
    }
  }

  // 4. Validate package.json#files (if present: every concrete non-glob non-negated entry must exist as a regular file or non-empty directory prefix)
  if (Object.hasOwn(embeddedPkg, 'files') && embeddedPkg.files !== undefined) {
    if (!Array.isArray(embeddedPkg.files)) {
      throw Object.assign(
        new Error(`Published archive ${file} embedded package.json files field must be an array`),
        { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'package.json#files' },
      )
    }
    for (const entry of embeddedPkg.files) {
      if (typeof entry !== 'string' || !entry) {
        throw Object.assign(
          new Error(`Published archive ${file} embedded package.json files contains invalid entry`),
          { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'package.json#files' },
        )
      }
      if (entry.startsWith('!') || /[*?[\]{}]/.test(entry)) continue
      const fileRel = normalizeDeclaredPackagePath(entry, { allowDirectory: true, field: 'package.json#files', file, slot })
      const prefix = `${fileRel}/`
      let foundFileOrDir = regularFiles.has(fileRel)
      if (!foundFileOrDir) {
        for (const member of regularFiles) {
          if (member.startsWith(prefix)) {
            foundFileOrDir = true
            break
          }
        }
      }
      if (!foundFileOrDir) {
        throw Object.assign(
          new Error(`Published archive ${file} is missing declared files member package/${fileRel}`),
          { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'package.json#files', target: fileRel },
        )
      }
    }
  }

  // 5. Validate known required regular-file entry points for the slot
  const requiredSlotFiles = ['package.json', 'OPENCODE-COMPATIBILITY.json', 'index.mjs', 'adapter/opencode-host.mjs']
  if (slotLine.era <= 1) requiredSlotFiles.push('server.mjs')
  if (slotLine.era < 4) requiredSlotFiles.push('tui.mjs')
  for (const reqFile of requiredSlotFiles) {
    if (!regularFiles.has(reqFile)) {
      throw Object.assign(
        new Error(`Published archive ${file} is missing required slot ${slot} regular file member package/${reqFile}`),
        { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'archive#entry', target: reqFile },
      )
    }
  }

  return {
    mainRel,
    exportTargets: [...new Set(allExportTargets)],
    binTargets: [...new Set(allBinTargets)],
    requiredSlotFiles,
  }
}

function verifyPackArchiveTarball(tgzBytes, row, file) {
  const { manifests: members, regularFiles } = parseTarArchive(tgzBytes, file)
  const embeddedPkg = members.get('package/package.json')
  if (!embeddedPkg) {
    throw Object.assign(
      new Error(`Published archive ${file} is missing package/package.json`),
      { code: 'PACK_INTEGRITY_MISMATCH', file, ...(row ? { slot: row.slot } : {}) },
    )
  }
  if (embeddedPkg.name !== manifest.name) {
    throw Object.assign(
      new Error(`Published archive ${file} embedded package.json name mismatch: expected ${manifest.name}, got ${embeddedPkg.name}`),
      { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'package.json#name', ...(row ? { slot: row.slot } : {}) },
    )
  }
  if (typeof embeddedPkg.version !== 'string' || !embeddedPkg.version) {
    throw Object.assign(
      new Error(`Published archive ${file} embedded package.json missing version`),
      { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'package.json#version', ...(row ? { slot: row.slot } : {}) },
    )
  }
  if (row) {
    if (embeddedPkg.version !== row.packageVersion) {
      throw Object.assign(
        new Error(`Published archive ${file} embedded package.json version mismatch: expected ${row.packageVersion}, got ${embeddedPkg.version}`),
        { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: 'package.json#version', expected: row.packageVersion, actual: embeddedPkg.version },
      )
    }
  } else if (`${manifest.name}-${embeddedPkg.version}.tgz` !== file) {
    throw Object.assign(
      new Error(`Published archive ${file} filename contradicts embedded package.json version ${embeddedPkg.version}`),
      { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'package.json#version' },
    )
  }

  const embeddedCompat = members.get('package/OPENCODE-COMPATIBILITY.json')
  if (!embeddedCompat) {
    throw Object.assign(
      new Error(`Published archive ${file} is missing package/OPENCODE-COMPATIBILITY.json`),
      { code: 'PACK_INTEGRITY_MISMATCH', file, ...(row ? { slot: row.slot } : {}) },
    )
  }
  // [OC R8 #11] Validate full embedded compatibility schema, slot binding, and protocol independently
  if (typeof embeddedCompat.packageVersion !== 'string' || embeddedCompat.packageVersion !== embeddedPkg.version) {
    throw Object.assign(
      new Error(`Published archive ${file} embedded ${COMPAT_NAME} packageVersion contradicts embedded package.json`),
      { code: 'PACK_INTEGRITY_MISMATCH', file, field: `${COMPAT_NAME}#packageVersion`, ...(row ? { slot: row.slot } : {}) },
    )
  }
  for (const digestField of OUTER_COMPAT_DIGEST_FIELDS) {
    if (Object.hasOwn(embeddedCompat, digestField) && embeddedCompat[digestField] !== undefined) {
      throw Object.assign(
        new Error(`Published archive ${file} embedded ${COMPAT_NAME} must not contain self-referential outer digest field "${digestField}"`),
        { code: 'PACK_INTEGRITY_MISMATCH', file, field: `${COMPAT_NAME}#${digestField}`, ...(row ? { slot: row.slot } : {}) },
      )
    }
  }
  validateSlotArchiveBinding(embeddedCompat, file)
  validateCompatibilityRowMetadata(embeddedCompat, file)

  // [OC R10 #16] Unconditionally require package.json#opencodeSlot and
  // package.json#peerDependencies['@opencode-ai/plugin'] matching the exact
  // slot and peer range (never optional, because missing opencodeSlot silently
  // weakens compatibility() and falls back to slot 9 in detectCompatibility()).
  const expectedSlot = row ? row.slot : embeddedCompat.slot
  const expectedLine = lineBySlot.get(expectedSlot)
  const expectedPeer = expectedLine ? `~${expectedLine.minimum}` : (row ? row.peer : embeddedCompat.peer)
  const expectedPeerPkg = peerPackageForLine(expectedLine ?? row ?? embeddedCompat)
  if (
    !Object.hasOwn(embeddedPkg, 'opencodeSlot')
    || !Number.isInteger(embeddedPkg.opencodeSlot)
    || embeddedPkg.opencodeSlot !== expectedSlot
  ) {
    throw Object.assign(
      new Error(`Published archive ${file} embedded package.json missing or mismatched opencodeSlot: expected ${expectedSlot}, got ${embeddedPkg.opencodeSlot}`),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot: expectedSlot, field: 'package.json#opencodeSlot' },
    )
  }
  if (
    !Object.hasOwn(embeddedPkg, 'peerDependencies')
    || !embeddedPkg.peerDependencies
    || typeof embeddedPkg.peerDependencies !== 'object'
    || Array.isArray(embeddedPkg.peerDependencies)
    || !Object.hasOwn(embeddedPkg.peerDependencies, expectedPeerPkg)
    || typeof embeddedPkg.peerDependencies[expectedPeerPkg] !== 'string'
    || embeddedPkg.peerDependencies[expectedPeerPkg] !== expectedPeer
  ) {
    throw Object.assign(
      new Error(`Published archive ${file} embedded package.json missing or mismatched peerDependencies[${JSON.stringify(expectedPeerPkg)}]: expected ${expectedPeer}`),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot: expectedSlot, field: 'package.json#peerDependencies' },
    )
  }

  if (row) {
    // [OC R8 #11] Full bidirectional canonical deep equality between embedded and published rows
    // (every field including protocol, platforms, features, upstream, patches, verified, etc.;
    // only measured outer digest fields size/sha256/sha512 may appear exclusively on the outer row).
    for (const key of Object.keys(embeddedCompat)) {
      if (embeddedCompat[key] === undefined) continue
      if (!Object.hasOwn(row, key) || row[key] === undefined || !deepEqualJson(embeddedCompat[key], row[key])) {
        throw Object.assign(
          new Error(`Published archive ${file} embedded ${COMPAT_NAME} field "${key}" contradicts published slot ${row.slot} metadata`),
          { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: `${COMPAT_NAME}#${key}` },
        )
      }
    }
    for (const key of Object.keys(row)) {
      if (row[key] === undefined) continue
      if (Object.hasOwn(embeddedCompat, key) && embeddedCompat[key] !== undefined) continue
      if (OUTER_COMPAT_DIGEST_FIELDS.has(key)) continue
      throw Object.assign(
        new Error(`Published slot ${row.slot} metadata field "${key}" is missing from embedded archive ${COMPAT_NAME} in ${file}`),
        { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: `${COMPAT_NAME}#${key}` },
      )
    }
  }

  // [OC R8 #10] Verify every declared package.json entry point / export / bin / files member
  // and every required slot entry point actually exists as a regular file inside the archive.
  validateTarballDeclaredFiles(embeddedPkg, embeddedCompat, regularFiles, row, file)
}

function formatSlotVersion(baseVersion, slot, { channel = null, rev = null } = {}) {
  const m = /^(\d+\.\d+\.\d+)-(rc|release)([1-9]\d*)$/.exec(String(baseVersion))
  if (m) {
    const resolvedChannel = channel ?? m[2]
    const resolvedRev = rev ?? Number(m[3])
    if ((resolvedChannel !== 'rc' && resolvedChannel !== 'release') || !Number.isInteger(resolvedRev) || resolvedRev < 1) {
      throw new Error('INVALID_SLOT_VERSION_OPTIONS: ' + JSON.stringify({ channel: resolvedChannel, rev: resolvedRev }))
    }
    return `${m[1]}-${resolvedChannel}${resolvedRev}${slot}`
  }
  const stem = String(baseVersion).replace(/-(?:rc|release)\.?\d+$/, '')
  const resolvedChannel = channel ?? 'rc'
  const resolvedRev = rev ?? 1
  return `${stem}-${resolvedChannel}${resolvedRev}${slot}`
}

function validateSlotArchiveBinding(row, file) {
  if (!Number.isInteger(row.slot) || !lineBySlot.has(row.slot)) {
    throw Object.assign(
      new Error(`Unknown compatibility slot ${row.slot} in ${COMPAT_NAME}`),
      { code: 'PACK_INTEGRITY_MISMATCH', file: COMPAT_NAME, slot: row.slot, field: 'slot' },
    )
  }
  const clusterMatch = /^(\d+\.\d+\.\d+)-(rc|release)([1-9]\d*)([0-9])$/.exec(row.packageVersion)
  const expectedSuffix = `.line.${row.slot}`
  const lineMatch = /^[^\s/\\]+\.line\.(0|[1-9]\d*)$/.exec(row.packageVersion)
  const versionStem = row.packageVersion.endsWith(expectedSuffix)
    ? row.packageVersion.slice(0, -expectedSuffix.length)
    : ''
  const validCluster = Boolean(
    clusterMatch
    && Number(clusterMatch[4]) === row.slot
    && !row.packageVersion.includes('.line.')
    && isSafeEntryName(file)
    && file === `${ARCHIVE_PREFIX}${row.packageVersion}.tgz`,
  )
  const validLegacy = Boolean(
    lineMatch
    && Number(lineMatch[1]) === row.slot
    && !versionStem.includes('.line.')
    && isSafeEntryName(file)
    && file.startsWith(ARCHIVE_PREFIX)
    && file.endsWith(`${expectedSuffix}.tgz`),
  )
  if (!validCluster && !validLegacy) {
    throw Object.assign(
      new Error(`Published compatibility slot ${row.slot} archive binding mismatch: ${file}`),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: 'archive' },
    )
  }
  if (Object.hasOwn(row, 'archive') && row.archive !== undefined && row.archive !== file) {
    throw Object.assign(
      new Error(`Published compatibility slot ${row.slot} archive field mismatch: ${row.archive}`),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: 'archive' },
    )
  }
}

function validateCompatibilityRowMetadata(row, file) {
  if (!row || typeof row !== 'object' || Array.isArray(row)) {
    throw Object.assign(
      new Error(`Invalid compatibility row for ${file}`),
      { code: 'PACK_INTEGRITY_MISMATCH', file },
    )
  }
  const line = lineBySlot.get(row.slot)
  if (!line || line.slot !== row.slot) {
    throw Object.assign(
      new Error(`Unknown compatibility slot ${row.slot} for ${file}`),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: 'slot' },
    )
  }
  const failField = field => {
    throw Object.assign(
      new Error(`Published compatibility slot ${row.slot} ${field} mismatch for ${file}`),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field },
    )
  }
  // [Pi R9 #16] Unconditionally require ALL core compatibility fields on both
  // embedded and outer rows so stripped receipts can never pass verification.
  for (const field of CORE_LINE_FIELDS) {
    if (!Object.hasOwn(row, field) || row[field] === undefined) failField(field)
  }
  if (typeof row.packageVersion !== 'string' || !row.packageVersion) failField('packageVersion')
  const expectedPeer = '~' + line.minimum
  const expectedVersions = line.patches.map(p => `${line.minor}.${p}`)
  if (row.minor !== line.minor) failField('minor')
  if (row.era !== line.era) failField('era')
  if (row.minimum !== line.minimum) failField('minimum')
  if (typeof row.verified !== 'string' || (row.verified !== line.verified && !row.verified.startsWith(line.verified + '-'))) {
    failField('verified')
  }
  if (row.peer !== expectedPeer) failField('peer')
  if (line.pluginApi !== undefined && row.pluginApi !== line.pluginApi) failField('pluginApi')
  if (line.peerPackage !== undefined && row.peerPackage !== line.peerPackage) failField('peerPackage')
  if (line.sdkPackage !== undefined && row.sdkPackage !== line.sdkPackage) failField('sdkPackage')
  if (!deepEqualJson(row.patches, line.patches)) failField('patches')
  if (!deepEqualJson(row.features, line.features)) failField('features')
  if (!deepEqualJson(row.upstream, line.upstream)) failField('upstream')
  if (!deepEqualJson(row.protocol, { major: 1, minor: 0 })) failField('protocol')
  if (!deepEqualJson(row.platforms, manifest.os)) failField('platforms')
  if (row.opencodeRange !== undefined && row.opencodeRange !== expectedPeer) failField('opencodeRange')
  if (row.range !== undefined && row.range !== expectedPeer) failField('range')
  if (row.versions !== undefined && !deepEqualJson(row.versions, expectedVersions)) failField('versions')
}

function readPublishedSnapshotBody(outDir, { strictVerify, recovery }) {
  const compatPath = path.join(outDir, COMPAT_NAME)
  const sumsPath = path.join(outDir, SUMS_NAME)
  const compatRes = readJsonFileOrAbsent(compatPath)
  const sumsRes = readJsonFileOrAbsent(sumsPath)

  if (strictVerify) {
    if (!compatRes.exists) {
      throw Object.assign(
        new Error(`Missing required pack manifest: ${COMPAT_NAME}`),
        { code: 'PACK_MANIFEST_MISSING', file: COMPAT_NAME },
      )
    }
    if (!sumsRes.exists) {
      throw Object.assign(
        new Error(`Missing required pack manifest: ${SUMS_NAME}`),
        { code: 'PACK_MANIFEST_MISSING', file: SUMS_NAME },
      )
    }
  }

  const compatibility = compatRes.exists ? compatRes.data : null
  const sums = sumsRes.exists ? sumsRes.data : null

  if (compatRes.exists && !Array.isArray(compatibility)) {
    throw Object.assign(
      new Error(`Existing ${COMPAT_NAME} must be an array`),
      { code: 'PACK_INTEGRITY_MISMATCH', file: COMPAT_NAME },
    )
  }
  if (sumsRes.exists && (!sums || typeof sums !== 'object' || Array.isArray(sums))) {
    throw Object.assign(
      new Error(`Existing ${SUMS_NAME} must be an object`),
      { code: 'PACK_INTEGRITY_MISMATCH', file: SUMS_NAME },
    )
  }

  const archives = {}
  if (strictVerify && sums) {
    for (const [file, expectedSha256] of Object.entries(sums)) {
      if (!isSafeEntryName(file)) {
        throw Object.assign(
          new Error(`Unsafe archive name in ${SUMS_NAME}: ${file}`),
          { code: 'PACK_INTEGRITY_MISMATCH', file },
        )
      }
      if (typeof expectedSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(expectedSha256)) {
        throw Object.assign(
          new Error(`Invalid checksum entry in ${SUMS_NAME} for ${file}`),
          { code: 'PACK_INTEGRITY_MISMATCH', file },
        )
      }
      const archivePath = path.join(outDir, file)
      let bytes
      try {
        const st = fs.statSync(archivePath)
        if (!st.isFile()) {
          throw Object.assign(
            new Error(`Published archive is not a file: ${file}`),
            { code: 'PACK_INTEGRITY_MISMATCH', file },
          )
        }
        bytes = fs.readFileSync(archivePath)
      } catch (err) {
        if (err?.code === 'PACK_INTEGRITY_MISMATCH') throw err
        if (err?.code === 'ENOENT') {
          throw Object.assign(
            new Error(`Published archive missing: ${file}`),
            { code: 'PACK_INTEGRITY_MISMATCH', file, cause: err },
          )
        }
        throw err
      }
      const actual = digestBytes(bytes)
      if (actual.sha256 !== expectedSha256) {
        throw Object.assign(
          new Error(`Published archive checksum mismatch for ${file}`),
          { code: 'PACK_INTEGRITY_MISMATCH', file, expected: expectedSha256, actual: actual.sha256 },
        )
      }
      archives[file] = { ...actual, bytes }
    }
  }

  let verifiedSlots = 0
  if (strictVerify && compatibility && sums) {
    const seenSlots = new Set()
    const seenArchives = new Set()
    for (const row of compatibility) {
      if (!row || typeof row !== 'object' || Array.isArray(row) || !Number.isInteger(row.slot) || typeof row.packageVersion !== 'string' || !row.packageVersion) {
        throw Object.assign(
          new Error(`Invalid compatibility slot row in ${COMPAT_NAME}`),
          { code: 'PACK_INTEGRITY_MISMATCH', file: COMPAT_NAME },
        )
      }
      if (seenSlots.has(row.slot)) {
        throw Object.assign(
          new Error(`Duplicate compatibility slot ${row.slot} in ${COMPAT_NAME}`),
          { code: 'PACK_INTEGRITY_MISMATCH', file: COMPAT_NAME, slot: row.slot },
        )
      }
      seenSlots.add(row.slot)
      const file = archiveName(row)
      validateSlotArchiveBinding(row, file)
      if (seenArchives.has(file)) {
        throw Object.assign(
          new Error(`Duplicate compatibility archive ${file} in ${COMPAT_NAME}`),
          { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: 'archive' },
        )
      }
      seenArchives.add(file)
      if (!isSafeEntryName(file) || !Object.hasOwn(archives, file)) {
        throw Object.assign(
          new Error(`Published compatibility slot ${row.slot} missing checksum entry for ${file}`),
          { code: 'PACK_INTEGRITY_MISMATCH', slot: row.slot, file },
        )
      }
      validateCompatibilityRowMetadata(row, file)
      const actual = archives[file]
      verifyPackArchiveTarball(actual.bytes, row, file)
      if (Object.hasOwn(row, 'size') && row.size !== undefined) {
        if (!Number.isSafeInteger(row.size) || row.size < 0 || row.size !== actual.size) {
          throw Object.assign(
            new Error(`Published compatibility slot ${row.slot} size mismatch for ${file}`),
            { code: 'PACK_INTEGRITY_MISMATCH', slot: row.slot, file, field: 'size', expected: row.size, actual: actual.size },
          )
        }
      }
      if (Object.hasOwn(row, 'sha256') && row.sha256 !== undefined) {
        if (typeof row.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(row.sha256) || row.sha256 !== actual.sha256 || row.sha256 !== sums[file]) {
          throw Object.assign(
            new Error(`Published compatibility slot ${row.slot} sha256 mismatch for ${file}`),
            { code: 'PACK_INTEGRITY_MISMATCH', slot: row.slot, file, field: 'sha256', expected: row.sha256, actual: actual.sha256 },
          )
        }
      }
      if (Object.hasOwn(row, 'sha512') && row.sha512 !== undefined) {
        if (typeof row.sha512 !== 'string' || !/^[a-f0-9]{128}$/.test(row.sha512) || row.sha512 !== actual.sha512) {
          throw Object.assign(
            new Error(`Published compatibility slot ${row.slot} sha512 mismatch for ${file}`),
            { code: 'PACK_INTEGRITY_MISMATCH', slot: row.slot, file, field: 'sha512', expected: row.sha512, actual: actual.sha512 },
          )
        }
      }
      verifiedSlots++
    }
    const sumKeys = Object.keys(sums)
    if (sumKeys.length !== seenArchives.size || sumKeys.some(key => !seenArchives.has(key))) {
      throw Object.assign(
        new Error(`Archive set mismatch between ${COMPAT_NAME} and ${SUMS_NAME}`),
        { code: 'PACK_INTEGRITY_MISMATCH' },
      )
    }
  }

  if (strictVerify && (Object.keys(archives).length === 0 || verifiedSlots === 0)) {
    throw Object.assign(
      new Error('Published pack contains zero verified archives'),
      { code: 'PACK_INTEGRITY_MISMATCH' },
    )
  }

  return {
    verified: strictVerify,
    compatibility: compatibility ?? [],
    sums: sums ?? {},
    archives,
    recovery,
  }
}

function readPublishedPackReadOnlySeqlock(outDir, { strictVerify, lockErr }) {
  const txPath = path.join(outDir, TX_JOURNAL_NAME)
  const ownerPath = path.join(outDir, LOCK_OWNER_NAME)
  const compatPath = path.join(outDir, COMPAT_NAME)
  const sumsPath = path.join(outDir, SUMS_NAME)

  let lastBusyErr = null
  for (let attempt = 0; attempt < READONLY_SEQLOCK_MAX_ATTEMPTS; attempt++) {
    let busyErr = null
    let epochBefore = null

    const txStatBefore = statPathOrNull(txPath, { followSymlinks: false })
    if (txStatBefore !== null) {
      readWalIfExists(txPath)
      busyErr = Object.assign(
        new Error(`Pending ${TX_JOURNAL_NAME} cannot be recovered on read-only distribution: ${outDir}`),
        { code: 'PACK_READONLY_RECOVERY_REQUIRED', file: TX_JOURNAL_NAME, cause: lockErr },
      )
    }

    if (!busyErr && statPathOrNull(ownerPath, { followSymlinks: false }) !== null) {
      busyErr = Object.assign(
        new Error(`Active lock sentinel ${LOCK_OWNER_NAME} present in read-only distribution: ${outDir}`),
        { code: 'PACK_LOCK_BUSY', file: LOCK_OWNER_NAME, cause: lockErr },
      )
    }

    if (!busyErr) {
      try {
        epochBefore = readPackEpochSnapshot(outDir, { corruptCode: 'PACK_LOCK_BUSY' })
      } catch (epochErr) {
        if (epochErr?.code === 'PACK_LOCK_BUSY') busyErr = epochErr
        else throw epochErr
      }
      if (!busyErr && (epochBefore.changed || (epochBefore.exists && epochBefore.data.seq % 2 !== 0))) {
        busyErr = Object.assign(
          new Error(`Active pack publication epoch (${TX_EPOCH_NAME}) in progress in read-only distribution: ${outDir}`),
          { code: 'PACK_LOCK_BUSY', file: TX_EPOCH_NAME, cause: lockErr },
        )
      }
    }

    if (!busyErr) {
      const compatStatBefore = statManifestSnapshot(compatPath)
      const sumsStatBefore = statManifestSnapshot(sumsPath)

      let result
      let readErr = null
      try {
        result = readPublishedSnapshotBody(outDir, {
          strictVerify,
          recovery: { status: 'clean', action: 'none' },
        })
      } catch (err) {
        readErr = err
      }

      // Post-read seqlock + quiescence + manifest stat re-verification runs
      // unconditionally (even on readErr) so a concurrent ABA publication
      // never leaks mixed-generation compat/sums or bogus read errors!
      const txStatAfter = statPathOrNull(txPath, { followSymlinks: false })
      if (txStatAfter !== null) {
        readWalIfExists(txPath)
        busyErr = Object.assign(
          new Error(`Pending ${TX_JOURNAL_NAME} observed during read-only pack snapshot: ${outDir}`),
          { code: 'PACK_READONLY_RECOVERY_REQUIRED', file: TX_JOURNAL_NAME, cause: lockErr },
        )
      }
      if (!busyErr && statPathOrNull(ownerPath, { followSymlinks: false }) !== null) {
        busyErr = Object.assign(
          new Error(`Active lock sentinel ${LOCK_OWNER_NAME} observed during read-only pack snapshot: ${outDir}`),
          { code: 'PACK_LOCK_BUSY', file: LOCK_OWNER_NAME, cause: lockErr },
        )
      }
      let epochAfter = null
      if (!busyErr) {
        try {
          epochAfter = readPackEpochSnapshot(outDir, { corruptCode: 'PACK_LOCK_BUSY' })
        } catch (epochErr) {
          if (epochErr?.code === 'PACK_LOCK_BUSY') busyErr = epochErr
          else throw epochErr
        }
      }
      if (!busyErr && !epochSnapshotEquals(epochBefore, epochAfter)) {
        busyErr = Object.assign(
          new Error(`Pack publication epoch (${TX_EPOCH_NAME}) changed during read-only snapshot: ${outDir}`),
          { code: 'PACK_LOCK_BUSY', file: TX_EPOCH_NAME, cause: lockErr },
        )
      }
      if (!busyErr) {
        const compatStatAfter = statManifestSnapshot(compatPath)
        const sumsStatAfter = statManifestSnapshot(sumsPath)
        if (!manifestSnapshotEquals(compatStatBefore, compatStatAfter) || !manifestSnapshotEquals(sumsStatBefore, sumsStatAfter)) {
          busyErr = Object.assign(
            new Error(`Pack manifests changed during read-only snapshot: ${outDir}`),
            { code: 'PACK_LOCK_BUSY', cause: lockErr },
          )
        }
      }

      if (!busyErr) {
        if (readErr) throw readErr
        return result
      }
    }

    lastBusyErr = busyErr
    if (attempt + 1 < READONLY_SEQLOCK_MAX_ATTEMPTS) {
      Atomics.wait(sleepBuffer, 0, 0, 5 + attempt * 5)
    }
  }

  throw lastBusyErr ?? Object.assign(
    new Error(`Read-only pack snapshot conflicted with concurrent publication: ${outDir}`),
    { code: 'PACK_LOCK_BUSY', cause: lockErr },
  )
}

export function readPublishedPack(outDir, { verify = true } = {}) {
  const strictVerify = verify !== false
  let dirStat
  try {
    dirStat = fs.statSync(outDir)
  } catch (err) {
    if (err?.code === 'ENOENT' && strictVerify) {
      throw Object.assign(
        new Error(`Published pack directory does not exist: ${outDir}`),
        { code: 'PACK_MANIFEST_MISSING', path: outDir, cause: err },
      )
    }
    throw err
  }
  if (!dirStat.isDirectory()) {
    throw Object.assign(new Error(`Pack output path is not a directory: ${outDir}`), { code: 'ENOTDIR' })
  }
  return withPackManifestLock(
    outDir,
    (lease, readOnlyLockErr) => {
      if (lease === null) {
        return readPublishedPackReadOnlySeqlock(outDir, { strictVerify, lockErr: readOnlyLockErr })
      }
      const recovery = recoverPackPublicationUnlocked(outDir, { readOnly: false })
      return readPublishedSnapshotBody(outDir, { strictVerify, recovery })
    },
    { allowReadOnly: true, manageReadOnly: true },
  )
}

export function publishPackArtifacts(out, { archives, admitted = [], tempDir, sums } = {}) {
  const incomingList = Array.isArray(archives)
    ? archives
    : Object.keys(sums ?? {}).map(file => ({ file, sourcePath: path.join(tempDir, file) }))

  if (!Array.isArray(admitted) || admitted.length === 0 || incomingList.length === 0) {
    throw Object.assign(
      new Error('publishPackArtifacts requires non-empty archives and admitted compatibility rows'),
      { code: 'PACK_INTEGRITY_MISMATCH' },
    )
  }

  // [Pi R7 P2 #14] Validate incoming compatibility metadata, slot/archive
  // uniqueness, and 1-to-1 bijection with incoming archives BEFORE mutating out/.
  const incomingSlotSet = new Set()
  const incomingRowByFile = new Map()
  for (const receipt of admitted) {
    if (!receipt || typeof receipt !== 'object' || Array.isArray(receipt) || !Number.isInteger(receipt.slot) || typeof receipt.packageVersion !== 'string' || !receipt.packageVersion) {
      throw Object.assign(
        new Error(`Invalid incoming compatibility slot row for ${COMPAT_NAME}`),
        { code: 'PACK_INTEGRITY_MISMATCH', file: COMPAT_NAME },
      )
    }
    if (incomingSlotSet.has(receipt.slot)) {
      throw Object.assign(
        new Error(`Duplicate incoming compatibility slot ${receipt.slot}`),
        { code: 'PACK_INTEGRITY_MISMATCH', file: COMPAT_NAME, slot: receipt.slot },
      )
    }
    incomingSlotSet.add(receipt.slot)
    const file = archiveName(receipt)
    validateSlotArchiveBinding(receipt, file)
    validateCompatibilityRowMetadata(receipt, file)
    if (incomingRowByFile.has(file)) {
      throw Object.assign(
        new Error(`Duplicate incoming compatibility archive ${file}`),
        { code: 'PACK_INTEGRITY_MISMATCH', file, slot: receipt.slot, field: 'archive' },
      )
    }
    incomingRowByFile.set(file, receipt)
  }

  const incomingFileSet = new Set()
  for (const item of incomingList) {
    const file = item?.file
    if (!isSafeEntryName(file)) {
      throw Object.assign(
        new Error(`Invalid incoming archive filename: ${file}`),
        { code: 'PACK_INTEGRITY_MISMATCH', file },
      )
    }
    if (incomingFileSet.has(file)) {
      throw Object.assign(
        new Error(`Duplicate incoming archive filename: ${file}`),
        { code: 'PACK_INTEGRITY_MISMATCH', file },
      )
    }
    if (!incomingRowByFile.has(file)) {
      throw Object.assign(
        new Error(`Incoming archive ${file} is missing its compatibility receipt`),
        { code: 'PACK_INTEGRITY_MISMATCH', file },
      )
    }
    incomingFileSet.add(file)
  }
  if (incomingFileSet.size !== incomingRowByFile.size) {
    throw Object.assign(
      new Error('Incoming compatibility receipts and incoming archives do not form a 1-to-1 bijection'),
      { code: 'PACK_INTEGRITY_MISMATCH' },
    )
  }

  mkdirNormalizedSync(out, 0o755)
  return withPackManifestLock(out, () => {
    recoverPackPublicationUnlocked(out, { readOnly: false })

    const compatPath = path.join(out, COMPAT_NAME)
    const sumsPath = path.join(out, SUMS_NAME)
    const mergedAdmitted = new Map()
    const retainedArchives = new Set()
    const retainedRowByFile = new Map()

    const priorCompatRes = readJsonFileOrAbsent(compatPath)
    const priorSumsRes = readJsonFileOrAbsent(sumsPath)
    const priorCompatBySlot = new Map()
    const priorCompatByFile = new Map()
    const supersededFiles = new Set()

    if (priorCompatRes.exists) {
      const priorCompat = priorCompatRes.data
      if (!Array.isArray(priorCompat)) {
        throw Object.assign(
          new Error(`Existing ${COMPAT_NAME} must be an array`),
          { code: 'PACK_INTEGRITY_MISMATCH', file: COMPAT_NAME },
        )
      }
      for (const row of priorCompat) {
        if (!row || typeof row !== 'object' || Array.isArray(row) || !Number.isInteger(row.slot) || typeof row.packageVersion !== 'string' || !row.packageVersion) {
          throw Object.assign(
            new Error(`Invalid existing compatibility slot row in ${COMPAT_NAME}`),
            { code: 'PACK_INTEGRITY_MISMATCH', file: COMPAT_NAME },
          )
        }
        if (priorCompatBySlot.has(row.slot)) {
          throw Object.assign(
            new Error(`Duplicate existing compatibility slot ${row.slot} in ${COMPAT_NAME}`),
            { code: 'PACK_INTEGRITY_MISMATCH', file: COMPAT_NAME, slot: row.slot },
          )
        }
        const file = archiveName(row)
        if (!isSafeEntryName(file)) {
          throw Object.assign(
            new Error(`Unsafe existing archive name in ${COMPAT_NAME}: ${file}`),
            { code: 'PACK_INTEGRITY_MISMATCH', file },
          )
        }
        if (priorCompatByFile.has(file)) {
          throw Object.assign(
            new Error(`Duplicate existing compatibility archive ${file} in ${COMPAT_NAME}`),
            { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot },
          )
        }
        priorCompatBySlot.set(row.slot, row)
        priorCompatByFile.set(file, row)
        if (incomingSlotSet.has(row.slot) && !incomingFileSet.has(file)) {
          supersededFiles.add(file)
        }
      }
    }

    let priorSums = null
    if (priorSumsRes.exists) {
      priorSums = priorSumsRes.data
      if (!priorSums || typeof priorSums !== 'object' || Array.isArray(priorSums)) {
        throw Object.assign(
          new Error(`Existing ${SUMS_NAME} must be an object`),
          { code: 'PACK_INTEGRITY_MISMATCH', file: SUMS_NAME },
        )
      }
    }

    const unselectedCompatRows = [...priorCompatBySlot.values()].filter(row => !incomingSlotSet.has(row.slot))
    const unselectedSumFiles = priorSums
      ? Object.keys(priorSums).filter(file => !incomingFileSet.has(file) && !supersededFiles.has(file))
      : []
    const unselectedDiskArchives = fs.readdirSync(out).filter(name =>
      name.endsWith('.tgz') && !incomingFileSet.has(name) && !supersededFiles.has(name))

    // Fail closed if either manifest is missing while unselected slots exist in
    // the other manifest or on disk.
    if (!priorCompatRes.exists && (unselectedSumFiles.length > 0 || unselectedDiskArchives.length > 0)) {
      throw Object.assign(
        new Error(`Missing existing ${COMPAT_NAME} while unselected pack slots exist`),
        { code: 'PACK_MANIFEST_MISSING', file: COMPAT_NAME },
      )
    }
    if (!priorSumsRes.exists && (unselectedCompatRows.length > 0 || unselectedDiskArchives.length > 0)) {
      throw Object.assign(
        new Error(`Missing existing ${SUMS_NAME} while unselected pack slots exist`),
        { code: 'PACK_MANIFEST_MISSING', file: SUMS_NAME },
      )
    }

    for (const row of unselectedCompatRows) {
      const file = archiveName(row)
      if (incomingFileSet.has(file)) {
        throw Object.assign(
          new Error(`Incoming archive collides with unselected compatibility slot ${row.slot}: ${file}`),
          { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot },
        )
      }
      // [Pi R7 P2 #14] Validate retained compatibility metadata BEFORE committing.
      validateSlotArchiveBinding(row, file)
      validateCompatibilityRowMetadata(row, file)
      const kind = existingArchiveKind(out, file)
      if (kind === 'absent') {
        throw Object.assign(
          new Error(`Previously admitted unselected slot ${row.slot} archive missing: ${file}`),
          { code: 'PACK_ARCHIVE_MISSING', file, slot: row.slot },
        )
      }
      if (kind === 'symlink') {
        throw Object.assign(
          new Error(`Refusing to retain symlinked pack archive: ${file}`),
          { code: 'PACK_SYMLINK_ARCHIVE_UNSUPPORTED', file, slot: row.slot },
        )
      }
      if (kind !== 'file') {
        throw Object.assign(
          new Error(`Refusing to retain non-regular pack archive: ${file}`),
          { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot },
        )
      }
      if (!Object.hasOwn(priorSums, file) || typeof priorSums[file] !== 'string' || !/^[a-f0-9]{64}$/.test(priorSums[file])) {
        throw Object.assign(
          new Error(`Existing ${SUMS_NAME} missing or invalid checksum for retained archive: ${file}`),
          { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot },
        )
      }
      mergedAdmitted.set(row.slot, row)
      retainedArchives.add(file)
      retainedRowByFile.set(file, row)
    }

    for (const file of unselectedSumFiles) {
      if (!isSafeEntryName(file)) {
        throw Object.assign(
          new Error(`Unsafe archive name in existing ${SUMS_NAME}: ${file}`),
          { code: 'PACK_INTEGRITY_MISMATCH', file },
        )
      }
      if (retainedRowByFile.has(file)) continue
      const kind = existingArchiveKind(out, file)
      if (kind === 'absent') {
        throw Object.assign(
          new Error(`Previously published unselected archive missing: ${file}`),
          { code: 'PACK_ARCHIVE_MISSING', file },
        )
      }
      if (kind === 'symlink') {
        throw Object.assign(
          new Error(`Refusing to retain symlinked pack archive: ${file}`),
          { code: 'PACK_SYMLINK_ARCHIVE_UNSUPPORTED', file },
        )
      }
      throw Object.assign(
        new Error(`Existing ${SUMS_NAME} entry missing from ${COMPAT_NAME}: ${file}`),
        { code: 'PACK_INTEGRITY_MISMATCH', file },
      )
    }

    for (const receipt of admitted) {
      mergedAdmitted.set(receipt.slot, receipt)
    }

    const txId = randomUUID().replaceAll('-', '')
    const stageDirName = `${STAGE_DIR_PREFIX}${txId}`
    const backupDirName = `${BACKUP_DIR_PREFIX}${txId}`
    const stageDir = path.join(out, stageDirName)
    const backupDir = path.join(out, backupDirName)
    const txPath = path.join(out, TX_JOURNAL_NAME)

    let tx
    let commitFinalized = false
    try {
      // [OC R8 #14] Publish an initial durable STAGING WAL record naming the planned
      // stageDir and backupDir BEFORE creating either directory or writing payloads,
      // so any crash before PREPARING is explicitly tracked and cleaned on recovery.
      const stagingTx = {
        version: 1,
        txId,
        phase: 'STAGING',
        stageDir: stageDirName,
        backupDir: backupDirName,
        entries: [],
      }
      writeFileAtomic(txPath, jsonBytes(stagingTx), {
        onRenamed: () => { tx = stagingTx },
      })
      syncDirectory(out)

      mkdirNormalizedSync(stageDir, 0o700, { recursive: false })
      mkdirNormalizedSync(backupDir, 0o700, { recursive: false })

      // Stage every incoming archive first, then compute fresh size/sha256/sha512
      // directly from the ACTUAL fsynced staged bytes on disk (never trusting caller digests)
      // and verify valid gzip + tar + embedded package.json/OPENCODE-COMPATIBILITY.json!
      const incomingDigests = new Map()
      const stagedEntries = []
      const seenIncoming = new Set()
      for (const item of incomingList) {
        const file = item?.file
        assert.ok(isSafeEntryName(file), `Invalid incoming archive filename: ${file}`)
        assert.ok(!seenIncoming.has(file), `Duplicate incoming archive filename: ${file}`)
        seenIncoming.add(file)
        const rawBytes = item.bytes !== undefined
          ? (Buffer.isBuffer(item.bytes) ? item.bytes : Buffer.from(item.bytes))
          : fs.readFileSync(item.sourcePath)
        const stagedPath = path.join(stageDir, file)
        writeFileExclusiveFsync(stagedPath, rawBytes)
        const verified = readRegularFileWithDigest(stagedPath)
        assert.ok(verified, `Staged archive unreadable: ${file}`)
        verifyPackArchiveTarball(verified.bytes, incomingRowByFile.get(file), file)
        incomingDigests.set(file, { size: verified.size, sha256: verified.sha256, sha512: verified.sha512 })
        stagedEntries.push({
          name: file,
          stagedSize: verified.size,
          stagedSha256: verified.sha256,
          stagedSha512: verified.sha512,
        })
      }

      // Measure actual on-disk regular-file bytes for all retained (unselected)
      // slots AND verify them strictly against pre-existing SHA256SUMS.json,
      // OPENCODE-COMPATIBILITY.json, and tarball contents BEFORE admitting them.
      // Never silently re-hash and certify damaged or tampered retained archives.
      const finalDigests = new Map()
      const mergedSums = new Map()
      for (const file of retainedArchives) {
        if (!incomingDigests.has(file)) {
          const retainedPath = path.join(out, file)
          const lstat = statPathOrNull(retainedPath, { followSymlinks: false })
          if (!lstat) {
            throw Object.assign(
              new Error(`Retained pack archive missing during publication: ${file}`),
              { code: 'PACK_ARCHIVE_MISSING', file },
            )
          }
          if (lstat.isSymbolicLink()) {
            throw Object.assign(
              new Error(`Refusing to retain symlinked pack archive: ${file}`),
              { code: 'PACK_SYMLINK_ARCHIVE_UNSUPPORTED', file },
            )
          }
          const retained = readRegularFileWithDigest(retainedPath)
          if (!retained) {
            throw Object.assign(
              new Error(`Refusing to retain non-regular pack archive: ${file}`),
              { code: 'PACK_INTEGRITY_MISMATCH', file },
            )
          }
          const expectedPriorSha256 = priorSums?.[file]
          if (typeof expectedPriorSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(expectedPriorSha256) || retained.sha256 !== expectedPriorSha256) {
            throw Object.assign(
              new Error(`Retained pack archive digest mismatch against existing ${SUMS_NAME}: ${file}`),
              { code: 'PACK_INTEGRITY_MISMATCH', file, expected: expectedPriorSha256, actual: retained.sha256 },
            )
          }
          const priorRow = retainedRowByFile.get(file)
          verifyPackArchiveTarball(retained.bytes, priorRow, file)
          if (priorRow) {
            if (Object.hasOwn(priorRow, 'size') && priorRow.size !== undefined) {
              if (!Number.isSafeInteger(priorRow.size) || priorRow.size < 0 || retained.size !== priorRow.size) {
                throw Object.assign(
                  new Error(`Retained pack archive size mismatch against existing ${COMPAT_NAME}: ${file}`),
                  { code: 'PACK_INTEGRITY_MISMATCH', file, slot: priorRow.slot, field: 'size', expected: priorRow.size, actual: retained.size },
                )
              }
            }
            if (Object.hasOwn(priorRow, 'sha256') && priorRow.sha256 !== undefined) {
              if (typeof priorRow.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(priorRow.sha256) || retained.sha256 !== priorRow.sha256 || priorRow.sha256 !== expectedPriorSha256) {
                throw Object.assign(
                  new Error(`Retained pack archive sha256 mismatch against existing ${COMPAT_NAME}: ${file}`),
                  { code: 'PACK_INTEGRITY_MISMATCH', file, slot: priorRow.slot, field: 'sha256', expected: priorRow.sha256, actual: retained.sha256 },
                )
              }
            }
            if (Object.hasOwn(priorRow, 'sha512') && priorRow.sha512 !== undefined) {
              if (typeof priorRow.sha512 !== 'string' || !/^[a-f0-9]{128}$/.test(priorRow.sha512) || retained.sha512 !== priorRow.sha512) {
                throw Object.assign(
                  new Error(`Retained pack archive sha512 mismatch against existing ${COMPAT_NAME}: ${file}`),
                  { code: 'PACK_INTEGRITY_MISMATCH', file, slot: priorRow.slot, field: 'sha512', expected: priorRow.sha512, actual: retained.sha512 },
                )
              }
            }
          }
          const fresh = { size: retained.size, sha256: retained.sha256, sha512: retained.sha512 }
          finalDigests.set(file, fresh)
          mergedSums.set(file, fresh.sha256)
        }
      }
      for (const [file, digest] of incomingDigests.entries()) {
        finalDigests.set(file, digest)
        mergedSums.set(file, digest.sha256)
      }

      const finalAdmitted = [...mergedAdmitted.values()]
        .sort((a, b) => a.slot - b.slot)
        .map(row => {
          const d = finalDigests.get(archiveName(row))
          if (!d) return row
          const hasSize = Object.hasOwn(row, 'size') && row.size !== undefined
          const hasSha256 = Object.hasOwn(row, 'sha256') && row.sha256 !== undefined
          const hasSha512 = Object.hasOwn(row, 'sha512') && row.sha512 !== undefined
          if (!hasSize && !hasSha256 && !hasSha512) return row
          return {
            ...row,
            ...(hasSize ? { size: d.size } : {}),
            ...(hasSha256 ? { sha256: d.sha256 } : {}),
            ...(hasSha512 ? { sha512: d.sha512 } : {}),
          }
        })
      const finalSums = Object.fromEntries([...mergedSums.entries()].sort(([a], [b]) => a.localeCompare(b)))

      // Final pre-commit bijection & metadata self-check so publishPackArtifacts()
      // can NEVER commit manifests that readPublishedPack({ verify: true }) rejects.
      const finalArchiveSet = new Set()
      for (const row of finalAdmitted) {
        const file = archiveName(row)
        validateSlotArchiveBinding(row, file)
        validateCompatibilityRowMetadata(row, file)
        if (finalArchiveSet.has(file) || !Object.hasOwn(finalSums, file)) {
          throw Object.assign(
            new Error(`Final publication manifest bijection mismatch for ${file}`),
            { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot },
          )
        }
        finalArchiveSet.add(file)
      }
      if (finalAdmitted.length === 0 || finalArchiveSet.size !== Object.keys(finalSums).length) {
        throw Object.assign(
          new Error(`Final publication archive set mismatch between ${COMPAT_NAME} and ${SUMS_NAME}`),
          { code: 'PACK_INTEGRITY_MISMATCH' },
        )
      }

      const compatStagedPath = path.join(stageDir, COMPAT_NAME)
      writeFileExclusiveFsync(compatStagedPath, jsonBytes(finalAdmitted))
      const compatVerified = readRegularFileWithDigest(compatStagedPath)
      stagedEntries.push({
        name: COMPAT_NAME,
        stagedSize: compatVerified.size,
        stagedSha256: compatVerified.sha256,
        stagedSha512: compatVerified.sha512,
      })

      const sumsStagedPath = path.join(stageDir, SUMS_NAME)
      writeFileExclusiveFsync(sumsStagedPath, jsonBytes(finalSums))
      const sumsVerified = readRegularFileWithDigest(sumsStagedPath)
      stagedEntries.push({
        name: SUMS_NAME,
        stagedSize: sumsVerified.size,
        stagedSha256: sumsVerified.sha256,
        stagedSha512: sumsVerified.sha512,
      })

      // Persist durable pre-images (regular files with full POSIX mode bits,
      // literal symlink targets, and absent markers) using lstatSync before
      // touching any target in out/.
      const txEntries = stagedEntries.map(entry => {
        const targetPath = path.join(out, entry.name)
        const lstat = statPathOrNull(targetPath, { followSymlinks: false })
        let preImage
        if (!lstat) {
          preImage = { kind: 'absent' }
        } else if (lstat.isSymbolicLink()) {
          preImage = { kind: 'symlink', target: fs.readlinkSync(targetPath) }
        } else if (lstat.isFile()) {
          const preRead = readRegularFileWithDigest(targetPath)
          if (!preRead) {
            throw Object.assign(
              new Error(`Refusing to overwrite non-regular pack target: ${entry.name}`),
              { code: 'PACK_UNSAFE_TARGET', file: entry.name },
            )
          }
          writeFileExclusiveFsync(path.join(backupDir, entry.name), preRead.bytes)
          preImage = {
            kind: 'file',
            backupName: entry.name,
            size: preRead.size,
            sha256: preRead.sha256,
            sha512: preRead.sha512,
            mode: preRead.mode & 0o7777,
          }
        } else {
          throw Object.assign(
            new Error(`Refusing to overwrite non-regular pack target: ${entry.name}`),
            { code: 'PACK_UNSAFE_TARGET', file: entry.name },
          )
        }
        return { ...entry, preImage }
      })

      syncDirectory(stageDir)
      syncDirectory(backupDir)

      const preparingTx = {
        version: 1,
        txId,
        phase: 'PREPARING',
        stageDir: stageDirName,
        backupDir: backupDirName,
        entries: txEntries,
      }
      writeFileAtomic(txPath, jsonBytes(preparingTx), {
        onRenamed: () => { tx = preparingTx },
      })
      syncDirectory(out)

      const committingTx = { ...tx, phase: 'COMMITTING' }
      writeFileAtomic(txPath, jsonBytes(committingTx), {
        onRenamed: () => { tx = committingTx },
      })

      // Commit phase:
      // [DSH R10 P2 #13 / DSH R11 #12] Atomically advance .pack-tx.epoch to ODD
      // BEFORE any target rename, recording epochOpened via onRenamed BEFORE
      // syncDirectory(out) so an EIO on syncDirectory(out) still rolls back and
      // closes the ODD epoch cleanly instead of stranding an odd .pack-tx.epoch.
      // Once commitFinalized becomes true, publication is durable and MUST NEVER roll back.
      let epochOpened = false
      let finalizeEpoch = null
      try {
        beginPackEpoch(out, txId, {
          onRenamed: oddSeq => {
            epochOpened = true
            finalizeEpoch = { oddSeq, txId }
          },
        })
        syncDirectory(out)
        for (const entry of tx.entries) {
          fs.renameSync(path.join(stageDir, entry.name), path.join(out, entry.name))
        }
        syncDirectory(out)
        commitFinalized = true
      } catch (error) {
        if (!commitFinalized) {
          let abortPersistError = null
          try {
            writeFileAtomic(txPath, jsonBytes({ ...tx, phase: 'ABORTING' }))
            syncDirectory(out)
          } catch (abortErr) {
            abortPersistError = abortErr
          }
          let rollbackErrors = []
          try {
            rollbackErrors = rollbackTransaction(out, tx, {
              finalizeEpoch: epochOpened ? finalizeEpoch : null,
            })
          } catch (rbErr) {
            rollbackErrors = [rbErr]
          }
          if (abortPersistError) rollbackErrors.unshift(abortPersistError)
          if (rollbackErrors.length) {
            error.rollbackErrors = rollbackErrors
          }
        }
        throw error
      }

      // Post-commit cleanup: mark WAL COMMITTED, remove WAL-listed dirs + WAL,
      // and advance .pack-tx.epoch to EVEN before releasing .pack-manifest.lock.
      const committedTx = { ...tx, phase: 'COMMITTED' }
      writeFileAtomic(txPath, jsonBytes(committedTx), {
        onRenamed: () => { tx = committedTx },
      })
      syncDirectory(out)
      cleanupWalEntries(out, tx, { finalizeEpoch })

      const incomingSums = Object.fromEntries([...incomingDigests.entries()].map(([file, d]) => [file, d.sha256]))
      return {
        txId,
        sums: finalSums,
        incomingSums,
        digests: Object.fromEntries(finalDigests),
        incomingDigests: Object.fromEntries(incomingDigests),
        admitted: finalAdmitted,
      }
    } catch (error) {
      if (!commitFinalized && (!tx || tx.phase === 'STAGING' || tx.phase === 'PREPARING')) {
        if (tx) {
          try {
            cleanupWalEntries(out, tx)
          } catch {}
        } else {
          try {
            if (statPathOrNull(stageDir, { followSymlinks: false })?.isDirectory()) {
              fs.rmSync(stageDir, { recursive: true, force: true })
            }
          } catch {}
          try {
            if (statPathOrNull(backupDir, { followSymlinks: false })?.isDirectory()) {
              fs.rmSync(backupDir, { recursive: true, force: true })
            }
          } catch {}
          try { syncDirectory(out) } catch {}
        }
      }
      throw error
    }
  })
}
function collectBinTargets(pkg) {
  const targets = new Set()
  if (typeof pkg?.bin === 'string') {
    targets.add(pkg.bin.replace(/^(\.\/)+/, ''))
  } else if (pkg?.bin && typeof pkg.bin === 'object' && !Array.isArray(pkg.bin)) {
    for (const val of Object.values(pkg.bin)) {
      if (typeof val === 'string') targets.add(val.replace(/^(\.\/)+/, ''))
    }
  }
  return targets
}

function normalizeStagedTreePermissions(dir, binTargets = new Set(), relPrefix = '') {
  if (process.platform === 'win32') return
  fs.chmodSync(dir, 0o755)
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name)
    const relPath = relPrefix ? `${relPrefix}/${entry.name}` : entry.name
    const st = fs.lstatSync(fullPath)
    if (st.isSymbolicLink()) continue
    if (st.isDirectory()) {
      normalizeStagedTreePermissions(fullPath, binTargets, relPath)
    } else if (st.isFile()) {
      const mode = (binTargets.has(relPath) || (st.mode & 0o100) !== 0) ? 0o755 : 0o644
      fs.chmodSync(fullPath, mode)
    }
  }
}

function extractTarballSync(tarballPath, destDir) {
  const tar = gunzipSync(fs.readFileSync(tarballPath))
  let offset = 0
  let paxGlobal = {}
  let paxNext = null
  let gnuLongName = null
  const parsePax = (buf) => {
    const out = {}
    let p = 0
    while (p < buf.length) {
      const sp = buf.indexOf(0x20, p)
      if (sp === -1) break
      const len = Number.parseInt(buf.subarray(p, sp).toString('ascii'), 10)
      if (!Number.isSafeInteger(len) || len <= sp - p + 1 || p + len > buf.length) break
      const rec = buf.subarray(sp + 1, p + len - 1).toString('utf8')
      const eq = rec.indexOf('=')
      if (eq > 0) out[rec.slice(0, eq)] = rec.slice(eq + 1)
      p += len
    }
    return out
  }
  const ensureDir = (segments) => {
    let cur = destDir
    for (const seg of segments) {
      cur = path.join(cur, seg)
      if (!fs.existsSync(cur)) {
        fs.mkdirSync(cur, { mode: 0o755 })
        if (process.platform !== 'win32') fs.chmodSync(cur, 0o755)
      }
    }
    return cur
  }
  while (offset + 512 <= tar.length) {
    const hdr = tar.subarray(offset, offset + 512)
    let allZero = true
    for (let i = 0; i < 512; i++) { if (hdr[i] !== 0) { allZero = false; break } }
    if (allZero) break
    const typeFlag = String.fromCharCode(hdr[156])
    const pax = paxNext ? { ...paxGlobal, ...paxNext } : paxGlobal
    let size
    if (typeFlag !== 'x' && typeFlag !== 'g' && pax.size != null && /^\d+$/.test(pax.size)) {
      size = Number.parseInt(pax.size, 10)
    } else if ((hdr[124] & 0x80) !== 0) {
      let n = 0n
      for (let i = 125; i < 136; i++) n = (n << 8n) | BigInt(hdr[i])
      size = Number(n)
    } else {
      const rawSize = hdr.subarray(124, 136).toString('ascii').replace(/\0.*$/, '').trim()
      size = rawSize ? Number.parseInt(rawSize, 8) : 0
    }
    const rawMode = hdr.subarray(100, 108).toString('ascii').replace(/\0.*$/, '').trim()
    const mode = rawMode ? Number.parseInt(rawMode, 8) : 0o644
    const dataStart = offset + 512
    const content = tar.subarray(dataStart, dataStart + size)
    offset = dataStart + Math.ceil(size / 512) * 512
    if (typeFlag === 'x') { paxNext = parsePax(content); continue }
    if (typeFlag === 'g') { paxGlobal = { ...paxGlobal, ...parsePax(content) }; continue }
    if (typeFlag === 'L') { gnuLongName = content.toString('utf8').replace(/\0+$/, ''); continue }
    if (typeFlag === 'K') { continue }
    const rawName = hdr.subarray(0, 100).toString('utf8').replace(/\0.*$/, '')
    const rawPrefix = hdr.subarray(345, 500).toString('utf8').replace(/\0.*$/, '')
    const entryPath = pax.path ?? gnuLongName ?? (rawPrefix ? `${rawPrefix}/${rawName}` : rawName)
    paxNext = null
    gnuLongName = null
    if (entryPath.startsWith('/') || entryPath.startsWith('\\')) throw new Error('Unsafe absolute tar entry: ' + entryPath)
    const segments = entryPath.replace(/\\/g, '/').split('/').filter(s => s && s !== '.')
    if (segments.some(s => s === '..')) throw new Error('Unsafe tar traversal entry: ' + entryPath)
    if (!segments.length) continue
    if (typeFlag === '5') {
      ensureDir(segments)
    } else if (typeFlag === '0' || typeFlag === '\0') {
      const parentDir = ensureDir(segments.slice(0, -1))
      const target = path.join(parentDir, segments[segments.length - 1])
      fs.writeFileSync(target, content)
      if (process.platform !== 'win32') fs.chmodSync(target, (mode & 0o7777) || 0o644)
    }
  }
}

function walk(dir, prefix = '') {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
    const name = path.posix.join(prefix, entry.name)
    return entry.isDirectory() ? walk(path.join(dir, entry.name), name) : [name]
  }).sort()
}

function collectRegularFiles(dir, prefix = '', outSet = new Set()) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name)
    const relPath = prefix ? `${prefix}/${entry.name}` : entry.name
    const st = fs.lstatSync(fullPath)
    if (st.isSymbolicLink()) continue
    if (st.isDirectory()) {
      collectRegularFiles(fullPath, relPath, outSet)
    } else if (st.isFile()) {
      outSet.add(relPath)
    }
  }
  return outSet
}

// [OC R11 #12] Post-extraction / staging verification reusing the exact same
// validateTarballDeclaredFiles + resolveSubpathExport + decodeAndValidateExportTarget
// pipeline as verifyPackArchiveTarball, plus lstatSync(!isSymbolicLink && isFile)
// on every decoded main/exports/bin/required regular-file target and its ancestors.
export function verifyUnpackedPackage(unpackedDir, pkg, receipt, file = receipt ? archiveName(receipt) : 'unpacked-package') {
  const regularFiles = collectRegularFiles(unpackedDir)
  const declared = validateTarballDeclaredFiles(pkg, receipt, regularFiles, receipt, file)
  const targetsToCheck = new Set([
    declared.mainRel,
    ...declared.exportTargets,
    ...declared.binTargets,
    ...declared.requiredSlotFiles,
  ])
  for (const rel of targetsToCheck) {
    const segments = rel.split('/')
    let cur = unpackedDir
    for (let i = 0; i < segments.length; i++) {
      cur = path.join(cur, segments[i])
      let st
      try {
        st = fs.lstatSync(cur)
      } catch (err) {
        throw Object.assign(
          new Error(`Unpacked archive ${file} is missing declared target package/${rel}`),
          { code: 'PACK_INTEGRITY_MISMATCH', file, slot: receipt?.slot, target: rel, cause: err },
        )
      }
      const isFinal = i === segments.length - 1
      if (st.isSymbolicLink() || (isFinal ? !st.isFile() : !st.isDirectory())) {
        throw Object.assign(
          new Error(`Unpacked archive ${file} target package/${rel} is not a regular file`),
          { code: 'PACK_INTEGRITY_MISMATCH', file, slot: receipt?.slot, target: rel },
        )
      }
    }
  }
  return declared
}

function pack(stage, output) {
  const args = ['pack', '--ignore-scripts', '--offline', '--json', '--pack-destination', output]
  // npm_execpath is present under npm scripts. Node installations on Windows
  // also ship npm-cli.js next to node.exe.
  const npmCli = process.env.npm_execpath ?? (process.platform === 'win32'
    ? path.join(path.dirname(process.execPath), 'node_modules/npm/bin/npm-cli.js') : null)
  return JSON.parse(execWithNormalizedUmaskSync(npmCli ? process.execPath : 'npm', npmCli ? [npmCli, ...args] : args,
    { cwd: stage, encoding: 'utf8' }))[0]
}
export function packLines(slots, { out, check = false, channel = null, rev = null } = {}) {
  assert.deepEqual(lines.map(row => row.slot), Array.from({ length: 10 }, (_, i) => i))
  assert.ok(Array.isArray(slots) && slots.length > 0, 'Use --all or --slots 0,9')
  for (const slot of slots) {
    const line = lines[slot]
    assert.ok(line && slot === line.slot, 'Unknown slot ' + slot)
  }
  let published = null
  if (check) {
    // [DSH R10 P2 #11] Never return success on an absent output directory, and
    // verify EVERY requested slot is present and verified in published manifests.
    const checkOut = out === undefined ? path.join(root, 'dist') : out
    if (typeof checkOut !== 'string' || !checkOut) {
      throw Object.assign(
        new Error('Published pack output directory is required for --check'),
        { code: 'PACK_MANIFEST_MISSING' },
      )
    }
    published = readPublishedPack(checkOut, { verify: true })
    const publishedSlots = new Set(published.compatibility.map(row => row.slot))
    const missingSlots = slots.filter(slot => !publishedSlots.has(slot))
    if (missingSlots.length > 0) {
      throw Object.assign(
        new Error(`Published pack in ${checkOut} is missing requested slot(s): ${missingSlots.join(', ')}`),
        { code: 'PACK_INTEGRITY_MISMATCH', missingSlots, path: checkOut },
      )
    }
  }
  // [OC R9 #15] Normalize temp/stage/extract directory permissions immediately
  // upon creation BEFORE populating children so restrictive umasks (e.g. 0111)
  // that strip directory +x never fail with EACCES.
  const temp = mkdtempNormalizedSync(path.join(os.tmpdir(), 'opencode-packs-'), 0o700)
  const sums = {}, admitted = [], archives = []
  try {
    for (const slot of slots) {
      const line = lines[slot]
      assert.ok(line && slot === line.slot, 'Unknown slot ' + slot)
      const stage = path.join(temp, String(slot))
      mkdirNormalizedSync(stage, 0o755, { recursive: false })
      const pkg = structuredClone(manifest)
      pkg.opencodeSlot = slot
      pkg.version = formatSlotVersion(manifest.version, slot, { channel, rev })
      const peerPkg = peerPackageForLine(line)
      pkg.peerDependencies = { [peerPkg]: '~' + line.minimum }
      delete pkg.peerDependenciesMeta
      if (line.era >= 4) {
        if (pkg.exports && typeof pkg.exports === 'object' && !Array.isArray(pkg.exports) && Object.hasOwn(pkg.exports, './tui') && pkg.exports['./tui'] !== null) {
          delete pkg.exports['./tui']
        }
        pkg.files = pkg.files.filter(file => file !== 'tui.mjs')
      }
      for (const file of pkg.files.filter(file => file !== 'OPENCODE-COMPATIBILITY.json')) {
        copyTreeNormalizedSync(path.join(root, file), path.join(stage, file))
      }
      const uiCandidates = [
        process.env.UNITFLOW_UI_DIR,
        path.resolve(root, '../unitflow-ui'),
        path.join(root, 'node_modules', 'unitflow-ui'),
      ].filter(Boolean)
      const uiSrc = uiCandidates.find(c => fs.existsSync(path.join(c, 'server', 'companion-web-server.mjs')))
      if (uiSrc) {
        const uiDst = path.join(stage, 'vendor', 'unitflow-ui')
        for (const rel of ['package.json', 'LICENSE', 'index.mjs', 'tokens', 'core', 'adapters', 'web', 'server']) {
          const s = path.join(uiSrc, rel)
          if (fs.existsSync(s)) copyTreeNormalizedSync(s, path.join(uiDst, rel))
        }
        if (!pkg.files.includes('vendor')) pkg.files.push('vendor')
      }
      if (line.era === 0) {
        const serverPath = path.join(stage, 'server.mjs')
        fs.writeFileSync(serverPath, "import { unitFlowPlugin, setupV2Plugin } from './index.mjs'\nexport { unitFlowPlugin, setupV2Plugin }\nexport default { id: 'opencode-unitflow', setup: setupV2Plugin, server: unitFlowPlugin }\n", { mode: 0o644 })
        if (process.platform !== 'win32') fs.chmodSync(serverPath, 0o644)
        pkg.files.push('server.mjs')
        pkg.main = './server.mjs'
        if (pkg.exports && typeof pkg.exports === 'object' && !Array.isArray(pkg.exports)) {
          pkg.exports['.'] = './server.mjs'
        }
      } else if (line.era === 1) {
        const serverPath = path.join(stage, 'server.mjs')
        fs.writeFileSync(serverPath, "import { unitFlowPlugin } from './index.mjs'\nexport { unitFlowPlugin }\nexport default { id: 'opencode-unitflow', server: unitFlowPlugin }\n", { mode: 0o644 })
        if (process.platform !== 'win32') fs.chmodSync(serverPath, 0o644)
        pkg.files.push('server.mjs')
        pkg.main = './server.mjs'
        if (pkg.exports && typeof pkg.exports === 'object' && !Array.isArray(pkg.exports)) {
          pkg.exports['.'] = './server.mjs'
        }
      }
      delete pkg.scripts
      json(stage, 'package.json', pkg)
      const receipt = { ...line, packageVersion: pkg.version, peer: pkg.peerDependencies[peerPkg],
        protocol: { major: 1, minor: 0 }, platforms: pkg.os }
      json(stage, 'OPENCODE-COMPATIBILITY.json', receipt)
      // [OC R8 #13] Deterministically normalize staged tree permissions (0755 dirs &
      // executables, 0644 regular files) so fresh-build digests never depend on process umask.
      normalizeStagedTreePermissions(stage, collectBinTargets(pkg))
      for (const patch of line.patches) assert.equal(compatibility(line.minor + '.' + patch).slot, slot)
      const result = pack(stage, temp)
      const tarball = path.join(temp, result.filename)
      const extract = mkdtempNormalizedSync(path.join(temp, 'verify-'), 0o700)
      extractTarballSync(tarball, extract)
      const unpacked = path.join(extract, 'package')
      assert.deepEqual(walk(unpacked), walk(stage))
      for (const file of walk(stage)) assert.equal(sum(fs.readFileSync(path.join(unpacked, file))), sum(fs.readFileSync(path.join(stage, file))), file)
      verifyUnpackedPackage(unpacked, pkg, receipt, result.filename)
      const tarballBytes = fs.readFileSync(tarball)
      verifyPackArchiveTarball(tarballBytes, receipt, result.filename)
      sums[result.filename] = sum(tarballBytes)
      archives.push({ file: result.filename, sourcePath: tarball })
      admitted.push(receipt)
      console.log('Validated slot ' + slot + ' (' + line.minimum + ' through ' + line.verified + ')')
    }
    if (!check) {
      const publishedResult = publishPackArtifacts(out, { archives, admitted })
      return { sums: publishedResult.incomingSums, admitted }
    }
    // [Pi R7 P2 #13] Compare every requested slot's published SHA-256 against
    // the freshly built and validated slot archive (defeats swapped/stale slot bodies).
    for (const receipt of admitted) {
      const file = archiveName(receipt)
      const builtSha256 = sums[file]
      const publishedSha256 = published.sums[file]
      const publishedArchive = published.archives[file]
      if (
        !publishedArchive
        || publishedSha256 !== builtSha256
        || publishedArchive.sha256 !== builtSha256
      ) {
        throw Object.assign(
          new Error(`Published archive digest mismatch against freshly built slot ${receipt.slot} (${file}): expected ${builtSha256}, published ${publishedSha256}`),
          { code: 'PACK_INTEGRITY_MISMATCH', slot: receipt.slot, file, expected: builtSha256, actual: publishedSha256 },
        )
      }
    }
    return { sums, admitted }
  } finally { fs.rmSync(temp, { recursive: true, force: true }) }
}
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2)
  let slots, out, check = false, explicitOut = false, channel = null, rev = null
  while (args.length) {
    const key = args.shift()
    if (key === '--check') check = true
    else if (key === '--all' && !slots) slots = lines.map(row => row.slot)
    else if (key === '--out') { out = path.resolve(args.shift()); explicitOut = true }
    else if (key === '--channel') channel = args.shift()
    else if (key === '--rev') rev = Number(args.shift())
    else if (key === '--slots' && !slots) {
      slots = []
      while (args.length && !args[0].startsWith('--')) slots.push(...args.shift().split(',').map(value => {
        assert.match(value, /^[0-9]$/); return Number(value)
      }))
    } else throw Error('Invalid pack option: ' + key)
  }
  if (!explicitOut) {
    out = path.join(root, 'dist')
  }
  assert.ok(slots?.length && new Set(slots).size === slots.length, 'Use --all or --slots 0,9')
  packLines(slots, { out, check, channel, rev })
}
