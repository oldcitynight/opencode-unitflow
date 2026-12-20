// SPDX-License-Identifier: GPL-3.0-only
import { unitSnapshotCodec, unitWitnessCodec } from 'unitflow-core/engine/unit-storage.mjs'
import { openNoFollow, syncDirectory as sync, atomicRename, ordinaryPath, windowsLegacyPathVariants } from '../platform/fs.mjs'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { randomUUID } from 'node:crypto'
import { digest, copy, GraphError } from 'unitflow-core/graph'
import {
  acquireBlobsTxLease,
  acquireFileLease,
  FileGraphStore,
  filesBlobsLockKey,
  flushPendingReleaseMap,
  hasReentrantFilesReadContext,
  readBlobsTxEpoch,
  registerOpenedLedgerFile,
  releaseOrRetainPendingLease,
  runWithReentrantFilesReadContext,
  waitForCleanBlobsTxEpoch,
} from '../platform/store.mjs'
import {
  storePathKey,
  witnessDirectoryBinding,
  witnessDirectoryLegacyBindings,
} from './workflow-io.mjs'

const fail = (code, presence) => { const error = new GraphError(code); error.presence = presence; throw error }
const RETRYABLE_WITNESS_BUSY = new Set(['CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL', 'DIRECT_EXECUTION_LEASE_HELD'])
const WITNESS_FINALIZE_WAIT_MS = 5000
const MAX_INSPECT_ATTEMPTS = 5
const SHA256_HEX = /^[a-f0-9]{64}$/
const seal = value => ({ ...value, checksum: digest(value) })
const isInspectionResult = value =>
  Boolean(value && typeof value === 'object' && value.presence && typeof value.presence.state === 'string')

const OS_ERRNO_CODES = new Set([
  ...Object.keys(os.constants.errno ?? {}),
  'EIO', 'EBUSY', 'EMFILE', 'ENFILE', 'EACCES', 'EPERM', 'ENOMEM', 'ENOSPC',
  'EROFS', 'EAGAIN', 'EWOULDBLOCK', 'EINTR', 'ETIMEDOUT', 'ESTALE', 'ENXIO',
  'ENODEV', 'EBADF', 'EFAULT', 'EREMOTEIO', 'EUCLEAN', 'ENOTCONN', 'EPIPE',
  'ECANCELED', 'EXDEV', 'ENOLCK', 'EDEADLK', 'EOVERFLOW', 'ENOBUFS', 'ENOMSG',
  'EPROTO', 'ENOSYS', 'ENOTSUP', 'EOPNOTSUPP', 'EINVAL', 'ELOOP', 'EISDIR',
  'ENOTDIR', 'ENAMETOOLONG',
])
OS_ERRNO_CODES.delete('ENOENT')

const NON_DOMAIN_STORAGE_CODES = new Set([
  'STORE_DIRECTORY_IDENTITY_CHANGED',
  'STORE_SYMLINK_OR_NOT_DIRECTORY',
  'WORKFLOW_STORAGE_IDENTITY_CHANGED',
  'WORKFLOW_STORAGE_DIRECTORY_CHANGED',
  'WORKFLOW_STORAGE_BUSY',
  'WORKFLOW_STORAGE_UNSAFE_FILE',
  'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION',
  'WORKFLOW_STORAGE_INVALID_EPOCH',
  'WORKFLOW_STORAGE_INVALID_LEDGER_MANIFEST',
  'WORKFLOW_STORAGE_CLOSED',
  'WORKFLOW_STORAGE_FORMAT_CONFLICT',
  'WORKFLOW_STORAGE_READ_ONLY',
  'CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL',
  'LOCK_OWNERSHIP_CHANGED',
  'CAS_LOCK_UNAVAILABLE',
  'DIRECT_EXECUTION_LEASE_HELD',
  'DIRECT_EXECUTION_LEASE_UNAVAILABLE',
])

function isTransientOrIoError(error) {
  if (!error || typeof error !== 'object') return false
  if (error instanceof SyntaxError) return false
  if (error.code === 'ENOENT' || error.code === 'STORE_CHANGED_DURING_READ') return false
  if (error.code === 'ERR_SQLITE_ERROR' || Number.isInteger(error.errcode)) {
    const primary = Number.isInteger(error.errcode) ? error.errcode & 255 : null
    // Only definite SQLite file corruption (SQLITE_CORRUPT=11, SQLITE_NOTADB=26) is non-transient;
    // all operational/I/O errors (SQLITE_IOERR=10, SQLITE_BUSY=5, SQLITE_NOMEM=7, etc.) MUST rethrow.
    return primary !== 11 && primary !== 26
  }
  if (typeof error.code === 'string') {
    if (OS_ERRNO_CODES.has(error.code)) return true
    if (NON_DOMAIN_STORAGE_CODES.has(error.code)) return true
  }
  if (Number.isInteger(error.errno) && error.errno !== 0) return true
  if (typeof error.syscall === 'string' && error.syscall) return true
  return false
}

export function legacyWitnessBinding(projectRoot, directory, fileName) {
  return digest({ projectRoot, directory, file: fileName })
}

export function witnessBinding(projectRoot, directory, fileName, platform = process.platform, { readOnly = false } = {}) {
  const normalizedProjectRoot = (platform === 'win32' || platform === 'darwin')
    ? storePathKey(projectRoot, platform, { readOnly })
    : projectRoot
  const normalizedDirectory = (platform === 'win32' || platform === 'darwin')
    ? storePathKey(directory, platform, { readOnly })
    : directory
  return digest({ projectRoot: normalizedProjectRoot, directory: normalizedDirectory, file: fileName })
}

/** The extension's independent commit witness survives loss of its graph file.
 * The base supplies the same generic CAS store for both durable documents.
 * A PREPARED receipt is uncertainty, never proof that no graph existed.
 */
export class TrackedGraphStore {
  #verifiedWitnessState = null
  #isUnitGraphStore = false
  #acceptedBindings = new Set()
  #legacyFilesWitnessDirs = []
  #openLegacyFilesWitness = null
  #directoryBinding = null
  #legacyDirectoryBindings = []
  #platform = process.platform
  #pendingReleaseLeases = new Map()
  #onFlushPending = null

  constructor(options, factory = config => new FileGraphStore(config)) {
    const platform = options.platform ?? process.platform
    this.#platform = platform
    this.#onFlushPending = typeof options.onFlushPending === 'function' ? options.onFlushPending : null
    const pathApi = platform === 'win32' ? path.win32 : path
    const rawCodec = options.codec === undefined ? unitSnapshotCodec : options.codec
    this.#isUnitGraphStore = rawCodec === unitSnapshotCodec
    const witnessCodec = rawCodec
      ? (rawCodec === unitSnapshotCodec
        ? unitWitnessCodec
        : {
            encode(value) { return value?.committed ? { ...value, committed: rawCodec.encode(value.committed) } : value },
            decode(value) { return value?.committed ? { ...value, committed: rawCodec.decode(value.committed) } : value },
          })
      : null
    this.codec = rawCodec ?? null
    this.raw = factory({ ...options, platform, isWitness: false, codec: rawCodec ?? undefined, reuseValidatedReads: true })
    this.readOnly = Boolean(options.readOnly || this.raw?.readOnly || this.raw?.db?.readOnly)
    for (const key of ['file', 'directory', 'projectRoot']) this[key] = this.raw[key]
    this.validate = options.validator; this.checkUpdate = options.updateValidator
    const ledgerFileName = options.fileName ?? pathApi.basename(this.file)
    this.#directoryBinding = witnessDirectoryBinding(this.directory, platform, { readOnly: this.readOnly })
    this.#legacyDirectoryBindings = witnessDirectoryLegacyBindings(
      this.projectRoot,
      this.directory,
      platform,
      options.directory ? [options.directory] : [],
      { readOnly: this.readOnly },
    )
    this.binding = witnessBinding(this.projectRoot, this.directory, ledgerFileName, platform, { readOnly: this.readOnly })
    this.legacyBinding = legacyWitnessBinding(this.projectRoot, this.directory, ledgerFileName)
    this.#acceptedBindings = new Set([this.binding, this.legacyBinding])
    const bindingSourceDirs = new Map()
    const recordBindingDir = (bindingHash, dirPath) => {
      if (!bindingHash || typeof dirPath !== 'string' || !dirPath) return
      let dirs = bindingSourceDirs.get(bindingHash)
      if (!dirs) bindingSourceDirs.set(bindingHash, (dirs = new Set()))
      dirs.add(dirPath)
    }
    recordBindingDir(this.binding, this.directory)
    recordBindingDir(this.legacyBinding, this.directory)
    for (const [r, d] of windowsLegacyPathVariants(this.projectRoot, this.directory, platform, { readOnly: this.readOnly })) {
      const h = legacyWitnessBinding(r, d, ledgerFileName)
      this.#acceptedBindings.add(h)
      recordBindingDir(h, d)
    }
    if (options.projectRoot && options.directory) {
      for (const [r, d] of windowsLegacyPathVariants(options.projectRoot, options.directory, platform, { readOnly: this.readOnly })) {
        const h = legacyWitnessBinding(r, d, ledgerFileName)
        this.#acceptedBindings.add(h)
        recordBindingDir(h, d)
      }
    }
    const validateWitness = value => {
      if (
        !value
        || !Number.isSafeInteger(value.revision)
        || value.revision < 1
        || !this.#acceptedBindings.has(value.binding)
        || !['PREPARED', 'COMMITTED'].includes(value.phase)
        || (value.digestVersion !== undefined && value.digestVersion !== 2)
      ) {
        fail('GRAPH_WITNESS_INVALID')
      }
      const { checksum, ...body } = value
      if (checksum !== digest(body) || !SHA256_HEX.test(value.candidateChecksum)) fail('GRAPH_WITNESS_INVALID')
      if (value.committed && value.committed !== this.#verifiedWitnessState) this.validate(value.committed)
      if (value.phase === 'COMMITTED') {
        if (!value.committed || typeof value.committed !== 'object') fail('GRAPH_WITNESS_INVALID')
        const v2Checksum = this.#documentChecksum(value.committed)
        if (value.digestVersion === 2) {
          if (v2Checksum !== value.candidateChecksum) fail('GRAPH_WITNESS_INVALID')
        } else {
          // Backwards compatibility for pre-v2 witnesses lacking `digestVersion`:
          // allow legacy witnesses whose candidateChecksum recorded the document's
          // embedded 64-hex `checksum` field. Live state comparison in inspect()
          // ALWAYS enforces full-document cryptographic equality digest(state) === digest(committed).
          const legacyChecksumMatch = typeof value.committed?.checksum === 'string'
            && SHA256_HEX.test(value.committed.checksum)
            && value.committed.checksum === value.candidateChecksum
          if (v2Checksum !== value.candidateChecksum && !legacyChecksumMatch) {
            fail('GRAPH_WITNESS_INVALID')
          }
        }
      }
    }
    const updateWitnessValidator = (before, after) => {
      if (before) {
        if (after.revision !== before.revision + 1) {
          const legacy = this.#readLegacyFilesWitness()
          if (!legacy || after.revision !== legacy.revision + 1 || after.revision <= before.revision) {
            fail('GRAPH_WITNESS_REVISION')
          }
        }
      } else if (after.revision !== 1) {
        const legacy = this.#readLegacyFilesWitness()
        if (!legacy || after.revision !== legacy.revision + 1) fail('GRAPH_WITNESS_REVISION')
      }
    }
    const useWinPathJoin = platform === 'win32' && !this.projectRoot.startsWith('/')
    const joinWitnessDir = bindingHash =>
      useWinPathJoin
        ? path.win32.join(this.projectRoot, '.opencode', 'workflow-witnesses-v1', bindingHash)
        : path.join(this.projectRoot, '.opencode', 'workflow-witnesses-v1', bindingHash)
    if (!this.raw.db) {
      for (const candidateBinding of this.#acceptedBindings) {
        if (candidateBinding !== this.binding) {
          this.#legacyFilesWitnessDirs.push({
            binding: candidateBinding,
            dir: joinWitnessDir(candidateBinding),
            sourceDirs: [...(bindingSourceDirs.get(candidateBinding) ?? [])],
          })
        }
      }
      this.#openLegacyFilesWitness = (legacyDir, candidateBinding) => factory({
        projectRoot: this.projectRoot,
        directory: legacyDir,
        ledgerDirectory: this.directory,
        fileName: 'witness.json',
        platform,
        readOnly: true,
        isWitness: true,
        ledgerFileName,
        ledgerBinding: candidateBinding,
        legacyLedgerBinding: candidateBinding,
        codec: witnessCodec ?? undefined,
        reuseValidatedReads: true,
        validator: validateWitness,
        updateValidator: updateWitnessValidator,
      })
    }
    // Pi R8 #4: Propagate `readOnly` into primary witness store so read-only
    // TrackedGraphStore instances NEVER create witness dirs or mutate witness files!
    this.witness = factory({
      projectRoot: this.projectRoot,
      directory: joinWitnessDir(this.binding),
      ledgerDirectory: this.directory,
      fileName: 'witness.json',
      platform,
      readOnly: this.readOnly,
      isWitness: true,
      ledgerFileName,
      ledgerBinding: this.binding,
      legacyLedgerBinding: this.legacyBinding,
      acceptedBindings: this.#acceptedBindings,
      codec: witnessCodec ?? undefined,
      reuseValidatedReads: true,
      validator: validateWitness,
      updateValidator: updateWitnessValidator,
    })
    // Pi R7 P1 #7: Backfill scope.json on healthy writable reopen if a committed
    // files-mode witness already exists on disk without scope.json.
    if (!this.readOnly) {
      this.#backfillWitnessScopeIfMissing()
    }
  }
  #assertFilesEpochCleanIfNeeded({ timeoutMs } = {}) {
    if (this.raw.db) return
    const dirStat = fs.lstatSync(this.directory, { throwIfNoEntry: false })
    if (!dirStat || !dirStat.isDirectory() || dirStat.isSymbolicLink()) return
    let realDir
    try {
      realDir = fs.realpathSync(this.directory)
    } catch (error) {
      if (error?.code === 'ENOENT') return
      throw error
    }
    const lockKey = filesBlobsLockKey(realDir, { platform: this.#platform, readOnly: this.readOnly })
    // Preserve same-thread reentrant read exemption inside compareAndSwapPrepared / restore!
    if (hasReentrantFilesReadContext(lockKey)) return
    // Pi R12 #6: Wait boundedly for a live writer (`other_owner` or live `.blobs-tx.lock`)
    // and throw WORKFLOW_STORAGE_BUSY on timeout; throw WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION
    // ONLY when `epoch.state === 'rollback_failed'` OR no live writer holds the lock.
    waitForCleanBlobsTxEpoch(realDir, {
      lockKey,
      platform: this.#platform,
      readOnly: this.readOnly,
      ...(timeoutMs !== undefined ? { timeoutMs } : {}),
    })
  }
  #backfillWitnessScopeIfMissing(knownWitness = null) {
    if (this.readOnly || this.raw.db || this.raw.readOnly || this.witness?.readOnly || !this.witness?.directory || !this.witness?.file) return
    // Pi R10 #2: Never backfill scope.json when `.blobs-tx.epoch` is stranded ODD!
    const liveDirStat = fs.lstatSync(this.directory, { throwIfNoEntry: false })
    if (liveDirStat && liveDirStat.isDirectory() && !liveDirStat.isSymbolicLink()) {
      try {
        const ep = readBlobsTxEpoch(fs.realpathSync(this.directory))
        if (ep.seq % 2 !== 0) return
      } catch {
        return
      }
    }
    const dirStat = fs.lstatSync(this.witness.directory, { throwIfNoEntry: false })
    if (!dirStat || !dirStat.isDirectory() || dirStat.isSymbolicLink()) return
    const scopePath = path.join(this.witness.directory, 'scope.json')
    if (fs.lstatSync(scopePath, { throwIfNoEntry: false })) return
    let target = knownWitness
    if (!target) {
      if (!fs.lstatSync(this.witness.file, { throwIfNoEntry: false })) return
      try {
        target = this.witness.read()
      } catch (error) {
        if (isTransientOrIoError(error)) throw error
        return
      }
    }
    if (!target || target.phase !== 'COMMITTED' || target.binding !== this.binding) return
    try {
      this.#ensureWitnessScope()
    } catch (error) {
      if (['EACCES', 'EPERM', 'EROFS'].includes(error?.code)) return
      throw error
    }
  }
  #ensureWitnessScope() {
    if (this.readOnly || this.raw.db || this.raw.readOnly || this.witness?.readOnly || !this.witness?.directory) return
    const scopePath = path.join(this.witness.directory, 'scope.json')
    const payload = JSON.stringify({
      version: 1,
      directoryBinding: this.#directoryBinding,
      legacyDirectoryBindings: this.#legacyDirectoryBindings,
    }) + '\n'
    const existing = fs.lstatSync(scopePath, { throwIfNoEntry: false })
    if (existing) {
      if (existing.isSymbolicLink() || !existing.isFile()) fail('WORKFLOW_STORAGE_UNSAFE_FILE')
      const curFd = openNoFollow(scopePath, fs.constants.O_RDONLY)
      try {
        if (fs.readFileSync(curFd, 'utf8') === payload) return
      } finally {
        fs.closeSync(curFd)
      }
    }
    const tmpPath = path.join(this.witness.directory, `.scope-${process.pid}-${randomUUID()}.tmp`)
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
      atomicRename(tmpPath, scopePath)
      renamed = true
      sync(this.witness.directory)
    } finally {
      if (!renamed) {
        try { fs.unlinkSync(tmpPath) } catch {}
      }
    }
  }
  #scanLegacyFilesWitnesses() {
    const valid = []
    let invalidError = null
    if (this.raw.db || !this.#legacyFilesWitnessDirs.length || !this.#openLegacyFilesWitness) {
      return { valid, invalidError }
    }
    for (const { binding, dir } of this.#legacyFilesWitnessDirs) {
      let st
      try {
        st = fs.lstatSync(dir)
      } catch (error) {
        if (error?.code === 'ENOENT') continue
        throw error
      }
      if (!st || !st.isDirectory() || st.isSymbolicLink()) continue
      try {
        const store = this.#openLegacyFilesWitness(dir, binding)
        const value = store.read()
        if (value) valid.push(value)
      } catch (error) {
        if (isTransientOrIoError(error) || error?.code === 'STORE_CHANGED_DURING_READ') throw error
        invalidError ??= error
      }
    }
    return { valid, invalidError }
  }
  #selectFrontierWitness(candidates) {
    if (!candidates.length) return null
    const committedRevOf = w => (Number.isSafeInteger(w.committed?.revision) ? w.committed.revision : 0)
    const targetRevOf = w => (w.phase === 'COMMITTED' ? committedRevOf(w) : committedRevOf(w) + 1)
    const semanticTargetDigestOf = w => (
      w.phase === 'COMMITTED' ? this.#documentChecksum(w.committed) : w.candidateChecksum
    )

    // 1. Check all valid witnesses sharing maxCommittedRev = max(w.committed?.revision ?? 0)
    //    for conflicting committed snapshots (completely scan-order-independent).
    let maxGraphRev = 0
    for (const { witness: w } of candidates) {
      const rev = committedRevOf(w)
      if (rev > maxGraphRev) maxGraphRev = rev
    }
    if (maxGraphRev > 0) {
      const atMaxCommitted = candidates.filter(({ witness: w }) => committedRevOf(w) === maxGraphRev)
      const distinctCommittedDigests = new Set(atMaxCommitted.map(({ witness: w }) => digest(w.committed)))
      if (distinctCommittedDigests.size > 1) {
        const conflict = new GraphError('GRAPH_WITNESS_CONFLICT')
        conflict.previouslyCommitted = true
        throw conflict
      }
    }

    // 2. Check all valid witnesses targeting maxTargetRev (including PREPARED
    //    witnesses targeting rev N vs COMMITTED witnesses at rev N, or two
    //    PREPARED witnesses targeting conflicting rev 1 / rev N candidates).
    let maxTargetRev = 0
    for (const { witness: w } of candidates) {
      const tRev = targetRevOf(w)
      if (tRev > maxTargetRev) maxTargetRev = tRev
    }
    const atMaxTarget = candidates.filter(({ witness: w }) => targetRevOf(w) === maxTargetRev)
    const distinctTargetDigests = new Set(atMaxTarget.map(({ witness: w }) => semanticTargetDigestOf(w)))
    if (distinctTargetDigests.size > 1) {
      const conflict = new GraphError('GRAPH_WITNESS_CONFLICT')
      conflict.previouslyCommitted = candidates.some(({ witness: w }) => Boolean(w.committed)) ? true : null
      throw conflict
    }

    // 3. No conflict at the frontier: prefer COMMITTED over PREPARED, then canonical
    //    over legacy at the exact same frontier, then highest witness revision,
    //    digestVersion 2, and deterministic checksum order.
    const committedTop = atMaxTarget.filter(({ witness: w }) => w.phase === 'COMMITTED')
    const pool = committedTop.length ? committedTop : atMaxTarget
    pool.sort((a, b) => {
      if (a.fromLegacyFiles !== b.fromLegacyFiles) return a.fromLegacyFiles ? 1 : -1
      if (b.witness.revision !== a.witness.revision) return b.witness.revision - a.witness.revision
      const aV2 = a.witness.digestVersion === 2 ? 1 : 0
      const bV2 = b.witness.digestVersion === 2 ? 1 : 0
      if (bV2 !== aV2) return bV2 - aV2
      if (a.witness.checksum !== b.witness.checksum) return a.witness.checksum < b.witness.checksum ? -1 : 1
      return 0
    })
    return pool[0]
  }
  #readLegacyFilesWitness() {
    // OC R7 P1 #2 + DSH R10 P1 #3: Scan ALL discoverable legacy witness aliases
    // first (NEVER stop at the first match!), propagate transient I/O errors,
    // check distinct semantic snapshot digests across ALL valid witnesses at
    // maxCommittedRev AND maxTargetRev so conflicts ALWAYS report
    // GRAPH_WITNESS_CONFLICT regardless of scan order!
    const { valid, invalidError } = this.#scanLegacyFilesWitnesses()
    if (invalidError) throw invalidError
    if (!valid.length) return null
    return this.#selectFrontierWitness(valid.map(witness => ({ witness, fromLegacyFiles: true }))).witness
  }
  #readEffectiveWitnessRecord() {
    const current = this.witness.read()
    if (!this.raw.db && this.#legacyFilesWitnessDirs.length) {
      const { valid, invalidError } = this.#scanLegacyFilesWitnesses()
      if (!current) {
        if (invalidError) throw invalidError
        if (!valid.length) return { witness: null, fromLegacyFiles: false }
        return this.#selectFrontierWitness(valid.map(witness => ({ witness, fromLegacyFiles: true })))
      }
      // Pi R8 #1: Even when a canonical witness exists, check whether a valid
      // higher-revision or conflicting legacy witness exists so stale rev-1
      // canonical NEVER eclipses or causes deletion of a valid rev-2 legacy witness!
      if (valid.length > 0) {
        return this.#selectFrontierWitness([
          { witness: current, fromLegacyFiles: false },
          ...valid.map(witness => ({ witness, fromLegacyFiles: true })),
        ])
      }
    }
    if (current) return { witness: current, fromLegacyFiles: false }
    return { witness: null, fromLegacyFiles: false }
  }
  #readEffectiveWitness() {
    return this.#readEffectiveWitnessRecord().witness
  }
  #isStaleLegacyDowngrade(witness, fromLegacyFiles, state) {
    if (!fromLegacyFiles || !witness || witness.phase !== 'COMMITTED') return false
    if (!state || !Number.isSafeInteger(state.revision)) return false
    const committedRevision = witness.committed?.revision
    if (Number.isSafeInteger(committedRevision) && committedRevision < state.revision) return true
    if (Number.isSafeInteger(witness.revision) && witness.revision < state.revision) return true
    return false
  }
  #isWitnessDowngradeOfLiveState(witness, state) {
    // Pi R9 #3: A stale COMMITTED witness (canonical OR legacy, e.g. rev 1) MUST
    // NEVER authorize downgrading a valid higher-revision live graph (e.g. rev 2)!
    if (!witness || witness.phase !== 'COMMITTED' || !witness.committed) return false
    if (!state || !Number.isSafeInteger(state.revision)) return false
    const committedRevision = witness.committed?.revision
    return Number.isSafeInteger(committedRevision) && committedRevision < state.revision
  }
  #cleanupLegacyFilesWitnessDirs(liveState = null) {
    if (this.readOnly || this.raw.db || this.raw.readOnly || this.witness?.readOnly || !this.#legacyFilesWitnessDirs.length) return
    let canonical
    try {
      canonical = this.witness.read()
    } catch {
      return
    }
    if (!canonical || canonical.phase !== 'COMMITTED' || canonical.binding !== this.binding) return
    const canonCommittedRev = Number.isSafeInteger(canonical.committed?.revision) ? canonical.committed.revision : 0
    const canonMatchesLive = Boolean(liveState && digest(liveState) === digest(canonical.committed))
    const myDirStat = fs.lstatSync(this.directory, { throwIfNoEntry: false, bigint: true })
    const myScopeSet = new Set([this.#directoryBinding, ...this.#legacyDirectoryBindings])
    for (const { binding, dir, sourceDirs = [] } of this.#legacyFilesWitnessDirs) {
      if (!dir || dir === this.witness.directory) continue
      const st = fs.lstatSync(dir, { throwIfNoEntry: false })
      if (!st || !st.isDirectory() || st.isSymbolicLink()) continue
      // OC R8 #1 defense-in-depth: NEVER delete a witness directory belonging to
      // a sibling store with a distinct live directory (dev, ino) or scope.json!
      if (myDirStat && myDirStat.isDirectory() && !myDirStat.isSymbolicLink() && myDirStat.ino !== 0n) {
        let belongsToDistinctSibling = false
        for (const srcDir of sourceDirs) {
          if (!srcDir || srcDir === this.directory) continue
          const srcStat = fs.lstatSync(srcDir, { throwIfNoEntry: false, bigint: true })
          if (
            srcStat
            && srcStat.isDirectory()
            && !srcStat.isSymbolicLink()
            && srcStat.ino !== 0n
            && (srcStat.dev !== myDirStat.dev || srcStat.ino !== myDirStat.ino)
          ) {
            belongsToDistinctSibling = true
            break
          }
        }
        if (belongsToDistinctSibling) continue
      }
      const scopePath = path.join(dir, 'scope.json')
      const scopeStat = fs.lstatSync(scopePath, { throwIfNoEntry: false })
      if (scopeStat) {
        if (scopeStat.isSymbolicLink() || !scopeStat.isFile()) continue
        let scopeMatchesSelf = false
        try {
          const fd = openNoFollow(scopePath, fs.constants.O_RDONLY)
          try {
            const parsed = JSON.parse(fs.readFileSync(fd, 'utf8'))
            if (parsed && typeof parsed === 'object' && typeof parsed.directoryBinding === 'string') {
              scopeMatchesSelf = myScopeSet.has(parsed.directoryBinding)
            }
          } finally {
            fs.closeSync(fd)
          }
        } catch {
          scopeMatchesSelf = false
        }
        if (!scopeMatchesSelf) continue
      }
      // Pi R8 #1: NEVER delete a legacy witness whose revision exceeds canonical,
      // conflicts with canonical at the same revision, or proves the live graph!
      if (this.#openLegacyFilesWitness) {
        let legacyWitness = null
        try {
          legacyWitness = this.#openLegacyFilesWitness(dir, binding).read()
        } catch (error) {
          if (isTransientOrIoError(error) || error?.code === 'STORE_CHANGED_DURING_READ') continue
        }
        if (legacyWitness) {
          const legacyCommittedRev = Number.isSafeInteger(legacyWitness.committed?.revision) ? legacyWitness.committed.revision : 0
          const legacyTargetRev = legacyWitness.phase === 'COMMITTED' ? legacyCommittedRev : legacyCommittedRev + 1
          if (
            legacyCommittedRev > canonCommittedRev
            || legacyTargetRev > canonCommittedRev
            || legacyWitness.revision > canonical.revision
          ) {
            continue
          }
          if (
            legacyCommittedRev === canonCommittedRev
            && legacyWitness.phase === 'COMMITTED'
            && digest(legacyWitness.committed) !== digest(canonical.committed)
          ) {
            continue
          }
          if (
            legacyWitness.phase === 'PREPARED'
            && legacyTargetRev === canonCommittedRev
            && legacyWitness.candidateChecksum !== this.#documentChecksum(canonical.committed)
          ) {
            continue
          }
          if (liveState && !canonMatchesLive) {
            const legacyProvesLive = (
              (legacyWitness.phase === 'COMMITTED' && digest(liveState) === digest(legacyWitness.committed))
              || (legacyWitness.phase === 'PREPARED' && this.#documentChecksum(liveState) === legacyWitness.candidateChecksum)
            )
            if (legacyProvesLive) continue
          }
        }
      }
      let entries = []
      try {
        entries = fs.readdirSync(dir)
      } catch {
        continue
      }
      for (const name of entries) {
        if (
          name === 'witness.json'
          || name === 'scope.json'
          || name.startsWith('.scope-')
          || name.startsWith('.transaction-graph.lock')
          || /^\.transaction-graph-.*\.tmp$/.test(name)
          || /^\.restore-.*\.tmp$/.test(name)
        ) {
          try { fs.unlinkSync(path.join(dir, name)) } catch {}
        }
      }
      try { sync(dir) } catch {}
      try {
        fs.rmdirSync(dir)
        try { sync(path.dirname(dir)) } catch {}
      } catch {}
    }
  }
  #documentChecksum(value) {
    if (!value || typeof value !== 'object') return null
    // Only a UnitFlow graph store may use a document's embedded `checksum`, and
    // ONLY after cryptographically verifying that it seals the entire body.
    // Generic ledgers always bind the canonical digest of the whole document
    // (never stripping a user-supplied `checksum` field).
    if (this.#isUnitGraphStore && typeof value.checksum === 'string' && SHA256_HEX.test(value.checksum)) {
      const { checksum, ...body } = value
      if (digest(body) === checksum) return checksum
    }
    return digest(value)
  }
  writeWitness(previous, phase, committed, candidateChecksum) {
    if (this.readOnly) fail('READ_ONLY_TRANSACTION_STORE')
    return this.#recordWitness(previous, phase, committed, candidateChecksum, false)
  }
  #recordWitness(previous, phase, committed, candidateChecksum, alreadyValidated, { onPublished } = {}) {
    if (this.readOnly) fail('READ_ONLY_TRANSACTION_STORE')
    const snapshot = committed ? copy(committed) : null
    // This exemption applies only to this exact object inside the synchronous
    // CAS. Witnesses loaded from disk still go through the normal verifier.
    if (alreadyValidated) this.#verifiedWitnessState = snapshot
    try {
      const currentCanonical = !this.raw.db ? this.witness.read() : null
      const migratingLegacyFilesWitness = !this.raw.db
        && Boolean(previous)
        && previous.binding !== this.binding
        && this.#acceptedBindings.has(previous.binding)
      const expectedRevision = migratingLegacyFilesWitness
        ? (currentCanonical?.revision ?? 0)
        : (previous?.revision ?? 0)
      const nextRevision = migratingLegacyFilesWitness
        ? Math.max(previous?.revision ?? 0, currentCanonical?.revision ?? 0) + 1
        : (previous?.revision ?? 0) + 1
      this.#ensureWitnessScope()
      return this.witness.compareAndSwap(
        expectedRevision,
        () => seal({
          revision: nextRevision,
          binding: this.binding,
          digestVersion: 2,
          phase,
          committed: snapshot,
          candidateChecksum,
        }),
        onPublished ? { onPublished } : undefined,
      )
    } finally { this.#verifiedWitnessState = null }
  }
  #finalizeCommittedWitness(prepared, committed, alreadyValidated, { allowPreparedSuccessor = false } = {}) {
    const committedChecksum = this.#documentChecksum(committed)
    const committedDigest = digest(committed)
    const isReconciled = current => {
      if (!current || !current.committed) return false
      const currentChecksum = this.#documentChecksum(current.committed)
      const currentDigest = digest(current.committed)
      if (
        current.phase === 'COMMITTED'
        && current.revision === prepared.revision + 1
        && current.candidateChecksum === committedChecksum
        && currentChecksum === committedChecksum
        && currentDigest === committedDigest
        && current.committed.revision === committed.revision
      ) {
        return true
      }
      if (
        current.phase === 'COMMITTED'
        && current.revision > prepared.revision + 1
        && Number.isSafeInteger(current.committed.revision)
        && Number.isSafeInteger(committed.revision)
        && current.committed.revision > committed.revision
      ) {
        return true
      }
      if (
        allowPreparedSuccessor
        && current.phase === 'PREPARED'
        && current.revision > prepared.revision + 1
        && Number.isSafeInteger(current.committed.revision)
        && Number.isSafeInteger(committed.revision)
        && (
          current.committed.revision > committed.revision
          || (current.committed.revision === committed.revision && currentDigest === committedDigest)
        )
      ) {
        return true
      }
      return false
    }
    const safeReadWitness = () => {
      try {
        return this.#readEffectiveWitness()
      } catch (readError) {
        if (readError?.code === 'STORE_CHANGED_DURING_READ') return null
        throw readError
      }
    }
    const deadline = Date.now() + WITNESS_FINALIZE_WAIT_MS
    let waitBuf = null
    for (let attempt = 0; ; attempt++) {
      if (attempt > 0) {
        const current = safeReadWitness()
        if (isReconciled(current)) {
          if (current?.phase === 'COMMITTED' && current.binding === this.binding) {
            this.#cleanupLegacyFilesWitnessDirs(committed)
          }
          return current
        }
      }
      try {
        const committedWitness = this.#recordWitness(prepared, 'COMMITTED', committed, committedChecksum, alreadyValidated)
        if (committedWitness?.phase === 'COMMITTED' && committedWitness.binding === this.binding) {
          this.#cleanupLegacyFilesWitnessDirs(committed)
        }
        return committedWitness
      } catch (error) {
        if (error?.code === 'CAS_CONFLICT') {
          const current = safeReadWitness()
          if (isReconciled(current)) {
            if (current?.phase === 'COMMITTED' && current.binding === this.binding) {
              this.#cleanupLegacyFilesWitnessDirs(committed)
            }
            return current
          }
          if (current === null && Date.now() < deadline) {
            waitBuf ??= new Int32Array(new SharedArrayBuffer(4))
            Atomics.wait(waitBuf, 0, 0, Math.min(50, 5 * (attempt + 1)))
            continue
          }
          throw error
        }
        if (RETRYABLE_WITNESS_BUSY.has(error?.code)) {
          const current = safeReadWitness()
          if (isReconciled(current)) {
            if (current?.phase === 'COMMITTED' && current.binding === this.binding) {
              this.#cleanupLegacyFilesWitnessDirs(committed)
            }
            return current
          }
          if (Date.now() >= deadline) throw error
          waitBuf ??= new Int32Array(new SharedArrayBuffer(4))
          Atomics.wait(waitBuf, 0, 0, Math.min(50, 5 * (attempt + 1)))
          continue
        }
        throw error
      }
    }
  }
  flushPendingReleaseLease(lockPath = null) {
    const errors = []
    for (const step of [
      () => flushPendingReleaseMap(this.#pendingReleaseLeases, lockPath),
      () => this.raw?.flushPendingReleaseLease?.(lockPath),
      () => this.witness?.flushPendingReleaseLease?.(lockPath),
      () => this.#onFlushPending?.(lockPath),
    ]) {
      try {
        step()
      } catch (error) {
        errors.push(error)
      }
    }
    if (errors.length === 1) throw errors[0]
    if (errors.length > 1) {
      throw new AggregateError(errors, errors.map(error => error?.message ?? String(error)).join('; '))
    }
  }
  _hasPendingReleaseLease() {
    return this.#pendingReleaseLeases.size > 0
      || Boolean(this.raw?._hasPendingReleaseLease?.())
      || Boolean(this.witness?._hasPendingReleaseLease?.())
  }
  close() {
    this.flushPendingReleaseLease()
  }
  #acquireRawInspectLease() {
    this.raw.checkDirectory?.()
    this.flushPendingReleaseLease(this.raw.lock)
    const deadline = Date.now() + WITNESS_FINALIZE_WAIT_MS
    let waitBuf = null
    for (let attempt = 0; ; attempt++) {
      try {
        return acquireFileLease(this.raw.lock, {
          busy: 'CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL',
          invalid: 'LOCK_OWNERSHIP_CHANGED',
          unavailable: 'CAS_LOCK_UNAVAILABLE',
        })
      } catch (error) {
        if (!RETRYABLE_WITNESS_BUSY.has(error?.code) || Date.now() >= deadline) throw error
        waitBuf ??= new Int32Array(new SharedArrayBuffer(4))
        Atomics.wait(waitBuf, 0, 0, Math.min(50, 5 * (attempt + 1)))
      }
    }
  }
  inspect(options) {
    return this.#inspect({
      reconcilePrepared: this.readOnly ? false : (options?.reconcilePrepared ?? true),
      mutate: !this.readOnly,
      epochWaitMs: options?.epochWaitMs,
    })
  }
  #inspect({ reconcilePrepared = true, mutate = !this.readOnly, readState = () => this.raw.read(), holdsRawLock = false, epochWaitMs } = {}) {
    // Pi R15 #7/#8: Drain any retained pending epoch/lease releases on writable
    // stores BEFORE `#assertFilesEpochCleanIfNeeded()` or `this.raw.read()`!
    if (!this.readOnly && !holdsRawLock) {
      this.flushPendingReleaseLease()
    }
    // Pi R10 #2 + Pi R12 #6: In files mode, check `.blobs-tx.epoch` FIRST BEFORE
    // any witness read or mutation (`scope.json` backfill or `PREPARED -> COMMITTED`
    // promotion), waiting boundedly on a live writer (`WORKFLOW_STORAGE_BUSY` on
    // budget exhaustion) and failing with `WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION`
    // ONLY on `rollback_failed` or when no live writer holds the lock!
    this.#assertFilesEpochCleanIfNeeded({ timeoutMs: epochWaitMs })
    const RETRY = Symbol('INSPECT_RETRY')
    const sampleFilesEpoch = () => {
      if (this.raw.db || holdsRawLock) return null
      const dirStat = fs.lstatSync(this.directory, { throwIfNoEntry: false })
      if (!dirStat || !dirStat.isDirectory() || dirStat.isSymbolicLink()) {
        return { missingDir: true, present: false, seq: 0, txId: null, state: null }
      }
      let realDir
      try {
        realDir = fs.realpathSync(this.directory)
      } catch (error) {
        if (error?.code === 'ENOENT') {
          return { missingDir: true, present: false, seq: 0, txId: null, state: null }
        }
        throw error
      }
      const lockKey = filesBlobsLockKey(realDir, { platform: this.#platform, readOnly: this.readOnly })
      if (hasReentrantFilesReadContext(lockKey)) return null
      const ep = readBlobsTxEpoch(realDir)
      return { missingDir: false, present: ep.present, seq: ep.seq, txId: ep.txId, state: ep.state }
    }
    const epochsMatch = (a, b) => {
      if (!a && !b) return true
      if (!a || !b) return false
      return a.missingDir === b.missingDir
        && a.present === b.present
        && a.seq === b.seq
        && a.txId === b.txId
    }
    const witnessKey = w => (w ? `${w.revision}:${w.phase}:${w.checksum}` : 'NULL')
    const witnessChanged = priorWitness => {
      try {
        const latest = this.#readEffectiveWitness()
        return witnessKey(latest) !== witnessKey(priorWitness)
      } catch (error) {
        if (error?.code === 'STORE_CHANGED_DURING_READ') return true
        if (isTransientOrIoError(error)) throw error
        return false
      }
    }
    const readObservation = () => {
      const readPair = () => {
        let witness, fromLegacyFiles = false, witnessError, state, readError
        try {
          const rec = this.#readEffectiveWitnessRecord()
          witness = rec.witness
          fromLegacyFiles = rec.fromLegacyFiles
        } catch (error) {
          if (isTransientOrIoError(error)) throw error
          witnessError = error
        }
        if (!witnessError) {
          try {
            state = readState()
          } catch (error) {
            if (isTransientOrIoError(error)) throw error
            readError = error
          }
        }
        return { witness, fromLegacyFiles, witnessError, state, readError }
      }
      const db = this.raw.db
      if (db && !db.inTransaction && typeof db.withReadSnapshot === 'function') {
        return db.withReadSnapshot(readPair)
      }
      return readPair()
    }
    let sawOddEpoch = false
    const classifyObservation = allowRetry => {
      // Pi R11 #7 + Pi R12 #6: Bracket files-mode reads with seqlock epoch
      // sampling so a concurrent writer changing `.blobs-tx.epoch` mid-read
      // NEVER leaks a torn observation, while distinguishing live writers
      // (`WORKFLOW_STORAGE_BUSY`) from crashed/failed rollbacks
      // (`WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION`).
      const preEpoch = sampleFilesEpoch()
      if (preEpoch && preEpoch.seq % 2 !== 0) {
        if (preEpoch.state === 'rollback_failed') fail('WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION')
        sawOddEpoch = true
        if (allowRetry) return RETRY
        this.#assertFilesEpochCleanIfNeeded({ timeoutMs: 0 })
        fail('WORKFLOW_STORAGE_BUSY')
      }
      let { witness, fromLegacyFiles, witnessError, state, readError } = readObservation()
      const postEpoch = sampleFilesEpoch()
      if (!epochsMatch(preEpoch, postEpoch) || (postEpoch && postEpoch.seq % 2 !== 0)) {
        if (postEpoch && postEpoch.seq % 2 !== 0) {
          if (postEpoch.state === 'rollback_failed') fail('WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION')
          sawOddEpoch = true
        }
        if (allowRetry) return RETRY
        if (postEpoch && postEpoch.seq % 2 !== 0) {
          this.#assertFilesEpochCleanIfNeeded({ timeoutMs: 0 })
        }
        fail('WORKFLOW_STORAGE_BUSY')
      }
      if (witnessError) {
        if (allowRetry && witnessError?.code === 'STORE_CHANGED_DURING_READ') return RETRY
        if (witnessError?.code === 'GRAPH_WITNESS_CONFLICT') {
          return {
            presence: {
              state: 'GRAPH_WITNESS_CONFLICT',
              previouslyCommitted: witnessError.previouslyCommitted ?? true,
              code: 'GRAPH_WITNESS_CONFLICT',
            },
          }
        }
        return { presence: { state: 'WITNESS_INVALID', previouslyCommitted: null, code: witnessError.code ?? witnessError.name } }
      }
      if (!readError && witness && state && this.#isStaleLegacyDowngrade(witness, fromLegacyFiles, state)) {
        if (allowRetry && witnessChanged(witness)) return RETRY
        return { state, presence: { state: 'COMMIT_WITNESS_MISSING', previouslyCommitted: null } }
      }
      const prior = Boolean(witness?.committed)
      if (readError) {
        if (allowRetry && (readError?.code === 'STORE_CHANGED_DURING_READ' || witnessChanged(witness))) return RETRY
        let kind = prior ? 'INVALID_AFTER_COMMIT' : 'UNVERIFIED_GRAPH_DATA'
        // This observation classifies damage only; it never authorizes a commit.
        let fd
        try {
          fd = openNoFollow(this.file, fs.constants.O_RDONLY)
          if (fs.fstatSync(fd).isFile()) {
            const raw = JSON.parse(fs.readFileSync(fd, 'utf8'))
            if (raw && typeof raw === 'object') {
              if (prior && !raw.graph && raw.contexts) kind = 'TASK_GRAPH_LOST'
              if (prior && raw.graph && !raw.contexts) kind = 'CONTEXT_GRAPH_LOST'
            }
          }
        } catch (error) {
          if (isTransientOrIoError(error)) throw error
        } finally {
          if (fd !== undefined) {
            const cur = fd
            fd = undefined
            try { fs.closeSync(cur) } catch {}
          }
        }
        return { witness, presence: { state: kind, previouslyCommitted: prior, code: readError.code ?? readError.name } }
      }
      if (!witness) {
        if (state && allowRetry && witnessChanged(witness)) return RETRY
        return { state, presence: { state: state ? 'COMMIT_WITNESS_MISSING' : 'NEVER_CREATED', previouslyCommitted: state ? null : false } }
      }
      if (witness.phase === 'PREPARED') {
        if (reconcilePrepared && !this.readOnly && state && this.#documentChecksum(state) === witness.candidateChecksum) {
          // The atomic graph publication is observable and matches its intent.
          witness = this.#finalizeCommittedWitness(witness, state, false)
          fromLegacyFiles = witness.binding !== this.binding
          if (witness.phase !== 'COMMITTED') {
            if (allowRetry) return RETRY
            return { witness, state, presence: { state: 'COMMIT_REQUIRES_RECONCILIATION', previouslyCommitted: prior } }
          }
          if (!state || digest(state) !== digest(witness.committed)) {
            if (allowRetry) return RETRY
          }
        } else {
          if (allowRetry && witnessChanged(witness)) return RETRY
          return { witness, state, presence: { state: 'COMMIT_REQUIRES_RECONCILIATION', previouslyCommitted: prior } }
        }
      }
      if (!state) {
        if (allowRetry && witnessChanged(witness)) return RETRY
        return {
          witness,
          presence: {
            state: 'BOTH_GRAPHS_LOST',
            previouslyCommitted: true,
            lastRevision: witness.committed.revision,
            witnessChecksum: witness.checksum,
          },
        }
      }
      // Always verify full-document cryptographic equality against the committed
      // witness snapshot (never compare only a user-supplied `doc.checksum` field).
      if (digest(state) !== digest(witness.committed)) {
        if (allowRetry && witnessChanged(witness)) return RETRY
        return { witness, state, presence: { state: 'GRAPH_WITNESS_CONFLICT', previouslyCommitted: true } }
      }
      // Pi R8 #1 & #4 + Pi R9 #4: Only backfill scope.json and prune superseded legacy
      // witness dirs when writable AND `mutate === true` AND AFTER confirming the
      // canonical COMMITTED witness actually proves the live graph!
      if (mutate && !this.readOnly && !fromLegacyFiles && witness?.phase === 'COMMITTED' && witness.binding === this.binding) {
        this.#backfillWitnessScopeIfMissing(witness)
        this.#cleanupLegacyFilesWitnessDirs(state)
      }
      return { witness, state, presence: { state: 'READY', previouslyCommitted: true, revision: state.revision, witnessChecksum: witness.checksum } }
    }

    for (let attempt = 0; attempt < MAX_INSPECT_ATTEMPTS; attempt++) {
      sawOddEpoch = false
      const result = classifyObservation(true)
      if (result !== RETRY) return result
      if (sawOddEpoch) {
        this.#assertFilesEpochCleanIfNeeded({ timeoutMs: epochWaitMs })
      }
    }
    // All lock-free seqlock retries observed concurrent witness/store changes.
    // Acquire the store's exclusive file lease to perform ONE serialized consistent
    // read of witness + graph instead of falling through to a false conflict.
    if (!holdsRawLock && !this.readOnly && !this.raw.db && !this.raw.readOnly && typeof this.raw.lock === 'string') {
      const lease = this.#acquireRawInspectLease()
      let inspectThrew = false
      try {
        lease.check()
        return classifyObservation(false)
      } catch (error) {
        inspectThrew = true
        throw error
      } finally {
        releaseOrRetainPendingLease(
          this.#pendingReleaseLeases,
          this.raw.lock,
          { release: () => lease.release() },
          { suppressThrow: inspectThrew },
        )
      }
    }
    if (holdsRawLock) return classifyObservation(false)
    // Pi R11 #7: When all seqlock retries are exhausted and the final observation
    // still observed an epoch change (preEpoch !== postEpoch) or witnessChanged,
    // fail closed with WORKFLOW_STORAGE_BUSY instead of returning a torn state.
    fail('WORKFLOW_STORAGE_BUSY')
  }
  presence() { return this.inspect().presence }
  read(input) {
    // OC R13 #5: Drain any retained pending lease/epoch releases on writable
    // stores BEFORE taking the cached-inspection fast path!
    if (!this.readOnly) this.flushPendingReleaseLease()
    const result = isInspectionResult(input)
      ? input
      : this.inspect(input && typeof input === 'object' ? input : undefined)
    if (!['NEVER_CREATED', 'READY'].includes(result.presence.state)) fail('GRAPH_RECOVERY_REQUIRED', result.presence)
    return result.state ?? null
  }
  compareAndSwap(expectedRevision, update) {
    if (this.readOnly) fail('READ_ONLY_TRANSACTION_STORE')
    return this.compareAndSwapPrepared(expectedRevision, update)
  }
  compareAndSwapPrepared(expectedRevision, update, prepareCommit) {
    if (this.readOnly) fail('READ_ONLY_TRANSACTION_STORE')
    if (prepareCommit !== undefined && typeof prepareCommit !== 'function') fail('INVALID_STORE_COMMIT_PREPARATION')
    const db = this.raw.db
    if (db && !db.inTransaction) return db.transaction(() => this.compareAndSwapPrepared(expectedRevision, update, prepareCommit))
    // Pi R15 #7/#8: Drain pending lease/epoch releases BEFORE `this.read()` / epoch checks!
    if (!db) this.flushPendingReleaseLease()
    this.read()
    let witness
    let prepared
    const inspectAndUpdate = previous => {
      const before = this.#inspect({ readState: () => previous, holdsRawLock: !db })
      if (!['NEVER_CREATED', 'READY'].includes(before.presence.state)) fail('GRAPH_RECOVERY_REQUIRED', before.presence)
      witness = before.witness
      return update(previous)
    }
    const prepare = (previous, candidate) => {
      if (prepareCommit) {
        const result = prepareCommit(previous ? copy(previous) : null, copy(candidate))
        if (result && typeof result.then === 'function') {
          try { result.then(() => {}, () => {}) } catch {}
          fail('ASYNC_STORE_COMMIT_PREPARATION')
        }
      }
      // OC R8 #3: Record `prepared` IMMEDIATELY via onPublished right after
      // atomicRename succeeds and BEFORE syncDirectory(witnessDir) so a
      // post-rename syncDirectory EIO still enters onPrePublishAbort cleanly!
      prepared = this.#recordWitness(
        witness,
        'PREPARED',
        previous,
        this.#documentChecksum(candidate),
        true,
        { onPublished: value => { prepared = value } },
      )
    }
    let finalized = false
    const finalize = committed => {
      if (finalized) return
      finalized = true
      this.#finalizeCommittedWitness(prepared, committed, true, { allowPreparedSuccessor: true })
    }
    const onPrePublishAbort = () => {
      if (db || !prepared || prepared.phase !== 'PREPARED' || !this.witness?.lock || !this.witness?.file) {
        return
      }
      const isInitialCreate = !witness
      if (isInitialCreate) {
        if (prepared.revision !== 1 || prepared.committed) return
      } else {
        if (witness.phase !== 'COMMITTED' || !witness.committed) return
        if (witness.binding === this.binding && prepared.revision !== witness.revision + 1) return
        if (witness.binding !== this.binding && prepared.revision <= witness.revision) return
      }
      const isTargetPublished = () => {
        try {
          const liveState = this.raw.read()
          return Boolean(liveState && this.#documentChecksum(liveState) === prepared.candidateChecksum)
        } catch (err) {
          if (isTransientOrIoError(err) || err?.code === 'STORE_CHANGED_DURING_READ') throw err
          return false
        }
      }
      if (isTargetPublished()) return

      const targetChecksum = prepared.checksum
      this.witness.checkDirectory?.()
      this.flushPendingReleaseLease(this.witness.lock)
      const witnessLease = acquireFileLease(this.witness.lock, {
        busy: 'CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL',
        invalid: 'LOCK_OWNERSHIP_CHANGED',
        unavailable: 'CAS_LOCK_UNAVAILABLE',
      })
      let abortThrew = false
      try {
        witnessLease.check()
        const live = this.witness.read()
        if (!live || live.revision !== prepared.revision || live.phase !== 'PREPARED' || live.checksum !== targetChecksum) {
          return
        }
        if (isTargetPublished()) return

        if (isInitialCreate) {
          try {
            fs.unlinkSync(this.witness.file)
          } catch (unlinkErr) {
            if (unlinkErr?.code !== 'ENOENT') throw unlinkErr
          }
          const scopePath = path.join(this.witness.directory, 'scope.json')
          try {
            fs.unlinkSync(scopePath)
          } catch (unlinkErr) {
            if (unlinkErr?.code !== 'ENOENT') throw unlinkErr
          }
          try { sync(this.witness.directory) } catch {}
          prepared = null
          return
        }

        // DSH R10 P1 #1: Update abort (previous !== null && !targetPublished) —
        // restore `this.witness` back to the prior verified COMMITTED witness state
        // under `this.witness.lock` so a pre-publish failure never strands the ledger!
        if (witness.binding !== this.binding) {
          const legacyLive = this.#readLegacyFilesWitness()
          if (legacyLive && legacyLive.checksum === witness.checksum) {
            try {
              fs.unlinkSync(this.witness.file)
            } catch (unlinkErr) {
              if (unlinkErr?.code !== 'ENOENT') throw unlinkErr
            }
            const scopePath = path.join(this.witness.directory, 'scope.json')
            try {
              fs.unlinkSync(scopePath)
            } catch (unlinkErr) {
              if (unlinkErr?.code !== 'ENOENT') throw unlinkErr
            }
            try { sync(this.witness.directory) } catch {}
            prepared = null
            return
          }
        }

        const priorSnapshot = copy(witness)
        const encodedWitness = this.witness.codec ? this.witness.codec.encode(priorSnapshot) : priorSnapshot
        const payload = JSON.stringify(encodedWitness) + '\n'
        const tmpWitness = path.join(this.witness.directory, `.restore-witness-${randomUUID()}.tmp`)
        let fd = openNoFollow(tmpWitness, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600)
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
          this.witness.checkDirectory?.()
          witnessLease.check()
          atomicRename(tmpWitness, this.witness.file)
          renamed = true
          sync(this.witness.directory)
          prepared = null
        } finally {
          if (!renamed) {
            try { fs.unlinkSync(tmpWitness) } catch {}
          }
        }
      } catch (error) {
        abortThrew = true
        throw error
      } finally {
        releaseOrRetainPendingLease(
          this.#pendingReleaseLeases,
          this.witness.lock,
          { release: () => witnessLease.release() },
          { suppressThrow: abortThrew },
        )
      }
    }
    let next
    if (typeof this.raw.compareAndSwapPrepared === 'function') {
      next = this.raw.compareAndSwapPrepared(expectedRevision, inspectAndUpdate, prepare, finalize, { onPrePublishAbort })
    } else next = this.raw.compareAndSwap(expectedRevision, previous => {
      const candidate = inspectAndUpdate(previous)
      if (candidate && typeof candidate.then === 'function') {
        try { candidate.then(() => {}, () => {}) } catch {}
        fail('ASYNC_STORE_UPDATE_FORBIDDEN')
      }
      this.validate(candidate); this.checkUpdate(previous, candidate)

      prepare(previous, candidate)
      return candidate
    })
    if (!finalized) finalize(next)
    return next
  }
  recoveryPlan(input) {
    // Pi R15 #7/#8: Drain any retained pending lease/epoch releases on writable
    // stores BEFORE checking `.blobs-tx.epoch`!
    if (!this.readOnly) this.flushPendingReleaseLease()
    // Pi R10 #2: In files mode, check `.blobs-tx.epoch` FIRST even when a cached
    // inspection result is passed, before returning any recovery plan!
    this.#assertFilesEpochCleanIfNeeded()
    const { witness, state, presence } = isInspectionResult(input)
      ? input
      : this.inspect(input && typeof input === 'object' ? input : undefined)
    // Pi R9 #3: Stale witness (canonical OR legacy) at rev N must NEVER propose
    // restoring over a valid higher-revision live graph (rev > N)!
    const isDowngrade = this.#isWitnessDowngradeOfLiveState(witness, state)
    const canRestore = witness?.phase === 'COMMITTED' && Boolean(witness.committed) && !isDowngrade
    return {
      ...presence,
      recoveryRequired: !['READY', 'NEVER_CREATED'].includes(presence.state),
      canRestore,
      ...(canRestore
        ? {
            expectedWitnessChecksum: witness.checksum,
            restoreRevision: witness.committed.revision,
            activeAttemptPreserved: Boolean(witness.committed?.graph?.state?.active),
          }
        : {}),
      instruction: 'Never create a replacement graph or downgrade a previously committed workflow because files are missing. Restore an exact verified snapshot or investigate; restoration does not resume execution or clear an active/unknown attempt.',
    }
  }
  restore(expectedWitnessChecksum) {
    // Pi R8 #4: A read-only TrackedGraphStore MUST immediately reject restore()!
    if (this.readOnly) fail('READ_ONLY_TRANSACTION_STORE')
    if (this.raw.restoreCommitted) {
      return this.raw.db.transaction(() => {
        const before = this.#inspect({ reconcilePrepared: false, mutate: false })
        const witness = before.witness
        if (!witness || witness.phase !== 'COMMITTED' || witness.checksum !== expectedWitnessChecksum) {
          fail('GRAPH_RECOVERY_WITNESS_CHANGED')
        }
        // Pi R9 #3: Refuse downgrading a valid higher-revision live graph to a stale witness!
        if (this.#isWitnessDowngradeOfLiveState(witness, before.state)) {
          fail('GRAPH_RECOVERY_DOWNGRADE_FORBIDDEN', before.presence)
        }
        this.validate(witness.committed)
        if (before.presence.state === 'READY') return { restored: false, revision: witness.committed.revision }
        if (this.#readEffectiveWitness()?.checksum !== expectedWitnessChecksum) fail('GRAPH_RECOVERY_WITNESS_CHANGED')
        this.raw.restoreCommitted(witness.committed)
        const restored = this.read()
        return {
          restored: true,
          revision: restored.revision,
          activeAttemptPreserved: Boolean(restored?.graph?.state?.active),
          executionResumed: false,
        }
      })
    }
    // Pi R9 #4 + OC R8 #7: In files mode, acquire locks in canonical order
    // (`this.raw.lock` -> `.blobs-tx.lock` + `beginBlobsTxEpoch` / `assertBlobsTxEpochClean`)
    // FIRST — BEFORE any `inspect()` that could write `scope.json`, delete legacy witnesses,
    // or promote `PREPARED -> COMMITTED`!
    // Pi R15 #3/#7/#8: Drain ALL pending lease/epoch releases (including prior
    // unfinished `restore()` / `compareAndSwap()` `.blobs-tx.lock`, `.transaction-graph.lock`,
    // and witness leases) BEFORE acquiring any new lock or checking `.blobs-tx.epoch`!
    this.flushPendingReleaseLease()
    this.raw.checkDirectory()
    const realDir = fs.realpathSync(this.directory)
    this.flushPendingReleaseLease(this.raw.lock)
    const lease = acquireFileLease(this.raw.lock, {
      busy: 'CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL',
      invalid: 'LOCK_OWNERSHIP_CHANGED',
      unavailable: 'CAS_LOCK_UNAVAILABLE',
    })
    let blobsLease = null
    let restoreThrew = false
    const temporary = path.join(this.directory, '.restore-' + randomUUID() + '.tmp')
    let damaged
    let quarantinedPath = null
    let restoredPublished = false
    try {
      // OC R8 #7 + Pi R9 #4: Acquire `.blobs-tx.lock` and verify `.blobs-tx.epoch`
      // is clean BEFORE inspecting or touching any files!
      const blobsLockPath = path.join(realDir, '.blobs-tx.lock')
      this.flushPendingReleaseLease(blobsLockPath)
      blobsLease = acquireBlobsTxLease(realDir, this, 5000, { pendingLeases: this.#pendingReleaseLeases })
      return runWithReentrantFilesReadContext(blobsLease.lockKey, () => {
        blobsLease.check()
        this.raw.checkDirectory()
        lease.check()
        if (
          fs.lstatSync(path.join(realDir, 'workflow.sqlite'), { throwIfNoEntry: false })
          || fs.lstatSync(path.join(realDir, '.workflow-init-v1'), { throwIfNoEntry: false })
        ) {
          fail('WORKFLOW_STORAGE_FORMAT_CONFLICT')
        }
        const before = this.#inspect({ reconcilePrepared: false, mutate: false, holdsRawLock: true })
        const witness = before.witness
        if (!witness || witness.phase !== 'COMMITTED' || witness.checksum !== expectedWitnessChecksum) {
          fail('GRAPH_RECOVERY_WITNESS_CHANGED')
        }
        // Pi R9 #3: Refuse downgrading a valid higher-revision live graph to a stale witness!
        if (this.#isWitnessDowngradeOfLiveState(witness, before.state)) {
          fail('GRAPH_RECOVERY_DOWNGRADE_FORBIDDEN', before.presence)
        }
        this.validate(witness.committed)
        if (before.presence.state === 'READY') {
          return { restored: false, revision: witness.committed.revision }
        }
        const liveRec = this.#readEffectiveWitnessRecord()
        if (liveRec.witness?.checksum !== expectedWitnessChecksum) fail('GRAPH_RECOVERY_WITNESS_CHANGED')
        {
          let liveState = null
          try {
            liveState = this.raw.read()
          } catch (error) {
            if (isTransientOrIoError(error) || error?.code === 'STORE_CHANGED_DURING_READ') throw error
          }
          if (liveRec.fromLegacyFiles && this.#isStaleLegacyDowngrade(liveRec.witness, true, liveState)) {
            fail('GRAPH_RECOVERY_WITNESS_CHANGED')
          }
          if (this.#isWitnessDowngradeOfLiveState(liveRec.witness, liveState)) {
            fail('GRAPH_RECOVERY_DOWNGRADE_FORBIDDEN')
          }
        }
        let fd = openNoFollow(temporary, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY, 0o600)
        try {
          fs.writeFileSync(fd, JSON.stringify(this.codec ? this.codec.encode(witness.committed) : witness.committed) + '\n')
          fs.fsyncSync(fd)
        } finally {
          const cur = fd
          fd = undefined
          fs.closeSync(cur)
        }
        this.raw.checkDirectory()
        lease.check()
        blobsLease.check()
        const liveFileStat = fs.lstatSync(this.file, { throwIfNoEntry: false })
        if (liveFileStat) {
          if (!liveFileStat.isFile() || liveFileStat.isSymbolicLink()) fail('GRAPH_RECOVERY_UNSAFE_TARGET')
          // Pi R8 #5: Quarantine displaced damaged ledger OUTSIDE the public blob
          // directory (inside private witness quarantine dir) so displaced private
          // graphs can NEVER leak into public blobs.list() / blobs.read*()!
          const quarantineBase = this.witness?.directory
            ?? path.join(this.projectRoot, '.opencode', 'workflow-witnesses-v1', this.binding)
          this.witness?.checkDirectory?.()
          const quarantineDir = path.join(quarantineBase, 'quarantine')
          fs.mkdirSync(quarantineDir, { recursive: true, mode: 0o700 })
          const qStat = fs.lstatSync(quarantineDir)
          if (qStat.isSymbolicLink() || !qStat.isDirectory()) fail('WORKFLOW_STORAGE_UNSAFE_FILE')
          sync(quarantineBase)
          damaged = path.join(quarantineDir, 'damaged-graph-' + randomUUID() + '.json')
          try {
            atomicRename(this.file, damaged)
            // Pi R9 #5: Record `quarantinedPath` IMMEDIATELY after moving the
            // displaced live ledger and BEFORE `sync(quarantineDir)` so a post-move
            // sync EIO rolls back `quarantinedPath -> this.file` (or leaves epoch ODD)!
            quarantinedPath = damaged
            sync(quarantineDir)
          } catch (moveErr) {
            if (moveErr?.code !== 'EXDEV' || quarantinedPath) throw moveErr
            const srcFd = openNoFollow(this.file, fs.constants.O_RDONLY)
            let bytes
            try {
              bytes = fs.readFileSync(srcFd)
            } finally {
              fs.closeSync(srcFd)
            }
            const qTmp = path.join(quarantineDir, `.damaged-${randomUUID()}.tmp`)
            let qFd = openNoFollow(qTmp, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY, 0o600)
            let qRenamed = false
            try {
              try {
                fs.writeFileSync(qFd, bytes)
                fs.fsyncSync(qFd)
              } finally {
                const cur = qFd
                qFd = null
                fs.closeSync(cur)
              }
              atomicRename(qTmp, damaged)
              qRenamed = true
              sync(quarantineDir)
            } finally {
              if (!qRenamed) {
                try { fs.unlinkSync(qTmp) } catch {}
              }
            }
            fs.unlinkSync(this.file)
            quarantinedPath = damaged
          }
        }
        atomicRename(temporary, this.file)
        restoredPublished = true
        sync(this.directory)
        if (this.raw.registerFilesLedger) {
          registerOpenedLedgerFile(this.file)
        }
        const restored = this.read()
        return {
          restored: true,
          revision: restored.revision,
          activeAttemptPreserved: Boolean(restored?.graph?.state?.active),
          ...(damaged ? { preservedDamagedFile: damaged } : {}),
          executionResumed: false,
        }
      })
    } catch (error) {
      restoreThrew = true
      // Pi R9 #5: If the displaced live ledger was already quarantined and the
      // restored graph was NOT yet published, roll back `quarantinedPath -> this.file`!
      // If rollback itself fails, mark `.blobs-tx.epoch` ODD (`rollback_failed`) so
      // we NEVER close to an even epoch while the live ledger is missing!
      if (quarantinedPath && !restoredPublished) {
        try {
          if (!fs.lstatSync(this.file, { throwIfNoEntry: false })) {
            try {
              atomicRename(quarantinedPath, this.file)
              sync(this.directory)
              try { sync(path.dirname(quarantinedPath)) } catch {}
            } catch (moveBackErr) {
              if (moveBackErr?.code !== 'EXDEV') throw moveBackErr
              const qFd = openNoFollow(quarantinedPath, fs.constants.O_RDONLY)
              let qBytes
              try {
                qBytes = fs.readFileSync(qFd)
              } finally {
                fs.closeSync(qFd)
              }
              const rbTmp = path.join(this.directory, '.restore-rb-' + randomUUID() + '.tmp')
              let rbFd = openNoFollow(rbTmp, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY, 0o600)
              let rbRenamed = false
              try {
                try {
                  fs.writeFileSync(rbFd, qBytes)
                  fs.fsyncSync(rbFd)
                } finally {
                  const cur = rbFd
                  rbFd = null
                  fs.closeSync(cur)
                }
                atomicRename(rbTmp, this.file)
                rbRenamed = true
                sync(this.directory)
              } finally {
                if (!rbRenamed) {
                  try { fs.unlinkSync(rbTmp) } catch {}
                }
              }
              try { fs.unlinkSync(quarantinedPath) } catch {}
              try { sync(path.dirname(quarantinedPath)) } catch {}
            }
          }
        } catch (rollbackError) {
          blobsLease?.markRollbackFailed()
          throw new AggregateError(
            [error, rollbackError],
            `Restore quarantine rollback failed: ${error?.message ?? String(error)}`,
          )
        }
      }
      throw error
    } finally {
      let releaseThrew = restoreThrew
      try { if (fs.existsSync(temporary)) fs.unlinkSync(temporary) }
      finally {
        try {
          if (blobsLease) {
            releaseOrRetainPendingLease(
              this.#pendingReleaseLeases,
              blobsLease.lockPath,
              { release: () => blobsLease.release({ leaveOdd: blobsLease.isRollbackFailed() }) },
              { suppressThrow: restoreThrew },
            )
          }
        } catch (blobsReleaseErr) {
          releaseThrew = true
          throw blobsReleaseErr
        } finally {
          releaseOrRetainPendingLease(
            this.#pendingReleaseLeases,
            this.raw.lock,
            { release: () => lease.release() },
            { suppressThrow: releaseThrew },
          )
        }
      }
    }
  }
}
