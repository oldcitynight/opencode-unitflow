// SPDX-License-Identifier: GPL-3.0-only
/**
 * OpenCode Host Protocol v1 StoragePort implementation.
 *
 * Bridges UnitFlowCore's StoragePort onto the adapter's TrackedGraphStore,
 * FileGraphStore, workflow.sqlite / files storage, SQLite FlowJournalStore,
 * OpencodeBlobStore, artifact evidence verifier, and cross-platform exclusive leases.
 */
import fs from 'node:fs'
import path from 'node:path'
import { digest } from 'unitflow-core/graph'
import { fail } from 'unitflow-core/engine/core.mjs'
import {
  admitWorkflowRelease,
  assertNoSurvivingFilesWitnessForSqliteLedger,
  graphView,
  hasFrozenWorkflow,
  isReservedPhysicalStorageKey,
  openWorkflowStorage,
  readStored,
  workflowLocation,
} from './workflow-io.mjs'
import { ordinaryPath, relativeWithin, storePathKey } from '../platform/fs.mjs'
import { sameEvidencePath } from '../platform/evidence.mjs'
import { storageError } from './workflow-database.mjs'
import { TrackedGraphStore } from './graph-presence.mjs'
import {
  acquireFileLease,
  FileGraphStore,
  isReservedLedgerFile,
  isReservedLedgerFileName,
} from '../platform/store.mjs'
import {
  artifactCurrentIdentity,
  artifactProof,
  realProjectPath,
} from './artifacts.mjs'
import { createOpencodeBlobStore } from './blob-store.mjs'
import { createWorkspace } from './workspace.mjs'
import { SqliteFlowJournalStore } from './sqlite-journal-store.mjs'

function sanitizeScopeKey(scopeKey) {
  const cleaned = String(scopeKey ?? 'workflow').replace(/[^a-zA-Z0-9_.-]/g, '_')
  return cleaned || 'workflow'
}

// OC R11 #6: Only return `false` from `evidence.same()` on deterministic
// path-invalidity / absent-path / policy-denial errors; propagate ALL OS,
// filesystem, storage, and integrity errors (ESTALE, ETIMEDOUT, EACCES, EPERM,
// EIO, EBUSY, EMFILE, ENFILE, ENOMEM, EAGAIN, ELOOP, SyntaxError, etc.)!
const SAME_RETURN_FALSE_CODES = new Set([
  'ENOENT',
  'ENOTDIR',
  'INVALID_EVIDENCE_PATH',
  'UNKNOWN_EVIDENCE_SCOPE',
  'ABSOLUTE_PROJECT_PATH_REQUIRED',
  'PATH_OUTSIDE_OWN_PROJECT',
  'WORKSPACE_PATH_OUTSIDE_PROJECT',
  'WORKSPACE_PRIVATE_PATH_DENIED',
  'WORKSPACE_FILE_TYPE_DENIED',
  'PROJECT_SYMLINK_REJECTED',
  'PROJECT_PATH_TYPE_OR_IDENTITY',
  'WORKFLOW_STORAGE_RESERVED_PATH',
  'WORKFLOW_STORAGE_INVALID_KEY',
])

export function createOpencodeStorageAdapter(config, options = {}) {
  const platform = options.platform ?? config.platform ?? process.platform
  const resolveForPlatform = raw => (
    platform === 'win32' && typeof raw === 'string' && !raw.startsWith('/')
      ? ordinaryPath(path.win32.resolve(ordinaryPath(raw, 'win32')), 'win32')
      : path.resolve(raw)
  )
  const projectRoot = resolveForPlatform(config.projectRoot)
  const storageRoot = resolveForPlatform(config.storageRoot ?? config.projectRoot)
  const directory = resolveForPlatform(config.directory)
  const storageFormat = config.storageFormat ?? 'auto'
  const readOnly = Boolean(options.readOnly ?? config.readOnly)

  const ownedStorage = options.storage === undefined
  const storage = options.storage !== undefined
    ? options.storage
    : openWorkflowStorage({ projectRoot, storageRoot, directory, storageFormat, platform, readOnly })

  const trackedStores = new Set()
  const openedJournals = new Set()
  let closingPromise = null
  let closing = false
  let closed = false
  let storageClosed = false

  function hasUnclosedResources() {
    return openedJournals.size > 0
      || Boolean(blobs._hasPendingReleaseLease?.())
      || [...trackedStores].some(store => Boolean(store._hasPendingReleaseLease?.()))
      || (Boolean(storage && ownedStorage) && !storageClosed)
  }

  function assertAdapterOpen() {
    if (closing || closed || storageClosed) {
      storageError('WORKFLOW_STORAGE_CLOSED')
    }
  }

  // OC R9 #9 + OC R10 #1 + Pi R14 #6 + Pi R15 #3/#7/#8: Bind assertAdapterOpen,
  // explicit filesMode, and a cycle-safe unified pending-lease flush across BOTH
  // `blobs` AND all `trackedStores` so any retry on blobs or ledgers drains retained
  // `.blobs-tx.lock`, `.transaction-graph.lock`, and unfinished epoch completions first!
  const filesMode = !storage?.db
  let flushingPendingLeases = false
  let blobs
  function flushAdapterPendingLeases(lockPath = null, source = null) {
    if (flushingPendingLeases) return
    flushingPendingLeases = true
    try {
      const errors = []
      if (blobs && source !== blobs) {
        try {
          blobs.flushPendingReleaseLease?.(lockPath)
        } catch (error) {
          errors.push(error)
        }
      }
      for (const store of [...trackedStores]) {
        if (store === source) continue
        try {
          store.flushPendingReleaseLease?.(lockPath)
        } catch (error) {
          errors.push(error)
        }
      }
      if (errors.length === 1) throw errors[0]
      if (errors.length > 1) {
        throw new AggregateError(errors, errors.map(error => error?.message ?? String(error)).join('; '))
      }
    } finally {
      flushingPendingLeases = false
    }
  }
  blobs = createOpencodeBlobStore(
    {
      directory,
      projectRoot,
      storageRoot,
      readOnly,
      filesMode,
      platform,
      assertOpen: assertAdapterOpen,
      onFlushPending: lockPath => flushAdapterPendingLeases(lockPath, blobs),
    },
    storage,
  )

  let fallbackWorkspace
  const workspace = () => options.workspace ?? (fallbackWorkspace ??= createWorkspace({ ...config, platform }))
  function scopeRoot(scope) {
    if (scope === 'workspace') return projectRoot
    if (scope === 'ledger') return directory
    throw new Error('UNKNOWN_EVIDENCE_SCOPE')
  }

  function evidencePath(scope, ref) {
    const root = scopeRoot(scope)
    const requested = ref?.ref ?? ref
    if (typeof requested !== 'string' || !requested.trim() || requested.includes('\0')) throw new Error('INVALID_EVIDENCE_PATH')
    if (scope === 'workspace') return workspace().resolvePublicPath(requested, { fileOnly: true })
    const isWinStyle = platform === 'win32' && !root.startsWith('/')
    const api = isWinStyle ? path.win32 : path
    const resolved = api.resolve(root, requested)
    const rootStat = fs.lstatSync(root, { throwIfNoEntry: false })
    const realRoot = rootStat && !rootStat.isSymbolicLink() ? fs.realpathSync(root) : root
    // OC R10 #8 & #9: Use hardened relativeWithin() instead of raw lexical path.relative()
    // so darwin NFC/NFD aliases resolve cleanly, Windows CS siblings reject, and POSIX `\` stays distinct!
    const relFromRoot = relativeWithin(root, resolved, platform)
    const relFromReal = realRoot !== root ? relativeWithin(realRoot, resolved, platform) : relFromRoot
    if (!relFromRoot && !relFromReal) throw new Error('INVALID_EVIDENCE_PATH')
    const sep = isWinStyle ? '\\' : '/'
    const candidateRelRaw = relFromRoot ?? relFromReal
    const candidateRel = sep === '/' ? candidateRelRaw : candidateRelRaw.split(sep).join('/')
    if (isReservedPhysicalStorageKey(candidateRel, { platform })) storageError('WORKFLOW_STORAGE_RESERVED_PATH')
    // OC R12 #7: Pass `readOnly: true` explicitly on ALL reserved-name / path-validation /
    // case-probe checks inside `evidence.*` so `evidence.same()` / `verify()` / `current()` /
    // `readText()` NEVER issue `O_CREAT` `.unitflow-probe-case-*` files even on writable adapters!
    if (!storage?.db && isReservedLedgerFile(realRoot, candidateRel.split('/')[0], { storageRoot, projectRoot, readOnly: true, platform })) {
      storageError('WORKFLOW_STORAGE_RESERVED_PATH')
    }
    // OC R9 #1 + OC R10 #1 + Pi R14 #2: Thread this adapter's OWN `storage.db` (or explicit
    // `filesMode: true`) directly into artifacts.mjs!
    const real = realProjectPath(root, resolved, {
      directory: false,
      allowMissing: true,
      singleLink: true,
      ...(storage?.db ? { db: storage.db, storageDirectory: directory } : { filesMode: true }),
      readOnly: true,
      platform,
    })
    const finalRel = relativeWithin(realRoot, real, platform) ?? relativeWithin(root, real, platform)
    if (!finalRel) {
      storageError('WORKFLOW_STORAGE_RESERVED_PATH')
    }
    const finalKey = sep === '/' ? finalRel : finalRel.split(sep).join('/')
    if (isReservedPhysicalStorageKey(finalKey, { platform })) {
      storageError('WORKFLOW_STORAGE_RESERVED_PATH')
    }
    if (!storage?.db && isReservedLedgerFile(realRoot, finalKey.split('/')[0], { storageRoot, projectRoot, readOnly: true, platform })) {
      storageError('WORKFLOW_STORAGE_RESERVED_PATH')
    }
    // Pi R14 #2: In SQLite mode (`scope === 'ledger'`), preserve the caller's exact
    // UN-CANONICALIZED relative ref (NEVER rewriting leaf case via physical realpathSync /
    // workspacePath!) so `evidence.readText()`, `evidence.verify()`, `evidence.current()`,
    // `evidence.same()`, and `blobs.readText()` ALWAYS check the exact SQLite key FIRST
    // and fall back to physical disk ONLY when absent & untombstoned in SQLite!
    if (storage?.db) {
      const candidateParts = candidateRelRaw.split(sep).filter(Boolean)
      return candidateParts.length ? api.join(realRoot, ...candidateParts) : realRoot
    }
    return real
  }

  const evidence = {
    verify(scope, ref, signal, artifactOptions) {
      assertAdapterOpen()
      const run = () => {
        const file = evidencePath(scope, ref)
        const preserveCallerCase = scope === 'ledger' && Boolean(storage?.db)
        const opts = {
          ...(artifactOptions ?? {}),
          ...(preserveCallerCase ? { db: storage.db, storageDirectory: directory, canonicalizeCase: false } : { filesMode: true }),
          readOnly: true,
          platform,
        }
        const proof = artifactProof(scopeRoot(scope), { ...ref, ref: file }, signal, opts)
        // Pi R15 #1: On SQLite ledger physical fallback, return the un-canonicalized
        // caller path (`file`, e.g. `readme.md`), NEVER physical uppercase `README.md`
        // that would redirect Core's `readText(proof.path)` back into a SQLite row!
        return {
          ...proof,
          ...(preserveCallerCase ? { path: file } : {}),
          refDigest: digest(ref),
        }
      }
      return scope === 'ledger' && !storage?.db ? blobs.withReadIsolation(run) : run()
    },
    current(scope, ref, signal, artifactOptions) {
      assertAdapterOpen()
      const run = () => {
        const file = evidencePath(scope, ref)
        const preserveCallerCase = scope === 'ledger' && Boolean(storage?.db)
        const opts = {
          ...(artifactOptions ?? {}),
          ...(preserveCallerCase ? { db: storage.db, storageDirectory: directory, canonicalizeCase: false } : { filesMode: true }),
          readOnly: true,
          platform,
        }
        const identity = artifactCurrentIdentity(scopeRoot(scope), { ...ref, ref: file }, signal, opts)
        if (identity.status === 'MISSING') return { ...identity, ref: ref.ref }
        return preserveCallerCase ? { ...identity, ref: file } : identity
      }
      return scope === 'ledger' && !storage?.db ? blobs.withReadIsolation(run) : run()
    },
    same(scope, a, b) {
      assertAdapterOpen()
      const run = () => {
        try {
          const pathA = evidencePath(scope, a)
          const pathB = evidencePath(scope, b)
          if (pathA === pathB) return true
          if (scope === 'ledger' && storage?.db) {
            const locA = workflowLocation(pathA, { db: storage.db, directory, platform })
            const locB = workflowLocation(pathB, { db: storage.db, directory, platform })
            if (locA && locB) {
              if (locA.name === locB.name) return true
              const checkDb = () => Boolean(
                storage.db.info(locA.name, { publicOnly: true })
                || storage.db.hasTombstone?.(locA.name)
                || storage.db.info(locB.name, { publicOnly: true })
                || storage.db.hasTombstone?.(locB.name),
              )
              const hasSqliteEntry = typeof storage.db.withReadSnapshot === 'function'
                ? storage.db.withReadSnapshot(checkDb)
                : checkDb()
              if (hasSqliteEntry) return false
              return sameEvidencePath(scopeRoot(scope), pathA, pathB, { platform, existingOnly: true })
            }
          }
          return sameEvidencePath(scopeRoot(scope), pathA, pathB, { platform })
        } catch (error) {
          // OC R11 #6: Return `false` ONLY for deterministic non-equivalence or
          // deterministic invalid/absent/denied paths. Propagate ALL OS/FS/storage/
          // integrity errors (ESTALE, ETIMEDOUT, EACCES, EPERM, EIO, EBUSY, EMFILE,
          // ENFILE, ENOMEM, EAGAIN, ELOOP, WORKFLOW_STORAGE_*, SyntaxError, etc.)!
          const code = error?.code ?? error?.message
          if (typeof code === 'string' && SAME_RETURN_FALSE_CODES.has(code)) {
            return false
          }
          throw error
        }
      }
      return scope === 'ledger' && !storage?.db ? blobs.withReadIsolation(run) : run()
    },
    readText(scope, ref) {
      assertAdapterOpen()
      const run = () => {
        const file = evidencePath(scope, ref)
        if (scope === 'ledger') {
          if (!storage?.db) {
            const dirStat = fs.lstatSync(directory, { throwIfNoEntry: false })
            const realRoot = dirStat && !dirStat.isSymbolicLink() ? fs.realpathSync(directory) : directory
            const rel = relativeWithin(realRoot, file, platform) ?? relativeWithin(directory, file, platform)
            if (!rel) throw new Error('INVALID_EVIDENCE_PATH')
            const sep = platform === 'win32' && !file.startsWith('/') ? '\\' : '/'
            const relKey = sep === '/' ? rel : rel.split(sep).join('/')
            return blobs.readText(relKey)
          }
          // OC R9 #1: Read strictly through THIS adapter's own SQLite db handle!
          return readStored(file, 'utf8', { db: storage.db, directory, platform })
        }
        const page = workspace().readTextPage(file, { limit: 16 * 1024 * 1024 })
        if (page.text === undefined || page.next !== null) throw new Error('EVIDENCE_TEXT_UNAVAILABLE')
        return page.text
      }
      return scope === 'ledger' && !storage?.db ? blobs.withReadIsolation(run) : run()
    },
  }

  return {
    get _storage() {
      return storage
    },

    identity() {
      const mode = storage ? 'sqlite' : 'files'
      // DSH R10 P2 #14 + Pi R7 P1 #2: Canonicalize Windows path casing via
      // storePathKey(..., platform) so `C:\Data\work` and `c:\data\work` yield
      // the exact same canonical storage.identity() and Core workflowId on
      // Windows while keeping POSIX paths (and CS Windows dirs) exact.
      return JSON.stringify({
        projectRoot: storePathKey(projectRoot, platform, { readOnly }),
        storageRoot: storePathKey(storageRoot, platform, { readOnly }),
        directory: storePathKey(directory, platform, { readOnly }),
        storageFormat: mode,
      })
    },

    openLedger({ validate, validateUpdate, codec = null, fileName = 'dynamic-context.json', readOnly: ledgerReadOnly = false } = {}) {
      assertAdapterOpen()
      const effectiveReadOnly = Boolean(readOnly || ledgerReadOnly || storage?.readOnly || storage?.db?.readOnly)
      if (typeof fileName === 'string' && isReservedLedgerFileName(fileName, { platform })) {
        storageError('WORKFLOW_STORAGE_RESERVED_PATH')
      }
      if (storage?.db && typeof fileName === 'string' && /^[a-z][a-z0-9.-]{0,63}$/.test(fileName)) {
        // DSH R10 P1 #2: Fail closed with WORKFLOW_STORAGE_FORMAT_CONFLICT if no
        // SQLite ledger row exists for `fileName` yet a surviving external
        // files-mode witness exists for this exact (storageRoot, directory, fileName).
        assertNoSurvivingFilesWitnessForSqliteLedger(storage.db, {
          storageRoot,
          directory,
          fileName,
          platform,
          rawStorageRoot: config.storageRoot ?? config.projectRoot,
          rawDirectory: config.directory,
          readOnly: effectiveReadOnly,
        })
      }
      const factory = fields => {
        const isRO = Boolean(fields.readOnly || effectiveReadOnly)
        if (storage?.db && fields.isWitness) {
          // Pi R9 #11: SQLite ledgers store witnesses inside workflow.sqlite, NOT
          // on disk under `.opencode/workflow-witnesses-v1/`. Bind SQLite `graphView`
          // directly so read-only (and writable) SQLite `openLedger()` NEVER depends
          // on or creates an empty physical external witness directory!
          if (typeof fields.validator !== 'function' || typeof fields.updateValidator !== 'function') {
            storageError('INVALID_STORE_POLICY')
          }
          const fieldPlatform = fields.platform ?? platform
          const useWin = fieldPlatform === 'win32' && typeof fields.directory === 'string' && !fields.directory.startsWith('/')
          const pApi = useWin ? path.win32 : path
          const virtualRaw = {
            file: pApi.join(fields.directory, fields.fileName ?? 'witness.json'),
            directory: fields.directory,
            projectRoot: fields.projectRoot,
            readOnly: isRO,
          }
          return graphView(
            virtualRaw,
            { ...fields, readOnly: isRO, ledgerFileName: fields.ledgerFileName ?? fileName },
            storage.db,
          )
        }
        const raw = new FileGraphStore({ ...fields, platform: fields.platform ?? platform, readOnly: isRO, registerFilesLedger: !storage?.db })
        return storage?.db
          ? graphView(raw, { ...fields, readOnly: isRO, ledgerFileName: fields.ledgerFileName ?? fileName }, storage.db)
          : raw
      }
      let store
      store = new TrackedGraphStore(
        {
          projectRoot: storageRoot,
          directory,
          fileName,
          platform,
          readOnly: effectiveReadOnly,
          codec,
          validator: validate,
          updateValidator: validateUpdate,
          onFlushPending: lockPath => flushAdapterPendingLeases(lockPath, store),
        },
        factory,
      )
      trackedStores.add(store)

      // OC R9 #9: Track per-handle close state AND adapter close state on EVERY
      // ledger method so neither `ledger.close()` nor `adapter.close()` leaks write
      // or read authority in files mode or SQLite mode!
      let ledgerClosed = false
      const assertLedgerOpen = () => {
        assertAdapterOpen()
        if (ledgerClosed) storageError('WORKFLOW_STORAGE_CLOSED')
      }

      return {
        get readOnly() {
          return store.readOnly
        },
        read(readOptions) {
          assertLedgerOpen()
          return store.read(readOptions)
        },
        compareAndSwap(expectedRevision, update) {
          assertLedgerOpen()
          return store.compareAndSwap(expectedRevision, update)
        },
        compareAndSwapPrepared(expectedRevision, update, prepare) {
          assertLedgerOpen()
          if (prepare !== undefined && typeof prepare !== 'function') {
            fail('INVALID_STORE_COMMIT_PREPARATION')
          }
          return store.compareAndSwapPrepared(expectedRevision, update, prepare)
        },
        inspect(inspectOptions) {
          assertLedgerOpen()
          return store.inspect(inspectOptions)
        },
        recoveryPlan(inspection) {
          assertLedgerOpen()
          return store.recoveryPlan(inspection)
        },
        restore(expectedWitnessChecksum) {
          assertLedgerOpen()
          return store.restore(expectedWitnessChecksum)
        },
        close() {
          ledgerClosed = true
          try {
            store.close?.()
          } finally {
            if (!store._hasPendingReleaseLease?.()) {
              trackedStores.delete(store)
            }
          }
        },
      }
    },

    openJournal() {
      // OC R8 #9: Reject handle creation immediately once close() has begun or completed!
      assertAdapterOpen()
      const effectiveReadOnly = Boolean(readOnly || storage?.readOnly || storage?.db?.readOnly)
      if (!storage?.db) {
        // OC R8 #2 defense-in-depth: Never open standalone flow-journal.sqlite
        // when a SQLite workflow database or staging directory exists!
        if (
          fs.lstatSync(path.join(directory, 'workflow.sqlite'), { throwIfNoEntry: false })
          || fs.lstatSync(path.join(directory, '.workflow-init-v1'), { throwIfNoEntry: false })
        ) {
          storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
        }
      }
      // Pi R9 #12: Allow read-only adapters to open an already-initialized journal
      // strictly for reading without DDL write transactions (never creating
      // flow-journal.sqlite on read-only files mode, and rejecting all writes with
      // WORKFLOW_STORAGE_READ_ONLY).
      const journal = storage?.db
        ? new SqliteFlowJournalStore({ workflowDatabase: storage.db, readOnly: effectiveReadOnly })
        : new SqliteFlowJournalStore({ directory, readOnly: effectiveReadOnly })
      openedJournals.add(journal)
      const originalClose = journal.close.bind(journal)
      journal.close = () => {
        const result = originalClose()
        if (result && typeof result.then === 'function') {
          return result.then(value => {
            openedJournals.delete(journal)
            return value
          })
        }
        openedJournals.delete(journal)
        return result
      }
      return journal
    },

    blobs,
    evidence,

    async acquireLease(scopeKey = 'workflow', leaseOptions = {}) {
      assertAdapterOpen()
      if (readOnly || storage?.readOnly || storage?.db?.readOnly) {
        storageError('WORKFLOW_STORAGE_READ_ONLY')
      }
      fs.mkdirSync(directory, { recursive: true, mode: 0o700 })
      const configuredWorkflowId = options.workflowId ?? config.interop?.workflowId ?? config.workflowId ?? null
      const derivedRawId = `workflow_${digest(config.directory).slice(0, 40)}`
      const derivedResolvedId = `workflow_${digest(directory).slice(0, 40)}`
      const isPrimaryWorkflowScope = scopeKey === 'workflow'
        || scopeKey === undefined
        || scopeKey === null
        || (configuredWorkflowId !== null && scopeKey === configuredWorkflowId)
        || scopeKey === derivedRawId
        || scopeKey === derivedResolvedId
        || (typeof scopeKey === 'string' && configuredWorkflowId === null && /^workflow_[a-z0-9_-]+$/.test(scopeKey))
      const leaseName = leaseOptions.fileName
        ?? (isPrimaryWorkflowScope
          ? '.direct-execution.lock'
          : `.workflow-${sanitizeScopeKey(scopeKey)}.lease`)
      if (typeof leaseName !== 'string' || !/^[.a-zA-Z0-9_-]+$/.test(leaseName) || ['.', '..'].includes(leaseName))
        fail('INVALID_EXECUTION_LEASE_NAME')
      const leaseFile = path.join(directory, leaseName)
      return acquireFileLease(leaseFile, {
        busy: leaseOptions.busy ?? 'DIRECT_EXECUTION_LEASE_HELD',
        invalid: leaseOptions.invalid ?? 'LOCK_OWNERSHIP_CHANGED',
        unavailable: leaseOptions.unavailable ?? 'DIRECT_EXECUTION_LEASE_UNAVAILABLE',
      })
    },

    admitRelease(installed, admitOptions = {}) {
      assertAdapterOpen()
      const effectiveReadOnly = Boolean(readOnly || storage?.readOnly || storage?.db?.readOnly || admitOptions?.readOnly)
      if (effectiveReadOnly && !admitOptions?.checkOnly) {
        storageError('WORKFLOW_STORAGE_READ_ONLY')
      }
      return admitWorkflowRelease(
        { projectRoot, storageRoot, directory, platform },
        storage,
        installed,
        { ...admitOptions, readOnly: effectiveReadOnly },
      )
    },

    hasFrozenRelease() {
      assertAdapterOpen()
      return hasFrozenWorkflow({ directory }, storage)
    },

    async backupAtBoundary(_reason) {
      assertAdapterOpen()
      if (!storage) return
      return storage.backupAtBoundary()
    },

    async flushBackup() {
      assertAdapterOpen()
      if (!storage) return
      return storage.flushBackup()
    },

    _hasUnclosedResources() {
      return hasUnclosedResources()
    },

    close() {
      if (closingPromise) return closingPromise
      // OC R8 #9: Mark closing immediately BEFORE any async yield or handle snapshot
      // so concurrent openJournal()/openLedger() calls fail closed with WORKFLOW_STORAGE_CLOSED.
      closing = true
      let failed = false
      let promise
      promise = (async () => {
        try {
          const errors = []
          // DSH R10 P2 #9 + OC R8 #9: Drain openedJournals in a loop until empty (or only
          // failed journals remain). Remove each journal ONLY after its close() succeeds,
          // and keep adapter.close() retryable if any close throws/rejects.
          const failedJournals = new Set()
          while (true) {
            const batch = [...openedJournals].filter(j => !failedJournals.has(j))
            if (batch.length === 0) break
            for (const journal of batch) {
              try {
                const closeRes = journal.close()
                if (closeRes && typeof closeRes.then === 'function') await closeRes
                openedJournals.delete(journal)
              } catch (error) {
                failedJournals.add(journal)
                errors.push(error)
              }
            }
          }
          if (openedJournals.size === 0) {
            for (const store of [...trackedStores]) {
              try {
                store.close?.()
                if (!store._hasPendingReleaseLease?.()) {
                  trackedStores.delete(store)
                }
              } catch (storeCloseError) {
                errors.push(storeCloseError)
              }
            }
            if (typeof blobs.close === 'function') {
              try {
                blobs.close()
              } catch (blobCloseError) {
                errors.push(blobCloseError)
              }
            }
            if (storage && ownedStorage && !storageClosed) {
              if (storage.db?.inTransaction) {
                errors.push(Object.assign(
                  new Error('WORKFLOW_STORAGE_TRANSACTION_ACTIVE: cannot close storage during active transaction'),
                  { code: 'WORKFLOW_STORAGE_TRANSACTION_ACTIVE' },
                ))
              } else {
                let flushError = null
                try {
                  await storage.flushBackup()
                } catch (error) {
                  flushError = error
                } finally {
                  try {
                    storage.close()
                    storageClosed = true
                  } catch (closeError) {
                    errors.push(closeError)
                  }
                }
                if (flushError) errors.unshift(flushError)
              }
            }
          }
          if (errors.length === 1) throw errors[0]
          if (errors.length > 1) {
            throw new AggregateError(errors, errors.map(error => error?.message ?? String(error)).join('; '))
          }
          closed = true
        } catch (error) {
          if (hasUnclosedResources()) {
            failed = true
            closing = false
            if (closingPromise === promise) closingPromise = null
          } else {
            closed = true
          }
          throw error
        }
      })()
      if (!failed) closingPromise = promise
      return promise
    },
  }
}
