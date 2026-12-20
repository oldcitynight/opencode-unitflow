// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { digest } from 'unitflow-core/graph'
import { createOpencodeHost } from '../adapter/opencode-host.mjs'
import { createOpencodeStorageAdapter } from '../adapter/storage-adapter.mjs'
import { createOpencodeBlobStore } from '../adapter/blob-store.mjs'
import {
  TrackedGraphStore,
  legacyWitnessBinding,
  witnessBinding,
} from '../adapter/graph-presence.mjs'
import {
  hasFrozenWorkflow,
  legacyStorageBindings,
  openWorkflowStorage,
  storageBinding,
} from '../adapter/workflow-io.mjs'
import {
  filesBlobsLockKey,
  isRegisteredLedgerFile,
  isReservedLedgerFile,
  readBlobsTxEpoch,
} from '../platform/store.mjs'
import {
  isDirectoryCaseInsensitive,
  isDirectoryUnicodeNormalizing,
  pathContains,
  storePathKey,
  windowsLegacyPathVariants,
  withinWorkspace,
} from '../platform/fs.mjs'

function __ufWinSafeRm(target) {
  if (process.platform !== 'win32') {
    fs.rmSync(target, { recursive: true, force: true })
    return
  }
  const removeNow = () => {
    const walk = dir => {
      try { fs.chmodSync(dir, 0o700) } catch {}
      let entries = []
      try { entries = fs.readdirSync(dir, { withFileTypes: true }) } catch { return }
      for (const e of entries) {
        if (e.isSymbolicLink()) continue
        const p = path.join(dir, e.name)
        if (e.isDirectory()) walk(p)
        else { try { fs.chmodSync(p, 0o600) } catch {} }
      }
    }
    const st = fs.lstatSync(target, { throwIfNoEntry: false })
    if (st && !st.isSymbolicLink()) {
      if (st.isDirectory()) walk(target)
      else { try { fs.chmodSync(target, 0o600) } catch {} }
    }
    fs.rmSync(target, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 })
  }
  try {
    removeNow()
  } catch (err) {
    if (err && (err.code === 'EPERM' || err.code === 'EBUSY')) {
      setTimeout(() => { try { removeNow() } catch {} }, 25).unref()
      process.once('exit', () => { try { removeNow() } catch {} })
      return
    }
    throw err
  }
}


function mkTempDir(t, prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix))
  t.after(() => __ufWinSafeRm(dir))
  return dir
}

function createTempWorkspace(t, prefix) {
  const base = mkTempDir(t, prefix)
  const projectRoot = path.join(base, 'project')
  const directory = path.join(projectRoot, '.opencode', 'workflows', 'wf-r8')
  fs.mkdirSync(directory, { recursive: true })
  return {
    base,
    projectRoot,
    storageRoot: projectRoot,
    directory,
  }
}

const genericLedgerOptions = {
  codec: null,
  validate: doc => {
    if (!doc || typeof doc !== 'object' || Array.isArray(doc) || !Number.isSafeInteger(doc.revision) || doc.revision < 1) {
      throw Object.assign(new Error('INVALID_GENERIC_DOC'), { code: 'INVALID_GENERIC_DOC' })
    }
  },
  validateUpdate: (prev, next) => {
    if (next.revision !== (prev?.revision ?? 0) + 1) {
      throw Object.assign(new Error('INVALID_GENERIC_REV'), { code: 'INVALID_GENERIC_REV' })
    }
  },
}

// =============================================================================
// 1. [OC R8 #1] Legacy alias cleanup must never delete sibling store witness &
//    SQLite external identity must never cross-alias case-sensitive Jobs vs jobs
// =============================================================================

test('[OC R8 #1] Windows path model locks case-sensitive parent segments: Jobs inspect never deletes jobs witness and opening jobs first never breaks Jobs SQLite open', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem, POSIX umask, or uninitialized koffi mock (covered on ubuntu-latest & macos-latest)' : false }, t => {
  const base = mkTempDir(t, 'opencode-r8-1-')
  const storageRoot = path.join(base, 'WinCaseSens')
  const jobsUpper = path.join(storageRoot, 'Jobs')
  const jobsLower = path.join(storageRoot, 'jobs')
  const jobsAllCaps = path.join(storageRoot, 'JOBS')
  fs.mkdirSync(jobsUpper, { recursive: true, mode: 0o700 })
  fs.mkdirSync(jobsLower, { recursive: true, mode: 0o700 })
  fs.mkdirSync(jobsAllCaps, { recursive: true, mode: 0o700 })

  // Verify windowsLegacyPathVariants & legacyStorageBindings NEVER cross-alias Jobs <-> jobs <-> JOBS
  const upperPairs = windowsLegacyPathVariants(storageRoot, jobsUpper, 'win32')
  assert.equal(
    upperPairs.some(([, d]) => path.win32.basename(d) === 'jobs' || path.win32.basename(d) === 'JOBS'),
    false,
    'Jobs legacy variants MUST NOT fold locked segment Jobs to jobs or JOBS',
  )
  const lowerBinding = storageBinding(storageRoot, jobsLower, 'win32')
  const upperAccepted = legacyStorageBindings(storageRoot, jobsUpper, 'win32')
  assert.equal(upperAccepted.has(lowerBinding), false, 'Jobs acceptedBindings MUST NOT include jobs binding')

  // (a) Files mode: commit ledger.json in BOTH Jobs and jobs; inspecting/committing Jobs
  //     MUST NOT delete jobs's witness.json or scope.json!
  const mkFilesStore = dir => new TrackedGraphStore({
    projectRoot: storageRoot,
    directory: dir,
    fileName: 'ledger.json',
    platform: 'win32',
    codec: null,
    validator: genericLedgerOptions.validate,
    updateValidator: genericLedgerOptions.validateUpdate,
  })
  const storeUpper = mkFilesStore(jobsUpper)
  const storeLower = mkFilesStore(jobsLower)
  const storeCaps = mkFilesStore(jobsAllCaps)
  assert.notEqual(storeUpper.binding, storeLower.binding)
  assert.notEqual(storeUpper.binding, storeCaps.binding)
  assert.notEqual(storeLower.binding, storeCaps.binding)

  const docUpper1 = storeUpper.compareAndSwap(0, () => ({ revision: 1, who: 'Jobs-v1' }))
  const docLower1 = storeLower.compareAndSwap(0, () => ({ revision: 1, who: 'jobs-v1' }))
  const docCaps1 = storeCaps.compareAndSwap(0, () => ({ revision: 1, who: 'JOBS-v1' }))

  // Calling inspect() and compareAndSwap() on Jobs MUST leave jobs & JOBS witnesses intact!
  assert.equal(storeUpper.inspect().presence.state, 'READY')
  const docUpper2 = storeUpper.compareAndSwap(1, prev => ({ revision: prev.revision + 1, who: 'Jobs-v2' }))
  assert.equal(storeUpper.inspect().presence.state, 'READY')
  assert.deepEqual(storeUpper.read(), docUpper2)

  assert.equal(fs.existsSync(storeLower.witness.file), true, 'jobs witness.json MUST survive Jobs inspect()')
  assert.equal(fs.existsSync(storeCaps.witness.file), true, 'JOBS witness.json MUST survive Jobs inspect()')
  assert.equal(storeLower.inspect().presence.state, 'READY', 'jobs MUST remain READY (never COMMIT_WITNESS_MISSING)')
  assert.deepEqual(storeLower.read(), docLower1)
  assert.equal(storeCaps.inspect().presence.state, 'READY')
  assert.deepEqual(storeCaps.read(), docCaps1)

  // (b) SQLite mode: open lowercase `jobs` FIRST, then open mixed-case `Jobs` FIRST TIME!
  //     Must NOT throw WORKFLOW_STORAGE_DATABASE_MISSING and must NOT delete `jobs`'s identity file!
  const sqlBase = mkTempDir(t, 'opencode-r8-1-sql-')
  const sqlRoot = path.join(sqlBase, 'WinSqlCS')
  const sqlLower = path.join(sqlRoot, 'jobs')
  const sqlUpper = path.join(sqlRoot, 'Jobs')
  fs.mkdirSync(sqlLower, { recursive: true, mode: 0o700 })
  fs.mkdirSync(sqlUpper, { recursive: true, mode: 0o700 })

  const handleLower = openWorkflowStorage({
    projectRoot: sqlRoot,
    storageRoot: sqlRoot,
    directory: sqlLower,
    storageFormat: 'sqlite',
    platform: 'win32',
  })
  t.after(() => { try { handleLower.close() } catch {} })
  handleLower.db.put('who.txt', Buffer.from('lower-jobs'), { publicBlob: true })

  const lowerIdentityFile = path.join(sqlRoot, '.opencode', 'workflow-sqlite-v1', handleLower.binding)
  assert.equal(fs.existsSync(lowerIdentityFile), true)

  // Opening Jobs for the first time MUST succeed cleanly!
  const handleUpper = openWorkflowStorage({
    projectRoot: sqlRoot,
    storageRoot: sqlRoot,
    directory: sqlUpper,
    storageFormat: 'sqlite',
    platform: 'win32',
  })
  t.after(() => { try { handleUpper.close() } catch {} })
  handleUpper.db.put('who.txt', Buffer.from('upper-Jobs'), { publicBlob: true })

  assert.notEqual(handleUpper.binding, handleLower.binding)
  assert.equal(fs.existsSync(lowerIdentityFile), true, 'opening Jobs MUST NOT unlink jobs external identity file')
  assert.equal(handleLower.db.read('who.txt').toString('utf8'), 'lower-jobs')
  assert.equal(handleUpper.db.read('who.txt').toString('utf8'), 'upper-Jobs')

  // (c) Mixed Windows tree: CI drive `C:\` -> CS `C:\WinCS` -> locked `Jobs` vs `jobs`!
  const origLstat = fs.lstatSync
  const origReaddir = fs.readdirSync
  const mkDirStat = ino => ({
    dev: 1n,
    ino,
    isDirectory: () => true,
    isSymbolicLink: () => false,
    isFile: () => false,
  })
  const spyLstat = t.mock.method(fs, 'lstatSync', (p, opts) => {
    const s = String(p)
    if (s.toLowerCase() === 'c:\\') return mkDirStat(1n)
    if (s.toLowerCase() === 'c:\\wincs') return mkDirStat(2n)
    if (s === 'C:\\WinCS\\Jobs' || s.toLowerCase() === 'c:\\wincs\\Jobs'.toLowerCase() && s.endsWith('\\Jobs')) {
      return mkDirStat(3n)
    }
    if (s === 'C:\\WinCS\\jobs' || s.toLowerCase() === 'c:\\wincs\\jobs' && s.endsWith('\\jobs')) {
      return mkDirStat(11n)
    }
    return origLstat(p, opts)
  })
  const spyReaddir = t.mock.method(fs, 'readdirSync', (p, opts) => {
    const s = String(p)
    if (s.toLowerCase() === 'c:\\') return ['WinCS']
    if (s.toLowerCase() === 'c:\\wincs') return ['Jobs', 'jobs']
    return origReaddir(p, opts)
  })
  try {
    const winCsPairs = windowsLegacyPathVariants('C:\\WinCS', 'C:\\WinCS\\Jobs', 'win32')
    assert.ok(winCsPairs.some(([r, d]) => r === 'c:\\wincs' && d === 'c:\\wincs\\Jobs'), 'CI ancestor WinCS may vary case')
    assert.equal(
      winCsPairs.some(([, d]) => d.endsWith('\\jobs') || d.endsWith('\\JOBS')),
      false,
      'CS child segment Jobs MUST stay locked across all variants',
    )
  } finally {
    spyReaddir.mock.restore()
    spyLstat.mock.restore()
  }
})

// =============================================================================
// 2. [OC R8 #2] Two writable `auto` opens must never select different journals
// =============================================================================

test('[OC R8 #2] ephemeral .unitflow-probe-* dirs do not split auto opens and writable auto files-mode open stamps .workflow-format-v1', async t => {
  // (a) Counterexample: existing `.unitflow-probe-*` directory MUST NOT select unstamped files mode!
  const wsProbe = createTempWorkspace(t, 'opencode-r8-2-probe-')
  const probeDir = path.join(wsProbe.directory, '.unitflow-probe-ephemeral')
  fs.mkdirSync(probeDir, { mode: 0o700 })

  const auto1 = createOpencodeStorageAdapter({ ...wsProbe, storageFormat: 'auto' })
  t.after(async () => { try { await auto1.close() } catch {} })
  assert.notEqual(auto1._storage, null, 'probe-only directory must initialize SQLite consistently')

  fs.rmdirSync(probeDir)

  const auto2 = createOpencodeStorageAdapter({ ...wsProbe, storageFormat: 'auto' })
  t.after(async () => { try { await auto2.close() } catch {} })
  assert.notEqual(auto2._storage, null, 'second auto open after probe removal must select same SQLite journal')

  const j1 = auto1.openJournal()
  const j2 = auto2.openJournal()
  j1.setOwner('scope-probe', 'owner-from-j1', 1)
  assert.equal(j2.getOwner('scope-probe')?.owner, 'owner-from-j1', 'both auto opens must share the same journal')
  assert.equal(fs.existsSync(path.join(wsProbe.directory, 'flow-journal.sqlite')), false)

  // (b) Writable `auto` open on a directory with a temporary legacy artifact (e.g. `.direct-execution.lock`)
  //     MUST durably stamp `.workflow-format-v1` (without touching `.workflow-storage-v1`) so removing
  //     that artifact never lets a second `auto` open flip to SQLite!
  const wsLegacy = createTempWorkspace(t, 'opencode-r8-2-legacy-')
  const legacyLock = path.join(wsLegacy.directory, '.direct-execution.lock')
  fs.writeFileSync(legacyLock, '', { mode: 0o600 })

  const filesAuto1 = createOpencodeStorageAdapter({ ...wsLegacy, storageFormat: 'auto' })
  t.after(async () => { try { await filesAuto1.close() } catch {} })
  assert.equal(filesAuto1._storage, null)
  assert.equal(fs.existsSync(path.join(wsLegacy.directory, '.workflow-format-v1')), true)
  assert.equal(fs.existsSync(path.join(wsLegacy.directory, '.workflow-storage-v1')), false)
  assert.equal(hasFrozenWorkflow({ directory: wsLegacy.directory }, null), false)
  assert.deepEqual(filesAuto1.blobs.list(''), [], '.workflow-format-v1 must remain hidden from blobs.list()')

  // Remove the temporary legacy lock file!
  fs.unlinkSync(legacyLock)

  // Second writable `auto` open MUST STILL select files mode (never SQLite!)
  const filesAuto2 = createOpencodeStorageAdapter({ ...wsLegacy, storageFormat: 'auto' })
  t.after(async () => { try { await filesAuto2.close() } catch {} })
  assert.equal(filesAuto2._storage, null, 'second auto open must stay in files mode via .workflow-format-v1')
  assert.equal(fs.existsSync(path.join(wsLegacy.directory, 'workflow.sqlite')), false)

  const fj1 = filesAuto1.openJournal()
  const fj2 = filesAuto2.openJournal()
  fj1.setOwner('scope-files', 'owner-files-1', 1)
  assert.equal(fj2.getOwner('scope-files')?.owner, 'owner-files-1', 'both files auto opens share flow-journal.sqlite')

  // Explicit sqlite open fails closed with WORKFLOW_STORAGE_FORMAT_CONFLICT!
  assert.throws(
    () => createOpencodeStorageAdapter({ ...wsLegacy, storageFormat: 'sqlite' }),
    { code: 'WORKFLOW_STORAGE_FORMAT_CONFLICT' },
  )

  // (c) Defense-in-depth: files-mode openJournal() refuses if workflow.sqlite exists on disk!
  const wsConflict = createTempWorkspace(t, 'opencode-r8-2-jconflict-')
  const filesOnly = createOpencodeStorageAdapter({ ...wsConflict, storageFormat: 'files' })
  t.after(async () => { try { await filesOnly.close() } catch {} })
  fs.writeFileSync(path.join(wsConflict.directory, 'workflow.sqlite'), 'rogue-sqlite', { mode: 0o600 })
  assert.throws(
    () => filesOnly.openJournal(),
    { code: 'WORKFLOW_STORAGE_FORMAT_CONFLICT' },
  )
})

// =============================================================================
// 3. [OC R8 #3] Post-rename syncDirectory(witnessDir) EIO after PREPARED must
//    still roll back cleanly and never strand prior healthy revision
// =============================================================================

test('[OC R8 #3] EIO in syncDirectory(witnessDir) immediately after PREPARED rename restores rev-1 READY and cleans up rev-0 initial create', { skip: process.platform === 'win32' ? 'POSIX directory fsync (syncDirectory) is a documented no-op on Win32 (MoveFileExW WRITE_THROUGH)' : false }, async t => {
  const ws = createTempWorkspace(t, 'opencode-r8-3-')
  const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(async () => { try { await adapter.close() } catch {} })

  // (a) Rev 1 -> Rev 2 update: inject ONE EIO on syncDirectory(witnessDir) right after PREPARED witness rename
  const ledger = adapter.openLedger({ ...genericLedgerOptions, fileName: 'sync-prepared.json' })
  const rev1 = ledger.compareAndSwap(0, () => ({ revision: 1, value: 'healthy-rev-1' }))
  const rev1Inspect = ledger.inspect()
  assert.equal(rev1Inspect.presence.state, 'READY')
  const rev1WitnessChecksum = rev1Inspect.presence.witnessChecksum

  const origRename = fs.renameSync
  const origFsync = fs.fsyncSync
  let witnessRenamed = false
  let injectedEio = false
  const spyRename = t.mock.method(fs, 'renameSync', (from, to) => {
    const res = origRename(from, to)
    if (!injectedEio && path.basename(String(to)) === 'witness.json') {
      witnessRenamed = true
    }
    return res
  })
  const spyFsync = t.mock.method(fs, 'fsyncSync', fd => {
    if (witnessRenamed && !injectedEio) {
      witnessRenamed = false
      injectedEio = true
      throw Object.assign(new Error('EIO: syncDirectory(witnessDir) after PREPARED rename'), { code: 'EIO' })
    }
    return origFsync(fd)
  })
  try {
    assert.throws(
      () => ledger.compareAndSwap(1, prev => ({ revision: prev.revision + 1, value: 'aborted-rev-2' })),
      { code: 'EIO' },
    )
  } finally {
    spyFsync.mock.restore()
    spyRename.mock.restore()
  }

  assert.equal(injectedEio, true)
  const afterUpdateAbort = ledger.inspect()
  assert.equal(afterUpdateAbort.presence.state, 'READY', 'rev-1 MUST NOT be stranded in COMMIT_REQUIRES_RECONCILIATION')
  assert.equal(afterUpdateAbort.presence.witnessChecksum, rev1WitnessChecksum)
  assert.deepEqual(ledger.read(), rev1)

  // Retry succeeds cleanly to rev 2!
  const rev2 = ledger.compareAndSwap(1, prev => ({ revision: prev.revision + 1, value: 'recovered-rev-2' }))
  assert.equal(rev2.revision, 2)
  assert.equal(ledger.inspect().presence.state, 'READY')

  // (b) Rev 0 -> Rev 1 initial create: inject ONE EIO on syncDirectory(witnessDir) after rev-1 PREPARED rename
  const ledgerInit = adapter.openLedger({ ...genericLedgerOptions, fileName: 'sync-prepared-init.json' })
  let initWitnessRenamed = false
  let initInjectedEio = false
  const spyRename2 = t.mock.method(fs, 'renameSync', (from, to) => {
    const res = origRename(from, to)
    if (!initInjectedEio && path.basename(String(to)) === 'witness.json') {
      initWitnessRenamed = true
    }
    return res
  })
  const spyFsync2 = t.mock.method(fs, 'fsyncSync', fd => {
    if (initWitnessRenamed && !initInjectedEio) {
      initWitnessRenamed = false
      initInjectedEio = true
      throw Object.assign(new Error('EIO: syncDirectory(witnessDir) after rev-1 PREPARED rename'), { code: 'EIO' })
    }
    return origFsync(fd)
  })
  try {
    assert.throws(
      () => ledgerInit.compareAndSwap(0, () => ({ revision: 1, value: 'aborted-init-v1' })),
      { code: 'EIO' },
    )
  } finally {
    spyFsync2.mock.restore()
    spyRename2.mock.restore()
  }

  assert.equal(initInjectedEio, true)
  assert.equal(ledgerInit.inspect().presence.state, 'NEVER_CREATED', 'initial create abort must unlink rev-1 PREPARED witness')
  const initOk = ledgerInit.compareAndSwap(0, () => ({ revision: 1, value: 'retry-init-v1' }))
  assert.equal(initOk.revision, 1)
  assert.equal(ledgerInit.inspect().presence.state, 'READY')
})

// =============================================================================
// 4. [OC R8 #4] Hard-link scan lstatSync / readdirSync errors must fail rollback
//    and leave .blobs-tx.epoch ODD (rollback_failed), NEVER clean even
// =============================================================================

test('[OC R8 #4] lstatSync or readdirSync EIO during hard-link rollback scan marks rollback_failed, keeps epoch ODD, and fails public readers closed', t => {
  if (process.platform === 'win32') return

  // (a) Single lstatSync EIO during rollback scan
  const dirLstat = mkTempDir(t, 'opencode-r8-4-lstat-')
  const blobsA = createOpencodeBlobStore({ directory: dirLstat }, null)
  const pathA1 = path.join(dirLstat, 'hl-a.txt')
  const pathB1 = path.join(dirLstat, 'hl-b.txt')
  fs.writeFileSync(pathA1, 'A', { mode: 0o600 })
  fs.linkSync(pathA1, pathB1)
  assert.equal(fs.lstatSync(pathA1, { bigint: true }).nlink, 2n)

  const origLstat = fs.lstatSync
  const origLink = fs.linkSync
  let failSiblingLstat = false
  let injectedLstatEio = false
  // Under OC R10 #7, private pins are checked BEFORE directory scanning;
  // simulate EMLINK on pin creation so the fallback scan path is exercised.
  const spyLink1 = t.mock.method(fs, 'linkSync', (src, dst) => {
    if (String(dst).includes('.blobs-tx-pins-')) {
      throw Object.assign(new Error('EMLINK: pin unavailable'), { code: 'EMLINK' })
    }
    return origLink(src, dst)
  })
  const spyLstat = t.mock.method(fs, 'lstatSync', (p, opts) => {
    if (failSiblingLstat && !injectedLstatEio && path.resolve(String(p)) === path.resolve(pathB1)) {
      injectedLstatEio = true
      throw Object.assign(new Error('EIO: hard-link scan lstat failed'), { code: 'EIO' })
    }
    return origLstat(p, opts)
  })
  try {
    assert.throws(() => {
      blobsA.tx(() => {
        blobsA.writeBytes('hl-a.txt', Buffer.from('B'))
        failSiblingLstat = true
        throw new Error('ABORT_HL_LSTAT')
      })
    }, err => {
      assert.ok(err instanceof AggregateError, 'rollback scan EIO MUST surface as AggregateError')
      assert.equal(err.errors.some(e => e?.message === 'ABORT_HL_LSTAT'), true)
      assert.equal(err.errors.some(e => e?.code === 'EIO'), true)
      return true
    })
  } finally {
    spyLstat.mock.restore()
    spyLink1.mock.restore()
  }
  assert.equal(injectedLstatEio, true)
  const epLstat = readBlobsTxEpoch(dirLstat)
  assert.equal(epLstat.seq % 2, 1, 'epoch MUST remain ODD after hard-link scan lstatSync EIO (never even 2!)')
  assert.equal(epLstat.state, 'rollback_failed')
  assert.throws(() => blobsA.readText('hl-a.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.throws(() => blobsA.list(''), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })

  // (b) readdirSync EIO during rollback scan MUST NOT be silently swallowed!
  const dirReaddir = mkTempDir(t, 'opencode-r8-4-readdir-')
  const blobsB = createOpencodeBlobStore({ directory: dirReaddir }, null)
  const pathA2 = path.join(dirReaddir, 'hl-a.txt')
  const pathB2 = path.join(dirReaddir, 'hl-b.txt')
  fs.writeFileSync(pathA2, 'A', { mode: 0o600 })
  fs.linkSync(pathA2, pathB2)

  const origReaddir = fs.readdirSync
  let failRootReaddir = false
  let injectedReaddirEio = false
  const spyLink2 = t.mock.method(fs, 'linkSync', (src, dst) => {
    if (String(dst).includes('.blobs-tx-pins-')) {
      throw Object.assign(new Error('EMLINK: pin unavailable'), { code: 'EMLINK' })
    }
    return origLink(src, dst)
  })
  const spyReaddir = t.mock.method(fs, 'readdirSync', (p, opts) => {
    if (failRootReaddir && !injectedReaddirEio && path.resolve(String(p)) === path.resolve(dirReaddir)) {
      injectedReaddirEio = true
      throw Object.assign(new Error('EIO: hard-link scan readdir failed'), { code: 'EIO' })
    }
    return origReaddir(p, opts)
  })
  try {
    assert.throws(() => {
      blobsB.tx(() => {
        blobsB.writeBytes('hl-a.txt', Buffer.from('B'))
        failRootReaddir = true
        throw new Error('ABORT_HL_READDIR')
      })
    }, err => {
      assert.ok(err instanceof AggregateError, 'readdirSync EIO MUST NOT be silently swallowed')
      assert.equal(err.errors.some(e => e?.message === 'ABORT_HL_READDIR'), true)
      assert.equal(err.errors.some(e => e?.code === 'EIO'), true)
      return true
    })
  } finally {
    spyReaddir.mock.restore()
    spyLink2.mock.restore()
  }
  assert.equal(injectedReaddirEio, true)
  const epReaddir = readBlobsTxEpoch(dirReaddir)
  assert.equal(epReaddir.seq % 2, 1, 'epoch MUST remain ODD after hard-link scan readdirSync EIO')
  assert.equal(epReaddir.state, 'rollback_failed')
  assert.throws(() => blobsB.readText('hl-a.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
})

// =============================================================================
// 5. [OC R8 #5] Case-insensitive directory that distinguishes NFC and NFD (NTFS)
// =============================================================================

test('[OC R8 #5] case-insensitive non-normalizing directory keeps NFC and NFD filenames distinct in pre-image map and rolls back both cleanly', t => {
  const dir = mkTempDir(t, 'opencode-r8-5-ntfs-')
  const realDir = fs.realpathSync(dir)
  const blobs = createOpencodeBlobStore({ directory: realDir }, null)

  // Simulate NTFS semantics inside `realDir`: case-insensitive lookup ONLY
  // (`seg.toLowerCase()`), WITHOUT NFC/NFD folding (`Café` NFC !== `Cafe\u0301` NFD)!
  const origLstat = fs.lstatSync
  const origStat = fs.statSync
  const origRealpath = fs.realpathSync
  const origOpen = fs.openSync
  const origUnlink = fs.unlinkSync
  const origRename = fs.renameSync
  const origLink = fs.linkSync
  const origExists = fs.existsSync
  const origReadFile = fs.readFileSync
  const origReaddir = fs.readdirSync

  // On Unicode-normalizing host filesystems (macOS APFS), encode combining U+0301
  // on disk so NFC and NFD remain physically distinct backing files.
  const encodeDisk = seg => (process.platform === 'darwin' ? seg.replace(/\u0301/g, '__U0301__') : seg)
  const decodeDisk = seg => (process.platform === 'darwin' ? seg.replace(/__U0301__/g, '\u0301') : seg)

  const resolveNtfsPath = p => {
    const s = String(p)
    const rel = path.relative(realDir, s)
    if (!rel || rel === '..' || rel.startsWith('..' + path.sep) || path.isAbsolute(rel)) return s
    const segs = rel.split(path.sep)
    let cur = realDir
    for (const seg of segs) {
      let entries = []
      try { entries = origReaddir(cur) } catch { return path.join(cur, encodeDisk(seg)) }
      // Case-insensitive match WITHOUT Unicode NFC normalization!
      const match = entries.find(e => decodeDisk(e) === seg)
        ?? entries.find(e => decodeDisk(e).toLowerCase() === seg.toLowerCase())
      cur = path.join(cur, match ?? encodeDisk(seg))
    }
    return cur
  }

  const spyLstat = t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(resolveNtfsPath(p), opts))
  const spyStat = t.mock.method(fs, 'statSync', (p, opts) => origStat(resolveNtfsPath(p), opts))
  const spyRealpath = t.mock.method(fs, 'realpathSync', (p, opts) => origRealpath(resolveNtfsPath(p), opts))
  const spyOpen = t.mock.method(fs, 'openSync', (p, flags, mode) => origOpen(resolveNtfsPath(p), flags, mode))
  const spyUnlink = t.mock.method(fs, 'unlinkSync', p => origUnlink(resolveNtfsPath(p)))
  const spyRename = t.mock.method(fs, 'renameSync', (from, to) => origRename(resolveNtfsPath(from), resolveNtfsPath(to)))
  const spyLink = t.mock.method(fs, 'linkSync', (from, to) => origLink(resolveNtfsPath(from), resolveNtfsPath(to)))
  const spyExists = t.mock.method(fs, 'existsSync', p => origExists(resolveNtfsPath(p)))
  const spyReadFile = t.mock.method(fs, 'readFileSync', (p, opts) => origReadFile(typeof p === 'string' ? resolveNtfsPath(p) : p, opts))
  const spyReaddir = t.mock.method(fs, 'readdirSync', (p, opts) => {
    const res = origReaddir(resolveNtfsPath(p), opts)
    if (process.platform !== 'darwin' || !Array.isArray(res)) return res
    return res.map(e => (typeof e === 'string'
      ? decodeDisk(e)
      : Object.create(e, { name: { value: decodeDisk(e.name), enumerable: true } })))
  })
  try {
    const nfcName = 'Caf\u00e9.txt'
    const nfdName = 'Cafe\u0301.txt'
    const upperNfcName = 'CAF\u00c9.txt'
    assert.notEqual(nfcName, nfdName)
    assert.equal(nfcName.normalize('NFC'), nfdName.normalize('NFC'))

    assert.equal(isDirectoryCaseInsensitive(realDir), true, 'NTFS dir must be detected as case-insensitive')
    assert.equal(isDirectoryUnicodeNormalizing(realDir, nfcName), false, 'NTFS dir must NOT be Unicode-normalizing')

    // (a) Counterexample: tx creates BOTH NFC and NFD spellings and aborts -> BOTH must be removed!
    assert.throws(() => {
      blobs.tx(() => {
        blobs.writeBytes(nfcName, Buffer.from('nfc-created'))
        blobs.writeBytes(nfdName, Buffer.from('nfd-created'))
        assert.equal(isDirectoryCaseInsensitive(realDir), true, 'coexisting NFC+NFD MUST NOT falsely flip dir to case-sensitive')
        throw new Error('ABORT_NTFS_CREATE')
      })
    }, /ABORT_NTFS_CREATE/)

    assert.equal(fs.existsSync(path.join(realDir, nfcName)), false, 'NFC file must be removed on abort')
    assert.equal(fs.existsSync(path.join(realDir, nfdName)), false, 'NFD file must be removed on abort')
    assert.deepEqual(blobs.list(''), [])
    assert.equal(readBlobsTxEpoch(realDir).seq % 2, 0, 'clean rollback must advance epoch to even')

    // (b) Pre-existing NFC + NFD files mutated in same tx (including uppercase alias of NFC) and aborted:
    blobs.writeBytes(nfcName, Buffer.from('orig-nfc'))
    blobs.writeBytes(nfdName, Buffer.from('orig-nfd'))
    assert.throws(() => {
      blobs.tx(() => {
        blobs.writeBytes(upperNfcName, Buffer.from('mut-nfc-via-upper'))
        blobs.writeBytes(nfdName, Buffer.from('mut-nfd'))
        throw new Error('ABORT_NTFS_UPDATE')
      })
    }, /ABORT_NTFS_UPDATE/)

    assert.equal(blobs.readText(nfcName), 'orig-nfc', 'NFC pre-image must restore via case-folded alias')
    assert.equal(blobs.readText(nfdName), 'orig-nfd', 'NFD pre-image must restore independently without colliding')
  } finally {
    spyReaddir.mock.restore()
    spyReadFile.mock.restore()
    spyExists.mock.restore()
    spyLink.mock.restore()
    spyRename.mock.restore()
    spyUnlink.mock.restore()
    spyOpen.mock.restore()
    spyRealpath.mock.restore()
    spyStat.mock.restore()
    spyLstat.mock.restore()
  }
})

// =============================================================================
// 6. [OC R8 #6] Reentrant read exemption & reservation comparison must not bleed
//    across case-sensitive sibling stores Jobs vs jobs with CI children
// =============================================================================

test('[OC R8 #6] Jobs and jobs under case-sensitive parent with case-insensitive children get distinct lock keys, reentrant contexts, and ledger reservations', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem, POSIX umask, or uninitialized koffi mock (covered on ubuntu-latest & macos-latest)' : false }, async t => {
  const base = mkTempDir(t, 'opencode-r8-6-')
  const storageRoot = path.join(base, 'cs-parent')
  const jobsUpper = path.join(storageRoot, 'Jobs')
  const jobsLower = path.join(storageRoot, 'jobs')
  fs.mkdirSync(jobsUpper, { recursive: true, mode: 0o700 })
  fs.mkdirSync(jobsLower, { recursive: true, mode: 0o700 })

  const realParent = fs.realpathSync(storageRoot)
  const realUpper = fs.realpathSync(jobsUpper)
  const realLower = fs.realpathSync(jobsLower)

  // Mock child lookups INSIDE `realUpper/*` and `realLower/*` as case-insensitive,
  // while `realParent` remains strictly case-sensitive!
  const origLstat = fs.lstatSync
  const origReaddir = fs.readdirSync
  const resolveInsideCiStore = p => {
    const s = String(p)
    for (const storeRoot of [realUpper, realLower]) {
      const rel = path.relative(storeRoot, s)
      if (rel && rel !== '..' && !rel.startsWith('..' + path.sep) && !path.isAbsolute(rel)) {
        const segs = rel.split(path.sep)
        let cur = storeRoot
        for (const seg of segs) {
          let entries = []
          try { entries = origReaddir(cur) } catch { return path.join(cur, seg) }
          const match = entries.find(e => e === seg) ?? entries.find(e => e.toLowerCase() === seg.toLowerCase())
          cur = path.join(cur, match ?? seg)
        }
        return cur
      }
    }
    return s
  }

  const spyLstat = t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(resolveInsideCiStore(p), opts))
  try {
    assert.equal(isDirectoryCaseInsensitive(realParent), false, 'parent must remain case-sensitive')
    assert.equal(isDirectoryCaseInsensitive(realUpper), true, 'Jobs children must be case-insensitive')
    assert.equal(isDirectoryCaseInsensitive(realLower), true, 'jobs children must be case-insensitive')
    assert.notEqual(
      filesBlobsLockKey(realUpper),
      filesBlobsLockKey(realLower),
      'Jobs and jobs MUST have distinct filesBlobsLockKey values',
    )

    const adapterUpper = createOpencodeStorageAdapter({
      projectRoot: realParent,
      storageRoot: realParent,
      directory: realUpper,
      storageFormat: 'files',
    })
    const adapterLower = createOpencodeStorageAdapter({
      projectRoot: realParent,
      storageRoot: realParent,
      directory: realLower,
      storageFormat: 'files',
    })
    t.after(async () => {
      try { await adapterUpper.close() } catch {}
      try { await adapterLower.close() } catch {}
    })

    // Seed public blobs in both stores (including a public blob named `ledger.json` in `jobs`!)
    adapterUpper.blobs.writeBytes('ok.txt', Buffer.from('upper-ok'))
    adapterLower.blobs.writeBytes('secret.txt', Buffer.from('lower-secret'))
    adapterLower.blobs.writeBytes('ledger.json', Buffer.from('public-blob-in-lower-jobs'))

    // (a) Plant failed odd rollback_failed epoch in `jobs`!
    const lowerEpochPath = path.join(realLower, '.blobs-tx.epoch')
    fs.writeFileSync(
      lowerEpochPath,
      JSON.stringify({ seq: 3, state: 'rollback_failed', txId: 'failed-lower-tx' }) + '\n',
      { mode: 0o600 },
    )

    // Inside `Jobs`'s compareAndSwapPrepared prepare callback:
    // - reading `Jobs`'s own blob SUCCEEDS (reentrant exemption applies to Jobs)
    // - reading failed `jobs`'s blob MUST THROW WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION!
    const upperLedger = adapterUpper.openLedger({ ...genericLedgerOptions, fileName: 'ledger.json' })
    let ownReadInPrepare = null
    let crossReadCode = null
    upperLedger.compareAndSwapPrepared(
      0,
      () => ({ revision: 1, value: 'jobs-upper-ledger-v1' }),
      () => {
        ownReadInPrepare = adapterUpper.blobs.readText('ok.txt')
        try {
          adapterLower.blobs.readText('secret.txt')
        } catch (err) {
          crossReadCode = err?.code ?? err?.message
        }
      },
    )
    assert.equal(ownReadInPrepare, 'upper-ok', 'reentrant read of Jobs itself must succeed inside prepare')
    assert.equal(
      crossReadCode,
      'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION',
      'reentrant read exemption of Jobs MUST NOT bypass failed epoch of sibling jobs!',
    )

    // (b) Now repair `jobs`'s epoch cleanly; registering `ledger.json` in `Jobs` MUST NOT
    //     reserve `ledger.json` in sibling `jobs`, while `LEDGER.JSON` IS reserved inside `Jobs`!
    fs.writeFileSync(
      lowerEpochPath,
      JSON.stringify({ seq: 4, txId: 'repaired-lower-tx' }) + '\n',
      { mode: 0o600 },
    )
    assert.throws(
      () => adapterUpper.blobs.readText('LEDGER.JSON'),
      { code: 'WORKFLOW_STORAGE_RESERVED_PATH' },
      'case-variant LEDGER.JSON inside CI store Jobs MUST remain reserved',
    )
    assert.equal(
      isRegisteredLedgerFile(path.join(realLower, 'ledger.json')),
      false,
      'Jobs ledger registration MUST NOT bleed into sibling jobs',
    )
    assert.equal(
      isReservedLedgerFile(realLower, 'ledger.json', { storageRoot: realParent, projectRoot: realParent }),
      false,
      'Jobs sealed witness / reservation MUST NOT bleed into sibling jobs',
    )
    assert.equal(
      adapterLower.blobs.readText('ledger.json'),
      'public-blob-in-lower-jobs',
      'public blob ledger.json in jobs MUST remain readable after Jobs registers ledger.json!',
    )
  } finally {
    spyLstat.mock.restore()
  }
})

// =============================================================================
// 7. [OC R8 #7] Files-mode restore() must fail closed during a failed blob epoch
// =============================================================================

test('[OC R8 #7] files-mode restore() rejects stranded odd .blobs-tx.epoch with WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION and never writes the graph', async t => {
  const ws = createTempWorkspace(t, 'opencode-r8-7-')
  const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(async () => { try { await adapter.close() } catch {} })

  const ledger = adapter.openLedger({ ...genericLedgerOptions, fileName: 'restore-epoch.json' })
  const doc1 = ledger.compareAndSwap(0, () => ({ revision: 1, value: 'committed-v1' }))
  assert.equal(ledger.inspect().presence.state, 'READY')

  // Remove the graph file (BOTH_GRAPHS_LOST) and capture the expected witness checksum
  // while the epoch is still clean, THEN plant stranded odd `.blobs-tx.epoch` (rollback_failed).
  const graphPath = path.join(ws.directory, 'restore-epoch.json')
  fs.unlinkSync(graphPath)
  const plan = ledger.recoveryPlan()
  assert.equal(plan.state, 'BOTH_GRAPHS_LOST')
  assert.equal(plan.canRestore, true)

  const epochPath = path.join(ws.directory, '.blobs-tx.epoch')
  fs.writeFileSync(
    epochPath,
    JSON.stringify({ seq: 3, state: 'rollback_failed', txId: 'failed-tx-3' }) + '\n',
    { mode: 0o600 },
  )

  // Verify blobs.list(), inspect(), recoveryPlan(), and restore() ALL fail closed during odd epoch (Pi R10 #2)
  assert.throws(() => adapter.blobs.list(''), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.throws(() => ledger.inspect(), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.throws(() => ledger.recoveryPlan(), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.throws(
    () => ledger.restore(plan.expectedWitnessChecksum),
    { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
  )
  assert.equal(fs.existsSync(graphPath), false, 'restore() MUST NOT write graph during failed blob epoch')
  assert.equal(readBlobsTxEpoch(ws.directory).seq, 3, 'failed odd epoch MUST remain untouched at 3')
  assert.equal(readBlobsTxEpoch(ws.directory).state, 'rollback_failed')

  // Once epoch is cleanly repaired to even 4, inspect sees BOTH_GRAPHS_LOST and restore() succeeds cleanly!
  fs.writeFileSync(
    epochPath,
    JSON.stringify({ seq: 4, txId: 'repaired-tx-4' }) + '\n',
    { mode: 0o600 },
  )
  assert.equal(ledger.inspect().presence.state, 'BOTH_GRAPHS_LOST', 'graph MUST NOT have become READY during failed epoch')
  const restored = ledger.restore(plan.expectedWitnessChecksum)
  assert.equal(restored.restored, true)
  assert.equal(restored.revision, 1)
  assert.deepEqual(ledger.read(), doc1)
  assert.equal(readBlobsTxEpoch(ws.directory).seq % 2, 0)

  // Also verify if graph IS present (READY) while epoch is odd 5, restore() still fails closed!
  fs.writeFileSync(
    epochPath,
    JSON.stringify({ seq: 5, state: 'rollback_failed', txId: 'failed-tx-5' }) + '\n',
    { mode: 0o600 },
  )
  assert.throws(
    () => ledger.restore(plan.expectedWitnessChecksum),
    { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
  )
})

// =============================================================================
// 8. [OC R8 #8] Public Host Protocol host.storage.close() must remain retryable
//    after rejecting during journal.tx()
// =============================================================================

test('[OC R8 #8] host.storage.close() called during journal.tx() rejects and remains retryable after tx completes (files and sqlite)', async t => {
  for (const mode of ['files', 'sqlite']) {
    const ws = createTempWorkspace(t, `opencode-r8-8-${mode}-`)
    const host = createOpencodeHost({ ...ws, storageFormat: mode })
    const journal = host.storage.openJournal()

    let closeInTx = null
    journal.tx(() => {
      journal.setOwner('scope-host', 'owner-a', 1)
      closeInTx = host.storage.close()
      journal.setOwner('scope-host', 'owner-b', 2)
    })

    await assert.rejects(closeInTx, { code: 'FLOW_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    // Journal stayed healthy during tx and committed cleanly
    assert.equal(journal.getOwner('scope-host')?.owner, 'owner-b')

    // Retrying host.storage.close() MUST NOT return the cached rejected promise!
    const retryPromise = host.storage.close()
    await retryPromise
    assert.throws(() => journal.getOwner('scope-host'), { code: 'FLOW_JOURNAL_CLOSED' })

    // Repeat close after success returns the same resolved promise idempotently
    assert.equal(host.storage.close(), retryPromise)
    await host.storage.close()
  }
})

// =============================================================================
// 9. [OC R8 #9] Files-mode (and SQLite-mode) journals/ledgers opened during
//    shutdown must fail closed and never escape cleanup
// =============================================================================

test('[OC R8 #9] calling openJournal()/openLedger() during close() fails with WORKFLOW_STORAGE_CLOSED so no handle escapes shutdown', async t => {
  for (const mode of ['files', 'sqlite']) {
    const ws = createTempWorkspace(t, `opencode-r8-9-${mode}-`)
    const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: mode })
    const j1 = adapter.openJournal()
    j1.setOwner('scope-close', 'before-close', 1)

    // Initiate close() without awaiting yet
    const closePromise = adapter.close()

    // Immediately calling handle factories MUST fail closed with WORKFLOW_STORAGE_CLOSED!
    assert.throws(() => adapter.openJournal(), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.openLedger(genericLedgerOptions), { code: 'WORKFLOW_STORAGE_CLOSED' })
    await assert.rejects(() => adapter.acquireLease('workflow'), { code: 'WORKFLOW_STORAGE_CLOSED' })

    await closePromise
    await adapter.close()

    assert.throws(() => j1.getInvocation('missing'), { code: 'FLOW_JOURNAL_CLOSED' })
    assert.throws(() => adapter.openJournal(), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.openLedger(genericLedgerOptions), { code: 'WORKFLOW_STORAGE_CLOSED' })
  }

  // Also test async journal close suspension + retryable failure resets `closing` cleanly!
  const wsAsync = createTempWorkspace(t, 'opencode-r8-9-async-')
  const adapterAsync = createOpencodeStorageAdapter({ ...wsAsync, storageFormat: 'files' })
  const jAsync = adapterAsync.openJournal()
  const origClose = jAsync.close.bind(jAsync)
  let releaseClose
  let failOnce = true
  jAsync.close = () => new Promise((resolve, reject) => {
    releaseClose = () => {
      if (failOnce) {
        failOnce = false
        reject(Object.assign(new Error('TRANSIENT_CLOSE_BUSY'), { code: 'EBUSY' }))
      } else {
        resolve(origClose())
      }
    }
  })

  const firstClose = adapterAsync.close()
  // While suspended in close(), openJournal() MUST be blocked!
  assert.throws(() => adapterAsync.openJournal(), { code: 'WORKFLOW_STORAGE_CLOSED' })
  releaseClose()
  await assert.rejects(firstClose, { code: 'EBUSY' })

  // Because close() failed retryably with unclosed resources, retry succeeds cleanly!
  const secondClose = adapterAsync.close()
  assert.throws(() => adapterAsync.openJournal(), { code: 'WORKFLOW_STORAGE_CLOSED' })
  releaseClose()
  await secondClose
  assert.throws(() => jAsync.getInvocation('missing'), { code: 'FLOW_JOURNAL_CLOSED' })
})

// =============================================================================
// 10. [DSH R11 #6] Nested rollback hard-link inode sharing (nlink === 2 / 3)
// =============================================================================

test('[DSH R11 #6] nested tx() aborts preserve shared hard-link inode identity (nlink === 2 and nlink === 3)', t => {
  if (process.platform === 'win32') return

  const dir = mkTempDir(t, 'opencode-r8-10-nested-hl-')
  const blobs = createOpencodeBlobStore({ directory: dir }, null)

  // (a) Outer modifies `a.txt`, inner modifies `b.txt` and aborts (caught), outer aborts!
  const pathA = path.join(dir, 'a.txt')
  const pathB = path.join(dir, 'b.txt')
  fs.writeFileSync(pathA, 'SHARED-NESTED-V0', { mode: 0o640 })
  fs.chmodSync(pathA, 0o640)
  fs.linkSync(pathA, pathB)
  assert.equal(fs.lstatSync(pathA, { bigint: true }).nlink, 2n)

  assert.throws(() => {
    blobs.tx(() => {
      blobs.writeBytes('a.txt', Buffer.from('OUTER-MOD-A'))
      try {
        blobs.tx(() => {
          blobs.writeBytes('b.txt', Buffer.from('INNER-MOD-B'))
          throw new Error('INNER_ABORT_HL')
        })
      } catch (err) {
        assert.equal(err.message, 'INNER_ABORT_HL')
      }
      assert.equal(blobs.readText('b.txt'), 'SHARED-NESTED-V0')
      throw new Error('OUTER_ABORT_HL')
    })
  }, /OUTER_ABORT_HL/)

  const stA1 = fs.lstatSync(pathA, { bigint: true })
  const stB1 = fs.lstatSync(pathB, { bigint: true })
  assert.equal(stA1.dev, stB1.dev)
  assert.equal(stA1.ino, stB1.ino, 'a.txt and b.txt MUST share ONE inode after nested inner+outer aborts!')
  assert.equal(stA1.nlink, 2n)
  assert.equal(stB1.nlink, 2n)
  assert.equal(Number(stA1.mode & 0o7777n), 0o640)
  assert.equal(blobs.readText('a.txt'), 'SHARED-NESTED-V0')
  assert.equal(blobs.readText('b.txt'), 'SHARED-NESTED-V0')

  // (b) Delete variant: outer deletes `a.txt`, inner deletes `b.txt` and aborts (caught), outer aborts!
  assert.throws(() => {
    blobs.tx(() => {
      blobs.delete('a.txt')
      try {
        blobs.tx(() => {
          blobs.delete('b.txt')
          throw new Error('INNER_DEL_ABORT')
        })
      } catch (err) {
        assert.equal(err.message, 'INNER_DEL_ABORT')
      }
      throw new Error('OUTER_DEL_ABORT')
    })
  }, /OUTER_DEL_ABORT/)

  const stA2 = fs.lstatSync(pathA, { bigint: true })
  const stB2 = fs.lstatSync(pathB, { bigint: true })
  assert.equal(stA2.ino, stB2.ino, 'deleted hard links must relink onto one shared inode across nested aborts')
  assert.equal(stA2.nlink, 2n)
  assert.equal(blobs.readText('a.txt'), 'SHARED-NESTED-V0')
  assert.equal(blobs.readText('b.txt'), 'SHARED-NESTED-V0')

  // (c) Re-mutation after inner abort: outer modifies a, inner modifies b & aborts, outer THEN modifies b, outer aborts!
  assert.throws(() => {
    blobs.tx(() => {
      blobs.writeBytes('a.txt', Buffer.from('OUTER-A-2'))
      try {
        blobs.tx(() => {
          blobs.writeBytes('b.txt', Buffer.from('INNER-B-2'))
          throw new Error('INNER_REMUT_ABORT')
        })
      } catch (err) {
        assert.equal(err.message, 'INNER_REMUT_ABORT')
      }
      blobs.writeBytes('b.txt', Buffer.from('OUTER-B-2'))
      throw new Error('OUTER_REMUT_ABORT')
    })
  }, /OUTER_REMUT_ABORT/)

  const stA3 = fs.lstatSync(pathA, { bigint: true })
  const stB3 = fs.lstatSync(pathB, { bigint: true })
  assert.equal(stA3.ino, stB3.ino, 'a and b must still share one inode even when outer re-mutates b after inner abort')
  assert.equal(stA3.nlink, 2n)

  // (d) 3-way hard links: outer modifies a, inner modifies b & c and aborts (caught), outer aborts -> nlink === 3n!
  const pathC = path.join(dir, 'c.txt')
  fs.linkSync(pathA, pathC)
  assert.equal(fs.lstatSync(pathA, { bigint: true }).nlink, 3n)

  assert.throws(() => {
    blobs.tx(() => {
      blobs.writeBytes('a.txt', Buffer.from('OUTER-3-A'))
      try {
        blobs.tx(() => {
          blobs.writeBytes('b.txt', Buffer.from('INNER-3-B'))
          blobs.writeBytes('c.txt', Buffer.from('INNER-3-C'))
          throw new Error('INNER_3WAY_ABORT')
        })
      } catch (err) {
        assert.equal(err.message, 'INNER_3WAY_ABORT')
      }
      throw new Error('OUTER_3WAY_ABORT')
    })
  }, /OUTER_3WAY_ABORT/)

  const stA4 = fs.lstatSync(pathA, { bigint: true })
  const stB4 = fs.lstatSync(pathB, { bigint: true })
  const stC4 = fs.lstatSync(pathC, { bigint: true })
  assert.equal(stA4.ino, stB4.ino)
  assert.equal(stB4.ino, stC4.ino)
  assert.equal(stA4.nlink, 3n)
  assert.equal(blobs.readText('a.txt'), 'SHARED-NESTED-V0')
  assert.equal(blobs.readText('b.txt'), 'SHARED-NESTED-V0')
  assert.equal(blobs.readText('c.txt'), 'SHARED-NESTED-V0')
})

function sealWitnessDoc(payload) {
  const body = { ...payload }
  delete body.checksum
  return { ...body, checksum: digest(body) }
}

function mockCaseInsensitiveParent(t, parentDir) {
  const origLstat = fs.lstatSync
  const origReaddir = fs.readdirSync
  return t.mock.method(fs, 'lstatSync', (p, opts) => {
    const s = String(p)
    if (path.dirname(s) === parentDir) {
      try {
        const direct = origLstat(p, opts)
        if (direct !== undefined) return direct
      } catch (err) {
        if (err?.code !== 'ENOENT') throw err
      }
      const wanted = path.basename(s).toLowerCase()
      const hit = origReaddir(parentDir).find(e => e.toLowerCase() === wanted)
      if (hit) return origLstat(path.join(parentDir, hit), opts)
    }
    return origLstat(p, opts)
  })
}

// =============================================================================
// 11. [Pi R8 #1] inspect() must NEVER delete a legacy witness proving the live
//     graph & recoveryPlan() must NEVER propose downgrading rev-2 -> rev-1
// =============================================================================

test('[Pi R8 #1] inspect() preserves higher-rev legacy witness proving live rev-2 graph and recoveryPlan() never proposes downgrading to canonical rev-1', t => {
  const base = mkTempDir(t, 'opencode-pi-r8-1-')
  const mixedRoot = path.join(base, 'MixedRoot')
  const mixedDir = path.join(mixedRoot, 'WorkDir')
  fs.mkdirSync(mixedDir, { recursive: true })
  mockCaseInsensitiveParent(t, mixedRoot)

  const makeStore = (extra = {}) => new TrackedGraphStore({
    projectRoot: mixedRoot,
    directory: mixedDir,
    fileName: 'ledger.json',
    platform: 'win32',
    codec: null,
    validator: genericLedgerOptions.validate,
    updateValidator: genericLedgerOptions.validateUpdate,
    ...extra,
  })

  const store = makeStore()
  const doc1 = { revision: 1, value: 'canonical-rev-1' }
  const doc2 = { revision: 2, value: 'legacy-rev-2-live' }
  store.compareAndSwap(0, () => doc1)
  const canonicalRev1 = store.witness.read()
  assert.equal(canonicalRev1.committed.revision, 1)

  // Plant live rev-2 graph + valid legacy rev-2 COMMITTED witness while canonical stays at rev 1
  const legacyBinding = legacyWitnessBinding(mixedRoot, path.join(mixedRoot, 'WORKDIR'), 'ledger.json')
  assert.notEqual(legacyBinding, store.binding)
  const legacyDir = path.join(mixedRoot, '.opencode', 'workflow-witnesses-v1', legacyBinding)
  fs.mkdirSync(legacyDir, { recursive: true, mode: 0o700 })
  const legacyRev2 = sealWitnessDoc({
    revision: 4,
    binding: legacyBinding,
    digestVersion: 2,
    phase: 'COMMITTED',
    committed: doc2,
    candidateChecksum: digest(doc2),
  })
  const legacyWitnessFile = path.join(legacyDir, 'witness.json')
  fs.writeFileSync(legacyWitnessFile, JSON.stringify(legacyRev2) + '\n', { mode: 0o600 })
  fs.writeFileSync(path.join(mixedDir, 'ledger.json'), JSON.stringify(doc2) + '\n', { mode: 0o600 })

  // (a) inspect() MUST report READY at rev 2, NEVER delete legacyRev2, and recoveryPlan() MUST NOT downgrade to rev 1
  const inspected = store.inspect()
  assert.equal(inspected.presence.state, 'READY')
  assert.equal(inspected.presence.revision, 2)
  assert.equal(inspected.presence.witnessChecksum, legacyRev2.checksum)
  assert.equal(fs.existsSync(legacyWitnessFile), true, 'legacy rev-2 witness proving live graph MUST survive inspect()')

  const plan = store.recoveryPlan(inspected)
  assert.equal(plan.recoveryRequired, false)
  assert.equal(plan.restoreRevision, 2)
  assert.equal(plan.expectedWitnessChecksum, legacyRev2.checksum)
  assert.throws(
    () => store.restore(canonicalRev1.checksum),
    { code: 'GRAPH_RECOVERY_WITNESS_CHANGED' },
    'restore() MUST reject stale canonical rev-1 checksum when rev-2 legacy witness exists',
  )

  // (b) If live graph is then deleted, inspect()/recoveryPlan() MUST recover rev 2 (NEVER rev 1)!
  fs.unlinkSync(path.join(mixedDir, 'ledger.json'))
  const lostInspect = store.inspect()
  assert.equal(lostInspect.presence.state, 'BOTH_GRAPHS_LOST')
  assert.equal(lostInspect.presence.lastRevision, 2)
  const lostPlan = store.recoveryPlan(lostInspect)
  assert.equal(lostPlan.canRestore, true)
  assert.equal(lostPlan.restoreRevision, 2)
  assert.equal(lostPlan.expectedWitnessChecksum, legacyRev2.checksum)
  assert.equal(fs.existsSync(legacyWitnessFile), true)
  const restored = store.restore(legacyRev2.checksum)
  assert.equal(restored.restored, true)
  assert.equal(restored.revision, 2)
  assert.deepEqual(store.read(), doc2)

  // (c) Also verify a PREPARED legacy rev-2 witness + canonical rev-1 + live rev-2 graph on readOnly inspect()
  const legacyPrep2 = sealWitnessDoc({
    revision: 3,
    binding: legacyBinding,
    digestVersion: 2,
    phase: 'PREPARED',
    committed: doc1,
    candidateChecksum: digest(doc2),
  })
  fs.writeFileSync(legacyWitnessFile, JSON.stringify(legacyPrep2) + '\n', { mode: 0o600 })
  const roStore = makeStore({ readOnly: true })
  const prepInspect = roStore.inspect()
  assert.equal(prepInspect.presence.state, 'COMMIT_REQUIRES_RECONCILIATION')
  assert.equal(roStore.recoveryPlan(prepInspect).canRestore, false)
  assert.equal(fs.existsSync(legacyWitnessFile), true)
})

// =============================================================================
// 12. [Pi R8 #3] openWorkflowStorage({ readOnly: true }) & read-only adapter
//     never create dirs/files/SQLite and never share a cached writable handle
// =============================================================================

test('[Pi R8 #3] openWorkflowStorage({ readOnly: true }) leaves absent/empty dirs untouched, opens SQLite read-only, and never returns a cached writer', async t => {
  const base = mkTempDir(t, 'opencode-pi-r8-3-')
  const projectRoot = path.join(base, 'project')
  fs.mkdirSync(projectRoot, { recursive: true })

  // (a) Absent directory: MUST NOT mkdirSync or create anything
  const absentDir = path.join(projectRoot, '.opencode', 'workflows', 'never-created')
  assert.equal(openWorkflowStorage({ projectRoot, directory: absentDir, readOnly: true }), null)
  assert.equal(fs.existsSync(absentDir), false, 'readOnly open MUST NOT create absent directory')
  assert.throws(
    () => openWorkflowStorage({ projectRoot, directory: absentDir, storageFormat: 'sqlite', readOnly: true }),
    { code: 'WORKFLOW_STORAGE_DATABASE_MISSING' },
  )
  assert.equal(fs.existsSync(absentDir), false)

  // (b) Existing empty directory: MUST NOT create workflow.sqlite, markers, or locks
  const emptyDir = path.join(projectRoot, 'empty-dir')
  fs.mkdirSync(emptyDir, { recursive: true })
  assert.equal(openWorkflowStorage({ projectRoot, directory: emptyDir, readOnly: true }), null)
  assert.equal(openWorkflowStorage({ projectRoot, directory: emptyDir, storageFormat: 'files', readOnly: true }), null)
  assert.throws(
    () => openWorkflowStorage({ projectRoot, directory: emptyDir, storageFormat: 'sqlite', readOnly: true }),
    { code: 'WORKFLOW_STORAGE_DATABASE_MISSING' },
  )
  assert.deepEqual(fs.readdirSync(emptyDir), [], 'readOnly open MUST NOT create any file in an empty dir')

  // (c) Existing SQLite DB with LIVE writer handle open: readOnly MUST return an isolated RO handle
  const sqliteDir = path.join(projectRoot, 'sqlite-store')
  fs.mkdirSync(sqliteDir, { recursive: true })
  const writer = openWorkflowStorage({ projectRoot, directory: sqliteDir })
  assert.ok(writer)
  t.after(() => { try { writer.close() } catch {} })
  writer.db.put('hello.txt', Buffer.from('v1'))

  const reader = openWorkflowStorage({ projectRoot, directory: sqliteDir, readOnly: true })
  assert.ok(reader)
  assert.notEqual(reader, writer, 'readOnly open MUST NEVER return a cached writable instance')
  assert.equal(reader.readOnly, true)
  assert.equal(reader.db.readOnly, true)
  assert.equal(reader.db.read('hello.txt').toString('utf8'), 'v1')
  assert.throws(() => reader.db.put('hello.txt', Buffer.from('tamper')), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
  assert.throws(() => reader.backup(), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
  reader.close()
  // Closing read-only handle MUST NOT close the live writer!
  writer.db.put('hello.txt', Buffer.from('v2'))
  assert.equal(writer.db.read('hello.txt').toString('utf8'), 'v2')
  writer.close()

  // (d) Opening readOnly FIRST must NOT pollute the writer cache!
  const readerFirst = openWorkflowStorage({ projectRoot, directory: sqliteDir, readOnly: true })
  const writerSecond = openWorkflowStorage({ projectRoot, directory: sqliteDir })
  try {
    assert.notEqual(readerFirst, writerSecond)
    assert.equal(readerFirst.readOnly, true)
    assert.notEqual(writerSecond.readOnly, true)
    writerSecond.db.put('hello.txt', Buffer.from('v3'))
    assert.equal(readerFirst.db.read('hello.txt').toString('utf8'), 'v3')
  } finally {
    readerFirst.close()
    writerSecond.close()
  }

  // (e) createOpencodeStorageAdapter({ readOnly: true }) blocks mutations in both sqlite and files modes
  const roSqliteAdapter = createOpencodeStorageAdapter({
    projectRoot,
    storageRoot: projectRoot,
    directory: sqliteDir,
    readOnly: true,
  })
  try {
    assert.equal(roSqliteAdapter.blobs.readText('hello.txt'), 'v3')
    assert.throws(() => roSqliteAdapter.blobs.writeBytes('x.txt', Buffer.from('no')), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    assert.throws(() => roSqliteAdapter.blobs.delete('hello.txt'), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    assert.throws(() => roSqliteAdapter.blobs.tx(() => {}), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    assert.throws(() => roSqliteAdapter.openJournal(), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    await assert.rejects(() => roSqliteAdapter.acquireLease('workflow'), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    assert.throws(() => roSqliteAdapter.admitRelease({ current: '1.0.0' }), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
  } finally {
    await roSqliteAdapter.close()
  }

  const filesDir = path.join(projectRoot, 'files-ro-store')
  fs.mkdirSync(filesDir, { recursive: true })
  fs.writeFileSync(path.join(filesDir, 'note.txt'), 'readonly-note')
  const roFilesAdapter = createOpencodeStorageAdapter({
    projectRoot,
    storageRoot: projectRoot,
    directory: filesDir,
    storageFormat: 'files',
    readOnly: true,
  })
  try {
    assert.equal(roFilesAdapter.blobs.readText('note.txt'), 'readonly-note')
    assert.throws(() => roFilesAdapter.blobs.writeBytes('note.txt', Buffer.from('x')), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    assert.throws(() => roFilesAdapter.blobs.delete('note.txt'), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    assert.throws(() => roFilesAdapter.blobs.tx(() => {}), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    assert.throws(() => roFilesAdapter.openJournal(), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    // Read-only files adapter MUST NOT create .workflow-format-v1 or .blobs-tx.lock.rw!
    assert.deepEqual(fs.readdirSync(filesDir), ['note.txt'])
  } finally {
    await roFilesAdapter.close()
  }
})

// =============================================================================
// 13. [Pi R8 #4] Read-only TrackedGraphStore never rewrites witness, never
//     creates witness dirs, and rejects restore/CAS/writeWitness
// =============================================================================

test('[Pi R8 #4] read-only TrackedGraphStore never creates/mutates/promotes witnesses on inspect() and rejects restore()/compareAndSwap()/writeWitness()', async t => {
  const ws = createTempWorkspace(t, 'opencode-pi-r8-4-')

  // (a) Absent witness dir: read-only TrackedGraphStore MUST NOT create witness dir
  const roFresh = new TrackedGraphStore({
    projectRoot: ws.projectRoot,
    directory: ws.directory,
    fileName: 'fresh.json',
    readOnly: true,
    codec: null,
    validator: genericLedgerOptions.validate,
    updateValidator: genericLedgerOptions.validateUpdate,
  })
  assert.equal(roFresh.readOnly, true)
  assert.equal(roFresh.witness.readOnly, true)
  assert.equal(fs.existsSync(roFresh.witness.directory), false, 'readOnly constructor MUST NOT create witness dir')
  assert.equal(roFresh.inspect().presence.state, 'NEVER_CREATED')
  assert.equal(fs.existsSync(roFresh.witness.directory), false, 'readOnly inspect() MUST NOT create witness dir')
  assert.throws(() => roFresh.compareAndSwap(0, () => ({ revision: 1 })), { code: 'READ_ONLY_TRANSACTION_STORE' })
  assert.throws(() => roFresh.compareAndSwapPrepared(0, () => ({ revision: 1 })), { code: 'READ_ONLY_TRANSACTION_STORE' })
  assert.throws(() => roFresh.writeWitness(null, 'PREPARED', null, 'a'.repeat(64)), { code: 'READ_ONLY_TRANSACTION_STORE' })
  assert.throws(() => roFresh.restore('a'.repeat(64)), { code: 'READ_ONLY_TRANSACTION_STORE' })

  // (b) PREPARED witness matching live rev-1 graph (plus missing scope.json):
  //     read-only inspect() MUST NOT promote witness or write scope.json!
  const doc1 = { revision: 1, value: 'prepared-only' }
  const rw = new TrackedGraphStore({
    projectRoot: ws.projectRoot,
    directory: ws.directory,
    fileName: 'ledger.json',
    codec: null,
    validator: genericLedgerOptions.validate,
    updateValidator: genericLedgerOptions.validateUpdate,
  })
  rw.writeWitness(null, 'PREPARED', null, digest(doc1))
  fs.writeFileSync(path.join(ws.directory, 'ledger.json'), JSON.stringify(doc1) + '\n', { mode: 0o600 })
  const scopePath = path.join(rw.witness.directory, 'scope.json')
  try { fs.unlinkSync(scopePath) } catch {}
  const witnessBefore = fs.readFileSync(rw.witness.file, 'utf8')

  const ro = new TrackedGraphStore({
    projectRoot: ws.projectRoot,
    directory: ws.directory,
    fileName: 'ledger.json',
    readOnly: true,
    codec: null,
    validator: genericLedgerOptions.validate,
    updateValidator: genericLedgerOptions.validateUpdate,
  })
  const obs = ro.inspect()
  assert.equal(obs.presence.state, 'COMMIT_REQUIRES_RECONCILIATION')
  assert.equal(fs.readFileSync(rw.witness.file, 'utf8'), witnessBefore, 'readOnly inspect() MUST NOT promote PREPARED witness')
  assert.equal(fs.existsSync(scopePath), false, 'readOnly inspect() MUST NOT backfill scope.json')

  // Now commit cleanly with rw, then verify ro.restore() STILL throws READ_ONLY_TRANSACTION_STORE
  const committed = rw.inspect()
  assert.equal(committed.presence.state, 'READY')
  fs.unlinkSync(path.join(ws.directory, 'ledger.json'))
  const roPlan = ro.recoveryPlan()
  assert.equal(roPlan.canRestore, true)
  assert.throws(() => ro.restore(roPlan.expectedWitnessChecksum), { code: 'READ_ONLY_TRANSACTION_STORE' })
  assert.equal(fs.existsSync(path.join(ws.directory, 'ledger.json')), false)

  // (c) Also verify SQLite readOnly storage adapter's openLedger enforces read-only restore/CAS
  const wsSql = createTempWorkspace(t, 'opencode-pi-r8-4-sql-')
  const rwAdapter = createOpencodeStorageAdapter({ ...wsSql, storageFormat: 'sqlite' })
  const sqlLedgerRw = rwAdapter.openLedger({ ...genericLedgerOptions, fileName: 'ledger.json' })
  sqlLedgerRw.compareAndSwap(0, () => ({ revision: 1, value: 'sql-v1' }))
  const sqlPlan = sqlLedgerRw.recoveryPlan()
  sqlLedgerRw.close()
  await rwAdapter.close()

  const roAdapter = createOpencodeStorageAdapter({ ...wsSql, storageFormat: 'sqlite', readOnly: true })
  try {
    const sqlLedgerRo = roAdapter.openLedger({ ...genericLedgerOptions, fileName: 'ledger.json' })
    assert.equal(sqlLedgerRo.readOnly, true)
    assert.equal(sqlLedgerRo.inspect().presence.state, 'READY')
    assert.throws(() => sqlLedgerRo.compareAndSwap(1, () => ({ revision: 2 })), { code: 'READ_ONLY_TRANSACTION_STORE' })
    assert.throws(() => sqlLedgerRo.restore(sqlPlan.expectedWitnessChecksum), { code: 'READ_ONLY_TRANSACTION_STORE' })
    sqlLedgerRo.close()
  } finally {
    await roAdapter.close()
  }
})

// =============================================================================
// 14. [Pi R8 #5] Files-mode restore() quarantines displaced damaged ledger
//     OUTSIDE public blob namespace & reserves damaged-graph-* keys
// =============================================================================

test('[Pi R8 #5] files-mode restore() quarantines displaced damaged ledger outside public blobs and hides/rejects damaged-graph-* keys', async t => {
  const ws = createTempWorkspace(t, 'opencode-pi-r8-5-')
  const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(async () => { try { await adapter.close() } catch {} })

  const ledger = adapter.openLedger({ ...genericLedgerOptions, fileName: 'ledger.json' })
  const doc1 = { revision: 1, value: 'healthy-rev-1' }
  ledger.compareAndSwap(0, () => doc1)

  // Corrupt ledger.json with sensitive private content
  const damagedPayload = '{CORRUPT_JSON "secret": "PRIVATE_LEDGER_SECRET_PI_R8_5"'
  fs.writeFileSync(path.join(ws.directory, 'ledger.json'), damagedPayload, { mode: 0o600 })
  const obs = ledger.inspect()
  assert.equal(obs.presence.state, 'INVALID_AFTER_COMMIT')
  const plan = ledger.recoveryPlan(obs)
  assert.equal(plan.canRestore, true)

  const res = ledger.restore(plan.expectedWitnessChecksum)
  assert.equal(res.restored, true)
  assert.equal(res.revision, 1)
  assert.ok(res.preservedDamagedFile, 'restore() must report quarantined damaged file path')
  assert.equal(fs.readFileSync(res.preservedDamagedFile, 'utf8'), damagedPayload)
  // Quarantined file MUST live OUTSIDE ws.directory (inside private witness quarantine dir)!
  assert.equal(
    pathContains(ws.directory, res.preservedDamagedFile),
    false,
    'displaced damaged ledger MUST be quarantined outside the public blob directory',
  )
  assert.ok(res.preservedDamagedFile.includes(`${path.sep}quarantine${path.sep}damaged-graph-`))
  assert.deepEqual(adapter.blobs.list(''), [], 'public blobs.list() MUST NOT expose quarantined damaged ledger')
  assert.equal(
    fs.readdirSync(ws.directory).some(name => name.includes('damaged-graph-')),
    false,
    'no damaged-graph-* file may remain inside public blob directory after restore()',
  )

  // Even if legacy/manual damaged-graph-* files exist directly in ws.directory, they MUST stay reserved & hidden!
  for (const reservedName of ['damaged-graph-legacy.json', '.damaged-graph-legacy.json']) {
    const reservedPath = path.join(ws.directory, reservedName)
    fs.writeFileSync(reservedPath, 'private-damaged-copy', { mode: 0o600 })
    assert.equal(isReservedLedgerFile(ws.directory, reservedName), true)
    assert.equal(adapter.blobs.list('').includes(reservedName), false)
    assert.throws(() => adapter.blobs.readBytes(reservedName), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.throws(() => adapter.blobs.writeBytes(reservedName, Buffer.from('x')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.throws(() => adapter.blobs.delete(reservedName), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.throws(() => adapter.blobs.stat(reservedName), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
  }
  assert.throws(
    () => adapter.openLedger({ ...genericLedgerOptions, fileName: 'damaged-graph-foo.json' }),
    { code: 'WORKFLOW_STORAGE_RESERVED_PATH' },
  )
  ledger.close()
})

// =============================================================================
// 15. [Pi R8 #8] Hard-link rollback scan descends into nested subdirectories
//     (sub/A + sub/keep/B) and preserves original (dev, ino) & nlink === 2
// =============================================================================

test('[Pi R8 #8] hard-link rollback scan descends into nested sub/keep/B when sub/A is overwritten or deleted in blobs.tx()', t => {
  if (process.platform === 'win32') return

  const dir = mkTempDir(t, 'opencode-pi-r8-8-')
  const blobs = createOpencodeBlobStore({ directory: dir }, null)

  fs.mkdirSync(path.join(dir, 'sub', 'keep'), { recursive: true })
  const pathA = path.join(dir, 'sub', 'A.txt')
  const pathB = path.join(dir, 'sub', 'keep', 'B.txt')
  fs.writeFileSync(pathA, 'NESTED-HARDLINK-CONTENT', { mode: 0o640 })
  fs.chmodSync(pathA, 0o640)
  fs.linkSync(pathA, pathB)
  const origStat = fs.lstatSync(pathA, { bigint: true })
  assert.equal(origStat.nlink, 2n)

  // (a) Overwrite sub/A.txt and abort -> must relink onto surviving sub/keep/B.txt inode!
  assert.throws(() => {
    blobs.tx(() => {
      blobs.writeBytes('sub/A.txt', Buffer.from('OVERWRITTEN-IN-TX'))
      throw new Error('ABORT_NESTED_OVERWRITE')
    })
  }, /ABORT_NESTED_OVERWRITE/)

  const afterOverwriteA = fs.lstatSync(pathA, { bigint: true })
  const afterOverwriteB = fs.lstatSync(pathB, { bigint: true })
  assert.equal(afterOverwriteA.dev, origStat.dev)
  assert.equal(afterOverwriteA.ino, origStat.ino, 'sub/A.txt MUST relink onto exact surviving sub/keep/B.txt inode')
  assert.equal(afterOverwriteB.ino, origStat.ino)
  assert.equal(afterOverwriteA.nlink, 2n)
  assert.equal(blobs.readText('sub/A.txt'), 'NESTED-HARDLINK-CONTENT')
  assert.equal(blobs.readText('sub/keep/B.txt'), 'NESTED-HARDLINK-CONTENT')

  // (b) Delete sub/A.txt and abort -> must also find sub/keep/B.txt and restore exact original inode!
  assert.throws(() => {
    blobs.tx(() => {
      blobs.delete('sub/A.txt')
      throw new Error('ABORT_NESTED_DELETE')
    })
  }, /ABORT_NESTED_DELETE/)

  const afterDeleteA = fs.lstatSync(pathA, { bigint: true })
  assert.equal(afterDeleteA.dev, origStat.dev)
  assert.equal(afterDeleteA.ino, origStat.ino, 'deleted sub/A.txt MUST relink onto surviving sub/keep/B.txt inode')
  assert.equal(afterDeleteA.nlink, 2n)
  assert.equal(blobs.readText('sub/A.txt'), 'NESTED-HARDLINK-CONTENT')
})

// =============================================================================
// 16. [Pi R8 #11] evidence.same('ledger', ...) enforces files-mode read fence,
//     fails closed on odd .blobs-tx.epoch, retries on seqlock transition
// =============================================================================

test('[Pi R8 #11] evidence.same("ledger", ...) fails closed on stranded odd .blobs-tx.epoch, retries on in-flight transition, and propagates manifest corruption', async t => {
  const ws = createTempWorkspace(t, 'opencode-pi-r8-11-')
  const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(async () => { try { await adapter.close() } catch {} })

  adapter.blobs.writeBytes('note.txt', Buffer.from('evidence-note'))
  const ledger = adapter.openLedger({ ...genericLedgerOptions, fileName: 'ledger.json' })
  ledger.compareAndSwap(0, () => ({ revision: 1, value: 'committed' }))

  assert.equal(adapter.evidence.same('ledger', 'note.txt', './note.txt'), true)
  assert.equal(adapter.evidence.same('ledger', 'ledger.json', 'ledger.json'), false)

  // (a) Stranded odd .blobs-tx.epoch MUST cause evidence.same() to fail closed (NOT return false!)
  const epochPath = path.join(ws.directory, '.blobs-tx.epoch')
  fs.writeFileSync(
    epochPath,
    JSON.stringify({ seq: 3, state: 'rollback_failed', txId: 'failed-ev-3' }) + '\n',
    { mode: 0o600 },
  )
  assert.throws(
    () => adapter.evidence.same('ledger', 'note.txt', 'note.txt'),
    { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
  )

  // Restore clean even epoch
  fs.writeFileSync(epochPath, JSON.stringify({ seq: 4, txId: 'clean-4' }) + '\n', { mode: 0o600 })
  assert.equal(adapter.evidence.same('ledger', 'note.txt', 'note.txt'), true)

  // (b) Read-only seqlock retry: simulate in-flight uncommitted reservation during epoch transition
  //     (even 4 -> even 6 across reads) -> evidence.same() retries and returns true (never false!)
  const roAdapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files', readOnly: true })
  t.after(async () => { try { await roAdapter.close() } catch {} })
  const manifestPath = path.join(ws.directory, '.workflow-ledgers.json')
  const resolvedEpochPath = path.resolve(epochPath)
  const resolvedManifestPath = path.resolve(manifestPath)
  const fdToPath = new Map()
  const origOpen = fs.openSync
  const origClose = fs.closeSync
  const origReadFile = fs.readFileSync
  let epochReads = 0
  const spyOpen = t.mock.method(fs, 'openSync', (p, ...rest) => {
    const fd = origOpen(p, ...rest)
    fdToPath.set(fd, path.resolve(String(p)))
    return fd
  })
  const spyClose = t.mock.method(fs, 'closeSync', fd => {
    fdToPath.delete(fd)
    return origClose(fd)
  })
  const spyRead = t.mock.method(fs, 'readFileSync', (target, ...rest) => {
    const key = typeof target === 'number'
      ? fdToPath.get(target)
      : (typeof target === 'string' ? path.resolve(target) : null)
    if (key === resolvedEpochPath) {
      epochReads++
      // 1st read (pre-check): even 4; 2nd read (post-check): even 6 -> forces retry!
      // 3rd & 4th reads (retry): stable even 6!
      const seq = epochReads === 1 ? 4 : 6
      return JSON.stringify({ seq, txId: `sim-${seq}` }) + '\n'
    }
    if (key === resolvedManifestPath && epochReads === 1) {
      // Transient uncommitted reservation visible during first attempt only!
      return JSON.stringify({ version: 1, ledgers: ['ledger.json', 'note.txt'] }) + '\n'
    }
    return origReadFile(target, ...rest)
  })
  try {
    assert.equal(
      roAdapter.evidence.same('ledger', 'note.txt', 'note.txt'),
      true,
      'seqlock retry must discard transient uncommitted reservation and return true',
    )
    assert.ok(epochReads >= 3, 'evidence.same() must have retried after epoch transition')
  } finally {
    spyRead.mock.restore()
    spyClose.mock.restore()
    spyOpen.mock.restore()
  }

  // (c) Corrupt .workflow-ledgers.json MUST propagate WORKFLOW_STORAGE_INVALID_LEDGER_MANIFEST (never swallow into false!)
  const origManifest = fs.readFileSync(manifestPath, 'utf8')
  fs.writeFileSync(manifestPath, '{BROKEN_MANIFEST', { mode: 0o600 })
  try {
    assert.throws(
      () => adapter.evidence.same('ledger', 'note.txt', 'note.txt'),
      { code: 'WORKFLOW_STORAGE_INVALID_LEDGER_MANIFEST' },
    )
  } finally {
    fs.writeFileSync(manifestPath, origManifest, { mode: 0o600 })
  }
  ledger.close()
})

// =============================================================================
// 17. [Pi R8 #12] pathContains / withinWorkspace distinguish case-sensitive
//     NTFS / APFS sibling directories (C:/Data/Jobs vs C:/Data/jobs)
// =============================================================================

test('[Pi R8 #12] pathContains and withinWorkspace never conflate case-sensitive NTFS/APFS siblings (Jobs vs jobs)', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem, POSIX umask, or uninitialized koffi mock (covered on ubuntu-latest & macos-latest)' : false }, async t => {
  const base = mkTempDir(t, 'opencode-pi-r8-12-')
  const dataDir = path.join(base, 'Data')
  const jobsUpper = path.join(dataDir, 'Jobs')
  const jobsLower = path.join(dataDir, 'jobs')
  fs.mkdirSync(jobsUpper, { recursive: true })
  fs.mkdirSync(jobsLower, { recursive: true })

  // (a) Real distinct case-sensitive sibling dirs on disk under BOTH win32 and darwin
  for (const plat of ['win32', 'darwin']) {
    assert.equal(pathContains(jobsUpper, jobsLower, plat), false)
    assert.equal(pathContains(jobsUpper, path.join(jobsLower, 'secret.txt'), plat), false)
    assert.equal(withinWorkspace(jobsUpper, jobsLower, plat), false)
    assert.equal(withinWorkspace(jobsUpper, path.join(jobsLower, 'secret.txt'), plat), false)
    assert.equal(pathContains(jobsUpper, path.join(jobsUpper, 'ok.txt'), plat), true)
    assert.equal(withinWorkspace(jobsUpper, path.join(jobsUpper, 'ok.txt'), plat), true)
  }

  // (b) Only Jobs exists inside CS parent (jobs absent) -> still NOT contained!
  fs.rmSync(jobsLower, { recursive: true, force: true })
  for (const plat of ['win32', 'darwin']) {
    assert.equal(pathContains(jobsUpper, path.join(jobsLower, 'missing.txt'), plat), false)
    assert.equal(withinWorkspace(jobsUpper, path.join(jobsLower, 'missing.txt'), plat), false)
  }

  // (c) Windows drive paths C:/Data/Jobs vs C:/Data/jobs with mocked NTFS CS vs CI (dev, ino)
  const mkDirStat = ino => ({
    dev: 7n,
    ino,
    isDirectory: () => true,
    isFile: () => false,
    isSymbolicLink: () => false,
  })
  const origLstat = fs.lstatSync
  const origStat = fs.statSync
  let sameInode = false
  const spyL = t.mock.method(fs, 'lstatSync', (p, opts) => {
    const s = String(p)
    if (s === 'C:\\Data\\Jobs') return mkDirStat(101n)
    if (s === 'C:\\Data\\jobs') return mkDirStat(sameInode ? 101n : 202n)
    return origLstat(p, opts)
  })
  const spyS = t.mock.method(fs, 'statSync', (p, opts) => {
    const s = String(p)
    if (s === 'C:\\Data\\Jobs') return mkDirStat(101n)
    if (s === 'C:\\Data\\jobs') return mkDirStat(sameInode ? 101n : 202n)
    return origStat(p, opts)
  })
  try {
    // Distinct (dev, ino) => CS NTFS siblings => MUST be false!
    assert.equal(pathContains('C:/Data/Jobs', 'C:/Data/jobs', 'win32'), false)
    assert.equal(pathContains('C:/Data/Jobs', 'C:/Data/jobs/file.txt', 'win32'), false)
    assert.equal(withinWorkspace('C:/Data/Jobs', 'C:/Data/jobs/file.txt', 'win32'), false)

    // Identical (dev, ino) => CI NTFS aliases => MUST be true!
    sameInode = true
    assert.equal(pathContains('C:/Data/Jobs', 'C:/Data/jobs/file.txt', 'win32'), true)
    assert.equal(withinWorkspace('C:/Data/Jobs', 'C:/Data/jobs/file.txt', 'win32'), true)
  } finally {
    spyL.mock.restore()
    spyS.mock.restore()
  }

  // (d) createOpencodeHost accepts distinct CS sibling storageRoot `Jobs` alongside projectRoot `jobs` on win32
  fs.mkdirSync(jobsLower, { recursive: true })
  const host = createOpencodeHost({
    projectRoot: jobsLower,
    storageRoot: jobsUpper,
    directory: path.join(jobsUpper, 'wf-1'),
    platform: 'win32',
    storageFormat: 'files',
  })
  await host.storage.close()
})

// =============================================================================
// 18. [Pi R8 #13] Transient EIO/EACCES/EPERM on Windows alternate-spelling
//     lstat propagates instead of silently changing durable storePathKey()
// =============================================================================

test('[Pi R8 #13] transient EIO/EACCES/EPERM on alternate-spelling lstat propagates out of isDirectoryCaseInsensitive and storePathKey()', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem, POSIX umask, or uninitialized koffi mock (covered on ubuntu-latest & macos-latest)' : false }, t => {
  const base = mkTempDir(t, 'opencode-pi-r8-13-')
  const populatedParent = path.join(base, 'Populated')
  const childJobs = path.join(populatedParent, 'Jobs')
  fs.mkdirSync(childJobs, { recursive: true })

  // Baseline: normal ENOENT on alternate spelling returns false and preserves case
  assert.equal(isDirectoryCaseInsensitive(populatedParent, { platform: 'win32' }), false)
  const baselineKey = storePathKey(childJobs, 'win32')
  assert.ok(baselineKey.endsWith('\\Jobs'), `expected CS key ending in \\Jobs, got ${baselineKey}`)

  // (a) Method 1 (populated dir): EIO / EACCES / EPERM on swapped child `jOBS` MUST throw!
  const origLstat = fs.lstatSync
  for (const code of ['EIO', 'EACCES', 'EPERM']) {
    const spy = t.mock.method(fs, 'lstatSync', (p, opts) => {
      if (path.basename(String(p)) === 'jOBS') {
        throw Object.assign(new Error(`injected ${code}`), { code })
      }
      return origLstat(p, opts)
    })
    try {
      assert.throws(() => isDirectoryCaseInsensitive(populatedParent, { platform: 'win32' }), { code })
      assert.throws(() => storePathKey(childJobs, 'win32'), { code })
    } finally {
      spy.mock.restore()
    }
  }

  // (b) Method 2 (empty dir probe): EIO on swapped `.UNITFLOW-PROBE-CASE-*` lstat MUST throw & clean up probe file!
  const emptyParent = path.join(base, 'EmptyParent')
  fs.mkdirSync(emptyParent, { recursive: true })
  const spyEmpty = t.mock.method(fs, 'lstatSync', (p, opts) => {
    const baseName = path.basename(String(p))
    if (path.dirname(String(p)) === emptyParent && baseName.startsWith('.UNITFLOW-PROBE-CASE-')) {
      throw Object.assign(new Error('injected EIO on swapped probe'), { code: 'EIO' })
    }
    return origLstat(p, opts)
  })
  try {
    assert.throws(() => isDirectoryCaseInsensitive(emptyParent, { platform: 'win32' }), { code: 'EIO' })
    assert.throws(() => storePathKey(path.join(emptyParent, 'Jobs'), 'win32'), { code: 'EIO' })
  } finally {
    spyEmpty.mock.restore()
  }
  assert.deepEqual(fs.readdirSync(emptyParent), [], 'probe file MUST be cleaned up even when swapped lstat throws EIO')
})
