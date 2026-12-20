// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { Worker } from 'node:worker_threads'
import { digest } from 'unitflow-core/graph'
import { createOpencodeStorageAdapter } from '../adapter/storage-adapter.mjs'
import { createOpencodeBlobStore } from '../adapter/blob-store.mjs'
import {
  TrackedGraphStore,
  legacyWitnessBinding,
  witnessBinding,
} from '../adapter/graph-presence.mjs'
import {
  WorkflowDatabase,
  reconcileStrandedRestoreHardLinks,
  sha256,
} from '../adapter/workflow-database.mjs'
import {
  admitWorkflowRelease,
  isReservedPhysicalStorageKey,
  legacyStorageBindings,
  openWorkflowStorage,
  storageBinding,
} from '../adapter/workflow-io.mjs'
import { backupWorkflow, restoreWorkflow } from '../adapter/workflow-backup.mjs'
import { SqliteFlowJournalStore } from '../adapter/sqlite-journal-store.mjs'
import {
  FileGraphStore,
  isRegisteredLedgerFile,
  isReservedLedgerFile,
  isReservedLedgerFileName,
  readBlobsTxEpoch,
} from '../platform/store.mjs'
import {
  isDirectoryCaseInsensitive,
  windowsLegacyPathVariants,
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

function createTempWorkspace(prefix) {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), prefix))
  const projectRoot = path.join(base, 'project')
  const directory = path.join(projectRoot, '.opencode', 'workflows', 'wf-r6')
  fs.mkdirSync(directory, { recursive: true })
  return {
    base,
    projectRoot,
    storageRoot: projectRoot,
    directory,
    cleanup() {
      fs.rmSync(base, { recursive: true, force: true })
    },
  }
}

const genericLedgerOptions = {
  codec: null,
  validate: doc => {
    if (!doc || typeof doc !== 'object' || !Number.isSafeInteger(doc.revision) || doc.revision < 1) {
      throw new Error('INVALID_GENERIC_DOC')
    }
  },
  validateUpdate: (prev, next) => {
    if (next.revision !== (prev?.revision ?? 0) + 1) {
      throw new Error('INVALID_GENERIC_REV')
    }
  },
}

function sealWitness(body) {
  return { ...body, checksum: digest(body) }
}

function stripOriginColumn(sqliteFile) {
  const raw = new DatabaseSync(sqliteFile)
  try {
    raw.exec('PRAGMA foreign_keys=OFF; BEGIN IMMEDIATE;')
    raw.exec(`
      CREATE TABLE files_old(
        name TEXT PRIMARY KEY,
        parent TEXT NOT NULL,
        doc INTEGER NOT NULL REFERENCES documents,
        generation INTEGER NOT NULL,
        updated INTEGER NOT NULL
      ) WITHOUT ROWID;
      INSERT INTO files_old(name, parent, doc, generation, updated)
        SELECT name, parent, doc, generation, updated FROM files;
      DROP TABLE files;
      ALTER TABLE files_old RENAME TO files;
      CREATE INDEX file_directory ON files(parent, name);
      CREATE INDEX files_doc ON files(doc);
    `)
    raw.exec('COMMIT; PRAGMA foreign_keys=ON;')
  } finally {
    raw.close()
  }
}

function runWorkerCode(code, workerData) {
  return new Promise((resolve, reject) => {
    const worker = new Worker(code, { eval: true, workerData })
    let message
    worker.once('message', v => { message = v })
    worker.once('error', reject)
    worker.once('exit', code => {
      if (code !== 0) reject(new Error(`Worker exited with ${code}`))
      else resolve(message)
    })
  })
}

function withMockedPlatform(value, fn) {
  const originalDesc = Object.getOwnPropertyDescriptor(process, 'platform')
  Object.defineProperty(process, 'platform', {
    value,
    configurable: true,
    enumerable: true,
  })
  try {
    return fn()
  } finally {
    if (originalDesc) Object.defineProperty(process, 'platform', originalDesc)
  }
}

// =============================================================================
// 1. [OC R6 P1 #1] Transient EIO reading live graph must NEVER authorize
//    legacy downgrade in inspect(), recoveryPlan(), or restore()
// =============================================================================

test('[OC R6 P1 #1] transient EIO/EBUSY/EMFILE/SQLite IOERR reading live graph or witness rethrows and NEVER triggers legacy downgrade', t => {
  const base = mkTempDir(t, 'opencode-r6-p1-1-')
  const mixedRoot = path.join(base, 'MixedRoot')
  const mixedDir = path.join(mixedRoot, 'Work')
  fs.mkdirSync(mixedDir, { recursive: true })

  const store = new TrackedGraphStore({
    projectRoot: mixedRoot,
    directory: mixedDir,
    fileName: 'dynamic-context.json',
    platform: 'win32',
    codec: null,
    validator: genericLedgerOptions.validate,
    updateValidator: genericLedgerOptions.validateUpdate,
  })

  // Commit rev-1 and archive a sealed rev-1 legacy witness copy
  const rev1 = store.compareAndSwap(0, () => ({ revision: 1, value: 'v1-old' }))
  const canonicalWitnessFile = path.join(mixedRoot, '.opencode', 'workflow-witnesses-v1', store.binding, 'witness.json')
  const legacyWitnessDir = path.join(mixedRoot, '.opencode', 'workflow-witnesses-v1', store.legacyBinding)
  assert.notEqual(store.binding, store.legacyBinding)
  const rev1Witness = sealWitness({
    revision: 2,
    binding: store.legacyBinding,
    digestVersion: 2,
    phase: 'COMMITTED',
    committed: rev1,
    candidateChecksum: digest(rev1),
  })

  // Advance live graph to rev-2
  const rev2 = store.compareAndSwap(1, prev => ({ revision: prev.revision + 1, value: 'v2-live' }))
  assert.equal(rev2.revision, 2)

  // Remove canonical witness.json and plant the stale rev-1 legacy witness alongside intact rev-2 live graph
  fs.unlinkSync(canonicalWitnessFile)
  fs.mkdirSync(legacyWitnessDir, { recursive: true })
  fs.writeFileSync(path.join(legacyWitnessDir, 'witness.json'), JSON.stringify(rev1Witness) + '\n', { mode: 0o600 })

  // Sanity check without EIO: rev-2 is intact -> COMMIT_WITNESS_MISSING, canRestore: false
  assert.equal(store.inspect().presence.state, 'COMMIT_WITNESS_MISSING')
  assert.equal(store.recoveryPlan().canRestore, false)
  assert.throws(() => store.restore(rev1Witness.checksum), { code: 'GRAPH_RECOVERY_WITNESS_CHANGED' })

  // Inject transient errors on live graph read: EIO, EBUSY, EMFILE, EACCES, ENOMEM, SQLITE_IOERR
  const transientErrors = [
    Object.assign(new Error('EIO: i/o error, read'), { code: 'EIO', errno: -5, syscall: 'read' }),
    Object.assign(new Error('EBUSY: resource busy'), { code: 'EBUSY' }),
    Object.assign(new Error('EMFILE: too many open files'), { code: 'EMFILE' }),
    Object.assign(new Error('EACCES: permission denied'), { code: 'EACCES' }),
    Object.assign(new Error('ENOMEM: out of memory'), { code: 'ENOMEM' }),
    Object.assign(new Error('disk I/O error'), { code: 'ERR_SQLITE_ERROR', errcode: 10 }),
  ]

  const origRawRead = store.raw.read.bind(store.raw)
  for (const injected of transientErrors) {
    store.raw.read = () => { throw injected }
    try {
      assert.throws(() => store.inspect(), err => err === injected, `inspect must rethrow ${injected.code}`)
      assert.throws(() => store.recoveryPlan(), err => err === injected, `recoveryPlan must rethrow ${injected.code}`)
      assert.throws(() => store.read(), err => err === injected, `read must rethrow ${injected.code}`)
      assert.throws(() => store.restore(rev1Witness.checksum), err => err === injected, `restore must rethrow ${injected.code}`)
    } finally {
      store.raw.read = origRawRead
    }
  }

  // Also test EIO injected ONLY on the second live-graph check inside restore() under lock!
  let readCallCount = 0
  store.raw.read = () => {
    readCallCount++
    if (readCallCount === 1) return null // pretend inspect saw BOTH_GRAPHS_LOST
    throw Object.assign(new Error('EIO on under-lock live check'), { code: 'EIO' })
  }
  try {
    assert.throws(() => store.restore(rev1Witness.checksum), { code: 'EIO' })
  } finally {
    store.raw.read = origRawRead
  }

  // Live graph MUST STILL be intact at rev-2 — never downgraded to rev-1!
  assert.deepEqual(JSON.parse(fs.readFileSync(store.file, 'utf8')), rev2)

  // Also test transient EIO reading the witness itself -> MUST rethrow EIO (never WITNESS_INVALID!)
  const origWitnessRead = store.witness.read.bind(store.witness)
  const witnessEio = Object.assign(new Error('EIO reading witness'), { code: 'EIO' })
  store.witness.read = () => { throw witnessEio }
  try {
    assert.throws(() => store.inspect(), err => err === witnessEio)
    assert.throws(() => store.recoveryPlan(), err => err === witnessEio)
  } finally {
    store.witness.read = origWitnessRead
  }

  // Contrast: genuine SyntaxError (corrupt JSON in graph file) STILL classifies as INVALID_AFTER_COMMIT
  const origBytes = fs.readFileSync(store.file)
  fs.writeFileSync(store.file, '{corrupt-json', { mode: 0o600 })
  try {
    const dmg = store.inspect()
    assert.equal(dmg.presence.state, 'INVALID_AFTER_COMMIT')
    assert.equal(dmg.presence.code, 'SyntaxError')
  } finally {
    fs.writeFileSync(store.file, origBytes, { mode: 0o600 })
  }
})

// =============================================================================
// 2. [OC R6 P1 #2 + Pi R5 #8, #9] Pre-origin SQLite witness read EIO aborts
//    migration cleanly; sealed default witness beats public copy sharing doc ID
// =============================================================================

test('[OC R6 P1 #2 + Pi R5 #8] EIO/SQLite error reading graph/witness during pre-origin migration aborts BEGIN IMMEDIATE cleanly instead of committing origin=public', async t => {
  const ws = createTempWorkspace('opencode-r6-p1-2-')
  let adapter = null
  t.after(async () => { try { if (adapter) await adapter.close() } finally { ws.cleanup() } })

  const storage1 = openWorkflowStorage({ ...ws, storageFormat: 'sqlite' })
  const doc = { revision: 1, value: 'legacy-default-state' }
  const stateBytes = Buffer.from(JSON.stringify(doc) + '\n')
  const defBinding = witnessBinding(ws.storageRoot, ws.directory, 'dynamic-context.json')
  const witnessDoc = sealWitness({
    revision: 2,
    binding: defBinding,
    digestVersion: 2,
    phase: 'COMMITTED',
    committed: doc,
    candidateChecksum: digest(doc),
  })
  const witnessBytes = Buffer.from(JSON.stringify(witnessDoc) + '\n')

  // Seed legacy default ledger rows PLUS a named ledger so classification MUST read graph/witness
  storage1.db.put('graph/state', stateBytes, { internal: true, origin: 'legacy_ledger', kind: 'graph' })
  storage1.db.put('graph/witness', witnessBytes, { internal: true, origin: 'legacy_ledger', kind: 'witness' })
  storage1.db.put('.workflow-ledger/named/audit.json/state', Buffer.from(JSON.stringify({ revision: 1, value: 'audit' }) + '\n'), {
    internal: true,
    origin: 'ledger',
    kind: 'graph',
  })
  storage1.close()

  const sqliteFile = path.join(ws.directory, 'workflow.sqlite')
  stripOriginColumn(sqliteFile)

  // Inject EIO on WorkflowDatabase.prototype.range during pre-origin migration
  const origRange = WorkflowDatabase.prototype.range
  const injectedEio = Object.assign(new Error('EIO reading graph/witness'), { code: 'EIO' })
  const spyRange = t.mock.method(WorkflowDatabase.prototype, 'range', function (row, ...rest) {
    if (row?.sha === sha256(witnessBytes)) {
      throw injectedEio
    }
    return origRange.call(this, row, ...rest)
  })
  try {
    assert.throws(() => openWorkflowStorage({ ...ws, storageFormat: 'sqlite' }), err => err === injectedEio)
  } finally {
    spyRange.mock.restore()
  }

  // Verify BEGIN IMMEDIATE rolled back completely: `origin` column MUST NOT have been committed!
  const checkRaw = new DatabaseSync(sqliteFile, { readOnly: true })
  try {
    const cols = checkRaw.prepare('PRAGMA main.table_info(files)').all().map(c => c.name)
    assert.equal(cols.includes('origin'), false, 'aborted migration MUST roll back ALTER TABLE files ADD COLUMN origin')
  } finally {
    checkRaw.close()
  }

  // Next healthy open MUST migrate cleanly and classify graph/state & graph/witness as legacy_ledger!
  adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  assert.equal(adapter._storage.db.info('graph/state')?.origin, 'legacy_ledger')
  assert.equal(adapter._storage.db.info('graph/witness')?.origin, 'legacy_ledger')
  const ledger = adapter.openLedger(genericLedgerOptions)
  assert.equal(ledger.inspect().presence.state, 'READY')
  assert.deepEqual(ledger.read(), doc)
})

test('[Pi R5 #9] genuine sealed default graph/witness classifies as legacy_ledger even when public copy.json shares its deduplicated doc ID', async t => {
  const ws = createTempWorkspace('opencode-r6-pi-r5-9-')
  let adapter = null
  t.after(async () => { try { if (adapter) await adapter.close() } finally { ws.cleanup() } })

  const storage1 = openWorkflowStorage({ ...ws, storageFormat: 'sqlite' })
  const doc = { revision: 1, value: 'sealed-default-with-public-copy' }
  const stateBytes = Buffer.from(JSON.stringify(doc) + '\n')
  const defBinding = witnessBinding(ws.storageRoot, ws.directory, 'dynamic-context.json')
  const witnessDoc = sealWitness({
    revision: 2,
    binding: defBinding,
    digestVersion: 2,
    phase: 'COMMITTED',
    committed: doc,
    candidateChecksum: digest(doc),
  })
  const witnessBytes = Buffer.from(JSON.stringify(witnessDoc) + '\n')

  storage1.db.put('graph/state', stateBytes, { internal: true, origin: 'legacy_ledger', kind: 'graph' })
  storage1.db.put('graph/witness', witnessBytes, { internal: true, origin: 'legacy_ledger', kind: 'witness' })
  // Public copies sharing the EXACT deduplicated `doc` IDs!
  storage1.db.put('copy.json', witnessBytes, { publicBlob: true })
  storage1.db.put('state-copy.json', stateBytes, { publicBlob: true })
  assert.equal(storage1.db.info('graph/witness').doc, storage1.db.info('copy.json').doc)
  assert.equal(storage1.db.info('graph/state').doc, storage1.db.info('state-copy.json').doc)
  const binding = storage1.binding
  storage1.close()

  stripOriginColumn(path.join(ws.directory, 'workflow.sqlite'))

  // Read-only inspection BEFORE migration MUST classify graph/witness & graph/state as legacy_ledger
  const roDb = new WorkflowDatabase(ws.directory, binding, {
    readOnly: true,
    defaultLedgerBindings: new Set([defBinding]),
  })
  try {
    assert.equal(roDb.info('graph/witness')?.origin, 'legacy_ledger')
    assert.equal(roDb.info('graph/state')?.origin, 'legacy_ledger')
    assert.equal(roDb.info('copy.json')?.origin, 'public')
    assert.equal(roDb.info('state-copy.json')?.origin, 'public')
  } finally {
    roDb.close()
  }

  // Writable open MUST migrate graph/witness & graph/state to legacy_ledger while preserving copy.json as public
  adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  assert.equal(adapter._storage.db.info('graph/witness')?.origin, 'legacy_ledger')
  assert.equal(adapter._storage.db.info('graph/state')?.origin, 'legacy_ledger')
  assert.equal(adapter._storage.db.info('copy.json')?.origin, 'public')
  assert.equal(adapter.blobs.exists('copy.json'), true)
  assert.equal(adapter.blobs.exists('graph/witness'), false)

  const ledger = adapter.openLedger(genericLedgerOptions)
  assert.equal(ledger.inspect().presence.state, 'READY')
  assert.deepEqual(ledger.read(), doc)
})

// =============================================================================
// 3. [OC R6 P1 #3] Auto storage selection (hasLegacy) finds ANY surviving
//    external files-mode witness (including named ledgers!) when dir is lost
// =============================================================================

test('[OC R6 P1 #3] auto-open keeps files mode selected when workflow dir is lost and only a named ledger external witness survives', async t => {
  const ws = createTempWorkspace('opencode-r6-p1-3-')
  let adapter1 = null
  let adapter2 = null
  t.after(async () => {
    try { if (adapter1) await adapter1.close() } finally {
      try { if (adapter2) await adapter2.close() } finally { ws.cleanup() }
    }
  })

  // Commit rev-1 named ledger `audit.json` in files mode
  adapter1 = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files' })
  const audit1 = adapter1.openLedger({ ...genericLedgerOptions, fileName: 'audit.json' })
  const committed = audit1.compareAndSwap(0, () => ({ revision: 1, value: 'recoverable-named-audit' }))
  assert.equal(committed.revision, 1)
  await adapter1.close()
  adapter1 = null

  // Wipe and recreate workflow dir empty — ONLY the external witness under .opencode/workflow-witnesses-v1/<hash>/witness.json survives!
  fs.rmSync(ws.directory, { recursive: true, force: true })
  fs.mkdirSync(ws.directory, { recursive: true, mode: 0o700 })

  // Auto-open MUST detect the surviving named-ledger witness, select files mode (NOT SQLite!), and enable BOTH_GRAPHS_LOST recovery!
  adapter2 = createOpencodeStorageAdapter({ ...ws, storageFormat: 'auto' })
  assert.equal(adapter2._storage, null, 'auto-open MUST select files mode when external named-ledger witness exists')
  assert.equal(fs.existsSync(path.join(ws.directory, 'workflow.sqlite')), false)

  const audit2 = adapter2.openLedger({ ...genericLedgerOptions, fileName: 'audit.json' })
  const inspected = audit2.inspect()
  assert.equal(inspected.presence.state, 'BOTH_GRAPHS_LOST')
  assert.equal(inspected.presence.previouslyCommitted, true)
  const plan = audit2.recoveryPlan(inspected)
  assert.equal(plan.canRestore, true)
  const restored = audit2.restore(plan.expectedWitnessChecksum)
  assert.equal(restored.restored, true)
  assert.equal(restored.revision, 1)
  assert.deepEqual(audit2.read(), committed)
})

// =============================================================================
// 4. [OC R6 P1 #4 == Pi R5 #5 == DSH R8 #3] Files-mode evidence.verify &
//    evidence.current use blobs.withReadIsolation() fence
// =============================================================================

test('[OC R6 P1 #4 / Pi R5 #5 / DSH R8 #3] files-mode evidence.verify, evidence.current, & evidence.readText obey blobs.withReadIsolation() fence', async t => {
  const ws = createTempWorkspace('opencode-r6-p1-4-')
  const adapterA = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files' })
  const adapterB = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(async () => {
    try { await adapterA.close() } finally {
      try { await adapterB.close() } finally { ws.cleanup() }
    }
  })

  assert.equal(typeof adapterA.blobs.withReadIsolation, 'function')

  const original = Buffer.from('committed-evidence-v1\n')
  const origSha = createHash('sha256').update(original).digest('hex')
  adapterA.blobs.writeBytes('report.txt', original)
  const ref = { ref: 'report.txt', sha256: origSha }

  // (a) Same-process isolation: while A holds files-mode tx with tentative bytes, B's evidence port fails closed with EBUSY
  let verifyErr = null
  let currentErr = null
  let readTextErr = null
  assert.throws(() => {
    adapterA.blobs.tx(() => {
      adapterA.blobs.writeBytes('report.txt', Buffer.from('aborted-tentative\n'))
      // Re-entrant withReadIsolation on the SAME handle inside tx succeeds
      assert.equal(
        adapterA.blobs.withReadIsolation(() => adapterA.blobs.readText('report.txt')),
        'aborted-tentative\n',
      )
      try { adapterB.evidence.verify('ledger', ref) } catch (e) { verifyErr = e.code }
      try { adapterB.evidence.current('ledger', ref) } catch (e) { currentErr = e.code }
      try { adapterB.evidence.readText('ledger', ref) } catch (e) { readTextErr = e.code }
      throw new Error('ROLLBACK_EVIDENCE_TX')
    })
  }, /ROLLBACK_EVIDENCE_TX/)

  assert.equal(verifyErr, 'EBUSY', 'evidence.verify must be fenced by blobs.withReadIsolation')
  assert.equal(currentErr, 'EBUSY', 'evidence.current must be fenced by blobs.withReadIsolation')
  assert.equal(readTextErr, 'EBUSY', 'evidence.readText must be fenced by blobs.withReadIsolation')

  // After rollback, evidence verifies original committed bytes cleanly
  assert.equal(adapterB.evidence.verify('ledger', ref).sha256, origSha)
  assert.equal(adapterB.evidence.current('ledger', ref).status, 'UNCHANGED')
  assert.equal(adapterB.evidence.readText('ledger', ref), 'committed-evidence-v1\n')

  // (b) Cross-worker isolation: worker mutates & aborts; main thread evidence.verify/current wait and NEVER observe aborted value!
  const blobStoreUrl = new URL('../adapter/blob-store.mjs', import.meta.url).href
  const sab = new SharedArrayBuffer(8)
  const flags = new Int32Array(sab)
  const workerPromise = runWorkerCode(`
    import { parentPort, workerData } from 'node:worker_threads'
    const { createOpencodeBlobStore } = await import(workerData.blobStoreUrl)
    const flags = new Int32Array(workerData.sab)
    const blobs = createOpencodeBlobStore({ directory: workerData.dir }, null)
    try {
      blobs.tx(() => {
        blobs.writeBytes('report.txt', Buffer.from('aborted-worker-bytes\\n'))
        Atomics.store(flags, 0, 1)
        Atomics.notify(flags, 0, 1)
        Atomics.wait(flags, 1, 0, 80)
        throw new Error('ABORT_WORKER_EVIDENCE')
      })
    } catch {}
    parentPort.postMessage({ done: true })
  `, { blobStoreUrl, dir: ws.directory, sab })

  Atomics.wait(flags, 0, 0, 2000)
  assert.equal(Atomics.load(flags, 0), 1)
  const verified = adapterB.evidence.verify('ledger', ref)
  const current = adapterB.evidence.current('ledger', ref)
  await workerPromise
  assert.equal(verified.sha256, origSha)
  assert.equal(current.status, 'UNCHANGED')
})

// =============================================================================
// 5. [OC R6 P1 #5 == Pi R5 #4 == DSH R8 #2] Lock-free filesystem Seqlock
//    (.blobs-tx.epoch) defeats ABA on read-only (EROFS/EACCES) blob fallback
// =============================================================================

test('[OC R6 P1 #5 / Pi R5 #4 / DSH R8 #2] .blobs-tx.epoch seqlock transitions ODD->EVEN, stays reserved, and defeats ABA on read-only fallback', async t => {
  if (process.platform === 'win32' || (typeof process.getuid === 'function' && process.getuid() === 0)) {
    // Still verify epoch reservation, transitions, and mocked EROFS fallback on all platforms/uids
  }
  const ws = createTempWorkspace('opencode-r6-p1-5-')
  t.after(() => ws.cleanup())

  const dir = ws.directory
  const blobs = createOpencodeBlobStore({ directory: dir, projectRoot: ws.projectRoot, storageRoot: ws.storageRoot }, null)

  // (a) Reservation checks for .blobs-tx.epoch & temp files
  assert.equal(isReservedPhysicalStorageKey('.blobs-tx.epoch'), true)
  assert.equal(isReservedPhysicalStorageKey('.blobs-tx.epoch-123-abc.tmp'), true)
  assert.equal(isReservedLedgerFileName('.blobs-tx.epoch'), true)
  assert.equal(isReservedLedgerFileName('.blobs-tx.epoch-123-abc.tmp'), true)
  assert.throws(() => blobs.writeBytes('.blobs-tx.epoch', Buffer.from('x')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })

  // (b) Standalone write advances epoch 0 -> 1 (odd) -> 2 (even); excluded from list()
  blobs.writeBytes('data.txt', Buffer.from('committed-v1'))
  const epAfterWrite = readBlobsTxEpoch(dir)
  assert.equal(epAfterWrite.present, true)
  assert.equal(epAfterWrite.seq, 2)
  assert.equal(epAfterWrite.seq % 2, 0)
  assert.deepEqual(blobs.list(''), ['data.txt'], '.blobs-tx.epoch MUST be hidden from blobs.list()')

  // (c) Inside blobs.tx(), .blobs-tx.epoch is ODD before mutation and EVEN after rollback
  let seqInsideTx = null
  assert.throws(() => {
    blobs.tx(() => {
      seqInsideTx = readBlobsTxEpoch(dir).seq
      blobs.writeBytes('data.txt', Buffer.from('aborted-v2'))
      throw new Error('ROLLBACK_EPOCH')
    })
  }, /ROLLBACK_EPOCH/)
  assert.equal(seqInsideTx, 3, 'epoch must be ODD during tx')
  const epAfterRollback = readBlobsTxEpoch(dir)
  assert.equal(epAfterRollback.seq, 4, 'epoch must advance to next EVEN after rollback')
  assert.equal(blobs.readText('data.txt'), 'committed-v1')

  // (d) ABA attack on read-only fallback (EROFS/EACCES):
  //     Force read-only fallback by removing .blobs-tx.lock.rw and chmod 0o500 (or mocking EROFS).
  //     During the first read attempt AFTER epochBefore (seq=4, .owner absent), inject a complete
  //     write+abort ABA cycle that exposes 'ABORTED_VALUE' to attempt #1 and then restores
  //     'committed-v1' + bumps epoch to seq=6 + removes .owner BEFORE attempt #1 finishes!
  const readerBlobs = createOpencodeBlobStore({ directory: dir, projectRoot: ws.projectRoot, storageRoot: ws.storageRoot }, null)
  const dataPath = path.join(dir, 'data.txt')
  const rwPath = path.join(dir, '.blobs-tx.lock.rw')
  const epochPath = path.join(dir, '.blobs-tx.epoch')

  // Helper to simulate EROFS on openBlobsRwGuard by making .blobs-tx.lock.rw trigger EROFS via chmod/mock
  const origLstat = fs.lstatSync
  const origReadFile = fs.readFileSync
  let abaTriggered = 0
  let readAttempts = 0

  // Force openBlobsRwGuard to hit EROFS -> enters read-only Seqlock fallback!
  const spyLstat = t.mock.method(fs, 'lstatSync', (p, opts) => {
    if (path.resolve(String(p)) === path.resolve(rwPath)) {
      throw Object.assign(new Error('EROFS: read-only file system'), { code: 'EROFS' })
    }
    return origLstat(p, opts)
  })
  const spyReadFile = t.mock.method(fs, 'readFileSync', (target, ...rest) => {
    // Intercept the data.txt read (numeric fd when reading blob bytes)
    if (typeof target === 'number') {
      const buf = origReadFile(target, ...rest)
      if (Buffer.isBuffer(buf) && buf.toString('utf8') === 'committed-v1') {
        readAttempts++
        if (abaTriggered === 0) {
          abaTriggered++
          // Simulate a concurrent writer that ran a full tx (odd seq 5 -> wrote ABORTED_VALUE -> rolled back -> even seq 6)
          // and atomically replaced .blobs-tx.epoch (new raw + new seq + new inode) while .owner is absent again (ABA)!
          const tmpEp = path.join(dir, `.blobs-tx.epoch-aba-${Date.now()}.tmp`)
          fs.writeFileSync(tmpEp, JSON.stringify({ seq: 6, txId: 'aba-writer-tx' }) + '\n', { mode: 0o600 })
          fs.renameSync(tmpEp, epochPath)
          return Buffer.from('ABORTED_VALUE')
        }
      }
      return buf
    }
    return origReadFile(target, ...rest)
  })
  try {
    const value = readerBlobs.readText('data.txt')
    assert.equal(value, 'committed-v1', 'Seqlock MUST detect ABA, discard ABORTED_VALUE, and retry cleanly')
    assert.equal(abaTriggered, 1)
    assert.equal(readAttempts, 2, 'must retry once after detecting ABA')
  } finally {
    spyReadFile.mock.restore()
    spyLstat.mock.restore()
  }

  // (e) Persistent ABA / concurrent writes on every attempt -> fail closed with WORKFLOW_STORAGE_BUSY!
  let bumpSeq = 8
  const spyLstat2 = t.mock.method(fs, 'lstatSync', (p, opts) => {
    if (path.resolve(String(p)) === path.resolve(rwPath)) {
      throw Object.assign(new Error('EROFS: read-only file system'), { code: 'EROFS' })
    }
    return origLstat(p, opts)
  })
  const spyReadFile2 = t.mock.method(fs, 'readFileSync', (target, ...rest) => {
    const buf = origReadFile(target, ...rest)
    if (typeof target === 'number' && Buffer.isBuffer(buf) && buf.toString('utf8') === 'committed-v1') {
      const tmpEp = path.join(dir, `.blobs-tx.epoch-busy-${bumpSeq}.tmp`)
      fs.writeFileSync(tmpEp, JSON.stringify({ seq: bumpSeq, txId: `aba-loop-${bumpSeq}` }) + '\n', { mode: 0o600 })
      bumpSeq += 2
      fs.renameSync(tmpEp, epochPath)
      return Buffer.from('STALE_ABORTED')
    }
    return buf
  })
  try {
    assert.throws(() => readerBlobs.readText('data.txt'), { code: 'WORKFLOW_STORAGE_BUSY' })
  } finally {
    spyReadFile2.mock.restore()
    spyLstat2.mock.restore()
  }

  // (f) Stranded odd epoch left on disk with no live writer -> fails closed with WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION (Pi R13 #7)!
  fs.writeFileSync(epochPath, JSON.stringify({ seq: 99, txId: 'odd-stranded-writer' }) + '\n', { mode: 0o600 })
  const spyLstat3 = t.mock.method(fs, 'lstatSync', (p, opts) => {
    if (path.resolve(String(p)) === path.resolve(rwPath)) {
      throw Object.assign(new Error('EACCES: permission denied'), { code: 'EACCES' })
    }
    return origLstat(p, opts)
  })
  try {
    assert.throws(() => readerBlobs.readText('data.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  } finally {
    spyLstat3.mock.restore()
  }
})

// =============================================================================
// 6. [OC R6 P1 #6 + DSH R8 #1 + Pi R5 #6, #7] Files-mode rollback:
//    case-sensitive darwin, case-sensitive nested delete, case-insensitive
//    nested delete/recreate, & caught EEXIST
// =============================================================================

test('[OC R6 P1 #6] files-mode rollback on case-sensitive macOS (darwin) keeps "A" and "a" strictly separate', { skip: process.platform === 'win32' ? 'Requires case-sensitive filesystem for distinct "A" and "a" entries (covered on ubuntu-latest & macos-latest)' : false }, t => {
  const dir = mkTempDir(t, 'opencode-r6-p1-6-darwin-')
  const blobs = createOpencodeBlobStore({ directory: dir }, null)

  withMockedPlatform('darwin', () => {
    blobs.writeBytes('A', Buffer.from('orig-UPPER'))
    blobs.writeBytes('a', Buffer.from('orig-lower'))
    assert.equal(isDirectoryCaseInsensitive(dir, { platform: 'darwin' }), false, 'case-sensitive darwin dir must probe false')

    assert.throws(() => {
      blobs.tx(() => {
        blobs.writeBytes('A', Buffer.from('mutated-UPPER'))
        blobs.writeBytes('a', Buffer.from('mutated-lower'))
        throw new Error('ROLLBACK_DARWIN_CS')
      })
    }, /ROLLBACK_DARWIN_CS/)

    assert.equal(blobs.readText('A'), 'orig-UPPER', '"A" must be restored independently on case-sensitive darwin')
    assert.equal(blobs.readText('a'), 'orig-lower', '"a" must be restored independently on case-sensitive darwin')
  })
})

test('[DSH R8 #1] case-sensitive nested delete of "Receipt" and "receipt" NEVER merges missing spellings and restores BOTH', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem, POSIX umask, or uninitialized koffi mock (covered on ubuntu-latest & macos-latest)' : false }, t => {
  const dir = mkTempDir(t, 'opencode-r6-dsh-r8-1-')
  const blobs = createOpencodeBlobStore({ directory: dir }, null)

  blobs.writeBytes('Receipt', Buffer.from('ORIG-UPPER'))
  blobs.writeBytes('receipt', Buffer.from('orig-lower'))

  assert.throws(() => {
    blobs.tx(() => {
      blobs.delete('Receipt')
      blobs.tx(() => {
        blobs.delete('receipt')
      })
      assert.equal(blobs.exists('Receipt'), false)
      assert.equal(blobs.exists('receipt'), false)
      throw new Error('ROLLBACK_NESTED_CS')
    })
  }, /ROLLBACK_NESTED_CS/)

  assert.equal(blobs.readText('Receipt'), 'ORIG-UPPER', 'Receipt must be restored')
  assert.equal(blobs.readText('receipt'), 'orig-lower', 'receipt must be restored')
})

test('[Pi R5 #7] case-insensitive nested overwrite "Receipt" + inner delete "receipt" merges by (dev, ino) and restores V0', t => {
  const dir = mkTempDir(t, 'opencode-r6-pi-r5-7-')
  const blobs = createOpencodeBlobStore({ directory: dir }, null)
  blobs.writeBytes('Receipt', Buffer.from('V0-original'))

  // Simulate a genuinely case-insensitive directory where ALL case variants under `dir` fold to on-disk entries
  const dirResolved = path.resolve(dir)
  const origLstat = fs.lstatSync
  const origOpen = fs.openSync
  const origRename = fs.renameSync
  const origUnlink = fs.unlinkSync
  const origRealpath = fs.realpathSync
  const origReaddir = fs.readdirSync

  const foldPath = raw => {
    const p = String(raw)
    const resolved = path.resolve(p)
    if (path.dirname(resolved) !== dirResolved) return p
    const base = path.basename(resolved)
    if (origLstat(resolved, { throwIfNoEntry: false })) return p
    try {
      const entries = origReaddir(dirResolved)
      const hit = entries.find(e => e.toLowerCase() === base.toLowerCase())
      if (hit) return path.join(dirResolved, hit)
    } catch {}
    return p
  }

  const spyLstat = t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(foldPath(p), opts))
  const spyOpen = t.mock.method(fs, 'openSync', (p, ...rest) => origOpen(foldPath(p), ...rest))
  const spyRename = t.mock.method(fs, 'renameSync', (a, b) => origRename(foldPath(a), foldPath(b)))
  const spyUnlink = t.mock.method(fs, 'unlinkSync', p => origUnlink(foldPath(p)))
  const spyRealpath = t.mock.method(fs, 'realpathSync', (p, opts) => origRealpath(foldPath(p), opts))

  try {
    assert.equal(isDirectoryCaseInsensitive(dir), true)
    // (a) Outer overwrites Receipt -> V1, inner deletes receipt -> outer rolls back -> MUST restore V0 (NOT V1!)
    assert.throws(() => {
      blobs.tx(() => {
        blobs.writeBytes('Receipt', Buffer.from('V1-uncommitted'))
        blobs.tx(() => {
          blobs.delete('receipt')
        })
        throw new Error('ROLLBACK_CI_OVERWRITE_DELETE')
      })
    }, /ROLLBACK_CI_OVERWRITE_DELETE/)
    assert.equal(blobs.readText('Receipt'), 'V0-original')
    assert.equal(blobs.readText('receipt'), 'V0-original')

    // (b) Outer deletes Receipt, inner creates receipt -> V2 -> outer rolls back -> MUST restore V0 (NOT leave V2!)
    assert.throws(() => {
      blobs.tx(() => {
        blobs.delete('Receipt')
        blobs.tx(() => {
          blobs.writeBytes('receipt', Buffer.from('V2-recreated'))
        })
        throw new Error('ROLLBACK_CI_DELETE_RECREATE')
      })
    }, /ROLLBACK_CI_DELETE_RECREATE/)
    assert.equal(blobs.readText('Receipt'), 'V0-original')
    assert.equal(blobs.readText('receipt'), 'V0-original')
    const receiptEntries = origReaddir(dir).filter(n => n.toLowerCase() === 'receipt')
    assert.equal(receiptEntries.length, 1)
    assert.equal(fs.readFileSync(path.join(dir, receiptEntries[0]), 'utf8'), 'V0-original')
  } finally {
    spyRealpath.mock.restore()
    spyUnlink.mock.restore()
    spyRename.mock.restore()
    spyOpen.mock.restore()
    spyLstat.mock.restore()
  }
})

test('[Pi R5 #6] caught EEXIST in files-mode blobs.tx() removes unmutated pre-image so subsequent overwrite captures winner bytes', t => {
  const dir = mkTempDir(t, 'opencode-r6-pi-r5-6-')
  const blobs = createOpencodeBlobStore({ directory: dir }, null)
  const racePath = path.join(dir, 'race.txt')

  const origLink = fs.linkSync
  let racedOnce = false
  const spyLink = t.mock.method(fs, 'linkSync', (from, to) => {
    if (!racedOnce && path.resolve(String(to)) === path.resolve(racePath)) {
      racedOnce = true
      // External wx creator wins right before exclusive linkSync!
      fs.writeFileSync(racePath, 'EXTERNAL-WINNER-BYTES', { flag: 'wx', mode: 0o600 })
    }
    return origLink(from, to)
  })

  try {
    assert.throws(() => {
      blobs.tx(() => {
        let caughtEexist = false
        try {
          blobs.writeBytes('race.txt', Buffer.from('exclusive-loser'), { exclusive: true })
        } catch (err) {
          assert.equal(err.code, 'EEXIST')
          caughtEexist = true
          // Now overwrite the winner's file inside the same tx!
          blobs.writeBytes('race.txt', Buffer.from('tx-overwrite'))
        }
        assert.equal(caughtEexist, true)
        assert.equal(blobs.readText('race.txt'), 'tx-overwrite')
        throw new Error('ROLLBACK_AFTER_CAUGHT_EEXIST')
      })
    }, /ROLLBACK_AFTER_CAUGHT_EEXIST/)
  } finally {
    spyLink.mock.restore()
  }

  assert.equal(racedOnce, true)
  assert.equal(fs.existsSync(racePath), true, 'winner file must NOT be unlinked by stale absent pre-image')
  assert.equal(fs.readFileSync(racePath, 'utf8'), 'EXTERNAL-WINNER-BYTES', 'rollback must restore external winner bytes')
})

// =============================================================================
// 7. [OC R6 P1 #7, P2 #10 + Pi R5 #3 + DSH R8 #8] Named files-mode ledgers
// =============================================================================

test('[OC R6 P1 #7] isReservedLedgerFile catches case variants (AUDIT.JSON) on case-insensitive Linux volumes while preserving distinctness on case-sensitive dirs', async t => {
  const ws = createTempWorkspace('opencode-r6-p1-7-')
  const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

  const ledger = adapter.openLedger({ ...genericLedgerOptions, fileName: 'audit.json' })
  ledger.compareAndSwap(0, () => ({ revision: 1, value: 'secret-audit' }))

  // On genuine case-sensitive Linux dir: 'audit.json' is reserved, 'AUDIT.JSON' is distinct!
  if (!isDirectoryCaseInsensitive(ws.directory)) {
    assert.equal(isReservedLedgerFile(ws.directory, 'audit.json', { storageRoot: ws.storageRoot, projectRoot: ws.projectRoot }), true)
    assert.equal(isReservedLedgerFile(ws.directory, 'AUDIT.JSON', { storageRoot: ws.storageRoot, projectRoot: ws.projectRoot }), false)
  }

  // Simulate case-insensitive Linux volume (directory-wide case folding on process.platform === 'linux')
  const dirResolved = path.resolve(ws.directory)
  const origLstat = fs.lstatSync
  const origReaddir = fs.readdirSync
  const foldPath = raw => {
    const p = String(raw)
    const resolved = path.resolve(p)
    if (path.dirname(resolved) !== dirResolved) return p
    if (origLstat(resolved, { throwIfNoEntry: false })) return p
    const base = path.basename(resolved).toLowerCase()
    try {
      const hit = origReaddir(dirResolved).find(e => e.toLowerCase() === base)
      if (hit) return path.join(dirResolved, hit)
    } catch {}
    return p
  }
  const spyLstat = t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(foldPath(p), opts))
  try {
    assert.equal(isDirectoryCaseInsensitive(ws.directory, { platform: 'linux' }), true)
    assert.equal(
      isReservedLedgerFile(ws.directory, 'AUDIT.JSON', { platform: 'linux', storageRoot: ws.storageRoot, projectRoot: ws.projectRoot }),
      true,
      'case-insensitive Linux volume MUST reject AUDIT.JSON when audit.json is registered',
    )
    assert.throws(() => adapter.blobs.writeBytes('AUDIT.JSON', Buffer.from('tamper')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.throws(() => adapter.blobs.readBytes('AUDIT.JSON'), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.throws(() => adapter.blobs.delete('AUDIT.JSON'), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })

    // Also test witness-only pre-upgrade detection for AUDIT.JSON (without .workflow-ledgers.json!)
    const wsPre = createTempWorkspace('opencode-r6-p1-7-pre-')
    t.after(() => wsPre.cleanup())
    const preDir = wsPre.directory
    const preBinding = witnessBinding(wsPre.storageRoot, preDir, 'pre-audit.json', 'linux')
    const preWitnessDir = path.join(wsPre.storageRoot, '.opencode', 'workflow-witnesses-v1', preBinding)
    fs.mkdirSync(preWitnessDir, { recursive: true })
    fs.writeFileSync(path.join(preWitnessDir, 'witness.json'), '{"stub":true}\n', { mode: 0o600 })
    assert.equal(
      isReservedLedgerFile(preDir, 'PRE-AUDIT.JSON', {
        platform: 'linux',
        caseInsensitive: true,
        storageRoot: wsPre.storageRoot,
        projectRoot: wsPre.projectRoot,
      }),
      true,
      'sealed witness lookup must catch case variant PRE-AUDIT.JSON on case-insensitive volume',
    )
  } finally {
    spyLstat.mock.restore()
  }
})

test('[OC R6 P2 #10] failed .workflow-ledgers.json persistence (EIO/ENOSPC) leaves zero stale in-memory ledger reservation', async t => {
  const ws = createTempWorkspace('opencode-r6-p2-10-')
  const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

  const origRename = fs.renameSync
  const spyRename = t.mock.method(fs, 'renameSync', (from, to) => {
    if (path.basename(String(to)) === '.workflow-ledgers.json') {
      throw Object.assign(new Error('ENOSPC: no space left on device'), { code: 'ENOSPC' })
    }
    return origRename(from, to)
  })
  const ledger = adapter.openLedger({ ...genericLedgerOptions, fileName: 'ephemeral-ledger.json' })
  // DSH R9 #8: opening a named ledger does not eagerly write .workflow-ledgers.json before first CAS
  assert.equal(isRegisteredLedgerFile(path.join(ws.directory, 'ephemeral-ledger.json')), false)
  try {
    assert.throws(
      () => ledger.compareAndSwap(0, () => ({ revision: 1, value: 'ephemeral-v1' })),
      { code: 'ENOSPC' },
    )
  } finally {
    spyRename.mock.restore()
  }

  // Must NOT have polluted the process-local in-memory openedLedgerFiles registry or left a stranded witness!
  assert.equal(ledger.inspect().presence.state, 'NEVER_CREATED')
  assert.equal(isRegisteredLedgerFile(path.join(ws.directory, 'ephemeral-ledger.json')), false)
  assert.equal(
    isReservedLedgerFile(ws.directory, 'ephemeral-ledger.json', { storageRoot: ws.storageRoot, projectRoot: ws.projectRoot }),
    false,
  )
  // Public blob write to that path MUST still succeed!
  adapter.blobs.writeBytes('ephemeral-ledger.json', Buffer.from('public-ok'))
  assert.equal(adapter.blobs.readText('ephemeral-ledger.json'), 'public-ok')
})

test('[Pi R5 #3] FileGraphStore.#commit re-verifies on-disk pre-image inside .blobs-tx.lock and refuses to overwrite a winning public blob', t => {
  const ws = createTempWorkspace('opencode-r6-pi-r5-3-')
  t.after(() => ws.cleanup())

  const store = new FileGraphStore({
    projectRoot: ws.storageRoot,
    directory: ws.directory,
    fileName: 'raced-ledger.json',
    validator: genericLedgerOptions.validate,
    updateValidator: genericLedgerOptions.validateUpdate,
  })

  // Case A: an acknowledged exclusive file appears between pre-lock read (previous === null)
  // and acquiring .blobs-tx.lock (simulated inside prepare callback, before blobsLease is acquired).
  assert.throws(() => {
    store.compareAndSwapPrepared(
      0,
      () => ({ revision: 1, value: 'ledger-loser' }),
      () => {
        fs.writeFileSync(store.file, 'PUBLIC-BLOB-WINNER\n', { flag: 'wx', mode: 0o600 })
      },
    )
  }, { code: 'CAS_CONFLICT' })
  assert.equal(fs.readFileSync(store.file, 'utf8'), 'PUBLIC-BLOB-WINNER\n', 'ledger CAS MUST NEVER overwrite winning file')

  // Case B: external wx creator races AFTER lstat check right before publishExclusiveFile -> EEXIST mapped to CAS_CONFLICT!
  fs.unlinkSync(store.file)
  const origLink = fs.linkSync
  let racedLink = false
  const spyLink = t.mock.method(fs, 'linkSync', (from, to) => {
    if (!racedLink && path.resolve(String(to)) === path.resolve(store.file)) {
      racedLink = true
      fs.writeFileSync(store.file, 'LATE-WX-WINNER\n', { flag: 'wx', mode: 0o600 })
    }
    return origLink(from, to)
  })
  try {
    assert.throws(
      () => store.compareAndSwap(0, () => ({ revision: 1, value: 'ledger-loser-2' })),
      { code: 'CAS_CONFLICT' },
    )
  } finally {
    spyLink.mock.restore()
  }
  assert.equal(racedLink, true)
  assert.equal(fs.readFileSync(store.file, 'utf8'), 'LATE-WX-WINNER\n')
})

test('[DSH R8 #8] isReservedLedgerFileName rejects cache.sqlite3 & all *.sqlite* identically to physical storage reservation', async t => {
  const ws = createTempWorkspace('opencode-r6-dsh-r8-8-')
  const adapterFiles = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(async () => { try { await adapterFiles.close() } finally { ws.cleanup() } })

  for (const name of ['cache.sqlite3', 'state.sqlite', 'foo.sqlite-wal', 'bar.sqlite-shm', 'baz.sqlite.bak', '.blobs-tx.epoch']) {
    assert.equal(isReservedLedgerFileName(name), true, `isReservedLedgerFileName must reject ${name}`)
    assert.equal(isReservedPhysicalStorageKey(name), true, `isReservedPhysicalStorageKey must reject ${name}`)
    assert.throws(
      () => adapterFiles.openLedger({ ...genericLedgerOptions, fileName: name }),
      { code: 'WORKFLOW_STORAGE_RESERVED_PATH' },
    )
  }
})

// =============================================================================
// 8. [OC R6 P2 #8, #9 + Pi R5 #11 + DSH R8 #4] Windows legacy bindings,
//    interrupted external identity cleanup, & marker lock re-read
// =============================================================================

test('[OC R6 P2 #8 + Pi R5 #11] windowsLegacyPathVariants keeps mixed-case (C:\\Data, c:\\data\\work) and expands per-segment upper/lower variants', () => {
  // OC R6 #8: Mixed-case root + directory MUST NOT be discarded by case-sensitive prefix check!
  const mixedPairs = windowsLegacyPathVariants('C:\\Data', 'c:\\data\\work', 'win32')
  assert.equal(
    mixedPairs.some(([r, d]) => r === 'C:\\Data' && d === 'c:\\data\\work'),
    true,
    'mixed-case (C:\\Data, c:\\data\\work) must be preserved',
  )
  const mixedBindings = legacyStorageBindings('C:\\Data', 'c:\\data\\work', 'win32')
  assert.equal(mixedBindings.has(sha256(JSON.stringify(['C:\\Data', 'c:\\data\\work']))), true)
  assert.equal(mixedBindings.has(sha256(JSON.stringify(['C:\\DATA', 'C:\\DATA\\WORK']))), true)
  assert.equal(mixedBindings.has(sha256(JSON.stringify(['c:\\data', 'c:\\data\\work']))), true)

  // Pi R5 #11: Per-segment { callerSeg, diskSeg, lower, upper } + full ALL-UPPER & all-lower spellings
  const segPairs = windowsLegacyPathVariants('C:\\Data\\Proj', 'C:\\Data\\Proj\\Work', 'win32')
  const hasPair = (r, d) => segPairs.some(([a, b]) => a === r && b === d)
  assert.equal(hasPair('C:\\DATA\\PROJ', 'C:\\DATA\\PROJ\\WORK'), true, 'all-uppercase spelling')
  assert.equal(hasPair('c:\\data\\proj', 'c:\\data\\proj\\work'), true, 'all-lowercase spelling')
  assert.equal(hasPair('C:\\Data\\proj', 'C:\\Data\\proj\\WORK'), true, 'per-segment mixed lower/upper spelling')
  assert.equal(hasPair('C:\\DATA\\Proj', 'C:\\DATA\\Proj\\work'), true, 'per-segment mixed upper/lower spelling')
  assert.equal(hasPair('C:\\Data\\Proj', 'c:\\data\\proj\\work'), true, 'mixed-case root with lowercase dir')
})

test('[OC R6 P2 #9] interrupted Windows external identity upgrade retires leftover legacy identity file idempotently on retry', t => {
  const base = mkTempDir(t, 'opencode-r6-p2-9-')
  const storageRoot = path.join(base, 'MixedWinRoot')
  const directory = path.join(storageRoot, 'WorkflowDir')
  fs.mkdirSync(directory, { recursive: true })

  const canonical = storageBinding(storageRoot, directory, 'win32')
  const legacy = sha256(JSON.stringify([storageRoot, directory]))
  assert.notEqual(canonical, legacy)

  // Seed DB + canonical marker + BOTH canonical identity AND leftover legacy identity (simulating crash before unlink!)
  const seedDb = new WorkflowDatabase(directory, canonical, { create: true })
  seedDb.close()
  fs.writeFileSync(path.join(directory, '.workflow-storage-v1'), canonical + '\n', { mode: 0o600 })
  const idDir = path.join(storageRoot, '.opencode', 'workflow-sqlite-v1')
  fs.mkdirSync(idDir, { recursive: true, mode: 0o700 })
  const canonicalIdPath = path.join(idDir, canonical)
  const legacyIdPath = path.join(idDir, legacy)
  fs.writeFileSync(canonicalIdPath, canonical + '\n', { mode: 0o600 })
  fs.writeFileSync(legacyIdPath, legacy + '\n', { mode: 0o600 })

  // Reopen with platform: 'win32' -> MUST retire leftover legacy identity file even though canonical ALREADY exists!
  const handle = openWorkflowStorage({ projectRoot: storageRoot, storageRoot, directory, storageFormat: 'sqlite', platform: 'win32' })
  try {
    assert.equal(fs.existsSync(canonicalIdPath), true, 'canonical identity file must remain')
    assert.equal(fs.existsSync(legacyIdPath), false, 'leftover legacy identity file must be retired idempotently')
  } finally {
    handle.close()
  }
})

test('[DSH R8 #4] files marker binding upgrade re-reads .workflow-storage-v1 inside .workflow-open.lock and NEVER downgrades concurrent admitWorkflowRelease', t => {
  const base = mkTempDir(t, 'opencode-r6-dsh-r8-4-')
  const storageRoot = path.join(base, 'MixedRoot')
  const directory = path.join(storageRoot, 'WorkDir')
  fs.mkdirSync(directory, { recursive: true })

  const canonical = storageBinding(storageRoot, directory, 'win32')
  const legacy = sha256(JSON.stringify([storageRoot, directory]))
  assert.notEqual(canonical, legacy)

  const markerPath = path.join(directory, '.workflow-storage-v1')
  const markerTag = 'files-compatibility-v1\n'
  fs.writeFileSync(
    markerPath,
    markerTag + JSON.stringify({ binding: legacy, release: { version: '1.0.0' } }) + '\n',
    { mode: 0o600 },
  )

  // Intercept open of `.workflow-open.lock`: right BEFORE selectDatabase's upgradeFilesMarker
  // acquires the lock, simulate a concurrent admitWorkflowRelease upgrading release 1.0.0 -> 1.1.0!
  const openLockPath = path.join(directory, '.workflow-open.lock')
  const origLstat = fs.lstatSync
  let simulatedConcurrentAdmit = false
  const spyLstat = t.mock.method(fs, 'lstatSync', (p, opts) => {
    if (!simulatedConcurrentAdmit && path.resolve(String(p)) === path.resolve(openLockPath)) {
      simulatedConcurrentAdmit = true
      // Concurrent writer upgraded release to 1.1.0 (still with legacy binding to force rewrite path!)
      fs.writeFileSync(
        markerPath,
        markerTag + JSON.stringify({ binding: legacy, release: { version: '1.1.0' } }) + '\n',
        { mode: 0o600 },
      )
    }
    return origLstat(p, opts)
  })
  try {
    const res = openWorkflowStorage({ projectRoot: storageRoot, storageRoot, directory, storageFormat: 'auto', platform: 'win32' })
    assert.equal(res, null)
  } finally {
    spyLstat.mock.restore()
  }

  assert.equal(simulatedConcurrentAdmit, true)
  const finalBody = fs.readFileSync(markerPath, 'utf8')
  assert.ok(finalBody.startsWith(markerTag))
  const finalMarker = JSON.parse(finalBody.slice(markerTag.length))
  assert.equal(finalMarker.binding, canonical, 'binding must be upgraded to canonical')
  assert.deepEqual(finalMarker.release, { version: '1.1.0' }, 'concurrent 1.1.0 release MUST NEVER be downgraded to 1.0.0!')
})

// =============================================================================
// 9. [OC R6 P2 #11 == Pi R5 #12/#13 == DSH R8 #9] Exact POSIX mode preservation
//    (0o7777, including 0o1644, 0o2755, AND 0o0000) without touching process.umask
// =============================================================================

test('[OC R6 P2 #11 / Pi R5 #12/#13 / DSH R8 #9] files-mode rollback preserves 0o7777 modes (0o1644, 0o2755, 0o0000) via fchmodSync without touching process.umask', t => {
  if (process.platform === 'win32') return
  const dir = mkTempDir(t, 'opencode-r6-p2-11-')
  const blobs = createOpencodeBlobStore({ directory: dir }, null)

  const stickyPath = path.join(dir, 'sticky.txt')
  const sgidPath = path.join(dir, 'sgid.sh')
  const zeroPath = path.join(dir, 'zero.txt')
  blobs.writeBytes('sticky.txt', Buffer.from('sticky-orig'))
  blobs.writeBytes('sgid.sh', Buffer.from('sgid-orig'))
  blobs.writeBytes('zero.txt', Buffer.from('zero-orig'))

  // Apply special bits on sticky.txt (0o1644) and sgid.sh (0o2755)
  fs.chmodSync(stickyPath, 0o1644)
  fs.chmodSync(sgidPath, 0o2755)
  const expectedSticky = fs.lstatSync(stickyPath).mode & 0o7777
  const expectedSgid = fs.lstatSync(sgidPath).mode & 0o7777

  // Spy on process.umask (MUST NEVER be called!) and fchmodSync
  let umaskCalls = 0
  const spyUmask = t.mock.method(process, 'umask', (...args) => {
    umaskCalls++
    return 0o022
  })
  const fchmodCalls = []
  const origFchmod = fs.fchmodSync
  const spyFchmod = t.mock.method(fs, 'fchmodSync', (fd, mode) => {
    fchmodCalls.push(mode)
    return origFchmod(fd, mode)
  })
  // Simulate 0o0000 captured on zero.txt (even as non-root where open(O_RDONLY) on 0000 would EACCES)
  const origFstat = fs.fstatSync
  const zeroIno = fs.lstatSync(zeroPath).ino
  const spyFstat = t.mock.method(fs, 'fstatSync', (fd, opts) => {
    const st = origFstat(fd, opts)
    if (st && Number(st.ino) === Number(zeroIno)) {
      return new Proxy(st, {
        get(target, prop) {
          if (prop === 'mode') return 0o100000 // regular file with 0o0000 permission bits!
          const v = Reflect.get(target, prop, target)
          return typeof v === 'function' ? v.bind(target) : v
        },
      })
    }
    return st
  })

  try {
    assert.throws(() => {
      blobs.tx(() => {
        blobs.writeBytes('sticky.txt', Buffer.from('sticky-mut'))
        blobs.writeBytes('sgid.sh', Buffer.from('sgid-mut'))
        blobs.writeBytes('zero.txt', Buffer.from('zero-mut'))
        throw new Error('ROLLBACK_SPECIAL_MODES')
      })
    }, /ROLLBACK_SPECIAL_MODES/)
  } finally {
    spyFstat.mock.restore()
    spyFchmod.mock.restore()
    spyUmask.mock.restore()
  }

  assert.equal(umaskCalls, 0, 'process.umask MUST NEVER be touched')
  assert.equal(fs.lstatSync(stickyPath).mode & 0o7777, expectedSticky, 'sticky bit 0o1644 must be preserved')
  assert.equal(fs.lstatSync(sgidPath).mode & 0o7777, expectedSgid, 'setgid bit 0o2755 must be preserved')
  assert.equal(fs.lstatSync(zeroPath).mode & 0o7777, 0o0000, 'mode 0o0000 must be restored as 0o0000, NEVER coerced to 0o600!')
  assert.equal(fchmodCalls.includes(0), true, 'fchmodSync must be called with exact mode 0 (0o0000)')

  // Restore readable perms for cleanup & content check
  fs.chmodSync(zeroPath, 0o600)
  assert.equal(fs.readFileSync(stickyPath, 'utf8'), 'sticky-orig')
  assert.equal(fs.readFileSync(sgidPath, 'utf8'), 'sgid-orig')
  assert.equal(fs.readFileSync(zeroPath, 'utf8'), 'zero-orig')
})

// =============================================================================
// 10. [OC R6 P2 #12, #13 + DSH R8 #12, #13] Guarded DB proxy (Symbol.dispose,
//     Symbol.asyncDispose, valueOf, raw-receiver return) & journal sidecar EIO
// =============================================================================

test('[OC R6 P2 #12 + DSH R8 #12] guarded DB & tx proxies block Symbol.dispose, Symbol.asyncDispose, valueOf escape, and raw-receiver returns', t => {
  const dir = mkTempDir(t, 'opencode-r6-p2-12-')
  const db = new WorkflowDatabase(dir, 'proxy-hardening', { create: true })
  t.after(() => { try { db.close() } catch {} })

  // Attach a test method returning `this` on the raw DatabaseSync to prove raw-receiver wrapping
  db.db.__selfReturn = function () { return this }
  try {
    db.transaction(tx => {
      assert.throws(() => tx.db.close(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
      assert.throws(() => tx.db.open(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
      assert.throws(() => tx.close(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
      assert.throws(() => tx.open(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })

      if (Symbol.dispose) {
        assert.throws(() => tx.db[Symbol.dispose](), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
        assert.throws(() => tx[Symbol.dispose](), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
      }
      if (Symbol.asyncDispose) {
        assert.throws(() => tx.db[Symbol.asyncDispose](), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
        assert.throws(() => tx[Symbol.asyncDispose](), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
      }

      // valueOf() MUST return the proxy, NEVER the raw DatabaseSync or raw WorkflowDatabase!
      const vDb = tx.db.valueOf()
      assert.notEqual(vDb, db.db, 'tx.db.valueOf() must NEVER return raw DatabaseSync')
      assert.throws(() => vDb.close(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
      const vTx = tx.valueOf()
      assert.equal(vTx, tx, 'tx.valueOf() must return tx proxy')
      assert.notEqual(vTx, db, 'tx.valueOf() must NEVER return raw WorkflowDatabase')
      assert.throws(() => vTx.close(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })

      // Method returning `this` on raw target MUST return proxy, NEVER raw DatabaseSync!
      const selfRef = tx.db.__selfReturn()
      assert.notEqual(selfRef, db.db, 'forwarded method returning raw target must return proxy')
      assert.throws(() => selfRef.close(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    })
  } finally {
    delete db.db.__selfReturn
  }

  // DB MUST remain completely open and operational!
  db.put('alive.txt', Buffer.from('still-open'), { publicBlob: true })
  assert.equal(db.read('alive.txt').toString('utf8'), 'still-open')
})

test('[OC R6 P2 #13 + DSH R8 #13] standalone journal closes DatabaseSync on sidecar EIO and blocks Symbol.dispose/asyncDispose/valueOf on txScope', t => {
  const dir = mkTempDir(t, 'opencode-r6-p2-13-')
  const walTarget = path.join(fs.realpathSync(dir), 'flow-journal.sqlite-wal')

  // Inject EIO on lstatSync(flow-journal.sqlite-wal) during standalone journal open!
  const origLstat = fs.lstatSync
  const origClose = DatabaseSync.prototype.close
  let closeCount = 0
  let eioInjected = false
  const spyClose = t.mock.method(DatabaseSync.prototype, 'close', function (...args) {
    closeCount++
    return origClose.apply(this, args)
  })
  const spyLstat = t.mock.method(fs, 'lstatSync', (p, opts) => {
    if (!eioInjected && path.resolve(String(p)) === walTarget) {
      eioInjected = true
      throw Object.assign(new Error('EIO on flow-journal.sqlite-wal'), { code: 'EIO' })
    }
    return origLstat(p, opts)
  })
  try {
    assert.throws(() => new SqliteFlowJournalStore({ directory: dir }), { code: 'EIO' })
  } finally {
    spyLstat.mock.restore()
    spyClose.mock.restore()
  }
  assert.equal(eioInjected, true)
  assert.equal(closeCount, 1, 'DatabaseSync handle MUST be closed with zero leaks on sidecar EIO')

  // Now open cleanly and verify journal txScope blocks close, open, Symbol.dispose, Symbol.asyncDispose, and valueOf escape
  const journal = new SqliteFlowJournalStore({ directory: dir })
  t.after(() => { try { journal.close() } catch {} })

  journal.tx(tx => {
    assert.throws(() => tx.close(), { code: 'FLOW_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    assert.throws(() => tx.open(), { code: 'FLOW_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    if (Symbol.dispose) {
      assert.throws(() => tx[Symbol.dispose](), { code: 'FLOW_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    }
    if (Symbol.asyncDispose) {
      assert.throws(() => tx[Symbol.asyncDispose](), { code: 'FLOW_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    }
    assert.equal(tx.valueOf(), tx)
    assert.notEqual(tx.valueOf(), journal)
    assert.throws(() => tx.valueOf().close(), { code: 'FLOW_TRANSACTION_LIFECYCLE_FORBIDDEN' })
  })
  // Journal remains usable
  journal.setOwner('scope-1', 'owner-a', 1)
  assert.equal(journal.getOwner('scope-1')?.owner, 'owner-a')
})

// =============================================================================
// 11. [Pi R5 P1 #10 + DSH R8 #6, #10, #11] Backup transient SQLITE_IOERR,
//     busy restore nlink === 2 healing, & SQLite artifacts
// =============================================================================

test('[Pi R5 P1 #10] deriveLegacyGenerationPins rethrows transient SQLite errors (SQLITE_IOERR, SQLITE_NOMEM, etc.) unmodified without evicting healthy legacy G1', t => {
  const dir = mkTempDir(t, 'opencode-r6-pi-r5-10-')
  const db = new WorkflowDatabase(dir, 'pi-r5-10', { create: true })
  t.after(() => { try { db.close() } catch {} })

  db.put('doc.txt', Buffer.from('gen-1-payload'), { publicBlob: true })
  const g1 = backupWorkflow(db)

  // Convert G1 manifest entry to legacy format (omitting `pins`) so next capture invokes deriveLegacyGenerationPins!
  const recoveryDir = path.join(dir, 'recovery')
  const manifestFile = path.join(recoveryDir, 'manifest.json')
  const parsed = JSON.parse(fs.readFileSync(manifestFile, 'utf8'))
  delete parsed.content.generations[0].pins
  parsed.checksum = sha256(JSON.stringify(parsed.content))
  fs.writeFileSync(manifestFile, JSON.stringify(parsed), { mode: 0o600 })

  db.put('doc.txt', Buffer.from('gen-2-payload'), { publicBlob: true })

  // Test multiple transient SQLite error codes (including extended SQLITE_IOERR_READ = 266)
  const transientCases = [
    { errcode: 10, name: 'SQLITE_IOERR' },
    { errcode: 10 | (1 << 8), name: 'SQLITE_IOERR_READ' },
    { errcode: 7, name: 'SQLITE_NOMEM' },
    { errcode: 14, name: 'SQLITE_CANTOPEN' },
    { errcode: 13, name: 'SQLITE_FULL' },
    { errcode: 3, name: 'SQLITE_PERM' },
    { errcode: 8, name: 'SQLITE_READONLY' },
  ]
  const origPrepare = DatabaseSync.prototype.prepare
  for (const tc of transientCases) {
    const injected = Object.assign(new Error(`transient ${tc.name}`), {
      code: 'ERR_SQLITE_ERROR',
      errcode: tc.errcode,
    })
    const spyPrepare = t.mock.method(DatabaseSync.prototype, 'prepare', function (sql, ...rest) {
      if (typeof sql === 'string' && sql.includes('FROM images i JOIN layout_images l') && this !== db.db) {
        // Trigger only on the read-only legacy verification snapshot (which has query_only or is NOT live db)
        const stmt = origPrepare.call(this, sql, ...rest)
        // Distinguish deriveLegacyGenerationPins (immutable ro snapshot) from capture()'s writable snapshot:
        // capture()'s snapshot runs DELETE FROM images first; legacy verification runs SELECT immediately.
        if (this.location && String(this.location()).includes('.verify-legacy-')) {
          return { all() { throw injected } }
        }
        // Fallback if location() unavailable: trigger on the 2nd SELECT call
        return stmt
      }
      return origPrepare.call(this, sql, ...rest)
    })
    let selectHits = 0
    spyPrepare.mock.restore()
    const spyPrepare2 = t.mock.method(DatabaseSync.prototype, 'prepare', function (sql, ...rest) {
      if (typeof sql === 'string' && sql.includes('SELECT DISTINCT i.sha, i.pin, i.size FROM images i JOIN layout_images l')) {
        selectHits++
        if (selectHits === 2) {
          return { all() { throw injected } }
        }
      }
      return origPrepare.call(this, sql, ...rest)
    })
    try {
      assert.throws(
        () => backupWorkflow(db),
        err => err === injected,
        `${tc.name} (errcode ${tc.errcode}) MUST rethrow unmodified, NEVER mapped to WORKFLOW_BACKUP_CORRUPT`,
      )
    } finally {
      spyPrepare2.mock.restore()
    }
    // Verify G1 was NOT evicted!
    const afterManifest = JSON.parse(fs.readFileSync(manifestFile, 'utf8')).content
    assert.equal(afterManifest.generations.length, 1)
    assert.equal(afterManifest.generations[0].id, g1.generation)
  }

  // Subsequent healthy backup succeeds and retains BOTH G2 and legacy G1!
  const g2 = backupWorkflow(db)
  assert.equal(g2.retained, 2)
})

test('[DSH R8 #6] reconcileStrandedRestoreHardLinks heals stranded nlink===2 .restore-* staging link on open/restore without touching unrelated hard links', t => {
  if (process.platform === 'win32') return
  const srcDir = mkTempDir(t, 'opencode-r6-dsh-r8-6-src-')
  const dstDir = mkTempDir(t, 'opencode-r6-dsh-r8-6-dst-')
  const db = new WorkflowDatabase(srcDir, 'dsh-r8-6', { create: true })
  t.after(() => { try { db.close() } catch {} })

  db.put('hello.txt', Buffer.from('restorable-data'), { publicBlob: true })
  backupWorkflow(db)

  const recoveryDir = path.join(srcDir, 'recovery')
  const destination = path.join(dstDir, 'workflow.sqlite')

  // Inject persistent EBUSY on ALL unlinkSync(.restore-*) during restoreWorkflow so Tier-1 linkSync
  // succeeds (publishing destination at nlink === 2) while BOTH unlink attempts fail with EBUSY!
  const origUnlink = fs.unlinkSync
  let busyHits = 0
  const spyUnlink = t.mock.method(fs, 'unlinkSync', p => {
    if (path.basename(String(p)).startsWith('.restore-')) {
      busyHits++
      throw Object.assign(new Error('EBUSY: staging file locked by indexer'), { code: 'EBUSY' })
    }
    return origUnlink(p)
  })
  try {
    assert.throws(() => restoreWorkflow(recoveryDir, destination), { code: 'EBUSY' })
  } finally {
    spyUnlink.mock.restore()
  }

  assert.ok(busyHits >= 2, 'both publishExclusiveFile and finally unlink must have hit EBUSY')
  assert.equal(fs.lstatSync(destination, { bigint: true }).nlink, 2n, 'destination starts stranded at nlink === 2n')
  const stranded = fs.readdirSync(dstDir).filter(n => n.startsWith('.restore-'))
  assert.equal(stranded.length, 1, 'stranded .restore-* staging file present before healing')

  // Read-only open must succeed WITHOUT mutating or deleting stranded .restore-* files (OC R9 #5).
  const openedRo = new WorkflowDatabase(dstDir, 'dsh-r8-6', { readOnly: true })
  try {
    assert.equal(fs.lstatSync(destination, { bigint: true }).nlink, 2n, 'read-only open must preserve stranded .restore-*')
    assert.equal(fs.readdirSync(dstDir).filter(n => n.startsWith('.restore-')).length, 1)
    assert.equal(openedRo.read('hello.txt').toString('utf8'), 'restorable-data')
  } finally {
    openedRo.close()
  }

  // Once EBUSY clears, a writable WorkflowDatabase open MUST heal nlink === 2n -> 1n and open cleanly!
  const opened = new WorkflowDatabase(dstDir, 'dsh-r8-6', { readOnly: false })
  try {
    assert.equal(fs.lstatSync(destination, { bigint: true }).nlink, 1n, 'destination must be healed to nlink === 1n')
    assert.equal(fs.readdirSync(dstDir).filter(n => n.startsWith('.restore-')).length, 0)
    assert.equal(opened.read('hello.txt').toString('utf8'), 'restorable-data')
  } finally {
    opened.close()
  }

  // Also test healing on restore retry path (heals nlink === 2n before throwing EEXIST)
  const fakeRestoreLink = path.join(dstDir, '.restore-stranded-retry-check')
  fs.linkSync(destination, fakeRestoreLink)
  assert.equal(fs.lstatSync(destination, { bigint: true }).nlink, 2n)
  assert.throws(() => restoreWorkflow(recoveryDir, destination), { code: 'EEXIST' })
  assert.equal(fs.lstatSync(destination, { bigint: true }).nlink, 1n)
  assert.equal(fs.existsSync(fakeRestoreLink), false)

  // Security control: an unrelated external hard link (NOT `.restore-*`) MUST NEVER be unlinked!
  const evilLink = path.join(dstDir, 'evil-hardlink')
  fs.linkSync(destination, evilLink)
  try {
    assert.equal(reconcileStrandedRestoreHardLinks(dstDir, destination), false)
    assert.equal(fs.existsSync(evilLink), true, 'unrelated hardlink must NEVER be removed')
    assert.equal(fs.lstatSync(destination, { bigint: true }).nlink, 2n)
    assert.throws(() => new WorkflowDatabase(dstDir, 'dsh-r8-6'), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
  } finally {
    fs.unlinkSync(evilLink)
  }
})

test('[DSH R8 #10 & #11] SQLite evidence.verify/current succeeds for committed prior/child while physical prior is tombstoned (EBUSY) and accepts {} / { maxBytes: undefined }', async t => {
  const ws = createTempWorkspace('opencode-r6-dsh-r8-10-11-')
  const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

  const priorPath = path.join(ws.directory, 'prior')
  const priorBytes = Buffer.from('legacy-physical-prior-file')
  const priorSha = createHash('sha256').update(priorBytes).digest('hex')
  fs.writeFileSync(priorPath, priorBytes, { mode: 0o600 })

  const childBytes = Buffer.from('committed-logical-child-content\n')
  const childSha = createHash('sha256').update(childBytes).digest('hex')
  const deepBytes = Buffer.from('committed-deep-child-content\n')
  const deepSha = createHash('sha256').update(deepBytes).digest('hex')

  // Inject EBUSY on post-commit unlink of physical `prior` so it stays on disk while tombstoned!
  const origUnlink = fs.unlinkSync
  const spyUnlink = t.mock.method(fs, 'unlinkSync', p => {
    if (path.resolve(String(p)) === path.resolve(priorPath)) {
      throw Object.assign(new Error('EBUSY: prior file locked'), { code: 'EBUSY' })
    }
    return origUnlink(p)
  })
  try {
    assert.throws(() => {
      adapter.blobs.tx(() => {
        adapter.blobs.delete('prior')
        adapter.blobs.writeBytes('prior/child', childBytes)
        adapter.blobs.writeBytes('prior/sub/leaf', deepBytes)
      })
    }, { code: 'EBUSY' })
  } finally {
    spyUnlink.mock.restore()
  }

  // Confirm physical `prior` STILL exists on disk AND SQLite has tombstone `prior` + committed children
  assert.equal(fs.lstatSync(priorPath).isFile(), true)
  assert.equal(adapter._storage.db.hasTombstone('prior'), true)
  assert.equal(adapter.blobs.readText('prior/child'), 'committed-logical-child-content\n')

  // DSH R8 #10 & #11: evidence.verify & evidence.current MUST succeed for committed children (including with {} and { maxBytes: undefined })!
  const childRef = { ref: 'prior/child', sha256: childSha }
  const deepRef = { ref: 'prior/sub/leaf', sha256: deepSha }
  const priorRef = { ref: 'prior', sha256: priorSha }

  for (const opts of [undefined, {}, { maxBytes: undefined }, null]) {
    const proof = adapter.evidence.verify('ledger', childRef, undefined, opts)
    assert.equal(proof.sha256, childSha)
    const deepProof = adapter.evidence.verify('ledger', deepRef, undefined, opts)
    assert.equal(deepProof.sha256, deepSha)
    const cur = adapter.evidence.current('ledger', childRef, undefined, opts)
    assert.equal(cur.status, 'UNCHANGED')
    assert.equal(cur.currentSha256, childSha)
  }

  // Tombstoned `prior` itself MUST still report MISSING / ENOENT (never leak the physical shadow!)
  assert.equal(adapter.evidence.current('ledger', priorRef, undefined, {}).status, 'MISSING')
  assert.throws(() => adapter.evidence.verify('ledger', priorRef, undefined, {}), { code: 'ENOENT' })

  // Invalid maxBytes STILL throws ARTIFACT_BYTE_POLICY_INVALID
  assert.throws(
    () => adapter.evidence.verify('ledger', childRef, undefined, { maxBytes: 0 }),
    { code: 'ARTIFACT_BYTE_POLICY_INVALID' },
  )
})
