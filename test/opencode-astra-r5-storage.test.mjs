// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { Worker } from 'node:worker_threads'
import { DatabaseSync } from 'node:sqlite'
import { digest } from 'unitflow-core/graph'
import { MemoryFlowJournalStore } from 'unitflow-core/engine/workflow/memory-journal-store.mjs'
import { createOpencodeStorageAdapter } from '../adapter/storage-adapter.mjs'
import { createOpencodeBlobStore } from '../adapter/blob-store.mjs'
import { WorkflowDatabase, sha256 } from '../adapter/workflow-database.mjs'
import {
  graphView,
  isReservedPhysicalStorageKey,
  legacyStorageBindings,
  openWorkflowStorage,
  storageBinding,
} from '../adapter/workflow-io.mjs'
import {
  TrackedGraphStore,
  legacyWitnessBinding,
  witnessBinding,
} from '../adapter/graph-presence.mjs'
import { SqliteFlowJournalStore } from '../adapter/sqlite-journal-store.mjs'
import { artifactCurrentIdentity, artifactProof, readArtifactIdentity, realProjectPath } from '../adapter/artifacts.mjs'
import { backupWorkflow, restoreWorkflow } from '../adapter/workflow-backup.mjs'
import { publishExclusiveFile } from '../platform/fs.mjs'
import { FileGraphStore, isReservedLedgerFile } from '../platform/store.mjs'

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
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  t.after(() => __ufWinSafeRm(dir))
  return dir
}

function createTempWorkspace(prefix) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  const projectRoot = path.join(root, 'project')
  const storageRoot = path.join(root, 'storage')
  const directory = path.join(storageRoot, 'workflow')
  fs.mkdirSync(projectRoot, { recursive: true, mode: 0o700 })
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 })
  return {
    root,
    projectRoot,
    storageRoot,
    directory,
    cleanup() {
      fs.rmSync(root, { recursive: true, force: true })
    },
  }
}

const genericLedgerOptions = {
  validate(doc) {
    if (!doc || typeof doc !== 'object' || !Number.isSafeInteger(doc.revision) || typeof doc.value !== 'string') {
      throw Object.assign(new Error('BAD_GENERIC'), { code: 'BAD_GENERIC' })
    }
    return doc
  },
  validateUpdate(prev, next) {
    if (next.revision !== (prev?.revision ?? 0) + 1) {
      throw Object.assign(new Error('BAD_REV'), { code: 'BAD_REV' })
    }
  },
}

function sealWitness(body) {
  return { ...body, checksum: digest(body) }
}

function stripOriginColumn(sqlitePath) {
  const raw = new DatabaseSync(sqlitePath)
  try {
    raw.exec('PRAGMA foreign_keys=OFF')
    raw.exec(`
      CREATE TABLE files_pre_origin(name TEXT PRIMARY KEY, parent TEXT NOT NULL, doc INTEGER NOT NULL REFERENCES documents,
        generation INTEGER NOT NULL, updated INTEGER NOT NULL) WITHOUT ROWID;
      INSERT INTO files_pre_origin SELECT name, parent, doc, generation, updated FROM files;
      DROP TABLE files;
      ALTER TABLE files_pre_origin RENAME TO files;
      CREATE INDEX file_directory ON files(parent,name);
      CREATE INDEX files_doc ON files(doc);
    `)
  } finally {
    raw.close()
  }
}

function runWorkerCode(code, workerData) {
  return new Promise((resolve, reject) => {
    const worker = new Worker(code, { eval: true, workerData })
    let result
    worker.once('message', msg => { result = msg })
    worker.once('error', reject)
    worker.once('exit', exitCode => {
      if (exitCode !== 0) reject(new Error(`Worker exited with code ${exitCode}`))
      else resolve(result)
    })
  })
}

// =============================================================================
// 1. OC R5 #1, #11, #12, #13, Pi R4 #6 & DSH R7 #11:
//    SQLite Migration Ordering, Origin Classification, Safe Open, Virtual Dir
//    Conversion in One Tx, & tx.db.close() Lifecycle Fence
// =============================================================================

test('[OC R5 #1] repairLegacyPaths() runs BEFORE origin classification so legacy backslash graph\\state & graph\\witness remain READY (both writable & read-only)', async t => {
  const ws = createTempWorkspace('opencode-r5-1-')
  let adapter = null
  t.after(async () => { try { if (adapter) await adapter.close() } finally { ws.cleanup() } })

  const binding = storageBinding(ws.storageRoot, ws.directory)
  const initStorage = openWorkflowStorage({ ...ws, storageFormat: 'sqlite' })
  const doc1 = { revision: 1, value: 'backslash-legacy-v1' }
  const wBinding = witnessBinding(ws.storageRoot, ws.directory, 'dynamic-context.json')
  const w1 = sealWitness({
    revision: 2,
    binding: wBinding,
    phase: 'COMMITTED',
    committed: doc1,
    candidateChecksum: digest(doc1),
  })
  initStorage.db.put('graph/state', Buffer.from(JSON.stringify(doc1) + '\n'), { revision: 1 })
  initStorage.db.put('graph/witness', Buffer.from(JSON.stringify(w1) + '\n'))
  initStorage.close()

  // Downgrade DB to pre-origin schema AND rewrite names with legacy Windows backslash separators.
  const sqliteFile = path.join(ws.directory, 'workflow.sqlite')
  stripOriginColumn(sqliteFile)
  const raw = new DatabaseSync(sqliteFile)
  try {
    raw.exec("UPDATE files SET name='graph\\state', parent='graph' WHERE name='graph/state'")
    raw.exec("UPDATE files SET name='graph\\witness', parent='graph' WHERE name='graph/witness'")
  } finally {
    raw.close()
  }

  // First inspect read-only BEFORE migration: TEMP views repair backslashes AND classify as legacy_ledger!
  const roDb = new WorkflowDatabase(ws.directory, binding, { readOnly: true })
  try {
    assert.equal(roDb.info('graph/state')?.origin, 'legacy_ledger')
    assert.equal(roDb.info('graph/witness')?.origin, 'legacy_ledger')
    assert.equal(roDb.info('graph/state', { publicOnly: true }), undefined)
  } finally {
    roDb.close()
  }

  // Reopen writable via storage adapter -> repairs backslashes BEFORE origin migration -> READY!
  adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  assert.equal(adapter._storage.db.info('graph/state')?.origin, 'legacy_ledger')
  assert.equal(adapter._storage.db.info('graph/witness')?.origin, 'legacy_ledger')
  const ledger = adapter.openLedger(genericLedgerOptions)
  const inspected = ledger.inspect()
  assert.equal(inspected.presence.state, 'READY', 'legacy backslash ledger must be READY, never NEVER_CREATED')
  assert.deepEqual(ledger.read(), doc1)
})

test('[OC R5 #12] two concurrent first openers racing origin migration succeed without duplicate column name error', async t => {
  const dir = mkTempDir(t, 'opencode-r5-12-')
  const initDb = new WorkflowDatabase(dir, 'race-origin-binding', { create: true })
  initDb.put('notes/a.txt', Buffer.from('hello'), { publicBlob: true })
  initDb.close()
  stripOriginColumn(path.join(dir, 'workflow.sqlite'))

  // Deterministic race interposition: inject completed migration from a second opener
  // RIGHT AFTER opener 1 detects missing `origin` column and BEFORE opener 1 runs ALTER TABLE.
  const origExec = DatabaseSync.prototype.exec
  let interposed = false
  const spyExec = t.mock.method(DatabaseSync.prototype, 'exec', function (sql, ...rest) {
    if (!interposed && typeof sql === 'string' && sql.trim() === 'BEGIN IMMEDIATE') {
      interposed = true
      const racer = new DatabaseSync(path.join(dir, 'workflow.sqlite'))
      try {
        racer.exec("ALTER TABLE files ADD COLUMN origin TEXT NOT NULL DEFAULT 'public'")
      } finally {
        racer.close()
      }
    }
    return origExec.call(this, sql, ...rest)
  })
  let db
  try {
    db = new WorkflowDatabase(dir, 'race-origin-binding')
  } finally {
    spyExec.mock.restore()
  }
  t.after(() => db?.close())
  assert.equal(interposed, true)
  assert.equal(db.hasOriginColumn, true)
  assert.equal(db.info('notes/a.txt')?.origin, 'public')

  // Also test genuine concurrent worker_threads first-open race on a fresh pre-origin DB.
  const dir2 = mkTempDir(t, 'opencode-r5-12-mt-')
  const initDb2 = new WorkflowDatabase(dir2, 'race-mt-binding', { create: true })
  initDb2.put('notes/b.txt', Buffer.from('mt'), { publicBlob: true })
  initDb2.close()
  stripOriginColumn(path.join(dir2, 'workflow.sqlite'))

  const dbUrl = new URL('../adapter/workflow-database.mjs', import.meta.url).href
  const workerScript = `
    import { parentPort, workerData } from 'node:worker_threads'
    const { WorkflowDatabase } = await import(workerData.dbUrl)
    const db = new WorkflowDatabase(workerData.dir, workerData.binding)
    const origin = db.info('notes/b.txt')?.origin
    db.close()
    parentPort.postMessage({ ok: true, origin })
  `
  const [r1, r2] = await Promise.all([
    runWorkerCode(workerScript, { dbUrl, dir: dir2, binding: 'race-mt-binding' }),
    runWorkerCode(workerScript, { dbUrl, dir: dir2, binding: 'race-mt-binding' }),
  ])
  assert.deepEqual(r1, { ok: true, origin: 'public' })
  assert.deepEqual(r2, { ok: true, origin: 'public' })
})

test('[Pi R4 #6] pre-origin SQLite migration & read-only open NEVER misclassify public graph/state sharing a deduped doc ID with a named ledger as legacy_ledger', async t => {
  const ws = createTempWorkspace('opencode-r5-pi-r4-6-')
  let adapter = null
  t.after(async () => { try { if (adapter) await adapter.close() } finally { ws.cleanup() } })

  const storage1 = openWorkflowStorage({ ...ws, storageFormat: 'sqlite' })
  const sharedDoc = { revision: 1, value: 'named-ledger-and-public-copy' }
  const sharedBytes = Buffer.from(JSON.stringify(sharedDoc) + '\n')
  const namedBinding = witnessBinding(ws.storageRoot, ws.directory, 'audit.json')
  const namedWitness = sealWitness({
    revision: 2,
    binding: namedBinding,
    digestVersion: 2,
    phase: 'COMMITTED',
    committed: sharedDoc,
    candidateChecksum: digest(sharedDoc),
  })
  const namedWitnessBytes = Buffer.from(JSON.stringify(namedWitness) + '\n')

  // Seed named ledger (.workflow-ledger/named/audit.json/*) AND identical public blobs at graph/state & graph/witness!
  storage1.db.put('.workflow-ledger/named/audit.json/state', sharedBytes, { internal: true, origin: 'ledger', kind: 'graph' })
  storage1.db.put('.workflow-ledger/named/audit.json/witness', namedWitnessBytes, { internal: true, origin: 'ledger', kind: 'witness' })
  storage1.db.put('graph/state', sharedBytes, { publicBlob: true })
  storage1.db.put('graph/witness', namedWitnessBytes, { publicBlob: true })

  // Confirm document deduplication caused identical doc IDs!
  assert.equal(
    storage1.db.info('graph/state').doc,
    storage1.db.info('.workflow-ledger/named/audit.json/state').doc,
    'fixture must share deduplicated doc ID',
  )
  const binding = storage1.binding
  storage1.close()

  // Simulate pre-origin SQLite schema without `origin` column.
  stripOriginColumn(path.join(ws.directory, 'workflow.sqlite'))

  // Read-only open MUST classify graph/state & graph/witness as 'public' (NEVER 'legacy_ledger')!
  const roDb = new WorkflowDatabase(ws.directory, binding, { readOnly: true })
  try {
    assert.equal(roDb.info('graph/state')?.origin, 'public')
    assert.equal(roDb.info('graph/witness')?.origin, 'public')
    assert.equal(roDb.info('.workflow-ledger/named/audit.json/state')?.origin, 'ledger')
  } finally {
    roDb.close()
  }

  // Writable open via adapter MUST keep graph/state & graph/witness as 'public', default ledger NEVER_CREATED, and named ledger READY!
  adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite' })

  assert.equal(adapter._storage.db.info('graph/state')?.origin, 'public')
  assert.equal(adapter._storage.db.info('graph/witness')?.origin, 'public')
  assert.equal(adapter.blobs.exists('graph/state'), true)
  assert.deepEqual(JSON.parse(adapter.blobs.readText('graph/state')), sharedDoc)

  const defaultLedger = adapter.openLedger(genericLedgerOptions)
  assert.equal(defaultLedger.inspect().presence.state, 'NEVER_CREATED')
  const namedLedger = adapter.openLedger({ ...genericLedgerOptions, fileName: 'audit.json' })
  assert.equal(namedLedger.inspect().presence.state, 'READY')
  assert.deepEqual(namedLedger.read(), sharedDoc)
})

test('[OC R5 #11] SQLite blobs.tx() converts physical regular file "prior" into virtual directory "prior/child" in ONE transaction (and preserves "prior" on rollback)', async t => {
  const ws = createTempWorkspace('opencode-r5-11-')
  const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })
  const blobs = adapter.blobs

  const priorPath = path.join(ws.directory, 'prior')
  fs.writeFileSync(priorPath, 'legacy-physical-prior', { mode: 0o600 })

  // Rollback case: delete + write child + abort -> physical 'prior' stays completely intact!
  assert.throws(() => {
    blobs.tx(() => {
      blobs.delete('prior')
      blobs.writeBytes('prior/child', Buffer.from('aborted-child'))
      blobs.writeBytes('prior/deep/leaf', Buffer.from('aborted-leaf'))
      assert.equal(blobs.readText('prior/child'), 'aborted-child')
      assert.equal(blobs.readText('prior/deep/leaf'), 'aborted-leaf')
      assert.equal(blobs.stat('prior')?.isDirectory, true)
      blobs.delete('prior/deep/leaf')
      assert.equal(blobs.exists('prior/deep/leaf'), false)
      throw new Error('ROLLBACK_PRIOR')
    })
  }, /ROLLBACK_PRIOR/)

  assert.equal(fs.lstatSync(priorPath).isFile(), true)
  assert.equal(blobs.readText('prior'), 'legacy-physical-prior')
  assert.equal(blobs.exists('prior/child'), false)

  // Commit case: delete physical 'prior' and write 'prior/child' + 'prior/sub/leaf' in ONE tx!
  blobs.tx(() => {
    blobs.delete('prior')
    blobs.writeBytes('prior/child', Buffer.from('committed-child'))
    blobs.writeBytes('prior/sub/leaf', Buffer.from('committed-leaf'))
  })

  assert.equal(fs.existsSync(priorPath), false, 'onCommit must unlink physical prior file')
  assert.equal(blobs.readText('prior/child'), 'committed-child')
  assert.equal(blobs.readText('prior/sub/leaf'), 'committed-leaf')
  assert.equal(blobs.stat('prior')?.isDirectory, true)
})

test('[OC R5 #13] openWorkflowStorage() closes DatabaseSync with zero handle leaks if sampleInitialBackupWatermark() throws EIO', t => {
  const ws = createTempWorkspace('opencode-r5-13-')
  t.after(() => ws.cleanup())

  // First initialize the DB cleanly so reopening goes directly through selectDatabase -> sampleInitialBackupWatermark.
  const first = openWorkflowStorage({ ...ws, storageFormat: 'sqlite' })
  first.close()

  const origExec = DatabaseSync.prototype.exec
  const origClose = DatabaseSync.prototype.close
  const openedDbs = []
  let closeCount = 0
  let injected = false

  const spyClose = t.mock.method(DatabaseSync.prototype, 'close', function (...args) {
    closeCount++
    return origClose.apply(this, args)
  })
  const spyExec = t.mock.method(DatabaseSync.prototype, 'exec', function (sql, ...args) {
    if (typeof sql === 'string' && sql.trim() === 'BEGIN' && !injected) {
      injected = true
      openedDbs.push(this)
      throw Object.assign(new Error('EIO: injected watermark snapshot error'), { code: 'EIO' })
    }
    return origExec.call(this, sql, ...args)
  })
  try {
    assert.throws(
      () => openWorkflowStorage({ ...ws, storageFormat: 'sqlite' }),
      { code: 'EIO' },
    )
  } finally {
    spyExec.mock.restore()
    spyClose.mock.restore()
  }

  assert.equal(injected, true)
  assert.equal(openedDbs.length, 1)
  assert.equal(openedDbs[0].isOpen, false, 'DatabaseSync handle MUST be closed on startup failure')
  assert.ok(closeCount >= 1)

  // Subsequent reopen succeeds cleanly (empty registry, healthy DB).
  const reopened = openWorkflowStorage({ ...ws, storageFormat: 'sqlite' })
  assert.ok(reopened?.db)
  reopened.close()
})

test('[DSH R7 #11] tx.db.close(), tx.db.open(), tx.close(), tagStore.db.close(), and journal tx.close() are blocked without closing shared SQLite DB', t => {
  const dir = mkTempDir(t, 'opencode-r5-dsh-11-')
  const db = new WorkflowDatabase(dir, 'lifecycle-fence', { create: true })
  t.after(() => db.close())

  db.transaction(tx => {
    const tag = tx.db.createTagStore()
    assert.throws(() => tx.db.close(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    assert.throws(() => tx.db.open(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    assert.throws(() => tx.close(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    assert.throws(() => tag.db.close(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    tx.put('still-open.txt', Buffer.from('alive'), { publicBlob: true })
  })

  // Even if called inside an async tx callback before returning a Promise, DB stays open!
  assert.throws(() => {
    db.transaction(tx => {
      try { tx.db.close() } catch {}
      return Promise.resolve('illegal')
    })
  }, { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })

  assert.equal(db.db.isOpen, true)
  assert.equal(db.read('still-open.txt').toString('utf8'), 'alive')

  const journal = new SqliteFlowJournalStore({ workflowDatabase: db })
  t.after(() => journal.close())
  journal.tx(tx => {
    assert.throws(() => tx.close(), { code: 'FLOW_TRANSACTION_LIFECYCLE_FORBIDDEN' })
  })
  assert.equal(db.db.isOpen, true)
})

// =============================================================================
// 2. OC R5 #2, #5 & Pi R4 #14:
//    Legacy Windows Storage Marker Upgrade, Witness Downgrade Prevention,
//    & First Case-Changed Windows Reopen
// =============================================================================

test('[OC R5 #5] raw-case pre-upgrade Windows .workflow-storage-v1 marker & instance.binding open cleanly and upgrade to canonical binding', t => {
  // Verify exact binding math from Codex R5 #5 evidence: C:\Data -> C:\Data\Work
  const rawWinBinding = sha256(JSON.stringify(['C:\\Data', 'C:\\Data\\Work']))
  const normWinBinding = storageBinding('C:\\Data', 'C:\\Data\\Work', 'win32')
  assert.ok(rawWinBinding.startsWith('854fe4590731'))
  assert.ok(normWinBinding.startsWith('ac093bf92e0f'))
  assert.equal(legacyStorageBindings('C:\\Data', 'C:\\Data\\Work', 'win32').has(rawWinBinding), true)

  // Real on-disk upgrade with mixed-case paths under platform: 'win32'
  const wsRoot = mkTempDir(t, 'opencode-r5-5-')
  const storageRoot = path.join(wsRoot, 'WinData')
  const directory = path.join(storageRoot, 'WorkDir')
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 })

  const legacyBinding = sha256(JSON.stringify([storageRoot, directory]))
  const canonicalBinding = storageBinding(storageRoot, directory, 'win32')
  assert.notEqual(legacyBinding, canonicalBinding)

  // Seed pre-upgrade SQLite DB, .workflow-storage-v1 marker, and legacy external identity using raw-case binding.
  const seedDb = new WorkflowDatabase(directory, legacyBinding, { create: true })
  seedDb.put('hello.txt', Buffer.from('pre-upgrade-win'), { publicBlob: true })
  seedDb.close()
  fs.writeFileSync(path.join(directory, '.workflow-storage-v1'), legacyBinding + '\n', { mode: 0o600 })
  const legacyExtDir = path.join(storageRoot, '.opencode', 'workflow-sqlite-v1')
  fs.mkdirSync(legacyExtDir, { recursive: true, mode: 0o700 })
  const legacyExtFile = path.join(legacyExtDir, legacyBinding)
  fs.writeFileSync(legacyExtFile, legacyBinding + '\n', { mode: 0o600 })

  // Opening with platform: 'win32' MUST succeed and upgrade marker, instance.binding, & external identity!
  const opened = openWorkflowStorage({ projectRoot: storageRoot, storageRoot, directory, storageFormat: 'sqlite', platform: 'win32' })
  t.after(() => opened.close())
  assert.equal(opened.binding, canonicalBinding)
  assert.equal(opened.db.read('hello.txt').toString('utf8'), 'pre-upgrade-win')
  assert.equal(opened.db.q('SELECT binding FROM instance WHERE id=1').get().binding, canonicalBinding)
  assert.equal(fs.readFileSync(path.join(directory, '.workflow-storage-v1'), 'utf8'), canonicalBinding + '\n')
  assert.equal(fs.existsSync(path.join(legacyExtDir, canonicalBinding)), true)
  assert.equal(fs.existsSync(legacyExtFile), false, 'superseded legacy external identity file should be removed')

  // Unrelated / tampered binding MUST still fail with WORKFLOW_STORAGE_IDENTITY_MISMATCH!
  const badRoot = path.join(wsRoot, 'BadData')
  const badDir = path.join(badRoot, 'BadWork')
  fs.mkdirSync(badDir, { recursive: true, mode: 0o700 })
  const badDb = new WorkflowDatabase(badDir, '0'.repeat(64), { create: true })
  badDb.close()
  fs.writeFileSync(path.join(badDir, '.workflow-storage-v1'), '0'.repeat(64) + '\n', { mode: 0o600 })
  assert.throws(
    () => openWorkflowStorage({ projectRoot: badRoot, storageRoot: badRoot, directory: badDir, storageFormat: 'sqlite', platform: 'win32' }),
    { code: 'WORKFLOW_STORAGE_IDENTITY_MISMATCH' },
  )
})

test('[OC R5 #2] files-mode witness migration IMMEDIATELY removes old legacy witness dir and NEVER authorizes a downgrade if canonical witness goes missing', t => {
  const ws = createTempWorkspace('opencode-r5-2-')
  t.after(() => ws.cleanup())

  const mixedRoot = path.join(ws.root, 'WinRoot')
  const mixedDir = path.join(mixedRoot, 'WorkDir')
  fs.mkdirSync(mixedDir, { recursive: true, mode: 0o700 })

  const fileName = 'dynamic-context.json'
  const canonical = witnessBinding(mixedRoot, mixedDir, fileName, 'win32')
  const legacy = legacyWitnessBinding(mixedRoot, mixedDir, fileName)
  assert.notEqual(canonical, legacy)

  const doc1 = { revision: 1, value: 'legacy-rev-1' }
  const legacyWitness = sealWitness({
    revision: 2,
    binding: legacy,
    phase: 'COMMITTED',
    committed: doc1,
    candidateChecksum: digest(doc1),
  })

  fs.writeFileSync(path.join(mixedDir, fileName), JSON.stringify(doc1) + '\n', { mode: 0o600 })
  const legacyWitnessDir = path.join(mixedRoot, '.opencode', 'workflow-witnesses-v1', legacy)
  const canonicalWitnessDir = path.join(mixedRoot, '.opencode', 'workflow-witnesses-v1', canonical)
  fs.mkdirSync(legacyWitnessDir, { recursive: true, mode: 0o700 })
  fs.writeFileSync(path.join(legacyWitnessDir, 'witness.json'), JSON.stringify(legacyWitness) + '\n', { mode: 0o600 })

  const store = new TrackedGraphStore({
    projectRoot: mixedRoot,
    directory: mixedDir,
    fileName,
    platform: 'win32',
    codec: null,
    validator: genericLedgerOptions.validate,
    updateValidator: genericLedgerOptions.validateUpdate,
  })

  assert.equal(store.inspect().presence.state, 'READY')
  const doc2 = { revision: 2, value: 'migrated-rev-2' }
  store.compareAndSwap(1, () => doc2)
  assert.equal(store.inspect().presence.state, 'READY')

  // Layer 1: Legacy witness directory MUST be cleaned up immediately on canonical commit!
  assert.equal(fs.existsSync(path.join(legacyWitnessDir, 'witness.json')), false, 'legacy witness.json must be removed after migration')
  assert.equal(fs.existsSync(legacyWitnessDir), false, 'legacy witness directory must be removed after migration')
  assert.equal(fs.existsSync(path.join(canonicalWitnessDir, 'witness.json')), true)

  // Make canonical witness unavailable -> MUST be COMMIT_WITNESS_MISSING, canRestore: false!
  fs.unlinkSync(path.join(canonicalWitnessDir, 'witness.json'))
  const missingPlan = store.recoveryPlan()
  assert.equal(missingPlan.state, 'COMMIT_WITNESS_MISSING')
  assert.equal(missingPlan.canRestore, false)

  // Also test removing the entire canonical witness directory and reopening a fresh store.
  fs.rmSync(canonicalWitnessDir, { recursive: true, force: true })
  const reopened = new TrackedGraphStore({
    projectRoot: mixedRoot,
    directory: mixedDir,
    fileName,
    platform: 'win32',
    codec: null,
    validator: genericLedgerOptions.validate,
    updateValidator: genericLedgerOptions.validateUpdate,
  })
  assert.equal(reopened.recoveryPlan().state, 'COMMIT_WITNESS_MISSING')
  assert.equal(reopened.recoveryPlan().canRestore, false)

  // Layer 2 (defense-in-depth): Even if an old legacy rev-1 witness somehow survived
  // on disk while canonical witness went missing, it MUST NEVER classify rev-2 as
  // GRAPH_WITNESS_CONFLICT or authorize a downgrade back to rev-1!
  fs.mkdirSync(legacyWitnessDir, { recursive: true, mode: 0o700 })
  fs.writeFileSync(path.join(legacyWitnessDir, 'witness.json'), JSON.stringify(legacyWitness) + '\n', { mode: 0o600 })

  const staleInspect = reopened.inspect()
  assert.equal(staleInspect.presence.state, 'COMMIT_WITNESS_MISSING', 'stale legacy rev-1 witness must never override intact rev-2 graph')
  const stalePlan = reopened.recoveryPlan(staleInspect)
  assert.equal(stalePlan.canRestore, false)
  assert.throws(() => reopened.restore(legacyWitness.checksum), { code: 'GRAPH_RECOVERY_WITNESS_CHANGED' })
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(mixedDir, fileName), 'utf8')), doc2, 'rev-2 graph must NEVER be downgraded to rev-1')
})

test('[Pi R4 #14] first Windows reopen under changed case (c:\\data\\work vs sealed C:\\Data\\Work) finds legacy witness as READY', t => {
  const ws = createTempWorkspace('opencode-r5-pi-r4-14-')
  t.after(() => ws.cleanup())

  // Simulate case-insensitive Windows filesystem where on-disk casing is C:\Data\Work
  // while the caller reopens with lowercase c:\data and c:\data\work.
  const winRootDisk = 'C:\\Data'
  const winDirDisk = 'C:\\Data\\Work'
  const winRootLower = 'c:\\data'
  const winDirLower = 'c:\\data\\work'
  const fileName = 'dynamic-context.json'

  const sealedLegacyBinding = legacyWitnessBinding(winRootDisk, winDirDisk, fileName)
  const canonical = witnessBinding(winRootLower, winDirLower, fileName, 'win32')
  assert.notEqual(sealedLegacyBinding, canonical)

  const doc1 = { revision: 1, value: 'sealed-under-C-Data-Work' }
  const legacyWitness = sealWitness({
    revision: 2,
    binding: sealedLegacyBinding,
    phase: 'COMMITTED',
    committed: doc1,
    candidateChecksum: digest(doc1),
  })

  // Map Windows paths onto real temp storage via custom factory + mocked realpathSync.native & lstatSync.
  const realBackingDir = path.join(ws.root, 'backing')
  const realLegacyWitnessDir = path.join(realBackingDir, '.opencode', 'workflow-witnesses-v1', sealedLegacyBinding)
  fs.mkdirSync(realLegacyWitnessDir, { recursive: true, mode: 0o700 })
  const winLegacyWitnessDir = path.win32.join(winRootLower, '.opencode', 'workflow-witnesses-v1', sealedLegacyBinding)

  const origRealpathNative = fs.realpathSync.native
  const origLstat = fs.lstatSync
  const spyRealpath = t.mock.method(fs.realpathSync, 'native', p => {
    const s = String(p)
    if (s.toLowerCase() === winRootLower) return winRootDisk
    if (s.toLowerCase() === winDirLower) return winDirDisk
    return origRealpathNative(p)
  })
  const spyLstat = t.mock.method(fs, 'lstatSync', (p, opts) => {
    if (String(p).toLowerCase() === winLegacyWitnessDir.toLowerCase()) {
      return origLstat(realLegacyWitnessDir, opts)
    }
    return origLstat(p, opts)
  })

  const memDocs = new Map([
    [path.win32.join(winDirLower, fileName).toLowerCase(), doc1],
    [path.win32.join(winLegacyWitnessDir, 'witness.json').toLowerCase(), legacyWitness],
  ])

  const memFactory = cfg => {
    const file = path.win32.join(cfg.directory, cfg.fileName)
    const key = file.toLowerCase()
    return {
      projectRoot: cfg.projectRoot,
      directory: cfg.directory,
      file,
      readOnly: Boolean(cfg.readOnly),
      read() {
        const val = memDocs.get(key)
        if (!val) return null
        cfg.validator(val)
        return structuredClone(val)
      },
      compareAndSwap(expected, update) {
        const prev = this.read()
        if ((prev?.revision ?? 0) !== expected) throw Object.assign(new Error('CAS_CONFLICT'), { code: 'CAS_CONFLICT' })
        const next = update(prev)
        cfg.validator(next)
        cfg.updateValidator(prev, next)
        memDocs.set(key, structuredClone(next))
        return structuredClone(next)
      },
    }
  }

  try {
    const store = new TrackedGraphStore(
      {
        projectRoot: winRootLower,
        directory: winDirLower,
        fileName,
        platform: 'win32',
        codec: null,
        validator: genericLedgerOptions.validate,
        updateValidator: genericLedgerOptions.validateUpdate,
      },
      memFactory,
    )

    const inspected = store.inspect()
    assert.equal(inspected.presence.state, 'READY', 'first case-changed Windows reopen MUST find legacy witness as READY')
    assert.deepEqual(store.read(), doc1)
  } finally {
    spyLstat.mock.restore()
    spyRealpath.mock.restore()
  }
})

// =============================================================================
// 3. OC R5 #3, #7, Pi R4 #2, #10, & DSH R7 #2, #20:
//    Bulletproof Files-Mode blobs.tx() & Read Isolation
// =============================================================================

test('[OC R5 #3] files-mode exclusive tx losing race to an independent wx creator NEVER unlinks the winner file during rollback', t => {
  const dir = mkTempDir(t, 'opencode-r5-3-')
  const blobs = createOpencodeBlobStore({ directory: dir }, null)
  const key = 'contested.bin'
  const fullPath = path.join(dir, key)

  // Simulate independent wx creator winning publication right before linkSync!
  const origLink = fs.linkSync
  let independentWon = false
  const spyLink = t.mock.method(fs, 'linkSync', (from, to) => {
    if (path.resolve(String(to)) === path.resolve(fullPath)) {
      independentWon = true
      fs.writeFileSync(fullPath, 'WINNING-INDEPENDENT-WRITER', { flag: 'wx', mode: 0o600 })
    }
    return origLink(from, to)
  })
  try {
    assert.throws(() => {
      blobs.tx(() => {
        blobs.writeBytes('other.txt', Buffer.from('should-rollback'))
        blobs.writeBytes(key, Buffer.from('LOSING-TX'), { exclusive: true })
      })
    }, { code: 'EEXIST' })
  } finally {
    spyLink.mock.restore()
  }

  assert.equal(independentWon, true)
  assert.equal(fs.existsSync(fullPath), true, 'rollback MUST NOT delete the independent winner file!')
  assert.equal(fs.readFileSync(fullPath, 'utf8'), 'WINNING-INDEPENDENT-WRITER')
  assert.equal(fs.existsSync(path.join(dir, 'other.txt')), false, 'tx own mutations must still roll back')

  // Control (POSIX): if OUR exclusive write wins publication and THEN syncDir throws EIO,
  // onPublished DID fire -> rollback MUST delete OUR newly created file!
  // (Windows does not support opening directory handles for fsync; syncDirectory is a Win32 no-op.)
  if (process.platform !== 'win32') {
    const key2 = 'owned-publish.bin'
    const origFsync = fs.fsyncSync
    let injectedDirEio = false
    const spyFsync = t.mock.method(fs, 'fsyncSync', fd => {
      let isDir = false
      try { isDir = fs.fstatSync(fd).isDirectory() } catch {}
      if (isDir && !injectedDirEio) {
        injectedDirEio = true
        throw Object.assign(new Error('EIO: post-publish dir sync failure'), { code: 'EIO' })
      }
      return origFsync(fd)
    })
    try {
      assert.throws(() => {
        blobs.tx(() => {
          blobs.writeBytes(key2, Buffer.from('MY-UNSYNCED-FILE'), { exclusive: true })
        })
      }, { code: 'EIO' })
    } finally {
      spyFsync.mock.restore()
    }
    assert.equal(injectedDirEio, true)
    assert.equal(fs.existsSync(path.join(dir, key2)), false, 'file published by this tx must roll back on post-publish sync EIO')
  }
})

test('[OC R5 #7] files-mode rollback NEVER silently swallows EIO and throws AggregateError([origError, rollbackError])', t => {
  const dir = mkTempDir(t, 'opencode-r5-7-')
  const blobs = createOpencodeBlobStore({ directory: dir }, null)
  blobs.writeBytes('keep.txt', Buffer.from('original-keep'))

  const newFile = path.join(dir, 'uncommitted.txt')
  const origUnlink = fs.unlinkSync
  let injectedRollbackEio = false
  const spyUnlink = t.mock.method(fs, 'unlinkSync', (target, ...rest) => {
    if (!injectedRollbackEio && path.resolve(String(target)) === path.resolve(newFile)) {
      injectedRollbackEio = true
      throw Object.assign(new Error('EIO: rollback unlink failure'), { code: 'EIO' })
    }
    return origUnlink(target, ...rest)
  })
  let caught
  try {
    blobs.tx(() => {
      blobs.writeBytes('keep.txt', Buffer.from('mutated-keep'))
      blobs.writeBytes('uncommitted.txt', Buffer.from('uncommitted'))
      throw Object.assign(new Error('CALLBACK_ABORT'), { code: 'CALLBACK_ABORT' })
    })
  } catch (err) {
    caught = err
  } finally {
    spyUnlink.mock.restore()
  }

  assert.equal(injectedRollbackEio, true)
  assert.ok(caught instanceof AggregateError, 'rollback error must surface as AggregateError, never swallowed')
  assert.equal(caught.errors.length, 2)
  assert.equal(caught.errors[0].code, 'CALLBACK_ABORT')
  assert.equal(caught.errors[1].code, 'EIO')
  // Phase 3 still ran and restored 'keep.txt' on disk despite Phase 1 EIO,
  // while failed rollback leaves .blobs-tx.epoch ODD (rollback_failed) so
  // guarded blob reads fail closed with WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION.
  assert.equal(fs.readFileSync(path.join(dir, 'keep.txt'), 'utf8'), 'original-keep')
  assert.throws(
    () => blobs.readText('keep.txt'),
    err => err?.code === 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION',
  )
})

test('[Pi R4 #2 & DSH R7 #20] files-mode reads acquire RW isolation (never reading aborted tentative bytes) AND work on read-only idle stores', async t => {
  const dir = mkTempDir(t, 'opencode-r5-pi-r4-2-')
  const blobsA = createOpencodeBlobStore({ directory: dir }, null)
  const blobsB = createOpencodeBlobStore({ directory: dir }, null)
  blobsA.writeBytes('k.txt', Buffer.from('before'))

  // (a) Same-thread writer active -> external handle reads fail with EBUSY (never read tentative!).
  let readErrCode = null
  let rangeErrCode = null
  let existsErrCode = null
  let statErrCode = null
  let listErrCode = null
  assert.throws(() => {
    blobsA.tx(() => {
      blobsA.writeBytes('k.txt', Buffer.from('tentative'))
      assert.equal(blobsA.readText('k.txt'), 'tentative', 'tx reads its own uncommitted write')
      try { blobsB.readText('k.txt') } catch (e) { readErrCode = e.code }
      try { blobsB.readRange('k.txt', 0, 4) } catch (e) { rangeErrCode = e.code }
      try { blobsB.exists('k.txt') } catch (e) { existsErrCode = e.code }
      try { blobsB.stat('k.txt') } catch (e) { statErrCode = e.code }
      try { blobsB.list('') } catch (e) { listErrCode = e.code }
      throw new Error('ABORT_TX')
    })
  }, /ABORT_TX/)
  assert.equal(readErrCode, 'EBUSY')
  assert.equal(rangeErrCode, 'EBUSY')
  assert.equal(existsErrCode, 'EBUSY')
  assert.equal(statErrCode, 'EBUSY')
  assert.equal(listErrCode, 'EBUSY')
  assert.equal(blobsB.readText('k.txt'), 'before')

  // (b) Pi R4 #2 exact interleaving: reader starts first, then writer tries to interleave mid-read -> writer blocked!
  const kPath = path.join(dir, 'k.txt')
  const origOpen = fs.openSync
  let writerBlockedCode = null
  let triedInterleave = false
  const spyOpen = t.mock.method(fs, 'openSync', (file, ...rest) => {
    if (!triedInterleave && path.resolve(String(file)) === path.resolve(kPath)) {
      triedInterleave = true
      try {
        blobsA.tx(() => {
          blobsA.writeBytes('k.txt', Buffer.from('tentative-interleaved'))
          throw new Error('ABORT')
        })
      } catch (e) {
        writerBlockedCode = e.code
      }
    }
    return origOpen(file, ...rest)
  })
  let observed
  try {
    observed = blobsB.readText('k.txt')
  } finally {
    spyOpen.mock.restore()
  }
  assert.equal(triedInterleave, true)
  assert.equal(writerBlockedCode, 'EBUSY', 'writer must be blocked while reader holds shared RW lock')
  assert.equal(observed, 'before')

  // (c) Cross-worker concurrent tx rollback -> worker reader waits and NEVER observes 'tentative'!
  const blobStoreUrl = new URL('../adapter/blob-store.mjs', import.meta.url).href
  const sab = new SharedArrayBuffer(8)
  const flags = new Int32Array(sab)
  const writerWorker = runWorkerCode(`
    import { parentPort, workerData } from 'node:worker_threads'
    const { createOpencodeBlobStore } = await import(workerData.blobStoreUrl)
    const flags = new Int32Array(workerData.sab)
    const blobs = createOpencodeBlobStore({ directory: workerData.dir }, null)
    try {
      blobs.tx(() => {
        blobs.writeBytes('k.txt', Buffer.from('tentative-worker'))
        Atomics.store(flags, 0, 1)
        Atomics.notify(flags, 0, 1)
        Atomics.wait(flags, 1, 0, 80)
        throw new Error('ROLLBACK_WORKER')
      })
    } catch {}
    parentPort.postMessage({ rolledBack: true })
  `, { blobStoreUrl, dir, sab })

  Atomics.wait(flags, 0, 0, 2000)
  assert.equal(Atomics.load(flags, 0), 1)
  const crossWorkerRead = blobsB.readText('k.txt')
  await writerWorker
  assert.equal(crossWorkerRead, 'before', 'cross-worker reader must NEVER observe uncommitted tentative bytes')

  // (d) DSH R7 #20: Read-only (chmod 0o500) idle files-mode store remains readable without EACCES!
  if (process.platform !== 'win32' && typeof process.getuid === 'function' && process.getuid() !== 0) {
    const roDir = mkTempDir(t, 'opencode-r5-dsh-20-')
    const roBlobs = createOpencodeBlobStore({ directory: roDir }, null)
    roBlobs.writeBytes('idle.txt', Buffer.from('readonly-ok'))
    // Remove rw lock file before making directory 0o500 so openBlobsRwGuard hits SQLITE_CANTOPEN/EACCES!
    try { fs.unlinkSync(path.join(roDir, '.blobs-tx.lock.rw')) } catch {}
    fs.chmodSync(roDir, 0o500)
    try {
      assert.equal(roBlobs.readText('idle.txt'), 'readonly-ok')
      assert.equal(roBlobs.exists('idle.txt'), true)
      assert.deepEqual(roBlobs.list(''), ['idle.txt'])
    } finally {
      fs.chmodSync(roDir, 0o700)
    }
    // If .blobs-tx.lock.owner IS present on a read-only store, read MUST fail closed with EBUSY!
    fs.writeFileSync(path.join(roDir, '.blobs-tx.lock.owner'), '{"active":true}', { mode: 0o600 })
    fs.chmodSync(roDir, 0o500)
    try {
      assert.throws(() => roBlobs.readText('idle.txt'), { code: 'EBUSY' })
    } finally {
      fs.chmodSync(roDir, 0o700)
      fs.unlinkSync(path.join(roDir, '.blobs-tx.lock.owner'))
    }
  }
})

test('[Pi R4 #10] files-mode rollback preserves exact POSIX modes (0644, 0755, 0444) even under umask 0077', t => {
  if (process.platform === 'win32') return
  const dir = mkTempDir(t, 'opencode-r5-pi-r4-10-')
  const blobs = createOpencodeBlobStore({ directory: dir }, null)

  const cases = [
    ['readable.txt', 0o644, 'v-644'],
    ['script.sh', 0o755, 'v-755'],
    ['immutable.txt', 0o444, 'v-444'],
  ]
  for (const [name, mode, body] of cases) {
    blobs.writeBytes(name, Buffer.from(body))
    fs.chmodSync(path.join(dir, name), mode)
  }

  const prevUmask = process.umask(0o077)
  try {
    assert.throws(() => {
      blobs.tx(() => {
        for (const [name] of cases) {
          blobs.writeBytes(name, Buffer.from('overwritten'))
        }
        throw new Error('ROLLBACK_MODES')
      })
    }, /ROLLBACK_MODES/)
  } finally {
    process.umask(prevUmask)
  }

  for (const [name, mode, body] of cases) {
    assert.equal(blobs.readText(name), body)
    assert.equal(
      fs.lstatSync(path.join(dir, name)).mode & 0o777,
      mode,
      `mode of ${name} must be restored to 0${mode.toString(8)} independent of umask`,
    )
  }
})

test('[DSH R7 #2] case-alias rollback in files-mode blobs.tx() shares ONE pre-image entry for "Receipt" and "receipt"', t => {
  const dir = mkTempDir(t, 'opencode-r5-dsh-2-')
  const blobs = createOpencodeBlobStore({ directory: dir }, null)

  const upperPath = path.join(dir, 'Receipt')
  const lowerPath = path.join(dir, 'receipt')

  // Simulate case-insensitive volume on Linux: redirect 'receipt' path operations to 'Receipt'
  // (sharing exact same dev/ino!).
  const mapCase = p => (path.resolve(String(p)) === path.resolve(lowerPath) ? upperPath : p)
  const origLstat = fs.lstatSync
  const origOpen = fs.openSync
  const origRename = fs.renameSync
  const origRealpath = fs.realpathSync
  const spyLstat = t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(mapCase(p), opts))
  const spyOpen = t.mock.method(fs, 'openSync', (p, ...rest) => origOpen(mapCase(p), ...rest))
  const spyRename = t.mock.method(fs, 'renameSync', (from, to) => origRename(mapCase(from), mapCase(to)))
  const spyRealpath = t.mock.method(fs, 'realpathSync', (p, opts) => origRealpath(mapCase(p), opts))

  try {
    assert.throws(() => {
      blobs.tx(() => {
        blobs.writeBytes('Receipt', Buffer.from('tentative-upper'))
        blobs.writeBytes('receipt', Buffer.from('tentative-lower'))
        throw new Error('ABORT_CASE_ALIAS')
      })
    }, /ABORT_CASE_ALIAS/)
  } finally {
    spyRealpath.mock.restore()
    spyRename.mock.restore()
    spyOpen.mock.restore()
    spyLstat.mock.restore()
  }

  assert.equal(fs.existsSync(upperPath), false, 'aborted case-alias write MUST be deleted on rollback, never restored!')
  assert.equal(fs.existsSync(lowerPath), false)
})

// =============================================================================
// 4. OC R5 #6 & Pi R4 #3, #4, #5, #12, #13:
//    Cross-Process Persistent Named Files-Mode Ledger Protection
// =============================================================================

test('[OC R5 #6 & Pi R4 #3/#4/#5/#12/#13] persistent .workflow-ledgers.json, fail-closed reads, pre-upgrade witness detection, reserved ledger filenames, & evidence port parity', async t => {
  const ws = createTempWorkspace('opencode-r5-6-')
  const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

  // Pi R4 #12: Reserved storage filenames rejected in BOTH files and SQLite modes!
  const reservedNames = [
    'workflow.sqlite',
    'flow-journal.sqlite',
    'flow-journal.sqlite-wal',
    'flow-journal.sqlite-shm',
    'custom.lock',
    'recovery',
    'media-pins',
    '.blobs-tx.lock',
    '.workflow-ledgers.json',
    '.empty-mask',
    'sub/ledger.json',
    '..',
  ]
  for (const badName of reservedNames) {
    assert.throws(
      () => adapter.openLedger({ ...genericLedgerOptions, fileName: badName }),
      { code: 'WORKFLOW_STORAGE_RESERVED_PATH' },
      `files openLedger must reject reserved filename ${badName}`,
    )
    assert.throws(
      () => new FileGraphStore({
        projectRoot: ws.storageRoot,
        directory: ws.directory,
        fileName: badName,
        validator: genericLedgerOptions.validate,
        updateValidator: genericLedgerOptions.validateUpdate,
      }),
      { code: 'WORKFLOW_STORAGE_RESERVED_PATH' },
      `FileGraphStore must reject reserved filename ${badName}`,
    )
  }
  // On POSIX, backslash is not a directory separator (Pi R11 #11), so FileGraphStore still rejects sub\ledger.json via strict ledger policy while Windows treats it as reserved.
  assert.throws(
    () => adapter.openLedger({ ...genericLedgerOptions, fileName: 'sub\\ledger.json' }),
    { code: process.platform === 'win32' ? 'WORKFLOW_STORAGE_RESERVED_PATH' : 'INVALID_STORE_POLICY' },
    'files openLedger must reject sub\\ledger.json',
  )
  assert.throws(
    () => new FileGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      fileName: 'sub\\ledger.json',
      platform: 'win32',
      validator: genericLedgerOptions.validate,
      updateValidator: genericLedgerOptions.validateUpdate,
    }),
    { code: 'WORKFLOW_STORAGE_RESERVED_PATH' },
    'FileGraphStore must reject sub\\ledger.json as reserved on win32',
  )
  const wsSql = createTempWorkspace('opencode-r5-pi-12-sql-')
  const sqlAdapter = createOpencodeStorageAdapter({ ...wsSql, storageFormat: 'sqlite' })
  t.after(async () => { try { await sqlAdapter.close() } finally { wsSql.cleanup() } })
  for (const badName of ['flow-journal.sqlite', 'workflow.sqlite', 'recovery', '.workflow-ledgers.json']) {
    assert.throws(
      () => sqlAdapter.openLedger({ ...genericLedgerOptions, fileName: badName }),
      { code: 'WORKFLOW_STORAGE_RESERVED_PATH' },
      `sqlite openLedger must reject reserved filename ${badName}`,
    )
  }

  // Open & commit named files-mode ledger 'audit.json' -> persists to .workflow-ledgers.json!
  const auditLedger = adapter.openLedger({ ...genericLedgerOptions, fileName: 'audit.json' })
  const auditDoc = { revision: 1, value: 'secret-audit-state' }
  auditLedger.compareAndSwap(0, () => auditDoc)
  adapter.blobs.writeBytes('public.txt', Buffer.from('public-ok'))

  assert.equal(isReservedPhysicalStorageKey('.workflow-ledgers.json'), true)
  const manifestPath = path.join(ws.directory, '.workflow-ledgers.json')
  assert.equal(fs.existsSync(manifestPath), true)
  assert.deepEqual(JSON.parse(fs.readFileSync(manifestPath, 'utf8')).ledgers, ['audit.json'])

  // Pi R4 #13: evidence port & artifacts reject named files-mode ledger!
  const auditSha = sha256(fs.readFileSync(path.join(ws.directory, 'audit.json')))
  assert.throws(() => adapter.evidence.readText('ledger', 'audit.json'), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
  assert.throws(
    () => adapter.evidence.verify('ledger', { kind: 'artifact', ref: 'audit.json', sha256: auditSha }),
    { code: 'WORKFLOW_STORAGE_RESERVED_PATH' },
  )
  assert.throws(
    () => adapter.evidence.current('ledger', { kind: 'artifact', ref: 'audit.json', sha256: auditSha }),
    { code: 'WORKFLOW_STORAGE_RESERVED_PATH' },
  )
  assert.throws(
    () => readArtifactIdentity(ws.directory, { kind: 'artifact', ref: 'audit.json' }),
    { code: 'WORKFLOW_STORAGE_RESERVED_PATH' },
  )

  // OC R5 #6: Separate JS isolate (worker_threads, empty in-memory openedLedgerFiles!)
  // MUST STILL block blob writes/reads/deletes/list and evidence reads on 'audit.json'!
  const storageAdapterUrl = new URL('../adapter/storage-adapter.mjs', import.meta.url).href
  const crossIsolate = await runWorkerCode(`
    import { parentPort, workerData } from 'node:worker_threads'
    const { createOpencodeStorageAdapter } = await import(workerData.storageAdapterUrl)
    const a = createOpencodeStorageAdapter({
      projectRoot: workerData.projectRoot,
      storageRoot: workerData.storageRoot,
      directory: workerData.directory,
      storageFormat: 'files',
    })
    const codes = {}
    for (const [label, fn] of [
      ['write', () => a.blobs.writeBytes('audit.json', Buffer.from('clobber'))],
      ['read', () => a.blobs.readBytes('audit.json')],
      ['delete', () => a.blobs.delete('audit.json')],
      ['manifestWrite', () => a.blobs.writeBytes('.workflow-ledgers.json', Buffer.from('{}'))],
      ['evidenceRead', () => a.evidence.readText('ledger', 'audit.json')],
    ]) {
      try { fn(); codes[label] = 'NO_THROW' } catch (e) { codes[label] = e.code }
    }
    const list = a.blobs.list('')
    await a.close()
    parentPort.postMessage({ codes, list })
  `, {
    storageAdapterUrl,
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: ws.directory,
  })
  assert.deepEqual(crossIsolate.codes, {
    write: 'WORKFLOW_STORAGE_RESERVED_PATH',
    read: 'WORKFLOW_STORAGE_RESERVED_PATH',
    delete: 'WORKFLOW_STORAGE_RESERVED_PATH',
    manifestWrite: 'WORKFLOW_STORAGE_RESERVED_PATH',
    evidenceRead: 'WORKFLOW_STORAGE_RESERVED_PATH',
  })
  assert.deepEqual(crossIsolate.list, ['public.txt'])
  assert.equal(auditLedger.inspect().presence.state, 'READY')

  // Pi R4 #3: Race where named ledger 'first.json' opens & commits AFTER blob write begins
  // and BEFORE blob write acquires .blobs-tx.lock -> post-lock recheck rejects with RESERVED_PATH!
  const origRealpath = fs.realpathSync
  let committedFirst = false
  const spyRace = t.mock.method(fs, 'realpathSync', (p, ...rest) => {
    const res = origRealpath(p, ...rest)
    if (!committedFirst && path.resolve(String(p)) === path.resolve(ws.directory)) {
      committedFirst = true
      const firstLedger = adapter.openLedger({ ...genericLedgerOptions, fileName: 'first.json' })
      firstLedger.compareAndSwap(0, () => ({ revision: 1, value: 'first-committed' }))
    }
    return res
  })
  try {
    assert.throws(
      () => adapter.blobs.writeBytes('first.json', Buffer.from('public-overwrite')),
      { code: 'WORKFLOW_STORAGE_RESERVED_PATH' },
    )
  } finally {
    spyRace.mock.restore()
  }
  assert.equal(committedFirst, true)
  const verifyFirst = adapter.openLedger({ ...genericLedgerOptions, fileName: 'first.json' })
  assert.equal(verifyFirst.inspect().presence.state, 'READY')
  assert.deepEqual(verifyFirst.read(), { revision: 1, value: 'first-committed' })

  // Pi R4 #4: Non-ENOENT errors (EIO, SyntaxError, ELOOP) reading .workflow-ledgers.json MUST fail closed!
  const origOpen = fs.openSync
  const spyEio = t.mock.method(fs, 'openSync', (file, ...rest) => {
    if (path.resolve(String(file)) === path.resolve(manifestPath)) {
      throw Object.assign(new Error('EIO: manifest read error'), { code: 'EIO' })
    }
    return origOpen(file, ...rest)
  })
  try {
    assert.throws(() => adapter.blobs.writeBytes('any.txt', Buffer.from('x')), { code: 'EIO' })
    assert.throws(() => adapter.openLedger({ ...genericLedgerOptions, fileName: 'third.json' }), { code: 'EIO' })
    assert.throws(() => isReservedLedgerFile(ws.directory, 'audit.json'), { code: 'EIO' })
  } finally {
    spyEio.mock.restore()
  }
  const savedManifest = fs.readFileSync(manifestPath, 'utf8')
  fs.writeFileSync(manifestPath, '{corrupt-json', { mode: 0o600 })
  try {
    assert.throws(() => adapter.blobs.writeBytes('any.txt', Buffer.from('x')), SyntaxError)
    assert.throws(() => adapter.openLedger({ ...genericLedgerOptions, fileName: 'third.json' }), SyntaxError)
  } finally {
    fs.writeFileSync(manifestPath, savedManifest, { mode: 0o600 })
  }

  // Pi R4 #5: Pre-upgrade files-mode named ledger ('second.json' + sealed witness, NO .workflow-ledgers.json)
  // in a fresh worker isolate MUST be hidden from list() and blocked from delete()/writeBytes()/evidence!
  const wsPre = createTempWorkspace('opencode-r5-pi-r4-5-')
  t.after(() => wsPre.cleanup())
  const secondDoc = { revision: 1, value: 'pre-upgrade-second' }
  const secondBinding = witnessBinding(wsPre.storageRoot, wsPre.directory, 'second.json')
  const secondWitness = sealWitness({
    revision: 2,
    binding: secondBinding,
    phase: 'COMMITTED',
    committed: secondDoc,
    candidateChecksum: digest(secondDoc),
  })
  fs.writeFileSync(path.join(wsPre.directory, 'second.json'), JSON.stringify(secondDoc) + '\n', { mode: 0o600 })
  fs.writeFileSync(path.join(wsPre.directory, 'visible.txt'), 'ok', { mode: 0o600 })
  const secondWitnessDir = path.join(wsPre.storageRoot, '.opencode', 'workflow-witnesses-v1', secondBinding)
  fs.mkdirSync(secondWitnessDir, { recursive: true, mode: 0o700 })
  fs.writeFileSync(path.join(secondWitnessDir, 'witness.json'), JSON.stringify(secondWitness) + '\n', { mode: 0o600 })
  assert.equal(fs.existsSync(path.join(wsPre.directory, '.workflow-ledgers.json')), false)

  const preResult = await runWorkerCode(`
    import { parentPort, workerData } from 'node:worker_threads'
    const { createOpencodeStorageAdapter } = await import(workerData.storageAdapterUrl)
    const a = createOpencodeStorageAdapter({
      projectRoot: workerData.projectRoot,
      storageRoot: workerData.storageRoot,
      directory: workerData.directory,
      storageFormat: 'files',
    })
    const list = a.blobs.list('')
    let delCode = null
    let evCode = null
    try { a.blobs.delete('second.json') } catch (e) { delCode = e.code }
    try { a.evidence.readText('ledger', 'second.json') } catch (e) { evCode = e.code }
    await a.close()
    parentPort.postMessage({ list, delCode, evCode })
  `, {
    storageAdapterUrl,
    projectRoot: wsPre.projectRoot,
    storageRoot: wsPre.storageRoot,
    directory: wsPre.directory,
  })
  assert.deepEqual(preResult.list, ['visible.txt'])
  assert.equal(preResult.delCode, 'WORKFLOW_STORAGE_RESERVED_PATH')
  assert.equal(preResult.evCode, 'WORKFLOW_STORAGE_RESERVED_PATH')
  assert.equal(fs.existsSync(path.join(wsPre.directory, 'second.json')), true)
})

// =============================================================================
// 5. OC R5 #4, #8, #9, #10, Pi R4 #8 & DSH R7 #8, #9:
//    Bulletproof Backup & Restore
// =============================================================================

test('[OC R5 #4] manifest() never uses existsSync, rethrows EIO/SyntaxError, and fails closed with WORKFLOW_BACKUP_MANIFEST_MISSING if segments exist without manifest', t => {
  const dir = mkTempDir(t, 'opencode-r5-4-')
  const recoveryDir = path.join(dir, 'recovery')
  const db = new WorkflowDatabase(dir, 'r5-4', { create: true })
  t.after(() => db.close())

  db.put('revisions/u1/role.json', Buffer.from(JSON.stringify({ gen: 1, pad: 'A'.repeat(16384) })))
  const gen1 = backupWorkflow(db)
  const manifestPath = path.join(recoveryDir, 'manifest.json')
  const gen1Parts = fs.readdirSync(recoveryDir).filter(n => /^part-[a-f0-9-]{36}$/.test(n))
  assert.ok(gen1Parts.length >= 1)

  // (a) False-negative fs.existsSync on manifest.json MUST NOT destroy previous backup!
  db.put('revisions/u2/role.json', Buffer.from(JSON.stringify({ gen: 2, pad: 'B'.repeat(16384) })))
  const origExists = fs.existsSync
  const spyExists = t.mock.method(fs, 'existsSync', p => {
    if (path.resolve(String(p)) === path.resolve(manifestPath)) return false
    return origExists(p)
  })
  let gen2
  try {
    gen2 = backupWorkflow(db)
  } finally {
    spyExists.mock.restore()
  }
  assert.equal(gen2.retained, 2, 'false-negative existsSync must NOT reset manifest history or delete Gen 1 segments')
  const mAfter = JSON.parse(fs.readFileSync(manifestPath, 'utf8'))
  assert.deepEqual(mAfter.content.generations.map(g => g.id), [gen2.generation, gen1.generation])

  // (b) EIO reading manifest.json MUST abort immediately without deleting any segments!
  const origReadFile = fs.readFileSync
  const spyReadEio = t.mock.method(fs, 'readFileSync', (p, ...rest) => {
    if (typeof p === 'string' && path.resolve(p) === path.resolve(manifestPath)) {
      throw Object.assign(new Error('EIO: manifest read error'), { code: 'EIO' })
    }
    return origReadFile(p, ...rest)
  })
  try {
    assert.throws(() => backupWorkflow(db), { code: 'EIO' })
  } finally {
    spyReadEio.mock.restore()
  }
  for (const part of gen1Parts) {
    assert.equal(fs.existsSync(path.join(recoveryDir, part)), true)
  }

  // (c) Missing manifest.json alongside live part-* segments MUST throw WORKFLOW_BACKUP_MANIFEST_MISSING without deleting segments!
  const savedManifest = fs.readFileSync(manifestPath, 'utf8')
  fs.unlinkSync(manifestPath)
  try {
    assert.throws(() => backupWorkflow(db), { code: 'WORKFLOW_BACKUP_MANIFEST_MISSING' })
    for (const part of gen1Parts) {
      assert.equal(fs.existsSync(path.join(recoveryDir, part)), true, 'segments must NOT be deleted when manifest is missing')
    }
  } finally {
    fs.writeFileSync(manifestPath, savedManifest, { mode: 0o600 })
  }
})

test('[OC R5 #8 & Pi R4 #8] retention derives required pins from legacy generations lacking pins, evicts broken legacy G2, and retains healthy G1 alongside G3', t => {
  const dir = mkTempDir(t, 'opencode-r5-8-')
  const recoveryDir = path.join(dir, 'recovery')
  const media = Buffer.alloc(6144, 0x62)
  const mediaSha = sha256(media)
  const source = path.join(dir, 'img.bin')
  fs.writeFileSync(source, media)
  const pinPath = path.join(dir, 'media-pins', mediaSha)

  const db = new WorkflowDatabase(dir, 'r5-8', { create: true, mediaLookup: () => source })
  t.after(() => db.close())

  // G1: healthy generation with NO media pins.
  db.put('revisions/u1/plain.txt', 'gen1-healthy')
  const gen1 = backupWorkflow(db)

  // G2: references media pin.
  db.put('revisions/u2/media.txt', 'data:image/png;base64,' + media.toString('base64'))
  const gen2 = backupWorkflow(db)
  assert.equal(fs.existsSync(pinPath), true)

  // Convert G2 in manifest.json to legacy format by deleting its `pins` field (re-signing manifest checksum).
  const manifestPath = path.join(recoveryDir, 'manifest.json')
  const parsed = JSON.parse(fs.readFileSync(manifestPath, 'utf8'))
  assert.deepEqual(parsed.content.generations.map(g => g.id), [gen2.generation, gen1.generation])
  delete parsed.content.generations[0].pins
  fs.writeFileSync(
    manifestPath,
    JSON.stringify({ content: parsed.content, checksum: sha256(JSON.stringify(parsed.content)) }),
    { mode: 0o600 },
  )

  // G3: no longer references the media pin; remove G2's physical media pin from disk!
  db.remove('revisions/u2/media.txt', { tombstone: false })
  db.put('revisions/u3/plain.txt', 'gen3-clean')
  fs.unlinkSync(pinPath)

  // Capture G3 -> must derive G2's required pin from its SQLite image, detect missing pin,
  // EVICT broken legacy G2, and RETAIN healthy G1 alongside G3!
  const gen3 = backupWorkflow(db)
  assert.equal(gen3.retained, 2)
  const mAfter = JSON.parse(fs.readFileSync(manifestPath, 'utf8'))
  assert.deepEqual(
    mAfter.content.generations.map(g => g.id),
    [gen3.generation, gen1.generation],
    'broken legacy G2 must be evicted and healthy G1 must be retained alongside G3',
  )

  // BOTH retained generations restore cleanly!
  for (const [genId, expectedKey, expectedVal] of [
    [gen3.generation, 'revisions/u3/plain.txt', 'gen3-clean'],
    [gen1.generation, 'revisions/u1/plain.txt', 'gen1-healthy'],
  ]) {
    const rDir = mkTempDir(t, 'opencode-r5-8-r-')
    restoreWorkflow(recoveryDir, path.join(rDir, 'workflow.sqlite'), genId)
    const rDb = new WorkflowDatabase(rDir, 'r5-8', { readOnly: true })
    try {
      assert.equal(rDb.read(expectedKey).toString('utf8'), expectedVal)
    } finally {
      rDb.close()
    }
  }
})

test('[OC R5 #9] readBlock() loops over positive short fs.readSync counts and never evicts a healthy generation', t => {
  const dir = mkTempDir(t, 'opencode-r5-9-')
  const recoveryDir = path.join(dir, 'recovery')
  const db = new WorkflowDatabase(dir, 'r5-9', { create: true })
  t.after(() => db.close())

  db.put('revisions/u1/role.json', Buffer.from(JSON.stringify({ gen: 1, pad: 'S'.repeat(24000) })))
  const gen1 = backupWorkflow(db)
  db.put('revisions/u2/role.json', Buffer.from(JSON.stringify({ gen: 2, pad: 'T'.repeat(24000) })))

  // Force EVERY segment read to return at most 17 bytes per fs.readSync call!
  const origOpen = fs.openSync
  const origRead = fs.readSync
  const segmentFds = new Set()
  let shortReadTriggered = false
  const spyOpen = t.mock.method(fs, 'openSync', (file, ...rest) => {
    const fd = origOpen(file, ...rest)
    if (/^part-[a-f0-9-]{36}$/.test(path.basename(String(file)))) segmentFds.add(fd)
    return fd
  })
  const spyRead = t.mock.method(fs, 'readSync', (fd, buf, offset, length, position) => {
    if (segmentFds.has(fd) && length > 17) {
      shortReadTriggered = true
      return origRead(fd, buf, offset, 17, position)
    }
    return origRead(fd, buf, offset, length, position)
  })
  let gen2
  try {
    gen2 = backupWorkflow(db)
  } finally {
    spyRead.mock.restore()
    spyOpen.mock.restore()
  }

  assert.equal(shortReadTriggered, true)
  assert.equal(gen2.retained, 2, 'positive short reads must never trigger WORKFLOW_BACKUP_TRUNCATED or evict Gen 1')
  const rDir = mkTempDir(t, 'opencode-r5-9-r-')
  restoreWorkflow(recoveryDir, path.join(rDir, 'workflow.sqlite'), gen1.generation)
  const rDb = new WorkflowDatabase(rDir, 'r5-9', { readOnly: true })
  try {
    assert.equal(JSON.parse(rDb.read('revisions/u1/role.json').toString('utf8')).gen, 1)
  } finally {
    rDb.close()
  }
})

test('[OC R5 #10 & DSH R7 #8] Tier 1 linkSync fires onPublished BEFORE unlink(staged) so post-link EIO/EBUSY preserves record dirs AND cleans temp leaving nlink === 1', t => {
  // (a) Direct publishExclusiveFile unit check: onPublished fires BEFORE unlink(from)!
  const scratch = mkTempDir(t, 'opencode-r5-10-unit-')
  const staged = path.join(scratch, 'staged.tmp')
  const dest = path.join(scratch, 'dest.db')
  fs.writeFileSync(staged, 'payload')
  const order = []
  assert.throws(
    () => publishExclusiveFile(staged, dest, {
      platform: 'linux',
      link(from, to) { order.push('link'); fs.linkSync(from, to) },
      onPublished() { order.push('onPublished') },
      unlink() { order.push('unlink'); throw Object.assign(new Error('EIO'), { code: 'EIO' }) },
      syncDir() { order.push('syncDir') },
    }),
    { code: 'EIO' },
  )
  assert.deepEqual(order.slice(0, 3), ['link', 'onPublished', 'unlink'])
  assert.equal(fs.readFileSync(dest, 'utf8'), 'payload')

  // (b) End-to-end restoreWorkflow with one-shot EBUSY on unlinkSync(temp) after linkSync:
  //     record dirs survive (published === true) AND finally retries unlinkSync(temp) leaving dest.nlink === 1!
  const dir = mkTempDir(t, 'opencode-r5-10-restore-')
  const recoveryDir = path.join(dir, 'recovery')
  const db = new WorkflowDatabase(dir, 'r5-10', { create: true })
  t.after(() => db.close())
  db.put('attempt_test/nested/record.json', Buffer.from(JSON.stringify({ ok: true })))
  const gen = backupWorkflow(db)

  const restoreDir = mkTempDir(t, 'opencode-r5-10-dest-')
  const restoreDest = path.join(restoreDir, 'workflow.sqlite')
  const origUnlink = fs.unlinkSync
  let injectedUnlinkBusy = false
  const spyUnlink = t.mock.method(fs, 'unlinkSync', (target, ...rest) => {
    const base = path.basename(String(target))
    if (!injectedUnlinkBusy && base.startsWith('.restore-')) {
      injectedUnlinkBusy = true
      throw Object.assign(new Error('EBUSY: transient unlink failure after linkSync'), { code: 'EBUSY' })
    }
    return origUnlink(target, ...rest)
  })
  try {
    assert.throws(() => restoreWorkflow(recoveryDir, restoreDest, gen.generation), { code: 'EBUSY' })
  } finally {
    spyUnlink.mock.restore()
  }

  assert.equal(injectedUnlinkBusy, true)
  assert.equal(fs.existsSync(restoreDest), true, 'published destination must remain visible')
  assert.equal(fs.lstatSync(restoreDest).nlink, 1, 'finally must retry unlink(temp) so destination is not stranded at nlink === 2')
  assert.equal(
    fs.existsSync(path.join(restoreDir, 'attempt_test', 'nested')),
    true,
    'record directories for published database MUST NOT be removed',
  )
  const opened = new WorkflowDatabase(restoreDir, 'r5-10', { readOnly: true })
  try {
    assert.equal(JSON.parse(opened.read('attempt_test/nested/record.json').toString('utf8')).ok, true)
  } finally {
    opened.close()
  }
})

test('[DSH R7 #9] ENOSPC on first block write during capture OR compaction leaks zero partial segment files', t => {
  // (a) ENOSPC on first capture write
  const dir = mkTempDir(t, 'opencode-r5-dsh-9-cap-')
  const recoveryDir = path.join(dir, 'recovery')
  const db = new WorkflowDatabase(dir, 'dsh-9-cap', { create: true })
  t.after(() => db.close())
  db.put('revisions/u1/role.json', Buffer.from(JSON.stringify({ pad: 'A'.repeat(16384) })))

  const origOpen = fs.openSync
  const origWriteFile = fs.writeFileSync
  const trackedPartFds = new Set()
  let injectedCapEnospc = false
  const spyOpen = t.mock.method(fs, 'openSync', (file, ...rest) => {
    const fd = origOpen(file, ...rest)
    if (/^part-[a-f0-9-]{36}$/.test(path.basename(String(file)))) trackedPartFds.add(fd)
    return fd
  })
  const spyWrite = t.mock.method(fs, 'writeFileSync', (fdOrPath, ...rest) => {
    if (!injectedCapEnospc && typeof fdOrPath === 'number' && trackedPartFds.has(fdOrPath)) {
      injectedCapEnospc = true
      throw Object.assign(new Error('ENOSPC: no space left on device'), { code: 'ENOSPC' })
    }
    return origWriteFile(fdOrPath, ...rest)
  })
  try {
    assert.throws(() => backupWorkflow(db), { code: 'ENOSPC' })
  } finally {
    spyWrite.mock.restore()
    spyOpen.mock.restore()
  }
  assert.equal(injectedCapEnospc, true)
  assert.deepEqual(
    fs.readdirSync(recoveryDir).filter(n => /^part-[a-f0-9-]{36}$/.test(n)),
    [],
    'first-block ENOSPC during capture must leak zero partial segment files',
  )
  // Next backup succeeds cleanly (no orphaned part-* triggering WORKFLOW_BACKUP_MANIFEST_MISSING)!
  const ok1 = backupWorkflow(db)
  assert.equal(ok1.retained, 1)

  // (b) ENOSPC on first block write during compaction
  db.put('revisions/u2/role.json', Buffer.from(JSON.stringify({ pad: 'B'.repeat(90_000) })))
  backupWorkflow(db)
  db.put('revisions/u3/role.json', Buffer.from(JSON.stringify({ pad: 'C'.repeat(90_000) })))

  const origRename = fs.renameSync
  let manifestRenames = 0
  let injectedCompactEnospc = false
  const compactPartFds = new Set()
  const spyRename = t.mock.method(fs, 'renameSync', (from, to) => {
    const res = origRename(from, to)
    if (String(to).endsWith(path.sep + 'manifest.json')) manifestRenames++
    return res
  })
  const spyOpenC = t.mock.method(fs, 'openSync', (file, ...rest) => {
    const fd = origOpen(file, ...rest)
    if (manifestRenames >= 1 && /^part-[a-f0-9-]{36}$/.test(path.basename(String(file)))) {
      compactPartFds.add(fd)
    }
    return fd
  })
  const spyWriteC = t.mock.method(fs, 'writeFileSync', (fdOrPath, ...rest) => {
    if (!injectedCompactEnospc && typeof fdOrPath === 'number' && compactPartFds.has(fdOrPath)) {
      injectedCompactEnospc = true
      throw Object.assign(new Error('ENOSPC: compaction first block'), { code: 'ENOSPC' })
    }
    return origWriteFile(fdOrPath, ...rest)
  })
  try {
    assert.throws(() => backupWorkflow(db), { code: 'ENOSPC' })
  } finally {
    spyWriteC.mock.restore()
    spyOpenC.mock.restore()
    spyRename.mock.restore()
  }
  assert.equal(injectedCompactEnospc, true)
  const manifestObj = JSON.parse(fs.readFileSync(path.join(recoveryDir, 'manifest.json'), 'utf8'))
  const referencedParts = new Set(Object.values(manifestObj.content.objects).map(o => o.part))
  const diskParts = fs.readdirSync(recoveryDir).filter(n => /^part-[a-f0-9-]{36}$/.test(n))
  for (const p of diskParts) {
    assert.equal(referencedParts.has(p), true, `compaction ENOSPC leaked unreferenced segment ${p}`)
  }
})

// =============================================================================
// 6. OC R5 #14, #15 & Pi R4 #15:
//    100.0% MemoryFlowJournalStore Parity
// =============================================================================

test('[OC R5 #14, #15 & Pi R4 #15] SqliteFlowJournalStore matches MemoryFlowJournalStore 100% on empty member names, insertion-order step sorting, and copyStep rowid preservation', t => {
  const dir = mkTempDir(t, 'opencode-r5-journal-')
  const ws = createTempWorkspace('opencode-r5-journal-wf-')
  const wfDb = new WorkflowDatabase(ws.directory, 'journal-r5', { create: true })
  t.after(() => { try { wfDb.close() } finally { ws.cleanup() } })

  const mem = new MemoryFlowJournalStore()
  const standalone = new SqliteFlowJournalStore({ directory: dir })
  t.after(() => standalone.close())
  const shared = new SqliteFlowJournalStore({ workflowDatabase: wfDb })
  t.after(() => shared.close())

  const profile = { version: 1 }
  const rows = [
    {
      id: 'inv_empty_nested',
      hook: 'betweenUnits',
      scope: 's1',
      profile: 'p1',
      status: 'running',
      event: { '': { stage: 4 } },
      data: { '': 'ok' },
      '': 'top-level-empty',
    },
    {
      id: 'inv_other',
      hook: 'betweenUnits',
      scope: 's1',
      profile: 'p1',
      status: 'running',
      event: { normal: { stage: 9 } },
    },
  ]
  for (const store of [mem, standalone, shared]) {
    for (const row of rows) store.bindInvocation(row, profile)
  }

  // OC R5 #14: Empty JSON member segments match MemoryFlowJournalStore 100% verbatim!
  const fieldCases = [
    ['event..stage', 4, 'inv_empty_nested'],
    ['data.', 'ok', 'inv_empty_nested'],
    ['', 'top-level-empty', 'inv_empty_nested'],
  ]
  for (const [field, value, expectedId] of fieldCases) {
    assert.equal(mem.findInvocationByField('betweenUnits', 's1', field, value)?.id, expectedId)
    assert.equal(standalone.findInvocationByField('betweenUnits', 's1', field, value)?.id, expectedId)
    assert.equal(shared.findInvocationByField('betweenUnits', 's1', field, value)?.id, expectedId)
    const expectedLatest = mem.findLatestInvocationWithField('betweenUnits', 's1', field)?.id
    assert.equal(standalone.findLatestInvocationWithField('betweenUnits', 's1', field)?.id, expectedLatest)
    assert.equal(shared.findLatestInvocationWithField('betweenUnits', 's1', field)?.id, expectedLatest)
  }
  // Still reject non-string fields and prototype-pollution parts.
  for (const bad of [null, undefined, 42, {}, '__proto__.x', 'event.constructor.name', 'event.prototype.x']) {
    assert.throws(() => standalone.findInvocationByField('betweenUnits', 's1', bad, 'x'), { code: 'FLOW_INVALID_FIELD' })
    assert.throws(() => shared.findLatestInvocationWithField('betweenUnits', 's1', bad), { code: 'FLOW_INVALID_FIELD' })
  }

  // OC R5 #15: listStepsOrdered() initial ORDER BY rowid produces exact Core order on ["2", "10", "1x"]!
  const nonTransitiveKeys = ['2', '10', '1x']
  for (const store of [mem, standalone, shared]) {
    for (const k of nonTransitiveKeys) store.startStep('inv_nt', k, digest(['h', k]))
  }
  const coreNtOrder = mem.listStepsOrdered('inv_nt').map(r => r.k)
  assert.deepEqual(coreNtOrder, ['2', '10', '1x'])
  assert.deepEqual(standalone.listStepsOrdered('inv_nt').map(r => r.k), coreNtOrder)
  assert.deepEqual(shared.listStepsOrdered('inv_nt').map(r => r.k), coreNtOrder)
  assert.deepEqual(standalone.listStepKeys('inv_nt'), mem.listStepKeys('inv_nt'))
  assert.deepEqual(shared.listStepKeys('inv_nt'), mem.listStepKeys('inv_nt'))

  // Pi R4 #15: copyStep() preserves original rowid insertion order on collation ties (composed é vs decomposed e + acute)!
  const composed = '\u00e9'
  const decomposed = 'e\u0301'
  assert.notEqual(composed, decomposed)
  for (const store of [mem, standalone, shared]) {
    store.startStep('inv_tie', composed, 'h1')
    store.startStep('inv_tie', decomposed, 'h2')
    // Overwrite first key via copyStep -> MUST preserve insertion order!
    store.copyStep('inv_tie', { k: composed, hash: 'h1-updated', phase: 'done', value: { updated: true } })
  }
  const coreTieOrder = mem.listStepsOrdered('inv_tie').map(r => r.k)
  assert.deepEqual(coreTieOrder, [composed, decomposed])
  assert.deepEqual(standalone.listStepsOrdered('inv_tie').map(r => r.k), coreTieOrder)
  assert.deepEqual(shared.listStepsOrdered('inv_tie').map(r => r.k), coreTieOrder)
})

// =============================================================================
// 7. Pi R4 #22 & DSH R7 #10:
//    Uniform Artifact Content Policy (.gguf) & Tombstone Priority Over 2-Link Shadows
// =============================================================================

test('[Pi R4 #22 & DSH R7 #10] SQLite artifact verification enforces .gguf policy identically to files mode AND checks tombstones before 2-link physical shadows', async t => {
  const payload = Buffer.from('GGUF-dummy-model-weights-bytes')
  const payloadSha = sha256(payload)

  for (const mode of ['files', 'sqlite']) {
    const ws = createTempWorkspace(`opencode-r5-pi-22-${mode}-`)
    const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: mode })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    adapter.blobs.writeBytes('weights.gguf', payload)
    adapter.blobs.writeBytes('models/UPPER.GGUF', payload)

    assert.throws(
      () => adapter.evidence.verify('ledger', { kind: 'artifact', ref: 'weights.gguf', sha256: payloadSha }),
      { code: 'MODEL_CONTENT_IS_NOT_TRANSACTION_ARTIFACT' },
      `${mode} mode evidence.verify must reject .gguf`,
    )
    assert.throws(
      () => adapter.evidence.current('ledger', { kind: 'artifact', ref: 'models/UPPER.GGUF', sha256: payloadSha }),
      { code: 'MODEL_CONTENT_IS_NOT_TRANSACTION_ARTIFACT' },
      `${mode} mode evidence.current must reject .GGUF`,
    )
    assert.throws(
      () => artifactProof(ws.directory, { kind: 'artifact', ref: 'weights.gguf', sha256: payloadSha }),
      { code: 'MODEL_CONTENT_IS_NOT_TRANSACTION_ARTIFACT' },
      `${mode} mode artifactProof must reject .gguf`,
    )
  }

  // DSH R7 #10: Tombstoned 2-link shadow AND child beneath tombstoned 2-link ancestor both return MISSING
  // without ever tripping WORKSPACE_FILE_TYPE_DENIED or ENOTDIR!
  const ws = createTempWorkspace('opencode-r5-dsh-10-')
  const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

  const shadowPath = path.join(ws.directory, 'shadow-anc')
  const externalLink = path.join(ws.root, 'external-link')
  fs.writeFileSync(shadowPath, 'two-link-shadow')
  fs.linkSync(shadowPath, externalLink)
  assert.equal(fs.lstatSync(shadowPath).nlink, 2)

  const origUnlink = fs.unlinkSync
  const spyUnlink = t.mock.method(fs, 'unlinkSync', (target, ...rest) => {
    if (path.resolve(String(target)) === path.resolve(shadowPath)) {
      throw Object.assign(new Error('EBUSY'), { code: 'EBUSY' })
    }
    return origUnlink(target, ...rest)
  })
  try {
    assert.throws(() => adapter.blobs.delete('shadow-anc'), { code: 'EBUSY' })
  } finally {
    spyUnlink.mock.restore()
  }

  assert.equal(
    realProjectPath(ws.directory, shadowPath, { directory: false, allowMissing: true, singleLink: true }),
    shadowPath,
  )
  assert.throws(
    () => realProjectPath(ws.directory, shadowPath, { directory: false, allowMissing: false, singleLink: true }),
    { code: 'ENOENT' },
  )
  const curDirect = adapter.evidence.current('ledger', {
    kind: 'artifact',
    ref: 'shadow-anc',
    sha256: sha256(Buffer.from('two-link-shadow')),
  })
  assert.equal(curDirect.status, 'MISSING')

  const curChild = adapter.evidence.current('ledger', {
    kind: 'artifact',
    ref: 'shadow-anc/missing-child.txt',
    sha256: sha256(Buffer.from('missing')),
  })
  assert.equal(curChild.status, 'MISSING')

  const directIdCur = artifactCurrentIdentity(ws.directory, {
    kind: 'artifact',
    ref: path.join(ws.directory, 'shadow-anc', 'missing-child.txt'),
    sha256: sha256(Buffer.from('missing')),
  })
  assert.equal(directIdCur.status, 'MISSING')
})
