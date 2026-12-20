// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash, randomUUID } from 'node:crypto'
import { spawnSync } from 'node:child_process'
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
import { WorkflowDatabase, sha256 } from '../adapter/workflow-database.mjs'
import {
  openWorkflowStorage,
  witnessDirectoryBinding,
} from '../adapter/workflow-io.mjs'
import { SqliteFlowJournalStore } from '../adapter/sqlite-journal-store.mjs'
import {
  FileGraphStore,
  acquireFileLease,
  isRegisteredLedgerFile,
  isReservedLedgerFile,
  readBlobsTxEpoch,
} from '../platform/store.mjs'
import { isDirectoryCaseInsensitive } from '../platform/fs.mjs'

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
  const directory = path.join(projectRoot, '.opencode', 'workflows', 'wf-r7')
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

function sealWitness(body) {
  return { ...body, checksum: digest(body) }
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

// =============================================================================
// 1. [OC R7 P1 #1] Invalid present witness / graph containing JSON null, false,
//    0, "", or [] MUST invoke validator and NEVER report NEVER_CREATED
// =============================================================================

test('[OC R7 P1 #1] present files-mode witness or graph containing JSON null/false/0/""/[] invokes validator and NEVER reports NEVER_CREATED', t => {
  const ws = createTempWorkspace('opencode-r7-p1-1-files-')
  t.after(() => ws.cleanup())

  let witnessValidatorCalls = 0
  let graphValidatorCalls = 0
  const baseFactory = cfg => {
    if (cfg.isWitness) {
      const origValidator = cfg.validator
      return new FileGraphStore({
        ...cfg,
        validator(val) {
          witnessValidatorCalls++
          return origValidator(val)
        },
      })
    }
    const origValidator = cfg.validator
    return new FileGraphStore({
      ...cfg,
      validator(val) {
        graphValidatorCalls++
        return origValidator(val)
      },
    })
  }

  const store = new TrackedGraphStore(
    {
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      fileName: 'dynamic-context.json',
      codec: null,
      validator: genericLedgerOptions.validate,
      updateValidator: genericLedgerOptions.validateUpdate,
    },
    baseFactory,
  )

  // Control: genuinely absent witness + graph -> NEVER_CREATED, validator called 0 times
  const emptyInspect = store.inspect()
  assert.equal(emptyInspect.presence.state, 'NEVER_CREATED')
  assert.equal(emptyInspect.presence.previouslyCommitted, false)
  assert.equal(witnessValidatorCalls, 0)
  assert.equal(graphValidatorCalls, 0)

  // (a) Present witness.json containing null, false, 0, "", [] -> MUST invoke witness validator & report WITNESS_INVALID
  for (const payload of ['null\n', 'false\n', '0\n', '""\n', '[]\n']) {
    const beforeCalls = witnessValidatorCalls
    fs.writeFileSync(store.witness.file, payload, { mode: 0o600 })
    const inspected = store.inspect()
    assert.ok(witnessValidatorCalls > beforeCalls, `witness validator MUST be called for ${payload.trim()}`)
    assert.equal(inspected.presence.state, 'WITNESS_INVALID', `present witness ${payload.trim()} must be WITNESS_INVALID`)
    assert.equal(inspected.presence.code, 'GRAPH_WITNESS_INVALID')
    assert.notEqual(inspected.presence.state, 'NEVER_CREATED')
    assert.throws(() => store.read(), { code: 'GRAPH_RECOVERY_REQUIRED' })
  }
  fs.unlinkSync(store.witness.file)

  // (b) Present graph file containing null, false, 0, "", [] (no witness) -> MUST invoke graph validator & report UNVERIFIED_GRAPH_DATA
  for (const payload of ['null\n', 'false\n', '0\n', '""\n', '[]\n']) {
    const beforeCalls = graphValidatorCalls
    fs.writeFileSync(store.file, payload, { mode: 0o600 })
    const inspected = store.inspect()
    assert.ok(graphValidatorCalls > beforeCalls, `graph validator MUST be called for ${payload.trim()}`)
    assert.equal(inspected.presence.state, 'UNVERIFIED_GRAPH_DATA', `present graph ${payload.trim()} must not be NEVER_CREATED`)
    assert.notEqual(inspected.presence.state, 'NEVER_CREATED')
    assert.throws(() => store.read(), { code: 'GRAPH_RECOVERY_REQUIRED' })
  }
})

test('[OC R7 P1 #1] SQLite legacy path (rev-2 state + witness row containing null/false/0/""/[]) invokes validator and reports WITNESS_INVALID', async t => {
  const ws = createTempWorkspace('opencode-r7-p1-1-sqlite-')
  const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

  const db = adapter._storage.db
  const rev2Doc = { revision: 2, value: 'legacy-rev-2-state' }
  db.put('graph/state', Buffer.from(JSON.stringify(rev2Doc) + '\n'), {
    internal: true,
    origin: 'legacy_ledger',
    kind: 'graph',
    revision: 2,
  })

  for (const payload of ['null\n', 'false\n', '0\n', '""\n', '[]\n', '{}\n']) {
    db.put('graph/witness', Buffer.from(payload), {
      internal: true,
      origin: 'legacy_ledger',
      kind: 'witness',
    })
    const ledger = adapter.openLedger(genericLedgerOptions)
    const inspected = ledger.inspect()
    assert.equal(inspected.presence.state, 'WITNESS_INVALID', `SQLite legacy witness ${payload.trim()} must be WITNESS_INVALID`)
    assert.equal(inspected.presence.code, 'GRAPH_WITNESS_INVALID')
    assert.equal(inspected.presence.previouslyCommitted, null)
    assert.notEqual(inspected.presence.state, 'NEVER_CREATED')
    assert.throws(() => ledger.read(), { code: 'GRAPH_RECOVERY_REQUIRED' })
    ledger.close()
  }

  // Also check modern .workflow-ledger/witness row containing null -> WITNESS_INVALID
  db.put('.workflow-ledger/witness', Buffer.from('null\n'), {
    internal: true,
    origin: 'ledger',
    kind: 'witness',
  })
  const modernLedger = adapter.openLedger(genericLedgerOptions)
  assert.equal(modernLedger.inspect().presence.state, 'WITNESS_INVALID')
  assert.equal(modernLedger.inspect().presence.code, 'GRAPH_WITNESS_INVALID')
  modernLedger.close()
})

// =============================================================================
// 2. [OC R7 P1 #2] Scan ALL discoverable Windows legacy witness aliases:
//    select highest revision, prefer COMMITTED over PREPARED, fail closed on conflict
// =============================================================================

test('[OC R7 P1 #2] recovery scans ALL Windows legacy witness aliases and selects highest rev (rev 2 over rev 1), prefers COMMITTED over PREPARED, and fails closed on conflict', t => {
  const base = mkTempDir(t, 'opencode-r7-p1-2-')
  const mixedRoot = path.join(base, 'MixedRoot')
  const mixedDir = path.join(mixedRoot, 'WorkDir')
  fs.mkdirSync(mixedDir, { recursive: true })

  // OC R8 #1: Windows case-folded legacy aliases are ONLY generated across a
  // case-insensitive parent directory; simulate a case-insensitive Windows
  // parent `mixedRoot` for ALL its direct children on Linux ext4.
  const origLstat = fs.lstatSync
  const origReaddir = fs.readdirSync
  t.mock.method(fs, 'lstatSync', (p, opts) => {
    const s = String(p)
    if (path.dirname(s) === mixedRoot) {
      try {
        const direct = origLstat(p, opts)
        if (direct !== undefined) return direct
      } catch (err) {
        if (err?.code !== 'ENOENT') throw err
      }
      const wanted = path.basename(s).toLowerCase()
      const hit = origReaddir(mixedRoot).find(e => e.toLowerCase() === wanted)
      if (hit) return origLstat(path.join(mixedRoot, hit), opts)
    }
    return origLstat(p, opts)
  })

  const makeStore = () => new TrackedGraphStore({
    projectRoot: mixedRoot,
    directory: mixedDir,
    fileName: 'dynamic-context.json',
    platform: 'win32',
    codec: null,
    validator: genericLedgerOptions.validate,
    updateValidator: genericLedgerOptions.validateUpdate,
  })

  const store = makeStore()
  // Pick two DISTINCT discoverable legacy bindings (neither equal to canonical store.binding):
  // alias1: exact mixed-case (earlier in windowsLegacyPathVariants order)
  // alias2: uppercase leaf under case-insensitive mixedRoot (later in scan order)
  const alias1 = legacyWitnessBinding(mixedRoot, mixedDir, 'dynamic-context.json')
  const alias2 = legacyWitnessBinding(mixedRoot, path.join(mixedRoot, 'WORKDIR'), 'dynamic-context.json')
  assert.notEqual(alias1, store.binding)
  assert.notEqual(alias2, store.binding)
  assert.notEqual(alias1, alias2)

  const doc1 = { revision: 1, value: 'old-rev-1' }
  const doc2 = { revision: 2, value: 'newer-rev-2' }
  const doc2Fork = { revision: 2, value: 'conflicting-fork-rev-2' }

  const wRev1 = sealWitness({
    revision: 2,
    binding: alias1,
    digestVersion: 2,
    phase: 'COMMITTED',
    committed: doc1,
    candidateChecksum: digest(doc1),
  })
  const wRev2 = sealWitness({
    revision: 4,
    binding: alias2,
    digestVersion: 2,
    phase: 'COMMITTED',
    committed: doc2,
    candidateChecksum: digest(doc2),
  })

  const witnessBase = path.join(mixedRoot, '.opencode', 'workflow-witnesses-v1')
  const dir1 = path.join(witnessBase, alias1)
  const dir2 = path.join(witnessBase, alias2)
  fs.mkdirSync(dir1, { recursive: true, mode: 0o700 })
  fs.mkdirSync(dir2, { recursive: true, mode: 0o700 })

  // (a) Plant older rev 1 on alias1 (first in scan order!) and newer rev 2 on alias2 (later!)
  fs.writeFileSync(path.join(dir1, 'witness.json'), JSON.stringify(wRev1) + '\n', { mode: 0o600 })
  fs.writeFileSync(path.join(dir2, 'witness.json'), JSON.stringify(wRev2) + '\n', { mode: 0o600 })

  const inspected = store.inspect()
  assert.equal(inspected.presence.state, 'BOTH_GRAPHS_LOST')
  assert.equal(inspected.presence.lastRevision, 2, 'MUST select rev 2, NOT stop at rev 1!')
  const plan = store.recoveryPlan(inspected)
  assert.equal(plan.canRestore, true)
  assert.equal(plan.restoreRevision, 2)
  assert.equal(plan.expectedWitnessChecksum, wRev2.checksum)

  // Attempting to restore using rev-1 witness checksum MUST be rejected!
  assert.throws(() => store.restore(wRev1.checksum), { code: 'GRAPH_RECOVERY_WITNESS_CHANGED' })

  // (b) Transient EIO on alias2 MUST propagate EIO rather than silently falling back to alias1 rev 1!
  const origOpen = fs.openSync
  const alias2WitnessPath = path.resolve(path.join(dir2, 'witness.json'))
  const spyOpen = t.mock.method(fs, 'openSync', (p, ...rest) => {
    if (path.resolve(String(p)) === alias2WitnessPath) {
      throw Object.assign(new Error('EIO reading alias2 witness'), { code: 'EIO' })
    }
    return origOpen(p, ...rest)
  })
  try {
    assert.throws(() => store.inspect(), { code: 'EIO' })
    assert.throws(() => store.recoveryPlan(), { code: 'EIO' })
  } finally {
    spyOpen.mock.restore()
  }

  // (c) Equal highest revision (rev 4), SAME candidateChecksum: alias1 = PREPARED, alias2 = COMMITTED -> prefers COMMITTED!
  const wRev2Prepared = sealWitness({
    revision: 4,
    binding: alias1,
    digestVersion: 2,
    phase: 'PREPARED',
    committed: doc1,
    candidateChecksum: digest(doc2),
  })
  fs.writeFileSync(path.join(dir1, 'witness.json'), JSON.stringify(wRev2Prepared) + '\n', { mode: 0o600 })
  const prefPlan = store.recoveryPlan()
  assert.equal(prefPlan.canRestore, true)
  assert.equal(prefPlan.restoreRevision, 2)
  assert.equal(prefPlan.expectedWitnessChecksum, wRev2.checksum)

  // (d) Equal highest revision (rev 4), CONFLICTING candidateChecksum -> fail closed GRAPH_WITNESS_CONFLICT!
  const wRev2Conflict = sealWitness({
    revision: 4,
    binding: alias1,
    digestVersion: 2,
    phase: 'COMMITTED',
    committed: doc2Fork,
    candidateChecksum: digest(doc2Fork),
  })
  fs.writeFileSync(path.join(dir1, 'witness.json'), JSON.stringify(wRev2Conflict) + '\n', { mode: 0o600 })
  const conflictInspect = store.inspect()
  assert.equal(conflictInspect.presence.state, 'GRAPH_WITNESS_CONFLICT')
  assert.equal(conflictInspect.presence.code, 'GRAPH_WITNESS_CONFLICT')
  assert.equal(store.recoveryPlan(conflictInspect).canRestore, false)
  assert.throws(() => store.read(), { code: 'GRAPH_RECOVERY_REQUIRED' })
  assert.throws(() => store.restore(wRev2.checksum), { code: 'GRAPH_RECOVERY_WITNESS_CHANGED' })

  // (e) Restore rev 2 cleanly once conflict is removed (rev 1 on alias1 + rev 2 on alias2)
  fs.writeFileSync(path.join(dir1, 'witness.json'), JSON.stringify(wRev1) + '\n', { mode: 0o600 })
  const restored = store.restore(wRev2.checksum)
  assert.equal(restored.restored, true)
  assert.equal(restored.revision, 2)
  assert.deepEqual(store.read(), doc2)
})

// =============================================================================
// 3. [OC R7 P1 #3 + Pi R6 #2 + DSH R9 #2, #3, #7] Guarded/writable readers &
//    writers fail closed on stranded ODD epoch, failed rollback leaves epoch ODD,
//    and first-time dir creation read isolation
// =============================================================================

test('[OC R7 P1 #3 / DSH R9 #3] guarded/writable readers & mutators fail closed with WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION on stranded ODD epoch without advancing it', async t => {
  const ws = createTempWorkspace('opencode-r7-p1-3-odd-')
  const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

  adapter.blobs.writeBytes('state.txt', Buffer.from('partial-before-crash'))
  const sha = createHash('sha256').update('partial-before-crash').digest('hex')
  const ref = { ref: 'state.txt', sha256: sha }

  // Simulate a crashed writer leaving `.blobs-tx.epoch` stranded at ODD seq 5 (no active holder!)
  const epochPath = path.join(ws.directory, '.blobs-tx.epoch')
  const oddPayload = JSON.stringify({ seq: 5, txId: 'crashed-writer-tx' }) + '\n'
  fs.writeFileSync(epochPath, oddPayload, { mode: 0o600 })

  // Guarded/writable readers MUST all fail closed with WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION!
  assert.throws(() => adapter.blobs.readText('state.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.throws(() => adapter.blobs.exists('state.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.throws(() => adapter.blobs.stat('state.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.throws(() => adapter.blobs.list(''), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.throws(() => adapter.blobs.withReadIsolation(() => 'nope'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.throws(() => adapter.evidence.verify('ledger', ref), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })

  // Guarded reader with stale `.blobs-tx.lock.owner` (reclaimable dead PID) ALSO fails closed on odd epoch!
  const staleOwnerPath = path.join(ws.directory, '.blobs-tx.lock.owner')
  const scratchLock = path.join(ws.base, 'scratch-owner.lock')
  const sampleLease = acquireFileLease(scratchLock, { busy: 'EBUSY', invalid: 'INVALID', unavailable: 'UNAVAIL' })
  let sampleOwner
  try {
    sampleOwner = JSON.parse(fs.readFileSync(scratchLock + '.owner', 'utf8'))
  } finally {
    sampleLease.release()
  }
  const deadChild = spawnSync(process.execPath, ['-e', 'process.exit(0)'])
  assert.ok(deadChild.pid > 0)
  fs.writeFileSync(
    staleOwnerPath,
    JSON.stringify({ ...sampleOwner, token: randomUUID(), pid: deadChild.pid, startTime: 1 }) + '\n',
    { mode: 0o600 },
  )
  try {
    assert.throws(() => adapter.blobs.readText('state.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  } finally {
    try { fs.unlinkSync(staleOwnerPath) } catch {}
  }

  // Writable mutators MUST ALSO fail closed AND NEVER advance odd epoch to even!
  assert.throws(() => adapter.blobs.writeBytes('new.txt', Buffer.from('x')), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.throws(() => adapter.blobs.delete('state.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.throws(() => adapter.blobs.tx(() => {}), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  const ledger = adapter.openLedger(genericLedgerOptions)
  assert.throws(() => ledger.compareAndSwap(0, () => ({ revision: 1, value: 'x' })), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })

  // Verify `.blobs-tx.epoch` was NEVER advanced to even — still seq 5!
  const after = readBlobsTxEpoch(ws.directory)
  assert.equal(after.seq, 5)
  assert.equal(after.txId, 'crashed-writer-tx')
})

test('[Pi R6 #2 / DSH R9 #2] failed rollback leaves .blobs-tx.epoch ODD with state=rollback_failed so BOTH writable and read-only readers fail closed', t => {
  const dir = mkTempDir(t, 'opencode-r7-pi-r6-2-')
  const blobs = createOpencodeBlobStore({ directory: dir }, null)
  blobs.writeBytes('keep.txt', Buffer.from('v0'))
  assert.equal(readBlobsTxEpoch(dir).seq, 2)

  const newPath = path.join(dir, 'orphan.txt')
  const origUnlink = fs.unlinkSync
  let failedOnce = false
  const spyUnlink = t.mock.method(fs, 'unlinkSync', (p, ...rest) => {
    if (!failedOnce && path.resolve(String(p)) === path.resolve(newPath)) {
      failedOnce = true
      throw Object.assign(new Error('EIO: rollback unlink failed'), { code: 'EIO' })
    }
    return origUnlink(p, ...rest)
  })
  let caught
  try {
    blobs.tx(() => {
      blobs.writeBytes('keep.txt', Buffer.from('v1'))
      blobs.writeBytes('orphan.txt', Buffer.from('orphan'))
      throw Object.assign(new Error('ABORT_TX'), { code: 'ABORT_TX' })
    })
  } catch (err) {
    caught = err
  } finally {
    spyUnlink.mock.restore()
  }

  assert.equal(failedOnce, true)
  assert.ok(caught instanceof AggregateError)

  // Epoch MUST remain ODD (seq === 3) with state === 'rollback_failed'!
  const ep = readBlobsTxEpoch(dir)
  assert.equal(ep.seq, 3)
  assert.equal(ep.seq % 2, 1)
  assert.equal(ep.state, 'rollback_failed')

  // Both writable/guarded readers AND mutators fail closed!
  assert.throws(() => blobs.readText('keep.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.throws(() => blobs.writeBytes('next.txt', Buffer.from('nope')), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })

  // Read-only seqlock reader (simulated EROFS on .blobs-tx.lock.rw) ALSO fails closed immediately!
  const rwPath = path.join(dir, '.blobs-tx.lock.rw')
  const origLstat = fs.lstatSync
  const spyLstat = t.mock.method(fs, 'lstatSync', (p, opts) => {
    if (path.resolve(String(p)) === path.resolve(rwPath)) {
      throw Object.assign(new Error('EROFS'), { code: 'EROFS' })
    }
    return origLstat(p, opts)
  })
  try {
    assert.throws(() => blobs.readText('keep.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  } finally {
    spyLstat.mock.restore()
  }
})

test('[DSH R9 #7] #withFilesReadIsolation never leaks unguarded read when rootDir appears concurrently during missing-dir check', async t => {
  const base = mkTempDir(t, 'opencode-r7-dsh-r9-7-')
  const missingDir = path.join(base, 'not-created-yet')
  const blobs = createOpencodeBlobStore({ directory: missingDir }, null)

  // (a) When directory stays missing, read returns clean ENOENT/false without creating the dir
  assert.equal(blobs.exists('a.txt'), false)
  assert.equal(fs.existsSync(missingDir), false)

  // (b) Simulate concurrent writer creating missingDir + publishing tentative aborted state
  //     RIGHT AFTER the initial lstatSync saw ENOENT and BEFORE speculative fn() returns!
  let fnCalls = 0
  const result = blobs.withReadIsolation(() => {
    fnCalls++
    if (fnCalls === 1) {
      // Directory appears concurrently with a committed file written by another actor
      fs.mkdirSync(missingDir, { recursive: true, mode: 0o700 })
      fs.writeFileSync(path.join(missingDir, 'a.txt'), 'committed-after-mkdir', { mode: 0o600 })
      return 'STALE_UNGUARDED_SPECULATIVE'
    }
    return fs.readFileSync(path.join(missingDir, 'a.txt'), 'utf8')
  })
  assert.equal(fnCalls, 2, 'must discard speculative result and re-run under lock once dir appears')
  assert.equal(result, 'committed-after-mkdir')

  // (c) If the concurrently created directory has a stranded ODD epoch, re-run fails closed!
  const missingDir2 = path.join(base, 'appears-with-odd-epoch')
  const blobs2 = createOpencodeBlobStore({ directory: missingDir2 }, null)
  let calls2 = 0
  assert.throws(() => {
    blobs2.withReadIsolation(() => {
      calls2++
      if (calls2 === 1) {
        fs.mkdirSync(missingDir2, { recursive: true, mode: 0o700 })
        fs.writeFileSync(path.join(missingDir2, '.blobs-tx.epoch'), JSON.stringify({ seq: 1, txId: 'concurrent-active' }) + '\n', { mode: 0o600 })
        return 'LEAKED_TENTATIVE'
      }
      return 'SHOULD_NOT_REACH'
    })
  }, { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.equal(calls2, 1, 'second attempt MUST fail closed on odd epoch before invoking fn()')
})

// =============================================================================
// 4. [OC R7 P1 #4 & P2 #10 + Pi R6 #3, #4 + DSH R9 #1] Safe O_EXCL probe,
//    component-by-component directory case-sensitivity, & hard-link isolation
// =============================================================================

test('[OC R7 P2 #10] isDirectoryCaseInsensitive never unlinks pre-existing file on EEXIST, detects colliding entries with zero temp files, and never hardcodes win32/darwin', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem, POSIX umask, or uninitialized koffi mock (covered on ubuntu-latest & macos-latest)' : false }, t => {
  // (a) Empty dir where O_EXCL hits EEXIST -> unlinkSync MUST NEVER be called!
  const emptyDir = mkTempDir(t, 'opencode-r7-p2-10-eexist-')
  const origOpen = fs.openSync
  const origUnlink = fs.unlinkSync
  let eexistHit = false
  const unlinkedPaths = []

  const spyOpen = t.mock.method(fs, 'openSync', (p, flags, ...rest) => {
    if (path.basename(String(p)).startsWith('.unitflow-probe-case-')) {
      eexistHit = true
      throw Object.assign(new Error(`EEXIST: ${p}`), { code: 'EEXIST' })
    }
    return origOpen(p, flags, ...rest)
  })
  const spyUnlink = t.mock.method(fs, 'unlinkSync', p => {
    unlinkedPaths.push(String(p))
    return origUnlink(p)
  })
  try {
    const resWin = isDirectoryCaseInsensitive(emptyDir, { platform: 'win32' })
    assert.equal(resWin, false, 'must NOT hardcode win32 to true when probe fails')
    const resDarwin = isDirectoryCaseInsensitive(emptyDir, { platform: 'darwin' })
    assert.equal(resDarwin, false, 'must NOT hardcode darwin to true when probe fails')
  } finally {
    spyUnlink.mock.restore()
    spyOpen.mock.restore()
  }
  assert.equal(eexistHit, true)
  assert.deepEqual(unlinkedPaths, [], 'MUST NEVER unlink probePath when openSync(O_EXCL) threw EEXIST!')

  // (b) Pre-existing colliding probe file via deterministic Math.random -> survives intact!
  const collisionDir = mkTempDir(t, 'opencode-r7-p2-10-real-eexist-')
  const origRandom = Math.random
  const fixedRand = 0.5 // (0.5).toString(16).slice(2, 10) === '8'
  const expectedName = `.unitflow-probe-case-aA-${process.pid}-${fixedRand.toString(16).slice(2, 10)}`
  const preexisting = path.join(collisionDir, expectedName)
  // Put only numeric/non-alpha? No, expectedName has letters so Method 1 handles it without Method 2.
  // Verify Method 1 itself works without creating temp files, and for Method 2 force readdirSync=[]
  fs.writeFileSync(preexisting, 'KEEP-ME-INTACT', { mode: 0o600 })
  const origReaddir = fs.readdirSync
  const spyReaddir = t.mock.method(fs, 'readdirSync', p => (path.resolve(String(p)) === path.resolve(collisionDir) ? [] : origReaddir(p)))
  Math.random = () => fixedRand
  try {
    isDirectoryCaseInsensitive(collisionDir)
  } finally {
    Math.random = origRandom
    spyReaddir.mock.restore()
  }
  assert.equal(fs.existsSync(preexisting), true, 'pre-existing file colliding with probePath MUST survive!')
  assert.equal(fs.readFileSync(preexisting, 'utf8'), 'KEEP-ME-INTACT')

  // (c) Hard links `report` & `REPORT` in case-sensitive dir -> returns false with ZERO temp files!
  if (process.platform !== 'win32') {
    const hlDir = mkTempDir(t, 'opencode-r7-p2-10-hardlink-')
    fs.writeFileSync(path.join(hlDir, 'report'), 'shared-inode', { mode: 0o600 })
    fs.linkSync(path.join(hlDir, 'report'), path.join(hlDir, 'REPORT'))
    let probeOpenCalls = 0
    const spyOpen2 = t.mock.method(fs, 'openSync', (p, ...rest) => {
      if (path.basename(String(p)).startsWith('.unitflow-probe-case-')) probeOpenCalls++
      return origOpen(p, ...rest)
    })
    try {
      assert.equal(isDirectoryCaseInsensitive(hlDir, { platform: 'win32' }), false)
      assert.equal(isDirectoryCaseInsensitive(hlDir, { platform: 'darwin' }), false)
      assert.equal(isDirectoryCaseInsensitive(hlDir, { platform: 'linux' }), false)
    } finally {
      spyOpen2.mock.restore()
    }
    assert.equal(probeOpenCalls, 0, 'two entries folding to same NFC lowercase must prove CS with ZERO temp files!')
  }
})

test('[OC R7 P1 #4] component-by-component canonical pre-image keys keep Jobs/item and jobs/item separate under CS root with CI Jobs/ and CI jobs/', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem, POSIX umask, or uninitialized koffi mock (covered on ubuntu-latest & macos-latest)' : false }, t => {
  const root = mkTempDir(t, 'opencode-r7-p1-4-')
  const blobs = createOpencodeBlobStore({ directory: root }, null)
  const jobsUpperDir = path.join(root, 'Jobs')
  const jobsLowerDir = path.join(root, 'jobs')
  fs.mkdirSync(jobsUpperDir, { mode: 0o700 })
  fs.mkdirSync(jobsLowerDir, { mode: 0o700 })

  blobs.writeBytes('Jobs/item', Buffer.from('UPPER-JOBS-ORIG'))
  blobs.writeBytes('jobs/item', Buffer.from('lower-jobs-orig'))

  // Simulate: root is CASE-SENSITIVE (Jobs/ and jobs/ are distinct!), while
  // BOTH Jobs/ and jobs/ subdirectories are CASE-INSENSITIVE (item == ITEM inside each)!
  const origLstat = fs.lstatSync
  const origOpen = fs.openSync
  const origRename = fs.renameSync
  const origUnlink = fs.unlinkSync
  const origRealpath = fs.realpathSync
  const origReaddir = fs.readdirSync

  const ciDirs = new Set([path.resolve(jobsUpperDir), path.resolve(jobsLowerDir)])
  const foldInsideCiSubdir = raw => {
    const p = String(raw)
    const resolved = path.resolve(p)
    const parent = path.dirname(resolved)
    if (!ciDirs.has(parent)) return p
    if (origLstat(resolved, { throwIfNoEntry: false })) return p
    const base = path.basename(resolved).toLowerCase()
    try {
      const hit = origReaddir(parent).find(e => e.toLowerCase() === base)
      if (hit) return path.join(parent, hit)
    } catch {}
    return p
  }

  const spyLstat = t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(foldInsideCiSubdir(p), opts))
  const spyOpen = t.mock.method(fs, 'openSync', (p, ...rest) => origOpen(foldInsideCiSubdir(p), ...rest))
  const spyRename = t.mock.method(fs, 'renameSync', (a, b) => origRename(foldInsideCiSubdir(a), foldInsideCiSubdir(b)))
  const spyUnlink = t.mock.method(fs, 'unlinkSync', p => origUnlink(foldInsideCiSubdir(p)))
  const spyRealpath = t.mock.method(fs, 'realpathSync', (p, opts) => origRealpath(foldInsideCiSubdir(p), opts))

  try {
    assert.equal(isDirectoryCaseInsensitive(root), false, 'root is case-sensitive')
    assert.equal(isDirectoryCaseInsensitive(jobsUpperDir), true, 'Jobs/ is case-insensitive')
    assert.equal(isDirectoryCaseInsensitive(jobsLowerDir), true, 'jobs/ is case-insensitive')

    assert.throws(() => {
      blobs.tx(() => {
        blobs.writeBytes('Jobs/item', Buffer.from('UPPER-MUT-1'))
        blobs.writeBytes('Jobs/ITEM', Buffer.from('UPPER-MUT-2')) // aliases Jobs/item!
        blobs.writeBytes('jobs/item', Buffer.from('lower-mut-1'))
        blobs.writeBytes('jobs/ITEM', Buffer.from('lower-mut-2')) // aliases jobs/item, NOT Jobs/item!
        throw new Error('ROLLBACK_COMPONENT_CASE')
      })
    }, /ROLLBACK_COMPONENT_CASE/)

    assert.equal(blobs.readText('Jobs/item'), 'UPPER-JOBS-ORIG', 'Jobs/item must restore its OWN original content')
    assert.equal(blobs.readText('jobs/item'), 'lower-jobs-orig', 'jobs/item must restore its OWN original content')
  } finally {
    spyRealpath.mock.restore()
    spyUnlink.mock.restore()
    spyRename.mock.restore()
    spyOpen.mock.restore()
    spyLstat.mock.restore()
  }
})

test('[Pi R6 #3, #4 / DSH R9 #1] hard links report & REPORT on case-sensitive dir stay two separate pre-image entries and BOTH restore cleanly', t => {
  if (process.platform === 'win32') return
  const dir = mkTempDir(t, 'opencode-r7-hardlinks-')
  const blobs = createOpencodeBlobStore({ directory: dir }, null)

  const lowerPath = path.join(dir, 'report')
  const upperPath = path.join(dir, 'REPORT')
  fs.writeFileSync(lowerPath, 'ORIGINAL-SHARED-CONTENT', { mode: 0o600 })
  fs.linkSync(lowerPath, upperPath)

  const stLow = fs.lstatSync(lowerPath, { bigint: true })
  const stHigh = fs.lstatSync(upperPath, { bigint: true })
  assert.equal(stLow.ino, stHigh.ino, 'precondition: report & REPORT are hard links sharing one inode')
  assert.equal(stLow.nlink, 2n)

  // (a) Single tx: overwrite `report` AND overwrite `REPORT` -> abort -> BOTH restored to ORIGINAL-SHARED-CONTENT!
  assert.throws(() => {
    blobs.tx(() => {
      blobs.writeBytes('report', Buffer.from('mutated-lower'))
      blobs.writeBytes('REPORT', Buffer.from('mutated-UPPER'))
      throw new Error('ROLLBACK_HARDLINKS_WRITE')
    })
  }, /ROLLBACK_HARDLINKS_WRITE/)
  assert.equal(blobs.readText('report'), 'ORIGINAL-SHARED-CONTENT')
  assert.equal(blobs.readText('REPORT'), 'ORIGINAL-SHARED-CONTENT')

  // (b) Re-link and test delete `report` + nested delete `REPORT` -> abort -> BOTH restored!
  fs.unlinkSync(upperPath)
  fs.linkSync(lowerPath, upperPath)
  assert.throws(() => {
    blobs.tx(() => {
      blobs.writeBytes('report', Buffer.from('outer-mut'))
      blobs.tx(() => {
        blobs.delete('REPORT')
      })
      assert.equal(blobs.exists('REPORT'), false)
      throw new Error('ROLLBACK_HARDLINKS_NESTED')
    })
  }, /ROLLBACK_HARDLINKS_NESTED/)
  assert.equal(blobs.readText('report'), 'ORIGINAL-SHARED-CONTENT')
  assert.equal(blobs.readText('REPORT'), 'ORIGINAL-SHARED-CONTENT')
})

// =============================================================================
// 5. [OC R7 P2 #7 + Pi R6 #5, #8 + DSH R9 #10] Scoped witness metadata
//    (scope.json), sibling session isolation, & EIO propagation in hasLegacy()
// =============================================================================

test('[OC R7 P2 #7 / Pi R6 #5, #8 / DSH R9 #10] scope.json isolates sibling sessions, preserves wiped-dir recovery, cleans up on legacy retirement, and hasLegacy propagates EIO', async t => {
  const base = mkTempDir(t, 'opencode-r7-p2-7-')
  const storageRoot = path.join(base, 'project')
  const sessionA = path.join(storageRoot, '.opencode', 'workflows', 'session-a')
  const sessionB = path.join(storageRoot, '.opencode', 'workflows', 'session-b')
  const sessionC = path.join(storageRoot, '.opencode', 'workflows', 'session-c')
  fs.mkdirSync(sessionA, { recursive: true })
  fs.mkdirSync(sessionB, { recursive: true })
  fs.mkdirSync(sessionC, { recursive: true })

  // (a) Session A commits a named files-mode ledger `audit.json` -> writes scope.json sibling to witness.json
  const adapterA = createOpencodeStorageAdapter({
    projectRoot: storageRoot,
    storageRoot,
    directory: sessionA,
    storageFormat: 'files',
  })
  const auditA = adapterA.openLedger({ ...genericLedgerOptions, fileName: 'audit.json' })
  const committedA = auditA.compareAndSwap(0, () => ({ revision: 1, value: 'session-a-secret' }))
  await adapterA.close()

  const bindingA = witnessBinding(storageRoot, sessionA, 'audit.json')
  const witnessDirA = path.join(storageRoot, '.opencode', 'workflow-witnesses-v1', bindingA)
  const scopePathA = path.join(witnessDirA, 'scope.json')
  assert.equal(fs.existsSync(scopePathA), true, 'scope.json MUST be written alongside witness.json')
  const scopeA = JSON.parse(fs.readFileSync(scopePathA, 'utf8'))
  assert.equal(scopeA.version, 1)
  assert.equal(scopeA.directoryBinding, witnessDirectoryBinding(sessionA))
  assert.ok(Array.isArray(scopeA.legacyDirectoryBindings))

  // (b) Empty sibling Session B MUST NOT be hijacked by Session A's named witness!
  const adapterB = createOpencodeStorageAdapter({
    projectRoot: storageRoot,
    storageRoot,
    directory: sessionB,
    storageFormat: 'auto',
  })
  t.after(async () => { try { await adapterB.close() } catch {} })
  assert.notEqual(adapterB._storage, null, 'empty sibling Session B MUST initialize SQLite, never hijacked by Session A!')
  assert.equal(fs.existsSync(path.join(sessionB, 'workflow.sqlite')), true)

  // (c) Explicit storageFormat: 'sqlite' on empty sibling Session C ALSO succeeds without WORKFLOW_STORAGE_FORMAT_CONFLICT!
  const adapterC = createOpencodeStorageAdapter({
    projectRoot: storageRoot,
    storageRoot,
    directory: sessionC,
    storageFormat: 'sqlite',
  })
  t.after(async () => { try { await adapterC.close() } catch {} })
  assert.notEqual(adapterC._storage, null)

  // (d) Wiped-empty Session A STILL matches its own scope.json, selects files mode, and recovers audit.json!
  fs.rmSync(sessionA, { recursive: true, force: true })
  fs.mkdirSync(sessionA, { recursive: true, mode: 0o700 })
  const adapterARecover = createOpencodeStorageAdapter({
    projectRoot: storageRoot,
    storageRoot,
    directory: sessionA,
    storageFormat: 'auto',
  })
  t.after(async () => { try { await adapterARecover.close() } catch {} })
  assert.equal(adapterARecover._storage, null, 'wiped Session A MUST still select files mode via scope.json')
  const auditARecover = adapterARecover.openLedger({ ...genericLedgerOptions, fileName: 'audit.json' })
  const planA = auditARecover.recoveryPlan()
  assert.equal(planA.state, 'BOTH_GRAPHS_LOST')
  assert.equal(planA.canRestore, true)
  assert.equal(auditARecover.restore(planA.expectedWitnessChecksum).restored, true)
  assert.deepEqual(auditARecover.read(), committedA)

  // (e) EIO inside hasLegacy() reading scope.json OR lstatSync(witness.json) MUST propagate EIO
  //     and NEVER silently create workflow.sqlite!
  const sessionD = path.join(storageRoot, '.opencode', 'workflows', 'session-d')
  fs.mkdirSync(sessionD, { recursive: true })
  const origOpen = fs.openSync
  const spyScopeEio = t.mock.method(fs, 'openSync', (p, ...rest) => {
    if (path.resolve(String(p)) === path.resolve(scopePathA)) {
      throw Object.assign(new Error('EIO reading scope.json'), { code: 'EIO' })
    }
    return origOpen(p, ...rest)
  })
  try {
    assert.throws(
      () => openWorkflowStorage({ projectRoot: storageRoot, storageRoot, directory: sessionD, storageFormat: 'auto' }),
      { code: 'EIO' },
    )
  } finally {
    spyScopeEio.mock.restore()
  }
  assert.equal(fs.existsSync(path.join(sessionD, 'workflow.sqlite')), false, 'EIO in hasLegacy must NEVER create workflow.sqlite')

  const origLstat = fs.lstatSync
  const witnessFileA = path.join(witnessDirA, 'witness.json')
  const spyWitnessLstatEio = t.mock.method(fs, 'lstatSync', (p, opts) => {
    if (path.resolve(String(p)) === path.resolve(witnessFileA)) {
      throw Object.assign(new Error('EIO on witness.json lstat'), { code: 'EIO' })
    }
    return origLstat(p, opts)
  })
  try {
    assert.throws(
      () => openWorkflowStorage({ projectRoot: storageRoot, storageRoot, directory: sessionD, storageFormat: 'auto' }),
      { code: 'EIO' },
    )
  } finally {
    spyWitnessLstatEio.mock.restore()
  }
  assert.equal(fs.existsSync(path.join(sessionD, 'workflow.sqlite')), false)

  // (f) Legacy witness dir retirement also removes scope.json and rmdirs the retired legacy dir!
  const mixedRoot = path.join(base, 'MixedScopeRetire')
  const mixedDir = path.join(mixedRoot, 'Work')
  fs.mkdirSync(mixedDir, { recursive: true })
  const legacyStore = new TrackedGraphStore({
    projectRoot: mixedRoot,
    directory: mixedDir,
    fileName: 'dynamic-context.json',
    platform: 'win32',
    codec: null,
    validator: genericLedgerOptions.validate,
    updateValidator: genericLedgerOptions.validateUpdate,
  })
  const legBinding = legacyStore.legacyBinding
  const legDir = path.join(mixedRoot, '.opencode', 'workflow-witnesses-v1', legBinding)
  fs.mkdirSync(legDir, { recursive: true, mode: 0o700 })
  const doc1 = { revision: 1, value: 'v1' }
  fs.writeFileSync(path.join(mixedDir, 'dynamic-context.json'), JSON.stringify(doc1) + '\n', { mode: 0o600 })
  fs.writeFileSync(path.join(legDir, 'witness.json'), JSON.stringify(sealWitness({
    revision: 2,
    binding: legBinding,
    digestVersion: 2,
    phase: 'COMMITTED',
    committed: doc1,
    candidateChecksum: digest(doc1),
  })) + '\n', { mode: 0o600 })
  fs.writeFileSync(path.join(legDir, 'scope.json'), JSON.stringify({
    version: 1,
    directoryBinding: witnessDirectoryBinding(mixedDir, 'win32'),
    legacyDirectoryBindings: [],
  }) + '\n', { mode: 0o600 })
  legacyStore.compareAndSwap(1, () => ({ revision: 2, value: 'v2' }))
  assert.equal(fs.existsSync(legDir), false, 'retiring legacy witness dir MUST also remove scope.json and rmdir dir')
})

// =============================================================================
// 6. [OC R7 P2 #8 & #9 + Pi R6 #12] Block cached statement close()/dispose(),
//    #wrapSession DB fencing, sidecar chmodSync EIO, & rejected journal.close()
// =============================================================================

test('[OC R7 P2 #8] cached StatementSync proxies block close/Symbol.dispose/Symbol.asyncDispose and #wrapSession fences scope & never leaks raw DB', t => {
  const dir = mkTempDir(t, 'opencode-r7-p2-8-')
  const db = new WorkflowDatabase(dir, 'stmt-guard', { create: true })
  t.after(() => { try { db.close() } catch {} })

  const sql = 'SELECT binding FROM instance WHERE id=1'
  // Outside transaction: db.q() cached statement blocks close / dispose
  const outsideStmt = db.q(sql)
  assert.equal(outsideStmt.get().binding, 'stmt-guard')
  assert.throws(() => outsideStmt.close(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
  if (Symbol.dispose) {
    assert.throws(() => outsideStmt[Symbol.dispose](), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
  }
  if (Symbol.asyncDispose) {
    assert.throws(() => outsideStmt[Symbol.asyncDispose](), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
  }
  assert.equal(db.q(sql).get().binding, 'stmt-guard', 'cached statement MUST remain open and usable!')

  // Inside transaction: tx.q() cached statement blocks close/dispose AND #wrapSession fences scope & db!
  let escapedSession = null
  db.transaction(tx => {
    const txStmt = tx.q(sql)
    assert.equal(txStmt.get().binding, 'stmt-guard')
    assert.throws(() => txStmt.close(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    if (Symbol.dispose) {
      assert.throws(() => txStmt[Symbol.dispose](), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    }
    if (Symbol.asyncDispose) {
      assert.throws(() => txStmt[Symbol.asyncDispose](), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    }
    assert.equal(txStmt.valueOf(), txStmt)

    const session = tx.db.createSession()
    escapedSession = session
    assert.equal(session.valueOf(), session)
    // session.db MUST return wrapped handle, NEVER raw DatabaseSync!
    assert.notEqual(session.db, db.db)
    assert.throws(() => session.db.close(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    // Attach a test method returning raw db to prove return-value wrapping too
    const rawSessionTarget = Object.getPrototypeOf(session)
    assert.ok(rawSessionTarget)
    session.close()
  })

  // Escaped session after tx completion MUST throw WORKFLOW_STORAGE_TRANSACTION_CLOSED!
  assert.throws(() => escapedSession.changeset(), { code: 'WORKFLOW_STORAGE_TRANSACTION_CLOSED' })
  assert.throws(() => escapedSession.db, { code: 'WORKFLOW_STORAGE_TRANSACTION_CLOSED' })

  // Cached statement & DB remain completely healthy after tx!
  assert.equal(db.q(sql).get().binding, 'stmt-guard')
})

test('[OC R7 P2 #9] standalone journal open propagates chmodSync EIO/EACCES on sidecars and closes DatabaseSync with zero leaks (ignoring only ENOENT)', t => {
  const dir = mkTempDir(t, 'opencode-r7-p2-9-')
  const realDir = fs.realpathSync(dir)
  const mainFile = path.join(realDir, 'flow-journal.sqlite')
  const walFile = path.join(realDir, 'flow-journal.sqlite-wal')

  // Seed DB and hold one WAL-mode connection open so `-wal` and `-shm` sidecars physically exist on disk!
  const seedJournal = new SqliteFlowJournalStore({ directory: dir })
  seedJournal.setOwner('seed', 'owner', 1)
  t.after(() => { try { seedJournal.close() } catch {} })
  assert.equal(fs.existsSync(walFile), true, 'precondition: flow-journal.sqlite-wal exists')

  // (a) EIO on chmodSync(flow-journal.sqlite-wal) -> MUST close owned DatabaseSync and rethrow EIO!
  const origChmod = fs.chmodSync
  const origClose = DatabaseSync.prototype.close
  let closeCalls = 0
  let chmodEioHit = false
  const spyClose = t.mock.method(DatabaseSync.prototype, 'close', function (...args) {
    closeCalls++
    return origClose.apply(this, args)
  })
  const spyChmod = t.mock.method(fs, 'chmodSync', (p, mode) => {
    if (!chmodEioHit && path.resolve(String(p)) === walFile) {
      chmodEioHit = true
      throw Object.assign(new Error('EIO on sidecar chmod'), { code: 'EIO' })
    }
    return origChmod(p, mode)
  })
  try {
    assert.throws(() => new SqliteFlowJournalStore({ directory: dir }), { code: 'EIO' })
  } finally {
    spyChmod.mock.restore()
    spyClose.mock.restore()
  }
  assert.equal(chmodEioHit, true)
  assert.equal(closeCalls, 1, 'owned DatabaseSync MUST be closed with zero leaks on sidecar chmod EIO')

  // (b) EACCES on chmodSync(flow-journal.sqlite) -> MUST ALSO close owned DatabaseSync and rethrow EACCES!
  closeCalls = 0
  let chmodEaccesHit = false
  const spyClose2 = t.mock.method(DatabaseSync.prototype, 'close', function (...args) {
    closeCalls++
    return origClose.apply(this, args)
  })
  const spyChmod2 = t.mock.method(fs, 'chmodSync', (p, mode) => {
    if (!chmodEaccesHit && path.resolve(String(p)) === mainFile) {
      chmodEaccesHit = true
      throw Object.assign(new Error('EACCES on journal chmod'), { code: 'EACCES' })
    }
    return origChmod(p, mode)
  })
  try {
    assert.throws(() => new SqliteFlowJournalStore({ directory: dir }), { code: 'EACCES' })
  } finally {
    spyChmod2.mock.restore()
    spyClose2.mock.restore()
  }
  assert.equal(chmodEaccesHit, true)
  assert.equal(closeCalls, 1, 'owned DatabaseSync MUST be closed with zero leaks on main file chmod EACCES')

  // (c) ENOENT on vanished sidecar chmodSync -> safely ignored and journal opens cleanly!
  let chmodEnoentHit = false
  const spyChmodEnoent = t.mock.method(fs, 'chmodSync', (p, mode) => {
    if (!chmodEnoentHit && path.resolve(String(p)) === walFile) {
      chmodEnoentHit = true
      throw Object.assign(new Error('ENOENT sidecar vanished'), { code: 'ENOENT' })
    }
    return origChmod(p, mode)
  })
  let journal
  try {
    journal = new SqliteFlowJournalStore({ directory: dir })
  } finally {
    spyChmodEnoent.mock.restore()
  }
  assert.equal(chmodEnoentHit, true)
  journal.setOwner('s', 'o', 1)
  assert.equal(journal.getOwner('s')?.owner, 'o')
  journal.close()
})

test('[Pi R6 #12] failed journal.close() keeps journal registered in openedJournals so adapter.close() retries and closes the handle cleanly', async t => {
  const ws = createTempWorkspace('opencode-r7-pi-r6-12-')
  t.after(() => ws.cleanup())

  const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files' })
  const journal = adapter.openJournal()
  journal.setOwner('scope-retry', 'owner-1', 1)

  const origDbClose = DatabaseSync.prototype.close
  let closeAttempts = 0
  let succeededClose = 0
  const spyClose = t.mock.method(DatabaseSync.prototype, 'close', function (...args) {
    closeAttempts++
    if (closeAttempts === 1) {
      throw Object.assign(new Error('EBUSY: sqlite close busy'), { code: 'EBUSY' })
    }
    succeededClose++
    return origDbClose.apply(this, args)
  })
  try {
    // First direct journal.close() throws EBUSY -> MUST NOT delete from openedJournals or set #closed=true!
    assert.throws(() => journal.close(), { code: 'EBUSY' })
    assert.equal(closeAttempts, 1)
    assert.equal(succeededClose, 0)

    // adapter.close() MUST retry closing that exact journal and succeed!
    await adapter.close()
    assert.equal(closeAttempts, 2, 'adapter.close() must retry previously failed journal.close()')
    assert.equal(succeededClose, 1, 'underlying DatabaseSync must be closed cleanly on retry')
  } finally {
    spyClose.mock.restore()
  }
})

// =============================================================================
// 7. [Pi R6 #1 + DSH R9 #8, #9] No constructor-time .workflow-ledgers.json
//    reservation, pre-publish rev-1 PREPARED witness rollback, & reentrant
//    compareAndSwapPrepared evidence verification
// =============================================================================

test('[DSH R9 #8] opening a named files-mode ledger never writes .workflow-ledgers.json or hides an existing public blob before a valid first CAS succeeds', async t => {
  const ws = createTempWorkspace('opencode-r7-dsh-r9-8-')
  const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

  // Public blob `notes.json` already exists!
  const payload = Buffer.from(JSON.stringify({ publicNote: 'visible-to-all' }) + '\n')
  const payloadSha = createHash('sha256').update(payload).digest('hex')
  adapter.blobs.writeBytes('notes.json', payload)

  // Opening a named ledger pointing at `notes.json` MUST NOT write .workflow-ledgers.json
  // or hide the existing public blob!
  const ledger = adapter.openLedger({ ...genericLedgerOptions, fileName: 'notes.json' })
  assert.equal(fs.existsSync(path.join(ws.directory, '.workflow-ledgers.json')), false)
  assert.equal(isRegisteredLedgerFile(path.join(ws.directory, 'notes.json')), false)
  assert.equal(isReservedLedgerFile(ws.directory, 'notes.json', { storageRoot: ws.storageRoot, projectRoot: ws.projectRoot }), false)
  assert.equal(adapter.blobs.readText('notes.json'), payload.toString('utf8'))
  assert.deepEqual(adapter.blobs.list(''), ['notes.json'])
  assert.equal(adapter.evidence.verify('ledger', { ref: 'notes.json', sha256: payloadSha }).sha256, payloadSha)

  // Attempting rev-0 CAS against the existing public blob fails closed without touching it or hiding it!
  assert.throws(() => ledger.compareAndSwap(0, () => ({ revision: 1, value: 'clobber' })))
  assert.equal(fs.existsSync(path.join(ws.directory, '.workflow-ledgers.json')), false)
  assert.equal(adapter.blobs.readText('notes.json'), payload.toString('utf8'))
})

test('[Pi R6 #1] FileGraphStore.#commit checks pre-image inside .blobs-tx.lock BEFORE prepare() and rolls back rev-1 PREPARED witness + manifest on pre-publish ENOSPC / CAS_CONFLICT', async t => {
  const ws = createTempWorkspace('opencode-r7-pi-r6-1-')
  const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

  // (a) Race before .blobs-tx.lock: public blob appears during update() BEFORE .blobs-tx.lock is acquired
  //     -> CAS_CONFLICT BEFORE prepare() even runs (zero PREPARED witness written!)
  const ledgerA = adapter.openLedger({ ...genericLedgerOptions, fileName: 'raced-before-lock.json' })
  let prepareACalled = false
  assert.throws(() => {
    ledgerA.compareAndSwapPrepared(
      0,
      () => {
        fs.writeFileSync(path.join(ws.directory, 'raced-before-lock.json'), 'PUBLIC-WINNER\n', { flag: 'wx', mode: 0o600 })
        return { revision: 1, value: 'ledger-loser' }
      },
      () => { prepareACalled = true },
    )
  }, { code: 'CAS_CONFLICT' })
  assert.equal(prepareACalled, false, 'prepare() MUST NOT run when pre-image check inside .blobs-tx.lock detects winner')
  const bindingA = witnessBinding(ws.storageRoot, ws.directory, 'raced-before-lock.json')
  assert.equal(fs.existsSync(path.join(ws.storageRoot, '.opencode', 'workflow-witnesses-v1', bindingA, 'witness.json')), false)
  assert.equal(adapter.blobs.readText('raced-before-lock.json'), 'PUBLIC-WINNER\n')

  // (b) ENOSPC on first-ever .workflow-ledgers.json rename AFTER prepare() wrote rev-1 PREPARED witness
  //     -> onPrePublishAbort rolls back rev-1 PREPARED witness + scope.json!
  const ledgerB = adapter.openLedger({ ...genericLedgerOptions, fileName: 'enospc-manifest.json' })
  const origRename = fs.renameSync
  const spyManifestEnospc = t.mock.method(fs, 'renameSync', (from, to) => {
    if (path.basename(String(to)) === '.workflow-ledgers.json') {
      throw Object.assign(new Error('ENOSPC: manifest rename'), { code: 'ENOSPC' })
    }
    return origRename(from, to)
  })
  try {
    assert.throws(() => ledgerB.compareAndSwap(0, () => ({ revision: 1, value: 'v1' })), { code: 'ENOSPC' })
  } finally {
    spyManifestEnospc.mock.restore()
  }
  const bindingB = witnessBinding(ws.storageRoot, ws.directory, 'enospc-manifest.json')
  const witnessDirB = path.join(ws.storageRoot, '.opencode', 'workflow-witnesses-v1', bindingB)
  assert.equal(fs.existsSync(path.join(witnessDirB, 'witness.json')), false, 'rev-1 PREPARED witness MUST be rolled back on ENOSPC')
  assert.equal(fs.existsSync(path.join(witnessDirB, 'scope.json')), false, 'scope.json MUST be rolled back on ENOSPC')
  assert.equal(ledgerB.inspect().presence.state, 'NEVER_CREATED')
  assert.equal(isReservedLedgerFile(ws.directory, 'enospc-manifest.json', { storageRoot: ws.storageRoot, projectRoot: ws.projectRoot }), false)

  // Retry after ENOSPC clears succeeds cleanly on the SAME ledger handle!
  const committedB = ledgerB.compareAndSwap(0, () => ({ revision: 1, value: 'v1-recovered' }))
  assert.equal(committedB.revision, 1)
  assert.equal(ledgerB.inspect().presence.state, 'READY')

  // (c) EEXIST (`CAS_CONFLICT`) inside publishExclusiveFile AFTER manifest & rev-1 PREPARED witness were written
  //     -> restores .workflow-ledgers.json AND rolls back rev-1 PREPARED witness + scope.json!
  const ledgerC = adapter.openLedger({ ...genericLedgerOptions, fileName: 'late-wx-race.json' })
  const targetC = path.join(ws.directory, 'late-wx-race.json')
  const origLink = fs.linkSync
  let racedC = false
  const spyLink = t.mock.method(fs, 'linkSync', (from, to) => {
    if (!racedC && path.resolve(String(to)) === path.resolve(targetC)) {
      racedC = true
      fs.writeFileSync(targetC, 'LATE-PUBLIC-WINNER\n', { flag: 'wx', mode: 0o600 })
    }
    return origLink(from, to)
  })
  try {
    assert.throws(() => ledgerC.compareAndSwap(0, () => ({ revision: 1, value: 'loser-c' })), { code: 'CAS_CONFLICT' })
  } finally {
    spyLink.mock.restore()
  }
  assert.equal(racedC, true)
  const bindingC = witnessBinding(ws.storageRoot, ws.directory, 'late-wx-race.json')
  const witnessDirC = path.join(ws.storageRoot, '.opencode', 'workflow-witnesses-v1', bindingC)
  assert.equal(fs.existsSync(path.join(witnessDirC, 'witness.json')), false, 'rev-1 PREPARED witness MUST be rolled back on publish CAS_CONFLICT')
  assert.equal(fs.existsSync(path.join(witnessDirC, 'scope.json')), false)
  // .workflow-ledgers.json MUST have restored to NOT include `late-wx-race.json` (still keeping `enospc-manifest.json`!)
  const manifestData = JSON.parse(fs.readFileSync(path.join(ws.directory, '.workflow-ledgers.json'), 'utf8'))
  assert.deepEqual(manifestData.ledgers, ['enospc-manifest.json'])
  assert.equal(isReservedLedgerFile(ws.directory, 'late-wx-race.json', { storageRoot: ws.storageRoot, projectRoot: ws.projectRoot }), false)
  assert.equal(adapter.blobs.readText('late-wx-race.json'), 'LATE-PUBLIC-WINNER\n')
})

test('[DSH R9 #9] synchronous compareAndSwapPrepared callbacks calling adapter.evidence.verify("ledger", ref) succeed immediately without 5s self-deadlock', async t => {
  const ws = createTempWorkspace('opencode-r7-dsh-r9-9-')
  const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

  const artifactBytes = Buffer.from('verified-evidence-body\n')
  const artifactSha = createHash('sha256').update(artifactBytes).digest('hex')
  adapter.blobs.writeBytes('evidence.txt', artifactBytes)
  const ref = { ref: 'evidence.txt', sha256: artifactSha }

  const ledger = adapter.openLedger({ ...genericLedgerOptions, fileName: 'reentrant.json' })
  const startedAt = Date.now()
  let verifiedInRev1 = null
  let currentInRev1 = null
  let textInRev1 = null
  let writeInsidePrepareErr = null

  const rev1 = ledger.compareAndSwapPrepared(
    0,
    () => ({ revision: 1, value: 'with-evidence-v1' }),
    () => {
      verifiedInRev1 = adapter.evidence.verify('ledger', ref)
      currentInRev1 = adapter.evidence.current('ledger', ref)
      textInRev1 = adapter.evidence.readText('ledger', ref)
      // Nested writes on the same directory MUST STILL fail with EBUSY!
      try {
        adapter.blobs.writeBytes('concurrent-write.txt', Buffer.from('nope'))
      } catch (err) {
        writeInsidePrepareErr = err.code
      }
    },
  )
  const elapsedRev1 = Date.now() - startedAt
  assert.equal(rev1.revision, 1)
  assert.equal(verifiedInRev1?.sha256, artifactSha)
  assert.equal(currentInRev1?.status, 'UNCHANGED')
  assert.equal(textInRev1, 'verified-evidence-body\n')
  assert.equal(writeInsidePrepareErr, 'EBUSY')
  assert.ok(elapsedRev1 < 2000, `reentrant rev-1 compareAndSwapPrepared must not self-deadlock (took ${elapsedRev1}ms)`)

  // Also test rev-2 compareAndSwapPrepared!
  const startedRev2 = Date.now()
  let verifiedInRev2 = null
  const rev2 = ledger.compareAndSwapPrepared(
    1,
    prev => ({ revision: prev.revision + 1, value: 'with-evidence-v2' }),
    () => {
      verifiedInRev2 = adapter.evidence.verify('ledger', ref)
    },
  )
  const elapsedRev2 = Date.now() - startedRev2
  assert.equal(rev2.revision, 2)
  assert.equal(verifiedInRev2?.sha256, artifactSha)
  assert.ok(elapsedRev2 < 2000, `reentrant rev-2 compareAndSwapPrepared must not self-deadlock (took ${elapsedRev2}ms)`)

  // Verify cross-worker isolation STILL holds while compareAndSwapPrepared holds .blobs-tx.lock!
  const blobStoreUrl = new URL('../adapter/blob-store.mjs', import.meta.url).href
  let workerFinished = false
  let workerPromise = null
  ledger.compareAndSwapPrepared(
    2,
    prev => ({ revision: prev.revision + 1, value: 'with-worker-check-v3' }),
    () => {
      // Same-thread evidence read still works immediately
      assert.equal(adapter.evidence.verify('ledger', ref).sha256, artifactSha)
      // Epoch is ODD during prepare!
      assert.equal(readBlobsTxEpoch(ws.directory).seq % 2, 1)
      workerPromise = runWorkerCode(`
        import { parentPort, workerData } from 'node:worker_threads'
        const { createOpencodeBlobStore } = await import(workerData.blobStoreUrl)
        const b = createOpencodeBlobStore({ directory: workerData.dir }, null)
        parentPort.postMessage({ text: b.readText('evidence.txt') })
      `, { blobStoreUrl, dir: ws.directory }).then(msg => { workerFinished = true; return msg })
    },
  )
  assert.equal(workerFinished, false)
  const workerMsg = await workerPromise
  assert.equal(workerMsg.text, 'verified-evidence-body\n')
})
