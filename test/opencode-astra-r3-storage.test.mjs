// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { digest } from 'unitflow-core/graph'
import { MemoryFlowJournalStore } from 'unitflow-core/engine/workflow/memory-journal-store.mjs'
import { DirectJournal } from 'unitflow-core/engine/execution/direct-journal.mjs'
import { collectOrphans } from 'unitflow-core/engine/runtime/administration.mjs'
import { createOpencodeStorageAdapter } from '../adapter/storage-adapter.mjs'
import {
  createOpencodeBlobStore,
  exclusivePublishLockKey,
  exclusivePublishLockPath,
} from '../adapter/blob-store.mjs'
import { WorkflowDatabase, sha256 } from '../adapter/workflow-database.mjs'
import {
  hasStored,
  namesStored,
  openWorkflowStorage,
  readStored,
  statStored,
  unlinkStored,
  writeStored,
} from '../adapter/workflow-io.mjs'
import { TrackedGraphStore, witnessBinding } from '../adapter/graph-presence.mjs'
import { SqliteFlowJournalStore } from '../adapter/sqlite-journal-store.mjs'
import { artifactCurrentIdentity, artifactProof } from '../adapter/artifacts.mjs'
import { backupWorkflow, restoreWorkflow } from '../adapter/workflow-backup.mjs'
import { publishExclusiveFile } from '../platform/fs.mjs'
import { acquireFileLease } from '../platform/lease.mjs'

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
  const root = fs.mkdtempSync(path.join(os.tmpdir(), prefix))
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

async function flushMicrotasks() {
  for (let i = 0; i < 6; i++) {
    await new Promise(resolve => setImmediate(resolve))
  }
}

// =============================================================================
// 1. #2 (P1 — R2 #4): Durable SQLite tombstones + WorkflowDatabase ALS/stmt
//    fence + files-mode blobs.tx() rollback, mkdir EEXIST race, and EISDIR
// =============================================================================

test('[OC R3 P1 #2] SQLite delete writes durable tombstone: hides shadow inside tx, survives EBUSY unlink & restart, preserves legacy file on rollback/savepoint, clears on rewrite', async t => {
  const ws = createTempWorkspace('opencode-r3-p1-2-')
  const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  let adapter2 = null
  let adapterClosed = false
  t.after(async () => {
    try {
      if (adapter2) await adapter2.close()
      if (!adapterClosed) await adapter.close()
    } finally {
      ws.cleanup()
    }
  })
  const blobs = adapter.blobs

  // Setup: key 'shadow.txt' has SQLite logical value AND a divergent physical shadow file on disk.
  const shadowPath = path.join(ws.directory, 'shadow.txt')
  blobs.writeBytes('shadow.txt', Buffer.from('logical-v2'))
  fs.writeFileSync(shadowPath, 'stale-physical-v1')

  // Setup: legacy physical-only file (no SQLite row).
  const legacyPath = path.join(ws.directory, 'legacy-only.txt')
  fs.writeFileSync(legacyPath, 'legacy-disk-bytes')

  // (a) Inside the SAME transaction, deleting 'shadow.txt' immediately hides the physical shadow
  //     (NEVER returning stale shadow bytes), while leaving the physical file untouched until commit.
  assert.throws(() => {
    blobs.tx(() => {
      blobs.delete('shadow.txt')
      assert.equal(fs.existsSync(shadowPath), true, 'physical file must remain untouched before commit')
      assert.equal(blobs.exists('shadow.txt'), false, 'exists() must see tombstone inside tx')
      assert.equal(blobs.stat('shadow.txt'), null, 'stat() must return null inside tx')
      assert.equal(blobs.list('').includes('shadow.txt'), false, 'list() must omit tombstoned key inside tx')
      assert.throws(() => blobs.readBytes('shadow.txt'), { code: 'ENOENT' })
      assert.throws(() => blobs.readRange('shadow.txt', 0, 5), { code: 'ENOENT' })
      assert.equal(hasStored(shadowPath), false)
      assert.throws(() => readStored(shadowPath), { code: 'ENOENT' })
      assert.throws(() => statStored(shadowPath), { code: 'ENOENT' })
      assert.equal(namesStored(ws.directory).includes('shadow.txt'), false)
      throw new Error('ROLLBACK_OUTER')
    })
  }, /ROLLBACK_OUTER/)

  // After outer rollback: SQLite row and physical file remain intact!
  assert.equal(fs.existsSync(shadowPath), true)
  assert.equal(blobs.readText('shadow.txt'), 'logical-v2')

  // (b) Rollback (including nested SAVEPOINT rollback!) on legacy physical-only file preserves it 100%.
  assert.throws(() => {
    blobs.tx(() => {
      assert.throws(() => {
        blobs.tx(() => {
          blobs.delete('legacy-only.txt')
          assert.equal(blobs.exists('legacy-only.txt'), false)
          assert.throws(() => blobs.readBytes('legacy-only.txt'), { code: 'ENOENT' })
          assert.equal(fs.existsSync(legacyPath), true, 'savepoint must not touch physical file')
          throw new Error('ROLLBACK_SAVEPOINT')
        })
      }, /ROLLBACK_SAVEPOINT/)
      // Immediately after savepoint rollback inside outer tx, tombstone is rolled back!
      assert.equal(blobs.exists('legacy-only.txt'), true)
      assert.equal(blobs.readText('legacy-only.txt'), 'legacy-disk-bytes')
      throw new Error('ABORT_OUTER')
    })
  }, /ABORT_OUTER/)
  assert.equal(fs.existsSync(legacyPath), true)
  assert.equal(blobs.readText('legacy-only.txt'), 'legacy-disk-bytes')

  // (c) Inject EBUSY on post-commit physical unlinkSync: even when delete() reports EBUSY and the
  //     shadow file remains on disk, the committed SQLite tombstone permanently prevents resurrection!
  const origUnlink = fs.unlinkSync
  let ebusyHits = 0
  const spyUnlink = t.mock.method(fs, 'unlinkSync', (target, ...rest) => {
    if (path.resolve(String(target)) === path.resolve(shadowPath)) {
      ebusyHits++
      throw Object.assign(new Error(`EBUSY: resource busy or locked, unlink '${target}'`), { code: 'EBUSY' })
    }
    return origUnlink(target, ...rest)
  })
  try {
    assert.throws(() => blobs.delete('shadow.txt'), { code: 'EBUSY' })
  } finally {
    spyUnlink.mock.restore()
  }
  assert.equal(ebusyHits, 1)
  assert.equal(fs.existsSync(shadowPath), true, 'shadow file physically remains after EBUSY unlink')
  assert.equal(blobs.exists('shadow.txt'), false, 'committed tombstone hides shadow from exists()')
  assert.equal(blobs.stat('shadow.txt'), null, 'committed tombstone hides shadow from stat()')
  assert.equal(blobs.list('').includes('shadow.txt'), false, 'committed tombstone hides shadow from list()')
  assert.throws(() => blobs.readBytes('shadow.txt'), { code: 'ENOENT' })
  assert.throws(() => blobs.readRange('shadow.txt', 0, 4), { code: 'ENOENT' })
  assert.equal(blobs.usageBytes('shadow.txt'), 0, 'usageBytes() must exclude tombstoned shadow')
  assert.equal(hasStored(shadowPath), false)
  assert.throws(() => readStored(shadowPath), { code: 'ENOENT' })
  assert.throws(() => statStored(shadowPath), { code: 'ENOENT' })
  assert.equal(namesStored(ws.directory).includes('shadow.txt'), false)

  // Durability across restart: close and reopen SQLite storage -> shadow STILL cannot resurrect!
  await adapter.close()
  adapterClosed = true

  adapter2 = createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  const blobs2 = adapter2.blobs
  assert.equal(fs.existsSync(shadowPath), true)
  assert.equal(blobs2.exists('shadow.txt'), false, 'tombstone must survive restart')
  assert.equal(blobs2.stat('shadow.txt'), null)
  assert.equal(blobs2.list('').includes('shadow.txt'), false)
  assert.throws(() => blobs2.readBytes('shadow.txt'), { code: 'ENOENT' })
  assert.throws(() => blobs2.readRange('shadow.txt', 0, 4), { code: 'ENOENT' })

  // (d) Writing a new value (even with exclusive: true while the stale shadow sits on disk!)
  //     clears the tombstone atomically and unlinks the stale physical file on commit.
  blobs2.writeBytes('shadow.txt', Buffer.from('fresh-v3'), { exclusive: true })
  assert.equal(blobs2.exists('shadow.txt'), true)
  assert.equal(blobs2.readText('shadow.txt'), 'fresh-v3')
  assert.equal(fs.existsSync(shadowPath), false, 'stale shadow cleaned up on rewrite commit')
})

test('[OC R3 proactive] WorkflowDatabase fences tx.prepare/tx.q/tx.db and ALS async continuations after settlement', async t => {
  const dir = mkTempDir(t, 'opencode-r3-db-fence-')
  const db = new WorkflowDatabase(dir, 'fence-binding', { create: true })
  t.after(() => db.close())

  let cachedQ = null
  let cachedPrepare = null
  let cachedDbPrepare = null
  let escapedErrors = []

  db.transaction(tx => {
    cachedQ = tx.q('INSERT OR REPLACE INTO blob_tombstones(name) VALUES(?)')
    cachedPrepare = tx.prepare('INSERT OR REPLACE INTO blob_tombstones(name) VALUES(?)')
    cachedDbPrepare = tx.db.prepare('INSERT OR REPLACE INTO blob_tombstones(name) VALUES(?)')
    tx.put('ok.txt', Buffer.from('committed'))

    // Schedule an async continuation inside the active transaction ALS context.
    Promise.resolve().then(() => {
      try {
        db.put('escaped.txt', Buffer.from('should-fail'))
      } catch (err) {
        escapedErrors.push(err.code)
      }
      try {
        db.q('INSERT OR REPLACE INTO blob_tombstones(name) VALUES(?)').run('escaped-q')
      } catch (err) {
        escapedErrors.push(err.code)
      }
    })
  })

  // Cached statements acquired inside tx MUST fail after transaction closes.
  assert.throws(() => cachedQ.run('late-q'), { code: 'WORKFLOW_STORAGE_TRANSACTION_CLOSED' })
  assert.throws(() => cachedPrepare.run('late-prep'), { code: 'WORKFLOW_STORAGE_TRANSACTION_CLOSED' })
  assert.throws(() => cachedDbPrepare.run('late-db-prep'), { code: 'WORKFLOW_STORAGE_TRANSACTION_CLOSED' })

  await flushMicrotasks()
  assert.deepEqual(escapedErrors, ['WORKFLOW_STORAGE_TRANSACTION_CLOSED', 'WORKFLOW_STORAGE_TRANSACTION_CLOSED'])
  assert.equal(db.info('escaped.txt'), undefined)
  assert.equal(db.hasTombstone('escaped-q'), false)
  assert.equal(db.read('ok.txt').toString('utf8'), 'committed')

  // Rejected async thenable transaction sets aborted=true and blocks escaped writes with ASYNC code.
  const abortedErrors = []
  assert.throws(() => {
    db.transaction(tx => {
      const stmt = tx.prepare('INSERT OR REPLACE INTO blob_tombstones(name) VALUES(?)')
      return Promise.resolve().then(() => {
        try {
          stmt.run('aborted-late')
        } catch (err) {
          abortedErrors.push(err.code)
        }
        try {
          db.put('aborted-file.txt', Buffer.from('nope'))
        } catch (err) {
          abortedErrors.push(err.code)
        }
      })
    })
  }, { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })

  await flushMicrotasks()
  assert.deepEqual(abortedErrors, ['WORKFLOW_STORAGE_ASYNC_TRANSACTION', 'WORKFLOW_STORAGE_ASYNC_TRANSACTION'])
  assert.equal(db.info('aborted-file.txt'), undefined)
  assert.equal(db.hasTombstone('aborted-late'), false)
})

test('[OC R3 proactive] files-mode blobs.tx() performs genuine rollback + ALS fence, tolerates concurrent mkdir EEXIST, and returns EISDIR on directory collision', async t => {
  const dir = mkTempDir(t, 'opencode-r3-files-tx-')
  const blobs = createOpencodeBlobStore({ directory: dir }, null)

  blobs.writeBytes('existing.txt', Buffer.from('original-content'))
  blobs.writeBytes('to-delete.txt', Buffer.from('keep-me'))

  // 1) Rollback restores overwritten file, restores deleted file, removes created file & empty created dirs.
  assert.throws(() => {
    blobs.tx(() => {
      blobs.writeBytes('existing.txt', Buffer.from('mutated-content'))
      blobs.delete('to-delete.txt')
      blobs.writeBytes('new-dir/sub/created.txt', Buffer.from('transient'))
      assert.equal(blobs.readText('existing.txt'), 'mutated-content')
      assert.equal(blobs.exists('to-delete.txt'), false)
      assert.equal(blobs.readText('new-dir/sub/created.txt'), 'transient')
      throw new Error('FILES_TX_ABORT')
    })
  }, /FILES_TX_ABORT/)

  assert.equal(blobs.readText('existing.txt'), 'original-content')
  assert.equal(blobs.readText('to-delete.txt'), 'keep-me')
  assert.equal(blobs.exists('new-dir/sub/created.txt'), false)
  assert.equal(fs.existsSync(path.join(dir, 'new-dir')), false, 'newly created empty dirs must be removed on rollback')

  // 2) Nested files-mode tx rollback preserves outer writes; outer commit persists them.
  blobs.tx(() => {
    blobs.writeBytes('outer.txt', Buffer.from('outer-ok'))
    assert.throws(() => {
      blobs.tx(() => {
        blobs.writeBytes('outer.txt', Buffer.from('inner-bad'))
        blobs.writeBytes('inner-only.txt', Buffer.from('gone'))
        throw new Error('INNER_FAIL')
      })
    }, /INNER_FAIL/)
    assert.equal(blobs.readText('outer.txt'), 'outer-ok')
    assert.equal(blobs.exists('inner-only.txt'), false)
  })
  assert.equal(blobs.readText('outer.txt'), 'outer-ok')
  assert.equal(blobs.exists('inner-only.txt'), false)

  // 3) Files-mode tx rejects thenable return, rolls back mutations, and fences escaped continuations.
  const escapedCodes = []
  assert.throws(() => {
    blobs.tx(tx => {
      tx.writeBytes('existing.txt', Buffer.from('async-mutated'))
      return Promise.resolve().then(() => {
        try {
          blobs.writeBytes('escaped.txt', Buffer.from('bad'))
        } catch (err) {
          escapedCodes.push(err.code)
        }
      })
    })
  }, { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })
  await flushMicrotasks()
  assert.deepEqual(escapedCodes, ['WORKFLOW_STORAGE_ASYNC_TRANSACTION'])
  assert.equal(blobs.readText('existing.txt'), 'original-content')
  assert.equal(blobs.exists('escaped.txt'), false)

  // 4) Concurrent sibling parent-dir mkdir EEXIST race succeeds by re-lstatting.
  const origMkdir = fs.mkdirSync
  let raced = false
  const spyMkdir = t.mock.method(fs, 'mkdirSync', (target, opts) => {
    if (!raced && String(target).endsWith(path.sep + 'raced-parent')) {
      raced = true
      origMkdir(target, opts)
      throw Object.assign(new Error(`EEXIST: file already exists, mkdir '${target}'`), { code: 'EEXIST' })
    }
    return origMkdir(target, opts)
  })
  try {
    blobs.writeBytes('raced-parent/child.txt', Buffer.from('concurrent-ok'))
  } finally {
    spyMkdir.mock.restore()
  }
  assert.equal(raced, true)
  assert.equal(blobs.readText('raced-parent/child.txt'), 'concurrent-ok')

  // 5) Colliding with a physical directory returns EISDIR consistently.
  fs.mkdirSync(path.join(dir, 'phys-dir-collision'), { mode: 0o700 })
  assert.throws(() => blobs.writeBytes('phys-dir-collision', Buffer.from('x')), { code: 'EISDIR' })
  assert.throws(() => blobs.delete('phys-dir-collision'), { code: 'EISDIR' })
})

// =============================================================================
// 2. #3 (P2 — R2 #2): Legacy generic witness upgrade returns READY while
//    mutated collision still fails; digestVersion: 2 + Windows binding
// =============================================================================

test('[OC R3 P2 #3] legacy v1 generic witness upgrades cleanly to READY while mutated same-checksum doc still triggers GRAPH_WITNESS_CONFLICT', async t => {
  const attachmentHex = 'b'.repeat(64)

  for (const mode of ['files', 'sqlite']) {
    const ws = createTempWorkspace(`opencode-r3-p2-3-${mode}-`)
    const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: mode })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const doc1 = { revision: 1, value: 'original-generic-v1', checksum: attachmentHex }
    const binding = witnessBinding(ws.storageRoot, ws.directory, 'dynamic-context.json')

    // Craft an authentic pre-R3 legacy v1 witness (NO digestVersion field, candidateChecksum === doc.checksum).
    const legacyBody = {
      revision: 1,
      binding,
      phase: 'COMMITTED',
      committed: doc1,
      candidateChecksum: attachmentHex,
    }
    const legacyWitness = { ...legacyBody, checksum: digest(legacyBody) }

    if (mode === 'files') {
      fs.writeFileSync(path.join(ws.directory, 'dynamic-context.json'), JSON.stringify(doc1) + '\n')
      const witnessDir = path.join(ws.storageRoot, '.opencode', 'workflow-witnesses-v1', binding)
      fs.mkdirSync(witnessDir, { recursive: true, mode: 0o700 })
      fs.writeFileSync(path.join(witnessDir, 'witness.json'), JSON.stringify(legacyWitness) + '\n')
    } else {
      const db = adapter._storage.db
      db.put('graph/state', Buffer.from(JSON.stringify(doc1) + '\n'), { revision: 1 })
      db.put('graph/witness', Buffer.from(JSON.stringify(legacyWitness) + '\n'))
    }

    const ledger = adapter.openLedger(genericLedgerOptions)

    // Unchanged upgraded legacy ledger MUST return READY (not stranded with WITNESS_INVALID!).
    const okInspect = ledger.inspect()
    assert.equal(okInspect.presence.state, 'READY', `legacy generic witness must be READY in ${mode} mode`)
    assert.equal(ledger.recoveryPlan(okInspect).recoveryRequired, false)
    assert.deepEqual(ledger.read(), doc1)

    // Mutated document carrying the EXACT SAME arbitrary 64-hex attachment checksum MUST STILL fail!
    const mutated = { revision: 1, value: 'TAMPERED-SAME-CHECKSUM', checksum: attachmentHex }
    if (mode === 'files') {
      fs.writeFileSync(path.join(ws.directory, 'dynamic-context.json'), JSON.stringify(mutated) + '\n')
    } else {
      adapter._storage.db.put('graph/state', Buffer.from(JSON.stringify(mutated) + '\n'))
    }
    const conflictInspect = ledger.inspect()
    assert.equal(
      conflictInspect.presence.state,
      'GRAPH_WITNESS_CONFLICT',
      `mutated doc with same attachment checksum must trigger conflict in ${mode} mode`,
    )
    const plan = ledger.recoveryPlan(conflictInspect)
    assert.equal(plan.recoveryRequired, true)
    assert.equal(plan.canRestore, true)
    assert.throws(() => ledger.read(), { code: 'GRAPH_RECOVERY_REQUIRED' })

    // Restore brings back the authentic doc1.
    const restored = ledger.restore(plan.expectedWitnessChecksum)
    assert.equal(restored.restored, true)
    assert.deepEqual(ledger.read(), doc1)

    // Next commit auto-upgrades witness to digestVersion: 2 with full canonical digest(doc) (never stripping checksum).
    const doc2 = { revision: 2, value: 'upgraded-v2', checksum: attachmentHex }
    assert.deepEqual(ledger.compareAndSwap(1, () => doc2), doc2)
    const afterUpgrade = ledger.inspect()
    assert.equal(afterUpgrade.presence.state, 'READY')
    assert.equal(afterUpgrade.witness.digestVersion, 2)
    assert.equal(afterUpgrade.witness.candidateChecksum, digest(doc2))
    assert.notEqual(afterUpgrade.witness.candidateChecksum, attachmentHex)
  }

  // Verify PREPARED witness also stamps digestVersion: 2 and binds full digest(doc) without stripping checksum.
  const wsPrep = createTempWorkspace('opencode-r3-p2-3-prep-')
  t.after(() => wsPrep.cleanup())
  const store = new TrackedGraphStore({
    projectRoot: wsPrep.storageRoot,
    directory: wsPrep.directory,
    fileName: 'dynamic-context.json',
    codec: null,
    validator: genericLedgerOptions.validate,
    updateValidator: genericLedgerOptions.validateUpdate,
  })
  const docWithChecksum = { revision: 1, value: 'prepared-generic', checksum: attachmentHex }
  let seenPreparedWitness = null
  const origAtomic = store.raw.compareAndSwapPrepared.bind(store.raw)
  store.raw.compareAndSwapPrepared = (expected, update, prepare, finalize) =>
    origAtomic(expected, update, (prev, cand) => {
      prepare(prev, cand)
      seenPreparedWitness = store.witness.read()
    }, finalize)
  store.compareAndSwap(0, () => docWithChecksum)
  assert.equal(seenPreparedWitness?.phase, 'PREPARED')
  assert.equal(seenPreparedWitness?.digestVersion, 2)
  assert.equal(seenPreparedWitness?.candidateChecksum, digest(docWithChecksum))

  // Verify Windows case-normalized and extended-path witnessBinding matches storePathKey.
  assert.equal(
    witnessBinding('C:\\Users\\Dev\\Proj', 'C:\\Users\\Dev\\Proj\\.opencode\\wf', 'dynamic-context.json', 'win32'),
    witnessBinding('\\\\?\\c:/users/dev/proj', '\\\\?\\c:\\users\\dev\\proj\\.OPENCODE\\WF', 'dynamic-context.json', 'win32'),
  )
})

// =============================================================================
// 3. #4 (P2 — R2 #3): 6 consecutive concurrent commits during inspect() succeed
//    via exclusive-lock serialized fallback instead of false GRAPH_WITNESS_CONFLICT
// =============================================================================

test('[OC R3 P2 #4] 6 consecutive concurrent commits during file-backed inspect() succeed via locked serialized fallback', t => {
  const ws = createTempWorkspace('opencode-r3-p2-4-')
  t.after(() => ws.cleanup())
  const store = new TrackedGraphStore({
    projectRoot: ws.storageRoot,
    directory: ws.directory,
    fileName: 'dynamic-context.json',
    codec: null,
    validator: genericLedgerOptions.validate,
    updateValidator: genericLedgerOptions.validateUpdate,
  })

  // Initial committed revision 1
  store.compareAndSwap(0, () => ({ revision: 1, value: 'rev-1' }))

  // Schedule 6 consecutive healthy commits interleaved between witness read and graph read
  // across the 5 seqlock attempts + verify lock acquisition blocks racing commits on serialized fallback!
  const origRawRead = store.raw.read.bind(store.raw)
  let interleavedCommits = 0
  let lockedFallbackObserved = false
  let lockBusyObservedDuringFallback = false
  let inNestedCommit = false

  store.raw.read = () => {
    if (!inNestedCommit && interleavedCommits < 6) {
      interleavedCommits++
      inNestedCommit = true
      try {
        const nextRev = interleavedCommits + 1
        try {
          store.compareAndSwap(nextRev - 1, prev => ({ revision: prev.revision + 1, value: `rev-${nextRev}` }))
        } catch (err) {
          // On attempt 6 (locked fallback), inspect() holds store.raw.lock so concurrent
          // compareAndSwap MUST be serialized (CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL)!
          if (err?.code === 'CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL') {
            lockedFallbackObserved = true
            lockBusyObservedDuringFallback = true
          } else {
            throw err
          }
        }
      } finally {
        inNestedCommit = false
      }
    }
    return origRawRead()
  }

  const inspection = store.inspect()
  store.raw.read = origRawRead

  assert.equal(interleavedCommits, 6, 'all 5 seqlock attempts + 6th serialized attempt must have executed')
  assert.equal(lockedFallbackObserved, true, '6th attempt must run under store.raw.lock')
  assert.equal(lockBusyObservedDuringFallback, true, 'store.raw.lock must serialize racing commits during fallback')
  assert.equal(inspection.presence.state, 'READY', 'sustained healthy commits must NEVER report GRAPH_WITNESS_CONFLICT')
  assert.equal(inspection.state.revision, 6)
  assert.equal(inspection.state.value, 'rev-6')

  // Static tampering (no concurrent commit) STILL immediately reports GRAPH_WITNESS_CONFLICT.
  fs.writeFileSync(
    path.join(ws.directory, 'dynamic-context.json'),
    JSON.stringify({ revision: 6, value: 'STATICALLY-TAMPERED' }) + '\n',
  )
  assert.equal(store.inspect().presence.state, 'GRAPH_WITNESS_CONFLICT')
})

// =============================================================================
// 4. #6 (P2 — R2 #10): SQLite journal array element lookup (event.items.0.stage)
//    matches MemoryFlowJournalStore 100% + ALS async transaction fence
// =============================================================================

test('[OC R3 P2 #6] SQLite journal translates array index paths (event.items.0.stage) matching Core MemoryFlowJournalStore and enforces ALS tx fence', async t => {
  const dir = mkTempDir(t, 'opencode-r3-p2-6-')
  const ws = createTempWorkspace('opencode-r3-p2-6-wf-')
  const wfDb = new WorkflowDatabase(ws.directory, 'journal-r3', { create: true })
  t.after(() => { try { wfDb.close() } finally { ws.cleanup() } })

  const mem = new MemoryFlowJournalStore()
  const standalone = new SqliteFlowJournalStore({ directory: dir })
  t.after(() => standalone.close())
  const shared = new SqliteFlowJournalStore({ workflowDatabase: wfDb })
  t.after(() => shared.close())

  const profile = { version: 1 }
  const rows = [
    {
      id: 'inv_plan',
      hook: 'betweenUnits',
      scope: 'scope_1',
      profile: 'prof_1',
      status: 'running',
      event: {
        items: [{ stage: 'PLAN', count: 0, active: false, nullable: null }],
        nested: { '0': { stage: 'OBJ_STAGE' } },
      },
    },
    {
      id: 'inv_exec',
      hook: 'betweenUnits',
      scope: 'scope_1',
      profile: 'prof_1',
      status: 'running',
      event: {
        items: [{ stage: 'EXEC', count: 2, active: true }],
      },
    },
    {
      id: 'inv_missing',
      hook: 'betweenUnits',
      scope: 'scope_1',
      profile: 'prof_1',
      status: 'running',
      event: {
        items: [],
      },
    },
  ]

  for (const store of [mem, standalone, shared]) {
    for (const row of rows) store.bindInvocation(row, profile)
  }

  const queries = [
    ['event.items.0.stage', 'PLAN', 'inv_plan'],
    ['event.items.0.stage', 'EXEC', 'inv_exec'],
    ['event.items.0.stage', undefined, 'inv_missing'],
    ['event.items.0.stage', null, undefined],
    ['event.items.0.count', 0, 'inv_plan'],
    ['event.items.0.count', false, undefined],
    ['event.items.0.active', false, 'inv_plan'],
    ['event.items.0.active', 0, undefined],
    ['event.items.0.nullable', null, 'inv_plan'],
    ['event.items.0.nullable', undefined, 'inv_missing'],
    ['event.items.1.stage', undefined, 'inv_missing'],
    ['event.nested.0.stage', 'OBJ_STAGE', 'inv_plan'],
  ]

  for (const [field, value, expectedId] of queries) {
    const memId = mem.findInvocationByField('betweenUnits', 'scope_1', field, value)?.id
    const standaloneId = standalone.findInvocationByField('betweenUnits', 'scope_1', field, value)?.id
    const sharedId = shared.findInvocationByField('betweenUnits', 'scope_1', field, value)?.id
    assert.equal(memId, expectedId, `MemoryFlowJournalStore mismatch for ${field}=${String(value)}`)
    assert.equal(standaloneId, memId, `Standalone SqliteFlowJournalStore mismatch for ${field}=${String(value)}`)
    assert.equal(sharedId, memId, `Shared SqliteFlowJournalStore mismatch for ${field}=${String(value)}`)
  }

  for (const field of ['event.items.0.stage', 'event.items.0.nullable', 'event.nested.0.stage']) {
    const memId = mem.findLatestInvocationWithField('betweenUnits', 'scope_1', field)?.id
    assert.equal(standalone.findLatestInvocationWithField('betweenUnits', 'scope_1', field)?.id, memId)
    assert.equal(shared.findLatestInvocationWithField('betweenUnits', 'scope_1', field)?.id, memId)
  }

  // ALS transaction fence blocks escaped async writes after tx commits or rejects in BOTH standalone and shared modes.
  for (const [label, store] of [['standalone', standalone], ['shared', shared]]) {
    const escapedCodes = []
    store.tx(() => {
      Promise.resolve().then(() => {
        try {
          store.appendEvent(`ev_late_${label}`, 'scope_1', 'note', { bad: true })
        } catch (err) {
          escapedCodes.push(err.code)
        }
      })
    })
    await flushMicrotasks()
    assert.deepEqual(escapedCodes, ['FLOW_ASYNC_TRANSACTION'], `${label} ALS fence must reject escaped microtask`)
    assert.equal(store.queryEntries('event', ['scope_1']).rows.some(r => r.id === `ev_late_${label}`), false)
  }
})

// =============================================================================
// 5. #13 (P2): Core collectOrphans preview succeeds with zero BigInt errors in
//    BOTH files and sqlite storage modes
// =============================================================================

test('[OC R3 P2 #13] Core collectOrphans dry-run preview and execution succeed without BigInt serialization error in both files and sqlite modes', async t => {
  for (const mode of ['files', 'sqlite']) {
    const ws = createTempWorkspace(`opencode-r3-p2-13-${mode}-`)
    const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: mode })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const runPrefix = 'attempt_orphan_1'
    const journal = new DirectJournal(adapter.blobs, runPrefix, {
      taskId: 'unit_1',
      attemptId: runPrefix,
      contextVersion: 1,
    })
    journal.append('started', {})

    // Write a valid orphan snapshot file inside the continuation prefix (not referenced by head/records).
    const orphanKey = `${runPrefix}/continuation/snapshot-11111111-2222-3333-4444-555555555555.json`
    adapter.blobs.writeBytes(orphanKey, Buffer.from('{"orphan":true}\n'))

    const st = adapter.blobs.stat(orphanKey)
    assert.ok(st)
    assert.notEqual(typeof st.ino, 'bigint', `blobs.stat().ino must not be BigInt in ${mode} mode`)
    assert.doesNotThrow(() => JSON.stringify(st.ino))

    const stateBody = {
      revision: 1,
      graph: {
        state: {
          active: null,
          leaves: { unit_1: { attemptId: runPrefix } },
        },
        events: [],
      },
      contexts: { version: 1 },
      reports: [],
    }
    const state = { ...stateBody, checksum: digest(stateBody) }

    const runner = {
      id: `runner_${mode}`,
      closed: false,
      busy: false,
      config: { transport: 'direct', direct: { durable: true } },
      host: { capabilities: { durableLease: true }, storage: adapter },
      graph: { read: () => state },
      publish() {},
    }

    // Dry-run preview hashes the plan with JSON.stringify via digest(plan) — must NOT throw BigInt TypeError!
    const preview = await collectOrphans(runner, { expectedRevision: 1 })
    assert.equal(preview.dryRun, true)
    assert.equal(preview.files.length, 1)
    assert.equal(preview.files[0].key, orphanKey)
    assert.equal(typeof preview.planChecksum, 'string')
    assert.notEqual(typeof preview.files[0].ino, 'bigint')

    // Execute cleanup with the returned planChecksum — must remove the orphan cleanly!
    const applied = await collectOrphans(runner, { expectedRevision: 1, planChecksum: preview.planChecksum })
    assert.equal(applied.dryRun, false)
    assert.equal(applied.removed, 1)
    assert.equal(adapter.blobs.exists(orphanKey), false)
  }

  // Also verify > Number.MAX_SAFE_INTEGER BigInt inodes convert to JSON-safe strings (never raw BigInt).
  const dirBig = mkTempDir(t, 'opencode-r3-p2-13-bigino-')
  const bigBlobs = createOpencodeBlobStore({ directory: dirBig }, null)
  bigBlobs.writeBytes('big-ino.txt', Buffer.from('abc'))
  const origLstat = fs.lstatSync
  const hugeIno = BigInt(Number.MAX_SAFE_INTEGER) + 42n
  const spyLstat = t.mock.method(fs, 'lstatSync', (target, opts) => {
    const res = origLstat(target, opts)
    if (res && String(target).endsWith('big-ino.txt') && opts?.bigint) {
      return Object.assign(Object.create(Object.getPrototypeOf(res)), res, { ino: hugeIno })
    }
    return res
  })
  try {
    const bigStat = bigBlobs.stat('big-ino.txt')
    assert.equal(bigStat.ino, hugeIno.toString())
    assert.equal(typeof bigStat.ino, 'string')
    assert.doesNotThrow(() => JSON.stringify(bigStat.ino))
  } finally {
    spyLstat.mock.restore()
  }
})

// =============================================================================
// 6. #14 (P2): SQLite journal listStepsOrdered orders mixed step keys
//    numerically ascending first, then non-numeric keys lexicographically
// =============================================================================

test('[OC R3 P2 #14] SQLite journal listStepsOrdered returns ["2", "10", "alpha"] matching Core MemoryFlowJournalStore', t => {
  const dir = mkTempDir(t, 'opencode-r3-p2-14-')
  const ws = createTempWorkspace('opencode-r3-p2-14-wf-')
  const wfDb = new WorkflowDatabase(ws.directory, 'steps-r3', { create: true })
  t.after(() => { try { wfDb.close() } finally { ws.cleanup() } })

  const mem = new MemoryFlowJournalStore()
  const standalone = new SqliteFlowJournalStore({ directory: dir })
  t.after(() => standalone.close())
  const shared = new SqliteFlowJournalStore({ workflowDatabase: wfDb })
  t.after(() => shared.close())

  for (const store of [mem, standalone, shared]) {
    for (const k of ['alpha', '10', '2']) {
      store.startStep('inv_mix', k, digest(['h', k]))
    }
    for (const k of ['10', 'step_beta', '2', 'step_alpha', '0']) {
      store.startStep('inv_core', k, digest(['h', k]))
    }
    for (const k of ['zeta', 'alpha', 'mu']) {
      store.startStep('inv_alpha', k, digest(['h', k]))
    }
  }

  for (const [label, store] of [['standalone', standalone], ['shared', shared]]) {
    assert.deepEqual(
      store.listStepsOrdered('inv_mix').map(r => r.k),
      ['2', '10', 'alpha'],
      `${label} mixed key ordering must match ["2", "10", "alpha"]`,
    )
    assert.deepEqual(
      store.listStepsOrdered('inv_core').map(r => r.k),
      mem.listStepsOrdered('inv_core').map(r => r.k),
      `${label} core mixed key ordering must match MemoryFlowJournalStore`,
    )
    assert.deepEqual(
      store.listStepsOrdered('inv_alpha').map(r => r.k),
      ['alpha', 'mu', 'zeta'],
      `${label} non-numeric key ordering`,
    )
  }
})

// =============================================================================
// 7. #15 (P2): SQLite artifactProof() reads content + metadata from ONE atomic
//    snapshot (never combining revision 1 SHA-256 with revision 2 size/inode)
// =============================================================================

test('[OC R3 P2 #15] SQLite artifactProof() never combines SHA-256 of revision 1 with size/inode of interleaved revision 2', async t => {
  const ws = createTempWorkspace('opencode-r3-p2-15-')
  const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  let writerDb = null
  t.after(async () => {
    try {
      if (writerDb) writerDb.close()
      await adapter.close()
    } finally {
      ws.cleanup()
    }
  })

  const key = 'proof-target.txt'
  const file = path.join(ws.directory, key)
  const rev1Bytes = Buffer.from('one')
  const rev2Bytes = Buffer.from('twelve')
  const rev1Sha = createHash('sha256').update(rev1Bytes).digest('hex')
  const rev2Sha = createHash('sha256').update(rev2Bytes).digest('hex')

  adapter.blobs.writeBytes(key, rev1Bytes)
  const db = adapter._storage.db
  const rev1Info = db.info(key)
  assert.equal(rev1Info.size, 3)

  // Open a second real SQLite connection to the same database and commit replacement "twelve"
  // RIGHT inside db.range() while artifactProof() is executing!
  writerDb = new WorkflowDatabase(ws.directory, adapter._storage.binding)

  const origRange = db.range.bind(db)
  let interleaved = false
  db.range = (row, ...rest) => {
    const out = origRange(row, ...rest)
    if (!interleaved) {
      interleaved = true
      writerDb.put(key, rev2Bytes, { publicBlob: true })
    }
    return out
  }

  let proof1
  try {
    proof1 = artifactProof(ws.directory, { kind: 'artifact', ref: file, sha256: rev1Sha })
  } finally {
    db.range = origRange
  }

  assert.equal(interleaved, true)
  assert.equal(proof1.sha256, rev1Sha)
  assert.equal(proof1.stat.size, '3', 'size MUST come from revision 1 ("one"), NOT interleaved revision 2 ("twelve")')
  assert.equal(proof1.stat.ino, String(rev1Info.doc), 'inode MUST come from revision 1')

  // Subsequent proof sees revision 2 consistently.
  const rev2Info = db.info(key)
  assert.equal(rev2Info.size, 6)
  assert.notEqual(rev2Info.doc, rev1Info.doc)
  const proof2 = artifactProof(ws.directory, { kind: 'artifact', ref: file, sha256: rev2Sha })
  assert.equal(proof2.sha256, rev2Sha)
  assert.equal(proof2.stat.size, '6')
  assert.equal(proof2.stat.ino, String(rev2Info.doc))

  // Also verify tombstoned artifact with lingering physical shadow reports MISSING (never resurrects shadow!).
  fs.writeFileSync(file, 'stale-shadow-proof')
  const origUnlink = fs.unlinkSync
  const spy = t.mock.method(fs, 'unlinkSync', (target, ...rest) => {
    if (path.resolve(String(target)) === path.resolve(file)) {
      throw Object.assign(new Error('EBUSY'), { code: 'EBUSY' })
    }
    return origUnlink(target, ...rest)
  })
  try {
    assert.throws(() => adapter.blobs.delete(key), { code: 'EBUSY' })
  } finally {
    spy.mock.restore()
  }
  const cur = artifactCurrentIdentity(ws.directory, { kind: 'artifact', ref: file, sha256: rev2Sha })
  assert.equal(cur.status, 'MISSING')
})

// =============================================================================
// 8. #16 (P2): Distinct named SQLite ledgers (first.json, second.json,
//    task-graph.json) + public blob 'graph' isolation + hasLegacy entry types
// =============================================================================

test('[OC R3 P2 #16] distinct named SQLite ledgers are isolated, legacy task-graph.json migrates cleanly, public blob "graph" never blocks commits, and hasLegacy checks exact entry types', async t => {
  // Part A: first.json & second.json coexist cleanly in the same SQLite store + persist across reopen.
  const ws = createTempWorkspace('opencode-r3-p2-16-named-')
  const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  let adapterReopen = null
  let closedA = false
  t.after(async () => {
    try {
      if (adapterReopen) await adapterReopen.close()
      if (!closedA) await adapter.close()
    } finally {
      ws.cleanup()
    }
  })

  const first = adapter.openLedger({ ...genericLedgerOptions, fileName: 'first.json' })
  const second = adapter.openLedger({ ...genericLedgerOptions, fileName: 'second.json' })

  assert.equal(first.inspect().presence.state, 'NEVER_CREATED')
  assert.equal(second.inspect().presence.state, 'NEVER_CREATED')

  first.compareAndSwap(0, () => ({ revision: 1, value: 'from-first' }))
  assert.equal(first.inspect().presence.state, 'READY')
  assert.deepEqual(first.read(), { revision: 1, value: 'from-first' })

  // Fresh second ledger MUST be NEVER_CREATED (NOT WITNESS_INVALID!).
  assert.equal(second.inspect().presence.state, 'NEVER_CREATED')
  assert.equal(second.read(), null)

  second.compareAndSwap(0, () => ({ revision: 1, value: 'from-second' }))
  assert.equal(second.inspect().presence.state, 'READY')
  assert.deepEqual(second.read(), { revision: 1, value: 'from-second' })
  assert.deepEqual(first.read(), { revision: 1, value: 'from-first' })

  // Public blob 'graph' and 'graph/state' stay completely isolated from ledgers!
  adapter.blobs.writeBytes('graph', Buffer.from('public-graph-blob'))
  assert.equal(adapter.blobs.readText('graph'), 'public-graph-blob')
  first.compareAndSwap(1, prev => ({ revision: prev.revision + 1, value: 'first-v2' }))
  second.compareAndSwap(1, prev => ({ revision: prev.revision + 1, value: 'second-v2' }))
  assert.equal(adapter.blobs.readText('graph'), 'public-graph-blob')
  adapter.blobs.delete('graph')
  adapter.blobs.writeBytes('graph/state', Buffer.from('public-graph-state'))
  assert.equal(adapter.blobs.readText('graph/state'), 'public-graph-state')
  assert.equal(adapter.blobs.list('').includes('.workflow-ledger'), false)
  assert.throws(() => adapter.blobs.readBytes('.workflow-ledger/state'), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })

  await adapter.close()
  closedA = true

  // Reopen and verify both named ledgers + public blob 'graph/state' persisted independently.
  adapterReopen = createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  assert.deepEqual(adapterReopen.openLedger({ ...genericLedgerOptions, fileName: 'first.json' }).read(), { revision: 2, value: 'first-v2' })
  assert.deepEqual(adapterReopen.openLedger({ ...genericLedgerOptions, fileName: 'second.json' }).read(), { revision: 2, value: 'second-v2' })
  assert.equal(adapterReopen.blobs.readText('graph/state'), 'public-graph-state')

  // Part B: Writing public blob 'graph' BEFORE any ledger exists never blocks ledger commits with ENOTDIR!
  const wsBlobFirst = createTempWorkspace('opencode-r3-p2-16-blobfirst-')
  const adapterBlobFirst = createOpencodeStorageAdapter({ ...wsBlobFirst, storageFormat: 'sqlite' })
  t.after(async () => { try { await adapterBlobFirst.close() } finally { wsBlobFirst.cleanup() } })
  adapterBlobFirst.blobs.writeBytes('graph', Buffer.from('early-public-graph'))
  const defaultLedger = adapterBlobFirst.openLedger(genericLedgerOptions)
  assert.deepEqual(defaultLedger.compareAndSwap(0, () => ({ revision: 1, value: 'ok-with-graph-blob' })), { revision: 1, value: 'ok-with-graph-blob' })
  assert.equal(adapterBlobFirst.blobs.readText('graph'), 'early-public-graph')

  // Part C: Backwards compatibility for pre-R3 legacy SQLite 'task-graph.json' stored in graph/state + graph/witness!
  const wsLegacy = createTempWorkspace('opencode-r3-p2-16-legacy-tg-')
  const adapterLegacy = createOpencodeStorageAdapter({ ...wsLegacy, storageFormat: 'sqlite' })
  t.after(async () => { try { await adapterLegacy.close() } finally { wsLegacy.cleanup() } })
  const tgDoc1 = { revision: 1, value: 'legacy-task-graph-v1' }
  const tgBinding = witnessBinding(wsLegacy.storageRoot, wsLegacy.directory, 'task-graph.json')
  const tgWitnessBody = {
    revision: 1,
    binding: tgBinding,
    digestVersion: 2,
    phase: 'COMMITTED',
    committed: tgDoc1,
    candidateChecksum: digest(tgDoc1),
  }
  const tgWitness = { ...tgWitnessBody, checksum: digest(tgWitnessBody) }
  adapterLegacy._storage.db.put('graph/state', Buffer.from(JSON.stringify(tgDoc1) + '\n'), { revision: 1 })
  adapterLegacy._storage.db.put('graph/witness', Buffer.from(JSON.stringify(tgWitness) + '\n'))

  const tgLedger = adapterLegacy.openLedger({ ...genericLedgerOptions, fileName: 'task-graph.json' })
  const otherLedger = adapterLegacy.openLedger({ ...genericLedgerOptions, fileName: 'dynamic-context.json' })
  assert.equal(tgLedger.inspect().presence.state, 'READY')
  assert.deepEqual(tgLedger.read(), tgDoc1)
  // Default dynamic-context.json sees binding mismatch on legacy task-graph witness -> stays NEVER_CREATED!
  assert.equal(otherLedger.inspect().presence.state, 'NEVER_CREATED')
  // Commit on task-graph.json migrates cleanly and removes legacy graph/* without tombstoning public keys!
  tgLedger.compareAndSwap(1, () => ({ revision: 2, value: 'migrated-task-graph-v2' }))
  assert.equal(adapterLegacy._storage.db.info('graph/state'), undefined)
  assert.equal(adapterLegacy._storage.db.hasTombstone('graph/state'), false)
  assert.deepEqual(tgLedger.read(), { revision: 2, value: 'migrated-task-graph-v2' })

  // Part D (DSH R5 #8): hasLegacy() checks exact entry types (file vs dir).
  const wsTypes = createTempWorkspace('opencode-r3-p2-16-types-')
  t.after(() => wsTypes.cleanup())
  // Regular file named 'runs' (a legacy DIR name), directory named 'ledger.json' (a legacy FILE name),
  // and regular file named 'native-sessions' must NOT be misclassified as legacy files-mode workflows!
  fs.writeFileSync(path.join(wsTypes.directory, 'runs'), 'not-a-legacy-dir')
  fs.mkdirSync(path.join(wsTypes.directory, 'ledger.json'), { mode: 0o700 })
  fs.writeFileSync(path.join(wsTypes.directory, 'native-sessions'), 'not-a-dir')
  const storageTypes = openWorkflowStorage({ ...wsTypes, storageFormat: 'auto' })
  assert.ok(storageTypes?.db, 'mismatched entry types must not force files mode')
  storageTypes.close()

  // Conversely, a genuine legacy directory 'runs' MUST force files mode under auto and reject sqlite!
  const wsRealLegacy = createTempWorkspace('opencode-r3-p2-16-reallegacy-')
  t.after(() => wsRealLegacy.cleanup())
  fs.mkdirSync(path.join(wsRealLegacy.directory, 'runs'), { mode: 0o700 })
  assert.equal(openWorkflowStorage({ ...wsRealLegacy, storageFormat: 'auto' }), null)
  assert.throws(
    () => openWorkflowStorage({ ...wsRealLegacy, storageFormat: 'sqlite' }),
    { code: 'WORKFLOW_STORAGE_FORMAT_CONFLICT' },
  )
})

// =============================================================================
// 9. #18 (P2 — R2 #8): Mixed hard-link vs fallback exclusive blob publish has
//    strictly ONE winner + case-folded NFC publish lease key (Pi R2 #13)
// =============================================================================

test('[OC R3 P2 #18] exclusive blob publish acquires uniform case-folded lease across linkSync and fallback paths (strictly single winner)', t => {
  const dir = mkTempDir(t, 'opencode-r3-p2-18-')
  const blobs = createOpencodeBlobStore({ directory: dir }, null)

  // Case-folded NFC normalization maps case & normalization aliases to the exact same publish lock path.
  assert.equal(exclusivePublishLockKey('Target.TXT'), 'target.txt')
  assert.equal(
    exclusivePublishLockPath(path.join(dir, 'Target.TXT')),
    exclusivePublishLockPath(path.join(dir, 'target.txt')),
  )
  assert.equal(
    exclusivePublishLockPath(path.join(dir, 'caf\u00e9.txt')),
    exclusivePublishLockPath(path.join(dir, 'cafe\u0301.txt')),
  )
  assert.equal(
    exclusivePublishLockPath(path.join(dir, 'Sub', 'File.txt'), dir),
    exclusivePublishLockPath(path.join(dir, 'sub', 'file.txt'), dir),
  )

  // Interleave: Fallback writer (linkSync -> EXDEV -> renameat2 RENAME_NOREPLACE) holds
  // the exclusive publish lease. While it holds that lease, a racing hard-link-capable
  // writer attempts exclusive writeBytes on the SAME key. Because ALL POSIX writes
  // acquire the same case-folded publish lease, the hard-link writer MUST serialize and
  // NEVER publish a second winner!
  const key = 'race-target.txt'
  const fullPath = path.join(dir, key)
  const origLink = fs.linkSync
  const origNow = Date.now

  let fallbackWriterMode = true
  let hardLinkAttemptedWhileFallbackHeldLease = false
  let hardLinkErrorCode = null

  const spyLink = t.mock.method(fs, 'linkSync', (from, to) => {
    if (fallbackWriterMode && path.resolve(String(to)) === path.resolve(fullPath)) {
      // Simulate racing hard-link-capable writer while fallback writer holds the lease!
      fallbackWriterMode = false
      hardLinkAttemptedWhileFallbackHeldLease = true
      let ticks = 0
      const nowSpy = t.mock.method(Date, 'now', () => origNow() + (ticks++ > 1 ? 10_000 : 0))
      try {
        blobs.writeBytes(key, Buffer.from('hardlink-interloper'), { exclusive: true })
      } catch (err) {
        hardLinkErrorCode = err.code
      } finally {
        nowSpy.mock.restore()
        fallbackWriterMode = true
      }
      throw Object.assign(new Error('EXDEV: cross-device link'), { code: 'EXDEV' })
    }
    return origLink(from, to)
  })

  try {
    blobs.writeBytes(key, Buffer.from('fallback-winner'), { exclusive: true })
  } finally {
    spyLink.mock.restore()
  }

  assert.equal(hardLinkAttemptedWhileFallbackHeldLease, true)
  assert.equal(hardLinkErrorCode, 'EBUSY', 'hard-link writer must block on the same exclusive publish lease')
  assert.equal(blobs.readText(key), 'fallback-winner', 'strictly one winner must persist')

  // Once fallback releases the lease, hard-link-capable writer retrying sees EEXIST and leaves winner untouched.
  assert.throws(
    () => blobs.writeBytes(key, Buffer.from('hardlink-retry'), { exclusive: true }),
    { code: 'EEXIST' },
  )
  assert.equal(blobs.readText(key), 'fallback-winner')

  // Also verify holding the case-folded lock blocks an uppercase alias on the hard-link fast path too!
  const aliasKey = 'CaseAlias.bin'
  const lowerLock = exclusivePublishLockPath(path.join(dir, 'casealias.bin'))
  const held = acquireFileLease(lowerLock)
  try {
    let ticks = 0
    const nowSpy = t.mock.method(Date, 'now', () => origNow() + (ticks++ > 1 ? 10_000 : 0))
    try {
      assert.throws(
        () => blobs.writeBytes(aliasKey, Buffer.from('blocked-alias'), { exclusive: true }),
        { code: 'EBUSY' },
      )
    } finally {
      nowSpy.mock.restore()
    }
  } finally {
    held.release()
  }
  assert.equal(blobs.exists(aliasKey), false)
})

// =============================================================================
// 10. Proactive Backup Hardening: all-retained-generations & compaction
//     verification (DSH R5 #1 / Pi R2 #5) + exclusive restore publish (Pi R2 #6)
// =============================================================================

test('[OC R3 proactive] backup compaction verifies compacted blocks before publish/clean and aborts preserving healthy segments on corruption', t => {
  const dir = mkTempDir(t, 'opencode-r3-backup-compact-')
  const recoveryDir = path.join(dir, 'recovery')
  const db = new WorkflowDatabase(dir, 'compact-binding', { create: true })
  t.after(() => db.close())

  // Gen 1 & Gen 2 with large enough distinct data (> 64KB) so Gen 3 evicts Gen 1 blocks and triggers compaction!
  db.put('revisions/u1/role.json', Buffer.from(JSON.stringify({ gen: 1, pad: 'A'.repeat(90_000) })))
  const gen1 = backupWorkflow(db)
  db.put('revisions/u2/role.json', Buffer.from(JSON.stringify({ gen: 2, pad: 'B'.repeat(90_000) })))
  const gen2 = backupWorkflow(db)
  assert.equal(gen2.retained, 2)

  // Add Gen 3 so Gen 1 gets evicted and Gen 2's segment becomes partially used -> triggers compaction!
  db.put('revisions/u3/role.json', Buffer.from(JSON.stringify({ gen: 3, pad: 'C'.repeat(90_000) })))
  const partsBeforeGen3 = new Set(fs.readdirSync(recoveryDir).filter(n => /^part-[a-f0-9-]{36}$/.test(n)))

  // Intercept compaction segment fsync: corrupt 1 byte inside the newly compacted segment BEFORE publish/clean!
  const origOpen = fs.openSync
  const origFsync = fs.fsyncSync
  const partFdToPath = new Map()
  let publishedGen3Manifest = false
  let corruptedCompactPath = null

  const origRename = fs.renameSync
  const spyRename = t.mock.method(fs, 'renameSync', (from, to) => {
    if (String(to).endsWith(path.sep + 'manifest.json')) {
      publishedGen3Manifest = true
    }
    return origRename(from, to)
  })
  const spyOpen = t.mock.method(fs, 'openSync', (file, ...rest) => {
    const fd = origOpen(file, ...rest)
    const str = String(file)
    if (publishedGen3Manifest && path.basename(str).startsWith('part-')) {
      partFdToPath.set(fd, str)
    }
    return fd
  })
  const spyFsync = t.mock.method(fs, 'fsyncSync', fd => {
    const res = origFsync(fd)
    const compactPath = partFdToPath.get(fd)
    if (compactPath && !corruptedCompactPath) {
      corruptedCompactPath = compactPath
      const bytes = fs.readFileSync(compactPath)
      assert.ok(bytes.length > 0)
      bytes[0] ^= 0xff
      fs.writeFileSync(compactPath, bytes, { mode: 0o600 })
    }
    return res
  })

  try {
    assert.throws(
      () => backupWorkflow(db),
      { code: 'WORKFLOW_BACKUP_BLOCK_CHANGED' },
      'corrupted compacted segment must abort compaction before publish/clean',
    )
  } finally {
    spyFsync.mock.restore()
    spyOpen.mock.restore()
    spyRename.mock.restore()
  }

  assert.ok(corruptedCompactPath, 'compaction path must have been exercised')
  assert.equal(fs.existsSync(corruptedCompactPath), false, 'corrupted compacted segment must be cleaned up on abort')

  // Verify BOTH retained generations (Gen 3 and Gen 2) remain 100% restorable from original healthy segments!
  const currentManifest = JSON.parse(fs.readFileSync(path.join(recoveryDir, 'manifest.json'), 'utf8'))
  assert.equal(currentManifest.content.generations.length, 2)
  assert.ok(partsBeforeGen3.size > 0)
  for (const gen of currentManifest.content.generations) {
    const restoreDir = mkTempDir(t, 'opencode-r3-compact-restore-')
    const dest = path.join(restoreDir, 'workflow.sqlite')
    restoreWorkflow(recoveryDir, dest, gen.id)
    const restored = new WorkflowDatabase(restoreDir, 'compact-binding', { readOnly: true })
    try {
      assert.ok(restored.info('revisions/u2/role.json'))
    } finally {
      restored.close()
    }
  }
})

test('[OC R3 proactive] backup never publishes a corrupted prior generation and restore publishes destinations exclusively (EEXIST, zero overwrite)', t => {
  const dir = mkTempDir(t, 'opencode-r3-backup-excl-')
  const recoveryDir = path.join(dir, 'recovery')
  const db = new WorkflowDatabase(dir, 'excl-binding', { create: true })
  t.after(() => db.close())

  // Gen 1 + corrupt Gen 1's segment -> Gen 2 self-heals AND drops corrupt Gen 1 so manifest never advertises broken gen!
  db.put('revisions/u1/role.json', Buffer.from(JSON.stringify({ gen: 1, pad: 'X'.repeat(4096) })))
  const gen1 = backupWorkflow(db)
  const gen1Part = fs.readdirSync(recoveryDir).find(n => /^part-[a-f0-9-]{36}$/.test(n))
  const badBuf = fs.readFileSync(path.join(recoveryDir, gen1Part))
  badBuf[0] ^= 0xff
  fs.writeFileSync(path.join(recoveryDir, gen1Part), badBuf)

  db.put('revisions/u2/role.json', Buffer.from(JSON.stringify({ gen: 2, pad: 'Y'.repeat(4096) })))
  const gen2 = backupWorkflow(db)
  assert.equal(gen2.retained, 1, 'corrupted prior generation must not remain advertised in manifest.json')
  const manifestAfterHeal = JSON.parse(fs.readFileSync(path.join(recoveryDir, 'manifest.json'), 'utf8'))
  assert.deepEqual(manifestAfterHeal.content.generations.map(g => g.id), [gen2.generation])
  assert.notEqual(gen2.generation, gen1.generation)

  // Test publishExclusiveFile directly: POSIX link, ENOTSUP O_EXCL fallback, and win32 exclusive move.
  const scratch = mkTempDir(t, 'opencode-r3-pub-excl-')
  const existingDest = path.join(scratch, 'existing.db')
  fs.writeFileSync(existingDest, 'EXISTING-PRECIOUS-DATA')

  const src1 = path.join(scratch, 'src1.tmp')
  fs.writeFileSync(src1, 'attacker-1')
  assert.throws(() => publishExclusiveFile(src1, existingDest), { code: 'EEXIST' })
  assert.equal(fs.readFileSync(existingDest, 'utf8'), 'EXISTING-PRECIOUS-DATA')

  const src2 = path.join(scratch, 'src2.tmp')
  fs.writeFileSync(src2, 'attacker-2')
  assert.throws(
    () => publishExclusiveFile(src2, existingDest, {
      link() { throw Object.assign(new Error('ENOTSUP'), { code: 'ENOTSUP' }) },
    }),
    { code: 'EEXIST' },
  )
  assert.equal(fs.readFileSync(existingDest, 'utf8'), 'EXISTING-PRECIOUS-DATA')

  let win32Calls = 0
  assert.throws(
    () => publishExclusiveFile(src2, existingDest, {
      platform: 'win32',
      moveExclusive() {
        win32Calls++
        if (win32Calls === 1) throw Object.assign(new Error('EBUSY'), { code: 'EBUSY' })
        throw Object.assign(new Error('EEXIST'), { code: 'EEXIST' })
      },
    }),
    { code: 'EEXIST' },
  )
  assert.equal(win32Calls, 2)

  // End-to-end restoreWorkflow race: an independent writer creates `destination` AFTER restoreWorkflow's
  // lstatSync absence check and RIGHT before exclusive publish -> MUST fail with EEXIST, NEVER overwrite
  // destination, and clean up staged temp + newly created record directories!
  const raceDir = mkTempDir(t, 'opencode-r3-restore-race-')
  const raceDest = path.join(raceDir, 'workflow.sqlite')
  const origLink = fs.linkSync
  let racedCreate = false
  const spyLink = t.mock.method(fs, 'linkSync', (from, to) => {
    if (!racedCreate && path.resolve(String(to)) === path.resolve(raceDest)) {
      racedCreate = true
      fs.writeFileSync(raceDest, 'INDEPENDENT-CONCURRENT-DB')
    }
    return origLink(from, to)
  })
  try {
    assert.throws(() => restoreWorkflow(recoveryDir, raceDest), { code: 'EEXIST' })
  } finally {
    spyLink.mock.restore()
  }
  assert.equal(racedCreate, true)
  assert.equal(fs.readFileSync(raceDest, 'utf8'), 'INDEPENDENT-CONCURRENT-DB', 'restore must NEVER overwrite concurrent destination')
  assert.deepEqual(fs.readdirSync(raceDir).filter(n => n.startsWith('.restore-')), [])
  assert.equal(fs.existsSync(path.join(raceDir, 'revisions')), false, 'newly created record dirs must be cleaned up on EEXIST')
})
