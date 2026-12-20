// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { digest } from 'unitflow-core/graph'
import { MemoryFlowJournalStore } from 'unitflow-core/engine/workflow/memory-journal-store.mjs'
import { createOpencodeStorageAdapter } from '../adapter/storage-adapter.mjs'
import { createOpencodeBlobStore } from '../adapter/blob-store.mjs'
import { WorkflowDatabase, sha256 } from '../adapter/workflow-database.mjs'
import {
  graphView,
  isReservedPhysicalStorageKey,
  openWorkflowStorage,
} from '../adapter/workflow-io.mjs'
import {
  TrackedGraphStore,
  legacyWitnessBinding,
  witnessBinding,
} from '../adapter/graph-presence.mjs'
import { SqliteFlowJournalStore } from '../adapter/sqlite-journal-store.mjs'
import { artifactCurrentIdentity, readArtifactIdentity, realProjectPath } from '../adapter/artifacts.mjs'
import { backupWorkflow, restoreWorkflow } from '../adapter/workflow-backup.mjs'
import { publishExclusiveFile, renameNoReplacePosix } from '../platform/fs.mjs'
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

// =============================================================================
// 1. Finding #2 (P1): Committed legacy Windows ledger never appears NEVER_CREATED
// =============================================================================

test('[OC R4 P1 #2] committed legacy Windows SQLite ledger (C:\\Data -> C:\\Data\\Work) is READY, restores on tamper, and migrates to normalized binding on next commit', t => {
  const dir = mkTempDir(t, 'opencode-r4-p1-2-sql-')
  const db = new WorkflowDatabase(dir, 'win-legacy-binding', { create: true })
  t.after(() => db.close())

  const winRoot = 'C:\\Data'
  const winDir = 'C:\\Data\\Work'
  const fileName = 'dynamic-context.json'
  const canonical = witnessBinding(winRoot, winDir, fileName, 'win32')
  const legacy = legacyWitnessBinding(winRoot, winDir, fileName)
  assert.notEqual(canonical, legacy, 'Windows mixed-case paths must have distinct canonical vs legacy bindings')

  const doc1 = { revision: 1, value: 'windows-pre-upgrade-v1' }
  const legacyWitness = sealWitness({
    revision: 1,
    binding: legacy,
    phase: 'COMMITTED',
    committed: doc1,
    candidateChecksum: digest(doc1),
  })

  // Seed legacy SQLite ledger using pre-upgrade unnormalized Windows binding.
  db.put('graph/state', Buffer.from(JSON.stringify(doc1) + '\n'), { revision: 1 })
  db.put('graph/witness', Buffer.from(JSON.stringify(legacyWitness) + '\n'))

  const makeStore = (targetFileName = fileName) => new TrackedGraphStore(
    {
      projectRoot: winRoot,
      directory: winDir,
      fileName: targetFileName,
      platform: 'win32',
      codec: null,
      validator: genericLedgerOptions.validate,
      updateValidator: genericLedgerOptions.validateUpdate,
    },
    fields => {
      const fakeRaw = {
        projectRoot: fields.projectRoot,
        directory: fields.directory,
        file: path.win32.join(fields.directory, fields.fileName ?? targetFileName),
      }
      return graphView(fakeRaw, fields, db)
    },
  )

  const store = makeStore()
  assert.equal(store.binding, canonical)
  assert.equal(store.legacyBinding, legacy)

  // Must return READY (NEVER NEVER_CREATED)!
  const inspected = store.inspect()
  assert.equal(inspected.presence.state, 'READY')
  assert.equal(inspected.presence.previouslyCommitted, true)
  assert.deepEqual(store.read(), doc1)

  // Unrelated ledger must STILL stay NEVER_CREATED (never accept another ledger's legacy binding).
  const other = makeStore('task-graph.json')
  assert.equal(other.inspect().presence.state, 'NEVER_CREATED')

  // Tampering is still detected and recoverable via restore().
  db.put('graph/state', Buffer.from(JSON.stringify({ revision: 1, value: 'tampered' }) + '\n'))
  const conflict = store.inspect()
  assert.equal(conflict.presence.state, 'GRAPH_WITNESS_CONFLICT')
  const plan = store.recoveryPlan(conflict)
  assert.equal(plan.canRestore, true)
  assert.equal(store.restore(plan.expectedWitnessChecksum).restored, true)
  assert.deepEqual(store.read(), doc1)

  // Next commit migrates BOTH state & witness to canonical normalized binding under .workflow-ledger/*.
  const doc2 = { revision: 2, value: 'windows-migrated-v2' }
  assert.deepEqual(store.compareAndSwap(1, () => doc2), doc2)
  const after = store.inspect()
  assert.equal(after.presence.state, 'READY')
  assert.equal(after.witness.binding, canonical)
  assert.equal(after.witness.digestVersion, 2)
  assert.deepEqual(store.read(), doc2)
  assert.equal(db.info('graph/state'), undefined)
  assert.equal(db.info('graph/witness'), undefined)
})

test('[OC R4 P1 #2] committed legacy files-mode witness under unnormalized binding is readable and migrates to canonical binding on next commit', t => {
  const ws = createTempWorkspace('opencode-r4-p1-2-files-')
  t.after(() => ws.cleanup())

  // Use mixed-case directory names under real POSIX disk with platform: 'win32'
  // so legacyBinding (mixed case) != binding (lowercased win32 normalization).
  const mixedRoot = path.join(ws.root, 'WinRoot')
  const mixedDir = path.join(mixedRoot, 'WorkDir')
  fs.mkdirSync(mixedDir, { recursive: true, mode: 0o700 })

  const fileName = 'dynamic-context.json'
  const canonical = witnessBinding(mixedRoot, mixedDir, fileName, 'win32')
  const legacy = legacyWitnessBinding(mixedRoot, mixedDir, fileName)
  assert.notEqual(canonical, legacy)

  const doc1 = { revision: 1, value: 'files-win-v1' }
  const legacyWitness = sealWitness({
    revision: 3,
    binding: legacy,
    phase: 'COMMITTED',
    committed: doc1,
    candidateChecksum: digest(doc1),
  })

  // Write graph file and witness ONLY under the legacy binding directory (no canonical witness dir yet!).
  fs.writeFileSync(path.join(mixedDir, fileName), JSON.stringify(doc1) + '\n', { mode: 0o600 })
  const legacyWitnessDir = path.join(mixedRoot, '.opencode', 'workflow-witnesses-v1', legacy)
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
  assert.deepEqual(store.read(), doc1)

  // Next commit migrates cleanly to the canonical normalized witness directory!
  const doc2 = { revision: 2, value: 'files-win-v2' }
  assert.deepEqual(store.compareAndSwap(1, () => doc2), doc2)
  const after = store.inspect()
  assert.equal(after.presence.state, 'READY')
  assert.equal(after.witness.binding, canonical)
  assert.equal(after.witness.revision, 5) // rev 3 -> PREPARED 4 -> COMMITTED 5
  assert.equal(
    fs.existsSync(path.join(mixedRoot, '.opencode', 'workflow-witnesses-v1', canonical, 'witness.json')),
    true,
  )
})

// =============================================================================
// 2. Findings #3 (P1), #4 (P1), & Pi R3 #1: Files-mode tx lease isolation,
//    pre-mutation rollback journaling on directorySync EIO, & 3-phase rollback
// =============================================================================

test('[OC R4 P1 #3] files-mode blobs.tx() holds store-wide .blobs-tx.lock so Writer B cannot interleave before Writer A rollback', t => {
  const dir = mkTempDir(t, 'opencode-r4-p1-3-')
  const blobsA = createOpencodeBlobStore({ directory: dir }, null)
  const blobsB = createOpencodeBlobStore({ directory: dir }, null)

  blobsA.writeBytes('k', Buffer.from('old'))
  assert.equal(isReservedPhysicalStorageKey('.blobs-tx.lock'), true)
  assert.equal(isReservedPhysicalStorageKey('.blobs-tx.lock.owner'), true)
  assert.throws(() => blobsA.writeBytes('.blobs-tx.lock', Buffer.from('x')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })

  let writerBWriteErr = null
  let writerBDeleteErr = null
  let writerBTxErr = null

  assert.throws(() => {
    blobsA.tx(() => {
      blobsA.writeBytes('k', Buffer.from('A'))
      assert.equal(blobsA.readText('k'), 'A')
      // Writer B attempts to interleave write, delete, and tx while Writer A holds .blobs-tx.lock:
      try { blobsB.writeBytes('k', Buffer.from('B')) } catch (err) { writerBWriteErr = err.code }
      try { blobsB.delete('k') } catch (err) { writerBDeleteErr = err.code }
      try { blobsB.tx(() => blobsB.writeBytes('k', Buffer.from('B-tx'))) } catch (err) { writerBTxErr = err.code }
      throw new Error('ABORT_A')
    })
  }, /ABORT_A/)

  assert.equal(writerBWriteErr, 'EBUSY', 'Writer B writeBytes must be blocked during Writer A tx')
  assert.equal(writerBDeleteErr, 'EBUSY', 'Writer B delete must be blocked during Writer A tx')
  assert.equal(writerBTxErr, 'EBUSY', 'Writer B tx must be blocked during Writer A tx')
  assert.equal(blobsA.readText('k'), 'old', 'Writer A rollback restores pre-image cleanly')

  // Once Writer A finishes and releases .blobs-tx.lock, Writer B succeeds cleanly.
  blobsB.writeBytes('k', Buffer.from('B'))
  assert.equal(blobsB.readText('k'), 'B')
  assert.equal(blobsA.readText('k'), 'B')
  assert.deepEqual(blobsA.list(''), ['k'])
  assert.equal(blobsA.usageBytes(''), 1)

  // External process/handle holding .blobs-tx.lock also blocks standalone writeBytes & tx.
  const externalLease = acquireFileLease(path.join(dir, '.blobs-tx.lock'))
  const origNow = Date.now
  try {
    let ticks = 0
    const spyNow = t.mock.method(Date, 'now', () => origNow() + (ticks++ > 1 ? 10_000 : 0))
    try {
      assert.throws(() => blobsA.writeBytes('k', Buffer.from('blocked')), { code: 'EBUSY' })
    } finally {
      spyNow.mock.restore()
    }
  } finally {
    externalLease.release()
  }
  assert.equal(blobsA.readText('k'), 'B')
})

test('[OC R4 P1 #4] files-mode tx records pre-image BEFORE mutation so post-mutation directorySync EIO rolls back BOTH writes, deletions, and new dirs', { skip: process.platform === 'win32' ? 'POSIX directory fsync (syncDirectory) is a documented no-op on Win32 (MoveFileExW WRITE_THROUGH)' : false }, t => {
  const dir = mkTempDir(t, 'opencode-r4-p1-4-')
  const blobs = createOpencodeBlobStore({ directory: dir }, null)
  blobs.writeBytes('target.txt', Buffer.from('original'))
  if (process.platform !== 'win32') {
    fs.chmodSync(path.join(dir, 'target.txt'), 0o640)
  }

  const origFsync = fs.fsyncSync
  const isDirFd = fd => {
    try { return fs.fstatSync(fd).isDirectory() } catch { return false }
  }

  // (a) Post-rename directorySync EIO on replacement -> must roll back to 'original' (NOT leave 'mutated'!)
  let injectedReplace = false
  const spyReplace = t.mock.method(fs, 'fsyncSync', fd => {
    if (!injectedReplace && isDirFd(fd)) {
      injectedReplace = true
      throw Object.assign(new Error('EIO: injected directory fsync failure after rename'), { code: 'EIO' })
    }
    return origFsync(fd)
  })
  try {
    assert.throws(() => {
      blobs.tx(() => {
        blobs.writeBytes('target.txt', Buffer.from('mutated'))
      })
    }, { code: 'EIO' })
  } finally {
    spyReplace.mock.restore()
  }
  assert.equal(injectedReplace, true)
  assert.equal(blobs.readText('target.txt'), 'original', 'failed replacement must roll back to original')

  // (b) Post-unlink directorySync EIO on deletion -> must restore 'original' (NOT leave file absent!)
  let injectedDelete = false
  const spyDelete = t.mock.method(fs, 'fsyncSync', fd => {
    if (!injectedDelete && isDirFd(fd)) {
      injectedDelete = true
      throw Object.assign(new Error('EIO: injected directory fsync failure after unlink'), { code: 'EIO' })
    }
    return origFsync(fd)
  })
  try {
    assert.throws(() => {
      blobs.tx(() => {
        blobs.delete('target.txt')
      })
    }, { code: 'EIO' })
  } finally {
    spyDelete.mock.restore()
  }
  assert.equal(injectedDelete, true)
  assert.equal(blobs.readText('target.txt'), 'original', 'failed deletion must restore original file')
  if (process.platform !== 'win32') {
    assert.equal(fs.lstatSync(path.join(dir, 'target.txt')).mode & 0o777, 0o640)
  }

  // (c) Post-mkdir directorySync EIO on newly created nested directory -> must remove new directory!
  let injectedMkdir = false
  const spyMkdir = t.mock.method(fs, 'fsyncSync', fd => {
    if (!injectedMkdir && isDirFd(fd)) {
      injectedMkdir = true
      throw Object.assign(new Error('EIO: injected directory fsync failure after mkdir'), { code: 'EIO' })
    }
    return origFsync(fd)
  })
  try {
    assert.throws(() => {
      blobs.tx(() => {
        blobs.writeBytes('fresh-dir/sub/item.txt', Buffer.from('data'))
      })
    }, { code: 'EIO' })
  } finally {
    spyMkdir.mock.restore()
  }
  assert.equal(injectedMkdir, true)
  assert.equal(fs.existsSync(path.join(dir, 'fresh-dir')), false, 'newly created dir must be removed on post-mkdir sync EIO')
})

test('[Pi R3 #1] strict 3-phase files-mode rollback restores file turned into nested directory without EISDIR', t => {
  const dir = mkTempDir(t, 'opencode-r4-pi-r3-1-')
  const blobs = createOpencodeBlobStore({ directory: dir }, null)
  blobs.writeBytes('a', Buffer.from('original-file-a'))
  if (process.platform !== 'win32') {
    fs.chmodSync(path.join(dir, 'a'), 0o640)
  }

  // Turn regular file 'a' into directory 'a/b/c' and 'a/d' (with overwrite), then abort!
  assert.throws(() => {
    blobs.tx(() => {
      blobs.delete('a')
      blobs.writeBytes('a/b/c', Buffer.from('nested-c'))
      blobs.writeBytes('a/d', Buffer.from('nested-d-v1'))
      blobs.writeBytes('a/d', Buffer.from('nested-d-v2'))
      assert.equal(blobs.readText('a/b/c'), 'nested-c')
      throw new Error('ABORT_DIR_FLIP')
    })
  }, /ABORT_DIR_FLIP/)

  assert.equal(fs.lstatSync(path.join(dir, 'a')).isFile(), true, "'a' must be restored as a regular file")
  assert.equal(blobs.readText('a'), 'original-file-a')
  if (process.platform !== 'win32') {
    assert.equal(fs.lstatSync(path.join(dir, 'a')).mode & 0o777, 0o640)
  }

  // Nested tx commits file->dir flip into outer, then outer aborts -> still restores 'a' cleanly!
  assert.throws(() => {
    blobs.tx(() => {
      blobs.writeBytes('a', Buffer.from('outer-edit'))
      blobs.tx(() => {
        blobs.delete('a')
        blobs.writeBytes('a/sub/leaf', Buffer.from('inner-leaf'))
      })
      assert.equal(blobs.readText('a/sub/leaf'), 'inner-leaf')
      throw new Error('ABORT_OUTER_FLIP')
    })
  }, /ABORT_OUTER_FLIP/)

  assert.equal(fs.lstatSync(path.join(dir, 'a')).isFile(), true)
  assert.equal(blobs.readText('a'), 'original-file-a')
})

// =============================================================================
// 3. Findings #5 (P1), #6 (P2), #7 (P2): Backup post-rename safety, ALL-retained-
//    generation pin verification, & transient EIO preservation
// =============================================================================

test('[OC R4 P1 #5] post-rename directorySync EIO during backup capture OR compaction NEVER unlinks segments referenced by visible manifest.json', { skip: process.platform === 'win32' ? 'POSIX directory fsync (syncDirectory) is a documented no-op on Win32 (MoveFileExW WRITE_THROUGH)' : false }, t => {
  // Part A: Capture post-rename directorySync EIO
  const dir = mkTempDir(t, 'opencode-r4-p1-5-cap-')
  const recoveryDir = path.join(dir, 'recovery')
  const db = new WorkflowDatabase(dir, 'r4-p1-5-cap', { create: true })
  t.after(() => db.close())
  db.put('revisions/u1/role.json', Buffer.from(JSON.stringify({ gen: 1, pad: 'A'.repeat(16384) })))

  const origRename = fs.renameSync
  const origFsync = fs.fsyncSync
  let manifestRenamed = false
  let injectedPostRenameEio = false

  const spyRename = t.mock.method(fs, 'renameSync', (from, to) => {
    const res = origRename(from, to)
    if (String(to).endsWith(path.sep + 'manifest.json')) manifestRenamed = true
    return res
  })
  const spyFsync = t.mock.method(fs, 'fsyncSync', fd => {
    if (manifestRenamed && !injectedPostRenameEio) {
      let isDir = false
      try { isDir = fs.fstatSync(fd).isDirectory() } catch {}
      if (isDir) {
        injectedPostRenameEio = true
        throw Object.assign(new Error('EIO: post-manifest-rename dir fsync failure'), { code: 'EIO' })
      }
    }
    return origFsync(fd)
  })
  try {
    assert.throws(() => backupWorkflow(db), { code: 'EIO' })
  } finally {
    spyFsync.mock.restore()
    spyRename.mock.restore()
  }
  assert.equal(injectedPostRenameEio, true)

  const publishedManifest = JSON.parse(fs.readFileSync(path.join(recoveryDir, 'manifest.json'), 'utf8'))
  assert.equal(publishedManifest.content.generations.length, 1)
  const referencedParts = new Set(Object.values(publishedManifest.content.objects).map(o => o.part))
  assert.ok(referencedParts.size > 0)
  for (const part of referencedParts) {
    assert.equal(fs.existsSync(path.join(recoveryDir, part)), true, `referenced segment ${part} must survive post-rename EIO`)
  }
  const restoreDir = mkTempDir(t, 'opencode-r4-p1-5-restore-')
  restoreWorkflow(recoveryDir, path.join(restoreDir, 'workflow.sqlite'))
  const restored = new WorkflowDatabase(restoreDir, 'r4-p1-5-cap', { readOnly: true })
  try {
    assert.equal(JSON.parse(restored.read('revisions/u1/role.json').toString('utf8')).gen, 1)
  } finally {
    restored.close()
  }

  // Part B: Compaction post-rename directorySync EIO
  const cDir = mkTempDir(t, 'opencode-r4-p1-5-cmp-')
  const cRecovery = path.join(cDir, 'recovery')
  const cDb = new WorkflowDatabase(cDir, 'r4-p1-5-cmp', { create: true })
  t.after(() => cDb.close())
  cDb.put('revisions/u1/role.json', Buffer.from(JSON.stringify({ gen: 1, pad: 'A'.repeat(90_000) })))
  backupWorkflow(cDb)
  cDb.put('revisions/u2/role.json', Buffer.from(JSON.stringify({ gen: 2, pad: 'B'.repeat(90_000) })))
  backupWorkflow(cDb)
  cDb.put('revisions/u3/role.json', Buffer.from(JSON.stringify({ gen: 3, pad: 'C'.repeat(90_000) })))

  let renameCount = 0
  let injectedCompactEio = false
  const spyRenameC = t.mock.method(fs, 'renameSync', (from, to) => {
    const res = origRename(from, to)
    if (String(to).endsWith(path.sep + 'manifest.json')) renameCount++
    return res
  })
  const spyFsyncC = t.mock.method(fs, 'fsyncSync', fd => {
    // 1st manifest rename = Gen 3 capture; 2nd manifest rename = compaction!
    if (renameCount >= 2 && !injectedCompactEio) {
      let isDir = false
      try { isDir = fs.fstatSync(fd).isDirectory() } catch {}
      if (isDir) {
        injectedCompactEio = true
        throw Object.assign(new Error('EIO: post-compaction-rename dir fsync failure'), { code: 'EIO' })
      }
    }
    return origFsync(fd)
  })
  try {
    assert.throws(() => backupWorkflow(cDb), { code: 'EIO' })
  } finally {
    spyFsyncC.mock.restore()
    spyRenameC.mock.restore()
  }
  assert.equal(injectedCompactEio, true, 'compaction post-rename EIO path must have been exercised')
  const compactManifest = JSON.parse(fs.readFileSync(path.join(cRecovery, 'manifest.json'), 'utf8'))
  assert.equal(compactManifest.content.generations.length, 2)
  for (const gen of compactManifest.content.generations) {
    const rDir = mkTempDir(t, 'opencode-r4-p1-5-cmp-r-')
    restoreWorkflow(cRecovery, path.join(rDir, 'workflow.sqlite'), gen.id)
    const rDb = new WorkflowDatabase(rDir, 'r4-p1-5-cmp', { readOnly: true })
    try {
      assert.ok(rDb.info('revisions/u2/role.json'))
    } finally {
      rDb.close()
    }
  }
})

test('[OC R4 P2 #6] backup verifies media pins for ALL retained generations and never advertises a retained generation with missing or corrupt media', t => {
  const dir = mkTempDir(t, 'opencode-r4-p2-6-')
  const recoveryDir = path.join(dir, 'recovery')
  const media = Buffer.alloc(6144, 0x51)
  const mediaSha = sha256(media)
  const source = path.join(dir, 'img.bin')
  fs.writeFileSync(source, media)
  const pinPath = path.join(dir, 'media-pins', mediaSha)

  const db = new WorkflowDatabase(dir, 'r4-p2-6', { create: true, mediaLookup: () => source })
  t.after(() => db.close())

  // Generation 1 references media pin.
  db.put('revisions/u1/media.txt', 'data:image/png;base64,' + media.toString('base64'))
  const gen1 = backupWorkflow(db)
  assert.equal(gen1.retained, 1)
  assert.equal(fs.existsSync(pinPath), true)

  // Generation 2 no longer references that media pin.
  db.remove('revisions/u1/media.txt', { tombstone: false })
  db.put('revisions/u2/plain.txt', 'no-media-in-gen2')

  // Remove Gen 1's media pin on disk BEFORE capturing Gen 2!
  fs.unlinkSync(pinPath)
  const gen2 = backupWorkflow(db)
  assert.equal(gen2.retained, 1, 'unrestorable Gen 1 with missing media pin MUST NOT be retained')

  const m = JSON.parse(fs.readFileSync(path.join(recoveryDir, 'manifest.json'), 'utf8'))
  assert.deepEqual(m.content.generations.map(g => g.id), [gen2.generation])

  // Every retained generation in manifest.json restores cleanly!
  const restoreDir = mkTempDir(t, 'opencode-r4-p2-6-r-')
  restoreWorkflow(recoveryDir, path.join(restoreDir, 'workflow.sqlite'), gen2.generation)
  const restored = new WorkflowDatabase(restoreDir, 'r4-p2-6', { readOnly: true })
  try {
    assert.equal(restored.read('revisions/u2/plain.txt').toString('utf8'), 'no-media-in-gen2')
  } finally {
    restored.close()
  }
})

test('[OC R4 P2 #7] one transient EIO during prior-generation verification NEVER evicts a healthy prior backup', t => {
  const dir = mkTempDir(t, 'opencode-r4-p2-7-')
  const recoveryDir = path.join(dir, 'recovery')
  const db = new WorkflowDatabase(dir, 'r4-p2-7', { create: true })
  t.after(() => db.close())

  db.put('revisions/u1/role.json', Buffer.from(JSON.stringify({ gen: 1, pad: 'X'.repeat(32768) })))
  const gen1 = backupWorkflow(db)
  const gen1Parts = fs.readdirSync(recoveryDir).filter(n => /^part-[a-f0-9-]{36}$/.test(n))
  assert.ok(gen1Parts.length >= 1)
  const gen1PartPath = path.join(recoveryDir, gen1Parts[0])

  // Mutate DB for Gen 2, and inject ONE transient EIO when reading Gen 1's segment during verification!
  db.put('revisions/u2/role.json', Buffer.from(JSON.stringify({ gen: 2, pad: 'Y'.repeat(32768) })))

  const origOpen = fs.openSync
  const origRead = fs.readSync
  const trackedFds = new Set()
  let injectedEio = false

  const spyOpen = t.mock.method(fs, 'openSync', (file, ...rest) => {
    const fd = origOpen(file, ...rest)
    if (path.resolve(String(file)) === path.resolve(gen1PartPath)) {
      trackedFds.add(fd)
    }
    return fd
  })
  const spyRead = t.mock.method(fs, 'readSync', (fd, ...rest) => {
    if (!injectedEio && trackedFds.has(fd)) {
      injectedEio = true
      throw Object.assign(new Error('EIO: transient read error on healthy prior segment'), { code: 'EIO' })
    }
    return origRead(fd, ...rest)
  })
  try {
    assert.throws(() => backupWorkflow(db), { code: 'EIO' })
  } finally {
    spyRead.mock.restore()
    spyOpen.mock.restore()
  }
  assert.equal(injectedEio, true)

  // Healthy Gen 1 MUST remain in manifest.json AND its segment MUST remain intact on disk!
  const mAfterEio = JSON.parse(fs.readFileSync(path.join(recoveryDir, 'manifest.json'), 'utf8'))
  assert.deepEqual(mAfterEio.content.generations.map(g => g.id), [gen1.generation])
  assert.equal(fs.existsSync(gen1PartPath), true)

  // After transient fault clears, next backup succeeds and retains BOTH Gen 2 and Gen 1!
  const gen2 = backupWorkflow(db)
  assert.equal(gen2.retained, 2)
  for (const genId of [gen2.generation, gen1.generation]) {
    const rDir = mkTempDir(t, 'opencode-r4-p2-7-r-')
    restoreWorkflow(recoveryDir, path.join(rDir, 'workflow.sqlite'), genId)
    const rDb = new WorkflowDatabase(rDir, 'r4-p2-7', { readOnly: true })
    try {
      assert.equal(JSON.parse(rDb.read('revisions/u1/role.json').toString('utf8')).gen, 1)
    } finally {
      rDb.close()
    }
  }
})

// =============================================================================
// 4. Findings #8 (P2) & #10 (P2): Kernel-atomic non-replacing exclusive publish
//    (Tier 1 linkSync, Tier 2 Linux renameat2 RENAME_NOREPLACE, Tier 3 fail-closed)
// =============================================================================

test('[OC R4 P2 #8] restore under linkSync ENOTSUP uses kernel-atomic renameat2(RENAME_NOREPLACE) with zero partial-byte window and fails closed on Tier 3 ENOTSUP', t => {
  const dir = mkTempDir(t, 'opencode-r4-p2-8-')
  const recoveryDir = path.join(dir, 'recovery')
  const db = new WorkflowDatabase(dir, 'r4-p2-8', { create: true })
  t.after(() => db.close())
  // Ensure snapshot exceeds 131,072 bytes (matching Codex counterexample).
  db.put('revisions/big.bin', Buffer.alloc(160_000, 0x37))
  const gen = backupWorkflow(db)
  assert.ok(gen.bytes >= 131_072)

  // Tier 2: linkSync throws ENOTSUP -> restore uses kernel renameat2(RENAME_NOREPLACE),
  // NEVER opens dest for byte-copying (zero partial file window!).
  const restoreDir = mkTempDir(t, 'opencode-r4-p2-8-r-')
  const dest = path.join(restoreDir, 'workflow.sqlite')
  const origLink = fs.linkSync
  const origWriteSync = fs.writeSync
  let destOpenedForWrite = false
  const origOpen = fs.openSync
  const spyOpen = t.mock.method(fs, 'openSync', (file, ...rest) => {
    if (path.resolve(String(file)) === path.resolve(dest)) destOpenedForWrite = true
    return origOpen(file, ...rest)
  })
  const spyLink = t.mock.method(fs, 'linkSync', (from, to) => {
    if (path.resolve(String(to)) === path.resolve(dest)) {
      throw Object.assign(new Error('ENOTSUP'), { code: 'ENOTSUP' })
    }
    return origLink(from, to)
  })
  try {
    restoreWorkflow(recoveryDir, dest, gen.generation)
  } finally {
    spyLink.mock.restore()
    spyOpen.mock.restore()
  }
  assert.equal(destOpenedForWrite, false, 'restore must NEVER open dest directly for byte-by-byte copying')
  assert.equal(fs.lstatSync(dest).size, gen.bytes)
  assert.equal(typeof origWriteSync, 'function')
  const restored = new WorkflowDatabase(restoreDir, 'r4-p2-8', { readOnly: true })
  try {
    assert.equal(restored.read('revisions/big.bin').length, 160_000)
  } finally {
    restored.close()
  }

  // Tier 3 fail-closed: when BOTH linkSync AND renameNoReplace throw ENOTSUP/ENOSYS/EINVAL,
  // publishExclusiveFile unlinks stagedTempPath and throws ENOTSUP without touching dest!
  const scratch = mkTempDir(t, 'opencode-r4-p2-8-t3-')
  for (const code of ['ENOTSUP', 'ENOSYS', 'EINVAL']) {
    const staged = path.join(scratch, `staged-${code}.tmp`)
    const target = path.join(scratch, `dest-${code}.db`)
    fs.writeFileSync(staged, 'staged-payload')
    assert.throws(
      () => publishExclusiveFile(staged, target, {
        platform: 'linux',
        link() { throw Object.assign(new Error('ENOTSUP'), { code: 'ENOTSUP' }) },
        renameNoReplace() { throw Object.assign(new Error(code), { code }) },
      }),
      { code: 'ENOTSUP' },
    )
    assert.equal(fs.existsSync(staged), false, `Tier 3 fail-closed (${code}) must unlink staged temp`)
    assert.equal(fs.existsSync(target), false, `Tier 3 fail-closed (${code}) must never create partial target`)
  }
})

test('[OC R4 P2 #10] exclusive POSIX blob publish under linkSync ENOTSUP/EXDEV uses kernel renameat2(RENAME_NOREPLACE) and NEVER overwrites an independent wx creator', t => {
  const dir = mkTempDir(t, 'opencode-r4-p2-10-')
  const blobs = createOpencodeBlobStore({ directory: dir }, null)
  const key = 'independent-race.bin'
  const fullPath = path.join(dir, key)

  // Simulate an independent `wx` creator that does NOT acquire the adapter's publish lease,
  // creating `fullPath` right after the adapter's absence check and right before Tier 2 publish!
  const origLink = fs.linkSync
  let independentCreated = false
  const spyLink = t.mock.method(fs, 'linkSync', (from, to) => {
    if (path.resolve(String(to)) === path.resolve(fullPath)) {
      independentCreated = true
      fs.writeFileSync(fullPath, 'INDEPENDENT-WX-CREATOR', { flag: 'wx', mode: 0o600 })
      throw Object.assign(new Error('ENOTSUP'), { code: 'ENOTSUP' })
    }
    return origLink(from, to)
  })
  try {
    assert.throws(
      () => blobs.writeBytes(key, Buffer.from('ADAPTER-EXCLUSIVE-OVERWRITE'), { exclusive: true }),
      { code: 'EEXIST' },
    )
  } finally {
    spyLink.mock.restore()
  }
  assert.equal(independentCreated, true)
  assert.equal(fs.readFileSync(fullPath, 'utf8'), 'INDEPENDENT-WX-CREATOR', 'independent wx file must NEVER be overwritten')
  assert.deepEqual(fs.readdirSync(dir).filter(n => n.startsWith('.tmp-')), [], 'temp file must be cleaned up')

  // Direct verification of Linux renameNoReplacePosix on non-existing vs existing target.
  if (process.platform === 'linux') {
    const s1 = path.join(dir, 'rnr-src1.tmp')
    const s2 = path.join(dir, 'rnr-src2.tmp')
    const dst = path.join(dir, 'rnr-dst.bin')
    fs.writeFileSync(s1, 'first-atomic')
    fs.writeFileSync(s2, 'second-attacker')
    renameNoReplacePosix(s1, dst)
    assert.equal(fs.existsSync(s1), false)
    assert.equal(fs.readFileSync(dst, 'utf8'), 'first-atomic')
    assert.throws(() => renameNoReplacePosix(s2, dst), { code: 'EEXIST' })
    assert.equal(fs.readFileSync(dst, 'utf8'), 'first-atomic')
    assert.equal(fs.existsSync(s2), true)
  }
})

// =============================================================================
// 5. Finding #9 (P2) + DSH R6 #3 & #10: Tombstoned delete retry, tombstoned
//    ancestor cleanup on writeBytes('x/y'), artifacts.mjs tombstone priority,
//    and skipping physical ensurePrivateDirectoryChain in SQLite mode
// =============================================================================

test('[OC R4 P2 #9 & DSH R6 #3/#10] retrying tombstoned delete cleans up surviving shadow file, writeBytes("x/y") cleans tombstoned ancestor, artifacts checks tombstone first, and SQLite skips physical mkdirs', async t => {
  const ws = createTempWorkspace('opencode-r4-p2-9-')
  const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })
  const blobs = adapter.blobs

  // (a) Exact Codex #9 counterexample: EBUSY on delete('x'), release fault, retry delete('x') -> removes physical 'x' -> writeBytes('x/y') succeeds!
  const xPath = path.join(ws.directory, 'x')
  fs.writeFileSync(xPath, 'physical-x')
  const origUnlink = fs.unlinkSync
  let blockUnlink = true
  const spyUnlink = t.mock.method(fs, 'unlinkSync', (target, ...rest) => {
    if (blockUnlink && path.resolve(String(target)) === path.resolve(xPath)) {
      throw Object.assign(new Error('EBUSY'), { code: 'EBUSY' })
    }
    return origUnlink(target, ...rest)
  })
  try {
    assert.throws(() => blobs.delete('x'), { code: 'EBUSY' })
    assert.equal(fs.existsSync(xPath), true)
    assert.equal(blobs.exists('x'), false)

    // While EBUSY is STILL active, writeBytes('x/y') fails with ENOTDIR (cannot clear blocked physical 'x').
    assert.throws(() => blobs.writeBytes('x/y', Buffer.from('blocked')), { code: 'ENOTDIR' })

    // Release EBUSY and retry delete('x') -> physical 'x' MUST now be unlinked!
    blockUnlink = false
    blobs.delete('x')
    assert.equal(fs.existsSync(xPath), false, 'retrying delete() on tombstoned key must unlink surviving physical file')
  } finally {
    spyUnlink.mock.restore()
  }
  blobs.writeBytes('x/y', Buffer.from('after-retry-delete'))
  assert.equal(blobs.readText('x/y'), 'after-retry-delete')

  // (b) Direct writeBytes('z/child') without retrying delete('z') first:
  //     encounters tombstoned physical regular file 'z', retries physical unlinkSync of 'z', and succeeds!
  const zPath = path.join(ws.directory, 'z')
  fs.writeFileSync(zPath, 'physical-z')
  let blockZ = true
  const spyZ = t.mock.method(fs, 'unlinkSync', (target, ...rest) => {
    if (blockZ && path.resolve(String(target)) === path.resolve(zPath)) {
      throw Object.assign(new Error('EBUSY'), { code: 'EBUSY' })
    }
    return origUnlink(target, ...rest)
  })
  try {
    assert.throws(() => blobs.delete('z'), { code: 'EBUSY' })
    assert.equal(fs.existsSync(zPath), true)
    blockZ = false
    blobs.writeBytes('z/child', Buffer.from('direct-child-ok'))
  } finally {
    spyZ.mock.restore()
  }
  assert.equal(fs.existsSync(zPath), false, 'writeBytes("z/child") must unlink tombstoned physical ancestor "z"')
  assert.equal(blobs.readText('z/child'), 'direct-child-ok')

  // (c) DSH R6 #10: SQLite writeBytes creates ZERO physical directories on disk (both commit and rollback)!
  blobs.writeBytes('virtual-a/virtual-b/doc.txt', Buffer.from('pure-sqlite'))
  assert.equal(blobs.readText('virtual-a/virtual-b/doc.txt'), 'pure-sqlite')
  assert.equal(fs.existsSync(path.join(ws.directory, 'virtual-a')), false, 'SQLite mode must not create physical dirs')
  assert.throws(() => {
    blobs.tx(() => {
      blobs.writeBytes('rolled-dir/sub/doc.txt', Buffer.from('nope'))
      throw new Error('ROLLBACK_VIRTUAL')
    })
  }, /ROLLBACK_VIRTUAL/)
  assert.equal(fs.existsSync(path.join(ws.directory, 'rolled-dir')), false)
  // Artifact proof works seamlessly on purely virtual SQLite path with no physical parent dir!
  const virtRef = path.join(ws.directory, 'virtual-a', 'virtual-b', 'doc.txt')
  const virtId = readArtifactIdentity(ws.directory, { kind: 'artifact', ref: virtRef })
  assert.equal(virtId.sha256, sha256(Buffer.from('pure-sqlite')))

  // (d) DSH R6 #3: artifacts.mjs checks SQLite tombstones BEFORE physical fallback (even if lingering shadow has nlink === 2!).
  const linkedShadow = path.join(ws.directory, 'hardlinked-shadow.txt')
  const otherLink = path.join(ws.root, 'outside-hardlink.txt')
  fs.writeFileSync(linkedShadow, 'stale-linked-shadow')
  fs.linkSync(linkedShadow, otherLink)
  const spyLinked = t.mock.method(fs, 'unlinkSync', (target, ...rest) => {
    if (path.resolve(String(target)) === path.resolve(linkedShadow)) {
      throw Object.assign(new Error('EBUSY'), { code: 'EBUSY' })
    }
    return origUnlink(target, ...rest)
  })
  try {
    assert.throws(() => blobs.delete('hardlinked-shadow.txt'), { code: 'EBUSY' })
  } finally {
    spyLinked.mock.restore()
  }
  assert.equal(realProjectPath(ws.directory, linkedShadow, { directory: false, allowMissing: true, singleLink: true }), linkedShadow)
  const cur = artifactCurrentIdentity(ws.directory, {
    kind: 'artifact',
    ref: linkedShadow,
    sha256: sha256(Buffer.from('stale-linked-shadow')),
  })
  assert.equal(cur.status, 'MISSING')
  const evCur = adapter.evidence.current('ledger', {
    kind: 'artifact',
    ref: 'hardlinked-shadow.txt',
    sha256: sha256(Buffer.from('stale-linked-shadow')),
  })
  assert.equal(evCur.status, 'MISSING')
})

// =============================================================================
// 6. Findings #13 (P2) & #14 (P2): 100% MemoryFlowJournalStore parity
// =============================================================================

test('[OC R4 P2 #13 & #14] SqliteFlowJournalStore matches MemoryFlowJournalStore 100% on mixed array+object paths, .length, spaces, prototype blocking, and step ordering', t => {
  const dir = mkTempDir(t, 'opencode-r4-p2-13-14-')
  const ws = createTempWorkspace('opencode-r4-p2-13-14-wf-')
  const wfDb = new WorkflowDatabase(ws.directory, 'journal-r4', { create: true })
  t.after(() => { try { wfDb.close() } finally { ws.cleanup() } })

  const mem = new MemoryFlowJournalStore()
  const standalone = new SqliteFlowJournalStore({ directory: dir })
  t.after(() => standalone.close())
  const shared = new SqliteFlowJournalStore({ workflowDatabase: wfDb })
  t.after(() => shared.close())

  const profile = { version: 1 }
  const rows = [
    {
      id: 'inv_mixed',
      hook: 'betweenUnits',
      scope: 's1',
      profile: 'p1',
      status: 'running',
      event: {
        items: [{ '0': { stage: 'ok' } }],
        parts: ['a', 'b', 'c'],
        fields: { 'display name': 'Alice Smith' },
      },
    },
    {
      id: 'inv_obj_arr',
      hook: 'betweenUnits',
      scope: 's1',
      profile: 'p1',
      status: 'running',
      event: {
        items: { '0': [{ stage: 'nested-arr' }] },
        parts: [],
        fields: { 'display name': null },
      },
    },
  ]

  for (const store of [mem, standalone, shared]) {
    for (const row of rows) store.bindInvocation(row, profile)
  }

  // #13: Mixed array+object numeric paths, array .length, keys with spaces, null vs undefined
  const byFieldCases = [
    ['event.items.0.0.stage', 'ok', 'inv_mixed'],
    ['event.items.0.0.stage', 'nested-arr', 'inv_obj_arr'],
    ['event.items.0.0.stage', undefined, undefined],
    ['event.parts.length', 3, 'inv_mixed'],
    ['event.parts.length', 0, 'inv_obj_arr'],
    ['event.fields.display name', 'Alice Smith', 'inv_mixed'],
    ['event.fields.display name', null, 'inv_obj_arr'],
    ['event.fields.display name', undefined, undefined],
    ['event.toString', Object.prototype.toString, undefined],
  ]
  for (const [field, value, expectedId] of byFieldCases) {
    assert.equal(standalone.findInvocationByField('betweenUnits', 's1', field, value)?.id, expectedId, `standalone ${field}=${String(value)}`)
    assert.equal(shared.findInvocationByField('betweenUnits', 's1', field, value)?.id, expectedId, `shared ${field}=${String(value)}`)
    if (field !== 'event.toString') {
      assert.equal(mem.findInvocationByField('betweenUnits', 's1', field, value)?.id, expectedId, `mem ${field}=${String(value)}`)
    }
  }

  for (const field of ['event.items.0.0.stage', 'event.parts.length', 'event.fields.display name']) {
    const expected = mem.findLatestInvocationWithField('betweenUnits', 's1', field)?.id
    assert.equal(standalone.findLatestInvocationWithField('betweenUnits', 's1', field)?.id, expected, `standalone latest ${field}`)
    assert.equal(shared.findLatestInvocationWithField('betweenUnits', 's1', field)?.id, expected, `shared latest ${field}`)
  }

  // Prototype-pollution path parts and non-string fields are strictly blocked.
  for (const bad of ['__proto__.polluted', 'event.constructor.name', 'event.prototype.x', null, undefined, 123]) {
    assert.throws(() => standalone.findInvocationByField('betweenUnits', 's1', bad, 'x'), { code: 'FLOW_INVALID_FIELD' })
    assert.throws(() => shared.findLatestInvocationWithField('betweenUnits', 's1', bad), { code: 'FLOW_INVALID_FIELD' })
  }

  // #14: Exact Core step ordering parity on ["01", "2", "10", "alpha", "Beta"] and ["-1", "02", "10", "a", "B"]
  const orderSets = [
    ['inv_set1', ['Beta', '10', 'alpha', '01', '2'], ['01', '2', '10', 'alpha', 'Beta']],
    ['inv_set2', ['B', '10', 'a', '02', '-1'], ['-1', '02', '10', 'a', 'B']],
  ]
  for (const [invId, inputKeys, expectedOrder] of orderSets) {
    for (const store of [mem, standalone, shared]) {
      for (const k of inputKeys) store.startStep(invId, k, digest(['h', invId, k]))
    }
    const coreOrder = mem.listStepsOrdered(invId).map(r => r.k)
    assert.deepEqual(coreOrder, expectedOrder)
    assert.deepEqual(standalone.listStepsOrdered(invId).map(r => r.k), coreOrder)
    assert.deepEqual(shared.listStepsOrdered(invId).map(r => r.k), coreOrder)
  }
})

// =============================================================================
// 7. Proactive DSH R6 / Pi R3 Storage Gems:
//    - tx.db.createTagStore() fence + full scope.parent chain walk (Pi R3 #5 / DSH R6 #11)
//    - files.origin column ('public' | 'ledger' | 'legacy_ledger') & migration (Pi R3 #4 / DSH R6 #12)
//    - named ledger 'witness.json' explicit isWitness isolation (Pi R3 #11)
//    - opened files-mode ledger reservation in platform/store + blob-store (Pi R3 #3)
//    - hasLegacy() requires real directory for native-sessions (Pi R3 #14)
// =============================================================================

test('[DSH R6 #11 / Pi R3 #5] tx.db.createTagStore() is fenced (including .db getter) and ancestor scope.parent chain is walked across WorkflowDatabase and SqliteFlowJournalStore', t => {
  const dir = mkTempDir(t, 'opencode-r4-tagstore-')
  const db = new WorkflowDatabase(dir, 'tagstore-binding', { create: true })
  t.after(() => db.close())

  // 1) tx.db.createTagStore() works inside tx, fails after commit (including .run/.get/.all/.iterate/.db!)
  let leakedTagStore = null
  db.transaction(tx => {
    const tag = tx.db.createTagStore()
    leakedTagStore = tag
    tag.run`INSERT OR REPLACE INTO blob_tombstones(name) VALUES(${'in-tx-tag'})`
    assert.equal(tag.get`SELECT name FROM blob_tombstones WHERE name=${'in-tx-tag'}`.name, 'in-tx-tag')
  })
  assert.throws(() => leakedTagStore.run`INSERT OR REPLACE INTO blob_tombstones(name) VALUES(${'late'})`, { code: 'WORKFLOW_STORAGE_TRANSACTION_CLOSED' })
  assert.throws(() => leakedTagStore.get`SELECT 1`, { code: 'WORKFLOW_STORAGE_TRANSACTION_CLOSED' })
  assert.throws(() => leakedTagStore.all`SELECT 1`, { code: 'WORKFLOW_STORAGE_TRANSACTION_CLOSED' })
  assert.throws(() => leakedTagStore.iterate`SELECT 1`, { code: 'WORKFLOW_STORAGE_TRANSACTION_CLOSED' })
  assert.throws(() => leakedTagStore.db.exec('SELECT 1'), { code: 'WORKFLOW_STORAGE_TRANSACTION_CLOSED' })

  // 2) Ancestor scope.parent walk: inner tx commits synchronously inside outer tx; outer returns Promise ->
  //    inner leaked stmt, inner leaked tagStore, and inner leaked tx MUST report WORKFLOW_STORAGE_ASYNC_TRANSACTION!
  let innerStmt = null
  let innerTag = null
  let innerTx = null
  assert.throws(() => {
    db.transaction(outerTx => {
      outerTx.transaction(childTx => {
        innerTx = childTx
        innerStmt = childTx.prepare('SELECT 1')
        innerTag = childTx.db.createTagStore()
        innerTag.get`SELECT 1`
      })
      return Promise.resolve('illegal-async-outer')
    })
  }, { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })

  assert.throws(() => innerTx.put('bad.txt', Buffer.from('x')), { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })
  assert.throws(() => innerStmt.get(), { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })
  assert.throws(() => innerTag.get`SELECT 1`, { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })

  // 3) Same ancestor scope.parent walk in SqliteFlowJournalStore (standalone & shared).
  const jDir = mkTempDir(t, 'opencode-r4-j-anc-')
  const standalone = new SqliteFlowJournalStore({ directory: jDir })
  t.after(() => standalone.close())
  const shared = new SqliteFlowJournalStore({ workflowDatabase: db })
  t.after(() => shared.close())
  for (const journal of [standalone, shared]) {
    let leakedInner = null
    assert.throws(() => {
      journal.tx(() => {
        journal.tx(inner => {
          leakedInner = inner
          inner.setOwner('s', 'inner-owner', 1)
        })
        return Promise.resolve('illegal-async')
      })
    }, { code: 'FLOW_ASYNC_TRANSACTION' })
    assert.throws(() => leakedInner.setOwner('s', 'late', 2), { code: 'FLOW_ASYNC_TRANSACTION' })
    assert.equal(journal.getOwner('s'), undefined)
  }
})

test('[DSH R6 #12 / Pi R3 #4] SQLite files.origin separates public, ledger, and legacy_ledger so public graph/state NEVER interferes with default ledger and pre-upgrade DBs auto-migrate', async t => {
  // Part A: Public blobs at 'graph/state' & 'graph/witness' written BEFORE any ledger exists
  // MUST NOT interfere with or forge the default ledger!
  const ws1 = createTempWorkspace('opencode-r4-origin-pub-')
  const adapter1 = createOpencodeStorageAdapter({ ...ws1, storageFormat: 'sqlite' })
  t.after(async () => { try { await adapter1.close() } finally { ws1.cleanup() } })

  const forgedDoc = { revision: 1, value: 'forged-via-public-blob' }
  const forgedBinding = witnessBinding(ws1.storageRoot, ws1.directory, 'dynamic-context.json')
  const forgedWitness = sealWitness({
    revision: 1,
    binding: forgedBinding,
    digestVersion: 2,
    phase: 'COMMITTED',
    committed: forgedDoc,
    candidateChecksum: digest(forgedDoc),
  })
  adapter1.blobs.writeBytes('graph/state', Buffer.from(JSON.stringify(forgedDoc) + '\n'))
  adapter1.blobs.writeBytes('graph/witness', Buffer.from(JSON.stringify(forgedWitness) + '\n'))
  assert.equal(adapter1._storage.db.info('graph/state').origin, 'public')
  assert.equal(adapter1._storage.db.info('graph/witness').origin, 'public')

  const ledger1 = adapter1.openLedger(genericLedgerOptions)
  assert.equal(ledger1.inspect().presence.state, 'NEVER_CREATED', 'public graph/state & graph/witness must never hijack default ledger')
  assert.equal(ledger1.read(), null)

  const realDoc = { revision: 1, value: 'real-ledger-doc' }
  ledger1.compareAndSwap(0, () => realDoc)
  assert.deepEqual(ledger1.read(), realDoc)
  assert.equal(adapter1._storage.db.info('.workflow-ledger/state').origin, 'ledger')
  // Public blobs remain completely intact!
  assert.deepEqual(JSON.parse(adapter1.blobs.readText('graph/state')), forgedDoc)

  // Part B: Pre-upgrade DB WITHOUT `origin` column containing legacy ledger at graph/state + graph/witness:
  // auto-migrates origin='legacy_ledger', hides it from public blobs API, and relocates cleanly when
  // public blobs writes 'graph/state' (or 'graph')!
  const ws2 = createTempWorkspace('opencode-r4-origin-leg-')
  let adapter2 = null
  t.after(async () => { try { if (adapter2) await adapter2.close() } finally { ws2.cleanup() } })
  const initStorage = openWorkflowStorage({ ...ws2, storageFormat: 'sqlite' })
  const legDoc = { revision: 1, value: 'authentic-legacy-v1' }
  const legBinding = witnessBinding(ws2.storageRoot, ws2.directory, 'dynamic-context.json')
  const legWitness = sealWitness({
    revision: 1,
    binding: legBinding,
    phase: 'COMMITTED',
    committed: legDoc,
    candidateChecksum: digest(legDoc),
  })
  initStorage.db.put('graph/state', Buffer.from(JSON.stringify(legDoc) + '\n'), { revision: 1 })
  initStorage.db.put('graph/witness', Buffer.from(JSON.stringify(legWitness) + '\n'))
  initStorage.close()

  // Simulate a pre-R4 database table lacking the `origin` column!
  const rawDb = new DatabaseSync(path.join(ws2.directory, 'workflow.sqlite'))
  try {
    rawDb.exec('PRAGMA foreign_keys=OFF')
    rawDb.exec(`
      CREATE TABLE files_old(name TEXT PRIMARY KEY, parent TEXT NOT NULL, doc INTEGER NOT NULL REFERENCES documents,
        generation INTEGER NOT NULL, updated INTEGER NOT NULL) WITHOUT ROWID;
      INSERT INTO files_old SELECT name, parent, doc, generation, updated FROM files;
      DROP TABLE files;
      ALTER TABLE files_old RENAME TO files;
      CREATE INDEX file_directory ON files(parent,name);
      CREATE INDEX files_doc ON files(doc);
    `)
  } finally {
    rawDb.close()
  }

  // Reopen via adapter -> auto-adds `origin` column and classifies legacy rows as 'legacy_ledger'!
  adapter2 = createOpencodeStorageAdapter({ ...ws2, storageFormat: 'sqlite' })
  assert.equal(adapter2._storage.db.info('graph/state').origin, 'legacy_ledger')
  assert.equal(adapter2._storage.db.info('graph/witness').origin, 'legacy_ledger')

  // Public blobs API MUST hide legacy_ledger completely!
  assert.equal(adapter2.blobs.exists('graph'), false)
  assert.equal(adapter2.blobs.exists('graph/state'), false)
  assert.equal(adapter2.blobs.stat('graph/state'), null)
  assert.deepEqual(adapter2.blobs.list(''), [])
  assert.equal(adapter2.blobs.usageBytes(''), 0)
  assert.throws(() => adapter2.blobs.readBytes('graph/state'), { code: 'ENOENT' })
  adapter2.blobs.delete('graph/state') // must NOT delete legacy_ledger!

  // Public write to 'graph/state' (even exclusive: true!) succeeds by relocating legacy_ledger out of public namespace!
  adapter2.blobs.writeBytes('graph/state', Buffer.from('user-public-graph-state'), { exclusive: true })
  assert.equal(adapter2.blobs.readText('graph/state'), 'user-public-graph-state')
  assert.equal(adapter2._storage.db.info('graph/state').origin, 'public')
  assert.equal(adapter2._storage.db.info('.workflow-ledger/legacy/state').origin, 'legacy_ledger')

  // Default ledger STILL sees the authentic legacy ledger as READY and migrates cleanly without touching public blob!
  const ledger2 = adapter2.openLedger(genericLedgerOptions)
  assert.equal(ledger2.inspect().presence.state, 'READY')
  assert.deepEqual(ledger2.read(), legDoc)
  const legDoc2 = { revision: 2, value: 'authentic-migrated-v2' }
  ledger2.compareAndSwap(1, () => legDoc2)
  assert.deepEqual(ledger2.read(), legDoc2)
  assert.equal(adapter2._storage.db.info('.workflow-ledger/legacy/state'), undefined)
  assert.equal(adapter2.blobs.readText('graph/state'), 'user-public-graph-state')
})

test('[Pi R3 #11] named ledger "witness.json" never aliases its own witness in BOTH sqlite and files modes', async t => {
  for (const mode of ['sqlite', 'files']) {
    const ws = createTempWorkspace(`opencode-r4-witness-name-${mode}-`)
    const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: mode })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const ledger = adapter.openLedger({ ...genericLedgerOptions, fileName: 'witness.json' })
    assert.equal(ledger.inspect().presence.state, 'NEVER_CREATED')
    const doc1 = { revision: 1, value: `witness-named-v1-${mode}` }
    assert.deepEqual(ledger.compareAndSwap(0, () => doc1), doc1)
    assert.equal(ledger.inspect().presence.state, 'READY')
    assert.deepEqual(ledger.read(), doc1)

    const doc2 = { revision: 2, value: `witness-named-v2-${mode}` }
    assert.deepEqual(ledger.compareAndSwap(1, () => doc2), doc2)
    assert.equal(ledger.inspect().presence.state, 'READY')
    assert.deepEqual(ledger.read(), doc2)

    if (mode === 'sqlite') {
      assert.ok(adapter._storage.db.info('.workflow-ledger/named/witness.json/state'))
      assert.ok(adapter._storage.db.info('.workflow-ledger/named/witness.json/witness'))
    }
  }
})

test('[Pi R3 #3] opened files-mode ledger files are reserved from public blob writes/reads/deletes/listings', async t => {
  const ws = createTempWorkspace('opencode-r4-pi-r3-3-')
  const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

  const defaultLedger = adapter.openLedger(genericLedgerOptions)
  const customLedger = adapter.openLedger({ ...genericLedgerOptions, fileName: 'custom-ledger.json' })
  defaultLedger.compareAndSwap(0, () => ({ revision: 1, value: 'protected-default' }))
  customLedger.compareAndSwap(0, () => ({ revision: 1, value: 'protected-custom' }))
  adapter.blobs.writeBytes('public.txt', Buffer.from('ok'))

  for (const reservedKey of ['dynamic-context.json', 'custom-ledger.json', 'custom-ledger.json/child']) {
    assert.throws(() => adapter.blobs.writeBytes(reservedKey, Buffer.from('tamper')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.throws(() => adapter.blobs.readBytes(reservedKey), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.throws(() => adapter.blobs.delete(reservedKey), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.throws(() => adapter.blobs.exists(reservedKey), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.throws(() => adapter.blobs.stat(reservedKey), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.throws(() => adapter.blobs.refFor(reservedKey), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.equal(adapter.blobs.keyFromRef(reservedKey), null)
    assert.equal(adapter.blobs.keyFromRef(path.join(ws.directory, reservedKey)), null)
  }
  assert.deepEqual(adapter.blobs.list(''), ['public.txt'])
  assert.equal(adapter.blobs.usageBytes(''), 2)
  assert.deepEqual(defaultLedger.read(), { revision: 1, value: 'protected-default' })
  assert.deepEqual(customLedger.read(), { revision: 1, value: 'protected-custom' })

  // A completely separate directory without an opened ledger at 'custom-ledger.json' is NOT blocked.
  const otherDir = mkTempDir(t, 'opencode-r4-pi-r3-3-other-')
  const otherBlobs = createOpencodeBlobStore({ directory: otherDir }, null)
  otherBlobs.writeBytes('custom-ledger.json', Buffer.from('unrelated-dir-ok'))
  assert.equal(otherBlobs.readText('custom-ledger.json'), 'unrelated-dir-ok')
})

test('[Pi R3 #14] hasLegacy() requires native-sessions to be a genuine non-empty directory (never regular file, symlink, or empty dir)', t => {
  // 1) Regular file named native-sessions -> NOT legacy
  const wsFile = createTempWorkspace('opencode-r4-ns-file-')
  t.after(() => wsFile.cleanup())
  fs.writeFileSync(path.join(wsFile.directory, 'native-sessions'), 'not-a-dir')
  const s1 = openWorkflowStorage({ ...wsFile, storageFormat: 'auto' })
  assert.ok(s1?.db)
  s1.close()

  // 2) Symlink to a non-empty directory named native-sessions -> NOT legacy
  if (process.platform !== 'win32') {
    const wsLink = createTempWorkspace('opencode-r4-ns-link-')
    t.after(() => wsLink.cleanup())
    const targetDir = path.join(wsLink.root, 'external-ns')
    fs.mkdirSync(targetDir, { mode: 0o700 })
    fs.writeFileSync(path.join(targetDir, 'sess.json'), '{}')
    fs.symlinkSync(targetDir, path.join(wsLink.directory, 'native-sessions'))
    const s2 = openWorkflowStorage({ ...wsLink, storageFormat: 'auto' })
    assert.ok(s2?.db)
    s2.close()
  }

  // 3) Empty directory native-sessions -> NOT legacy
  const wsEmpty = createTempWorkspace('opencode-r4-ns-empty-')
  t.after(() => wsEmpty.cleanup())
  fs.mkdirSync(path.join(wsEmpty.directory, 'native-sessions'), { mode: 0o700 })
  const s3 = openWorkflowStorage({ ...wsEmpty, storageFormat: 'auto' })
  assert.ok(s3?.db)
  s3.close()

  // 4) Non-empty real directory native-sessions -> IS legacy (forces files mode on auto, conflicts on sqlite)
  const wsReal = createTempWorkspace('opencode-r4-ns-real-')
  t.after(() => wsReal.cleanup())
  const nsDir = path.join(wsReal.directory, 'native-sessions')
  fs.mkdirSync(nsDir, { mode: 0o700 })
  fs.writeFileSync(path.join(nsDir, 'session-1.json'), '{}')
  assert.equal(openWorkflowStorage({ ...wsReal, storageFormat: 'auto' }), null)
  assert.throws(
    () => openWorkflowStorage({ ...wsReal, storageFormat: 'sqlite' }),
    { code: 'WORKFLOW_STORAGE_FORMAT_CONFLICT' },
  )
})
