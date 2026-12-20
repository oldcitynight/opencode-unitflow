// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { digest } from 'unitflow-core/graph'
import { createOpencodeStorageAdapter } from '../adapter/storage-adapter.mjs'
import { createOpencodeBlobStore } from '../adapter/blob-store.mjs'
import {
  TrackedGraphStore,
  legacyWitnessBinding,
  witnessBinding,
} from '../adapter/graph-presence.mjs'
import {
  hasFrozenWorkflow,
  openWorkflowStorage,
  witnessDirectoryBinding,
  workflowLocation,
} from '../adapter/workflow-io.mjs'
import {
  FileGraphStore,
  beginBlobsTxEpoch,
  isRegisteredLedgerFile,
  isReservedLedgerFile,
  readBlobsTxEpoch,
} from '../platform/store.mjs'
import {
  isDirectoryCaseInsensitive,
  isDirectoryUnicodeNormalizing,
  storePathKey,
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
  const directory = path.join(projectRoot, '.opencode', 'workflows', 'wf-pre-r8')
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

function sealWitness(body) {
  return { ...body, checksum: digest(body) }
}

// =============================================================================
// 1. [DSH R10 P1 #1] Failed update (rev 1 -> rev 2, ENOSPC staging rev 2 OR
//    pre-publish error after prepare) must NOT strand committed ledger
// =============================================================================

test('[DSH R10 P1 #1] staging .transaction-graph-*.tmp & .workflow-ledgers-*.tmp runs BEFORE prepare() and update onPrePublishAbort restores COMMITTED rev-1 witness', async t => {
  const ws = createTempWorkspace(t, 'opencode-pre-r8-p1-1-')
  const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(async () => { try { await adapter.close() } catch {} })

  const ledger = adapter.openLedger({ ...genericLedgerOptions, fileName: 'ledger-upd.json' })
  const rev1 = ledger.compareAndSwap(0, () => ({ revision: 1, value: 'committed-v1' }))
  const beforeInspect = ledger.inspect()
  assert.equal(beforeInspect.presence.state, 'READY')
  const rev1WitnessChecksum = beforeInspect.presence.witnessChecksum

  // (a) ENOSPC while staging `.transaction-graph-*.tmp` on rev 1 -> rev 2:
  //     prepare() MUST NOT run, witness MUST stay untouched at rev-1 COMMITTED!
  let prepareCalledOnStageEnospc = false
  const origWriteFile = fs.writeFileSync
  let stagedGraphFd = null
  const origOpen = fs.openSync
  const spyOpen = t.mock.method(fs, 'openSync', (p, flags, mode) => {
    const fd = origOpen(p, flags, mode)
    if (path.basename(String(p)).startsWith('.transaction-graph-') && String(p).endsWith('.tmp')) {
      stagedGraphFd = fd
    }
    return fd
  })
  const spyWrite = t.mock.method(fs, 'writeFileSync', (target, data, ...rest) => {
    if (stagedGraphFd !== null && target === stagedGraphFd) {
      stagedGraphFd = null
      throw Object.assign(new Error('ENOSPC: staging rev 2 graph tmp'), { code: 'ENOSPC' })
    }
    return origWriteFile(target, data, ...rest)
  })
  try {
    assert.throws(
      () => ledger.compareAndSwapPrepared(
        1,
        prev => ({ revision: prev.revision + 1, value: 'staged-fail-v2' }),
        () => { prepareCalledOnStageEnospc = true },
      ),
      { code: 'ENOSPC' },
    )
  } finally {
    spyWrite.mock.restore()
    spyOpen.mock.restore()
  }
  assert.equal(prepareCalledOnStageEnospc, false, 'prepare() MUST NOT run when .transaction-graph-*.tmp staging hits ENOSPC')
  assert.equal(ledger.inspect().presence.state, 'READY')
  assert.equal(ledger.inspect().presence.witnessChecksum, rev1WitnessChecksum)
  assert.deepEqual(ledger.read(), rev1)
  assert.equal(
    fs.readdirSync(ws.directory).some(name => name.startsWith('.transaction-graph-') && name.endsWith('.tmp')),
    false,
    'zero orphan .transaction-graph-*.tmp files after staging ENOSPC',
  )

  // (b) ENOSPC while staging `.workflow-ledgers-*.tmp` on rev 0 -> rev 1:
  //     prepare() MUST NOT run, zero witness written, NEVER_CREATED!
  const ledgerNew = adapter.openLedger({ ...genericLedgerOptions, fileName: 'manifest-stage-fail.json' })
  let prepareCalledOnManifestStage = false
  let stagedManifestFd = null
  const spyOpenM = t.mock.method(fs, 'openSync', (p, flags, mode) => {
    const fd = origOpen(p, flags, mode)
    if (path.basename(String(p)).startsWith('.workflow-ledgers-') && String(p).endsWith('.tmp')) {
      stagedManifestFd = fd
    }
    return fd
  })
  const spyWriteM = t.mock.method(fs, 'writeFileSync', (target, data, ...rest) => {
    if (stagedManifestFd !== null && target === stagedManifestFd) {
      stagedManifestFd = null
      throw Object.assign(new Error('ENOSPC: staging manifest tmp'), { code: 'ENOSPC' })
    }
    return origWriteFile(target, data, ...rest)
  })
  try {
    assert.throws(
      () => ledgerNew.compareAndSwapPrepared(
        0,
        () => ({ revision: 1, value: 'never-prepared' }),
        () => { prepareCalledOnManifestStage = true },
      ),
      { code: 'ENOSPC' },
    )
  } finally {
    spyWriteM.mock.restore()
    spyOpenM.mock.restore()
  }
  assert.equal(prepareCalledOnManifestStage, false, 'prepare() MUST NOT run when .workflow-ledgers-*.tmp staging hits ENOSPC')
  assert.equal(ledgerNew.inspect().presence.state, 'NEVER_CREATED')
  assert.equal(
    fs.readdirSync(ws.directory).some(name => name.startsWith('.workflow-ledgers-') && name.endsWith('.tmp')),
    false,
  )

  // (c) Deterministic pre-publish failure AFTER prepare() on rev 1 -> rev 2
  //     (atomicRename of `ledger-upd.json` throws ENOSPC after PREPARED witness written):
  //     onPrePublishAbort MUST restore `this.witness` back to verified rev-1 COMMITTED state!
  let prepareRanBeforeRenameFail = false
  const origRename = fs.renameSync
  const spyRename = t.mock.method(fs, 'renameSync', (from, to) => {
    if (path.basename(String(to)) === 'ledger-upd.json') {
      throw Object.assign(new Error('ENOSPC: rename rev 2 target'), { code: 'ENOSPC' })
    }
    return origRename(from, to)
  })
  try {
    assert.throws(
      () => ledger.compareAndSwapPrepared(
        1,
        prev => ({ revision: prev.revision + 1, value: 'rename-fail-v2' }),
        () => { prepareRanBeforeRenameFail = true },
      ),
      { code: 'ENOSPC' },
    )
  } finally {
    spyRename.mock.restore()
  }
  assert.equal(prepareRanBeforeRenameFail, true)
  const afterAbort = ledger.inspect()
  assert.equal(afterAbort.presence.state, 'READY', 'committed rev-1 ledger MUST NOT be stranded in COMMIT_REQUIRES_RECONCILIATION')
  assert.equal(afterAbort.presence.witnessChecksum, rev1WitnessChecksum, 'witness MUST be restored to prior verified rev-1 COMMITTED witness')
  assert.deepEqual(ledger.read(), rev1)

  // Subsequent retry rev 1 -> rev 2 succeeds cleanly!
  const rev2 = ledger.compareAndSwap(1, prev => ({ revision: prev.revision + 1, value: 'recovered-v2' }))
  assert.equal(rev2.revision, 2)
  assert.equal(ledger.inspect().presence.state, 'READY')
  assert.deepEqual(ledger.read(), rev2)
})

// =============================================================================
// 2. [DSH R10 P1 #2] Surviving pre-R9 named witness (sample.json without
//    scope.json) must NOT return NEVER_CREATED in SQLite mode
// =============================================================================

test('[DSH R10 P1 #2] SQLite openLedger fails closed with WORKFLOW_STORAGE_FORMAT_CONFLICT when surviving pre-R9 named files witness exists (including legacy Windows bindings)', async t => {
  const ws = createTempWorkspace(t, 'opencode-pre-r8-p1-2-')

  // Seed a surviving pre-R9 named witness for `sample.json` WITHOUT `scope.json`
  // (simulating wiped workflow directory where only external files witness survived!).
  const sampleBinding = witnessBinding(ws.storageRoot, ws.directory, 'sample.json')
  const sampleWitnessDir = path.join(ws.storageRoot, '.opencode', 'workflow-witnesses-v1', sampleBinding)
  fs.mkdirSync(sampleWitnessDir, { recursive: true, mode: 0o700 })
  const doc1 = { revision: 1, value: 'pre-r9-sample-state' }
  fs.writeFileSync(
    path.join(sampleWitnessDir, 'witness.json'),
    JSON.stringify(sealWitness({
      revision: 2,
      binding: sampleBinding,
      digestVersion: 2,
      phase: 'COMMITTED',
      committed: doc1,
      candidateChecksum: digest(doc1),
    })) + '\n',
    { mode: 0o600 },
  )
  assert.equal(fs.existsSync(path.join(sampleWitnessDir, 'scope.json')), false)

  // Auto-open on wiped dir opens SQLite because scope.json & sample.json are absent
  const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'auto' })
  t.after(async () => { try { await adapter.close() } catch {} })
  assert.notEqual(adapter._storage, null)

  // Opening `sample.json` in SQLite mode MUST fail closed with WORKFLOW_STORAGE_FORMAT_CONFLICT (NEVER NEVER_CREATED!)
  assert.throws(
    () => adapter.openLedger({ ...genericLedgerOptions, fileName: 'sample.json' }),
    { code: 'WORKFLOW_STORAGE_FORMAT_CONFLICT' },
  )

  // Unrelated named ledger `other.json` (no surviving files witness) opens cleanly!
  const other = adapter.openLedger({ ...genericLedgerOptions, fileName: 'other.json' })
  assert.equal(other.inspect().presence.state, 'NEVER_CREATED')
  other.compareAndSwap(0, () => ({ revision: 1, value: 'other-sqlite-v1' }))
  other.close()

  // Sibling session directory with the same fileName `sample.json` is NEVER blocked!
  const siblingDir = path.join(ws.storageRoot, '.opencode', 'workflows', 'wf-sibling')
  fs.mkdirSync(siblingDir, { recursive: true })
  const siblingAdapter = createOpencodeStorageAdapter({
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: siblingDir,
    storageFormat: 'sqlite',
  })
  t.after(async () => { try { await siblingAdapter.close() } catch {} })
  const siblingSample = siblingAdapter.openLedger({ ...genericLedgerOptions, fileName: 'sample.json' })
  assert.equal(siblingSample.inspect().presence.state, 'NEVER_CREATED')
  siblingSample.close()

  // Legacy Windows witness binding for `win-sample.json` (case-insensitive parent `winRoot` under platform: 'win32')
  const winBase = mkTempDir(t, 'opencode-pre-r8-p1-2-win-')
  const winRoot = path.join(winBase, 'WinProject')
  const winDir = path.join(winRoot, 'SessionOne')
  fs.mkdirSync(winDir, { recursive: true })
  const origLstatWin = fs.lstatSync
  const origReaddirWin = fs.readdirSync
  t.mock.method(fs, 'lstatSync', (p, opts) => {
    const s = String(p)
    if (path.dirname(s) === winRoot) {
      try {
        const direct = origLstatWin(p, opts)
        if (direct !== undefined) return direct
      } catch (err) {
        if (err?.code !== 'ENOENT') throw err
      }
      const wanted = path.basename(s).toLowerCase()
      const hit = origReaddirWin(winRoot).find(e => e.toLowerCase() === wanted)
      if (hit) return origLstatWin(path.join(winRoot, hit), opts)
    }
    return origLstatWin(p, opts)
  })
  const legacyWinBinding = legacyWitnessBinding(winRoot, path.join(winRoot, 'SESSIONONE'), 'win-sample.json')
  const legacyWinDir = path.join(winRoot, '.opencode', 'workflow-witnesses-v1', legacyWinBinding)
  fs.mkdirSync(legacyWinDir, { recursive: true, mode: 0o700 })
  fs.writeFileSync(
    path.join(legacyWinDir, 'witness.json'),
    JSON.stringify(sealWitness({
      revision: 2,
      binding: legacyWinBinding,
      digestVersion: 2,
      phase: 'COMMITTED',
      committed: doc1,
      candidateChecksum: digest(doc1),
    })) + '\n',
    { mode: 0o600 },
  )
  const winAdapter = createOpencodeStorageAdapter(
    { projectRoot: winRoot, storageRoot: winRoot, directory: winDir, storageFormat: 'sqlite' },
    { platform: 'win32' },
  )
  t.after(async () => { try { await winAdapter.close() } catch {} })
  assert.throws(
    () => winAdapter.openLedger({ ...genericLedgerOptions, fileName: 'win-sample.json' }),
    { code: 'WORKFLOW_STORAGE_FORMAT_CONFLICT' },
  )
})

// =============================================================================
// 3. [DSH R10 P1 #3] Scan-order-independent legacy witness conflict detection
// =============================================================================

test('[DSH R10 P1 #3] legacy witness conflict detection checks ALL valid witnesses at maxGraphRev & maxTargetRev regardless of scan order or witness revision skew', t => {
  const base = mkTempDir(t, 'opencode-pre-r8-p1-3-')
  const mixedRoot = path.join(base, 'MixedRoot')
  const mixedDir = path.join(mixedRoot, 'WorkDir')
  fs.mkdirSync(mixedDir, { recursive: true })

  // OC R8 #1: Case-folded legacy Windows aliases require a case-insensitive parent dir.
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
  const alias1 = legacyWitnessBinding(mixedRoot, mixedDir, 'dynamic-context.json')
  const alias2 = legacyWitnessBinding(mixedRoot, path.join(mixedRoot, 'WORKDIR'), 'dynamic-context.json')
  assert.notEqual(alias1, store.binding)
  assert.notEqual(alias2, store.binding)
  assert.notEqual(alias1, alias2)

  const witnessBase = path.join(mixedRoot, '.opencode', 'workflow-witnesses-v1')
  const dir1 = path.join(witnessBase, alias1)
  const dir2 = path.join(witnessBase, alias2)
  fs.mkdirSync(dir1, { recursive: true, mode: 0o700 })
  fs.mkdirSync(dir2, { recursive: true, mode: 0o700 })

  const doc1 = { revision: 1, value: 'base-v1' }
  const doc2A = { revision: 2, value: 'fork-A-v2' }
  const doc2B = { revision: 2, value: 'fork-B-v2' }
  const doc3 = { revision: 3, value: 'next-v3' }

  // (a) Conflicting COMMITTED snapshots BOTH at maxGraphRev = 2, with DIFFERENT
  //     witness revisions (witness rev 4 vs witness rev 6) -> MUST report
  //     GRAPH_WITNESS_CONFLICT in BOTH scan orders!
  for (const [firstDoc, firstWRev, secondDoc, secondWRev] of [
    [doc2A, 4, doc2B, 6],
    [doc2B, 6, doc2A, 4],
  ]) {
    fs.writeFileSync(path.join(dir1, 'witness.json'), JSON.stringify(sealWitness({
      revision: firstWRev,
      binding: alias1,
      digestVersion: 2,
      phase: 'COMMITTED',
      committed: firstDoc,
      candidateChecksum: digest(firstDoc),
    })) + '\n', { mode: 0o600 })
    fs.writeFileSync(path.join(dir2, 'witness.json'), JSON.stringify(sealWitness({
      revision: secondWRev,
      binding: alias2,
      digestVersion: 2,
      phase: 'COMMITTED',
      committed: secondDoc,
      candidateChecksum: digest(secondDoc),
    })) + '\n', { mode: 0o600 })
    const inspected = makeStore().inspect()
    assert.equal(inspected.presence.state, 'GRAPH_WITNESS_CONFLICT')
    assert.equal(inspected.presence.code, 'GRAPH_WITNESS_CONFLICT')
  }

  // (b) COMMITTED(doc2A, rev 4) vs PREPARED(committed: doc2B, candidate: doc3, rev 5):
  //     conflicting committed snapshots at maxGraphRev = 2 -> GRAPH_WITNESS_CONFLICT in BOTH orders!
  for (const flip of [false, true]) {
    const wA = sealWitness({
      revision: 4,
      binding: flip ? alias2 : alias1,
      digestVersion: 2,
      phase: 'COMMITTED',
      committed: doc2A,
      candidateChecksum: digest(doc2A),
    })
    const wB = sealWitness({
      revision: 5,
      binding: flip ? alias1 : alias2,
      digestVersion: 2,
      phase: 'PREPARED',
      committed: doc2B,
      candidateChecksum: digest(doc3),
    })
    fs.writeFileSync(path.join(flip ? dir2 : dir1, 'witness.json'), JSON.stringify(wA) + '\n', { mode: 0o600 })
    fs.writeFileSync(path.join(flip ? dir1 : dir2, 'witness.json'), JSON.stringify(wB) + '\n', { mode: 0o600 })
    assert.equal(makeStore().inspect().presence.state, 'GRAPH_WITNESS_CONFLICT')
  }

  // (c) PREPARED targeting doc2A (rev 3, committed: doc1) vs COMMITTED doc2B (rev 4):
  //     both target graph rev 2 with distinct digests -> GRAPH_WITNESS_CONFLICT in BOTH orders!
  for (const flip of [false, true]) {
    const wPrep = sealWitness({
      revision: 3,
      binding: flip ? alias2 : alias1,
      digestVersion: 2,
      phase: 'PREPARED',
      committed: doc1,
      candidateChecksum: digest(doc2A),
    })
    const wComm = sealWitness({
      revision: 4,
      binding: flip ? alias1 : alias2,
      digestVersion: 2,
      phase: 'COMMITTED',
      committed: doc2B,
      candidateChecksum: digest(doc2B),
    })
    fs.writeFileSync(path.join(flip ? dir2 : dir1, 'witness.json'), JSON.stringify(wPrep) + '\n', { mode: 0o600 })
    fs.writeFileSync(path.join(flip ? dir1 : dir2, 'witness.json'), JSON.stringify(wComm) + '\n', { mode: 0o600 })
    assert.equal(makeStore().inspect().presence.state, 'GRAPH_WITNESS_CONFLICT')
  }

  // (d) Non-conflicting PREPARED targeting doc2A (rev 3) vs COMMITTED doc2A (rev 4):
  //     same semantic target digest -> selects COMMITTED doc2A in BOTH orders!
  for (const flip of [false, true]) {
    const wPrep = sealWitness({
      revision: 3,
      binding: flip ? alias2 : alias1,
      digestVersion: 2,
      phase: 'PREPARED',
      committed: doc1,
      candidateChecksum: digest(doc2A),
    })
    const wComm = sealWitness({
      revision: 4,
      binding: flip ? alias1 : alias2,
      digestVersion: 2,
      phase: 'COMMITTED',
      committed: doc2A,
      candidateChecksum: digest(doc2A),
    })
    fs.writeFileSync(path.join(flip ? dir2 : dir1, 'witness.json'), JSON.stringify(wPrep) + '\n', { mode: 0o600 })
    fs.writeFileSync(path.join(flip ? dir1 : dir2, 'witness.json'), JSON.stringify(wComm) + '\n', { mode: 0o600 })
    const plan = makeStore().recoveryPlan()
    assert.equal(plan.canRestore, true)
    assert.equal(plan.restoreRevision, 2)
    assert.equal(plan.expectedWitnessChecksum, wComm.checksum)
  }
})

// =============================================================================
// 4. [DSH R10 P2 #7] Preserve hard-link inode identity (nlink === 2) during
//    Phase 3 blob rollback
// =============================================================================

test('[DSH R10 P2 #7] Phase 3 blob rollback preserves shared hard-link inode identity (nlink === 2) for partial and full link mutation', t => {
  if (process.platform === 'win32') return
  const dir = mkTempDir(t, 'opencode-pre-r8-p2-7-')
  const blobs = createOpencodeBlobStore({ directory: dir }, null)

  // (a) Single link mutated while sibling survives on disk -> restores original (dev, ino) & nlink === 2!
  const pathA = path.join(dir, 'link-a.txt')
  const pathB = path.join(dir, 'link-b.txt')
  fs.writeFileSync(pathA, 'HARDLINK-ORIGINAL', { mode: 0o640 })
  fs.chmodSync(pathA, 0o640)
  fs.linkSync(pathA, pathB)
  const origStatA = fs.lstatSync(pathA, { bigint: true })
  assert.equal(origStatA.nlink, 2n)

  assert.throws(() => {
    blobs.tx(() => {
      blobs.writeBytes('link-a.txt', Buffer.from('OVERWRITTEN-A'))
      throw new Error('ABORT_PARTIAL_HARDLINK')
    })
  }, /ABORT_PARTIAL_HARDLINK/)

  const afterA1 = fs.lstatSync(pathA, { bigint: true })
  const afterB1 = fs.lstatSync(pathB, { bigint: true })
  assert.equal(afterA1.dev, origStatA.dev)
  assert.equal(afterA1.ino, origStatA.ino, 'must relink to surviving original inode!')
  assert.equal(afterA1.ino, afterB1.ino)
  assert.equal(afterA1.nlink, 2n)
  assert.equal(afterB1.nlink, 2n)
  assert.equal(Number(afterA1.mode & 0o7777n), 0o640)
  assert.equal(blobs.readText('link-a.txt'), 'HARDLINK-ORIGINAL')

  // (b) ALL links in the group mutated sequentially (overwrite `link-a.txt` + delete `link-b.txt`,
  //     where 2nd link's live nlink dropped to 1n!) -> restores shared inode & nlink === 2 & exact mode!
  assert.throws(() => {
    blobs.tx(() => {
      blobs.writeBytes('link-a.txt', Buffer.from('NEW-A'))
      blobs.delete('link-b.txt')
      throw new Error('ABORT_ALL_HARDLINKS')
    })
  }, /ABORT_ALL_HARDLINKS/)

  const afterA2 = fs.lstatSync(pathA, { bigint: true })
  const afterB2 = fs.lstatSync(pathB, { bigint: true })
  assert.equal(afterA2.dev, afterB2.dev)
  assert.equal(afterA2.ino, afterB2.ino, 'both restored siblings MUST share the same inode!')
  assert.equal(afterA2.nlink, 2n)
  assert.equal(afterB2.nlink, 2n)
  assert.equal(Number(afterA2.mode & 0o7777n), 0o640)
  assert.equal(blobs.readText('link-a.txt'), 'HARDLINK-ORIGINAL')
  assert.equal(blobs.readText('link-b.txt'), 'HARDLINK-ORIGINAL')

  // (c) Case-sensitive hard-linked pair `report` & `REPORT` both deleted & rolled back -> shared inode & nlink === 2!
  const pLower = path.join(dir, 'report')
  const pUpper = path.join(dir, 'REPORT')
  fs.writeFileSync(pLower, 'SHARED-CASE-HL', { mode: 0o600 })
  fs.linkSync(pLower, pUpper)
  assert.throws(() => {
    blobs.tx(() => {
      blobs.delete('report')
      blobs.delete('REPORT')
      throw new Error('ABORT_CASE_HL')
    })
  }, /ABORT_CASE_HL/)
  const stL = fs.lstatSync(pLower, { bigint: true })
  const stU = fs.lstatSync(pUpper, { bigint: true })
  assert.equal(stL.ino, stU.ino)
  assert.equal(stL.nlink, 2n)
  assert.equal(blobs.readText('report'), 'SHARED-CASE-HL')
  assert.equal(blobs.readText('REPORT'), 'SHARED-CASE-HL')
})

// =============================================================================
// 5. [DSH R10 P2 #8] Roll back .workflow-ledgers.json on post-rename
//    syncDirectory EIO
// =============================================================================

test('[DSH R10 P2 #8] post-rename syncDirectory EIO after .workflow-ledgers.json rename rolls back manifest cleanly without leaving public name reserved', { skip: process.platform === 'win32' ? 'POSIX directory fsync (syncDirectory) is a documented no-op on Win32 (MoveFileExW WRITE_THROUGH)' : false }, async t => {
  const ws = createTempWorkspace(t, 'opencode-pre-r8-p2-8-')
  const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(async () => { try { await adapter.close() } catch {} })

  const ledger = adapter.openLedger({ ...genericLedgerOptions, fileName: 'sync-eio-ledger.json' })
  const origRename = fs.renameSync
  const origFsync = fs.fsyncSync
  let manifestJustRenamed = false
  let injectedEio = false

  const spyRename = t.mock.method(fs, 'renameSync', (from, to) => {
    const res = origRename(from, to)
    if (!injectedEio && path.basename(String(to)) === '.workflow-ledgers.json') {
      manifestJustRenamed = true
    }
    return res
  })
  const spyFsync = t.mock.method(fs, 'fsyncSync', fd => {
    if (manifestJustRenamed && !injectedEio) {
      manifestJustRenamed = false
      injectedEio = true
      throw Object.assign(new Error('EIO: syncDirectory after manifest rename'), { code: 'EIO' })
    }
    return origFsync(fd)
  })
  try {
    assert.throws(
      () => ledger.compareAndSwap(0, () => ({ revision: 1, value: 'aborted-on-sync-eio' })),
      { code: 'EIO' },
    )
  } finally {
    spyFsync.mock.restore()
    spyRename.mock.restore()
  }

  assert.equal(injectedEio, true)
  assert.equal(fs.existsSync(path.join(ws.directory, '.workflow-ledgers.json')), false, '.workflow-ledgers.json MUST be rolled back')
  assert.equal(fs.existsSync(path.join(ws.directory, 'sync-eio-ledger.json')), false)
  assert.equal(
    isReservedLedgerFile(ws.directory, 'sync-eio-ledger.json', { storageRoot: ws.storageRoot, projectRoot: ws.projectRoot }),
    false,
    'public name MUST NOT remain reserved after post-rename syncDirectory EIO',
  )
  assert.equal(ledger.inspect().presence.state, 'NEVER_CREATED')
  // Store remains completely healthy and retry succeeds!
  const committed = ledger.compareAndSwap(0, () => ({ revision: 1, value: 'retry-ok' }))
  assert.equal(committed.revision, 1)
  assert.equal(ledger.inspect().presence.state, 'READY')
})

// =============================================================================
// 6. [DSH R10 P2 #9] Calling adapter.close() during journal.tx() must remain
//    retryable
// =============================================================================

test('[DSH R10 P2 #9] calling adapter.close() during journal.tx() rejects cleanly and remains retryable after tx completes (both files and sqlite modes)', async t => {
  for (const mode of ['files', 'sqlite']) {
    const ws = createTempWorkspace(t, `opencode-pre-r8-p2-9-${mode}-`)
    const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: mode })
    const journal = adapter.openJournal()

    let closeDuringTxPromise = null
    journal.tx(() => {
      journal.setOwner('scope-tx', 'owner-1', 1)
      closeDuringTxPromise = adapter.close()
      // Active transaction MUST still complete cleanly!
      journal.setOwner('scope-tx', 'owner-2', 2)
    })

    await assert.rejects(closeDuringTxPromise, { code: 'FLOW_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    // Journal is still open & committed cleanly
    assert.equal(journal.getOwner('scope-tx')?.owner, 'owner-2')

    // Retrying adapter.close() after journal.tx() finishes MUST succeed cleanly!
    await adapter.close()

    // Journal MUST now be closed and reject all ops!
    assert.throws(() => journal.getOwner('scope-tx'), { code: 'FLOW_JOURNAL_CLOSED' })
    // Idempotent repeat close resolves cleanly
    await adapter.close()
  }
})

// =============================================================================
// 7. [DSH R10 P2 #14] Canonical Windows path casing for Host Protocol v1
//    storage.identity()
// =============================================================================

test('[DSH R10 P2 #14] storage.identity() canonicalizes Windows path casing while keeping POSIX paths exact', t => {
  const mkWinAdapter = (root, dir) => createOpencodeStorageAdapter(
    { projectRoot: root, storageRoot: root, directory: dir, storageFormat: 'files' },
    { platform: 'win32', storage: null },
  )

  const idA = mkWinAdapter('C:\\Data', 'C:\\Data\\work').identity()
  const idB = mkWinAdapter('c:\\data', 'c:\\data\\work').identity()
  const idC = mkWinAdapter('C:/Data', 'C:/Data/WORK').identity()
  const idD = mkWinAdapter('\\\\?\\C:\\Data', '\\\\?\\C:\\Data\\work').identity()

  assert.equal(idA, idB, 'C:\\Data\\work and c:\\data\\work MUST yield identical storage.identity()')
  assert.equal(idA, idC)
  assert.equal(idA, idD)
  const wfIdA = `workflow_${digest(idA).slice(0, 40)}`
  const wfIdB = `workflow_${digest(idB).slice(0, 40)}`
  assert.equal(wfIdA, wfIdB)

  // Case-sensitive POSIX (linux) preserves exact path casing for non-existent paths.
  // (On real darwin, '/' probes host APFS case-sensitivity.)
  for (const posixPlatform of ['linux']) {
    const p1 = createOpencodeStorageAdapter(
      { projectRoot: '/Data', storageRoot: '/Data', directory: '/Data/Work', storageFormat: 'files' },
      { platform: posixPlatform, storage: null },
    ).identity()
    const p2 = createOpencodeStorageAdapter(
      { projectRoot: '/Data', storageRoot: '/Data', directory: '/Data/work', storageFormat: 'files' },
      { platform: posixPlatform, storage: null },
    ).identity()
    assert.notEqual(p1, p2, `POSIX (${posixPlatform}) MUST keep /Data/Work and /Data/work distinct`)
  }
})

// =============================================================================
// 8. [Pi R7 P1 #1] Empty files open stamps .workflow-format-v1 & FileGraphStore
//    rejects workflow.sqlite
// =============================================================================

test('[Pi R7 P1 #1] writable empty files open stamps .workflow-format-v1 (without freezing .workflow-storage-v1), blocks split sqlite open, and FileGraphStore.#commit rejects workflow.sqlite', async t => {
  const ws = createTempWorkspace(t, 'opencode-pre-r8-pi-r7-1-')

  // Open empty dir in files mode -> stamps `.workflow-format-v1`, does NOT write `.workflow-storage-v1`!
  const filesAdapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(async () => { try { await filesAdapter.close() } catch {} })
  assert.equal(filesAdapter._storage, null)
  assert.equal(fs.existsSync(path.join(ws.directory, '.workflow-format-v1')), true)
  assert.equal(fs.existsSync(path.join(ws.directory, '.workflow-storage-v1')), false)
  assert.equal(hasFrozenWorkflow({ directory: ws.directory }, null), false)

  // `.workflow-format-v1` is reserved & completely hidden from blobs API
  assert.deepEqual(filesAdapter.blobs.list(''), [])
  assert.throws(() => filesAdapter.blobs.readBytes('.workflow-format-v1'), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
  assert.throws(() => filesAdapter.blobs.writeBytes('.workflow-format-v1', Buffer.from('x')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
  assert.throws(() => filesAdapter.blobs.delete('.workflow-format-v1'), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })

  // Subsequent `auto` open selects `files` (never creates workflow.sqlite!)
  const autoAdapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'auto' })
  t.after(async () => { try { await autoAdapter.close() } catch {} })
  assert.equal(autoAdapter._storage, null)
  assert.equal(fs.existsSync(path.join(ws.directory, 'workflow.sqlite')), false)

  // Explicit `sqlite` open fails closed with WORKFLOW_STORAGE_FORMAT_CONFLICT!
  assert.throws(
    () => createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite' }),
    { code: 'WORKFLOW_STORAGE_FORMAT_CONFLICT' },
  )

  // FileGraphStore.#commit ALSO fails closed with WORKFLOW_STORAGE_FORMAT_CONFLICT if workflow.sqlite exists!
  const splitDir = path.join(ws.projectRoot, '.opencode', 'workflows', 'wf-split')
  fs.mkdirSync(splitDir, { recursive: true })
  const rawStore = new FileGraphStore({
    projectRoot: ws.storageRoot,
    directory: splitDir,
    fileName: 'dynamic-context.json',
    validator: genericLedgerOptions.validate,
    updateValidator: genericLedgerOptions.validateUpdate,
  })
  fs.writeFileSync(path.join(splitDir, 'workflow.sqlite'), 'stub-sqlite', { mode: 0o600 })
  assert.throws(
    () => rawStore.compareAndSwap(0, () => ({ revision: 1, value: 'split-brain' })),
    { code: 'WORKFLOW_STORAGE_FORMAT_CONFLICT' },
  )
  assert.equal(fs.existsSync(path.join(splitDir, 'dynamic-context.json')), false)
})

// =============================================================================
// 9. [Pi R7 P1 #2] Case-sensitive Windows session dirs (Jobs vs jobs) stay
//    distinct in storePathKey AND instances registry (dev, ino)
// =============================================================================

test('[Pi R7 P1 #2] storePathKey preserves case inside existing case-sensitive Windows parent dirs and instances keys/validates by both canonical key and (dev, ino)', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem, POSIX umask, or uninitialized koffi mock (covered on ubuntu-latest & macos-latest)' : false }, t => {
  const base = mkTempDir(t, 'opencode-pre-r8-pi-r7-2-')
  const storageRoot = path.join(base, 'WinCaseSensRoot')
  const jobsUpper = path.join(storageRoot, 'Jobs')
  const jobsLower = path.join(storageRoot, 'jobs')
  fs.mkdirSync(jobsUpper, { recursive: true, mode: 0o700 })
  fs.mkdirSync(jobsLower, { recursive: true, mode: 0o700 })

  const stUpper = fs.lstatSync(jobsUpper, { bigint: true })
  const stLower = fs.lstatSync(jobsLower, { bigint: true })
  assert.notEqual(stUpper.ino, stLower.ino, 'precondition: Jobs and jobs are two distinct inodes')

  // Under platform: 'win32', existing CS parent `WinCaseSensRoot` preserves `Jobs` vs `jobs`!
  const keyUpper = storePathKey(jobsUpper, 'win32')
  const keyLower = storePathKey(jobsLower, 'win32')
  assert.notEqual(keyUpper, keyLower, 'CS parent directory MUST keep Jobs and jobs distinct on win32')

  // Open BOTH SQLite stores simultaneously under platform: 'win32' — MUST NOT alias in `instances`!
  const hUpper = openWorkflowStorage({
    projectRoot: storageRoot,
    storageRoot,
    directory: jobsUpper,
    storageFormat: 'sqlite',
    platform: 'win32',
  })
  const hLower = openWorkflowStorage({
    projectRoot: storageRoot,
    storageRoot,
    directory: jobsLower,
    storageFormat: 'sqlite',
    platform: 'win32',
  })
  t.after(() => {
    try { hUpper.close() } catch {}
    try { hLower.close() } catch {}
  })
  assert.notEqual(hUpper, hLower)
  assert.notEqual(hUpper.db, hLower.db)
  assert.notEqual(hUpper.binding, hLower.binding)
  assert.equal(hUpper.dirIno, stUpper.ino)
  assert.equal(hLower.dirIno, stLower.ino)

  hUpper.db.put('tag.txt', Buffer.from('UPPER-JOBS'), { publicBlob: true })
  hLower.db.put('tag.txt', Buffer.from('lower-jobs'), { publicBlob: true })
  assert.equal(hUpper.db.read('tag.txt').toString('utf8'), 'UPPER-JOBS')
  assert.equal(hLower.db.read('tag.txt').toString('utf8'), 'lower-jobs')

  // workflowLocation resolves each path to its exact own DB!
  const locUpper = workflowLocation(path.join(jobsUpper, 'tag.txt'))
  const locLower = workflowLocation(path.join(jobsLower, 'tag.txt'))
  assert.equal(locUpper?.db, hUpper.db)
  assert.equal(locLower?.db, hLower.db)

  // Simulated Windows drive path `C:\WinCS\Jobs` (ino 3) vs `C:\WinCS\jobs` (ino 11):
  // `C:\WinCS` is case-sensitive -> storePathKey keeps `Jobs` vs `jobs` distinct,
  // while abstract `C:\Data\work` vs `c:\data\work` still canonicalize identically!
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
    if (s.toLowerCase() === 'c:\\wincs') return mkDirStat(2n) // C:\ itself is case-insensitive!
    if (s === 'C:\\WinCS\\Jobs') return mkDirStat(3n)
    if (s === 'C:\\WinCS\\jobs') return mkDirStat(11n)
    return origLstat(p, opts)
  })
  const spyReaddir = t.mock.method(fs, 'readdirSync', (p, opts) => {
    const s = String(p)
    if (s === 'C:\\' || s === 'c:\\') return ['WinCS']
    if (s === 'C:\\WinCS' || s === 'c:\\WinCS' || s === 'c:\\wincs') return ['Jobs', 'jobs']
    return origReaddir(p, opts)
  })
  try {
    const winCsJobs = storePathKey('C:\\WinCS\\Jobs', 'win32')
    const winCsLower = storePathKey('C:\\WinCS\\jobs', 'win32')
    assert.notEqual(winCsJobs, winCsLower, 'C:\\WinCS\\Jobs (ino 3) and C:\\WinCS\\jobs (ino 11) MUST NOT collide')
    assert.equal(winCsJobs, 'c:\\wincs\\Jobs')
    assert.equal(winCsLower, 'c:\\wincs\\jobs')
  } finally {
    spyReaddir.mock.restore()
    spyLstat.mock.restore()
  }
})

// =============================================================================
// 10. [Pi R7 P1 #3] Restore .blobs-tx.epoch on beginBlobsTxEpoch syncDirectory ENOSPC
// =============================================================================

test('[Pi R7 P1 #3] beginBlobsTxEpoch restores .blobs-tx.epoch on post-rename syncDirectory ENOSPC (unlinks if first, restores prevEven otherwise)', { skip: process.platform === 'win32' ? 'POSIX directory fsync (syncDirectory) is a documented no-op on Win32 (MoveFileExW WRITE_THROUGH)' : false }, t => {
  // (a) First-ever epoch: syncDirectory ENOSPC (and even subsequent writes failing ENOSPC!) -> unlinks .blobs-tx.epoch!
  const dir1 = mkTempDir(t, 'opencode-pre-r8-pi-r7-3a-')
  const origRename = fs.renameSync
  const origFsync = fs.fsyncSync
  const origOpen = fs.openSync
  let epochRenamed = false
  let failAllNewOpens = false

  const spyRename1 = t.mock.method(fs, 'renameSync', (from, to) => {
    const res = origRename(from, to)
    if (path.basename(String(to)) === '.blobs-tx.epoch') {
      epochRenamed = true
    }
    return res
  })
  const spyFsync1 = t.mock.method(fs, 'fsyncSync', fd => {
    if (epochRenamed) {
      epochRenamed = false
      failAllNewOpens = true
      throw Object.assign(new Error('ENOSPC: syncDirectory after odd epoch rename'), { code: 'ENOSPC' })
    }
    return origFsync(fd)
  })
  const spyOpen1 = t.mock.method(fs, 'openSync', (p, flags, mode) => {
    if (failAllNewOpens && path.basename(String(p)).startsWith('.blobs-tx.epoch-')) {
      throw Object.assign(new Error('ENOSPC: disk still full during restore'), { code: 'ENOSPC' })
    }
    return origOpen(p, flags, mode)
  })
  try {
    assert.throws(() => beginBlobsTxEpoch(dir1), { code: 'ENOSPC' })
  } finally {
    spyOpen1.mock.restore()
    spyFsync1.mock.restore()
    spyRename1.mock.restore()
  }
  const ep1 = readBlobsTxEpoch(dir1)
  assert.equal(ep1.present, false, 'first-ever epoch MUST be unlinked on post-rename syncDirectory ENOSPC')
  assert.equal(ep1.seq, 0)

  // (b) Subsequent epoch (prev.seq === 2): syncDirectory ENOSPC -> restores prevEven (seq === 2 & same txId)!
  const dir2 = mkTempDir(t, 'opencode-pre-r8-pi-r7-3b-')
  const firstEpoch = beginBlobsTxEpoch(dir2)
  firstEpoch.finish()
  const prevState = readBlobsTxEpoch(dir2)
  assert.equal(prevState.seq, 2)

  let renamed2 = false
  let threw2 = false
  const spyRename2 = t.mock.method(fs, 'renameSync', (from, to) => {
    const res = origRename(from, to)
    if (!threw2 && path.basename(String(to)) === '.blobs-tx.epoch') {
      renamed2 = true
    }
    return res
  })
  const spyFsync2 = t.mock.method(fs, 'fsyncSync', fd => {
    if (renamed2 && !threw2) {
      renamed2 = false
      threw2 = true
      throw Object.assign(new Error('ENOSPC: syncDirectory on 2nd beginBlobsTxEpoch'), { code: 'ENOSPC' })
    }
    return origFsync(fd)
  })
  try {
    assert.throws(() => beginBlobsTxEpoch(dir2), { code: 'ENOSPC' })
  } finally {
    spyFsync2.mock.restore()
    spyRename2.mock.restore()
  }
  const restored = readBlobsTxEpoch(dir2)
  assert.equal(restored.present, true)
  assert.equal(restored.seq, 2, 'must restore exact prevEven seq 2!')
  assert.equal(restored.txId, prevState.txId)
})

// =============================================================================
// 11. [Pi R7 P1 #4] Outer tx fails closed after nested rollback failure
// =============================================================================

test('[Pi R7 P1 #4] caught nested tx() rollback failure poisons outer tx so subsequent ops and outer commit throw WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION', t => {
  const dir = mkTempDir(t, 'opencode-pre-r8-pi-r7-4-')
  const blobs = createOpencodeBlobStore({ directory: dir }, null)
  blobs.writeBytes('outer.txt', Buffer.from('v0'))

  const origUnlink = fs.unlinkSync
  const innerPath = path.resolve(path.join(dir, 'inner-orphan.txt'))
  let injectedRollbackEio = false
  const spyUnlink = t.mock.method(fs, 'unlinkSync', p => {
    if (!injectedRollbackEio && path.resolve(String(p)) === innerPath) {
      injectedRollbackEio = true
      throw Object.assign(new Error('EIO: nested rollback unlink failed'), { code: 'EIO' })
    }
    return origUnlink(p)
  })

  let caughtInner = null
  let opAfterInnerCode = null
  try {
    assert.throws(() => {
      blobs.tx(() => {
        blobs.writeBytes('outer.txt', Buffer.from('outer-v1'))
        try {
          blobs.tx(() => {
            blobs.writeBytes('inner-orphan.txt', Buffer.from('bad'))
            throw new Error('INNER_ABORT')
          })
        } catch (err) {
          caughtInner = err
        }
        // Subsequent ops inside outer tx MUST immediately throw WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION!
        try {
          blobs.writeBytes('after.txt', Buffer.from('should-fail'))
        } catch (err) {
          opAfterInnerCode = err.code
        }
        // Even if outer catches everything and returns 'OK', outer commit MUST fail closed!
        return 'SHOULD_NEVER_RETURN_OK'
      })
    }, { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  } finally {
    spyUnlink.mock.restore()
  }

  assert.equal(injectedRollbackEio, true)
  assert.ok(caughtInner instanceof AggregateError)
  assert.equal(opAfterInnerCode, 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION')
  assert.equal(fs.existsSync(path.join(dir, 'after.txt')), false)
  // Epoch MUST remain ODD with rollback_failed!
  const ep = readBlobsTxEpoch(dir)
  assert.equal(ep.seq % 2, 1)
  assert.equal(ep.state, 'rollback_failed')
})

// =============================================================================
// 12. [Pi R7 P1 #5 & #6] Propagate readdirSync EACCES in case-probe & support
//     Unicode NFC/NFD normalization aliases
// =============================================================================

test('[Pi R7 P1 #5] isDirectoryCaseInsensitive propagates non-ENOENT readdirSync EACCES/EIO instead of returning false', t => {
  const dir = mkTempDir(t, 'opencode-pre-r8-pi-r7-5-')
  const origReaddir = fs.readdirSync

  for (const code of ['EACCES', 'EIO']) {
    const spy = t.mock.method(fs, 'readdirSync', p => {
      if (path.resolve(String(p)) === path.resolve(dir)) {
        throw Object.assign(new Error(`${code}: cannot read directory`), { code })
      }
      return origReaddir(p)
    })
    try {
      assert.throws(() => isDirectoryCaseInsensitive(dir), { code })
      assert.throws(() => isDirectoryUnicodeNormalizing(dir, 'Caf\u00e9'), { code })
    } finally {
      spy.mock.restore()
    }
  }
})

test('[Pi R7 P1 #6] isDirectoryUnicodeNormalizing detects NFC/NFD aliases and case-sensitive Unicode-normalizing blobs.tx() merges NFC/NFD aliases cleanly on rollback', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem, POSIX umask, or uninitialized koffi mock (covered on ubuntu-latest & macos-latest)' : false }, t => {
  const root = mkTempDir(t, 'opencode-pre-r8-pi-r7-6-')
  const blobs = createOpencodeBlobStore({ directory: root }, null)

  const nfc = 'Caf\u00e9'
  const nfd = 'Cafe\u0301'
  assert.notEqual(nfc, nfd)
  assert.equal(nfc.normalize('NFC'), nfd.normalize('NFC'))

  // On non-normalizing FS (Linux ext4 / Windows NTFS), NFC and NFD are distinct;
  // on Unicode-normalizing FS (macOS APFS), they share the same physical (dev, ino).
  blobs.writeBytes(nfc, Buffer.from('V0-ORIG'))
  let hostNormalizing = false
  try {
    const s1 = fs.lstatSync(path.join(root, nfc), { bigint: true })
    const s2 = fs.lstatSync(path.join(root, nfd), { bigint: true })
    hostNormalizing = s1.dev === s2.dev && s1.ino === s2.ino
  } catch {}
  assert.equal(isDirectoryUnicodeNormalizing(root, nfc), hostNormalizing)

  // Now simulate a CASE-SENSITIVE, Unicode-normalizing filesystem (like CS HFS+/APFS):
  // normalize any NFD component inside `root` onto its NFC backing file while keeping case EXACT!
  const normWithinRoot = raw => {
    const p = String(raw)
    const resolved = path.resolve(p)
    const rootRes = path.resolve(root)
    if (resolved !== rootRes && !resolved.startsWith(rootRes + path.sep)) return p
    const rel = path.relative(rootRes, resolved)
    if (!rel) return p
    return path.join(rootRes, ...rel.split(path.sep).map(seg => seg.normalize('NFC')))
  }
  const origLstat = fs.lstatSync
  const origOpen = fs.openSync
  const origRename = fs.renameSync
  const origUnlink = fs.unlinkSync
  const origRealpath = fs.realpathSync
  const origReaddir = fs.readdirSync
  const origLink = fs.linkSync
  const origMkdir = fs.mkdirSync

  const sLstat = t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(normWithinRoot(p), opts))
  const sOpen = t.mock.method(fs, 'openSync', (p, flags, mode) => origOpen(normWithinRoot(p), flags, mode))
  const sRename = t.mock.method(fs, 'renameSync', (a, b) => origRename(normWithinRoot(a), normWithinRoot(b)))
  const sUnlink = t.mock.method(fs, 'unlinkSync', p => origUnlink(normWithinRoot(p)))
  const sRealpath = t.mock.method(fs, 'realpathSync', (p, opts) => origRealpath(normWithinRoot(p), opts))
  const sReaddir = t.mock.method(fs, 'readdirSync', (p, opts) => origReaddir(normWithinRoot(p), opts))
  const sLink = t.mock.method(fs, 'linkSync', (a, b) => origLink(normWithinRoot(a), normWithinRoot(b)))
  const sMkdir = t.mock.method(fs, 'mkdirSync', (p, opts) => origMkdir(normWithinRoot(p), opts))

  try {
    assert.equal(isDirectoryCaseInsensitive(root), false, 'simulated dir MUST stay case-sensitive')
    assert.equal(isDirectoryUnicodeNormalizing(root, nfd), true, 'simulated dir MUST detect Unicode normalization')

    // Case-sensitive distinction (`Café` vs `café`) MUST remain intact, while `Café` (NFC) & `Cafe\u0301` (NFD) merge!
    blobs.writeBytes('caf\u00e9', Buffer.from('LOWER-V0'))
    assert.throws(() => {
      blobs.tx(() => {
        blobs.delete(nfc)
        blobs.writeBytes(nfd, Buffer.from('OVERWRITTEN-NFD'))
        blobs.writeBytes('caf\u00e9', Buffer.from('LOWER-V1'))
        throw new Error('ROLLBACK_UNICODE_NORM')
      })
    }, /ROLLBACK_UNICODE_NORM/)

    assert.equal(blobs.readText(nfc), 'V0-ORIG', 'NFC/NFD alias MUST roll back to original V0-ORIG!')
    assert.equal(blobs.readText('caf\u00e9'), 'LOWER-V0', 'distinct lowercase entry MUST roll back to LOWER-V0!')
  } finally {
    sMkdir.mock.restore()
    sLink.mock.restore()
    sReaddir.mock.restore()
    sRealpath.mock.restore()
    sUnlink.mock.restore()
    sRename.mock.restore()
    sOpen.mock.restore()
    sLstat.mock.restore()
  }
})

// =============================================================================
// 13. [Pi R7 P1 #7] Backfill scope.json on healthy writable reopen
// =============================================================================

test('[Pi R7 P1 #7] TrackedGraphStore backfills missing scope.json on healthy writable reopen so subsequent dir wipe still recovers in files mode', async t => {
  const ws = createTempWorkspace(t, 'opencode-pre-r8-pi-r7-7-')
  const binding = witnessBinding(ws.storageRoot, ws.directory, 'backfill.json')
  const witnessDir = path.join(ws.storageRoot, '.opencode', 'workflow-witnesses-v1', binding)
  fs.mkdirSync(witnessDir, { recursive: true, mode: 0o700 })
  const doc1 = { revision: 1, value: 'pre-scope-committed' }
  fs.writeFileSync(path.join(ws.directory, 'backfill.json'), JSON.stringify(doc1) + '\n', { mode: 0o600 })
  fs.writeFileSync(
    path.join(witnessDir, 'witness.json'),
    JSON.stringify(sealWitness({
      revision: 2,
      binding,
      digestVersion: 2,
      phase: 'COMMITTED',
      committed: doc1,
      candidateChecksum: digest(doc1),
    })) + '\n',
    { mode: 0o600 },
  )
  const scopePath = path.join(witnessDir, 'scope.json')
  assert.equal(fs.existsSync(scopePath), false, 'precondition: pre-R9 witness has no scope.json')

  // Healthy writable reopen (read-only usage — zero new commits!) immediately backfills scope.json!
  const store = new TrackedGraphStore({
    projectRoot: ws.storageRoot,
    directory: ws.directory,
    fileName: 'backfill.json',
    codec: null,
    validator: genericLedgerOptions.validate,
    updateValidator: genericLedgerOptions.validateUpdate,
  })
  assert.equal(fs.existsSync(scopePath), true, 'scope.json MUST be backfilled on healthy writable reopen')
  const scope = JSON.parse(fs.readFileSync(scopePath, 'utf8'))
  assert.equal(scope.version, 1)
  assert.equal(scope.directoryBinding, witnessDirectoryBinding(ws.directory))
  assert.deepEqual(store.read(), doc1)

  // Now wipe workflow dir completely -> auto-open STILL selects files mode via backfilled scope.json and recovers!
  fs.rmSync(ws.directory, { recursive: true, force: true })
  fs.mkdirSync(ws.directory, { recursive: true, mode: 0o700 })
  const recoverAdapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'auto' })
  t.after(async () => { try { await recoverAdapter.close() } catch {} })
  assert.equal(recoverAdapter._storage, null)
  const recoveredLedger = recoverAdapter.openLedger({ ...genericLedgerOptions, fileName: 'backfill.json' })
  const plan = recoveredLedger.recoveryPlan()
  assert.equal(plan.state, 'BOTH_GRAPHS_LOST')
  assert.equal(plan.canRestore, true)
  assert.equal(recoveredLedger.restore(plan.expectedWitnessChecksum).restored, true)
  assert.deepEqual(recoveredLedger.read(), doc1)
})

// =============================================================================
// 14. [Pi R7 P2 #9] No permanent caching of transient PREPARED witness &
//     isReservedLedgerFile checked strictly inside #withFilesReadIsolation
// =============================================================================

test('[Pi R7 P2 #9] transient PREPARED witness is never permanently cached and refFor/keyFromRef/evidence.same check reservation inside #withFilesReadIsolation', async t => {
  const ws = createTempWorkspace(t, 'opencode-pre-r8-pi-r7-9-')
  const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(async () => { try { await adapter.close() } catch {} })

  // Plant a transient rev-1 PREPARED witness, observe reservation, then remove it -> MUST NOT stay cached!
  const binding = witnessBinding(ws.storageRoot, ws.directory, 'transient.json')
  const witnessDir = path.join(ws.storageRoot, '.opencode', 'workflow-witnesses-v1', binding)
  fs.mkdirSync(witnessDir, { recursive: true, mode: 0o700 })
  const witnessFile = path.join(witnessDir, 'witness.json')
  fs.writeFileSync(
    witnessFile,
    JSON.stringify(sealWitness({
      revision: 1,
      binding,
      digestVersion: 2,
      phase: 'PREPARED',
      committed: null,
      candidateChecksum: digest({ revision: 1, value: 'aborted' }),
    })) + '\n',
    { mode: 0o600 },
  )
  assert.equal(isReservedLedgerFile(ws.directory, 'transient.json', { storageRoot: ws.storageRoot, projectRoot: ws.projectRoot }), true)
  assert.equal(isRegisteredLedgerFile(path.join(ws.directory, 'transient.json')), false, 'witness-only observation MUST NEVER enter openedLedgerFiles')

  // Once transient PREPARED witness is rolled back/unlinked, reservation immediately clears!
  fs.unlinkSync(witnessFile)
  assert.equal(isReservedLedgerFile(ws.directory, 'transient.json', { storageRoot: ws.storageRoot, projectRoot: ws.projectRoot }), false)
  adapter.blobs.writeBytes('transient.json', Buffer.from('public-ok'))
  assert.equal(adapter.blobs.readText('transient.json'), 'public-ok')

  // Verify refFor(), keyFromRef(), delete(), and evidence.same('ledger', ...) ALL enter #withFilesReadIsolation
  // (proven by stranded ODD epoch failing closed with WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION!).
  fs.writeFileSync(
    path.join(ws.directory, '.blobs-tx.epoch'),
    JSON.stringify({ seq: 5, txId: 'odd-isolation-proof' }) + '\n',
    { mode: 0o600 },
  )
  assert.throws(() => adapter.blobs.refFor('transient.json'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.throws(() => adapter.blobs.keyFromRef('transient.json'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.throws(
    () => adapter.evidence.same('ledger', { ref: 'transient.json' }, { ref: 'transient.json' }),
    { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
  )
})

// =============================================================================
// 15. [Pi R7 P2 #10] Phase 2 rollback records EBUSY / ENOTEMPTY
// =============================================================================

test('[Pi R7 P2 #10] Phase 2 directory rollback records EBUSY and ENOTEMPTY in rollbackErrors, throws AggregateError, and leaves .blobs-tx.epoch ODD', t => {
  for (const errCode of ['EBUSY', 'ENOTEMPTY']) {
    const dir = mkTempDir(t, `opencode-pre-r8-pi-r7-10-${errCode}-`)
    const blobs = createOpencodeBlobStore({ directory: dir }, null)
    const subDir = path.resolve(path.join(dir, 'fresh-sub'))

    const origRmdir = fs.rmdirSync
    let hit = false
    const spyRmdir = t.mock.method(fs, 'rmdirSync', p => {
      if (!hit && path.resolve(String(p)) === subDir) {
        hit = true
        throw Object.assign(new Error(`${errCode}: cannot remove created dir`), { code: errCode })
      }
      return origRmdir(p)
    })

    let caught = null
    try {
      blobs.tx(() => {
        blobs.writeBytes('fresh-sub/child.txt', Buffer.from('temp'))
        throw Object.assign(new Error('TX_ABORT'), { code: 'TX_ABORT' })
      })
    } catch (err) {
      caught = err
    } finally {
      spyRmdir.mock.restore()
    }

    assert.equal(hit, true)
    assert.ok(caught instanceof AggregateError, `Phase 2 ${errCode} MUST surface as AggregateError`)
    assert.ok(caught.errors.some(e => e?.code === errCode), `AggregateError MUST include Phase 2 ${errCode}`)
    const ep = readBlobsTxEpoch(dir)
    assert.equal(ep.seq % 2, 1, `Phase 2 ${errCode} MUST leave .blobs-tx.epoch ODD`)
    assert.equal(ep.state, 'rollback_failed')
  }
})

// =============================================================================
// 16. [Pi R7 P2 #12] Closed shared-SQLite journal rejects all ops
// =============================================================================

test('[Pi R7 P2 #12] closed shared-SQLite SqliteFlowJournalStore rejects all read and write ops with FLOW_JOURNAL_CLOSED while shared DB stays open', async t => {
  const ws = createTempWorkspace(t, 'opencode-pre-r8-pi-r7-12-')
  const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  t.after(async () => { try { await adapter.close() } catch {} })

  const j1 = adapter.openJournal()
  const j2 = adapter.openJournal()
  j1.setOwner('scope-1', 'owner-a', 1)
  j1.putMaterial('mat-1', 'scope-1', 'note', 'preview', 'body')
  j1.markSource('src-1', 'scope-1')
  j1.setIndexVersion('scope-1', 'v1')

  // Close j1 (shared-SQLite handle!)
  j1.close()

  // EVERY read & write method on closed shared-SQLite handle j1 MUST throw FLOW_JOURNAL_CLOSED!
  const closedCalls = [
    () => j1.tx(() => {}),
    () => j1.getInvocation('inv-1'),
    () => j1.bindInvocation({ id: 'inv-1', hook: 'h', scope: 's', profile: 'p', status: 'running' }, {}),
    () => j1.saveInvocation({ id: 'inv-1', status: 'done' }),
    () => j1.findLatestActiveInvocation('h', 's'),
    () => j1.findDetachedBoundaries(),
    () => j1.findInvocationByField('h', 's', 'status', 'running'),
    () => j1.findLatestInvocationWithField('h', 's', 'status'),
    () => j1.findLatestActiveStageInvocation('s', 'stage'),
    () => j1.findReadyWaitingInputInvocation(),
    () => j1.listRunningInvocations(),
    () => j1.getBindingProfile('p'),
    () => j1.getStep('inv-1', '1'),
    () => j1.listStepKeys('inv-1'),
    () => j1.listStepsOrdered('inv-1'),
    () => j1.startStep('inv-1', '1', 'h'),
    () => j1.finishStep('inv-1', '1', 'h', {}),
    () => j1.copyStep('inv-1', { k: '1', hash: 'h', phase: 'done', value: null }),
    () => j1.countSteps('inv-1'),
    () => j1.appendEvent('ev-1', 'scope-1', 'info', {}),
    () => j1.hasWaitEvent('scope-1', 'inv-1', 'w'),
    () => j1.putMaterial('mat-2', 'scope-1', 'note', 'p', 'b'),
    () => j1.queryEntries('event', ['scope-1']),
    () => j1.readMaterial('mat-1', []),
    () => j1.readMaterial('mat-1', ['scope-1']),
    () => j1.getOwner('scope-1'),
    () => j1.setOwner('scope-1', 'owner-b', 2),
    () => j1.hasSource('src-1'),
    () => j1.markSource('src-2', 'scope-1'),
    () => j1.getIndexVersion('scope-1'),
    () => j1.setIndexVersion('scope-1', 'v2'),
    () => j1.getScriptRecovery('orig-1', null),
    () => j1.recordScriptRecovery('orig-1', 'b', Buffer.from('x'), { sha256: 'a'.repeat(64), provenance: 'p', extends: undefined }, null),
  ]
  for (const fn of closedCalls) {
    assert.throws(fn, { code: 'FLOW_JOURNAL_CLOSED' })
  }

  // Meanwhile j2 on the exact same shared SQLite DB stays completely open and healthy!
  assert.equal(j2.getOwner('scope-1')?.owner, 'owner-a')
  assert.equal(j2.readMaterial('mat-1', ['scope-1'])?.body, 'body')
  j2.setOwner('scope-1', 'owner-b', 2)
  assert.equal(j2.getOwner('scope-1')?.owner, 'owner-b')
})
