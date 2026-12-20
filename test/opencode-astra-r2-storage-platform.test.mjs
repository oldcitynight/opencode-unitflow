// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { execFileSync, spawnSync } from 'node:child_process'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath } from 'node:url'
import { digest } from 'unitflow-core/graph'
import { createTempWorkspace } from './fixtures.mjs'
import { createOpencodeHost } from '../adapter/opencode-host.mjs'
import { createOpencodeStorageAdapter } from '../adapter/storage-adapter.mjs'
import { createOpencodeBlobStore } from '../adapter/blob-store.mjs'
import { SqliteFlowJournalStore } from '../adapter/sqlite-journal-store.mjs'
import { TrackedGraphStore } from '../adapter/graph-presence.mjs'
import { WorkflowDatabase, sha256, withStorageLock } from '../adapter/workflow-database.mjs'
import { backupWorkflow, restoreWorkflow } from '../adapter/workflow-backup.mjs'
import {
  isReservedPhysicalStorageKey,
  namesStored,
  openWorkflowStorage,
  storageBinding,
  writeStored,
} from '../adapter/workflow-io.mjs'
import { acquireFileLease } from '../platform/lease.mjs'
import { openNoFollow } from '../platform/fs.mjs'
import { buildBwrapArgs, sandboxLaunch, windowsLaunchSpec } from '../platform/sandbox.mjs'
import { probeConfinement } from '../platform/probe.mjs'
import { windowsCommandLine } from '../platform/terminal.mjs'
import {
  buildPowerShellFallbackCommand,
  isStagedOuterPayloadPath,
  readWindowsOuterPayload,
  resolveWindowsExecutable,
  resolveWindowsLauncherCommand,
  resolveWindowsPowerShell,
  stageWindowsOuterPayload,
} from '../platform/native/windows.mjs'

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


const linux = process.platform === 'linux' ? {} : { skip: 'Linux-only bwrap/FIFO check' }
const nativeFile = name => fileURLToPath(new URL('../platform/native/' + name, import.meta.url))

function mkTempDir(t, prefix = 'opencode-astra-r2-') {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  t.after(() => __ufWinSafeRm(dir))
  return dir
}

function makeGraphDoc(revision, payload = 'v' + revision) {
  const body = {
    revision,
    payload,
    graph: { state: { active: null } },
    contexts: { bindings: [] },
    reports: [],
  }
  return { ...body, checksum: digest(body) }
}

function graphValidators() {
  return {
    validate(doc) {
      if (!doc || typeof doc !== 'object' || !Number.isSafeInteger(doc.revision) || doc.revision < 1) {
        throw Object.assign(new Error('INVALID_DOC'), { code: 'INVALID_DOC' })
      }
      const { checksum, ...body } = doc
      if (checksum !== digest(body)) {
        throw Object.assign(new Error('INVALID_CHECKSUM'), { code: 'INVALID_CHECKSUM' })
      }
      return doc
    },
    validateUpdate(prev, next) {
      if (next.revision !== (prev?.revision ?? 0) + 1) {
        throw Object.assign(new Error('BAD_REVISION'), { code: 'BAD_REVISION' })
      }
    },
  }
}

async function flushUnhandledRejections() {
  for (let i = 0; i < 4; i++) {
    await new Promise(resolve => setImmediate(resolve))
  }
}

// =============================================================================
// OC R2 P1 #2: Generic ledger documentChecksum never trusts arbitrary 64-hex
// doc.checksum (nor unverified checksums on graph stores)
// =============================================================================

test('[OC R2 P1 #2] generic ledger detects tampering even when document carries an arbitrary 64-hex checksum field', async t => {
  const fixedHex = 'a'.repeat(64)
  for (const mode of ['files', 'sqlite']) {
    const ws = createTempWorkspace(`opencode-r2-p1-2-${mode}-`)
    const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: mode })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const ledger = adapter.openLedger({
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
    })

    const original = { revision: 1, value: 'authentic-data', checksum: fixedHex }
    assert.deepEqual(ledger.compareAndSwap(0, () => original), original)
    assert.deepEqual(ledger.read(), original)

    // Tamper the stored document while preserving the identical arbitrary 64-hex checksum field!
    const tampered = { revision: 1, value: 'TAMPERED-DATA', checksum: fixedHex }
    if (mode === 'files') {
      fs.writeFileSync(path.join(ws.directory, 'dynamic-context.json'), JSON.stringify(tampered) + '\n')
    } else {
      adapter._storage.db.put('graph/state', Buffer.from(JSON.stringify(tampered) + '\n'))
    }

    const inspection = ledger.inspect()
    assert.equal(inspection.presence.state, 'GRAPH_WITNESS_CONFLICT', `tampering must be detected in ${mode} mode`)
    assert.throws(() => ledger.read(), { code: 'GRAPH_RECOVERY_REQUIRED' })

    const plan = ledger.recoveryPlan(inspection)
    assert.equal(plan.canRestore, true)
    const restored = ledger.restore(plan.expectedWitnessChecksum)
    assert.equal(restored.restored, true)
    assert.deepEqual(ledger.read(), original)
  }

  // Even a unitSnapshotCodec TrackedGraphStore with a lenient validator must NOT trust an unverified checksum.
  const ws = createTempWorkspace('opencode-r2-p1-2-graph-')
  t.after(ws.cleanup)
  const store = new TrackedGraphStore({
    projectRoot: ws.storageRoot,
    directory: ws.directory,
    validator: doc => {
      if (!doc || typeof doc !== 'object' || !Number.isSafeInteger(doc.revision)) throw new Error('BAD')
    },
    updateValidator: (prev, next) => {
      if (next.revision !== (prev?.revision ?? 0) + 1) throw new Error('REV')
    },
  })
  const doc1 = makeGraphDoc(1, 'untampered')
  store.compareAndSwap(0, () => doc1)
  const forgedBody = { ...doc1, payload: 'FORGED-WITH-STALE-CHECKSUM' }
  fs.writeFileSync(path.join(ws.directory, 'dynamic-context.json'), JSON.stringify(forgedBody) + '\n')
  assert.equal(store.inspect().presence.state, 'GRAPH_WITNESS_CONFLICT')
  assert.throws(() => store.read(), { code: 'GRAPH_RECOVERY_REQUIRED' })
})

// =============================================================================
// OC R2 P2 #3: Healthy concurrent commit retries cleanly via seqlock instead of
// falsely reporting GRAPH_WITNESS_CONFLICT
// =============================================================================

test('[OC R2 P2 #3] inspect/read retries cleanly on concurrent commit and still flags real conflict', t => {
  const ws = createTempWorkspace('opencode-r2-p2-3-')
  t.after(ws.cleanup)
  const { validate, validateUpdate } = graphValidators()

  const writer = new TrackedGraphStore({
    projectRoot: ws.storageRoot,
    directory: ws.directory,
    validator: validate,
    updateValidator: validateUpdate,
  })
  writer.compareAndSwap(0, () => makeGraphDoc(1, 'rev1'))

  const reader = new TrackedGraphStore({
    projectRoot: ws.storageRoot,
    directory: ws.directory,
    validator: validate,
    updateValidator: validateUpdate,
  })

  // Inject a healthy concurrent rev1 -> rev2 commit right after reader's first witness.read()
  // and before reader's first raw.read(), simulating a torn observation across a live commit.
  const origRawRead = reader.raw.read.bind(reader.raw)
  let rawReads = 0
  reader.raw.read = () => {
    rawReads++
    if (rawReads === 1) {
      writer.compareAndSwap(1, () => makeGraphDoc(2, 'rev2'))
    }
    return origRawRead()
  }

  const inspection = reader.inspect()
  assert.equal(inspection.presence.state, 'READY', 'healthy concurrent commit must retry cleanly to READY')
  assert.equal(inspection.state.revision, 2)
  assert.equal(inspection.state.payload, 'rev2')
  assert.equal(rawReads, 2, 'reader should retry once after detecting witness advancement')
  assert.equal(reader.read().revision, 2)

  // Real corruption (witness does NOT advance) must still immediately report GRAPH_WITNESS_CONFLICT.
  reader.raw.read = origRawRead
  fs.writeFileSync(path.join(ws.directory, 'dynamic-context.json'), JSON.stringify(makeGraphDoc(2, 'corrupted-rev2')) + '\n')
  assert.equal(reader.inspect().presence.state, 'GRAPH_WITNESS_CONFLICT')
})

// =============================================================================
// OC R2 P2 #4: Deleting or replacing SQLite-backed blob never resurrects old
// physical blob (and rolled-back tx preserves physical blob)
// =============================================================================

test('[OC R2 P2 #4] SQLite replacement and delete unlink shadowed regular physical files on commit without resurrecting stale bytes', async t => {
  const ws = createTempWorkspace('opencode-r2-p2-4-')
  const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })
  const blobs = adapter.blobs

  // 1) Non-exclusive writeBytes replacing a pre-existing physical file unlinks the physical file on commit.
  const legacyPath = path.join(ws.directory, 'legacy.txt')
  fs.writeFileSync(legacyPath, 'stale-physical-v0')
  blobs.writeBytes('legacy.txt', Buffer.from('sqlite-v1'))
  assert.equal(fs.existsSync(legacyPath), false, 'superseded physical file must be unlinked after commit')
  assert.equal(blobs.readText('legacy.txt'), 'sqlite-v1')

  // Deleting SQLite replacement must NOT resurrect old physical bytes.
  blobs.delete('legacy.txt')
  assert.equal(blobs.exists('legacy.txt'), false)
  assert.throws(() => blobs.readBytes('legacy.txt'), { code: 'ENOENT' })

  // 2) If a physical file still exists alongside a SQLite row, delete() removes BOTH.
  const dualPath = path.join(ws.directory, 'dual.txt')
  blobs.writeBytes('dual.txt', Buffer.from('sqlite-dual'))
  fs.writeFileSync(dualPath, 'stale-disk-dual')
  blobs.delete('dual.txt')
  assert.equal(fs.existsSync(dualPath), false, 'delete() must remove both SQLite row and physical file')
  assert.equal(blobs.exists('dual.txt'), false)
  assert.throws(() => blobs.readBytes('dual.txt'), { code: 'ENOENT' })

  // 3) Rolled-back transaction must NOT unlink the physical file; committed transaction MUST unlink it.
  const txPath = path.join(ws.directory, 'tx-shadow.txt')
  fs.writeFileSync(txPath, 'keep-on-rollback')
  assert.throws(() => {
    blobs.tx(() => {
      blobs.writeBytes('tx-shadow.txt', Buffer.from('aborted-sqlite'))
      throw new Error('ROLLBACK_NOW')
    })
  }, /ROLLBACK_NOW/)
  assert.equal(fs.existsSync(txPath), true, 'rolled-back tx must preserve physical file')
  assert.equal(blobs.readText('tx-shadow.txt'), 'keep-on-rollback')

  blobs.tx(() => {
    blobs.writeBytes('tx-shadow.txt', Buffer.from('committed-sqlite'))
  })
  assert.equal(fs.existsSync(txPath), false, 'committed tx must unlink superseded physical file')
  assert.equal(blobs.readText('tx-shadow.txt'), 'committed-sqlite')

  // 4) delete() must refuse symlinks without unlinking them.
  if (process.platform !== 'win32') {
    const outside = path.join(ws.projectRoot, 'keep-outside.txt')
    fs.writeFileSync(outside, 'outside-safe')
    const linkPath = path.join(ws.directory, 'sym-blob.txt')
    fs.symlinkSync(outside, linkPath)
    assert.throws(() => blobs.delete('sym-blob.txt'), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
    assert.equal(fs.lstatSync(linkPath).isSymbolicLink(), true)
    assert.equal(fs.readFileSync(outside, 'utf8'), 'outside-safe')
    fs.unlinkSync(linkPath)
  }
})

// =============================================================================
// OC R2 P2 #5: SQLite file/directory prefix collision checks on ALL writes
// =============================================================================

test('[OC R2 P2 #5] SQLite rejects file/directory prefix collisions on both non-exclusive and exclusive writes', async t => {
  const ws = createTempWorkspace('opencode-r2-p2-5-')
  const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })
  const blobs = adapter.blobs
  const db = adapter._storage.db

  // Case A: child 'dirkey/child.txt' exists -> cannot write file 'dirkey' (non-exclusive -> EISDIR, exclusive -> EEXIST).
  blobs.writeBytes('dirkey/child.txt', Buffer.from('child'))
  assert.throws(() => blobs.writeBytes('dirkey', Buffer.from('conflict')), { code: 'EISDIR' })
  assert.throws(() => blobs.writeBytes('dirkey', Buffer.from('conflict'), { exclusive: true }), { code: 'EEXIST' })
  assert.throws(() => db.put('dirkey', Buffer.from('conflict')), { code: 'EISDIR' })
  assert.throws(() => writeStored(path.join(ws.directory, 'dirkey'), Buffer.from('conflict')), { code: 'EISDIR' })
  assert.equal(db.info('dirkey'), undefined)
  assert.equal(blobs.stat('dirkey').isDirectory, true)

  // Case B: regular file 'filekey' exists in SQLite -> cannot write 'filekey/child' or 'filekey/a/b' (ENOTDIR),
  // and failed write must NOT create a stray physical directory on disk.
  blobs.writeBytes('filekey', Buffer.from('file-data'))
  assert.throws(() => blobs.writeBytes('filekey/child', Buffer.from('x')), { code: 'ENOTDIR' })
  assert.throws(() => blobs.writeBytes('filekey/child', Buffer.from('x'), { exclusive: true }), { code: 'ENOTDIR' })
  assert.throws(() => blobs.writeBytes('filekey/a/b', Buffer.from('x')), { code: 'ENOTDIR' })
  assert.throws(() => db.put('filekey/child', Buffer.from('x')), { code: 'ENOTDIR' })
  assert.throws(() => writeStored(path.join(ws.directory, 'filekey', 'child'), Buffer.from('x')), { code: 'ENOTDIR' })
  assert.equal(fs.lstatSync(path.join(ws.directory, 'filekey'), { throwIfNoEntry: false }), undefined)
  assert.equal(blobs.readText('filekey'), 'file-data')

  // Case C: physical directory on disk -> non-exclusive write throws EISDIR; physical file -> child write throws ENOTDIR.
  fs.mkdirSync(path.join(ws.directory, 'phys-dir'))
  assert.throws(() => blobs.writeBytes('phys-dir', Buffer.from('x')), { code: 'EISDIR' })
  assert.throws(() => blobs.writeBytes('phys-dir', Buffer.from('x'), { exclusive: true }), { code: 'EEXIST' })

  fs.writeFileSync(path.join(ws.directory, 'phys-file'), 'disk')
  assert.throws(() => blobs.writeBytes('phys-file/nested', Buffer.from('x')), { code: 'ENOTDIR' })
  assert.throws(() => db.put('phys-file/nested', Buffer.from('x')), { code: 'ENOTDIR' })
})

// =============================================================================
// OC R2 P2 #6: .empty-mask is reserved in physical storage
// =============================================================================

test('[OC R2 P2 #6] .empty-mask and .empty-mask* are reserved in workflow-io and excluded from blob store', async t => {
  for (const key of ['.empty-mask', '.empty-mask.tmp', '.empty-mask/child']) {
    assert.equal(isReservedPhysicalStorageKey(key), true, `expected ${key} to be reserved`)
  }

  for (const mode of ['sqlite', 'files']) {
    const ws = createTempWorkspace(`opencode-r2-p2-6-${mode}-`)
    const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: mode })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })
    const blobs = adapter.blobs

    fs.writeFileSync(path.join(ws.directory, '.empty-mask'), '')
    blobs.writeBytes('public.txt', Buffer.from('ok'))

    assert.throws(() => blobs.writeBytes('.empty-mask', Buffer.from('x')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.throws(() => blobs.readBytes('.empty-mask'), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.throws(() => blobs.delete('.empty-mask'), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.throws(() => blobs.refFor('.empty-mask'), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.equal(blobs.keyFromRef(path.join(ws.directory, '.empty-mask')), null)
    assert.deepEqual(blobs.list(''), ['public.txt'])
    if (mode === 'sqlite') {
      assert.deepEqual(namesStored(ws.directory), ['public.txt'])
    }
    assert.equal(blobs.usageBytes(''), 2)
  }
})

// =============================================================================
// OC R2 P2 #7 & #8: Lease aborted-sentinel self-retraction & EXDEV wx fallback
// =============================================================================

test('[OC R2 P2 #7 & #8] lease retracts aborted wx sentinels cleanly and handles EXDEV hard-link fallback end-to-end', t => {
  const dir = mkTempDir(t, 'opencode-r2-lease-')

  // #7a: Dekker barrier where active reaper releases .reap-incomplete-<dev>-<ino> during
  // publisher's wait budget WITHOUT unlinking target -> publisher itself acquires reaper lock
  // and unlinks its own abandoned sentinel before returning DIRECT_EXECUTION_LEASE_HELD!
  {
    const lockFile = path.join(dir, 'retract-self.lock')
    const sentinel = lockFile + '.owner'
    const origWrite = fs.writeFileSync
    const origLstat = fs.lstatSync
    let reaperPath = null
    let planted = false
    let lstatChecksOnReaper = 0

    const writeSpy = t.mock.method(fs, 'writeFileSync', (target, data, ...rest) => {
      if (!planted && typeof target === 'number') {
        const fdStat = fs.fstatSync(target, { bigint: true })
        const liveStat = origLstat(sentinel, { throwIfNoEntry: false, bigint: true })
        if (liveStat && fdStat.dev === liveStat.dev && fdStat.ino === liveStat.ino) {
          planted = true
          reaperPath = sentinel + '.reap-incomplete-' + liveStat.dev + '-' + liveStat.ino
          origWrite(reaperPath, JSON.stringify({
            host: os.hostname(),
            pid: process.pid,
            token: '00000000-0000-4000-8000-0000000000e1',
            acquiredAt: Date.now(),
            backend: 'wx',
          }), { mode: 0o600, flag: 'wx' })
        }
      }
      return origWrite(target, data, ...rest)
    })
    const origLink = fs.linkSync
    const linkSpy = t.mock.method(fs, 'linkSync', (src, dst) => {
      // Simulate Reaper B releasing reaperPath right when publisher attempts its first retract claim!
      if (reaperPath && dst === reaperPath && fs.existsSync(reaperPath)) {
        lstatChecksOnReaper++
        if (lstatChecksOnReaper === 1) {
          fs.unlinkSync(reaperPath)
        }
      }
      if (dst === sentinel || (reaperPath && dst === reaperPath)) {
        throw Object.assign(new Error('ENOTSUP'), { code: 'ENOTSUP' })
      }
      return origLink(src, dst)
    })
    try {
      assert.throws(
        () => acquireFileLease(lockFile, { nativeLock: false, incompleteGraceMs: 5000 }),
        { code: 'DIRECT_EXECUTION_LEASE_HELD' },
      )
      assert.equal(planted, true)
      assert.equal(fs.existsSync(sentinel), false, 'publisher must unlink its own aborted sentinel once reaper finishes')
      assert.equal(fs.existsSync(reaperPath), false, 'reaper lock must be cleaned up')
    } finally {
      linkSpy.mock.restore()
      writeSpy.mock.restore()
    }
    const nextLease = acquireFileLease(lockFile, { nativeLock: false, incompleteGraceMs: 5000 })
    nextLease.check()
    nextLease.release()
  }

  // #8: Unconditional EXDEV on linkSync (including .owner!) falls back to wx and enforces exclusion.
  {
    const exdevFile = path.join(dir, 'exdev.lock')
    const linkSpy = t.mock.method(fs, 'linkSync', () => {
      throw Object.assign(new Error('EXDEV'), { code: 'EXDEV' })
    })
    let lease = null
    try {
      lease = acquireFileLease(exdevFile, { nativeLock: false })
      lease.check()
      assert.throws(() => acquireFileLease(exdevFile, { nativeLock: false }), { code: 'DIRECT_EXECUTION_LEASE_HELD' })
      lease.release()
      lease = null
      assert.equal(fs.existsSync(exdevFile + '.owner'), false)
    } finally {
      lease?.release()
      linkSpy.mock.restore()
    }
  }
})

// =============================================================================
// OC R2 P2 #9: Concurrent opencode-host.mjs storage.close() is single-flight
// =============================================================================

test('[OC R2 P2 #9] concurrent host.storage.close() runs ports.close() and storage close once with identical settlement', async t => {
  const ws = createTempWorkspace('opencode-r2-p2-9-')
  const host = createOpencodeHost({ ...ws, storageFormat: 'sqlite' })
  t.after(async () => { try { await host.storage.close() } catch {} ws.cleanup() })

  const underlying = host.storage._storage
  let flushCalls = 0
  let underlyingCloseCalls = 0
  let releaseFlush
  const origClose = underlying.close.bind(underlying)
  underlying.flushBackup = () => {
    flushCalls++
    return new Promise(resolve => { releaseFlush = resolve })
  }
  underlying.close = () => {
    underlyingCloseCalls++
    return origClose()
  }

  // Open session DB so ports.close() actually closes a DatabaseSync handle, and verify it closes once!
  host.session.appendRecord('controller', 'note', { v: 1 })
  let sqliteCloses = 0
  const origDbClose = DatabaseSync.prototype.close
  const closeSpy = t.mock.method(DatabaseSync.prototype, 'close', function () {
    sqliteCloses++
    return origDbClose.call(this)
  })
  try {
    const p1 = host.storage.close()
    const p2 = host.storage.close()
    assert.equal(p1, p2, 'concurrent host.storage.close() calls must share one single-flight promise')
    assert.equal(typeof releaseFlush, 'function', 'synchronous ports.close() must immediately start storage close')
    releaseFlush()
    await Promise.all([p1, p2])
    assert.equal(flushCalls, 1)
    assert.equal(underlyingCloseCalls, 1)
    // Exactly 2 DatabaseSync handles closed: session DB (ports.close once) + workflow DB (storage.close once).
    assert.equal(sqliteCloses, 2)

    const p3 = host.storage.close()
    assert.equal(p3, p1, 'subsequent host.storage.close() must return the same settled promise')
    await p3
    assert.equal(flushCalls, 1)
    assert.equal(underlyingCloseCalls, 1)
    assert.equal(sqliteCloses, 2)
  } finally {
    closeSpy.mock.restore()
  }

  // Rejection path: concurrent and subsequent callers observe identical rejection, and close still runs once.
  const wsErr = createTempWorkspace('opencode-r2-p2-9-err-')
  const hostErr = createOpencodeHost({ ...wsErr, storageFormat: 'sqlite' })
  t.after(() => wsErr.cleanup())
  let errFlushCalls = 0
  let errCloseCalls = 0
  const errUnderlying = hostErr.storage._storage
  const origErrClose = errUnderlying.close.bind(errUnderlying)
  errUnderlying.flushBackup = async () => {
    errFlushCalls++
    throw Object.assign(new Error('HOST_FLUSH_BOOM'), { code: 'HOST_FLUSH_BOOM' })
  }
  errUnderlying.close = () => {
    errCloseCalls++
    return origErrClose()
  }
  const e1 = hostErr.storage.close()
  const e2 = hostErr.storage.close()
  assert.equal(e1, e2)
  const settled = await Promise.allSettled([e1, e2])
  assert.equal(settled[0].status, 'rejected')
  assert.equal(settled[1].status, 'rejected')
  assert.equal(settled[0].reason.code, 'HOST_FLUSH_BOOM')
  assert.equal(settled[1].reason.code, 'HOST_FLUSH_BOOM')
  assert.equal(errFlushCalls, 1)
  assert.equal(errCloseCalls, 1)
  await assert.rejects(() => hostErr.storage.close(), { code: 'HOST_FLUSH_BOOM' })
  assert.equal(errFlushCalls, 1)
  assert.equal(errCloseCalls, 1)
})

// =============================================================================
// OC R2 P2 #10 & DSH R4 parity: SqliteFlowJournalStore undefined lookup &
// upfront AsyncFunction rejection + guarded txScope
// =============================================================================

test('[OC R2 P2 #10] findInvocationByField matches absent field for undefined and rejects AsyncFunction upfront with guarded txScope', async t => {
  const unhandled = []
  const onUnhandled = reason => unhandled.push(reason)
  process.on('unhandledRejection', onUnhandled)
  t.after(() => process.off('unhandledRejection', onUnhandled))

  for (const mode of ['standalone', 'hosted']) {
    const dir = mkTempDir(t, `opencode-r2-p2-10-${mode}-`)
    const hostDb = mode === 'hosted' ? new WorkflowDatabase(dir, 'fixture', { create: true }) : null
    const journal = hostDb
      ? new SqliteFlowJournalStore({ workflowDatabase: hostDb })
      : new SqliteFlowJournalStore({ directory: dir })
    t.after(() => { journal.close(); hostDb?.close() })

    const profile = { version: 1 }
    journal.bindInvocation({ id: 'inv-absent', hook: 'betweenUnits', scope: 'root', profile: 'p1', status: 'running' }, profile)
    journal.bindInvocation({ id: 'inv-null', hook: 'betweenUnits', scope: 'root', profile: 'p1', status: 'running', marker: null }, profile)
    journal.bindInvocation({ id: 'inv-empty', hook: 'betweenUnits', scope: 'root', profile: 'p1', status: 'running', marker: '' }, profile)
    journal.bindInvocation({ id: 'inv-false', hook: 'betweenUnits', scope: 'root', profile: 'p1', status: 'running', marker: false }, profile)
    journal.bindInvocation({ id: 'inv-zero', hook: 'betweenUnits', scope: 'root', profile: 'p1', status: 'running', marker: 0 }, profile)

    assert.equal(journal.findInvocationByField('betweenUnits', 'root', 'marker', undefined)?.id, 'inv-absent')
    assert.equal(journal.findInvocationByField('betweenUnits', 'root', 'marker', null)?.id, 'inv-null')
    assert.equal(journal.findInvocationByField('betweenUnits', 'root', 'marker', '')?.id, 'inv-empty')
    assert.equal(journal.findInvocationByField('betweenUnits', 'root', 'marker', false)?.id, 'inv-false')
    assert.equal(journal.findInvocationByField('betweenUnits', 'root', 'marker', 0)?.id, 'inv-zero')

    // AsyncFunction must be rejected UPFRONT before executing its body!
    let asyncBodyRan = false
    assert.throws(
      () => journal.tx(async tx => {
        asyncBodyRan = true
        tx.setOwner('root', 'leaked', 1)
      }),
      { code: 'FLOW_ASYNC_TRANSACTION' },
    )
    assert.equal(asyncBodyRan, false, `AsyncFunction body must never execute (${mode})`)
    assert.equal(journal.getOwner('root'), undefined)

    // Guarded txScope must throw after transaction closes/rolls back.
    let leakedTx = null
    journal.tx(tx => {
      leakedTx = tx
      tx.setOwner('root', 'ok', 1)
    })
    assert.throws(() => leakedTx.setOwner('root', 'stale', 2), { code: 'FLOW_ASYNC_TRANSACTION' })
    assert.equal(journal.getOwner('root')?.owner, 'ok')
  }

  await flushUnhandledRejections()
  assert.deepEqual(unhandled, [])
})

// =============================================================================
// OC R2 P2 #17 & DSH R4 parity: Windows MXC --payload-file framing (< 2048),
// staged-payload ownership verification, PowerShell < 2048, WindowsLauncher.cs
// =============================================================================

test('[OC R2 P2 #17] MXC uses staged --payload-file (< 2048 chars for legal 31KB workloads), enforces Windows 32,767 inner limit, and never unlinks unverified payload files', t => {
  const stateDir = mkTempDir(t, 'opencode-r2-mxc-state-')
  const workspaceDir = mkTempDir(t, 'opencode-r2-mxc-work-')
  const largeArg = 'M'.repeat(31_000)
  const oversizedArg = 'M'.repeat(35_000)
  const policy = {
    platform: 'win32',
    mode: 'workspace-write',
    protect: true,
    workspace: workspaceDir,
    probeRoot: stateDir,
    directories: [stateDir],
    declaredDirectories: [stateDir],
    absentDirectories: [],
    locations: [],
    privateFiles: [],
    readPaths: [process.execPath],
    excluded: ['SECRET_KEY'],
    requireStdin: false,
  }

  // 1) sandboxLaunch('mxc-processcontainer', ...) stages a --payload-file inside .unitflow-launcher-cache
  //    keeping outer command line well under 2048 chars for legal <= 32,767-char workloads.
  const mxcVec = sandboxLaunch('mxc-processcontainer', policy, ['cmd.exe', '/c', 'echo', largeArg])
  assert.equal(mxcVec.length, 4)
  assert.equal(mxcVec[2], '--payload-file')
  assert.ok(windowsCommandLine(mxcVec).length < 2048, `MXC outer command line too long: ${windowsCommandLine(mxcVec).length}`)
  assert.equal(isStagedOuterPayloadPath(mxcVec[3]), true)
  const stagedJson = JSON.parse(fs.readFileSync(mxcVec[3], 'utf8'))
  assert.equal(stagedJson.__unitflowStagedPayload, 'v1')

  // Live MXC execution with mocked SDK consumes --payload-file, forwards legal <= 32,767-char command, and unlinks staged file.
  const sdk = `import { PassThrough } from 'node:stream'
    export const getPlatformSupport = () => ({ isSupported: true, availableMethods: ['processcontainer'] })
    export async function spawn(request) {
      const stdout = new PassThrough(), stderr = new PassThrough(), stdin = new PassThrough()
      stdout.end(String(request.command.length))
      stderr.end()
      return { standardInput: stdin, standardOutput: stdout, standardError: stderr,
        wait: async () => ({ exitCode: 0, timedOut: false }), dispose() {} }
    }`
  const hook = `import {registerHooks} from 'node:module'; registerHooks({resolve(s,c,next){return s==='@microsoft/mxc-sdk/v1'?{url:${JSON.stringify('data:text/javascript,' + encodeURIComponent(sdk))},shortCircuit:true}:next(s,c)}})`
  const mxcRun = spawnSync(mxcVec[0], ['--import', 'data:text/javascript,' + encodeURIComponent(hook), ...mxcVec.slice(1)], { encoding: 'utf8' })
  assert.equal(mxcRun.status, 0, mxcRun.stderr)
  const forwardedLen = Number(mxcRun.stdout.trim())
  assert.ok(forwardedLen > 31_000 && forwardedLen <= 32767, `expected legal <= 32,767-char command forwarded to MXC, got ${mxcRun.stdout}`)
  assert.equal(fs.existsSync(mxcVec[3]), false, 'verified staged payload file must be unlinked after reading')

  // Illegal 35,000-char inner command exceeding Windows CreateProcessW 32,767 UTF-16 limit MUST be rejected explicitly!
  assert.throws(
    () => sandboxLaunch('mxc-processcontainer', policy, ['cmd.exe', '/c', 'echo', oversizedArg]),
    err => err?.code === 'MXC_COMMAND_TOO_LONG' && /32,767/.test(err.message),
  )

  // Without probeRoot, legal 31KB inline MXC payload fails closed instead of overflowing inline command limits.
  assert.throws(
    () => sandboxLaunch('mxc-processcontainer', { ...policy, probeRoot: undefined }, ['cmd.exe', '/c', largeArg]),
    /private storage outside the workspace/,
  )

  // 2) Staged payload ownership: NEVER unlink unverified or non-staged input files in mxc.mjs OR windows.mjs!
  const victimOutside = path.join(stateDir, 'victim-config.json')
  fs.writeFileSync(victimOutside, JSON.stringify({ version: 1, spec: windowsLaunchSpec('mxc-processcontainer', policy), argv: ['cmd.exe'] }))
  const cacheDir = path.join(stateDir, '.unitflow-launcher-cache')
  fs.mkdirSync(cacheDir, { recursive: true })
  const victimUnmarked = path.join(cacheDir, 'outer-payload-11111111-1111-4111-8111-111111111111.json')
  fs.writeFileSync(victimUnmarked, JSON.stringify({ version: 1, spec: windowsLaunchSpec('mxc-processcontainer', policy), argv: ['cmd.exe'] }))
  const otherStateDir = mkTempDir(t, 'opencode-r2-other-state-')
  const victimWrongState = path.join(cacheDir, 'outer-payload-22222222-2222-4222-8222-222222222222.json')
  fs.writeFileSync(victimWrongState, JSON.stringify({
    __unitflowStagedPayload: 'v1',
    version: 1,
    spec: { ...windowsLaunchSpec('mxc-processcontainer', policy), stateDirectory: otherStateDir },
    argv: ['cmd.exe'],
  }))

  for (const helper of ['mxc.mjs', 'windows.mjs']) {
    for (const victim of [victimOutside, victimUnmarked, victimWrongState]) {
      const cliArgs = helper === 'mxc.mjs'
        ? ['--import', 'data:text/javascript,' + encodeURIComponent(hook), nativeFile(helper), '--payload-file', victim]
        : [nativeFile(helper), '--payload-file', victim]
      const res = spawnSync(process.execPath, cliArgs, { encoding: 'utf8' })
      assert.equal(res.status, 125, `${helper} must reject unverified payload ${path.basename(victim)}: ${res.stderr}`)
      assert.match(res.stderr, /unitflow sandbox:/)
      assert.equal(fs.existsSync(victim), true, `${helper} must NEVER unlink unverified file ${path.basename(victim)}`)
    }
  }
  assert.throws(() => readWindowsOuterPayload(victimOutside))
  assert.throws(() => readWindowsOuterPayload(victimUnmarked))
  assert.throws(() => readWindowsOuterPayload(victimWrongState))

  // 3) PowerShell fallback stays < 2048 chars and checks reparse + marker before deleting staged payload.
  const winSpec = windowsLaunchSpec('restricted-token-acl-job', {
    ...policy,
    workspace: 'C:\\work',
    directories: ['C:\\state'],
    declaredDirectories: ['C:\\state'],
  })
  let psPayloadFile = null
  const psVec = resolveWindowsLauncherCommand({
    policy: winSpec,
    program: 'C:\\Windows\\System32\\cmd.exe',
    commandLine: windowsCommandLine(['C:\\Windows\\System32\\cmd.exe', '/c', largeArg]),
    cwd: 'C:\\work',
    systemRoot: 'C:\\Windows',
    findCompiler: () => null,
    onPayloadFile: f => { psPayloadFile = f },
  })
  assert.ok(windowsCommandLine(psVec).length < 2048, `PowerShell fallback too long: ${windowsCommandLine(psVec).length}`)
  const decodedPs = Buffer.from(psVec[7], 'base64').toString('utf16le')
  assert.match(decodedPs, /__unitflowStagedPayload -ne 'v1'/)
  assert.ok(decodedPs.indexOf('Reparse') < decodedPs.indexOf('ConsumeStagedJsonPayload($p,$c.b)'))
  assert.ok(decodedPs.indexOf('__unitflowStagedPayload') < decodedPs.indexOf('ConsumeStagedJsonPayload($p,$c.b)'))
  assert.ok(!decodedPs.includes('$f::Delete($p)'))
  assert.equal(JSON.parse(fs.readFileSync(psPayloadFile, 'utf8')).__unitflowStagedPayload, 'v1')
  assert.throws(() => buildPowerShellFallbackCommand('powershell.exe', 'not!base64'), /Invalid base64/)

  // 4) WindowsLauncher.cs uses machine-wide mutex/grants dir, minimal-window SetEntriesInAclW, and cache-checked Main().
  const cs = fs.readFileSync(nativeFile('WindowsLauncher.cs'), 'utf8')
  assert.match(cs, /Environment\.SpecialFolder\.CommonApplicationData/)
  assert.match(cs, /static string UserGrantsDirectory\(\)/)
  assert.match(cs, /@"Global\\UnitFlow-Grants-" \+ mutexSuffix/)
  assert.match(cs, /SetEntriesInAclW/)
  assert.match(cs, /DeleteExplicitSidAces/)
  assert.match(cs, /e\.NativeErrorCode == 5/)
  assert.match(cs, /public static int Run\(string base64Payload\)/)
  assert.match(cs, /Launcher payload file is not in launcher cache/)
})

// =============================================================================
// OC R2 P2 #18 (platform side): Windows shell alignment across probe & windows
// =============================================================================

test('[OC R2 P2 #18] Windows shell resolution aligns pwsh.exe with inbox SystemRoot powershell.exe fallback', async t => {
  // 1) pwsh.exe absent -> resolves inbox SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe
  const inboxOnly = resolveWindowsPowerShell(
    { SystemRoot: 'D:\\Windows', PATH: 'D:\\Tools;D:\\Windows\\System32' },
    p => p === 'D:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
  )
  assert.equal(inboxOnly, 'D:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe')

  // 2) pwsh.exe installed on PATH -> prefers pwsh.exe
  const withPwsh = resolveWindowsPowerShell(
    { SystemRoot: 'C:\\Windows', PATH: 'C:\\Program Files\\PowerShell\\7;C:\\Windows\\System32' },
    p => p === 'C:\\Program Files\\PowerShell\\7\\pwsh.exe' ||
      p === 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
  )
  assert.equal(withPwsh, 'C:\\Program Files\\PowerShell\\7\\pwsh.exe')

  // 3) Colon-delimited POSIX PATH never throws ENAMETOOLONG when resolving win32 shell.
  const posixEnvFallback = resolveWindowsPowerShell(
    { PATH: ('/very/long/posix/segment:').repeat(30) },
    () => false,
  )
  assert.equal(posixEnvFallback, 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe')

  // 4) resolveWindowsExecutable resolves bare 'powershell' & 'powershell.exe' from SystemRoot even with empty PATH!
  const emptyPathEnv = { SystemRoot: 'C:\\Windows', PATH: '' }
  const existsInbox = p => p === 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'
  assert.equal(resolveWindowsExecutable('powershell', emptyPathEnv, existsInbox), 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe')
  assert.equal(resolveWindowsExecutable('powershell.exe', emptyPathEnv, existsInbox), 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe')
  assert.equal(resolveWindowsExecutable('pwsh', emptyPathEnv, existsInbox), null)
  assert.equal(resolveWindowsExecutable('pwsh', { SystemRoot: 'C:\\Windows', PATH: 'C:\\PS7' }, p => p === 'C:\\PS7\\pwsh.exe'), 'C:\\PS7\\pwsh.exe')
  assert.equal(resolveWindowsExecutable('script.cmd', { SystemRoot: 'C:\\Windows', PATH: 'C:\\Tools' }, () => true), null)

  // 5) probeConfinement with platform:'win32' passes the aligned PowerShell path into wrap().
  const ws = createTempWorkspace('opencode-r2-p2-18-')
  t.after(ws.cleanup)
  let observedProgram = null
  await assert.rejects(
    () => probeConfinement(
      { platform: 'win32', workspace: ws.projectRoot, probeRoot: ws.directory, directories: [], locations: [], excluded: [], protect: true, mode: 'workspace-write' },
      (_challenge, argv) => { observedProgram = argv[0]; throw new Error('PROBE_CAPTURED') },
    ),
    /PROBE_CAPTURED/,
  )
  assert.equal(observedProgram, resolveWindowsPowerShell(process.env))
})

// =============================================================================
// DSH R4 parity: Atomic readFileRange, ordinary-vs-exclusive publish lease,
// backup retained-block self-heal + sidecar/lock/FIFO safety, async tx upfront
// rejection, Windows storageBinding normalization, bwrap recursive snapshot
// =============================================================================

test('[DSH R4 parity] atomic readFileRange prevents doc-ID reuse corruption and WorkflowDatabase rejects AsyncFunction upfront with guarded tx', async t => {
  const unhandled = []
  const onUnhandled = reason => unhandled.push(reason)
  process.on('unhandledRejection', onUnhandled)
  t.after(() => process.off('unhandledRejection', onUnhandled))

  const dir = mkTempDir(t, 'opencode-r2-dsh-db-')
  const db1 = new WorkflowDatabase(dir, 'binding-1', { create: true })
  const db2 = new WorkflowDatabase(dir, 'binding-1')
  t.after(() => { db2.close(); db1.close() })

  db1.put('a.txt', Buffer.from('AAAA-ORIGINAL'))
  assert.equal(db1.readFileRange('a.txt', 0, undefined).toString('utf8'), 'AAAA-ORIGINAL')
  assert.equal(db1.readFileRange('a.txt', 5, 13).toString('utf8'), 'ORIGINAL')
  assert.equal(db1.readFileRange('a.txt', 999, 1000).length, 0)
  assert.equal(db1.readFileRange('missing.txt', 0, 10), null)

  // Hold a read snapshot on db1 while db2 deletes 'a.txt' and inserts 'b.txt' reusing doc id 1:
  // db1's readFileRange('a.txt') inside its snapshot MUST still read 'AAAA-ORIGINAL', never 'b.txt'!
  db1.withReadSnapshot(() => {
    const before = db1.info('a.txt')
    assert.ok(before)
    db2.remove('a.txt')
    db2.put('b.txt', Buffer.from('BBBB-REUSED!!'))
    assert.equal(db1.readFileRange('a.txt', 0, undefined).toString('utf8'), 'AAAA-ORIGINAL')
  })
  assert.equal(db1.readFileRange('a.txt', 0, undefined), null)
  assert.equal(db1.readFileRange('b.txt', 0, undefined).toString('utf8'), 'BBBB-REUSED!!')

  // Upfront AsyncFunction rejection: callback body must NOT execute and no writes persist.
  let asyncRan = false
  assert.throws(
    () => db1.transaction(async tx => {
      asyncRan = true
      tx.put('should-not-exist.txt', Buffer.from('nope'))
    }),
    { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' },
  )
  assert.equal(asyncRan, false)
  assert.equal(db1.info('should-not-exist.txt'), undefined)

  // Guarded tx facade throws after commit and after rollback.
  let capturedTx = null
  db1.transaction(tx => {
    capturedTx = tx
    tx.put('committed.txt', Buffer.from('yes'))
  })
  assert.throws(() => capturedTx.put('after-commit.txt', Buffer.from('no')), { code: 'WORKFLOW_STORAGE_TRANSACTION_CLOSED' })

  let abortedTx = null
  assert.throws(() => {
    db1.transaction(tx => {
      abortedTx = tx
      return Promise.reject(new Error('ASYNC_THEN_BOOM'))
    })
  }, { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })
  assert.throws(() => abortedTx.put('after-async.txt', Buffer.from('no')), { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })

  // BlobStore tx() rejects AsyncFunction upfront in files mode too.
  const filesDir = mkTempDir(t, 'opencode-r2-dsh-files-tx-')
  const fileBlobs = createOpencodeBlobStore({ directory: filesDir }, null)
  let filesAsyncRan = false
  assert.throws(
    () => fileBlobs.tx(async () => { filesAsyncRan = true }),
    { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' },
  )
  assert.equal(filesAsyncRan, false)

  await flushUnhandledRejections()
  assert.deepEqual(unhandled, [])
})

test('[DSH R4 parity] ordinary POSIX writeBytes serializes under exclusive publish lease', t => {
  const dir = mkTempDir(t, 'opencode-r2-publish-lease-')
  const blobs = createOpencodeBlobStore({ directory: dir }, null)
  const key = 'serialized.txt'
  const lockPath = path.join(dir, `.exclusive-publish-${sha256(Buffer.from(key)).slice(0, 16)}.lock`)
  const held = acquireFileLease(lockPath)
  try {
    const origNow = Date.now
    let ticks = 0
    const nowSpy = t.mock.method(Date, 'now', () => origNow() + (ticks++ > 2 ? 10_000 : 0))
    try {
      assert.throws(() => blobs.writeBytes(key, Buffer.from('ordinary-blocked')), { code: 'EBUSY' })
      assert.equal(fs.existsSync(path.join(dir, key)), false)
    } finally {
      nowSpy.mock.restore()
    }
  } finally {
    held.release()
  }
  blobs.writeBytes(key, Buffer.from('ordinary-ok'))
  assert.equal(blobs.readText(key), 'ordinary-ok')
})

test('[DSH R4 parity] backup self-heals corrupted retained blocks, validates sidecars under .workflow-open.lock, and rejects POSIX FIFOs without hanging', t => {
  const dir = mkTempDir(t, 'opencode-r2-backup-')
  const db = new WorkflowDatabase(dir, 'backup-binding', { create: true })
  t.after(() => db.close())

  db.put('revisions/unit-1/role.json', Buffer.from(JSON.stringify({ ok: 1, pad: 'A'.repeat(4096) })))
  backupWorkflow(db)

  // Corrupt a retained segment block on disk -> next capture MUST detect corruption and self-heal!
  const recoveryDir = path.join(dir, 'recovery')
  const partFile = fs.readdirSync(recoveryDir).find(n => /^part-[a-f0-9-]{36}$/.test(n))
  assert.ok(partFile)
  const partPath = path.join(recoveryDir, partFile)
  const partBytes = fs.readFileSync(partPath)
  partBytes[0] ^= 0xff
  fs.writeFileSync(partPath, partBytes)

  // Write another file and capture again: retained block corruption is detected & self-healed.
  db.put('revisions/unit-2/role.json', Buffer.from(JSON.stringify({ ok: 2 })))
  const healed = backupWorkflow(db)
  assert.ok(healed.newGroups > 0)

  // Restore into a fresh destination succeeds and reads intact data!
  const destDir = mkTempDir(t, 'opencode-r2-restore-ok-')
  const destFile = path.join(destDir, 'workflow.sqlite')
  restoreWorkflow(recoveryDir, destFile)
  const restoredDb = new WorkflowDatabase(destDir, 'backup-binding', { readOnly: true })
  t.after(() => restoredDb.close())
  assert.equal(JSON.parse(restoredDb.read('revisions/unit-2/role.json').toString('utf8')).ok, 2)

  // Stale destination sidecar (-wal) must be rejected without publishing DB or leaking record directories!
  const badSidecarDir = mkTempDir(t, 'opencode-r2-restore-sidecar-')
  const badDest = path.join(badSidecarDir, 'workflow.sqlite')
  fs.writeFileSync(badDest + '-wal', 'stale-wal')
  assert.throws(() => restoreWorkflow(recoveryDir, badDest), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
  assert.equal(fs.existsSync(badDest), false)
  assert.equal(fs.existsSync(path.join(badSidecarDir, 'revisions')), false)

  // Holding .workflow-open.lock blocks restore BEFORE creating record directories!
  const lockedDir = mkTempDir(t, 'opencode-r2-restore-locked-')
  const lockedDest = path.join(lockedDir, 'workflow.sqlite')
  const openLock = path.join(lockedDir, '.workflow-open.lock')
  withStorageLock(openLock, false, 0, 'BUSY', () => {
    assert.throws(() => restoreWorkflow(recoveryDir, lockedDest), { code: 'WORKFLOW_STORAGE_INITIALIZATION_BUSY' })
  })
  assert.equal(fs.existsSync(lockedDest), false)
  assert.equal(fs.existsSync(path.join(lockedDir, 'revisions')), false)

  // POSIX FIFO safety: openNoFollow rejects a FIFO immediately with WORKFLOW_STORAGE_UNSAFE_FILE (no hang!).
  if (process.platform !== 'win32') {
    const fifoDir = mkTempDir(t, 'opencode-r2-fifo-')
    const fifoPath = path.join(fifoDir, 'pin-fifo')
    execFileSync('mkfifo', [fifoPath])
    assert.throws(() => openNoFollow(fifoPath, fs.constants.O_RDONLY), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
  }
})

test('[DSH R4 parity] Windows storageBinding normalizes case/extended paths and unrelated README.txt does not force files mode', t => {
  assert.equal(
    storageBinding('C:\\Users\\Dev\\Root', 'C:\\Users\\Dev\\Root\\Store', 'win32'),
    storageBinding('\\\\?\\c:/users/dev/root', 'c:\\USERS\\dev\\root\\store', 'win32'),
  )
  assert.notEqual(
    storageBinding('/Root', '/Root/Store', 'linux'),
    storageBinding('/root', '/root/store', 'linux'),
  )

  // Unrelated README.txt must NOT force files mode in auto selection!
  const ws = createTempWorkspace('opencode-r2-readme-')
  t.after(ws.cleanup)
  fs.writeFileSync(path.join(ws.directory, 'README.txt'), 'not a legacy workflow file')
  const storage = openWorkflowStorage({ projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory: ws.directory })
  assert.ok(storage, 'unrelated README.txt must not force files mode')
  storage.close()
})

test('[DSH R4 parity] bwrap recursive emitSnapshot keeps public siblings readable alongside nested absent private dirs', linux, t => {
  const base = mkTempDir(t, 'opencode-r2-bwrap-rec-')
  const project = path.join(base, 'project')
  const pkg = path.join(project, 'pkg')
  const state = path.join(base, 'state')
  fs.mkdirSync(pkg, { recursive: true })
  fs.mkdirSync(state, { recursive: true })
  const guide = path.join(pkg, 'guide.txt')
  fs.writeFileSync(guide, 'PUBLIC_GUIDE_CONTENT')
  const topVault = path.join(project, 'top-vault')
  const nestedVault = path.join(pkg, 'vault')

  const policy = {
    platform: 'linux',
    mode: 'read-only',
    protect: true,
    workspace: project,
    probeRoot: state,
    directories: [state],
    declaredDirectories: [state, topVault, nestedVault],
    absentDirectories: [topVault, nestedVault],
    locations: [],
    privateFiles: [],
    credentialParents: [],
    excluded: [],
    maskFile: path.join(state, '.empty-mask'),
  }
  fs.writeFileSync(policy.maskFile, '', { mode: 0o400 })

  const args = buildBwrapArgs(policy, ['/bin/sh', '-c', 'true'])
  // Verify recursive snapshot created --dir project/pkg and bound project/pkg/guide.txt
  assert.ok(args.includes(pkg))
  assert.ok(args.includes(guide))

  // Live bwrap test (when /usr/bin/bwrap is usable in this environment):
  const probe = spawnSync('/usr/bin/bwrap', ['--ro-bind', '/', '/', '--', '/bin/true'])
  if (probe.status === 0) {
    const vec = sandboxLaunch('bwrap-seccomp', policy, [
      '/bin/sh', '-c',
      'cat "$1" && test ! -e "$2" && test ! -e "$3"',
      'unitflow-rec-test',
      guide,
      nestedVault,
      topVault,
    ])
    const res = spawnSync(vec[0], vec.slice(1), { encoding: 'utf8', cwd: project })
    assert.equal(res.status, 0, res.stderr)
    assert.equal(res.stdout, 'PUBLIC_GUIDE_CONTENT')
  }
})
