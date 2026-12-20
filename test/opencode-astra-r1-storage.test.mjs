// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import { DatabaseSync } from 'node:sqlite'
import { crc32 } from 'node:zlib'
import { digest } from 'unitflow-core/graph'
import { createTempWorkspace } from './fixtures.mjs'
import { createOpencodeHost } from '../adapter/opencode-host.mjs'
import { createOpencodeStorageAdapter } from '../adapter/storage-adapter.mjs'
import { createOpencodeBlobStore } from '../adapter/blob-store.mjs'
import { SqliteFlowJournalStore } from '../adapter/sqlite-journal-store.mjs'
import { TrackedGraphStore } from '../adapter/graph-presence.mjs'
import { FileGraphStore, acquireFileLease } from '../platform/store.mjs'
import {
  WorkflowDatabase,
  openReadOnlySqlite,
  sha256,
} from '../adapter/workflow-database.mjs'
import {
  backupWorkflow,
  restoreWorkflow,
} from '../adapter/workflow-backup.mjs'
import {
  isReservedPhysicalStorageKey,
  namesStored,
  openWorkflowStorage,
  readStored,
  statStored,
  storePathKey,
  unlinkStored,
  workflowLocation,
  writeStored,
} from '../adapter/workflow-io.mjs'
import {
  zipInventoryBuffer,
  zipInventoryFile,
} from '../adapter/zip-stream.mjs'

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


function mkTempDir(t, prefix = 'opencode-astra-r1-') {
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

/** Build a minimal valid stored (method 0) ZIP32 archive buffer from entries. */
function buildZip(entries) {
  const locals = []
  const centrals = []
  let offset = 0
  for (const entry of entries) {
    const nameBytes = Buffer.isBuffer(entry.name) ? entry.name : Buffer.from(entry.name, 'utf8')
    const data = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data ?? '', 'utf8')
    const flags = entry.flags ?? (nameBytes.some(b => b > 127) ? 2048 : 0)
    const crc = data.length ? crc32(data) >>> 0 : 0
    const local = Buffer.alloc(30)
    local.writeUInt32LE(0x04034b50, 0)
    local.writeUInt16LE(20, 4)
    local.writeUInt16LE(flags, 6)
    local.writeUInt16LE(0, 8) // method 0 = store
    local.writeUInt32LE(crc, 14)
    local.writeUInt32LE(data.length, 18)
    local.writeUInt32LE(data.length, 22)
    local.writeUInt16LE(nameBytes.length, 26)
    local.writeUInt16LE(0, 28)
    locals.push(local, nameBytes, data)

    const central = Buffer.alloc(46)
    central.writeUInt32LE(0x02014b50, 0)
    central.writeUInt16LE(20, 4)
    central.writeUInt16LE(20, 6)
    central.writeUInt16LE(flags, 8)
    central.writeUInt16LE(0, 10)
    central.writeUInt32LE(crc, 16)
    central.writeUInt32LE(data.length, 20)
    central.writeUInt32LE(data.length, 24)
    central.writeUInt16LE(nameBytes.length, 28)
    central.writeUInt16LE(0, 30)
    central.writeUInt16LE(0, 32)
    central.writeUInt16LE(0, 34)
    central.writeUInt32LE(0, 38)
    central.writeUInt32LE(offset, 42)
    centrals.push(central, nameBytes)

    offset += local.length + nameBytes.length + data.length
  }
  const centralBuf = Buffer.concat(centrals)
  const eocd = Buffer.alloc(22)
  eocd.writeUInt32LE(0x06054b50, 0)
  eocd.writeUInt16LE(0, 4)
  eocd.writeUInt16LE(0, 6)
  eocd.writeUInt16LE(entries.length, 8)
  eocd.writeUInt16LE(entries.length, 10)
  eocd.writeUInt32LE(centralBuf.length, 12)
  eocd.writeUInt32LE(offset, 16)
  eocd.writeUInt16LE(0, 20)
  return Buffer.concat([...locals, centralBuf, eocd])
}

async function flushUnhandledRejections() {
  await new Promise(resolve => setImmediate(resolve))
  await new Promise(resolve => setTimeout(resolve, 15))
}

// =============================================================================
// P1 #1: Reserved physical storage keys, path normalization, Windows key folding,
// SQLite exclusive physical check, and single-owner fd cleanup
// =============================================================================

test('P1 #1: blob store, workflow-io, and ledger evidence reject/exclude SQLite & physical storage files without raw opens', async t => {
  const reserved = [
    'workflow.sqlite',
    'workflow.sqlite-wal',
    'workflow.sqlite-shm',
    'workflow.sqlite-journal',
    'flow-journal.sqlite',
    'flow-journal.sqlite-wal',
    'opencode-session.sqlite',
    'opencode-session.sqlite-wal',
    'sub/custom.sqlite3',
    '.workflow-storage-v1',
    '.workflow-open.lock',
    '.workflow-init-v1/binding',
    '.workflow-custom.lease',
    '.workflow-custom.lease.owner',
    '.direct-execution.lock',
    '.direct-execution.lock.owner',
    '.transaction-graph.lock',
    '.transaction-graph-abc.tmp',
    '.exclusive-publish-1234567890abcdef.lock',
    'sub/.exclusive-publish-1234567890abcdef.lock.owner',
    '.unitflow-windows-grants/token',
    '.unitflow-launcher-cache/bin',
    '.unitflow-launcher-cache-1/bin',
    '.unitflow-windows-launcher-1',
    '.unitflow-probe-xyz/probe',
    '.unitflow-bookmarks/a',
    '.private-empty',
    '.private-empty-1',
    'media-pins/aabbcc',
    'backups/snap.db',
    'recovery/manifest.json',
    'recovery/.backup.lock',
    'sub/.tmp-1-abc',
  ]
  for (const key of reserved) {
    assert.equal(isReservedPhysicalStorageKey(key), true, `expected reserved: ${key}`)
  }
  assert.equal(isReservedPhysicalStorageKey('notes/readme.txt'), false)
  assert.equal(isReservedPhysicalStorageKey('..notes/child.txt'), false)

  for (const mode of ['sqlite', 'files']) {
    const ws = createTempWorkspace(`opencode-r1-1-${mode}-`)
    const host = createOpencodeHost({ ...ws, storageFormat: mode })
    t.after(async () => { try { await host.storage.close() } finally { ws.cleanup() } })

    const blobs = host.storage.blobs
    const evidence = host.storage.evidence
    blobs.writeBytes('safe/doc.txt', Buffer.from('hello'))

    // Create physical storage artifacts that live beside logical data
    fs.writeFileSync(path.join(ws.directory, 'opencode-session.sqlite'), 'sqlite-bytes')
    fs.writeFileSync(path.join(ws.directory, 'flow-journal.sqlite'), 'journal-bytes')
    fs.writeFileSync(path.join(ws.directory, '.direct-execution.lock'), '')
    fs.mkdirSync(path.join(ws.directory, '.unitflow-windows-grants'), { recursive: true })
    fs.writeFileSync(path.join(ws.directory, '.unitflow-windows-grants', 'grant.json'), '{}')
    fs.mkdirSync(path.join(ws.directory, '.unitflow-bookmarks'), { recursive: true })
    fs.writeFileSync(path.join(ws.directory, '.unitflow-bookmarks', 'b1'), 'bm')
    if (mode === 'sqlite') {
      // Produce a real valid recovery/manifest.json via backup()
      host.storage._storage.backup()
    } else {
      fs.mkdirSync(path.join(ws.directory, 'recovery'), { recursive: true })
      fs.writeFileSync(path.join(ws.directory, 'recovery', 'manifest.json'), '{}')
    }

    // list() and usageBytes() must exclude all reserved physical files
    assert.deepEqual(blobs.list(''), ['safe'])
    assert.equal(blobs.usageBytes(''), 5)

    // Spy on fs.openSync / fs.readFileSync / fs.unlinkSync to verify reserved keys never touch disk
    const touched = []
    const origOpen = fs.openSync
    const origReadFile = fs.readFileSync
    const origUnlink = fs.unlinkSync
    const spyOpen = t.mock.method(fs, 'openSync', (p, ...args) => {
      if (String(p).includes('workflow.sqlite') || String(p).includes('opencode-session.sqlite')) touched.push(String(p))
      return origOpen(p, ...args)
    })
    const spyRead = t.mock.method(fs, 'readFileSync', (p, ...args) => {
      if (typeof p === 'string' && (p.includes('workflow.sqlite') || p.includes('opencode-session.sqlite'))) touched.push(p)
      return origReadFile(p, ...args)
    })
    const spyUnlink = t.mock.method(fs, 'unlinkSync', (p, ...args) => {
      if (String(p).includes('workflow.sqlite') || String(p).includes('opencode-session.sqlite')) touched.push(String(p))
      return origUnlink(p, ...args)
    })

    for (const key of ['workflow.sqlite', 'opencode-session.sqlite', 'flow-journal.sqlite', '.direct-execution.lock', '.unitflow-windows-grants/grant.json', 'recovery/manifest.json']) {
      assert.throws(() => blobs.exists(key), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      assert.throws(() => blobs.stat(key), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      assert.throws(() => blobs.readBytes(key), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      assert.throws(() => blobs.writeBytes(key, Buffer.from('x')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      assert.throws(() => blobs.delete(key), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      assert.throws(() => blobs.refFor(key), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      assert.equal(blobs.keyFromRef(key), null)
      assert.equal(blobs.keyFromRef(path.join(ws.directory, key)), null)

      // Ledger evidence must also reject reserved physical paths
      assert.throws(() => evidence.readText('ledger', key), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      assert.throws(() => evidence.verify('ledger', { kind: 'artifact', ref: key, sha256: '0'.repeat(64) }), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      assert.throws(() => evidence.current('ledger', { kind: 'artifact', ref: key, sha256: '0'.repeat(64) }), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      assert.equal(evidence.same('ledger', key, key), false)

      if (mode === 'sqlite') {
        const full = path.join(ws.directory, key)
        assert.throws(() => readStored(full), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
        assert.throws(() => writeStored(full, Buffer.from('x')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
        assert.throws(() => statStored(full), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
        assert.throws(() => unlinkStored(full), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      }
    }

    assert.deepEqual(touched, [])
    spyOpen.mock.restore()
    spyRead.mock.restore()
    spyUnlink.mock.restore()
  }
})

test('P1 #1: workflowLocation normalizes equivalent paths & Windows case/extended paths, SQLite exclusive respects physical files, and directory rejection closes fd once', t => {
  const ws = createTempWorkspace('opencode-r1-1b-')
  const storage = openWorkflowStorage({ ...ws, storageFormat: 'sqlite' })
  t.after(() => { try { storage.close() } finally { ws.cleanup() } })

  // Equivalent absolute paths (/store/./notes.txt and /store/sub/../notes.txt)
  writeStored(path.join(ws.directory, 'notes.txt'), Buffer.from('hello'))
  const dotted = ws.directory + path.sep + '.' + path.sep + 'notes.txt'
  const parented = ws.directory + path.sep + 'sub' + path.sep + '..' + path.sep + 'notes.txt'
  assert.equal(workflowLocation(dotted)?.name, 'notes.txt')
  assert.equal(readStored(dotted, 'utf8'), 'hello')
  assert.equal(readStored(parented, 'utf8'), 'hello')
  assert.deepEqual(namesStored(ws.directory), ['notes.txt'])

  // Symlink component inside raw path must be rejected even if .. cancels it
  if (process.platform !== 'win32') {
    fs.symlinkSync(ws.projectRoot, path.join(ws.directory, 'evil-link'))
    assert.throws(
      () => workflowLocation(ws.directory + '/evil-link/../notes.txt'),
      { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' },
    )
  }

  // Case-insensitive & extended Windows path routing
  const winRegistry = new Map()
  const winRoot = 'C:\\Users\\Dev\\Workflow'
  const fakeDb = { tag: 'win-db' }
  winRegistry.set(storePathKey(winRoot, 'win32'), { db: fakeDb, directory: winRoot })
  const hit1 = workflowLocation('c:\\users\\dev\\workflow\\records\\a.json', { platform: 'win32', registry: winRegistry })
  const hit2 = workflowLocation('\\\\?\\C:\\USERS\\DEV\\WORKFLOW\\records\\.\\a.json', { platform: 'win32', registry: winRegistry })
  assert.equal(hit1?.db, fakeDb)
  assert.equal(hit1?.name, 'records/a.json')
  assert.equal(hit2?.db, fakeDb)
  assert.equal(hit2?.name, 'records/a.json')

  // SQLite exclusive: true must NOT shadow/replace an existing physical fallback file or directory
  const blobs = createOpencodeBlobStore({ directory: ws.directory }, storage)
  fs.writeFileSync(path.join(ws.directory, 'existing-physical.txt'), 'disk-content')
  fs.mkdirSync(path.join(ws.directory, 'existing-dir'))
  assert.throws(
    () => blobs.writeBytes('existing-physical.txt', Buffer.from('shadow'), { exclusive: true }),
    { code: 'EEXIST' },
  )
  assert.throws(
    () => blobs.writeBytes('existing-dir', Buffer.from('shadow'), { exclusive: true }),
    { code: 'EEXIST' },
  )
  assert.equal(storage.db.info('existing-physical.txt'), undefined)
  assert.equal(fs.readFileSync(path.join(ws.directory, 'existing-physical.txt'), 'utf8'), 'disk-content')

  // Single-owner fd cleanup: rejecting a directory as a blob closes the fd exactly once
  const wsFiles = createTempWorkspace('opencode-r1-1c-')
  t.after(wsFiles.cleanup)
  const fileBlobs = createOpencodeBlobStore({ directory: wsFiles.directory }, null)
  fs.mkdirSync(path.join(wsFiles.directory, 'adir'))
  const closedFds = []
  const origClose = fs.closeSync
  const spyClose = t.mock.method(fs, 'closeSync', fd => {
    closedFds.push(fd)
    return origClose(fd)
  })
  assert.throws(() => fileBlobs.readBytes('adir'), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
  assert.ok(process.platform === 'win32' ? closedFds.length <= 1 : closedFds.length === 1, `expected <=1 (win32) or 1 (posix) closeSync call, got ${closedFds.length}`)
  spyClose.mock.restore()
})

// =============================================================================
// P1 #2: Boundary backup detects external process commits & atomic initial watermark
// =============================================================================

test('P1 #2: backupAtBoundary() captures cross-process commits and never skips concurrent commits during openWorkflowStorage()', async t => {
  const ws = createTempWorkspace('opencode-r1-2-')
  const storage = openWorkflowStorage({ ...ws, storageFormat: 'sqlite' })
  t.after(() => { try { storage.close() } finally { ws.cleanup() } })

  // Initial empty DB has no pending backup
  const emptyRes = await storage.backupAtBoundary()
  assert.equal(emptyRes, undefined)

  // Commit from a separate OS process (local storage.db.generation stays 0!)
  const dbModuleUrl = new URL('../adapter/workflow-database.mjs', import.meta.url).href
  execFileSync(
    process.execPath,
    [
      '--input-type=module',
      '-e',
      `import { WorkflowDatabase } from ${JSON.stringify(dbModuleUrl)};
       const db = new WorkflowDatabase(process.argv[1], process.argv[2]);
       db.put('cross-proc.txt', 'committed-externally');
       db.close();`,
      ws.directory,
      storage.binding,
    ],
  )
  assert.equal(storage.db.generation, 0)

  // backupAtBoundary() MUST detect the external commit via changeWatermark() (PRAGMA data_version)
  const backup = await storage.backupAtBoundary()
  assert.ok(backup?.generation, 'expected backupAtBoundary() to capture external process commit')

  const restoredDir = path.join(ws.base, 'restored-cross-proc')
  fs.mkdirSync(restoredDir, { mode: 0o700 })
  restoreWorkflow(path.join(ws.directory, 'recovery'), path.join(restoredDir, 'workflow.sqlite'), backup.generation)
  const restored = new WorkflowDatabase(restoredDir, storage.binding, { readOnly: true })
  try {
    assert.equal(restored.read('cross-proc.txt').toString('utf8'), 'committed-externally')
  } finally {
    restored.close()
  }

  // Test atomic sampleInitialBackupWatermark(): even when a DB already has data when opened
  // (or receives a commit immediately at open), backupAtBoundary() must capture it.
  const ws2 = createTempWorkspace('opencode-r1-2b-')
  t.after(ws2.cleanup)
  const first = openWorkflowStorage({ ...ws2, storageFormat: 'sqlite' })
  first.db.put('existing.txt', 'already-there')
  first.close()

  const second = openWorkflowStorage({ ...ws2, storageFormat: 'sqlite' })
  t.after(() => second.close())
  const initBackup = await second.backupAtBoundary()
  assert.ok(initBackup?.generation)
})

// =============================================================================
// P1 #3: Rollback unlinks newPins BEFORE ROLLBACK + nested SAVEPOINT & async guard
// =============================================================================

test('P1 #3: rolled-back transaction unlinks newPins BEFORE ROLLBACK while holding writer lock, and nested SAVEPOINT + async guard emit zero unhandledRejection', async t => {
  const dir = mkTempDir(t, 'opencode-r1-3-')
  const media = Buffer.alloc(6144, 0x42)
  const mediaSha = sha256(media)
  const source = path.join(dir, 'src.png')
  fs.writeFileSync(source, media)
  const pinPath = path.join(dir, 'media-pins', mediaSha)

  const db = new WorkflowDatabase(dir, 'fixture', { create: true, mediaLookup: () => source })
  t.after(() => db.close())

  const events = []
  const origRm = fs.rmSync
  const origExec = db.db.exec.bind(db.db)
  const spyRm = t.mock.method(fs, 'rmSync', (target, opts) => {
    if (target === pinPath) events.push('unlink-pin')
    return origRm(target, opts)
  })
  db.db.exec = sql => {
    if (String(sql).trim() === 'ROLLBACK') events.push('ROLLBACK')
    return origExec(sql)
  }

  assert.throws(
    () => db.transaction(() => {
      db.put('img.txt', 'data:image/png;base64,' + media.toString('base64'))
      assert.equal(fs.existsSync(pinPath), true)
      throw new Error('BOOM')
    }),
    /BOOM/,
  )
  assert.deepEqual(events, ['unlink-pin', 'ROLLBACK'], 'pin must be unlinked BEFORE ROLLBACK')
  assert.equal(fs.existsSync(pinPath), false)
  spyRm.mock.restore()
  db.db.exec = origExec

  // Nested SAVEPOINT + async thenable must roll back cleanly with zero unhandledRejection
  const unhandled = []
  const onUnhandled = reason => unhandled.push(reason)
  process.on('unhandledRejection', onUnhandled)
  t.after(() => process.off('unhandledRejection', onUnhandled))

  assert.throws(
    () => db.transaction(() => {
      db.put('outer.txt', 'outer-val')
      try {
        db.transaction(async () => {
          db.put('inner.txt', 'inner-val')
          throw new Error('INNER_ASYNC_FAIL')
        })
      } catch (err) {
        assert.equal(err.code, 'WORKFLOW_STORAGE_ASYNC_TRANSACTION')
      }
      // Even though outer caught the inner error, rollbackReason aborts the outer commit!
      assert.equal(db.info('inner.txt'), undefined, 'inner SAVEPOINT must be rolled back immediately')
    }),
    { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' },
  )
  assert.equal(db.info('outer.txt'), undefined)
  assert.equal(db.info('inner.txt'), undefined)

  // Outer async rejection also produces zero unhandledRejection
  assert.throws(
    () => db.transaction(async () => {
      throw new Error('OUTER_ASYNC_FAIL')
    }),
    { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' },
  )
  await flushUnhandledRejections()
  assert.deepEqual(unhandled, [], 'no unhandledRejection should be emitted')
})

// =============================================================================
// P1 #4 & P2 #16: Media pin repair/fallback, backup capture pin checks & orphan
// pruning, legacy v1 orphan restore, atomicRename publish, & single-owner fd close
// =============================================================================

test('P1 #4: pin() and intern() repair missing pins or fall back inline, and hardlink ENOTSUP falls back inline', t => {
  const dir = mkTempDir(t, 'opencode-r1-4a-')
  const media = Buffer.alloc(6144, 0x43)
  const mediaSha = sha256(media)
  const source = path.join(dir, 'source.bin')
  fs.writeFileSync(source, media)
  const pinPath = path.join(dir, 'media-pins', mediaSha)
  let lookupEnabled = true
  const db = new WorkflowDatabase(dir, 'fixture', {
    create: true,
    mediaLookup: () => (lookupEnabled ? source : null),
  })
  t.after(() => db.close())

  const payload = 'data:image/png;base64,' + media.toString('base64')
  db.put('doc1.txt', payload)
  assert.equal(fs.existsSync(pinPath), true)

  // 1) Duplicate document fast path (intern): delete pin, rewrite identical content -> repaired via mediaLookup
  fs.unlinkSync(pinPath)
  assert.equal(fs.existsSync(pinPath), false)
  db.put('doc2.txt', payload)
  assert.equal(fs.existsSync(pinPath), true)
  assert.equal(db.read('doc2.txt').toString('utf8'), payload)

  // 2) Delete pin AND disable lookup -> intern() falls back inline so doc remains readable without pin!
  fs.unlinkSync(pinPath)
  lookupEnabled = false
  db.put('doc3.txt', payload)
  assert.equal(fs.existsSync(pinPath), false)
  assert.equal(db.read('doc3.txt').toString('utf8'), payload)
  assert.equal(db.read('doc1.txt').toString('utf8'), payload)

  // 3) pin() reuse when images row exists, pin missing, and linkSync throws ENOTSUP -> falls back inline
  lookupEnabled = true
  const media2 = Buffer.alloc(6144, 0x44)
  const src2 = path.join(dir, 'source2.bin')
  fs.writeFileSync(src2, media2)
  const db2 = new WorkflowDatabase(mkTempDir(t, 'opencode-r1-4b-'), 'fixture', {
    create: true,
    mediaLookup: () => src2,
  })
  t.after(() => db2.close())
  const spyLink = t.mock.method(fs, 'linkSync', () => {
    throw Object.assign(new Error('ENOTSUP'), { code: 'ENOTSUP' })
  })
  const payload2 = 'data:image/png;base64,' + media2.toString('base64')
  db2.put('inline.txt', payload2)
  spyLink.mock.restore()
  assert.equal(db2.read('inline.txt').toString('utf8'), payload2)
  assert.equal(db2.q('SELECT count(*) AS n FROM images').get().n, 0)
})

test('P1 #4 & P2 #16: capture prunes orphans & rejects missing/corrupt pins; restore prunes legacy orphans, uses atomicRename under linkSync ENOTSUP, and closes fd once on EIO', t => {
  const dir = mkTempDir(t, 'opencode-r1-4c-')
  const recovery = path.join(dir, 'recovery')
  const media = Buffer.alloc(6144, 0x45)
  const mediaSha = sha256(media)
  const source = path.join(dir, 'src.bin')
  fs.writeFileSync(source, media)
  const pinPath = path.join(dir, 'media-pins', mediaSha)

  const db = new WorkflowDatabase(dir, 'fixture', { create: true, mediaLookup: () => source })
  t.after(() => db.close())

  const payload = 'data:image/png;base64,' + media.toString('base64')
  db.put('media.txt', payload)
  // Healthy backup #1
  const healthy = backupWorkflow(db)
  assert.ok(healthy.generation)

  // Corrupt/delete reachable physical pin -> backupWorkflow MUST fail BEFORE publishing manifest, preserving healthy gen
  const backupCopy = fs.readFileSync(pinPath)
  fs.unlinkSync(pinPath)
  assert.throws(() => backupWorkflow(db), { code: 'WORKFLOW_BACKUP_PIN_MISSING' })
  const manifestAfterMissing = JSON.parse(fs.readFileSync(path.join(recovery, 'manifest.json'), 'utf8'))
  assert.equal(manifestAfterMissing.content.generations[0].id, healthy.generation)

  // Corrupted pin content -> WORKFLOW_BACKUP_PIN_CHANGED
  fs.writeFileSync(pinPath, Buffer.alloc(media.length, 0x99))
  assert.throws(() => backupWorkflow(db), { code: 'WORKFLOW_BACKUP_PIN_CHANGED' })

  // Restore valid pin and inject an unreachable orphan row into images -> capture() must prune it from snapshot
  fs.writeFileSync(pinPath, backupCopy)
  db.transaction(() => {
    db.q('INSERT INTO images(sha,size,pin) VALUES(?,?,?)').run('a'.repeat(64), 123, 'a'.repeat(64))
  })
  const prunedGen = backupWorkflow(db)
  assert.ok(prunedGen.generation)

  // Restore under linkSync ENOTSUP -> succeeds via atomicRename with nlink === 1!
  const restoreDir = mkTempDir(t, 'opencode-r1-4d-')
  fs.mkdirSync(path.join(restoreDir, 'media-pins'), { mode: 0o700 })
  fs.copyFileSync(pinPath, path.join(restoreDir, 'media-pins', mediaSha))
  const origLink = fs.linkSync
  const spyLink = t.mock.method(fs, 'linkSync', () => {
    throw Object.assign(new Error('ENOTSUP'), { code: 'ENOTSUP' })
  })
  const dest = path.join(restoreDir, 'workflow.sqlite')
  restoreWorkflow(recovery, dest, prunedGen.generation)
  spyLink.mock.restore()
  assert.equal(fs.lstatSync(dest).nlink, 1)
  const restored = new WorkflowDatabase(restoreDir, 'fixture', { readOnly: true })
  try {
    assert.equal(restored.read('media.txt').toString('utf8'), payload)
    assert.equal(restored.q('SELECT count(*) AS n FROM images WHERE sha=?').get('a'.repeat(64)).n, 0)
  } finally {
    restored.close()
  }

  // Legacy v1 snapshot recovery: craft a backup manifest whose snapshot DB still contains
  // an unreachable orphan row in `images` (whose pin is absent) while reachable pins match g.pins.
  // restoreWorkflow() must prune the orphan row and succeed!
  const legacyDir = mkTempDir(t, 'opencode-r1-4e-')
  const legacyRecovery = path.join(legacyDir, 'recovery')
  fs.mkdirSync(legacyRecovery, { mode: 0o700 })
  const legacySnap = path.join(legacyDir, 'legacy-snap.sqlite')
  db.q('VACUUM INTO ?').run(legacySnap)
  const snapRw = new DatabaseSync(legacySnap)
  try {
    snapRw.prepare('INSERT INTO images(sha,size,pin) VALUES(?,?,?)').run('b'.repeat(64), 42, 'b'.repeat(64))
  } finally {
    snapRw.close()
  }
  const snapBytes = fs.readFileSync(legacySnap)
  const partName = 'part-11111111-2222-3333-4444-555555555555'
  const objects = {}
  const groups = []
  const partChunks = []
  let at = 0
  for (let off = 0; off < snapBytes.length; off += 65536) {
    const chunk = snapBytes.subarray(off, Math.min(snapBytes.length, off + 65536))
    const key = sha256(chunk)
    groups.push(key)
    if (!objects[key]) {
      objects[key] = { part: partName, at, n: chunk.length, codec: 0 }
      partChunks.push(chunk)
      at += chunk.length
    }
  }
  fs.writeFileSync(path.join(legacyRecovery, partName), Buffer.concat(partChunks))
  const legacyContent = {
    version: 1,
    generations: [{ id: 'legacy-gen-1', sha: sha256(snapBytes), bytes: snapBytes.length, groups, pins: [mediaSha] }],
    objects,
  }
  fs.writeFileSync(
    path.join(legacyRecovery, 'manifest.json'),
    JSON.stringify({ content: legacyContent, checksum: sha256(JSON.stringify(legacyContent)) }),
  )
  const legacyRestoreDir = mkTempDir(t, 'opencode-r1-4f-')
  fs.mkdirSync(path.join(legacyRestoreDir, 'media-pins'), { mode: 0o700 })
  fs.copyFileSync(pinPath, path.join(legacyRestoreDir, 'media-pins', mediaSha))
  restoreWorkflow(legacyRecovery, path.join(legacyRestoreDir, 'workflow.sqlite'), 'legacy-gen-1')
  const legacyRestored = new WorkflowDatabase(legacyRestoreDir, 'fixture', { readOnly: true })
  try {
    assert.equal(legacyRestored.read('media.txt').toString('utf8'), payload)
    assert.equal(legacyRestored.q('SELECT count(*) AS n FROM images WHERE sha=?').get('b'.repeat(64)).n, 0)
  } finally {
    legacyRestored.close()
  }

  // P2 #16: If fs.closeSync throws EIO after fsyncSync on the staged restore file,
  // it must NOT double-close fd (no EBADF), must propagate EIO, and must clean up .restore-* temp file!
  const eioDir = mkTempDir(t, 'opencode-r1-16-')
  fs.mkdirSync(path.join(eioDir, 'media-pins'), { mode: 0o700 })
  fs.copyFileSync(pinPath, path.join(eioDir, 'media-pins', mediaSha))

  const origOpen = fs.openSync
  const origClose = fs.closeSync
  let restoreFd = null
  let restoreFdCloses = 0
  const spyOpen = t.mock.method(fs, 'openSync', (file, ...args) => {
    const fd = origOpen(file, ...args)
    if (String(file).includes('.restore-')) restoreFd = fd
    return fd
  })
  const spyClose = t.mock.method(fs, 'closeSync', fd => {
    if (fd === restoreFd) {
      restoreFdCloses++
      origClose(fd) // release actual OS descriptor before simulating delayed EIO on close
      throw Object.assign(new Error('EIO: simulated close error'), { code: 'EIO' })
    }
    return origClose(fd)
  })
  assert.throws(
    () => restoreWorkflow(recovery, path.join(eioDir, 'workflow.sqlite'), prunedGen.generation),
    { code: 'EIO' },
  )
  spyOpen.mock.restore()
  spyClose.mock.restore()
  assert.equal(restoreFdCloses, 1, 'staged restore fd must be closed exactly once')
  assert.deepEqual(
    fs.readdirSync(eioDir).filter(name => name.startsWith('.restore-')),
    [],
    'staged .restore-* temp file must be cleaned up on close EIO',
  )
  assert.equal(fs.existsSync(path.join(eioDir, 'workflow.sqlite')), false)
  // Keep linter happy about origLink reference
  assert.equal(typeof origLink, 'function')
})

// =============================================================================
// P1 #5: Read-only SQLite never infers immutable=1 on live DB
// =============================================================================

test('P1 #5: openReadOnlySqlite and read-only WorkflowDatabase keep mode=ro when sidecars are absent and never infer immutable=1', t => {
  const dir = mkTempDir(t, 'opencode-r1-5-')
  const writer = new WorkflowDatabase(dir, 'fixture', { create: true })
  writer.put('k', 'v1')
  writer.close()

  // Confirm no WAL/journal sidecars exist after clean close
  assert.equal(fs.existsSync(path.join(dir, 'workflow.sqlite-wal')), false)
  assert.equal(fs.existsSync(path.join(dir, 'workflow.sqlite-journal')), false)

  // Open read-only WITHOUT immutable: true — must stay mode=ro (not immutable=1)
  const reader = new WorkflowDatabase(dir, 'fixture', { readOnly: true })
  t.after(() => reader.close())
  assert.equal(reader.read('k').toString('utf8'), 'v1')

  // Concurrent writer commits v2 — reader MUST observe v2 (proving immutable=1 was NOT used!)
  const writer2 = new WorkflowDatabase(dir, 'fixture')
  t.after(() => writer2.close())
  writer2.put('k', 'v2')
  assert.equal(reader.read('k').toString('utf8'), 'v2')

  // Explicit { immutable: true } on an isolated copy succeeds
  const isolated = path.join(mkTempDir(t, 'opencode-r1-5-iso-'), 'snap.sqlite')
  writer2.q('VACUUM INTO ?').run(isolated)
  const immDb = openReadOnlySqlite(isolated, { immutable: true })
  try {
    assert.ok(immDb.prepare('SELECT 1 AS ok').get().ok === 1)
  } finally {
    immDb.close()
  }

  // openReadOnlySqlite must NOT silently fall back to immutable=1 when opening an unreadable file (EACCES)
  if (process.platform !== 'win32' && process.getuid?.() !== 0) {
    const lockedDir = mkTempDir(t, 'opencode-r1-5-ro-')
    const lockedFile = path.join(lockedDir, 'locked.sqlite')
    writer2.q('VACUUM INTO ?').run(lockedFile)
    fs.chmodSync(lockedFile, 0o000)
    t.after(() => { try { fs.chmodSync(lockedFile, 0o600) } catch {} })
    assert.throws(() => openReadOnlySqlite(lockedFile))
  }
})

// =============================================================================
// P1 #6: Prepared CAS runs prepare after validation & emits zero unhandledRejection
// =============================================================================

test('P1 #6: ledger compareAndSwapPrepared runs prepare strictly after validation and rejects async thenables with zero unhandledRejection', async t => {
  const unhandled = []
  const onUnhandled = reason => unhandled.push(reason)
  process.on('unhandledRejection', onUnhandled)
  t.after(() => process.off('unhandledRejection', onUnhandled))

  for (const mode of ['files', 'sqlite']) {
    const ws = createTempWorkspace(`opencode-r1-6-${mode}-`)
    const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: mode })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const { validate, validateUpdate } = graphValidators()
    const ledger = adapter.openLedger({ validate, validateUpdate })

    // 1) Invalid candidate fails validation BEFORE prepare runs
    let prepareCalled = false
    assert.throws(
      () => ledger.compareAndSwapPrepared(
        0,
        () => ({ revision: 1, checksum: 'bad' }),
        () => { prepareCalled = true },
      ),
      { code: 'INVALID_CHECKSUM' },
    )
    assert.equal(prepareCalled, false, `prepare must not run on invalid candidate (${mode})`)

    // 2) Failed updateValidator prevents prepare from running
    assert.throws(
      () => ledger.compareAndSwapPrepared(
        0,
        () => makeGraphDoc(99),
        () => { prepareCalled = true },
      ),
      { code: 'BAD_REVISION' },
    )
    assert.equal(prepareCalled, false, `prepare must not run on invalid transition (${mode})`)

    // 3) Async update rejects with ASYNC_STORE_UPDATE_FORBIDDEN and zero unhandledRejection
    assert.throws(
      () => ledger.compareAndSwapPrepared(
        0,
        async () => { throw new Error('ASYNC_UPDATE_BOOM') },
        () => { prepareCalled = true },
      ),
      { code: 'ASYNC_STORE_UPDATE_FORBIDDEN' },
    )
    assert.equal(prepareCalled, false)

    // 4) Async prepare rejects with ASYNC_STORE_COMMIT_PREPARATION and zero unhandledRejection, without committing!
    assert.throws(
      () => ledger.compareAndSwapPrepared(
        0,
        () => makeGraphDoc(1),
        async () => { throw new Error('ASYNC_PREPARE_BOOM') },
      ),
      { code: 'ASYNC_STORE_COMMIT_PREPARATION' },
    )
    assert.equal(ledger.read(), null, `failed prepare must not commit (${mode})`)

    // 5) Valid synchronous prepare runs in exact order: update -> validate -> validateUpdate -> prepare -> commit
    const order = []
    const ledger2 = adapter.openLedger({
      validate(doc) { order.push('validate'); return validate(doc) },
      validateUpdate(prev, next) { order.push('validateUpdate'); return validateUpdate(prev, next) },
    })
    const committed = ledger2.compareAndSwapPrepared(
      0,
      () => { order.push('update'); return makeGraphDoc(1) },
      (prev, next) => {
        order.push('prepare')
        assert.equal(prev, null)
        assert.equal(next.revision, 1)
      },
    )
    assert.equal(committed.revision, 1)
    assert.deepEqual(order.slice(0, 4), ['update', 'validate', 'validateUpdate', 'prepare'])
  }

  await flushUnhandledRejections()
  assert.deepEqual(unhandled, [], 'zero unhandledRejection expected for rejected async CAS callbacks')
})

// =============================================================================
// P1 #7: Files-mode TrackedGraphStore holds lease through witness finalization &
// survives CAS_CONFLICT and transient witness busy contention
// =============================================================================

test('P1 #7: files-mode TrackedGraphStore holds graph lease through finalization, reconciles CAS_CONFLICT, and retries transient witness busy contention', t => {
  const ws = createTempWorkspace('opencode-r1-7-')
  t.after(ws.cleanup)
  const { validate, validateUpdate } = graphValidators()

  // Scenario A: Another reader calls inspect() during finalization and reconciles PREPARED -> COMMITTED.
  // Writer's witness CAS hits CAS_CONFLICT and must succeed idempotently!
  const storeA = new TrackedGraphStore({
    projectRoot: ws.storageRoot,
    directory: ws.directory,
    validator: validate,
    updateValidator: validateUpdate,
  })
  const origWitnessCas = storeA.witness.compareAndSwap.bind(storeA.witness)
  let witnessCalls = 0
  let leaseHeldDuringFinalize = false
  storeA.witness.compareAndSwap = (expectedRev, fn) => {
    witnessCalls++
    if (witnessCalls === 2) {
      // During finalization (2nd witness write): verify graph lock is STILL held!
      assert.throws(
        () => acquireFileLease(storeA.raw.lock, { busy: 'LOCK_HELD' }),
        { code: 'LOCK_HELD' },
      )
      leaseHeldDuringFinalize = true
      // Simulate another observer reconciling the PREPARED witness first!
      const observer = new TrackedGraphStore({
        projectRoot: ws.storageRoot,
        directory: ws.directory,
        validator: validate,
        updateValidator: validateUpdate,
      })
      assert.equal(observer.inspect().presence.state, 'READY')
    }
    return origWitnessCas(expectedRev, fn)
  }
  const doc1 = storeA.compareAndSwap(0, () => makeGraphDoc(1))
  assert.equal(doc1.revision, 1)
  assert.equal(leaseHeldDuringFinalize, true, 'graph lease must remain held during witness finalization')
  assert.equal(storeA.read().revision, 1)

  // Scenario B: Transient CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL on witness finalization retries and succeeds!
  let busyInjected = 0
  storeA.witness.compareAndSwap = (expectedRev, fn) => {
    if (expectedRev === 3 && busyInjected < 2) {
      busyInjected++
      throw Object.assign(new Error('CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL'), { code: 'CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL' })
    }
    return origWitnessCas(expectedRev, fn)
  }
  const doc2 = storeA.compareAndSwap(1, () => makeGraphDoc(2))
  assert.equal(doc2.revision, 2)
  assert.equal(busyInjected, 2)
  assert.equal(storeA.read().revision, 2)
})

// =============================================================================
// P2 #15: Exclusive blob creation on filesystems without hard links
// =============================================================================

test('P2 #15: exclusive POSIX blob creation works under linkSync ENOTSUP/EXDEV/EPERM, never exposes partial bytes, and never steals a live-PID lock', t => {
  const dir = mkTempDir(t, 'opencode-r1-15-')
  const blobs = createOpencodeBlobStore({ directory: dir }, null)
  for (const code of ['ENOTSUP', 'EOPNOTSUPP', 'ENOSYS', 'EXDEV', 'EPERM']) {
    const spyLink = t.mock.method(fs, 'linkSync', () => {
      throw Object.assign(new Error(code), { code })
    })
    const key = `exclusive-${code}.txt`
    const ref = blobs.writeBytes(key, Buffer.from(`payload-${code}`), { exclusive: true })
    assert.equal(blobs.readText(key), `payload-${code}`)
    assert.equal(ref.sha256, sha256(Buffer.from(`payload-${code}`)))
    // Second exclusive write must fail with EEXIST without clobbering
    assert.throws(
      () => blobs.writeBytes(key, Buffer.from('overwrite'), { exclusive: true }),
      { code: 'EEXIST' },
    )
    assert.equal(blobs.readText(key), `payload-${code}`)
    spyLink.mock.restore()
  }

  // Live-PID exclusive publish lock must NEVER be stolen even if mtime is >30s old!
  const heldKey = 'held-by-live-pid.txt'
  const lockPath = path.join(dir, `.exclusive-publish-${sha256(Buffer.from(heldKey)).slice(0, 16)}.lock`)
  const heldLease = acquireFileLease(lockPath)
  try {
    const oldTime = new Date(Date.now() - 60_000)
    fs.utimesSync(lockPath + '.owner', oldTime, oldTime)
    const spyLink = t.mock.method(fs, 'linkSync', () => {
      throw Object.assign(new Error('ENOTSUP'), { code: 'ENOTSUP' })
    })
    const origDateNow = Date.now
    let ticks = 0
    const spyNow = t.mock.method(Date, 'now', () => origDateNow() + (ticks++ > 2 ? 10_000 : 0))
    try {
      assert.throws(
        () => blobs.writeBytes(heldKey, Buffer.from('blocked'), { exclusive: true }),
        { code: 'EBUSY' },
      )
      assert.equal(fs.existsSync(path.join(dir, heldKey)), false)
    } finally {
      spyNow.mock.restore()
      spyLink.mock.restore()
    }
  } finally {
    heldLease.release()
  }

  // Mid-write ENOSPC never publishes partial bytes at final key
  const origWrite = fs.writeFileSync
  const spyWrite = t.mock.method(fs, 'writeFileSync', (fd, data, ...rest) => {
    if (typeof fd === 'number') {
      throw Object.assign(new Error('ENOSPC'), { code: 'ENOSPC' })
    }
    return origWrite(fd, data, ...rest)
  })
  assert.throws(
    () => blobs.writeBytes('partial.txt', Buffer.from('should-not-appear'), { exclusive: true }),
    { code: 'ENOSPC' },
  )
  spyWrite.mock.restore()
  assert.equal(fs.existsSync(path.join(dir, 'partial.txt')), false)
  assert.deepEqual(fs.readdirSync(dir).filter(name => name.startsWith('.tmp-')), [])
})

// =============================================================================
// P2 #17: Concurrent storage.close() calls agree on completion & rejection
// =============================================================================

test('P2 #17: concurrent storage.close() calls share one single-flight flush+close promise and propagate flushBackup failures while still closing storage & journals', async t => {
  const ws = createTempWorkspace('opencode-r1-17-')
  t.after(ws.cleanup)

  let releaseFlush
  let flushCalls = 0
  let closeCalls = 0
  const fakeStorage = {
    db: null,
    backupAtBoundary: async () => {},
    flushBackup: () => {
      flushCalls++
      return new Promise((_, reject) => {
        releaseFlush = () => reject(Object.assign(new Error('FLUSH_BOOM'), { code: 'FLUSH_BOOM' }))
      })
    },
    close: () => { closeCalls++ },
  }

  // Test ownedStorage path by wrapping storage-adapter directly with real SQLite storage whose flushBackup is mocked
  const realAdapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  const journal = realAdapter.openJournal()
  let journalClosed = false
  const origJournalClose = journal.close.bind(journal)
  journal.close = () => { journalClosed = true; return origJournalClose() }

  let resolveFlush
  let realFlushCount = 0
  let realCloseCount = 0
  const underlying = realAdapter._storage
  const origUnderlyingClose = underlying.close.bind(underlying)
  underlying.flushBackup = () => {
    realFlushCount++
    return new Promise((_, reject) => {
      resolveFlush = () => reject(Object.assign(new Error('FLUSH_FAILED'), { code: 'FLUSH_FAILED' }))
    })
  }
  underlying.close = () => {
    realCloseCount++
    return origUnderlyingClose()
  }

  const p1 = realAdapter.close()
  const p2 = realAdapter.close()
  assert.equal(p1, p2, 'concurrent close() must return the exact same single-flight promise')
  resolveFlush()
  const [r1, r2] = await Promise.allSettled([p1, p2])
  assert.equal(r1.status, 'rejected')
  assert.equal(r2.status, 'rejected')
  assert.equal(r1.reason.code, 'FLUSH_FAILED')
  assert.equal(r2.reason.code, 'FLUSH_FAILED')
  assert.equal(realFlushCount, 1)
  assert.equal(realCloseCount, 1)
  assert.equal(journalClosed, true)

  // Subsequent close() also observes the exact same outcome
  await assert.rejects(() => realAdapter.close(), { code: 'FLUSH_FAILED' })
  assert.equal(flushCalls + closeCalls, 0) // keep fakeStorage referenced cleanly
  assert.equal(typeof fakeStorage.close, 'function')
  assert.equal(releaseFlush, undefined)
})

// =============================================================================
// P2 #18 & #19: Generic v1 ledger documents & ledger.read({}) options handling
// =============================================================================

test('P2 #18 & #19: generic v1 ledger accepts valid non-graph documents, supports read({})/recoveryPlan({})/restore(), and detects tampering in both files and sqlite modes', async t => {
  for (const mode of ['files', 'sqlite']) {
    const ws = createTempWorkspace(`opencode-r1-18-19-${mode}-`)
    const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: mode })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const ledger = adapter.openLedger({
      validate(doc) {
        if (!doc || typeof doc !== 'object' || !Number.isSafeInteger(doc.revision) || typeof doc.value !== 'string') {
          throw Object.assign(new Error('BAD_GENERIC_DOC'), { code: 'BAD_GENERIC_DOC' })
        }
        return doc
      },
      validateUpdate(prev, next) {
        if (next.revision !== (prev?.revision ?? 0) + 1) {
          throw Object.assign(new Error('BAD_GENERIC_REV'), { code: 'BAD_GENERIC_REV' })
        }
      },
    })

    // #19: read(), read({}), read({ reconcilePrepared: false }), read(inspect()), recoveryPlan({})
    assert.equal(ledger.read(), null)
    assert.equal(ledger.read({}), null)
    assert.equal(ledger.read({ reconcilePrepared: false }), null)
    assert.equal(ledger.read(ledger.inspect()), null)
    assert.equal(ledger.recoveryPlan({}).state, 'NEVER_CREATED')

    // #18: Commit generic non-graph document WITHOUT graph-specific checksum or graph.state.active
    const v1 = ledger.compareAndSwap(0, () => ({ revision: 1, value: 'a' }))
    assert.deepEqual(v1, { revision: 1, value: 'a' })
    assert.deepEqual(ledger.read(), { revision: 1, value: 'a' })
    assert.deepEqual(ledger.read({}), { revision: 1, value: 'a' })
    assert.deepEqual(ledger.read(ledger.inspect()), { revision: 1, value: 'a' })

    // Even a document with a user-owned `storageFormat` field must round-trip cleanly (no unitSnapshotCodec clash)
    const v2 = ledger.compareAndSwapPrepared(
      1,
      prev => ({ revision: prev.revision + 1, value: 'b', storageFormat: 'custom-v1' }),
      (prev, next) => {
        assert.equal(prev.value, 'a')
        assert.equal(next.value, 'b')
      },
    )
    assert.deepEqual(v2, { revision: 2, value: 'b', storageFormat: 'custom-v1' })
    assert.deepEqual(ledger.read({}), { revision: 2, value: 'b', storageFormat: 'custom-v1' })

    // Tamper the stored document -> witness detects GRAPH_WITNESS_CONFLICT, recoveryPlan & restore work!
    if (mode === 'files') {
      fs.writeFileSync(path.join(ws.directory, 'dynamic-context.json'), JSON.stringify({ revision: 2, value: 'TAMPERED' }) + '\n')
    } else {
      adapter._storage.db.put('graph/state', Buffer.from(JSON.stringify({ revision: 2, value: 'TAMPERED' }) + '\n'))
    }
    const plan = ledger.recoveryPlan({})
    assert.equal(plan.state, 'GRAPH_WITNESS_CONFLICT')
    assert.equal(plan.canRestore, true)
    assert.equal(plan.activeAttemptPreserved, false)
    assert.throws(() => ledger.read({}), { code: 'GRAPH_RECOVERY_REQUIRED' })

    const restored = ledger.restore(plan.expectedWitnessChecksum)
    assert.equal(restored.restored, true)
    assert.equal(restored.revision, 2)
    assert.equal(restored.activeAttemptPreserved, false)
    assert.deepEqual(ledger.read({}), { revision: 2, value: 'b', storageFormat: 'custom-v1' })
  }
})

// =============================================================================
// P2 #20: Valid blob keys starting with `..` (`..notes`)
// =============================================================================

test('P2 #20: valid blob keys starting with .. (..notes, ..notes/child.txt) succeed while true traversal fails', async t => {
  for (const mode of ['files', 'sqlite']) {
    const ws = createTempWorkspace(`opencode-r1-20-${mode}-`)
    const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: mode })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const blobs = adapter.blobs
    blobs.writeBytes('..notes', Buffer.from('root-dots'))
    blobs.writeBytes('..dir/child.txt', Buffer.from('nested-dots'))

    assert.equal(blobs.exists('..notes'), true)
    assert.equal(blobs.readText('..notes'), 'root-dots')
    assert.equal(blobs.stat('..notes').size, 9)
    assert.equal(blobs.keyFromRef(blobs.refFor('..notes')), '..notes')

    assert.equal(blobs.exists('..dir/child.txt'), true)
    assert.equal(blobs.readText('..dir/child.txt'), 'nested-dots')
    assert.equal(blobs.keyFromRef(blobs.refFor('..dir/child.txt')), '..dir/child.txt')
    assert.deepEqual(blobs.list('..dir'), ['child.txt'])

    blobs.delete('..notes')
    assert.equal(blobs.exists('..notes'), false)

    // True traversal must still be rejected
    for (const bad of ['..', '../escape', 'a/../b', 'a/..']) {
      assert.throws(() => blobs.writeBytes(bad, Buffer.from('x')), { code: 'BLOB_KEY_ESCAPE' })
    }
    assert.equal(blobs.keyFromRef(path.join(ws.directory, '..', 'outside.txt')), null)
  }
})

// =============================================================================
// P2 #21: SQLite readRange past EOF returns empty Uint8Array(0)
// =============================================================================

test('P2 #21: readRange at or past EOF returns empty Uint8Array(0) in both sqlite and files modes', async t => {
  for (const mode of ['sqlite', 'files']) {
    const ws = createTempWorkspace(`opencode-r1-21-${mode}-`)
    const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: mode })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const blobs = adapter.blobs
    blobs.writeBytes('sample.txt', Buffer.from('abcdef'))

    assert.deepEqual(Buffer.from(blobs.readRange('sample.txt', 2, 5)), Buffer.from('cde'))
    assert.equal(blobs.readRange('sample.txt', 6).byteLength, 0)
    assert.equal(blobs.readRange('sample.txt', 100).byteLength, 0)
    assert.equal(blobs.readRange('sample.txt', 100, 200).byteLength, 0)
    assert.equal(blobs.readRange('sample.txt', Infinity).byteLength, 0)
    assert.equal(blobs.readRange('sample.txt', 3, 3).byteLength, 0)
    assert.equal(blobs.readRange('sample.txt', 4, 2).byteLength, 0)
  }
})

// =============================================================================
// P2 #22: SQLite journal strict JSON type lookup & async tx rejection handler
// =============================================================================

test('P2 #22: SqliteFlowJournalStore.findInvocationByField separates booleans/numbers/strings/null and tx() emits zero unhandledRejection', async t => {
  const unhandled = []
  const onUnhandled = reason => unhandled.push(reason)
  process.on('unhandledRejection', onUnhandled)
  t.after(() => process.off('unhandledRejection', onUnhandled))

  for (const mode of ['standalone', 'hosted']) {
    const dir = mkTempDir(t, `opencode-r1-22-${mode}-`)
    let hostDb = null
    let journal
    if (mode === 'hosted') {
      hostDb = new WorkflowDatabase(dir, 'fixture', { create: true })
      journal = new SqliteFlowJournalStore({ workflowDatabase: hostDb })
    } else {
      journal = new SqliteFlowJournalStore({ directory: dir })
    }
    t.after(() => {
      journal.close()
      hostDb?.close()
    })

    const bind = (id, flag) => journal.bindInvocation(
      { id, hook: 'betweenUnits', scope: 'root', profile: 'p1', status: 'running', flag },
      { id: 'p1' },
    )
    bind('inv-num-1', 1)
    bind('inv-num-0', 0)
    bind('inv-str-1', '1')
    bind('inv-null', null)

    // Before inserting booleans: true/false must NOT match 1/0!
    assert.equal(journal.findInvocationByField('betweenUnits', 'root', 'flag', true), undefined)
    assert.equal(journal.findInvocationByField('betweenUnits', 'root', 'flag', false), undefined)
    assert.equal(journal.findInvocationByField('betweenUnits', 'root', 'flag', 1)?.id, 'inv-num-1')
    assert.equal(journal.findInvocationByField('betweenUnits', 'root', 'flag', 0)?.id, 'inv-num-0')
    assert.equal(journal.findInvocationByField('betweenUnits', 'root', 'flag', '1')?.id, 'inv-str-1')
    assert.equal(journal.findInvocationByField('betweenUnits', 'root', 'flag', null)?.id, 'inv-null')

    // After inserting booleans: exact type matching works in both directions
    bind('inv-bool-true', true)
    bind('inv-bool-false', false)
    assert.equal(journal.findInvocationByField('betweenUnits', 'root', 'flag', true)?.id, 'inv-bool-true')
    assert.equal(journal.findInvocationByField('betweenUnits', 'root', 'flag', false)?.id, 'inv-bool-false')
    assert.equal(journal.findInvocationByField('betweenUnits', 'root', 'flag', 1)?.id, 'inv-num-1')
    assert.equal(journal.findInvocationByField('betweenUnits', 'root', 'flag', 0)?.id, 'inv-num-0')

    // Async tx outer & nested must throw FLOW_ASYNC_TRANSACTION with zero unhandledRejection
    assert.throws(
      () => journal.tx(async () => { throw new Error('JOURNAL_ASYNC_OUTER') }),
      { code: 'FLOW_ASYNC_TRANSACTION' },
    )
    assert.throws(
      () => journal.tx(() => {
        journal.markSource('outer-src', 'root')
        journal.tx(async () => {
          journal.markSource('inner-src', 'root')
          throw new Error('JOURNAL_ASYNC_INNER')
        })
      }),
      { code: 'FLOW_ASYNC_TRANSACTION' },
    )
    assert.equal(journal.hasSource('outer-src'), false)
    assert.equal(journal.hasSource('inner-src'), false)
  }

  await flushUnhandledRejections()
  assert.deepEqual(unhandled, [], 'no unhandledRejection expected from rejected async journal transactions')
})

// =============================================================================
// P2 #24 & #25: ZIP prefix collisions & UTF-8 BOM preservation
// =============================================================================

test('P2 #24 & #25: zipInventoryBuffer and zipInventoryFile reject file/directory prefix collisions and preserve leading UTF-8 BOM', async t => {
  const dir = mkTempDir(t, 'opencode-r1-24-25-')
  async function inspectBoth(buf, tag) {
    const fromBuf = await zipInventoryBuffer(buf)
    const file = path.join(dir, `${tag}.zip`)
    fs.writeFileSync(file, buf)
    const fd = fs.openSync(file, 'r')
    try {
      const fromFile = await zipInventoryFile(fd, buf.length)
      assert.deepEqual(fromFile, fromBuf)
      return fromBuf
    } finally {
      fs.closeSync(fd)
    }
  }

  // #24: All incompatible file/dir prefix collisions must be rejected in both buffer & file inventories
  const collisions = [
    ['docs', 'docs/readme'],
    ['docs/readme', 'docs'],
    ['docs', 'docs/'],
    ['docs/', 'docs'],
    ['a/b/c', 'a/b'],
    ['a/b', 'a/b/c'],
  ]
  for (const [idx, [first, second]] of collisions.entries()) {
    const zip = buildZip([
      { name: first, data: first.endsWith('/') ? '' : 'one' },
      { name: second, data: second.endsWith('/') ? '' : 'two' },
    ])
    await assert.rejects(
      () => zipInventoryBuffer(zip),
      { code: 'DELIVERY_EVIDENCE_INVALID' },
      `buffer should reject collision ${first} + ${second}`,
    )
    const file = path.join(dir, `collision-${idx}.zip`)
    fs.writeFileSync(file, zip)
    const fd = fs.openSync(file, 'r')
    try {
      await assert.rejects(
        () => zipInventoryFile(fd, zip.length),
        { code: 'DELIVERY_EVIDENCE_INVALID' },
        `file should reject collision ${first} + ${second}`,
      )
    } finally {
      fs.closeSync(fd)
    }
  }

  // Legitimate explicit directory entry + child file succeeds in both orders
  const validDirZip = buildZip([
    { name: 'docs/', data: '' },
    { name: 'docs/readme.txt', data: 'hello' },
  ])
  const validEntries = await inspectBoth(validDirZip, 'valid-dir')
  assert.deepEqual(validEntries.map(e => [e.path, e.kind]), [
    ['docs/', 'directory'],
    ['docs/readme.txt', 'file'],
  ])

  // #25: Leading UTF-8 BOM (0xEF 0xBB 0xBF -> \uFEFF) must be preserved, NOT stripped!
  const bomName = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('readme.txt', 'utf8')])
  const bomZip = buildZip([
    { name: bomName, data: 'bom-file', flags: 2048 },
    { name: 'readme.txt', data: 'plain-file', flags: 2048 },
  ])
  const bomEntries = await inspectBoth(bomZip, 'bom-preserved')
  assert.deepEqual(
    bomEntries.map(e => e.path),
    ['\uFEFFreadme.txt', 'readme.txt'],
    'leading UTF-8 BOM must be preserved verbatim in ZIP member names',
  )
})
