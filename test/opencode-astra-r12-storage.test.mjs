// SPDX-License-Identifier: GPL-3.0-only
/**
 * Adversarial Audit Round 12 (OpenCode Codex Astra Max #1–#8)
 * + Proactive Cross-Pollinations:
 *   - Pi R14 (#2 Darwin SQLite vs disk shadow evidence, #6 ledger leases, #8 markerless pre-R13 POSIX streams)
 *   - DSH R15 (#7 display_index FK migration, #8 Windows empty CS dir Box)
 *   - Pi R15 (#1 SQLite physical fallback proof path, #2 live read-only TEMP VIEW invalidation,
 *             #3/#7/#8 restore()/compareAndSwapPrepared() pending lease draining, #9 state_history doc_id provenance)
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { preActivationHistory } from 'unitflow-core/engine/runtime/planning-history.mjs'
import { digest } from 'unitflow-core/graph'
import { unitFlowPlugin } from '../index.mjs'
import { createOpencodeBlobStore } from '../adapter/blob-store.mjs'
import { createOpencodeStorageAdapter } from '../adapter/storage-adapter.mjs'
import { createSessionPorts } from '../adapter/session-adapter.mjs'
import { TrackedGraphStore } from '../adapter/graph-presence.mjs'
import { WorkflowDatabase } from '../adapter/workflow-database.mjs'
import {
  beginBlobsTxEpoch,
  readBlobsTxEpoch,
} from '../platform/store.mjs'

function sha256(value) {
  return createHash('sha256').update(value).digest('hex')
}

function mkTempDir(t, prefix) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  t.after(() => {
    try { fs.chmodSync(dir, 0o700) } catch {}
    try { fs.rmSync(dir, { recursive: true, force: true }) } catch {}
  })
  return dir
}

function createTempWorkspace(t, prefix) {
  const base = mkTempDir(t, prefix)
  const projectRoot = path.join(base, 'project')
  const storageRoot = path.join(base, 'storage')
  const directory = path.join(storageRoot, 'session-1')
  fs.mkdirSync(projectRoot, { recursive: true, mode: 0o700 })
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 })
  return { base, projectRoot, storageRoot, directory }
}

const genericLedgerOptions = {
  codec: null,
  validate(doc) {
    if (!doc || typeof doc !== 'object' || !Number.isSafeInteger(doc.revision) || doc.revision < 1) {
      throw Object.assign(new Error('INVALID_DOC'), { code: 'INVALID_DOC' })
    }
  },
  validateUpdate(before, after) {
    if ((before?.revision ?? 0) + 1 !== after.revision) {
      throw Object.assign(new Error('INVALID_REV_STEP'), { code: 'INVALID_REV_STEP' })
    }
  },
}

// =============================================================================
// 1. [OC R12 #1 + Pi R14 #8 + Pi R15 #2 + Pi R15 #9]
//    SQLite atomic snapshot migration (2-connection concurrent race),
//    live read-only TEMP VIEW invalidation, markerless pre-R13 POSIX
//    stream-only & content-deduplicated state_history preservation
// =============================================================================

test('[OC R12 #1 + Pi R14 #8 + Pi R15 #2 + Pi R15 #9] SQLite atomic snapshot migration resists 2-connection races, dynamically invalidates open read-only TEMP VIEWs, and preserves pre-R13 POSIX streams and content-deduplicated state_history', async t => {
  // (a) OC R12 #1: Concurrent 2-connection SQLite race — a child process holds
  //     BEGIN IMMEDIATE, writes `streams('finance\\weekly')` + `meta('posix_literal_keys','1')`,
  //     holds the lock for 200ms, then commits while parent opens WorkflowDatabase in
  //     BOTH readOnly: false (serializes via BEGIN IMMEDIATE) and readOnly: true (single BEGIN snapshot).
  {
    const dir = mkTempDir(t, 'opencode-r12-1-race-')
    const db0 = new WorkflowDatabase(dir, 'bind-race', { create: true, platform: 'win32' })
    db0.put('legacy/win.txt', 'WIN-LEGACY')
    db0.close()

    // Seed unstamped legacy Windows row (`files.parent !== path.posix.dirname(name)`) without posix_literal_keys
    const seed = new DatabaseSync(path.join(dir, 'workflow.sqlite'))
    seed.exec('PRAGMA foreign_keys=OFF')
    seed.prepare("UPDATE files SET name='legacy\\win.txt', parent='legacy' WHERE name='legacy/win.txt'").run()
    seed.prepare("DELETE FROM meta WHERE key='posix_literal_keys'").run()
    seed.close()

    const dbModuleUrl = new URL('../adapter/workflow-database.mjs', import.meta.url).href
    const childScript = `
      import { WorkflowDatabase } from ${JSON.stringify(dbModuleUrl)};
      const db = new WorkflowDatabase(process.argv[1], 'bind-race', { platform: 'linux' });
      db.transaction(() => {
        db.appendStream('finance\\\\weekly', 0, Buffer.from('LIVE'));
        process.stdout.write('LOCKED\\n');
        const end = Date.now() + 220;
        while (Date.now() < end) {}
      });
      db.close();
      process.stdout.write('COMMITTED\\n');
    `
    const child = spawn(process.execPath, ['--input-type=module', '-e', childScript, dir], { stdio: ['ignore', 'pipe', 'pipe'] })
    let out = ''
    let err = ''
    child.stderr.on('data', d => { err += String(d) })
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('timed out waiting for child LOCKED: ' + err)), 10000)
      child.stdout.on('data', d => {
        out += String(d)
        if (out.includes('LOCKED')) {
          clearTimeout(timer)
          resolve()
        }
      })
      child.once('exit', code => {
        clearTimeout(timer)
        if (!out.includes('LOCKED')) reject(new Error(`child exited ${code}: ${err}`))
      })
    })

    // While child holds BEGIN IMMEDIATE, open read-only snapshot FIRST (sees clean pre-commit snapshot)
    const roDuring = new WorkflowDatabase(dir, 'bind-race', { readOnly: true, platform: 'linux' })
    try {
      assert.equal(roDuring.read('legacy/win.txt').toString('utf8'), 'WIN-LEGACY')
      assert.equal(roDuring.readStream('finance/weekly').toString('utf8'), '')
    } finally {
      roDuring.close()
    }

    // Now open writable while child still holds BEGIN IMMEDIATE -> blocks until child COMMITs,
    // then reads meta('posix_literal_keys')='1' + streams inside ONE BEGIN IMMEDIATE snapshot!
    const rwOpen = new WorkflowDatabase(dir, 'bind-race', { readOnly: false, platform: 'linux' })
    const exitCode = await new Promise(resolve => child.once('exit', resolve))
    assert.equal(exitCode, 0, 'child writer exited cleanly: ' + err)
    try {
      assert.equal(rwOpen.posixLiteralKeys, true)
      assert.equal(rwOpen.read('legacy/win.txt').toString('utf8'), 'WIN-LEGACY')
      // Concurrent POSIX literal backslash stream MUST NOT have been rewritten to `finance/weekly`!
      assert.equal(rwOpen.readStream('finance\\weekly').toString('utf8'), 'LIVE')
      assert.equal(rwOpen.readStream('finance/weekly').toString('utf8'), '')
    } finally {
      rwOpen.close()
    }
  }

  // (b) Pi R14 #8: Markerless pre-R13 POSIX stream-only DB (no meta table, no files rows)
  //     preserves literal `\` streams across POSIX reopens while win32 still detects collision.
  {
    const dir = mkTempDir(t, 'opencode-r14-8-streams-')
    const db0 = new WorkflowDatabase(dir, 'bind-pre13-streams', { create: true, platform: 'linux' })
    db0.appendStream('finance\\weekly', 0, Buffer.from('BACK'))
    db0.appendStream('finance/weekly', 0, Buffer.from('SLASH'))
    db0.close()

    const raw = new DatabaseSync(path.join(dir, 'workflow.sqlite'))
    raw.exec('DROP TABLE IF EXISTS meta')
    raw.close()

    for (const readOnly of [true, false]) {
      const db = new WorkflowDatabase(dir, 'bind-pre13-streams', { readOnly, platform: 'linux' })
      try {
        assert.equal(db.readStream('finance\\weekly').toString('utf8'), 'BACK')
        assert.equal(db.readStream('finance/weekly').toString('utf8'), 'SLASH')
      } finally {
        db.close()
      }
    }
    for (const readOnly of [true, false]) {
      assert.throws(
        () => new WorkflowDatabase(dir, 'bind-pre13-streams', { readOnly, platform: 'win32' }),
        { code: 'WORKFLOW_STORAGE_KEY_COLLISION' },
      )
    }
  }

  // (c) Pi R15 #9: Pre-R13 POSIX DB where two keys `a/b` and `a\b` had IDENTICAL
  //     content-deduplicated `doc` ID and `rev=1` in `state_history`, and `a\b` was removed:
  //     MUST NOT treat identical content-deduplicated `doc_id` as Windows provenance!
  {
    const dir = mkTempDir(t, 'opencode-r15-9-dedup-history-')
    const db0 = new WorkflowDatabase(dir, 'bind-pre13-hist', { create: true, platform: 'linux' })
    db0.put('a/b', 'IDENTICAL-CONTENT', { revision: 1 })
    db0.put('a\\b', 'IDENTICAL-CONTENT', { revision: 1 })
    db0.remove('a\\b')
    db0.close()

    // Simulate pre-R13 DB: no meta table, no tombstones, only `files('a/b')` remains while
    // `state_history` has both `'a/b'` (ordinal 1, rev 1, doc X) and `'a\\b'` (ordinal 1, rev 1, doc X).
    const raw = new DatabaseSync(path.join(dir, 'workflow.sqlite'))
    raw.exec('DROP TABLE IF EXISTS meta')
    raw.exec('DELETE FROM blob_tombstones')
    const histRows = raw.prepare('SELECT series, ordinal, rev, doc FROM state_history ORDER BY series').all()
    assert.equal(histRows.length, 2)
    assert.equal(histRows[0].doc, histRows[1].doc, 'fixture verifies identical content-deduplicated doc_id')
    raw.close()

    for (const readOnly of [true, false]) {
      const db = new WorkflowDatabase(dir, 'bind-pre13-hist', { readOnly, platform: 'linux' })
      try {
        assert.equal(db.read('a/b').toString('utf8'), 'IDENTICAL-CONTENT')
        assert.equal(db.q('SELECT count(*) AS n FROM state_history WHERE series=?').get('a/b').n, 1)
        assert.equal(db.q('SELECT count(*) AS n FROM state_history WHERE series=?').get('a\\b').n, 1)
      } finally {
        db.close()
      }
    }
  }

  // (d) Pi R15 #2: Open read-only SQLite TEMP VIEW live invalidation after concurrent
  //     writable migration (tested BOTH when `main.meta` was absent AND when `main.meta` existed!)
  for (const dropMeta of [true, false]) {
    const dir = mkTempDir(t, `opencode-r15-2-live-view-${dropMeta ? 'nometa' : 'meta'}-`)
    const db0 = new WorkflowDatabase(dir, 'bind-live-view', { create: true, platform: 'win32' })
    db0.put('docs/note.txt', 'WIN-ORIG')
    db0.setTombstone('docs/deleted')
    db0.close()

    const raw = new DatabaseSync(path.join(dir, 'workflow.sqlite'))
    raw.exec('PRAGMA foreign_keys=OFF')
    raw.prepare("UPDATE files SET name='docs\\note.txt', parent='docs' WHERE name='docs/note.txt'").run()
    raw.prepare("UPDATE blob_tombstones SET name='docs\\deleted' WHERE name='docs/deleted'").run()
    if (dropMeta) raw.exec('DROP TABLE IF EXISTS meta')
    else raw.exec('DELETE FROM meta')
    raw.close()

    // Open read-only connection FIRST while legacy backslash rows are unmigrated
    const ro = new WorkflowDatabase(dir, 'bind-live-view', { readOnly: true, platform: 'linux' })
    try {
      assert.equal(ro.read('docs/note.txt').toString('utf8'), 'WIN-ORIG')
      assert.equal(ro.hasTombstone('docs/deleted'), true)

      // While `ro` stays OPEN, another writable connection migrates DB and writes a NEW
      // genuine POSIX literal backslash file `docs\note.txt`!
      const rw = new WorkflowDatabase(dir, 'bind-live-view', { readOnly: false, platform: 'linux' })
      try {
        assert.equal(
          rw.q("SELECT value FROM main.meta WHERE key='legacy_paths_migrated'").get()?.value,
          '1',
          'writable migration MUST stamp meta(legacy_paths_migrated, 1)',
        )
        rw.put('docs\\note.txt', 'NEW-POSIX-LITERAL')
      } finally {
        rw.close()
      }

      // Already-open `ro` MUST immediately deactivate stale `temp.key_map` and see BOTH rows distinctly!
      assert.equal(ro.read('docs/note.txt').toString('utf8'), 'WIN-ORIG')
      assert.equal(ro.read('docs\\note.txt').toString('utf8'), 'NEW-POSIX-LITERAL')
      assert.equal(ro.hasTombstone('docs/deleted'), true)
    } finally {
      ro.close()
    }
  }
})

// =============================================================================
// 2. [OC R12 #6 + DSH R15 #7]
//    Unstamped legacy Windows DB with referencing `display_index` FK +
//    `blob_tombstones` migrates cleanly on POSIX in BOTH read-only & writable modes
// =============================================================================

test('[OC R12 #6 + DSH R15 #7] unstamped legacy Windows DB migrates display_index FK without SQLite 787 and migrates blob_tombstones in both read-only and writable modes', t => {
  const dir = mkTempDir(t, 'opencode-r12-6-fk-tomb-')
  const viewId = '11111111-2222-4333-8444-555555555555'
  const viewKeySlash = `execution-view-v1/${viewId}.json`
  const viewKeyBack = `execution-view-v1\\${viewId}.json`
  const displayPayload = JSON.stringify({
    id: viewId,
    key: 'plan-view',
    sequence: 1,
    revision: 1,
    state: 'READY',
  })

  const db0 = new WorkflowDatabase(dir, 'bind-fk-tomb', { create: true, platform: 'win32' })
  db0.put(viewKeySlash, displayPayload)
  db0.put('docs/keep.txt', 'KEEP', { revision: 1 })
  db0.appendStream('logs/run1', 0, Buffer.from('STREAM-1'))
  db0.setTombstone('docs/draft')
  db0.setTombstone('docs/both')
  db0.close()

  // Simulate an unstamped legacy Windows DB with backslash keys across files,
  // display_index (FK -> files), state_history, streams/stream_parts, and blob_tombstones
  // (including duplicate tombstone `docs\both` + `docs/both`!).
  const raw = new DatabaseSync(path.join(dir, 'workflow.sqlite'))
  raw.exec('DROP TABLE IF EXISTS meta')
  raw.exec('PRAGMA foreign_keys=OFF')
  raw.prepare("UPDATE files SET name=?, parent='execution-view-v1' WHERE name=?").run(viewKeyBack, viewKeySlash)
  raw.prepare('UPDATE display_index SET name=? WHERE name=?').run(viewKeyBack, viewKeySlash)
  raw.prepare("UPDATE files SET name='docs\\keep.txt', parent='docs' WHERE name='docs/keep.txt'").run()
  raw.prepare("UPDATE state_history SET series='docs\\keep.txt' WHERE series='docs/keep.txt'").run()
  raw.prepare("UPDATE streams SET name='logs\\run1' WHERE name='logs/run1'").run()
  raw.prepare("UPDATE stream_parts SET name='logs\\run1' WHERE name='logs/run1'").run()
  raw.prepare("UPDATE blob_tombstones SET name='docs\\draft' WHERE name='docs/draft'").run()
  raw.prepare("INSERT OR IGNORE INTO blob_tombstones(name) VALUES('docs\\both')").run()
  raw.close()

  // (a) Read-only POSIX open MUST see migrated display_index AND migrated tombstones!
  const ro = new WorkflowDatabase(dir, 'bind-fk-tomb', { readOnly: true, platform: 'linux' })
  try {
    assert.equal(ro.read(viewKeySlash).toString('utf8'), displayPayload)
    assert.equal(ro.q('SELECT name FROM display_index WHERE id=?').get(viewId)?.name, viewKeySlash)
    assert.equal(ro.read('docs/keep.txt').toString('utf8'), 'KEEP')
    assert.equal(ro.readStream('logs/run1').toString('utf8'), 'STREAM-1')
    assert.equal(ro.hasTombstone('docs/draft'), true, 'read-only POSIX open MUST migrate legacy Windows blob_tombstones')
    assert.equal(ro.hasTombstone('docs/both'), true)
  } finally {
    ro.close()
  }

  // (b) Writable POSIX open MUST migrate cleanly with ZERO SQLite error 787!
  const rw = new WorkflowDatabase(dir, 'bind-fk-tomb', { readOnly: false, platform: 'linux' })
  try {
    assert.deepEqual(rw.db.prepare('PRAGMA foreign_key_check').all(), [], 'ZERO foreign key violations after migration')
    assert.equal(rw.read(viewKeySlash).toString('utf8'), displayPayload)
    assert.equal(rw.q('SELECT name FROM main.display_index WHERE id=?').get(viewId)?.name, viewKeySlash)
    assert.equal(rw.q('SELECT name FROM main.files WHERE name=?').get(viewKeySlash)?.name, viewKeySlash)
    assert.equal(rw.read('docs/keep.txt').toString('utf8'), 'KEEP')
    assert.equal(rw.readStream('logs/run1').toString('utf8'), 'STREAM-1')
    assert.equal(rw.hasTombstone('docs/draft'), true)
    assert.equal(rw.hasTombstone('docs/both'), true)
    assert.equal(rw.q("SELECT name FROM main.blob_tombstones WHERE name='docs\\draft'").get(), undefined)
    assert.equal(rw.q("SELECT name FROM main.blob_tombstones WHERE name='docs\\both'").get(), undefined)
  } finally {
    rw.close()
  }
})

// =============================================================================
// 3. [OC R12 #2 (P1)]
//    beginBlobsTxEpoch().finish() must NOT set `finished = true` before the
//    even-epoch rename/sync succeeds; `.blobs-tx.lock` stays held until finish()
//    succeeds, and `close()` / next `tx()` retries even-epoch publish FIRST
// =============================================================================

test('[OC R12 #2] beginBlobsTxEpoch().finish() EIO keeps epoch retryable and holds .blobs-tx.lock until close() or next tx() publishes the even epoch first', async t => {
  if (process.platform === 'win32') return

  // (a) Direct unit verification of beginBlobsTxEpoch().finish() retryability
  {
    const dir = mkTempDir(t, 'opencode-r12-2-unit-')
    const epochPath = path.join(dir, '.blobs-tx.epoch')
    const epoch = beginBlobsTxEpoch(dir)
    assert.equal(readBlobsTxEpoch(dir).seq, 1)
    assert.equal(epoch.isFinished(), false)

    const origRename = fs.renameSync
    let failedOnce = false
    const spyRename = t.mock.method(fs, 'renameSync', (from, to) => {
      if (!failedOnce && path.resolve(String(to)) === path.resolve(epochPath)) {
        failedOnce = true
        throw Object.assign(new Error('EIO: simulated even-epoch rename failure'), { code: 'EIO' })
      }
      return origRename(from, to)
    })
    try {
      assert.throws(() => epoch.finish(), { code: 'EIO' })
      assert.equal(failedOnce, true)
      assert.equal(epoch.isFinished(), false, 'finished MUST stay false after rename EIO')
      assert.equal(readBlobsTxEpoch(dir).seq, 1, 'epoch MUST remain odd 1 on disk')

      // Retry finish() after EIO clears -> MUST publish even 2!
      epoch.finish()
      assert.equal(epoch.isFinished(), true)
      assert.equal(readBlobsTxEpoch(dir).seq, 2)
    } finally {
      spyRename.mock.restore()
    }
  }

  // (b) End-to-end BlobStore + StorageAdapter.close() retry on even-epoch rename EIO
  {
    const ws = createTempWorkspace(t, 'opencode-r12-2-close-')
    const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files' })
    const otherBlobs = createOpencodeBlobStore({ ...ws, filesMode: true })
    t.after(async () => { try { await adapter.close() } catch {} })

    const epochPath = path.join(ws.directory, '.blobs-tx.epoch')
    const ownerPath = path.join(ws.directory, '.blobs-tx.lock.owner')
    const origExists = fs.existsSync
    const origRename = fs.renameSync
    let evenRenameFailsRemaining = 2

    const spyExists = t.mock.method(fs, 'existsSync', p => {
      if (String(p).endsWith('/flock')) return false
      return origExists(p)
    })
    const spyRename = t.mock.method(fs, 'renameSync', (from, to) => {
      if (evenRenameFailsRemaining > 0 && path.resolve(String(to)) === path.resolve(epochPath)) {
        const cur = readBlobsTxEpoch(ws.directory)
        if (cur.present && cur.seq % 2 === 1) {
          evenRenameFailsRemaining--
          throw Object.assign(new Error('EIO: even epoch rename failed'), { code: 'EIO' })
        }
      }
      return origRename(from, to)
    })

    try {
      // tx() writes file and hits EIO publishing even epoch 2!
      assert.throws(() => {
        adapter.blobs.tx(() => {
          adapter.blobs.writeBytes('data.txt', Buffer.from('payload-1'))
        })
      }, { code: 'EIO' })

      assert.equal(readBlobsTxEpoch(ws.directory).seq, 1, 'epoch MUST still be odd 1')
      assert.equal(origExists(ownerPath), true, '.blobs-tx.lock MUST NOT be released while epoch is odd 1')
      assert.equal(adapter._hasUnclosedResources(), true)
      assert.throws(() => otherBlobs.writeBytes('other.txt', Buffer.from('x')), { code: 'EBUSY' })

      // First close(): EIO still active -> MUST reject EIO, keep odd 1 & keep lock held!
      await assert.rejects(() => adapter.close(), { code: 'EIO' })
      assert.equal(readBlobsTxEpoch(ws.directory).seq, 1)
      assert.equal(origExists(ownerPath), true, 'lock MUST still be held after failed close()')
      assert.equal(adapter._hasUnclosedResources(), true)

      // Second close(): EIO cleared -> publishes even epoch 2 FIRST, THEN releases lock!
      await adapter.close()
      assert.equal(readBlobsTxEpoch(ws.directory).seq, 2, 'close() MUST finish even epoch 2 before returning')
      assert.equal(origExists(ownerPath), false, '.blobs-tx.lock MUST be released after even epoch 2 succeeds')
      assert.equal(adapter._hasUnclosedResources(), false)
      assert.equal(otherBlobs.readText('data.txt'), 'payload-1')
    } finally {
      spyRename.mock.restore()
      spyExists.mock.restore()
    }
  }

  // (c) Next tx() retries even-epoch publish FIRST and then commits next transaction cleanly
  {
    const ws = createTempWorkspace(t, 'opencode-r12-2-next-tx-')
    const blobs = createOpencodeBlobStore({ ...ws, filesMode: true })
    const epochPath = path.join(ws.directory, '.blobs-tx.epoch')
    const ownerPath = path.join(ws.directory, '.blobs-tx.lock.owner')
    const origExists = fs.existsSync
    const origRename = fs.renameSync
    let failOnce = true

    const spyExists = t.mock.method(fs, 'existsSync', p => {
      if (String(p).endsWith('/flock')) return false
      return origExists(p)
    })
    const spyRename = t.mock.method(fs, 'renameSync', (from, to) => {
      if (failOnce && path.resolve(String(to)) === path.resolve(epochPath)) {
        const cur = readBlobsTxEpoch(ws.directory)
        if (cur.present && cur.seq % 2 === 1) {
          failOnce = false
          throw Object.assign(new Error('EIO: transient even epoch rename failure'), { code: 'EIO' })
        }
      }
      return origRename(from, to)
    })

    try {
      assert.throws(() => {
        blobs.tx(() => { blobs.writeBytes('first.txt', Buffer.from('ONE')) })
      }, { code: 'EIO' })
      assert.equal(readBlobsTxEpoch(ws.directory).seq, 1)
      assert.equal(origExists(ownerPath), true)

      blobs.tx(() => { blobs.writeBytes('second.txt', Buffer.from('TWO')) })
      assert.equal(readBlobsTxEpoch(ws.directory).seq, 4)
      assert.equal(origExists(ownerPath), false)
      assert.equal(blobs.readText('first.txt'), 'ONE')
      assert.equal(blobs.readText('second.txt'), 'TWO')
    } finally {
      spyRename.mock.restore()
      spyExists.mock.restore()
    }
  }
})

// =============================================================================
// 4. [OC R12 #3]
//    Graph inspection writer A -> writer B handoff (odd 1 tx-A -> odd 3 tx-B)
//    MUST NOT falsely declare WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION
// =============================================================================

test('[OC R12 #3] TrackedGraphStore.inspect() treats odd 1 (tx-A) -> odd 3 (tx-B) handoff as live forward progress (BUSY / retry to READY), while identical stranded odd recheck still throws INCOMPLETE_TRANSACTION', async t => {
  if (process.platform === 'win32') return

  const ws = createTempWorkspace(t, 'opencode-r12-3-handoff-')
  const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(async () => { try { await adapter.close() } catch {} })
  const ledger = adapter.openLedger(genericLedgerOptions)
  ledger.compareAndSwap(0, () => ({ revision: 1, title: 'rev1' }))

  const epochPath = path.join(ws.directory, '.blobs-tx.epoch')
  const roAdapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files', readOnly: true })
  t.after(async () => { try { await roAdapter.close() } catch {} })
  const roLedger = roAdapter.openLedger(genericLedgerOptions)

  // (a) Writer A (odd 1, tx-A) -> Writer B (odd 3, tx-B) with no lock owner in gap ->
  //     with timeoutMs: 0 MUST throw WORKFLOW_STORAGE_BUSY (NOT INCOMPLETE_TRANSACTION)!
  {
    const origReadFile = fs.readFileSync
    let epochReads = 0
    const spyRead = t.mock.method(fs, 'readFileSync', (fdOrPath, ...rest) => {
      if (typeof fdOrPath === 'number') {
        const st = fs.fstatSync(fdOrPath, { bigint: true })
        const epStat = fs.lstatSync(epochPath, { throwIfNoEntry: false, bigint: true })
        if (epStat && st.dev === epStat.dev && st.ino === epStat.ino) {
          epochReads++
          if (epochReads === 1) return JSON.stringify({ seq: 1, txId: 'writer-A' }) + '\n'
          return JSON.stringify({ seq: 3, txId: 'writer-B' }) + '\n'
        }
      }
      return origReadFile.call(fs, fdOrPath, ...rest)
    })
    try {
      assert.throws(
        () => roLedger.inspect({ epochWaitMs: 0 }),
        { code: 'WORKFLOW_STORAGE_BUSY' },
      )
    } finally {
      spyRead.mock.restore()
    }
  }

  // (b) Writer A (odd 1) -> Writer B (odd 3) -> Writer B finishes (even 4) ->
  //     inspect() retries cleanly and returns READY!
  {
    const origReadFile = fs.readFileSync
    let epochReads = 0
    const spyRead = t.mock.method(fs, 'readFileSync', (fdOrPath, ...rest) => {
      if (typeof fdOrPath === 'number') {
        const st = fs.fstatSync(fdOrPath, { bigint: true })
        const epStat = fs.lstatSync(epochPath, { throwIfNoEntry: false, bigint: true })
        if (epStat && st.dev === epStat.dev && st.ino === epStat.ino) {
          epochReads++
          if (epochReads === 1) return JSON.stringify({ seq: 1, txId: 'writer-A' }) + '\n'
          if (epochReads === 2) return JSON.stringify({ seq: 3, txId: 'writer-B' }) + '\n'
          return JSON.stringify({ seq: 4, txId: 'writer-B' }) + '\n'
        }
      }
      return origReadFile.call(fs, fdOrPath, ...rest)
    })
    try {
      const result = roLedger.inspect({ epochWaitMs: 500 })
      assert.equal(result.presence.state, 'READY')
      assert.equal(result.state.revision, 1)
    } finally {
      spyRead.mock.restore()
    }
  }

  // (c) Identical stranded odd epoch (odd 1 tx-A == odd 1 tx-A) with no live lock owner ->
  //     MUST still throw WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION!
  fs.writeFileSync(epochPath, JSON.stringify({ seq: 5, txId: 'crashed-tx-5' }) + '\n', { mode: 0o600 })
  assert.throws(
    () => roLedger.inspect({ epochWaitMs: 500 }),
    { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
  )
})

// =============================================================================
// 5. [OC R12 #4]
//    Dead writer's `.blobs-tx.lock.owner` sentinel on committed EVEN epoch `2`
//    returns committed bytes immediately instead of exhausting retries / BUSY
// =============================================================================

function makeLocalOwnerRecord(pid) {
  const rec = { token: randomUUID(), pid, host: os.hostname(), backend: 'wx', acquiredAt: Date.now() }
  if (process.platform === 'linux') {
    try { rec.boot = fs.readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim() } catch {}
    try { rec.pidNamespace = fs.readlinkSync('/proc/self/ns/pid') } catch {}
    try { rec.machine = fs.readFileSync('/etc/machine-id', 'utf8').trim() } catch {}
  }
  return rec
}

test('[OC R12 #4] dead writer sentinel on committed EVEN epoch 2 returns committed bytes immediately while live writer sentinel still throws BUSY', async t => {
  if (process.platform === 'win32') return

  const ws = createTempWorkspace(t, 'opencode-r12-4-dead-even-')
  const rwBlobs = createOpencodeBlobStore({ ...ws, filesMode: true })
  const roBlobs = createOpencodeBlobStore({ ...ws, filesMode: true, readOnly: true })
  rwBlobs.writeBytes('report.txt', Buffer.from('committed-even-v2'))

  const epochPath = path.join(ws.directory, '.blobs-tx.epoch')
  const ownerPath = path.join(ws.directory, '.blobs-tx.lock.owner')
  assert.equal(readBlobsTxEpoch(ws.directory).seq, 2)

  // Write a realistic local dead-PID wx sentinel alongside clean EVEN epoch 2
  fs.writeFileSync(
    ownerPath,
    JSON.stringify(makeLocalOwnerRecord(999999999)),
    { mode: 0o600 },
  )

  // (a) Read-only handle returns committed bytes IMMEDIATELY (no retry exhaustion!)
  const t0 = Date.now()
  assert.equal(roBlobs.readText('report.txt'), 'committed-even-v2')
  assert.ok(Date.now() - t0 < 1500, 'read-only read on dead sentinel + even epoch MUST return immediately')

  // (b) Writable handle on read-only (chmod 0o500) dir also falls back and returns committed bytes immediately!
  fs.chmodSync(ws.directory, 0o500)
  try {
    const t1 = Date.now()
    assert.equal(rwBlobs.readText('report.txt'), 'committed-even-v2')
    assert.ok(Date.now() - t1 < 1500, 'chmod 0o500 read on dead sentinel + even epoch MUST return immediately')
  } finally {
    fs.chmodSync(ws.directory, 0o700)
  }

  // (c) Contrast: LIVE external writer holding wx sentinel -> read-only handle still fails closed with BUSY!
  const liveChild = spawn(process.execPath, ['-e', 'process.stdout.write("UP\\n"); setInterval(() => {}, 10000)'], {
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  t.after(() => { try { liveChild.kill('SIGKILL') } catch {} })
  await new Promise((resolve, reject) => {
    liveChild.stdout.once('data', () => resolve())
    liveChild.once('exit', code => reject(new Error(`liveChild exited ${code}`)))
  })
  fs.writeFileSync(
    ownerPath,
    JSON.stringify(makeLocalOwnerRecord(liveChild.pid)),
    { mode: 0o600 },
  )
  assert.equal(readBlobsTxEpoch(ws.directory).seq, 2)
  assert.throws(() => roBlobs.readText('report.txt'), { code: 'WORKFLOW_STORAGE_BUSY' })
  liveChild.kill('SIGKILL')
})

// =============================================================================
// 6. [OC R12 #5 + Pi R14 #6 + Pi R15 #3, #7, #8]
//    Retain & retry ALL files-mode leases on release() EIO:
//    - writable withReadIsolation external .blobs-tx.lock
//    - per-key .exclusive-publish-*.lock
//    - ledger compareAndSwap / compareAndSwapPrepared (.transaction-graph.lock & .blobs-tx.lock)
//    - TrackedGraphStore.restore() epoch + leases
//    - Drain at top of compareAndSwapPrepared / compareAndSwap / restore / writable inspect / read
// =============================================================================

test('[OC R12 #5 + Pi R14 #6 + Pi R15 #3, #7, #8] retains and retries ALL files-mode leases on EIO and drains before compareAndSwapPrepared, restore, inspect, read, and close', async t => {
  if (process.platform === 'win32') return

  // (a) Writable withReadIsolation external `.blobs-tx.lock` release EIO
  {
    const ws = createTempWorkspace(t, 'opencode-r12-5-read-iso-')
    const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files' })
    t.after(async () => { try { await adapter.close() } catch {} })
    adapter.blobs.writeBytes('hello.txt', Buffer.from('world'))

    const ownerPath = path.join(ws.directory, '.blobs-tx.lock.owner')
    // Seed a dead-PID sentinel so writable `withReadIsolation` acquires external `.blobs-tx.lock`
    // (`extLease`) to reap it, then fail ONLY the `extLease.release()` unlink (2nd unlink of ownerPath)!
    fs.writeFileSync(ownerPath, JSON.stringify(makeLocalOwnerRecord(999999999)), { mode: 0o600 })
    const origExists = fs.existsSync
    const origUnlink = fs.unlinkSync
    let ownerUnlinkCount = 0
    let failReleaseOnce = true

    const spyExists = t.mock.method(fs, 'existsSync', p => {
      if (String(p).endsWith('/flock')) return false
      return origExists(p)
    })
    const spyUnlink = t.mock.method(fs, 'unlinkSync', p => {
      if (path.resolve(String(p)) === path.resolve(ownerPath)) {
        ownerUnlinkCount++
        if (ownerUnlinkCount === 2 && failReleaseOnce) {
          failReleaseOnce = false
          throw Object.assign(new Error('EIO: withReadIsolation extLease.release() unlink failed'), { code: 'EIO' })
        }
      }
      return origUnlink(p)
    })
    try {
      assert.throws(() => adapter.blobs.readText('hello.txt'), { code: 'EIO' })
      assert.equal(adapter.blobs._hasPendingReleaseLease(), true)
      assert.equal(adapter._hasUnclosedResources(), true)
      assert.equal(origExists(ownerPath), true)

      // Next read retries pending lease release FIRST and succeeds cleanly!
      assert.equal(adapter.blobs.readText('hello.txt'), 'world')
      assert.equal(adapter.blobs._hasPendingReleaseLease(), false)
      assert.equal(origExists(ownerPath), false)
    } finally {
      spyUnlink.mock.restore()
      spyExists.mock.restore()
    }
  }

  // (b) Per-key `.exclusive-publish-*.lock` release EIO retained & drained in close()
  {
    const ws = createTempWorkspace(t, 'opencode-r12-5-publish-lock-')
    const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files' })
    t.after(async () => { try { await adapter.close() } catch {} })

    const origExists = fs.existsSync
    const origUnlink = fs.unlinkSync
    let capturedOwnerPath = null

    const spyExists = t.mock.method(fs, 'existsSync', p => {
      if (String(p).endsWith('/flock')) return false
      return origExists(p)
    })
    const spyUnlink = t.mock.method(fs, 'unlinkSync', p => {
      const s = String(p)
      if (!capturedOwnerPath && path.basename(s).startsWith('.exclusive-publish-') && s.endsWith('.lock.owner')) {
        capturedOwnerPath = s
        throw Object.assign(new Error('EIO: per-key publish lock unlink failed'), { code: 'EIO' })
      }
      return origUnlink(p)
    })
    try {
      assert.throws(
        () => adapter.blobs.writeBytes('exclusive.txt', Buffer.from('ONLY-ONCE'), { exclusive: true }),
        { code: 'EIO' },
      )
      assert.ok(capturedOwnerPath, 'per-key exclusive publish lock was hit')
      assert.equal(origExists(capturedOwnerPath), true)
      assert.equal(adapter.blobs._hasPendingReleaseLease(), true)
      assert.equal(adapter._hasUnclosedResources(), true)

      await adapter.close()
      assert.equal(origExists(capturedOwnerPath), false, 'close() MUST unlink retained per-key publish lock')
      assert.equal(adapter._hasUnclosedResources(), false)
    } finally {
      spyUnlink.mock.restore()
      spyExists.mock.restore()
    }
  }

  // (c) Ledger compareAndSwap() epoch rename EIO & CAS lock EIO -> drained automatically at TOP
  //     of compareAndSwapPrepared() BEFORE `this.read()` / epoch checks, AND cross-drained
  //     between blobs & ledger on the same adapter!
  {
    const ws = createTempWorkspace(t, 'opencode-r15-7-8-ledger-cas-')
    const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files' })
    t.after(async () => { try { await adapter.close() } catch {} })
    const ledger = adapter.openLedger(genericLedgerOptions)

    const epochPath = path.join(ws.directory, '.blobs-tx.epoch')
    const blobsOwnerPath = path.join(ws.directory, '.blobs-tx.lock.owner')
    const casOwnerPath = path.join(ws.directory, '.transaction-graph.lock.owner')
    const origExists = fs.existsSync
    const origRename = fs.renameSync
    const origUnlink = fs.unlinkSync
    let failEpochOnce = true
    let failCasUnlinkOnce = false

    const spyExists = t.mock.method(fs, 'existsSync', p => {
      if (String(p).endsWith('/flock')) return false
      return origExists(p)
    })
    const spyRename = t.mock.method(fs, 'renameSync', (from, to) => {
      if (failEpochOnce && path.resolve(String(to)) === path.resolve(epochPath)) {
        const cur = readBlobsTxEpoch(ws.directory)
        if (cur.present && cur.seq % 2 === 1) {
          failEpochOnce = false
          throw Object.assign(new Error('EIO: ledger CAS even epoch rename failed'), { code: 'EIO' })
        }
      }
      return origRename(from, to)
    })
    const spyUnlink = t.mock.method(fs, 'unlinkSync', p => {
      if (failCasUnlinkOnce && path.resolve(String(p)) === path.resolve(casOwnerPath)) {
        failCasUnlinkOnce = false
        throw Object.assign(new Error('EIO: .transaction-graph.lock.owner unlink failed'), { code: 'EIO' })
      }
      return origUnlink(p)
    })
    try {
      // 1. Ledger CAS hits EIO publishing even epoch -> epoch stays ODD 1 & .blobs-tx.lock retained
      assert.throws(() => ledger.compareAndSwap(0, () => ({ revision: 1, v: 'one' })), { code: 'EIO' })
      assert.equal(readBlobsTxEpoch(ws.directory).seq, 1)
      assert.equal(origExists(blobsOwnerPath), true)
      assert.equal(adapter._hasUnclosedResources(), true)

      // 2. Directly calling compareAndSwapPrepared() MUST drain pending epoch+lease BEFORE
      //    calling `this.read()` / epoch checks, and commit rev 2 cleanly!
      failCasUnlinkOnce = true
      assert.throws(
        () => ledger.compareAndSwapPrepared(1, prev => ({ revision: prev.revision + 1, v: 'two' }), () => {}),
        { code: 'EIO' },
      )
      // Rev 2 committed, epoch is clean even, and .transaction-graph.lock.owner is retained in pending map
      assert.equal(readBlobsTxEpoch(ws.directory).seq % 2, 0)
      assert.equal(origExists(blobsOwnerPath), false)
      assert.equal(origExists(casOwnerPath), true)
      assert.equal(adapter._hasUnclosedResources(), true)

      // 3. Writable ledger.inspect() / ledger.read() drains pending `.transaction-graph.lock` cleanly!
      const doc = ledger.read()
      assert.equal(doc.revision, 2)
      assert.equal(origExists(casOwnerPath), false)

      // 4. Cross-drain: if `blobs.tx()` retains pending `.blobs-tx.lock`, `ledger.compareAndSwap()`
      //    on the SAME adapter drains it cleanly before proceeding!
      failEpochOnce = true
      assert.throws(() => adapter.blobs.tx(() => adapter.blobs.writeBytes('x.txt', Buffer.from('X'))), { code: 'EIO' })
      assert.equal(origExists(blobsOwnerPath), true)
      const rev3 = ledger.compareAndSwap(2, prev => ({ revision: prev.revision + 1, v: 'three' }))
      assert.equal(rev3.revision, 3)
      assert.equal(origExists(blobsOwnerPath), false)
      assert.equal(readBlobsTxEpoch(ws.directory).seq % 2, 0)
    } finally {
      spyUnlink.mock.restore()
      spyRename.mock.restore()
      spyExists.mock.restore()
    }
  }

  // (d) Pi R15 #3: TrackedGraphStore.restore() routes even-epoch finish() + blob/graph
  //     lease releases through pending-release registry and drains cleanly on next op / close()
  {
    const ws = createTempWorkspace(t, 'opencode-r15-3-restore-')
    const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files' })
    t.after(async () => { try { await adapter.close() } catch {} })
    const ledger = adapter.openLedger(genericLedgerOptions)
    ledger.compareAndSwap(0, () => ({ revision: 1, v: 'good' }))

    // Corrupt live ledger file so restore() is required
    fs.writeFileSync(path.join(ws.directory, 'dynamic-context.json'), '{broken-json', { mode: 0o600 })
    const plan = ledger.recoveryPlan()
    assert.equal(plan.canRestore, true)
    assert.ok(plan.expectedWitnessChecksum)

    const epochPath = path.join(ws.directory, '.blobs-tx.epoch')
    const blobsOwnerPath = path.join(ws.directory, '.blobs-tx.lock.owner')
    const origExists = fs.existsSync
    const origRename = fs.renameSync
    let failRestoreEpochOnce = true

    const spyExists = t.mock.method(fs, 'existsSync', p => {
      if (String(p).endsWith('/flock')) return false
      return origExists(p)
    })
    const spyRename = t.mock.method(fs, 'renameSync', (from, to) => {
      if (failRestoreEpochOnce && path.resolve(String(to)) === path.resolve(epochPath)) {
        const cur = readBlobsTxEpoch(ws.directory)
        if (cur.present && cur.seq % 2 === 1) {
          failRestoreEpochOnce = false
          throw Object.assign(new Error('EIO: restore() even epoch rename failed'), { code: 'EIO' })
        }
      }
      return origRename(from, to)
    })
    try {
      assert.throws(() => ledger.restore(plan.expectedWitnessChecksum), { code: 'EIO' })
      assert.equal(readBlobsTxEpoch(ws.directory).seq % 2, 1, 'restore() epoch stays odd while EIO active')
      assert.equal(origExists(blobsOwnerPath), true, 'restore() MUST retain .blobs-tx.lock until even epoch succeeds')
      assert.equal(adapter._hasUnclosedResources(), true)

      // Next writable inspect() / read() drains restore()'s unfinished epoch + lock FIRST!
      const after = ledger.inspect()
      assert.equal(after.presence.state, 'READY')
      assert.equal(after.state.revision, 1)
      assert.equal(readBlobsTxEpoch(ws.directory).seq % 2, 0)
      assert.equal(origExists(blobsOwnerPath), false)
      await adapter.close()
      assert.equal(adapter._hasUnclosedResources(), false)
    } finally {
      spyRename.mock.restore()
      spyExists.mock.restore()
    }
  }
})

// =============================================================================
// 7. [OC R12 #7 + Pi R14 #2 (P1) + Pi R15 #1 (P1)]
//    Zero-write evidence.* on writable Darwin, SQLite vs physical disk shadow
//    parity, and un-canonicalized caller path on SQLite physical fallback
// =============================================================================

test('[OC R12 #7 + Pi R14 #2 + Pi R15 #1] writable Darwin evidence.* writes zero probe files, SQLite vs physical disk shadow agrees 100%, and physical fallback preserves un-canonicalized proof.path / current.ref', async t => {
  if (process.platform === 'win32') return

  const base = mkTempDir(t, 'opencode-r12-7-darwin-shadow-')
  const ciRoot = path.join(base, 'ci-apfs')
  const projectRoot = path.join(ciRoot, 'Project')
  const storageRoot = path.join(ciRoot, 'Storage')
  const emptyFilesLedger = path.join(storageRoot, 'EmptyFilesLedger')
  const sqliteLedger = path.join(storageRoot, 'SqliteLedger')
  for (const d of [projectRoot, emptyFilesLedger, sqliteLedger]) {
    fs.mkdirSync(d, { recursive: true, mode: 0o700 })
  }

  // Case-insensitive Darwin mock beneath `ciRoot`: resolves existing files case-insensitively
  // AND causes `fs.realpathSync` to return the on-disk casing (e.g. `README.md`, `Report.txt`)!
  const orig = {
    lstatSync: fs.lstatSync,
    statSync: fs.statSync,
    realpathSync: fs.realpathSync,
    realpathNative: fs.realpathSync.native,
    openSync: fs.openSync,
    readFileSync: fs.readFileSync,
    readdirSync: fs.readdirSync,
    mkdirSync: fs.mkdirSync,
    unlinkSync: fs.unlinkSync,
    renameSync: fs.renameSync,
    linkSync: fs.linkSync,
  }

  function mapCiPath(p) {
    if (typeof p !== 'string') return p
    if (!p.startsWith(ciRoot + '/')) return p
    const rel = p.slice(ciRoot.length + 1)
    const segs = rel.split('/').filter(Boolean)
    let cursor = ciRoot
    for (let i = 0; i < segs.length; i++) {
      const seg = segs[i]
      let entries
      try { entries = orig.readdirSync(cursor) } catch { return path.join(cursor, ...segs.slice(i)) }
      const exact = entries.find(e => e === seg)
      if (exact) { cursor = path.join(cursor, exact); continue }
      const fold = seg.normalize('NFC').toLowerCase()
      const matched = entries.find(e => e.normalize('NFC').toLowerCase() === fold)
      if (matched) { cursor = path.join(cursor, matched); continue }
      return path.join(cursor, ...segs.slice(i))
    }
    return cursor
  }

  let probeCreates = 0
  const wrap1 = (fn, { trackProbe = false } = {}) => function wrapped(p, ...rest) {
    if (trackProbe && typeof p === 'string' && path.basename(p).startsWith('.unitflow-probe-')) {
      probeCreates++
    }
    return fn.call(this, mapCiPath(p), ...rest)
  }
  const wrap2 = fn => function wrapped(a, b, ...rest) {
    return fn.call(this, mapCiPath(a), mapCiPath(b), ...rest)
  }

  fs.lstatSync = wrap1(orig.lstatSync)
  fs.statSync = wrap1(orig.statSync)
  fs.realpathSync = wrap1(orig.realpathSync)
  fs.realpathSync.native = wrap1(orig.realpathNative)
  fs.openSync = wrap1(orig.openSync, { trackProbe: true })
  fs.readFileSync = wrap1(orig.readFileSync)
  fs.readdirSync = wrap1(orig.readdirSync)
  fs.mkdirSync = wrap1(orig.mkdirSync, { trackProbe: true })
  fs.unlinkSync = wrap1(orig.unlinkSync)
  fs.renameSync = wrap2(orig.renameSync)
  fs.linkSync = wrap2(orig.linkSync)

  t.after(() => {
    fs.lstatSync = orig.lstatSync
    fs.statSync = orig.statSync
    fs.realpathSync = orig.realpathSync
    fs.realpathSync.native = orig.realpathNative
    fs.openSync = orig.openSync
    fs.readFileSync = orig.readFileSync
    fs.readdirSync = orig.readdirSync
    fs.mkdirSync = orig.mkdirSync
    fs.unlinkSync = orig.unlinkSync
    fs.renameSync = orig.renameSync
    fs.linkSync = orig.linkSync
  })

  // (a) OC R12 #7: Writable Darwin adapter on EMPTY workspace & EMPTY files-mode ledger
  //     (including a numeric-named dir `12345` where parent basename ASCII swap cannot decide!)
  //     MUST issue ZERO `.unitflow-probe-case-*` O_CREAT calls during evidence.*!
  {
    const numericEmptyProject = path.join(base, '12345')
    const numericEmptyLedger = path.join(storageRoot, '67890')
    fs.mkdirSync(numericEmptyProject, { recursive: true, mode: 0o700 })
    fs.mkdirSync(numericEmptyLedger, { recursive: true, mode: 0o700 })

    const filesAdapter = createOpencodeStorageAdapter({
      projectRoot,
      storageRoot,
      directory: emptyFilesLedger,
      storageFormat: 'files',
      platform: 'darwin',
      readOnly: false,
    })
    const numericAdapter = createOpencodeStorageAdapter({
      projectRoot: numericEmptyProject,
      storageRoot,
      directory: numericEmptyLedger,
      storageFormat: 'files',
      platform: 'darwin',
      readOnly: false,
    })
    try {
      probeCreates = 0
      // On CI APFS, empty `Project` / `EmptyFilesLedger` resolve via read-only parent basename
      // `(dev, ino)` with ZERO probe writes!
      assert.equal(filesAdapter.evidence.same('workspace', 'Missing.txt', 'missing.txt'), true)
      assert.equal(filesAdapter.evidence.same('ledger', 'Missing.txt', 'missing.txt'), true)
      assert.equal(filesAdapter.evidence.current('ledger', { kind: 'artifact', ref: 'Missing.txt', sha256: sha256('x') }).status, 'MISSING')
      // On numeric-named empty dirs (no ASCII swap possible in parent), `readOnly: true`
      // avoids Method 2 (`O_CREAT .unitflow-probe-case-*`) completely -> ZERO probe writes!
      assert.equal(numericAdapter.evidence.same('workspace', 'Missing.txt', 'missing.txt'), true)
      assert.equal(numericAdapter.evidence.same('ledger', 'Missing.txt', 'missing.txt'), true)
      assert.equal(numericAdapter.evidence.current('ledger', { kind: 'artifact', ref: 'Missing.txt', sha256: sha256('x') }).status, 'MISSING')
      assert.equal(probeCreates, 0, 'writable Darwin evidence.* MUST NOT issue any .unitflow-probe-* O_CREAT calls')
    } finally {
      await numericAdapter.close()
      await filesAdapter.close()
    }
  }

  // (b) Pi R14 #2 + Pi R15 #1: SQLite ledger with physical disk shadow on CI Darwin
  //     Direction 1: Physical `README.md` ('disk') + SQLite `README.md` ('SQL'); caller asks for `readme.md`
  //     Direction 2: Physical `Report.txt` ('disk') + SQLite `report.txt` ('SQL'); caller asks for `report.txt` vs `Report.txt`
  {
    const sqliteAdapter = createOpencodeStorageAdapter({
      projectRoot,
      storageRoot,
      directory: sqliteLedger,
      storageFormat: 'sqlite',
      platform: 'darwin',
      readOnly: false,
    })
    try {
      // Write SQLite rows FIRST, then place surviving physical shadow files on disk
      // (modeling an untracked / post-EBUSY surviving physical shadow alongside SQLite rows).
      sqliteAdapter.blobs.writeBytes('README.md', Buffer.from('SQL-readme'))
      sqliteAdapter.blobs.writeBytes('report.txt', Buffer.from('SQL-report'))
      fs.writeFileSync(path.join(sqliteLedger, 'README.md'), 'disk-readme')
      fs.writeFileSync(path.join(sqliteLedger, 'Report.txt'), 'disk-report')

      probeCreates = 0

      // Direction 1: `README.md` -> SQLite ('SQL-readme'), `readme.md` -> physical disk ('disk-readme')
      assert.equal(sqliteAdapter.blobs.readText('README.md'), 'SQL-readme')
      assert.equal(sqliteAdapter.evidence.readText('ledger', 'README.md'), 'SQL-readme')
      assert.equal(sqliteAdapter.blobs.readText('readme.md'), 'disk-readme')
      assert.equal(sqliteAdapter.evidence.readText('ledger', 'readme.md'), 'disk-readme')

      // Pi R15 #1: evidence.verify() / evidence.current() on physical fallback MUST return
      // un-canonicalized `readme.md` so Core's readText(proof.path) NEVER flips to SQLite `README.md`!
      const proofLower = sqliteAdapter.evidence.verify('ledger', {
        kind: 'artifact',
        ref: 'readme.md',
        sha256: sha256('disk-readme'),
      })
      assert.equal(proofLower.sha256, sha256('disk-readme'))
      assert.equal(path.basename(proofLower.path), 'readme.md', 'physical fallback proof.path MUST stay lowercase readme.md')
      assert.equal(sqliteAdapter.evidence.readText('ledger', proofLower.path), 'disk-readme')

      const curLower = sqliteAdapter.evidence.current('ledger', {
        kind: 'artifact',
        ref: 'readme.md',
        sha256: sha256('disk-readme'),
      })
      assert.equal(curLower.status, 'UNCHANGED')
      assert.equal(path.basename(curLower.ref), 'readme.md', 'physical fallback current.ref MUST stay lowercase readme.md')
      assert.equal(sqliteAdapter.evidence.readText('ledger', curLower.ref), 'disk-readme')

      const proofUpper = sqliteAdapter.evidence.verify('ledger', {
        kind: 'artifact',
        ref: 'README.md',
        sha256: sha256('SQL-readme'),
      })
      assert.equal(path.basename(proofUpper.path), 'README.md')
      assert.equal(sqliteAdapter.evidence.readText('ledger', proofUpper.path), 'SQL-readme')

      assert.equal(sqliteAdapter.evidence.same('ledger', 'README.md', 'readme.md'), false)
      assert.equal(sqliteAdapter.evidence.same('ledger', proofLower.path, 'README.md'), false)
      assert.equal(sqliteAdapter.evidence.same('ledger', proofLower.path, 'readme.md'), true)

      // Direction 2: `report.txt` -> SQLite ('SQL-report'), `Report.txt` -> physical disk ('disk-report')
      assert.equal(sqliteAdapter.blobs.readText('report.txt'), 'SQL-report')
      assert.equal(sqliteAdapter.evidence.readText('ledger', 'report.txt'), 'SQL-report')
      assert.equal(
        sqliteAdapter.evidence.verify('ledger', {
          kind: 'artifact',
          ref: 'report.txt',
          sha256: sha256('SQL-report'),
        }).sha256,
        sha256('SQL-report'),
      )
      assert.equal(sqliteAdapter.blobs.readText('Report.txt'), 'disk-report')
      assert.equal(sqliteAdapter.evidence.readText('ledger', 'Report.txt'), 'disk-report')
      const proofReportDisk = sqliteAdapter.evidence.verify('ledger', {
        kind: 'artifact',
        ref: 'Report.txt',
        sha256: sha256('disk-report'),
      })
      assert.equal(path.basename(proofReportDisk.path), 'Report.txt')
      assert.equal(sqliteAdapter.evidence.readText('ledger', proofReportDisk.path), 'disk-report')
      assert.equal(sqliteAdapter.evidence.same('ledger', 'Report.txt', 'report.txt'), false)
      assert.equal(probeCreates, 0, 'SQLite Darwin evidence.* MUST NOT issue any .unitflow-probe-* O_CREAT calls')
    } finally {
      await sqliteAdapter.close()
    }
  }
})

// =============================================================================
// 8. [DSH R15 #8]
//    Windows empty case-sensitive directory `Box` inside CI parent:
//    NEVER climb out of empty `Box` to parent; existing single-link files inside
//    `Box` still match via physical `(dev, ino)`
// =============================================================================

test('[DSH R15 #8] on win32, evidence.same() never climbs out of an existing empty directory Box to a CI parent, while proven CI parent and existing physical inodes still match', async t => {
  if (process.platform === 'win32') return

  const ws = createTempWorkspace(t, 'opencode-dsh-r15-8-win-box-')
  const boxDir = path.join(ws.projectRoot, 'Box')
  const boxExistingDir = path.join(ws.projectRoot, 'BoxWithFile')
  fs.mkdirSync(boxDir, { recursive: true, mode: 0o700 })
  fs.mkdirSync(boxExistingDir, { recursive: true, mode: 0o700 })
  // Parent `projectRoot` has `Anchor.txt` (making `projectRoot` proven CI under mock!)
  fs.writeFileSync(path.join(ws.projectRoot, 'Anchor.txt'), 'anchor')
  // `BoxWithFile` has an existing regular file `Data.txt` (simulating a CI file inside a dir)
  fs.writeFileSync(path.join(boxExistingDir, 'Data.txt'), 'data')

  const orig = {
    lstatSync: fs.lstatSync,
    statSync: fs.statSync,
    realpathSync: fs.realpathSync,
    realpathNative: fs.realpathSync.native,
    readdirSync: fs.readdirSync,
    openSync: fs.openSync,
  }

  // Model NTFS where `projectRoot` & `BoxWithFile` resolve case-insensitively,
  // while `Box` is empty AND case-sensitive (`fsutil setCaseSensitiveInfo Box enable`)!
  function mapWinPath(p) {
    if (typeof p !== 'string') return p
    if (!p.startsWith(ws.projectRoot + '/')) return p
    const rel = p.slice(ws.projectRoot.length + 1)
    const segs = rel.split('/').filter(Boolean)
    if (!segs.length) return p
    // First segment under `projectRoot` resolves case-insensitively (NTFS CI parent!)
    let entries
    try { entries = orig.readdirSync(ws.projectRoot) } catch { return p }
    const seg0Match = entries.find(e => e.toLowerCase() === segs[0].toLowerCase()) ?? segs[0]
    const firstPath = path.join(ws.projectRoot, seg0Match)
    if (segs.length === 1) return firstPath
    // Inside `Box`: strictly CASE-SENSITIVE (no case folding!)
    if (seg0Match === 'Box') return path.join(firstPath, ...segs.slice(1))
    // Inside `BoxWithFile`: case-insensitive!
    if (seg0Match === 'BoxWithFile') {
      let subEntries
      try { subEntries = orig.readdirSync(firstPath) } catch { return path.join(firstPath, ...segs.slice(1)) }
      const seg1Match = subEntries.find(e => e.toLowerCase() === segs[1].toLowerCase()) ?? segs[1]
      return path.join(firstPath, seg1Match, ...segs.slice(2))
    }
    return path.join(firstPath, ...segs.slice(1))
  }

  let probeCreates = 0
  let injectReaddirEacces = false
  fs.lstatSync = function (p, ...rest) { return orig.lstatSync.call(this, mapWinPath(p), ...rest) }
  fs.statSync = function (p, ...rest) { return orig.statSync.call(this, mapWinPath(p), ...rest) }
  fs.realpathSync = function (p, ...rest) { return orig.realpathSync.call(this, mapWinPath(p), ...rest) }
  fs.realpathSync.native = function (p, ...rest) { return orig.realpathNative.call(this, mapWinPath(p), ...rest) }
  fs.readdirSync = function (p, ...rest) {
    if (injectReaddirEacces && path.resolve(String(p)) === path.resolve(boxDir)) {
      throw Object.assign(new Error('EACCES: permission denied'), { code: 'EACCES' })
    }
    return orig.readdirSync.call(this, mapWinPath(p), ...rest)
  }
  fs.openSync = function (p, ...rest) {
    if (typeof p === 'string' && path.basename(p).startsWith('.unitflow-probe-')) probeCreates++
    return orig.openSync.call(this, mapWinPath(p), ...rest)
  }

  t.after(() => {
    fs.lstatSync = orig.lstatSync
    fs.statSync = orig.statSync
    fs.realpathSync = orig.realpathSync
    fs.realpathSync.native = orig.realpathNative
    fs.readdirSync = orig.readdirSync
    fs.openSync = orig.openSync
  })

  const adapter = createOpencodeStorageAdapter({
    ...ws,
    storageFormat: 'files',
    platform: 'win32',
    readOnly: false,
  })
  try {
    probeCreates = 0
    // Empty `Box` inside CI `projectRoot`: MUST return `false` conservatively (NEVER climb out of Box!)
    assert.equal(adapter.evidence.same('workspace', 'Box/Missing.txt', 'Box/missing.txt'), false)
    // Proven non-empty CI parent `projectRoot` still matches missing files case-insensitively!
    assert.equal(adapter.evidence.same('workspace', 'Missing.txt', 'missing.txt'), true)
    // Existing single-link file inside `BoxWithFile` still matches via physical `(dev, ino)`!
    assert.equal(adapter.evidence.same('workspace', 'BoxWithFile/Data.txt', 'BoxWithFile/data.txt'), true)
    assert.equal(probeCreates, 0, 'win32 evidence.same() MUST write zero probe files')

    // Non-ENOENT OS error (`EACCES`) on `Box` still propagates (OC R11 #6)
    injectReaddirEacces = true
    assert.throws(
      () => adapter.evidence.same('workspace', 'Box/Missing.txt', 'Box/missing.txt'),
      { code: 'EACCES' },
    )
  } finally {
    await adapter.close()
  }
})

// =============================================================================
// 9. [OC R12 #8]
//    Real OpenCode command + tool hooks preserve the activation `commandId`
//    boundary on `Start` so Core `preActivationHistory()` receives ONLY `['Before']`
//    (both live AND after reload from persisted `opencode-session.sqlite`)
// =============================================================================

test('[OC R12 #8] OpenCode command and tool hooks bind commandId onto Start so session.history and Core preActivationHistory() return strictly [Before] live and after reload', async t => {
  // (a) Full hook pipeline via unitFlowPlugin (`chat.message` + `command.execute.before` + `tool.execute`)
  {
    const ws = createTempWorkspace(t, 'opencode-r12-8-hooks-')
    const sid = 'sess-r12-8-live'
    const projectId = 'proj-r12-8'
    let sdkMessages = []

    const pluginInput = {
      directory: ws.projectRoot,
      worktree: ws.projectRoot,
      project: { id: projectId },
      client: {
        session: {
          async get() { return { data: { id: sid, parentID: null, permission: null } } },
          async messages() { return { data: sdkMessages } },
        },
        tui: { async showToast() {} },
      },
    }

    const hooks = await unitFlowPlugin(pluginInput, {
      version: '1.19.7',
      config: { storageRoot: ws.storageRoot },
    })
    t.after(async () => { try { await hooks.dispose() } catch {} })

    // 1. Pre-activation message `Before`
    const msgBefore = {
      info: { id: 'msg-before', role: 'user', sessionID: sid },
      parts: [{ type: 'text', text: 'Before' }],
    }
    sdkMessages = [msgBefore]
    await hooks['chat.message']({ sessionID: sid, agent: 'build', messageID: 'msg-before' }, { message: msgBefore.info, parts: msgBefore.parts })

    // 2. Activation command `/task-graph Start` via `command.execute.before`
    const cmdOut = { parts: [] }
    await hooks['command.execute.before']({ command: 'task-graph', sessionID: sid, arguments: 'Start' }, cmdOut)
    assert.ok(cmdOut.parts.length >= 1, 'command.execute.before injects prompt part')

    // 3. Activation message `Start` followed by post-activation message `After`
    const msgStart = {
      info: { id: 'msg-start', role: 'user', sessionID: sid },
      parts: [{ type: 'text', text: 'Start' }, ...cmdOut.parts],
    }
    const msgAfter = {
      info: { id: 'msg-after', role: 'user', sessionID: sid },
      parts: [{ type: 'text', text: 'After' }],
    }
    sdkMessages = [msgBefore, msgStart, msgAfter]
    await hooks['chat.message']({ sessionID: sid, agent: 'build', messageID: 'msg-start' }, { message: msgStart.info, parts: msgStart.parts })
    await hooks['chat.message']({ sessionID: sid, agent: 'build', messageID: 'msg-after' }, { message: msgAfter.info, parts: msgAfter.parts })

    // 4. Execute a real control tool (`dynamic_context_status`) through the plugin tool hook
    //    so runtime persists the `command` record into `opencode-session.sqlite`!
    const statusJson = await hooks.tool.dynamic_context_status.execute(
      {},
      { sessionID: sid, messageID: 'msg-start', agent: 'build', callID: 'call-1', abort: new AbortController().signal },
    )
    assert.ok(typeof statusJson === 'string' && statusJson.length > 0)

    // Locate the session directory created by runtime
    const sessionDir = path.join(ws.storageRoot, digest([ws.projectRoot, projectId]), digest(sid))
    const sessionDbPath = path.join(sessionDir, 'opencode-session.sqlite')
    assert.equal(fs.existsSync(sessionDbPath), true, 'opencode-session.sqlite MUST exist')

    const rawDb = new DatabaseSync(sessionDbPath, { readOnly: true })
    let persistedCmd
    try {
      const rec = rawDb.prepare("SELECT data FROM records WHERE sid=? AND kind='command' ORDER BY seq DESC LIMIT 1").get(sid)
      assert.ok(rec, 'command record MUST be persisted in opencode-session.sqlite')
      persistedCmd = JSON.parse(rec.data)
    } finally {
      rawDb.close()
    }
    assert.equal(typeof persistedCmd.id, 'string')
    assert.ok(persistedCmd.id.length > 0)
    assert.equal(persistedCmd.args, 'Start')
    assert.equal(persistedCmd.messageId, 'msg-start', 'persisted command record MUST bind messageId of Start')

    // 5. Simulate a reload: fresh SessionPorts receiving raw un-annotated SDK-shaped rows
    //    (NO `type: 'command/run'` or `commandId` on the raw rows from `services.history`)!
    const rawSdkRows = [
      { id: 'msg-before', messageId: 'msg-before', seq: 1, kind: 'user', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Before' }] },
      { id: 'msg-start', messageId: 'msg-start', seq: 2, kind: 'user', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Start' }] },
      { id: 'msg-after', messageId: 'msg-after', seq: 3, kind: 'user', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'After' }] },
    ]
    const ports = createSessionPorts(
      { projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory: sessionDir, readOnly: true },
      { sessionId: sid, history: () => rawSdkRows },
    )
    try {
      // Full history rehydrates `type: 'command/run', data: { commandId, messageId, args }` on Start!
      const full = ports.session.history(sid)
      const startRow = full.find(row => row.id === 'msg-start')
      assert.equal(startRow?.type, 'command/run')
      assert.equal(startRow?.data?.commandId, persistedCmd.id)
      assert.equal(startRow?.data?.messageId, 'msg-start')
      assert.equal(startRow?.data?.args, 'Start')

      // Core `preActivationHistory()` on full history AND on sliced `session.history(sid, commandId)`
      // MUST BOTH return ONLY `['Before']`!
      const sliced = ports.session.history(sid, persistedCmd.id)
      assert.deepEqual(sliced.map(r => r.id), ['msg-before'])
      assert.deepEqual(preActivationHistory(full, persistedCmd.id).records.map(r => r.text), ['Before'])
      assert.deepEqual(preActivationHistory(sliced, persistedCmd.id).records.map(r => r.text), ['Before'])
    } finally {
      await ports.close()
    }
  }

  // (b) Even when `chat.message` hooks were NEVER fired prior to `tool.execute`,
  //     SDK messages `[Before, Start, After]` fetched via `client.session.messages()` during
  //     `tool.execute` MUST still bind `commandId` onto `Start` and slice strictly to `['Before']`!
  {
    const ws = createTempWorkspace(t, 'opencode-r12-8-toolonly-')
    const sid = 'sess-r12-8-toolonly'
    const projectId = 'proj-r12-8-toolonly'
    const cmdOut = { parts: [] }
    let sdkMessages = []

    const pluginInput = {
      directory: ws.projectRoot,
      worktree: ws.projectRoot,
      project: { id: projectId },
      client: {
        session: {
          async get() { return { data: { id: sid, parentID: null, permission: null } } },
          async messages() { return { data: sdkMessages } },
        },
        tui: { async showToast() {} },
      },
    }

    const hooks = await unitFlowPlugin(pluginInput, {
      version: '1.19.7',
      config: { storageRoot: ws.storageRoot },
    })
    t.after(async () => { try { await hooks.dispose() } catch {} })

    await hooks['command.execute.before']({ command: 'task-graph', sessionID: sid, arguments: 'Start' }, cmdOut)
    sdkMessages = [
      { info: { id: 'msg-before', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: 'Before' }] },
      { info: { id: 'msg-start', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: 'Start' }, ...cmdOut.parts] },
      { info: { id: 'msg-asst', role: 'assistant', parentID: 'msg-start', sessionID: sid }, parts: [{ type: 'text', text: 'Working...' }] },
      { info: { id: 'msg-after', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: 'After' }] },
    ]

    await hooks.tool.dynamic_context_status.execute(
      {},
      { sessionID: sid, messageID: 'msg-asst', agent: 'build', callID: 'call-2', abort: new AbortController().signal },
    )

    const sessionDir = path.join(ws.storageRoot, digest([ws.projectRoot, projectId]), digest(sid))
    const rawDb = new DatabaseSync(path.join(sessionDir, 'opencode-session.sqlite'), { readOnly: true })
    let persistedCmd
    try {
      const rec = rawDb.prepare("SELECT data FROM records WHERE sid=? AND kind='command' ORDER BY seq DESC LIMIT 1").get(sid)
      assert.ok(rec)
      persistedCmd = JSON.parse(rec.data)
    } finally {
      rawDb.close()
    }
    assert.equal(persistedCmd.messageId, 'msg-start', 'tool.execute MUST resolve assistant parentID -> Start messageId')

    const ports = createSessionPorts(
      { projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory: sessionDir, readOnly: true },
      {
        sessionId: sid,
        history: () => [
          { id: 'msg-before', messageId: 'msg-before', seq: 1, kind: 'user', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Before' }] },
          { id: 'msg-start', messageId: 'msg-start', seq: 2, kind: 'user', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Start' }] },
          { id: 'msg-after', messageId: 'msg-after', seq: 3, kind: 'user', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'After' }] },
        ],
      },
    )
    try {
      assert.deepEqual(
        preActivationHistory(ports.session.history(sid, persistedCmd.id), persistedCmd.id).records.map(r => r.text),
        ['Before'],
      )
    } finally {
      await ports.close()
    }
  }
})
