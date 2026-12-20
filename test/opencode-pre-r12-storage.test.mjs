// SPDX-License-Identifier: GPL-3.0-only
/**
 * Proactive Pre-R12 Storage, Backup, Evidence & Session Hardenings
 * (Pi Round 13 #6, #7, #8, #9 + DSH Round 14 #6, #7 + Session Audit #10/#11)
 *
 * Covers:
 *   1. [Pi R13 #6]  `BlobStore.tx()` retains pending-release lease reference until
 *                   `lease.release()` succeeds and retries release at top of next
 *                   `tx()` and `close()`, preventing transient `EIO` unlinking
 *                   `.blobs-tx.lock.owner` from stranding the live process in `EBUSY`.
 *   2. [Pi R13 #7]  Read-only blob reads on `rollback_failed` or confirmed stranded
 *                   odd `.blobs-tx.epoch` (no live writer holding `.blobs-tx.lock` +
 *                   re-read confirms same odd epoch) immediately throw
 *                   `WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION` instead of burning
 *                   retries / throwing `EBUSY` or `WORKFLOW_STORAGE_BUSY`; live
 *                   writers still throw `WORKFLOW_STORAGE_BUSY` / `EBUSY`.
 *   3. [Pi R13 #8]  SQLite persists `posix_literal_keys = '1'` in `meta` on POSIX
 *                   creation / `put` / `appendStream` / `setTombstone` and preserves
 *                   POSIX literal `\` stream/history/file/tombstone names across
 *                   read-only and writable reopens while keeping legacy Windows
 *                   migration intact.
 *   4. [Pi R13 #9 + DSH R14 #7] `evidence.same()` on case-insensitive / Unicode-
 *                   normalizing Darwin & Windows filesystems returns `true` for
 *                   case and NFC/NFD aliases in both `workspace` and `ledger` scopes
 *                   without writing probe files, returns `false` on case-sensitive
 *                   directories, and preserves OC R11 #6 transient OS error propagation.
 *   5. [DSH R14 #6] `workflow-backup.mjs` classifies `ESTALE` (and transient POSIX
 *                   OS/FS codes) as transient I/O errors so segment verification /
 *                   reuse / restore propagates `ESTALE` untouched without returning
 *                   `WORKFLOW_BACKUP_BLOCK_CHANGED` or altering healthy segments.
 *   6. [Pi R13 #10/#11 Audit] `session-adapter.mjs` isolates foreign session IDs from
 *                   bound session callbacks (`history`, `authority`, `askUser`,
 *                   `ui.publishText`) and enforces `commandId` pre-activation cutoff
 *                   so Core's `preActivationHistory()` never leaks post-activation rows.
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import { spawn, execFileSync } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { preActivationHistory } from 'unitflow-core/engine/runtime/planning-history.mjs'
import { createOpencodeBlobStore } from '../adapter/blob-store.mjs'
import { createOpencodeStorageAdapter } from '../adapter/storage-adapter.mjs'
import { createSessionPorts } from '../adapter/session-adapter.mjs'
import { WorkflowDatabase } from '../adapter/workflow-database.mjs'
import { backupWorkflow, restoreWorkflow } from '../adapter/workflow-backup.mjs'
import { readBlobsTxEpoch } from '../platform/store.mjs'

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

function sha256(value) {
  return createHash('sha256').update(value).digest('hex')
}

// =============================================================================
// 1. [Pi R13 #6] BlobStore.tx() pending lease retry on transient EIO
// =============================================================================

test('[Pi R13 #6] BlobStore.tx() retains pending-release lease across transient EIO on .blobs-tx.lock.owner and retries cleanly in next tx() and close()', async t => {
  if (process.platform === 'win32') return

  // (a) Transient EIO during wx-backed lease release -> next tx() retries release
  //     and succeeds instead of stranding the live process in EBUSY.
  {
    const ws = createTempWorkspace(t, 'opencode-pre-r12-lease-tx-')
    const blobs = createOpencodeBlobStore({
      directory: ws.directory,
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      filesMode: true,
    })
    const otherBlobs = createOpencodeBlobStore({
      directory: ws.directory,
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      filesMode: true,
    })

    const ownerPath = path.join(ws.directory, '.blobs-tx.lock.owner')
    const origExists = fs.existsSync
    const origUnlink = fs.unlinkSync
    let injectedEio = false

    // Force wx lease backend (no flock) so a leaked `.blobs-tx.lock.owner` owned by
    // the live process PID would permanently strand subsequent acquisitions in EBUSY!
    const spyExists = t.mock.method(fs, 'existsSync', p => {
      if (String(p).endsWith('/flock')) return false
      return origExists(p)
    })
    const spyUnlink = t.mock.method(fs, 'unlinkSync', p => {
      if (!injectedEio && path.resolve(String(p)) === path.resolve(ownerPath)) {
        injectedEio = true
        throw Object.assign(new Error('EIO: transient unlink failure on .blobs-tx.lock.owner'), { code: 'EIO' })
      }
      return origUnlink(p)
    })

    try {
      assert.throws(() => {
        blobs.tx(() => {
          blobs.writeBytes('first.txt', Buffer.from('committed-1'))
        })
      }, { code: 'EIO' })

      assert.equal(injectedEio, true)
      assert.equal(origExists(ownerPath), true, '.blobs-tx.lock.owner still exists after transient EIO')
      assert.equal(blobs._hasPendingReleaseLease(), true, 'pending lease reference MUST be retained until release succeeds')
      assert.equal(readBlobsTxEpoch(ws.directory).seq % 2, 0, 'epoch already advanced to clean even before owner unlink EIO')

      // Another in-process handle MUST still see EBUSY while pending lease is held.
      assert.throws(() => otherBlobs.writeBytes('blocked.txt', Buffer.from('x')), { code: 'EBUSY' })

      // Next tx() on the same handle retries releasing the pending lease FIRST,
      // unlinks the stranded `.owner`, and succeeds cleanly without EBUSY!
      blobs.tx(() => {
        blobs.writeBytes('second.txt', Buffer.from('committed-2'))
      })

      assert.equal(blobs._hasPendingReleaseLease(), false)
      assert.equal(origExists(ownerPath), false, '.blobs-tx.lock.owner MUST be unlinked after retry')
      assert.equal(blobs.readText('first.txt'), 'committed-1')
      assert.equal(blobs.readText('second.txt'), 'committed-2')

      // Another handle can now acquire and mutate freely.
      otherBlobs.tx(() => {
        otherBlobs.writeBytes('third.txt', Buffer.from('committed-3'))
      })
      assert.equal(blobs.readText('third.txt'), 'committed-3')
    } finally {
      spyUnlink.mock.restore()
      spyExists.mock.restore()
    }
  }

  // (b) Transient EIO on lease release -> adapter.close() retries release and stays
  //     retryable if EIO persists, then releases cleanly once EIO clears.
  {
    const ws = createTempWorkspace(t, 'opencode-pre-r12-lease-close-')
    const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files' })
    t.after(async () => { try { await adapter.close() } catch {} })

    const ownerPath = path.join(ws.directory, '.blobs-tx.lock.owner')
    const origExists = fs.existsSync
    const origUnlink = fs.unlinkSync
    let failCount = 2

    const spyExists = t.mock.method(fs, 'existsSync', p => {
      if (String(p).endsWith('/flock')) return false
      return origExists(p)
    })
    const spyUnlink = t.mock.method(fs, 'unlinkSync', p => {
      if (failCount > 0 && path.resolve(String(p)) === path.resolve(ownerPath)) {
        failCount--
        throw Object.assign(new Error('EIO: persistent transient unlink failure'), { code: 'EIO' })
      }
      return origUnlink(p)
    })

    try {
      // Attempt 1 (tx release): fails with EIO, retaining pending lease.
      assert.throws(() => {
        adapter.blobs.tx(() => {
          adapter.blobs.writeBytes('a.txt', Buffer.from('alpha'))
        })
      }, { code: 'EIO' })
      assert.equal(adapter._hasUnclosedResources(), true)
      assert.equal(origExists(ownerPath), true)

      // Attempt 2 (first adapter.close()): EIO still active -> rejects EIO AND stays retryable!
      await assert.rejects(() => adapter.close(), { code: 'EIO' })
      assert.equal(adapter._hasUnclosedResources(), true)
      assert.equal(origExists(ownerPath), true)

      // Attempt 3 (retry adapter.close()): EIO cleared -> unlinks .owner and closes cleanly!
      await adapter.close()
      assert.equal(adapter._hasUnclosedResources(), false)
      assert.equal(origExists(ownerPath), false, 'close() MUST finish unlinking pending .blobs-tx.lock.owner')

      // Fresh handle on the same directory immediately succeeds without EBUSY.
      const fresh = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files' })
      try {
        fresh.blobs.tx(() => {
          fresh.blobs.writeBytes('b.txt', Buffer.from('beta'))
        })
        assert.equal(fresh.blobs.readText('a.txt'), 'alpha')
        assert.equal(fresh.blobs.readText('b.txt'), 'beta')
      } finally {
        await fresh.close()
      }
    } finally {
      spyUnlink.mock.restore()
      spyExists.mock.restore()
    }
  }
})

// =============================================================================
// 2. [Pi R13 #7] Read-only blob access on rollback_failed / stranded odd epoch
// =============================================================================

test('[Pi R13 #7] read-only blob reads immediately throw WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION on rollback_failed or stranded odd epoch, while throwing BUSY for live writers', async t => {
  if (process.platform === 'win32') return

  const ws = createTempWorkspace(t, 'opencode-pre-r12-ro-epoch-')
  const rwBlobs = createOpencodeBlobStore({
    directory: ws.directory,
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    filesMode: true,
  })
  const roBlobs = createOpencodeBlobStore({
    directory: ws.directory,
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    filesMode: true,
    readOnly: true,
  })
  rwBlobs.writeBytes('data.txt', Buffer.from('hello-world'))
  const epochPath = path.join(ws.directory, '.blobs-tx.epoch')
  const lockPath = path.join(ws.directory, '.blobs-tx.lock')
  const ownerPath = lockPath + '.owner'

  // (a) Explicit `rollback_failed` odd epoch (even when `.blobs-tx.lock.owner` is present)
  //     MUST immediately throw WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION on readOnly handle
  //     AND on chmod 0o500 dir with non-readOnly handle.
  fs.writeFileSync(epochPath, JSON.stringify({ seq: 3, state: 'rollback_failed', txId: 'failed-tx-3' }) + '\n', { mode: 0o600 })
  fs.writeFileSync(ownerPath, JSON.stringify({ token: randomUUID(), pid: process.pid, host: os.hostname(), backend: 'wx' }), { mode: 0o600 })
  try {
    const startMs = Date.now()
    assert.throws(() => roBlobs.readText('data.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    assert.throws(() => roBlobs.readBytes('data.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    assert.throws(() => roBlobs.list(''), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    assert.throws(() => roBlobs.exists('data.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    assert.throws(() => roBlobs.stat('data.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    assert.throws(() => roBlobs.readRange('data.txt', 0, 5), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    assert.throws(() => roBlobs.usageBytes(''), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    assert.ok(Date.now() - startMs < 250, 'rollback_failed must fail immediately without burning seqlock retries')

    if (typeof process.getuid === 'function' && process.getuid() !== 0) {
      fs.chmodSync(ws.directory, 0o500)
      try {
        assert.throws(() => rwBlobs.readText('data.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
      } finally {
        fs.chmodSync(ws.directory, 0o700)
      }
    }
  } finally {
    try { fs.unlinkSync(ownerPath) } catch {}
  }

  // (b) Stranded odd epoch WITHOUT `state: 'rollback_failed'`:
  //     (i) No `.blobs-tx.lock.owner` on disk -> confirmed no live writer -> IMMEDIATELY throws WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION!
  fs.writeFileSync(epochPath, JSON.stringify({ seq: 5, txId: 'crashed-no-owner' }) + '\n', { mode: 0o600 })
  const startNoOwner = Date.now()
  assert.throws(() => roBlobs.readText('data.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.ok(Date.now() - startNoOwner < 250, 'stranded odd epoch without owner must fail immediately')

  //     (ii) Stale `.blobs-tx.lock.owner` owned by a dead PID -> confirmed no live writer -> IMMEDIATELY throws WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION!
  const leaseURL = new URL('../platform/lease.mjs', import.meta.url).href
  execFileSync(process.execPath, [
    '--input-type=module',
    '-e',
    `import { acquireFileLease } from ${JSON.stringify(leaseURL)}; acquireFileLease(process.argv[1], { nativeLock: false }); process.exit(0)`,
    lockPath,
  ])
  assert.equal(fs.existsSync(ownerPath), true, 'dead child must leave stale .blobs-tx.lock.owner')
  fs.writeFileSync(epochPath, JSON.stringify({ seq: 7, txId: 'crashed-dead-owner' }) + '\n', { mode: 0o600 })
  try {
    const startDeadOwner = Date.now()
    assert.throws(() => roBlobs.readText('data.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    assert.ok(Date.now() - startDeadOwner < 250, 'stranded odd epoch with dead PID owner must fail immediately')

    if (typeof process.getuid === 'function' && process.getuid() !== 0) {
      fs.chmodSync(ws.directory, 0o500)
      try {
        assert.throws(() => rwBlobs.readText('data.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
      } finally {
        fs.chmodSync(ws.directory, 0o700)
      }
    }
  } finally {
    try { fs.unlinkSync(ownerPath) } catch {}
  }

  // (c) Live external writer genuinely holding `.blobs-tx.lock` + odd `.blobs-tx.epoch`
  //     MUST throw WORKFLOW_STORAGE_BUSY (readOnly) / EBUSY (chmod 0o500 rw handle),
  //     NEVER WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION!
  const child = spawn(
    process.execPath,
    [
      '--input-type=module',
      '-e',
      `
        import fs from 'node:fs';
        import { acquireFileLease } from ${JSON.stringify(leaseURL)};
        const lease = acquireFileLease(process.argv[1], { busy: 'EBUSY' });
        fs.writeFileSync(process.argv[2], JSON.stringify({ seq: 9, txId: 'live-writer-9' }) + '\\n', { mode: 0o600 });
        process.stdout.write('LOCKED\\n');
        process.stdin.resume();
        process.on('SIGTERM', () => { try { lease.release(); } catch {} process.exit(0); });
      `,
      lockPath,
      epochPath,
    ],
    { stdio: ['pipe', 'pipe', 'inherit'] },
  )
  try {
    await new Promise((resolve, reject) => {
      let buf = ''
      child.stdout.on('data', chunk => {
        buf += chunk.toString('utf8')
        if (buf.includes('LOCKED')) resolve()
      })
      child.once('exit', code => reject(new Error(`helper exited early: ${code}`)))
      child.once('error', reject)
    })

    assert.throws(() => roBlobs.readText('data.txt'), { code: 'WORKFLOW_STORAGE_BUSY' })
    if (typeof process.getuid === 'function' && process.getuid() !== 0) {
      fs.chmodSync(ws.directory, 0o500)
      try {
        assert.throws(() => rwBlobs.readText('data.txt'), { code: 'EBUSY' })
      } finally {
        fs.chmodSync(ws.directory, 0o700)
      }
    }
  } finally {
    child.kill('SIGTERM')
    await new Promise(resolve => child.once('exit', resolve))
    try { fs.unlinkSync(ownerPath) } catch {}
    fs.writeFileSync(epochPath, JSON.stringify({ seq: 10, txId: 'clean-10' }) + '\n', { mode: 0o600 })
  }

  // Once epoch is clean even and lock released, readOnly succeeds again.
  assert.equal(roBlobs.readText('data.txt'), 'hello-world')
})

// =============================================================================
// 3. [Pi R13 #8] SQLite POSIX literal `\` stream names on reopen
// =============================================================================

test('[Pi R13 #8] SQLite persists meta.posix_literal_keys=1 and preserves POSIX literal backslash streams/history/tombstones across read-only and writable reopens while keeping legacy Windows migration', t => {
  // (a) POSIX DB with ONLY stream rows (no `files` row) containing `\` + sibling `/` stream
  {
    const dir = mkTempDir(t, 'opencode-pre-r12-posix-streams-')
    const db = new WorkflowDatabase(dir, 'bind-posix', { create: true, platform: 'linux' })
    try {
      db.appendStream('finance\\weekly', 0, Buffer.from('BACK-STREAM'))
      assert.equal(
        db.q("SELECT value FROM meta WHERE key='posix_literal_keys'").get()?.value,
        '1',
        'POSIX literal backslash write MUST persist meta.posix_literal_keys = 1',
      )
      db.appendStream('finance/weekly', 0, Buffer.from('SLASH-STREAM'))
      db.setTombstone('deleted\\key')
      db.setTombstone('deleted/key')
      // Confirm ZERO `files` rows exist while streams & tombstones hold literal `\`
      assert.equal(db.q('SELECT count(*) AS n FROM files').get().n, 0)
    } finally {
      db.close()
    }

    // Reopen readOnly: true AND readOnly: false -> NO rewrite, NO WORKFLOW_STORAGE_KEY_COLLISION!
    for (const readOnly of [true, false]) {
      const reopened = new WorkflowDatabase(dir, 'bind-posix', { readOnly, platform: 'linux' })
      try {
        assert.equal(reopened.readStream('finance\\weekly').toString('utf8'), 'BACK-STREAM')
        assert.equal(reopened.readStream('finance/weekly').toString('utf8'), 'SLASH-STREAM')
        assert.equal(reopened.hasTombstone('deleted\\key'), true)
        assert.equal(reopened.hasTombstone('deleted/key'), true)
      } finally {
        reopened.close()
      }
    }

    // Also verify POSIX `put` with `{ revision: 1 }` keeps `state_history` series with `\` distinct!
    const db2 = new WorkflowDatabase(dir, 'bind-posix', { platform: 'linux' })
    try {
      db2.put('alpha\\beta', 'V-BACK', { revision: 1 })
      db2.put('alpha/beta', 'V-SLASH', { revision: 1 })
    } finally {
      db2.close()
    }
    for (const readOnly of [true, false]) {
      const reopened = new WorkflowDatabase(dir, 'bind-posix', { readOnly, platform: 'linux' })
      try {
        assert.equal(reopened.read('alpha\\beta').toString('utf8'), 'V-BACK')
        assert.equal(reopened.read('alpha/beta').toString('utf8'), 'V-SLASH')
        assert.equal(reopened.q('SELECT count(*) AS n FROM state_history WHERE series=?').get('alpha\\beta').n, 1)
        assert.equal(reopened.q('SELECT count(*) AS n FROM state_history WHERE series=?').get('alpha/beta').n, 1)
      } finally {
        reopened.close()
      }
    }
  }

  // (b) Pre-existing unstamped DB (without meta table) opened writably on POSIX:
  //     appendStream() stamps meta.posix_literal_keys='1' (and rolled-back tx does NOT leak flag)
  {
    const dir = mkTempDir(t, 'opencode-pre-r12-unstamped-posix-')
    const db0 = new WorkflowDatabase(dir, 'bind-upgrade', { create: true, platform: 'win32' })
    db0.close()
    // Simulate a legacy DB created before `meta` existed
    const raw = new DatabaseSync(path.join(dir, 'workflow.sqlite'))
    raw.exec('DROP TABLE IF EXISTS meta')
    raw.close()

    const db = new WorkflowDatabase(dir, 'bind-upgrade', { platform: 'linux' })
    try {
      assert.equal(db.posixLiteralKeys, false)
      // Rolled-back appendStream MUST NOT leave db.posixLiteralKeys = true in memory
      assert.throws(() => {
        db.transaction(() => {
          db.appendStream('rolled\\back', 0, Buffer.from('nope'))
          throw new Error('ABORT_TX')
        })
      }, /ABORT_TX/)
      assert.equal(db.posixLiteralKeys, false, 'rolled-back tx must not leave posixLiteralKeys stamped')
      assert.equal(db.q("SELECT value FROM meta WHERE key='posix_literal_keys'").get(), undefined)

      // Committed appendStream stamps meta.posix_literal_keys = '1'
      db.appendStream('only\\stream', 0, Buffer.from('ONLY-BACK'))
      assert.equal(db.posixLiteralKeys, true)
      assert.equal(db.q("SELECT value FROM meta WHERE key='posix_literal_keys'").get()?.value, '1')
    } finally {
      db.close()
    }

    for (const readOnly of [true, false]) {
      const reopened = new WorkflowDatabase(dir, 'bind-upgrade', { readOnly, platform: 'linux' })
      try {
        assert.equal(reopened.readStream('only\\stream').toString('utf8'), 'ONLY-BACK')
        assert.equal(reopened.readStream('only/stream').toString('utf8'), '')
      } finally {
        reopened.close()
      }
    }
  }

  // (c) Legacy Windows migration preserved:
  //     (i) Unstamped legacy DB with `files.parent !== path.posix.dirname(files.name)` + legacy stream
  //         migrates cleanly on BOTH POSIX and win32 across readOnly & writable opens!
  {
    const dir = mkTempDir(t, 'opencode-pre-r12-legacy-win-')
    const db = new WorkflowDatabase(dir, 'bind-legacy', { create: true, platform: 'win32' })
    db.put('graph/state', '{"rev":1}', { revision: 1 })
    db.appendStream('logs/run1', 0, Buffer.from('LOG-1'))
    db.close()

    const raw = new DatabaseSync(path.join(dir, 'workflow.sqlite'))
    raw.exec('DROP TABLE IF EXISTS meta')
    raw.exec('PRAGMA foreign_keys=OFF')
    raw.prepare("UPDATE files SET name='graph\\state', parent='graph' WHERE name='graph/state'").run()
    raw.prepare("UPDATE state_history SET series='graph\\state' WHERE series='graph/state'").run()
    raw.prepare("UPDATE streams SET name='logs\\run1' WHERE name='logs/run1'").run()
    raw.prepare("UPDATE stream_parts SET name='logs\\run1' WHERE name='logs/run1'").run()
    raw.close()

    const roPosix = new WorkflowDatabase(dir, 'bind-legacy', { readOnly: true, platform: 'linux' })
    try {
      assert.equal(roPosix.read('graph/state').toString('utf8'), '{"rev":1}')
      assert.equal(roPosix.readStream('logs/run1').toString('utf8'), 'LOG-1')
    } finally {
      roPosix.close()
    }

    const rwPosix = new WorkflowDatabase(dir, 'bind-legacy', { readOnly: false, platform: 'linux' })
    try {
      assert.equal(rwPosix.read('graph/state').toString('utf8'), '{"rev":1}')
      assert.equal(rwPosix.readStream('logs/run1').toString('utf8'), 'LOG-1')
      assert.equal(rwPosix.q("SELECT name FROM main.files WHERE name='graph/state'").get()?.name, 'graph/state')
      assert.equal(rwPosix.q("SELECT name FROM main.streams WHERE name='logs/run1'").get()?.name, 'logs/run1')
    } finally {
      rwPosix.close()
    }
  }

  //     (ii) On `platform: 'win32'`, colliding backslash/slash streams MUST still reject with WORKFLOW_STORAGE_KEY_COLLISION!
  {
    const dir = mkTempDir(t, 'opencode-pre-r12-win-collision-')
    const db = new WorkflowDatabase(dir, 'bind-win-coll', { create: true, platform: 'linux' })
    db.appendStream('finance\\weekly', 0, Buffer.from('A'))
    db.appendStream('finance/weekly', 0, Buffer.from('B'))
    db.close()

    assert.throws(
      () => new WorkflowDatabase(dir, 'bind-win-coll', { readOnly: true, platform: 'win32' }),
      { code: 'WORKFLOW_STORAGE_KEY_COLLISION' },
    )
    assert.throws(
      () => new WorkflowDatabase(dir, 'bind-win-coll', { readOnly: false, platform: 'win32' }),
      { code: 'WORKFLOW_STORAGE_KEY_COLLISION' },
    )
  }
})

// =============================================================================
// 4. [Pi R13 #9 + DSH R14 #7] evidence.same() on case-insensitive Darwin FS
// =============================================================================

test('[Pi R13 #9 + DSH R14 #7] evidence.same() returns true for case & NFC/NFD aliases on CI Darwin (workspace & ledger) with zero probe writes, false on CS dirs, and propagates transient OS errors', async t => {
  if (process.platform === 'win32') return

  const base = mkTempDir(t, 'opencode-pre-r12-darwin-same-')
  const ciParent = path.join(base, 'ci-apfs')
  const ciProject = path.join(ciParent, 'Project')
  const ciStorage = path.join(ciParent, 'Storage')
  const ciLedger = path.join(ciStorage, 'Session-1')
  const ciSqliteLedger = path.join(ciStorage, 'Session-Sqlite')

  const csParent = path.join(base, 'cs-apfs')
  const csProject = path.join(csParent, 'Project')
  const csStorage = path.join(csParent, 'Storage')
  const csLedger = path.join(csStorage, 'Session-1')

  for (const dir of [
    path.join(ciProject, 'Sub'),
    path.join(ciLedger, 'Sub'),
    ciSqliteLedger,
    path.join(csProject, 'Sub'),
    path.join(csLedger, 'Sub'),
  ]) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
  }

  // Populate existing files in CI workspace & ledger
  fs.writeFileSync(path.join(ciProject, 'Report.txt'), 'ci-report')
  fs.writeFileSync(path.join(ciProject, 'Other.txt'), 'ci-other')
  fs.writeFileSync(path.join(ciProject, 'Caf\u00e9.txt'), 'ci-cafe')
  fs.writeFileSync(path.join(ciProject, 'Sub', 'Report.txt'), 'ci-sub-report')
  fs.symlinkSync(path.join(ciProject, 'Report.txt'), path.join(ciProject, 'Link.txt'))

  fs.writeFileSync(path.join(ciLedger, 'Report.txt'), 'ci-ledger-report')
  fs.writeFileSync(path.join(ciLedger, 'Other.txt'), 'ci-ledger-other')
  fs.writeFileSync(path.join(ciLedger, 'Caf\u00e9.txt'), 'ci-ledger-cafe')
  fs.writeFileSync(path.join(ciLedger, 'Sub', 'Report.txt'), 'ci-ledger-sub-report')

  // Populate distinct files in CS workspace & ledger
  fs.writeFileSync(path.join(csProject, 'Report.txt'), 'cs-upper')
  fs.writeFileSync(path.join(csProject, 'report.txt'), 'cs-lower')
  fs.writeFileSync(path.join(csProject, 'OnlyUpper.txt'), 'cs-only-upper')

  fs.writeFileSync(path.join(csLedger, 'Report.txt'), 'cs-ledger-upper')
  fs.writeFileSync(path.join(csLedger, 'report.txt'), 'cs-ledger-lower')
  fs.writeFileSync(path.join(csLedger, 'OnlyUpper.txt'), 'cs-ledger-only-upper')

  const orig = {
    lstatSync: fs.lstatSync,
    statSync: fs.statSync,
    realpathSync: fs.realpathSync,
    openSync: fs.openSync,
    readFileSync: fs.readFileSync,
    readdirSync: fs.readdirSync,
    mkdirSync: fs.mkdirSync,
    unlinkSync: fs.unlinkSync,
    renameSync: fs.renameSync,
    linkSync: fs.linkSync,
  }
  const origRealNative = fs.realpathSync.native

  // Model case-insensitive, Unicode-normalizing APFS strictly beneath `ciParent`!
  // `csParent` stays real case-sensitive Linux filesystem.
  const mapDarwinCiPath = p => {
    if (typeof p !== 'string') return p
    if (!p.startsWith(ciParent + '/')) return p
    const rel = p.slice(ciParent.length + 1)
    const segs = rel.split('/').filter(Boolean)
    let cursor = ciParent
    for (let i = 0; i < segs.length; i++) {
      const seg = segs[i]
      let entries = null
      try {
        entries = orig.readdirSync(cursor)
      } catch {
        return path.join(cursor, ...segs.slice(i))
      }
      const exact = entries.find(e => e === seg)
      if (exact) {
        cursor = path.join(cursor, exact)
        continue
      }
      const targetFold = seg.normalize('NFC').toLowerCase()
      const matched = entries.find(e => e.normalize('NFC').toLowerCase() === targetFold)
      if (matched) {
        cursor = path.join(cursor, matched)
        continue
      }
      return path.join(cursor, ...segs.slice(i))
    }
    return cursor
  }

  let probeFileWrites = 0
  let injectTransientError = null
  const wrap1 = (fn, { checkProbeWrite = false, checkTransient = false } = {}) => function wrapped(p, ...rest) {
    if (checkProbeWrite && typeof p === 'string' && path.basename(p).startsWith('.unitflow-probe-')) {
      probeFileWrites++
    }
    if (checkTransient && injectTransientError && typeof p === 'string' && p.includes('transient-target')) {
      throw Object.assign(new Error(`${injectTransientError}: simulated transient OS failure`), { code: injectTransientError })
    }
    return fn.call(this, mapDarwinCiPath(p), ...rest)
  }
  const wrap2 = fn => function wrapped(a, b, ...rest) {
    return fn.call(this, mapDarwinCiPath(a), mapDarwinCiPath(b), ...rest)
  }

  fs.lstatSync = wrap1(orig.lstatSync, { checkTransient: true })
  fs.statSync = wrap1(orig.statSync, { checkTransient: true })
  fs.realpathSync = wrap1(orig.realpathSync)
  fs.realpathSync.native = wrap1(origRealNative)
  fs.openSync = wrap1(orig.openSync, { checkProbeWrite: true })
  fs.readFileSync = wrap1(orig.readFileSync)
  fs.readdirSync = wrap1(orig.readdirSync)
  fs.mkdirSync = wrap1(orig.mkdirSync)
  fs.unlinkSync = wrap1(orig.unlinkSync, { checkProbeWrite: true })
  fs.renameSync = wrap2(orig.renameSync)
  fs.linkSync = wrap2(orig.linkSync)

  t.after(() => {
    fs.lstatSync = orig.lstatSync
    fs.statSync = orig.statSync
    fs.realpathSync = orig.realpathSync
    fs.realpathSync.native = origRealNative
    fs.openSync = orig.openSync
    fs.readFileSync = orig.readFileSync
    fs.readdirSync = orig.readdirSync
    fs.mkdirSync = orig.mkdirSync
    fs.unlinkSync = orig.unlinkSync
    fs.renameSync = orig.renameSync
    fs.linkSync = orig.linkSync
  })

  // (a) Case-insensitive Darwin: BOTH readOnly: false AND readOnly: true adapters
  for (const readOnly of [false, true]) {
    const adapter = createOpencodeStorageAdapter({
      projectRoot: ciProject,
      storageRoot: ciStorage,
      directory: ciLedger,
      storageFormat: 'files',
      platform: 'darwin',
      readOnly,
    })
    try {
      probeFileWrites = 0

      // Existing files — workspace scope
      assert.equal(adapter.evidence.same('workspace', 'Report.txt', 'report.txt'), true)
      assert.equal(adapter.evidence.same('workspace', 'REPORT.TXT', 'report.txt'), true)
      assert.equal(adapter.evidence.same('workspace', 'Caf\u00e9.txt', 'Cafe\u0301.txt'), true)
      assert.equal(adapter.evidence.same('workspace', 'CAF\u00c9.txt', 'cafe\u0301.txt'), true)
      assert.equal(adapter.evidence.same('workspace', 'Sub/Report.txt', 'sub/REPORT.TXT'), true)
      assert.equal(adapter.evidence.same('workspace', path.join(ciParent, 'project', 'report.txt'), 'Report.txt'), true)
      assert.equal(adapter.evidence.same('workspace', 'Report.txt', 'Other.txt'), false)

      // Existing files — ledger scope
      assert.equal(adapter.evidence.same('ledger', 'Report.txt', 'report.txt'), true)
      assert.equal(adapter.evidence.same('ledger', 'Caf\u00e9.txt', 'Cafe\u0301.txt'), true)
      assert.equal(adapter.evidence.same('ledger', 'Sub/Report.txt', 'sub/REPORT.TXT'), true)
      assert.equal(adapter.evidence.same('ledger', path.join(ciStorage, 'session-1', 'report.txt'), 'Report.txt'), true)
      assert.equal(adapter.evidence.same('ledger', 'Report.txt', 'Other.txt'), false)

      // Missing files on CI Darwin directory (both absent)
      assert.equal(adapter.evidence.same('workspace', 'Missing.txt', 'missing.txt'), true)
      assert.equal(adapter.evidence.same('workspace', 'NewDir/Caf\u00e9.txt', 'newdir/Cafe\u0301.txt'), true)
      assert.equal(adapter.evidence.same('ledger', 'Missing.txt', 'missing.txt'), true)
      assert.equal(adapter.evidence.same('ledger', 'NewDir/Caf\u00e9.txt', 'newdir/Cafe\u0301.txt'), true)

      // Security checks still fail closed (symlink, escape, reserved ledger path)
      assert.equal(adapter.evidence.same('workspace', 'Link.txt', 'Report.txt'), false)
      assert.equal(adapter.evidence.same('workspace', '../Storage/Session-1/Report.txt', 'Report.txt'), false)
      assert.equal(adapter.evidence.same('ledger', 'workflow.sqlite', 'WORKFLOW.SQLITE'), false)

      // ZERO probe files written during evidence.same()!
      assert.equal(probeFileWrites, 0, `evidence.same() MUST NEVER write probe files (readOnly=${readOnly})`)

      // OC R11 #6 preserved: transient OS errors propagate instead of returning false!
      for (const code of ['ESTALE', 'EIO', 'EACCES', 'ETIMEDOUT']) {
        injectTransientError = code
        try {
          assert.throws(() => adapter.evidence.same('workspace', 'transient-target-A.txt', 'transient-target-a.txt'), { code })
          assert.throws(() => adapter.evidence.same('ledger', 'transient-target-A.txt', 'transient-target-a.txt'), { code })
        } finally {
          injectTransientError = null
        }
      }
    } finally {
      await adapter.close()
    }
  }

  // (b) Case-sensitive Darwin directory: distinct files & missing case variants MUST return false!
  {
    const csAdapter = createOpencodeStorageAdapter({
      projectRoot: csProject,
      storageRoot: csStorage,
      directory: csLedger,
      storageFormat: 'files',
      platform: 'darwin',
      readOnly: true,
    })
    try {
      probeFileWrites = 0
      assert.equal(csAdapter.evidence.same('workspace', 'Report.txt', 'report.txt'), false)
      assert.equal(csAdapter.evidence.same('workspace', 'OnlyUpper.txt', 'onlyupper.txt'), false)
      assert.equal(csAdapter.evidence.same('workspace', 'Absent.txt', 'absent.txt'), false)
      assert.equal(csAdapter.evidence.same('workspace', 'Report.txt', 'Report.txt'), true)

      assert.equal(csAdapter.evidence.same('ledger', 'Report.txt', 'report.txt'), false)
      assert.equal(csAdapter.evidence.same('ledger', 'OnlyUpper.txt', 'onlyupper.txt'), false)
      assert.equal(csAdapter.evidence.same('ledger', 'Absent.txt', 'absent.txt'), false)
      assert.equal(csAdapter.evidence.same('ledger', 'Report.txt', 'Report.txt'), true)
      assert.equal(probeFileWrites, 0)
    } finally {
      await csAdapter.close()
    }
  }

  // (c) SQLite ledger on CI Darwin: workspace scope folds CI aliases, while virtual SQLite
  //     ledger keys remain case-sensitive (and directory prefix casing still matches same key)
  {
    const sqlAdapter = createOpencodeStorageAdapter({
      projectRoot: ciProject,
      storageRoot: ciStorage,
      directory: ciSqliteLedger,
      storageFormat: 'sqlite',
      platform: 'darwin',
    })
    try {
      sqlAdapter.blobs.writeBytes('Report.txt', Buffer.from('sqlite-virtual-report'))
      assert.equal(sqlAdapter.evidence.same('workspace', 'Report.txt', 'report.txt'), true)
      assert.equal(sqlAdapter.evidence.same('ledger', 'Report.txt', 'report.txt'), false)
      assert.equal(
        sqlAdapter.evidence.same('ledger', 'Report.txt', path.join(ciStorage, 'session-sqlite', 'Report.txt')),
        true,
      )
    } finally {
      await sqlAdapter.close()
    }
  }
})

// =============================================================================
// 5. [DSH R14 #6] workflow-backup.mjs ESTALE transient error classification
// =============================================================================

test('[DSH R14 #6] workflow-backup.mjs propagates ESTALE and transient POSIX I/O errors during segment verification/reuse/restore without returning WORKFLOW_BACKUP_BLOCK_CHANGED or modifying healthy segments', t => {
  const dir = mkTempDir(t, 'opencode-pre-r12-backup-estale-')
  const db = new WorkflowDatabase(dir, 'bind-backup', { create: true })
  t.after(() => { try { db.close() } catch {} })

  // Seed enough content to produce compressed/multi-block backup segments
  db.put('doc/alpha.txt', 'alpha-payload-'.repeat(4000))
  db.put('doc/beta.txt', 'beta-payload-'.repeat(4000))

  const gen1 = backupWorkflow(db)
  assert.ok(gen1.generation)

  const recoveryDir = path.join(dir, 'recovery')
  const manifestPath = path.join(recoveryDir, 'manifest.json')
  const manifestBefore = fs.readFileSync(manifestPath, 'utf8')
  const parsedBefore = JSON.parse(manifestBefore)
  const healthyParts = [...new Set(Object.values(parsedBefore.content.objects).map(o => o.part))]
  assert.ok(healthyParts.length >= 1)
  const healthyPartPath = path.join(recoveryDir, healthyParts[0])
  const healthyPartBytesBefore = fs.readFileSync(healthyPartPath)
  const healthyPartHashBefore = sha256(healthyPartBytesBefore)

  // Modify a second document so a new backup attempts to reuse & verify existing healthy blocks
  db.put('doc/gamma.txt', 'gamma-payload-'.repeat(1000))

  // Test ESTALE and other transient POSIX codes during segment open/read in capture()
  for (const code of ['ESTALE', 'EAGAIN', 'EWOULDBLOCK', 'ETIMEDOUT', 'EINTR', 'EIO']) {
    const origOpenSync = fs.openSync
    const spyOpen = t.mock.method(fs, 'openSync', (p, ...rest) => {
      if (path.resolve(String(p)) === path.resolve(healthyPartPath)) {
        throw Object.assign(new Error(`${code}: simulated NFS/FS transient error`), { code })
      }
      return origOpenSync(p, ...rest)
    })
    try {
      assert.throws(() => backupWorkflow(db), err => {
        assert.equal(err.code, code, `expected transient ${code} to propagate, got ${err.code}`)
        assert.notEqual(err.code, 'WORKFLOW_BACKUP_BLOCK_CHANGED')
        return true
      })
    } finally {
      spyOpen.mock.restore()
    }

    // Verify healthy segment & manifest were NEVER modified or deleted, and no orphan part-* leaked!
    assert.equal(fs.existsSync(healthyPartPath), true, `healthy segment must survive ${code}`)
    assert.equal(sha256(fs.readFileSync(healthyPartPath)), healthyPartHashBefore)
    assert.equal(fs.readFileSync(manifestPath, 'utf8'), manifestBefore)
    const currentParts = fs.readdirSync(recoveryDir).filter(name => /^part-/.test(name))
    assert.deepEqual(currentParts.sort(), healthyParts.sort(), `no orphan segments may leak after ${code}`)
  }

  // Also test ESTALE on fs.readSync inside readBlock() during segment reuse & restoreWorkflow()
  {
    const origOpenSync = fs.openSync
    const origReadSync = fs.readSync
    const trackedFds = new Set()
    let armReadEstale = false
    const spyOpen = t.mock.method(fs, 'openSync', (p, ...rest) => {
      const fd = origOpenSync(p, ...rest)
      if (armReadEstale && path.resolve(String(p)) === path.resolve(healthyPartPath)) {
        trackedFds.add(fd)
      }
      return fd
    })
    const spyRead = t.mock.method(fs, 'readSync', (fd, ...rest) => {
      if (armReadEstale && trackedFds.has(fd)) {
        trackedFds.delete(fd)
        throw Object.assign(new Error('ESTALE: stale NFS file handle on readSync'), { code: 'ESTALE' })
      }
      return origReadSync(fd, ...rest)
    })
    try {
      armReadEstale = true
      assert.throws(() => backupWorkflow(db), { code: 'ESTALE' })
      armReadEstale = false
      assert.equal(sha256(fs.readFileSync(healthyPartPath)), healthyPartHashBefore)
      assert.equal(fs.readFileSync(manifestPath, 'utf8'), manifestBefore)

      const restoreDir = mkTempDir(t, 'opencode-pre-r12-restore-estale-')
      const restoreDest = path.join(restoreDir, 'workflow.sqlite')
      armReadEstale = true
      assert.throws(() => restoreWorkflow(recoveryDir, restoreDest), { code: 'ESTALE' })
      armReadEstale = false
      assert.equal(fs.existsSync(restoreDest), false)
    } finally {
      armReadEstale = false
      spyRead.mock.restore()
      spyOpen.mock.restore()
    }
  }

  // Once transient ESTALE clears, both backupWorkflow() and restoreWorkflow() succeed cleanly!
  const gen2 = backupWorkflow(db)
  assert.equal(gen2.retained, 2, 'gen1 MUST still be retained alongside gen2 after transient ESTALE aborts')
  const restoreDirOk = mkTempDir(t, 'opencode-pre-r12-restore-ok-')
  const restoredFile = path.join(restoreDirOk, 'workflow.sqlite')
  assert.equal(restoreWorkflow(recoveryDir, restoredFile, gen1.generation), gen1.generation)
  const restoredDb = new WorkflowDatabase(restoreDirOk, 'bind-backup', { readOnly: true })
  try {
    assert.equal(restoredDb.read('doc/alpha.txt').toString('utf8'), 'alpha-payload-'.repeat(4000))
  } finally {
    restoredDb.close()
  }
})

// =============================================================================
// 6. [Pi R13 #10/#11 Audit] session-adapter.mjs cross-session isolation &
//    commandId cutoff for Core preActivationHistory()
// =============================================================================

test('[Pi R13 #10/#11 Audit] session-adapter isolates foreign sessions from bound callbacks and enforces commandId cutoff in history() for Core preActivationHistory()', async t => {
  const ws = createTempWorkspace(t, 'opencode-pre-r12-session-')
  const activeSid = 'session-active'
  const foreignSid = 'session-foreign'

  const publishCalls = []
  const askUserCalls = []
  const rawHistoryRows = [
    { seq: 1, kind: 'user', id: 'u1', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Pre-activation user requirement' }] },
    { seq: 2, kind: 'assistant', id: 'a1', role: 'assistant', content: [{ type: 'text', text: 'Pre-activation assistant proposal' }] },
    { seq: 3, kind: 'user', id: 'u-cmd', commandId: 'cmd-activate-1', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: '/task-graph start' }] },
    { seq: 4, kind: 'user', id: 'u2', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'POST-ACTIVATION LEAK MESSAGE' }] },
    { seq: 5, kind: 'assistant', id: 'a2', role: 'assistant', content: [{ type: 'text', text: 'POST-ACTIVATION ASSISTANT' }] },
  ]

  const ports = createSessionPorts(
    { projectRoot: ws.projectRoot, directory: ws.directory },
    {
      sessionId: activeSid,
      authority: () => ({ sessionId: activeSid, parentID: null, planMode: true }),
      history: () => rawHistoryRows,
      askUser: async (sid, q) => {
        askUserCalls.push({ sid, q })
        return 'approved'
      },
      publish: async (sid, text, meta) => {
        publishCalls.push({ sid, text, meta })
      },
    },
  )
  t.after(() => ports.close())

  // (a) Cross-session isolation (Pi R13 #10 equivalent)
  assert.deepEqual(ports.session.history(foreignSid), [], 'foreign sid MUST NOT read bound session history')
  assert.deepEqual(ports.session.userMessages(foreignSid), [], 'foreign sid MUST NOT read bound userMessages')
  assert.equal(ports.session.authority(foreignSid), null)
  assert.equal(ports.session.isController(foreignSid), false)
  assert.equal(ports.session.isPlanOnly(foreignSid), false)
  assert.equal(await ports.session.askUser(foreignSid, { question: 'foreign?' }), null)
  assert.equal(askUserCalls.length, 0, 'foreign askUser MUST NOT invoke bound session askUser')

  await ports.ui.publishText(foreignSid, 'foreign publication', { stage: 'test' })
  assert.equal(publishCalls.length, 0, 'foreign publishText MUST NOT publish into bound active session')
  assert.deepEqual(ports.session.listRecords(activeSid, 'publication'), [])
  assert.equal(ports.session.listRecords(foreignSid, 'publication').length, 1)

  ports.session.appendRecord(foreignSid, 'note', { origin: 'foreign' })
  assert.deepEqual(ports.session.listRecords(activeSid, 'note'), [])

  // Active bound session still works normally
  assert.equal(ports.session.isController(activeSid), true)
  assert.equal(ports.session.isPlanOnly(activeSid), true)
  assert.equal(await ports.session.askUser(activeSid, { question: 'ok?' }), 'approved')
  assert.equal(askUserCalls.length, 1)
  await ports.ui.publishText(activeSid, 'active report', { stage: 'final' })
  assert.equal(publishCalls.length, 1)
  assert.equal(ports.session.listRecords(activeSid, 'publication').length, 1)

  // (b) commandId cutoff prevents post-activation leakage in BOTH session.history()
  //     AND UnitFlowCore's preActivationHistory()!
  const fullHistory = ports.session.history(activeSid)
  assert.equal(fullHistory.length, 5)

  const cutByString = ports.session.history(activeSid, 'cmd-activate-1')
  assert.deepEqual(cutByString.map(r => r.seq), [1, 2])
  const preAct = preActivationHistory(cutByString, 'cmd-activate-1')
  assert.equal(preAct.throughSeq, 2)
  assert.deepEqual(preAct.records.map(r => r.text), [
    'Pre-activation user requirement',
    'Pre-activation assistant proposal',
  ])
  assert.equal(preAct.records.some(r => r.text.includes('POST-ACTIVATION')), false)

  // Object options form `{ commandId }` also enforces cutoff
  const cutByObj = ports.session.history(activeSid, { commandId: 'cmd-activate-1' })
  assert.deepEqual(cutByObj.map(r => r.seq), [1, 2])

  // `type: 'command/run'` event form + command at index 0
  const commandRunPorts = createSessionPorts(
    { projectRoot: ws.projectRoot, directory: ws.directory },
    {
      sessionId: activeSid,
      history: () => [
        { seq: 10, type: 'command/run', data: { commandId: 'cmd-first' } },
        { seq: 11, type: 'user/message', data: { message: { id: 'm1', source: { kind: 'user' }, text: 'LEAK-AFTER-FIRST' } } },
      ],
    },
  )
  t.after(() => commandRunPorts.close())
  const cutZero = commandRunPorts.session.history(activeSid, 'cmd-first')
  assert.deepEqual(cutZero, [])
  const preZero = preActivationHistory(cutZero, 'cmd-first')
  assert.equal(preZero.throughSeq, -1)
  assert.deepEqual(preZero.records, [])
})
