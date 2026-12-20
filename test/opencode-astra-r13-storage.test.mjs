// SPDX-License-Identifier: GPL-3.0-only
/**
 * Adversarial Audit Round 13 (OpenCode Codex Astra Max #1–#8)
 * + Proactive Cross-Pollinations:
 *   - DSH R16 #4 (P1): `beginBlobsTxEpoch()` post-rename + rollback failure attaches `strandedEpochToken`
 *   - DSH R16 #5 (P1): Per-row POSIX `files` migration in markerless mixed DBs
 *   - DSH R16 #8 (P2): Foreign-host / foreign-machine `bootId` liveness
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { preActivationHistory } from 'unitflow-core/engine/runtime/planning-history.mjs'
import { digest } from 'unitflow-core/graph'
import { unitFlowPlugin } from '../index.mjs'
import { createOpencodeBlobStore } from '../adapter/blob-store.mjs'
import { createRuntime } from '../adapter/runtime.mjs'
import { createSessionPorts } from '../adapter/session-adapter.mjs'
import { createOpencodeStorageAdapter } from '../adapter/storage-adapter.mjs'
import { WorkflowDatabase } from '../adapter/workflow-database.mjs'
import { hasLiveFileLeaseOwner } from '../platform/lease.mjs'
import {
  FileGraphStore,
  hasActiveBlobsTxWriter,
  readBlobsTxEpoch,
} from '../platform/store.mjs'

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
// 1. [OC R13 #1 (P1)]
//    Already-open read-only SQLite reader must dynamically detect newly created
//    `blob_tombstones` table and hide tombstoned physical shadow files.
// =============================================================================

test('[OC R13 #1 (P1)] already-open read-only SQLite reader dynamically detects newly created blob_tombstones table', async t => {
  const ws = createTempWorkspace(t, 'opencode-r13-1-tombstone-')

  // Create an older SQLite DB WITHOUT `blob_tombstones` and leave a physical README.md shadow.
  const seedAdapter = createOpencodeStorageAdapter({
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: ws.directory,
    storageFormat: 'sqlite',
  })
  seedAdapter.blobs.writeBytes('seed.txt', Buffer.from('SEED'))
  await seedAdapter.close()

  const rawSeed = new DatabaseSync(path.join(ws.directory, 'workflow.sqlite'))
  rawSeed.exec('DROP TABLE IF EXISTS blob_tombstones')
  rawSeed.close()

  fs.writeFileSync(path.join(ws.directory, 'README.md'), 'PHYSICAL-SHADOW-README')

  // Open a read-only storage adapter BEFORE `blob_tombstones` exists.
  const roAdapter = createOpencodeStorageAdapter(
    {
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
      storageFormat: 'sqlite',
    },
    { readOnly: true },
  )
  t.after(async () => { await roAdapter.close() })

  assert.equal(roAdapter._storage.db.hasTombstonesTable, false, 'read-only opener starts without blob_tombstones')
  assert.equal(roAdapter.blobs.exists('README.md'), true)
  assert.equal(roAdapter.blobs.readText('README.md'), 'PHYSICAL-SHADOW-README')
  assert.ok(roAdapter.blobs.list().includes('README.md'))

  // A concurrent writer opens the DB (creating `blob_tombstones`) and tombstones README.md
  // while leaving the physical copy on disk (simulating a deferred/failed physical unlink).
  const rwAdapter = createOpencodeStorageAdapter({
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: ws.directory,
    storageFormat: 'sqlite',
  })
  rwAdapter._storage.db.remove('README.md', { publicOnly: true, tombstone: true })
  await rwAdapter.close()

  assert.equal(fs.existsSync(path.join(ws.directory, 'README.md')), true, 'physical shadow remains on disk')

  // The ALREADY-OPEN read-only reader MUST dynamically detect `blob_tombstones` and hide README.md!
  assert.equal(roAdapter._storage.db.hasTombstone('README.md'), true)
  assert.equal(roAdapter._storage.db.hasTombstonesTable, true)
  assert.equal(roAdapter.blobs.exists('README.md'), false)
  assert.equal(roAdapter.blobs.stat('README.md'), null)
  assert.equal(roAdapter.blobs.list().includes('README.md'), false)
  assert.throws(() => roAdapter.blobs.readText('README.md'), { code: 'ENOENT' })
  assert.throws(() => roAdapter.blobs.readRange('README.md', 0, 10), { code: 'ENOENT' })
})

// =============================================================================
// 2. [OC R13 #2 (P2)]
//    Second migration bumping `legacy_paths_migrated` from '1' -> '2' must NOT
//    reactivate a pre-migration read-only `TEMP VIEW` `key_map`.
// =============================================================================

test('[OC R13 #2 (P2)] second legacy path migration (gen 1 -> 2) never reactivates stale read-only TEMP VIEW key_map', t => {
  const dir = mkTempDir(t, 'opencode-r13-2-gen2-')
  const db0 = new WorkflowDatabase(dir, 'bind-gen2', { create: true, platform: 'win32' })
  db0.put('a/b', 'FIRST-LEGACY')
  db0.close()

  // Keep `meta` table present WITHOUT `legacy_paths_migrated`, and seed legacy `a\b` (parent='a').
  const seed = new DatabaseSync(path.join(dir, 'workflow.sqlite'))
  seed.exec('PRAGMA foreign_keys=OFF')
  seed.prepare("DELETE FROM meta WHERE key='legacy_paths_migrated'").run()
  seed.prepare("DELETE FROM meta WHERE key='posix_literal_keys'").run()
  seed.prepare("UPDATE files SET name='a\\b', parent='a' WHERE name='a/b'").run()
  seed.close()

  // Open read-only connection on Linux BEFORE migration #1 (`hasMetaTable=true`, `legacyMigrationGen=null`).
  const ro = new WorkflowDatabase(dir, 'bind-gen2', { readOnly: true, platform: 'linux' })
  t.after(() => ro.close())

  assert.equal(ro.read('a/b').toString('utf8'), 'FIRST-LEGACY')

  // Writer #1 migrates `a\b` -> `a/b` and sets `legacy_paths_migrated = '1'`.
  const w1 = new WorkflowDatabase(dir, 'bind-gen2', { platform: 'linux' })
  assert.equal(w1.q("SELECT value FROM main.meta WHERE key='legacy_paths_migrated'").get()?.value, '1')
  // Now write a brand-new literal POSIX file `a\b` (parent='.') AND another file to turn into a 2nd legacy row.
  w1.put('a\\b', 'LITERAL-POSIX-AB')
  w1.put('c/d', 'SECOND-LEGACY')
  w1.close()

  // Verify open reader sees BOTH `a/b` and `a\b` cleanly at gen='1'.
  assert.equal(ro.read('a/b').toString('utf8'), 'FIRST-LEGACY')
  assert.equal(ro.read('a\\b').toString('utf8'), 'LITERAL-POSIX-AB')

  // Seed a second legacy row `c\d` (parent='c') and let Writer #2 migrate it, bumping `legacy_paths_migrated` to '2'.
  const seed2 = new DatabaseSync(path.join(dir, 'workflow.sqlite'))
  seed2.exec('PRAGMA foreign_keys=OFF')
  seed2.prepare("UPDATE files SET name='c\\d', parent='c' WHERE name='c/d'").run()
  seed2.close()

  const w2 = new WorkflowDatabase(dir, 'bind-gen2', { platform: 'linux' })
  assert.equal(w2.q("SELECT value FROM main.meta WHERE key='legacy_paths_migrated'").get()?.value, '2')
  w2.close()

  // At gen='2', the STILL-OPEN pre-migration read-only handle MUST keep its stale `key_map`
  // (`a\b -> a/b`) PERMANENTLY disabled so literal `a\b` is NOT remapped onto `a/b`!
  assert.equal(ro.read('a/b').toString('utf8'), 'FIRST-LEGACY')
  assert.equal(ro.read('a\\b').toString('utf8'), 'LITERAL-POSIX-AB')
  assert.equal(ro.read('c/d').toString('utf8'), 'SECOND-LEGACY')
  assert.deepEqual(ro.list('.').sort(), ['a', 'a\\b', 'c'])
})

// =============================================================================
// 3. [OC R13 #3 (P2)]
//    Concurrent `ALTER TABLE files ADD COLUMN origin` racing between 5-column
//    `temp.files` construction and `hasOrigin` check must NOT break queries.
// =============================================================================

test('[OC R13 #3 (P2)] read-only hasOriginColumn matches effective 5-column temp.files view when concurrent writer adds origin', t => {
  const dir = mkTempDir(t, 'opencode-r13-3-origin-')
  const db0 = new WorkflowDatabase(dir, 'bind-origin', { create: true, platform: 'win32' })
  db0.put('legacy/doc.txt', 'LEGACY-DOC')
  db0.close()

  // Rebuild `files` as the legacy 5-column schema (without `origin`) with a legacy backslash row.
  const raw = new DatabaseSync(path.join(dir, 'workflow.sqlite'))
  raw.exec(`
    PRAGMA foreign_keys=OFF;
    CREATE TABLE files_old(name TEXT PRIMARY KEY, parent TEXT NOT NULL, doc INTEGER NOT NULL REFERENCES documents(id), generation INTEGER NOT NULL, updated INTEGER NOT NULL) WITHOUT ROWID;
    INSERT INTO files_old(name, parent, doc, generation, updated)
      SELECT 'legacy\\doc.txt', 'legacy', doc, generation, updated FROM files WHERE name='legacy/doc.txt';
    DROP TABLE files;
    ALTER TABLE files_old RENAME TO files;
    CREATE INDEX files_parent ON files(parent, name);
    DELETE FROM meta WHERE key='legacy_paths_migrated';
  `)
  raw.close()

  // Intercept `CREATE TEMP VIEW files AS ...` so a concurrent writer executes
  // `ALTER TABLE files ADD COLUMN origin` immediately AFTER `temp.files` (5 cols)
  // is created and BEFORE `hasOrigin()` runs in the read-only constructor!
  const origExec = DatabaseSync.prototype.exec
  let alteredConcurrently = false
  DatabaseSync.prototype.exec = function patchedExec(sql, ...rest) {
    const result = origExec.call(this, sql, ...rest)
    if (!alteredConcurrently && typeof sql === 'string' && sql.startsWith('CREATE TEMP VIEW files AS ')) {
      alteredConcurrently = true
      const writer = new DatabaseSync(path.join(dir, 'workflow.sqlite'))
      try {
        writer.exec("ALTER TABLE files ADD COLUMN origin TEXT NOT NULL DEFAULT 'public'")
      } finally {
        writer.close()
      }
    }
    return result
  }

  let ro
  try {
    ro = new WorkflowDatabase(dir, 'bind-origin', { readOnly: true, platform: 'linux' })
  } finally {
    DatabaseSync.prototype.exec = origExec
  }
  t.after(() => ro?.close())

  assert.equal(alteredConcurrently, true, 'concurrent ALTER TABLE files ADD COLUMN origin ran right after temp.files creation')
  assert.equal(ro.hasOriginColumn, false, 'hasOriginColumn MUST inspect effective temp.files (5 cols), not main.files (6 cols)')
  assert.equal(ro.info('legacy/doc.txt')?.origin, 'public')
  assert.equal(ro.info('legacy/doc.txt', { publicOnly: true })?.origin, 'public')
  assert.deepEqual(ro.list('.', { publicOnly: true }), ['legacy'])
  assert.deepEqual(ro.list('legacy', { publicOnly: true }), ['doc.txt'])
  assert.equal(ro.hasPublicDirectory('legacy'), true)
  assert.equal(ro.publicFileSizes().length, 1)
  assert.equal(ro.read('legacy/doc.txt').toString('utf8'), 'LEGACY-DOC')
})

// =============================================================================
// 4. [OC R13 #4 (P2)]
//    SQLite rwGuard `ROLLBACK` EIO closes DB in `finally`; retrying lease release
//    must be idempotent and never throw `ERR_INVALID_STATE: database is not open`.
// =============================================================================

test('[OC R13 #4 (P2)] rwGuard ROLLBACK EIO keeps retained blob & graph leases cleanly releasable on retry and close', async t => {
  // (a) OpencodeBlobStore files-mode write
  {
    const ws = createTempWorkspace(t, 'opencode-r13-4-blobs-')
    const blobs = createOpencodeBlobStore({
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
      filesMode: true,
    })
    t.after(() => { try { blobs.close() } catch {} })

    const origExec = DatabaseSync.prototype.exec
    let injectedRollbackEio = false
    DatabaseSync.prototype.exec = function patchedExec(sql, ...rest) {
      if (!injectedRollbackEio && sql === 'ROLLBACK') {
        injectedRollbackEio = true
        throw Object.assign(new Error('EIO: simulated sqlite rwGuard rollback failure'), { code: 'EIO' })
      }
      return origExec.call(this, sql, ...rest)
    }
    try {
      assert.throws(() => blobs.writeBytes('first.txt', Buffer.from('ONE')), { code: 'EIO' })
    } finally {
      DatabaseSync.prototype.exec = origExec
    }

    assert.equal(injectedRollbackEio, true)
    assert.equal(blobs._hasPendingReleaseLease(), true, 'blob store retains pending lease after ROLLBACK EIO')
    assert.equal(fs.existsSync(path.join(ws.directory, '.blobs-tx.lock.owner')), true)

    // Retry via next write MUST NOT throw ERR_INVALID_STATE: database is not open!
    blobs.writeBytes('second.txt', Buffer.from('TWO'))
    assert.equal(blobs._hasPendingReleaseLease(), false)
    assert.equal(fs.existsSync(path.join(ws.directory, '.blobs-tx.lock.owner')), false)
    assert.equal(blobs.readText('first.txt'), 'ONE')
    assert.equal(blobs.readText('second.txt'), 'TWO')
    blobs.close()
  }

  // (b) FileGraphStore (platform/store.mjs acquireBlobsTxLease)
  {
    const ws = createTempWorkspace(t, 'opencode-r13-4-store-')
    const store = new FileGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      fileName: 'ledger-r13-4.json',
      validator: genericLedgerOptions.validate,
      updateValidator: genericLedgerOptions.validateUpdate,
    })
    t.after(() => { try { store.close() } catch {} })

    const origExec = DatabaseSync.prototype.exec
    let injectedRollbackEio = false
    DatabaseSync.prototype.exec = function patchedExec(sql, ...rest) {
      if (!injectedRollbackEio && sql === 'ROLLBACK') {
        injectedRollbackEio = true
        throw Object.assign(new Error('EIO: simulated FileGraphStore rwGuard rollback failure'), { code: 'EIO' })
      }
      return origExec.call(this, sql, ...rest)
    }
    try {
      assert.throws(() => store.compareAndSwap(0, () => ({ revision: 1, label: 'v1' })), { code: 'EIO' })
    } finally {
      DatabaseSync.prototype.exec = origExec
    }

    assert.equal(injectedRollbackEio, true)
    assert.equal(store._hasPendingReleaseLease(), true)
    assert.equal(fs.existsSync(path.join(ws.directory, '.blobs-tx.lock.owner')), true)

    // close() MUST cleanly release `.blobs-tx.lock` without ERR_INVALID_STATE!
    store.close()
    assert.equal(store._hasPendingReleaseLease(), false)
    assert.equal(fs.existsSync(path.join(ws.directory, '.blobs-tx.lock.owner')), false)
    assert.equal(store.read()?.revision, 1)
  }
})

// =============================================================================
// 5. [OC R13 #5 (P2)]
//    Writable `ledger.read(inspection)` cached-inspection overload must drain
//    pending lease/epoch releases BEFORE taking the cached fast path.
// =============================================================================

test('[OC R13 #5 (P2)] writable ledger.read(cachedInspection) drains pending lease releases before fast path', async t => {
  const ws = createTempWorkspace(t, 'opencode-r13-5-read-cached-')
  const adapter = createOpencodeStorageAdapter({
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: ws.directory,
    storageFormat: 'files',
  })
  t.after(async () => { try { await adapter.close() } catch {} })

  const ledger = adapter.openLedger({ fileName: 'ledger-r13-5.json', ...genericLedgerOptions })
  ledger.compareAndSwap(0, () => ({ revision: 1, tag: 'v1' }))
  const cachedInspection = ledger.inspect()
  assert.equal(cachedInspection.presence.state, 'READY')

  // Inject transient EIO on unlinking `.blobs-tx.lock.owner` during rev 2 commit.
  const ownerPath = path.join(ws.directory, '.blobs-tx.lock.owner')
  const origUnlinkSync = fs.unlinkSync
  let failUnlink = true
  let failCount = 0
  fs.unlinkSync = function patchedUnlink(target, ...rest) {
    if (failUnlink && path.resolve(String(target)) === ownerPath) {
      failCount++
      throw Object.assign(new Error('EIO: simulated owner unlink failure'), { code: 'EIO' })
    }
    return origUnlinkSync.call(this, target, ...rest)
  }

  try {
    assert.throws(() => ledger.compareAndSwap(1, () => ({ revision: 2, tag: 'v2' })), { code: 'EIO' })
    assert.equal(failCount, 1)
    assert.equal(adapter._hasUnclosedResources(), true)
    assert.equal(fs.existsSync(ownerPath), true)

    // While EIO persists, `ledger.read(cachedInspection)` MUST fail closed instead of returning cached state!
    assert.throws(() => ledger.read(cachedInspection), { code: 'EIO' })
    assert.equal(adapter._hasUnclosedResources(), true)

    // Once EIO clears, `ledger.read(cachedInspection)` MUST drain the retained lease cleanly!
    failUnlink = false
    const state = ledger.read(cachedInspection)
    assert.equal(state?.revision, 1)
    assert.equal(adapter._hasUnclosedResources(), false)
    assert.equal(fs.existsSync(ownerPath), false)
  } finally {
    fs.unlinkSync = origUnlinkSync
  }

  // Another handle can immediately commit rev 3 with zero EBUSY contention!
  const other = createOpencodeStorageAdapter({
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: ws.directory,
    storageFormat: 'files',
  })
  t.after(async () => { await other.close() })
  const otherLedger = other.openLedger({ fileName: 'ledger-r13-5.json', ...genericLedgerOptions })
  const v3 = otherLedger.compareAndSwap(2, () => ({ revision: 3, tag: 'v3' }))
  assert.equal(v3.revision, 3)
})

// =============================================================================
// 6. [OC R13 #6 (P1)]
//    Real `createRuntime()` + `dynamic_context_workflow(action: 'start')` wires
//    `interaction.record(owner)` with `evidence: { commandId }` so UnitFlowCore's
//    `preparePlanningHistory()` archives strictly `['Before']` (NEVER `['Before', 'After']`).
// =============================================================================

test('[OC R13 #6 (P1)] createRuntime() + dynamic_context_workflow(start) wires evidence.commandId so Core preparePlanningHistory() archives strictly [Before]', async t => {
  for (const supervision of [false, true]) {
    const ws = createTempWorkspace(t, `opencode-r13-6-sup-${supervision}-`)
    const sid = `sess-r13-6-${supervision}`
    const projectId = `proj-r13-6-${supervision}`
    const commandId = randomUUID()
    let sawRawComplete = false

    const runtime = createRuntime(
      { directory: ws.projectRoot, worktree: ws.projectRoot, project: { id: projectId } },
      {
        rawDirect: true,
        config: {
          storageRoot: ws.storageRoot,
          storageFormat: 'files',
          supervision,
        },
      },
      async (kind, _data) => {
        if (kind === 'question') return 'execute'
        if (kind === 'rawComplete') {
          sawRawComplete = true
          throw Object.assign(new Error('STOP_AFTER_PLANNING_HISTORY'), { code: 'STOP_AFTER_PLANNING_HISTORY' })
        }
        return null
      },
    )
    t.after(async () => { try { await runtime({ op: 'dispose' }) } catch {} })

    const history = [
      {
        id: 'msg-before',
        messageId: 'msg-before',
        seq: 1,
        kind: 'user',
        role: 'user',
        source: { kind: 'user' },
        content: [{ type: 'text', text: 'Before' }],
      },
      {
        id: 'msg-start',
        messageId: 'msg-start',
        seq: 2,
        type: 'command/run',
        commandId,
        data: { commandId, messageId: 'msg-start', args: 'Start' },
        kind: 'user',
        role: 'user',
        source: { kind: 'user' },
        content: [{ type: 'text', text: 'Start' }],
      },
      {
        id: 'msg-after',
        messageId: 'msg-after',
        seq: 3,
        kind: 'user',
        role: 'user',
        source: { kind: 'user' },
        content: [{ type: 'text', text: 'After' }],
      },
    ]

    await runtime({
      op: 'execute',
      sid,
      name: 'dynamic_context_workflow',
      args: { action: 'start' },
      state: {
        agent: 'build',
        parentID: null,
        route: { provider: 'mock', model: 'mock-model', baseURL: 'https://example.test/v1', maxOutputTokens: 4096 },
        command: { id: commandId, args: 'Start', messageId: 'msg-start' },
        history,
      },
      invocation: randomUUID(),
    })

    assert.equal(sawRawComplete, true, `supervision=${supervision}: preplanning reached LLM call after preparePlanningHistory()`)

    const sessionDir = path.join(ws.storageRoot, digest([ws.projectRoot, projectId]), digest(sid))
    const rawSessionDb = new DatabaseSync(path.join(sessionDir, 'opencode-session.sqlite'), { readOnly: true })
    let planningDescriptor
    try {
      const row = rawSessionDb
        .prepare("SELECT data FROM records WHERE sid=? AND kind='plugin:dsh-dynamic-context/planning-history-v1' ORDER BY seq DESC LIMIT 1")
        .get(sid)
      assert.ok(row, `supervision=${supervision}: Core preparePlanningHistory() MUST persist planning-history descriptor`)
      planningDescriptor = JSON.parse(row.data)
    } finally {
      rawSessionDb.close()
    }

    const snapshotPath = path.join(sessionDir, 'planning-history', `${planningDescriptor.sha256}.json`)
    assert.equal(fs.existsSync(snapshotPath), true, `supervision=${supervision}: planning-history snapshot blob MUST exist`)
    const snapshot = JSON.parse(fs.readFileSync(snapshotPath, 'utf8'))
    assert.deepEqual(
      snapshot.records.map(r => r.text),
      ['Before'],
      `supervision=${supervision}: Core preparePlanningHistory() MUST archive strictly ['Before'], NEVER ['Before', 'After']`,
    )

    if (supervision) {
      // Also verify v2 rootEntry's flow journal only recorded pre-activation 'Before'!
      const flowDb = new DatabaseSync(path.join(sessionDir, 'flow-journal.sqlite'), { readOnly: true })
      try {
        const preRows = flowDb
          .prepare("SELECT body FROM flow_material WHERE scope='session' AND kind='contract'")
          .all()
          .map(r => JSON.parse(r.body))
          .filter(v => v?.role === 'user')
        const texts = preRows.flatMap(r => (Array.isArray(r.content) ? r.content.map(c => c.text) : [r.text])).filter(Boolean)
        assert.deepEqual(texts, ['Before'], 'supervision=true: rootEntry pre-activation records MUST be strictly [Before]')
      } finally {
        flowDb.close()
      }
    }
  }
})

// =============================================================================
// 7. [OC R13 #7 (P2)]
//    When resolving an unbound command's Start message, explicit command/prompt/
//    args markers MUST take priority over a later assistant turn's `parentID`.
// =============================================================================

test('[OC R13 #7 (P2)] unbound command resolves explicit command/prompt/args markers BEFORE later assistant turn parentID (After)', async t => {
  // (a) Explicit synthetic command prompt part on `Start` while tool runs on later turn (`parentID: 'msg-after'`)
  {
    const ws = createTempWorkspace(t, 'opencode-r13-7-prompt-')
    const sid = 'sess-r13-7-prompt'
    const projectId = 'proj-r13-7-prompt'
    const cmdOut = { parts: [] }
    let sdkMessages = []

    const hooks = await unitFlowPlugin(
      {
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
      },
      { version: '1.19.7', config: { storageRoot: ws.storageRoot } },
    )
    t.after(async () => { try { await hooks.dispose() } catch {} })

    await hooks['command.execute.before']({ command: 'task-graph', sessionID: sid, arguments: 'Start' }, cmdOut)
    sdkMessages = [
      { info: { id: 'msg-before', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: 'Before' }] },
      { info: { id: 'msg-start', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: 'Start' }, ...cmdOut.parts] },
      { info: { id: 'msg-asst-1', role: 'assistant', parentID: 'msg-start', sessionID: sid }, parts: [{ type: 'text', text: 'Thinking' }] },
      { info: { id: 'msg-after', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: 'After' }] },
      { info: { id: 'msg-asst-2', role: 'assistant', parentID: 'msg-after', sessionID: sid }, parts: [{ type: 'text', text: 'Calling tool now' }] },
    ]

    await hooks.tool.dynamic_context_status.execute(
      {},
      { sessionID: sid, messageID: 'msg-asst-2', agent: 'build', callID: 'call-r13-7a', abort: new AbortController().signal },
    )

    const sessionDir = path.join(ws.storageRoot, digest([ws.projectRoot, projectId]), digest(sid))
    const rawDb = new DatabaseSync(path.join(sessionDir, 'opencode-session.sqlite'), { readOnly: true })
    let persistedCmd
    try {
      persistedCmd = JSON.parse(
        rawDb.prepare("SELECT data FROM records WHERE sid=? AND kind='command' ORDER BY seq DESC LIMIT 1").get(sid).data,
      )
    } finally {
      rawDb.close()
    }
    assert.equal(persistedCmd.messageId, 'msg-start', 'MUST bind msg-start via command prompt marker, NOT msg-after via assistant parentID')
  }

  // (b) Without synthetic prompt part: exact `cmdArgs` match on `Start` still beats later assistant `parentID` (`After`)
  {
    const ws = createTempWorkspace(t, 'opencode-r13-7-args-')
    const sid = 'sess-r13-7-args'
    const projectId = 'proj-r13-7-args'
    let sdkMessages = []

    const hooks = await unitFlowPlugin(
      {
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
      },
      { version: '1.19.7', config: { storageRoot: ws.storageRoot } },
    )
    t.after(async () => { try { await hooks.dispose() } catch {} })

    await hooks['command.execute.before']({ command: 'task-graph', sessionID: sid, arguments: 'Start' }, { parts: [] })
    sdkMessages = [
      { info: { id: 'msg-before', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: 'Before' }] },
      { info: { id: 'msg-start', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: 'Start' }] },
      { info: { id: 'msg-after', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: 'After' }] },
      { info: { id: 'msg-asst-2', role: 'assistant', parentID: 'msg-after', sessionID: sid }, parts: [{ type: 'text', text: 'Tool turn' }] },
    ]

    await hooks.tool.dynamic_context_status.execute(
      {},
      { sessionID: sid, messageID: 'msg-asst-2', agent: 'build', callID: 'call-r13-7b', abort: new AbortController().signal },
    )

    const sessionDir = path.join(ws.storageRoot, digest([ws.projectRoot, projectId]), digest(sid))
    const rawDb = new DatabaseSync(path.join(sessionDir, 'opencode-session.sqlite'), { readOnly: true })
    let persistedCmd
    try {
      persistedCmd = JSON.parse(
        rawDb.prepare("SELECT data FROM records WHERE sid=? AND kind='command' ORDER BY seq DESC LIMIT 1").get(sid).data,
      )
    } finally {
      rawDb.close()
    }
    assert.equal(persistedCmd.messageId, 'msg-start', 'MUST bind msg-start via args marker, NOT msg-after via assistant parentID')
  }
})

// =============================================================================
// 8. [OC R13 #8 (P2)]
//    When a command record was initially persisted in `opencode-session.sqlite`
//    WITHOUT `messageId`, later resolution of `messageId` MUST UPDATE the
//    existing durable record so a fresh session port reload returns `['Before']`.
// =============================================================================

test('[OC R13 #8 (P2)] previously persisted command without messageId is updated in-place once messageId resolves so reload returns strictly [Before]', async t => {
  const ws = createTempWorkspace(t, 'opencode-r13-8-update-msgid-')
  const sid = 'sess-r13-8'
  const projectId = 'proj-r13-8'
  const cmdOut = { parts: [] }
  let sdkMessages = [
    { info: { id: 'msg-before', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: 'Before' }] },
  ]

  const hooks = await unitFlowPlugin(
    {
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
    },
    { version: '1.19.7', config: { storageRoot: ws.storageRoot } },
  )
  t.after(async () => { try { await hooks.dispose() } catch {} })

  // Record `Before` so `beforeMessageIds` includes `msg-before`.
  await hooks['chat.message'](
    { sessionID: sid, agent: 'build', messageID: 'msg-before' },
    { message: sdkMessages[0].info, parts: sdkMessages[0].parts },
  )
  // Trigger `/task-graph Start` without messageID.
  await hooks['command.execute.before']({ command: 'task-graph', sessionID: sid, arguments: 'Start' }, cmdOut)

  // Call #1: SDK messages STILL do not contain `msg-start` yet -> runtime persists `{ id, args }` WITHOUT `messageId`.
  await hooks.tool.dynamic_context_status.execute(
    {},
    { sessionID: sid, agent: 'build', callID: 'call-1', abort: new AbortController().signal },
  )

  const sessionDir = path.join(ws.storageRoot, digest([ws.projectRoot, projectId]), digest(sid))
  const sessionDbPath = path.join(sessionDir, 'opencode-session.sqlite')
  let cmdRowsBefore
  {
    const raw = new DatabaseSync(sessionDbPath, { readOnly: true })
    try {
      cmdRowsBefore = raw.prepare("SELECT seq, data FROM records WHERE sid=? AND kind='command' ORDER BY seq").all(sid)
    } finally {
      raw.close()
    }
  }
  assert.equal(cmdRowsBefore.length, 1)
  const initialCmd = JSON.parse(cmdRowsBefore[0].data)
  assert.equal(initialCmd.args, 'Start')
  assert.equal(initialCmd.messageId, undefined, 'initially persisted without messageId')

  // Call #2: SDK messages NOW include `msg-start` (+ command prompt) and `msg-after`!
  sdkMessages = [
    ...sdkMessages,
    { info: { id: 'msg-start', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: 'Start' }, ...cmdOut.parts] },
    { info: { id: 'msg-after', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: 'After' }] },
  ]
  await hooks.tool.dynamic_context_status.execute(
    {},
    { sessionID: sid, agent: 'build', callID: 'call-2', abort: new AbortController().signal },
  )

  let cmdRowsAfter
  {
    const raw = new DatabaseSync(sessionDbPath, { readOnly: true })
    try {
      cmdRowsAfter = raw.prepare("SELECT seq, data FROM records WHERE sid=? AND kind='command' ORDER BY seq").all(sid)
    } finally {
      raw.close()
    }
  }
  assert.equal(cmdRowsAfter.length, 1, 'MUST update existing durable command record in-place without duplicating')
  assert.equal(cmdRowsAfter[0].seq, cmdRowsBefore[0].seq)
  const updatedCmd = JSON.parse(cmdRowsAfter[0].data)
  assert.equal(updatedCmd.id, initialCmd.id)
  assert.equal(updatedCmd.messageId, 'msg-start', 'existing durable command record MUST now store resolved messageId')

  // Fresh session port reload receiving raw un-annotated SDK rows returns strictly ['Before']!
  const reloaded = createSessionPorts(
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
    const sliced = reloaded.session.history(sid, initialCmd.id)
    assert.deepEqual(sliced.map(r => r.id), ['msg-before'])
    assert.deepEqual(preActivationHistory(reloaded.session.history(sid), initialCmd.id).records.map(r => r.text), ['Before'])
    assert.deepEqual(preActivationHistory(sliced, initialCmd.id).records.map(r => r.text), ['Before'])
  } finally {
    await reloaded.close()
  }
})

// =============================================================================
// 9. [DSH R16 #4 (P1)]
//    `beginBlobsTxEpoch()` post-rename failure + rollback failure attaches
//    `error.strandedEpochToken` (with `restorePreviousEpoch()`), and EVERY caller
//    (`OpencodeBlobStore`, `FileGraphStore.#commit`, `TrackedGraphStore.restore`)
//    retains `.blobs-tx.lock` in `#pendingReleaseLeases` until retry / `close()`.
// =============================================================================

function injectStrandedBeginEpochFault(directory, fn) {
  const epochPath = path.join(directory, '.blobs-tx.epoch')
  const origRename = fs.renameSync
  const origFsync = fs.fsyncSync
  const origOpen = fs.openSync
  let oddRenamed = false
  let syncFailedAfterOdd = false
  let rollbackBlocked = false

  fs.renameSync = function patchedRename(oldPath, newPath, ...rest) {
    const res = origRename.call(this, oldPath, newPath, ...rest)
    if (!oddRenamed && path.resolve(String(newPath)) === epochPath) {
      oddRenamed = true
    }
    return res
  }
  fs.fsyncSync = function patchedFsync(fd, ...rest) {
    if (oddRenamed && !syncFailedAfterOdd) {
      let isDir = false
      try { isDir = fs.fstatSync(fd).isDirectory() } catch {}
      if (isDir) {
        syncFailedAfterOdd = true
        throw Object.assign(new Error('EIO: simulated post-rename syncDirectory failure'), { code: 'EIO' })
      }
    }
    return origFsync.call(this, fd, ...rest)
  }
  fs.openSync = function patchedOpen(target, ...rest) {
    if (
      syncFailedAfterOdd
      && !rollbackBlocked
      && path.dirname(path.resolve(String(target))) === directory
      && path.basename(String(target)).startsWith('.blobs-tx.epoch-')
    ) {
      rollbackBlocked = true
      throw Object.assign(new Error('EIO: simulated rollback tmp open failure'), { code: 'EIO' })
    }
    return origOpen.call(this, target, ...rest)
  }

  try {
    return fn()
  } finally {
    fs.renameSync = origRename
    fs.fsyncSync = origFsync
    fs.openSync = origOpen
  }
}

test('[DSH R16 #4 (P1)] beginBlobsTxEpoch post-rename + rollback failure attaches strandedEpochToken and retains .blobs-tx.lock across OpencodeBlobStore, FileGraphStore, and TrackedGraphStore.restore', { skip: process.platform === 'win32' ? 'POSIX directory fsync (syncDirectory) is a documented no-op on Win32 (MoveFileExW WRITE_THROUGH)' : false }, async t => {
  // (a) OpencodeBlobStore
  {
    const ws = createTempWorkspace(t, 'opencode-r13-dsh16-4-blobs-')
    const blobs = createOpencodeBlobStore({
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
      filesMode: true,
    })
    t.after(() => { try { blobs.close() } catch {} })

    blobs.writeBytes('seed.txt', Buffer.from('SEED'))
    assert.equal(readBlobsTxEpoch(ws.directory).seq, 2)

    let thrown = null
    try {
      injectStrandedBeginEpochFault(ws.directory, () => {
        blobs.writeBytes('blocked.txt', Buffer.from('NEVER-WRITTEN'))
      })
    } catch (error) {
      thrown = error
    }

    assert.equal(thrown?.code, 'EIO')
    assert.ok(thrown?.strandedEpochToken, 'OpencodeBlobStore error MUST carry strandedEpochToken')
    assert.equal(thrown.strandedEpochToken.seq, 3)
    assert.equal(thrown.strandedEpochToken.finished, false)
    assert.equal(typeof thrown.strandedEpochToken.restorePreviousEpoch, 'function')
    assert.equal(readBlobsTxEpoch(ws.directory).seq, 3, 'odd epoch 3 is still stranded on disk while lock is held')
    assert.equal(fs.existsSync(path.join(ws.directory, '.blobs-tx.lock.owner')), true, '.blobs-tx.lock MUST remain held')
    assert.equal(blobs._hasPendingReleaseLease(), true)

    // close() MUST restore prevEven (seq 2) BEFORE releasing `.blobs-tx.lock`!
    blobs.close()
    assert.equal(thrown.strandedEpochToken.finished, true)
    assert.equal(readBlobsTxEpoch(ws.directory).seq, 2, 'close() MUST restore prevEven seq 2')
    assert.equal(fs.existsSync(path.join(ws.directory, '.blobs-tx.lock.owner')), false)
    assert.equal(blobs._hasPendingReleaseLease(), false)
    assert.equal(blobs.exists('blocked.txt'), false)
    assert.equal(blobs.readText('seed.txt'), 'SEED')
  }

  // (b) FileGraphStore.#commit
  {
    const ws = createTempWorkspace(t, 'opencode-r13-dsh16-4-store-')
    const store = new FileGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      fileName: 'ledger-r16-4.json',
      validator: genericLedgerOptions.validate,
      updateValidator: genericLedgerOptions.validateUpdate,
    })
    t.after(() => { try { store.close() } catch {} })

    store.compareAndSwap(0, () => ({ revision: 1, tag: 'v1' }))
    assert.equal(readBlobsTxEpoch(ws.directory).seq, 2)

    let thrown = null
    try {
      injectStrandedBeginEpochFault(ws.directory, () => {
        store.compareAndSwap(1, () => ({ revision: 2, tag: 'v2' }))
      })
    } catch (error) {
      thrown = error
    }

    assert.equal(thrown?.code, 'EIO')
    assert.ok(thrown?.strandedEpochToken, 'FileGraphStore error MUST carry strandedEpochToken')
    assert.equal(thrown.strandedEpochToken.seq, 3)
    assert.equal(readBlobsTxEpoch(ws.directory).seq, 3)
    assert.equal(fs.existsSync(path.join(ws.directory, '.blobs-tx.lock.owner')), true)
    assert.equal(store._hasPendingReleaseLease(), true)

    // Next compareAndSwap drains the stranded token (restoring seq 2) and commits rev 2 cleanly (seq 4)!
    const v2 = store.compareAndSwap(1, () => ({ revision: 2, tag: 'v2' }))
    assert.equal(v2.revision, 2)
    assert.equal(thrown.strandedEpochToken.finished, true)
    assert.equal(readBlobsTxEpoch(ws.directory).seq, 4)
    assert.equal(fs.existsSync(path.join(ws.directory, '.blobs-tx.lock.owner')), false)
    assert.equal(store._hasPendingReleaseLease(), false)
  }

  // (c) TrackedGraphStore.restore
  {
    const ws = createTempWorkspace(t, 'opencode-r13-dsh16-4-restore-')
    const adapter = createOpencodeStorageAdapter({
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
      storageFormat: 'files',
    })
    t.after(async () => { try { await adapter.close() } catch {} })

    const ledger = adapter.openLedger({ fileName: 'ledger-restore-r16-4.json', ...genericLedgerOptions })
    ledger.compareAndSwap(0, () => ({ revision: 1, tag: 'v1' }))
    const planBeforeDamage = ledger.recoveryPlan()
    assert.equal(planBeforeDamage.state, 'READY')
    assert.equal(readBlobsTxEpoch(ws.directory).seq, 2)

    // Damage the live ledger file so restore() has real work to do.
    fs.writeFileSync(path.join(ws.directory, 'ledger-restore-r16-4.json'), '{"broken": true}\n')
    const plan = ledger.recoveryPlan()
    assert.equal(plan.recoveryRequired, true)
    assert.equal(plan.canRestore, true)

    let thrown = null
    try {
      injectStrandedBeginEpochFault(ws.directory, () => {
        ledger.restore(plan.expectedWitnessChecksum)
      })
    } catch (error) {
      thrown = error
    }

    assert.equal(thrown?.code, 'EIO')
    assert.ok(thrown?.strandedEpochToken, 'TrackedGraphStore.restore error MUST carry strandedEpochToken')
    assert.equal(thrown.strandedEpochToken.seq, 3)
    assert.equal(readBlobsTxEpoch(ws.directory).seq, 3)
    assert.equal(fs.existsSync(path.join(ws.directory, '.blobs-tx.lock.owner')), true)
    assert.equal(adapter._hasUnclosedResources(), true)

    // Retrying restore() restores seq 2 first, releases `.blobs-tx.lock`, then restores rev 1 cleanly!
    const restored = ledger.restore(plan.expectedWitnessChecksum)
    assert.equal(restored.restored, true)
    assert.equal(restored.revision, 1)
    assert.equal(thrown.strandedEpochToken.finished, true)
    assert.equal(readBlobsTxEpoch(ws.directory).seq, 4)
    assert.equal(fs.existsSync(path.join(ws.directory, '.blobs-tx.lock.owner')), false)
    assert.equal(adapter._hasUnclosedResources(), false)
  }
})

// =============================================================================
// 10. [DSH R16 #5 (P1)]
//     Per-row POSIX `files` migration in a markerless mixed DB preserves valid
//     POSIX `Q1\actual.txt` (`parent='.'`) alongside `Q1/actual.txt` (`parent='Q1'`)
//     while migrating genuine legacy Windows `legacy\draft` (`parent='legacy'`).
// =============================================================================

test('[DSH R16 #5 (P1)] markerless mixed POSIX DB filters files migration per-row without rewriting or colliding Q1\\actual.txt', t => {
  const dir = mkTempDir(t, 'opencode-r13-dsh16-5-perrow-')
  const db0 = new WorkflowDatabase(dir, 'bind-perrow', { create: true, platform: 'linux' })
  db0.put('legacy/draft', 'WIN-LEGACY-DRAFT')
  db0.put('Q1\\actual.txt', 'POSIX-LITERAL-BACKSLASH')
  db0.put('Q1/actual.txt', 'POSIX-SUBDIR-SLASH')
  db0.close()

  // Turn the DB into a markerless mixed DB: remove `meta` rows and rewrite `legacy/draft` to Windows `legacy\draft` (parent='legacy').
  const seed = new DatabaseSync(path.join(dir, 'workflow.sqlite'))
  seed.exec('PRAGMA foreign_keys=OFF')
  seed.exec('DELETE FROM meta')
  seed.prepare("UPDATE files SET name='legacy\\draft', parent='legacy' WHERE name='legacy/draft'").run()
  // Confirm valid POSIX row has parent='.' while legacy Windows row has parent='legacy'
  assert.equal(seed.prepare("SELECT parent FROM files WHERE name='Q1\\actual.txt'").get()?.parent, '.')
  assert.equal(seed.prepare("SELECT parent FROM files WHERE name='legacy\\draft'").get()?.parent, 'legacy')
  seed.close()

  // (a) Read-only POSIX open MUST NOT throw WORKFLOW_STORAGE_KEY_COLLISION or rewrite Q1\actual.txt!
  const ro = new WorkflowDatabase(dir, 'bind-perrow', { readOnly: true, platform: 'linux' })
  try {
    assert.equal(ro.read('legacy/draft').toString('utf8'), 'WIN-LEGACY-DRAFT')
    assert.equal(ro.read('Q1\\actual.txt').toString('utf8'), 'POSIX-LITERAL-BACKSLASH')
    assert.equal(ro.read('Q1/actual.txt').toString('utf8'), 'POSIX-SUBDIR-SLASH')
  } finally {
    ro.close()
  }

  // (b) Writable POSIX open migrates ONLY `legacy\draft` -> `legacy/draft`, preserving BOTH Q1\actual.txt & Q1/actual.txt!
  const rw = new WorkflowDatabase(dir, 'bind-perrow', { platform: 'linux' })
  try {
    assert.equal(rw.read('legacy/draft').toString('utf8'), 'WIN-LEGACY-DRAFT')
    assert.equal(rw.read('Q1\\actual.txt').toString('utf8'), 'POSIX-LITERAL-BACKSLASH')
    assert.equal(rw.read('Q1/actual.txt').toString('utf8'), 'POSIX-SUBDIR-SLASH')
    assert.equal(rw.q("SELECT value FROM main.meta WHERE key='posix_literal_keys'").get()?.value, '1')
    assert.equal(rw.q("SELECT parent FROM main.files WHERE name='Q1\\actual.txt'").get()?.parent, '.')
    assert.equal(rw.q("SELECT parent FROM main.files WHERE name='legacy/draft'").get()?.parent, 'legacy')
  } finally {
    rw.close()
  }
})

// =============================================================================
// 11. [DSH R16 #8 (P2)]
//     Foreign-host / foreign-machine `bootId` liveness: compare `boot`/`bootId`
//     ONLY for the SAME host/machine; treat foreign host/machine owners as
//     potentially LIVE so read-only `blobs.list()` reports `WORKFLOW_STORAGE_BUSY`,
//     not `WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION`.
// =============================================================================

test('[DSH R16 #8 (P2)] foreign-host and foreign-machine bootId owners stay LIVE (WORKFLOW_STORAGE_BUSY) while rebooted local host is stale (INCOMPLETE_TRANSACTION)', t => {
  const ws = createTempWorkspace(t, 'opencode-r13-dsh16-8-bootid-')
  const lockPath = path.join(ws.directory, '.blobs-tx.lock')
  const ownerPath = lockPath + '.owner'
  const epochPath = path.join(ws.directory, '.blobs-tx.epoch')

  fs.writeFileSync(lockPath, '')
  fs.writeFileSync(epochPath, JSON.stringify({ seq: 1, txId: randomUUID() }) + '\n')

  const roBlobs = createOpencodeBlobStore({
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: ws.directory,
    filesMode: true,
    readOnly: true,
  })
  t.after(() => roBlobs.close())

  // (a) Foreign host + different bootId + non-existent local PID 999999 -> MUST be treated as LIVE!
  fs.writeFileSync(
    ownerPath,
    JSON.stringify({
      token: randomUUID(),
      pid: 999999,
      host: `foreign-host-${randomUUID()}`,
      bootId: `foreign-boot-${randomUUID()}`,
      acquiredAt: Date.now(),
      backend: 'wx',
    }),
  )
  assert.equal(hasLiveFileLeaseOwner(lockPath), true, 'foreign host owner MUST be considered live')
  assert.equal(hasActiveBlobsTxWriter(ws.directory), true)
  assert.throws(() => roBlobs.list(), { code: 'WORKFLOW_STORAGE_BUSY' })

  // (b) Same hostname + foreign machineId + different bootId + dead PID -> MUST be treated as LIVE!
  if (process.platform === 'linux' && fs.existsSync('/etc/machine-id')) {
    fs.writeFileSync(
      ownerPath,
      JSON.stringify({
        token: randomUUID(),
        pid: 999999,
        host: os.hostname(),
        machineId: `foreign-machine-${randomUUID()}`,
        bootId: `foreign-boot-${randomUUID()}`,
        acquiredAt: Date.now(),
        backend: 'wx',
      }),
    )
    assert.equal(hasLiveFileLeaseOwner(lockPath), true, 'foreign machineId owner MUST be considered live even with same hostname')
    assert.throws(() => roBlobs.list(), { code: 'WORKFLOW_STORAGE_BUSY' })
  }

  // (c) Same host + same machine + DIFFERENT bootId (local host rebooted!) -> MUST be stale -> INCOMPLETE_TRANSACTION!
  let localMachine
  if (process.platform === 'linux') {
    try { localMachine = fs.readFileSync('/etc/machine-id', 'utf8').trim() } catch {}
  }
  fs.writeFileSync(
    ownerPath,
    JSON.stringify({
      token: randomUUID(),
      pid: 999999,
      host: os.hostname(),
      ...(localMachine ? { machineId: localMachine } : {}),
      bootId: `prior-local-boot-${randomUUID()}`,
      acquiredAt: Date.now(),
      backend: 'wx',
    }),
  )
  assert.equal(hasLiveFileLeaseOwner(lockPath), false, 'same host/machine with different bootId MUST be stale')
  assert.throws(() => roBlobs.list(), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
})

// =============================================================================
// 12. [Pi R17 #3 (P2)]
//     Open `win32` read-only TEMP VIEW `key_map` must stay active for still-
//     unmigrated backslash rows (`Q1\actual.txt`) even after a POSIX writer
//     creates `main.meta` or bumps `legacy_paths_migrated` for unrelated rows.
// =============================================================================

test('[Pi R17 #3 (P2)] win32 read-only TEMP VIEW keeps mapping unmigrated backslash rows after POSIX writer creates meta or bumps legacy_paths_migrated', t => {
  for (const dropMeta of [true, false]) {
    const dir = mkTempDir(t, `opencode-r13-pir17-3-win32-view-${dropMeta ? 'nometa' : 'meta'}-`)
    const db0 = new WorkflowDatabase(dir, 'bind-win32-view', { create: true, platform: 'linux' })
    db0.put('Q1\\actual.txt', 'POSIX-Q1-ACTUAL')
    db0.put('legacy/draft', 'LEGACY-WIN-DRAFT')
    db0.close()

    const seed = new DatabaseSync(path.join(dir, 'workflow.sqlite'))
    seed.exec('PRAGMA foreign_keys=OFF')
    seed.prepare("UPDATE files SET name='legacy\\draft', parent='legacy' WHERE name='legacy/draft'").run()
    if (dropMeta) {
      seed.exec('DROP TABLE IF EXISTS meta')
    } else {
      seed.exec('DELETE FROM meta')
    }
    seed.close()

    // Open a `win32` read-only connection: maps BOTH `Q1\actual.txt -> Q1/actual.txt` and `legacy\draft -> legacy/draft`.
    const roWin = new WorkflowDatabase(dir, 'bind-win32-view', { readOnly: true, platform: 'win32' })
    t.after(() => roWin.close())

    assert.equal(roWin.read('Q1/actual.txt').toString('utf8'), 'POSIX-Q1-ACTUAL')
    assert.equal(roWin.read('legacy/draft').toString('utf8'), 'LEGACY-WIN-DRAFT')

    // A POSIX (`linux`) writer opens and closes: creates `main.meta`, migrates ONLY
    // `legacy\draft -> legacy/draft`, bumps `legacy_paths_migrated = '1'`, and leaves
    // `Q1\actual.txt` (`parent='.'`) UNMIGRATED in `main.files`!
    const rwPosix = new WorkflowDatabase(dir, 'bind-win32-view', { platform: 'linux' })
    try {
      assert.equal(rwPosix.q("SELECT value FROM main.meta WHERE key='legacy_paths_migrated'").get()?.value, '1')
      assert.equal(rwPosix.q("SELECT name FROM main.files WHERE name='Q1\\actual.txt'").get()?.name, 'Q1\\actual.txt')
    } finally {
      rwPosix.close()
    }

    // The ALREADY-OPEN `win32` read-only reader MUST still resolve BOTH `Q1/actual.txt`
    // (still unmigrated in `main.files`) AND `legacy/draft` (already migrated in `main.files`)!
    assert.equal(roWin.read('Q1/actual.txt').toString('utf8'), 'POSIX-Q1-ACTUAL')
    assert.equal(roWin.read('legacy/draft').toString('utf8'), 'LEGACY-WIN-DRAFT')
    assert.deepEqual(roWin.list('Q1'), ['actual.txt'])
    assert.deepEqual(roWin.list('legacy'), ['draft'])
  }
})

