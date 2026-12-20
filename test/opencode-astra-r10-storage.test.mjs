// SPDX-License-Identifier: GPL-3.0-only
/**
 * Adversarial Audit Round 10 (OpenCode Codex Astra Max + DSH R13 / Pi R10 cross-pollinations)
 *
 * Covers:
 *   1. OC R10 #1:  Read-only `auto` adapter on uninitialized dir NEVER reads uncommitted/rolled-back SQLite blobs or evidence
 *   2. OC R10 #2:  Stale-pin cleanup ONLY removes strict UUID `.blobs-tx-pins-<uuid>` dirs whose EVERY child is a regular `pin-<digits>` file
 *   3. OC R10 #3 & #9: Windows `checkDir` rejects `Jobs` vs `jobs\store` and verifies exact physical dir; `keyFromRef` & blob resolution reject CS Windows sibling and preserve POSIX `\` vs `/`
 *   4. OC R10 #7 + DSH R13 #7 + Pi R10 #10: Hard-link pin rollback ignores unrelated `EACCES` subdir, detects same-length in-place pin mutation (`AAAA`->`BBBB`), and swallows post-commit pin cleanup `EIO`
 *   5. OC R10 #8:  Darwin artifact resolution (`platform/evidence.mjs`, `adapter/artifacts.mjs`, `workflowLocation`, `storage-adapter.mjs`) accepts verified NFC/NFD alias
 *   6. OC R10 #10 & #11: Public read-only host creates ZERO storage root / `opencode-session.sqlite`; closed `session.askUser()` & all session methods throw/reject `SESSION_CLOSED` without invoking callbacks
 *   7. OC R10 #18: Cleanly-closed WAL SQLite DBs (`workflow.sqlite`, `flow-journal.sqlite`, `opencode-session.sqlite`) reset journal mode to `DELETE` so read-only readers create ZERO `-wal`/`-shm` sidecars
 *   8. DSH R13 #3, DSH R13 #9, Pi R10 #2: Transient OS errors (`ESTALE` etc.) propagate out of `inspect`/`recoveryPlan`/`restore`; call-level `{ readOnly: true }` in `admitRelease`; files-mode `inspect`/`recoveryPlan` fail closed on stranded ODD `.blobs-tx.epoch` before any witness mutation while preserving `compareAndSwapPrepared` reentrant reads
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { UnitFlowCore } from 'unitflow-core'
import { installedGraphRelease } from 'unitflow-core/compatibility'
import { createOpencodeHost } from '../adapter/opencode-host.mjs'
import { createOpencodeStorageAdapter } from '../adapter/storage-adapter.mjs'
import { createOpencodeBlobStore } from '../adapter/blob-store.mjs'
import { createSessionPorts } from '../adapter/session-adapter.mjs'
import { SqliteFlowJournalStore } from '../adapter/sqlite-journal-store.mjs'
import { TrackedGraphStore } from '../adapter/graph-presence.mjs'
import {
  isReservedPhysicalStorageKey,
  legacyStorageBindings,
  openWorkflowStorage,
  storageBinding,
  workflowLocation,
} from '../adapter/workflow-io.mjs'
import { openPrivateDatabase } from '../adapter/workflow-database.mjs'
import {
  artifactProof,
  readArtifactIdentity,
  realProjectPath as adapterRealProjectPath,
} from '../adapter/artifacts.mjs'
import { realProjectPath as platformRealProjectPath } from '../platform/evidence.mjs'
import { pathContains, relativeWithin, storePathKey, withinWorkspace } from '../platform/fs.mjs'
import { acquireFileLease } from '../platform/lease.mjs'
import { FileGraphStore, isReservedLedgerFileName, readBlobsTxEpoch } from '../platform/store.mjs'

function sha256(value) {
  return createHash('sha256').update(value).digest('hex')
}

function mkTempDir(t, prefix) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  t.after(() => {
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
      const err = new Error('INVALID_DOC')
      err.code = 'INVALID_DOC'
      throw err
    }
  },
  validateUpdate(before, after) {
    if ((before?.revision ?? 0) + 1 !== after.revision) {
      const err = new Error('INVALID_REV_STEP')
      err.code = 'INVALID_REV_STEP'
      throw err
    }
  },
}

// =============================================================================
// 1. [OC R10 #1] Read-only `auto` adapter opened on uninitialized dir NEVER
//    consults global SQLite writer registry
// =============================================================================

test('[OC R10 #1] read-only auto adapter on uninitialized dir never reads uncommitted or rolled-back SQLite blobs or evidence', async t => {
  const ws = createTempWorkspace(t, 'opencode-r10-1-')

  // Open read-only `auto` adapter BEFORE directory is initialized -> files mode (no bound DB)
  const roAdapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'auto', readOnly: true })
  t.after(async () => { try { await roAdapter.close() } catch {} })
  assert.equal(roAdapter._storage, null)
  assert.deepEqual(fs.readdirSync(ws.directory), [], 'read-only auto open must leave empty dir untouched')

  // Later open a writable SQLite adapter on the same dir in the same process
  const rwAdapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'auto' })
  t.after(async () => { try { await rwAdapter.close() } catch {} })
  assert.ok(rwAdapter._storage?.db, 'writable auto open on empty dir initializes SQLite')

  const draftSha = sha256('DRAFT')
  const publishedSha = sha256('PUBLISHED')

  // Inside an uncommitted SQLite writer transaction that later rolls back:
  assert.throws(() => {
    rwAdapter.blobs.tx(() => {
      rwAdapter.blobs.writeBytes('report.txt', Buffer.from('DRAFT'))
      // Sanity check: writer sees its own uncommitted draft
      assert.equal(rwAdapter.blobs.readText('report.txt'), 'DRAFT')

      // Read-only files-mode adapter MUST NOT see DRAFT via blobs.* OR evidence.*!
      assert.equal(roAdapter.blobs.exists('report.txt'), false)
      assert.equal(roAdapter.blobs.stat('report.txt'), null)
      assert.deepEqual(roAdapter.blobs.list(''), [])
      assert.throws(() => roAdapter.blobs.readText('report.txt'), { code: 'ENOENT' })
      assert.throws(() => roAdapter.blobs.readRange('report.txt', 0, 5), { code: 'ENOENT' })
      assert.throws(() => roAdapter.evidence.readText('ledger', 'report.txt'), { code: 'ENOENT' })
      assert.equal(
        roAdapter.evidence.current('ledger', { kind: 'artifact', ref: 'report.txt', sha256: draftSha }).status,
        'MISSING',
      )
      assert.throws(
        () => roAdapter.evidence.verify('ledger', { kind: 'artifact', ref: 'report.txt', sha256: draftSha }),
        { code: 'ENOENT' },
      )

      rwAdapter.blobs.writeBytes('report.txt', Buffer.from('PUBLISHED'))
      throw new Error('ROLLBACK_SQLITE_TX')
    })
  }, /ROLLBACK_SQLITE_TX/)

  // After rollback: read-only adapter STILL sees ENOENT (never PUBLISHED!)
  assert.equal(roAdapter.blobs.exists('report.txt'), false)
  assert.throws(() => roAdapter.blobs.readText('report.txt'), { code: 'ENOENT' })
  assert.throws(() => roAdapter.evidence.readText('ledger', 'report.txt'), { code: 'ENOENT' })
  assert.equal(
    roAdapter.evidence.current('ledger', { kind: 'artifact', ref: 'report.txt', sha256: publishedSha }).status,
    'MISSING',
  )

  // Even after writer commits inside SQLite, the files-mode read-only adapter strictly reads filesystem only
  rwAdapter.blobs.writeBytes('committed-sqlite.txt', Buffer.from('SQLITE_ONLY'))
  assert.equal(roAdapter.blobs.exists('committed-sqlite.txt'), false)
  assert.throws(() => roAdapter.blobs.readText('committed-sqlite.txt'), { code: 'ENOENT' })
  assert.throws(() => roAdapter.evidence.readText('ledger', 'committed-sqlite.txt'), { code: 'ENOENT' })

  // And an actual physical file on disk IS read strictly from the filesystem
  const diskFile = path.join(ws.directory, 'disk-only.txt')
  fs.writeFileSync(diskFile, 'FROM_DISK', { mode: 0o600 })
  assert.equal(roAdapter.blobs.readText('disk-only.txt'), 'FROM_DISK')
  assert.equal(roAdapter.evidence.readText('ledger', 'disk-only.txt'), 'FROM_DISK')
  assert.equal(
    roAdapter.evidence.verify('ledger', { kind: 'artifact', ref: 'disk-only.txt', sha256: sha256('FROM_DISK') }).sha256,
    sha256('FROM_DISK'),
  )
})

// =============================================================================
// 2. [OC R10 #2] Stale-pin cleanup ONLY removes strict UUID dirs whose EVERY
//    child is a regular `pin-<digits>` file
// =============================================================================

test('[OC R10 #2] stale-pin cleanup preserves user dirs (.blobs-tx-pins-notes/report.txt) and mixed/non-pin UUID dirs while sweeping valid stale UUID pin dirs', t => {
  if (process.platform === 'win32') return

  const dir = mkTempDir(t, 'opencode-r10-2-')
  const outsideDir = mkTempDir(t, 'opencode-r10-2-outside-')
  const outsideFile = path.join(outsideDir, 'ext.txt')
  fs.writeFileSync(outsideFile, 'outside-secret', { mode: 0o600 })

  // (a) Non-UUID user directory matching old prefix
  const userNotesDir = path.join(dir, '.blobs-tx-pins-notes')
  fs.mkdirSync(userNotesDir, { mode: 0o700 })
  const userReport = path.join(userNotesDir, 'report.txt')
  fs.writeFileSync(userReport, 'precious-user-report', { mode: 0o600 })

  // (b) Strict UUID dir containing BOTH valid pin-1 AND user report.txt -> MUST skip entire dir without unlinking pin-1!
  const mixedUuidDir = path.join(dir, '.blobs-tx-pins-11111111-2222-4333-8444-555555555555')
  fs.mkdirSync(mixedUuidDir, { mode: 0o700 })
  fs.writeFileSync(path.join(mixedUuidDir, 'pin-1'), 'pin-data', { mode: 0o600 })
  fs.writeFileSync(path.join(mixedUuidDir, 'report.txt'), 'user-in-uuid', { mode: 0o600 })

  // (c) Strict UUID dir containing valid pin-1 AND a subdirectory -> MUST skip entire dir!
  const subdirUuidDir = path.join(dir, '.blobs-tx-pins-22222222-2222-4333-8444-555555555555')
  fs.mkdirSync(path.join(subdirUuidDir, 'nested'), { recursive: true, mode: 0o700 })
  fs.writeFileSync(path.join(subdirUuidDir, 'pin-1'), 'pin-data', { mode: 0o600 })

  // (d) Strict UUID dir containing valid pin-1 AND symlink pin-2 -> MUST skip entire dir!
  const symlinkChildUuidDir = path.join(dir, '.blobs-tx-pins-33333333-2222-4333-8444-555555555555')
  fs.mkdirSync(symlinkChildUuidDir, { mode: 0o700 })
  fs.writeFileSync(path.join(symlinkChildUuidDir, 'pin-1'), 'pin-data', { mode: 0o600 })
  fs.symlinkSync(outsideFile, path.join(symlinkChildUuidDir, 'pin-2'))

  // (e) Symlink directory matching UUID regex -> MUST skip!
  const symlinkUuidDir = path.join(dir, '.blobs-tx-pins-44444444-2222-4333-8444-555555555555')
  fs.symlinkSync(outsideDir, symlinkUuidDir)

  // (f) Genuine stale UUID pin dirs (all regular /^pin-\d+$/ OR empty) -> MUST be swept!
  const staleUuidDir = path.join(dir, '.blobs-tx-pins-aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee')
  fs.mkdirSync(staleUuidDir, { mode: 0o700 })
  fs.writeFileSync(path.join(staleUuidDir, 'pin-1'), 'stale-1', { mode: 0o600 })
  fs.writeFileSync(path.join(staleUuidDir, 'pin-42'), 'stale-42', { mode: 0o600 })

  const emptyStaleUuidDir = path.join(dir, '.blobs-tx-pins-ffffffff-bbbb-4ccc-8ddd-eeeeeeeeeeee')
  fs.mkdirSync(emptyStaleUuidDir, { mode: 0o700 })

  const blobs = createOpencodeBlobStore({ directory: dir, filesMode: true }, null)
  blobs.writeBytes('trigger.txt', Buffer.from('sweep-now'))

  // All non-pin / user / mixed / symlink dirs AND every single child inside them MUST survive intact!
  assert.equal(fs.readFileSync(userReport, 'utf8'), 'precious-user-report')
  assert.equal(fs.readFileSync(path.join(mixedUuidDir, 'pin-1'), 'utf8'), 'pin-data')
  assert.equal(fs.readFileSync(path.join(mixedUuidDir, 'report.txt'), 'utf8'), 'user-in-uuid')
  assert.equal(fs.readFileSync(path.join(subdirUuidDir, 'pin-1'), 'utf8'), 'pin-data')
  assert.equal(fs.existsSync(path.join(subdirUuidDir, 'nested')), true)
  assert.equal(fs.readFileSync(path.join(symlinkChildUuidDir, 'pin-1'), 'utf8'), 'pin-data')
  assert.equal(fs.lstatSync(path.join(symlinkChildUuidDir, 'pin-2')).isSymbolicLink(), true)
  assert.equal(fs.lstatSync(symlinkUuidDir).isSymbolicLink(), true)
  assert.equal(fs.readFileSync(outsideFile, 'utf8'), 'outside-secret')

  // Genuine stale UUID pin dirs MUST be swept cleanly!
  assert.equal(fs.existsSync(staleUuidDir), false, 'valid stale UUID pin dir must be swept')
  assert.equal(fs.existsSync(emptyStaleUuidDir), false, 'empty stale UUID pin dir must be swept')

  // Verify live pin dir created during hard-link tx follows strict UUID + /^pin-\d+$/ format
  const existingBeforeTx = new Set(fs.readdirSync(dir))
  const hlA = path.join(dir, 'hl-a.txt')
  const hlB = path.join(dir, 'hl-b.txt')
  fs.writeFileSync(hlA, 'v0', { mode: 0o600 })
  fs.linkSync(hlA, hlB)
  const uuidDirRe = /^\.blobs-tx-pins-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
  let observedPinDir = null
  let observedChildren = null
  blobs.tx(() => {
    blobs.writeBytes('hl-a.txt', Buffer.from('v1'))
    const created = fs.readdirSync(dir).filter(n => !existingBeforeTx.has(n) && uuidDirRe.test(n))
    assert.equal(created.length, 1)
    observedPinDir = created[0]
    observedChildren = fs.readdirSync(path.join(dir, observedPinDir))
  })
  assert.match(observedPinDir, uuidDirRe)
  assert.deepEqual(observedChildren, ['pin-1'])
  assert.equal(fs.existsSync(path.join(dir, observedPinDir)), false)
})

// =============================================================================
// 3. [OC R10 #3 & #9] Windows checkDir / openWorkflowStorage & keyFromRef /
//    POSIX literal `\` vs `/` isolation
// =============================================================================

test('[OC R10 #3 & #9] Windows checkDir rejects Jobs vs jobs\\store, keyFromRef rejects CS Windows sibling, and POSIX literal \\ stays distinct from /', async t => {
  if (process.platform === 'win32') return

  // (a) OC R10 #3: Windows case-sensitive `Jobs` vs `jobs/store` MUST fail STORE_OUTSIDE_PROJECT
  const base = mkTempDir(t, 'opencode-r10-3-')
  const jobsUpper = path.join(base, 'Jobs')
  const jobsLower = path.join(base, 'jobs')
  const jobsLowerStore = path.join(jobsLower, 'store')
  fs.mkdirSync(jobsUpper, { recursive: true, mode: 0o700 })
  fs.mkdirSync(jobsLowerStore, { recursive: true, mode: 0o700 })

  assert.throws(
    () => openWorkflowStorage({
      projectRoot: jobsUpper,
      storageRoot: jobsUpper,
      directory: jobsLowerStore,
      storageFormat: 'auto',
      platform: 'win32',
    }),
    { code: 'STORE_OUTSIDE_PROJECT' },
  )
  assert.equal(fs.existsSync(path.join(jobsUpper, 'store')), false, 'must NEVER create wrong physical dir Jobs/store')

  assert.throws(
    () => openWorkflowStorage({
      projectRoot: jobsUpper,
      storageRoot: jobsUpper,
      directory: jobsLowerStore,
      storageFormat: 'auto',
      platform: 'win32',
      readOnly: true,
    }),
    { code: 'STORE_OUTSIDE_PROJECT' },
  )

  // Synthetic Win32 drive paths (`C:\Data\Jobs` vs `C:\Data\jobs\store`) with mocked distinct inodes:
  {
    const mkDirStat = ino => ({
      dev: 11n,
      ino,
      isDirectory: () => true,
      isFile: () => false,
      isSymbolicLink: () => false,
    })
    const origLstat = fs.lstatSync
    const origStat = fs.statSync
    const origReal = fs.realpathSync
    const origReaddir = fs.readdirSync
    const spyL = t.mock.method(fs, 'lstatSync', (p, opts) => {
      const s = String(p)
      if (s === 'C:\\Data') return mkDirStat(100n)
      if (s === 'C:\\Data\\Jobs') return mkDirStat(200n)
      if (s === 'C:\\Data\\jobs') return mkDirStat(300n)
      if (s === 'C:\\Data\\jobs\\store') return mkDirStat(301n)
      return origLstat(p, opts)
    })
    const spyS = t.mock.method(fs, 'statSync', (p, opts) => {
      const s = String(p)
      if (s === 'C:\\Data') return mkDirStat(100n)
      if (s === 'C:\\Data\\Jobs') return mkDirStat(200n)
      if (s === 'C:\\Data\\jobs') return mkDirStat(300n)
      if (s === 'C:\\Data\\jobs\\store') return mkDirStat(301n)
      return origStat(p, opts)
    })
    const spyR = t.mock.method(fs, 'realpathSync', p => {
      const s = String(p)
      if (s.startsWith('C:\\Data')) return s
      return origReal(p)
    })
    const spyD = t.mock.method(fs, 'readdirSync', (p, opts) => {
      if (String(p) === 'C:\\Data') return ['Jobs', 'jobs']
      return origReaddir(p, opts)
    })
    try {
      assert.equal(relativeWithin('C:\\Data\\Jobs', 'C:\\Data\\jobs\\store', 'win32'), null)
      assert.throws(
        () => openWorkflowStorage({
          projectRoot: 'C:\\Data\\Jobs',
          storageRoot: 'C:\\Data\\Jobs',
          directory: 'C:\\Data\\jobs\\store',
          storageFormat: 'auto',
          platform: 'win32',
          readOnly: true,
        }),
        { code: 'STORE_OUTSIDE_PROJECT' },
      )
      // OC R10 #9 (Win32): blob-store keyFromRef rejects C:\Data\jobs\report.txt from C:\Data\Jobs
      const winBlobs = createOpencodeBlobStore({ directory: 'C:\\Data\\Jobs', platform: 'win32', filesMode: true, readOnly: true }, null)
      assert.equal(winBlobs.keyFromRef('C:\\Data\\jobs\\report.txt'), null)
      assert.equal(winBlobs.keyFromRef('C:\\Data\\Jobs\\report.txt'), 'report.txt')
    } finally {
      spyD.mock.restore()
      spyR.mock.restore()
      spyS.mock.restore()
      spyL.mock.restore()
    }
  }

  // Real filesystem POSIX-shaped win32 keyFromRef check (Jobs vs jobs)
  const csWinBlobs = createOpencodeBlobStore({ directory: jobsUpper, platform: 'win32', filesMode: true }, null)
  assert.equal(csWinBlobs.keyFromRef(path.join(jobsLower, 'report.txt')), null)
  assert.equal(csWinBlobs.keyFromRef(path.join(jobsUpper, 'report.txt')), 'report.txt')

  // (b) OC R10 #9 (POSIX): `finance\weekly/report.txt` and `finance/weekly/report.txt` MUST remain completely distinct!
  const ws = createTempWorkspace(t, 'opencode-r10-9-posix-')
  const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(async () => { try { await adapter.close() } catch {} })

  const bsDir = path.join(ws.directory, 'finance\\weekly')
  const slDir = path.join(ws.directory, 'finance', 'weekly')
  fs.mkdirSync(bsDir, { recursive: true, mode: 0o700 })
  fs.mkdirSync(slDir, { recursive: true, mode: 0o700 })
  const bsFile = path.join(bsDir, 'report.txt')
  const slFile = path.join(slDir, 'report.txt')
  fs.writeFileSync(bsFile, 'BACKSLASH-DIR-REPORT', { mode: 0o600 })
  fs.writeFileSync(slFile, 'SLASH-DIR-REPORT', { mode: 0o600 })

  assert.equal(adapter.blobs.keyFromRef(bsFile), 'finance\\weekly/report.txt')
  assert.equal(adapter.blobs.keyFromRef(slFile), 'finance/weekly/report.txt')
  assert.equal(adapter.blobs.keyFromRef('finance\\weekly/report.txt'), 'finance\\weekly/report.txt')
  assert.equal(adapter.blobs.keyFromRef('finance/weekly/report.txt'), 'finance/weekly/report.txt')
  assert.equal(adapter.blobs.refFor('finance\\weekly/report.txt'), bsFile)
  assert.equal(adapter.blobs.refFor('finance/weekly/report.txt'), slFile)

  assert.equal(adapter.blobs.readText('finance\\weekly/report.txt'), 'BACKSLASH-DIR-REPORT')
  assert.equal(adapter.blobs.readText('finance/weekly/report.txt'), 'SLASH-DIR-REPORT')

  const bsSha = sha256('BACKSLASH-DIR-REPORT')
  const slSha = sha256('SLASH-DIR-REPORT')
  assert.equal(
    adapter.evidence.verify('ledger', { kind: 'artifact', ref: 'finance\\weekly/report.txt', sha256: bsSha }).sha256,
    bsSha,
  )
  assert.equal(adapter.evidence.readText('ledger', 'finance\\weekly/report.txt'), 'BACKSLASH-DIR-REPORT')
  assert.equal(
    adapter.evidence.verify('ledger', { kind: 'artifact', ref: 'finance/weekly/report.txt', sha256: slSha }).sha256,
    slSha,
  )
  assert.equal(adapter.evidence.readText('ledger', 'finance/weekly/report.txt'), 'SLASH-DIR-REPORT')
  assert.equal(adapter.evidence.same('ledger', 'finance\\weekly/report.txt', 'finance/weekly/report.txt'), false)
})

// =============================================================================
// 4. [OC R10 #7 + DSH R13 #7 + Pi R10 #10] Hard-link pin rollback priority,
//    exact pin byte verification, & post-commit pin cleanup EIO
// =============================================================================

test('[OC R10 #7 + DSH R13 #7 + Pi R10 #10] hard-link pin rollback skips unreadable EACCES subdir, rejects same-length in-place pin mutation (AAAA->BBBB), and survives post-commit pin cleanup EIO', t => {
  if (process.platform === 'win32') return

  // (a) OC R10 #7: Valid private pin restores cleanly WITHOUT scanning unrelated unreadable EACCES subdir!
  {
    const dir = mkTempDir(t, 'opencode-r10-7-eacces-')
    const lockedSub = path.join(dir, 'unrelated-locked')
    fs.mkdirSync(lockedSub, { mode: 0o700 })
    fs.writeFileSync(path.join(lockedSub, 'x.txt'), 'hidden', { mode: 0o600 })
    const hlA = path.join(dir, 'hl-a.txt')
    const hlB = path.join(dir, 'hl-b.txt')
    fs.writeFileSync(hlA, 'ORIG-PIN-BYTES', { mode: 0o600 })
    fs.linkSync(hlA, hlB)
    const origStat = fs.lstatSync(hlA, { bigint: true })
    assert.equal(origStat.nlink, 2n)

    const blobs = createOpencodeBlobStore({ directory: dir, filesMode: true }, null)
    // Make unrelated subdir unreadable (and also spy on readdirSync so this works even if running as root!)
    fs.chmodSync(lockedSub, 0o000)
    t.after(() => { try { fs.chmodSync(lockedSub, 0o700) } catch {} })

    const origReaddir = fs.readdirSync
    let scannedLockedSub = false
    const spyReaddir = t.mock.method(fs, 'readdirSync', (p, opts) => {
      if (path.resolve(String(p)) === path.resolve(lockedSub)) {
        scannedLockedSub = true
        throw Object.assign(new Error('EACCES: permission denied'), { code: 'EACCES' })
      }
      return origReaddir(p, opts)
    })
    try {
      assert.throws(() => {
        blobs.tx(() => {
          blobs.writeBytes('hl-a.txt', Buffer.from('TEMP-MUTATION'))
          throw new Error('ABORT_EACCES_SUBDIR')
        })
      }, err => !(err instanceof AggregateError) && err?.message === 'ABORT_EACCES_SUBDIR')
    } finally {
      spyReaddir.mock.restore()
    }

    assert.equal(scannedLockedSub, false, 'directory scan MUST NOT run when valid private pin exists')
    assert.equal(fs.readFileSync(hlA, 'utf8'), 'ORIG-PIN-BYTES')
    const restoredStat = fs.lstatSync(hlA, { bigint: true })
    assert.equal(restoredStat.ino, origStat.ino)
    assert.equal(restoredStat.nlink, 2n)
    assert.equal(readBlobsTxEpoch(dir).seq % 2, 0, 'clean pin rollback closes epoch to even')
  }

  // (b) DSH R13 #7: Outside writer modifies shared inode in-place preserving length (`AAAA` -> `BBBB`) ->
  //     rollback MUST fail closed (ODD `rollback_failed` epoch) instead of restoring `BBBB`!
  for (const mutateBoth of [false, true]) {
    const dir = mkTempDir(t, `opencode-dsh-r13-7-${mutateBoth ? 'both' : 'one'}-`)
    const hlA = path.join(dir, 'hl-a.txt')
    const hlB = path.join(dir, 'hl-b.txt')
    fs.writeFileSync(hlA, 'AAAA', { mode: 0o600 })
    fs.linkSync(hlA, hlB)

    const blobs = createOpencodeBlobStore({ directory: dir, filesMode: true }, null)
    assert.throws(() => {
      blobs.tx(() => {
        blobs.writeBytes('hl-a.txt', Buffer.from('XXXX'))
        // Outside writer mutates the shared pinned inode IN-PLACE preserving exact byte length 4!
        const extFd = fs.openSync(hlB, fs.constants.O_RDWR)
        try {
          fs.writeSync(extFd, Buffer.from('BBBB'), 0, 4, 0)
        } finally {
          fs.closeSync(extFd)
        }
        if (mutateBoth) {
          blobs.writeBytes('hl-b.txt', Buffer.from('YYYY'))
        }
        throw new Error('ABORT_PIN_MUTATED')
      })
    }, err => (
      err instanceof AggregateError
      && err.errors.some(e => e?.message === 'ABORT_PIN_MUTATED')
      && err.errors.some(e => e?.code === 'WORKFLOW_STORAGE_HARDLINK_ROLLBACK_UNAVAILABLE')
    ))

    // hl-a.txt MUST NOT have been relinked to 'BBBB'!
    assert.notEqual(fs.readFileSync(hlA, 'utf8'), 'BBBB')
    const ep = readBlobsTxEpoch(dir)
    assert.equal(ep.seq % 2, 1, 'corrupted pin rollback MUST leave epoch ODD')
    assert.equal(ep.state, 'rollback_failed')
    assert.throws(() => blobs.readText('hl-a.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  }

  // (c) Pi R10 #10: Post-commit pin cleanup `EIO` NEVER causes an already-committed `blobs.tx()` to throw!
  {
    const dir = mkTempDir(t, 'opencode-pi-r10-10-')
    const hlA = path.join(dir, 'hl-a.txt')
    const hlB = path.join(dir, 'hl-b.txt')
    fs.writeFileSync(hlA, 'V0-PIN', { mode: 0o600 })
    fs.linkSync(hlA, hlB)
    const blobs = createOpencodeBlobStore({ directory: dir, filesMode: true }, null)

    const origUnlink = fs.unlinkSync
    const origRmdir = fs.rmdirSync
    let injectedUnlinkEio = false
    let epochWasEvenDuringCleanup = false
    const spyUnlink = t.mock.method(fs, 'unlinkSync', p => {
      if (String(p).includes('.blobs-tx-pins-')) {
        injectedUnlinkEio = true
        epochWasEvenDuringCleanup = readBlobsTxEpoch(dir).seq % 2 === 0
        throw Object.assign(new Error('EIO: post-commit pin unlink failed'), { code: 'EIO' })
      }
      return origUnlink(p)
    })
    const spyRmdir = t.mock.method(fs, 'rmdirSync', p => {
      if (String(p).includes('.blobs-tx-pins-')) {
        throw Object.assign(new Error('EIO: post-commit pin rmdir failed'), { code: 'EIO' })
      }
      return origRmdir(p)
    })
    let txResult
    try {
      txResult = blobs.tx(() => {
        blobs.writeBytes('hl-a.txt', Buffer.from('COMMITTED-V1'))
        return 'TX_OK'
      })
    } finally {
      spyRmdir.mock.restore()
      spyUnlink.mock.restore()
    }

    assert.equal(txResult, 'TX_OK', 'post-commit pin cleanup EIO must NEVER throw from committed tx()')
    assert.equal(injectedUnlinkEio, true)
    assert.equal(epochWasEvenDuringCleanup, true, 'epoch must already be EVEN before post-commit pin cleanup runs')
    assert.equal(readBlobsTxEpoch(dir).seq % 2, 0)
    assert.equal(blobs.readText('hl-a.txt'), 'COMMITTED-V1')
    // Leftover stale UUID pin dir survived the cleanup EIO and gets swept cleanly on next write!
    const uuidDirRe = /^\.blobs-tx-pins-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
    assert.equal(fs.readdirSync(dir).filter(n => uuidDirRe.test(n)).length, 1)
    blobs.writeBytes('next.txt', Buffer.from('triggers-sweep'))
    assert.equal(fs.readdirSync(dir).filter(n => uuidDirRe.test(n)).length, 0, 'stale UUID pin dir swept on next clean write')
  }
})

// =============================================================================
// 5. [OC R10 #8] Darwin artifact resolution accepts verified NFC/NFD alias
// =============================================================================

test('[OC R10 #8] darwin artifact resolution (evidence.mjs, artifacts.mjs, workflowLocation, storage-adapter.mjs) accepts verified NFC/NFD alias', async t => {
  if (process.platform === 'win32') return

  const base = mkTempDir(t, 'opencode-r10-8-darwin-')
  const nfcRoot = path.join(base, 'Caf\u00e9') // NFC
  const nfdRoot = path.join(base, 'Cafe\u0301') // NFD
  const lowerRoot = path.join(base, 'cafe\u0301') // distinct CS APFS sibling
  const nfcStore = path.join(nfcRoot, 'store')
  const nfdStore = path.join(nfdRoot, 'store')
  fs.mkdirSync(nfcStore, { recursive: true, mode: 0o700 })
  fs.mkdirSync(lowerRoot, { recursive: true, mode: 0o700 })

  const noteFile = path.join(nfcRoot, 'note.txt')
  fs.writeFileSync(noteFile, 'darwin-nfc-nfd-note', { mode: 0o600 })
  const noteSha = sha256('darwin-nfc-nfd-note')

  const storeNoteFile = path.join(nfcStore, 'note.txt')
  fs.writeFileSync(storeNoteFile, 'darwin-ledger-note', { mode: 0o600 })
  const storeNoteSha = sha256('darwin-ledger-note')

  // Prepare SQLite adapter on nfcStore to test workflowLocation NFD resolution too
  const sqliteDir = path.join(nfcRoot, 'sqlite-store')
  fs.mkdirSync(sqliteDir, { recursive: true, mode: 0o700 })
  const sqliteAdapter = createOpencodeStorageAdapter({
    projectRoot: nfcRoot,
    storageRoot: nfcRoot,
    directory: sqliteDir,
    storageFormat: 'sqlite',
    platform: 'darwin',
  })
  t.after(async () => { try { await sqliteAdapter.close() } catch {} })
  sqliteAdapter.blobs.writeBytes('record.json', Buffer.from('{"ok":true}'))

  const filesAdapter = createOpencodeStorageAdapter({
    projectRoot: nfcRoot,
    storageRoot: nfcRoot,
    directory: nfcStore,
    storageFormat: 'files',
    platform: 'darwin',
  })
  t.after(async () => { try { await filesAdapter.close() } catch {} })

  // Model APFS/HFS+ Unicode normalization: NFD `Cafe\u0301` resolves to the exact same inode as NFC `Caf\u00e9`
  const translateNfdToNfc = p => {
    const s = String(p)
    if (s === nfdRoot || s.startsWith(nfdRoot + '/')) {
      return nfcRoot + s.slice(nfdRoot.length)
    }
    return s
  }
  const origLstat = fs.lstatSync
  const origStat = fs.statSync
  const origReal = fs.realpathSync
  const spyL = t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(translateNfdToNfc(p), opts))
  const spyS = t.mock.method(fs, 'statSync', (p, opts) => origStat(translateNfdToNfc(p), opts))
  const spyR = t.mock.method(fs, 'realpathSync', (p, opts) => origReal(translateNfdToNfc(p), opts))
  try {
    // 1. platform/fs.mjs relativeWithin
    assert.equal(relativeWithin(nfcRoot, `${nfdRoot}/note.txt`, 'darwin'), 'note.txt')
    assert.equal(relativeWithin(nfcRoot, `${lowerRoot}/note.txt`, 'darwin'), null)

    // 2. platform/evidence.mjs realProjectPath
    assert.equal(
      platformRealProjectPath(nfcRoot, `${nfdRoot}/note.txt`, { directory: false, platform: 'darwin' }),
      noteFile,
    )

    // 3. adapter/artifacts.mjs realProjectPath + readArtifactIdentity + artifactProof
    assert.equal(
      adapterRealProjectPath(nfcRoot, `${nfdRoot}/note.txt`, { directory: false, filesMode: true, platform: 'darwin' }),
      noteFile,
    )
    const id = readArtifactIdentity(nfcRoot, { kind: 'artifact', ref: `${nfdRoot}/note.txt` }, undefined, { filesMode: true, platform: 'darwin' })
    assert.equal(id.sha256, noteSha)
    const proof = artifactProof(
      nfcRoot,
      { kind: 'artifact', ref: `${nfdRoot}/note.txt`, sha256: noteSha },
      undefined,
      { filesMode: true, platform: 'darwin' },
    )
    assert.equal(proof.sha256, noteSha)

    // 4. adapter/workflow-io.mjs workflowLocation (both explicit db & global registry)
    const nfdSqliteFile = `${nfdRoot}/sqlite-store/record.json`
    const locBound = workflowLocation(nfdSqliteFile, { db: sqliteAdapter._storage.db, directory: sqliteDir, platform: 'darwin' })
    assert.equal(locBound?.name, 'record.json')
    const locReg = workflowLocation(nfdSqliteFile, { platform: 'darwin' })
    assert.equal(locReg?.name, 'record.json')

    // 5. adapter/storage-adapter.mjs evidence.verify, evidence.readText, evidence.same, blobs.keyFromRef
    assert.equal(filesAdapter.blobs.keyFromRef(`${nfdStore}/note.txt`), 'note.txt')
    assert.equal(
      filesAdapter.evidence.verify('ledger', { kind: 'artifact', ref: `${nfdStore}/note.txt`, sha256: storeNoteSha }).sha256,
      storeNoteSha,
    )
    assert.equal(filesAdapter.evidence.readText('ledger', `${nfdStore}/note.txt`), 'darwin-ledger-note')
    assert.equal(filesAdapter.evidence.same('ledger', `${nfdStore}/note.txt`, 'note.txt'), true)

    // Distinct-inode lowercase sibling MUST STILL fail with PATH_OUTSIDE_OWN_PROJECT!
    assert.throws(
      () => platformRealProjectPath(nfcRoot, `${lowerRoot}/note.txt`, { directory: false, platform: 'darwin' }),
      { code: 'PATH_OUTSIDE_OWN_PROJECT' },
    )
  } finally {
    spyR.mock.restore()
    spyS.mock.restore()
    spyL.mock.restore()
  }
})

// =============================================================================
// 6. [OC R10 #10 & #11] Public read-only host creates ZERO storage root /
//    opencode-session.sqlite; closed session.askUser() never invokes callback
// =============================================================================

test('[OC R10 #10 & #11] read-only host leaves absent storageRoot untouched without creating opencode-session.sqlite; closed session.askUser() and all session methods reject SESSION_CLOSED', async t => {
  // (a) OC R10 #10: Read-only host on completely ABSENT storageRoot
  {
    const base = mkTempDir(t, 'opencode-r10-10-absent-')
    const projectRoot = path.join(base, 'project')
    const storageRoot = path.join(base, 'absent-storage-root')
    const directory = path.join(storageRoot, 'session-ro')
    fs.mkdirSync(projectRoot, { recursive: true, mode: 0o700 })

    const host = createOpencodeHost({
      projectRoot,
      storageRoot,
      directory,
      storageFormat: 'auto',
      readOnly: true,
    })
    t.after(async () => { try { await host.storage.close() } catch {} })

    assert.equal(fs.existsSync(storageRoot), false, 'read-only host MUST NOT mkdirSync absent storageRoot')
    assert.equal(fs.existsSync(directory), false, 'read-only host MUST NOT mkdirSync absent directory')

    // Read operations return empty/absent cleanly without creating any files or directories
    assert.deepEqual(host.session.listRecords('controller', 'note'), [])
    assert.deepEqual(host.session.history('controller'), [])
    assert.equal(host.session.commandArgs('controller', 'cmd-1'), undefined)
    assert.equal(host.storage.blobs.exists('x.txt'), false)
    const roLedger = host.storage.openLedger({ ...genericLedgerOptions, fileName: 'dynamic-context.json' })
    assert.equal(roLedger.read(), null)
    assert.equal(roLedger.inspect().presence.state, 'NEVER_CREATED')
    assert.equal(fs.existsSync(storageRoot), false, 'read-only reads MUST leave absent storageRoot untouched')

    // All mutating session calls fail with WORKFLOW_STORAGE_READ_ONLY and create ZERO files
    assert.throws(() => host.session.appendRecord('controller', 'note', { v: 1 }), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    await assert.rejects(
      () => host.session.publishPendingQuestion('controller', { fingerprint: 'fp-1' }),
      { code: 'WORKFLOW_STORAGE_READ_ONLY' },
    )
    await assert.rejects(
      () => host.session.answerQuestion('controller', { fingerprint: 'fp-1', optionIndex: 1 }),
      { code: 'WORKFLOW_STORAGE_READ_ONLY' },
    )
    await assert.rejects(
      () => host.session.consumeQuestionAnswer('controller', { fingerprint: 'fp-1' }),
      { code: 'WORKFLOW_STORAGE_READ_ONLY' },
    )
    await assert.rejects(
      () => host.ui.publishText('controller', 'blocked', {}),
      { code: 'WORKFLOW_STORAGE_READ_ONLY' },
    )
    assert.equal(fs.existsSync(storageRoot), false, 'rejected writes MUST leave absent storageRoot untouched')

    // Direct openPrivateDatabase({ readOnly: true }) on absent file throws ENOENT without creating it
    const absentDb = path.join(projectRoot, 'never-created.sqlite')
    assert.throws(() => openPrivateDatabase(absentDb, { readOnly: true }), { code: 'ENOENT' })
    assert.equal(fs.existsSync(absentDb), false)

    await host.storage.close()
    assert.equal(fs.existsSync(storageRoot), false)
  }

  // (b) OC R10 #10: Read-only host on EXISTING populated opencode-session.sqlite reads without DDL writes
  {
    const ws = createTempWorkspace(t, 'opencode-r10-10-existing-')
    const rwHost = createOpencodeHost({ ...ws, storageFormat: 'files' })
    rwHost.session.appendRecord('controller', 'note', { msg: 'persisted' })
    await rwHost.storage.close()

    const origExec = DatabaseSync.prototype.exec
    let ranDdl = false
    const spyExec = t.mock.method(DatabaseSync.prototype, 'exec', function (sql, ...rest) {
      if (/CREATE\s+TABLE|CREATE\s+INDEX/i.test(String(sql))) ranDdl = true
      return origExec.call(this, sql, ...rest)
    })
    const roHost = createOpencodeHost({ ...ws, storageFormat: 'files', readOnly: true })
    try {
      const rows = roHost.session.listRecords('controller', 'note')
      assert.equal(rows.length, 1)
      assert.deepEqual(rows[0].data, { msg: 'persisted' })
      assert.throws(() => roHost.session.appendRecord('controller', 'note', { msg: 'nope' }), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
      assert.equal(ranDdl, false, 'read-only session open MUST NOT execute DDL write statements')
    } finally {
      spyExec.mock.restore()
      await roHost.storage.close()
    }
  }

  // (c) OC R10 #11: Closed session.askUser() AND every exported session/UI method rejects SESSION_CLOSED WITHOUT calling callbacks!
  {
    const ws = createTempWorkspace(t, 'opencode-r10-11-closed-')
    let askUserCalls = 0
    let historyCalls = 0
    let authorityCalls = 0
    let notifyCalls = 0
    const ports = createSessionPorts({ ...ws }, {
      sessionId: 'ctrl',
      askUser: async (...args) => {
        askUserCalls++
        return { selected: ['ok'], args }
      },
      history: () => {
        historyCalls++
        return [{ role: 'user', text: 'hello' }]
      },
      authority: sid => {
        authorityCalls++
        return { sessionId: sid, planMode: false }
      },
      notify: () => {
        notifyCalls++
      },
    })

    // Sanity check while open
    const reply = await ports.session.askUser('ctrl', { title: 'confirm' })
    assert.deepEqual(reply.selected, ['ok'])
    assert.equal(askUserCalls, 1)
    assert.equal(ports.session.history('ctrl').length, 1)
    assert.equal(ports.session.authority('ctrl').sessionId, 'ctrl')
    ports.ui.notify('ctrl', 'open-msg')

    await ports.close()
    askUserCalls = 0
    historyCalls = 0
    authorityCalls = 0
    notifyCalls = 0

    await assert.rejects(() => ports.session.askUser('ctrl', { title: 'after-close' }), { code: 'SESSION_CLOSED' })
    await assert.rejects(ports.session.askUser('ctrl', { title: 'direct-promise' }), { code: 'SESSION_CLOSED' })
    assert.throws(() => ports.session.history('ctrl'), { code: 'SESSION_CLOSED' })
    assert.throws(() => ports.session.userMessages('ctrl'), { code: 'SESSION_CLOSED' })
    assert.throws(() => ports.session.commandArgs('ctrl', 'cmd-1'), { code: 'SESSION_CLOSED' })
    assert.throws(() => ports.session.authority('ctrl'), { code: 'SESSION_CLOSED' })
    assert.throws(() => ports.session.authorityHash('ctrl'), { code: 'SESSION_CLOSED' })
    assert.throws(() => ports.session.isController('ctrl'), { code: 'SESSION_CLOSED' })
    assert.throws(() => ports.session.isPlanOnly('ctrl'), { code: 'SESSION_CLOSED' })
    assert.throws(() => ports.ui.notify('ctrl', 'after-close'), { code: 'SESSION_CLOSED' })

    assert.equal(askUserCalls, 0, 'closed session.askUser() MUST NOT invoke underlying callback')
    assert.equal(historyCalls, 0, 'closed session.history() MUST NOT invoke underlying callback')
    assert.equal(authorityCalls, 0, 'closed session.authority() MUST NOT invoke underlying callback')
    assert.equal(notifyCalls, 0, 'closed ui.notify() MUST NOT invoke underlying callback')
  }
})

// =============================================================================
// 7. [OC R10 #18] Read-only SQLite open creates ZERO `-wal` / `-shm` sidecars
//    on cleanly-closed WAL databases (workflow.sqlite & flow-journal.sqlite)
// =============================================================================

test('[OC R10 #18] cleanly-closed WAL SQLite DBs reset to DELETE mode so read-only readers create ZERO -wal/-shm sidecars while preserving active WAL concurrency', async t => {
  // (a) workflow.sqlite via storage adapter
  {
    const ws = createTempWorkspace(t, 'opencode-r10-18-workflow-')
    const writer = createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite' })
    writer.blobs.writeBytes('data.txt', Buffer.from('persisted-wal-data'))
    const ledger = writer.openLedger({ ...genericLedgerOptions, fileName: 'dynamic-context.json' })
    ledger.compareAndSwap(0, () => ({ revision: 1, tag: 'v1' }))
    const journal = writer.openJournal()
    journal.setOwner('scope-18', 'owner-18', 1)
    await writer.close()

    const dbFile = path.join(ws.directory, 'workflow.sqlite')
    const header = fs.readFileSync(dbFile).subarray(18, 20)
    assert.deepEqual([...header], [1, 1], 'cleanly-closed workflow.sqlite header bytes 18-19 must reset to DELETE (0x01, 0x01)')
    assert.equal(fs.existsSync(dbFile + '-wal'), false)
    assert.equal(fs.existsSync(dbFile + '-shm'), false)

    // Open read-only adapter in WRITABLE directory and verify ZERO -wal/-shm sidecars are created while open!
    const reader = createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite', readOnly: true })
    try {
      assert.equal(reader.blobs.readText('data.txt'), 'persisted-wal-data')
      const roLedger = reader.openLedger({ ...genericLedgerOptions, fileName: 'dynamic-context.json' })
      assert.equal(roLedger.read().tag, 'v1')
      const roJournal = reader.openJournal()
      assert.equal(roJournal.getOwner('scope-18')?.owner, 'owner-18')
      assert.equal(fs.existsSync(dbFile + '-wal'), false, 'mode=ro reader MUST NOT create workflow.sqlite-wal')
      assert.equal(fs.existsSync(dbFile + '-shm'), false, 'mode=ro reader MUST NOT create workflow.sqlite-shm')
      roJournal.close()
    } finally {
      await reader.close()
    }
    assert.equal(fs.existsSync(dbFile + '-wal'), false)
    assert.equal(fs.existsSync(dbFile + '-shm'), false)
  }

  // (b) Standalone flow-journal.sqlite
  {
    const dir = mkTempDir(t, 'opencode-r10-18-journal-')
    const wj = new SqliteFlowJournalStore({ directory: dir })
    wj.setOwner('s1', 'o1', 1)
    wj.setIndexVersion('s1', 'v9')
    wj.close()

    const jFile = path.join(dir, 'flow-journal.sqlite')
    assert.deepEqual([...fs.readFileSync(jFile).subarray(18, 20)], [1, 1])
    assert.equal(fs.existsSync(jFile + '-wal'), false)
    assert.equal(fs.existsSync(jFile + '-shm'), false)

    const rj = new SqliteFlowJournalStore({ directory: dir, readOnly: true })
    try {
      assert.equal(rj.getOwner('s1')?.owner, 'o1')
      assert.equal(rj.getIndexVersion('s1'), 'v9')
      assert.equal(fs.existsSync(jFile + '-wal'), false, 'read-only standalone journal MUST NOT create -wal')
      assert.equal(fs.existsSync(jFile + '-shm'), false, 'read-only standalone journal MUST NOT create -shm')
    } finally {
      rj.close()
    }
  }

  // (c) Concurrent live reader preserved without stalling when writer closes
  {
    const ws = createTempWorkspace(t, 'opencode-r10-18-concurrent-')
    const writer = createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite' })
    writer.blobs.writeBytes('live.txt', Buffer.from('v1'))
    const reader = createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite', readOnly: true })
    t.after(async () => { try { await reader.close() } catch {} })
    assert.equal(reader.blobs.readText('live.txt'), 'v1')

    const start = Date.now()
    await writer.close()
    const elapsedMs = Date.now() - start
    assert.ok(elapsedMs < 1200, `writer.close() with active reader must not stall on busy_timeout (took ${elapsedMs}ms)`)
    assert.equal(reader.blobs.readText('live.txt'), 'v1', 'active reader remains healthy after writer closes')
    await reader.close()
  }
})

// =============================================================================
// 8. [DSH R13 #3, DSH R13 #9, Pi R10 #2] Proactive Cross-Pollinations
// =============================================================================

test('[DSH R13 #3] transient OS errors (ESTALE, EIO, EACCES, etc.) always propagate out of inspect/recoveryPlan/restore so stale rev-1 witness can NEVER downgrade live rev-2 graph', t => {
  const ws = createTempWorkspace(t, 'opencode-dsh-r13-3-')
  const store = new TrackedGraphStore({
    projectRoot: ws.storageRoot,
    directory: ws.directory,
    fileName: 'dynamic-context.json',
    codec: null,
    validator: genericLedgerOptions.validate,
    updateValidator: genericLedgerOptions.validateUpdate,
  })
  const doc1 = { revision: 1, tag: 'v1' }
  const doc2 = { revision: 2, tag: 'v2' }
  store.compareAndSwap(0, () => doc1)
  const w1 = store.inspect().witness
  const w1Bytes = fs.readFileSync(store.witness.file)
  store.compareAndSwap(1, () => doc2)

  // Plant stale rev-1 witness alongside valid live rev-2 graph
  fs.writeFileSync(store.witness.file, w1Bytes, { mode: 0o600 })

  const origOpen = fs.openSync
  for (const errCode of ['ESTALE', 'EIO', 'EACCES', 'EPERM', 'EBUSY', 'EMFILE', 'ENOMEM', 'EAGAIN', 'ETIMEDOUT']) {
    let injected = 0
    const spyOpen = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      if (path.resolve(String(p)) === path.resolve(store.file)) {
        injected++
        throw Object.assign(new Error(`${errCode}: transient read failure`), { code: errCode })
      }
      return origOpen(p, flags, mode)
    })
    try {
      assert.throws(() => store.inspect(), { code: errCode })
      assert.throws(() => store.recoveryPlan(), { code: errCode })
      assert.throws(() => store.restore(w1.checksum), { code: errCode })
    } finally {
      spyOpen.mock.restore()
    }
    assert.ok(injected >= 3, `expected ${errCode} to be injected on inspect, recoveryPlan, and restore`)
  }

  // Two consecutive ESTALE failures MUST NOT downgrade live rev-2 graph!
  assert.deepEqual(JSON.parse(fs.readFileSync(store.file, 'utf8')), doc2)

  // Contrast: deterministic SyntaxError (corrupt JSON) IS still classified as INVALID_AFTER_COMMIT
  fs.writeFileSync(store.file, '{corrupt json', { mode: 0o600 })
  assert.equal(store.inspect().presence.state, 'INVALID_AFTER_COMMIT')
  // And ENOENT IS still classified as BOTH_GRAPHS_LOST
  fs.unlinkSync(store.file)
  assert.equal(store.inspect().presence.state, 'BOTH_GRAPHS_LOST')
})

test('[DSH R13 #9] call-level { readOnly: true } on writable files and SQLite adapters blocks admitRelease writes and performs zero mutations with checkOnly', async t => {
  const release = installedGraphRelease()
  for (const mode of ['files', 'sqlite']) {
    const ws = createTempWorkspace(t, `opencode-dsh-r13-9-${mode}-`)
    const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: mode })
    t.after(async () => { try { await adapter.close() } catch {} })

    // Remove any open lock created during writable adapter initialization so we verify
    // call-level { readOnly: true } creates ZERO lock/marker files during admitRelease!
    const openLock = path.join(ws.directory, '.workflow-open.lock')
    try { fs.unlinkSync(openLock) } catch {}

    assert.equal(adapter.hasFrozenRelease(), false)
    assert.throws(
      () => adapter.admitRelease(release, { readOnly: true }),
      { code: 'WORKFLOW_STORAGE_READ_ONLY' },
    )
    assert.equal(adapter.hasFrozenRelease(), false)
    if (mode === 'files') {
      assert.equal(fs.existsSync(path.join(ws.directory, '.workflow-storage-v1')), false)
      assert.equal(fs.existsSync(openLock), false)
    }

    // With checkOnly: true + readOnly: true, succeeds with ZERO writes/locks
    adapter.admitRelease(release, { readOnly: true, checkOnly: true })
    assert.equal(adapter.hasFrozenRelease(), false)
    if (mode === 'files') {
      assert.equal(fs.existsSync(path.join(ws.directory, '.workflow-storage-v1')), false)
      assert.equal(fs.existsSync(openLock), false)
    }
  }
})

test('[Pi R10 #2] files-mode inspect() and recoveryPlan() fail closed on stranded ODD .blobs-tx.epoch BEFORE any witness mutation while preserving compareAndSwapPrepared reentrant reads', async t => {
  const ws = createTempWorkspace(t, 'opencode-pi-r10-2-')
  const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(async () => { try { await adapter.close() } catch {} })

  const store = new TrackedGraphStore({
    projectRoot: ws.storageRoot,
    directory: ws.directory,
    fileName: 'dynamic-context.json',
    codec: null,
    validator: genericLedgerOptions.validate,
    updateValidator: genericLedgerOptions.validateUpdate,
  })
  const doc1 = { revision: 1, tag: 'v1' }
  store.compareAndSwap(0, () => doc1)
  const cleanInspect = store.inspect()
  const w1 = cleanInspect.witness
  const scopePath = path.join(store.witness.directory, 'scope.json')

  // (a) Delete scope.json and plant stranded ODD `.blobs-tx.epoch` -> reopen, inspect(), and recoveryPlan()
  //     MUST NOT backfill scope.json and MUST fail closed with WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION!
  fs.unlinkSync(scopePath)
  const epochPath = path.join(ws.directory, '.blobs-tx.epoch')
  fs.writeFileSync(
    epochPath,
    JSON.stringify({ seq: 3, state: 'rollback_failed', txId: 'stranded-pi-r10-2' }) + '\n',
    { mode: 0o600 },
  )

  const reopened = new TrackedGraphStore({
    projectRoot: ws.storageRoot,
    directory: ws.directory,
    fileName: 'dynamic-context.json',
    codec: null,
    validator: genericLedgerOptions.validate,
    updateValidator: genericLedgerOptions.validateUpdate,
  })
  assert.equal(fs.existsSync(scopePath), false, 'constructor MUST NOT backfill scope.json on stranded odd epoch')
  assert.throws(() => reopened.inspect(), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.throws(() => reopened.recoveryPlan(), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.throws(() => reopened.recoveryPlan(cleanInspect), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.equal(fs.existsSync(scopePath), false, 'inspect()/recoveryPlan() MUST NOT create scope.json on odd epoch')

  // (b) Plant PREPARED witness matching live doc2 while epoch is stranded ODD ->
  //     inspect() and recoveryPlan() MUST fail closed WITHOUT promoting PREPARED -> COMMITTED!
  const doc2 = { revision: 2, tag: 'v2' }
  const prepared = reopened.writeWitness(w1, 'PREPARED', doc1, sha256(JSON.stringify(doc2)))
  fs.writeFileSync(reopened.file, JSON.stringify(doc2) + '\n', { mode: 0o600 })
  try { fs.unlinkSync(scopePath) } catch {}

  assert.throws(() => reopened.inspect(), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.throws(() => reopened.recoveryPlan(), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.equal(reopened.witness.read().phase, 'PREPARED', 'inspect() MUST NOT promote PREPARED -> COMMITTED during odd epoch')
  assert.equal(reopened.witness.read().checksum, prepared.checksum)
  assert.equal(fs.existsSync(scopePath), false)

  // (c) Repair epoch to even -> inspect() reconciles PREPARED -> COMMITTED cleanly, and
  //     same-thread reentrant read exemption inside compareAndSwapPrepared works cleanly!
  fs.writeFileSync(epochPath, JSON.stringify({ seq: 4, txId: 'repaired-pi-r10-2' }) + '\n', { mode: 0o600 })
  assert.equal(reopened.inspect().presence.state, 'READY')
  assert.equal(reopened.read().revision, 2)

  adapter.blobs.writeBytes('evidence-item.txt', Buffer.from('reentrant-proof'))
  const evSha = sha256('reentrant-proof')
  let sawReentrantInspect = false
  let sawReentrantPlan = false
  let sawReentrantVerify = false
  const committed3 = reopened.compareAndSwapPrepared(
    2,
    prev => ({ revision: prev.revision + 1, tag: 'v3' }),
    () => {
      // During prepare(), `.blobs-tx.epoch` is ODD for THIS commit; same-thread reentrant reads MUST succeed!
      assert.equal(readBlobsTxEpoch(ws.directory).seq % 2, 1)
      const ins = reopened.inspect({ reconcilePrepared: false })
      sawReentrantInspect = ins.presence.state === 'READY'
      const plan = reopened.recoveryPlan(ins)
      sawReentrantPlan = plan.state === 'READY'
      const proof = adapter.evidence.verify('ledger', { kind: 'artifact', ref: 'evidence-item.txt', sha256: evSha })
      sawReentrantVerify = proof.sha256 === evSha
    },
  )
  assert.equal(committed3.revision, 3)
  assert.equal(sawReentrantInspect, true)
  assert.equal(sawReentrantPlan, true)
  assert.equal(sawReentrantVerify, true)
  assert.equal(readBlobsTxEpoch(ws.directory).seq % 2, 0)
})


// =============================================================================
// 11. [Pi R11 #1] Transient EIO/ESTALE reading wx lease owner NEVER marks a
//     live wx lease as incomplete or reclaimable
// =============================================================================

test('[Pi R11 #1] transient EIO/ESTALE on wx lease readOwnerRecord propagates and never unlinks a live wx lease', t => {
  const dir = mkTempDir(t, 'opencode-pi-r11-1-')
  const lockFile = path.join(dir, '.direct-execution.lock')
  const ownerFile = lockFile + '.owner'

  const liveLease = acquireFileLease(lockFile, { nativeLock: false, incompleteGraceMs: 1 })
  t.after(() => { try { liveLease.release() } catch {} })

  const beforeStat = fs.lstatSync(ownerFile, { bigint: true })
  // Backdate mtime well past incompleteGraceMs so a misclassified `incomplete` record WOULD be reaped.
  const past = new Date(Date.now() - 60_000)
  fs.utimesSync(ownerFile, past, past)

  for (const code of ['EIO', 'ESTALE']) {
    const origReadFileSync = fs.readFileSync
    fs.readFileSync = function patchedRead(target, ...rest) {
      if (typeof target === 'number') {
        const st = fs.fstatSync(target, { bigint: true })
        if (st.dev === beforeStat.dev && st.ino === beforeStat.ino) {
          throw Object.assign(new Error(`${code}: transient read failure`), { code })
        }
      }
      return origReadFileSync.call(this, target, ...rest)
    }
    try {
      assert.throws(
        () => acquireFileLease(lockFile, { nativeLock: false, incompleteGraceMs: 1 }),
        { code },
        `transient ${code} MUST propagate instead of reclaiming live wx lease`,
      )
    } finally {
      fs.readFileSync = origReadFileSync
    }

    const afterStat = fs.lstatSync(ownerFile, { bigint: true })
    assert.equal(afterStat.dev, beforeStat.dev)
    assert.equal(afterStat.ino, beforeStat.ino, `live wx lease MUST stay intact after transient ${code}`)
    assert.doesNotThrow(() => liveLease.check())
  }

  liveLease.release()

  // Deterministic empty/corrupt .owner file past grace MUST still be reclaimed cleanly.
  fs.writeFileSync(ownerFile, '{truncated', { mode: 0o600 })
  fs.utimesSync(ownerFile, past, past)
  const reclaimed = acquireFileLease(lockFile, { nativeLock: false, incompleteGraceMs: 1 })
  t.after(() => { try { reclaimed.release() } catch {} })
  assert.doesNotThrow(() => reclaimed.check())
})

// =============================================================================
// 12. [Pi R11 #7] Read-only inspect() NEVER returns torn COMMIT_WITNESS_MISSING
//     on the 5th seqlock retry — throws WORKFLOW_STORAGE_BUSY instead
// =============================================================================

test('[Pi R11 #7] read-only inspect() throws WORKFLOW_STORAGE_BUSY instead of returning torn COMMIT_WITNESS_MISSING on exhausted seqlock retries', async t => {
  const ws = createTempWorkspace(t, 'opencode-pi-r11-7-')
  const writer = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(async () => { try { await writer.close() } catch {} })

  const wLedger = writer.openLedger({ fileName: 'dynamic-context.json', ...genericLedgerOptions })
  const doc1 = { revision: 1, tag: 'v1' }
  wLedger.compareAndSwap(0, () => doc1)
  wLedger.close()

  const roStore = new TrackedGraphStore({
    projectRoot: ws.storageRoot,
    directory: ws.directory,
    fileName: 'dynamic-context.json',
    readOnly: true,
    codec: null,
    validator: genericLedgerOptions.validate,
    updateValidator: genericLedgerOptions.validateUpdate,
  })
  assert.equal(roStore.inspect().presence.state, 'READY')

  // Case A: Persistent concurrent `.blobs-tx.epoch` bump (preEpoch !== postEpoch)
  // across ALL 5 seqlock retries while witness appears null and live graph exists ->
  // MUST throw WORKFLOW_STORAGE_BUSY (NEVER return torn COMMIT_WITNESS_MISSING).
  const epochPath = path.join(ws.directory, '.blobs-tx.epoch')
  fs.writeFileSync(epochPath, JSON.stringify({ seq: 2, txId: 'ep-init' }) + '\n', { mode: 0o600 })
  const origWitnessRead = roStore.witness.read.bind(roStore.witness)
  let bumpSeq = 2
  roStore.witness.read = () => {
    bumpSeq += 2
    fs.writeFileSync(epochPath, JSON.stringify({ seq: bumpSeq, txId: `ep-${bumpSeq}` }) + '\n', { mode: 0o600 })
    return null
  }
  try {
    assert.throws(
      () => roStore.inspect(),
      { code: 'WORKFLOW_STORAGE_BUSY' },
      'exhausted seqlock retries with preEpoch !== postEpoch MUST throw WORKFLOW_STORAGE_BUSY',
    )
  } finally {
    roStore.witness.read = origWitnessRead
  }

  // Case B: Persistent witnessChanged (first read in each attempt sees null while
  // state exists, re-check sees committed witness) across ALL 5 seqlock retries ->
  // MUST throw WORKFLOW_STORAGE_BUSY (NEVER fall through to COMMIT_WITNESS_MISSING).
  let callIndex = 0
  roStore.witness.read = () => {
    callIndex++
    return callIndex % 2 === 1 ? null : origWitnessRead()
  }
  try {
    assert.throws(
      () => roStore.inspect(),
      { code: 'WORKFLOW_STORAGE_BUSY' },
      'exhausted seqlock retries with witnessChanged MUST throw WORKFLOW_STORAGE_BUSY',
    )
  } finally {
    roStore.witness.read = origWitnessRead
  }
})

// =============================================================================
// 13. [Pi R11 #8] UnitFlowCore inspects a never-created workflow through a
//     read-only host without ENOENT (both absent storageRoot & absent directory)
// =============================================================================

test('[Pi R11 #8] UnitFlowCore inspects a never-created workflow through a read-only host without ENOENT', async t => {
  const base = mkTempDir(t, 'opencode-pi-r11-8-')
  const projectRoot = path.join(base, 'project')
  fs.mkdirSync(projectRoot, { recursive: true, mode: 0o700 })

  // Case A: storageRoot AND nested workflow directory both absent.
  const absentStorageRoot = path.join(base, 'never-created-storage')
  const absentDirA = path.join(absentStorageRoot, 'workflows', 'wf-a')
  const hostA = createOpencodeHost({
    projectRoot,
    storageRoot: absentStorageRoot,
    directory: absentDirA,
    storageFormat: 'auto',
    readOnly: true,
  })
  t.after(async () => { try { await hostA.storage.close() } catch {} })

  const coreA = new UnitFlowCore({
    projectRoot,
    storageRoot: absentStorageRoot,
    directory: absentDirA,
    host: hostA,
  })
  assert.equal(coreA.store.inspect().presence.state, 'NEVER_CREATED')
  assert.equal(coreA.read(), null)
  assert.equal(coreA.status(), null)
  assert.equal(fs.existsSync(absentStorageRoot), false, 'read-only inspect MUST NOT create absent storageRoot')

  // Case B: storageRoot exists, nested workflow directory absent.
  const existingStorageRoot = path.join(base, 'existing-storage')
  fs.mkdirSync(existingStorageRoot, { recursive: true, mode: 0o700 })
  const absentDirB = path.join(existingStorageRoot, 'nested', 'wf-b')
  const hostB = createOpencodeHost({
    projectRoot,
    storageRoot: existingStorageRoot,
    directory: absentDirB,
    storageFormat: 'auto',
    readOnly: true,
  })
  t.after(async () => { try { await hostB.storage.close() } catch {} })

  const coreB = new UnitFlowCore({
    projectRoot,
    storageRoot: existingStorageRoot,
    directory: absentDirB,
    host: hostB,
  })
  assert.equal(coreB.store.inspect().presence.state, 'NEVER_CREATED')
  assert.equal(coreB.read(), null)
  assert.equal(coreB.status(), null)
  assert.equal(fs.existsSync(absentDirB), false, 'read-only inspect MUST NOT create absent workflow directory')

  // Case C: Symlinked intermediate directory is STILL rejected under readOnly: true!
  const realTarget = path.join(base, 'elsewhere')
  fs.mkdirSync(realTarget, { recursive: true, mode: 0o700 })
  const symlinkParent = path.join(existingStorageRoot, 'link-parent')
  fs.symlinkSync(realTarget, symlinkParent)
  assert.throws(
    () => new FileGraphStore({
      projectRoot: existingStorageRoot,
      directory: path.join(symlinkParent, 'wf-c'),
      readOnly: true,
      validator: genericLedgerOptions.validate,
      updateValidator: genericLedgerOptions.validateUpdate,
    }),
    { code: 'STORE_SYMLINK_OR_NOT_DIRECTORY' },
  )
})

// =============================================================================
// 14. [Pi R11 #9] blobs.keyFromRef() routes through relativeWithin() for BOTH
//     Darwin NFC/NFD same-inode aliases AND Windows CS siblings (Jobs vs jobs)
// =============================================================================

test('[Pi R11 #9] blobs.keyFromRef() resolves Darwin NFC/NFD same-inode alias and rejects Windows CS sibling', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem, POSIX umask, or uninitialized koffi mock (covered on ubuntu-latest & macos-latest)' : false }, t => {
  const base = mkTempDir(t, 'opencode-pi-r11-9-')

  // (a) Darwin NFC/NFD same-inode alias (`Café` vs `Cafe\u0301/note.txt`) -> 'note.txt'
  const nfcDir = path.join(base, 'Caf\u00e9')
  const nfdDir = path.join(base, 'Cafe\u0301')
  fs.mkdirSync(nfcDir, { recursive: true, mode: 0o700 })
  fs.writeFileSync(path.join(nfcDir, 'note.txt'), 'darwin-blob')

  const origLstat = fs.lstatSync
  const origStat = fs.statSync
  const mapNfdToNfc = p => (typeof p === 'string' && (p === nfdDir || p.startsWith(nfdDir + '/')) ? nfcDir + p.slice(nfdDir.length) : p)
  fs.lstatSync = function patchedLstat(p, ...rest) {
    return origLstat.call(this, mapNfdToNfc(p), ...rest)
  }
  fs.statSync = function patchedStat(p, ...rest) {
    return origStat.call(this, mapNfdToNfc(p), ...rest)
  }
  try {
    const darwinBlobs = createOpencodeBlobStore({ directory: nfcDir, filesMode: true, platform: 'darwin' })
    assert.equal(
      darwinBlobs.keyFromRef(path.join(nfdDir, 'note.txt')),
      'note.txt',
      'Darwin NFC/NFD same-inode alias MUST resolve to note.txt',
    )
  } finally {
    fs.lstatSync = origLstat
    fs.statSync = origStat
  }

  // (b) Windows case-sensitive sibling (`C:\Data\Jobs` vs `C:\Data\jobs\note.txt`) -> null
  const winData = path.join(base, 'WinData')
  const jobsUpper = path.join(winData, 'Jobs')
  const jobsLower = path.join(winData, 'jobs')
  fs.mkdirSync(jobsUpper, { recursive: true, mode: 0o700 })
  fs.mkdirSync(jobsLower, { recursive: true, mode: 0o700 })

  const winBlobsPosix = createOpencodeBlobStore({ directory: jobsUpper, filesMode: true, platform: 'win32' })
  assert.equal(winBlobsPosix.keyFromRef(path.join(jobsLower, 'note.txt')), null)
  assert.equal(winBlobsPosix.keyFromRef(path.join(jobsUpper, 'note.txt')), 'note.txt')

  // Also test native Windows-drive spelling `C:\Data\Jobs` vs `C:\Data\jobs\note.txt` on CS NTFS!
  const upperStat = origLstat(jobsUpper, { bigint: true })
  const lowerStat = origLstat(jobsLower, { bigint: true })
  const dataStat = origLstat(winData, { bigint: true })
  const origReaddir = fs.readdirSync
  const origRealpath = fs.realpathSync
  const mapWin = p => {
    if (p === 'C:\\Data') return winData
    if (p === 'C:\\Data\\Jobs') return jobsUpper
    if (p === 'C:\\Data\\jobs') return jobsLower
    if (typeof p === 'string' && p.startsWith('C:\\Data\\Jobs\\')) {
      return path.join(jobsUpper, p.slice('C:\\Data\\Jobs\\'.length))
    }
    if (typeof p === 'string' && p.startsWith('C:\\Data\\jobs\\')) {
      return path.join(jobsLower, p.slice('C:\\Data\\jobs\\'.length))
    }
    return p
  }
  fs.lstatSync = function patchedWinLstat(p, ...rest) {
    if (p === 'C:\\Data') return dataStat
    if (p === 'C:\\Data\\Jobs') return upperStat
    if (p === 'C:\\Data\\jobs') return lowerStat
    return origLstat.call(this, mapWin(p), ...rest)
  }
  fs.statSync = function patchedWinStat(p, ...rest) {
    if (p === 'C:\\Data') return dataStat
    if (p === 'C:\\Data\\Jobs') return upperStat
    if (p === 'C:\\Data\\jobs') return lowerStat
    return origStat.call(this, mapWin(p), ...rest)
  }
  fs.readdirSync = function patchedWinReaddir(p, ...rest) {
    if (p === 'C:\\Data') return ['Jobs', 'jobs']
    return origReaddir.call(this, mapWin(p), ...rest)
  }
  fs.realpathSync = function patchedWinRealpath(p, ...rest) {
    return origRealpath.call(this, mapWin(p), ...rest)
  }
  fs.realpathSync.native = function patchedWinRealpathNative(p, ...rest) {
    return origRealpath.native.call(this, mapWin(p), ...rest)
  }
  try {
    const winBlobsDrive = createOpencodeBlobStore({ directory: 'C:\\Data\\Jobs', filesMode: true, readOnly: true, platform: 'win32' })
    assert.equal(winBlobsDrive.keyFromRef('C:\\Data\\jobs\\note.txt'), null)
    assert.equal(winBlobsDrive.keyFromRef('C:\\Data\\Jobs\\note.txt'), 'note.txt')
  } finally {
    fs.lstatSync = origLstat
    fs.statSync = origStat
    fs.readdirSync = origReaddir
    fs.realpathSync = origRealpath
  }
})

// =============================================================================
// 15. [Pi R11 #10] Existing Darwin files store opens cleanly under equivalent
//     Unicode NFD spelling without WORKFLOW_STORAGE_IDENTITY_MISMATCH
// =============================================================================

test('[Pi R11 #10] Darwin files store normalizes NFC/NFD storePathKey/storageBinding and accepts same-inode NFD reopen', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem, POSIX umask, or uninitialized koffi mock (covered on ubuntu-latest & macos-latest)' : false }, async t => {
  const base = mkTempDir(t, 'opencode-pi-r11-10-')
  const projectRoot = path.join(base, 'project')
  const nfcStorageRoot = path.join(base, 'Caf\u00e9-storage')
  const nfdStorageRoot = path.join(base, 'Cafe\u0301-storage')
  const nfcDir = path.join(nfcStorageRoot, 'Caf\u00e9-session')
  const nfdDir = path.join(nfdStorageRoot, 'Cafe\u0301-session')
  fs.mkdirSync(projectRoot, { recursive: true, mode: 0o700 })
  fs.mkdirSync(nfcDir, { recursive: true, mode: 0o700 })

  const mapPath = p => {
    if (typeof p !== 'string') return p
    let out = p
    if (out === nfdStorageRoot || out.startsWith(nfdStorageRoot + '/')) {
      out = nfcStorageRoot + out.slice(nfdStorageRoot.length)
    }
    const nfdSub = path.join(nfcStorageRoot, 'Cafe\u0301-session')
    if (out === nfdSub || out.startsWith(nfdSub + '/')) {
      out = nfcDir + out.slice(nfdSub.length)
    }
    return out
  }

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
  const wrap1 = fn => function wrapped(p, ...rest) { return fn.call(this, mapPath(p), ...rest) }
  const wrap2 = fn => function wrapped(a, b, ...rest) { return fn.call(this, mapPath(a), mapPath(b), ...rest) }
  fs.lstatSync = wrap1(orig.lstatSync)
  fs.statSync = wrap1(orig.statSync)
  fs.realpathSync = wrap1(orig.realpathSync)
  fs.realpathSync.native = wrap1(orig.realpathSync.native)
  fs.openSync = wrap1(orig.openSync)
  fs.readFileSync = wrap1(orig.readFileSync)
  fs.readdirSync = wrap1(orig.readdirSync)
  fs.mkdirSync = wrap1(orig.mkdirSync)
  fs.unlinkSync = wrap1(orig.unlinkSync)
  fs.renameSync = wrap2(orig.renameSync)
  fs.linkSync = wrap2(orig.linkSync)

  try {
    // 1. storePathKey and storageBinding normalize Unicode-normalizing Darwin segments to NFC!
    assert.equal(storePathKey(nfdDir, 'darwin'), nfcDir)
    assert.equal(storageBinding(nfdStorageRoot, nfdDir, 'darwin'), storageBinding(nfcStorageRoot, nfcDir, 'darwin'))

    // 2. Initialize files store, freeze a release (.workflow-storage-v1), and commit a ledger revision under NFC.
    const release = installedGraphRelease()
    const writer = createOpencodeStorageAdapter({
      projectRoot,
      storageRoot: nfcStorageRoot,
      directory: nfcDir,
      storageFormat: 'files',
      platform: 'darwin',
    })
    writer.admitRelease(release)
    const wLedger = writer.openLedger({ fileName: 'dynamic-context.json', ...genericLedgerOptions })
    wLedger.compareAndSwap(0, () => ({ revision: 1, tag: 'darwin-nfc' }))
    wLedger.close()
    await writer.close()

    // 3. Reopen under NFD spelling (both readOnly: true AND readOnly: false, auto & files) -> MUST succeed!
    const roNfd = createOpencodeStorageAdapter({
      projectRoot,
      storageRoot: nfdStorageRoot,
      directory: nfdDir,
      storageFormat: 'auto',
      readOnly: true,
      platform: 'darwin',
    })
    assert.doesNotThrow(() => roNfd.admitRelease(release, { checkOnly: true }))
    const roLedger = roNfd.openLedger({ fileName: 'dynamic-context.json', ...genericLedgerOptions })
    assert.equal(roLedger.inspect().presence.state, 'READY')
    assert.equal(roLedger.read().tag, 'darwin-nfc')
    roLedger.close()
    await roNfd.close()

    // 4. Even a pre-upgrade marker stamped with the raw NFD binding MUST open cleanly under NFC (and upgrade)!
    const rawNfdBinding = sha256(JSON.stringify([nfdStorageRoot, nfdDir]))
    assert.equal(legacyStorageBindings(nfcStorageRoot, nfcDir, 'darwin').has(rawNfdBinding), true)
    fs.writeFileSync(
      path.join(nfcDir, '.workflow-storage-v1'),
      `files-compatibility-v1\n${JSON.stringify({ binding: rawNfdBinding, release })}\n`,
      { mode: 0o600 },
    )
    const rwNfc = createOpencodeStorageAdapter({
      projectRoot,
      storageRoot: nfcStorageRoot,
      directory: nfcDir,
      storageFormat: 'files',
      platform: 'darwin',
    })
    assert.doesNotThrow(() => rwNfc.admitRelease(release, { checkOnly: true }))
    const rwLedger = rwNfc.openLedger({ fileName: 'dynamic-context.json', ...genericLedgerOptions })
    assert.equal(rwLedger.inspect().presence.state, 'READY')
    rwLedger.close()
    await rwNfc.close()
  } finally {
    Object.assign(fs, orig)
    fs.realpathSync.native = orig.realpathSync.native
  }

  // 5. Distinct NFC and NFD directories on a NON-normalizing volume MUST NOT cross-alias!
  const nonNormBase = mkTempDir(t, 'opencode-pi-r11-10-nonnorm-')
  const distinctNfc = path.join(nonNormBase, 'Caf\u00e9-distinct')
  const distinctNfd = path.join(nonNormBase, 'Cafe\u0301-distinct')
  fs.mkdirSync(distinctNfc, { recursive: true, mode: 0o700 })
  fs.mkdirSync(distinctNfd, { recursive: true, mode: 0o700 })
  const apfsNormalized = fs.lstatSync(distinctNfc, { bigint: true }).ino === fs.lstatSync(distinctNfd, { bigint: true }).ino
  const origDistinct = {
    lstatSync: fs.lstatSync,
    statSync: fs.statSync,
    openSync: fs.openSync,
    readFileSync: fs.readFileSync,
    writeFileSync: fs.writeFileSync,
    readdirSync: fs.readdirSync,
    realpathSync: fs.realpathSync,
    realpathNative: fs.realpathSync.native,
  }
  if (apfsNormalized) {
    const nfdBacking = path.join(nonNormBase, 'Cafe-nfd-distinct-backing')
    fs.mkdirSync(nfdBacking, { recursive: true, mode: 0o700 })
    const toBacking = p => (typeof p === 'string'
      ? (p === distinctNfd ? nfdBacking : (p.startsWith(distinctNfd + path.sep) ? nfdBacking + p.slice(distinctNfd.length) : p))
      : p)
    const fromBacking = p => (typeof p === 'string'
      ? (p === nfdBacking ? distinctNfd : (p.startsWith(nfdBacking + path.sep) ? distinctNfd + p.slice(nfdBacking.length) : p))
      : p)
    fs.lstatSync = (p, opts) => origDistinct.lstatSync(toBacking(p), opts)
    fs.statSync = (p, opts) => origDistinct.statSync(toBacking(p), opts)
    fs.openSync = (p, flags, mode) => origDistinct.openSync(toBacking(p), flags, mode)
    fs.readFileSync = (p, opts) => origDistinct.readFileSync(toBacking(p), opts)
    fs.writeFileSync = (p, data, opts) => origDistinct.writeFileSync(toBacking(p), data, opts)
    fs.readdirSync = (p, opts) => origDistinct.readdirSync(toBacking(p), opts)
    fs.realpathSync = Object.assign(
      (p, opts) => fromBacking(origDistinct.realpathSync(toBacking(p), opts)),
      { native: (p, opts) => fromBacking(origDistinct.realpathNative(toBacking(p), opts)) },
    )
  }
  try {
    const distinctNfcBinding = storageBinding(nonNormBase, distinctNfc, 'darwin')
    const distinctNfdAccepted = legacyStorageBindings(nonNormBase, distinctNfd, 'darwin')
    assert.equal(distinctNfdAccepted.has(distinctNfcBinding), false, 'distinct NFC/NFD dirs MUST NOT share bindings')
    const release = installedGraphRelease()
    fs.writeFileSync(
      path.join(distinctNfd, '.workflow-storage-v1'),
      `files-compatibility-v1\n${JSON.stringify({ binding: distinctNfcBinding, release })}\n`,
      { mode: 0o600 },
    )
    assert.throws(
      () => openWorkflowStorage({
        projectRoot,
        storageRoot: nonNormBase,
        directory: distinctNfd,
        storageFormat: 'files',
        platform: 'darwin',
      }),
      { code: 'WORKFLOW_STORAGE_IDENTITY_MISMATCH' },
    )
  } finally {
    if (apfsNormalized) {
      fs.lstatSync = origDistinct.lstatSync
      fs.statSync = origDistinct.statSync
      fs.openSync = origDistinct.openSync
      fs.readFileSync = origDistinct.readFileSync
      fs.writeFileSync = origDistinct.writeFileSync
      fs.readdirSync = origDistinct.readdirSync
      fs.realpathSync = origDistinct.realpathSync
      fs.realpathSync.native = origDistinct.realpathNative
    }
  }
})

// =============================================================================
// 16. [Pi R11 #11] POSIX files-mode reservation predicates do NOT treat literal
//     `\` as a directory separator
// =============================================================================

test('[Pi R11 #11] POSIX reservation predicates treat literal backslash as filename char, not directory separator', async t => {
  // Direct predicate checks on POSIX vs win32
  for (const posixPlatform of ['linux', 'darwin']) {
    assert.equal(isReservedPhysicalStorageKey('backups\\weekly.txt', { platform: posixPlatform }), false)
    assert.equal(isReservedPhysicalStorageKey('recovery\\snap.txt', { platform: posixPlatform }), false)
    assert.equal(isReservedPhysicalStorageKey('dynamic-context.json\\notes.txt', { platform: posixPlatform }), false)
    assert.equal(isReservedLedgerFileName('backups\\weekly.txt', { platform: posixPlatform }), false)
    assert.equal(isReservedLedgerFileName('dynamic-context.json\\notes.txt', { platform: posixPlatform }), false)
    // True POSIX directory separator `/` remains reserved!
    assert.equal(isReservedPhysicalStorageKey('backups/weekly.txt', { platform: posixPlatform }), true)
    assert.equal(isReservedLedgerFileName('backups/weekly.txt', { platform: posixPlatform }), true)
  }

  // On Windows, `\` IS a directory separator and MUST remain reserved!
  assert.equal(isReservedPhysicalStorageKey('backups\\weekly.txt', { platform: 'win32' }), true)
  assert.equal(isReservedPhysicalStorageKey('recovery\\snap.txt', { platform: 'win32' }), true)
  assert.equal(isReservedLedgerFileName('backups\\weekly.txt', { platform: 'win32' }), true)
  assert.equal(isReservedLedgerFileName('dynamic-context.json\\notes.txt', { platform: 'win32' }), true)

  // End-to-end POSIX files-mode blob & evidence operations with literal `\` basenames
  if (process.platform !== 'win32') {
    const ws = createTempWorkspace(t, 'opencode-pi-r11-11-')
    const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files', platform: 'linux' })
    t.after(async () => { try { await adapter.close() } catch {} })

    const ledger = adapter.openLedger({ fileName: 'dynamic-context.json', ...genericLedgerOptions })
    ledger.compareAndSwap(0, () => ({ revision: 1, tag: 'v1' }))
    ledger.close()

    adapter.blobs.writeBytes('backups\\weekly.txt', Buffer.from('BACKSLASH-BACKUP'))
    adapter.blobs.writeBytes('dynamic-context.json\\notes.txt', Buffer.from('BACKSLASH-LEDGER-NOTE'))

    assert.equal(adapter.blobs.readText('backups\\weekly.txt'), 'BACKSLASH-BACKUP')
    assert.equal(adapter.blobs.readText('dynamic-context.json\\notes.txt'), 'BACKSLASH-LEDGER-NOTE')
    assert.equal(adapter.evidence.readText('ledger', 'backups\\weekly.txt'), 'BACKSLASH-BACKUP')
    assert.equal(adapter.evidence.readText('ledger', 'dynamic-context.json\\notes.txt'), 'BACKSLASH-LEDGER-NOTE')

    // Meanwhile actual reserved `backups/weekly.txt` and `dynamic-context.json` stay blocked!
    assert.throws(() => adapter.blobs.writeBytes('backups/weekly.txt', Buffer.from('x')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.throws(() => adapter.blobs.writeBytes('dynamic-context.json', Buffer.from('x')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
  }
})
