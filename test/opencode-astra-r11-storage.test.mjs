// SPDX-License-Identifier: GPL-3.0-only
/**
 * Adversarial Audit Round 11 (OpenCode Codex Astra Max #1, #5, #6, #7, #8
 * + proactive Pi R12 #5, #6, #7 cross-pollinations)
 *
 * Covers:
 *   1. OC R11 #1:  SQLite `logicalKey(key, platform)` preserves literal `\` on POSIX so
 *                  `finance\weekly/report.txt` and `finance/weekly/report.txt` store TWO
 *                  distinct SQLite rows across writes, reads, listings, deletes, and reopens.
 *   2. OC R11 #5:  Darwin case aliases (`test` vs `TEST`, same `(dev, ino)`) produce identical
 *                  `storePathKey`, `canonicalDirectoryPathKey`, `storageBinding`, `storage.identity()`,
 *                  and witness/marker bindings on CI APFS while keeping CS APFS distinct.
 *   3. OC R11 #6:  `evidence.same()` propagates ALL OS/FS/storage/integrity errors (`ESTALE`,
 *                  `ETIMEDOUT`, `EACCES`, `EPERM`, `EIO`, `EBUSY`, `EMFILE`, `ENFILE`, `ENOMEM`,
 *                  `EAGAIN`, `ELOOP`) instead of converting them into `false`.
 *   4. OC R11 #7:  `evidence.current('ledger', ref)` returns `{ status: 'MISSING' }` (not `ENOENT`)
 *                  on a never-created read-only ledger (`absent-subfolder/notes.txt`), while still
 *                  rejecting escapes, reserved paths, symlinks, and transient OS errors.
 *   5. OC R11 #8:  Stale-pin cleanup strictly matches RFC 4122 lowercase UUIDv4 (`version = 4`,
 *                  `variant = [89ab]`), never touching non-UUIDv4 dirs.
 *   6. Pi R12 #5:  `wx` lease `release()` tracks `sentinelRemoved` separately from `fd` closure so
 *                  retry `release()` after transient `EIO` unlinks `.owner` and allows reacquisition.
 *   7. Pi R12 #6:  Files-mode `inspect()` / `recoveryPlan()` returns `WORKFLOW_STORAGE_BUSY` on odd
 *                  `.blobs-tx.epoch` when a live writer (`other_owner` or live `.blobs-tx.lock`) is
 *                  confirmed and wait budget expires, and throws `WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION`
 *                  ONLY on `rollback_failed` or when no live writer holds the lock.
 *   8. Pi R12 #7:  On Windows (`win32`), `INVALID_FILE_ATTRIBUTES` for absent paths maps cleanly to
 *                  `ENOENT` (not `ELOOP`) while still rejecting junctions (`ELOOP`) and file ancestors
 *                  (`ENOTDIR`), so read-only `inspect()` on `C:\Store\Missing` returns `NEVER_CREATED`.
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import { spawn, execFileSync } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { installedGraphRelease } from 'unitflow-core/compatibility'
import { createOpencodeHost } from '../adapter/opencode-host.mjs'
import { createOpencodeStorageAdapter } from '../adapter/storage-adapter.mjs'
import { createOpencodeBlobStore } from '../adapter/blob-store.mjs'
import { TrackedGraphStore, witnessBinding } from '../adapter/graph-presence.mjs'
import {
  legacyStorageBindings,
  openWorkflowStorage,
  storageBinding,
} from '../adapter/workflow-io.mjs'
import {
  assertDirectoryChain,
  assertNoReparse,
  canonicalDirectoryPathKey,
  logicalKey,
  openNoFollow,
  storePathKey,
  windowsLegacyPathVariants,
} from '../platform/fs.mjs'
import { acquireFileLease } from '../platform/lease.mjs'
import {
  acquireBlobsTxLease,
  readBlobsTxEpoch,
} from '../platform/store.mjs'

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
// 1. [OC R11 #1] SQLite `logicalKey` preserves literal `\` on POSIX so
//    `finance\weekly/report.txt` and `finance/weekly/report.txt` are TWO rows
// =============================================================================

test('[OC R11 #1] SQLite logicalKey preserves literal backslash on POSIX while normalizing on win32, keeping finance\\weekly/report.txt and finance/weekly/report.txt distinct across reopens', async t => {
  // Unit-level platform behavior of logicalKey()
  assert.equal(logicalKey('finance\\weekly/report.txt', 'linux'), 'finance\\weekly/report.txt')
  assert.equal(logicalKey('finance\\weekly/report.txt', 'darwin'), 'finance\\weekly/report.txt')
  assert.equal(logicalKey('finance/weekly/report.txt', 'linux'), 'finance/weekly/report.txt')
  assert.equal(logicalKey('finance\\weekly/report.txt', 'win32'), 'finance/weekly/report.txt')
  assert.equal(logicalKey('a\\b', 'win32'), 'a/b')
  assert.equal(logicalKey('a\\b', 'linux'), 'a\\b')
  for (const bad of ['', '.', '..', 'a/..', 'a//b', '/a', 'a/', 'sub/CON', 'sub/NUL.txt', 'C:device', 'a\0b']) {
    assert.throws(() => logicalKey(bad, 'linux'), { code: 'WORKFLOW_STORAGE_INVALID_KEY' })
    assert.throws(() => logicalKey(bad, 'win32'), { code: 'WORKFLOW_STORAGE_INVALID_KEY' })
  }
  assert.throws(() => logicalKey('sub\\..', 'win32'), { code: 'WORKFLOW_STORAGE_INVALID_KEY' })
  assert.throws(() => logicalKey('sub\\CON', 'win32'), { code: 'WORKFLOW_STORAGE_INVALID_KEY' })

  if (process.platform === 'win32') return

  const ws = createTempWorkspace(t, 'opencode-r11-1-')
  const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  let closedInitial = false
  t.after(async () => { if (!closedInitial) { try { await adapter.close() } catch {} } })

  const keyBack = 'finance\\weekly/report.txt'
  const keySlash = 'finance/weekly/report.txt'
  const topBack = 'alpha\\beta.txt'
  const topSlash = 'alpha/beta.txt'

  const refA = adapter.blobs.writeBytes(keyBack, Buffer.from('A'))
  const refB = adapter.blobs.writeBytes(keySlash, Buffer.from('B'))
  adapter.blobs.writeBytes(topBack, Buffer.from('TOP-BACK'))
  adapter.blobs.writeBytes(topSlash, Buffer.from('TOP-SLASH'))

  // Both rows MUST exist distinctly in SQLite `files` table
  const rows = adapter._storage.db
    .q("SELECT name, parent FROM files WHERE origin='public' ORDER BY name")
    .all()
    .map(row => ({ name: row.name, parent: row.parent }))
  assert.deepEqual(rows, [
    { name: 'alpha/beta.txt', parent: 'alpha' },
    { name: 'alpha\\beta.txt', parent: '.' },
    { name: 'finance/weekly/report.txt', parent: 'finance/weekly' },
    { name: 'finance\\weekly/report.txt', parent: 'finance\\weekly' },
  ])

  // Reads, keyFromRef, list, stat, usageBytes, and evidence MUST keep them completely distinct
  assert.equal(adapter.blobs.readText(keyBack), 'A')
  assert.equal(adapter.blobs.readText(keySlash), 'B')
  assert.equal(adapter.blobs.readText(topBack), 'TOP-BACK')
  assert.equal(adapter.blobs.readText(topSlash), 'TOP-SLASH')
  assert.equal(adapter.blobs.keyFromRef(refA.ref), keyBack)
  assert.equal(adapter.blobs.keyFromRef(refB.ref), keySlash)
  assert.equal(adapter.evidence.same('ledger', keyBack, keySlash), false)
  assert.equal(adapter.evidence.same('ledger', keyBack, refA.ref), true)
  assert.equal(adapter.evidence.same('ledger', keySlash, refB.ref), true)
  assert.equal(adapter.evidence.readText('ledger', keyBack), 'A')
  assert.equal(adapter.evidence.readText('ledger', keySlash), 'B')
  assert.equal(
    adapter.evidence.verify('ledger', { kind: 'artifact', ref: keyBack, sha256: sha256('A') }).sha256,
    sha256('A'),
  )
  assert.equal(
    adapter.evidence.verify('ledger', { kind: 'artifact', ref: keySlash, sha256: sha256('B') }).sha256,
    sha256('B'),
  )
  assert.deepEqual(adapter.blobs.list(''), ['alpha', 'alpha\\beta.txt', 'finance', 'finance\\weekly'])
  assert.deepEqual(adapter.blobs.list('finance'), ['weekly'])
  assert.deepEqual(adapter.blobs.list('finance/weekly'), ['report.txt'])
  assert.deepEqual(adapter.blobs.list('finance\\weekly'), ['report.txt'])
  assert.equal(adapter.blobs.usageBytes('finance\\weekly'), 1)
  assert.equal(adapter.blobs.usageBytes('finance/weekly'), 1)

  await adapter.close()
  closedInitial = true

  // Reopen BOTH readOnly: true AND readOnly: false -> repairLegacyPaths() MUST NOT
  // throw WORKFLOW_STORAGE_KEY_COLLISION or rewrite valid POSIX keys!
  const roReopen = createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite', readOnly: true })
  try {
    assert.equal(roReopen.blobs.readText(keyBack), 'A')
    assert.equal(roReopen.blobs.readText(keySlash), 'B')
    assert.equal(roReopen.blobs.readText(topBack), 'TOP-BACK')
    assert.equal(roReopen.blobs.readText(topSlash), 'TOP-SLASH')
    assert.equal(roReopen.evidence.readText('ledger', keyBack), 'A')
    assert.equal(roReopen.evidence.readText('ledger', keySlash), 'B')
  } finally {
    await roReopen.close()
  }

  const rwReopen = createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  try {
    assert.equal(rwReopen.blobs.readText(keyBack), 'A')
    assert.equal(rwReopen.blobs.readText(keySlash), 'B')

    // Deleting ONLY keyBack leaves keySlash intact; deleting both and reopening
    // keeps both tombstones without triggering WORKFLOW_STORAGE_KEY_COLLISION.
    rwReopen.blobs.delete(keyBack)
    assert.equal(rwReopen.blobs.exists(keyBack), false)
    assert.equal(rwReopen.blobs.readText(keySlash), 'B')
    rwReopen.blobs.delete(keySlash)
    assert.equal(rwReopen.blobs.exists(keySlash), false)
  } finally {
    await rwReopen.close()
  }

  const postDeleteReopen = createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite', readOnly: true })
  try {
    assert.equal(postDeleteReopen.blobs.exists(keyBack), false)
    assert.equal(postDeleteReopen.blobs.exists(keySlash), false)
    assert.equal(postDeleteReopen.blobs.readText(topBack), 'TOP-BACK')
    assert.equal(postDeleteReopen.blobs.readText(topSlash), 'TOP-SLASH')
  } finally {
    await postDeleteReopen.close()
  }
})

// =============================================================================
// 2. [OC R11 #5] Darwin case aliases (`test` vs `TEST`, same `(dev, ino)`)
//    produce identical durable storage bindings on CI APFS, while CS APFS
//    directories remain distinct
// =============================================================================

test('[OC R11 #5] Darwin case aliases on case-insensitive APFS produce identical storePathKey, storageBinding, storage.identity, and witness/marker reopen while CS APFS stays distinct', async t => {
  if (process.platform === 'win32') return

  const base = mkTempDir(t, 'opencode-r11-5-darwin-')
  const projectRoot = path.join(base, 'project')
  const ciParent = path.join(base, 'ci-apfs')
  const lowerDir = path.join(ciParent, 'test')
  const upperDir = path.join(ciParent, 'TEST')
  const mixedDir = path.join(ciParent, 'Test')
  const nfcCaseDir = path.join(ciParent, 'Caf\u00e9')
  const nfdUpperDir = path.join(ciParent, 'CAFE\u0301')

  fs.mkdirSync(projectRoot, { recursive: true, mode: 0o700 })
  fs.mkdirSync(lowerDir, { recursive: true, mode: 0o700 })
  fs.mkdirSync(nfcCaseDir, { recursive: true, mode: 0o700 })

  // Model a real case-insensitive, Unicode-normalizing APFS volume beneath `ciParent`:
  // EVERY directory segment beneath `ciParent` resolves case-insensitively and NFC/NFD-equivalently!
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
  const wrap1 = fn => function wrapped(p, ...rest) { return fn.call(this, mapDarwinCiPath(p), ...rest) }
  const wrap2 = fn => function wrapped(a, b, ...rest) { return fn.call(this, mapDarwinCiPath(a), mapDarwinCiPath(b), ...rest) }
  fs.lstatSync = wrap1(orig.lstatSync)
  fs.statSync = wrap1(orig.statSync)
  fs.realpathSync = wrap1(orig.realpathSync)
  fs.realpathSync.native = wrap1(origRealNative)
  fs.openSync = wrap1(orig.openSync)
  fs.readFileSync = wrap1(orig.readFileSync)
  fs.readdirSync = wrap1(orig.readdirSync)
  fs.mkdirSync = wrap1(orig.mkdirSync)
  fs.unlinkSync = wrap1(orig.unlinkSync)
  fs.renameSync = wrap2(orig.renameSync)
  fs.linkSync = wrap2(orig.linkSync)

  try {
    // 1. storePathKey, canonicalDirectoryPathKey, storageBinding, witnessBinding all match!
    assert.equal(storePathKey(upperDir, 'darwin'), storePathKey(lowerDir, 'darwin'))
    assert.equal(storePathKey(mixedDir, 'darwin'), storePathKey(lowerDir, 'darwin'))
    assert.equal(storePathKey(upperDir, 'darwin', { readOnly: true }), storePathKey(lowerDir, 'darwin', { readOnly: true }))
    assert.equal(
      canonicalDirectoryPathKey(upperDir, { platform: 'darwin' }),
      canonicalDirectoryPathKey(lowerDir, { platform: 'darwin' }),
    )
    assert.equal(
      storageBinding(ciParent, upperDir, 'darwin'),
      storageBinding(ciParent, lowerDir, 'darwin'),
    )
    assert.equal(
      witnessBinding(ciParent, upperDir, 'dynamic-context.json', 'darwin'),
      witnessBinding(ciParent, lowerDir, 'dynamic-context.json', 'darwin'),
    )
    // Combined case + Unicode NFC/NFD alias (`Café` vs `CAFE\u0301`) also matches!
    assert.equal(storePathKey(nfdUpperDir, 'darwin'), storePathKey(nfcCaseDir, 'darwin'))
    assert.equal(
      storageBinding(ciParent, nfdUpperDir, 'darwin'),
      storageBinding(ciParent, nfcCaseDir, 'darwin'),
    )

    // 2. Files-mode storage.identity(), frozen release, and ledger commit under `test`
    //    reopen seamlessly under `TEST` (both readOnly and writable)!
    const release = installedGraphRelease()
    const filesLower = createOpencodeStorageAdapter({
      projectRoot,
      storageRoot: ciParent,
      directory: lowerDir,
      storageFormat: 'files',
      platform: 'darwin',
    })
    const lowerIdentity = filesLower.identity()
    filesLower.admitRelease(release)
    const ledgerLower = filesLower.openLedger({ fileName: 'dynamic-context.json', ...genericLedgerOptions })
    ledgerLower.compareAndSwap(0, () => ({ revision: 1, tag: 'darwin-ci-case' }))
    ledgerLower.close()
    await filesLower.close()

    const filesUpperRo = createOpencodeStorageAdapter({
      projectRoot,
      storageRoot: ciParent,
      directory: upperDir,
      storageFormat: 'auto',
      readOnly: true,
      platform: 'darwin',
    })
    try {
      assert.equal(filesUpperRo.identity(), lowerIdentity, 'storage.identity() MUST match for test vs TEST on CI APFS')
      assert.doesNotThrow(() => filesUpperRo.admitRelease(release, { checkOnly: true }))
      const roLedger = filesUpperRo.openLedger({ fileName: 'dynamic-context.json', ...genericLedgerOptions })
      assert.equal(roLedger.inspect().presence.state, 'READY')
      assert.equal(roLedger.read().tag, 'darwin-ci-case')
      roLedger.close()
    } finally {
      await filesUpperRo.close()
    }

    // 3. Pre-upgrade marker stamped with raw `TEST` binding is accepted via
    //    windowsLegacyPathVariants / legacyStorageBindings when opened under `test`!
    const rawUpperBinding = sha256(JSON.stringify([ciParent, upperDir]))
    assert.equal(legacyStorageBindings(ciParent, lowerDir, 'darwin').has(rawUpperBinding), true)
    fs.writeFileSync(
      path.join(lowerDir, '.workflow-storage-v1'),
      `files-compatibility-v1\n${JSON.stringify({ binding: rawUpperBinding, release })}\n`,
      { mode: 0o600 },
    )
    const filesLowerUpgrade = createOpencodeStorageAdapter({
      projectRoot,
      storageRoot: ciParent,
      directory: lowerDir,
      storageFormat: 'files',
      platform: 'darwin',
    })
    try {
      assert.doesNotThrow(() => filesLowerUpgrade.admitRelease(release, { checkOnly: true }))
      const upgradedLedger = filesLowerUpgrade.openLedger({ fileName: 'dynamic-context.json', ...genericLedgerOptions })
      assert.equal(upgradedLedger.inspect().presence.state, 'READY')
      upgradedLedger.close()
    } finally {
      await filesLowerUpgrade.close()
    }

    // 4. SQLite store opened under `Café` and reopened/co-opened under `CAFE\u0301` shares binding & identity!
    const sqNfc = createOpencodeStorageAdapter({
      projectRoot,
      storageRoot: ciParent,
      directory: nfcCaseDir,
      storageFormat: 'sqlite',
      platform: 'darwin',
    })
    const sqNfd = createOpencodeStorageAdapter({
      projectRoot,
      storageRoot: ciParent,
      directory: nfdUpperDir,
      storageFormat: 'sqlite',
      platform: 'darwin',
    })
    try {
      assert.equal(sqNfd.identity(), sqNfc.identity())
      sqNfc.blobs.writeBytes('k.txt', Buffer.from('same-store'))
      assert.equal(sqNfd.blobs.readText('k.txt'), 'same-store')
    } finally {
      await sqNfd.close()
      await sqNfc.close()
    }
  } finally {
    Object.assign(fs, orig)
    fs.realpathSync.native = origRealNative
  }

  // 5. Distinct case-sensitive APFS sibling directories (`test` vs `TEST` with
  //    different (dev, ino)) MUST remain completely distinct and NEVER cross-alias!
  const csParent = path.join(base, 'cs-apfs')
  const csLower = path.join(csParent, 'test')
  const csUpper = path.join(csParent, 'TEST')
  fs.mkdirSync(csLower, { recursive: true, mode: 0o700 })
  fs.mkdirSync(csUpper, { recursive: true, mode: 0o700 })

  assert.notEqual(storePathKey(csLower, 'darwin'), storePathKey(csUpper, 'darwin'))
  assert.notEqual(
    canonicalDirectoryPathKey(csLower, { platform: 'darwin' }),
    canonicalDirectoryPathKey(csUpper, { platform: 'darwin' }),
  )
  assert.notEqual(
    storageBinding(csParent, csLower, 'darwin'),
    storageBinding(csParent, csUpper, 'darwin'),
  )
  const csPairs = windowsLegacyPathVariants(csParent, csLower, 'darwin')
  assert.equal(csPairs.some(([, d]) => d === csUpper), false, 'CS APFS siblings must NEVER cross-alias')
  assert.equal(
    legacyStorageBindings(csParent, csLower, 'darwin').has(storageBinding(csParent, csUpper, 'darwin')),
    false,
  )
})

// =============================================================================
// 3. [OC R11 #6] `evidence.same()` propagates ESTALE/ETIMEDOUT/EACCES/EPERM/
//    EIO/EBUSY/EMFILE/ENFILE/ENOMEM/EAGAIN/ELOOP instead of returning `false`
// =============================================================================

test('[OC R11 #6] evidence.same() propagates transient OS/FS errors (ESTALE, ETIMEDOUT, EACCES, EPERM, EMFILE, ENOMEM, EAGAIN, ELOOP) in workspace and ledger scopes', async t => {
  const ws = createTempWorkspace(t, 'opencode-r11-6-')
  const wsFile = path.join(ws.projectRoot, 'report.txt')
  fs.writeFileSync(wsFile, 'workspace-report', { mode: 0o600 })

  const filesAdapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(async () => { try { await filesAdapter.close() } catch {} })
  filesAdapter.blobs.writeBytes('note.txt', Buffer.from('ledger-note'))

  const sqliteDir = path.join(ws.storageRoot, 'session-sqlite')
  fs.mkdirSync(sqliteDir, { recursive: true, mode: 0o700 })
  const sqliteAdapter = createOpencodeStorageAdapter({
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: sqliteDir,
    storageFormat: 'sqlite',
  })
  t.after(async () => { try { await sqliteAdapter.close() } catch {} })
  sqliteAdapter.blobs.writeBytes('note.txt', Buffer.from('sqlite-note'))

  // Sanity baseline without error injection
  assert.equal(filesAdapter.evidence.same('workspace', 'report.txt', './report.txt'), true)
  assert.equal(filesAdapter.evidence.same('ledger', 'note.txt', './note.txt'), true)
  assert.equal(sqliteAdapter.evidence.same('ledger', 'note.txt', './note.txt'), true)

  const propagatedCodes = [
    'ESTALE',
    'ETIMEDOUT',
    'EACCES',
    'EPERM',
    'EIO',
    'EBUSY',
    'EMFILE',
    'ENFILE',
    'ENOMEM',
    'EAGAIN',
    'ELOOP',
  ]

  const origLstat = fs.lstatSync
  for (const code of propagatedCodes) {
    // (a) workspace scope: comparing existing ref with itself under injected OS error MUST throw!
    const wsSpy = t.mock.method(fs, 'lstatSync', (p, opts) => {
      if (String(p) === wsFile) {
        throw Object.assign(new Error(`${code}: injected workspace lstat error`), { code })
      }
      return origLstat(p, opts)
    })
    try {
      assert.throws(
        () => filesAdapter.evidence.same('workspace', 'report.txt', 'report.txt'),
        { code },
        `evidence.same('workspace') MUST propagate ${code}, never convert to false`,
      )
    } finally {
      wsSpy.mock.restore()
    }

    // (b) ledger scope (files mode): MUST propagate!
    const ledgerFile = path.join(ws.directory, 'note.txt')
    const filesSpy = t.mock.method(fs, 'lstatSync', (p, opts) => {
      if (String(p) === ledgerFile) {
        throw Object.assign(new Error(`${code}: injected files-ledger lstat error`), { code })
      }
      return origLstat(p, opts)
    })
    try {
      assert.throws(
        () => filesAdapter.evidence.same('ledger', 'note.txt', 'note.txt'),
        { code },
        `evidence.same('ledger' files) MUST propagate ${code}, never convert to false`,
      )
    } finally {
      filesSpy.mock.restore()
    }

    // (c) ledger scope (SQLite mode): MUST propagate!
    const sqliteSpy = t.mock.method(fs, 'lstatSync', (p, opts) => {
      if (String(p) === sqliteDir) {
        throw Object.assign(new Error(`${code}: injected sqlite-ledger lstat error`), { code })
      }
      return origLstat(p, opts)
    })
    try {
      assert.throws(
        () => sqliteAdapter.evidence.same('ledger', 'note.txt', 'note.txt'),
        { code },
        `evidence.same('ledger' sqlite) MUST propagate ${code}, never convert to false`,
      )
    } finally {
      sqliteSpy.mock.restore()
    }
  }

  // Deterministic invalid / denied / non-equivalent paths STILL return `false`!
  assert.equal(filesAdapter.evidence.same('workspace', '../outside.txt', '../outside.txt'), false)
  assert.equal(filesAdapter.evidence.same('ledger', '../outside.txt', '../outside.txt'), false)
  assert.equal(filesAdapter.evidence.same('ledger', 'workflow.sqlite', 'workflow.sqlite'), false)
  assert.equal(filesAdapter.evidence.same('ledger', '', ''), false)
  assert.equal(filesAdapter.evidence.same('ledger', 'bad\0name', 'bad\0name'), false)
  assert.equal(filesAdapter.evidence.same('unknown', 'report.txt', 'report.txt'), false)
  assert.equal(filesAdapter.evidence.same('workspace', 'report.txt', 'other.txt'), false)
  assert.equal(sqliteAdapter.evidence.same('ledger', 'sub/CON', 'sub/CON'), false)
})

// =============================================================================
// 4. [OC R11 #7] `evidence.current('ledger', ref)` returns `{ status: 'MISSING' }`
//    on a never-created read-only ledger (`absent-subfolder/notes.txt`)
// =============================================================================

test('[OC R11 #7] evidence.current("ledger", ref) returns MISSING without ENOENT on never-created read-only ledger while still rejecting escapes, symlinks, and transient OS errors', async t => {
  const base = mkTempDir(t, 'opencode-r11-7-')
  const projectRoot = path.join(base, 'project')
  fs.mkdirSync(projectRoot, { recursive: true, mode: 0o700 })
  const expectedSha = sha256('historical-deliverable')

  // Case A: storageRoot exists, ledger directory does NOT exist yet (NEVER_CREATED)
  const existingStorageRoot = path.join(base, 'storage-a')
  fs.mkdirSync(existingStorageRoot, { recursive: true, mode: 0o700 })
  const absentDirA = path.join(existingStorageRoot, 'never-created-session')
  const hostA = createOpencodeHost({
    projectRoot,
    storageRoot: existingStorageRoot,
    directory: absentDirA,
    storageFormat: 'auto',
    readOnly: true,
  })
  t.after(async () => { try { await hostA.storage.close() } catch {} })

  const refNested = { kind: 'artifact', ref: 'absent-subfolder/notes.txt', sha256: expectedSha }
  const refFlat = { kind: 'artifact', ref: 'notes.txt', sha256: expectedSha }

  assert.deepEqual(hostA.storage.evidence.current('ledger', refNested), {
    ref: 'absent-subfolder/notes.txt',
    acceptedSha256: expectedSha,
    currentSha256: null,
    status: 'MISSING',
  })
  assert.deepEqual(hostA.storage.evidence.current('ledger', refFlat), {
    ref: 'notes.txt',
    acceptedSha256: expectedSha,
    currentSha256: null,
    status: 'MISSING',
  })
  assert.equal(
    hostA.storage.evidence.same('ledger', 'absent-subfolder/notes.txt', './absent-subfolder/notes.txt'),
    true,
  )
  assert.equal(hostA.storage.evidence.same('ledger', 'absent-subfolder/notes.txt', 'other/notes.txt'), false)
  assert.equal(fs.existsSync(absentDirA), false, 'read-only evidence.current MUST NOT create ledger dir')

  // Escapes and reserved paths STILL reject (NEVER return MISSING)!
  assert.throws(
    () => hostA.storage.evidence.current('ledger', { kind: 'artifact', ref: '../outside.txt', sha256: expectedSha }),
    /INVALID_EVIDENCE_PATH/,
  )
  assert.throws(
    () => hostA.storage.evidence.current('ledger', { kind: 'artifact', ref: 'workflow.sqlite', sha256: expectedSha }),
    { code: 'WORKFLOW_STORAGE_RESERVED_PATH' },
  )

  // Transient EIO / EACCES MUST propagate (NEVER return MISSING)!
  const origLstat = fs.lstatSync
  for (const code of ['EIO', 'EACCES']) {
    const spy = t.mock.method(fs, 'lstatSync', (p, opts) => {
      if (String(p) === path.join(absentDirA, 'absent-subfolder')) {
        throw Object.assign(new Error(`${code}: injected`), { code })
      }
      return origLstat(p, opts)
    })
    try {
      assert.throws(() => hostA.storage.evidence.current('ledger', refNested), { code })
    } finally {
      spy.mock.restore()
    }
  }

  // Case B: BOTH storageRoot AND ledger directory do NOT exist yet!
  const absentStorageRoot = path.join(base, 'never-created-storage')
  const absentDirB = path.join(absentStorageRoot, 'workflows', 'session-b')
  const hostB = createOpencodeHost({
    projectRoot,
    storageRoot: absentStorageRoot,
    directory: absentDirB,
    storageFormat: 'files',
    readOnly: true,
  })
  t.after(async () => { try { await hostB.storage.close() } catch {} })

  assert.equal(hostB.storage.evidence.current('ledger', refNested).status, 'MISSING')
  assert.equal(fs.existsSync(absentStorageRoot), false, 'read-only evidence.current MUST NOT create storageRoot')

  // Case C: Symlinked ancestor MUST still fail closed (NEVER return MISSING)!
  if (process.platform !== 'win32') {
    const realTarget = path.join(base, 'real-target')
    fs.mkdirSync(realTarget, { recursive: true, mode: 0o700 })
    const symParent = path.join(existingStorageRoot, 'sym-parent')
    fs.symlinkSync(realTarget, symParent)
    const underSymlink = path.join(symParent, 'never-created-child')
    const adapterSym = createOpencodeStorageAdapter(
      { projectRoot, storageRoot: existingStorageRoot, directory: underSymlink, storageFormat: 'files', readOnly: true },
      { storage: null },
    )
    t.after(async () => { try { await adapterSym.close() } catch {} })
    assert.throws(
      () => adapterSym.evidence.current('ledger', refNested),
      err => ['PROJECT_SYMLINK_REJECTED', 'PROJECT_PATH_TYPE_OR_IDENTITY'].includes(err?.code),
    )
  }
})

// =============================================================================
// 5. [OC R11 #8] Stale-pin cleanup ONLY matches strict RFC 4122 lowercase UUIDv4
// =============================================================================

test('[OC R11 #8] stale-pin cleanup rejects non-UUIDv4 directory IDs (bad version/variant/case) while sweeping valid RFC 4122 lowercase UUIDv4 stale pin dirs', t => {
  if (process.platform === 'win32') return

  const dir = mkTempDir(t, 'opencode-r11-8-')

  const nonUuidV4Dirs = [
    // Exact audit counterexample: version = f, variant = 7
    '.blobs-tx-pins-12345678-1234-f123-7123-123456789abc',
    // UUIDv1 (version = 1, valid variant = 8)
    '.blobs-tx-pins-12345678-1234-1123-8123-123456789abc',
    // Valid version = 4, invalid variant = 7
    '.blobs-tx-pins-12345678-1234-4123-7123-123456789abc',
    // Valid version = 4, invalid variant = c
    '.blobs-tx-pins-12345678-1234-4123-c123-123456789abc',
    // Uppercase hex UUIDv4
    '.blobs-tx-pins-12345678-1234-4123-8123-123456789ABC',
  ]
  for (const name of nonUuidV4Dirs) {
    const full = path.join(dir, name)
    fs.mkdirSync(full, { mode: 0o700 })
    fs.writeFileSync(path.join(full, 'pin-1'), `keep-${name}`, { mode: 0o600 })
  }

  const validUuidV4Dirs = [
    `.blobs-tx-pins-${randomUUID().toLowerCase()}`,
    '.blobs-tx-pins-12345678-1234-4123-8123-123456789abc',
    '.blobs-tx-pins-12345678-1234-4123-9123-123456789abc',
    '.blobs-tx-pins-12345678-1234-4123-a123-123456789abc',
    '.blobs-tx-pins-12345678-1234-4123-b123-123456789abc',
  ]
  for (const name of validUuidV4Dirs) {
    const full = path.join(dir, name)
    fs.mkdirSync(full, { mode: 0o700 })
    fs.writeFileSync(path.join(full, 'pin-1'), `sweep-${name}`, { mode: 0o600 })
  }

  const blobs = createOpencodeBlobStore({ directory: dir, filesMode: true }, null)
  blobs.writeBytes('trigger.txt', Buffer.from('sweep'))

  // Every non-UUIDv4 dir AND its pin-1 MUST remain completely untouched!
  for (const name of nonUuidV4Dirs) {
    const pinFile = path.join(dir, name, 'pin-1')
    assert.equal(fs.existsSync(pinFile), true, `non-UUIDv4 dir ${name}/pin-1 MUST NOT be unlinked`)
    assert.equal(fs.readFileSync(pinFile, 'utf8'), `keep-${name}`)
  }
  // Every valid RFC 4122 lowercase UUIDv4 stale pin dir MUST be swept cleanly!
  for (const name of validUuidV4Dirs) {
    assert.equal(fs.existsSync(path.join(dir, name)), false, `valid UUIDv4 stale dir ${name} MUST be swept`)
  }
})

// =============================================================================
// 6. [Pi R12 #5] `wx` lease `release()` tracks `sentinelRemoved` separately
//    from `fd` closure so retry `release()` after transient EIO succeeds
// =============================================================================

test('[Pi R12 #5] wx lease release() remains retryable after transient EIO reading or unlinking .owner and never blocks reacquisition', t => {
  const dir = mkTempDir(t, 'opencode-pi-r12-5-')
  const lockFile = path.join(dir, '.direct-execution.lock')
  const ownerFile = lockFile + '.owner'

  // Case A: First release() hits transient EIO reading `.owner` inside cleanup()
  const lease1 = acquireFileLease(lockFile, { nativeLock: false })
  assert.equal(lease1.backend, 'wx')
  assert.equal(fs.existsSync(ownerFile), true)

  const origReadFile = fs.readFileSync
  let failOnce = true
  const readSpy = t.mock.method(fs, 'readFileSync', function (target, ...rest) {
    if (failOnce && typeof target === 'number') {
      failOnce = false
      throw Object.assign(new Error('EIO: transient error reading .owner'), { code: 'EIO' })
    }
    return origReadFile.call(this, target, ...rest)
  })
  try {
    assert.throws(() => lease1.release(), { code: 'EIO' })
  } finally {
    readSpy.mock.restore()
  }

  // Sentinel is still on disk right after failed release, so reacquisition is blocked until retry release!
  assert.equal(fs.existsSync(ownerFile), true)
  assert.throws(() => acquireFileLease(lockFile, { nativeLock: false }), { code: 'DIRECT_EXECUTION_LEASE_HELD' })

  // Retry release() MUST re-open `.owner` read-only, verify our token, unlink `.owner`, and succeed!
  lease1.release()
  assert.equal(fs.existsSync(ownerFile), false, 'retry release() MUST remove .owner sentinel')
  // Third release() is a clean idempotent no-op
  lease1.release()

  // Immediate reacquisition MUST succeed!
  const lease2 = acquireFileLease(lockFile, { nativeLock: false })
  try {
    assert.equal(lease2.backend, 'wx')
    lease2.check()
  } finally {
    lease2.release()
  }

  // Case B: First release() hits transient EIO unlinking `.owner`; retry release() unlinks it cleanly!
  const lease3 = acquireFileLease(lockFile, { nativeLock: false })
  const origUnlink = fs.unlinkSync
  let failUnlinkOnce = true
  const unlinkSpy = t.mock.method(fs, 'unlinkSync', function (p, ...rest) {
    if (failUnlinkOnce && String(p) === ownerFile) {
      failUnlinkOnce = false
      throw Object.assign(new Error('EIO: transient error unlinking .owner'), { code: 'EIO' })
    }
    return origUnlink.call(this, p, ...rest)
  })
  try {
    assert.throws(() => lease3.release(), { code: 'EIO' })
  } finally {
    unlinkSpy.mock.restore()
  }
  assert.equal(fs.existsSync(ownerFile), true)
  lease3.release()
  assert.equal(fs.existsSync(ownerFile), false)

  // Case C: If a different owner replaced `.owner` before retry release(), retry release() NEVER unlinks theirs!
  const lease4 = acquireFileLease(lockFile, { nativeLock: false })
  let failReadForCaseC = true
  const readSpyC = t.mock.method(fs, 'readFileSync', function (target, ...rest) {
    if (failReadForCaseC && typeof target === 'number') {
      failReadForCaseC = false
      throw Object.assign(new Error('EIO: transient error reading .owner'), { code: 'EIO' })
    }
    return origReadFile.call(this, target, ...rest)
  })
  try {
    assert.throws(() => lease4.release(), { code: 'EIO' })
  } finally {
    readSpyC.mock.restore()
  }
  const replacementToken = randomUUID()
  const replacementPayload = JSON.stringify({
    host: os.hostname(),
    pid: process.pid,
    token: replacementToken,
    acquiredAt: Date.now(),
    backend: 'wx',
  })
  fs.writeFileSync(ownerFile, replacementPayload, { mode: 0o600 })
  lease4.release()
  assert.equal(fs.existsSync(ownerFile), true, 'retry release() MUST NOT unlink another owner sentinel')
  assert.equal(JSON.parse(fs.readFileSync(ownerFile, 'utf8')).token, replacementToken)
  fs.unlinkSync(ownerFile)
})

// =============================================================================
// 7. [Pi R12 #6] Odd `.blobs-tx.epoch` with live writer -> WORKFLOW_STORAGE_BUSY;
//    `rollback_failed` or no live writer -> WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION
// =============================================================================

test('[Pi R12 #6] files-mode inspect() throws WORKFLOW_STORAGE_BUSY when odd epoch has a confirmed live writer and WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION only on rollback_failed or stranded/dead writer', async t => {
  const ws = createTempWorkspace(t, 'opencode-pi-r12-6-')
  const store = new TrackedGraphStore({
    projectRoot: ws.storageRoot,
    directory: ws.directory,
    fileName: 'dynamic-context.json',
    codec: null,
    validator: genericLedgerOptions.validate,
    updateValidator: genericLedgerOptions.validateUpdate,
  })
  store.compareAndSwap(0, () => ({ revision: 1, tag: 'v1' }))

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

  const epochPath = path.join(ws.directory, '.blobs-tx.epoch')

  // Case A: In-process `other_owner` holds activeFilesBlobsLocks + odd epoch (not rollback_failed)
  //         -> inspect() and recoveryPlan() MUST throw WORKFLOW_STORAGE_BUSY!
  const otherOwner = Symbol('other-writer')
  const heldLease = acquireBlobsTxLease(ws.directory, otherOwner)
  try {
    assert.equal(readBlobsTxEpoch(ws.directory).seq % 2, 1)
    assert.throws(() => store.inspect({ epochWaitMs: 60 }), { code: 'WORKFLOW_STORAGE_BUSY' })
    assert.throws(() => roStore.inspect({ epochWaitMs: 60 }), { code: 'WORKFLOW_STORAGE_BUSY' })
    assert.throws(() => roStore.recoveryPlan(), { code: 'WORKFLOW_STORAGE_BUSY' })
  } finally {
    heldLease.release()
  }
  assert.equal(roStore.inspect().presence.state, 'READY')

  // Case B: Live external child process holds `.blobs-tx.lock` + odd epoch (not rollback_failed)
  //         -> exhausting wait budget throws WORKFLOW_STORAGE_BUSY!
  const storeUrl = new URL('../platform/store.mjs', import.meta.url).href
  const holdChild = spawn(
    process.execPath,
    [
      '--input-type=module',
      '-e',
      `import { acquireBlobsTxLease } from ${JSON.stringify(storeUrl)};
       const lease = acquireBlobsTxLease(process.argv[1], Symbol('child-writer'));
       process.stdout.write('HELD\\n');
       process.stdin.resume();
       process.stdin.once('data', () => { lease.release(); process.exit(0); });`,
      ws.directory,
    ],
    { stdio: ['pipe', 'pipe', 'inherit'] },
  )
  t.after(() => { try { holdChild.kill('SIGKILL') } catch {} })
  await new Promise((resolve, reject) => {
    let out = ''
    holdChild.once('error', reject)
    holdChild.once('exit', code => reject(new Error(`child exited early: ${code}`)))
    holdChild.stdout.on('data', chunk => {
      out += chunk.toString('utf8')
      if (out.includes('HELD')) resolve()
    })
  })
  assert.equal(readBlobsTxEpoch(ws.directory).seq % 2, 1)
  assert.throws(() => roStore.inspect({ epochWaitMs: 80 }), { code: 'WORKFLOW_STORAGE_BUSY' })
  assert.throws(() => store.inspect({ epochWaitMs: 80 }), { code: 'WORKFLOW_STORAGE_BUSY' })

  // Release holdChild cleanly before starting the short-hold child test
  const holdReleaseDone = new Promise(resolve => holdChild.once('exit', resolve))
  holdChild.stdin.write('release\n')
  await holdReleaseDone

  // When a live child holds odd epoch briefly (~60ms) and cleanly advances epoch to even,
  // synchronous inspect() waits cleanly within its budget and returns READY!
  const briefChild = spawn(
    process.execPath,
    [
      '--input-type=module',
      '-e',
      `import { acquireBlobsTxLease } from ${JSON.stringify(storeUrl)};
       const lease = acquireBlobsTxLease(process.argv[1], Symbol('brief-child-writer'));
       process.stdout.write('HELD\\n');
       setTimeout(() => { lease.release(); process.exit(0); }, 60);`,
      ws.directory,
    ],
    { stdio: ['ignore', 'pipe', 'inherit'] },
  )
  t.after(() => { try { briefChild.kill('SIGKILL') } catch {} })
  await new Promise((resolve, reject) => {
    let out = ''
    briefChild.once('error', reject)
    briefChild.once('exit', code => reject(new Error(`briefChild exited early: ${code}`)))
    briefChild.stdout.on('data', chunk => {
      out += chunk.toString('utf8')
      if (out.includes('HELD')) resolve()
    })
  })
  const briefDone = new Promise(resolve => briefChild.once('exit', resolve))
  assert.equal(roStore.inspect({ epochWaitMs: 2000 }).presence.state, 'READY')
  await briefDone

  // Case C: `epoch.state === 'rollback_failed'` MUST throw WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION
  //         even if a live writer holds the lock!
  const heldForRbFail = acquireBlobsTxLease(ws.directory, Symbol('rb-fail-writer'))
  try {
    heldForRbFail.markRollbackFailed()
    assert.equal(readBlobsTxEpoch(ws.directory).state, 'rollback_failed')
    assert.throws(() => roStore.inspect({ epochWaitMs: 60 }), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    assert.throws(() => store.inspect({ epochWaitMs: 60 }), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  } finally {
    heldForRbFail.release({ leaveOdd: true })
  }

  // Case D: Odd epoch (WITHOUT rollback_failed) and NO live writer (both absent `.owner` AND dead child `.owner`)
  //         -> MUST throw WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION!
  fs.writeFileSync(epochPath, JSON.stringify({ seq: 11, txId: 'crashed-no-owner' }) + '\n', { mode: 0o600 })
  assert.throws(() => roStore.inspect({ epochWaitMs: 60 }), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.throws(() => store.inspect({ epochWaitMs: 60 }), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })

  // Also test with a dead child's stale `.blobs-tx.lock.owner` sentinel left on disk!
  const leaseUrl = new URL('../platform/lease.mjs', import.meta.url).href
  const lockPath = path.join(ws.directory, '.blobs-tx.lock')
  execFileSync(process.execPath, [
    '--input-type=module',
    '-e',
    `import { acquireFileLease } from ${JSON.stringify(leaseUrl)};
     acquireFileLease(process.argv[1], { nativeLock: false });
     process.exit(0);`,
    lockPath,
  ])
  assert.equal(fs.existsSync(lockPath + '.owner'), true)
  assert.throws(() => roStore.inspect({ epochWaitMs: 60 }), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
})

// =============================================================================
// 8. [Pi R12 #7] Windows `INVALID_FILE_ATTRIBUTES` / absent directory maps to
//    `ENOENT` (not `ELOOP`) so read-only `inspect()` on `C:\Store\Missing`
//    returns `NEVER_CREATED`
// =============================================================================

test('[Pi R12 #7] Windows reparse/ancestor checks propagate ENOENT on absent directories (never ELOOP) while still rejecting junctions and file ancestors, allowing read-only inspect() on C:\\Store\\Missing to return NEVER_CREATED', t => {
  const FILE_ATTRIBUTE_DIRECTORY = 0x10
  const FILE_ATTRIBUTE_ARCHIVE = 0x20
  const FILE_ATTRIBUTE_REPARSE_POINT = 0x400
  const INVALID_FILE_ATTRIBUTES = 0xffffffff

  const makeMockWinAttrs = table => file => {
    const key = String(file).toLowerCase()
    if (Object.prototype.hasOwnProperty.call(table, key)) return table[key]
    return { bits: INVALID_FILE_ATTRIBUTES, win32: 3 } // ERROR_PATH_NOT_FOUND
  }

  // (a) C:\Store exists (real dir), C:\Store\Missing does NOT exist -> ENOENT (NEVER ELOOP!)
  const missingAttrs = makeMockWinAttrs({
    'c:\\': { bits: FILE_ATTRIBUTE_DIRECTORY | 0x06, win32: null },
    'c:\\store': { bits: FILE_ATTRIBUTE_DIRECTORY, win32: null },
    'c:\\store\\missing': { bits: INVALID_FILE_ATTRIBUTES, win32: 3 },
    'c:\\store\\missing\\.blobs-tx.epoch': { bits: INVALID_FILE_ATTRIBUTES, win32: 3 },
  })
  assert.throws(
    () => assertNoReparse('C:\\Store\\Missing', { platform: 'win32', getFileAttributes: missingAttrs }),
    { code: 'ENOENT' },
  )
  assert.throws(
    () => assertDirectoryChain('C:\\Store\\Missing', { platform: 'win32', getFileAttributes: missingAttrs }),
    { code: 'ENOENT' },
  )
  assert.throws(
    () => openNoFollow('C:\\Store\\Missing\\.blobs-tx.epoch', fs.constants.O_RDONLY, 0o600, {
      platform: 'win32',
      getFileAttributes: missingAttrs,
    }),
    { code: 'ENOENT' },
  )
  assert.deepEqual(
    readBlobsTxEpoch('C:\\Store\\Missing', { platform: 'win32', getFileAttributes: missingAttrs }),
    { present: false, seq: 0, txId: null, state: null, raw: null, dev: null, ino: null },
  )

  // (b) C:\Junction is a Windows junction (0x410), C:\Junction\Missing does NOT exist -> MUST fail closed with ELOOP!
  const junctionAttrs = makeMockWinAttrs({
    'c:\\': { bits: FILE_ATTRIBUTE_DIRECTORY | 0x06, win32: null },
    'c:\\junction': { bits: FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT, win32: null },
    'c:\\junction\\missing': { bits: INVALID_FILE_ATTRIBUTES, win32: 3 },
  })
  assert.throws(
    () => assertDirectoryChain('C:\\Junction\\Missing', { platform: 'win32', getFileAttributes: junctionAttrs }),
    { code: 'ELOOP' },
  )
  assert.throws(
    () => readBlobsTxEpoch('C:\\Junction\\Missing', { platform: 'win32', getFileAttributes: junctionAttrs }),
    { code: 'ELOOP' },
  )

  // (c) C:\Store\RegularFile is a regular file (0x20, NOT dir), C:\Store\RegularFile\Missing -> ENOTDIR!
  const fileAncestorAttrs = makeMockWinAttrs({
    'c:\\': { bits: FILE_ATTRIBUTE_DIRECTORY | 0x06, win32: null },
    'c:\\store': { bits: FILE_ATTRIBUTE_DIRECTORY, win32: null },
    'c:\\store\\regularfile': { bits: FILE_ATTRIBUTE_ARCHIVE, win32: null },
    'c:\\store\\regularfile\\missing': { bits: INVALID_FILE_ATTRIBUTES, win32: 3 },
  })
  assert.throws(
    () => assertDirectoryChain('C:\\Store\\RegularFile\\Missing', { platform: 'win32', getFileAttributes: fileAncestorAttrs }),
    { code: 'ENOTDIR' },
  )
  assert.throws(
    () => readBlobsTxEpoch('C:\\Store\\RegularFile\\Missing', { platform: 'win32', getFileAttributes: fileAncestorAttrs }),
    { code: 'ENOTDIR' },
  )

  // (d) End-to-end read-only TrackedGraphStore.inspect() on simulated `C:\Store\Missing` returns NEVER_CREATED!
  const realBase = mkTempDir(t, 'opencode-pi-r12-7-win-')
  const realStore = path.join(realBase, 'Store')
  fs.mkdirSync(realStore, { recursive: true, mode: 0o700 })

  const origLstat = fs.lstatSync
  const origStat = fs.statSync
  const origReal = fs.realpathSync
  const origRealNative = fs.realpathSync.native
  const origReaddir = fs.readdirSync

  const mapWin = p => {
    if (typeof p !== 'string') return p
    const norm = p.replaceAll('/', '\\')
    if (/^c:\\store$/i.test(norm)) return realStore
    if (/^c:\\store\\/i.test(norm)) return path.join(realStore, ...norm.slice('c:\\store\\'.length).split('\\'))
    return p
  }
  fs.lstatSync = function (p, opts) { return origLstat.call(this, mapWin(p), opts) }
  fs.statSync = function (p, opts) { return origStat.call(this, mapWin(p), opts) }
  fs.realpathSync = function (p, opts) {
    const mapped = mapWin(p)
    const real = origReal.call(this, mapped, opts)
    if (real === realStore) return 'C:\\Store'
    if (real.startsWith(realStore + path.sep)) return 'C:\\Store\\' + real.slice(realStore.length + 1).replaceAll('/', '\\')
    return real
  }
  fs.realpathSync.native = function (p, opts) {
    const mapped = mapWin(p)
    const real = origRealNative.call(this, mapped, opts)
    if (real === realStore) return 'C:\\Store'
    if (real.startsWith(realStore + path.sep)) return 'C:\\Store\\' + real.slice(realStore.length + 1).replaceAll('/', '\\')
    return real
  }
  fs.readdirSync = function (p, opts) { return origReaddir.call(this, mapWin(p), opts) }

  const winRootPath = process.platform === 'win32' ? realStore : 'C:\\Store'
  const winMissingPath = process.platform === 'win32' ? path.win32.join(realStore, 'Missing') : 'C:\\Store\\Missing'
  try {
    const roWinStore = new TrackedGraphStore({
      projectRoot: winRootPath,
      directory: winMissingPath,
      fileName: 'dynamic-context.json',
      platform: 'win32',
      readOnly: true,
      codec: null,
      validator: genericLedgerOptions.validate,
      updateValidator: genericLedgerOptions.validateUpdate,
    })
    assert.equal(roWinStore.inspect().presence.state, 'NEVER_CREATED')
    assert.equal(roWinStore.read(), null)
    assert.equal(fs.existsSync(path.join(realStore, 'Missing')), false)
  } finally {
    fs.lstatSync = origLstat
    fs.statSync = origStat
    fs.realpathSync = origReal
    fs.realpathSync.native = origRealNative
    fs.readdirSync = origReaddir
  }
})
