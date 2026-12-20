// SPDX-License-Identifier: GPL-3.0-only
/**
 * OpenCode Round 9 Codex Astra Max adversarial audit regression suite:
 *   - OC R9 #1:  Read-only SQLite evidence/blobs read strictly through own query_only=1 handle
 *   - OC R9 #2:  Failed `.workflow-format-v1` stamp (EACCES/EIO/ENOSPC) never admits unstamped writable files handle
 *   - OC R9 #3:  Hard-link rollback pins + byte verification defeat inode reuse (`OUTER-B-2`)
 *   - OC R9 #5:  Read-only SQLite open preserves stranded `.restore-*` recovery file
 *   - OC R9 #6:  Read-only `admitRelease(..., { checkOnly: true })` never creates `.workflow-open.lock`
 *   - OC R9 #7:  Read-only `blobs.exists()`/`stat()`/`list()` never creates/unlinks case/Unicode probe files
 *   - OC R9 #8:  Outside-blob-root hard-link rollback restores exact original inode (`nlink === 2`) & fails ODD on EMLINK
 *   - OC R9 #9:  Closed ledger handles, `adapter.blobs`, and `adapter.evidence` lose all authority (`WORKFLOW_STORAGE_CLOSED`)
 *   - OC R9 #10: Darwin NFC/NFD (`Café` vs `Cafe\u0301`) containment accepted via normalization + inode identity
 *   - OC R9 #11: `swapAsciiCase` swaps ASCII only (`Straße.txt` -> `sTRAßE.TXT`, never `SS`) on NTFS
 *   - OC R9 #12: Distinct POSIX directories `finance\weekly` and `finance/weekly` never collide
 *   - Pi R9 #3:  Stale canonical witness (rev 1) never authorizes downgrading valid rev-2 live graph
 *   - Pi R9 #4:  Files-mode `restore()` acquires `.blobs-tx.lock` & checks odd epoch BEFORE any writable `inspect()`
 *   - Pi R9 #5:  Files-mode `restore()` quarantine rollback on post-move sync EIO (or ODD epoch on rollback failure)
 *   - Pi R9 #6:  Windows CS sibling containment (`Jobs` vs `jobs`) in `workspace.mjs`, `artifacts.mjs`, `storage-adapter.mjs`
 *   - Pi R9 #10: Deep directory tree (>260 dirs) hard-link rollback
 *   - Pi R9 #11: Read-only SQLite `openLedger()` never depends on or creates external `.opencode/workflow-witnesses-v1`
 *   - Pi R9 #12: Read-only `openJournal()` reads initialized SQLite/standalone journals without DDL writes & blocks mutations
 *   - Pi R9 #14 & #15: Closed session rejects all writes without reopening; 2 active journals rejecting simultaneously stay retryable
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { installedGraphRelease } from 'unitflow-core/compatibility'

import {
  canonicalDirectoryPathKey,
  isDirectoryCaseInsensitive,
  isDirectoryUnicodeNormalizing,
  pathContains,
  withinWorkspace,
} from '../platform/fs.mjs'
import {
  filesBlobsLockKey,
  readBlobsTxEpoch,
} from '../platform/store.mjs'
import {
  WorkflowDatabase,
} from '../adapter/workflow-database.mjs'
import {
  openWorkflowStorage,
} from '../adapter/workflow-io.mjs'
import { createOpencodeBlobStore } from '../adapter/blob-store.mjs'
import { createOpencodeStorageAdapter } from '../adapter/storage-adapter.mjs'
import { createOpencodeHost } from '../adapter/opencode-host.mjs'
import { createWorkspace, snapshotDirectory } from '../adapter/workspace.mjs'
import { realProjectPath as adapterRealProjectPath } from '../adapter/artifacts.mjs'
import { TrackedGraphStore } from '../adapter/graph-presence.mjs'
import { createSessionPorts } from '../adapter/session-adapter.mjs'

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


function sha256(data) {
  return createHash('sha256').update(data).digest('hex')
}

function mkTempDir(t, prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix))
  t.after(() => __ufWinSafeRm(dir))
  return fs.realpathSync(dir)
}

function createTempWorkspace(t, prefix) {
  const root = mkTempDir(t, prefix)
  const projectRoot = path.join(root, 'project')
  const storageRoot = path.join(root, 'storage')
  const directory = path.join(storageRoot, 'wf-store')
  fs.mkdirSync(projectRoot, { recursive: true, mode: 0o700 })
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 })
  return { root, projectRoot, storageRoot, directory }
}

const genericLedgerOptions = {
  codec: null,
  validate(doc) {
    if (!doc || typeof doc !== 'object' || !Number.isSafeInteger(doc.revision) || doc.revision < 1) {
      throw Object.assign(new Error('INVALID_DOC'), { code: 'INVALID_DOC' })
    }
  },
  validateUpdate(before, after) {
    if (after.revision !== (before?.revision ?? 0) + 1) {
      throw Object.assign(new Error('INVALID_DOC_REVISION'), { code: 'INVALID_DOC_REVISION' })
    }
  },
}

// =============================================================================
// 1. [OC R9 #1] Read-only SQLite evidence/blobs read through own query_only=1 handle
// =============================================================================

test('[OC R9 #1] read-only SQLite evidence & blobs never see uncommitted writer tx and still read after writer closes', async t => {
  const ws = createTempWorkspace(t, 'opencode-r9-1-')
  const writer = createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  const reader = createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite', readOnly: true })
  t.after(async () => {
    try { await reader.close() } catch {}
    try { await writer.close() } catch {}
  })

  writer.blobs.writeBytes('evidence/a.txt', Buffer.from('v1-committed'))
  const v1Sha = sha256('v1-committed')
  const v2Sha = sha256('v2-uncommitted')
  const bSha = sha256('b-uncommitted')

  // Inside writer's uncommitted transaction, read-only adapter MUST see ONLY v1!
  writer._storage.db.transaction(() => {
    writer.blobs.writeBytes('evidence/a.txt', Buffer.from('v2-uncommitted'))
    writer.blobs.writeBytes('evidence/b.txt', Buffer.from('b-uncommitted'))

    // Writer sees its own uncommitted writes
    assert.equal(writer.evidence.readText('ledger', { ref: 'evidence/a.txt' }), 'v2-uncommitted')
    assert.equal(writer.evidence.readText('ledger', { ref: 'evidence/b.txt' }), 'b-uncommitted')

    // Read-only adapter MUST isolate via its own query_only=1 handle
    assert.equal(reader.evidence.readText('ledger', { ref: 'evidence/a.txt' }), 'v1-committed')
    assert.equal(reader.evidence.verify('ledger', { ref: 'evidence/a.txt', sha256: v1Sha }).sha256, v1Sha)
    assert.equal(reader.evidence.current('ledger', { ref: 'evidence/a.txt', sha256: v1Sha }).status, 'UNCHANGED')
    assert.equal(reader.evidence.current('ledger', { ref: 'evidence/b.txt', sha256: bSha }).status, 'MISSING')
    assert.throws(() => reader.evidence.readText('ledger', { ref: 'evidence/b.txt' }), { code: 'ENOENT' })
    assert.equal(reader.blobs.exists('evidence/b.txt'), false)
    assert.deepEqual(reader.blobs.list('evidence'), ['a.txt'])
  })

  // Writer committed; now CLOSE writer completely so global `instances` has NO entry!
  await writer.close()

  // Standalone read-only adapter MUST still read committed SQLite evidence via its own db!
  assert.equal(reader.evidence.readText('ledger', { ref: 'evidence/a.txt' }), 'v2-uncommitted')
  assert.equal(reader.evidence.readText('ledger', { ref: 'evidence/b.txt' }), 'b-uncommitted')
  assert.equal(reader.evidence.verify('ledger', { ref: 'evidence/a.txt', sha256: v2Sha }).sha256, v2Sha)
  assert.equal(reader.evidence.current('ledger', { ref: 'evidence/a.txt', sha256: v2Sha }).status, 'UNCHANGED')
  assert.equal(reader.evidence.current('ledger', { ref: 'evidence/b.txt', sha256: bSha }).status, 'UNCHANGED')
  assert.equal(reader.evidence.same('ledger', 'evidence/a.txt', './evidence/a.txt'), true)
  assert.equal(reader.blobs.exists('evidence/b.txt'), true)
  assert.deepEqual(reader.blobs.list('evidence'), ['a.txt', 'b.txt'])
})

// =============================================================================
// 2. [OC R9 #2] Failed `.workflow-format-v1` stamp never admits writable files handle
// =============================================================================

test('[OC R9 #2] EACCES/EIO/ENOSPC while stamping .workflow-format-v1 propagates instead of admitting an unstamped writable files handle', t => {
  for (const errCode of ['EACCES', 'EIO', 'ENOSPC']) {
    for (const fmt of ['auto', 'files']) {
      const ws = createTempWorkspace(t, `opencode-r9-2-${errCode}-${fmt}-`)
      // Sole legacy signal: `.transaction-graph.lock` (no `.workflow-format-v1`)
      fs.writeFileSync(path.join(ws.directory, '.transaction-graph.lock'), '', { mode: 0o600 })

      const origOpen = fs.openSync
      let injected = false
      const spyOpen = t.mock.method(fs, 'openSync', (p, flags, mode) => {
        if (path.basename(String(p)).startsWith('.workflow-format-')) {
          injected = true
          throw Object.assign(new Error(`${errCode}: cannot stamp .workflow-format-v1`), { code: errCode })
        }
        return origOpen(p, flags, mode)
      })
      try {
        assert.throws(
          () => openWorkflowStorage({ ...ws, storageFormat: fmt }),
          { code: errCode },
          `writable ${fmt} open MUST propagate ${errCode} when .workflow-format-v1 stamp fails`,
        )
      } finally {
        spyOpen.mock.restore()
      }
      assert.equal(injected, true)
      assert.equal(fs.existsSync(path.join(ws.directory, '.workflow-format-v1')), false)
    }
  }

  // Also verify readOnly: true succeeds cleanly on the same legacy directory without stamping
  const wsRo = createTempWorkspace(t, 'opencode-r9-2-ro-')
  fs.writeFileSync(path.join(wsRo.directory, '.transaction-graph.lock'), '', { mode: 0o600 })
  assert.equal(openWorkflowStorage({ ...wsRo, storageFormat: 'auto', readOnly: true }), null)
  assert.equal(fs.existsSync(path.join(wsRo.directory, '.workflow-format-v1')), false)
})

// =============================================================================
// 3. [OC R9 #3 & #8 & Pi R9 #10] Hard-link pins: inode reuse, outside-root links,
//    EMLINK fail-closed ODD epoch, and >260 deep directory trees
// =============================================================================

test('[OC R9 #3] nested hard-link rollback defeats inode reuse (OUTER-B-2) via hard-link pins AND byte-verified fallback', t => {
  if (process.platform === 'win32') return

  // (a) Real POSIX Hard-Link Pin across nested tx() + outer overwrite of b.txt -> OUTER-B-2
  const dir1 = mkTempDir(t, 'opencode-r9-3-pin-')
  const blobs1 = createOpencodeBlobStore({ directory: dir1 }, null)
  const pA1 = path.join(dir1, 'a.txt')
  const pB1 = path.join(dir1, 'b.txt')
  fs.writeFileSync(pA1, 'v0', { mode: 0o600 })
  fs.linkSync(pA1, pB1)
  const origStat1 = fs.lstatSync(pA1, { bigint: true })
  assert.equal(origStat1.nlink, 2n)

  assert.throws(() => {
    blobs1.tx(() => {
      blobs1.writeBytes('a.txt', Buffer.from('OUTER-A'))
      // Pin dir must stay completely hidden from blobs.list() and reserved from public access!
      assert.deepEqual(blobs1.list(''), ['a.txt', 'b.txt'])
      const pinDirs = fs.readdirSync(dir1).filter(n => n.startsWith('.blobs-tx-pins-'))
      assert.equal(pinDirs.length, 1, 'hard-link pin directory must exist while tx is active')
      assert.throws(() => blobs1.exists(pinDirs[0]), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      assert.throws(() => blobs1.readBytes(`${pinDirs[0]}/pin-1`), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })

      assert.throws(() => {
        blobs1.tx(() => {
          blobs1.writeBytes('b.txt', Buffer.from('INNER-B'))
          throw new Error('ABORT_INNER')
        })
      }, /ABORT_INNER/)
      assert.equal(blobs1.readText('b.txt'), 'v0')

      // Outer now writes OUTER-B-2 before aborting!
      blobs1.writeBytes('b.txt', Buffer.from('OUTER-B-2'))
      throw new Error('ABORT_OUTER')
    })
  }, /ABORT_OUTER/)

  assert.equal(blobs1.readText('a.txt'), 'v0')
  assert.equal(blobs1.readText('b.txt'), 'v0')
  const afterA1 = fs.lstatSync(pA1, { bigint: true })
  const afterB1 = fs.lstatSync(pB1, { bigint: true })
  assert.equal(afterA1.ino, origStat1.ino, 'a.txt MUST restore exact original inode via hard-link pin')
  assert.equal(afterB1.ino, origStat1.ino, 'b.txt MUST restore exact original inode via hard-link pin')
  assert.equal(afterA1.nlink, 2n)
  assert.equal(fs.readdirSync(dir1).filter(n => n.startsWith('.blobs-tx-pins-')).length, 0, 'pin dir must be cleaned up')
  assert.equal(readBlobsTxEpoch(dir1).seq % 2, 0)

  // (b) Defense-in-depth under mocked inode-reusing FS + EMLINK pin failure:
  //     Even when pinning fails with EMLINK AND b.txt ('OUTER-B-2') recycles `origIno`,
  //     rollback MUST NEVER restore 'OUTER-B-2'!
  const dir2 = mkTempDir(t, 'opencode-r9-3-reuse-')
  const blobs2 = createOpencodeBlobStore({ directory: dir2 }, null)
  const pA2 = path.join(dir2, 'a.txt')
  const pB2 = path.join(dir2, 'b.txt')
  fs.writeFileSync(pA2, 'v0', { mode: 0o600 })
  fs.linkSync(pA2, pB2)
  const origStat2 = fs.lstatSync(pA2, { bigint: true })

  const origLink = fs.linkSync
  const origLstat = fs.lstatSync
  let spoofRecycledIno = false
  const spyLink = t.mock.method(fs, 'linkSync', (src, dst) => {
    if (String(dst).includes('.blobs-tx-pins-')) {
      throw Object.assign(new Error('EMLINK: too many links for pin'), { code: 'EMLINK' })
    }
    return origLink(src, dst)
  })
  const spyLstat = t.mock.method(fs, 'lstatSync', (p, opts) => {
    const st = origLstat(p, opts)
    if (spoofRecycledIno && st && path.resolve(String(p)) === path.resolve(pB2) && opts?.bigint) {
      return Object.assign(Object.create(Object.getPrototypeOf(st)), st, {
        dev: origStat2.dev,
        ino: origStat2.ino,
      })
    }
    return st
  })
  try {
    assert.throws(() => {
      blobs2.tx(() => {
        blobs2.writeBytes('a.txt', Buffer.from('OUTER-A'))
        assert.throws(() => {
          blobs2.tx(() => {
            blobs2.writeBytes('b.txt', Buffer.from('INNER-B'))
            throw new Error('ABORT_INNER_2')
          })
        }, /ABORT_INNER_2/)
        blobs2.writeBytes('b.txt', Buffer.from('OUTER-B-2'))
        // Simulate OS recycling `origStat2.ino` onto b.txt ('OUTER-B-2')!
        spoofRecycledIno = true
        throw new Error('ABORT_OUTER_2')
      })
    }, /ABORT_OUTER_2/)
  } finally {
    spyLstat.mock.restore()
    spyLink.mock.restore()
  }

  assert.equal(fs.readFileSync(pA2, 'utf8'), 'v0', 'a.txt MUST NEVER restore OUTER-B-2 on inode reuse')
  assert.equal(fs.readFileSync(pB2, 'utf8'), 'v0', 'b.txt MUST NEVER restore OUTER-B-2 on inode reuse')
  const finA2 = fs.lstatSync(pA2, { bigint: true })
  const finB2 = fs.lstatSync(pB2, { bigint: true })
  assert.equal(finA2.ino, finB2.ino)
  assert.equal(finA2.nlink, 2n)
  assert.equal(readBlobsTxEpoch(dir2).seq % 2, 0)
})

test('[OC R9 #8 & Pi R9 #10] outside-blob-root hard-link rollback restores exact inode (nlink===2), deep >260 dir trees work, and EMLINK+outside fails ODD epoch', t => {
  if (process.platform === 'win32') return

  // (a) Outside-blob-root surviving sibling: overwrite AND delete abort restore exact original inode (nlink === 2)
  const parent = mkTempDir(t, 'opencode-r9-8-')
  const outsideDir = path.join(parent, 'outside')
  const blobDir = path.join(parent, 'blobs')
  fs.mkdirSync(outsideDir, { recursive: true, mode: 0o700 })
  fs.mkdirSync(blobDir, { recursive: true, mode: 0o700 })
  const outsideFile = path.join(outsideDir, 'sibling.txt')
  const insideFile = path.join(blobDir, 'linked.txt')
  fs.writeFileSync(outsideFile, 'shared-outside-v0', { mode: 0o600 })
  fs.linkSync(outsideFile, insideFile)
  const origOutside = fs.lstatSync(outsideFile, { bigint: true })
  assert.equal(origOutside.nlink, 2n)

  const blobs = createOpencodeBlobStore({ directory: blobDir }, null)

  // Overwrite + abort
  assert.throws(() => {
    blobs.tx(() => {
      blobs.writeBytes('linked.txt', Buffer.from('mutated'))
      throw new Error('ABORT_OUTSIDE_OVERWRITE')
    })
  }, /ABORT_OUTSIDE_OVERWRITE/)

  assert.equal(fs.readFileSync(insideFile, 'utf8'), 'shared-outside-v0')
  assert.equal(fs.lstatSync(insideFile, { bigint: true }).ino, origOutside.ino)
  assert.equal(fs.lstatSync(insideFile, { bigint: true }).nlink, 2n)
  assert.equal(fs.lstatSync(outsideFile, { bigint: true }).nlink, 2n)
  assert.equal(fs.readdirSync(blobDir).filter(n => n.startsWith('.blobs-tx-pins-')).length, 0)
  assert.equal(readBlobsTxEpoch(blobDir).seq % 2, 0)

  // Delete + abort
  assert.throws(() => {
    blobs.tx(() => {
      blobs.delete('linked.txt')
      throw new Error('ABORT_OUTSIDE_DELETE')
    })
  }, /ABORT_OUTSIDE_DELETE/)

  assert.equal(fs.readFileSync(insideFile, 'utf8'), 'shared-outside-v0')
  assert.equal(fs.lstatSync(insideFile, { bigint: true }).ino, origOutside.ino)
  assert.equal(fs.lstatSync(insideFile, { bigint: true }).nlink, 2n)
  assert.equal(fs.readdirSync(blobDir).filter(n => n.startsWith('.blobs-tx-pins-')).length, 0)

  // Clean commit removes pin dir and drops outside sibling to nlink === 1n
  blobs.tx(() => {
    blobs.writeBytes('linked.txt', Buffer.from('committed-new'))
  })
  assert.equal(blobs.readText('linked.txt'), 'committed-new')
  assert.equal(fs.readFileSync(outsideFile, 'utf8'), 'shared-outside-v0')
  assert.equal(fs.lstatSync(outsideFile, { bigint: true }).nlink, 1n)
  assert.equal(fs.readdirSync(blobDir).filter(n => n.startsWith('.blobs-tx-pins-')).length, 0)

  // (b) EMLINK pin failure + outside-root sibling MUST fail rollback and keep `.blobs-tx.epoch` ODD (never silently detach!)
  const emlinkInside = path.join(blobDir, 'emlink-target.txt')
  fs.linkSync(outsideFile, emlinkInside)
  assert.equal(fs.lstatSync(emlinkInside, { bigint: true }).nlink, 2n)
  const origLink = fs.linkSync
  const spyLink = t.mock.method(fs, 'linkSync', (src, dst) => {
    if (String(dst).includes('.blobs-tx-pins-')) {
      throw Object.assign(new Error('EMLINK'), { code: 'EMLINK' })
    }
    return origLink(src, dst)
  })
  try {
    assert.throws(() => {
      blobs.tx(() => {
        blobs.writeBytes('emlink-target.txt', Buffer.from('detached-attempt'))
        throw new Error('ABORT_EMLINK_OUTSIDE')
      })
    }, err => (
      err instanceof AggregateError
      && err.errors.some(e => e?.message === 'ABORT_EMLINK_OUTSIDE')
      && err.errors.some(e => e?.code === 'WORKFLOW_STORAGE_HARDLINK_ROLLBACK_UNAVAILABLE')
    ))
  } finally {
    spyLink.mock.restore()
  }
  const ep = readBlobsTxEpoch(blobDir)
  assert.equal(ep.seq % 2, 1, 'failed outside hard-link rollback MUST leave epoch ODD')
  assert.equal(ep.state, 'rollback_failed')

  // (c) Pi R9 #10: Deep directory tree (>260 dirs deep) restores hard link cleanly (even under EMLINK fallback scan!)
  const deepRoot = mkTempDir(t, 'opencode-pi-r9-10-deep-')
  const deepBlobs = createOpencodeBlobStore({ directory: deepRoot }, null)
  // Create 270 sibling subdirectories (exceeding any 256-dir cap) with target in the last one
  let lastSub = null
  for (let i = 0; i < 270; i++) {
    const sub = path.join(deepRoot, `d-${String(i).padStart(3, '0')}`)
    fs.mkdirSync(sub, { mode: 0o700 })
    lastSub = sub
  }
  const topFile = path.join(deepRoot, 'top.txt')
  const farSibling = path.join(lastSub, 'far-sibling.txt')
  fs.writeFileSync(topFile, 'deep-v0', { mode: 0o600 })
  fs.linkSync(topFile, farSibling)
  const deepOrig = fs.lstatSync(topFile, { bigint: true })

  const spyLinkDeep = t.mock.method(fs, 'linkSync', (src, dst) => {
    if (String(dst).includes('.blobs-tx-pins-')) {
      throw Object.assign(new Error('EMLINK'), { code: 'EMLINK' })
    }
    return origLink(src, dst)
  })
  try {
    assert.throws(() => {
      deepBlobs.tx(() => {
        deepBlobs.writeBytes('top.txt', Buffer.from('mutated-deep'))
        throw new Error('ABORT_DEEP')
      })
    }, /ABORT_DEEP/)
  } finally {
    spyLinkDeep.mock.restore()
  }
  assert.equal(fs.readFileSync(topFile, 'utf8'), 'deep-v0')
  assert.equal(fs.lstatSync(topFile, { bigint: true }).ino, deepOrig.ino)
  assert.equal(fs.lstatSync(topFile, { bigint: true }).nlink, 2n)
  assert.equal(readBlobsTxEpoch(deepRoot).seq % 2, 0)
})

// =============================================================================
// 4. [OC R9 #5] Read-only SQLite open preserves `.restore-*` recovery file
// =============================================================================

test('[OC R9 #5] read-only SQLite open skips .restore-* reconciliation and preserves .restore-* untouched while still rejecting unrelated hard links', async t => {
  if (process.platform === 'win32') return
  const ws = createTempWorkspace(t, 'opencode-r9-5-')
  const writer = createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  writer.blobs.writeBytes('doc.txt', Buffer.from('sqlite-payload'))
  await writer.close()

  const dbPath = path.join(ws.directory, 'workflow.sqlite')
  const restoreLink = path.join(ws.directory, '.restore-stranded-keep')
  fs.linkSync(dbPath, restoreLink)
  assert.equal(fs.lstatSync(dbPath, { bigint: true }).nlink, 2n)

  const origUnlink = fs.unlinkSync
  const unlinked = []
  const spyUnlink = t.mock.method(fs, 'unlinkSync', p => {
    unlinked.push(String(p))
    return origUnlink(p)
  })
  let roAdapter = null
  try {
    roAdapter = createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite', readOnly: true })
    assert.equal(roAdapter.blobs.readText('doc.txt'), 'sqlite-payload')
    roAdapter._storage.db.check()
    assert.deepEqual(unlinked, [], 'read-only SQLite open MUST NOT unlink any file')
    assert.equal(fs.existsSync(restoreLink), true, '.restore-* recovery file MUST remain untouched')
    assert.equal(fs.lstatSync(dbPath, { bigint: true }).nlink, 2n)
  } finally {
    spyUnlink.mock.restore()
    if (roAdapter) await roAdapter.close()
  }

  // Security control: an unrelated external hard link STILL fails closed on read-only open!
  const evilLink = path.join(ws.directory, 'evil-hardlink')
  fs.linkSync(dbPath, evilLink)
  try {
    assert.throws(
      () => createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite', readOnly: true }),
      { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' },
    )
    assert.equal(fs.existsSync(restoreLink), true)
    assert.equal(fs.existsSync(evilLink), true)
  } finally {
    fs.unlinkSync(evilLink)
  }

  // Writable open STILL heals stranded `.restore-*` -> nlink === 1n cleanly!
  const healed = createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  try {
    assert.equal(fs.existsSync(restoreLink), false)
    assert.equal(fs.lstatSync(dbPath, { bigint: true }).nlink, 1n)
    assert.equal(healed.blobs.readText('doc.txt'), 'sqlite-payload')
  } finally {
    await healed.close()
  }
})

// =============================================================================
// 5. [OC R9 #6 & #7] Read-only admitRelease(checkOnly) & blobs.exists() perform
//    ZERO file creations or unlinks on disk
// =============================================================================

test('[OC R9 #6 & #7] read-only admitRelease({ checkOnly: true }) and blobs.exists()/stat()/list() perform zero O_CREAT or unlinkSync on disk', async t => {
  const ws = createTempWorkspace(t, 'opencode-r9-6-7-')
  const roFiles = createOpencodeStorageAdapter({
    ...ws,
    storageFormat: 'files',
    readOnly: true,
  })
  t.after(() => roFiles.close())

  const origOpen = fs.openSync
  const origUnlink = fs.unlinkSync
  const origMkdir = fs.mkdirSync
  const writeOps = []
  const spyOpen = t.mock.method(fs, 'openSync', (p, flags, mode) => {
    const isCreate = (typeof flags === 'number' && Boolean(flags & fs.constants.O_CREAT))
      || (typeof flags === 'string' && /[wa+]/.test(flags))
    if (isCreate) writeOps.push(`open:${p}`)
    return origOpen(p, flags, mode)
  })
  const spyUnlink = t.mock.method(fs, 'unlinkSync', p => {
    writeOps.push(`unlink:${p}`)
    return origUnlink(p)
  })
  const spyMkdir = t.mock.method(fs, 'mkdirSync', (p, opts) => {
    writeOps.push(`mkdir:${p}`)
    return origMkdir(p, opts)
  })

  try {
    const installed = installedGraphRelease()
    assert.equal(roFiles.admitRelease(installed, { checkOnly: true }), undefined)
    assert.equal(roFiles.blobs.exists('nonexistent.txt'), false)
    assert.equal(roFiles.blobs.stat('nonexistent.txt'), null)
    assert.deepEqual(roFiles.blobs.list(''), [])
    assert.equal(roFiles.evidence.current('ledger', { ref: 'nonexistent.txt', sha256: 'a'.repeat(64) }).status, 'MISSING')
    isDirectoryCaseInsensitive(ws.directory, { readOnly: true })
    isDirectoryUnicodeNormalizing(ws.directory, 'Caf\u00e9', { readOnly: true })
  } finally {
    spyOpen.mock.restore()
    spyUnlink.mock.restore()
    spyMkdir.mock.restore()
  }

  assert.deepEqual(writeOps, [], 'read-only checkOnly/exists/stat/list MUST perform ZERO file creates/unlinks/mkdirs')
  assert.deepEqual(fs.readdirSync(ws.directory), [], 'store directory MUST stay completely empty (no .workflow-open.lock or probe files)')

  // Verify checkOnly on a frozen files store still rejects plugin downgrades without creating .workflow-open.lock!
  const wsFrozen = createTempWorkspace(t, 'opencode-r9-6-frozen-')
  const rwFiles = createOpencodeStorageAdapter({ ...wsFrozen, storageFormat: 'files' })
  const baseRel = installedGraphRelease()
  const higherRel = {
    ...baseRel,
    pluginVersions: Object.fromEntries(Object.keys(baseRel.pluginVersions).map(k => [k, '99.0.0'])),
  }
  const lowerRel = {
    ...baseRel,
    pluginVersions: Object.fromEntries(Object.keys(baseRel.pluginVersions).map(k => [k, '0.0.1'])),
  }
  rwFiles.admitRelease(higherRel)
  await rwFiles.close()
  try { fs.unlinkSync(path.join(wsFrozen.directory, '.workflow-open.lock')) } catch {}

  const roFrozen = createOpencodeStorageAdapter({ ...wsFrozen, storageFormat: 'files', readOnly: true })
  try {
    assert.throws(
      () => roFrozen.admitRelease(lowerRel, { checkOnly: true }),
      { code: 'WORKFLOW_PLUGIN_DOWNGRADE' },
    )
    assert.equal(fs.existsSync(path.join(wsFrozen.directory, '.workflow-open.lock')), false)
  } finally {
    await roFrozen.close()
  }
})

// =============================================================================
// 6. [OC R9 #9] Closed ledgers, adapter.blobs, and adapter.evidence lose authority
// =============================================================================

test('[OC R9 #9] files-mode and sqlite-mode ledger handles, adapter.blobs, and adapter.evidence throw WORKFLOW_STORAGE_CLOSED after close()', async t => {
  for (const mode of ['files', 'sqlite']) {
    const ws = createTempWorkspace(t, `opencode-r9-9-${mode}-`)
    const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: mode })
    adapter.blobs.writeBytes('doc.txt', Buffer.from('initial'))
    const docSha = sha256('initial')

    const ledger1 = adapter.openLedger({ ...genericLedgerOptions, fileName: 'ledger-one.json' })
    const ledger2 = adapter.openLedger({ ...genericLedgerOptions, fileName: 'ledger-two.json' })
    ledger1.compareAndSwap(0, () => ({ revision: 1, tag: 'one' }))
    ledger2.compareAndSwap(0, () => ({ revision: 1, tag: 'two' }))

    // Closing ledger1 individually revokes ALL operations on ledger1 while ledger2 remains open!
    ledger1.close()
    assert.throws(() => ledger1.read(), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => ledger1.inspect(), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => ledger1.recoveryPlan(), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => ledger1.compareAndSwap(1, () => ({ revision: 2 })), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => ledger1.compareAndSwapPrepared(1, () => ({ revision: 2 }), () => {}), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => ledger1.restore('a'.repeat(64)), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.equal(ledger2.read().tag, 'two')

    // Closing adapter revokes ledger2, adapter.blobs, adapter.evidence, and adapter lifecycle methods!
    await adapter.close()

    assert.throws(() => ledger2.read(), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => ledger2.inspect(), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => ledger2.recoveryPlan(), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => ledger2.compareAndSwap(1, () => ({ revision: 2, tag: 'post-close' })), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => ledger2.compareAndSwapPrepared(1, () => ({ revision: 2 }), () => {}), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => ledger2.restore('a'.repeat(64)), { code: 'WORKFLOW_STORAGE_CLOSED' })

    assert.throws(() => adapter.blobs.writeBytes('post.txt', Buffer.from('nope')), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.blobs.writeJson('post.json', { ok: false }), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.blobs.delete('doc.txt'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.blobs.tx(() => {}), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.blobs.readBytes('doc.txt'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.blobs.readText('doc.txt'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.blobs.exists('doc.txt'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.blobs.stat('doc.txt'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.blobs.list(''), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.blobs.usageBytes(''), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.blobs.refFor('doc.txt'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.blobs.keyFromRef('doc.txt'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.blobs.withReadIsolation(() => true), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.blobs.generation(), { code: 'WORKFLOW_STORAGE_CLOSED' })

    assert.throws(() => adapter.evidence.verify('ledger', { ref: 'doc.txt', sha256: docSha }), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.evidence.current('ledger', { ref: 'doc.txt', sha256: docSha }), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.evidence.same('ledger', 'doc.txt', 'doc.txt'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.evidence.readText('ledger', { ref: 'doc.txt' }), { code: 'WORKFLOW_STORAGE_CLOSED' })

    assert.throws(() => adapter.hasFrozenRelease(), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.admitRelease({ compatibilityEpoch: 1, pluginVersions: {} }, { checkOnly: true }), { code: 'WORKFLOW_STORAGE_CLOSED' })
    await assert.rejects(() => adapter.backupAtBoundary('close'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    await assert.rejects(() => adapter.flushBackup(), { code: 'WORKFLOW_STORAGE_CLOSED' })

    // Verify rejected post-close writes left state untouched!
    const reopened = createOpencodeStorageAdapter({ ...ws, storageFormat: mode, readOnly: true })
    try {
      assert.equal(reopened.blobs.readText('doc.txt'), 'initial')
      assert.equal(reopened.blobs.exists('post.txt'), false)
      const checkL2 = reopened.openLedger({ ...genericLedgerOptions, fileName: 'ledger-two.json' })
      assert.equal(checkL2.read().revision, 1)
    } finally {
      await reopened.close()
    }
  }
})

// =============================================================================
// 7. [OC R9 #10 & Pi R9 #6] Darwin NFC/NFD containment & Windows CS siblings
// =============================================================================

test('[OC R9 #10 & Pi R9 #6] darwin NFC/NFD containment accepts same-inode Café/Cafe\\u0301 and workspace/artifacts reject Windows CS siblings', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem, POSIX umask, or uninitialized koffi mock (covered on ubuntu-latest & macos-latest)' : false }, async t => {
  // (a) OC R9 #10: Darwin NFC vs NFD resolving to same APFS/HFS+ directory inode
  const nfcDir = '/Volumes/Data/Caf\u00e9'
  const nfdDir = '/Volumes/Data/Cafe\u0301'
  const nfdLowerDir = '/Volumes/Data/cafe\u0301'
  const mkStat = ino => ({
    dev: 9n,
    ino,
    isDirectory: () => true,
    isFile: () => false,
    isSymbolicLink: () => false,
  })
  const origLstat = fs.lstatSync
  const origStat = fs.statSync
  const spyL = t.mock.method(fs, 'lstatSync', (p, opts) => {
    const s = String(p)
    if (s === nfcDir || s === nfdDir) return mkStat(555n)
    if (s === nfdLowerDir) return mkStat(666n) // Case-sensitive APFS distinct lowercase sibling
    return origLstat(p, opts)
  })
  const spyS = t.mock.method(fs, 'statSync', (p, opts) => {
    const s = String(p)
    if (s === nfcDir || s === nfdDir) return mkStat(555n)
    if (s === nfdLowerDir) return mkStat(666n)
    return origStat(p, opts)
  })
  try {
    assert.equal(pathContains(nfcDir, `${nfdDir}/report.txt`, 'darwin'), true)
    assert.equal(withinWorkspace(nfcDir, `${nfdDir}/report.txt`, 'darwin'), true)
    assert.equal(pathContains(nfdDir, `${nfcDir}/report.txt`, 'darwin'), true)
    assert.equal(withinWorkspace(nfdDir, `${nfcDir}/report.txt`, 'darwin'), true)

    // Case-sensitive APFS sibling (`Café` vs `cafe\u0301` with distinct inodes) MUST remain false!
    assert.equal(pathContains(nfcDir, `${nfdLowerDir}/report.txt`, 'darwin'), false)
    assert.equal(withinWorkspace(nfcDir, `${nfdLowerDir}/report.txt`, 'darwin'), false)

    // NTFS (win32) keeps NFC & NFD distinct when they are separate entries!
    assert.equal(pathContains('C:\\Data\\Caf\u00e9', 'C:\\Data\\Cafe\u0301\\report.txt', 'win32'), false)
  } finally {
    spyL.mock.restore()
    spyS.mock.restore()
  }

  // (b) Pi R9 #6: workspace.mjs & artifacts.mjs reject Windows CS sibling `Jobs` vs `jobs`
  const base = mkTempDir(t, 'opencode-pi-r9-6-')
  const jobsUpper = path.join(base, 'Jobs')
  const jobsLower = path.join(base, 'jobs')
  fs.mkdirSync(jobsUpper, { recursive: true, mode: 0o700 })
  fs.mkdirSync(jobsLower, { recursive: true, mode: 0o700 })
  fs.writeFileSync(path.join(jobsUpper, 'ok.txt'), 'allowed')
  fs.writeFileSync(path.join(jobsLower, 'secret.txt'), 'forbidden')

  const wsObj = createWorkspace({ projectRoot: jobsUpper, platform: 'win32' })
  assert.equal(wsObj.readTextPage('ok.txt').text, 'allowed')
  assert.throws(
    () => wsObj.resolvePublicPath(path.join(jobsLower, 'secret.txt')),
    { code: 'WORKSPACE_PATH_OUTSIDE_PROJECT' },
  )
  assert.throws(
    () => wsObj.readTextPage('../jobs/secret.txt'),
    { code: 'WORKSPACE_PATH_OUTSIDE_PROJECT' },
  )
  assert.throws(
    () => snapshotDirectory({ projectRoot: jobsUpper, platform: 'win32' }, '../jobs'),
    err => ['DIRECTORY_OUTSIDE_WORKSPACE', 'PATH_OUTSIDE_OWN_PROJECT'].includes(err?.code),
  )
  assert.throws(
    () => adapterRealProjectPath(jobsUpper, path.join(jobsLower, 'secret.txt'), { directory: false, platform: 'win32' }),
    { code: 'PATH_OUTSIDE_OWN_PROJECT' },
  )
})

// =============================================================================
// 8. [OC R9 #11] swapAsciiCase preserves `ß` verbatim on NTFS (`Straße.txt`)
// =============================================================================

test('[OC R9 #11] isDirectoryCaseInsensitive swaps ASCII only so NTFS dir with Straße.txt probes sTRAßE.TXT and returns true', t => {
  const dir = mkTempDir(t, 'opencode-r9-11-ntfs-eszett-')
  const fileName = 'Stra\u00dfe.txt' // Straße.txt
  const filePath = path.join(dir, fileName)
  fs.writeFileSync(filePath, 'ntfs-german')
  const realStat = fs.lstatSync(filePath, { bigint: true })

  // Model NTFS simple 1:1 case folding: ASCII A-Z/a-z fold, `ß` stays `ß` (does NOT match `SS`!)
  const ntfsFold = name => name.replace(/[A-Z]/g, ch => String.fromCharCode(ch.charCodeAt(0) + 32))
  const origLstat = fs.lstatSync
  const probedNames = []
  const spyL = t.mock.method(fs, 'lstatSync', (p, opts) => {
    const s = String(p)
    if (path.dirname(s) === dir) {
      const base = path.basename(s)
      probedNames.push(base)
      if (ntfsFold(base) === ntfsFold(fileName)) {
        return realStat
      }
      if (opts?.throwIfNoEntry === false) return undefined
      throw Object.assign(new Error(`ENOENT: ${s}`), { code: 'ENOENT' })
    }
    return origLstat(p, opts)
  })
  try {
    assert.equal(isDirectoryCaseInsensitive(dir, { platform: 'win32' }), true)
    assert.equal(probedNames.includes('sTRA\u00dfE.TXT'), true, 'must probe sTRAßE.TXT preserving ß verbatim')
    assert.equal(probedNames.some(n => n.includes('SS')), false, 'must NEVER expand ß to SS')
  } finally {
    spyL.mock.restore()
  }
})

// =============================================================================
// 9. [OC R9 #12] Distinct POSIX dirs `finance\weekly` vs `finance/weekly`
// =============================================================================

test('[OC R9 #12] distinct POSIX directories finance\\weekly and finance/weekly never collide in canonicalDirectoryPathKey, pathContains, or filesBlobsLockKey', t => {
  if (process.platform === 'win32') return
  const base = mkTempDir(t, 'opencode-r9-12-')
  const literalBackslashDir = path.join(base, 'finance\\weekly')
  const nestedSlashDir = path.join(base, 'finance', 'weekly')
  fs.mkdirSync(literalBackslashDir, { recursive: true, mode: 0o700 })
  fs.mkdirSync(nestedSlashDir, { recursive: true, mode: 0o700 })

  for (const plat of ['linux', 'darwin']) {
    const kBack = canonicalDirectoryPathKey(literalBackslashDir, { platform: plat })
    const kSlash = canonicalDirectoryPathKey(nestedSlashDir, { platform: plat })
    assert.notEqual(kBack, kSlash, `${plat}: finance\\weekly and finance/weekly MUST NOT collide`)
    assert.equal(pathContains(literalBackslashDir, nestedSlashDir, plat), false)
    assert.equal(pathContains(nestedSlashDir, literalBackslashDir, plat), false)

    // Non-existent POSIX paths with backslash vs slash also stay distinct!
    const absentBack = path.join(base, 'absent', 'finance\\weekly')
    const absentSlash = path.join(base, 'absent', 'finance', 'weekly')
    assert.notEqual(
      canonicalDirectoryPathKey(absentBack, { platform: plat }),
      canonicalDirectoryPathKey(absentSlash, { platform: plat }),
    )
    assert.notEqual(
      filesBlobsLockKey(absentBack, { platform: plat }),
      filesBlobsLockKey(absentSlash, { platform: plat }),
    )
  }
})

// =============================================================================
// 10. [Pi R9 #3, #4, #5, #11, #12, #14, #15] Cross-pollinated Pi R9 invariants
// =============================================================================

test('[Pi R9 #3] stale canonical witness (rev 1) NEVER authorizes downgrading a valid higher-revision live graph (rev 2)', async t => {
  for (const mode of ['files', 'sqlite']) {
    const ws = createTempWorkspace(t, `opencode-pi-r9-3-${mode}-`)
    const adapter = createOpencodeStorageAdapter({ ...ws, storageFormat: mode })
    try {
      const ledger = adapter.openLedger({ ...genericLedgerOptions, fileName: 'graph.json' })

      const doc1 = { revision: 1, step: 'rev1' }
      const doc2 = { revision: 2, step: 'rev2' }
      ledger.compareAndSwap(0, () => doc1)

      // Capture valid canonical rev-1 witness snapshot BEFORE advancing to rev 2
      const rev1Inspected = ledger.inspect()
      assert.equal(rev1Inspected.presence.state, 'READY')
      const rev1WitnessChecksum = rev1Inspected.witness.checksum
      let savedWitnessBytes = null
      if (mode === 'files') {
        const store = new TrackedGraphStore({
          projectRoot: ws.storageRoot,
          directory: ws.directory,
          fileName: 'graph.json',
          codec: null,
          validator: genericLedgerOptions.validate,
          updateValidator: genericLedgerOptions.validateUpdate,
        })
        savedWitnessBytes = fs.readFileSync(store.witness.file)
      } else {
        const wRow = adapter._storage.db.info('.workflow-ledger/named/graph.json/witness')
        savedWitnessBytes = adapter._storage.db.range(wRow)
      }

      // Advance live ledger cleanly to rev 2
      ledger.compareAndSwap(1, () => doc2)
      assert.equal(ledger.read().revision, 2)

      // Rewind ONLY the canonical witness back to stale rev 1 while live graph remains valid rev 2
      if (mode === 'files') {
        const store = new TrackedGraphStore({
          projectRoot: ws.storageRoot,
          directory: ws.directory,
          fileName: 'graph.json',
          codec: null,
          validator: genericLedgerOptions.validate,
          updateValidator: genericLedgerOptions.validateUpdate,
        })
        fs.writeFileSync(store.witness.file, savedWitnessBytes, { mode: 0o600 })
      } else {
        adapter._storage.db.put('.workflow-ledger/named/graph.json/witness', savedWitnessBytes, {
          internal: true,
          origin: 'ledger',
          kind: 'witness',
        })
      }

      const plan = ledger.recoveryPlan()
      assert.equal(plan.state, 'GRAPH_WITNESS_CONFLICT')
      assert.equal(plan.canRestore, false, `${mode}: stale canonical rev-1 witness MUST NOT propose downgrade`)
      assert.equal(plan.expectedWitnessChecksum, undefined)
      assert.throws(
        () => ledger.restore(rev1WitnessChecksum),
        { code: 'GRAPH_RECOVERY_DOWNGRADE_FORBIDDEN' },
        `${mode}: restore() MUST refuse downgrading rev-2 live graph to stale canonical rev-1 witness`,
      )

      // Confirm live rev-2 graph was NOT overwritten!
      if (mode === 'files') {
        assert.deepEqual(JSON.parse(fs.readFileSync(path.join(ws.directory, 'graph.json'), 'utf8')), doc2)
      } else {
        const sRow = adapter._storage.db.info('.workflow-ledger/named/graph.json/state')
        assert.deepEqual(JSON.parse(adapter._storage.db.range(sRow).toString('utf8')), doc2)
      }
    } finally {
      await adapter.close()
    }
  }
})

test('[Pi R9 #4] files-mode restore() acquires .blobs-tx.lock and checks odd epoch BEFORE any writable inspect() can write scope.json or promote PREPARED', t => {
  const ws = createTempWorkspace(t, 'opencode-pi-r9-4-')
  const store = new TrackedGraphStore({
    projectRoot: ws.storageRoot,
    directory: ws.directory,
    fileName: 'dynamic-context.json',
    codec: null,
    validator: genericLedgerOptions.validate,
    updateValidator: genericLedgerOptions.validateUpdate,
  })
  const doc1 = { revision: 1, v: 'live-v1' }
  store.compareAndSwap(0, () => doc1)
  const w1 = store.inspect().witness
  const scopePath = path.join(store.witness.directory, 'scope.json')
  // Remove scope.json AND write a stranded ODD `.blobs-tx.epoch`
  try { fs.unlinkSync(scopePath) } catch {}
  fs.writeFileSync(
    path.join(ws.directory, '.blobs-tx.epoch'),
    JSON.stringify({ seq: 5, state: 'rollback_failed', txId: 'stranded-pi-r9-4' }) + '\n',
    { mode: 0o600 },
  )

  assert.throws(
    () => store.restore(w1.checksum),
    { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
  )
  assert.equal(fs.existsSync(scopePath), false, 'restore() MUST NOT run writable inspect() / backfill scope.json before odd-epoch check')

  // Also test with PREPARED witness matching live doc2 while epoch is ODD:
  const doc2 = { revision: 2, v: 'live-v2' }
  const prepared = store.writeWitness(w1, 'PREPARED', doc1, sha256(JSON.stringify({ revision: 2, v: 'live-v2' })))
  fs.writeFileSync(store.file, JSON.stringify(doc2) + '\n', { mode: 0o600 })
  try { fs.unlinkSync(scopePath) } catch {}
  assert.throws(
    () => store.restore(w1.checksum),
    { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
  )
  // Witness MUST remain PREPARED (never promoted to COMMITTED before odd-epoch check!)
  assert.equal(store.witness.read().phase, 'PREPARED')
  assert.equal(store.witness.read().checksum, prepared.checksum)
  assert.equal(fs.existsSync(scopePath), false)
})

test('[Pi R9 #5] files-mode restore() rolls back quarantined live ledger on post-move sync EIO and marks epoch ODD if rollback fails', t => {
  if (process.platform === 'win32') return

  // (a) Post-move syncDirectory(quarantineDir) EIO -> rolls back quarantined -> livePath cleanly!
  const ws1 = createTempWorkspace(t, 'opencode-pi-r9-5-rb-ok-')
  const store1 = new TrackedGraphStore({
    projectRoot: ws1.storageRoot,
    directory: ws1.directory,
    fileName: 'dynamic-context.json',
    codec: null,
    validator: genericLedgerOptions.validate,
    updateValidator: genericLedgerOptions.validateUpdate,
  })
  store1.compareAndSwap(0, () => ({ revision: 1, v: 'good' }))
  const expectedChecksum1 = store1.inspect().witness.checksum
  const damagedPayload = '{"revision":1,"v":"tampered"}\n'
  fs.writeFileSync(store1.file, damagedPayload, { mode: 0o600 })

  const quarantineDir1 = path.join(store1.witness.directory, 'quarantine')
  const origOpen = fs.openSync
  let failQuarantineSync = true
  const spyOpen1 = t.mock.method(fs, 'openSync', (p, flags, mode) => {
    if (failQuarantineSync && path.resolve(String(p)) === path.resolve(quarantineDir1)) {
      failQuarantineSync = false
      throw Object.assign(new Error('EIO: quarantine dir sync failed'), { code: 'EIO' })
    }
    return origOpen(p, flags, mode)
  })
  try {
    assert.throws(() => store1.restore(expectedChecksum1), { code: 'EIO' })
  } finally {
    spyOpen1.mock.restore()
  }
  assert.equal(fs.existsSync(store1.file), true, 'live ledger MUST be rolled back from quarantine on post-move sync EIO')
  assert.equal(fs.readFileSync(store1.file, 'utf8'), damagedPayload)
  assert.deepEqual(fs.readdirSync(quarantineDir1), [], 'quarantine file must be moved back to livePath')
  assert.equal(readBlobsTxEpoch(ws1.directory).seq % 2, 0, 'clean quarantine rollback closes epoch to even')

  // (b) If rollback of quarantinedPath -> livePath ALSO fails, leave `.blobs-tx.epoch` ODD `rollback_failed`!
  const ws2 = createTempWorkspace(t, 'opencode-pi-r9-5-rb-fail-')
  const store2 = new TrackedGraphStore({
    projectRoot: ws2.storageRoot,
    directory: ws2.directory,
    fileName: 'dynamic-context.json',
    codec: null,
    validator: genericLedgerOptions.validate,
    updateValidator: genericLedgerOptions.validateUpdate,
  })
  store2.compareAndSwap(0, () => ({ revision: 1, v: 'good' }))
  const expectedChecksum2 = store2.inspect().witness.checksum
  fs.writeFileSync(store2.file, damagedPayload, { mode: 0o600 })

  const quarantineDir2 = path.join(store2.witness.directory, 'quarantine')
  const origRename = fs.renameSync
  let movedToQuarantine = false
  const spyOpen2 = t.mock.method(fs, 'openSync', (p, flags, mode) => {
    if (movedToQuarantine && path.resolve(String(p)) === path.resolve(quarantineDir2)) {
      throw Object.assign(new Error('EIO: quarantine dir sync failed'), { code: 'EIO' })
    }
    return origOpen(p, flags, mode)
  })
  const spyRename2 = t.mock.method(fs, 'renameSync', (from, to) => {
    if (path.resolve(String(from)) === path.resolve(store2.file) && String(to).startsWith(quarantineDir2)) {
      const res = origRename(from, to)
      movedToQuarantine = true
      return res
    }
    if (movedToQuarantine && String(from).startsWith(quarantineDir2) && path.resolve(String(to)) === path.resolve(store2.file)) {
      throw Object.assign(new Error('EIO: move-back rollback failed'), { code: 'EIO' })
    }
    return origRename(from, to)
  })
  try {
    assert.throws(
      () => store2.restore(expectedChecksum2),
      err => err instanceof AggregateError && err.errors.filter(e => e?.code === 'EIO').length === 2,
    )
  } finally {
    spyOpen2.mock.restore()
    spyRename2.mock.restore()
  }
  const ep2 = readBlobsTxEpoch(ws2.directory)
  assert.equal(ep2.seq % 2, 1, 'failed quarantine rollback MUST leave epoch ODD (never even while live ledger is missing!)')
  assert.equal(ep2.state, 'rollback_failed')
})

test('[Pi R9 #11] read-only (and writable) SQLite openLedger() never depends on or creates external .opencode/workflow-witnesses-v1', async t => {
  const ws = createTempWorkspace(t, 'opencode-pi-r9-11-')
  const externalWitnessBase = path.join(ws.storageRoot, '.opencode', 'workflow-witnesses-v1')

  const writer = createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  const wLedger = writer.openLedger(genericLedgerOptions)
  wLedger.compareAndSwap(0, () => ({ revision: 1, note: 'sqlite-only-witness' }))
  assert.equal(fs.existsSync(externalWitnessBase), false, 'SQLite openLedger() MUST NOT create empty external witness dir')
  await writer.close()

  // Remove .opencode/workflow-witnesses-v1 if anything created it, and open strictly read-only!
  fs.rmSync(externalWitnessBase, { recursive: true, force: true })
  const reader = createOpencodeStorageAdapter({ ...ws, storageFormat: 'sqlite', readOnly: true })
  try {
    const rLedger = reader.openLedger(genericLedgerOptions)
    assert.equal(rLedger.readOnly, true)
    assert.deepEqual(rLedger.read(), { revision: 1, note: 'sqlite-only-witness' })
    assert.equal(rLedger.inspect().presence.state, 'READY')
    assert.equal(rLedger.recoveryPlan().state, 'READY')
    assert.equal(fs.existsSync(externalWitnessBase), false, 'read-only SQLite openLedger() MUST NOT create external witness dir')
  } finally {
    await reader.close()
  }
})

test('[Pi R9 #12] read-only openJournal() reads already-initialized SQLite and standalone journals without DDL writes while blocking all mutations', async t => {
  // (a) SQLite mode: initialized journal is readable via readOnly adapter without DDL writes
  const wsSql = createTempWorkspace(t, 'opencode-pi-r9-12-sql-')
  const writerSql = createOpencodeStorageAdapter({ ...wsSql, storageFormat: 'sqlite' })
  const wJournal = writerSql.openJournal()
  wJournal.setIndexVersion('scope-a', 'v42')
  wJournal.bindInvocation({ id: 'inv-1', hook: 'betweenUnits', scope: 'scope-a', profile: 'p1', status: 'running' }, { name: 'prof' })
  wJournal.startStep('inv-1', '1', 'h1')
  wJournal.finishStep('inv-1', '1', 'h1', { done: true })
  wJournal.setOwner('scope-a', 'worker-1', 3)
  wJournal.close()
  await writerSql.close()

  const roSql = createOpencodeStorageAdapter({ ...wsSql, storageFormat: 'sqlite', readOnly: true })
  try {
    const rJournal = roSql.openJournal()
    assert.equal(rJournal.readOnly, true)
    assert.equal(rJournal.getIndexVersion('scope-a'), 'v42')
    assert.equal(rJournal.getInvocation('inv-1')?.status, 'running')
    assert.deepEqual(rJournal.listStepsOrdered('inv-1'), [{ k: '1', hash: 'h1', phase: 'done', value: { done: true } }])
    assert.equal(rJournal.getOwner('scope-a')?.owner, 'worker-1')
    assert.equal(rJournal.countSteps('inv-1'), 1)

    // Every mutating operation MUST throw WORKFLOW_STORAGE_READ_ONLY!
    assert.throws(() => rJournal.tx(() => {}), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    assert.throws(() => rJournal.setIndexVersion('scope-a', 'v99'), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    assert.throws(() => rJournal.setOwner('scope-a', 'attacker', 9), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    assert.throws(() => rJournal.bindInvocation({ id: 'inv-2', hook: 'h', scope: 's', profile: 'p' }, {}), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    assert.throws(() => rJournal.startStep('inv-1', '2', 'h2'), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    assert.throws(() => rJournal.appendEvent('ev-1', 'scope-a', 'k', {}), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    assert.throws(() => rJournal.putMaterial('m-1', 'scope-a', 'k', 'p', 'b'), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    assert.throws(() => rJournal.markSource('src-1', 'scope-a'), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    rJournal.close()
  } finally {
    await roSql.close()
  }

  // (b) Files mode WITHOUT flow-journal.sqlite: read-only openJournal() NEVER creates it!
  const wsFilesEmpty = createTempWorkspace(t, 'opencode-pi-r9-12-files-empty-')
  const roFilesEmpty = createOpencodeStorageAdapter({ ...wsFilesEmpty, storageFormat: 'files', readOnly: true })
  try {
    assert.throws(() => roFilesEmpty.openJournal(), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    assert.equal(fs.existsSync(path.join(wsFilesEmpty.directory, 'flow-journal.sqlite')), false)
  } finally {
    await roFilesEmpty.close()
  }

  // (c) Files mode WITH initialized flow-journal.sqlite: read-only openJournal() reads cleanly and blocks mutations!
  const wsFilesInit = createTempWorkspace(t, 'opencode-pi-r9-12-files-init-')
  const rwFiles = createOpencodeStorageAdapter({ ...wsFilesInit, storageFormat: 'files' })
  const rwFj = rwFiles.openJournal()
  rwFj.setIndexVersion('scope-f', 'v7')
  rwFj.setOwner('scope-f', 'files-owner', 2)
  rwFj.close()
  await rwFiles.close()

  const roFilesInit = createOpencodeStorageAdapter({ ...wsFilesInit, storageFormat: 'files', readOnly: true })
  try {
    const rFj = roFilesInit.openJournal()
    assert.equal(rFj.readOnly, true)
    assert.equal(rFj.getIndexVersion('scope-f'), 'v7')
    assert.equal(rFj.getOwner('scope-f')?.owner, 'files-owner')
    assert.throws(() => rFj.setIndexVersion('scope-f', 'v8'), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    assert.throws(() => rFj.tx(() => {}), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    rFj.close()
  } finally {
    await roFilesInit.close()
  }
})

test('[Pi R9 #14 & #15] closed session rejects all writes without reopening; 2 active journals rejecting close() simultaneously stay retryable', async t => {
  // (a) Pi R9 #14: Closed session rejects EVERY write/question/flush call without reopening SQLite
  const wsSession = createTempWorkspace(t, 'opencode-pi-r9-14-')
  const ports = createSessionPorts({ projectRoot: wsSession.projectRoot, directory: wsSession.directory }, {
    sessionId: 'ctrl',
    authority: () => ({ sessionId: 'ctrl', planMode: false }),
  })
  ports.session.appendRecord('ctrl', 'note', { v: 1 })
  await ports.close()

  const origExec = DatabaseSync.prototype.exec
  let openedAfterClose = false
  const spyExec = t.mock.method(DatabaseSync.prototype, 'exec', function (sql, ...rest) {
    if (String(sql).includes('CREATE TABLE IF NOT EXISTS records')) openedAfterClose = true
    return origExec.call(this, sql, ...rest)
  })
  try {
    assert.throws(() => ports.session.appendRecord('ctrl', 'note', { v: 2 }), { code: 'SESSION_CLOSED' })
    assert.throws(() => ports.session.listRecords('ctrl', 'note'), { code: 'SESSION_CLOSED' })
    await assert.rejects(() => ports.session.publishPendingQuestion('', {}), { code: 'SESSION_CLOSED' })
    await assert.rejects(() => ports.session.answerQuestion('', {}), { code: 'SESSION_CLOSED' })
    await assert.rejects(() => ports.session.consumeQuestionAnswer('', {}), { code: 'SESSION_CLOSED' })
    await assert.rejects(() => ports.session.flush(), { code: 'SESSION_CLOSED' })
    await assert.rejects(() => ports.ui.publishText('ctrl', 'hi', {}), { code: 'SESSION_CLOSED' })
  } finally {
    spyExec.mock.restore()
  }
  assert.equal(openedAfterClose, false, 'closed session adapter MUST NEVER reopen SQLite')

  // (b) Pi R9 #15: Two active journals rejecting close() simultaneously -> AggregateError, session stays open, retry succeeds!
  //     (i) SQLite mode: both journals share storage.db so genuine nested j1.tx -> j2.tx both reject simultaneously!
  {
    const wsHost = createTempWorkspace(t, 'opencode-pi-r9-15-sqlite-')
    const host = createOpencodeHost({ ...wsHost, storageFormat: 'sqlite' })
    const j1 = host.storage.openJournal()
    const j2 = host.storage.openJournal()

    let closeInNestedTx = null
    j1.tx(() => {
      j1.setOwner('scope-1', 'owner-1', 1)
      j2.tx(() => {
        j2.setOwner('scope-2', 'owner-2', 1)
        closeInNestedTx = host.storage.close()
      })
    })

    await assert.rejects(closeInNestedTx, err => (
      err instanceof AggregateError
      && err.errors.length === 2
      && err.errors.every(e => e?.code === 'FLOW_TRANSACTION_LIFECYCLE_FORBIDDEN')
    ))

    // Both transactions committed cleanly and session ports stayed OPEN until retry!
    assert.equal(j1.getOwner('scope-1')?.owner, 'owner-1')
    assert.equal(j2.getOwner('scope-2')?.owner, 'owner-2')
    host.session.appendRecord('controller', 'check', { alive: true })
    assert.equal(host.session.listRecords('controller', 'check').length, 1)

    // Retrying host.storage.close() now closes BOTH journals, storage, AND session cleanly!
    await host.storage.close()
    assert.throws(() => j1.getOwner('scope-1'), { code: 'FLOW_JOURNAL_CLOSED' })
    assert.throws(() => j2.getOwner('scope-2'), { code: 'FLOW_JOURNAL_CLOSED' })
    assert.throws(() => host.session.appendRecord('controller', 'check', { alive: false }), { code: 'SESSION_CLOSED' })
  }

  //     (ii) Files mode: j1 is inside tx() AND j2 fails close() simultaneously -> AggregateError, session stays open, retry succeeds!
  {
    const wsHost = createTempWorkspace(t, 'opencode-pi-r9-15-files-')
    const host = createOpencodeHost({ ...wsHost, storageFormat: 'files' })
    const j1 = host.storage.openJournal()
    const j2 = host.storage.openJournal()
    const origJ2Close = j2.close.bind(j2)
    let failJ2Once = true
    j2.close = () => {
      if (failJ2Once) {
        failJ2Once = false
        throw Object.assign(new Error('FLOW_TRANSACTION_LIFECYCLE_FORBIDDEN'), {
          code: 'FLOW_TRANSACTION_LIFECYCLE_FORBIDDEN',
        })
      }
      return origJ2Close()
    }

    let closeInTx = null
    j1.tx(() => {
      j1.setOwner('scope-f1', 'owner-f1', 1)
      closeInTx = host.storage.close()
    })

    await assert.rejects(closeInTx, err => (
      err instanceof AggregateError
      && err.errors.length === 2
      && err.errors.every(e => e?.code === 'FLOW_TRANSACTION_LIFECYCLE_FORBIDDEN')
    ))

    assert.equal(j1.getOwner('scope-f1')?.owner, 'owner-f1')
    host.session.appendRecord('controller', 'check', { alive: true })
    assert.equal(host.session.listRecords('controller', 'check').length, 1)

    await host.storage.close()
    assert.throws(() => j1.getOwner('scope-f1'), { code: 'FLOW_JOURNAL_CLOSED' })
    assert.throws(() => j2.getOwner('scope-f1'), { code: 'FLOW_JOURNAL_CLOSED' })
    assert.throws(() => host.session.appendRecord('controller', 'check', { alive: false }), { code: 'SESSION_CLOSED' })
  }
})
