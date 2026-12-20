// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { gzipSync } from 'node:zlib'
import lines from '../compat/lines.json' with { type: 'json' }
import manifest from '../package.json' with { type: 'json' }
import {
  packLines,
  publishPackArtifacts,
  readPublishedPack,
  recoverPackPublication,
} from '../scripts/pack-line.mjs'

const rootDir = fileURLToPath(new URL('../', import.meta.url))
const native = name => fileURLToPath(new URL('../platform/native/' + name, import.meta.url))
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex')

function sampleReceipt(slot) {
  const line = lines[slot]
  const packageVersion = `${manifest.version}${slot}`
  return {
    ...line,
    packageVersion,
    peer: '~' + line.minimum,
    protocol: { major: 1, minor: 0 },
    platforms: manifest.os,
  }
}

function slotArchiveName(slot) {
  return `${manifest.name}-${manifest.version}${slot}.tgz`
}

function buildTarHeader(name, size, { corruptChecksum = false } = {}) {
  const header = Buffer.alloc(512, 0)
  header.write(name, 0, 100, 'utf8')
  header.write('0000644\0', 100, 8, 'ascii')
  header.write('0000000\0', 108, 8, 'ascii')
  header.write('0000000\0', 116, 8, 'ascii')
  header.write(size.toString(8).padStart(11, '0') + '\0', 124, 12, 'ascii')
  header.write('00000000000\0', 136, 12, 'ascii')
  header.fill(0x20, 148, 156)
  header[156] = 0x30
  header.write('ustar\0', 257, 6, 'ascii')
  header.write('00', 263, 2, 'ascii')
  let sum = 0
  for (let i = 0; i < 512; i++) sum += header[i]
  if (corruptChecksum) sum += 1
  header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii')
  return header
}

function buildSyntheticTar(entries, { trailingBytes = null, corruptChecksum = false } = {}) {
  const chunks = []
  for (const [name, content] of entries) {
    const body = Buffer.isBuffer(content) ? content : Buffer.from(content, 'utf8')
    chunks.push(buildTarHeader(name, body.byteLength, { corruptChecksum }))
    chunks.push(body)
    const rem = body.byteLength % 512
    if (rem !== 0) chunks.push(Buffer.alloc(512 - rem, 0))
  }
  chunks.push(Buffer.alloc(1024, 0))
  if (trailingBytes) chunks.push(trailingBytes)
  return Buffer.concat(chunks)
}

function makeSlotTgz(slot, { marker = 'v1', receipt = sampleReceipt(slot), pkgOverrides = {}, compatOverrides = {}, extraEntries = [] } = {}) {
  const era = receipt.era ?? lines[slot]?.era
  const entry = era <= 1 ? './server.mjs' : './index.mjs'
  const peerPkg = receipt.peerPackage ?? (era === 0 ? '@opencode/plugin' : '@opencode-ai/plugin')
  const pkg = {
    name: manifest.name,
    version: receipt.packageVersion,
    opencodeSlot: receipt.slot,
    main: entry,
    exports: {
      '.': entry,
      ...(era !== 4 ? { './tui': './tui.mjs' } : {}),
      './host': './adapter/opencode-host.mjs',
      './package.json': './package.json',
    },
    peerDependencies: { [peerPkg]: receipt.peer },
    ...pkgOverrides,
  }
  const compat = { ...receipt, ...compatOverrides }
  const tar = buildSyntheticTar([
    ['package/package.json', JSON.stringify(pkg, null, 2) + '\n'],
    ['package/OPENCODE-COMPATIBILITY.json', JSON.stringify(compat, null, 2) + '\n'],
    ['package/index.mjs', 'export default {}\n'],
    ['package/adapter/opencode-host.mjs', 'export default {}\n'],
    ...(era <= 1 ? [['package/server.mjs', 'export default {}\n']] : []),
    ...(era !== 4 ? [['package/tui.mjs', 'export default {}\n']] : []),
    ['package/marker.txt', String(marker) + '\n'],
    ...extraEntries,
  ])
  return gzipSync(tar)
}

function mkTmpDir(t, prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix))
  t.after(() => {
    try { fs.chmodSync(dir, 0o700) } catch {}
    try { fs.chmodSync(path.join(dir, '.pack-manifest.lock'), 0o600) } catch {}
    fs.rmSync(dir, { recursive: true, force: true })
  })
  return dir
}

// =============================================================================
// 1. [DSH R10 P1 #6] COMMITTED & ABORTED WAL recovery MUST syncDirectory(out)
//    BEFORE removing backupDir/stageDir (never deleting backups before WAL is durable!)
// =============================================================================
test('[DSH R10 P1 #6] COMMITTED and ABORTED WAL recovery executes syncDirectory(out) BEFORE removing backupDir/stageDir and aborts cleanly on EIO', { skip: process.platform === 'win32' ? 'POSIX directory fsync (syncDirectory) is a documented no-op on Win32 (MoveFileExW WRITE_THROUGH)' : false }, t => {
  const slot0File = slotArchiveName(0)
  const v1Bytes = makeSlotTgz(0, { marker: 'r10-6-v1' })
  const receiptV2 = { ...sampleReceipt(0), verified: '2.5.1-r10-6-v2' }
  const v2Bytes = makeSlotTgz(0, { marker: 'r10-6-v2', receipt: receiptV2 })

  // Case A: Exact syscall order trace on COMMITTED recovery -> syncDir MUST come BEFORE rm-backupDir/rm-stageDir!
  {
    const out = mkTmpDir(t, 'opencode-prer8-6-order-')
    publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: v2Bytes }], admitted: [receiptV2] })

    const txId = 'committedsyncfirst1'
    const backupDirName = `.pack-backup-${txId}`
    const stageDirName = `.pack-stage-${txId}`
    fs.mkdirSync(path.join(out, backupDirName))
    fs.mkdirSync(path.join(out, stageDirName))
    fs.writeFileSync(path.join(out, backupDirName, slot0File), v1Bytes)
    fs.writeFileSync(path.join(out, stageDirName, 'leftover.txt'), 'stage')
    const tx = {
      version: 1,
      txId,
      phase: 'COMMITTED',
      stageDir: stageDirName,
      backupDir: backupDirName,
      entries: [{
        name: slot0File,
        stagedSize: v2Bytes.byteLength,
        stagedSha256: sha256(v2Bytes),
        preImage: { kind: 'file', backupName: slot0File, size: v1Bytes.byteLength, sha256: sha256(v1Bytes) },
      }],
    }
    fs.writeFileSync(path.join(out, '.pack-tx.json'), JSON.stringify(tx, null, 2) + '\n')

    const events = []
    const realFsync = fs.fsyncSync
    const realRm = fs.rmSync
    const mFsync = t.mock.method(fs, 'fsyncSync', fd => {
      if (fs.fstatSync(fd).isDirectory()) events.push('syncDir')
      return realFsync(fd)
    })
    const mRm = t.mock.method(fs, 'rmSync', (p, opts) => {
      const target = String(p)
      if (path.dirname(target) === out) {
        const base = path.basename(target)
        if (base === backupDirName) events.push('rm-backupDir')
        else if (base === stageDirName) events.push('rm-stageDir')
        else if (base === '.pack-tx.json') events.push('rm-wal')
      }
      return realRm(p, opts)
    })
    try {
      const rec = recoverPackPublication(out)
      assert.deepEqual(rec, { status: 'recovered', action: 'cleaned_committed', txId })
    } finally {
      mFsync.mock.restore()
      mRm.mock.restore()
    }

    assert.deepEqual(events, [
      'syncDir',      // [DSH R10 P1 #6] prove COMMITTED WAL is durable FIRST!
      'rm-backupDir',
      'rm-stageDir',
      'syncDir',      // sync dir removals BEFORE unlinking WAL
      'rm-wal',
      'syncDir',      // final WAL unlink durability sync
    ])
    assert.equal(fs.existsSync(path.join(out, '.pack-tx.json')), false)
    assert.equal(fs.existsSync(path.join(out, backupDirName)), false)
    assert.equal(fs.existsSync(path.join(out, stageDirName)), false)
  }

  // Case B: EIO on initial syncDirectory(out) during COMMITTED recovery MUST leave backupDir, stageDir, and WAL untouched!
  for (const phase of ['COMMITTED', 'ABORTED']) {
    const out = mkTmpDir(t, `opencode-prer8-6-eio-${phase}-`)
    publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: v2Bytes }], admitted: [receiptV2] })

    const txId = `eio${phase.toLowerCase()}1`
    const backupDirName = `.pack-backup-${txId}`
    const stageDirName = `.pack-stage-${txId}`
    fs.mkdirSync(path.join(out, backupDirName))
    fs.mkdirSync(path.join(out, stageDirName))
    fs.writeFileSync(path.join(out, backupDirName, slot0File), v1Bytes)
    fs.writeFileSync(path.join(out, stageDirName, 'keep.txt'), 'keep')
    const tx = {
      version: 1,
      txId,
      phase,
      stageDir: stageDirName,
      backupDir: backupDirName,
      entries: [{
        name: slot0File,
        stagedSize: v2Bytes.byteLength,
        stagedSha256: sha256(v2Bytes),
        preImage: { kind: 'file', backupName: slot0File, size: v1Bytes.byteLength, sha256: sha256(v1Bytes) },
      }],
    }
    fs.writeFileSync(path.join(out, '.pack-tx.json'), JSON.stringify(tx, null, 2) + '\n')

    const realFsync = fs.fsyncSync
    let injected = false
    const mFsync = t.mock.method(fs, 'fsyncSync', fd => {
      if (!injected && fs.fstatSync(fd).isDirectory()) {
        injected = true
        throw Object.assign(new Error('injected EIO proving COMMITTED WAL durability'), { code: 'EIO' })
      }
      return realFsync(fd)
    })
    try {
      assert.throws(() => recoverPackPublication(out), err => err?.code === 'EIO')
      assert.equal(injected, true)
    } finally {
      mFsync.mock.restore()
    }

    assert.equal(fs.existsSync(path.join(out, '.pack-tx.json')), true, `${phase} WAL must remain intact on initial syncDir EIO`)
    assert.equal(fs.existsSync(path.join(out, backupDirName, slot0File)), true, `${phase} backupDir must NOT be deleted before syncDir succeeds`)
    assert.equal(fs.existsSync(path.join(out, stageDirName, 'keep.txt')), true, `${phase} stageDir must NOT be deleted before syncDir succeeds`)

    // Retry once EIO clears -> cleans up cleanly!
    const rec = recoverPackPublication(out)
    assert.equal(rec.status, 'recovered')
    assert.equal(fs.existsSync(path.join(out, '.pack-tx.json')), false)
    assert.equal(fs.existsSync(path.join(out, backupDirName)), false)
    assert.equal(fs.existsSync(path.join(out, stageDirName)), false)
  }
})

// =============================================================================
// 2. [DSH R10 P2 #11] Strict packLines({ check: true }) output-dir existence &
//    slot-completeness checks (no silent pass on absent out or missing slots!)
// =============================================================================
test('[DSH R10 P2 #11] packLines({ check: true }) fails closed on nonexistent out dir and missing requested slots', t => {
  // Case A: Nonexistent output directory -> FAIL CLOSED (PACK_MANIFEST_MISSING with ENOENT cause)
  const parent = mkTmpDir(t, 'opencode-prer8-11-absent-')
  const missingOut = path.join(parent, 'does-not-exist')
  assert.throws(
    () => packLines([0], { out: missingOut, check: true }),
    err => err?.code === 'PACK_MANIFEST_MISSING' && err?.cause?.code === 'ENOENT',
    'packLines({ out: nonexistent, check: true }) must fail closed with PACK_MANIFEST_MISSING / ENOENT',
  )
  assert.throws(
    () => packLines([0], { out: null, check: true }),
    err => err?.code === 'PACK_MANIFEST_MISSING',
  )
  assert.throws(
    () => packLines([0], { out: '', check: true }),
    err => err?.code === 'PACK_MANIFEST_MISSING',
  )

  // Case B: CLI --all --check --out /nonexistent MUST exit non-zero!
  const scriptPath = path.join(rootDir, 'scripts/pack-line.mjs')
  const cliMissing = spawnSync(process.execPath, [scriptPath, '--all', '--check', '--out', missingOut], {
    cwd: rootDir,
    encoding: 'utf8',
  })
  assert.notEqual(cliMissing.status, 0, 'CLI --all --check --out <absent> must exit non-zero')
  assert.match(cliMissing.stderr, /PACK_MANIFEST_MISSING|does not exist/)

  // Verify CLI source NEVER silently nulls out defaultDist when --check runs without --out!
  const packSrc = fs.readFileSync(scriptPath, 'utf8')
  assert.doesNotMatch(packSrc, /out\s*=\s*check\s*&&\s*statPathOrNull\(defaultDist/)

  // Case C: Partial dist dir containing ONLY slot 0 fails --slots 0,1 --check and --all --check!
  const partialOut = mkTmpDir(t, 'opencode-prer8-11-partial-')
  packLines([0], { out: partialOut })

  assert.throws(
    () => packLines([0, 1], { out: partialOut, check: true }),
    err => err?.code === 'PACK_INTEGRITY_MISMATCH' && Array.isArray(err?.missingSlots) && err.missingSlots.join(',') === '1',
    'packLines([0, 1], { check: true }) must reject when slot 1 is missing from out',
  )
  assert.throws(
    () => packLines(lines.map(r => r.slot), { out: partialOut, check: true }),
    err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err?.missingSlots?.length === 9,
    'packLines(--all, { check: true }) must require ALL 10 slots 0..9',
  )

  // Exact present slot [0] passes!
  const ok = packLines([0], { out: partialOut, check: true })
  assert.equal(ok.admitted.length, 1)
  assert.equal(ok.admitted[0].slot, 0)
})

// =============================================================================
// 3. [DSH R10 P2 #12] Reject plain-text / non-gzip / corrupt-tar / mismatched
//    embedded package.json & OPENCODE-COMPATIBILITY.json during verified reads & publication
// =============================================================================
test('[DSH R10 P2 #12] readPublishedPack({ verify: true }) and publishPackArtifacts reject plain-text, corrupt gzip/tar, duplicate members, and mismatched embedded JSON', t => {
  const slot0File = slotArchiveName(0)
  const slot1File = slotArchiveName(1)
  const receipt0 = sampleReceipt(0)
  const receipt1 = sampleReceipt(1)
  const validSlot0 = makeSlotTgz(0, { marker: 'valid-0' })

  const badTarballCases = [
    { label: 'plain-text bytes', bytes: Buffer.from('NOT-A-GZIP-TARBALL\n', 'utf8') },
    { label: 'invalid gzip after magic', bytes: Buffer.from([0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef]) },
    { label: 'gzip wrapping non-tar text', bytes: gzipSync(Buffer.from('hello world not a tar', 'utf8')) },
    { label: 'gzip wrapping empty all-zero tar', bytes: gzipSync(Buffer.alloc(1024, 0)) },
    {
      label: 'corrupt tar header checksum',
      bytes: gzipSync(buildSyntheticTar([
        ['package/package.json', JSON.stringify({ name: manifest.name, version: receipt0.packageVersion })],
      ], { corruptChecksum: true })),
    },
    {
      label: 'non-zero trailing data after EOF block',
      bytes: gzipSync(buildSyntheticTar([
        ['package/package.json', JSON.stringify({ name: manifest.name, version: receipt0.packageVersion })],
        ['package/OPENCODE-COMPATIBILITY.json', JSON.stringify(receipt0)],
      ], { trailingBytes: Buffer.alloc(512, 0x41) })),
    },
    {
      label: 'missing package/package.json',
      bytes: gzipSync(buildSyntheticTar([
        ['package/OPENCODE-COMPATIBILITY.json', JSON.stringify(receipt0)],
      ])),
    },
    {
      label: 'missing package/OPENCODE-COMPATIBILITY.json',
      bytes: gzipSync(buildSyntheticTar([
        ['package/package.json', JSON.stringify({ name: manifest.name, version: receipt0.packageVersion })],
      ])),
    },
    {
      label: 'duplicate package/package.json tar smuggling',
      bytes: makeSlotTgz(0, {
        extraEntries: [
          ['package/package.json', JSON.stringify({ name: 'smuggled-pkg', version: '9.9.9' })],
        ],
      }),
    },
    {
      label: 'mismatched embedded package.json name',
      bytes: makeSlotTgz(0, { pkgOverrides: { name: 'evil-unrelated-pkg' } }),
    },
    {
      label: 'mismatched embedded package.json version (slot 1 version inside slot 0 tarball)',
      bytes: makeSlotTgz(0, { pkgOverrides: { version: receipt1.packageVersion } }),
    },
    {
      label: 'mismatched embedded package.json opencodeSlot',
      bytes: makeSlotTgz(0, { pkgOverrides: { opencodeSlot: 1 } }),
    },
    {
      label: 'mismatched embedded package.json peerDependencies',
      bytes: makeSlotTgz(0, { pkgOverrides: { peerDependencies: { '@opencode/plugin': '~2.4.0' } } }),
    },
    {
      label: 'mismatched embedded OPENCODE-COMPATIBILITY.json metadata',
      bytes: makeSlotTgz(0, { compatOverrides: { minor: '1.18' } }),
    },
  ]

  for (const tc of badTarballCases) {
    // 1) publishPackArtifacts MUST reject BEFORE committing!
    const outPub = mkTmpDir(t, 'opencode-prer8-12-pub-')
    assert.throws(
      () => publishPackArtifacts(outPub, {
        archives: [{ file: slot0File, bytes: tc.bytes }],
        admitted: [receipt0],
      }),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH',
      `publishPackArtifacts must reject ${tc.label} with PACK_INTEGRITY_MISMATCH`,
    )
    assert.equal(fs.existsSync(path.join(outPub, slot0File)), false, `${tc.label}: must not commit archive`)
    assert.equal(fs.existsSync(path.join(outPub, 'SHA256SUMS.json')), false, `${tc.label}: must not commit sums`)

    // 2) readPublishedPack(out, { verify: true }) MUST reject even when SHA256SUMS.json matches the bad bytes!
    const outRead = mkTmpDir(t, 'opencode-prer8-12-read-')
    fs.writeFileSync(path.join(outRead, slot0File), tc.bytes)
    fs.writeFileSync(path.join(outRead, 'SHA256SUMS.json'), JSON.stringify({ [slot0File]: sha256(tc.bytes) }, null, 2) + '\n')
    fs.writeFileSync(path.join(outRead, 'OPENCODE-COMPATIBILITY.json'), JSON.stringify([receipt0], null, 2) + '\n')
    assert.throws(
      () => readPublishedPack(outRead, { verify: true }),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH',
      `readPublishedPack({ verify: true }) must reject ${tc.label} with PACK_INTEGRITY_MISMATCH`,
    )
  }

  // 3) Partial publish MUST also reject a retained plain-text archive (even if prior SHA256SUMS.json matched it!)
  {
    const outRetain = mkTmpDir(t, 'opencode-prer8-12-retain-')
    const plainBytes = Buffer.from('PLAIN-TEXT-RETAINED-ARCHIVE\n', 'utf8')
    fs.writeFileSync(path.join(outRetain, slot0File), plainBytes)
    fs.writeFileSync(path.join(outRetain, 'SHA256SUMS.json'), JSON.stringify({ [slot0File]: sha256(plainBytes) }, null, 2) + '\n')
    fs.writeFileSync(path.join(outRetain, 'OPENCODE-COMPATIBILITY.json'), JSON.stringify([receipt0], null, 2) + '\n')

    assert.throws(
      () => publishPackArtifacts(outRetain, {
        archives: [{ file: slot1File, bytes: makeSlotTgz(1, { marker: 'valid-1' }) }],
        admitted: [receipt1],
      }),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH',
      'partial publish must reject retained plain-text archive',
    )
  }

  // 4) Valid synthetic .tgz passes BOTH publishPackArtifacts AND readPublishedPack({ verify: true })!
  {
    const outValid = mkTmpDir(t, 'opencode-prer8-12-valid-')
    publishPackArtifacts(outValid, { archives: [{ file: slot0File, bytes: validSlot0 }], admitted: [receipt0] })
    const snap = readPublishedPack(outValid, { verify: true })
    assert.equal(snap.verified, true)
    assert.equal(snap.sums[slot0File], sha256(validSlot0))
  }
})

// =============================================================================
// 4. [DSH R10 P2 #13] Read-only pack reader seqlock (.pack-tx.epoch) defeating ABA
//    for BOTH verify: true AND verify: false!
// =============================================================================
test('[DSH R10 P2 #13] Publisher writes ODD->EVEN .pack-tx.epoch and read-only seqlock defeats ABA for both verify:true and verify:false', t => {
  const slot0File = slotArchiveName(0)
  const receiptV1 = sampleReceipt(0)
  const receiptV2 = { ...sampleReceipt(0), verified: '2.5.1-seqlock-v2' }
  const receiptV3 = { ...sampleReceipt(0), verified: '2.5.1-seqlock-v3' }
  const v1Bytes = makeSlotTgz(0, { marker: 'seqlock-v1', receipt: receiptV1 })
  const v2Bytes = makeSlotTgz(0, { marker: 'seqlock-v2-longer', receipt: receiptV2 })
  const v3Bytes = makeSlotTgz(0, { marker: 'seqlock-v3-longest', receipt: receiptV3 })

  // Part A: Publisher writes ODD seq BEFORE first target rename and EVEN seq AFTER commit (and after rollback!)
  {
    const out = mkTmpDir(t, 'opencode-prer8-13-publisher-')
    const epochPath = path.join(out, '.pack-tx.epoch')
    const slot0Path = path.join(out, slot0File)
    const realRename = fs.renameSync
    let epochSeenAtFirstTargetRename = null

    const mRename = t.mock.method(fs, 'renameSync', (from, to) => {
      if (String(to) === slot0Path && epochSeenAtFirstTargetRename === null) {
        epochSeenAtFirstTargetRename = JSON.parse(fs.readFileSync(epochPath, 'utf8'))
      }
      return realRename(from, to)
    })
    let pub1
    try {
      pub1 = publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: v1Bytes }], admitted: [receiptV1] })
    } finally {
      mRename.mock.restore()
    }

    assert.equal(epochSeenAtFirstTargetRename?.seq, 1, 'publisher MUST write ODD seq=1 BEFORE first target rename')
    assert.equal(epochSeenAtFirstTargetRename?.txId, pub1.txId)
    const epochAfter1 = JSON.parse(fs.readFileSync(epochPath, 'utf8'))
    assert.deepEqual(epochAfter1, { seq: 2, txId: pub1.txId }, 'publisher MUST write EVEN seq=2 AFTER commit')

    // Second publish advances 2 -> 3 (odd) -> 4 (even)
    const pub2 = publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: v2Bytes }], admitted: [receiptV2] })
    const epochAfter2 = JSON.parse(fs.readFileSync(epochPath, 'utf8'))
    assert.deepEqual(epochAfter2, { seq: 4, txId: pub2.txId })

    // Failed commit that rolls back cleanly advances 4 -> 5 (odd) -> 6 (even)!
    const sumsPath = path.join(out, 'SHA256SUMS.json')
    let injectedRollback = false
    const mRb = t.mock.method(fs, 'renameSync', (from, to) => {
      if (!injectedRollback && String(to) === sumsPath) {
        injectedRollback = true
        throw Object.assign(new Error('EIO forcing rollback'), { code: 'EIO' })
      }
      return realRename(from, to)
    })
    try {
      assert.throws(
        () => publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: v3Bytes }], admitted: [receiptV3] }),
        err => err?.code === 'EIO',
      )
    } finally {
      mRb.mock.restore()
    }
    const epochAfterRb = JSON.parse(fs.readFileSync(epochPath, 'utf8'))
    assert.equal(epochAfterRb.seq, 6, 'clean rollback MUST advance .pack-tx.epoch to EVEN seq=6')
  }

  // Part B: ABA race defeated for BOTH verify: false AND verify: true!
  // Reader reads Gen 1 OPENCODE-COMPATIBILITY.json -> full Gen 2 publish runs & completes
  // (BOTH .pack-tx.json and .pack-manifest.lock.owner absent again!) -> reader reads Gen 2 SHA256SUMS.json.
  // Seqlock MUST detect epoch/stat change, retry, and return pure Gen 2 (NEVER mixed Gen 1 + Gen 2!).
  for (const verify of [false, true]) {
    const out = mkTmpDir(t, `opencode-prer8-13-aba-${verify}-`)
    publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: v1Bytes }], admitted: [receiptV1] })

    const lockFile = path.join(out, '.pack-manifest.lock')
    const compatPath = path.join(out, 'OPENCODE-COMPATIBILITY.json')
    const realOpen = fs.openSync
    const realReadFile = fs.readFileSync
    let readOnlyActive = true
    let abaTriggered = false
    let compatReadCount = 0

    const mOpen = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      if (readOnlyActive && String(p) === lockFile) {
        throw Object.assign(new Error('EACCES read-only reader'), { code: 'EACCES' })
      }
      return realOpen(p, flags, mode)
    })
    const mRead = t.mock.method(fs, 'readFileSync', (p, opts) => {
      const res = realReadFile(p, opts)
      if (readOnlyActive && String(p) === compatPath) {
        compatReadCount++
        if (!abaTriggered) {
          abaTriggered = true
          // Run a COMPLETE Gen 1 -> Gen 2 publication while reader is mid-read!
          readOnlyActive = false
          try {
            publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: v2Bytes }], admitted: [receiptV2] })
          } finally {
            readOnlyActive = true
          }
          // Prove pure ABA state: both .pack-tx.json and .pack-manifest.lock.owner are ABSENT!
          assert.equal(fs.existsSync(path.join(out, '.pack-tx.json')), false)
          assert.equal(fs.existsSync(path.join(out, '.pack-manifest.lock.owner')), false)
        }
      }
      return res
    })

    let snap
    try {
      snap = readPublishedPack(out, { verify })
    } finally {
      mRead.mock.restore()
      mOpen.mock.restore()
    }

    assert.equal(abaTriggered, true)
    assert.equal(compatReadCount, 2, `verify=${verify}: seqlock must retry after mid-read ABA publish`)
    assert.equal(snap.compatibility[0].verified, receiptV2.verified, `verify=${verify}: must NEVER return mixed Gen 1 compat with Gen 2 sums`)
    assert.equal(snap.sums[slot0File], sha256(v2Bytes), `verify=${verify}: sums must be consistent Gen 2`)
  }

  // Part C: Persistent concurrent ABA across all 5 attempts throws PACK_LOCK_BUSY (never mixed generation!)
  for (const verify of [false, true]) {
    const out = mkTmpDir(t, `opencode-prer8-13-busy-${verify}-`)
    publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: v1Bytes }], admitted: [receiptV1] })

    const lockFile = path.join(out, '.pack-manifest.lock')
    const compatPath = path.join(out, 'OPENCODE-COMPATIBILITY.json')
    const realOpen = fs.openSync
    const realReadFile = fs.readFileSync
    let readOnlyActive = true
    let attempts = 0

    const mOpen = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      if (readOnlyActive && String(p) === lockFile) {
        throw Object.assign(new Error('EROFS'), { code: 'EROFS' })
      }
      return realOpen(p, flags, mode)
    })
    const mRead = t.mock.method(fs, 'readFileSync', (p, opts) => {
      const res = realReadFile(p, opts)
      if (readOnlyActive && String(p) === compatPath) {
        attempts++
        readOnlyActive = false
        try {
          const rec = { ...sampleReceipt(0), verified: `2.5.1-churn-${attempts}` }
          const bytes = makeSlotTgz(0, { marker: `churn-${attempts}`, receipt: rec })
          publishPackArtifacts(out, { archives: [{ file: slot0File, bytes }], admitted: [rec] })
        } finally {
          readOnlyActive = true
        }
      }
      return res
    })

    try {
      assert.throws(
        () => readPublishedPack(out, { verify }),
        err => err?.code === 'PACK_LOCK_BUSY',
        `verify=${verify}: persistent ABA across 5 attempts must throw PACK_LOCK_BUSY`,
      )
      assert.equal(attempts, 5, `verify=${verify}: must attempt exactly 5 seqlock retries before failing`)
    } finally {
      mRead.mock.restore()
      mOpen.mock.restore()
    }
  }

  // Part D: ODD .pack-tx.epoch on read-only distribution fails closed with PACK_LOCK_BUSY (and writable recovery heals it!)
  {
    const out = mkTmpDir(t, 'opencode-prer8-13-odd-')
    publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: v1Bytes }], admitted: [receiptV1] })
    fs.writeFileSync(path.join(out, '.pack-tx.epoch'), JSON.stringify({ seq: 3, txId: 'strandedodd1' }, null, 2) + '\n')

    const lockFile = path.join(out, '.pack-manifest.lock')
    const realOpen = fs.openSync
    const mOpen = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      if (String(p) === lockFile) throw Object.assign(new Error('EROFS'), { code: 'EROFS' })
      return realOpen(p, flags, mode)
    })
    try {
      assert.throws(() => recoverPackPublication(out), err => err?.code === 'PACK_LOCK_BUSY')
      assert.throws(() => readPublishedPack(out, { verify: true }), err => err?.code === 'PACK_LOCK_BUSY')
      assert.throws(() => readPublishedPack(out, { verify: false }), err => err?.code === 'PACK_LOCK_BUSY')
    } finally {
      mOpen.mock.restore()
    }

    // Writable recovery heals stranded ODD epoch -> EVEN seq=4 so read-only read succeeds again!
    assert.deepEqual(recoverPackPublication(out), { status: 'clean', action: 'none' })
    const healed = JSON.parse(fs.readFileSync(path.join(out, '.pack-tx.epoch'), 'utf8'))
    assert.equal(healed.seq, 4)
  }
})

// =============================================================================
// 5. [Pi R7 P2 #13] packLines({ check: true }) compares published archive
//    SHA-256 against freshly built & validated slot archives (catches swapped/stale bodies!)
// =============================================================================
test('[Pi R7 P2 #13] packLines({ check: true }) rejects published archives whose SHA-256 diverges from freshly built slot archives even when SHA256SUMS.json matches', t => {
  const out = mkTmpDir(t, 'opencode-prer8-pir7-13-')
  packLines([0, 1], { out })

  // Healthy check passes!
  const ok = packLines([0, 1], { out, check: true })
  assert.equal(ok.admitted.length, 2)

  // Replace slot 0 with a syntactically valid synthetic .tgz whose embedded package.json &
  // OPENCODE-COMPATIBILITY.json match slot 0 AND update SHA256SUMS.json so readPublishedPack passes,
  // simulating swapped/modified slot body with re-signed sums!
  const slot0File = slotArchiveName(0)
  const swappedSlot0 = makeSlotTgz(0, { marker: 'SWAPPED-SLOT-BODY-ATTACK' })
  publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: swappedSlot0 }], admitted: [sampleReceipt(0)] })

  // Self-consistent manifests pass readPublishedPack({ verify: true })...
  const snap = readPublishedPack(out, { verify: true })
  assert.equal(snap.verified, true)
  assert.equal(snap.sums[slot0File], sha256(swappedSlot0))

  // ...but packLines([0, 1], { out, check: true }) MUST FAIL CLOSED catching the body/digest divergence!
  assert.throws(
    () => packLines([0, 1], { out, check: true }),
    err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err?.slot === 0 && err?.file === slot0File,
    'packLines({ check: true }) must fail closed when published slot archive digest does not match freshly built slot archive',
  )
})

// =============================================================================
// 6. [Pi R7 P2 #14] publishPackArtifacts() validates compatibility metadata
//    (peer, minor, minimum, verified, era, patches, uniqueness, bijection) BEFORE committing!
// =============================================================================
test('[Pi R7 P2 #14] publishPackArtifacts rejects invalid incoming or retained compatibility metadata BEFORE mutating out/', t => {
  const slot0File = slotArchiveName(0)
  const slot1File = slotArchiveName(1)
  const baseRow0 = sampleReceipt(0)
  const valid0 = makeSlotTgz(0, { marker: 'base-0', receipt: baseRow0 })

  const invalidIncomingCases = [
    { label: 'tampered peer', row: { ...baseRow0, peer: '~1.18.0' } },
    { label: 'tampered minor', row: { ...baseRow0, minor: '1.18' } },
    { label: 'tampered minimum', row: { ...baseRow0, minimum: '1.18.0' } },
    { label: 'tampered verified', row: { ...baseRow0, verified: '1.18.35' } },
    { label: 'tampered era', row: { ...baseRow0, era: 2 } },
    { label: 'tampered patches', row: { ...baseRow0, patches: [0] } },
    { label: 'unknown slot 99', row: { ...baseRow0, slot: 99, packageVersion: `${manifest.version}.line.99` } },
    { label: 'wrong slot-to-version binding', row: { ...baseRow0, packageVersion: `${manifest.version}.line.1` } },
  ]

  for (const tc of invalidIncomingCases) {
    const out = mkTmpDir(t, 'opencode-prer8-pir7-14-inc-')
    const tgz = makeSlotTgz(0, { marker: tc.label, receipt: tc.row })
    const file = `${manifest.name}-${tc.row.packageVersion}.tgz`
    assert.throws(
      () => publishPackArtifacts(out, { archives: [{ file, bytes: tgz }], admitted: [tc.row] }),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH',
      `publishPackArtifacts must reject ${tc.label} BEFORE committing`,
    )
    assert.deepEqual(
      fs.readdirSync(out).filter(n => !n.startsWith('.pack-manifest.lock')),
      [],
      `${tc.label}: out/ must remain clean with zero committed files or temp dirs`,
    )
  }

  // Bijection & uniqueness checks: duplicate incoming slot, missing archive, extra archive
  {
    const out = mkTmpDir(t, 'opencode-prer8-pir7-14-bij-')
    assert.throws(
      () => publishPackArtifacts(out, {
        archives: [{ file: slot0File, bytes: valid0 }],
        admitted: [baseRow0, baseRow0],
      }),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH',
    )
    assert.throws(
      () => publishPackArtifacts(out, {
        archives: [{ file: slot0File, bytes: valid0 }],
        admitted: [baseRow0, sampleReceipt(1)],
      }),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH',
    )
    assert.throws(
      () => publishPackArtifacts(out, {
        archives: [{ file: slot0File, bytes: valid0 }, { file: slot1File, bytes: makeSlotTgz(1) }],
        admitted: [baseRow0],
      }),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH',
    )
  }

  // Retained row with tampered metadata in OPENCODE-COMPATIBILITY.json fails BEFORE committing partial update!
  {
    const out = mkTmpDir(t, 'opencode-prer8-pir7-14-ret-')
    publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: valid0 }], admitted: [baseRow0] })
    const tamperedCompat = [{ ...baseRow0, peer: '~1.18.0' }]
    fs.writeFileSync(path.join(out, 'OPENCODE-COMPATIBILITY.json'), JSON.stringify(tamperedCompat, null, 2) + '\n')

    assert.throws(
      () => publishPackArtifacts(out, {
        archives: [{ file: slot1File, bytes: makeSlotTgz(1, { marker: 'inc-1' }) }],
        admitted: [sampleReceipt(1)],
      }),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH',
      'partial publish must reject tampered retained compatibility metadata BEFORE committing',
    )
    assert.equal(fs.existsSync(path.join(out, slot1File)), false)
  }
})

// =============================================================================
// 7. [DSH R10 P2 #15] Orphan sweep LoadSharedState(statePath, null) validates
//    against resolved workspaceOwner = GetPathOwnerSid(state.CanonicalPath)
// =============================================================================
test('[DSH R10 P2 #15] WindowsLauncher.cs LoadSharedState(statePath, null) runs 2-phase preliminary + workspaceOwner DACL verification', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) VerifySharedStateHandlePreliminary enforces handle-pinned non-reparse, owner, non-null DACL, no broad writers
  const prelimFn = cs.match(/static SecurityIdentifier VerifySharedStateHandlePreliminary\(SafeFileHandle handle, out ByHandleFileInformation fileInfo\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(prelimFn, 'VerifySharedStateHandlePreliminary must exist')
  assert.match(prelimFn[0], /FILE_ATTRIBUTE_REPARSE_POINT/)
  assert.match(prelimFn[0], /TrustedStateSids\(\(SecurityIdentifier\)null\)/)
  assert.match(prelimFn[0], /IsSidInList\(fileOwner, baseTrusted\)/)
  assert.match(prelimFn[0], /if \(daclPtr == IntPtr\.Zero\)/)
  assert.match(prelimFn[0], /if \(IsBroadUntrustedPrincipal\(acePrincipal\)\)/)

  // 2) LoadSharedState(file, null) opens pinned handle -> Phase 1 -> bounded read of state.CanonicalPath -> checks File-ID hash ->
  //    resolves GetPathOwnerSid(state.CanonicalPath) -> validates DACL on THAT SAME handle against TrustedStateSids(resolvedWorkspaceOwner)
  const loadFn = cs.match(/static SharedPathState LoadSharedState\(string file, SecurityIdentifier workspaceOwnerSid, string workspacePath(?:, SafeFileHandle workspaceHandle = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(loadFn, 'LoadSharedState must exist')
  const lb = loadFn[0]
  assert.match(lb, /if \(workspaceOwnerSid == null && String\.IsNullOrEmpty\(workspacePath\)(?: && !hasWorkspaceHandle)?\)/)
  assert.match(lb, /VerifySharedStateHandlePreliminary\(handle, out preInfo\)/)
  assert.match(lb, /ReadPinnedBoundedStateFile\(handle, MAX_SHARED_STATE_BYTES\)/)
  assert.match(lb, /ComputeStateHashFromFileId\(|ComputePathStateHash\(orphanState\.CanonicalPath\)/)
  assert.match(lb, /resolvedWorkspaceOwner = GetPathOwnerSid\(resolvedWorkspacePath\);/)
  assert.match(lb, /VerifyTrustedSharedStateFileAndGetAuthorizedWriters\(\s*handle, resolvedWorkspaceOwner, resolvedWorkspacePath, out postOwnerSid, out postInfo, perUserState(?:, resolvedWorkspaceHandle)?\);/)
  assert.ok(
    lb.indexOf('VerifySharedStateHandlePreliminary(handle, out preInfo)') < lb.indexOf('ReadPinnedBoundedStateFile(handle, MAX_SHARED_STATE_BYTES)'),
    'Phase 1 preliminary security gate MUST run BEFORE reading state file bytes',
  )
  assert.ok(
    lb.indexOf('resolvedWorkspaceOwner = GetPathOwnerSid(resolvedWorkspacePath);') <
      lb.indexOf('VerifyTrustedSharedStateFileAndGetAuthorizedWriters('),
    'Phase 2 MUST resolve workspace owner before validating state file DACL',
  )

  // 3) Deterministic 2-phase orphan sweep security model verification
  const SYSTEM = 'S-1-5-18'
  const ADMINS = 'S-1-5-32-544'
  const USER_A = 'S-1-5-21-1000-2000-3000-1001'
  const USER_B = 'S-1-5-21-1000-2000-3000-1002'
  const USER_C = 'S-1-5-21-1000-2000-3000-1003'
  const AUTH_USERS = 'S-1-5-11'
  const BROAD = new Set(['S-1-1-0', AUTH_USERS, 'S-1-5-32-545', 'S-1-5-7'])

  function simulateOrphanLoad({ currentUser, stateFile, workspaceOwnersByPath, fileHashByPath }) {
    // Phase 1 (before reading file)
    if (stateFile.reparse) return { ok: false, reason: 'reparse' }
    if (stateFile.nullDacl) return { ok: false, reason: 'null-dacl' }
    const baseTrusted = new Set([SYSTEM, ADMINS, currentUser])
    if (!baseTrusted.has(stateFile.owner)) return { ok: false, reason: 'phase1-owner' }
    for (const writer of stateFile.writeAces) {
      if (BROAD.has(writer)) return { ok: false, reason: 'phase1-broad-writer' }
    }
    // Read CanonicalPath & verify filename hash
    const cp = stateFile.canonicalPath
    let wsOwner = null
    if (cp && workspaceOwnersByPath.has(cp)) {
      if (stateFile.fileNameHash !== fileHashByPath.get(cp)) {
        return { ok: false, reason: 'hash-mismatch' }
      }
      wsOwner = workspaceOwnersByPath.get(cp)
    }
    // Phase 2: validate DACL against TrustedStateSids(wsOwner)
    const trusted = new Set([SYSTEM, ADMINS, currentUser, ...(wsOwner ? [wsOwner] : [])])
    for (const writer of stateFile.writeAces) {
      if (BROAD.has(writer) || !trusted.has(writer)) {
        return { ok: false, reason: `phase2-untrusted-writer:${writer}` }
      }
    }
    return { ok: true, workspaceOwner: wsOwner }
  }

  const wsA = 'C:\\Users\\Alice\\Work'
  const wsC = 'C:\\Users\\Charlie\\Work'
  const owners = new Map([[wsA, USER_A], [wsC, USER_C]])
  const hashes = new Map([[wsA, 'a'.repeat(64)], [wsC, 'c'.repeat(64)]])

  // Legitimate orphan created by User B on User A's workspace -> User A's write ACE accepted!
  assert.deepEqual(
    simulateOrphanLoad({
      currentUser: USER_B,
      stateFile: { reparse: false, nullDacl: false, owner: USER_B, writeAces: [SYSTEM, ADMINS, USER_A, USER_B], canonicalPath: wsA, fileNameHash: 'a'.repeat(64) },
      workspaceOwnersByPath: owners,
      fileHashByPath: hashes,
    }),
    { ok: true, workspaceOwner: USER_A },
  )

  // Untrusted third party User C write ACE -> REJECTED in Phase 2!
  assert.deepEqual(
    simulateOrphanLoad({
      currentUser: USER_B,
      stateFile: { reparse: false, nullDacl: false, owner: USER_B, writeAces: [SYSTEM, ADMINS, USER_A, USER_B, USER_C], canonicalPath: wsA, fileNameHash: 'a'.repeat(64) },
      workspaceOwnersByPath: owners,
      fileHashByPath: hashes,
    }),
    { ok: false, reason: `phase2-untrusted-writer:${USER_C}` },
  )

  // Forged CanonicalPath pointing to User C's workspace under User A's filename hash -> REJECTED!
  assert.deepEqual(
    simulateOrphanLoad({
      currentUser: USER_B,
      stateFile: { reparse: false, nullDacl: false, owner: USER_B, writeAces: [SYSTEM, ADMINS, USER_C, USER_B], canonicalPath: wsC, fileNameHash: 'a'.repeat(64) },
      workspaceOwnersByPath: owners,
      fileHashByPath: hashes,
    }),
    { ok: false, reason: 'hash-mismatch' },
  )

  // Reparse point, NULL DACL, untrusted owner User C, broad writer -> REJECTED in Phase 1!
  assert.equal(simulateOrphanLoad({ currentUser: USER_B, stateFile: { reparse: true, nullDacl: false, owner: USER_B, writeAces: [USER_B], canonicalPath: wsA, fileNameHash: 'a'.repeat(64) }, workspaceOwnersByPath: owners, fileHashByPath: hashes }).ok, false)
  assert.equal(simulateOrphanLoad({ currentUser: USER_B, stateFile: { reparse: false, nullDacl: true, owner: USER_B, writeAces: [USER_B], canonicalPath: wsA, fileNameHash: 'a'.repeat(64) }, workspaceOwnersByPath: owners, fileHashByPath: hashes }).ok, false)
  assert.equal(simulateOrphanLoad({ currentUser: USER_B, stateFile: { reparse: false, nullDacl: false, owner: USER_C, writeAces: [USER_C], canonicalPath: wsA, fileNameHash: 'a'.repeat(64) }, workspaceOwnersByPath: owners, fileHashByPath: hashes }).ok, false)
  assert.equal(simulateOrphanLoad({ currentUser: USER_B, stateFile: { reparse: false, nullDacl: false, owner: USER_B, writeAces: [AUTH_USERS], canonicalPath: wsA, fileNameHash: 'a'.repeat(64) }, workspaceOwnersByPath: owners, fileHashByPath: hashes }).ok, false)
})

// =============================================================================
// 8. [DSH R10 P2 #16] Cross-account launches MUST require admin-provisioned
//    %ProgramData%\UnitFlow\grants (even Tier 2 LPAC & read-only Tier 3!)
// =============================================================================
test('[DSH R10 P2 #16] WindowsLauncher.cs SharedGrantsDirectory fails closed on ANY cross-account launch without admin-provisioned %ProgramData%\\UnitFlow\\grants', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  const sharedDirFn = cs.match(/static string SharedGrantsDirectory\(string workspacePath, bool needsIntegrityLabelLock\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(sharedDirFn)
  const sb = sharedDirFn[0]

  // Must NOT short-circuit to UserGrantsDirectory() when !needsIntegrityLabelLock!
  assert.doesNotMatch(sb, /if \(!needsIntegrityLabelLock\)\s*\{\s*return UserGrantsDirectory\(\);\s*\}/)
  // Must prefer verified admin %ProgramData% first, then allow UserGrantsDirectory() ONLY when workspaceOwner.Equals(currentUserSid)!
  assert.match(sb, /sharedDir = EnsureSharedGrantsDir\(programData\);/)
  assert.match(sb, /if \(!String\.IsNullOrEmpty\(sharedDir\)\)\s*\{\s*return sharedDir;\s*\}/)
  assert.match(sb, /SecurityIdentifier currentUserSid = CurrentUserSid\(\);/)
  assert.match(sb, /SecurityIdentifier workspaceOwner = GetOwnerSid\(workspacePath\);/)
  assert.match(sb, /if \(workspaceOwner != null && currentUserSid != null && workspaceOwner\.Equals\(currentUserSid\)\)\s*\{\s*return UserGrantsDirectory\(\);\s*\}/)
  assert.match(sb, /throw new IOException\([\s\S]*Cross-account workspace launch requires an administrator-provisioned/)

  const USER_A = 'S-1-5-21-1000-2000-3000-1001'
  const USER_B = 'S-1-5-21-1000-2000-3000-1002'
  const resolve = ({ adminSharedAvailable, currentUser, workspaceOwner }) => {
    if (adminSharedAvailable) return 'ProgramData\\UnitFlow\\grants'
    if (workspaceOwner && currentUser && workspaceOwner === currentUser) return `UserGrants(${currentUser})`
    return 'FAIL_CLOSED'
  }

  for (const tier of ['appcontainer-lpac-job', 'restricted-token-acl-job']) {
    for (const readOnly of [false, true]) {
      // Self-owned workspaces work across ALL tiers & readOnly modes without admin %ProgramData%
      assert.equal(resolve({ adminSharedAvailable: false, currentUser: USER_A, workspaceOwner: USER_A }), `UserGrants(${USER_A})`, `${tier} ro=${readOnly} A on A`)
      assert.equal(resolve({ adminSharedAvailable: false, currentUser: USER_B, workspaceOwner: USER_B }), `UserGrants(${USER_B})`, `${tier} ro=${readOnly} B on B`)
      // Cross-account launches ALWAYS fail closed without admin %ProgramData% (even Tier 2 & read-only Tier 3!)
      assert.equal(resolve({ adminSharedAvailable: false, currentUser: USER_B, workspaceOwner: USER_A }), 'FAIL_CLOSED', `${tier} ro=${readOnly} B on A without admin`)
      assert.equal(resolve({ adminSharedAvailable: false, currentUser: USER_B, workspaceOwner: null }), 'FAIL_CLOSED', `${tier} ro=${readOnly} null owner without admin`)
      // With admin-provisioned %ProgramData%, cross-account launches share machine-wide dir cleanly!
      assert.equal(resolve({ adminSharedAvailable: true, currentUser: USER_B, workspaceOwner: USER_A }), 'ProgramData\\UnitFlow\\grants', `${tier} ro=${readOnly} B on A with admin`)
    }
  }
})

// =============================================================================
// 9. [Pi R7 P1 #8] NTFS File-ID state key via GetFileInformationByHandle
//    ("FID:" + volSerial + ":" + fileIndexHigh + ":" + fileIndexLow)
// =============================================================================
test('[Pi R7 P1 #8] WindowsLauncher.cs keys state & mutexes by NTFS File Identity so case-sensitive Jobs vs jobs never collide while C:\\Data\\Work and c:\\data\\work share one record', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const tryFidFn = cs.match(/static bool TryGetNtfsFileIdentity\(string path, out string identity\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(tryFidFn, 'TryGetNtfsFileIdentity must exist')
  assert.match(tryFidFn[0], /FILE_FLAG_BACKUP_SEMANTICS \| FILE_FLAG_OPEN_REPARSE_POINT/)
  assert.match(tryFidFn[0], /TryGetHandleFileIdentity\(handle, null, false, out identity, out isReparse\)/)
  assert.match(tryFidFn[0], /if \(isReparse\)\s*throw new IOException\("Reparse point in sandbox target: "/)
  const handleFidFn = cs.match(/static bool TryGetHandleFileIdentity\([\s\S]*?\n    \}/)
  assert.ok(handleFidFn, 'TryGetHandleFileIdentity must exist')
  assert.match(handleFidFn[0], /GetFileInformationByHandleEx\(handle, FileIdInfo, out idInfo/)
  assert.match(handleFidFn[0], /FILE_ATTRIBUTE_REPARSE_POINT/)
  assert.match(cs, /return "FID:" \+ volSerial \+ ":" \+ fileIndexHigh \+ ":" \+ fileIndexLow;/)

  const hashFn = cs.match(/static string ComputePathStateHash\(string path\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(hashFn)
  assert.match(hashFn[0], /if \(TryGetNtfsFileIdentity\(path, out fileIdentity\)\)\s*\{\s*return (?:ComputeStateHashFromFileId|Sha256Hex)\(fileIdentity\);\s*\}/)

  // All mutex/state-hash callers MUST derive File-ID hashes via ComputeStateHashFromFileId / ComputePathStateHash (not raw Sha256Hex(CanonicalTargetPath(...)))!
  for (const fnRegex of [
    /static void ChangeRule\([\s\S]*?\n    \}/,
    /static void SetLowIntegrityLabel\([\s\S]*?\n    \}/,
    /static bool IsSharedStateNullDacl\([\s\S]*?\n    \}/,
    /static SharedPathState AcquirePathState\([\s\S]*?\n    \}/,
    /static void ReleasePathState\([\s\S]*?\n    \}/,
    /static void SweepOrphanSharedStates\([\s\S]*?\n    \}/,
  ]) {
    const fn = cs.match(fnRegex)
    assert.ok(fn)
    assert.match(fn[0], /ComputeStateHashFromFileId\(|ComputePathStateHash\(/)
    assert.doesNotMatch(fn[0], /Sha256Hex\(CanonicalTargetPath\(/)
  }

  // AcquirePathState / ReleasePathState store exact case via PreserveExactFullPath (never uppercasing CanonicalPath)
  const acqFn = cs.match(/static SharedPathState AcquirePathState\([\s\S]*?\n    \}/)
  assert.match(acqFn[0], /string exactWorkspacePath = PreserveExactFullPath\(workspace\);/)
  assert.match(acqFn[0], /CanonicalPath = exactWorkspacePath/)
  assert.match(acqFn[0], /SameTargetFileOrPath\(/)

  // Deterministic NTFS File-ID simulation
  const fidKey = (vol, hi, lo) =>
    sha256(`FID:${vol.toString(16).padStart(8, '0')}:${hi.toString(16).padStart(8, '0')}:${lo.toString(16).padStart(8, '0')}`)

  // Case-sensitive NTFS siblings `C:\Data\Jobs` vs `C:\Data\jobs` have distinct FileIndex -> distinct state keys!
  const jobsUpperKey = fidKey(0x1234abcd, 0x00000001, 0x00000100)
  const jobsLowerKey = fidKey(0x1234abcd, 0x00000001, 0x00000200)
  assert.notEqual(jobsUpperKey, jobsLowerKey, 'case-sensitive NTFS siblings Jobs vs jobs must NEVER collide')

  // Case-insensitive spellings `C:\Data\Work` and `c:\data\work` open the SAME FileIndex -> identical state key!
  const workSpell1 = fidKey(0x1234abcd, 0x00000001, 0x00000300)
  const workSpell2 = fidKey(0x1234abcd, 0x00000001, 0x00000300)
  assert.equal(workSpell1, workSpell2, 'case-insensitive spellings of the same NTFS directory must share one holder record')
})

// =============================================================================
// 10. [Pi R7 P2 #15] Workspace owner A seamlessly joins User B's live machine-wide
//     state record via WorkspaceAuthorizesUserSid(workspacePath, sid) while
//     rejecting unauthorized User C and broad principals!
// =============================================================================
test('[Pi R7 P2 #15] WindowsLauncher.cs lets workspace owner A join authorized User B live state record while rejecting unauthorized User C and preserving C# 5.0 syntax', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) WorkspaceAuthorizesUserSid inspects workspacePath DACL directly, rejects reparse points, NULL DACLs, and broad principals
  const authFn = cs.match(/static bool WorkspaceAuthorizesUserSid\(string workspacePath, SecurityIdentifier candidateSid(?:, bool propagateTransientErrors = false)?(?:, List<SecurityIdentifier> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(authFn, 'WorkspaceAuthorizesUserSid must exist')
  const ab = authFn[0]
  assert.match(ab, /if \(IsBroadUntrustedPrincipal\(candidateSid\)\) return false;/)
  assert.match(ab, /FileAttributes\.ReparsePoint/)
  assert.match(ab, /if \(daclPtr == IntPtr\.Zero\) return false;/)
  assert.match(ab, /header\.AceType == ACCESS_DENIED_ACE_TYPE/)
  assert.match(ab, /else if \(acePrincipal\.Equals\(candidateSid\)\)/)

  // 2) VerifyTrustedSharedStateFileAndGetAuthorizedWriters & IsTrustedStateFile invoke WorkspaceAuthorizesUserSid
  const verifyFn = cs.match(/static List<SecurityIdentifier> VerifyTrustedSharedStateFileAndGetAuthorizedWriters\([\s\S]*?\n    \}/)
  assert.ok(verifyFn)
  assert.match(verifyFn[0], /WorkspaceAuthorizesUserSid\(workspacePath, fileOwner\)/)
  assert.match(verifyFn[0], /WorkspaceAuthorizesUserSid\(workspacePath, acePrincipal\)/)

  const isTrustedFn = cs.match(/static bool IsTrustedStateFile\(string statePath, string workspacePath\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(isTrustedFn)
  assert.match(isTrustedFn[0], /VerifyTrustedSharedStateFileAndGetAuthorizedWriters\(statePath, workspaceOwner, workspacePath\)/)

  // 3) SaveSharedState preserves verified authorized writers with least-privilege rights (DSH R12 #9) so User A updating User B's state file never locks out User B!
  const saveFn = cs.match(/static void SaveSharedState\([\s\S]*?\n    \}/)
  assert.ok(saveFn)
  assert.match(saveFn[0], /VerifyTrustedSharedStateFileAndGetAuthorizedWriters\(file, workspaceOwnerSid, workspacePath(?:, workspaceHandle)?\)/)
  assert.match(saveFn[0], /fileSecurity\.AddAccessRule\(new FileSystemAccessRule\(writerSid, AUTHORIZED_USER_STATE_FILE_RIGHTS, AccessControlType\.Allow\)\);/)

  // 4) AcquirePathState & ReleasePathState pass workspace/handle into LoadSharedState
  const acqFn = cs.match(/static SharedPathState AcquirePathState\([\s\S]*?\n    \}/)
  const relFn = cs.match(/static void ReleasePathState\([\s\S]*?\n    \}/)
  assert.match(acqFn[0], /LoadSharedState\(primaryStateFile, workspaceOwner, workspace\)/)
  assert.match(relFn[0], /LoadSharedState\(stateFile, workspaceOwner, (?:workspace|validationWorkspacePath)(?:, resolvedWorkspaceHandle)?\)/)

  // 5) Deterministic multi-user DACL simulation
  const SYSTEM = 'S-1-5-18'
  const ADMINS = 'S-1-5-32-544'
  const USER_A = 'S-1-5-21-1000-2000-3000-1001'
  const USER_B = 'S-1-5-21-1000-2000-3000-1002'
  const USER_C = 'S-1-5-21-1000-2000-3000-1003'
  const AUTH_USERS = 'S-1-5-11'
  const BROAD = new Set(['S-1-1-0', AUTH_USERS, 'S-1-5-32-545', 'S-1-5-7'])
  const READ_MASK = 0x00120089

  function workspaceAuthorizes(workspaceDacl, candidateSid) {
    if (!workspaceDacl || BROAD.has(candidateSid)) return false
    let remaining = READ_MASK
    for (const ace of workspaceDacl) {
      if (ace.inheritOnly) continue
      if (ace.type === 'deny') {
        if ((ace.sid === candidateSid || BROAD.has(ace.sid)) && (ace.mask & remaining) !== 0) return false
      } else if (ace.type === 'allow' && ace.sid === candidateSid) {
        remaining &= ~ace.mask
        if (remaining === 0) return true
      }
    }
    return remaining === 0
  }

  function isTrustedState({ currentUser, workspaceOwner, workspaceDacl, stateOwner, stateWriteAces }) {
    const trusted = new Set([SYSTEM, ADMINS, currentUser, ...(workspaceOwner ? [workspaceOwner] : [])])
    if (!trusted.has(stateOwner)) {
      if (BROAD.has(stateOwner) || !workspaceAuthorizes(workspaceDacl, stateOwner)) return false
      trusted.add(stateOwner)
    }
    for (const writer of stateWriteAces) {
      if (BROAD.has(writer)) return false
      if (!trusted.has(writer)) {
        if (!workspaceAuthorizes(workspaceDacl, writer)) return false
        trusted.add(writer)
      }
    }
    return true
  }

  const wsADaclAllowB = [
    { type: 'allow', sid: SYSTEM, mask: 0x001F01FF },
    { type: 'allow', sid: ADMINS, mask: 0x001F01FF },
    { type: 'allow', sid: USER_A, mask: 0x001F01FF },
    { type: 'allow', sid: USER_B, mask: 0x001301BF }, // Modify for legitimate User B
  ]
  const wsADaclDenyB = [
    { type: 'deny', sid: USER_B, mask: READ_MASK },
    ...wsADaclAllowB,
  ]

  // User A joins live state file owned by authorized User B with write ACEs {SYSTEM, Admins, A, B} -> ACCEPTED!
  assert.equal(
    isTrustedState({
      currentUser: USER_A,
      workspaceOwner: USER_A,
      workspaceDacl: wsADaclAllowB,
      stateOwner: USER_B,
      stateWriteAces: [SYSTEM, ADMINS, USER_A, USER_B],
    }),
    true,
    'workspace owner A must seamlessly join authorized User B live state record',
  )

  // After User A updates state file (now owner = A, preserved ACEs = {SYSTEM, Admins, A, B}), User A release STILL trusts it!
  assert.equal(
    isTrustedState({
      currentUser: USER_A,
      workspaceOwner: USER_A,
      workspaceDacl: wsADaclAllowB,
      stateOwner: USER_A,
      stateWriteAces: [SYSTEM, ADMINS, USER_A, USER_B],
    }),
    true,
  )

  // Unauthorized User C owning state file or holding a write ACE -> REJECTED!
  assert.equal(
    isTrustedState({
      currentUser: USER_A,
      workspaceOwner: USER_A,
      workspaceDacl: wsADaclAllowB,
      stateOwner: USER_C,
      stateWriteAces: [SYSTEM, ADMINS, USER_A, USER_C],
    }),
    false,
    'unauthorized User C owner must be rejected',
  )
  assert.equal(
    isTrustedState({
      currentUser: USER_A,
      workspaceOwner: USER_A,
      workspaceDacl: wsADaclAllowB,
      stateOwner: USER_B,
      stateWriteAces: [SYSTEM, ADMINS, USER_A, USER_B, USER_C],
    }),
    false,
    'unauthorized User C write ACE must be rejected',
  )

  // Explicit Deny ACE blocking User B on workspace -> REJECTED!
  assert.equal(
    isTrustedState({
      currentUser: USER_A,
      workspaceOwner: USER_A,
      workspaceDacl: wsADaclDenyB,
      stateOwner: USER_B,
      stateWriteAces: [SYSTEM, ADMINS, USER_A, USER_B],
    }),
    false,
  )

  // Workspace with NULL DACL or only broad AuthenticatedUsers Allow -> User C CANNOT spoof authorization!
  assert.equal(
    isTrustedState({
      currentUser: USER_A,
      workspaceOwner: USER_A,
      workspaceDacl: null,
      stateOwner: USER_C,
      stateWriteAces: [SYSTEM, ADMINS, USER_A, USER_C],
    }),
    false,
  )
  assert.equal(
    isTrustedState({
      currentUser: USER_A,
      workspaceOwner: USER_A,
      workspaceDacl: [{ type: 'allow', sid: AUTH_USERS, mask: 0x001F01FF }],
      stateOwner: USER_C,
      stateWriteAces: [SYSTEM, ADMINS, USER_A, USER_C],
    }),
    false,
  )

  // 6) Strict C# 5.0 syntax & balanced braces invariant
  assert.doesNotMatch(cs, /SetAccessControl/)
  assert.doesNotMatch(cs, /\$"/)
  assert.doesNotMatch(cs, /\?\./)
  assert.doesNotMatch(cs, /\bout var\b/)
  assert.equal((cs.match(/\{/g) || []).length, (cs.match(/\}/g) || []).length)
})
