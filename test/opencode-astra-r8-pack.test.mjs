// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { gunzipSync, gzipSync } from 'node:zlib'
import { fileURLToPath, pathToFileURL } from 'node:url'
import manifest from '../package.json' with { type: 'json' }
import lines from '../compat/lines.json' with { type: 'json' }
import {
  packLines,
  publishPackArtifacts,
  readPublishedPack,
  recoverPackPublication,
} from '../scripts/pack-line.mjs'

const rootDir = fileURLToPath(new URL('../', import.meta.url))
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex')
const sha512 = bytes => createHash('sha512').update(bytes).digest('hex')

function mkTmpDir(t, prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix))
  t.after(() => {
    try { fs.chmodSync(dir, 0o700) } catch {}
    try { fs.chmodSync(path.join(dir, '.pack-manifest.lock'), 0o600) } catch {}
    fs.rmSync(dir, { recursive: true, force: true })
  })
  return dir
}

function slotArchiveName(slot) {
  return `${manifest.name}-${manifest.version}${slot}.tgz`
}

function buildTarHeader(name, size, { typeFlag = '0', mode = '0000644', linkName = '', corruptChecksum = false } = {}) {
  const header = Buffer.alloc(512, 0)
  header.write(name, 0, 100, 'utf8')
  header.write(`${mode}\0`, 100, 8, 'ascii')
  header.write('0000000\0', 108, 8, 'ascii')
  header.write('0000000\0', 116, 8, 'ascii')
  header.write(size.toString(8).padStart(11, '0') + '\0', 124, 12, 'ascii')
  header.write('00000000000\0', 136, 12, 'ascii')
  header.fill(0x20, 148, 156)
  header[156] = typeFlag.charCodeAt(0)
  if (linkName) header.write(linkName, 157, 100, 'utf8')
  header.write('ustar\0', 257, 6, 'ascii')
  header.write('00', 263, 2, 'ascii')
  let sum = 0
  for (let i = 0; i < 512; i++) sum += header[i]
  if (corruptChecksum) sum += 1
  header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii')
  return header
}

function unpackTarMembers(tgzBytes) {
  const tar = gunzipSync(tgzBytes)
  const members = []
  let offset = 0
  while (offset + 512 <= tar.length) {
    const header = tar.subarray(offset, offset + 512)
    if (header.every(b => b === 0)) break
    const rawName = header.subarray(0, 100).toString('utf8').replace(/\0.*$/, '')
    const rawPrefix = header.subarray(345, 500).toString('utf8').replace(/\0.*$/, '')
    const name = rawPrefix ? `${rawPrefix}/${rawName}` : rawName
    const rawSize = header.subarray(124, 136).toString('ascii').replace(/\0.*$/, '').trim()
    const size = rawSize ? Number.parseInt(rawSize, 8) : 0
    const mode = header.subarray(100, 108).toString('ascii').replace(/\0.*$/, '').trim()
    const typeFlag = String.fromCharCode(header[156])
    const body = Buffer.from(tar.subarray(offset + 512, offset + 512 + size))
    const paddedSize = Math.ceil(size / 512) * 512
    members.push({ name, mode, typeFlag, body, header: Buffer.from(header) })
    offset += 512 + paddedSize
  }
  return { tar, members, eofOffset: offset }
}

function repackTarMembers(members, { eofZeroBlocks = 2, trailingBytes = null } = {}) {
  const chunks = []
  for (const m of members) {
    const body = Buffer.isBuffer(m.body) ? m.body : Buffer.from(m.body, 'utf8')
    chunks.push(buildTarHeader(m.name, body.byteLength, {
      typeFlag: m.typeFlag ?? '0',
      mode: m.mode ?? '0000644',
      linkName: m.linkName ?? '',
      corruptChecksum: Boolean(m.corruptChecksum),
    }))
    chunks.push(body)
    const rem = body.byteLength % 512
    if (rem !== 0) {
      const pad = Buffer.alloc(512 - rem, 0)
      if (m.corruptPaddingByte !== undefined) pad[0] = m.corruptPaddingByte
      chunks.push(pad)
    }
  }
  if (eofZeroBlocks > 0) chunks.push(Buffer.alloc(eofZeroBlocks * 512, 0))
  if (trailingBytes) chunks.push(trailingBytes)
  return gzipSync(Buffer.concat(chunks))
}

function buildRealSlotArchive(t, slot) {
  const out = mkTmpDir(t, `opencode-r8-real-slot-${slot}-`)
  const res = packLines([slot], { out })
  const file = slotArchiveName(slot)
  const bytes = fs.readFileSync(path.join(out, file))
  const receipt = res.admitted[0]
  return { file, bytes, receipt }
}

function assertRejectedByBothPublishAndRead(t, { file, bytes, receipt, label }) {
  const outPub = mkTmpDir(t, 'opencode-r8-pub-reject-')
  assert.throws(
    () => publishPackArtifacts(outPub, { archives: [{ file, bytes }], admitted: [receipt] }),
    err => err?.code === 'PACK_INTEGRITY_MISMATCH',
    `publishPackArtifacts must reject ${label} with PACK_INTEGRITY_MISMATCH`,
  )
  assert.equal(fs.existsSync(path.join(outPub, file)), false, `${label}: failed publish must not commit archive`)
  assert.equal(fs.existsSync(path.join(outPub, 'SHA256SUMS.json')), false, `${label}: failed publish must not commit sums`)
  assert.equal(fs.existsSync(path.join(outPub, '.pack-tx.json')), false, `${label}: failed publish must clean up STAGING WAL`)

  const outRead = mkTmpDir(t, 'opencode-r8-read-reject-')
  fs.writeFileSync(path.join(outRead, file), bytes)
  fs.writeFileSync(path.join(outRead, 'SHA256SUMS.json'), JSON.stringify({ [file]: sha256(bytes) }, null, 2) + '\n')
  fs.writeFileSync(path.join(outRead, 'OPENCODE-COMPATIBILITY.json'), JSON.stringify([receipt], null, 2) + '\n')
  assert.throws(
    () => readPublishedPack(outRead, { verify: true }),
    err => err?.code === 'PACK_INTEGRITY_MISMATCH',
    `readPublishedPack({ verify: true }) must reject ${label} with PACK_INTEGRITY_MISMATCH`,
  )
}

// =============================================================================
// 1. [OC R8 #10] Strict pack verification rejects archives missing declared
//    entry points (server.mjs, main, exports, bin, files) or required slot entries
// =============================================================================
test('[OC R8 #10] strict pack verification rejects missing package/server.mjs, missing exports/bin/files targets, symlink shadowing, and stripped entry declarations', t => {
  const real0 = buildRealSlotArchive(t, 0)
  const { members: real0Members } = unpackTarMembers(real0.bytes)
  assert.ok(real0Members.some(m => m.name === 'package/server.mjs'), 'real slot 0 archive must contain package/server.mjs')

  const cloneMembers = () => real0Members.map(m => ({ name: m.name, mode: m.mode, typeFlag: m.typeFlag, body: Buffer.from(m.body) }))
  const mutatePkg = (members, fn) => {
    const pkgMember = members.find(m => m.name === 'package/package.json')
    const pkg = JSON.parse(pkgMember.body.toString('utf8'))
    fn(pkg)
    pkgMember.body = Buffer.from(JSON.stringify(pkg, null, 2) + '\n', 'utf8')
    return members
  }

  // Exact audit counterexample: remove ONLY package/server.mjs from a real slot-0 archive!
  {
    const withoutServer = cloneMembers().filter(m => m.name !== 'package/server.mjs')
    assert.equal(withoutServer.length, real0Members.length - 1)
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(withoutServer),
      receipt: real0.receipt,
      label: 'slot-0 archive missing package/server.mjs',
    })
  }

  // Replace package/server.mjs with a symlink instead of a regular file
  {
    const symlinkServer = cloneMembers().map(m =>
      m.name === 'package/server.mjs'
        ? { name: 'package/server.mjs', typeFlag: '2', linkName: 'index.mjs', body: Buffer.alloc(0) }
        : m,
    )
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(symlinkServer),
      receipt: real0.receipt,
      label: 'slot-0 archive with symlink package/server.mjs',
    })
  }

  // Remove package/tui.mjs (declared in exports["./tui"] and files)
  {
    const withoutTui = cloneMembers().filter(m => m.name !== 'package/tui.mjs')
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(withoutTui),
      receipt: real0.receipt,
      label: 'slot-0 archive missing package/tui.mjs',
    })
  }

  // Remove package/adapter/opencode-host.mjs (declared in exports["./host"])
  {
    const withoutHost = cloneMembers().filter(m => m.name !== 'package/adapter/opencode-host.mjs')
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(withoutHost),
      receipt: real0.receipt,
      label: 'slot-0 archive missing package/adapter/opencode-host.mjs',
    })
  }

  // Strip main, exports, files, AND remove server.mjs from package.json -> MUST still reject!
  {
    const stripped = mutatePkg(cloneMembers().filter(m => m.name !== 'package/server.mjs'), pkg => {
      delete pkg.main
      delete pkg.exports
      delete pkg.files
    })
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(stripped),
      receipt: real0.receipt,
      label: 'slot-0 archive with main/exports/files stripped and server.mjs removed',
    })
  }

  // Conditional export object target missing
  {
    const missingCond = mutatePkg(cloneMembers(), pkg => {
      pkg.exports['./extra'] = { import: './server.mjs', default: './does-not-exist.mjs' }
    })
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(missingCond),
      receipt: real0.receipt,
      label: 'missing conditional exports target',
    })
  }

  // Fallback array export target missing
  {
    const missingArray = mutatePkg(cloneMembers(), pkg => {
      pkg.exports['./fallback'] = ['./index.mjs', './missing-fallback.mjs']
    })
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(missingArray),
      receipt: real0.receipt,
      label: 'missing fallback array exports target',
    })
  }

  // Missing bin target (both string and object form)
  for (const [label, binVal] of [
    ['missing string bin target', './bin/missing.mjs'],
    ['missing object bin target', { 'opencode-unitflow': './bin/missing.mjs' }],
  ]) {
    const missingBin = mutatePkg(cloneMembers(), pkg => { pkg.bin = binVal })
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(missingBin),
      receipt: real0.receipt,
      label,
    })
  }

  // Missing declared files entry
  {
    const missingFiles = mutatePkg(cloneMembers(), pkg => {
      pkg.files.push('missing-required-file.mjs')
    })
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(missingFiles),
      receipt: real0.receipt,
      label: 'missing declared files entry',
    })
  }

  // Wildcard export + null restricted export + valid bin target -> MUST PASS!
  {
    const validExtra = mutatePkg(cloneMembers(), pkg => {
      pkg.exports['./compat/*'] = './compat/*.mjs'
      pkg.exports['./internal/*'] = null
      pkg.bin = { 'opencode-unitflow': './server.mjs' }
    })
    const out = mkTmpDir(t, 'opencode-r8-10-wildcard-ok-')
    const tgz = repackTarMembers(validExtra)
    publishPackArtifacts(out, { archives: [{ file: real0.file, bytes: tgz }], admitted: [real0.receipt] })
    const snap = readPublishedPack(out, { verify: true })
    assert.equal(snap.verified, true)
    assert.equal(snap.sums[real0.file], sha256(tgz))
  }

  // Era 4 slot (slot 9): missing package/index.mjs rejected, healthy slot 9 passes!
  {
    const real9 = buildRealSlotArchive(t, 9)
    const { members: real9Members } = unpackTarMembers(real9.bytes)
    const withoutIndex = real9Members
      .map(m => ({ name: m.name, mode: m.mode, typeFlag: m.typeFlag, body: Buffer.from(m.body) }))
      .filter(m => m.name !== 'package/index.mjs')
    assertRejectedByBothPublishAndRead(t, {
      file: real9.file,
      bytes: repackTarMembers(withoutIndex),
      receipt: real9.receipt,
      label: 'slot-9 archive missing package/index.mjs',
    })
  }
})

// =============================================================================
// 2. [OC R8 #11] Embedded and published OPENCODE-COMPATIBILITY.json must deeply
//    agree on ALL fields including protocol, platforms, features, upstream, extras
// =============================================================================
test('[OC R8 #11] embedded vs published compatibility disagreement on protocol.major or any other field fails closed', t => {
  const real0 = buildRealSlotArchive(t, 0)
  const { members: real0Members } = unpackTarMembers(real0.bytes)

  const makeMutatedCompatTgz = mutateFn => {
    const members = real0Members.map(m => ({ name: m.name, mode: m.mode, typeFlag: m.typeFlag, body: Buffer.from(m.body) }))
    const compatMember = members.find(m => m.name === 'package/OPENCODE-COMPATIBILITY.json')
    const embedded = JSON.parse(compatMember.body.toString('utf8'))
    mutateFn(embedded)
    compatMember.body = Buffer.from(JSON.stringify(embedded, null, 2) + '\n', 'utf8')
    return repackTarMembers(members)
  }

  // Exact audit counterexample: change ONLY embedded protocol.major from 1 -> 2 while published stays 1
  assertRejectedByBothPublishAndRead(t, {
    file: real0.file,
    bytes: makeMutatedCompatTgz(c => { c.protocol = { major: 2, minor: 0 } }),
    receipt: real0.receipt,
    label: 'embedded protocol.major=2 vs published protocol.major=1',
  })

  // Both embedded and published claim invalid protocol.major=2
  assertRejectedByBothPublishAndRead(t, {
    file: real0.file,
    bytes: makeMutatedCompatTgz(c => { c.protocol = { major: 2, minor: 0 } }),
    receipt: { ...real0.receipt, protocol: { major: 2, minor: 0 } },
    label: 'both embedded and published protocol.major=2',
  })

  // Missing protocol on embedded only
  assertRejectedByBothPublishAndRead(t, {
    file: real0.file,
    bytes: makeMutatedCompatTgz(c => { delete c.protocol }),
    receipt: real0.receipt,
    label: 'embedded missing protocol',
  })

  // Missing protocol on BOTH embedded and published
  {
    const noProtoOuter = { ...real0.receipt }
    delete noProtoOuter.protocol
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: makeMutatedCompatTgz(c => { delete c.protocol }),
      receipt: noProtoOuter,
      label: 'both embedded and published missing protocol',
    })
  }

  // Extra unexpected key on embedded only (hostPatches / adapterVersion / hostRange / line)
  for (const [key, val] of [
    ['hostPatches', [99]],
    ['adapterVersion', '9.9.9'],
    ['hostRange', '>=0.0.1'],
    ['line', 'spoof-line'],
  ]) {
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: makeMutatedCompatTgz(c => { c[key] = val }),
      receipt: real0.receipt,
      label: `extra embedded field ${key}`,
    })
  }

  // Extra unexpected key on published outer row only
  assertRejectedByBothPublishAndRead(t, {
    file: real0.file,
    bytes: real0.bytes,
    receipt: { ...real0.receipt, hostRange: '~1.19.0' },
    label: 'extra outer-only field hostRange absent from embedded receipt',
  })

  // Nested field mismatch: platforms / features / verified
  assertRejectedByBothPublishAndRead(t, {
    file: real0.file,
    bytes: makeMutatedCompatTgz(c => { c.platforms = ['linux'] }),
    receipt: real0.receipt,
    label: 'embedded platforms mismatch',
  })
  assertRejectedByBothPublishAndRead(t, {
    file: real0.file,
    bytes: makeMutatedCompatTgz(c => { c.features = { ...c.features, tui: [99] } }),
    receipt: real0.receipt,
    label: 'embedded features mismatch',
  })
  assertRejectedByBothPublishAndRead(t, {
    file: real0.file,
    bytes: makeMutatedCompatTgz(c => { c.verified = '2.5.1-embedded-drift' }),
    receipt: real0.receipt,
    label: 'embedded verified suffix drift',
  })

  // Outer-only measured digest fields (size/sha256/sha512) remain valid when matching actual archive bytes
  {
    const out = mkTmpDir(t, 'opencode-r8-11-outer-digests-ok-')
    const richOuter = {
      ...real0.receipt,
      size: real0.bytes.byteLength,
      sha256: sha256(real0.bytes),
      sha512: sha512(real0.bytes),
    }
    publishPackArtifacts(out, { archives: [{ file: real0.file, bytes: real0.bytes }], admitted: [richOuter] })
    const snap = readPublishedPack(out, { verify: true })
    assert.equal(snap.verified, true)
    assert.equal(snap.compatibility[0].sha256, sha256(real0.bytes))
  }
})

// =============================================================================
// 3. [OC R8 #12 + DSH R11 #10] Strict tar reader requires 2 terminal zero EOF
//    blocks, scans EVERY member header after manifests, and validates padding
// =============================================================================
test('[OC R8 #12 / DSH R11 #10] strict tar reader rejects missing/truncated EOF zero blocks, corrupt trailing header checksums, and non-zero data padding', t => {
  const real0 = buildRealSlotArchive(t, 0)
  const { tar, members: real0Members, eofOffset } = unpackTarMembers(real0.bytes)
  assert.ok(eofOffset > 0 && tar.length - eofOffset >= 1024, 'valid tar stream must have >= 2 EOF zero blocks')

  // Exact audit counterexample: strip BOTH terminal 512-byte zero EOF blocks and recompress!
  {
    const noEofTgz = gzipSync(Buffer.from(tar.subarray(0, eofOffset)))
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: noEofTgz,
      receipt: real0.receipt,
      label: 'tar stream with zero EOF blocks',
    })
  }

  // Only ONE 512-byte zero EOF block (truncated POSIX EOF termination)
  {
    const oneZeroBlockTgz = gzipSync(Buffer.concat([tar.subarray(0, eofOffset), Buffer.alloc(512, 0)]))
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: oneZeroBlockTgz,
      receipt: real0.receipt,
      label: 'tar stream with only one 512-byte EOF zero block',
    })
  }

  // Two zero EOF blocks followed by non-zero trailing garbage
  {
    const trailingGarbageTgz = gzipSync(Buffer.concat([
      tar.subarray(0, eofOffset),
      Buffer.alloc(1024, 0),
      Buffer.alloc(512, 0x58),
    ]))
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: trailingGarbageTgz,
      receipt: real0.receipt,
      label: 'tar stream with non-zero bytes after two EOF zero blocks',
    })
  }

  // [DSH R11 #10] Place BOTH manifests FIRST, then append a trailing member with a corrupt header checksum!
  // Proves the parser NEVER breaks early once both manifests are found.
  {
    const manifestsFirst = [
      ...real0Members.filter(m => m.name === 'package/package.json' || m.name === 'package/OPENCODE-COMPATIBILITY.json'),
      ...real0Members.filter(m => m.name !== 'package/package.json' && m.name !== 'package/OPENCODE-COMPATIBILITY.json'),
    ].map(m => ({ name: m.name, mode: m.mode, typeFlag: m.typeFlag, body: Buffer.from(m.body) }))
    manifestsFirst.push({
      name: 'package/trailing-corrupt.txt',
      body: Buffer.from('corrupt trailing member\n', 'utf8'),
      corruptChecksum: true,
    })
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(manifestsFirst),
      receipt: real0.receipt,
      label: 'corrupt tar header checksum appearing AFTER both manifests',
    })
  }

  // Corrupt non-zero byte inside a member's 512-byte data padding tail
  {
    const badPaddingMembers = real0Members.map(m => ({ name: m.name, mode: m.mode, typeFlag: m.typeFlag, body: Buffer.from(m.body) }))
    badPaddingMembers.push({
      name: 'package/padded-check.txt',
      body: Buffer.from('abc', 'utf8'),
      corruptPaddingByte: 0x42,
    })
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(badPaddingMembers),
      receipt: real0.receipt,
      label: 'non-zero padding byte in tar entry data block',
    })
  }

  // Dangling PAX extended header right before EOF
  {
    const danglingPax = real0Members.map(m => ({ name: m.name, mode: m.mode, typeFlag: m.typeFlag, body: Buffer.from(m.body) }))
    const paxRec = '18 path=package/x\n'
    danglingPax.push({
      name: 'PaxHeader/dangling',
      typeFlag: 'x',
      body: Buffer.from(paxRec, 'utf8'),
    })
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(danglingPax),
      receipt: real0.receipt,
      label: 'dangling PAX extended header before EOF',
    })
  }
})

// =============================================================================
// 4. [OC R8 #13] Fresh-build .tgz digest is identical under umask 0077 vs 0022
// =============================================================================
test('[OC R8 #13] packLines produces byte-for-byte identical .tgz SHA-256 under umask 0o077 and umask 0o022', t => {
  if (process.platform === 'win32') return

  const out077 = mkTmpDir(t, 'opencode-r8-13-umask077-')
  const out022 = mkTmpDir(t, 'opencode-r8-13-umask022-')
  const origUmask = process.umask()
  let res077
  let res022
  try {
    process.umask(0o077)
    res077 = packLines([0, 9], { out: out077 })

    process.umask(0o022)
    res022 = packLines([0, 9], { out: out022 })

    // Cross-umask --check verification in BOTH directions!
    process.umask(0o022)
    packLines([0, 9], { out: out077, check: true })

    process.umask(0o077)
    packLines([0, 9], { out: out022, check: true })
  } finally {
    process.umask(origUmask)
  }

  for (const slot of [0, 9]) {
    const file = slotArchiveName(slot)
    assert.equal(res077.sums[file], res022.sums[file], `slot ${slot} SHA-256 must be identical under umask 077 vs 022`)
    const bytes077 = fs.readFileSync(path.join(out077, file))
    const bytes022 = fs.readFileSync(path.join(out022, file))
    assert.deepEqual(bytes077, bytes022, `slot ${slot} .tgz must be byte-for-byte identical across umasks`)

    // Confirm generated manifests and server.mjs carry deterministic 0644 modes (never 0600!)
    const { members } = unpackTarMembers(bytes077)
    for (const checkName of ['package/package.json', 'package/OPENCODE-COMPATIBILITY.json', ...(slot === 0 ? ['package/server.mjs'] : [])]) {
      const m = members.find(entry => entry.name === checkName)
      assert.ok(m, `missing ${checkName} in slot ${slot}`)
      assert.equal(Number.parseInt(m.mode, 8) & 0o777, 0o644, `${checkName} must be normalized to mode 0644 regardless of umask`)
    }
  }
})

// =============================================================================
// 5. [OC R8 #14] Crash before PREPARING WAL leaves zero untracked staging/backup
//    directories after recovery (both STAGING WAL and orphan directory sweep)
// =============================================================================
test('[OC R8 #14] crash before PREPARING WAL is tracked by STAGING WAL and orphan staging/backup dirs are swept on recovery', t => {
  const real0 = buildRealSlotArchive(t, 0)
  const receiptV2 = { ...real0.receipt, verified: '2.5.1-r8-14-v2' }
  const { members: real0Members } = unpackTarMembers(real0.bytes)
  const v2Members = real0Members.map(m => ({ name: m.name, mode: m.mode, typeFlag: m.typeFlag, body: Buffer.from(m.body) }))
  const compatMember = v2Members.find(m => m.name === 'package/OPENCODE-COMPATIBILITY.json')
  compatMember.body = Buffer.from(JSON.stringify(receiptV2, null, 2) + '\n', 'utf8')
  const v2Bytes = repackTarMembers(v2Members)

  // Subcase A: Real child-process SIGKILL right BEFORE the PREPARING WAL rename
  // (after BOTH .pack-stage-* and .pack-backup-* have been populated with full archives!)
  {
    const base = mkTmpDir(t, 'opencode-r8-14-sigkill-staging-')
    const out = path.join(base, 'dist')
    const v2SourcePath = path.join(base, 'v2-slot0.tgz')
    fs.mkdirSync(out)
    fs.writeFileSync(v2SourcePath, v2Bytes)
    publishPackArtifacts(out, { archives: [{ file: real0.file, bytes: real0.bytes }], admitted: [real0.receipt] })

    const packLineUrl = pathToFileURL(path.join(rootDir, 'scripts/pack-line.mjs')).href
    const script = `
      import fs from 'node:fs'
      import path from 'node:path'
      import { publishPackArtifacts } from ${JSON.stringify(packLineUrl)}
      const out = ${JSON.stringify(out)}
      const txPath = path.join(out, '.pack-tx.json')
      const realRename = fs.renameSync
      let walRenames = 0
      fs.renameSync = (from, to) => {
        if (String(to) === txPath) {
          walRenames++
          // 1st rename = initial STAGING WAL (allow)
          // 2nd rename = PREPARING WAL (after stageDir & backupDir are populated -> SIGKILL!)
          if (walRenames === 2) {
            process.stdout.write('CRASH_POINT_PREPARING_WAL\\n')
            process.kill(process.pid, 'SIGKILL')
          }
        }
        return realRename(from, to)
      }
      publishPackArtifacts(out, {
        archives: [{ file: ${JSON.stringify(real0.file)}, sourcePath: ${JSON.stringify(v2SourcePath)} }],
        admitted: [${JSON.stringify(receiptV2)}],
      })
    `
    const child = spawnSync(process.execPath, ['--input-type=module', '-e', script], { cwd: rootDir, encoding: 'utf8' })
    assert.equal(child.error, undefined, `spawnSync failed: ${child.error?.message}`)
    assert.match(child.stdout || '', /CRASH_POINT_PREPARING_WAL/, `child must reach exact crash point before forced termination (stderr=${child.stderr})`)
    assert.ok(process.platform === 'win32' ? (child.signal === 'SIGKILL' || child.status === 1) : child.signal === 'SIGKILL', `expected SIGKILL before PREPARING WAL, got status=${child.status} stderr=${child.stderr}`)

    // Confirm STAGING WAL + populated stageDir & backupDir exist right after crash
    const txPath = path.join(out, '.pack-tx.json')
    assert.equal(fs.existsSync(txPath), true, 'STAGING .pack-tx.json must already exist on disk before staging/backup mkdir')
    const tx = JSON.parse(fs.readFileSync(txPath, 'utf8'))
    assert.equal(tx.phase, 'STAGING')
    assert.equal(fs.existsSync(path.join(out, tx.stageDir, real0.file)), true, 'staged archive must exist at crash point')
    assert.equal(fs.existsSync(path.join(out, tx.backupDir, real0.file)), true, 'backup archive must exist at crash point')

    // Recovery cleans up STAGING WAL + BOTH stageDir & backupDir and leaves v1 intact!
    const rec = recoverPackPublication(out)
    assert.equal(rec.status, 'recovered')
    assert.equal(rec.action, 'cleaned_staging')
    assert.equal(rec.txId, tx.txId)
    assert.equal(fs.existsSync(txPath), false)
    assert.deepEqual(
      fs.readdirSync(out).filter(n => n.startsWith('.pack-stage-') || n.startsWith('.pack-backup-')),
      [],
      'zero staging or backup directories may remain after recovery',
    )
    const snap = readPublishedPack(out, { verify: true })
    assert.equal(snap.verified, true)
    assert.deepEqual(snap.archives[real0.file].bytes, real0.bytes)
  }

  // Subcase B: Untracked publisher-format orphan .pack-stage-<32hex> and .pack-backup-<32hex>
  // directories WITHOUT any .pack-tx.json are swept cleanly while symlinks and unrelated
  // loose-pattern entries ([Pi R5 #2]) are NEVER deleted!
  {
    const base = mkTmpDir(t, 'opencode-r8-14-orphans-')
    const out = path.join(base, 'dist')
    const externalKeepDir = path.join(base, 'external-keep')
    fs.mkdirSync(out)
    fs.mkdirSync(externalKeepDir)
    fs.writeFileSync(path.join(externalKeepDir, 'keep.txt'), 'DO-NOT-DELETE')

    publishPackArtifacts(out, { archives: [{ file: real0.file, bytes: real0.bytes }], admitted: [real0.receipt] })

    const orphanTxId = 'a1b2c3d4e5f60718293a4b5c6d7e8f90'
    const symlinkTxId = '0f1e2d3c4b5a69788796a5b4c3d2e1f0'
    const orphanStageName = `.pack-stage-${orphanTxId}`
    const orphanBackupName = `.pack-backup-${orphanTxId}`
    const orphanStage = path.join(out, orphanStageName)
    const orphanBackup = path.join(out, orphanBackupName)
    const unrelatedKeep = path.join(out, '.pack-stage-unrelated-keep')
    fs.mkdirSync(orphanStage)
    fs.mkdirSync(orphanBackup)
    fs.mkdirSync(unrelatedKeep)
    fs.writeFileSync(path.join(orphanStage, real0.file), real0.bytes)
    fs.writeFileSync(path.join(orphanBackup, real0.file), real0.bytes)
    fs.writeFileSync(path.join(unrelatedKeep, 'sentinel.txt'), 'KEEP-UNRELATED')
    // Symlink matching the 32-hex pattern MUST NOT be followed or delete external target
    fs.symlinkSync(externalKeepDir, path.join(out, `.pack-stage-${symlinkTxId}`))

    const rec = recoverPackPublication(out)
    assert.deepEqual(rec, {
      status: 'recovered',
      action: 'cleaned_orphans',
      removed: [orphanBackupName, orphanStageName],
    })
    assert.equal(fs.existsSync(orphanStage), false)
    assert.equal(fs.existsSync(orphanBackup), false)
    assert.equal(fs.readFileSync(path.join(externalKeepDir, 'keep.txt'), 'utf8'), 'DO-NOT-DELETE')
    assert.equal(fs.readFileSync(path.join(unrelatedKeep, 'sentinel.txt'), 'utf8'), 'KEEP-UNRELATED')

    // Subsequent recovery is clean
    assert.deepEqual(recoverPackPublication(out), { status: 'clean', action: 'none' })
    const snap = readPublishedPack(out, { verify: true })
    assert.equal(snap.verified, true)
  }

  // Subcase C: Read-only distribution with pending STAGING WAL fails closed with PACK_READONLY_RECOVERY_REQUIRED
  {
    const out = mkTmpDir(t, 'opencode-r8-14-ro-staging-')
    publishPackArtifacts(out, { archives: [{ file: real0.file, bytes: real0.bytes }], admitted: [real0.receipt] })
    const txId = 'f0e1d2c3b4a5968778695a4b3c2d1e0f'
    fs.writeFileSync(path.join(out, '.pack-tx.json'), JSON.stringify({
      version: 1,
      txId,
      phase: 'STAGING',
      stageDir: `.pack-stage-${txId}`,
      backupDir: `.pack-backup-${txId}`,
      entries: [],
    }, null, 2) + '\n')

    const lockFile = path.join(out, '.pack-manifest.lock')
    const realOpen = fs.openSync
    const mOpen = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      if (String(p) === lockFile) throw Object.assign(new Error('EROFS'), { code: 'EROFS' })
      return realOpen(p, flags, mode)
    })
    try {
      assert.throws(() => recoverPackPublication(out), err => err?.code === 'PACK_READONLY_RECOVERY_REQUIRED')
      assert.throws(() => readPublishedPack(out, { verify: true }), err => err?.code === 'PACK_READONLY_RECOVERY_REQUIRED')
    } finally {
      mOpen.mock.restore()
    }

    // Writable readPublishedPack cleans up STAGING WAL and succeeds!
    const snap = readPublishedPack(out, { verify: true })
    assert.equal(snap.verified, true)
    assert.equal(snap.recovery.action, 'cleaned_staging')
    assert.equal(fs.existsSync(path.join(out, '.pack-tx.json')), false)
  }
})

// =============================================================================
// 6. [DSH R11 #12] epochOpened set via onRenamed BEFORE syncDirectory(out) so
//    EIO on syncDirectory right after odd .pack-tx.epoch rename closes epoch cleanly
// =============================================================================
test('[DSH R11 #12] EIO on syncDirectory immediately after odd .pack-tx.epoch rename closes epoch cleanly to EVEN instead of stranding odd epoch', { skip: process.platform === 'win32' ? 'POSIX directory fsync (syncDirectory) is a documented no-op on Win32 (MoveFileExW WRITE_THROUGH)' : false }, t => {
  const real0 = buildRealSlotArchive(t, 0)
  const receiptV2 = { ...real0.receipt, verified: '2.5.1-dshr11-12-v2' }
  const { members: real0Members } = unpackTarMembers(real0.bytes)
  const v2Members = real0Members.map(m => ({ name: m.name, mode: m.mode, typeFlag: m.typeFlag, body: Buffer.from(m.body) }))
  const compatMember = v2Members.find(m => m.name === 'package/OPENCODE-COMPATIBILITY.json')
  compatMember.body = Buffer.from(JSON.stringify(receiptV2, null, 2) + '\n', 'utf8')
  const v2Bytes = repackTarMembers(v2Members)

  // Case A: publishPackArtifacts() encounters one-shot EIO on syncDirectory(out) immediately
  // after .pack-tx.epoch is atomically renamed to ODD (seq=3) and BEFORE any target rename!
  {
    const out = mkTmpDir(t, 'opencode-r8-dshr11-12-pub-')
    publishPackArtifacts(out, { archives: [{ file: real0.file, bytes: real0.bytes }], admitted: [real0.receipt] })

    const epochPath = path.join(out, '.pack-tx.epoch')
    const lockFile = path.join(out, '.pack-manifest.lock')
    const epochBefore = JSON.parse(fs.readFileSync(epochPath, 'utf8'))
    assert.equal(epochBefore.seq, 2)

    const realRename = fs.renameSync
    const realFsync = fs.fsyncSync
    let sawOddEpochRename = false
    let injectedSyncEio = false

    const mRename = t.mock.method(fs, 'renameSync', (from, to) => {
      const res = realRename(from, to)
      if (!sawOddEpochRename && String(to) === epochPath) {
        const snap = JSON.parse(fs.readFileSync(epochPath, 'utf8'))
        if (snap.seq % 2 !== 0) {
          sawOddEpochRename = true
        }
      }
      return res
    })
    const mFsync = t.mock.method(fs, 'fsyncSync', fd => {
      if (sawOddEpochRename && !injectedSyncEio && fs.fstatSync(fd).isDirectory()) {
        injectedSyncEio = true
        throw Object.assign(new Error('injected EIO on syncDirectory right after odd epoch rename'), { code: 'EIO', syscall: 'fsync' })
      }
      return realFsync(fd)
    })

    try {
      assert.throws(
        () => publishPackArtifacts(out, { archives: [{ file: real0.file, bytes: v2Bytes }], admitted: [receiptV2] }),
        err => err?.code === 'EIO',
      )
      assert.equal(sawOddEpochRename, true, 'must have renamed .pack-tx.epoch to ODD before syncDirectory')
      assert.equal(injectedSyncEio, true, 'must have injected EIO on syncDirectory right after odd epoch rename')
    } finally {
      mRename.mock.restore()
      mFsync.mock.restore()
    }

    // Epoch MUST be closed cleanly to EVEN (seq=4), NEVER stranded at ODD (seq=3)!
    const epochAfter = JSON.parse(fs.readFileSync(epochPath, 'utf8'))
    assert.equal(epochAfter.seq % 2, 0, `expected EVEN .pack-tx.epoch after syncDirectory EIO rollback, got seq=${epochAfter.seq}`)
    assert.equal(epochAfter.seq, 4)
    assert.equal(fs.existsSync(path.join(out, '.pack-tx.json')), false, 'WAL must be cleanly removed after rollback')
    assert.deepEqual(
      fs.readdirSync(out).filter(n => n.startsWith('.pack-stage-') || n.startsWith('.pack-backup-')),
      [],
      'stage/backup dirs must be cleanly removed after rollback',
    )

    // Read-only reader MUST succeed immediately without PACK_LOCK_BUSY!
    const realOpen = fs.openSync
    const mOpen = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      if (String(p) === lockFile) throw Object.assign(new Error('EROFS'), { code: 'EROFS' })
      return realOpen(p, flags, mode)
    })
    try {
      const roSnap = readPublishedPack(out, { verify: true })
      assert.equal(roSnap.verified, true)
      assert.deepEqual(roSnap.archives[real0.file].bytes, real0.bytes)
      assert.equal(roSnap.compatibility[0].verified, real0.receipt.verified)
    } finally {
      mOpen.mock.restore()
    }
  }

  // Case B: Roll-forward recovery path (recoverPackPublication on COMMITTING WAL) encounters
  // one-shot EIO on syncDirectory(out) immediately after odd .pack-tx.epoch rename -> closes epoch cleanly to EVEN!
  {
    const out = mkTmpDir(t, 'opencode-r8-dshr11-12-rf-')
    publishPackArtifacts(out, { archives: [{ file: real0.file, bytes: real0.bytes }], admitted: [real0.receipt] })

    const txId = 'rfeioepoch1'
    const stageDirName = `.pack-stage-${txId}`
    const backupDirName = `.pack-backup-${txId}`
    fs.mkdirSync(path.join(out, stageDirName))
    fs.mkdirSync(path.join(out, backupDirName))
    fs.writeFileSync(path.join(out, stageDirName, real0.file), v2Bytes)
    fs.writeFileSync(path.join(out, backupDirName, real0.file), real0.bytes)
    const tx = {
      version: 1,
      txId,
      phase: 'COMMITTING',
      stageDir: stageDirName,
      backupDir: backupDirName,
      entries: [{
        name: real0.file,
        stagedSize: v2Bytes.byteLength,
        stagedSha256: sha256(v2Bytes),
        stagedSha512: sha512(v2Bytes),
        preImage: {
          kind: 'file',
          backupName: real0.file,
          size: real0.bytes.byteLength,
          sha256: sha256(real0.bytes),
          sha512: sha512(real0.bytes),
        },
      }],
    }
    fs.writeFileSync(path.join(out, '.pack-tx.json'), JSON.stringify(tx, null, 2) + '\n')

    const epochPath = path.join(out, '.pack-tx.epoch')
    const realRename = fs.renameSync
    const realFsync = fs.fsyncSync
    let sawOdd = false
    let injected = false
    const mRename = t.mock.method(fs, 'renameSync', (from, to) => {
      const res = realRename(from, to)
      if (!sawOdd && String(to) === epochPath) {
        const snap = JSON.parse(fs.readFileSync(epochPath, 'utf8'))
        if (snap.seq % 2 !== 0) sawOdd = true
      }
      return res
    })
    const mFsync = t.mock.method(fs, 'fsyncSync', fd => {
      if (sawOdd && !injected && fs.fstatSync(fd).isDirectory()) {
        injected = true
        throw Object.assign(new Error('injected EIO on roll-forward syncDirectory after odd epoch'), { code: 'EIO' })
      }
      return realFsync(fd)
    })

    let rec
    try {
      rec = recoverPackPublication(out)
    } finally {
      mRename.mock.restore()
      mFsync.mock.restore()
    }
    assert.equal(sawOdd, true)
    assert.equal(injected, true)
    assert.deepEqual(rec, { status: 'recovered', action: 'rolled_back', txId })
    const epochAfter = JSON.parse(fs.readFileSync(epochPath, 'utf8'))
    assert.equal(epochAfter.seq % 2, 0, 'roll-forward rollback after odd epoch syncDirectory EIO must leave EVEN epoch')
    assert.equal(fs.existsSync(path.join(out, '.pack-tx.json')), false)
    assert.deepEqual(fs.readFileSync(path.join(out, real0.file)), real0.bytes)
  }
})

// =============================================================================
// 7. [Pi R8 #15] Non-canonical tar paths (/./, /., //, .., NUL, abs) and
//    duplicate canonical members (including non-manifest members like README.md)
// =============================================================================
test('[Pi R8 #15] parseTarArchive rejects non-canonical tar paths and duplicate canonical members (including package/./package.json and duplicate package/README.md)', t => {
  const real0 = buildRealSlotArchive(t, 0)
  const { members: real0Members } = unpackTarMembers(real0.bytes)
  const cloneMembers = () => real0Members.map(m => ({ name: m.name, mode: m.mode, typeFlag: m.typeFlag, body: Buffer.from(m.body) }))

  const cases = [
    {
      label: 'package/package.json + package/./package.json smuggling',
      members: [
        ...cloneMembers(),
        { name: 'package/./package.json', body: Buffer.from(JSON.stringify({ name: 'evil-smuggled', version: '9.9.9' }), 'utf8') },
      ],
    },
    {
      label: 'package/package.json + ./package/package.json canonical duplicate',
      members: [
        ...cloneMembers(),
        { name: './package/package.json', body: Buffer.from(JSON.stringify({ name: 'evil-leading-dotslash', version: '9.9.9' }), 'utf8') },
      ],
    },
    {
      label: 'exact duplicate non-manifest member package/README.md',
      members: [
        ...cloneMembers(),
        { name: 'package/README.md', body: Buffer.from('DUPLICATE README SMUGGLING\n', 'utf8') },
      ],
    },
    {
      label: 'non-canonical trailing /. path',
      members: [
        ...cloneMembers(),
        { name: 'package/extra/.', body: Buffer.from('x\n', 'utf8') },
      ],
    },
    {
      label: 'non-canonical double-slash // path',
      members: [
        ...cloneMembers(),
        { name: 'package//extra.txt', body: Buffer.from('x\n', 'utf8') },
      ],
    },
    {
      label: 'parent traversal .. path',
      members: [
        ...cloneMembers(),
        { name: 'package/../escape.txt', body: Buffer.from('x\n', 'utf8') },
      ],
    },
    {
      label: 'absolute tar member path',
      members: [
        ...cloneMembers(),
        { name: '/etc/evil.txt', body: Buffer.from('x\n', 'utf8') },
      ],
    },
    {
      label: 'PAX extended header path containing embedded NUL byte',
      members: [
        ...cloneMembers(),
        (() => {
          const paxPayload = 'path=package/nul\0evil.txt\n'
          const totalLen = String(paxPayload.length + 3).length + 1 + paxPayload.length
          const rec = `${totalLen} ${paxPayload}`
          return { name: 'PaxHeader/nul', typeFlag: 'x', body: Buffer.from(rec, 'utf8') }
        })(),
        { name: 'package/placeholder.txt', body: Buffer.from('x\n', 'utf8') },
      ],
    },
    {
      label: 'duplicate directory entries package/adapter/',
      members: [
        ...cloneMembers(),
        { name: 'package/adapter/', typeFlag: '5', body: Buffer.alloc(0) },
        { name: 'package/adapter/', typeFlag: '5', body: Buffer.alloc(0) },
      ],
    },
  ]

  for (const tc of cases) {
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(tc.members),
      receipt: real0.receipt,
      label: tc.label,
    })
  }
})
