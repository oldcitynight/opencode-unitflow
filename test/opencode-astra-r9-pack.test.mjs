// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { gunzipSync, gzipSync } from 'node:zlib'
import manifest from '../package.json' with { type: 'json' }
import {
  packLines,
  publishPackArtifacts,
  readPublishedPack,
} from '../scripts/pack-line.mjs'

const sha256 = bytes => createHash('sha256').update(bytes).digest('hex')

function mkTmpDir(t, prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix))
  t.after(() => {
    const restoreTreePerms = target => {
      try { fs.chmodSync(target, 0o700) } catch {}
      let entries = []
      try { entries = fs.readdirSync(target, { withFileTypes: true }) } catch { return }
      for (const entry of entries) {
        const full = path.join(target, entry.name)
        if (entry.isDirectory()) restoreTreePerms(full)
        else { try { fs.chmodSync(full, 0o600) } catch {} }
      }
    }
    restoreTreePerms(dir)
    fs.rmSync(dir, { recursive: true, force: true })
  })
  return dir
}

function slotArchiveName(slot) {
  return `${manifest.name}-${manifest.version}${slot}.tgz`
}

function buildTarHeader(name, size, { typeFlag = '0', mode = '0000644', linkName = '' } = {}) {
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
  header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii')
  return header
}

function makePaxRecord(key, value) {
  const body = ` ${key}=${value}\n`
  let len = Buffer.byteLength(body, 'utf8') + 1
  while (true) {
    const rec = `${len}${body}`
    const actualLen = Buffer.byteLength(rec, 'utf8')
    if (actualLen === len) return Buffer.from(rec, 'utf8')
    len = actualLen
  }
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
    members.push({ name, mode, typeFlag, body })
    offset += 512 + paddedSize
  }
  return members
}

function repackTarMembers(members) {
  const chunks = []
  for (const m of members) {
    const body = Buffer.isBuffer(m.body) ? m.body : Buffer.from(m.body, 'utf8')
    chunks.push(buildTarHeader(m.name, body.byteLength, {
      typeFlag: m.typeFlag ?? '0',
      mode: m.mode ?? (m.typeFlag === '5' ? '0000755' : '0000644'),
      linkName: m.linkName ?? '',
    }))
    chunks.push(body)
    const rem = body.byteLength % 512
    if (rem !== 0) chunks.push(Buffer.alloc(512 - rem, 0))
  }
  chunks.push(Buffer.alloc(1024, 0))
  return gzipSync(Buffer.concat(chunks))
}

function buildRealSlotArchive(t, slot) {
  const out = mkTmpDir(t, `opencode-r9-real-slot-${slot}-`)
  const res = packLines([slot], { out })
  const file = slotArchiveName(slot)
  const bytes = fs.readFileSync(path.join(out, file))
  const receipt = res.admitted[0]
  const members = unpackTarMembers(bytes)
  return { file, bytes, receipt, members }
}

function cloneMembers(members) {
  return members.map(m => ({
    name: m.name,
    mode: m.mode,
    typeFlag: m.typeFlag,
    body: Buffer.from(m.body),
  }))
}

function mutatePkg(members, fn) {
  const pkgMember = members.find(m => m.name === 'package/package.json')
  const pkg = JSON.parse(pkgMember.body.toString('utf8'))
  fn(pkg)
  pkgMember.body = Buffer.from(JSON.stringify(pkg, null, 2) + '\n', 'utf8')
  return members
}

function mutateCompat(members, fn) {
  const compatMember = members.find(m => m.name === 'package/OPENCODE-COMPATIBILITY.json')
  const compat = JSON.parse(compatMember.body.toString('utf8'))
  const next = fn(compat) ?? compat
  compatMember.body = Buffer.from(JSON.stringify(next, null, 2) + '\n', 'utf8')
  return members
}

function assertRejectedByBothPublishAndRead(t, { file, bytes, receipt, label }) {
  const outPub = mkTmpDir(t, 'opencode-r9-pub-reject-')
  assert.throws(
    () => publishPackArtifacts(outPub, { archives: [{ file, bytes }], admitted: [receipt] }),
    err => err?.code === 'PACK_INTEGRITY_MISMATCH',
    `publishPackArtifacts must reject ${label} with PACK_INTEGRITY_MISMATCH`,
  )
  assert.equal(fs.existsSync(path.join(outPub, file)), false, `${label}: failed publish must not commit archive`)
  assert.equal(fs.existsSync(path.join(outPub, 'SHA256SUMS.json')), false, `${label}: failed publish must not commit sums`)
  assert.equal(fs.existsSync(path.join(outPub, '.pack-tx.json')), false, `${label}: failed publish must clean up STAGING WAL`)

  const outRead = mkTmpDir(t, 'opencode-r9-read-reject-')
  fs.writeFileSync(path.join(outRead, file), bytes)
  fs.writeFileSync(path.join(outRead, 'SHA256SUMS.json'), JSON.stringify({ [file]: sha256(bytes) }, null, 2) + '\n')
  fs.writeFileSync(path.join(outRead, 'OPENCODE-COMPATIBILITY.json'), JSON.stringify([receipt], null, 2) + '\n')
  assert.throws(
    () => readPublishedPack(outRead, { verify: true }),
    err => err?.code === 'PACK_INTEGRITY_MISMATCH',
    `readPublishedPack({ verify: true }) must reject ${label} with PACK_INTEGRITY_MISMATCH`,
  )
}

function assertAcceptedByBothPublishAndRead(t, { file, bytes, receipt, label }) {
  const out = mkTmpDir(t, 'opencode-r9-accept-')
  publishPackArtifacts(out, { archives: [{ file, bytes }], admitted: [receipt] })
  const snap = readPublishedPack(out, { verify: true })
  assert.equal(snap.verified, true, `${label}: expected verified snapshot`)
  assert.equal(snap.sums[file], sha256(bytes), `${label}: expected matching archive sha256`)
}

// =============================================================================
// 1. [OC R9 #13] Non-extractable tar member trees (file/directory collisions)
// =============================================================================
test('[OC R9 #13] parseTarArchive rejects regular-file / directory prefix collisions in any member order', t => {
  const real0 = buildRealSlotArchive(t, 0)
  assert.ok(real0.members.some(m => m.name === 'package/README.md'), 'slot 0 archive must contain package/README.md')

  // Exact audit counterexample: package/README.md (regular file) BEFORE package/README.md/appendix.txt
  {
    const members = cloneMembers(real0.members)
    members.push({ name: 'package/README.md/appendix.txt', body: Buffer.from('appendix\n', 'utf8') })
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(members),
      receipt: real0.receipt,
      label: 'package/README.md before package/README.md/appendix.txt',
    })
  }

  // Reverse order: package/README.md/appendix.txt BEFORE package/README.md
  {
    const members = [
      { name: 'package/README.md/appendix.txt', body: Buffer.from('appendix\n', 'utf8') },
      ...cloneMembers(real0.members),
    ]
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(members),
      receipt: real0.receipt,
      label: 'package/README.md/appendix.txt before package/README.md',
    })
  }

  // Deep nested descendant collision (both orders)
  for (const childFirst of [false, true]) {
    const deep = { name: 'package/README.md/a/b/c.txt', body: Buffer.from('deep\n', 'utf8') }
    const members = childFirst
      ? [deep, ...cloneMembers(real0.members)]
      : [...cloneMembers(real0.members), deep]
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(members),
      receipt: real0.receipt,
      label: `deep descendant collision (childFirst=${childFirst})`,
    })
  }

  // Explicit directory entry colliding with regular file (exact path and child directory, both orders)
  for (const [label, dirEntry, dirFirst] of [
    ['explicit dir package/README.md/ after file', { name: 'package/README.md/', typeFlag: '5', body: Buffer.alloc(0) }, false],
    ['explicit dir package/README.md/ before file', { name: 'package/README.md/', typeFlag: '5', body: Buffer.alloc(0) }, true],
    ['explicit child dir package/README.md/sub/ after file', { name: 'package/README.md/sub/', typeFlag: '5', body: Buffer.alloc(0) }, false],
    ['explicit child dir package/README.md/sub/ before file', { name: 'package/README.md/sub/', typeFlag: '5', body: Buffer.alloc(0) }, true],
  ]) {
    const members = dirFirst
      ? [dirEntry, ...cloneMembers(real0.members)]
      : [...cloneMembers(real0.members), dirEntry]
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(members),
      receipt: real0.receipt,
      label,
    })
  }

  // Symlink / hardlink member colliding with child path (both orders)
  for (const [kind, typeFlag, linkName] of [
    ['symlink', '2', 'adapter'],
    ['hardlink', '1', 'package/README.md'],
  ]) {
    for (const childFirst of [false, true]) {
      const linkEntry = { name: 'package/link-dir', typeFlag, linkName, body: Buffer.alloc(0) }
      const childEntry = { name: 'package/link-dir/child.txt', body: Buffer.from('child\n', 'utf8') }
      const extras = childFirst ? [childEntry, linkEntry] : [linkEntry, childEntry]
      assertRejectedByBothPublishAndRead(t, {
        file: real0.file,
        bytes: repackTarMembers([...cloneMembers(real0.members), ...extras]),
        receipt: real0.receipt,
        label: `${kind} path colliding with nested child (childFirst=${childFirst})`,
      })
    }
  }

  // PAX extended header smuggling colliding child path package/README.md/appendix.txt
  {
    const members = cloneMembers(real0.members)
    members.push(
      { name: 'PaxHeader/appendix', typeFlag: 'x', body: makePaxRecord('path', 'package/README.md/appendix.txt') },
      { name: 'package/safe-placeholder.txt', body: Buffer.from('smuggled\n', 'utf8') },
    )
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(members),
      receipt: real0.receipt,
      label: 'PAX-smuggled child under regular file package/README.md',
    })
  }

  // Positive control: explicit directory entries matching actual directory prefixes (before OR after child files) PASS!
  for (const dirAfter of [false, true]) {
    const dirEntries = [
      { name: 'package/', typeFlag: '5', body: Buffer.alloc(0) },
      { name: 'package/docs/', typeFlag: '5', body: Buffer.alloc(0) },
    ]
    const docFile = { name: 'package/docs/guide.md', body: Buffer.from('# Guide\n', 'utf8') }
    const members = dirAfter
      ? [...cloneMembers(real0.members), docFile, ...dirEntries]
      : [...dirEntries, ...cloneMembers(real0.members), docFile]
    assertAcceptedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(members),
      receipt: real0.receipt,
      label: `valid explicit directory entries (dirAfter=${dirAfter})`,
    })
  }
})

// =============================================================================
// 2. [OC R9 #14] Strict Node.js ESM conditional export resolution
// =============================================================================
test('[OC R9 #14] strict pack verification requires root and required subpaths to resolve under Node ESM runtime conditions', t => {
  const real0 = buildRealSlotArchive(t, 0)
  const real9 = buildRealSlotArchive(t, 9)

  // Invalid / unloadable conditional exports on slot 0 (era 1 -> expected root ./server.mjs)
  const badSlot0Cases = [
    ['exact counterexample: exports["."] = { types: "./server.mjs" }', pkg => { pkg.exports['.'] = { types: './server.mjs' } }],
    ['CJS-only root export: exports["."] = { require: "./server.mjs" }', pkg => { pkg.exports['.'] = { require: './server.mjs' } }],
    ['non-runtime conditions only: browser + types', pkg => { pkg.exports['.'] = { browser: './server.mjs', types: './server.mjs' } }],
    ['explicit null block on import prevents fallthrough to default', pkg => { pkg.exports['.'] = { import: null, default: './server.mjs' } }],
    ['fallback array returning null blocks fallthrough to default', pkg => { pkg.exports['.'] = { import: [null], default: './server.mjs' } }],
    ['nested node.require condition is not loadable in ESM', pkg => { pkg.exports['.'] = { node: { require: './server.mjs' } } }],
    ['key order: default before import resolves to wrong target ./index.mjs', pkg => { pkg.exports['.'] = { default: './index.mjs', import: './server.mjs' } }],
    ['fallback array resolves first valid string ./index.mjs instead of ./server.mjs', pkg => { pkg.exports['.'] = ['./index.mjs', './server.mjs'] }],
    ['fallback array with only non-runtime condition object', pkg => { pkg.exports['.'] = [{ types: './server.mjs' }] }],
    ['./host types-only export is not loadable at runtime', pkg => { pkg.exports['./host'] = { types: './adapter/opencode-host.mjs' } }],
    ['./tui types-only export is not loadable at runtime', pkg => { pkg.exports['./tui'] = { types: './tui.mjs' } }],
    ['./package.json types-only export is not loadable at runtime', pkg => { pkg.exports['./package.json'] = { types: './package.json' } }],
    ['mixed top-level subpath and condition keys in exports map', pkg => { pkg.exports.import = './server.mjs' }],
  ]

  for (const [label, mutator] of badSlot0Cases) {
    const members = mutatePkg(cloneMembers(real0.members), mutator)
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(members),
      receipt: real0.receipt,
      label,
    })
  }

  // Era 4 (slot 9 -> expected root ./index.mjs): types-only root rejected
  {
    const members = mutatePkg(cloneMembers(real9.members), pkg => {
      pkg.exports['.'] = { types: './index.mjs' }
    })
    assertRejectedByBothPublishAndRead(t, {
      file: real9.file,
      bytes: repackTarMembers(members),
      receipt: real9.receipt,
      label: 'slot 9 era 4 types-only root export',
    })
  }

  // Positive control (slot 0): nested conditional exports & fallback arrays that genuinely
  // resolve under Node ESM conditions ['node', 'import', 'default'] MUST PASS!
  {
    const members = mutatePkg(cloneMembers(real0.members), pkg => {
      pkg.exports['.'] = {
        types: './index.mjs',
        node: { import: './server.mjs' },
        default: './index.mjs',
      }
      pkg.exports['./host'] = [
        { types: './index.mjs' },
        './adapter/opencode-host.mjs',
      ]
      pkg.exports['./tui'] = {
        import: { browser: './index.mjs' },
        default: './tui.mjs',
      }
      pkg.exports['./package.json'] = { default: './package.json' }
    })
    assertAcceptedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(members),
      receipt: real0.receipt,
      label: 'slot 0 runtime-resolvable conditional exports and fallback arrays',
    })
  }

  // Positive control (slot 9, era 4): valid conditional export resolving to ./index.mjs passes
  {
    const members = mutatePkg(cloneMembers(real9.members), pkg => {
      pkg.exports['.'] = { types: './index.mjs', import: './index.mjs' }
    })
    assertAcceptedByBothPublishAndRead(t, {
      file: real9.file,
      bytes: repackTarMembers(members),
      receipt: real9.receipt,
      label: 'slot 9 runtime-resolvable conditional root export',
    })
  }
})

// =============================================================================
// 3. [OC R9 #15] Permission normalization immediately on temp/stage/out creation
//    so umask 0111 (stripping directory +x) succeeds with identical digests
// =============================================================================
test('[OC R9 #15] packLines succeeds cleanly under simulated and real POSIX umask 0111 with identical digests', t => {
  if (process.platform === 'win32') return

  const base = mkTmpDir(t, 'opencode-r9-15-umask111-')

  // Subcase A: Simulated umask 0111 via mocked fs.mkdtempSync / fs.mkdirSync stripping +x bits
  // immediately upon directory creation (verifies immediate chmodSync before creating children!)
  {
    const outSim = path.join(base, 'sim-nested', 'dist')
    const realMkdtemp = fs.mkdtempSync
    const realMkdir = fs.mkdirSync
    let strippedTempCount = 0
    let strippedDirCount = 0

    const mMkdtemp = t.mock.method(fs, 'mkdtempSync', (prefix, opts) => {
      const created = realMkdtemp(prefix, opts)
      fs.chmodSync(created, 0o600)
      strippedTempCount++
      return created
    })
    const mMkdir = t.mock.method(fs, 'mkdirSync', (target, opts) => {
      const res = realMkdir(target, opts)
      const mode = typeof opts === 'number' ? opts : (opts?.mode ?? 0o777)
      fs.chmodSync(target, mode & ~0o111)
      strippedDirCount++
      return res
    })

    try {
      const simRes = packLines([0, 9], { out: outSim })
      assert.ok(strippedTempCount >= 3, `expected mkdtempSync mock to strip +x on temp & verify dirs (got ${strippedTempCount})`)
      assert.ok(strippedDirCount >= 6, `expected mkdirSync mock to strip +x on stage/sub/out dirs (got ${strippedDirCount})`)
      assert.equal(readPublishedPack(outSim, { verify: true }).verified, true)
      const simCheck = packLines([0, 9], { out: outSim, check: true })
      assert.deepEqual(simCheck.sums, simRes.sums)
    } finally {
      mMkdtemp.mock.restore()
      mMkdir.mock.restore()
    }
  }

  // Subcase B: Real POSIX process.umask(0o111) vs 0o077 vs 0o022 on brand-new nested out dirs
  {
    const out111 = path.join(base, 'real-111', 'nested', 'dist')
    const out077 = path.join(base, 'real-077', 'nested', 'dist')
    const out022 = path.join(base, 'real-022', 'nested', 'dist')
    const origUmask = process.umask()
    let res111
    let res077
    let res022
    try {
      process.umask(0o111)
      res111 = packLines([0, 9], { out: out111 })
      assert.equal(process.umask(), 0o111, 'packLines must never mutate process.umask()')
      assert.equal(readPublishedPack(out111, { verify: true }).verified, true)

      process.umask(0o077)
      res077 = packLines([0, 9], { out: out077 })
      assert.equal(process.umask(), 0o077, 'packLines must never mutate process.umask()')

      process.umask(0o022)
      res022 = packLines([0, 9], { out: out022 })
      assert.equal(process.umask(), 0o022, 'packLines must never mutate process.umask()')

      // Cross-umask --check in both directions (0111 verifying 022, 022 verifying 0111)
      process.umask(0o111)
      packLines([0, 9], { out: out022, check: true })
      process.umask(0o022)
      packLines([0, 9], { out: out111, check: true })
    } finally {
      process.umask(origUmask)
    }

    assert.deepEqual(res111.sums, res022.sums, 'umask 0111 SHA-256 digests must equal umask 022')
    assert.deepEqual(res077.sums, res022.sums, 'umask 077 SHA-256 digests must equal umask 022')
    for (const slot of [0, 9]) {
      const file = slotArchiveName(slot)
      assert.deepEqual(
        fs.readFileSync(path.join(out111, file)),
        fs.readFileSync(path.join(out022, file)),
        `slot ${slot} .tgz must be byte-for-byte identical under umask 0111 vs 022`,
      )
    }
  }
})

// =============================================================================
// 4. [Pi R9 #16] Stripped compatibility receipts fail closed on BOTH sides
// =============================================================================
test('[Pi R9 #16] stripped 2-field compatibility receipt and missing individual required fields fail closed on both embedded and outer rows', t => {
  const real0 = buildRealSlotArchive(t, 0)

  // Stripped 2-field receipt { slot, packageVersion } on BOTH embedded and outer rows
  {
    const stripped = {
      slot: real0.receipt.slot,
      packageVersion: real0.receipt.packageVersion,
    }
    const members = mutateCompat(cloneMembers(real0.members), () => stripped)
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(members),
      receipt: stripped,
      label: 'stripped 2-field compatibility receipt on both embedded and outer rows',
    })
  }

  // Stripping any individual required metadata field from BOTH embedded and outer rows MUST fail
  const requiredFields = [
    'minor',
    'era',
    'minimum',
    'verified',
    'patches',
    'features',
    'upstream',
    'peer',
    'protocol',
    'platforms',
  ]
  for (const field of requiredFields) {
    const outer = structuredClone(real0.receipt)
    delete outer[field]
    const members = mutateCompat(cloneMembers(real0.members), embedded => {
      delete embedded[field]
    })
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(members),
      receipt: outer,
      label: `both embedded and outer compatibility rows missing required field "${field}"`,
    })
  }
})

// =============================================================================
// 5. [Pi R9 #17 & DSH R12 #10] bin/main wildcards, bare export targets, and
//    wildcard export keys pointing to concrete targets
// =============================================================================
test('[Pi R9 #17 / DSH R12 #10] rejects bin/main wildcards, bare export targets without "./", and missing concrete targets under wildcard export keys', t => {
  const real0 = buildRealSlotArchive(t, 0)

  // bin: "tools/*.mjs" (string) — rejected without files, with matching file, AND even with literal "*" file!
  {
    const membersNoFile = mutatePkg(cloneMembers(real0.members), pkg => {
      pkg.bin = 'tools/*.mjs'
    })
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(membersNoFile),
      receipt: real0.receipt,
      label: 'bin string wildcard "tools/*.mjs" (no tools dir)',
    })

    const membersWithMatch = mutatePkg(cloneMembers(real0.members), pkg => {
      pkg.bin = 'tools/*.mjs'
    })
    membersWithMatch.push({ name: 'package/tools/cli.mjs', body: Buffer.from('#!/usr/bin/env node\n', 'utf8') })
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(membersWithMatch),
      receipt: real0.receipt,
      label: 'bin string wildcard "tools/*.mjs" with tools/cli.mjs present',
    })

    const membersWithLiteralStar = mutatePkg(cloneMembers(real0.members), pkg => {
      pkg.bin = 'tools/*.mjs'
    })
    membersWithLiteralStar.push({ name: 'package/tools/*.mjs', body: Buffer.from('#!/usr/bin/env node\n', 'utf8') })
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(membersWithLiteralStar),
      receipt: real0.receipt,
      label: 'bin string wildcard "tools/*.mjs" even with literal star member',
    })
  }

  // bin object form with wildcard value
  {
    const members = mutatePkg(cloneMembers(real0.members), pkg => {
      pkg.bin = { 'opencode-unitflow': 'tools/*.mjs' }
    })
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(members),
      receipt: real0.receipt,
      label: 'bin object wildcard value "tools/*.mjs"',
    })
  }

  // main with wildcard
  {
    const members = mutatePkg(cloneMembers(real0.members), pkg => {
      pkg.main = './*.mjs'
    })
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(members),
      receipt: real0.receipt,
      label: 'main wildcard "./*.mjs"',
    })
  }

  // Bare string export targets (missing required "./" prefix)
  for (const [label, mutator, extraMembers = []] of [
    ['bare root export "server.mjs"', pkg => { pkg.exports['.'] = 'server.mjs' }],
    ['bare subpath export "index.mjs"', pkg => { pkg.exports['./extra'] = 'index.mjs' }],
    ['bare concrete target under wildcard key', pkg => { pkg.exports['./aliases/*'] = 'shared.mjs' }, [{ name: 'package/shared.mjs', body: Buffer.from('export default 1\n', 'utf8') }]],
    ['bare wildcard target without "./"', pkg => { pkg.exports['./compat/*'] = 'compat/*.mjs' }],
    ['dangling repeated-wildcard target matching zero archived regular files', pkg => { pkg.exports['./ghost/*'] = './ghost/*/*.mjs' }],
    ['wildcard subpath key with more than one "*"', pkg => { pkg.exports['./a/*/b/*'] = './compat/*.mjs' }],
    ['wildcard target under non-wildcard subpath key', pkg => { pkg.exports['./concrete'] = './compat/*.mjs' }],
  ]) {
    const members = mutatePkg([...cloneMembers(real0.members), ...extraMembers], mutator)
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(members),
      receipt: real0.receipt,
      label,
    })
  }

  // Wildcard key with concrete target: {"./aliases/*": "./shared.mjs"} (plus conditional & array forms)
  // Missing package/shared.mjs -> MUST REJECT!
  for (const [label, targetValue] of [
    ['wildcard key concrete string target missing package/shared.mjs', './shared.mjs'],
    ['wildcard key conditional concrete target missing package/shared.mjs', { import: './shared.mjs' }],
    ['wildcard key fallback array concrete target missing package/shared.mjs', ['./shared.mjs']],
  ]) {
    const members = mutatePkg(cloneMembers(real0.members), pkg => {
      pkg.exports['./aliases/*'] = targetValue
    })
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(members),
      receipt: real0.receipt,
      label,
    })
  }

  // Wildcard key with concrete target where package/shared.mjs is a SYMLINK -> MUST REJECT!
  {
    const members = mutatePkg(cloneMembers(real0.members), pkg => {
      pkg.exports['./aliases/*'] = './shared.mjs'
    })
    members.push({ name: 'package/shared.mjs', typeFlag: '2', linkName: 'index.mjs', body: Buffer.alloc(0) })
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(members),
      receipt: real0.receipt,
      label: 'wildcard key concrete target pointing to symlink package/shared.mjs',
    })
  }

  // Wildcard key with concrete target where package/shared.mjs IS PRESENT as regular file -> MUST PASS!
  {
    const members = mutatePkg(cloneMembers(real0.members), pkg => {
      pkg.exports['./aliases/*'] = './shared.mjs'
    })
    members.push({ name: 'package/shared.mjs', body: Buffer.from('export const shared = true\n', 'utf8') })
    assertAcceptedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(members),
      receipt: real0.receipt,
      label: 'wildcard key concrete target with regular file package/shared.mjs present',
    })
  }
})
