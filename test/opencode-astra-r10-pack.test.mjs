// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { pathToFileURL } from 'node:url'
import { gunzipSync, gzipSync } from 'node:zlib'
import manifest from '../package.json' with { type: 'json' }
import {
  packLines,
  publishPackArtifacts,
  readPublishedPack,
} from '../scripts/pack-line.mjs'
import { acquireFileLease } from '../platform/lease.mjs'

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
  const out = mkTmpDir(t, `opencode-r10-real-slot-${slot}-`)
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

function assertRejectedByBothPublishAndRead(t, { file, bytes, receipt, label, expectedField }) {
  const outPub = mkTmpDir(t, 'opencode-r10-pub-reject-')
  assert.throws(
    () => publishPackArtifacts(outPub, { archives: [{ file, bytes }], admitted: [receipt] }),
    err => err?.code === 'PACK_INTEGRITY_MISMATCH' && (!expectedField || err.field === expectedField),
    `publishPackArtifacts must reject ${label} with PACK_INTEGRITY_MISMATCH`,
  )
  assert.equal(fs.existsSync(path.join(outPub, file)), false, `${label}: failed publish must not commit archive`)
  assert.equal(fs.existsSync(path.join(outPub, 'SHA256SUMS.json')), false, `${label}: failed publish must not commit sums`)
  assert.equal(fs.existsSync(path.join(outPub, '.pack-tx.json')), false, `${label}: failed publish must clean up STAGING WAL`)

  const outRead = mkTmpDir(t, 'opencode-r10-read-reject-')
  fs.writeFileSync(path.join(outRead, file), bytes)
  fs.writeFileSync(path.join(outRead, 'SHA256SUMS.json'), JSON.stringify({ [file]: sha256(bytes) }, null, 2) + '\n')
  fs.writeFileSync(path.join(outRead, 'OPENCODE-COMPATIBILITY.json'), JSON.stringify([receipt], null, 2) + '\n')
  assert.throws(
    () => readPublishedPack(outRead, { verify: true }),
    err => err?.code === 'PACK_INTEGRITY_MISMATCH' && (!expectedField || err.field === expectedField),
    `readPublishedPack({ verify: true }) must reject ${label} with PACK_INTEGRITY_MISMATCH`,
  )
}

function assertAcceptedByBothPublishAndRead(t, { file, bytes, receipt, label }) {
  const out = mkTmpDir(t, 'opencode-r10-accept-')
  publishPackArtifacts(out, { archives: [{ file, bytes }], admitted: [receipt] })
  const snap = readPublishedPack(out, { verify: true })
  assert.equal(snap.verified, true, `${label}: expected verified snapshot`)
  assert.equal(snap.sums[file], sha256(bytes), `${label}: expected matching archive sha256`)
}

let probeCounter = 0
async function probeRealNode24Esm(t, { exportsObj, subpath = 'probe-pkg', extraFiles = [] }) {
  const base = mkTmpDir(t, `opencode-r10-node24-esm-${++probeCounter}-`)
  const pkgDir = path.join(base, 'node_modules', 'probe-pkg')
  fs.mkdirSync(path.join(pkgDir, 'adapter'), { recursive: true })
  fs.writeFileSync(path.join(pkgDir, 'server.mjs'), "export default 'server'\n")
  fs.writeFileSync(path.join(pkgDir, 'index.mjs'), "export default 'index'\n")
  fs.writeFileSync(path.join(pkgDir, 'tui.mjs'), "export default 'tui'\n")
  fs.writeFileSync(path.join(pkgDir, 'README.md'), '# probe-pkg\n')
  fs.writeFileSync(path.join(pkgDir, 'adapter', 'opencode-host.mjs'), "export default 'host'\n")
  for (const [rel, content] of extraFiles) {
    const full = path.join(pkgDir, rel)
    fs.mkdirSync(path.dirname(full), { recursive: true })
    fs.writeFileSync(full, content)
  }
  fs.writeFileSync(
    path.join(pkgDir, 'package.json'),
    JSON.stringify({ name: 'probe-pkg', version: '1.0.0', type: 'module', exports: exportsObj }, null, 2) + '\n',
  )
  const runner = path.join(base, 'runner.mjs')
  fs.writeFileSync(runner, `import resolved from ${JSON.stringify(subpath)}\nexport default resolved\n`)
  try {
    const mod = await import(pathToFileURL(runner).href)
    return { ok: true, value: mod.default }
  } catch (err) {
    return { ok: false, code: err?.code, message: err?.message ?? String(err) }
  }
}

// =============================================================================
// 1. [OC R10 #15 + Pi R10 #12] Strict pack export validation parity with Node 24
// =============================================================================
test('[OC R10 #15 / Pi R10 #12] strict pack exports validation matches bundled Node 24 ESM conditions, numeric key rejection, 3-state fallback resolution, and disallowed segments', async t => {
  const real0 = buildRealSlotArchive(t, 0)

  // (a) Node 24 active ESM conditions include 'module-sync' and 'node-addons'
  {
    const rejectActiveCondCases = [
      {
        label: 'module-sync resolving to wrong file ./index.mjs before default ./server.mjs',
        rootExport: { 'module-sync': './index.mjs', default: './server.mjs' },
        checkNode: res => {
          assert.equal(res.ok, true)
          assert.equal(res.value, 'index', 'Node 24 must match module-sync -> ./index.mjs')
        },
      },
      {
        label: 'module-sync: null blocking default ./server.mjs',
        rootExport: { 'module-sync': null, default: './server.mjs' },
        checkNode: res => {
          assert.equal(res.ok, false)
          assert.equal(res.code, 'ERR_PACKAGE_PATH_NOT_EXPORTED')
        },
      },
      {
        label: 'node-addons resolving to wrong file ./index.mjs before default ./server.mjs',
        rootExport: { 'node-addons': './index.mjs', default: './server.mjs' },
        checkNode: res => {
          assert.equal(res.ok, true)
          assert.equal(res.value, 'index', 'Node 24 must match node-addons -> ./index.mjs')
        },
      },
      {
        label: 'node-addons: null blocking default ./server.mjs',
        rootExport: { 'node-addons': null, default: './server.mjs' },
        checkNode: res => {
          assert.equal(res.ok, false)
          assert.equal(res.code, 'ERR_PACKAGE_PATH_NOT_EXPORTED')
        },
      },
    ]

    for (const tc of rejectActiveCondCases) {
      const nodeRes = await probeRealNode24Esm(t, { exportsObj: { '.': tc.rootExport } })
      tc.checkNode(nodeRes)
      const members = mutatePkg(cloneMembers(real0.members), pkg => {
        pkg.exports['.'] = tc.rootExport
      })
      assertRejectedByBothPublishAndRead(t, {
        file: real0.file,
        bytes: repackTarMembers(members),
        receipt: real0.receipt,
        label: tc.label,
        expectedField: 'package.json#exports',
      })
    }

    for (const [label, rootExport] of [
      ['module-sync resolving to expected ./server.mjs', { 'module-sync': './server.mjs', default: './index.mjs' }],
      ['node-addons resolving to expected ./server.mjs', { 'node-addons': './server.mjs', default: './index.mjs' }],
    ]) {
      const nodeRes = await probeRealNode24Esm(t, { exportsObj: { '.': rootExport } })
      assert.equal(nodeRes.ok, true, `Node 24 should resolve ${label}`)
      assert.equal(nodeRes.value, 'server')
      const members = mutatePkg(cloneMembers(real0.members), pkg => {
        pkg.exports['.'] = rootExport
      })
      assertAcceptedByBothPublishAndRead(t, {
        file: real0.file,
        bytes: repackTarMembers(members),
        receipt: real0.receipt,
        label,
      })
    }
  }

  // (b) Canonical array-index numeric condition keys (0..4294967294) rejected
  {
    const badNumericCases = [
      ['numeric key "0" in root condition object', { 0: './index.mjs', default: './server.mjs' }, true],
      ['numeric key "1" in root condition object', { 1: './server.mjs', default: './server.mjs' }, true],
      ['max array-index key "4294967294"', { 4294967294: './index.mjs', default: './server.mjs' }, true],
      ['numeric key "0" inside fallback array object', [{ 0: './index.mjs' }, './server.mjs'], true],
      ['numeric key "0" nested under inactive types condition', { types: { 0: './server.mjs' }, default: './server.mjs' }, false],
    ]
    for (const [label, rootExport, expectNodeReject] of badNumericCases) {
      if (expectNodeReject) {
        const nodeRes = await probeRealNode24Esm(t, { exportsObj: { '.': rootExport } })
        assert.equal(nodeRes.ok, false, `Node 24 must reject ${label}`)
        assert.equal(nodeRes.code, 'ERR_INVALID_PACKAGE_CONFIG')
      }
      const members = mutatePkg(cloneMembers(real0.members), pkg => {
        pkg.exports['.'] = rootExport
      })
      assertRejectedByBothPublishAndRead(t, {
        file: real0.file,
        bytes: repackTarMembers(members),
        receipt: real0.receipt,
        label,
        expectedField: 'package.json#exports',
      })
    }

    // Non-array-index numeric-looking keys ("4294967295", "01", "-1") are legal custom conditions in Node 24
    for (const key of ['4294967295', '01', '-1']) {
      const rootExport = { [key]: './index.mjs', default: './server.mjs' }
      const nodeRes = await probeRealNode24Esm(t, { exportsObj: { '.': rootExport } })
      assert.equal(nodeRes.ok, true, `Node 24 accepts non-array-index condition key ${JSON.stringify(key)}`)
      assert.equal(nodeRes.value, 'server')
      const members = mutatePkg(cloneMembers(real0.members), pkg => {
        pkg.exports['.'] = rootExport
      })
      assertAcceptedByBothPublishAndRead(t, {
        file: real0.file,
        bytes: repackTarMembers(members),
        receipt: real0.receipt,
        label: `non-array-index condition key ${JSON.stringify(key)} falls through to default`,
      })
    }
  }

  // (c) Exact 3-state PACKAGE_TARGET_RESOLVE parity for [], [null], [null, ...], {}
  {
    const reject3StateCases = [
      ['active node: [] blocks fallthrough to default', { node: [], default: './server.mjs' }],
      ['active node: [null] blocks fallthrough to default', { node: [null], default: './server.mjs' }],
      ['active node: [null, { browser }] blocks fallthrough to default', { node: [null, { browser: './index.mjs' }], default: './server.mjs' }],
      ['active node: [[], { browser }] blocks fallthrough to default', { node: [[], { browser: './index.mjs' }], default: './server.mjs' }],
      ['active node: { import: [] } blocks fallthrough to default', { node: { import: [] }, default: './server.mjs' }],
      ['root empty array []', []],
      ['root empty object {}', {}],
    ]
    for (const [label, rootExport] of reject3StateCases) {
      const nodeRes = await probeRealNode24Esm(t, { exportsObj: { '.': rootExport } })
      assert.equal(nodeRes.ok, false, `Node 24 must reject ${label}`)
      assert.equal(nodeRes.code, 'ERR_PACKAGE_PATH_NOT_EXPORTED')
      const members = mutatePkg(cloneMembers(real0.members), pkg => {
        pkg.exports['.'] = rootExport
      })
      assertRejectedByBothPublishAndRead(t, {
        file: real0.file,
        bytes: repackTarMembers(members),
        receipt: real0.receipt,
        label,
        expectedField: 'package.json#exports',
      })
    }

    const accept3StateCases = [
      ['fallback array [null, "./server.mjs"] continues past null', [null, './server.mjs']],
      ['fallback array [[], "./server.mjs"] continues past empty array', [[], './server.mjs']],
      ['fallback array [{ node: [] }, "./server.mjs"] continues past blocked object', [{ node: [] }, './server.mjs']],
      ['fallback array [{ node: null }, "./server.mjs"] continues past null object', [{ node: null }, './server.mjs']],
      ['inactive types: [] skipped to default', { types: [], default: './server.mjs' }],
      ['active node: {} yields undefined and falls through to default', { node: {}, default: './server.mjs' }],
      ['active node: [{ browser }] yields undefined and falls through to default', { node: [{ browser: './index.mjs' }], default: './server.mjs' }],
    ]
    for (const [label, rootExport] of accept3StateCases) {
      const nodeRes = await probeRealNode24Esm(t, { exportsObj: { '.': rootExport } })
      assert.equal(nodeRes.ok, true, `Node 24 must resolve ${label}`)
      assert.equal(nodeRes.value, 'server')
      const members = mutatePkg(cloneMembers(real0.members), pkg => {
        pkg.exports['.'] = rootExport
      })
      assertAcceptedByBothPublishAndRead(t, {
        file: real0.file,
        bytes: repackTarMembers(members),
        receipt: real0.receipt,
        label,
      })
    }
  }

  // (d) Disallowed Node 24 export target segments (node_modules, %2e, %2e%2e, %2f, %5c)
  {
    const badSegmentCases = [
      {
        label: 'node_modules segment in subpath export',
        subpath: './sub',
        target: './node_modules/a.mjs',
        extraMember: 'package/node_modules/a.mjs',
        nodeSubpath: 'probe-pkg/sub',
        nodeExtra: [['node_modules/a.mjs', 'export default 1\n']],
        nodeErr: 'ERR_INVALID_PACKAGE_TARGET',
      },
      {
        label: 'uppercase NODE_MODULES segment in subpath export',
        subpath: './sub',
        target: './NODE_MODULES/a.mjs',
        extraMember: 'package/NODE_MODULES/a.mjs',
        nodeSubpath: 'probe-pkg/sub',
        nodeExtra: [['NODE_MODULES/a.mjs', 'export default 1\n']],
        nodeErr: 'ERR_INVALID_PACKAGE_TARGET',
      },
      {
        label: 'percent-encoded node%5fmodules segment in subpath export',
        subpath: './sub',
        target: './node%5fmodules/a.mjs',
        extraMember: 'package/node%5fmodules/a.mjs',
        nodeSubpath: 'probe-pkg/sub',
        nodeExtra: [['node_modules/a.mjs', 'export default 1\n']],
        nodeErr: 'ERR_INVALID_PACKAGE_TARGET',
      },
      {
        label: 'wildcard node_modules export target',
        subpath: './sub/*',
        target: './node_modules/*.mjs',
        extraMember: null,
        nodeSubpath: 'probe-pkg/sub/a',
        nodeExtra: [['node_modules/a.mjs', 'export default 1\n']],
        nodeErr: 'ERR_INVALID_PACKAGE_TARGET',
      },
      {
        label: 'percent-encoded %2e segment in export target',
        subpath: './sub',
        target: './%2e/server.mjs',
        extraMember: 'package/%2e/server.mjs',
        nodeSubpath: 'probe-pkg/sub',
        nodeExtra: [],
        nodeErr: 'ERR_INVALID_PACKAGE_TARGET',
      },
      {
        label: 'percent-encoded %2e%2e segment in export target',
        subpath: './sub',
        target: './%2e%2e/server.mjs',
        extraMember: 'package/%2e%2e/server.mjs',
        nodeSubpath: 'probe-pkg/sub',
        nodeExtra: [],
        nodeErr: 'ERR_INVALID_PACKAGE_TARGET',
      },
      {
        label: 'mixed .%2E segment in export target',
        subpath: './sub',
        target: './.%2E/server.mjs',
        extraMember: 'package/.%2E/server.mjs',
        nodeSubpath: 'probe-pkg/sub',
        nodeExtra: [],
        nodeErr: 'ERR_INVALID_PACKAGE_TARGET',
      },
      {
        label: 'percent-encoded %2f separator in export target',
        subpath: './sub',
        target: './a%2fb.mjs',
        extraMember: 'package/a%2fb.mjs',
        nodeSubpath: 'probe-pkg/sub',
        nodeExtra: [['a%2fb.mjs', 'export default 1\n']],
        nodeErr: 'ERR_INVALID_MODULE_SPECIFIER',
      },
      {
        label: 'percent-encoded %5c separator in export target',
        subpath: './sub',
        target: './a%5cb.mjs',
        extraMember: 'package/a%5cb.mjs',
        nodeSubpath: 'probe-pkg/sub',
        nodeExtra: [['a%5cb.mjs', 'export default 1\n']],
        nodeErr: 'ERR_INVALID_MODULE_SPECIFIER',
      },
      {
        label: 'uppercase %2F inside wildcard export target',
        subpath: './sub/*',
        target: './compat/%2F*.mjs',
        extraMember: null,
        nodeSubpath: 'probe-pkg/sub/a',
        nodeExtra: [],
        nodeErr: 'ERR_INVALID_MODULE_SPECIFIER',
      },
    ]

    for (const tc of badSegmentCases) {
      const nodeRes = await probeRealNode24Esm(t, {
        exportsObj: { '.': './server.mjs', [tc.subpath]: tc.target },
        subpath: tc.nodeSubpath,
        extraFiles: tc.nodeExtra,
      })
      assert.equal(nodeRes.ok, false, `Node 24 must reject ${tc.label}`)
      assert.equal(nodeRes.code, tc.nodeErr, `Node 24 error code mismatch for ${tc.label}`)

      const members = mutatePkg(cloneMembers(real0.members), pkg => {
        pkg.exports[tc.subpath] = tc.target
      })
      if (tc.extraMember) {
        members.push({ name: tc.extraMember, body: Buffer.from('export default 1\n', 'utf8') })
      }
      assertRejectedByBothPublishAndRead(t, {
        file: real0.file,
        bytes: repackTarMembers(members),
        receipt: real0.receipt,
        label: tc.label,
        expectedField: 'package.json#exports',
      })
    }
  }
})

// =============================================================================
// 2. [OC R10 #16] Unconditional package.json#opencodeSlot & peerDependencies
// =============================================================================
test('[OC R10 #16] strict publication and read verification unconditionally require package.json#opencodeSlot and peerDependencies', t => {
  const real0 = buildRealSlotArchive(t, 0)
  const real1 = buildRealSlotArchive(t, 1)
  const real9 = buildRealSlotArchive(t, 9)

  // Intact archives pass
  assertAcceptedByBothPublishAndRead(t, { file: real0.file, bytes: real0.bytes, receipt: real0.receipt, label: 'intact slot 0' })
  assertAcceptedByBothPublishAndRead(t, { file: real9.file, bytes: real9.bytes, receipt: real9.receipt, label: 'intact slot 9' })

  const badPkgCases = [
    ['missing package.json#opencodeSlot (exact counterexample)', pkg => { delete pkg.opencodeSlot }, 'package.json#opencodeSlot'],
    ['null package.json#opencodeSlot', pkg => { pkg.opencodeSlot = null }, 'package.json#opencodeSlot'],
    ['string package.json#opencodeSlot "0"', pkg => { pkg.opencodeSlot = '0' }, 'package.json#opencodeSlot'],
    ['non-integer package.json#opencodeSlot 0.5', pkg => { pkg.opencodeSlot = 0.5 }, 'package.json#opencodeSlot'],
    ['wrong integer package.json#opencodeSlot 1', pkg => { pkg.opencodeSlot = 1 }, 'package.json#opencodeSlot'],
    ['missing package.json#peerDependencies (exact counterexample)', pkg => { delete pkg.peerDependencies }, 'package.json#peerDependencies'],
    ['null package.json#peerDependencies', pkg => { pkg.peerDependencies = null }, 'package.json#peerDependencies'],
    ['array package.json#peerDependencies', pkg => { pkg.peerDependencies = ['~1.19.0'] }, 'package.json#peerDependencies'],
    ['empty object package.json#peerDependencies', pkg => { pkg.peerDependencies = {} }, 'package.json#peerDependencies'],
    ['wrong key package.json#peerDependencies.opencode', pkg => { pkg.peerDependencies = { opencode: '~1.19.0' } }, 'package.json#peerDependencies'],
    ['broad unpacked peer range ">=1.1.1 <2.0.0"', pkg => { pkg.peerDependencies = { '@opencode-ai/plugin': '>=1.1.1 <2.0.0' } }, 'package.json#peerDependencies'],
    ['wrong slot peer range "~1.18.0"', pkg => { pkg.peerDependencies = { '@opencode-ai/plugin': '~1.18.0' } }, 'package.json#peerDependencies'],
    ['non-string peerDependencies["@opencode-ai/plugin"]', pkg => { pkg.peerDependencies = { '@opencode-ai/plugin': 1190 } }, 'package.json#peerDependencies'],
  ]

  for (const [label, mutator, expectedField] of badPkgCases) {
    const mutatedBytes = repackTarMembers(mutatePkg(cloneMembers(real0.members), mutator))
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: mutatedBytes,
      receipt: real0.receipt,
      label,
      expectedField,
    })
  }

  // Also verify slot 9 (era 4) rejects missing opencodeSlot and missing peerDependencies
  for (const [label, mutator, expectedField] of [
    ['slot 9 missing opencodeSlot', pkg => { delete pkg.opencodeSlot }, 'package.json#opencodeSlot'],
    ['slot 9 missing peerDependencies', pkg => { delete pkg.peerDependencies }, 'package.json#peerDependencies'],
  ]) {
    const mutatedBytes = repackTarMembers(mutatePkg(cloneMembers(real9.members), mutator))
    assertRejectedByBothPublishAndRead(t, {
      file: real9.file,
      bytes: mutatedBytes,
      receipt: real9.receipt,
      label,
      expectedField,
    })
  }

  // Retained-slot enforcement: publishing slot 1 when existing retained slot 0 lacks opencodeSlot MUST fail closed!
  {
    const outRetain = mkTmpDir(t, 'opencode-r10-16-retained-')
    const strippedSlot0 = repackTarMembers(mutatePkg(cloneMembers(real0.members), pkg => { delete pkg.opencodeSlot }))
    fs.writeFileSync(path.join(outRetain, real0.file), strippedSlot0)
    fs.writeFileSync(path.join(outRetain, 'SHA256SUMS.json'), JSON.stringify({ [real0.file]: sha256(strippedSlot0) }, null, 2) + '\n')
    fs.writeFileSync(path.join(outRetain, 'OPENCODE-COMPATIBILITY.json'), JSON.stringify([real0.receipt], null, 2) + '\n')
    assert.throws(
      () => publishPackArtifacts(outRetain, { archives: [{ file: real1.file, bytes: real1.bytes }], admitted: [real1.receipt] }),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err?.field === 'package.json#opencodeSlot',
      'partial publish must reject retained slot missing package.json#opencodeSlot',
    )
    assert.equal(fs.existsSync(path.join(outRetain, real1.file)), false, 'rejected retained check must not commit new slot 1')
  }
})

// =============================================================================
// 3. [OC R10 #17] Pack publication & verification under restrictive umask 0400
// =============================================================================
test('[OC R10 #17] packLines, publishPackArtifacts, readPublishedPack, and acquireFileLease succeed under simulated and real umask 0400 with identical digests', t => {
  if (process.platform === 'win32') return

  const base = mkTmpDir(t, 'opencode-r10-17-umask400-')

  // Subcase A: Simulated umask 0400 via mocked fs.openSync stripping owner-read (0o400 -> 0o200) on newly created files
  {
    const outSim = path.join(base, 'sim-400', 'dist')
    const realOpenSync = fs.openSync
    let strippedCreateCount = 0

    const mOpen = t.mock.method(fs, 'openSync', (target, flags, mode) => {
      const isCreate = (typeof flags === 'string' && (flags.includes('w') || flags.includes('x')))
        || (typeof flags === 'number' && (flags & fs.constants.O_CREAT) !== 0)
      const existed = isCreate && fs.existsSync(target)
      const fd = realOpenSync(target, flags, mode)
      if (isCreate && !existed) {
        const st = fs.fstatSync(fd)
        if (st.isFile()) {
          fs.fchmodSync(fd, (st.mode & 0o777) & ~0o400)
          strippedCreateCount++
        }
      }
      return fd
    })

    try {
      const res1 = packLines([0, 9], { out: outSim })
      assert.ok(strippedCreateCount >= 6, `expected openSync mock to strip owner-read on created WAL/epoch/staged/lock files (got ${strippedCreateCount})`)
      const snap = readPublishedPack(outSim, { verify: true })
      assert.equal(snap.verified, true)
      const chk = packLines([0, 9], { out: outSim, check: true })
      assert.deepEqual(chk.sums, res1.sums)
      // Overwrite publish (creates backup files under simulated umask 0400)
      const res2 = packLines([0], { out: outSim })
      assert.equal(res2.sums[slotArchiveName(0)], res1.sums[slotArchiveName(0)])
    } finally {
      mOpen.mock.restore()
    }
  }

  // Subcase B: Real POSIX process.umask(0o400) (plus 0o600, 0o111, 0o077, 0o022)
  {
    const out400 = path.join(base, 'real-400', 'nested', 'dist')
    const out600 = path.join(base, 'real-600', 'nested', 'dist')
    const out022 = path.join(base, 'real-022', 'nested', 'dist')
    const origUmask = process.umask()
    let res400
    let res600
    let res022

    try {
      process.umask(0o400)
      res400 = packLines([0, 9], { out: out400 })
      assert.equal(process.umask(), 0o400, 'packLines must never mutate process.umask()')
      assert.equal(readPublishedPack(out400, { verify: true }).verified, true)
      // Second publish under umask 0400 exercises pre-image backup creation + epoch increment
      const res400Again = packLines([0], { out: out400 })
      assert.equal(res400Again.sums[slotArchiveName(0)], res400.sums[slotArchiveName(0)])
      // Trigger rollback under umask 0400 (renameSync EIO on SHA256SUMS.json) to prove backup files are readable!
      {
        const realRename = fs.renameSync
        const mRename = t.mock.method(fs, 'renameSync', (src, dst) => {
          if (path.basename(dst) === 'SHA256SUMS.json' && path.dirname(dst) === out400) {
            throw Object.assign(new Error('Simulated EIO on SHA256SUMS.json under umask 0400'), { code: 'EIO' })
          }
          return realRename(src, dst)
        })
        try {
          assert.throws(
            () => packLines([0], { out: out400 }),
            err => err?.code === 'EIO' && !err.rollbackErrors,
            'rollback under umask 0400 must succeed without rollbackErrors',
          )
        } finally {
          mRename.mock.restore()
        }
        assert.equal(readPublishedPack(out400, { verify: true }).verified, true)
      }

      // Also verify lease wx-fallback path (no hard links) under real umask 0400
      {
        const leaseDir = path.join(base, 'lease-wx-400')
        fs.mkdirSync(leaseDir, { mode: 0o700 })
        fs.chmodSync(leaseDir, 0o700)
        const lockFile = path.join(leaseDir, '.wx.lock')
        const mLink = t.mock.method(fs, 'linkSync', () => {
          throw Object.assign(new Error('EPERM hardlink disabled'), { code: 'EPERM' })
        })
        try {
          const lease = acquireFileLease(lockFile, { nativeLock: false })
          try {
            const ownerMode = fs.statSync(lockFile + '.owner').mode & 0o777
            assert.equal(ownerMode & 0o600, 0o600, 'wx-fallback owner sentinel must be owner-rw under umask 0400')
          } finally {
            lease.release()
          }
        } finally {
          mLink.mock.restore()
        }
      }

      process.umask(0o600)
      res600 = packLines([0], { out: out600 })
      assert.equal(process.umask(), 0o600)
      assert.equal(readPublishedPack(out600, { verify: true }).verified, true)

      process.umask(0o022)
      res022 = packLines([0, 9], { out: out022 })
      assert.equal(process.umask(), 0o022)

      // Cross-umask --check in both directions (0400 verifying 022, 022 verifying 0400)
      process.umask(0o400)
      packLines([0, 9], { out: out022, check: true })
      process.umask(0o022)
      packLines([0, 9], { out: out400, check: true })
    } finally {
      process.umask(origUmask)
    }

    assert.deepEqual(res400.sums, res022.sums, 'umask 0400 SHA-256 digests must equal umask 022')
    assert.equal(res600.sums[slotArchiveName(0)], res022.sums[slotArchiveName(0)], 'umask 0600 SHA-256 digest must equal umask 022')
    for (const file of [slotArchiveName(0), slotArchiveName(9), 'OPENCODE-COMPATIBILITY.json', 'SHA256SUMS.json', '.pack-tx.epoch', '.pack-manifest.lock']) {
      const mode = fs.statSync(path.join(out400, file)).mode & 0o777
      assert.equal(mode & 0o600, 0o600, `published ${file} under umask 0400 must have owner rw bits (got 0${mode.toString(8)})`)
    }
    for (const slot of [0, 9]) {
      const file = slotArchiveName(slot)
      assert.deepEqual(
        fs.readFileSync(path.join(out400, file)),
        fs.readFileSync(path.join(out022, file)),
        `slot ${slot} .tgz must be byte-for-byte identical under umask 0400 vs 022`,
      )
    }
  }
})

// =============================================================================
// 4. [Pi R10 #13] Case-insensitive & NFC/NFD tar member path collisions
// =============================================================================
test('[Pi R10 #13] parseTarArchive rejects case-insensitive and NFC/NFD duplicate members, file-vs-ancestor collisions, and conflicting directory spellings', t => {
  const real0 = buildRealSlotArchive(t, 0)
  const nfcCafe = 'caf\u00e9'
  const nfdCafe = 'cafe\u0301'
  assert.notEqual(nfcCafe, nfdCafe)
  assert.equal(nfcCafe.normalize('NFC'), nfdCafe.normalize('NFC'))

  const collisionCases = [
    // Exact audit counterexamples
    {
      label: 'case-colliding duplicate package/README.md + package/readme.md',
      build: base => [...base, { name: 'package/readme.md', body: Buffer.from('shadow\n', 'utf8') }],
    },
    {
      label: 'case-colliding duplicate reverse order package/readme.md before package/README.md',
      build: base => [{ name: 'package/readme.md', body: Buffer.from('shadow\n', 'utf8') }, ...base],
    },
    {
      label: 'case-colliding file-vs-ancestor package/index.mjs before package/INDEX.MJS/notes.txt',
      build: base => [...base, { name: 'package/INDEX.MJS/notes.txt', body: Buffer.from('notes\n', 'utf8') }],
    },
    {
      label: 'case-colliding file-vs-ancestor reverse order package/INDEX.MJS/notes.txt before package/index.mjs',
      build: base => [{ name: 'package/INDEX.MJS/notes.txt', body: Buffer.from('notes\n', 'utf8') }, ...base],
    },
    {
      label: 'case-colliding explicit dir package/INDEX.MJS/ after package/index.mjs',
      build: base => [...base, { name: 'package/INDEX.MJS/', typeFlag: '5', body: Buffer.alloc(0) }],
    },
    {
      label: 'case-colliding explicit dir package/INDEX.MJS/ before package/index.mjs',
      build: base => [{ name: 'package/INDEX.MJS/', typeFlag: '5', body: Buffer.alloc(0) }, ...base],
    },
    // Conflicting directory spellings
    {
      label: 'conflicting directory spelling package/docs/a.txt + package/DOCS/b.txt',
      build: base => [
        ...base,
        { name: 'package/docs/a.txt', body: Buffer.from('a\n', 'utf8') },
        { name: 'package/DOCS/b.txt', body: Buffer.from('b\n', 'utf8') },
      ],
    },
    {
      label: 'conflicting explicit dir package/DOCS/ + file package/docs/a.txt',
      build: base => [
        ...base,
        { name: 'package/DOCS/', typeFlag: '5', body: Buffer.alloc(0) },
        { name: 'package/docs/a.txt', body: Buffer.from('a\n', 'utf8') },
      ],
    },
    {
      label: 'conflicting file package/docs/a.txt + explicit dir package/DOCS/',
      build: base => [
        ...base,
        { name: 'package/docs/a.txt', body: Buffer.from('a\n', 'utf8') },
        { name: 'package/DOCS/', typeFlag: '5', body: Buffer.alloc(0) },
      ],
    },
    {
      label: 'conflicting top-level directory PACKAGE/extra.txt vs package/*',
      build: base => [...base, { name: 'PACKAGE/extra.txt', body: Buffer.from('x\n', 'utf8') }],
    },
    // NFC vs NFD collisions
    {
      label: 'NFC vs NFD duplicate member package/café.txt + package/cafe\\u0301.txt',
      build: base => [
        ...base,
        { name: `package/${nfcCafe}.txt`, body: Buffer.from('nfc\n', 'utf8') },
        { name: `package/${nfdCafe}.txt`, body: Buffer.from('nfd\n', 'utf8') },
      ],
    },
    {
      label: 'combined case + NFC/NFD duplicate package/CAFÉ.txt + package/cafe\\u0301.txt',
      build: base => [
        ...base,
        { name: `package/${nfcCafe.toUpperCase()}.txt`, body: Buffer.from('upper-nfc\n', 'utf8') },
        { name: `package/${nfdCafe}.txt`, body: Buffer.from('lower-nfd\n', 'utf8') },
      ],
    },
    {
      label: 'NFC file vs NFD ancestor collision (file before child)',
      build: base => [
        ...base,
        { name: `package/${nfcCafe}`, body: Buffer.from('file\n', 'utf8') },
        { name: `package/${nfdCafe}/notes.txt`, body: Buffer.from('child\n', 'utf8') },
      ],
    },
    {
      label: 'NFD ancestor vs NFC file collision (child before file)',
      build: base => [
        ...base,
        { name: `package/${nfdCafe}/notes.txt`, body: Buffer.from('child\n', 'utf8') },
        { name: `package/${nfcCafe}`, body: Buffer.from('file\n', 'utf8') },
      ],
    },
    {
      label: 'NFC vs NFD conflicting directory spelling package/café/a.txt + package/cafe\\u0301/b.txt',
      build: base => [
        ...base,
        { name: `package/${nfcCafe}/a.txt`, body: Buffer.from('a\n', 'utf8') },
        { name: `package/${nfdCafe}/b.txt`, body: Buffer.from('b\n', 'utf8') },
      ],
    },
    // Symlink / hardlink case collisions
    {
      label: 'symlink colliding case-insensitively with regular file package/README.md',
      build: base => [...base, { name: 'package/readme.md', typeFlag: '2', linkName: 'index.mjs', body: Buffer.alloc(0) }],
    },
    {
      label: 'symlink package/link colliding case-insensitively with child package/LINK/child.txt',
      build: base => [
        ...base,
        { name: 'package/link', typeFlag: '2', linkName: 'adapter', body: Buffer.alloc(0) },
        { name: 'package/LINK/child.txt', body: Buffer.from('child\n', 'utf8') },
      ],
    },
    // PAX extended header smuggling case-colliding and NFD-colliding paths
    {
      label: 'PAX-smuggled package/INDEX.MJS/notes.txt colliding with package/index.mjs',
      build: base => [
        ...base,
        { name: 'PaxHeader/case', typeFlag: 'x', body: makePaxRecord('path', 'package/INDEX.MJS/notes.txt') },
        { name: 'package/placeholder.txt', body: Buffer.from('smuggled\n', 'utf8') },
      ],
    },
    {
      label: 'PAX-smuggled NFD duplicate package/cafe\\u0301.txt colliding with NFC package/café.txt',
      build: base => [
        ...base,
        { name: `package/${nfcCafe}.txt`, body: Buffer.from('nfc\n', 'utf8') },
        { name: 'PaxHeader/nfd', typeFlag: 'x', body: makePaxRecord('path', `package/${nfdCafe}.txt`) },
        { name: 'package/placeholder2.txt', body: Buffer.from('smuggled-nfd\n', 'utf8') },
      ],
    },
  ]

  for (const tc of collisionCases) {
    const members = tc.build(cloneMembers(real0.members))
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(members),
      receipt: real0.receipt,
      label: tc.label,
    })
  }

  // Positive control: consistent exact directory spellings and distinct NFC names PASS!
  {
    const members = [
      ...cloneMembers(real0.members),
      { name: 'package/docs/', typeFlag: '5', body: Buffer.alloc(0) },
      { name: 'package/docs/a.txt', body: Buffer.from('a\n', 'utf8') },
      { name: 'package/docs/b.txt', body: Buffer.from('b\n', 'utf8') },
      { name: `package/${nfcCafe}/`, typeFlag: '5', body: Buffer.alloc(0) },
      { name: `package/${nfcCafe}/guide.txt`, body: Buffer.from('guide\n', 'utf8') },
      { name: `package/${nfcCafe}/extra.txt`, body: Buffer.from('extra\n', 'utf8') },
    ]
    assertAcceptedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(members),
      receipt: real0.receipt,
      label: 'consistent exact directory spellings and distinct NFC files',
    })
  }
})

// =============================================================================
// 5. [Pi R11 #12] URL percent-decoding parity for package.json#exports targets
// =============================================================================
test('[Pi R11 #12] exports targets URL percent-decode with Node 24 parity while rejecting malformed escapes and unsafe decoded paths', async t => {
  const real0 = buildRealSlotArchive(t, 0)
  const real9 = buildRealSlotArchive(t, 9)

  // (a) ./%69ndex.mjs decodes to package/index.mjs in Node 24:
  //     - ACCEPTED on slot 9 (era 4 -> expected ./index.mjs)
  //     - REJECTED on slot 0 (era 1 -> expected ./server.mjs, NOT ./index.mjs!)
  {
    const nodeRes = await probeRealNode24Esm(t, { exportsObj: { '.': './%69ndex.mjs' } })
    assert.equal(nodeRes.ok, true, 'Node 24 resolves ./%69ndex.mjs to index.mjs')
    assert.equal(nodeRes.value, 'index')

    const slot9Pct = mutatePkg(cloneMembers(real9.members), pkg => {
      pkg.exports['.'] = './%69ndex.mjs'
    })
    assertAcceptedByBothPublishAndRead(t, {
      file: real9.file,
      bytes: repackTarMembers(slot9Pct),
      receipt: real9.receipt,
      label: 'slot 9 exports["."] = "./%69ndex.mjs" decodes to package/index.mjs',
    })

    const slot0WrongPct = mutatePkg(cloneMembers(real0.members), pkg => {
      pkg.exports['.'] = './%69ndex.mjs'
    })
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(slot0WrongPct),
      receipt: real0.receipt,
      label: 'slot 0 exports["."] = "./%69ndex.mjs" resolves to index.mjs instead of server.mjs',
      expectedField: 'package.json#exports',
    })
  }

  // (b) ./%73erver.mjs decodes to package/server.mjs on slot 0 -> ACCEPTED
  {
    const nodeRes = await probeRealNode24Esm(t, { exportsObj: { '.': './%73erver.mjs' } })
    assert.equal(nodeRes.ok, true)
    assert.equal(nodeRes.value, 'server')

    const slot0ServerPct = mutatePkg(cloneMembers(real0.members), pkg => {
      pkg.exports['.'] = './%73erver.mjs'
    })
    assertAcceptedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(slot0ServerPct),
      receipt: real0.receipt,
      label: 'slot 0 exports["."] = "./%73erver.mjs" decodes to package/server.mjs',
    })
  }

  // (c) ./some%20name.mjs requires DECODED package/some name.mjs (rejects literal package/some%20name.mjs!)
  {
    const nodeOk = await probeRealNode24Esm(t, {
      exportsObj: { '.': './server.mjs', './spaced': './some%20name.mjs' },
      subpath: 'probe-pkg/spaced',
      extraFiles: [['some name.mjs', "export default 'spaced'\n"]],
    })
    assert.equal(nodeOk.ok, true)
    assert.equal(nodeOk.value, 'spaced')

    const membersDecodedOk = mutatePkg(cloneMembers(real0.members), pkg => {
      pkg.exports['./spaced'] = './some%20name.mjs'
    })
    membersDecodedOk.push({ name: 'package/some name.mjs', body: Buffer.from("export default 'spaced'\n", 'utf8') })
    assertAcceptedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(membersDecodedOk),
      receipt: real0.receipt,
      label: './some%20name.mjs with decoded package/some name.mjs present',
    })

    const nodeLiteralFail = await probeRealNode24Esm(t, {
      exportsObj: { '.': './server.mjs', './spaced': './some%20name.mjs' },
      subpath: 'probe-pkg/spaced',
      extraFiles: [['some%20name.mjs', "export default 'literal'\n"]],
    })
    assert.equal(nodeLiteralFail.ok, false)
    assert.equal(nodeLiteralFail.code, 'ERR_MODULE_NOT_FOUND')

    const membersLiteralOnly = mutatePkg(cloneMembers(real0.members), pkg => {
      pkg.exports['./spaced'] = './some%20name.mjs'
    })
    membersLiteralOnly.push({ name: 'package/some%20name.mjs', body: Buffer.from("export default 'literal'\n", 'utf8') })
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(membersLiteralOnly),
      receipt: real0.receipt,
      label: './some%20name.mjs with only literal package/some%20name.mjs (missing decoded space filename)',
      expectedField: 'package.json#exports',
    })

    // Double-encoded ./some%2520name.mjs decodes to literal package/some%20name.mjs -> matches Node 24!
    const nodeDoubleOk = await probeRealNode24Esm(t, {
      exportsObj: { '.': './server.mjs', './dbl': './some%2520name.mjs' },
      subpath: 'probe-pkg/dbl',
      extraFiles: [['some%20name.mjs', "export default 'dbl'\n"]],
    })
    assert.equal(nodeDoubleOk.ok, true)
    assert.equal(nodeDoubleOk.value, 'dbl')

    const membersDoubleOk = mutatePkg(cloneMembers(real0.members), pkg => {
      pkg.exports['./dbl'] = './some%2520name.mjs'
    })
    membersDoubleOk.push({ name: 'package/some%20name.mjs', body: Buffer.from("export default 'dbl'\n", 'utf8') })
    assertAcceptedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(membersDoubleOk),
      receipt: real0.receipt,
      label: './some%2520name.mjs decodes to literal package/some%20name.mjs',
    })
  }

  // (d) Malformed % escapes, encoded control chars, encoded node_modules, encoded slashes, and invalid query/hash pathnames rejected
  for (const [label, target, extraMember] of [
    ['malformed percent escape ./%ZZ.mjs', './%ZZ.mjs', 'package/%ZZ.mjs'],
    ['invalid UTF-8 percent escape ./%c0%af.mjs', './%c0%af.mjs', null],
    ['encoded NUL byte ./a%00b.mjs', './a%00b.mjs', null],
    ['encoded newline control char ./a%0ab.mjs', './a%0ab.mjs', null],
    ['percent-encoded node_modules ./%6eode_modules/a.mjs', './%6eode_modules/a.mjs', 'package/node_modules/a.mjs'],
    ['encoded slash before decode ./a%2fb.mjs', './a%2fb.mjs', 'package/a/b.mjs'],
    ['encoded backslash before decode ./a%5cb.mjs', './a%5cb.mjs', null],
    ['query string with missing pathname ./missing.mjs?v=1', './missing.mjs?v=1', null],
    ['hash fragment stripping extension ./entry#v.mjs with only literal package/entry#v.mjs', './entry#v.mjs', 'package/entry#v.mjs'],
  ]) {
    const members = mutatePkg(cloneMembers(real0.members), pkg => {
      pkg.exports['./bad'] = target
    })
    if (extraMember) {
      members.push({ name: extraMember, body: Buffer.from('export default 1\n', 'utf8') })
    }
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(members),
      receipt: real0.receipt,
      label,
      expectedField: 'package.json#exports',
    })
  }

  // (e) Valid query/fragment targets whose stripped pathname exists (DSH R14 #5) MUST be accepted matching Node 24
  for (const [label, target] of [
    ['query string on existing target ./server.mjs?v=1', './server.mjs?v=1'],
    ['hash fragment on existing target ./server.mjs#frag', './server.mjs#frag'],
  ]) {
    const nodeRes = await probeRealNode24Esm(t, {
      exportsObj: { '.': './server.mjs', './q': target },
      subpath: 'probe-pkg/q',
    })
    assert.equal(nodeRes.ok, true, `Node 24 must load ${label}`)
    assert.equal(nodeRes.value, 'server')

    const members = mutatePkg(cloneMembers(real0.members), pkg => {
      pkg.exports['./q'] = target
    })
    assertAcceptedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(members),
      receipt: real0.receipt,
      label,
    })
  }
})

// =============================================================================
// 6. [Pi R11 #13] Reject unloadable non-JS root/code export targets
// =============================================================================
test('[Pi R11 #13] rejects unloadable non-JS root, main, and non-JSON code export targets matching Node 24 ESM loader', async t => {
  const real0 = buildRealSlotArchive(t, 0)

  const badCodeExportCases = [
    {
      label: 'root exports["."] = "./README.md"',
      subpath: '.',
      target: './README.md',
      extraMember: null,
      nodeSubpath: 'probe-pkg',
      nodeExtra: [],
      nodeErr: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'non-JSON code subpath exports["./readme"] = "./README.md"',
      subpath: './readme',
      target: './README.md',
      extraMember: null,
      nodeSubpath: 'probe-pkg/readme',
      nodeExtra: [],
      nodeErr: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'percent-encoded .md export target ./%52EADME.md',
      subpath: './readme',
      target: './%52EADME.md',
      extraMember: null,
      nodeSubpath: 'probe-pkg/readme',
      nodeExtra: [],
      nodeErr: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'non-JSON code subpath exports["./notes"] = "./notes.txt"',
      subpath: './notes',
      target: './notes.txt',
      extraMember: ['package/notes.txt', 'hello\n'],
      nodeSubpath: 'probe-pkg/notes',
      nodeExtra: [['notes.txt', 'hello\n']],
      nodeErr: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'non-JSON code subpath exports["./policy"] = "./policies/filter.bpf"',
      subpath: './policy',
      target: './policies/filter.bpf',
      extraMember: ['package/policies/filter.bpf', 'bpf\n'],
      nodeSubpath: 'probe-pkg/policy',
      nodeExtra: [['policies/filter.bpf', 'bpf\n']],
      nodeErr: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'uppercase .MJS extension rejected by Node 24 ESM',
      subpath: './upper',
      target: './upper.MJS',
      extraMember: ['package/upper.MJS', 'export default 1\n'],
      nodeSubpath: 'probe-pkg/upper',
      nodeExtra: [['upper.MJS', 'export default 1\n']],
      nodeErr: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'non-JSON subpath exporting .json file without .json subpath',
      subpath: './compat',
      target: './OPENCODE-COMPATIBILITY.json',
      extraMember: null,
      nodeSubpath: 'probe-pkg/compat',
      nodeExtra: [['OPENCODE-COMPATIBILITY.json', '{"slot":0}\n']],
      nodeErr: 'ERR_IMPORT_ATTRIBUTE_MISSING',
    },
    {
      label: 'JSON subpath exporting non-JSON ./README.md',
      subpath: './package.json',
      target: './README.md',
      extraMember: null,
      nodeSubpath: 'probe-pkg/package.json',
      nodeExtra: [],
      nodeErr: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'wildcard non-JS export target ./docs/*.md',
      subpath: './docs/*',
      target: './docs/*.md',
      extraMember: null,
      nodeSubpath: 'probe-pkg/docs/guide',
      nodeExtra: [['docs/guide.md', '# guide\n']],
      nodeErr: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
  ]

  for (const tc of badCodeExportCases) {
    const nodeRes = await probeRealNode24Esm(t, {
      exportsObj: { '.': './server.mjs', [tc.subpath]: tc.target },
      subpath: tc.nodeSubpath,
      extraFiles: tc.nodeExtra,
    })
    assert.equal(nodeRes.ok, false, `Node 24 must fail loading ${tc.label}`)
    assert.equal(nodeRes.code, tc.nodeErr, `Node 24 error code mismatch for ${tc.label}`)

    const members = mutatePkg(cloneMembers(real0.members), pkg => {
      pkg.exports[tc.subpath] = tc.target
    })
    if (tc.extraMember) {
      members.push({ name: tc.extraMember[0], body: Buffer.from(tc.extraMember[1], 'utf8') })
    }
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(members),
      receipt: real0.receipt,
      label: tc.label,
      expectedField: 'package.json#exports',
    })
  }

  // Non-JS package.json#main rejected
  {
    const members = mutatePkg(cloneMembers(real0.members), pkg => {
      pkg.main = './README.md'
    })
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(members),
      receipt: real0.receipt,
      label: 'non-JS package.json#main "./README.md"',
      expectedField: 'package.json#main',
    })
  }

  // Positive control: .mjs, .js, .cjs code subpaths, .json subpath -> .json target, and .d.ts under types condition PASS!
  {
    for (const [ext, body] of [
      ['.mjs', "export default 'esm'\n"],
      ['.js', "export default 'js'\n"],
      ['.cjs', "module.exports = 'cjs'\n"],
    ]) {
      const nodeRes = await probeRealNode24Esm(t, {
        exportsObj: { '.': './server.mjs', './extra': `./extra${ext}` },
        subpath: 'probe-pkg/extra',
        extraFiles: [[`extra${ext}`, body]],
      })
      assert.equal(nodeRes.ok, true, `Node 24 must load valid ${ext} export`)
    }

    const members = mutatePkg(cloneMembers(real0.members), pkg => {
      pkg.exports['.'] = { types: './server.d.ts', import: './server.mjs' }
      pkg.exports['./extra-mjs'] = './extra.mjs'
      pkg.exports['./extra-js'] = './extra.js'
      pkg.exports['./extra-cjs'] = './extra.cjs'
      pkg.exports['./compat.json'] = './OPENCODE-COMPATIBILITY.json'
    })
    members.push(
      { name: 'package/server.d.ts', body: Buffer.from('export const x: number;\n', 'utf8') },
      { name: 'package/extra.mjs', body: Buffer.from("export default 'esm'\n", 'utf8') },
      { name: 'package/extra.js', body: Buffer.from("export default 'js'\n", 'utf8') },
      { name: 'package/extra.cjs', body: Buffer.from("module.exports = 'cjs'\n", 'utf8') },
    )
    assertAcceptedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(members),
      receipt: real0.receipt,
      label: 'valid .mjs/.js/.cjs code exports, .json subpath, and types .d.ts branch',
    })
  }
})

// =============================================================================
// 7. [Pi R11 #14] Require package/ prefix & strip:1 extraction collision checks
// =============================================================================
test('[Pi R11 #14] parseTarArchive rejects members outside package/ and enforces strip:1 extraction collision checks', t => {
  const real0 = buildRealSlotArchive(t, 0)

  const badLayoutCases = [
    {
      label: 'member outside package/: extras/docs/round11.txt',
      build: base => [...base, { name: 'extras/docs/round11.txt', body: Buffer.from('outside\n', 'utf8') }],
    },
    {
      label: 'strip:1 duplicate collision package/docs/x.txt + extras/docs/x.txt',
      build: base => [
        ...base,
        { name: 'package/docs/x.txt', body: Buffer.from('pkg\n', 'utf8') },
        { name: 'extras/docs/x.txt', body: Buffer.from('extras\n', 'utf8') },
      ],
    },
    {
      label: 'strip:1 case-colliding file-vs-ancestor package/index.mjs + extras/INDEX.MJS/notes.txt',
      build: base => [...base, { name: 'extras/INDEX.MJS/notes.txt', body: Buffer.from('collide\n', 'utf8') }],
    },
    {
      label: 'non-package top-level directory entry extras/',
      build: base => [...base, { name: 'extras/', typeFlag: '5', body: Buffer.alloc(0) }],
    },
    {
      label: 'top-level file outside package/: LICENSE',
      build: base => [...base, { name: 'LICENSE', body: Buffer.from('GPL\n', 'utf8') }],
    },
    {
      label: 'prefix-spoofed directory package-extra/foo.txt',
      build: base => [...base, { name: 'package-extra/foo.txt', body: Buffer.from('spoof\n', 'utf8') }],
    },
    {
      label: 'top-level member named "package" as regular file instead of directory',
      build: base => [{ name: 'package', typeFlag: '0', body: Buffer.from('not-a-dir\n', 'utf8') }, ...base],
    },
    {
      label: 'PAX-smuggled member outside package/: extras/docs/round11.txt',
      build: base => [
        ...base,
        { name: 'PaxHeader/outside', typeFlag: 'x', body: makePaxRecord('path', 'extras/docs/round11.txt') },
        { name: 'package/placeholder-outside.txt', body: Buffer.from('smuggled\n', 'utf8') },
      ],
    },
  ]

  for (const tc of badLayoutCases) {
    const members = tc.build(cloneMembers(real0.members))
    assertRejectedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(members),
      receipt: real0.receipt,
      label: tc.label,
    })
  }

  // Positive control: explicit package/ directory (typeFlag '5') + members strictly under package/ PASS!
  {
    const members = [
      { name: 'package/', typeFlag: '5', body: Buffer.alloc(0) },
      ...cloneMembers(real0.members),
      { name: 'package/docs/round11.txt', body: Buffer.from('inside package\n', 'utf8') },
    ]
    assertAcceptedByBothPublishAndRead(t, {
      file: real0.file,
      bytes: repackTarMembers(members),
      receipt: real0.receipt,
      label: 'explicit package/ directory with valid nested members strictly under package/',
    })
  }
})
