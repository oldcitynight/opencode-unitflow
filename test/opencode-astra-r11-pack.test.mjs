// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { execFileSync, spawnSync } from 'node:child_process'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { gunzipSync, gzipSync } from 'node:zlib'
import manifest from '../package.json' with { type: 'json' }
import {
  packLines,
  publishPackArtifacts,
  readPublishedPack,
  resolveSubpathExport,
  verifyUnpackedPackage,
} from '../scripts/pack-line.mjs'

const rootDir = fileURLToPath(new URL('../', import.meta.url))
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
        const st = fs.lstatSync(full)
        if (st.isSymbolicLink()) continue
        if (st.isDirectory()) restoreTreePerms(full)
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
  const out = mkTmpDir(t, `opencode-r11-real-slot-${slot}-`)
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

function assertRejectedByBothPublishAndRead(t, { file, bytes, receipt, label, expectedField, expectedTarget }) {
  const outPub = mkTmpDir(t, 'opencode-r11-pub-reject-')
  assert.throws(
    () => publishPackArtifacts(outPub, { archives: [{ file, bytes }], admitted: [receipt] }),
    err => err?.code === 'PACK_INTEGRITY_MISMATCH'
      && (!expectedField || err.field === expectedField)
      && (!expectedTarget || err.target === expectedTarget),
    `publishPackArtifacts must reject ${label} with PACK_INTEGRITY_MISMATCH`,
  )
  assert.equal(fs.existsSync(path.join(outPub, file)), false, `${label}: failed publish must not commit archive`)
  assert.equal(fs.existsSync(path.join(outPub, 'SHA256SUMS.json')), false, `${label}: failed publish must not commit sums`)
  assert.equal(fs.existsSync(path.join(outPub, '.pack-tx.json')), false, `${label}: failed publish must clean up STAGING WAL`)

  const outRead = mkTmpDir(t, 'opencode-r11-read-reject-')
  fs.writeFileSync(path.join(outRead, file), bytes)
  fs.writeFileSync(path.join(outRead, 'SHA256SUMS.json'), JSON.stringify({ [file]: sha256(bytes) }, null, 2) + '\n')
  fs.writeFileSync(path.join(outRead, 'OPENCODE-COMPATIBILITY.json'), JSON.stringify([receipt], null, 2) + '\n')
  assert.throws(
    () => readPublishedPack(outRead, { verify: true }),
    err => err?.code === 'PACK_INTEGRITY_MISMATCH'
      && (!expectedField || err.field === expectedField)
      && (!expectedTarget || err.target === expectedTarget),
    `readPublishedPack({ verify: true }) must reject ${label} with PACK_INTEGRITY_MISMATCH`,
  )
}

function assertAcceptedByBothPublishAndRead(t, { file, bytes, receipt, label }) {
  const out = mkTmpDir(t, 'opencode-r11-accept-')
  publishPackArtifacts(out, { archives: [{ file, bytes }], admitted: [receipt] })
  const snap = readPublishedPack(out, { verify: true })
  assert.equal(snap.verified, true, `${label}: expected verified snapshot`)
  assert.equal(snap.sums[file], sha256(bytes), `${label}: expected matching archive sha256`)
}

function createTempPackageCopy(t, { mutateManifest, extraFiles = [] } = {}) {
  const pkgCopy = mkTmpDir(t, 'opencode-r11-pkg-copy-')
  const itemsToCopy = [
    'scripts',
    'index.mjs',
    'tui.mjs',
    'adapter',
    'platform',
    'compat',
    'policies',
    'README.md',
    'LICENSE',
  ]
  for (const item of itemsToCopy) {
    fs.cpSync(path.join(rootDir, item), path.join(pkgCopy, item), { recursive: true })
  }
  fs.symlinkSync(path.join(rootDir, 'node_modules'), path.join(pkgCopy, 'node_modules'), 'junction')
  for (const [rel, body] of extraFiles) {
    const dest = path.join(pkgCopy, ...rel.split('/'))
    fs.mkdirSync(path.dirname(dest), { recursive: true })
    fs.writeFileSync(dest, body, 'utf8')
  }
  const cloned = structuredClone(manifest)
  if (mutateManifest) mutateManifest(cloned)
  fs.writeFileSync(path.join(pkgCopy, 'package.json'), JSON.stringify(cloned, null, 2) + '\n', 'utf8')
  return pkgCopy
}

let probeCounter = 0
async function probeRealNode24Esm(t, { exportsObj, subpath = 'probe-pkg/tui', extraFiles = [] }) {
  const base = mkTmpDir(t, `opencode-r11-node24-esm-${++probeCounter}-`)
  const pkgDir = path.join(base, 'node_modules', 'probe-pkg')
  fs.mkdirSync(path.join(pkgDir, 'adapter'), { recursive: true })
  fs.writeFileSync(path.join(pkgDir, 'index.mjs'), "export default 'index'\n")
  fs.writeFileSync(path.join(pkgDir, 'alt.mjs'), "export default 'alt'\n")
  fs.writeFileSync(path.join(pkgDir, 'adapter', 'opencode-host.mjs'), "export default 'host'\n")
  for (const [rel, content] of extraFiles) {
    const full = path.join(pkgDir, ...rel.split('/'))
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
// 1. [OC R11 #12] Pack CLI staging check & archive verifier 100% parity on
//    conditional exports, percent-encoded targets, wildcards, bin, and lstatSync
// =============================================================================
test('[OC R11 #12] pack CLI staging check accepts conditional ./host export and percent-encoded ./%61dapter/opencode-host.mjs on slot 3 with 100% archive verifier parity', async t => {
  const cases = [
    {
      label: 'slot 3 exact counterexample: conditional ./host export { import, default }',
      slots: '3',
      slotNums: [3],
      mutateManifest: pkg => {
        pkg.exports['./host'] = {
          import: './adapter/opencode-host.mjs',
          default: './adapter/opencode-host.mjs',
        }
      },
      extraFiles: [],
      probeHost: true,
    },
    {
      label: 'slot 3 exact counterexample: percent-encoded ./%61dapter/opencode-host.mjs',
      slots: '3',
      slotNums: [3],
      mutateManifest: pkg => {
        pkg.exports['./host'] = './%61dapter/opencode-host.mjs'
      },
      extraFiles: [],
      probeHost: true,
    },
    {
      label: 'slot 3 combined conditional + percent-encoded + fallback array + null block + wildcard + spaced percent-encoded file + bin',
      slots: '3',
      slotNums: [3],
      mutateManifest: pkg => {
        pkg.exports['./host'] = {
          types: './adapter/opencode-host.d.ts',
          node: { import: './%61dapter/opencode-host.mjs' },
          default: [null, './adapter/opencode-host.mjs'],
        }
        pkg.exports['./spaced'] = './some%20name.mjs'
        pkg.exports['./compat/*'] = './compat/*.mjs'
        pkg.exports['./internal/*'] = null
        pkg.bin = { 'opencode-unitflow': './index.mjs' }
        pkg.files.push('some name.mjs')
      },
      extraFiles: [
        ['adapter/opencode-host.d.ts', 'export const host: unknown;\n'],
        ['some name.mjs', "export default 'spaced'\n"],
      ],
      probeHost: true,
      probeSpaced: true,
    },
    {
      label: 'slot 8 & 9: wildcard "./*": "./index.mjs" with explicit "./internal": null block survives packLines CLI staging + check',
      slots: '8,9',
      slotNums: [8, 9],
      mutateManifest: pkg => {
        pkg.exports['./*'] = './index.mjs'
        pkg.exports['./internal'] = null
      },
      extraFiles: [],
      probeHost: false,
      probeBlockedInternal: true,
    },
  ]

  for (const tc of cases) {
    const pkgCopy = createTempPackageCopy(t, {
      mutateManifest: tc.mutateManifest,
      extraFiles: tc.extraFiles,
    })
    const out = mkTmpDir(t, 'opencode-r11-12-cli-out-')
    const cli = path.join(pkgCopy, 'scripts', 'pack-line.mjs')

    // 1. Real CLI pack + staging verification + publishPackArtifacts
    const packOut = execFileSync(process.execPath, [cli, '--slots', tc.slots, '--out', out], {
      cwd: pkgCopy,
      encoding: 'utf8',
    })
    for (const s of tc.slotNums) {
      assert.match(packOut, new RegExp(`Validated slot ${s}\\b`), `${tc.label}: expected CLI validation for slot ${s}`)
    }

    // 2. Archive verifier readPublishedPack({ verify: true }) agrees
    const snap = readPublishedPack(out, { verify: true })
    assert.equal(snap.verified, true, `${tc.label}: readPublishedPack must verify`)

    // 3. Real CLI --check mode also passes cleanly (exercises staging check without publish)
    const checkOut = execFileSync(process.execPath, [cli, '--slots', tc.slots, '--out', out, '--check'], {
      cwd: pkgCopy,
      encoding: 'utf8',
    })
    for (const s of tc.slotNums) {
      assert.match(checkOut, new RegExp(`Validated slot ${s}\\b`), `${tc.label}: expected CLI --check pass for slot ${s}`)
    }

    // 4. Cross-check extracted tarball directly with real bundled Node 24 ESM resolution
    for (const s of tc.slotNums) {
      const archivePath = path.join(out, slotArchiveName(s))
      const extractBase = mkTmpDir(t, `opencode-r11-12-node24-slot-${s}-`)
      const pkgDir = path.join(extractBase, 'node_modules', manifest.name)
      fs.mkdirSync(path.dirname(pkgDir), { recursive: true })
      const rawExtract = path.join(extractBase, 'raw')
      fs.mkdirSync(rawExtract)
      execFileSync('tar', ['-xzf', archivePath, '-C', rawExtract])
      fs.renameSync(path.join(rawExtract, 'package'), pkgDir)
      fs.symlinkSync(path.join(rootDir, 'node_modules'), path.join(pkgDir, 'node_modules'), 'junction')

      if (tc.probeHost) {
        const hostRunner = path.join(extractBase, 'import-host.mjs')
        fs.writeFileSync(hostRunner, `import * as hostMod from ${JSON.stringify(`${manifest.name}/host`)}\nexport default typeof hostMod\n`)
        const mod = await import(pathToFileURL(hostRunner).href)
        assert.equal(mod.default, 'object', `${tc.label}: Node 24 must resolve ${manifest.name}/host from packed archive`)
      }
      if (tc.probeSpaced) {
        const spacedRunner = path.join(extractBase, 'import-spaced.mjs')
        fs.writeFileSync(spacedRunner, `import val from ${JSON.stringify(`${manifest.name}/spaced`)}\nexport default val\n`)
        const mod = await import(pathToFileURL(spacedRunner).href)
        assert.equal(mod.default, 'spaced', `${tc.label}: Node 24 must decode percent-encoded ./some%20name.mjs`)
      }
      if (tc.probeBlockedInternal) {
        const internalRunner = path.join(extractBase, 'import-internal.mjs')
        fs.writeFileSync(internalRunner, `import x from ${JSON.stringify(`${manifest.name}/internal`)}\nexport default x\n`)
        await assert.rejects(
          () => import(pathToFileURL(internalRunner).href),
          err => err?.code === 'ERR_PACKAGE_PATH_NOT_EXPORTED',
          `${tc.label}: Node 24 must block ${manifest.name}/internal via explicit null`,
        )
      }
    }
  }
})

test('[OC R11 #12] verifyUnpackedPackage enforces lstatSync regular-file checks (rejecting symlinks, symlinked ancestors, missing bin/main, and invalid exports)', t => {
  const real3 = buildRealSlotArchive(t, 9)
  const extractBase = mkTmpDir(t, 'opencode-r11-12-unpacked-')
  const archivePath = path.join(extractBase, real3.file)
  fs.writeFileSync(archivePath, real3.bytes)
  execFileSync('tar', ['-xzf', archivePath, '-C', extractBase])
  const baseUnpacked = path.join(extractBase, 'package')
  const basePkg = JSON.parse(fs.readFileSync(path.join(baseUnpacked, 'package.json'), 'utf8'))

  const makeCopy = () => {
    const dir = mkTmpDir(t, 'opencode-r11-12-tree-')
    fs.cpSync(baseUnpacked, dir, { recursive: true })
    return { dir, pkg: structuredClone(basePkg) }
  }

  // Positive: conditional ./host + percent-encoded ./%61dapter/opencode-host.mjs + bin string
  {
    const { dir, pkg } = makeCopy()
    pkg.exports['./host'] = { import: './%61dapter/opencode-host.mjs', default: './adapter/opencode-host.mjs' }
    pkg.bin = './index.mjs'
    const declared = verifyUnpackedPackage(dir, pkg, real3.receipt, real3.file)
    assert.equal(declared.mainRel, 'index.mjs')
    assert.ok(declared.exportTargets.includes('adapter/opencode-host.mjs'))
    assert.deepEqual(declared.binTargets, ['index.mjs'])
  }

  // Reject: symlinked ./host target (statSync would have passed, lstatSync MUST reject!)
  if (process.platform !== 'win32') {
    const { dir, pkg } = makeCopy()
    const hostPath = path.join(dir, 'adapter', 'opencode-host.mjs')
    fs.unlinkSync(hostPath)
    fs.symlinkSync('../index.mjs', hostPath)
    assert.throws(
      () => verifyUnpackedPackage(dir, pkg, real3.receipt, real3.file),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH',
      'verifyUnpackedPackage must reject symlinked export target',
    )
  }

  // Reject: symlinked ancestor directory adapter -> real-adapter
  if (process.platform !== 'win32') {
    const { dir, pkg } = makeCopy()
    fs.renameSync(path.join(dir, 'adapter'), path.join(dir, 'real-adapter'))
    fs.symlinkSync('real-adapter', path.join(dir, 'adapter'))
    assert.throws(
      () => verifyUnpackedPackage(dir, pkg, real3.receipt, real3.file),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH',
      'verifyUnpackedPackage must reject symlinked ancestor directory',
    )
  }

  // Reject: missing bin target (both string and object)
  for (const binVal of ['./missing-cli.mjs', { 'opencode-unitflow': './missing-cli.mjs' }]) {
    const { dir, pkg } = makeCopy()
    pkg.bin = binVal
    assert.throws(
      () => verifyUnpackedPackage(dir, pkg, real3.receipt, real3.file),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err.field === 'package.json#bin',
      'verifyUnpackedPackage must reject missing bin target',
    )
  }

  // Reject: wrong main target for slot 3 (era 2 expects ./index.mjs)
  {
    const { dir, pkg } = makeCopy()
    pkg.main = './tui.mjs'
    assert.throws(
      () => verifyUnpackedPackage(dir, pkg, real3.receipt, real3.file),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err.field === 'package.json#main',
      'verifyUnpackedPackage must reject mismatched main entry',
    )
  }

  // Reject: percent-encoded target pointing only to literal un-decoded filename on disk
  {
    const { dir, pkg } = makeCopy()
    fs.writeFileSync(path.join(dir, 'some%20name.mjs'), "export default 'literal'\n")
    pkg.exports['./spaced'] = './some%20name.mjs'
    assert.throws(
      () => verifyUnpackedPackage(dir, pkg, real3.receipt, real3.file),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err.field === 'package.json#exports',
      'verifyUnpackedPackage must reject literal some%20name.mjs when decoded "some name.mjs" is absent',
    )
  }

  // Reject: types-only ./host export (not loadable under Node ESM runtime conditions)
  {
    const { dir, pkg } = makeCopy()
    pkg.exports['./host'] = { types: './adapter/opencode-host.mjs' }
    assert.throws(
      () => verifyUnpackedPackage(dir, pkg, real3.receipt, real3.file),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err.field === 'package.json#exports',
      'verifyUnpackedPackage must reject types-only ./host export',
    )
  }
})

// =============================================================================
// 2. [OC R11 #13] Era-4 verifier rejects prohibited ./tui exposed via wildcards
//    with full Node 24 PACKAGE_EXPORTS_RESOLVE & PATTERN_KEY_COMPARE parity
// =============================================================================
test('[OC R11 #13] era-4 slots 8 and 9 reject wildcards exposing ./tui (./*, ./t*, etc.) and match bundled Node 24 import() on PATTERN_KEY_COMPARE & explicit null blocks', async t => {
  const real8 = buildRealSlotArchive(t, 8)
  const real9 = buildRealSlotArchive(t, 9)

  // (a) Exact audit counterexamples on BOTH era-4 slots 8 and 9: "./*": "./index.mjs" and "./t*": "./index.mjs"
  for (const [label, extraExports] of [
    ['wildcard "./*": "./index.mjs" exposes ./tui', { './*': './index.mjs' }],
    ['prefix wildcard "./t*": "./index.mjs" exposes ./tui', { './t*': './index.mjs' }],
    ['suffix wildcard "./*i": "./index.mjs" exposes ./tui', { './*i': './index.mjs' }],
    ['in-fix wildcard "./t*i": "./index.mjs" exposes ./tui', { './t*i': './index.mjs' }],
  ]) {
    const nodeRes = await probeRealNode24Esm(t, {
      exportsObj: {
        '.': './index.mjs',
        './host': './adapter/opencode-host.mjs',
        './package.json': './package.json',
        ...extraExports,
      },
      subpath: 'probe-pkg/tui',
    })
    assert.equal(nodeRes.ok, true, `Node 24 must resolve probe-pkg/tui for ${label}`)
    assert.equal(nodeRes.value, 'index')

    for (const realSlot of [real8, real9]) {
      const members = mutatePkg(cloneMembers(realSlot.members), pkg => {
        delete pkg.exports['./tui']
        Object.assign(pkg.exports, extraExports)
      })
      assertRejectedByBothPublishAndRead(t, {
        file: realSlot.file,
        bytes: repackTarMembers(members),
        receipt: realSlot.receipt,
        label: `slot ${realSlot.receipt.slot}: ${label}`,
        expectedField: 'package.json#exports',
        expectedTarget: './tui',
      })
    }
  }

  // (b) CLI packLines on slots 8 & 9 ALSO rejects missing/misrouted ./tui via "./*": "./index.mjs" and "./t*": "./index.mjs"
  for (const [label, extraExports] of [
    ['CLI packLines slot 8,9 rejects misrouted ./tui via "./*": "./index.mjs"', { './*': './index.mjs' }],
    ['CLI packLines slot 8,9 rejects misrouted ./tui via "./t*": "./index.mjs"', { './t*': './index.mjs' }],
  ]) {
    const pkgCopy = createTempPackageCopy(t, {
      mutateManifest: pkg => {
        delete pkg.exports['./tui']
        Object.assign(pkg.exports, extraExports)
      },
    })
    const out = mkTmpDir(t, 'opencode-r11-13-cli-reject-')
    const res = spawnSync(
      process.execPath,
      [path.join(pkgCopy, 'scripts', 'pack-line.mjs'), '--slots', '8,9', '--out', out],
      { cwd: pkgCopy, encoding: 'utf8' },
    )
    assert.notEqual(res.status, 0, `${label}: CLI must exit non-zero`)
    assert.match(res.stderr, /PACK_INTEGRITY_MISMATCH|must not export \.\/tui|resolves to/, `${label}: expected ./tui rejection`)
    assert.equal(fs.existsSync(path.join(out, slotArchiveName(8))), false, `${label}: must not publish slot 8`)
    assert.equal(fs.existsSync(path.join(out, slotArchiveName(9))), false, `${label}: must not publish slot 9`)
  }

  // (c) Exhaustive Node 24 PACKAGE_EXPORTS_RESOLVE & PATTERN_KEY_COMPARE parity matrix on era 4 (slot 9)
  const rejectMatrix = [
    {
      label: 'wildcard "./*" conditional import -> ./index.mjs',
      extraExports: { './*': { import: './index.mjs' } },
      expectedNodeValue: 'index',
    },
    {
      label: 'wildcard "./*" conditional module-sync -> ./index.mjs',
      extraExports: { './*': { 'module-sync': './index.mjs' } },
      expectedNodeValue: 'index',
    },
    {
      label: 'wildcard "./*" fallback array [null, ./index.mjs]',
      extraExports: { './*': [null, './index.mjs'] },
      expectedNodeValue: 'index',
    },
    {
      label: 'wildcard "./*" percent-encoded target ./%69ndex.mjs',
      extraExports: { './*': './%69ndex.mjs' },
      expectedNodeValue: 'index',
    },
    {
      label: 'wildcard "./t*" substituting "*" into "./*.mjs" -> ./ui.mjs',
      extraExports: { './t*': './*.mjs' },
      extraFiles: [['ui.mjs', "export default 'ui'\n"]],
      extraMembers: [{ name: 'package/ui.mjs', body: Buffer.from("export default 'ui'\n", 'utf8') }],
      expectedNodeValue: 'ui',
    },
    {
      label: 'wildcard "./*": "./other-*.mjs" misroutes ./tui -> ./other-tui.mjs (even without file)',
      extraExports: { './*': './other-*.mjs' },
      extraFiles: [['other-a.mjs', "export default 'other'\n"]],
      extraMembers: [{ name: 'package/other-a.mjs', body: Buffer.from("export default 'other'\n", 'utf8') }],
      expectedNodeError: 'ERR_MODULE_NOT_FOUND', // exported by package.json (NOT ERR_PACKAGE_PATH_NOT_EXPORTED!)
    },
    {
      label: 'PATTERN_KEY_COMPARE: "./tui*": null requires non-empty "*", does NOT block "./*" for ./tui',
      extraExports: { './*': './index.mjs', './tui*': null },
      expectedNodeValue: 'index',
    },
    {
      label: 'PATTERN_KEY_COMPARE: "./tu*i": null requires non-empty "*", does NOT block "./*" for ./tui',
      extraExports: { './*': './index.mjs', './tu*i': null },
      expectedNodeValue: 'index',
    },
    {
      label: 'PATTERN_KEY_COMPARE: longer suffix "./*i" beats "./*": null and exposes ./tui',
      extraExports: { './*': null, './*i': './index.mjs' },
      expectedNodeValue: 'index',
    },
    {
      label: 'PATTERN_KEY_COMPARE: longer prefix "./t*" beats longer total "./*ui": null and exposes ./tui',
      extraExports: { './*ui': null, './t*': './index.mjs' },
      expectedNodeValue: 'index',
    },
    {
      label: 'exact "./tui": { browser: null, default: ./index.mjs } falls through inactive browser to default',
      extraExports: { './*': './index.mjs', './tui': { browser: null, default: './index.mjs' } },
      expectedNodeValue: 'index',
    },
    {
      label: 'exact "./tui": [null, ./index.mjs] fallback array continues past null',
      extraExports: { './*': './index.mjs', './tui': [null, './index.mjs'] },
      expectedNodeValue: 'index',
    },
    {
      label: 'direct exact "./tui": "./index.mjs"',
      extraExports: { './tui': './index.mjs' },
      expectedNodeValue: 'index',
    },
  ]

  for (const tc of rejectMatrix) {
    const nodeRes = await probeRealNode24Esm(t, {
      exportsObj: {
        '.': './index.mjs',
        './host': './adapter/opencode-host.mjs',
        './package.json': './package.json',
        ...tc.extraExports,
      },
      subpath: 'probe-pkg/tui',
      extraFiles: tc.extraFiles ?? [],
    })
    if (tc.expectedNodeError) {
      assert.equal(nodeRes.ok, false, `Node 24 check for ${tc.label}`)
      assert.equal(nodeRes.code, tc.expectedNodeError, `Node 24 must treat ./tui as exported (${tc.expectedNodeError}) for ${tc.label}`)
    } else {
      assert.equal(nodeRes.ok, true, `Node 24 must resolve probe-pkg/tui for ${tc.label} (got ${nodeRes.code})`)
      assert.equal(nodeRes.value, tc.expectedNodeValue)
    }

    const members = mutatePkg(cloneMembers(real9.members), pkg => {
      delete pkg.exports['./tui']
      Object.assign(pkg.exports, tc.extraExports)
    })
    for (const extra of tc.extraMembers ?? []) {
      members.push({ name: extra.name, body: Buffer.from(extra.body) })
    }
    assertRejectedByBothPublishAndRead(t, {
      file: real9.file,
      bytes: repackTarMembers(members),
      receipt: real9.receipt,
      label: tc.label,
      expectedField: 'package.json#exports',
      expectedTarget: './tui',
    })
  }

  // (d) Cases where Node 24 PATTERN_KEY_COMPARE resolves ./tui to ./tui.mjs MUST be accepted on slots 8 & 9
  const acceptTuiMatrix = [
    {
      label: 'wildcard "./*": "./index.mjs" overridden by exact "./tui": "./tui.mjs" (slots 8 & 9)',
      extraExports: { './*': './index.mjs', './tui': './tui.mjs' },
      checkSlot8Too: true,
    },
    {
      label: 'PATTERN_KEY_COMPARE: longer prefix "./t*": "./tui.mjs" beats "./*": "./index.mjs"',
      extraExports: { './*': './index.mjs', './t*': './tui.mjs' },
    },
    {
      label: 'PATTERN_KEY_COMPARE: longer suffix "./*i": "./tui.mjs" beats "./*": "./index.mjs"',
      extraExports: { './*': './index.mjs', './*i': './tui.mjs' },
    },
    {
      label: 'PATTERN_KEY_COMPARE: "./t*i": "./tui.mjs" matches "./tui" (*="u") and beats "./*": "./index.mjs"',
      extraExports: { './*': './index.mjs', './t*i': './tui.mjs' },
    },
    {
      label: 'exact "./tui": { node: "./tui.mjs", default: "./index.mjs" } resolves ./tui.mjs under Node ESM',
      extraExports: { './*': './index.mjs', './tui': { node: './tui.mjs', default: './index.mjs' } },
    },
    {
      label: 'unrelated prefix wildcard "./compat/*": "./compat/*.mjs" preserves "./tui": "./tui.mjs"',
      extraExports: { './compat/*': './compat/*.mjs', './tui': './tui.mjs' },
    },
  ]

  for (const tc of acceptTuiMatrix) {
    const nodeRes = await probeRealNode24Esm(t, {
      exportsObj: {
        '.': './index.mjs',
        './host': './adapter/opencode-host.mjs',
        './package.json': './package.json',
        ...tc.extraExports,
      },
      subpath: 'probe-pkg/tui',
      extraFiles: [['tui.mjs', "export default 'tui'\n"]],
    })
    assert.equal(nodeRes.ok, true, `Node 24 must resolve probe-pkg/tui for ${tc.label} (got ${nodeRes.code})`)
    assert.equal(nodeRes.value, 'tui')

    const targets = tc.checkSlot8Too ? [real8, real9] : [real9]
    for (const realSlot of targets) {
      const members = mutatePkg(cloneMembers(realSlot.members), pkg => {
        delete pkg.exports['./tui']
        Object.assign(pkg.exports, tc.extraExports)
      })
      assertAcceptedByBothPublishAndRead(t, {
        file: realSlot.file,
        bytes: repackTarMembers(members),
        receipt: realSlot.receipt,
        label: `slot ${realSlot.receipt.slot}: ${tc.label}`,
      })
    }
  }
})

// =============================================================================
// 3. Direct unit tests for resolveSubpathExport helper
// =============================================================================
test('[OC R11 #13] resolveSubpathExport implements Node 24 PACKAGE_EXPORTS_RESOLVE semantics accurately', () => {
  // Shorthand exports (root '.' only)
  assert.equal(resolveSubpathExport('./index.mjs', '.'), './index.mjs')
  assert.equal(resolveSubpathExport('./index.mjs', './tui'), null)
  assert.equal(resolveSubpathExport(['./index.mjs'], '.'), './index.mjs')
  assert.equal(resolveSubpathExport({ import: './index.mjs' }, '.'), './index.mjs')
  assert.equal(resolveSubpathExport({ import: './index.mjs' }, './tui'), null)

  // Invalid / mixed maps return null
  assert.equal(resolveSubpathExport(null, '.'), null)
  assert.equal(resolveSubpathExport({}, '.'), null)
  assert.equal(resolveSubpathExport({ '.': './index.mjs', import: './index.mjs' }, '.'), null)

  // Exact match short-circuits over wildcards
  assert.equal(resolveSubpathExport({ './*': './index.mjs', './tui': null }, './tui'), null)
  assert.equal(resolveSubpathExport({ './*': './index.mjs', './tui': { browser: './index.mjs' } }, './tui'), null)
  assert.equal(resolveSubpathExport({ './*': './index.mjs', './tui': './tui.mjs' }, './tui'), './tui.mjs')

  // PATTERN_KEY_COMPARE: longest prefix before '*', then longest total length (suffix)
  assert.equal(
    resolveSubpathExport({ './*': './a.mjs', './*i': './b.mjs', './t*': './c.mjs', './*ui': './d.mjs' }, './tui'),
    './c.mjs',
  )
  assert.equal(
    resolveSubpathExport({ './*': './a.mjs', './*i': './b.mjs', './*ui': './d.mjs' }, './tui'),
    './d.mjs',
  )
  assert.equal(
    resolveSubpathExport({ './*': './a.mjs', './*i': './b.mjs' }, './tui'),
    './b.mjs',
  )

  // Non-empty '*' requirement & '*' substitution
  assert.equal(resolveSubpathExport({ './tui*': './index.mjs' }, './tui'), null)
  assert.equal(resolveSubpathExport({ './*tui': './index.mjs' }, './tui'), null)
  assert.equal(resolveSubpathExport({ './tu*i': './index.mjs' }, './tui'), null)
  assert.equal(resolveSubpathExport({ './t*i': './mid-*.mjs' }, './tui'), './mid-u.mjs')
  assert.equal(resolveSubpathExport({ './*': './dir/*.mjs' }, './tui'), './dir/tui.mjs')

  // Multi-star keys are ignored per Node 24
  assert.equal(resolveSubpathExport({ './t*u*': './index.mjs' }, './tui'), null)
})
