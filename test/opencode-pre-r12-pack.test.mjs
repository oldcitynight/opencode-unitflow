// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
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
  const out = mkTmpDir(t, `opencode-pre-r12-slot-${slot}-`)
  const res = packLines([slot], { out })
  const file = slotArchiveName(slot)
  const bytes = fs.readFileSync(path.join(out, file))
  const receipt = res.admitted[0]
  const members = unpackTarMembers(bytes)

  const extractBase = mkTmpDir(t, `opencode-pre-r12-extract-${slot}-`)
  const archivePath = path.join(extractBase, file)
  fs.writeFileSync(archivePath, bytes)
  execFileSync('tar', ['-xzf', archivePath, '-C', extractBase])
  const unpackedDir = path.join(extractBase, 'package')
  const basePkg = JSON.parse(fs.readFileSync(path.join(unpackedDir, 'package.json'), 'utf8'))

  return { file, bytes, receipt, members, unpackedDir, basePkg }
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

function makeUnpackedVariant(t, real, { mutate, extraFiles = [] }) {
  const dir = mkTmpDir(t, `opencode-pre-r12-unpacked-${real.receipt.slot}-`)
  fs.cpSync(real.unpackedDir, dir, { recursive: true })
  const pkg = structuredClone(real.basePkg)
  if (mutate) mutate(pkg)
  for (const [rel, body] of extraFiles) {
    const dest = path.join(dir, ...rel.split('/'))
    fs.mkdirSync(path.dirname(dest), { recursive: true })
    fs.writeFileSync(dest, body, 'utf8')
  }
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify(pkg, null, 2) + '\n', 'utf8')
  return { dir, pkg }
}

function upsertMembers(members, extraFiles) {
  for (const [rel, body] of extraFiles) {
    const memberName = `package/${rel}`
    const buf = Buffer.from(body, 'utf8')
    const existing = members.find(m => m.name === memberName)
    if (existing) {
      existing.body = buf
    } else {
      members.push({ name: memberName, body: buf })
    }
  }
  return members
}

function assertRejectedAcrossAllVerifiers(t, real, {
  label,
  mutate,
  extraFiles = [],
  expectedField = 'package.json#exports',
  expectedTarget,
}) {
  // 1. verifyUnpackedPackage
  const { dir, pkg } = makeUnpackedVariant(t, real, { mutate, extraFiles })
  assert.throws(
    () => verifyUnpackedPackage(dir, pkg, real.receipt, real.file),
    err => err?.code === 'PACK_INTEGRITY_MISMATCH'
      && (!expectedField || err.field === expectedField)
      && (!expectedTarget || err.target === expectedTarget),
    `verifyUnpackedPackage must reject ${label} with PACK_INTEGRITY_MISMATCH`,
  )

  // 2. Build tampered tarball for publishPackArtifacts + readPublishedPack({ verify: true })
  const members = upsertMembers(mutatePkg(cloneMembers(real.members), mutate), extraFiles)
  const bytes = repackTarMembers(members)

  const outPub = mkTmpDir(t, 'opencode-pre-r12-pub-reject-')
  assert.throws(
    () => publishPackArtifacts(outPub, { archives: [{ file: real.file, bytes }], admitted: [real.receipt] }),
    err => err?.code === 'PACK_INTEGRITY_MISMATCH'
      && (!expectedField || err.field === expectedField)
      && (!expectedTarget || err.target === expectedTarget),
    `publishPackArtifacts must reject ${label} with PACK_INTEGRITY_MISMATCH`,
  )
  assert.equal(fs.existsSync(path.join(outPub, real.file)), false, `${label}: failed publish must not commit archive`)
  assert.equal(fs.existsSync(path.join(outPub, 'SHA256SUMS.json')), false, `${label}: failed publish must not commit sums`)
  assert.equal(fs.existsSync(path.join(outPub, '.pack-tx.json')), false, `${label}: failed publish must clean up STAGING WAL`)

  const outRead = mkTmpDir(t, 'opencode-pre-r12-read-reject-')
  fs.writeFileSync(path.join(outRead, real.file), bytes)
  fs.writeFileSync(path.join(outRead, 'SHA256SUMS.json'), JSON.stringify({ [real.file]: sha256(bytes) }, null, 2) + '\n')
  fs.writeFileSync(path.join(outRead, 'OPENCODE-COMPATIBILITY.json'), JSON.stringify([real.receipt], null, 2) + '\n')
  assert.throws(
    () => readPublishedPack(outRead, { verify: true }),
    err => err?.code === 'PACK_INTEGRITY_MISMATCH'
      && (!expectedField || err.field === expectedField)
      && (!expectedTarget || err.target === expectedTarget),
    `readPublishedPack({ verify: true }) must reject ${label} with PACK_INTEGRITY_MISMATCH`,
  )
}

function assertAcceptedAcrossAllVerifiers(t, real, { label, mutate, extraFiles = [] }) {
  // 1. verifyUnpackedPackage
  const { dir, pkg } = makeUnpackedVariant(t, real, { mutate, extraFiles })
  const declared = verifyUnpackedPackage(dir, pkg, real.receipt, real.file)
  assert.ok(declared && typeof declared.mainRel === 'string', `${label}: verifyUnpackedPackage must return declared summary`)

  // 2. publishPackArtifacts + readPublishedPack({ verify: true })
  const members = upsertMembers(mutatePkg(cloneMembers(real.members), mutate), extraFiles)
  const bytes = repackTarMembers(members)
  const out = mkTmpDir(t, 'opencode-pre-r12-accept-')
  publishPackArtifacts(out, { archives: [{ file: real.file, bytes }], admitted: [real.receipt] })
  const snap = readPublishedPack(out, { verify: true })
  assert.equal(snap.verified, true, `${label}: expected verified snapshot`)
  assert.equal(snap.sums[real.file], sha256(bytes), `${label}: expected matching archive sha256`)
  return declared
}

let probeCounter = 0
async function probeRealNode24Esm(t, {
  exportsObj,
  subpath = 'probe-pkg',
  extraFiles = [],
  importAttributes = '',
}) {
  const base = mkTmpDir(t, `opencode-pre-r12-node24-${++probeCounter}-`)
  const pkgDir = path.join(base, 'node_modules', 'probe-pkg')
  fs.mkdirSync(path.join(pkgDir, 'adapter'), { recursive: true })
  fs.writeFileSync(path.join(pkgDir, 'server.mjs'), "export default 'server'\n")
  fs.writeFileSync(path.join(pkgDir, 'index.mjs'), "export default 'index'\n")
  fs.writeFileSync(path.join(pkgDir, 'tui.mjs'), "export default 'tui'\n")
  fs.writeFileSync(path.join(pkgDir, 'README.md'), '# probe-pkg\n')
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
  fs.writeFileSync(runner, `import resolved from ${JSON.stringify(subpath)}${importAttributes}\nexport default resolved\n`)
  try {
    const mod = await import(pathToFileURL(runner).href)
    return { ok: true, value: mod.default }
  } catch (err) {
    return { ok: false, code: err?.code, message: err?.message ?? String(err) }
  }
}

// =============================================================================
// 1. [DSH R14 #5] Query strings (?) and fragments (#) in export targets
// =============================================================================
test('[DSH R14 #5] export targets strip #fragment first then ?query matching Node 24.22.2 across verifyUnpackedPackage, publishPackArtifacts, and readPublishedPack', { skip: process.platform === 'win32' ? 'Live Node 24 disk probe creates filenames containing NTFS-illegal * or ? characters' : false }, async t => {
  const real0 = buildRealSlotArchive(t, 0)
  const real9 = buildRealSlotArchive(t, 9)

  // (a) Valid query/fragment targets accepted by BOTH Node 24.22.2 and all verifiers
  const acceptCases = [
    {
      label: 'slot 9 root ./index.mjs?rev=1 strips query to package/index.mjs',
      real: real9,
      mutate: pkg => { pkg.exports['.'] = './index.mjs?rev=1' },
      nodeExports: { '.': './index.mjs?rev=1' },
      nodeSubpath: 'probe-pkg',
      expectedNodeValue: 'index',
    },
    {
      label: 'slot 0 root ./server.mjs?v=1 and ./host with #frag and ./tui with ?rev=1#top',
      real: real0,
      mutate: pkg => {
        pkg.exports['.'] = './server.mjs?v=1'
        pkg.exports['./host'] = './adapter/opencode-host.mjs#frag'
        pkg.exports['./tui'] = './tui.mjs?rev=1#top'
        pkg.exports['./package.json'] = './package.json?rev=1#meta'
      },
      nodeExports: {
        '.': './server.mjs?v=1',
        './host': './adapter/opencode-host.mjs#frag',
        './tui': './tui.mjs?rev=1#top',
        './package.json': './package.json?rev=1#meta',
      },
      nodeSubpath: 'probe-pkg/tui',
      expectedNodeValue: 'tui',
    },
    {
      label: 'slot 9 fragment BEFORE query (./index.mjs#frag?rev=1) strips # first',
      real: real9,
      mutate: pkg => { pkg.exports['.'] = './index.mjs#frag?rev=1' },
      nodeExports: { '.': './index.mjs#frag?rev=1' },
      nodeSubpath: 'probe-pkg',
      expectedNodeValue: 'index',
    },
    {
      label: 'slot 9 empty query/fragment suffixes (./index.mjs?, ./index.mjs#, ./index.mjs?#)',
      real: real9,
      mutate: pkg => {
        pkg.exports['.'] = './index.mjs?#'
        pkg.exports['./q'] = './index.mjs?'
        pkg.exports['./h'] = './index.mjs#'
      },
      nodeExports: { '.': './index.mjs?#' },
      nodeSubpath: 'probe-pkg',
      expectedNodeValue: 'index',
    },
    {
      label: 'slot 9 percent-encoded pathname + query + fragment (./%69ndex.mjs?rev=1#top)',
      real: real9,
      mutate: pkg => { pkg.exports['.'] = './%69ndex.mjs?rev=1#top' },
      nodeExports: { '.': './%69ndex.mjs?rev=1#top' },
      nodeSubpath: 'probe-pkg',
      expectedNodeValue: 'index',
    },
    {
      label: 'slot 9 percent-encoded # (%23) and ? (%3f) in pathname resolve literal filenames',
      real: real9,
      mutate: pkg => {
        pkg.exports['./lit-hash'] = './entry%23v.mjs#frag'
        pkg.exports['./lit-query'] = './entry%3fv.mjs?rev=1'
      },
      extraFiles: [
        ['entry#v.mjs', "export default 'lit-hash'\n"],
        ['entry?v.mjs', "export default 'lit-query'\n"],
      ],
      nodeExports: {
        '.': './index.mjs',
        './lit-hash': './entry%23v.mjs#frag',
        './lit-query': './entry%3fv.mjs?rev=1',
      },
      nodeSubpath: 'probe-pkg/lit-hash',
      expectedNodeValue: 'lit-hash',
    },
    {
      label: 'slot 9 malformed % and encoded separators ONLY in query/fragment are ignored by URL pathname decoder',
      real: real9,
      mutate: pkg => {
        pkg.exports['./bad-pct-q'] = './index.mjs?%ZZ'
        pkg.exports['./enc-slash-q'] = './index.mjs?a=%2F'
        pkg.exports['./enc-bslash-h'] = './index.mjs#a%5Cb'
      },
      nodeExports: {
        '.': './index.mjs',
        './bad-pct-q': './index.mjs?%ZZ',
        './enc-slash-q': './index.mjs?a=%2F',
        './enc-bslash-h': './index.mjs#a%5Cb',
      },
      nodeSubpath: 'probe-pkg/bad-pct-q',
      expectedNodeValue: 'index',
    },
    {
      label: 'slot 9 pattern export with * ONLY in query/fragment and concrete existing pathname',
      real: real9,
      mutate: pkg => {
        pkg.exports['./role/*'] = './index.mjs?role=*'
        pkg.exports['./tag/*'] = './index.mjs#*'
      },
      nodeExports: {
        '.': './index.mjs',
        './role/*': './index.mjs?role=*',
        './tag/*': './index.mjs#*',
      },
      nodeSubpath: 'probe-pkg/role/admin',
      expectedNodeValue: 'index',
    },
    {
      label: 'slot 9 required ./host resolved via pattern key substituting * BEFORE splitting ?query',
      real: real9,
      mutate: pkg => {
        delete pkg.exports['./host']
        pkg.exports['./h*'] = './adapter/opencode-h*.mjs?match=*'
      },
      nodeExports: {
        '.': './index.mjs',
        './h*': './adapter/opencode-h*.mjs?match=*',
      },
      nodeSubpath: 'probe-pkg/host',
      expectedNodeValue: 'host',
    },
    {
      label: 'slot 9 concrete key with literal * in query string (./index.mjs?a=*)',
      real: real9,
      mutate: pkg => { pkg.exports['./qstar'] = './index.mjs?a=*' },
      nodeExports: { '.': './index.mjs', './qstar': './index.mjs?a=*' },
      nodeSubpath: 'probe-pkg/qstar',
      expectedNodeValue: 'index',
    },
  ]

  for (const tc of acceptCases) {
    const nodeRes = await probeRealNode24Esm(t, {
      exportsObj: tc.nodeExports,
      subpath: tc.nodeSubpath,
      extraFiles: tc.extraFiles ?? [],
    })
    assert.equal(nodeRes.ok, true, `Node 24.22.2 must load ${tc.label} (got ${nodeRes.code}: ${nodeRes.message})`)
    assert.equal(nodeRes.value, tc.expectedNodeValue)

    assertAcceptedAcrossAllVerifiers(t, tc.real, {
      label: tc.label,
      mutate: tc.mutate,
      extraFiles: tc.extraFiles ?? [],
    })
  }

  // Also cross-check JSON export with query/fragment in Node 24.22.2
  {
    const nodeJson = await probeRealNode24Esm(t, {
      exportsObj: { './package.json': './package.json?rev=1#meta' },
      subpath: 'probe-pkg/package.json',
      importAttributes: " with { type: 'json' }",
    })
    assert.equal(nodeJson.ok, true, `Node 24.22.2 must load ./package.json?rev=1#meta (got ${nodeJson.code})`)
    assert.equal(nodeJson.value.name, 'probe-pkg')
  }

  // (b) Invalid/spoofed query/fragment targets MUST be rejected across ALL verifiers
  const rejectCases = [
    {
      label: 'exact counterexample: ./entry#v.mjs with ONLY literal package/entry#v.mjs (strips #v.mjs -> missing entry)',
      real: real9,
      mutate: pkg => { pkg.exports['./entry'] = './entry#v.mjs' },
      extraFiles: [['entry#v.mjs', "export default 'literal-hash'\n"]],
      nodeExports: { '.': './index.mjs', './entry': './entry#v.mjs' },
      nodeSubpath: 'probe-pkg/entry',
      expectedNodeErr: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: './entry#v.mjs even when extensionless package/entry exists (fails JS extension check)',
      real: real9,
      mutate: pkg => { pkg.exports['./entry'] = './entry#v.mjs' },
      extraFiles: [['entry', "export default 'extensionless'\n"]],
    },
    {
      label: './entry?v.mjs with ONLY literal package/entry?v.mjs (strips ?v.mjs -> missing entry)',
      real: real9,
      mutate: pkg => { pkg.exports['./entry'] = './entry?v.mjs' },
      extraFiles: [['entry?v.mjs', "export default 'literal-query'\n"]],
      nodeExports: { '.': './index.mjs', './entry': './entry?v.mjs' },
      nodeSubpath: 'probe-pkg/entry',
      expectedNodeErr: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: './missing.mjs?rev=1 fails missing archived regular file check',
      real: real9,
      mutate: pkg => { pkg.exports['./missing'] = './missing.mjs?rev=1' },
      nodeExports: { '.': './index.mjs', './missing': './missing.mjs?rev=1' },
      nodeSubpath: 'probe-pkg/missing',
      expectedNodeErr: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: './README.md?ext=.mjs and ./README.md#fake.mjs cannot smuggle non-JS pathname via .mjs suffix',
      real: real9,
      mutate: pkg => { pkg.exports['./doc'] = './README.md?ext=.mjs' },
      nodeExports: { '.': './index.mjs', './doc': './README.md?ext=.mjs' },
      nodeSubpath: 'probe-pkg/doc',
      expectedNodeErr: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: './README.md#fake.mjs cannot smuggle non-JS pathname via fragment .mjs',
      real: real9,
      mutate: pkg => { pkg.exports['./doc'] = './README.md#fake.mjs' },
      nodeExports: { '.': './index.mjs', './doc': './README.md#fake.mjs' },
      nodeSubpath: 'probe-pkg/doc',
      expectedNodeErr: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'empty pathname before query ./?rev=1 rejected (Node 24 ERR_UNSUPPORTED_DIR_IMPORT)',
      real: real9,
      mutate: pkg => { pkg.exports['./empty'] = './?rev=1' },
      nodeExports: { '.': './index.mjs', './empty': './?rev=1' },
      nodeSubpath: 'probe-pkg/empty',
      expectedNodeErr: 'ERR_UNSUPPORTED_DIR_IMPORT',
    },
    {
      label: 'empty pathname before fragment ./#frag rejected (Node 24 ERR_UNSUPPORTED_DIR_IMPORT)',
      real: real9,
      mutate: pkg => { pkg.exports['./empty'] = './#frag' },
      nodeExports: { '.': './index.mjs', './empty': './#frag' },
      nodeSubpath: 'probe-pkg/empty',
      expectedNodeErr: 'ERR_UNSUPPORTED_DIR_IMPORT',
    },
    {
      label: 'directory pathname before query ./adapter/?rev=1 rejected (Node 24 ERR_UNSUPPORTED_DIR_IMPORT)',
      real: real9,
      mutate: pkg => { pkg.exports['./dir'] = './adapter/?rev=1' },
      nodeExports: { '.': './index.mjs', './dir': './adapter/?rev=1' },
      nodeSubpath: 'probe-pkg/dir',
      expectedNodeErr: 'ERR_UNSUPPORTED_DIR_IMPORT',
    },
    {
      label: 'malformed % escape in pathname before query ./%ZZ.mjs?rev=1 rejected',
      real: real9,
      mutate: pkg => { pkg.exports['./badpct'] = './%ZZ.mjs?rev=1' },
      nodeExports: { '.': './index.mjs', './badpct': './%ZZ.mjs?rev=1' },
      nodeSubpath: 'probe-pkg/badpct',
      expectedNodeFailAny: true,
    },
    {
      label: 'encoded slash in pathname before query ./a%2fb.mjs?rev=1 rejected',
      real: real9,
      mutate: pkg => { pkg.exports['./badsep'] = './a%2fb.mjs?rev=1' },
      nodeExports: { '.': './index.mjs', './badsep': './a%2fb.mjs?rev=1' },
      nodeSubpath: 'probe-pkg/badsep',
      expectedNodeErr: 'ERR_INVALID_MODULE_SPECIFIER',
    },
    {
      label: 'Node 24 invalid raw segment /../ after query ./index.mjs?/../x rejected',
      real: real9,
      mutate: pkg => { pkg.exports['./dotdotq'] = './index.mjs?/../x' },
      nodeExports: { '.': './index.mjs', './dotdotq': './index.mjs?/../x' },
      nodeSubpath: 'probe-pkg/dotdotq',
      expectedNodeErr: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'Node 24 invalid raw segment /../ after fragment ./index.mjs#/../x rejected',
      real: real9,
      mutate: pkg => { pkg.exports['./dotdoth'] = './index.mjs#/../x' },
      nodeExports: { '.': './index.mjs', './dotdoth': './index.mjs#/../x' },
      nodeSubpath: 'probe-pkg/dotdoth',
      expectedNodeErr: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'Node 24 invalid raw segment /node_modules/ after query ./index.mjs?/node_modules/x rejected',
      real: real9,
      mutate: pkg => { pkg.exports['./nmq'] = './index.mjs?/node_modules/x' },
      nodeExports: { '.': './index.mjs', './nmq': './index.mjs?/node_modules/x' },
      nodeSubpath: 'probe-pkg/nmq',
      expectedNodeErr: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'slot 0 root ./index.mjs?rev=1 resolves to wrong era entry index.mjs instead of server.mjs',
      real: real0,
      mutate: pkg => { pkg.exports['.'] = './index.mjs?rev=1' },
    },
    {
      label: 'pattern export with * ONLY in query and missing concrete pathname ./missing.mjs?role=*',
      real: real9,
      mutate: pkg => { pkg.exports['./role/*'] = './missing.mjs?role=*' },
      nodeExports: { '.': './index.mjs', './role/*': './missing.mjs?role=*' },
      nodeSubpath: 'probe-pkg/role/admin',
      expectedNodeErr: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: 'pattern export with .mjs ONLY in fragment (./entry#*v.mjs) rejected',
      real: real9,
      mutate: pkg => { pkg.exports['./role/*'] = './entry#*v.mjs' },
      extraFiles: [['entry#adminv.mjs', "export default 'bad'\n"]],
      nodeExports: { '.': './index.mjs', './role/*': './entry#*v.mjs' },
      nodeSubpath: 'probe-pkg/role/admin',
      expectedNodeErr: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: 'pattern export with * in pathname and .mjs ONLY in fragment matching zero loadable files (./ghost/*#v.mjs) rejected',
      real: real9,
      mutate: pkg => { pkg.exports['./role/*'] = './ghost/*#v.mjs' },
      extraFiles: [['ghost/entry', "export default 'extensionless'\n"]],
    },
    {
      label: 'wildcard with query string misrouting ./tui ("./*": "./index.mjs?x=*") rejected',
      real: real9,
      mutate: pkg => {
        delete pkg.exports['./tui']
        pkg.exports['./*'] = './index.mjs?x=*'
      },
      expectedTarget: './tui',
    },
    {
      label: 'package.json#main with query string ./index.mjs?rev=1 rejected',
      real: real9,
      mutate: pkg => { pkg.main = './index.mjs?rev=1' },
      expectedField: 'package.json#main',
    },
    {
      label: 'package.json#bin with fragment ./index.mjs#frag rejected',
      real: real9,
      mutate: pkg => { pkg.bin = './index.mjs#frag' },
      expectedField: 'package.json#bin',
    },
  ]

  for (const tc of rejectCases) {
    if (tc.nodeExports) {
      const nodeRes = await probeRealNode24Esm(t, {
        exportsObj: tc.nodeExports,
        subpath: tc.nodeSubpath,
        extraFiles: tc.extraFiles ?? [],
      })
      assert.equal(nodeRes.ok, false, `Node 24.22.2 must fail for ${tc.label}`)
      if (tc.expectedNodeErr) {
        assert.equal(nodeRes.code, tc.expectedNodeErr, `Node 24.22.2 error mismatch for ${tc.label}`)
      }
    }
    assertRejectedAcrossAllVerifiers(t, tc.real, {
      label: tc.label,
      mutate: tc.mutate,
      extraFiles: tc.extraFiles ?? [],
      expectedField: tc.expectedField ?? 'package.json#exports',
      expectedTarget: tc.expectedTarget,
    })
  }

  // (c) verifyUnpackedPackage still enforces lstatSync regular-file check on decoded pathname stripped of ?query
  if (process.platform !== 'win32') {
    const { dir, pkg } = makeUnpackedVariant(t, real9, {
      mutate: p => { p.exports['./host'] = './adapter/opencode-host.mjs?rev=1' },
    })
    const hostPath = path.join(dir, 'adapter', 'opencode-host.mjs')
    fs.unlinkSync(hostPath)
    fs.symlinkSync('../index.mjs', hostPath)
    assert.throws(
      () => verifyUnpackedPackage(dir, pkg, real9.receipt, real9.file),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH',
      'verifyUnpackedPackage must reject symlinked target referenced with ?rev=1',
    )
  }
})

// =============================================================================
// 2. [Pi R13 #12] Repeated '*' in pattern export targets
// =============================================================================
test('[Pi R13 #12] pattern export targets support 0, 1, or multiple "*" matching Node 24.22.2 while still rejecting >1 "*" in export keys and "*" in main/bin', async t => {
  const real0 = buildRealSlotArchive(t, 0)
  const real9 = buildRealSlotArchive(t, 9)

  // (a) Positive cases with 2+ '*' in pattern targets (cross-checked with Node 24.22.2)
  const acceptMultiStarCases = [
    {
      label: 'exact audit example: "./role/*": "./*/session-*.mjs" -> adapter/session-adapter.mjs',
      real: real9,
      mutate: pkg => { pkg.exports['./role/*'] = './*/session-*.mjs' },
      extraFiles: [['adapter/session-adapter.mjs', "export default 'session-adapter'\n"]],
      nodeExports: { '.': './index.mjs', './role/*': './*/session-*.mjs' },
      nodeSubpath: 'probe-pkg/role/adapter',
      expectedNodeValue: 'session-adapter',
      expectedResolved: './adapter/session-adapter.mjs',
    },
    {
      label: 'two stars across path segments: "./compat/*": "./compat/*/*.mjs"',
      real: real0,
      mutate: pkg => { pkg.exports['./compat/*'] = './compat/*/*.mjs' },
      extraFiles: [['compat/foo/foo.mjs', "export default 'compat-foo-foo'\n"]],
      nodeExports: { '.': './server.mjs', './compat/*': './compat/*/*.mjs' },
      nodeSubpath: 'probe-pkg/compat/foo',
      expectedNodeValue: 'compat-foo-foo',
      expectedResolved: './compat/foo/foo.mjs',
    },
    {
      label: 'three stars + query/fragment stars: "./role/*": "./*/session-*.mjs?role=*#*"',
      real: real9,
      mutate: pkg => { pkg.exports['./role/*'] = './*/session-*.mjs?role=*#*' },
      extraFiles: [['adapter/session-adapter.mjs', "export default 'session-adapter'\n"]],
      nodeExports: { '.': './index.mjs', './role/*': './*/session-*.mjs?role=*#*' },
      nodeSubpath: 'probe-pkg/role/adapter',
      expectedNodeValue: 'session-adapter',
      expectedResolved: './adapter/session-adapter.mjs?role=adapter#adapter',
    },
    {
      label: 'adjacent double-star "./x/*": "./**.mjs" and triple-star "./y/*": "./*/*-*.mjs"',
      real: real9,
      mutate: pkg => {
        pkg.exports['./x/*'] = './**.mjs'
        pkg.exports['./y/*'] = './*/*-*.mjs'
      },
      extraFiles: [
        ['aa.mjs', "export default 'aa'\n"],
        ['b/b-b.mjs', "export default 'bbb'\n"],
      ],
      nodeExports: { '.': './index.mjs', './x/*': './**.mjs', './y/*': './*/*-*.mjs' },
      nodeSubpath: 'probe-pkg/y/b',
      expectedNodeValue: 'bbb',
      expectedResolved: './b/b-b.mjs',
    },
    {
      label: 'conditional + fallback array + types branch with repeated "*"',
      real: real9,
      mutate: pkg => {
        pkg.exports['./role/*'] = {
          types: './*/session-*.d.ts',
          import: [null, './*/session-*.mjs'],
        }
      },
      extraFiles: [
        ['adapter/session-adapter.mjs', "export default 'session-adapter'\n"],
        ['adapter/session-adapter.d.ts', 'export default 1;\n'],
      ],
      nodeExports: {
        '.': './index.mjs',
        './role/*': { types: './*/session-*.d.ts', import: [null, './*/session-*.mjs'] },
      },
      nodeSubpath: 'probe-pkg/role/adapter',
      expectedNodeValue: 'session-adapter',
      expectedResolved: './adapter/session-adapter.mjs',
    },
    {
      label: 'percent-encoded prefix + repeated "*" target "./%61dapter/*-*.mjs"',
      real: real9,
      mutate: pkg => { pkg.exports['./pair/*'] = './%61dapter/*-*.mjs' },
      extraFiles: [['adapter/foo-foo.mjs', "export default 'foo-foo'\n"]],
      nodeExports: { '.': './index.mjs', './pair/*': './%61dapter/*-*.mjs' },
      nodeSubpath: 'probe-pkg/pair/foo',
      expectedNodeValue: 'foo-foo',
      expectedResolved: './%61dapter/foo-foo.mjs',
    },
  ]

  for (const tc of acceptMultiStarCases) {
    const nodeRes = await probeRealNode24Esm(t, {
      exportsObj: tc.nodeExports,
      subpath: tc.nodeSubpath,
      extraFiles: tc.extraFiles,
    })
    assert.equal(nodeRes.ok, true, `Node 24.22.2 must load ${tc.label} (got ${nodeRes.code}: ${nodeRes.message})`)
    assert.equal(nodeRes.value, tc.expectedNodeValue)

    const subpathRel = './' + tc.nodeSubpath.slice('probe-pkg/'.length)
    assert.equal(resolveSubpathExport(tc.nodeExports, subpathRel), tc.expectedResolved)

    assertAcceptedAcrossAllVerifiers(t, tc.real, {
      label: tc.label,
      mutate: tc.mutate,
      extraFiles: tc.extraFiles,
    })
  }

  // Verify literal '$&' substitution parity in resolveSubpathExport & Node 24.22.2
  {
    const exportsObj = { '.': './index.mjs', './role/*': './*/session-*.mjs' }
    const nodeRes = await probeRealNode24Esm(t, {
      exportsObj,
      subpath: 'probe-pkg/role/a$&b',
      extraFiles: [['a$&b/session-a$&b.mjs', "export default 'dollar-literal'\n"]],
    })
    assert.equal(nodeRes.ok, true)
    assert.equal(nodeRes.value, 'dollar-literal')
    assert.equal(resolveSubpathExport(exportsObj, './role/a$&b'), './a$&b/session-a$&b.mjs')
  }

  // (b) Negative cases: >1 '*' in key, '*' in main/bin, '*' in non-pattern key, unsafe/non-JS multi-star targets, era-4 ./tui exposure
  const rejectMultiStarCases = [
    {
      label: 'export key with 2 stars "./a/*/b/*": "./*/session-*.mjs"',
      real: real9,
      mutate: pkg => { pkg.exports['./a/*/b/*'] = './*/session-*.mjs' },
      nodeExports: { '.': './index.mjs', './a/*/b/*': './index.mjs' },
      nodeSubpath: 'probe-pkg/a/1/b/2',
      expectedNodeErr: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: 'non-pattern export key with repeated "*" target "./concrete": "./*/session-*.mjs"',
      real: real9,
      mutate: pkg => { pkg.exports['./concrete'] = './*/session-*.mjs' },
    },
    {
      label: 'package.json#main with wildcard "./*/*.mjs"',
      real: real9,
      mutate: pkg => { pkg.main = './*/*.mjs' },
      expectedField: 'package.json#main',
    },
    {
      label: 'package.json#bin string with wildcard "./*/*.mjs"',
      real: real9,
      mutate: pkg => { pkg.bin = './*/*.mjs' },
      expectedField: 'package.json#bin',
    },
    {
      label: 'package.json#bin object with wildcard "./*/session-*.mjs"',
      real: real9,
      mutate: pkg => { pkg.bin = { 'opencode-unitflow': './*/session-*.mjs' } },
      expectedField: 'package.json#bin.opencode-unitflow',
    },
    {
      label: 'multi-star pattern target with non-JS extension and zero JS files under prefix ("./docs/*/doc-*.md")',
      real: real9,
      mutate: pkg => { pkg.exports['./role/*'] = './docs/*/doc-*.md' },
      extraFiles: [['docs/adapter/doc-adapter.md', '# doc\n']],
      nodeExports: { '.': './index.mjs', './role/*': './docs/*/doc-*.md' },
      nodeSubpath: 'probe-pkg/role/adapter',
      expectedNodeErr: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'multi-star pattern target with traversal segment "./../*/*.mjs"',
      real: real9,
      mutate: pkg => { pkg.exports['./role/*'] = './../*/*.mjs' },
      nodeExports: { '.': './index.mjs', './role/*': './../*/*.mjs' },
      nodeSubpath: 'probe-pkg/role/adapter',
      expectedNodeErr: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'multi-star pattern target with node_modules segment "./node_modules/*/*.mjs"',
      real: real9,
      mutate: pkg => { pkg.exports['./role/*'] = './node_modules/*/*.mjs' },
      nodeExports: { '.': './index.mjs', './role/*': './node_modules/*/*.mjs' },
      nodeSubpath: 'probe-pkg/role/adapter',
      expectedNodeErr: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'multi-star pattern target with encoded slash before first "*" ("./%2f*/*.mjs")',
      real: real9,
      mutate: pkg => { pkg.exports['./role/*'] = './%2f*/*.mjs' },
      nodeExports: { '.': './index.mjs', './role/*': './%2f*/*.mjs' },
      nodeSubpath: 'probe-pkg/role/adapter',
      expectedNodeErr: 'ERR_INVALID_MODULE_SPECIFIER',
    },
    {
      label: 'wildcard with repeated "*" misrouting ./tui ("./*": "./*/session-*.mjs")',
      real: real9,
      mutate: pkg => {
        delete pkg.exports['./tui']
        pkg.exports['./*'] = './*/session-*.mjs'
      },
      expectedTarget: './tui',
    },
    {
      label: 'dangling repeated-wildcard target with zero matching archived regular files ("./custom/*": "./custom/*/file-*.mjs")',
      real: real9,
      mutate: pkg => { pkg.exports['./custom/*'] = './custom/*/file-*.mjs' },
    },
    {
      label: 'repeated-wildcard target where only non-JS file exists under prefix (custom/foo/file-bar.md cannot load even with ?1)',
      real: real9,
      mutate: pkg => { pkg.exports['./custom/*'] = './custom/*/file-*.mjs' },
      extraFiles: [['custom/foo/file-bar.md', '# mismatch\n']],
      nodeExports: { '.': './index.mjs', './custom/*': './custom/*/file-*.mjs' },
      nodeSubpath: 'probe-pkg/custom/foo',
      expectedNodeErr: 'ERR_MODULE_NOT_FOUND',
    },
  ]

  for (const tc of rejectMultiStarCases) {
    if (tc.nodeExports) {
      const nodeRes = await probeRealNode24Esm(t, {
        exportsObj: tc.nodeExports,
        subpath: tc.nodeSubpath,
        extraFiles: tc.extraFiles ?? [],
      })
      assert.equal(nodeRes.ok, false, `Node 24.22.2 must reject ${tc.label}`)
      assert.equal(nodeRes.code, tc.expectedNodeErr, `Node 24.22.2 error mismatch for ${tc.label}`)
    }
    assertRejectedAcrossAllVerifiers(t, tc.real, {
      label: tc.label,
      mutate: tc.mutate,
      extraFiles: tc.extraFiles ?? [],
      expectedField: tc.expectedField ?? 'package.json#exports',
      expectedTarget: tc.expectedTarget,
    })
  }

  // (c) Symlinked file cannot satisfy a repeated-'*' pattern target in verifyUnpackedPackage
  if (process.platform !== 'win32') {
    const { dir, pkg } = makeUnpackedVariant(t, real9, {
      mutate: p => { p.exports['./custom/*'] = './custom/*/file-*.mjs' },
    })
    fs.mkdirSync(path.join(dir, 'custom', 'foo'), { recursive: true })
    fs.symlinkSync('../../index.mjs', path.join(dir, 'custom', 'foo', 'file-foo.mjs'))
    assert.throws(
      () => verifyUnpackedPackage(dir, pkg, real9.receipt, real9.file),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err.field === 'package.json#exports',
      'verifyUnpackedPackage must reject symlinked file matching repeated-"*" pattern target',
    )
  }
})

// =============================================================================
// 3. [Pi R13 #13] Reject unimportable non-pattern trailing-slash export keys
//    while preserving matchable single-'*' trailing-slash pattern keys
// =============================================================================
test('[Pi R13 #13] rejects unimportable/ignored non-pattern trailing-slash export subpath keys while preserving matchable wildcard trailing-slash pattern keys with Node 24.22.2 parity', async t => {
  const real0 = buildRealSlotArchive(t, 0)
  const real9 = buildRealSlotArchive(t, 9)

  // (a) Verify exact Node 24.22.2 behavior for non-pattern AND wildcard trailing-slash subpath keys (including null!)
  for (const [label, exportsObj, subpath, expectOk, expectedCodeOrVal, extraFiles = []] of [
    [
      '"./unused/": "./index.mjs" unimportable at probe-pkg/unused/',
      { '.': './index.mjs', './unused/': './index.mjs' },
      'probe-pkg/unused/',
      false,
      'ERR_PACKAGE_PATH_NOT_EXPORTED',
    ],
    [
      '"./unused/": "./index.mjs" unimportable at probe-pkg/unused/a',
      { '.': './index.mjs', './unused/': './index.mjs' },
      'probe-pkg/unused/a',
      false,
      'ERR_PACKAGE_PATH_NOT_EXPORTED',
    ],
    [
      '"./unused/": "./adapter/" unimportable at probe-pkg/unused/opencode-host.mjs',
      { '.': './index.mjs', './unused/': './adapter/' },
      'probe-pkg/unused/opencode-host.mjs',
      false,
      'ERR_PACKAGE_PATH_NOT_EXPORTED',
    ],
    [
      '"./unused/": null unimportable at probe-pkg/unused/',
      { '.': './index.mjs', './unused/': null },
      'probe-pkg/unused/',
      false,
      'ERR_PACKAGE_PATH_NOT_EXPORTED',
    ],
    [
      '"./unused/": null DOES NOT BLOCK "./*": "./index.mjs" at probe-pkg/unused/ in Node 24.22.2',
      { '.': './index.mjs', './*': './index.mjs', './unused/': null },
      'probe-pkg/unused/',
      true,
      'index',
    ],
    [
      '"./unused/": null DOES NOT BLOCK "./*": "./index.mjs" at probe-pkg/unused/foo in Node 24.22.2',
      { '.': './index.mjs', './*': './index.mjs', './unused/': null },
      'probe-pkg/unused/foo',
      true,
      'index',
    ],
    [
      '"./": "./index.mjs" unimportable at probe-pkg/',
      { '.': './index.mjs', './': './index.mjs' },
      'probe-pkg/',
      false,
      'ERR_PACKAGE_PATH_NOT_EXPORTED',
    ],
    [
      'wildcard trailing-slash pattern "./role/*/": "./*/index.mjs" IS importable at probe-pkg/role/adapter/ in Node 24.22.2',
      { '.': './index.mjs', './role/*/': './*/index.mjs' },
      'probe-pkg/role/adapter/',
      true,
      'adapter-index',
      [['adapter/index.mjs', "export default 'adapter-index'\n"]],
    ],
    [
      'wildcard trailing-slash pattern "./role/*/": "./*/session-*.mjs" IS importable at probe-pkg/role/adapter/ in Node 24.22.2',
      { '.': './index.mjs', './role/*/': './*/session-*.mjs' },
      'probe-pkg/role/adapter/',
      true,
      'session-adapter',
      [['adapter/session-adapter.mjs', "export default 'session-adapter'\n"]],
    ],
    [
      'wildcard trailing-slash null block "./blocked/*/": null ACTUALLY BLOCKS "./*": "./index.mjs" at probe-pkg/blocked/foo/ in Node 24.22.2',
      { '.': './index.mjs', './*': './index.mjs', './blocked/*/': null },
      'probe-pkg/blocked/foo/',
      false,
      'ERR_PACKAGE_PATH_NOT_EXPORTED',
    ],
  ]) {
    const nodeRes = await probeRealNode24Esm(t, { exportsObj, subpath, extraFiles })
    assert.equal(nodeRes.ok, expectOk, `Node 24.22.2 expectation mismatch for ${label} (got ${nodeRes.code ?? nodeRes.value})`)
    if (expectOk) {
      assert.equal(nodeRes.value, expectedCodeOrVal, `Node 24.22.2 value mismatch for ${label}`)
    } else {
      assert.equal(nodeRes.code, expectedCodeOrVal, `Node 24.22.2 error code mismatch for ${label}`)
    }
  }

  // (b) Direct resolveSubpathExport parity with Node 24.22.2 on non-pattern vs wildcard trailing-slash keys
  assert.equal(resolveSubpathExport({ '.': './index.mjs', './unused/': './index.mjs' }, './unused/'), null)
  assert.equal(resolveSubpathExport({ '.': './index.mjs', './unused/': './adapter/' }, './unused/opencode-host.mjs'), null)
  assert.equal(resolveSubpathExport({ '.': './index.mjs', './unused/': null }, './unused/'), null)
  assert.equal(resolveSubpathExport({ '.': './index.mjs', './*': './index.mjs', './unused/': null }, './unused/'), './index.mjs')
  assert.equal(resolveSubpathExport({ '.': './index.mjs', './*': './index.mjs', './unused/': './adapter/opencode-host.mjs' }, './unused/'), './index.mjs')
  assert.equal(resolveSubpathExport({ '.': './index.mjs', './': './index.mjs' }, './'), null)
  assert.equal(resolveSubpathExport({ '.': './index.mjs', './role/*/': './*/index.mjs' }, './role/adapter/'), './adapter/index.mjs')
  assert.equal(resolveSubpathExport({ '.': './index.mjs', './role/*/': './*/session-*.mjs' }, './role/adapter/'), './adapter/session-adapter.mjs')
  assert.equal(resolveSubpathExport({ '.': './index.mjs', './*': './index.mjs', './blocked/*/': null }, './blocked/foo/'), null)

  // (c) Non-pattern trailing-slash export subpath keys (and malformed double-slash wildcard keys)
  //     MUST be rejected across verifyUnpackedPackage, publishPackArtifacts, and readPublishedPack({ verify: true })
  const trailingSlashCases = [
    ['explicit trailing-slash key "./unused/": "./index.mjs"', real9, './unused/', './index.mjs'],
    ['explicit trailing-slash key "./unused/": "./adapter/"', real9, './unused/', './adapter/'],
    ['explicit trailing-slash key "./unused/": null (ignored/non-blocking dead key in Node 24)', real9, './unused/', null],
    ['explicit trailing-slash key "./unused/": { import: "./index.mjs" }', real9, './unused/', { import: './index.mjs' }],
    ['explicit trailing-slash key "./unused/": ["./index.mjs"]', real9, './unused/', ['./index.mjs']],
    ['bare trailing-slash key "./": "./index.mjs"', real9, './', './index.mjs'],
    ['bare trailing-slash key "./": null', real9, './', null],
    ['nested trailing-slash key "./a/b/": "./index.mjs"', real0, './a/b/', './index.mjs'],
    ['era 4 trailing-slash "./tui/": null', real9, './tui/', null],
    ['malformed double-trailing-slash wildcard key "./role/*//": "./*/index.mjs"', real9, './role/*//', './*/index.mjs'],
  ]

  for (const [label, real, key, value] of trailingSlashCases) {
    assertRejectedAcrossAllVerifiers(t, real, {
      label,
      mutate: pkg => { pkg.exports[key] = value },
      expectedField: 'package.json#exports',
      expectedTarget: key,
    })
  }

  // (d) Positive controls:
  //     - valid non-trailing-slash keys ("./unused", "./blocked/*": null, "./compat/*": "./compat/*.mjs")
  //     - matchable single-'*' trailing-slash pattern keys ("./role/*/": "./*/index.mjs", "./role2/*/": "./*/session-*.mjs", "./blocked/*/": null)
  assertAcceptedAcrossAllVerifiers(t, real9, {
    label: 'valid non-trailing-slash keys AND matchable single-"*" trailing-slash pattern keys ("./role/*/", "./blocked/*/")',
    mutate: pkg => {
      pkg.exports['./unused'] = './index.mjs'
      pkg.exports['./blocked/*'] = null
      pkg.exports['./compat/*'] = './compat/*.mjs'
      pkg.exports['./role/*/'] = './*/index.mjs'
      pkg.exports['./role-session/*/'] = './*/session-*.mjs'
      pkg.exports['./blocked/*/'] = null
    },
    extraFiles: [
      ['adapter/index.mjs', "export default 'adapter-index'\n"],
    ],
  })
})

// =============================================================================
// 4. End-to-end pack-line CLI + --check + real Node 24.22.2 import() on packed
//    tarball combining query/fragment targets and repeated-'*' pattern targets
// =============================================================================
test('[DSH R14 #5 / Pi R13 #12 / Pi R13 #13] pack-line CLI pack, --check, and extracted tarball Node 24.22.2 import() agree end-to-end', async t => {
  const pkgCopy = mkTmpDir(t, 'opencode-pre-r12-cli-pkg-')
  for (const item of [
    'scripts',
    'index.mjs',
    'tui.mjs',
    'adapter',
    'platform',
    'compat',
    'policies',
    'README.md',
    'LICENSE',
  ]) {
    fs.cpSync(path.join(rootDir, item), path.join(pkgCopy, item), { recursive: true })
  }
  fs.symlinkSync(path.join(rootDir, 'node_modules'), path.join(pkgCopy, 'node_modules'), 'junction')
  const cloned = structuredClone(manifest)
  cloned.exports['.'] = './index.mjs?rev=1'
  cloned.exports['./host'] = './adapter/opencode-host.mjs#v1'
  cloned.exports['./role/*'] = './*/session-*.mjs'
  fs.writeFileSync(path.join(pkgCopy, 'package.json'), JSON.stringify(cloned, null, 2) + '\n', 'utf8')

  const out = mkTmpDir(t, 'opencode-pre-r12-cli-out-')
  const cli = path.join(pkgCopy, 'scripts', 'pack-line.mjs')

  const packOut = execFileSync(process.execPath, [cli, '--slots', '9', '--out', out], {
    cwd: pkgCopy,
    encoding: 'utf8',
  })
  assert.match(packOut, /Validated slot 9\b/)

  const snap = readPublishedPack(out, { verify: true })
  assert.equal(snap.verified, true)

  const checkOut = execFileSync(process.execPath, [cli, '--slots', '9', '--out', out, '--check'], {
    cwd: pkgCopy,
    encoding: 'utf8',
  })
  assert.match(checkOut, /Validated slot 9\b/)

  // Extract the real published tarball and load all three entry points via Node 24.22.2 ESM
  const extractBase = mkTmpDir(t, 'opencode-pre-r12-cli-node24-')
  const rawExtract = path.join(extractBase, 'raw')
  fs.mkdirSync(rawExtract)
  execFileSync('tar', ['-xzf', path.join(out, slotArchiveName(9)), '-C', rawExtract])
  const pkgDir = path.join(extractBase, 'node_modules', manifest.name)
  fs.mkdirSync(path.dirname(pkgDir), { recursive: true })
  fs.renameSync(path.join(rawExtract, 'package'), pkgDir)
  fs.symlinkSync(path.join(rootDir, 'node_modules'), path.join(pkgDir, 'node_modules'), 'junction')

  for (const [label, spec] of [
    ['root with ?rev=1', manifest.name],
    ['./host with #v1', `${manifest.name}/host`],
    ['./role/* repeated-* -> adapter/session-adapter.mjs', `${manifest.name}/role/adapter`],
  ]) {
    const runner = path.join(extractBase, `run-${label.replace(/[^a-z0-9]/gi, '_')}.mjs`)
    fs.writeFileSync(runner, `import * as mod from ${JSON.stringify(spec)}\nexport default typeof mod\n`)
    const loaded = await import(pathToFileURL(runner).href)
    assert.equal(loaded.default, 'object', `Node 24.22.2 must load ${label} (${spec}) from published tarball`)
  }
})
