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
    fs.rmSync(dir, { recursive: true, force: true })
  })
  return dir
}

function slotArchiveName(slot) {
  return `${manifest.name}-${manifest.version}${slot}.tgz`
}

function buildTarHeader(name, size, { typeFlag = '0', mode = '0000644', linkName = '' } = {}) {
  const header = Buffer.alloc(512, 0)
  const nameBytes = Buffer.from(name, 'utf8')
  assert.ok(nameBytes.length <= 100, `tar name too long for ustar header: ${name}`)
  nameBytes.copy(header, 0)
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
    const nameBytes = Buffer.from(m.name, 'utf8')
    let headerName = m.name
    if (nameBytes.length > 100) {
      const longBody = Buffer.concat([nameBytes, Buffer.from([0])])
      chunks.push(buildTarHeader('././@LongLink', longBody.byteLength, { typeFlag: 'L', mode: '0000000' }))
      chunks.push(longBody)
      const longRem = longBody.byteLength % 512
      if (longRem !== 0) chunks.push(Buffer.alloc(512 - longRem, 0))
      headerName = nameBytes.subarray(0, 100).toString('utf8')
    }
    chunks.push(buildTarHeader(headerName, body.byteLength, {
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
  const out = mkTmpDir(t, `opencode-r14-slot-${slot}-`)
  const res = packLines([slot], { out })
  const file = slotArchiveName(slot)
  const bytes = fs.readFileSync(path.join(out, file))
  const receipt = res.admitted[0]
  const members = unpackTarMembers(bytes)

  const extractBase = mkTmpDir(t, `opencode-r14-extract-${slot}-`)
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
  const dir = mkTmpDir(t, `opencode-r14-unpacked-${real.receipt.slot}-`)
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

  // 2. publishPackArtifacts + readPublishedPack({ verify: true })
  const members = upsertMembers(mutatePkg(cloneMembers(real.members), mutate), extraFiles)
  const bytes = repackTarMembers(members)

  const outPub = mkTmpDir(t, 'opencode-r14-pub-reject-')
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

  const outRead = mkTmpDir(t, 'opencode-r14-read-reject-')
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
  const out = mkTmpDir(t, 'opencode-r14-accept-')
  publishPackArtifacts(out, { archives: [{ file: real.file, bytes }], admitted: [real.receipt] })
  const snap = readPublishedPack(out, { verify: true })
  assert.equal(snap.verified, true, `${label}: expected verified snapshot`)
  assert.equal(snap.sums[real.file], sha256(bytes), `${label}: expected matching archive sha256`)
  return declared
}

let probeSeq = 0
async function probeRealNode24Esm(t, {
  exportsObj,
  subpath,
  extraFiles = [],
}) {
  const base = mkTmpDir(t, `opencode-r14-node24-${++probeSeq}-`)
  const pkgName = `probe-r14-${probeSeq}`
  const pkgDir = path.join(base, 'node_modules', pkgName)
  fs.mkdirSync(path.join(pkgDir, 'adapter'), { recursive: true })
  fs.mkdirSync(path.join(pkgDir, 'compat'), { recursive: true })
  fs.writeFileSync(path.join(pkgDir, 'index.mjs'), "export default 'index'\n")
  fs.writeFileSync(path.join(pkgDir, 'adapter', 'artifacts.mjs'), "export default 'artifacts'\n")
  fs.writeFileSync(path.join(pkgDir, 'adapter', 'opencode-host.mjs'), "export default 'host'\n")
  fs.writeFileSync(path.join(pkgDir, 'compat', 'opencode-shims.mjs'), "export default 'shims'\n")
  for (const [rel, body] of extraFiles) {
    const dest = path.join(pkgDir, ...rel.split('/'))
    fs.mkdirSync(path.dirname(dest), { recursive: true })
    fs.writeFileSync(dest, body, 'utf8')
  }
  fs.writeFileSync(
    path.join(pkgDir, 'package.json'),
    JSON.stringify({ name: pkgName, version: '1.0.0', type: 'module', exports: exportsObj }, null, 2) + '\n',
  )
  const fullSpec = subpath.startsWith('probe-pkg')
    ? `${pkgName}${subpath.slice('probe-pkg'.length)}`
    : subpath
  const runner = path.join(base, 'runner.mjs')
  fs.writeFileSync(runner, `import resolved from ${JSON.stringify(fullSpec)}\nexport default resolved\n`)
  try {
    const mod = await import(pathToFileURL(runner).href)
    return { ok: true, value: mod.default }
  } catch (err) {
    return { ok: false, code: err?.code, message: err?.message }
  }
}

// =============================================================================
// 1. [OC R14 #7] Adjacent wildcards jointly completing a percent-escape seam
// =============================================================================
test('[OC R14 #7] handles adjacent wildcards completing percent-escapes (%**, %***, %**66, %*6*, %c3%**, cross-star seams) with Node 24.22.2 parity', async t => {
  const real4 = buildRealSlotArchive(t, 4)

  const acceptCases = [
    {
      label: 'exact OC R14 #7 repro: "./n/*": "./adapter/arti%**acts.mjs" + "./n/66*": null -> ./n/6 loads adapter/artifacts.mjs',
      mutate: pkg => {
        pkg.exports['./n/*'] = './adapter/arti%**acts.mjs'
        pkg.exports['./n/66*'] = null
      },
      nodeExports: {
        '.': './index.mjs',
        './n/*': './adapter/arti%**acts.mjs',
        './n/66*': null,
      },
      nodeSubpath: 'probe-pkg/n/6',
      expectedNodeValue: 'artifacts',
    },
    {
      label: 'triple adjacent stars %***: "./n/*": "./adapter/art%***s.mjs" -> ./n/6 loads adapter/artf6s.mjs',
      mutate: pkg => {
        pkg.exports['./n/*'] = './adapter/art%***s.mjs'
        pkg.exports['./n/66*'] = null
      },
      extraFiles: [['adapter/artf6s.mjs', "export default 'artf6s'\n"]],
      nodeExports: { '.': './index.mjs', './n/*': './adapter/art%***s.mjs', './n/66*': null },
      nodeSubpath: 'probe-pkg/n/6',
      expectedNodeValue: 'artf6s',
    },
    {
      label: '%**66 pattern: "./n/*": "./adapter/art%**66s.mjs" -> ./n/6 loads adapter/artf66s.mjs',
      mutate: pkg => {
        pkg.exports['./n/*'] = './adapter/art%**66s.mjs'
        pkg.exports['./n/66*'] = null
      },
      extraFiles: [['adapter/artf66s.mjs', "export default 'artf66s'\n"]],
      nodeExports: { '.': './index.mjs', './n/*': './adapter/art%**66s.mjs', './n/66*': null },
      nodeSubpath: 'probe-pkg/n/6',
      expectedNodeValue: 'artf66s',
    },
    {
      label: '%*6* split pattern: "./n/*": "./adapter/art%*6*s.mjs" -> ./n/6 loads adapter/artf6s.mjs',
      mutate: pkg => {
        pkg.exports['./n/*'] = './adapter/art%*6*s.mjs'
        pkg.exports['./n/66*'] = null
      },
      extraFiles: [['adapter/artf6s.mjs', "export default 'artf6s-split'\n"]],
      nodeExports: { '.': './index.mjs', './n/*': './adapter/art%*6*s.mjs', './n/66*': null },
      nodeSubpath: 'probe-pkg/n/6',
      expectedNodeValue: 'artf6s-split',
    },
    {
      label: 'mixed-case UTF-8 %c3%**: "./n/*": "./mods/caf%c3%**.mjs" with ./n/a + ./n/a* blocked -> ./n/A loads mods/cafê.mjs',
      mutate: pkg => {
        pkg.exports['./n/*'] = './mods/caf%c3%**.mjs'
        pkg.exports['./n/a'] = null
        pkg.exports['./n/a*'] = null
      },
      extraFiles: [['mods/cafê.mjs', "export default 'cafe-circ'\n"]],
      nodeExports: {
        '.': './index.mjs',
        './n/*': './mods/caf%c3%**.mjs',
        './n/a': null,
        './n/a*': null,
      },
      nodeSubpath: 'probe-pkg/n/A',
      expectedNodeValue: 'cafe-circ',
    },
    {
      label: 'adjacent ** where M ends in %<hex> completed by M[0]: "./n/*": "./adapter/arti**acts.mjs" -> ./n/a%6 loads adapter/artiajjcts.mjs',
      mutate: pkg => {
        pkg.exports['./n/*'] = './adapter/arti**acts.mjs'
        pkg.exports['./n/a%*'] = null
        pkg.exports['./n/%*'] = null
        // Allow a%6 specifically while blocking Mode B & direct literal
        delete pkg.exports['./n/a%*']
        pkg.exports['./n/a%6j*'] = null
      },
      extraFiles: [['adapter/artiajjcts.mjs', "export default 'artiajjcts'\n"]],
      nodeExports: { '.': './index.mjs', './n/*': './adapter/arti**acts.mjs', './n/%*': null },
      nodeSubpath: 'probe-pkg/n/a%6',
      expectedNodeValue: 'artiajjcts',
    },
    {
      label: 'adjacent ** where M ends in % completed by M[0..1]: "./n/*": "./adapter/arti**66cts.mjs" -> ./n/66% loads adapter/arti66ffcts.mjs',
      mutate: pkg => {
        pkg.exports['./n/*'] = './adapter/arti**66cts.mjs'
        pkg.exports['./n/66f*'] = null
        pkg.exports['./n/%*'] = null
      },
      extraFiles: [['adapter/arti66ffcts.mjs', "export default 'arti66ffcts'\n"]],
      nodeExports: { '.': './index.mjs', './n/*': './adapter/arti**66cts.mjs', './n/66f*': null, './n/%*': null },
      nodeSubpath: 'probe-pkg/n/66%',
      expectedNodeValue: 'arti66ffcts',
    },
    {
      label: '%** where M ends in % completed by M[0..1]: "./n/*": "./adapter/arti%**6acts.mjs" -> ./n/6a% loads adapter/artijjjcts.mjs',
      mutate: pkg => {
        pkg.exports['./n/*'] = './adapter/arti%**6acts.mjs'
        pkg.exports['./n/6a6*'] = null
      },
      extraFiles: [['adapter/artijjjcts.mjs', "export default 'artijjjcts'\n"]],
      nodeExports: { '.': './index.mjs', './n/*': './adapter/arti%**6acts.mjs', './n/6a6*': null },
      nodeSubpath: 'probe-pkg/n/6a%',
      expectedNodeValue: 'artijjjcts',
    },
    {
      label: '*6* where M ends in % completed by literal 6 + M[0]: "./n/*": "./adapter/arti*6*6acts.mjs" -> ./n/a% loads adapter/artiajjcts.mjs',
      mutate: pkg => {
        pkg.exports['./n/*'] = './adapter/arti*6*6acts.mjs'
        pkg.exports['./n/aj*'] = null
        pkg.exports['./n/%*'] = null
      },
      extraFiles: [['adapter/artiajjcts.mjs', "export default 'artiajjcts-6'\n"]],
      nodeExports: { '.': './index.mjs', './n/*': './adapter/arti*6*6acts.mjs', './n/aj*': null, './n/%*': null },
      nodeSubpath: 'probe-pkg/n/a%',
      expectedNodeValue: 'artiajjcts-6',
    },
    {
      label: '%** with raw ./n/6 blocked remains reachable via ./n/\\t6',
      mutate: pkg => {
        pkg.exports['./n/*'] = './adapter/arti%**acts.mjs'
        pkg.exports['./n/6'] = null
        pkg.exports['./n/6*'] = null
      },
      nodeExports: {
        '.': './index.mjs',
        './n/*': './adapter/arti%**acts.mjs',
        './n/6': null,
        './n/6*': null,
      },
      nodeSubpath: 'probe-pkg/n/\t6',
      expectedNodeValue: 'artifacts',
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

    assertAcceptedAcrossAllVerifiers(t, real4, {
      label: tc.label,
      mutate: tc.mutate,
      extraFiles: tc.extraFiles ?? [],
    })
  }

  // Negative controls
  const rejectCases = [
    {
      label: 'OC R14 #7 truly exhausted when ./n/6, ./n/6*, ./n/\\t*, ./n/\\n*, ./n/\\r* are all null',
      mutate: pkg => {
        pkg.exports['./n/*'] = './adapter/arti%**acts.mjs'
        pkg.exports['./n/6'] = null
        pkg.exports['./n/6*'] = null
        pkg.exports['./n/\t*'] = null
        pkg.exports['./n/\n*'] = null
        pkg.exports['./n/\r*'] = null
      },
      nodeExports: {
        '.': './index.mjs',
        './n/*': './adapter/arti%**acts.mjs',
        './n/6': null,
        './n/6*': null,
        './n/\t*': null,
        './n/\n*': null,
        './n/\r*': null,
      },
      nodeSubpath: 'probe-pkg/n/\t6',
      expectedNodeErr: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: '%** cannot produce unequal nibbles (%65 = "e") when Mode B 65* + tab/LF/CR seams are blocked',
      mutate: pkg => {
        pkg.exports['./n/*'] = './mods/item-%**end.mjs'
        pkg.exports['./n/65*'] = null
        pkg.exports['./n/6\t*'] = null
        pkg.exports['./n/6\n*'] = null
        pkg.exports['./n/6\r*'] = null
        pkg.exports['./n/\t*'] = null
        pkg.exports['./n/\n*'] = null
        pkg.exports['./n/\r*'] = null
      },
      extraFiles: [['mods/item-eend.mjs', "export default 'eend'\n"]],
      nodeExports: {
        '.': './index.mjs',
        './n/*': './mods/item-%**end.mjs',
        './n/65*': null,
        './n/6\t*': null,
        './n/6\n*': null,
        './n/6\r*': null,
        './n/\t*': null,
        './n/\n*': null,
        './n/\r*': null,
      },
      nodeSubpath: 'probe-pkg/n/6',
      expectedNodeErr: 'ERR_MODULE_NOT_FOUND',
    },
  ]

  for (const tc of rejectCases) {
    const nodeRes = await probeRealNode24Esm(t, {
      exportsObj: tc.nodeExports,
      subpath: tc.nodeSubpath,
      extraFiles: tc.extraFiles ?? [],
    })
    assert.equal(nodeRes.ok, false, `Node 24.22.2 must fail for ${tc.label}`)
    assert.equal(nodeRes.code, tc.expectedNodeErr)

    assertRejectedAcrossAllVerifiers(t, real4, {
      label: tc.label,
      mutate: tc.mutate,
      extraFiles: tc.extraFiles ?? [],
    })
  }

  // Symlinked sole match adapter/artifacts.mjs under ./adapter/arti%**acts.mjs rejected
  if (process.platform !== 'win32') {
    const { dir, pkg } = makeUnpackedVariant(t, real4, {
      mutate: p => {
        p.exports['./n/*'] = './mods/arti%**acts.mjs'
        p.exports['./n/66*'] = null
      },
    })
    fs.mkdirSync(path.join(dir, 'mods'), { recursive: true })
    fs.symlinkSync('../index.mjs', path.join(dir, 'mods', 'artifacts.mjs'))
    assert.throws(
      () => verifyUnpackedPackage(dir, pkg, real4.receipt, real4.file),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err.field === 'package.json#exports',
      'verifyUnpackedPackage must reject symlinked mods/artifacts.mjs under %** pattern',
    )
  }
})

// =============================================================================
// 2. [OC R14 #8] Trailing 0x00..0x20 stripping after nonempty/empty matches AND
//    interior \t/\n/\r stripping across all positions with Node 24.22.2 parity
// =============================================================================
test('[OC R14 #8] handles unbounded trailing 0x00..0x20 and interior \\t/\\n/\\r stripping with Stage-1 URL parity against Node 24.22.2', async t => {
  const real4 = buildRealSlotArchive(t, 4)

  // Block 1..15 spaces + all C0 + leading tab/LF/CR leaving 's' + ' '.repeat(16)
  const manySpaceBlockers = {
    './n/%*': null,
    './n/s': null,
    './n/s?': null,
    './n/s?*': null,
    './n/s#': null,
    './n/s#*': null,
    './n/\t*': null,
    './n/\n*': null,
    './n/\r*': null,
  }
  for (let cp = 0; cp <= 0x1f; cp++) {
    const ch = String.fromCharCode(cp)
    manySpaceBlockers[`./n/s${ch}`] = null
    manySpaceBlockers[`./n/s${ch}*`] = null
  }
  for (let k = 1; k <= 15; k++) {
    manySpaceBlockers[`./n/s${' '.repeat(k)}`] = null
  }

  // Block all 0x00..0x20 trailing + ?/# + leading tab/LF/CR for negative control
  const fullExhaustMjBlockers = {
    './n/%*': null,
    './n/s': null,
    './n/s?': null,
    './n/s?*': null,
    './n/s#': null,
    './n/s#*': null,
    './n/\t*': null,
    './n/\n*': null,
    './n/\r*': null,
  }
  for (let cp = 0; cp <= 0x20; cp++) {
    const ch = String.fromCharCode(cp)
    fullExhaustMjBlockers[`./n/s${ch}`] = null
    fullExhaustMjBlockers[`./n/s${ch}*`] = null
  }

  const acceptCases = [
    {
      label: 'exact OC R14 #8 repro: "./n/*": "./index.mj*" with %*, s, s?, s?*, s#, s#* null -> ./n/s  (trailing U+0020)',
      mutate: pkg => {
        pkg.exports['./n/*'] = './index.mj*'
        pkg.exports['./n/%*'] = null
        pkg.exports['./n/s'] = null
        pkg.exports['./n/s?'] = null
        pkg.exports['./n/s?*'] = null
        pkg.exports['./n/s#'] = null
        pkg.exports['./n/s#*'] = null
      },
      nodeExports: {
        '.': './index.mjs',
        './n/*': './index.mj*',
        './n/%*': null,
        './n/s': null,
        './n/s?': null,
        './n/s?*': null,
        './n/s#': null,
        './n/s#*': null,
      },
      nodeSubpath: 'probe-pkg/n/s ',
      expectedNodeValue: 'index',
    },
    {
      label: 'OC R14 #8 double trailing space: blocking ./n/s  leaves ./n/s   reachable',
      mutate: pkg => {
        pkg.exports['./n/*'] = './index.mj*'
        pkg.exports['./n/%*'] = null
        pkg.exports['./n/s'] = null
        pkg.exports['./n/s '] = null
        pkg.exports['./n/s?'] = null
        pkg.exports['./n/s?*'] = null
        pkg.exports['./n/s#'] = null
        pkg.exports['./n/s#*'] = null
        pkg.exports['./n/\t*'] = null
        pkg.exports['./n/\n*'] = null
        pkg.exports['./n/\r*'] = null
      },
      nodeExports: {
        '.': './index.mjs',
        './n/*': './index.mj*',
        './n/%*': null,
        './n/s': null,
        './n/s ': null,
        './n/s?': null,
        './n/s?*': null,
        './n/s#': null,
        './n/s#*': null,
        './n/\t*': null,
        './n/\n*': null,
        './n/\r*': null,
      },
      nodeSubpath: 'probe-pkg/n/s  ',
      expectedNodeValue: 'index',
    },
    {
      label: 'OC R14 #8 unbounded trailing spaces: blocking 1..15 spaces + all C0 + leading tab/LF/CR leaves 16 spaces reachable',
      mutate: pkg => {
        pkg.exports['./n/*'] = './index.mj*'
        Object.assign(pkg.exports, manySpaceBlockers)
      },
      nodeExports: {
        '.': './index.mjs',
        './n/*': './index.mj*',
        ...manySpaceBlockers,
      },
      nodeSubpath: `probe-pkg/n/s${' '.repeat(16)}`,
      expectedNodeValue: 'index',
    },
    {
      label: 'OC R14 #8 trailing C0 fallback: blocking ./n/s  AND ./n/s * leaves ./n/s\\x01 reachable',
      mutate: pkg => {
        pkg.exports['./n/*'] = './index.mj*'
        pkg.exports['./n/%*'] = null
        pkg.exports['./n/s'] = null
        pkg.exports['./n/s '] = null
        pkg.exports['./n/s *'] = null
        pkg.exports['./n/s?'] = null
        pkg.exports['./n/s?*'] = null
        pkg.exports['./n/s#'] = null
        pkg.exports['./n/s#*'] = null
        pkg.exports['./n/\t*'] = null
        pkg.exports['./n/\n*'] = null
        pkg.exports['./n/\r*'] = null
      },
      nodeExports: {
        '.': './index.mjs',
        './n/*': './index.mj*',
        './n/%*': null,
        './n/s': null,
        './n/s ': null,
        './n/s *': null,
        './n/s?': null,
        './n/s?*': null,
        './n/s#': null,
        './n/s#*': null,
        './n/\t*': null,
        './n/\n*': null,
        './n/\r*': null,
      },
      nodeSubpath: 'probe-pkg/n/s\x01',
      expectedNodeValue: 'index',
    },
    {
      label: 'OC R14 #8 leading tab fallback: blocking ./n/s, ./n/s*, ./n/%* leaves ./n/\\ts reachable',
      mutate: pkg => {
        pkg.exports['./n/*'] = './index.mj*'
        pkg.exports['./n/%*'] = null
        pkg.exports['./n/s'] = null
        pkg.exports['./n/s*'] = null
      },
      nodeExports: {
        '.': './index.mjs',
        './n/*': './index.mj*',
        './n/%*': null,
        './n/s': null,
        './n/s*': null,
      },
      nodeSubpath: 'probe-pkg/n/\ts',
      expectedNodeValue: 'index',
    },
    {
      label: 'OC R14 #8 tab inside %XX escape: blocking s, s*, \\t*, \\n*, \\r*, %73, %73* leaves ./n/%\\t73 reachable',
      mutate: pkg => {
        pkg.exports['./n/*'] = './index.mj*'
        pkg.exports['./n/s'] = null
        pkg.exports['./n/s*'] = null
        pkg.exports['./n/\t*'] = null
        pkg.exports['./n/\n*'] = null
        pkg.exports['./n/\r*'] = null
        pkg.exports['./n/%73'] = null
        pkg.exports['./n/%73*'] = null
      },
      nodeExports: {
        '.': './index.mjs',
        './n/*': './index.mj*',
        './n/s': null,
        './n/s*': null,
        './n/\t*': null,
        './n/\n*': null,
        './n/\r*': null,
        './n/%73': null,
        './n/%73*': null,
      },
      nodeSubpath: 'probe-pkg/n/%\t73',
      expectedNodeValue: 'index',
    },
    {
      label: 'interior \\r on non-trailing-* pattern: "./n/*": "./*.mjs" with i*, %*, \\t*, \\n* null leaves ./n/\\rindex reachable',
      mutate: pkg => {
        pkg.exports['./n/*'] = './*.mjs'
        pkg.exports['./n/i*'] = null
        pkg.exports['./n/%*'] = null
        pkg.exports['./n/\t*'] = null
        pkg.exports['./n/\n*'] = null
        // Block other top-level .mjs files on slot 4 if any
        pkg.exports['./n/a*'] = null
        pkg.exports['./n/c*'] = null
        pkg.exports['./n/p*'] = null
      },
      nodeExports: {
        '.': './index.mjs',
        './n/*': './*.mjs',
        './n/i*': null,
        './n/%*': null,
        './n/\t*': null,
        './n/\n*': null,
      },
      nodeSubpath: 'probe-pkg/n/\rindex',
      expectedNodeValue: 'index',
    },
    {
      label: 'zero-payload interior "*": "./n/*": "./in*dex.mjs" -> ./n/\\t loads index.mjs',
      mutate: pkg => {
        pkg.exports['./n/*'] = './in*dex.mjs'
      },
      nodeExports: { '.': './index.mjs', './n/*': './in*dex.mjs' },
      nodeSubpath: 'probe-pkg/n/\t',
      expectedNodeValue: 'index',
    },
    {
      label: 'zero-payload multi-star: "./n/*": "./in**dex.mjs" -> ./n/\\t loads index.mjs',
      mutate: pkg => {
        pkg.exports['./n/*'] = './in**dex.mjs'
      },
      nodeExports: { '.': './index.mjs', './n/*': './in**dex.mjs' },
      nodeSubpath: 'probe-pkg/n/\t',
      expectedNodeValue: 'index',
    },
    {
      label: 'zero-payload contiguous trailing "**": "./n/*": "./index.mjs**" with ?, ?*, #, #*, \\t, \\n, \\r blocked -> ./n/  loads index.mjs',
      mutate: pkg => {
        pkg.exports['./n/*'] = './index.mjs**'
        pkg.exports['./n/?'] = null
        pkg.exports['./n/?*'] = null
        pkg.exports['./n/#'] = null
        pkg.exports['./n/#*'] = null
        pkg.exports['./n/\t'] = null
        pkg.exports['./n/\t*'] = null
        pkg.exports['./n/\n'] = null
        pkg.exports['./n/\n*'] = null
        pkg.exports['./n/\r'] = null
        pkg.exports['./n/\r*'] = null
      },
      nodeExports: {
        '.': './index.mjs',
        './n/*': './index.mjs**',
        './n/?': null,
        './n/?*': null,
        './n/#': null,
        './n/#*': null,
        './n/\t': null,
        './n/\t*': null,
        './n/\n': null,
        './n/\n*': null,
        './n/\r': null,
        './n/\r*': null,
      },
      nodeSubpath: 'probe-pkg/n/ ',
      expectedNodeValue: 'index',
    },
    {
      label: 'Stage-1 tab between trailing stars: "./n/*": "./index.mjs*\\t*" -> ./n/  loads index.mjs',
      mutate: pkg => {
        pkg.exports['./n/*'] = './index.mjs*\t*'
        pkg.exports['./n/?'] = null
        pkg.exports['./n/?*'] = null
        pkg.exports['./n/#'] = null
        pkg.exports['./n/#*'] = null
      },
      nodeExports: {
        '.': './index.mjs',
        './n/*': './index.mjs*\t*',
        './n/?': null,
        './n/?*': null,
        './n/#': null,
        './n/#*': null,
      },
      nodeSubpath: 'probe-pkg/n/ ',
      expectedNodeValue: 'index',
    },
    {
      label: 'Stage-1 trailing C0/space after "*": "./n/*": "./index.mj*\\x00\\t " -> ./n/s\\x01 loads index.mjs',
      mutate: pkg => {
        pkg.exports['./n/*'] = './index.mj*\x00\t '
        pkg.exports['./n/%*'] = null
        pkg.exports['./n/s'] = null
        pkg.exports['./n/s '] = null
        pkg.exports['./n/s *'] = null
        pkg.exports['./n/s?'] = null
        pkg.exports['./n/s?*'] = null
        pkg.exports['./n/s#'] = null
        pkg.exports['./n/s#*'] = null
      },
      nodeExports: {
        '.': './index.mjs',
        './n/*': './index.mj*\x00\t ',
        './n/%*': null,
        './n/s': null,
        './n/s ': null,
        './n/s *': null,
        './n/s?': null,
        './n/s?*': null,
        './n/s#': null,
        './n/s#*': null,
      },
      nodeSubpath: 'probe-pkg/n/s\x01',
      expectedNodeValue: 'index',
    },
    {
      label: 'zero-payload split percent escape: "./n/*": "./adapter/arti%6*6acts.mjs" -> ./n/\\t loads adapter/artifacts.mjs',
      mutate: pkg => {
        pkg.exports['./n/*'] = './adapter/arti%6*6acts.mjs'
      },
      nodeExports: { '.': './index.mjs', './n/*': './adapter/arti%6*6acts.mjs' },
      nodeSubpath: 'probe-pkg/n/\t',
      expectedNodeValue: 'artifacts',
    },
    {
      label: 'multi-star trailing space kept at first * and stripped at last *: "./n/*": "./mods/a*z.mj*" with mods/as z.mjs -> ./n/s ',
      mutate: pkg => {
        pkg.exports['./n/*'] = './mods/a*z.mj*'
      },
      extraFiles: [['mods/as z.mjs', "export default 'as-z-space'\n"]],
      nodeExports: { '.': './index.mjs', './n/*': './mods/a*z.mj*' },
      nodeSubpath: 'probe-pkg/n/s ',
      expectedNodeValue: 'as-z-space',
    },
    {
      label: 'Mode B with leading \\t: "./n/*": "./mods/*.mjs" with mods/main.js and m*, %* null -> ./n/\\tmain.js?1',
      mutate: pkg => {
        pkg.exports['./n/*'] = './mods/*.mjs'
        pkg.exports['./n/m*'] = null
        pkg.exports['./n/%*'] = null
      },
      extraFiles: [['mods/main.js', "export default 'main-js-tab'\n"]],
      nodeExports: {
        '.': './index.mjs',
        './n/*': './mods/*.mjs',
        './n/m*': null,
        './n/%*': null,
      },
      nodeSubpath: 'probe-pkg/n/\tmain.js?1',
      expectedNodeValue: 'main-js-tab',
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

    assertAcceptedAcrossAllVerifiers(t, real4, {
      label: tc.label,
      mutate: tc.mutate,
      extraFiles: tc.extraFiles ?? [],
    })
  }

  // Negative controls: verify ZERO false positives against live Node 24.22.2
  const rejectCases = [
    {
      label: 'OC R14 #8 truly exhausted when %*, s, s?, s?*, s#, s#*, leading tab/LF/CR, and all s<0x00..0x20> + s<0x00..0x20>* are null',
      mutate: pkg => {
        pkg.exports['./n/*'] = './index.mj*'
        Object.assign(pkg.exports, fullExhaustMjBlockers)
      },
      nodeExports: {
        '.': './index.mjs',
        './n/*': './index.mj*',
        ...fullExhaustMjBlockers,
      },
      nodeSubpath: 'probe-pkg/n/s ',
      expectedNodeErr: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: 'trailing space cannot strip when .mjs follows *: "./n/*": "./mods/*.mjs" with m*, %*, \\t*, \\n*, \\r* null',
      mutate: pkg => {
        pkg.exports['./n/*'] = './mods/*.mjs'
        pkg.exports['./n/m*'] = null
        pkg.exports['./n/%*'] = null
        pkg.exports['./n/\t*'] = null
        pkg.exports['./n/\n*'] = null
        pkg.exports['./n/\r*'] = null
      },
      extraFiles: [['mods/mod.mjs', "export default 'mod'\n"]],
      nodeExports: {
        '.': './index.mjs',
        './n/*': './mods/*.mjs',
        './n/m*': null,
        './n/%*': null,
        './n/\t*': null,
        './n/\n*': null,
        './n/\r*': null,
      },
      nodeSubpath: 'probe-pkg/n/mod ',
      expectedNodeErr: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: 'trailing space/C0 cannot strip BEFORE static "?": "./n/*": "./index.mj*?" with s, s?, s?*, s#, s#*, s\\t/s\\n/s\\r (exact+prefix), %*, \\t*, \\n*, \\r* null',
      mutate: pkg => {
        pkg.exports['./n/*'] = './index.mj*?'
        pkg.exports['./n/%*'] = null
        pkg.exports['./n/s'] = null
        pkg.exports['./n/s?'] = null
        pkg.exports['./n/s?*'] = null
        pkg.exports['./n/s#'] = null
        pkg.exports['./n/s#*'] = null
        for (const ws of ['\t', '\n', '\r']) {
          pkg.exports[`./n/s${ws}`] = null
          pkg.exports[`./n/s${ws}*`] = null
          pkg.exports[`./n/${ws}*`] = null
        }
      },
      nodeExports: {
        '.': './index.mjs',
        './n/*': './index.mj*?',
        './n/%*': null,
        './n/s': null,
        './n/s?': null,
        './n/s?*': null,
        './n/s#': null,
        './n/s#*': null,
        './n/s\t': null,
        './n/s\t*': null,
        './n/s\n': null,
        './n/s\n*': null,
        './n/s\r': null,
        './n/s\r*': null,
        './n/\t*': null,
        './n/\n*': null,
        './n/\r*': null,
      },
      nodeSubpath: 'probe-pkg/n/s ',
      expectedNodeErr: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: 'Stage-1 interior space between stars is %20-encoded and NOT stripped: "./n/*": "./index.mjs* *" with ?, ?*, #, #*, \\t*, \\n*, \\r* null (leaving space and C0 unblocked)',
      mutate: pkg => {
        pkg.exports['./n/*'] = './index.mjs* *'
        pkg.exports['./n/?'] = null
        pkg.exports['./n/?*'] = null
        pkg.exports['./n/#'] = null
        pkg.exports['./n/#*'] = null
        pkg.exports['./n/\t*'] = null
        pkg.exports['./n/\n*'] = null
        pkg.exports['./n/\r*'] = null
      },
      nodeExports: {
        '.': './index.mjs',
        './n/*': './index.mjs* *',
        './n/?': null,
        './n/?*': null,
        './n/#': null,
        './n/#*': null,
        './n/\t*': null,
        './n/\n*': null,
        './n/\r*': null,
      },
      nodeSubpath: 'probe-pkg/n/\x01',
      expectedNodeErr: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: 'Stage-1 interior space BEFORE single star is %20-encoded and NOT stripped: "./n/*": "./index.mjs *"',
      mutate: pkg => {
        pkg.exports['./n/*'] = './index.mjs *'
      },
      nodeExports: { '.': './index.mjs', './n/*': './index.mjs *' },
      nodeSubpath: 'probe-pkg/n/?1',
      expectedNodeErr: 'ERR_MODULE_NOT_FOUND',
    },
  ]

  for (const tc of rejectCases) {
    const nodeRes = await probeRealNode24Esm(t, {
      exportsObj: tc.nodeExports,
      subpath: tc.nodeSubpath,
      extraFiles: tc.extraFiles ?? [],
    })
    assert.equal(nodeRes.ok, false, `Node 24.22.2 must fail for ${tc.label}`)
    assert.equal(nodeRes.code, tc.expectedNodeErr)

    assertRejectedAcrossAllVerifiers(t, real4, {
      label: tc.label,
      mutate: tc.mutate,
      extraFiles: tc.extraFiles ?? [],
    })
  }
})

// =============================================================================
// 3. [Mode 2] Trailing "/" and "//" strictly after first "*" truncated by ?/#
// =============================================================================
test('[Mode 2] accepts trailing "/" and "//" strictly after first "*" via ?/# truncation while rejecting pre-* "//", static trailing "/", and invalid segments', async t => {
  const real4 = buildRealSlotArchive(t, 4)

  const acceptCases = [
    {
      label: 'Mode 2 trailing "/" strictly after first "*": "./n/*": "./compat/*/" -> ./n/opencode-shims.mjs?1',
      mutate: pkg => { pkg.exports['./n/*'] = './compat/*/' },
      nodeExports: { '.': './index.mjs', './n/*': './compat/*/' },
      nodeSubpath: 'probe-pkg/n/opencode-shims.mjs?1',
      expectedNodeValue: 'shims',
    },
    {
      label: 'Mode 2 double "//" strictly after first "*": "./n/*": "./compat/*//unused.mjs" -> ./n/opencode-shims.mjs?1',
      mutate: pkg => { pkg.exports['./n/*'] = './compat/*//unused.mjs' },
      nodeExports: { '.': './index.mjs', './n/*': './compat/*//unused.mjs' },
      nodeSubpath: 'probe-pkg/n/opencode-shims.mjs?1',
      expectedNodeValue: 'shims',
    },
    {
      label: 'Mode 2 triple "///" strictly after first "*" via #fragment: "./n/*": "./compat/*///" -> ./n/opencode-shims.mjs#1',
      mutate: pkg => { pkg.exports['./n/*'] = './compat/*///' },
      nodeExports: { '.': './index.mjs', './n/*': './compat/*///' },
      nodeSubpath: 'probe-pkg/n/opencode-shims.mjs#1',
      expectedNodeValue: 'shims',
    },
    {
      label: 'Mode 2 backslash strictly after first "*": "./n/*": "./compat/*\\\\unused.mjs" -> ./n/opencode-shims.mjs?1',
      mutate: pkg => { pkg.exports['./n/*'] = './compat/*\\unused.mjs' },
      nodeExports: { '.': './index.mjs', './n/*': './compat/*\\unused.mjs' },
      nodeSubpath: 'probe-pkg/n/opencode-shims.mjs?1',
      expectedNodeValue: 'shims',
    },
    {
      label: 'Mode 2 C0 control strictly after first "*": "./n/*": "./compat/*\\x01unused.mjs" -> ./n/opencode-shims.mjs?1',
      mutate: pkg => { pkg.exports['./n/*'] = './compat/*\x01unused.mjs' },
      nodeExports: { '.': './index.mjs', './n/*': './compat/*\x01unused.mjs' },
      nodeSubpath: 'probe-pkg/n/opencode-shims.mjs?1',
      expectedNodeValue: 'shims',
    },
  ]

  for (const tc of acceptCases) {
    const nodeRes = await probeRealNode24Esm(t, {
      exportsObj: tc.nodeExports,
      subpath: tc.nodeSubpath,
    })
    assert.equal(nodeRes.ok, true, `Node 24.22.2 must load ${tc.label} (got ${nodeRes.code}: ${nodeRes.message})`)
    assert.equal(nodeRes.value, tc.expectedNodeValue)

    assertAcceptedAcrossAllVerifiers(t, real4, {
      label: tc.label,
      mutate: tc.mutate,
    })
  }

  const rejectCases = [
    {
      label: 'double "//" BEFORE first "*" ("./compat//*") strictly rejected',
      mutate: pkg => { pkg.exports['./n/*'] = './compat//*' },
    },
    {
      label: '".." segment after first "*" ("./compat/*/../unused.mjs") rejected matching Node 24 ERR_INVALID_PACKAGE_TARGET',
      mutate: pkg => { pkg.exports['./n/*'] = './compat/*/../unused.mjs' },
      nodeExports: { '.': './index.mjs', './n/*': './compat/*/../unused.mjs' },
      nodeSubpath: 'probe-pkg/n/opencode-shims.mjs?1',
      expectedNodeErr: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: '"." segment after first "*" ("./compat/*/./unused.mjs") rejected matching Node 24 ERR_INVALID_PACKAGE_TARGET',
      mutate: pkg => { pkg.exports['./n/*'] = './compat/*/./unused.mjs' },
      nodeExports: { '.': './index.mjs', './n/*': './compat/*/./unused.mjs' },
      nodeSubpath: 'probe-pkg/n/opencode-shims.mjs?1',
      expectedNodeErr: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: '"node_modules" segment after first "*" ("./compat/*/node_modules/x.mjs") rejected matching Node 24 ERR_INVALID_PACKAGE_TARGET',
      mutate: pkg => { pkg.exports['./n/*'] = './compat/*/node_modules/x.mjs' },
      nodeExports: { '.': './index.mjs', './n/*': './compat/*/node_modules/x.mjs' },
      nodeSubpath: 'probe-pkg/n/opencode-shims.mjs?1',
      expectedNodeErr: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'encoded "%2e%2e" segment after first "*" ("./compat/*/%2e%2e/unused.mjs") rejected matching Node 24 ERR_INVALID_PACKAGE_TARGET',
      mutate: pkg => { pkg.exports['./n/*'] = './compat/*/%2e%2e/unused.mjs' },
      nodeExports: { '.': './index.mjs', './n/*': './compat/*/%2e%2e/unused.mjs' },
      nodeSubpath: 'probe-pkg/n/opencode-shims.mjs?1',
      expectedNodeErr: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'static non-wildcard trailing "/" ("./compat/opencode-shims.mjs/") rejected matching Node 24 ERR_UNSUPPORTED_DIR_IMPORT',
      mutate: pkg => { pkg.exports['./n'] = './compat/opencode-shims.mjs/' },
      ...(process.platform === 'win32' ? {} : {
        nodeExports: { '.': './index.mjs', './n': './compat/opencode-shims.mjs/' },
        nodeSubpath: 'probe-pkg/n',
        expectedNodeErr: 'ERR_UNSUPPORTED_DIR_IMPORT',
      }),
    },
    {
      label: 'trailing "/" after "*" in empty directory ("./ghost/*/") rejected',
      mutate: pkg => { pkg.exports['./n/*'] = './ghost/*/' },
      nodeExports: { '.': './index.mjs', './n/*': './ghost/*/' },
      nodeSubpath: 'probe-pkg/n/missing.mjs?1',
      expectedNodeErr: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: '"./compat/*/" completely shadowed when o*, %*, \\t*, \\n*, \\r* are all null',
      mutate: pkg => {
        pkg.exports['./n/*'] = './compat/*/'
        pkg.exports['./n/o*'] = null
        pkg.exports['./n/%*'] = null
        pkg.exports['./n/\t*'] = null
        pkg.exports['./n/\n*'] = null
        pkg.exports['./n/\r*'] = null
      },
      nodeExports: {
        '.': './index.mjs',
        './n/*': './compat/*/',
        './n/o*': null,
        './n/%*': null,
        './n/\t*': null,
        './n/\n*': null,
        './n/\r*': null,
      },
      nodeSubpath: 'probe-pkg/n/opencode-shims.mjs?1',
      expectedNodeErr: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
  ]

  for (const tc of rejectCases) {
    if (tc.nodeExports) {
      const nodeRes = await probeRealNode24Esm(t, {
        exportsObj: tc.nodeExports,
        subpath: tc.nodeSubpath,
      })
      assert.equal(nodeRes.ok, false, `Node 24.22.2 must fail for ${tc.label}`)
      assert.equal(nodeRes.code, tc.expectedNodeErr)
    }
    assertRejectedAcrossAllVerifiers(t, real4, {
      label: tc.label,
      mutate: tc.mutate,
    })
  }
})

// =============================================================================
// 4. [DSH R17 #7 & #8] Repeated wildcard separated by bare "%" AND literal
//    "$&" / "$$" / "$`" / "$'" substitution without JS replacement-string bugs
// =============================================================================
test('[DSH R17 #7 & #8] handles bare "%" between repeated wildcards (*%*) and literal "$&"/"$$"/"$`"/"$\'" matches with Node 24.22.2 parity', async t => {
  const real4 = buildRealSlotArchive(t, 4)

  // Direct resolveSubpathExport check for JS String#replaceAll special $-patterns
  for (const special of ['$&', '$$', '$`', "$'", '$1']) {
    assert.equal(
      resolveSubpathExport({ './n/*': './mods/*.mjs' }, `./n/${special}`),
      `./mods/${special}.mjs`,
      `resolveSubpathExport must preserve literal ${special}`,
    )
    assert.equal(
      resolveSubpathExport({ './n/*': './mods/*-*.mjs' }, `./n/${special}`),
      `./mods/${special}-${special}.mjs`,
      `resolveSubpathExport must preserve literal ${special} in repeated-* target`,
    )
  }

  const acceptCases = [
    {
      label: 'exact DSH R17 #7 repro: "./n/*": "./mods/*%*.mjs" with mods/41A.mjs and %*, 4%*, 41A*, 41%* blocked -> ./n/41',
      mutate: pkg => {
        pkg.exports['./n/*'] = './mods/*%*.mjs'
        pkg.exports['./n/%*'] = null
        pkg.exports['./n/4%*'] = null
        pkg.exports['./n/41A*'] = null
        pkg.exports['./n/41%*'] = null
      },
      extraFiles: [['mods/41A.mjs', "export default 'dsh-r17-7'\n"]],
      nodeExports: {
        '.': './index.mjs',
        './n/*': './mods/*%*.mjs',
        './n/%*': null,
        './n/4%*': null,
        './n/41A*': null,
        './n/41%*': null,
      },
      nodeSubpath: 'probe-pkg/n/41',
      expectedNodeValue: 'dsh-r17-7',
    },
    {
      label: 'DSH R17 #7 variant *%4*: "./n/*": "./mods/*%4*.mjs" with mods/1A.mjs -> ./n/1',
      mutate: pkg => {
        pkg.exports['./n/*'] = './mods/*%4*.mjs'
        pkg.exports['./n/%*'] = null
        pkg.exports['./n/1A*'] = null
      },
      extraFiles: [['mods/1A.mjs', "export default 'dsh-r17-7-half'\n"]],
      nodeExports: { '.': './index.mjs', './n/*': './mods/*%4*.mjs', './n/%*': null, './n/1A*': null },
      nodeSubpath: 'probe-pkg/n/1',
      expectedNodeValue: 'dsh-r17-7-half',
    },
    {
      label: 'DSH R17 #7 + OC R14 #7 combined *%**: "./n/*": "./mods/*%**.mjs" with mods/6f.mjs -> ./n/6',
      mutate: pkg => {
        pkg.exports['./n/*'] = './mods/*%**.mjs'
        pkg.exports['./n/%*'] = null
        pkg.exports['./n/6f*'] = null
      },
      extraFiles: [['mods/6f.mjs', "export default 'dsh-r17-7-dbl'\n"]],
      nodeExports: { '.': './index.mjs', './n/*': './mods/*%**.mjs', './n/%*': null, './n/6f*': null },
      nodeSubpath: 'probe-pkg/n/6',
      expectedNodeValue: 'dsh-r17-7-dbl',
    },
    {
      label: 'DSH R17 #7 UTF-8 *%c3%*: "./n/*": "./mods/*%c3%*.mjs" with mods/a9é.mjs -> ./n/a9',
      mutate: pkg => {
        pkg.exports['./n/*'] = './mods/*%c3%*.mjs'
        pkg.exports['./n/%*'] = null
        pkg.exports['./n/a9é*'] = null
      },
      extraFiles: [['mods/a9é.mjs', "export default 'dsh-r17-7-utf8'\n"]],
      nodeExports: { '.': './index.mjs', './n/*': './mods/*%c3%*.mjs', './n/%*': null, './n/a9é*': null },
      nodeSubpath: 'probe-pkg/n/a9',
      expectedNodeValue: 'dsh-r17-7-utf8',
    },
    {
      label: 'DSH R17 #7 + OC R14 #8 tab seam: "./n/*": "./mods/*%*.mjs" with %*, 41, 41* blocked -> ./n/4\\t1 loads mods/41A.mjs',
      mutate: pkg => {
        pkg.exports['./n/*'] = './mods/*%*.mjs'
        pkg.exports['./n/%*'] = null
        pkg.exports['./n/41'] = null
        pkg.exports['./n/41*'] = null
      },
      extraFiles: [['mods/41A.mjs', "export default 'dsh-r17-7-tab'\n"]],
      nodeExports: {
        '.': './index.mjs',
        './n/*': './mods/*%*.mjs',
        './n/%*': null,
        './n/41': null,
        './n/41*': null,
      },
      nodeSubpath: 'probe-pkg/n/4\t1',
      expectedNodeValue: 'dsh-r17-7-tab',
    },
    {
      label: 'exact DSH R17 #8 repro: "./n/*": "./mods/*.mjs" with literal mods/$&.mjs -> ./n/$&',
      mutate: pkg => { pkg.exports['./n/*'] = './mods/*.mjs' },
      extraFiles: [['mods/$&.mjs', "export default 'dollar-amp'\n"]],
      nodeExports: { '.': './index.mjs', './n/*': './mods/*.mjs' },
      nodeSubpath: 'probe-pkg/n/$&',
      expectedNodeValue: 'dollar-amp',
    },
    {
      label: 'DSH R17 #8 literal "$$": "./n/*": "./mods/*.mjs" with mods/$$.mjs -> ./n/$$',
      mutate: pkg => { pkg.exports['./n/*'] = './mods/*.mjs' },
      extraFiles: [['mods/$$.mjs', "export default 'dollar-dollar'\n"]],
      nodeExports: { '.': './index.mjs', './n/*': './mods/*.mjs' },
      nodeSubpath: 'probe-pkg/n/$$',
      expectedNodeValue: 'dollar-dollar',
    },
    {
      label: 'DSH R17 #8 literal "$`" and "$\'": "./n/*": "./mods/*.mjs" with mods/$`.mjs and mods/$\'.mjs',
      mutate: pkg => { pkg.exports['./n/*'] = './mods/*.mjs' },
      extraFiles: [
        ['mods/$`.mjs', "export default 'dollar-backtick'\n"],
        ["mods/$'.mjs", "export default 'dollar-quote'\n"],
      ],
      nodeExports: { '.': './index.mjs', './n/*': './mods/*.mjs' },
      nodeSubpath: "probe-pkg/n/$'",
      expectedNodeValue: 'dollar-quote',
    },
    {
      label: 'DSH R17 #8 repeated-* literal "$&": "./n/*": "./mods/*-*.mjs" with mods/$&-$&.mjs -> ./n/$&',
      mutate: pkg => { pkg.exports['./n/*'] = './mods/*-*.mjs' },
      extraFiles: [['mods/$&-$&.mjs', "export default 'dollar-amp-rep'\n"]],
      nodeExports: { '.': './index.mjs', './n/*': './mods/*-*.mjs' },
      nodeSubpath: 'probe-pkg/n/$&',
      expectedNodeValue: 'dollar-amp-rep',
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

    assertAcceptedAcrossAllVerifiers(t, real4, {
      label: tc.label,
      mutate: tc.mutate,
      extraFiles: tc.extraFiles ?? [],
    })
  }

  // Negative controls
  const rejectCases = [
    {
      label: 'DSH R17 #7 truly exhausted when %*, 41, 41*, 4\\t*, 4\\n*, 4\\r*, \\t*, \\n*, \\r* are all null',
      mutate: pkg => {
        pkg.exports['./n/*'] = './mods/*%*.mjs'
        pkg.exports['./n/%*'] = null
        pkg.exports['./n/41'] = null
        pkg.exports['./n/41*'] = null
        pkg.exports['./n/4%*'] = null
        for (const ws of ['\t', '\n', '\r']) {
          pkg.exports[`./n/${ws}*`] = null
          pkg.exports[`./n/4${ws}*`] = null
        }
      },
      extraFiles: [['mods/41A.mjs', "export default 'exhausted'\n"]],
      nodeExports: {
        '.': './index.mjs',
        './n/*': './mods/*%*.mjs',
        './n/%*': null,
        './n/41': null,
        './n/41*': null,
        './n/4%*': null,
        './n/\t*': null,
        './n/\n*': null,
        './n/\r*': null,
        './n/4\t*': null,
        './n/4\n*': null,
        './n/4\r*': null,
      },
      nodeSubpath: 'probe-pkg/n/4\t1',
      expectedNodeErr: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: 'DSH R17 #8 literal mods/$&.mjs shadowed when $*, %*, \\t*, \\n*, \\r* are all null',
      mutate: pkg => {
        pkg.exports['./n/*'] = './mods/*.mjs'
        pkg.exports['./n/$*'] = null
        pkg.exports['./n/%*'] = null
        pkg.exports['./n/\t*'] = null
        pkg.exports['./n/\n*'] = null
        pkg.exports['./n/\r*'] = null
      },
      extraFiles: [['mods/$&.mjs', "export default 'shadowed-dollar'\n"]],
      nodeExports: {
        '.': './index.mjs',
        './n/*': './mods/*.mjs',
        './n/$*': null,
        './n/%*': null,
        './n/\t*': null,
        './n/\n*': null,
        './n/\r*': null,
      },
      nodeSubpath: 'probe-pkg/n/$&',
      expectedNodeErr: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
  ]

  for (const tc of rejectCases) {
    const nodeRes = await probeRealNode24Esm(t, {
      exportsObj: tc.nodeExports,
      subpath: tc.nodeSubpath,
      extraFiles: tc.extraFiles ?? [],
    })
    assert.equal(nodeRes.ok, false, `Node 24.22.2 must fail for ${tc.label}`)
    assert.equal(nodeRes.code, tc.expectedNodeErr)

    assertRejectedAcrossAllVerifiers(t, real4, {
      label: tc.label,
      mutate: tc.mutate,
      extraFiles: tc.extraFiles ?? [],
    })
  }
})

// =============================================================================
// 5. End-to-end pack-line CLI + --check + extracted tarball Node 24.22.2 import()
//    combining OC R14 #7, OC R14 #8, Mode 2 */ & *//, and DSH R17 #7 & #8
// =============================================================================
test('[OC R14 #7-#8 / Mode 2 / DSH R17 #7-#8] end-to-end pack-line CLI, --check, and extracted tarball Node 24.22.2 import() agree across all combined export forms', async t => {
  const pkgCopy = mkTmpDir(t, 'opencode-r14-cli-pkg-')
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

  fs.mkdirSync(path.join(pkgCopy, 'mods'), { recursive: true })
  fs.writeFileSync(path.join(pkgCopy, 'mods', '41A.mjs'), "export default 'cli-41A'\n")
  fs.writeFileSync(path.join(pkgCopy, 'mods', '$&.mjs'), "export default 'cli-dollar-amp'\n")

  const cloned = structuredClone(manifest)
  cloned.files.push('mods')
  Object.assign(cloned.exports, {
    // OC R14 #7
    './r7/*': './adapter/arti%**acts.mjs',
    './r7/66*': null,
    // OC R14 #8
    './r8/*': './index.mj*',
    './r8/%*': null,
    './r8/s': null,
    './r8/s?': null,
    './r8/s?*': null,
    './r8/s#': null,
    './r8/s#*': null,
    // Mode 2 trailing / and //
    './m2a/*': './compat/*/',
    './m2b/*': './compat/*//unused.mjs',
    // DSH R17 #7
    './d7/*': './mods/*%*.mjs',
    './d7/%*': null,
    './d7/4%*': null,
    './d7/41A*': null,
    './d7/41%*': null,
    // DSH R17 #8
    './d8/*': './mods/*.mjs',
  })
  fs.writeFileSync(path.join(pkgCopy, 'package.json'), JSON.stringify(cloned, null, 2) + '\n', 'utf8')

  const out = mkTmpDir(t, 'opencode-r14-cli-out-')
  const cli = path.join(pkgCopy, 'scripts', 'pack-line.mjs')

  const packOut = execFileSync(process.execPath, [cli, '--slots', '4', '--out', out], {
    cwd: pkgCopy,
    encoding: 'utf8',
  })
  assert.match(packOut, /Validated slot 4\b/)

  const snap = readPublishedPack(out, { verify: true })
  assert.equal(snap.verified, true)

  const checkOut = execFileSync(process.execPath, [cli, '--slots', '4', '--out', out, '--check'], {
    cwd: pkgCopy,
    encoding: 'utf8',
  })
  assert.match(checkOut, /Validated slot 4\b/)

  // Extract published tarball and load EVERY combined subpath via real Node 24.22.2 ESM
  const extractBase = mkTmpDir(t, 'opencode-r14-cli-node24-')
  const rawExtract = path.join(extractBase, 'raw')
  fs.mkdirSync(rawExtract)
  execFileSync('tar', ['-xzf', path.join(out, slotArchiveName(4)), '-C', rawExtract])
  const pkgDir = path.join(extractBase, 'node_modules', manifest.name)
  fs.mkdirSync(path.dirname(pkgDir), { recursive: true })
  fs.renameSync(path.join(rawExtract, 'package'), pkgDir)
  fs.symlinkSync(path.join(rootDir, 'node_modules'), path.join(pkgDir, 'node_modules'), 'junction')

  for (const [label, spec, expected] of [
    ['OC R14 #7 ./r7/6', `${manifest.name}/r7/6`, 'object'],
    ['OC R14 #8 ./r8/s ', `${manifest.name}/r8/s `, 'object'],
    ['Mode 2 ./m2a/opencode-shims.mjs?1', `${manifest.name}/m2a/opencode-shims.mjs?1`, 'object'],
    ['Mode 2 ./m2b/opencode-shims.mjs?1', `${manifest.name}/m2b/opencode-shims.mjs?1`, 'object'],
    ['DSH R17 #7 ./d7/41', `${manifest.name}/d7/41`, 'cli-41A'],
    ['DSH R17 #8 ./d8/$&', `${manifest.name}/d8/$&`, 'cli-dollar-amp'],
  ]) {
    const runner = path.join(extractBase, `run-${label.replace(/[^a-z0-9]/gi, '_')}.mjs`)
    if (expected === 'object') {
      fs.writeFileSync(runner, `import * as mod from ${JSON.stringify(spec)}\nexport default typeof mod\n`)
    } else {
      fs.writeFileSync(runner, `import val from ${JSON.stringify(spec)}\nexport default val\n`)
    }
    const loaded = await import(pathToFileURL(runner).href)
    assert.equal(loaded.default, expected, `Node 24.22.2 must load ${label} (${spec})`)
  }
})
