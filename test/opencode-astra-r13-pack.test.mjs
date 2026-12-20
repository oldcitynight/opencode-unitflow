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
  const out = mkTmpDir(t, `opencode-r13-slot-${slot}-`)
  const res = packLines([slot], { out })
  const file = slotArchiveName(slot)
  const bytes = fs.readFileSync(path.join(out, file))
  const receipt = res.admitted[0]
  const members = unpackTarMembers(bytes)

  const extractBase = mkTmpDir(t, `opencode-r13-extract-${slot}-`)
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
  const dir = mkTmpDir(t, `opencode-r13-unpacked-${real.receipt.slot}-`)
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

  const outPub = mkTmpDir(t, 'opencode-r13-pub-reject-')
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

  const outRead = mkTmpDir(t, 'opencode-r13-read-reject-')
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
  const out = mkTmpDir(t, 'opencode-r13-accept-')
  publishPackArtifacts(out, { archives: [{ file: real.file, bytes }], admitted: [real.receipt] })
  const snap = readPublishedPack(out, { verify: true })
  assert.equal(snap.verified, true, `${label}: expected verified snapshot`)
  assert.equal(snap.sums[real.file], sha256(bytes), `${label}: expected matching archive sha256`)
  return declared
}

let probeCounter = 0
async function probeRealNode24Esm(t, {
  pkgOverrides,
  exportsObj,
  subpath = 'probe-pkg',
  extraFiles = [],
  importAttributes = '',
}) {
  const base = mkTmpDir(t, `opencode-r13-node24-${++probeCounter}-`)
  const pkgDir = path.join(base, 'node_modules', 'probe-pkg')
  fs.mkdirSync(path.join(pkgDir, 'adapter'), { recursive: true })
  fs.mkdirSync(path.join(pkgDir, 'compat'), { recursive: true })
  fs.mkdirSync(path.join(pkgDir, 'platform'), { recursive: true })
  fs.writeFileSync(path.join(pkgDir, 'server.mjs'), "export default 'server'\n")
  fs.writeFileSync(path.join(pkgDir, 'index.mjs'), "export default 'index'\n")
  fs.writeFileSync(path.join(pkgDir, 'tui.mjs'), "export default 'tui'\n")
  fs.writeFileSync(path.join(pkgDir, 'README.md'), '# probe-pkg\n')
  fs.writeFileSync(path.join(pkgDir, 'adapter', 'opencode-host.mjs'), "export default 'host'\n")
  fs.writeFileSync(path.join(pkgDir, 'adapter', 'artifacts.mjs'), "export default 'artifacts'\n")
  fs.writeFileSync(path.join(pkgDir, 'adapter', 'session-adapter.mjs'), "export default 'session-adapter'\n")
  fs.writeFileSync(path.join(pkgDir, 'compat', 'opencode-shims.mjs'), "export default 'shims'\n")
  fs.writeFileSync(path.join(pkgDir, 'compat', 'lines.json'), '{"slot":9}\n')
  fs.writeFileSync(path.join(pkgDir, 'platform', 'evidence.mjs'), "export default 'evidence'\n")
  for (const [rel, content] of extraFiles) {
    const full = path.join(pkgDir, ...rel.split('/'))
    fs.mkdirSync(path.dirname(full), { recursive: true })
    fs.writeFileSync(full, content)
  }
  const pkgJson = {
    name: 'probe-pkg',
    version: '1.0.0',
    type: 'module',
    ...(exportsObj !== undefined ? { exports: exportsObj } : {}),
    ...(pkgOverrides ?? {}),
  }
  fs.writeFileSync(path.join(pkgDir, 'package.json'), JSON.stringify(pkgJson, null, 2) + '\n')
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
// 1. [OC R13 #9 / Pi R16 #9] Exact unbounded wildcard reachability:
//    partial encodings (%74%65r), per-byte mixed-case UTF-8 (%C3%a9, %c3%A9,
//    %c2%aB), unbounded long-path avoidance (>16 chars), infinite query-escape
//    suffixes, and deterministic prefix/suffix/exact blocker avoidance
// =============================================================================
test('[OC R13 #9 / Pi R16 #9] exact unbounded wildcard reachability handles arbitrary partial encodings, per-byte mixed-case UTF-8, >16-char paths, and unbounded query suffixes with Node 24.22.2 parity', async t => {
  const real9 = buildRealSlotArchive(t, 9)

  // Long 24-character filename torture case (exceeds legacy 16-char search cap)
  // Block raw 'a' at positions 0..22 and block all-24-%61 (and all ?/# tails for all-24-%61)
  // leaving ONLY (%61)^23 + 'a' reachable in Mode A (out of 2^24 = 16M spellings!).
  const longStem = 'a'.repeat(24)
  const longBlockers = {}
  for (let i = 0; i < 23; i++) {
    longBlockers[`./long/${'%61'.repeat(i)}a*`] = null
  }
  longBlockers[`./long/${'%61'.repeat(24)}`] = null
  longBlockers[`./long/${'%61'.repeat(24)}*`] = null
  const survivingLongSpelling = `${'%61'.repeat(23)}a`

  // Many query blockers (?0..?9, ?a, ?b, suffix *c) leaving ?d reachable
  const manyQueryBlockers = { './n/main.js?': null, './n/main.js#': null, './n/main.js#*': null, './n/*c': null }
  for (const ch of '0123456789ab') {
    manyQueryBlockers[`./n/main.js?${ch}`] = null
    manyQueryBlockers[`./n/main.js?${ch}*`] = null
  }

  const acceptCases = [
    {
      label: 'exact OC R13 #9 counterexample: ./r/* -> ./adap*/opencode-host.mjs with t*, %74e*, %74%65%72 blocked leaves ./r/%74%65r reachable',
      mutate: pkg => {
        pkg.exports['./r/*'] = './adap*/opencode-host.mjs'
        pkg.exports['./r/t*'] = null
        pkg.exports['./r/%74e*'] = null
        pkg.exports['./r/%74%65%72'] = null
        pkg.exports['./r/%74%65%72*'] = null
      },
      nodeExports: {
        '.': './index.mjs',
        './r/*': './adap*/opencode-host.mjs',
        './r/t*': null,
        './r/%74e*': null,
        './r/%74%65%72': null,
        './r/%74%65%72*': null,
      },
      nodeSubpath: 'probe-pkg/r/%74%65r',
      expectedNodeValue: 'host',
    },
    {
      label: 'Pi R16 #9 per-byte UTF-8 mixed-case %C3%a9 (blocking literal café, %c3%a9, %C3%A9, %c3%A9, and other encodings of caf)',
      mutate: pkg => {
        pkg.exports['./u/*'] = './mods/*.mjs'
        pkg.exports['./u/%*'] = null
        pkg.exports['./u/c%*'] = null
        pkg.exports['./u/ca%*'] = null
        pkg.exports['./u/café'] = null
        pkg.exports['./u/café*'] = null
        pkg.exports['./u/caf%c3%a9'] = null
        pkg.exports['./u/caf%c3%a9*'] = null
        pkg.exports['./u/caf%C3%A9'] = null
        pkg.exports['./u/caf%C3%A9*'] = null
        pkg.exports['./u/caf%c3%A9'] = null
        pkg.exports['./u/caf%c3%A9*'] = null
      },
      extraFiles: [['mods/café.mjs', "export default 'cafe-utf8'\n"]],
      nodeExports: {
        '.': './index.mjs',
        './u/*': './mods/*.mjs',
        './u/%*': null,
        './u/c%*': null,
        './u/ca%*': null,
        './u/café': null,
        './u/café*': null,
        './u/caf%c3%a9': null,
        './u/caf%c3%a9*': null,
        './u/caf%C3%A9': null,
        './u/caf%C3%A9*': null,
        './u/caf%c3%A9': null,
        './u/caf%c3%A9*': null,
      },
      nodeSubpath: 'probe-pkg/u/caf%C3%a9',
      expectedNodeValue: 'cafe-utf8',
    },
    {
      label: 'Pi R16 #9 per-byte UTF-8 mixed-case %c3%A9 (blocking %C3%a9 instead)',
      mutate: pkg => {
        pkg.exports['./u/*'] = './mods/*.mjs'
        pkg.exports['./u/%*'] = null
        pkg.exports['./u/c%*'] = null
        pkg.exports['./u/ca%*'] = null
        pkg.exports['./u/café'] = null
        pkg.exports['./u/café*'] = null
        pkg.exports['./u/caf%c3%a9'] = null
        pkg.exports['./u/caf%c3%a9*'] = null
        pkg.exports['./u/caf%C3%A9'] = null
        pkg.exports['./u/caf%C3%A9*'] = null
        pkg.exports['./u/caf%C3%a9'] = null
        pkg.exports['./u/caf%C3%a9*'] = null
      },
      extraFiles: [['mods/café.mjs', "export default 'cafe-utf8-2'\n"]],
      nodeExports: {
        '.': './index.mjs',
        './u/*': './mods/*.mjs',
        './u/%*': null,
        './u/c%*': null,
        './u/ca%*': null,
        './u/café': null,
        './u/café*': null,
        './u/caf%c3%a9': null,
        './u/caf%c3%a9*': null,
        './u/caf%C3%A9': null,
        './u/caf%C3%A9*': null,
        './u/caf%C3%a9': null,
        './u/caf%C3%a9*': null,
      },
      nodeSubpath: 'probe-pkg/u/caf%c3%A9',
      expectedNodeValue: 'cafe-utf8-2',
    },
    {
      label: 'Pi R16 #9 per-nibble mixed-case single byte %aB for U+00AB (blocking literal, %c2%ab, %C2%AB, %c2%AB, %C2%ab, %C2%aB, %C2%Ab, %c2%Ab)',
      mutate: pkg => {
        pkg.exports['./u/*'] = './mods/*.mjs'
        pkg.exports['./u/\u00ab'] = null
        pkg.exports['./u/\u00ab*'] = null
        pkg.exports['./u/%C2*'] = null
        pkg.exports['./u/%c2%ab'] = null
        pkg.exports['./u/%c2%ab*'] = null
        pkg.exports['./u/%c2%AB'] = null
        pkg.exports['./u/%c2%AB*'] = null
        pkg.exports['./u/%c2%Ab'] = null
        pkg.exports['./u/%c2%Ab*'] = null
      },
      extraFiles: [['mods/\u00ab.mjs', "export default 'guillemet'\n"]],
      nodeExports: {
        '.': './index.mjs',
        './u/*': './mods/*.mjs',
        './u/\u00ab': null,
        './u/\u00ab*': null,
        './u/%C2*': null,
        './u/%c2%ab': null,
        './u/%c2%ab*': null,
        './u/%c2%AB': null,
        './u/%c2%AB*': null,
        './u/%c2%Ab': null,
        './u/%c2%Ab*': null,
      },
      nodeSubpath: 'probe-pkg/u/%c2%aB',
      expectedNodeValue: 'guillemet',
    },
    {
      label: 'Pi R16 #9 unbounded 24-char path (>16-char legacy cap) with 23 prefix blockers + all-encoded blocker leaves sole surviving spelling (%61)^23 + a',
      mutate: pkg => {
        pkg.exports['./long/*'] = './long/*.mjs'
        Object.assign(pkg.exports, longBlockers)
      },
      extraFiles: [[`long/${longStem}.mjs`, "export default 'long-24'\n"]],
      nodeExports: {
        '.': './index.mjs',
        './long/*': './long/*.mjs',
        ...longBlockers,
      },
      nodeSubpath: `probe-pkg/long/${survivingLongSpelling}`,
      expectedNodeValue: 'long-24',
    },
    {
      label: 'Pi R16 #9 infinite query-escape suffixes avoiding ?0..?9, ?a, ?b, #*, and suffix *c',
      mutate: pkg => {
        pkg.exports['./n/*'] = './mods/*.mjs'
        pkg.exports['./n/%*'] = null
        pkg.exports['./n/m%*'] = null
        pkg.exports['./n/ma%*'] = null
        pkg.exports['./n/mai%*'] = null
        pkg.exports['./n/main%*'] = null
        pkg.exports['./n/main.%*'] = null
        pkg.exports['./n/main.j%*'] = null
        Object.assign(pkg.exports, manyQueryBlockers)
      },
      extraFiles: [['mods/main.js', "export default 'main-js-query'\n"]],
      nodeExports: {
        '.': './index.mjs',
        './n/*': './mods/*.mjs',
        ...manyQueryBlockers,
      },
      nodeSubpath: 'probe-pkg/n/main.js?d',
      expectedNodeValue: 'main-js-query',
    },
    {
      label: 'short-overlap key-suffix blocker ./r/a.m* on ./r/*.mjs bypassed via ./r/%61.mjs',
      mutate: pkg => {
        pkg.exports['./r/*.mjs'] = './mods/*.mjs'
        pkg.exports['./r/a.m*'] = null
      },
      extraFiles: [['mods/a.mjs', "export default 'short-overlap'\n"]],
      nodeExports: {
        '.': './index.mjs',
        './r/*.mjs': './mods/*.mjs',
        './r/a.m*': null,
      },
      nodeSubpath: 'probe-pkg/r/%61.mjs',
      expectedNodeValue: 'short-overlap',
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

    assertAcceptedAcrossAllVerifiers(t, real9, {
      label: tc.label,
      mutate: tc.mutate,
      extraFiles: tc.extraFiles ?? [],
    })
  }

  // Helper: block ASCII tab/LF/CR insertions at a given set of prefixes
  const addTabCrLfBlockers = (obj, base, prefixes) => {
    for (const p of prefixes) {
      for (const ws of ['\t', '\n', '\r']) {
        obj[`${base}${p}${ws}*`] = null
      }
    }
    return obj
  }

  // Negative controls: truly exhausted across ALL raw, partial, mixed-case, tab/LF/CR, and query spellings
  const cafeTabPrefixes = [
    '', 'c', 'ca', 'caf',
    'caf%', 'caf%c', 'caf%C', 'caf%c3', 'caf%C3',
    'caf%c3%', 'caf%C3%',
    'caf%c3%a', 'caf%c3%A', 'caf%C3%a', 'caf%C3%A',
  ]
  const cafeExhaustBlockers = addTabCrLfBlockers({
    './u/%*': null,
    './u/c%*': null,
    './u/ca%*': null,
    './u/café': null,
    './u/café*': null,
    './u/caf%c3%a9': null,
    './u/caf%c3%a9*': null,
    './u/caf%C3%A9': null,
    './u/caf%C3%A9*': null,
    './u/caf%C3%a9': null,
    './u/caf%C3%a9*': null,
    './u/caf%c3%A9': null,
    './u/caf%c3%A9*': null,
  }, './u/', cafeTabPrefixes)
  const rShadowBlockers = addTabCrLfBlockers({
    './r/t*': null,
    './r/%74*': null,
  }, './r/', ['', '%', '%7'])
  const longExhaustBlockers = addTabCrLfBlockers({
    './long/a*': null,
    './long/%*': null,
  }, './long/', [''])

  const rejectCases = [
    {
      label: 'OC R13 #9 truly shadowed when t*, %74*, and tab/LF/CR seam prefixes are all null',
      mutate: pkg => {
        pkg.exports['./r/*'] = './adap*/opencode-host.mjs'
        Object.assign(pkg.exports, rShadowBlockers)
      },
      nodeExports: {
        '.': './index.mjs',
        './r/*': './adap*/opencode-host.mjs',
        ...rShadowBlockers,
      },
      nodeSubpath: 'probe-pkg/r/%\t74er',
      expectedNodeErr: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: 'Pi R16 #9 24-char path truly exhausted when a*, %*, and tab/LF/CR prefixes are all blocked',
      mutate: pkg => {
        pkg.exports['./long/*'] = './long/*.mjs'
        Object.assign(pkg.exports, longExhaustBlockers)
      },
      extraFiles: [[`long/${longStem}.mjs`, "export default 'long-24'\n"]],
      nodeExports: {
        '.': './index.mjs',
        './long/*': './long/*.mjs',
        ...longExhaustBlockers,
      },
      nodeSubpath: `probe-pkg/long/\t${survivingLongSpelling}`,
      expectedNodeErr: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: 'Pi R16 #9 UTF-8 café truly exhausted across ALL 4 %c3/%C3 × %a9/%A9 + literal + c-prefix + tab/LF/CR seam variants',
      mutate: pkg => {
        pkg.exports['./u/*'] = './mods/*.mjs'
        Object.assign(pkg.exports, cafeExhaustBlockers)
      },
      extraFiles: [['mods/café.mjs', "export default 'cafe'\n"]],
      nodeExports: {
        '.': './index.mjs',
        './u/*': './mods/*.mjs',
        ...cafeExhaustBlockers,
      },
      nodeSubpath: 'probe-pkg/u/caf%C3%a\t9',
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

    assertRejectedAcrossAllVerifiers(t, real9, {
      label: tc.label,
      mutate: tc.mutate,
      extraFiles: tc.extraFiles ?? [],
    })
  }
})

// =============================================================================
// 2. [Pi R16 #10] Post-substitution percent-decoding across '*' boundaries
// =============================================================================
test('[Pi R16 #10] post-substitution percent-decoding across "*" boundaries (item-%*.mjs, %3*, %*1, multi-byte UTF-8 seams, repeated-*) matches Node 24.22.2', async t => {
  const real9 = buildRealSlotArchive(t, 9)

  const acceptCases = [
    {
      label: 'exact Pi R16 #10 counterexample: "./n/*": "./mods/item-%*.mjs" -> ./n/31 resolves mods/item-1.mjs',
      mutate: pkg => { pkg.exports['./n/*'] = './mods/item-%*.mjs' },
      extraFiles: [['mods/item-1.mjs', "export default 'item-1'\n"]],
      nodeExports: { '.': './index.mjs', './n/*': './mods/item-%*.mjs' },
      nodeSubpath: 'probe-pkg/n/31',
      expectedNodeValue: 'item-1',
    },
    {
      label: 'half-byte %<hex>* seam: "./n/*": "./mods/item-%3*.mjs" -> ./n/1 resolves mods/item-1.mjs',
      mutate: pkg => { pkg.exports['./n/*'] = './mods/item-%3*.mjs' },
      extraFiles: [['mods/item-1.mjs', "export default 'item-1-half'\n"]],
      nodeExports: { '.': './index.mjs', './n/*': './mods/item-%3*.mjs' },
      nodeSubpath: 'probe-pkg/n/1',
      expectedNodeValue: 'item-1-half',
    },
    {
      label: 'split byte across both sides of *: "./n/*": "./mods/item-%*1.mjs" -> ./n/3 resolves mods/item-1.mjs',
      mutate: pkg => { pkg.exports['./n/*'] = './mods/item-%*1.mjs' },
      extraFiles: [['mods/item-1.mjs', "export default 'item-1-split'\n"]],
      nodeExports: { '.': './index.mjs', './n/*': './mods/item-%*1.mjs' },
      nodeSubpath: 'probe-pkg/n/3',
      expectedNodeValue: 'item-1-split',
    },
    {
      label: 'multi-byte UTF-8 %c3%* seam: "./n/*": "./mods/caf%c3%*.mjs" -> ./n/a9 resolves mods/café.mjs',
      mutate: pkg => { pkg.exports['./n/*'] = './mods/caf%c3%*.mjs' },
      extraFiles: [['mods/café.mjs', "export default 'cafe-seam1'\n"]],
      nodeExports: { '.': './index.mjs', './n/*': './mods/caf%c3%*.mjs' },
      nodeSubpath: 'probe-pkg/n/a9',
      expectedNodeValue: 'cafe-seam1',
    },
    {
      label: 'multi-byte UTF-8 %c3* seam: "./n/*": "./mods/caf%c3*.mjs" -> ./n/%a9 resolves mods/café.mjs',
      mutate: pkg => { pkg.exports['./n/*'] = './mods/caf%c3*.mjs' },
      extraFiles: [['mods/café.mjs', "export default 'cafe-seam2'\n"]],
      nodeExports: { '.': './index.mjs', './n/*': './mods/caf%c3*.mjs' },
      nodeSubpath: 'probe-pkg/n/%a9',
      expectedNodeValue: 'cafe-seam2',
    },
    {
      label: 'multi-byte UTF-8 %* seam: "./n/*": "./mods/caf%*.mjs" -> ./n/c3%a9 resolves mods/café.mjs',
      mutate: pkg => { pkg.exports['./n/*'] = './mods/caf%*.mjs' },
      extraFiles: [['mods/café.mjs', "export default 'cafe-seam3'\n"]],
      nodeExports: { '.': './index.mjs', './n/*': './mods/caf%*.mjs' },
      nodeSubpath: 'probe-pkg/n/c3%a9',
      expectedNodeValue: 'cafe-seam3',
    },
    {
      label: 'trailing UTF-8 continuation *%a9 seam: "./n/*": "./mods/*%a9.mjs" -> ./n/caf%c3 resolves mods/café.mjs',
      mutate: pkg => { pkg.exports['./n/*'] = './mods/*%a9.mjs' },
      extraFiles: [['mods/café.mjs', "export default 'cafe-seam4'\n"]],
      nodeExports: { '.': './index.mjs', './n/*': './mods/*%a9.mjs' },
      nodeSubpath: 'probe-pkg/n/caf%c3',
      expectedNodeValue: 'cafe-seam4',
    },
    {
      label: 'trailing hex *a9 seam: "./n/*": "./mods/*a9.mjs" -> ./n/caf%c3% resolves mods/café.mjs',
      mutate: pkg => { pkg.exports['./n/*'] = './mods/*a9.mjs' },
      extraFiles: [['mods/café.mjs', "export default 'cafe-seam5'\n"]],
      nodeExports: { '.': './index.mjs', './n/*': './mods/*a9.mjs' },
      nodeSubpath: 'probe-pkg/n/caf%c3%',
      expectedNodeValue: 'cafe-seam5',
    },
    {
      label: 'combined %* + query truncation: "./n/*": "./mods/item-%*.mjs" with mods/item-1.js -> ./n/31.js?1',
      mutate: pkg => { pkg.exports['./n/*'] = './mods/item-%*.mjs' },
      extraFiles: [['mods/item-1.js', "export default 'item-1-js-query'\n"]],
      nodeExports: { '.': './index.mjs', './n/*': './mods/item-%*.mjs' },
      nodeSubpath: 'probe-pkg/n/31.js?1',
      expectedNodeValue: 'item-1-js-query',
    },
    {
      label: 'repeated-* with %* seams: "./n/*": "./a%*/b%*.mjs" -> ./n/31 resolves a1/b1.mjs',
      mutate: pkg => { pkg.exports['./n/*'] = './a%*/b%*.mjs' },
      extraFiles: [['a1/b1.mjs', "export default 'a1-b1'\n"]],
      nodeExports: { '.': './index.mjs', './n/*': './a%*/b%*.mjs' },
      nodeSubpath: 'probe-pkg/n/31',
      expectedNodeValue: 'a1-b1',
    },
    {
      label: 'repeated-* mixed %* and plain *: "./n/*": "./mods/%*-*.mjs" -> ./n/31 resolves mods/1-31.mjs',
      mutate: pkg => { pkg.exports['./n/*'] = './mods/%*-*.mjs' },
      extraFiles: [['mods/1-31.mjs', "export default '1-31'\n"]],
      nodeExports: { '.': './index.mjs', './n/*': './mods/%*-*.mjs' },
      nodeSubpath: 'probe-pkg/n/31',
      expectedNodeValue: '1-31',
    },
    {
      label: 'hex-case avoidance on %* seam: "./n/*": "./mods/item-%*.mjs" with mods/item-m.mjs and ./n/6d + ./n/6d* null resolves via ./n/6D',
      mutate: pkg => {
        pkg.exports['./n/*'] = './mods/item-%*.mjs'
        pkg.exports['./n/6d'] = null
        pkg.exports['./n/6d*'] = null
      },
      extraFiles: [['mods/item-m.mjs', "export default 'item-m-upper'\n"]],
      nodeExports: {
        '.': './index.mjs',
        './n/*': './mods/item-%*.mjs',
        './n/6d': null,
        './n/6d*': null,
      },
      nodeSubpath: 'probe-pkg/n/6D',
      expectedNodeValue: 'item-m-upper',
    },
  ]

  for (const tc of acceptCases) {
    const nodeRes = await probeRealNode24Esm(t, {
      exportsObj: tc.nodeExports,
      subpath: tc.nodeSubpath,
      extraFiles: tc.extraFiles,
    })
    assert.equal(nodeRes.ok, true, `Node 24.22.2 must load ${tc.label} (got ${nodeRes.code}: ${nodeRes.message})`)
    assert.equal(nodeRes.value, tc.expectedNodeValue)

    assertAcceptedAcrossAllVerifiers(t, real9, {
      label: tc.label,
      mutate: tc.mutate,
      extraFiles: tc.extraFiles,
    })
  }

  // Negative cases
  const rejectCases = [
    {
      label: './mods/item-%*.mjs with zero files starting with mods/item-',
      mutate: pkg => { pkg.exports['./n/*'] = './mods/item-%*.mjs' },
      extraFiles: [['mods/other.mjs', 'export default 1\n']],
      nodeExports: { '.': './index.mjs', './n/*': './mods/item-%*.mjs' },
      nodeSubpath: 'probe-pkg/n/31',
      expectedNodeErr: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: './mods/item-%*.mjs with ONLY non-JS mods/item-1.md',
      mutate: pkg => { pkg.exports['./n/*'] = './mods/item-%*.mjs' },
      extraFiles: [['mods/item-1.md', '# md\n']],
      nodeExports: { '.': './index.mjs', './n/*': './mods/item-%*.mjs' },
      nodeSubpath: 'probe-pkg/n/31.md?1',
      expectedNodeErr: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: './mods/item-%%*.mjs (malformed double-percent before *) rejected',
      mutate: pkg => { pkg.exports['./n/*'] = './mods/item-%%*.mjs' },
      extraFiles: [['mods/item-%1.mjs', 'export default 1\n']],
      nodeExports: { '.': './index.mjs', './n/*': './mods/item-%%*.mjs' },
      nodeSubpath: 'probe-pkg/n/31',
    },
    {
      label: './mods/item-%ZZ*.mjs (malformed %ZZ before *) rejected',
      mutate: pkg => { pkg.exports['./n/*'] = './mods/item-%ZZ*.mjs' },
      extraFiles: [['mods/item-%ZZ1.mjs', 'export default 1\n']],
      nodeExports: { '.': './index.mjs', './n/*': './mods/item-%ZZ*.mjs' },
      nodeSubpath: 'probe-pkg/n/1',
    },
    {
      label: './mods/a%/*.mjs (malformed % before slash, not adjacent to *) rejected',
      mutate: pkg => { pkg.exports['./n/*'] = './mods/a%/*.mjs' },
      extraFiles: [['mods/a%/1.mjs', 'export default 1\n']],
      nodeExports: { '.': './index.mjs', './n/*': './mods/a%/*.mjs' },
      nodeSubpath: 'probe-pkg/n/1',
    },
    {
      label: './mods/a%2*.mjs cannot complete %2f encoded slash for mods/a/b.mjs',
      mutate: pkg => { pkg.exports['./n/*'] = './mods/a%2*.mjs' },
      extraFiles: [['mods/a/b.mjs', 'export default 1\n']],
      nodeExports: { '.': './index.mjs', './n/*': './mods/a%2*.mjs' },
      nodeSubpath: 'probe-pkg/n/fb',
      expectedNodeErr: 'ERR_INVALID_MODULE_SPECIFIER',
    },
    {
      label: './mods/item-%*.mjs with mods/item-1.mjs completely shadowed across 31, 31*, and tab/LF/CR seams',
      mutate: pkg => {
        pkg.exports['./n/*'] = './mods/item-%*.mjs'
        pkg.exports['./n/31'] = null
        pkg.exports['./n/31*'] = null
        for (const ws of ['\t', '\n', '\r']) {
          pkg.exports[`./n/${ws}*`] = null
          pkg.exports[`./n/3${ws}*`] = null
        }
      },
      extraFiles: [['mods/item-1.mjs', 'export default 1\n']],
      nodeExports: {
        '.': './index.mjs',
        './n/*': './mods/item-%*.mjs',
        './n/31': null,
        './n/31*': null,
        './n/\t*': null,
        './n/\n*': null,
        './n/\r*': null,
        './n/3\t*': null,
        './n/3\n*': null,
        './n/3\r*': null,
      },
      nodeSubpath: 'probe-pkg/n/3\t1',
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
    if (tc.expectedNodeErr) {
      assert.equal(nodeRes.code, tc.expectedNodeErr)
    }
    assertRejectedAcrossAllVerifiers(t, real9, {
      label: tc.label,
      mutate: tc.mutate,
      extraFiles: tc.extraFiles ?? [],
    })
  }

  // Symlinked sole match under ./mods/item-%*.mjs rejected by verifyUnpackedPackage
  if (process.platform !== 'win32') {
    const { dir, pkg } = makeUnpackedVariant(t, real9, {
      mutate: p => { p.exports['./n/*'] = './mods/item-%*.mjs' },
    })
    fs.mkdirSync(path.join(dir, 'mods'), { recursive: true })
    fs.symlinkSync('../index.mjs', path.join(dir, 'mods', 'item-1.mjs'))
    assert.throws(
      () => verifyUnpackedPackage(dir, pkg, real9.receipt, real9.file),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err.field === 'package.json#exports',
      'verifyUnpackedPackage must reject symlinked mods/item-1.mjs under ./mods/item-%*.mjs',
    )
  }
})

// =============================================================================
// 3. [Pi R16 #10 / DSH R16 #11] Post-substitution URL query/fragment truncation
//    when '*' appears BEFORE '#'/'?' (including F === prefix where rest === '')
// =============================================================================
test('[Pi R16 #10 / DSH R16 #11] post-substitution ?/# truncation reaches any prefix-matching loadable file (including F === prefix ./p/?v=1) with Node 24.22.2 parity', async t => {
  const real9 = buildRealSlotArchive(t, 9)

  const acceptCases = [
    {
      label: 'exact Pi R16 #10 counterexample: "./n/*": "./mods/*.mjs" with mods/main.js -> ./n/main.js?v=2',
      mutate: pkg => { pkg.exports['./n/*'] = './mods/*.mjs' },
      extraFiles: [['mods/main.js', "export default 'main-js'\n"]],
      nodeExports: { '.': './index.mjs', './n/*': './mods/*.mjs' },
      nodeSubpath: 'probe-pkg/n/main.js?v=2',
      expectedNodeValue: 'main-js',
    },
    {
      label: 'exact DSH R16 #11 counterexample: "./p/*": "./index.mjs*" with index.mjs (F === prefix) -> ./p/?v=1',
      mutate: pkg => { pkg.exports['./p/*'] = './index.mjs*' },
      nodeExports: { '.': './index.mjs', './p/*': './index.mjs*' },
      nodeSubpath: 'probe-pkg/p/?v=1',
      expectedNodeValue: 'index',
    },
    {
      label: 'DSH R16 #11 empty query tail "./p/?" when "./p/?*": null and "#*"/"#" blocked',
      mutate: pkg => {
        pkg.exports['./p/*'] = './index.mjs*'
        pkg.exports['./p/?*'] = null
        pkg.exports['./p/#'] = null
        pkg.exports['./p/#*'] = null
      },
      nodeExports: {
        '.': './index.mjs',
        './p/*': './index.mjs*',
        './p/?*': null,
        './p/#': null,
        './p/#*': null,
      },
      nodeSubpath: 'probe-pkg/p/?',
      expectedNodeValue: 'index',
    },
    {
      label: 'DSH R16 #11 fragment fallback "./p/#v=1" when "./p/?" and "./p/?*" are both null',
      mutate: pkg => {
        pkg.exports['./p/*'] = './index.mjs*'
        pkg.exports['./p/?'] = null
        pkg.exports['./p/?*'] = null
      },
      nodeExports: {
        '.': './index.mjs',
        './p/*': './index.mjs*',
        './p/?': null,
        './p/?*': null,
      },
      nodeSubpath: 'probe-pkg/p/#v=1',
      expectedNodeValue: 'index',
    },
    {
      label: 'DSH R16 #11 trailing-space fallback "./p/ " when ?, ?*, #, #* are all null on ./index.mjs*',
      mutate: pkg => {
        pkg.exports['./p/*'] = './index.mjs*'
        pkg.exports['./p/?'] = null
        pkg.exports['./p/?*'] = null
        pkg.exports['./p/#'] = null
        pkg.exports['./p/#*'] = null
        pkg.exports['./p/ *'] = null
      },
      nodeExports: {
        '.': './index.mjs',
        './p/*': './index.mjs*',
        './p/?': null,
        './p/?*': null,
        './p/#': null,
        './p/#*': null,
        './p/ *': null,
      },
      nodeSubpath: 'probe-pkg/p/ ',
      expectedNodeValue: 'index',
    },
    {
      label: 'pattern key with trailer + ?1 truncation: "./n/*.js": "./mods/*.mjs" -> ./n/main.js?v=2.js',
      mutate: pkg => { pkg.exports['./n/*.js'] = './mods/*.mjs' },
      extraFiles: [['mods/main.js', "export default 'trailer-query'\n"]],
      nodeExports: { '.': './index.mjs', './n/*.js': './mods/*.mjs' },
      nodeSubpath: 'probe-pkg/n/main.js?v=2.js',
      expectedNodeValue: 'trailer-query',
    },
    {
      label: 'JSON subpath wildcard with ?1 truncation: "./meta/*.json": "./compat/*.txt" -> ./meta/lines.json?1.json',
      mutate: pkg => { pkg.exports['./meta/*.json'] = './compat/*.txt' },
      nodeExports: { '.': './index.mjs', './meta/*.json': './compat/*.txt' },
      nodeSubpath: 'probe-pkg/meta/lines.json?1.json',
      importAttributes: " with { type: 'json' }",
      expectedNodeValue: { slot: 9 },
    },
    {
      label: 'wildcard with * before #fragment ("./role/*": "./*#v.mjs") reaches index.mjs via ./role/index.mjs',
      mutate: pkg => { pkg.exports['./role/*'] = './*#v.mjs' },
      nodeExports: { '.': './index.mjs', './role/*': './*#v.mjs' },
      nodeSubpath: 'probe-pkg/role/index.mjs',
      expectedNodeValue: 'index',
    },
    {
      label: 'wildcard with .md suffix ("./n/*": "./mods/*.md") when loadable mods/main.mjs exists -> ./n/main.mjs?1',
      mutate: pkg => { pkg.exports['./n/*'] = './mods/*.md' },
      extraFiles: [['mods/main.mjs', "export default 'md-trunc-mjs'\n"]],
      nodeExports: { '.': './index.mjs', './n/*': './mods/*.md' },
      nodeSubpath: 'probe-pkg/n/main.mjs?1',
      expectedNodeValue: 'md-trunc-mjs',
    },
  ]

  for (const tc of acceptCases) {
    const nodeRes = await probeRealNode24Esm(t, {
      exportsObj: tc.nodeExports,
      subpath: tc.nodeSubpath,
      extraFiles: tc.extraFiles ?? [],
      importAttributes: tc.importAttributes ?? '',
    })
    assert.equal(nodeRes.ok, true, `Node 24.22.2 must load ${tc.label} (got ${nodeRes.code}: ${nodeRes.message})`)
    assert.deepEqual(nodeRes.value, tc.expectedNodeValue)

    assertAcceptedAcrossAllVerifiers(t, real9, {
      label: tc.label,
      mutate: tc.mutate,
      extraFiles: tc.extraFiles ?? [],
    })
  }

  // Negative controls
  const allTrailingStripBlockers = {
    './p/?': null,
    './p/?*': null,
    './p/#': null,
    './p/#*': null,
  }
  for (let cp = 0; cp <= 0x20; cp++) {
    const ch = String.fromCharCode(cp)
    allTrailingStripBlockers[`./p/${ch}`] = null
    allTrailingStripBlockers[`./p/${ch}*`] = null
  }
  const rejectCases = [
    {
      label: '"./p/*": "./index.mjs*" completely blocked (?, ?*, #, #*, and all 0x00..0x20 exact & prefix null)',
      mutate: pkg => {
        pkg.exports['./p/*'] = './index.mjs*'
        Object.assign(pkg.exports, allTrailingStripBlockers)
      },
      nodeExports: {
        '.': './index.mjs',
        './p/*': './index.mjs*',
        ...allTrailingStripBlockers,
      },
      nodeSubpath: 'probe-pkg/p/\x01',
      expectedNodeErr: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: '"./p/*": "./missing.mjs*" with zero matching prefix files rejected',
      mutate: pkg => { pkg.exports['./p/*'] = './missing.mjs*' },
      nodeExports: { '.': './index.mjs', './p/*': './missing.mjs*' },
      nodeSubpath: 'probe-pkg/p/?v=1',
      expectedNodeErr: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: '"./n/*": "./mods/*.mjs" with ONLY non-JS mods/readme.md rejected even with ?1',
      mutate: pkg => { pkg.exports['./n/*'] = './mods/*.mjs' },
      extraFiles: [['mods/readme.md', '# md\n']],
      nodeExports: { '.': './index.mjs', './n/*': './mods/*.mjs' },
      nodeSubpath: 'probe-pkg/n/readme.md?1',
      expectedNodeErr: 'ERR_UNKNOWN_FILE_EXTENSION',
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

    assertRejectedAcrossAllVerifiers(t, real9, {
      label: tc.label,
      mutate: tc.mutate,
      extraFiles: tc.extraFiles ?? [],
    })
  }

  // Symlinked sole match mods/main.js under "./n/*": "./mods/*.mjs" rejected by verifyUnpackedPackage
  if (process.platform !== 'win32') {
    const { dir, pkg } = makeUnpackedVariant(t, real9, {
      mutate: p => { p.exports['./n/*'] = './mods/*.mjs' },
    })
    fs.mkdirSync(path.join(dir, 'mods'), { recursive: true })
    fs.symlinkSync('../index.mjs', path.join(dir, 'mods', 'main.js'))
    assert.throws(
      () => verifyUnpackedPackage(dir, pkg, real9.receipt, real9.file),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err.field === 'package.json#exports',
      'verifyUnpackedPackage must reject symlinked mods/main.js reached via ?1 truncation',
    )
  }
})

// =============================================================================
// 4. [DSH R16 #10] Literal '*' in non-pattern export keys
// =============================================================================
test('[DSH R16 #10] non-pattern export keys treat "*" as a literal filename character matching Node 24.22.2 (accept iff literal file exists, reject if absent/symlink/non-JS)', { skip: process.platform === 'win32' ? 'Live Node 24 disk probe creates filenames containing NTFS-illegal * or ? characters' : false }, async t => {
  const real9 = buildRealSlotArchive(t, 9)

  const acceptCases = [
    {
      label: 'exact DSH R16 #10 counterexample: "./fixed": "./session*.mjs" with literal package/session*.mjs',
      mutate: pkg => { pkg.exports['./fixed'] = './session*.mjs' },
      extraFiles: [['session*.mjs', "export default 'literal-star-fixed'\n"]],
      nodeExports: { '.': './index.mjs', './fixed': './session*.mjs' },
      nodeSubpath: 'probe-pkg/fixed',
      expectedNodeValue: 'literal-star-fixed',
    },
    {
      label: 'nested literal "*" directory + file: "./fixed": "./a*b/c*.mjs" with literal package/a*b/c*.mjs',
      mutate: pkg => { pkg.exports['./fixed'] = './a*b/c*.mjs' },
      extraFiles: [['a*b/c*.mjs', "export default 'nested-literal-star'\n"]],
      nodeExports: { '.': './index.mjs', './fixed': './a*b/c*.mjs' },
      nodeSubpath: 'probe-pkg/fixed',
      expectedNodeValue: 'nested-literal-star',
    },
    {
      label: 'literal "*" in non-pattern key with query string & trailing space: "./fixed": "./session*.mjs?v=* "',
      mutate: pkg => { pkg.exports['./fixed'] = './session*.mjs?v=* ' },
      extraFiles: [['session*.mjs', "export default 'literal-star-qsp'\n"]],
      nodeExports: { '.': './index.mjs', './fixed': './session*.mjs?v=* ' },
      nodeSubpath: 'probe-pkg/fixed',
      expectedNodeValue: 'literal-star-qsp',
    },
    {
      label: 'conditional + types branch with literal "*": { types: "./session*.d.ts", import: "./session*.mjs" }',
      mutate: pkg => {
        pkg.exports['./fixed'] = { types: './session*.d.ts', import: './session*.mjs' }
      },
      extraFiles: [
        ['session*.mjs', "export default 'literal-star-cond'\n"],
        ['session*.d.ts', 'export default 1;\n'],
      ],
      nodeExports: { '.': './index.mjs', './fixed': { types: './session*.d.ts', import: './session*.mjs' } },
      nodeSubpath: 'probe-pkg/fixed',
      expectedNodeValue: 'literal-star-cond',
    },
  ]

  for (const tc of acceptCases) {
    const nodeRes = await probeRealNode24Esm(t, {
      exportsObj: tc.nodeExports,
      subpath: tc.nodeSubpath,
      extraFiles: tc.extraFiles,
    })
    assert.equal(nodeRes.ok, true, `Node 24.22.2 must load ${tc.label} (got ${nodeRes.code}: ${nodeRes.message})`)
    assert.equal(nodeRes.value, tc.expectedNodeValue)
    assert.equal(resolveSubpathExport(tc.nodeExports, './fixed'), tc.nodeExports['./fixed'].import ?? tc.nodeExports['./fixed'])

    assertAcceptedAcrossAllVerifiers(t, real9, {
      label: tc.label,
      mutate: tc.mutate,
      extraFiles: tc.extraFiles,
    })
  }

  // Negative cases
  const rejectCases = [
    {
      label: '"./fixed": "./session*.mjs" when literal session*.mjs is absent (only session1.mjs exists)',
      mutate: pkg => { pkg.exports['./fixed'] = './session*.mjs' },
      extraFiles: [['session1.mjs', "export default 'not-literal'\n"]],
      nodeExports: { '.': './index.mjs', './fixed': './session*.mjs' },
      nodeSubpath: 'probe-pkg/fixed',
      expectedNodeErr: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: '"./fixed": "./session*.md" rejected (non-JS extension even when literal session*.md exists)',
      mutate: pkg => { pkg.exports['./fixed'] = './session*.md' },
      extraFiles: [['session*.md', '# md\n']],
      nodeExports: { '.': './index.mjs', './fixed': './session*.md' },
      nodeSubpath: 'probe-pkg/fixed',
      expectedNodeErr: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'package.json#main still rejects "*" even when literal session*.mjs exists',
      mutate: pkg => { pkg.main = './session*.mjs' },
      extraFiles: [['session*.mjs', 'export default 1\n']],
      expectedField: 'package.json#main',
    },
    {
      label: 'package.json#bin still rejects "*" even when literal session*.mjs exists',
      mutate: pkg => { pkg.bin = './session*.mjs' },
      extraFiles: [['session*.mjs', '#!/usr/bin/env node\n']],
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
      assert.equal(nodeRes.ok, false, `Node 24.22.2 must reject ${tc.label}`)
      assert.equal(nodeRes.code, tc.expectedNodeErr)
    }
    assertRejectedAcrossAllVerifiers(t, real9, {
      label: tc.label,
      mutate: tc.mutate,
      extraFiles: tc.extraFiles ?? [],
      expectedField: tc.expectedField ?? 'package.json#exports',
    })
  }

  // Symlinked literal session*.mjs rejected by BOTH verifyUnpackedPackage AND tarball verifier
  if (process.platform !== 'win32') {
    const { dir, pkg } = makeUnpackedVariant(t, real9, {
      mutate: p => { p.exports['./fixed'] = './session*.mjs' },
    })
    fs.symlinkSync('./index.mjs', path.join(dir, 'session*.mjs'))
    assert.throws(
      () => verifyUnpackedPackage(dir, pkg, real9.receipt, real9.file),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err.field === 'package.json#exports',
      'verifyUnpackedPackage must reject symlinked literal session*.mjs',
    )
  }
  {
    const members = mutatePkg(cloneMembers(real9.members), pkg => {
      pkg.exports['./fixed'] = './session*.mjs'
    })
    members.push({ name: 'package/session*.mjs', typeFlag: '2', linkName: './index.mjs', body: Buffer.alloc(0) })
    const bytes = repackTarMembers(members)
    const outPub = mkTmpDir(t, 'opencode-r13-litstar-symlink-')
    assert.throws(
      () => publishPackArtifacts(outPub, { archives: [{ file: real9.file, bytes }], admitted: [real9.receipt] }),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err.field === 'package.json#exports',
      'tarball verifier must reject symlinked literal session*.mjs',
    )
  }
})

// =============================================================================
// 5. [Pi R16 #11] Retain & retry failed .pack-manifest.lock.owner release in
//    readPublishedPack() / publishPackArtifacts()
// =============================================================================
test('[Pi R16 #11] retains and retries failed .pack-manifest.lock.owner release after EIO across wx/flock backends, consecutive EIO, symlink aliases, and read-only transitions', t => {
  const real9 = buildRealSlotArchive(t, 9)
  const real0 = buildRealSlotArchive(t, 0)

  const makeEio = msg => Object.assign(new Error(msg), { code: 'EIO' })

  // Subcase A: wx backend (flock unavailable) — exact stranding repro!
  // Without retaining & draining the failed release, a live same-PID wx sentinel
  // strands Call 2 in PACK_MANIFEST_LOCK_HELD for the entire lock timeout.
  {
    const out = mkTmpDir(t, 'opencode-r13-lease-wx-')
    publishPackArtifacts(out, { archives: [{ file: real9.file, bytes: real9.bytes }], admitted: [real9.receipt] })
    const ownerPath = path.join(out, '.pack-manifest.lock.owner')
    assert.equal(fs.existsSync(ownerPath), false)

    const realExistsSync = fs.existsSync
    const realUnlinkSync = fs.unlinkSync
    let failNextOwnerUnlink = true
    let injectedCount = 0

    const mExists = t.mock.method(fs, 'existsSync', target => {
      if (typeof target === 'string' && target.endsWith('/flock')) return false
      return realExistsSync(target)
    })
    const mUnlink = t.mock.method(fs, 'unlinkSync', target => {
      if (failNextOwnerUnlink && path.resolve(String(target)) === path.resolve(ownerPath)) {
        failNextOwnerUnlink = false
        injectedCount++
        throw makeEio('injected one-shot EIO unlinking .pack-manifest.lock.owner (wx)')
      }
      return realUnlinkSync(target)
    })

    try {
      assert.throws(
        () => readPublishedPack(out, { verify: true }),
        err => err?.code === 'EIO',
        'Call 1 must propagate EIO when releasing .pack-manifest.lock.owner',
      )
      assert.equal(injectedCount, 1)
      assert.equal(realExistsSync(ownerPath), true, 'stranded .pack-manifest.lock.owner must remain on disk after release EIO')

      // Call 2 under wx backend MUST drain the retained lease and succeed immediately!
      const startedAt = Date.now()
      const snap = readPublishedPack(out, { verify: true })
      const elapsedMs = Date.now() - startedAt
      assert.equal(snap.verified, true)
      assert.equal(snap.sums[real9.file], sha256(real9.bytes))
      assert.ok(elapsedMs < 5000, `Call 2 should drain pending lease immediately (took ${elapsedMs}ms)`)
      assert.equal(realExistsSync(ownerPath), false, '.pack-manifest.lock.owner must be cleaned after Call 2')
    } finally {
      mUnlink.mock.restore()
      mExists.mock.restore()
    }
  }

  // Subcase B: Consecutive 2-shot EIO (Call 1 release EIO + Call 2 drain EIO) -> Call 3 recovers cleanly
  {
    const out = mkTmpDir(t, 'opencode-r13-lease-2eio-')
    publishPackArtifacts(out, { archives: [{ file: real9.file, bytes: real9.bytes }], admitted: [real9.receipt] })
    const ownerPath = path.join(out, '.pack-manifest.lock.owner')

    const realUnlinkSync = fs.unlinkSync
    let remainingEio = 2
    const mUnlink = t.mock.method(fs, 'unlinkSync', target => {
      if (remainingEio > 0 && path.resolve(String(target)) === path.resolve(ownerPath)) {
        remainingEio--
        throw makeEio(`injected EIO #${2 - remainingEio}`)
      }
      return realUnlinkSync(target)
    })

    try {
      assert.throws(() => readPublishedPack(out, { verify: true }), err => err?.code === 'EIO')
      assert.equal(fs.existsSync(ownerPath), true)
      assert.throws(() => readPublishedPack(out, { verify: true }), err => err?.code === 'EIO')
      assert.equal(fs.existsSync(ownerPath), true, 'failed drain must keep lease retained and sentinel untouched')

      const snap = readPublishedPack(out, { verify: true })
      assert.equal(snap.verified, true)
      assert.equal(fs.existsSync(ownerPath), false)
    } finally {
      mUnlink.mock.restore()
    }
  }

  // Subcase C: Cross-operation & symlink-alias drain (publish EIO -> read via symlink; read EIO -> publish)
  if (process.platform !== 'win32') {
    const base = mkTmpDir(t, 'opencode-r13-lease-cross-')
    const out = path.join(base, 'real-dist')
    const outAlias = path.join(base, 'alias-dist')
    fs.mkdirSync(out, { recursive: true })
    fs.symlinkSync(out, outAlias)
    const ownerPath = path.join(out, '.pack-manifest.lock.owner')

    const realExistsSync = fs.existsSync
    const realUnlinkSync = fs.unlinkSync
    let failNextOwnerUnlink = true

    const mExists = t.mock.method(fs, 'existsSync', target => {
      if (typeof target === 'string' && target.endsWith('/flock')) return false
      return realExistsSync(target)
    })
    const mUnlink = t.mock.method(fs, 'unlinkSync', target => {
      if (failNextOwnerUnlink && path.resolve(String(target)) === path.resolve(ownerPath)) {
        failNextOwnerUnlink = false
        throw makeEio('injected one-shot EIO on publish release')
      }
      return realUnlinkSync(target)
    })

    try {
      // 1. publishPackArtifacts hits EIO in release()
      assert.throws(
        () => publishPackArtifacts(out, { archives: [{ file: real9.file, bytes: real9.bytes }], admitted: [real9.receipt] }),
        err => err?.code === 'EIO',
      )
      assert.equal(realExistsSync(ownerPath), true)

      // 2. readPublishedPack via symlink alias drains retained lease via canonical realpath key!
      const snap = readPublishedPack(outAlias, { verify: true })
      assert.equal(snap.verified, true)
      assert.equal(snap.sums[real9.file], sha256(real9.bytes))
      assert.equal(realExistsSync(ownerPath), false)

      // 3. readPublishedPack hits EIO in release() -> next publishPackArtifacts drains it and publishes slot 0!
      failNextOwnerUnlink = true
      assert.throws(() => readPublishedPack(out, { verify: true }), err => err?.code === 'EIO')
      assert.equal(realExistsSync(ownerPath), true)

      const pub2 = publishPackArtifacts(out, { archives: [{ file: real0.file, bytes: real0.bytes }], admitted: [real0.receipt] })
      assert.equal(pub2.admitted.length, 2)
      assert.equal(realExistsSync(ownerPath), false)
    } finally {
      mUnlink.mock.restore()
      mExists.mock.restore()
    }
  }

  // Subcase D: Temporary read-only dir after release EIO fails closed with PACK_LOCK_BUSY,
  // retains lease, and drains cleanly once writable again
  if (process.platform !== 'win32' && typeof process.geteuid === 'function' && process.geteuid() !== 0) {
    const out = mkTmpDir(t, 'opencode-r13-lease-ro-')
    publishPackArtifacts(out, { archives: [{ file: real9.file, bytes: real9.bytes }], admitted: [real9.receipt] })
    const ownerPath = path.join(out, '.pack-manifest.lock.owner')

    const realExistsSync = fs.existsSync
    const realUnlinkSync = fs.unlinkSync
    let failNextOwnerUnlink = true
    const mExists = t.mock.method(fs, 'existsSync', target => {
      if (typeof target === 'string' && target.endsWith('/flock')) return false
      return realExistsSync(target)
    })
    const mUnlink = t.mock.method(fs, 'unlinkSync', target => {
      if (failNextOwnerUnlink && path.resolve(String(target)) === path.resolve(ownerPath)) {
        failNextOwnerUnlink = false
        throw makeEio('injected one-shot EIO before read-only chmod')
      }
      return realUnlinkSync(target)
    })

    try {
      assert.throws(() => readPublishedPack(out, { verify: true }), err => err?.code === 'EIO')
      assert.equal(realExistsSync(ownerPath), true)

      fs.chmodSync(out, 0o555)
      try {
        assert.throws(
          () => readPublishedPack(out, { verify: true }),
          err => err?.code === 'PACK_LOCK_BUSY',
          'read-only dir with stranded .owner must fail closed with PACK_LOCK_BUSY',
        )
      } finally {
        fs.chmodSync(out, 0o755)
      }

      const snap = readPublishedPack(out, { verify: true })
      assert.equal(snap.verified, true)
      assert.equal(realExistsSync(ownerPath), false, 'retained lease must drain cleanly once dir is writable again')
    } finally {
      mUnlink.mock.restore()
      mExists.mock.restore()
    }
  }
})

// =============================================================================
// 6. End-to-end CLI pack-line.mjs + --check + extracted tarball Node 24.22.2
//    import() combining ALL R13/R16 export parity features together
// =============================================================================
test('[OC R13 #9 / Pi R16 #9-#10 / DSH R16 #10-#11] end-to-end pack-line CLI, --check, and extracted tarball Node 24.22.2 import() agree across all combined export forms', async t => {
  const pkgCopy = mkTmpDir(t, 'opencode-r13-cli-pkg-')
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
  fs.writeFileSync(path.join(pkgCopy, 'mods', 'item-1.mjs'), "export default 'cli-item-1'\n")
  fs.writeFileSync(path.join(pkgCopy, 'mods', 'main.js'), "export default 'cli-main-js'\n")
  fs.writeFileSync(path.join(pkgCopy, 'mods', 'café.mjs'), "export default 'cli-cafe'\n")

  const cloned = structuredClone(manifest)
  cloned.files.push('mods')
  Object.assign(cloned.exports, {
    './r/*': './adap*/opencode-host.mjs',
    './r/t*': null,
    './r/%74e*': null,
    './r/%74%65%72': null,
    './r/%74%65%72*': null,
    './u/*': './mods/*.mjs',
    './u/%*': null,
    './u/c%*': null,
    './u/ca%*': null,
    './u/café': null,
    './u/café*': null,
    './u/caf%c3%a9': null,
    './u/caf%c3%a9*': null,
    './u/caf%C3%A9': null,
    './u/caf%C3%A9*': null,
    './u/caf%c3%A9': null,
    './u/caf%c3%A9*': null,
    './item/*': './mods/item-%*.mjs',
    './q/*': './mods/*.mjs',
    './p/*': './index.mjs*',
  })
  fs.writeFileSync(path.join(pkgCopy, 'package.json'), JSON.stringify(cloned, null, 2) + '\n', 'utf8')

  const out = mkTmpDir(t, 'opencode-r13-cli-out-')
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

  // Extract published tarball and load EVERY combined subpath via real Node 24.22.2 ESM
  const extractBase = mkTmpDir(t, 'opencode-r13-cli-node24-')
  const rawExtract = path.join(extractBase, 'raw')
  fs.mkdirSync(rawExtract)
  execFileSync('tar', ['-xzf', path.join(out, slotArchiveName(9)), '-C', rawExtract])
  const pkgDir = path.join(extractBase, 'node_modules', manifest.name)
  fs.mkdirSync(path.dirname(pkgDir), { recursive: true })
  fs.renameSync(path.join(rawExtract, 'package'), pkgDir)
  fs.symlinkSync(path.join(rootDir, 'node_modules'), path.join(pkgDir, 'node_modules'), 'junction')

  for (const [label, spec, expected] of [
    ['OC R13 #9 partial encoding ./r/%74%65r', `${manifest.name}/r/%74%65r`, 'object'],
    ['Pi R16 #9 mixed-case UTF-8 ./u/caf%C3%a9', `${manifest.name}/u/caf%C3%a9`, 'cli-cafe'],
    ['Pi R16 #10 percent seam ./item/31', `${manifest.name}/item/31`, 'cli-item-1'],
    ['Pi R16 #10 query truncation ./q/main.js?v=2', `${manifest.name}/q/main.js?v=2`, 'cli-main-js'],
    ['DSH R16 #11 F===prefix ./p/?v=1', `${manifest.name}/p/?v=1`, 'object'],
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

// =============================================================================
// 7. [Pi R17 #6, #7, #8, #9] Multi-star >256-byte %* seams, mixed-case hex
//    across mixed %*/* targets, split-hex multi-star (%*6*), and malformed '%'
//    strictly after the first '*' truncated into ?query
// =============================================================================
test('[Pi R17 #6-#9] handles >256-byte multi-star %* seams, mixed-case hex on %*/* targets, split-hex multi-star %*6*, and post-* malformed "%" query truncation with Node 24.22.2 parity', async t => {
  const real9 = buildRealSlotArchive(t, 9)

  const d257 = '#'.repeat(128) + '/' + '#'.repeat(128)
  const c257 = d257.replaceAll('#', '%23').slice(1)

  const acceptCases = [
    {
      label: 'Pi R17 #6: 257-byte multi-star ./api/%*/%*.mjs with ./n/${c}/* null -> ./n/${c}',
      mutate: pkg => {
        pkg.exports['./n/*'] = './api/%*/%*.mjs'
        pkg.exports[`./n/${c257}/*`] = null
      },
      extraFiles: [[`api/${d257}/${d257}.mjs`, "export default 'pi-r17-6'\n"]],
      nodeExports: { '.': './index.mjs', './n/*': './api/%*/%*.mjs', [`./n/${c257}/*`]: null },
      nodeSubpath: `probe-pkg/n/${c257}`,
      expectedNodeValue: 'pi-r17-6',
    },
    {
      label: 'Pi R17 #7: mixed %*/* target ./api/%*/*.mjs with api/jA/6AA.mjs and 6a*, 6A%*, 6AA/* null -> ./n/6AA',
      mutate: pkg => {
        pkg.exports['./n/*'] = './api/%*/*.mjs'
        pkg.exports['./n/6a*'] = null
        pkg.exports['./n/6A%*'] = null
        pkg.exports['./n/6AA/*'] = null
      },
      extraFiles: [['api/jA/6AA.mjs', "export default 'pi-r17-7'\n"]],
      nodeExports: {
        '.': './index.mjs',
        './n/*': './api/%*/*.mjs',
        './n/6a*': null,
        './n/6A%*': null,
        './n/6AA/*': null,
      },
      nodeSubpath: 'probe-pkg/n/6AA',
      expectedNodeValue: 'pi-r17-7',
    },
    {
      label: 'Pi R17 #8: split-hex multi-star ./api/%*6*.mjs with api/v7.mjs and ./n/76* null -> ./n/7',
      mutate: pkg => {
        pkg.exports['./n/*'] = './api/%*6*.mjs'
        pkg.exports['./n/76*'] = null
      },
      extraFiles: [['api/v7.mjs', "export default 'pi-r17-8'\n"]],
      nodeExports: { '.': './index.mjs', './n/*': './api/%*6*.mjs', './n/76*': null },
      nodeSubpath: 'probe-pkg/n/7',
      expectedNodeValue: 'pi-r17-8',
    },
    {
      label: 'Pi R17 #9: malformed "%" strictly after first "*" (./api/*-100%.mjs) with api/report.mjs -> ./n/report.mjs?1',
      mutate: pkg => { pkg.exports['./n/*'] = './api/*-100%.mjs' },
      extraFiles: [['api/report.mjs', "export default 'pi-r17-9'\n"]],
      nodeExports: { '.': './index.mjs', './n/*': './api/*-100%.mjs' },
      nodeSubpath: 'probe-pkg/n/report.mjs?1',
      expectedNodeValue: 'pi-r17-9',
    },
  ]

  for (const tc of acceptCases) {
    const nodeRes = await probeRealNode24Esm(t, {
      exportsObj: tc.nodeExports,
      subpath: tc.nodeSubpath,
      extraFiles: tc.extraFiles,
    })
    assert.equal(nodeRes.ok, true, `Node 24.22.2 must load ${tc.label} (got ${nodeRes.code}: ${nodeRes.message})`)
    assert.equal(nodeRes.value, tc.expectedNodeValue)

    assertAcceptedAcrossAllVerifiers(t, real9, {
      label: tc.label,
      mutate: tc.mutate,
      extraFiles: tc.extraFiles,
    })
  }
})
