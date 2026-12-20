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
  const out = mkTmpDir(t, `opencode-r12-slot-${slot}-`)
  const res = packLines([slot], { out })
  const file = slotArchiveName(slot)
  const bytes = fs.readFileSync(path.join(out, file))
  const receipt = res.admitted[0]
  const members = unpackTarMembers(bytes)

  const extractBase = mkTmpDir(t, `opencode-r12-extract-${slot}-`)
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
  const dir = mkTmpDir(t, `opencode-r12-unpacked-${real.receipt.slot}-`)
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

  const outPub = mkTmpDir(t, 'opencode-r12-pub-reject-')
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

  const outRead = mkTmpDir(t, 'opencode-r12-read-reject-')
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
  const out = mkTmpDir(t, 'opencode-r12-accept-')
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
  const base = mkTmpDir(t, `opencode-r12-node24-${++probeCounter}-`)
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
// 1. [OC R12 #9 / Pi R14 #11 / Pi R15 #12] Never certify ANY single-'*' or
//    repeated-'*' wildcard export with zero actually-importable archive members
//    (including fully shadowed wildcards), while honoring Node 24.22.2
//    percent-encoded subpath reachability (e.g. ./role/%6d, ./role/%61dapter)
// =============================================================================
test('[OC R12 #9 / Pi R14 #11 / Pi R15 #12] rejects zero-match and truly-shadowed single-* / repeated-* wildcards while accepting percent-encoded reachable wildcards with Node 24.22.2 parity', async t => {
  const real0 = buildRealSlotArchive(t, 0)
  const real9 = buildRealSlotArchive(t, 9)

  // (a) Negative cases: zero matching files OR every raw & percent-encoded spelling shadowed
  const rejectCases = [
    {
      label: 'single-* wildcard with zero matching archive files ("./ghost/*": "./ghost/*.mjs")',
      real: real9,
      mutate: pkg => { pkg.exports['./ghost/*'] = './ghost/*.mjs' },
      nodeExports: { '.': './index.mjs', './ghost/*': './ghost/*.mjs' },
      nodeSubpaths: ['probe-pkg/ghost/a', 'probe-pkg/ghost/%61'],
      expectedNodeErr: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: 'single-* wildcard in existing directory with non-matching prefix ("./missing/*": "./adapter/missing-*.mjs")',
      real: real0,
      mutate: pkg => { pkg.exports['./missing/*'] = './adapter/missing-*.mjs' },
      nodeExports: { '.': './server.mjs', './missing/*': './adapter/missing-*.mjs' },
      nodeSubpaths: ['probe-pkg/missing/a', 'probe-pkg/missing/%61'],
      expectedNodeErr: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: 'single-* wildcard in directory containing ONLY non-JS file ("./custom/*": "./custom/*.mjs")',
      real: real9,
      mutate: pkg => { pkg.exports['./custom/*'] = './custom/*.mjs' },
      extraFiles: [['custom/notes.md', '# notes\n']],
      nodeExports: { '.': './index.mjs', './custom/*': './custom/*.mjs' },
      nodeSubpaths: ['probe-pkg/custom/notes'],
      expectedNodeErr: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: 'single-* wildcard completely shadowed across raw + %XX + tab/LF/CR spellings ("./compat/o*", "%*", "\\t*", "\\n*", "\\r*")',
      real: real9,
      mutate: pkg => {
        pkg.exports['./compat/*'] = './compat/*.mjs'
        pkg.exports['./compat/o*'] = null
        pkg.exports['./compat/%*'] = null
        pkg.exports['./compat/\t*'] = null
        pkg.exports['./compat/\n*'] = null
        pkg.exports['./compat/\r*'] = null
      },
      nodeExports: {
        '.': './index.mjs',
        './compat/*': './compat/*.mjs',
        './compat/o*': null,
        './compat/%*': null,
        './compat/\t*': null,
        './compat/\n*': null,
        './compat/\r*': null,
      },
      nodeSubpaths: ['probe-pkg/compat/opencode-shims', 'probe-pkg/compat/%6fpencode-shims', 'probe-pkg/compat/opencode-shim%73', 'probe-pkg/compat/\topencode-shims'],
      expectedNodeErr: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: 'repeated-* wildcard completely shadowed across raw + %XX + tab/LF/CR + ?1 spellings ("./custom/*/session-*.mjs")',
      real: real9,
      mutate: pkg => {
        pkg.exports['./role/*'] = './custom/*/session-*.mjs'
        pkg.exports['./role/a*'] = null
        pkg.exports['./role/%*'] = null
        pkg.exports['./role/\t*'] = null
        pkg.exports['./role/\n*'] = null
        pkg.exports['./role/\r*'] = null
      },
      extraFiles: [['custom/adapter/session-adapter.mjs', "export default 'custom-session-adapter'\n"]],
      nodeExports: {
        '.': './index.mjs',
        './role/*': './custom/*/session-*.mjs',
        './role/a*': null,
        './role/%*': null,
        './role/\t*': null,
        './role/\n*': null,
        './role/\r*': null,
      },
      nodeSubpaths: ['probe-pkg/role/adapter', 'probe-pkg/role/%61dapter', 'probe-pkg/role/\tadapter', 'probe-pkg/role/adapter/session-adapter.mjs?1'],
      expectedNodeErr: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: 'repeated-* wildcard completely shadowed by inactive browser conditions ("./custom/*/session-*.mjs")',
      real: real9,
      mutate: pkg => {
        pkg.exports['./role/*'] = './custom/*/session-*.mjs'
        pkg.exports['./role/a*'] = { browser: './index.mjs' }
        pkg.exports['./role/%*'] = { browser: './index.mjs' }
        pkg.exports['./role/\t*'] = { browser: './index.mjs' }
        pkg.exports['./role/\n*'] = { browser: './index.mjs' }
        pkg.exports['./role/\r*'] = { browser: './index.mjs' }
      },
      extraFiles: [['custom/adapter/session-adapter.mjs', "export default 'custom-session-adapter'\n"]],
      nodeExports: {
        '.': './index.mjs',
        './role/*': './custom/*/session-*.mjs',
        './role/a*': { browser: './index.mjs' },
        './role/%*': { browser: './index.mjs' },
        './role/\t*': { browser: './index.mjs' },
        './role/\n*': { browser: './index.mjs' },
        './role/\r*': { browser: './index.mjs' },
      },
      nodeSubpaths: ['probe-pkg/role/adapter', 'probe-pkg/role/%61dapter', 'probe-pkg/role/\tadapter', 'probe-pkg/role/adapter/session-adapter.mjs?1'],
      expectedNodeErr: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: 'repeated-* wildcard completely shadowed by higher-priority keys pointing to another file ("./custom/*/session-*.mjs")',
      real: real9,
      mutate: pkg => {
        pkg.exports['./role/*'] = './custom/*/session-*.mjs'
        pkg.exports['./role/a*'] = './index.mjs'
        pkg.exports['./role/%*'] = './index.mjs'
        pkg.exports['./role/\t*'] = './index.mjs'
        pkg.exports['./role/\n*'] = './index.mjs'
        pkg.exports['./role/\r*'] = './index.mjs'
      },
      extraFiles: [['custom/adapter/session-adapter.mjs', "export default 'custom-session-adapter'\n"]],
      nodeExports: {
        '.': './index.mjs',
        './role/*': './custom/*/session-*.mjs',
        './role/a*': './index.mjs',
        './role/%*': './index.mjs',
        './role/\t*': './index.mjs',
        './role/\n*': './index.mjs',
        './role/\r*': './index.mjs',
      },
      nodeSubpaths: ['probe-pkg/role/adapter', 'probe-pkg/role/%61dapter', 'probe-pkg/role/\tadapter', 'probe-pkg/role/adapter/session-adapter.mjs?1'],
      expectedNodeValue: 'index', // higher-priority keys win for every spelling
    },
    {
      label: 'repeated-* wildcard completely shadowed by higher-priority keys mapping to same file ("./custom/*/session-*.mjs")',
      real: real9,
      mutate: pkg => {
        pkg.exports['./role/*'] = './custom/*/session-*.mjs'
        pkg.exports['./role/a*'] = './custom/adapter/session-adapter.mjs'
        pkg.exports['./role/%*'] = './custom/adapter/session-adapter.mjs'
        pkg.exports['./role/\t*'] = './custom/adapter/session-adapter.mjs'
        pkg.exports['./role/\n*'] = './custom/adapter/session-adapter.mjs'
        pkg.exports['./role/\r*'] = './custom/adapter/session-adapter.mjs'
      },
      extraFiles: [['custom/adapter/session-adapter.mjs', "export default 'custom-session-adapter'\n"]],
    },
    {
      label: 'single-* wildcard "./h*": "./adapter/opencode-h*.mjs" completely shadowed by "./ho*", "./h%*", "./h\\t*", "./h\\n*", "./h\\r*"',
      real: real9,
      mutate: pkg => {
        pkg.exports['./h*'] = './adapter/opencode-h*.mjs'
        pkg.exports['./ho*'] = null
        pkg.exports['./h%*'] = null
        pkg.exports['./h\t*'] = null
        pkg.exports['./h\n*'] = null
        pkg.exports['./h\r*'] = null
      },
    },
    {
      label: 'conditional wildcard with default: null shadowing import branch ("./role/*": { default: null, import: "./*/session-*.mjs" })',
      real: real9,
      mutate: pkg => {
        pkg.exports['./role/*'] = { default: null, import: './*/session-*.mjs' }
      },
      nodeExports: {
        '.': './index.mjs',
        './role/*': { default: null, import: './*/session-*.mjs' },
      },
      nodeSubpaths: ['probe-pkg/role/adapter', 'probe-pkg/role/%61dapter'],
      expectedNodeErr: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: 'conditional wildcard { types, import } completely shadowed ("./custom/*/session-*.mjs")',
      real: real9,
      mutate: pkg => {
        pkg.exports['./role/*'] = { types: './custom/*/session-*.d.ts', import: './custom/*/session-*.mjs' }
        pkg.exports['./role/a*'] = null
        pkg.exports['./role/%*'] = null
        pkg.exports['./role/\t*'] = null
        pkg.exports['./role/\n*'] = null
        pkg.exports['./role/\r*'] = null
      },
      extraFiles: [
        ['custom/adapter/session-adapter.mjs', "export default 'custom-session-adapter'\n"],
        ['custom/adapter/session-adapter.d.ts', 'export const ok: boolean;\n'],
      ],
      nodeExports: {
        '.': './index.mjs',
        './role/*': { types: './custom/*/session-*.d.ts', import: './custom/*/session-*.mjs' },
        './role/a*': null,
        './role/%*': null,
        './role/\t*': null,
        './role/\n*': null,
        './role/\r*': null,
      },
      nodeSubpaths: ['probe-pkg/role/adapter', 'probe-pkg/role/%61dapter', 'probe-pkg/role/\tadapter', 'probe-pkg/role/adapter/session-adapter.mjs?1'],
      expectedNodeErr: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: 'conditional wildcard { import: adapter/*, default: compat/* } rejected when default branch is completely shadowed',
      real: real9,
      mutate: pkg => {
        pkg.exports['./sub/*'] = { import: './adapter/*.mjs', default: './compat/*.mjs' }
        pkg.exports['./sub/o*'] = null
        pkg.exports['./sub/%*'] = null
        pkg.exports['./sub/\t*'] = null
        pkg.exports['./sub/\n*'] = null
        pkg.exports['./sub/\r*'] = null
      },
    },
    {
      label: 'Pi R15 #12: "./role/*": "./platfor*/evidence.*js" completely blocked across raw, %XX, and tab/LF/CR',
      real: real9,
      mutate: pkg => {
        pkg.exports['./role/*'] = './platfor*/evidence.*js'
        pkg.exports['./role/m'] = null
        pkg.exports['./role/m*'] = null
        pkg.exports['./role/%*'] = null
        pkg.exports['./role/\t*'] = null
        pkg.exports['./role/\n*'] = null
        pkg.exports['./role/\r*'] = null
      },
      nodeExports: {
        '.': './index.mjs',
        './role/*': './platfor*/evidence.*js',
        './role/m': null,
        './role/m*': null,
        './role/%*': null,
        './role/\t*': null,
        './role/\n*': null,
        './role/\r*': null,
      },
      nodeSubpaths: ['probe-pkg/role/m', 'probe-pkg/role/%6d', 'probe-pkg/role/%6D', 'probe-pkg/role/\tm', 'probe-pkg/role/m/evidence.mjs?1'],
      expectedNodeErr: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: 'Pi R15 #12: "./role/*": "./platfor*/evidence.*js" completely blocked when all exact, prefix, %6d/%6D, and tab/LF/CR seam spellings are null',
      real: real9,
      mutate: pkg => {
        pkg.exports['./role/*'] = './platfor*/evidence.*js'
        pkg.exports['./role/m'] = null
        pkg.exports['./role/m*'] = null
        pkg.exports['./role/%6d'] = null
        pkg.exports['./role/%6d*'] = null
        pkg.exports['./role/%6D'] = null
        pkg.exports['./role/%6D*'] = null
        for (const ws of ['\t', '\n', '\r']) {
          pkg.exports[`./role/${ws}*`] = null
          pkg.exports[`./role/%${ws}*`] = null
          pkg.exports[`./role/%6${ws}*`] = null
        }
      },
      nodeExports: {
        '.': './index.mjs',
        './role/*': './platfor*/evidence.*js',
        './role/m': null,
        './role/m*': null,
        './role/%6d': null,
        './role/%6d*': null,
        './role/%6D': null,
        './role/%6D*': null,
        './role/\t*': null,
        './role/\n*': null,
        './role/\r*': null,
        './role/%\t*': null,
        './role/%\n*': null,
        './role/%\r*': null,
        './role/%6\t*': null,
        './role/%6\n*': null,
        './role/%6\r*': null,
      },
      nodeSubpaths: ['probe-pkg/role/m', 'probe-pkg/role/%6d', 'probe-pkg/role/%6D', 'probe-pkg/role/\tm', 'probe-pkg/role/%\t6d', 'probe-pkg/role/%6\td', 'probe-pkg/role/m/evidence.mjs?1'],
      expectedNodeErr: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
  ]

  for (const tc of rejectCases) {
    if (tc.nodeExports) {
      for (const sp of tc.nodeSubpaths) {
        const nodeRes = await probeRealNode24Esm(t, {
          exportsObj: tc.nodeExports,
          subpath: sp,
          extraFiles: tc.extraFiles ?? [],
        })
        if (tc.expectedNodeErr) {
          assert.equal(nodeRes.ok, false, `Node 24.22.2 must fail for ${tc.label} at ${sp}`)
          assert.equal(nodeRes.code, tc.expectedNodeErr, `Node 24.22.2 error mismatch for ${tc.label} at ${sp}`)
        } else {
          assert.equal(nodeRes.ok, true, `Node 24.22.2 check for ${tc.label} at ${sp}`)
          assert.equal(nodeRes.value, tc.expectedNodeValue)
        }
      }
    }
    assertRejectedAcrossAllVerifiers(t, tc.real, {
      label: tc.label,
      mutate: tc.mutate,
      extraFiles: tc.extraFiles ?? [],
    })
  }

  // (b) Symlinked sole match cannot satisfy a single-* wildcard in EITHER verifyUnpackedPackage OR tarball verifier
  if (process.platform !== 'win32') {
    const { dir, pkg } = makeUnpackedVariant(t, real9, {
      mutate: p => { p.exports['./custom/*'] = './custom/*.mjs' },
    })
    fs.mkdirSync(path.join(dir, 'custom'), { recursive: true })
    fs.symlinkSync('../index.mjs', path.join(dir, 'custom', 'only.mjs'))
    assert.throws(
      () => verifyUnpackedPackage(dir, pkg, real9.receipt, real9.file),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err.field === 'package.json#exports',
      'verifyUnpackedPackage must reject symlinked sole match for single-* wildcard',
    )
  }
  {
    const members = mutatePkg(cloneMembers(real9.members), pkg => {
      pkg.exports['./custom/*'] = './custom/*.mjs'
    })
    members.push({ name: 'package/custom/only.mjs', typeFlag: '2', linkName: '../index.mjs', body: Buffer.alloc(0) })
    const bytes = repackTarMembers(members)
    const outPub = mkTmpDir(t, 'opencode-r12-symlink-wild-')
    assert.throws(
      () => publishPackArtifacts(outPub, { archives: [{ file: real9.file, bytes }], admitted: [real9.receipt] }),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err.field === 'package.json#exports',
      'tarball verifier must reject symlinked sole match for single-* wildcard',
    )
  }

  // (c) Positive controls: unshadowed wildcards AND Pi R15 #12 percent-encoded reachable wildcards PASS!
  const acceptCases = [
    {
      label: 'single-* wildcard with existing regular file ("./compat/*": "./compat/*.mjs")',
      real: real9,
      mutate: pkg => { pkg.exports['./compat/*'] = './compat/*.mjs' },
      nodeExports: { '.': './index.mjs', './compat/*': './compat/*.mjs' },
      nodeSubpath: 'probe-pkg/compat/opencode-shims',
      expectedNodeValue: 'shims',
    },
    {
      label: 'partially shadowed single-* wildcard where other archive members still resolve through the pattern',
      real: real9,
      mutate: pkg => {
        pkg.exports['./adapter/*'] = './adapter/*.mjs'
        pkg.exports['./adapter/opencode-host'] = null
      },
      nodeExports: {
        '.': './index.mjs',
        './adapter/*': './adapter/*.mjs',
        './adapter/opencode-host': null,
      },
      nodeSubpath: 'probe-pkg/adapter/artifacts',
      expectedNodeValue: 'artifacts',
    },
    {
      label: 'conditional wildcard { import: adapter/*, default: compat/* } with unshadowed members on both branches',
      real: real9,
      mutate: pkg => {
        pkg.exports['./sub/*'] = { import: './adapter/*.mjs', default: './compat/*.mjs' }
      },
      nodeExports: {
        '.': './index.mjs',
        './sub/*': { import: './adapter/*.mjs', default: './compat/*.mjs' },
      },
      nodeSubpath: 'probe-pkg/sub/artifacts',
      expectedNodeValue: 'artifacts',
    },
    {
      label: 'Pi R15 #12 exact case: "./role/*": "./platfor*/evidence.*js" + "./role/m": null remains reachable via ./role/%6d',
      real: real9,
      mutate: pkg => {
        pkg.exports['./role/*'] = './platfor*/evidence.*js'
        pkg.exports['./role/m'] = null
      },
      nodeExports: {
        '.': './index.mjs',
        './role/*': './platfor*/evidence.*js',
        './role/m': null,
      },
      nodeSubpath: 'probe-pkg/role/%6d',
      expectedNodeValue: 'evidence',
    },
    {
      label: 'Pi R15 #12 uppercase %6D fallback: "./role/m": null + "./role/%6d": null remains reachable via ./role/%6D',
      real: real9,
      mutate: pkg => {
        pkg.exports['./role/*'] = './platfor*/evidence.*js'
        pkg.exports['./role/m'] = null
        pkg.exports['./role/%6d'] = null
      },
      nodeExports: {
        '.': './index.mjs',
        './role/*': './platfor*/evidence.*js',
        './role/m': null,
        './role/%6d': null,
      },
      nodeSubpath: 'probe-pkg/role/%6D',
      expectedNodeValue: 'evidence',
    },
    {
      label: 'Pi R15 #12: "./role/*": "./*/session-*.mjs" + "./role/adapter": null remains reachable via ./role/%61dapter',
      real: real9,
      mutate: pkg => {
        pkg.exports['./role/*'] = './*/session-*.mjs'
        pkg.exports['./role/adapter'] = null
      },
      nodeExports: {
        '.': './index.mjs',
        './role/*': './*/session-*.mjs',
        './role/adapter': null,
      },
      nodeSubpath: 'probe-pkg/role/%61dapter',
      expectedNodeValue: 'session-adapter',
    },
    {
      label: 'Pi R15 #12 combined prefix+suffix block: "./role/a*": null + "./role/*r": null remains reachable via ./role/%61dapte%72',
      real: real9,
      mutate: pkg => {
        pkg.exports['./role/*'] = './*/session-*.mjs'
        pkg.exports['./role/a*'] = null
        pkg.exports['./role/*r'] = null
      },
      nodeExports: {
        '.': './index.mjs',
        './role/*': './*/session-*.mjs',
        './role/a*': null,
        './role/*r': null,
      },
      nodeSubpath: 'probe-pkg/role/%61dapte%72',
      expectedNodeValue: 'session-adapter',
    },
    {
      label: 'Pi R15 #12 interior-char fallback: "./sub/inner/*": null + "./sub/%*": null remains reachable via ./sub/i%6ener/foo',
      real: real9,
      mutate: pkg => {
        pkg.exports['./sub/*'] = './sub/*.mjs'
        pkg.exports['./sub/inner/*'] = null
        pkg.exports['./sub/%*'] = null
      },
      extraFiles: [['sub/inner/foo.mjs', "export default 'inner-foo'\n"]],
      nodeExports: {
        '.': './index.mjs',
        './sub/*': './sub/*.mjs',
        './sub/inner/*': null,
        './sub/%*': null,
      },
      nodeSubpath: 'probe-pkg/sub/i%6ener/foo',
      expectedNodeValue: 'inner-foo',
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
})

// =============================================================================
// 2. [OC R12 #10 / DSH R15 #9] Percent-encoded %2A / %2a is a literal '*',
//    NEVER a wildcard placeholder
// =============================================================================
test('[OC R12 #10 / DSH R15 #9] %2A / %2a remains a literal "*" and never acts as a wildcard across Node 24.22.2 and all verifiers', { skip: process.platform === 'win32' ? 'Live Node 24 disk probe creates filenames containing NTFS-illegal * or ? characters' : false }, async t => {
  const real9 = buildRealSlotArchive(t, 9)

  // (a) Positive cases with literal '*' files present
  const acceptCases = [
    {
      label: '0 raw *, 1 %2A: "./role/*": "./session%2A.mjs" with literal package/session*.mjs',
      mutate: pkg => { pkg.exports['./role/*'] = './session%2A.mjs' },
      extraFiles: [['session*.mjs', "export default 'literal-star'\n"]],
      nodeExports: { '.': './index.mjs', './role/*': './session%2A.mjs' },
      nodeSubpath: 'probe-pkg/role/red',
      expectedNodeValue: 'literal-star',
      expectedResolved: './session%2A.mjs',
    },
    {
      label: 'lowercase %2a + query raw *: "./role/*": "./session%2a.mjs?role=*" with literal package/session*.mjs',
      mutate: pkg => { pkg.exports['./role/*'] = './session%2a.mjs?role=*' },
      extraFiles: [['session*.mjs', "export default 'literal-star-lower'\n"]],
      nodeExports: { '.': './index.mjs', './role/*': './session%2a.mjs?role=*' },
      nodeSubpath: 'probe-pkg/role/red',
      expectedNodeValue: 'literal-star-lower',
      expectedResolved: './session%2a.mjs?role=red',
    },
    {
      label: '2 raw * + 1 %2A: "./role/*": "./%2A/*-*.mjs" with literal package/*/red-red.mjs',
      mutate: pkg => { pkg.exports['./role/*'] = './%2A/*-*.mjs' },
      extraFiles: [['*/red-red.mjs', "export default 'star-dir-red-red'\n"]],
      nodeExports: { '.': './index.mjs', './role/*': './%2A/*-*.mjs' },
      nodeSubpath: 'probe-pkg/role/red',
      expectedNodeValue: 'star-dir-red-red',
      expectedResolved: './%2A/red-red.mjs',
    },
    {
      label: '1 raw * + 1 %2A: "./role/*": "./%2A/*.mjs" with literal package/*/red.mjs',
      mutate: pkg => { pkg.exports['./role/*'] = './%2A/*.mjs' },
      extraFiles: [['*/red.mjs', "export default 'star-dir-red'\n"]],
      nodeExports: { '.': './index.mjs', './role/*': './%2A/*.mjs' },
      nodeSubpath: 'probe-pkg/role/red',
      expectedNodeValue: 'star-dir-red',
      expectedResolved: './%2A/red.mjs',
    },
    {
      label: 'adjacent raw * + %2A: "./role/*": "./adapter/*%2A.mjs" with literal package/adapter/red*.mjs',
      mutate: pkg => { pkg.exports['./role/*'] = './adapter/*%2A.mjs' },
      extraFiles: [['adapter/red*.mjs', "export default 'red-litstar'\n"]],
      nodeExports: { '.': './index.mjs', './role/*': './adapter/*%2A.mjs' },
      nodeSubpath: 'probe-pkg/role/red',
      expectedNodeValue: 'red-litstar',
      expectedResolved: './adapter/red%2A.mjs',
    },
    {
      label: 'non-pattern key with %2A literal: "./litstar": "./session%2A.mjs" with package/session*.mjs',
      mutate: pkg => { pkg.exports['./litstar'] = './session%2A.mjs' },
      extraFiles: [['session*.mjs', "export default 'nonpat-litstar'\n"]],
      nodeExports: { '.': './index.mjs', './litstar': './session%2A.mjs' },
      nodeSubpath: 'probe-pkg/litstar',
      expectedNodeValue: 'nonpat-litstar',
      expectedResolved: './session%2A.mjs',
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

    const relSubpath = './' + tc.nodeSubpath.slice('probe-pkg/'.length)
    assert.equal(resolveSubpathExport(tc.nodeExports, relSubpath), tc.expectedResolved)

    assertAcceptedAcrossAllVerifiers(t, real9, {
      label: tc.label,
      mutate: tc.mutate,
      extraFiles: tc.extraFiles,
    })
  }

  // (b) Negative cases: %2A must NEVER match arbitrary wildcard segments
  const rejectCases = [
    {
      label: '"./role/*": "./session%2A.mjs" with ONLY sessionred.mjs (missing literal session*.mjs)',
      mutate: pkg => { pkg.exports['./role/*'] = './session%2A.mjs' },
      extraFiles: [['sessionred.mjs', "export default 'wrong'\n"]],
      nodeExports: { '.': './index.mjs', './role/*': './session%2A.mjs' },
      nodeSubpath: 'probe-pkg/role/red',
      expectedNodeErr: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: '"./role/*": "./%2A/*-*.mjs" with ONLY red/red-red.mjs (NEVER matches %2A as wildcard!)',
      mutate: pkg => { pkg.exports['./role/*'] = './%2A/*-*.mjs' },
      extraFiles: [['red/red-red.mjs', "export default 'wrong'\n"]],
      nodeExports: { '.': './index.mjs', './role/*': './%2A/*-*.mjs' },
      nodeSubpath: 'probe-pkg/role/red',
      expectedNodeErr: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: '"./role/*": "./%2A/*.mjs" with ONLY red/red.mjs (missing literal */red.mjs)',
      mutate: pkg => { pkg.exports['./role/*'] = './%2A/*.mjs' },
      extraFiles: [['red/red.mjs', "export default 'wrong'\n"]],
      nodeExports: { '.': './index.mjs', './role/*': './%2A/*.mjs' },
      nodeSubpath: 'probe-pkg/role/red',
      expectedNodeErr: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: '"./role/*": "./%2A/*-*.mjs" with */red-red.mjs completely shadowed across raw + %XX + tab/LF/CR',
      mutate: pkg => {
        pkg.exports['./role/*'] = './%2A/*-*.mjs'
        pkg.exports['./role/r*'] = null
        pkg.exports['./role/%*'] = null
        pkg.exports['./role/\t*'] = null
        pkg.exports['./role/\n*'] = null
        pkg.exports['./role/\r*'] = null
      },
      extraFiles: [['*/red-red.mjs', "export default 'shadowed'\n"]],
      nodeExports: {
        '.': './index.mjs',
        './role/*': './%2A/*-*.mjs',
        './role/r*': null,
        './role/%*': null,
        './role/\t*': null,
        './role/\n*': null,
        './role/\r*': null,
      },
      nodeSubpath: 'probe-pkg/role/\tred',
      expectedNodeErr: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: '"./role/*": "./evidence.%2Ajs" has literal non-JS extension ".*js" (0 raw *)',
      mutate: pkg => { pkg.exports['./role/*'] = './evidence.%2Ajs' },
      extraFiles: [['evidence.*js', "export default 'bad-ext'\n"]],
      nodeExports: { '.': './index.mjs', './role/*': './evidence.%2Ajs' },
      nodeSubpath: 'probe-pkg/role/m',
      expectedNodeErr: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
  ]

  for (const tc of rejectCases) {
    const nodeRes = await probeRealNode24Esm(t, {
      exportsObj: tc.nodeExports,
      subpath: tc.nodeSubpath,
      extraFiles: tc.extraFiles,
    })
    assert.equal(nodeRes.ok, false, `Node 24.22.2 must fail for ${tc.label}`)
    assert.equal(nodeRes.code, tc.expectedNodeErr, `Node 24.22.2 error mismatch for ${tc.label}`)

    assertRejectedAcrossAllVerifiers(t, real9, {
      label: tc.label,
      mutate: tc.mutate,
      extraFiles: tc.extraFiles,
    })
  }

  // (c) verifyUnpackedPackage rejects symlinked literal session*.mjs and */red-red.mjs
  if (process.platform !== 'win32') {
    const { dir, pkg } = makeUnpackedVariant(t, real9, {
      mutate: p => { p.exports['./role/*'] = './session%2A.mjs' },
    })
    fs.symlinkSync('./index.mjs', path.join(dir, 'session*.mjs'))
    assert.throws(
      () => verifyUnpackedPackage(dir, pkg, real9.receipt, real9.file),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err.field === 'package.json#exports',
      'verifyUnpackedPackage must reject symlinked literal session*.mjs',
    )
  }
})

// =============================================================================
// 3. [OC R12 #11] Trailing raw ASCII C0/space URL normalization matching
//    bundled Node 24.22.2 (while still rejecting %20, pre-query spaces, etc.)
// =============================================================================
test('[OC R12 #11] trailing ASCII C0/space URL normalization matches Node 24.22.2 across all verifiers while rejecting %20 and non-trailing whitespace', async t => {
  const real0 = buildRealSlotArchive(t, 0)
  const real9 = buildRealSlotArchive(t, 9)

  // (a) Accepted cases matching Node 24.22.2 WHATWG URL trailing [\x00-\x20] trim
  const acceptCases = [
    {
      label: 'exact OC R12 #11 counterexample: slot 9 "./host": "./adapter/opencode-host.mjs "',
      real: real9,
      mutate: pkg => { pkg.exports['./host'] = './adapter/opencode-host.mjs ' },
      nodeExports: { '.': './index.mjs', './host': './adapter/opencode-host.mjs ' },
      nodeSubpath: 'probe-pkg/host',
      expectedNodeValue: 'host',
    },
    {
      label: 'slot 0 multiple trailing spaces + trailing tab/LF/CR/C0 on required exports',
      real: real0,
      mutate: pkg => {
        pkg.exports['.'] = './server.mjs   '
        pkg.exports['./host'] = './adapter/opencode-host.mjs\t\r\n '
        pkg.exports['./tui'] = './tui.mjs\x01\x1f'
        pkg.exports['./package.json'] = './package.json '
      },
      nodeExports: {
        '.': './server.mjs   ',
        './host': './adapter/opencode-host.mjs\t\r\n ',
        './tui': './tui.mjs\x01\x1f',
        './package.json': './package.json ',
      },
      nodeSubpath: 'probe-pkg/host',
      expectedNodeValue: 'host',
    },
    {
      label: 'trailing space after ?query and after #fragment',
      real: real9,
      mutate: pkg => {
        pkg.exports['./host'] = './adapter/opencode-host.mjs?rev=1 '
        pkg.exports['./h'] = './index.mjs#frag '
      },
      nodeExports: {
        '.': './index.mjs',
        './host': './adapter/opencode-host.mjs?rev=1 ',
        './h': './index.mjs#frag ',
      },
      nodeSubpath: 'probe-pkg/host',
      expectedNodeValue: 'host',
    },
    {
      label: 'trailing space on wildcard pattern target ("./role/*": "./*/session-*.mjs ")',
      real: real9,
      mutate: pkg => { pkg.exports['./role/*'] = './*/session-*.mjs ' },
      nodeExports: { '.': './index.mjs', './role/*': './*/session-*.mjs ' },
      nodeSubpath: 'probe-pkg/role/adapter',
      expectedNodeValue: 'session-adapter',
    },
    {
      label: 'internal %20 and internal space preserved alongside trailing raw space',
      real: real9,
      mutate: pkg => {
        pkg.exports['./sp1'] = './a%20b.mjs '
        pkg.exports['./sp2'] = './c .mjs '
      },
      extraFiles: [
        ['a b.mjs', "export default 'ab'\n"],
        ['c .mjs', "export default 'c-sp'\n"],
      ],
      nodeExports: { '.': './index.mjs', './sp1': './a%20b.mjs ', './sp2': './c .mjs ' },
      nodeSubpath: 'probe-pkg/sp1',
      expectedNodeValue: 'ab',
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

  // Cross-check ./package.json with trailing space via Node 24 JSON import
  {
    const nodeJson = await probeRealNode24Esm(t, {
      exportsObj: { './package.json': './package.json ' },
      subpath: 'probe-pkg/package.json',
      importAttributes: " with { type: 'json' }",
    })
    assert.equal(nodeJson.ok, true, `Node 24.22.2 must load ./package.json with trailing space (got ${nodeJson.code})`)
    assert.equal(nodeJson.value.name, 'probe-pkg')
  }

  // (b) Rejected cases: %20, pre-query/fragment space, leading space, DEL/NBSP, missing trimmed file, main with trailing space
  const rejectCases = [
    {
      label: 'trailing %20 without spaced file ("./adapter/opencode-host.mjs%20")',
      real: real9,
      mutate: pkg => { pkg.exports['./host'] = './adapter/opencode-host.mjs%20' },
      nodeExports: { '.': './index.mjs', './host': './adapter/opencode-host.mjs%20' },
      nodeSubpath: 'probe-pkg/host',
      expectedNodeErr: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: 'trailing %20 even when literal spaced file exists (Node 24 ERR_UNKNOWN_FILE_EXTENSION)',
      real: real9,
      mutate: pkg => { pkg.exports['./bad'] = './adapter/opencode-host.mjs%20' },
      extraFiles: [['adapter/opencode-host.mjs ', "export default 'host-sp'\n"]],
      nodeExports: { '.': './index.mjs', './bad': './adapter/opencode-host.mjs%20' },
      nodeSubpath: 'probe-pkg/bad',
      expectedNodeErr: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'space BEFORE ?query is NOT trailing ("./adapter/opencode-host.mjs ?rev=1")',
      real: real9,
      mutate: pkg => { pkg.exports['./host'] = './adapter/opencode-host.mjs ?rev=1' },
      nodeExports: { '.': './index.mjs', './host': './adapter/opencode-host.mjs ?rev=1' },
      nodeSubpath: 'probe-pkg/host',
      expectedNodeErr: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: 'space BEFORE #fragment is NOT trailing ("./adapter/opencode-host.mjs #frag")',
      real: real9,
      mutate: pkg => { pkg.exports['./host'] = './adapter/opencode-host.mjs #frag' },
      nodeExports: { '.': './index.mjs', './host': './adapter/opencode-host.mjs #frag' },
      nodeSubpath: 'probe-pkg/host',
      expectedNodeErr: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: 'leading space before "./" (" ./adapter/opencode-host.mjs")',
      real: real9,
      mutate: pkg => { pkg.exports['./host'] = ' ./adapter/opencode-host.mjs' },
      nodeExports: { '.': './index.mjs', './host': ' ./adapter/opencode-host.mjs' },
      nodeSubpath: 'probe-pkg/host',
      expectedNodeErr: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'trailing DEL \\x7f is NOT C0 control ("./adapter/opencode-host.mjs\\x7f")',
      real: real9,
      mutate: pkg => { pkg.exports['./host'] = './adapter/opencode-host.mjs\x7f' },
      nodeExports: { '.': './index.mjs', './host': './adapter/opencode-host.mjs\x7f' },
      nodeSubpath: 'probe-pkg/host',
      expectedNodeErr: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: 'trailing NBSP \\u00a0 is NOT ASCII whitespace ("./adapter/opencode-host.mjs\\u00a0")',
      real: real9,
      mutate: pkg => { pkg.exports['./host'] = './adapter/opencode-host.mjs\u00a0' },
      nodeExports: { '.': './index.mjs', './host': './adapter/opencode-host.mjs\u00a0' },
      nodeSubpath: 'probe-pkg/host',
      expectedNodeErr: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: 'trailing space when ONLY spaced file exists and trimmed file is missing ("./only-spaced.mjs ")',
      real: real9,
      mutate: pkg => { pkg.exports['./sp'] = './only-spaced.mjs ' },
      extraFiles: [['only-spaced.mjs ', "export default 'sp'\n"]],
      nodeExports: { '.': './index.mjs', './sp': './only-spaced.mjs ' },
      nodeSubpath: 'probe-pkg/sp',
      expectedNodeErr: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: 'directory/empty/traversal pathnames with trailing space ("./ ", "./adapter/ ", "./.. ", "./a/.. ")',
      real: real9,
      mutate: pkg => { pkg.exports['./bad'] = './adapter/ ' },
      nodeExports: { '.': './index.mjs', './bad': './adapter/ ' },
      nodeSubpath: 'probe-pkg/bad',
      expectedNodeErr: 'ERR_UNSUPPORTED_DIR_IMPORT',
    },
    {
      label: 'traversal "./.. " with trailing space rejected',
      real: real9,
      mutate: pkg => { pkg.exports['./bad'] = './.. ' },
      nodeExports: { '.': './index.mjs', './bad': './.. ' },
      nodeSubpath: 'probe-pkg/bad',
      expectedNodeErr: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'internal ASCII control char in pathname ("./adap\\x01ter/opencode-host.mjs") rejected',
      real: real9,
      mutate: pkg => { pkg.exports['./host'] = './adap\x01ter/opencode-host.mjs' },
      nodeExports: { '.': './index.mjs', './host': './adap\x01ter/opencode-host.mjs' },
      nodeSubpath: 'probe-pkg/host',
      expectedNodeErr: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: 'internal tab smuggling node_modules ("./node_m\\todules/a.mjs") rejected',
      real: real9,
      mutate: pkg => { pkg.exports['./bad'] = './node_m\todules/a.mjs' },
      extraFiles: [['node_modules/a.mjs', 'export default 1\n']],
    },
    {
      label: 'package.json#main with trailing space ("./index.mjs ") rejected (Node main does not strip trailing space)',
      real: real9,
      mutate: pkg => { pkg.main = './index.mjs ' },
      expectedField: 'package.json#main',
      nodePkgOverrides: { main: './index.mjs ' },
      nodeSubpath: 'probe-pkg',
      expectedNodeErr: 'ERR_MODULE_NOT_FOUND',
    },
  ]

  for (const tc of rejectCases) {
    if (tc.nodeExports || tc.nodePkgOverrides) {
      const nodeRes = await probeRealNode24Esm(t, {
        exportsObj: tc.nodeExports,
        pkgOverrides: tc.nodePkgOverrides,
        subpath: tc.nodeSubpath,
        extraFiles: tc.extraFiles ?? [],
      })
      assert.equal(nodeRes.ok, false, `Node 24.22.2 must fail for ${tc.label}`)
      assert.equal(nodeRes.code, tc.expectedNodeErr, `Node 24.22.2 error mismatch for ${tc.label}`)
    }
    assertRejectedAcrossAllVerifiers(t, tc.real, {
      label: tc.label,
      mutate: tc.mutate,
      extraFiles: tc.extraFiles ?? [],
      expectedField: tc.expectedField ?? 'package.json#exports',
    })
  }

  // (c) verifyUnpackedPackage still rejects symlinked target when referenced with trailing space
  if (process.platform !== 'win32') {
    const { dir, pkg } = makeUnpackedVariant(t, real9, {
      mutate: p => { p.exports['./host'] = './adapter/opencode-host.mjs ' },
    })
    const hostPath = path.join(dir, 'adapter', 'opencode-host.mjs')
    fs.unlinkSync(hostPath)
    fs.symlinkSync('../index.mjs', hostPath)
    assert.throws(
      () => verifyUnpackedPackage(dir, pkg, real9.receipt, real9.file),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH',
      'verifyUnpackedPackage must reject symlinked target referenced with trailing space',
    )
  }
})

// =============================================================================
// 4. [Pi R14 #12] Wildcard '*' completing file extension (./platfor*/evidence.*js)
//    checked against actual matched regular files while rejecting static non-JS
// =============================================================================
test('[Pi R14 #12] allows wildcard "*" completing .mjs/.js/.cjs/.d.ts/.json extensions against actual matched regular files while rejecting non-JS suffixes', async t => {
  const real9 = buildRealSlotArchive(t, 9)

  // (a) Positive cases: '*' completing extension
  const acceptCases = [
    {
      label: 'exact Pi R14 #12 counterexample: "./entry/*": "./platfor*/evidence.*js" -> platform/evidence.mjs',
      mutate: pkg => { pkg.exports['./entry/*'] = './platfor*/evidence.*js' },
      nodeExports: { '.': './index.mjs', './entry/*': './platfor*/evidence.*js' },
      nodeSubpath: 'probe-pkg/entry/m',
      expectedNodeValue: 'evidence',
    },
    {
      label: 'single-* completing .mjs extension: "./entry/*": "./platform/evidence.*js"',
      mutate: pkg => { pkg.exports['./entry/*'] = './platform/evidence.*js' },
      nodeExports: { '.': './index.mjs', './entry/*': './platform/evidence.*js' },
      nodeSubpath: 'probe-pkg/entry/m',
      expectedNodeValue: 'evidence',
    },
    {
      label: 'single-* completing suffix after .m: "./entry/*": "./platform/evidence.m*"',
      mutate: pkg => { pkg.exports['./entry/*'] = './platform/evidence.m*' },
      nodeExports: { '.': './index.mjs', './entry/*': './platform/evidence.m*' },
      nodeSubpath: 'probe-pkg/entry/js',
      expectedNodeValue: 'evidence',
    },
    {
      label: 'single-* matching full extension after dot: "./entry/*": "./platform/evidence.*"',
      mutate: pkg => { pkg.exports['./entry/*'] = './platform/evidence.*' },
      nodeExports: { '.': './index.mjs', './entry/*': './platform/evidence.*' },
      nodeSubpath: 'probe-pkg/entry/mjs',
      expectedNodeValue: 'evidence',
    },
    {
      label: '* completing .cjs extension: "./entry/*": "./custom/mod.*js" -> custom/mod.cjs',
      mutate: pkg => { pkg.exports['./entry/*'] = './custom/mod.*js' },
      extraFiles: [['custom/mod.cjs', "module.exports = 'cjs-mod'\n"]],
      nodeExports: { '.': './index.mjs', './entry/*': './custom/mod.*js' },
      nodeSubpath: 'probe-pkg/entry/c',
      expectedNodeValue: 'cjs-mod',
    },
    {
      label: 'types branch with * completing .d.ts + import branch with * completing .mjs',
      mutate: pkg => {
        pkg.exports['./entry/*'] = {
          types: './types/evidence.d.*s',
          import: './platfor*/evidence.*js',
        }
      },
      extraFiles: [['types/evidence.d.ts', 'export const ok: boolean;\n']],
      nodeExports: {
        '.': './index.mjs',
        './entry/*': { types: './types/evidence.d.*s', import: './platfor*/evidence.*js' },
      },
      nodeSubpath: 'probe-pkg/entry/m',
      expectedNodeValue: 'evidence',
    },
    {
      label: 'JSON subpath wildcard completing .json extension: "./meta/*.json": "./compat/*.j*"',
      mutate: pkg => { pkg.exports['./meta/*.json'] = './compat/lines.j*' },
      nodeExports: { '.': './index.mjs', './meta/*.json': './compat/lines.j*' },
      nodeSubpath: 'probe-pkg/meta/son.json',
      importAttributes: " with { type: 'json' }",
      expectedNodeValue: { slot: 9 },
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

  // (b) Negative cases: completely shadowed extension-completing wildcard, only non-JS matches, static non-JS suffixes
  const rejectCases = [
    {
      label: './platfor*/evidence.*js completely shadowed across raw + %XX + tab/LF/CR',
      mutate: pkg => {
        pkg.exports['./entry/*'] = './platfor*/evidence.*js'
        pkg.exports['./entry/m'] = null
        pkg.exports['./entry/m*'] = null
        pkg.exports['./entry/%*'] = null
        pkg.exports['./entry/\t*'] = null
        pkg.exports['./entry/\n*'] = null
        pkg.exports['./entry/\r*'] = null
      },
      nodeExports: {
        '.': './index.mjs',
        './entry/*': './platfor*/evidence.*js',
        './entry/m': null,
        './entry/m*': null,
        './entry/%*': null,
        './entry/\t*': null,
        './entry/\n*': null,
        './entry/\r*': null,
      },
      nodeSubpath: 'probe-pkg/entry/\tm',
      expectedNodeErr: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: './custom/mod.*js matching ONLY unloadable custom/mod.xjs',
      mutate: pkg => { pkg.exports['./entry/*'] = './custom/mod.*js' },
      extraFiles: [['custom/mod.xjs', 'export default 1\n']],
      nodeExports: { '.': './index.mjs', './entry/*': './custom/mod.*js' },
      nodeSubpath: 'probe-pkg/entry/x',
      expectedNodeErr: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: './custom/evidence.* matching ONLY non-JS custom/evidence.txt',
      mutate: pkg => { pkg.exports['./entry/*'] = './custom/evidence.*' },
      extraFiles: [['custom/evidence.txt', 'hello\n']],
      nodeExports: { '.': './index.mjs', './entry/*': './custom/evidence.*' },
      nodeSubpath: 'probe-pkg/entry/txt',
      expectedNodeErr: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: './custom/evidence.mjs* matching ONLY unloadable custom/evidence.mjsx (no custom/evidence.mjs)',
      mutate: pkg => { pkg.exports['./entry/*'] = './custom/evidence.mjs*' },
      extraFiles: [['custom/evidence.mjsx', 'export default 1\n']],
      nodeExports: { '.': './index.mjs', './entry/*': './custom/evidence.mjs*' },
      nodeSubpath: 'probe-pkg/entry/x',
      expectedNodeErr: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'static non-JS suffix *.md rejected even when matching file exists',
      mutate: pkg => { pkg.exports['./docs/*'] = './docs/*.md' },
      extraFiles: [['docs/guide.md', '# guide\n']],
      nodeExports: { '.': './index.mjs', './docs/*': './docs/*.md' },
      nodeSubpath: 'probe-pkg/docs/guide',
      expectedNodeErr: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'static non-JS suffix *.txt rejected even when matching file exists',
      mutate: pkg => { pkg.exports['./docs/*'] = './docs/*.txt' },
      extraFiles: [['docs/notes.txt', 'notes\n']],
      nodeExports: { '.': './index.mjs', './docs/*': './docs/*.txt' },
      nodeSubpath: 'probe-pkg/docs/notes',
      expectedNodeErr: 'ERR_UNKNOWN_FILE_EXTENSION',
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
      assert.equal(nodeRes.code, tc.expectedNodeErr, `Node 24.22.2 error mismatch for ${tc.label}`)
    }

    assertRejectedAcrossAllVerifiers(t, real9, {
      label: tc.label,
      mutate: tc.mutate,
      extraFiles: tc.extraFiles ?? [],
    })
  }

  // (c) verifyUnpackedPackage rejects symlinked sole match under ./custo*/evidence.*js
  // (using isolated custo*/ directory because platform/ also contains regular platform/fs.mjs reachable via ?1)
  if (process.platform !== 'win32') {
    const { dir, pkg } = makeUnpackedVariant(t, real9, {
      mutate: p => { p.exports['./entry/*'] = './custo*/evidence.*js' },
    })
    fs.mkdirSync(path.join(dir, 'custom'), { recursive: true })
    const evPath = path.join(dir, 'custom', 'evidence.mjs')
    fs.symlinkSync('../index.mjs', evPath)
    assert.throws(
      () => verifyUnpackedPackage(dir, pkg, real9.receipt, real9.file),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err.field === 'package.json#exports',
      'verifyUnpackedPackage must reject symlinked sole match for ./custo*/evidence.*js',
    )
  }
})

// =============================================================================
// 5. [Pi R14 #13] Split #fragment and ?query BEFORE rejecting '\' in pathname
// =============================================================================
test('[Pi R14 #13] allows safe backslash in ?query and #fragment while rejecting backslash in pathname and unsafe backslash-delimited segments', async t => {
  const real0 = buildRealSlotArchive(t, 0)
  const real9 = buildRealSlotArchive(t, 9)

  // (a) Positive cases: backslash ONLY in safe ?query or #fragment
  const acceptCases = [
    {
      label: 'exact Pi R14 #13 counterexample: "./q": "./index.mjs?source=docs\\guide"',
      real: real9,
      mutate: pkg => { pkg.exports['./q'] = './index.mjs?source=docs\\guide' },
      nodeExports: { '.': './index.mjs', './q': './index.mjs?source=docs\\guide' },
      nodeSubpath: 'probe-pkg/q',
      expectedNodeValue: 'index',
    },
    {
      label: 'slot 0 root + ./host with backslash in ?query and #fragment + trailing space',
      real: real0,
      mutate: pkg => {
        pkg.exports['.'] = './server.mjs?source=docs\\guide'
        pkg.exports['./host'] = './adapter/opencode-host.mjs#docs\\guide '
      },
      nodeExports: {
        '.': './server.mjs?source=docs\\guide',
        './host': './adapter/opencode-host.mjs#docs\\guide ',
      },
      nodeSubpath: 'probe-pkg/host',
      expectedNodeValue: 'host',
    },
    {
      label: 'wildcard target with backslash inside ?query and #fragment',
      real: real9,
      mutate: pkg => { pkg.exports['./role/*'] = './*/session-*.mjs?source=docs\\*#ref\\*' },
      nodeExports: { '.': './index.mjs', './role/*': './*/session-*.mjs?source=docs\\*#ref\\*' },
      nodeSubpath: 'probe-pkg/role/adapter',
      expectedNodeValue: 'session-adapter',
    },
  ]

  for (const tc of acceptCases) {
    const nodeRes = await probeRealNode24Esm(t, {
      exportsObj: tc.nodeExports,
      subpath: tc.nodeSubpath,
    })
    assert.equal(nodeRes.ok, true, `Node 24.22.2 must load ${tc.label} (got ${nodeRes.code}: ${nodeRes.message})`)
    assert.equal(nodeRes.value, tc.expectedNodeValue)

    assertAcceptedAcrossAllVerifiers(t, tc.real, {
      label: tc.label,
      mutate: tc.mutate,
    })
  }

  // (b) Negative cases: backslash in pathname, unsafe backslash-delimited segments in ?query/#fragment, missing file, main
  const rejectCases = [
    {
      label: 'backslash in URL pathname ("./adapter\\opencode-host.mjs") rejected',
      real: real9,
      mutate: pkg => { pkg.exports['./host'] = './adapter\\opencode-host.mjs' },
    },
    {
      label: 'backslash in BOTH pathname and ?query rejected',
      real: real9,
      mutate: pkg => { pkg.exports['./host'] = './adapter\\opencode-host.mjs?source=docs\\guide' },
    },
    {
      label: 'unsafe \\..\\ segment in ?query ("./index.mjs?a=\\..\\b") rejected matching Node 24',
      real: real9,
      mutate: pkg => { pkg.exports['./q'] = './index.mjs?a=\\..\\b' },
      nodeExports: { '.': './index.mjs', './q': './index.mjs?a=\\..\\b' },
      nodeSubpath: 'probe-pkg/q',
      expectedNodeErr: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'unsafe /..\\ segment in ?query ("./index.mjs?a=/..\\b") rejected matching Node 24',
      real: real9,
      mutate: pkg => { pkg.exports['./q'] = './index.mjs?a=/..\\b' },
      nodeExports: { '.': './index.mjs', './q': './index.mjs?a=/..\\b' },
      nodeSubpath: 'probe-pkg/q',
      expectedNodeErr: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'unsafe trailing \\.. in ?query ("./index.mjs?a=\\..") rejected matching Node 24',
      real: real9,
      mutate: pkg => { pkg.exports['./q'] = './index.mjs?a=\\..' },
      nodeExports: { '.': './index.mjs', './q': './index.mjs?a=\\..' },
      nodeSubpath: 'probe-pkg/q',
      expectedNodeErr: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'unsafe \\. and \\%2e\\ in ?query rejected matching Node 24',
      real: real9,
      mutate: pkg => { pkg.exports['./q'] = './index.mjs?a=\\%2e\\b' },
      nodeExports: { '.': './index.mjs', './q': './index.mjs?a=\\%2e\\b' },
      nodeSubpath: 'probe-pkg/q',
      expectedNodeErr: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'unsafe \\node_modules\\ in ?query rejected matching Node 24',
      real: real9,
      mutate: pkg => { pkg.exports['./q'] = './index.mjs?a=\\node_modules\\x' },
      nodeExports: { '.': './index.mjs', './q': './index.mjs?a=\\node_modules\\x' },
      nodeSubpath: 'probe-pkg/q',
      expectedNodeErr: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'unsafe \\..\\ in #fragment rejected matching Node 24',
      real: real9,
      mutate: pkg => { pkg.exports['./h'] = './index.mjs#\\..\\b' },
      nodeExports: { '.': './index.mjs', './h': './index.mjs#\\..\\b' },
      nodeSubpath: 'probe-pkg/h',
      expectedNodeErr: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'missing pathname with safe backslash in ?query ("./missing.mjs?source=docs\\guide") rejected',
      real: real9,
      mutate: pkg => { pkg.exports['./q'] = './missing.mjs?source=docs\\guide' },
      nodeExports: { '.': './index.mjs', './q': './missing.mjs?source=docs\\guide' },
      nodeSubpath: 'probe-pkg/q',
      expectedNodeErr: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: 'package.json#main with backslash in query rejected',
      real: real9,
      mutate: pkg => { pkg.main = './index.mjs?source=docs\\guide' },
      expectedField: 'package.json#main',
    },
  ]

  for (const tc of rejectCases) {
    if (tc.nodeExports) {
      const nodeRes = await probeRealNode24Esm(t, {
        exportsObj: tc.nodeExports,
        subpath: tc.nodeSubpath,
      })
      assert.equal(nodeRes.ok, false, `Node 24.22.2 must fail for ${tc.label}`)
      assert.equal(nodeRes.code, tc.expectedNodeErr, `Node 24.22.2 error mismatch for ${tc.label}`)
    }
    assertRejectedAcrossAllVerifiers(t, tc.real, {
      label: tc.label,
      mutate: tc.mutate,
      expectedField: tc.expectedField ?? 'package.json#exports',
    })
  }
})

// =============================================================================
// 6. End-to-end CLI pack, --check, Node 24.22.2 tarball import(), and all 10
//    shipped OpenCode slots clean pass verification
// =============================================================================
test('[OC R12 #9-#11 / Pi R14 #11-#13 / DSH R15 #9] end-to-end pack-line CLI, --check, extracted tarball Node 24.22.2 import(), and all 10 shipped OpenCode slots pass cleanly', async t => {
  // (a) Combined CLI end-to-end test exercising valid export forms together
  const pkgCopy = mkTmpDir(t, 'opencode-r12-cli-pkg-')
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
  cloned.exports['.'] = './index.mjs?source=docs\\guide'
  cloned.exports['./host'] = './adapter/opencode-host.mjs '
  cloned.exports['./entry/*'] = './platfor*/evidence.*js'
  cloned.exports['./role/*'] = './*/session-*.mjs'
  cloned.exports['./compat/*'] = './compat/*.mjs'
  fs.writeFileSync(path.join(pkgCopy, 'package.json'), JSON.stringify(cloned, null, 2) + '\n', 'utf8')

  const out = mkTmpDir(t, 'opencode-r12-cli-out-')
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

  // Extract published tarball and load all 5 subpaths via real Node 24.22.2 ESM
  const extractBase = mkTmpDir(t, 'opencode-r12-cli-node24-')
  const rawExtract = path.join(extractBase, 'raw')
  fs.mkdirSync(rawExtract)
  execFileSync('tar', ['-xzf', path.join(out, slotArchiveName(9)), '-C', rawExtract])
  const pkgDir = path.join(extractBase, 'node_modules', manifest.name)
  fs.mkdirSync(path.dirname(pkgDir), { recursive: true })
  fs.renameSync(path.join(rawExtract, 'package'), pkgDir)
  fs.symlinkSync(path.join(rootDir, 'node_modules'), path.join(pkgDir, 'node_modules'), 'junction')

  for (const [label, spec] of [
    ['root with backslash in ?query', manifest.name],
    ['./host with trailing space', `${manifest.name}/host`],
    ['./entry/m completing .mjs extension', `${manifest.name}/entry/m`],
    ['./role/adapter unshadowed repeated-*', `${manifest.name}/role/adapter`],
    ['./compat/opencode-shims unshadowed single-*', `${manifest.name}/compat/opencode-shims`],
  ]) {
    const runner = path.join(extractBase, `run-${label.replace(/[^a-z0-9]/gi, '_')}.mjs`)
    fs.writeFileSync(runner, `import * as mod from ${JSON.stringify(spec)}\nexport default typeof mod\n`)
    const loaded = await import(pathToFileURL(runner).href)
    assert.equal(loaded.default, 'object', `Node 24.22.2 must load ${label} (${spec})`)
  }

  // (b) CLI rejects single-* zero-match wildcard AND completely shadowed repeated-* wildcard
  for (const [label, extraExports] of [
    ['CLI rejects single-* zero-match wildcard', { './ghost/*': './ghost/*.mjs' }],
    ['CLI rejects completely shadowed repeated-* wildcard', {
      './role/*': './platfor*/evidence.*js',
      './role/m': null,
      './role/m*': null,
      './role/%*': null,
      './role/\t*': null,
      './role/\n*': null,
      './role/\r*': null,
    }],
  ]) {
    const badPkgCopy = mkTmpDir(t, 'opencode-r12-cli-bad-')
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
      fs.cpSync(path.join(rootDir, item), path.join(badPkgCopy, item), { recursive: true })
    }
    fs.symlinkSync(path.join(rootDir, 'node_modules'), path.join(badPkgCopy, 'node_modules'), 'junction')
    const badPkg = structuredClone(manifest)
    Object.assign(badPkg.exports, extraExports)
    fs.writeFileSync(path.join(badPkgCopy, 'package.json'), JSON.stringify(badPkg, null, 2) + '\n', 'utf8')
    const badOut = mkTmpDir(t, 'opencode-r12-cli-bad-out-')
    assert.throws(
      () => execFileSync(process.execPath, [path.join(badPkgCopy, 'scripts', 'pack-line.mjs'), '--slots', '9', '--out', badOut], {
        cwd: badPkgCopy,
        encoding: 'utf8',
        stdio: 'pipe',
      }),
      err => /PACK_INTEGRITY_MISMATCH/.test(String(err?.stderr ?? err?.message ?? '')),
      `${label} must fail with PACK_INTEGRITY_MISMATCH`,
    )
    assert.equal(fs.existsSync(path.join(badOut, slotArchiveName(9))), false, `${label} must not publish archive`)
  }

  // (c) All 10 shipped OpenCode slots pack, verify, and pass --check cleanly
  const outAll = mkTmpDir(t, 'opencode-r12-all10-')
  const allSlots = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]
  const resAll = packLines(allSlots, { out: outAll })
  assert.equal(resAll.admitted.length, 10)
  const snapAll = readPublishedPack(outAll, { verify: true })
  assert.equal(snapAll.verified, true)
  assert.equal(snapAll.compatibility.length, 10)
  const checkAll = packLines(allSlots, { out: outAll, check: true })
  assert.deepEqual(checkAll.sums, resAll.sums)
})

// =============================================================================
// 7. [Pi R15 #13] Wildcard targets in hidden directories (./.*/index.mjs)
//    while still rejecting static '.', '..', 'node_modules' and zero matches
// =============================================================================
test('[Pi R15 #13] allows wildcard targets in hidden directories (./.*/index.mjs, ./..*/index.mjs) while rejecting static dot/node_modules segments, zero matches, and symlinks', async t => {
  const real9 = buildRealSlotArchive(t, 9)

  // (a) Positive cases: hidden-directory wildcards with real archived regular files
  const acceptCases = [
    {
      label: 'Pi R15 #13 exact case: "./parts/*": "./.*/index.mjs" with .generated/index.mjs',
      mutate: pkg => { pkg.exports['./parts/*'] = './.*/index.mjs' },
      extraFiles: [['.generated/index.mjs', "export default 'hidden-gen'\n"]],
      nodeExports: { '.': './index.mjs', './parts/*': './.*/index.mjs' },
      nodeSubpath: 'probe-pkg/parts/generated',
      expectedNodeValue: 'hidden-gen',
    },
    {
      label: 'double-dot-prefixed hidden dir wildcard: "./parts/*": "./..*/index.mjs" with ..generated/index.mjs',
      mutate: pkg => { pkg.exports['./parts/*'] = './..*/index.mjs' },
      extraFiles: [['..generated/index.mjs', "export default 'dotdot-gen'\n"]],
      nodeExports: { '.': './index.mjs', './parts/*': './..*/index.mjs' },
      nodeSubpath: 'probe-pkg/parts/generated',
      expectedNodeValue: 'dotdot-gen',
    },
    {
      label: 'percent-encoded dot in hidden dir wildcard: "./parts/*": "./.%2e*/index.mjs" with ..generated/index.mjs',
      mutate: pkg => { pkg.exports['./parts/*'] = './.%2e*/index.mjs' },
      extraFiles: [['..generated/index.mjs', "export default 'pct-dotdot-gen'\n"]],
      nodeExports: { '.': './index.mjs', './parts/*': './.%2e*/index.mjs' },
      nodeSubpath: 'probe-pkg/parts/generated',
      expectedNodeValue: 'pct-dotdot-gen',
    },
    {
      label: 'repeated-* hidden dir wildcard: "./parts/*": "./.*/*-entry.mjs" with .generated/generated-entry.mjs',
      mutate: pkg => { pkg.exports['./parts/*'] = './.*/*-entry.mjs' },
      extraFiles: [['.generated/generated-entry.mjs', "export default 'hidden-repeat'\n"]],
      nodeExports: { '.': './index.mjs', './parts/*': './.*/*-entry.mjs' },
      nodeSubpath: 'probe-pkg/parts/generated',
      expectedNodeValue: 'hidden-repeat',
    },
    {
      label: 'node_module* prefix wildcard matching safe sibling directory node_modulex/index.mjs',
      mutate: pkg => { pkg.exports['./parts/*'] = './node_module*/index.mjs' },
      extraFiles: [['node_modulex/index.mjs', "export default 'nm-x'\n"]],
      nodeExports: { '.': './index.mjs', './parts/*': './node_module*/index.mjs' },
      nodeSubpath: 'probe-pkg/parts/x',
      expectedNodeValue: 'nm-x',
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

  // (b) Negative cases: zero matching hidden dir, static '.', '..', 'node_modules', or '*' completing 'node_modules'
  const rejectCases = [
    {
      label: '"./parts/*": "./.*/index.mjs" with ZERO matching hidden directories',
      mutate: pkg => { pkg.exports['./parts/*'] = './.*/index.mjs' },
      nodeExports: { '.': './index.mjs', './parts/*': './.*/index.mjs' },
      nodeSubpath: 'probe-pkg/parts/generated',
      expectedNodeErr: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: 'static dot segment "././index.mjs" still rejected',
      mutate: pkg => { pkg.exports['./parts/*'] = '././index.mjs' },
      nodeExports: { '.': './index.mjs', './parts/*': '././index.mjs' },
      nodeSubpath: 'probe-pkg/parts/a',
      expectedNodeErr: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'static dotdot segment "./../index.mjs" still rejected',
      mutate: pkg => { pkg.exports['./parts/*'] = './../index.mjs' },
      nodeExports: { '.': './index.mjs', './parts/*': './../index.mjs' },
      nodeSubpath: 'probe-pkg/parts/a',
      expectedNodeErr: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'static node_modules segment "./node_modules/*.mjs" still rejected',
      mutate: pkg => { pkg.exports['./parts/*'] = './node_modules/*.mjs' },
      extraFiles: [['node_modules/a.mjs', 'export default 1\n']],
      nodeExports: { '.': './index.mjs', './parts/*': './node_modules/*.mjs' },
      nodeSubpath: 'probe-pkg/parts/a',
      expectedNodeErr: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: '"./parts/*": "./node_module*/index.mjs" matching ONLY forbidden node_modules/index.mjs rejected by verifier',
      mutate: pkg => { pkg.exports['./parts/*'] = './node_module*/index.mjs' },
      extraFiles: [['node_modules/index.mjs', 'export default 1\n']],
    },
    {
      label: '"./parts/*": "./.*/index.mjs" with patternMatch "." fails Node 24 ERR_INVALID_MODULE_SPECIFIER and has zero valid matches',
      mutate: pkg => { pkg.exports['./parts/*'] = './.*/index.mjs' },
      nodeExports: { '.': './index.mjs', './parts/*': './.*/index.mjs' },
      nodeSubpath: 'probe-pkg/parts/.',
      expectedNodeErr: 'ERR_INVALID_MODULE_SPECIFIER',
    },
    {
      label: '"./parts/*": "./.*/index.mjs" completely shadowed across raw + %XX + tab/LF/CR',
      mutate: pkg => {
        pkg.exports['./parts/*'] = './.*/index.mjs'
        pkg.exports['./parts/g*'] = null
        pkg.exports['./parts/%*'] = null
        pkg.exports['./parts/\t*'] = null
        pkg.exports['./parts/\n*'] = null
        pkg.exports['./parts/\r*'] = null
      },
      extraFiles: [['.generated/index.mjs', "export default 'shadowed'\n"]],
      nodeExports: {
        '.': './index.mjs',
        './parts/*': './.*/index.mjs',
        './parts/g*': null,
        './parts/%*': null,
        './parts/\t*': null,
        './parts/\n*': null,
        './parts/\r*': null,
      },
      nodeSubpath: 'probe-pkg/parts/\tgenerated',
      expectedNodeErr: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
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
      assert.equal(nodeRes.code, tc.expectedNodeErr, `Node 24.22.2 error mismatch for ${tc.label}`)
    }

    assertRejectedAcrossAllVerifiers(t, real9, {
      label: tc.label,
      mutate: tc.mutate,
      extraFiles: tc.extraFiles ?? [],
    })
  }

  // (c) Symlinked .generated/index.mjs cannot satisfy "./.*/index.mjs"
  if (process.platform !== 'win32') {
    const { dir, pkg } = makeUnpackedVariant(t, real9, {
      mutate: p => { p.exports['./parts/*'] = './.*/index.mjs' },
    })
    fs.mkdirSync(path.join(dir, '.generated'), { recursive: true })
    fs.symlinkSync('../index.mjs', path.join(dir, '.generated', 'index.mjs'))
    assert.throws(
      () => verifyUnpackedPackage(dir, pkg, real9.receipt, real9.file),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err.field === 'package.json#exports',
      'verifyUnpackedPackage must reject symlinked .generated/index.mjs for ./.*/index.mjs',
    )
  }
})

// =============================================================================
// 8. [Pi R15 #14] Exact Node 24.22.2 numeric condition key parity (including
//    canonical decimals & scientific notation in [0, 0xffffffff): "0.5", "1.5",
//    "0.000001", "1e-7", "5e-324", "4294967294.999999")
// =============================================================================
test('[Pi R15 #14] numeric condition key validation matches Node 24.22.2 ERR_INVALID_PACKAGE_CONFIG parity across all verifiers', async t => {
  const real9 = buildRealSlotArchive(t, 9)

  // (a) Keys REJECTED by Node 24.22.2 with ERR_INVALID_PACKAGE_CONFIG
  const rejectedConditionKeys = [
    '0',
    '1',
    '0.5',
    '1.5',
    '0.000001',
    '1e-7',
    '1e-100',
    '5e-324',
    '2147483647.5',
    '4294967294',
    '4294967294.5',
    '4294967294.999999',
  ]

  for (const key of rejectedConditionKeys) {
    const condObj = { [key]: './index.mjs', default: './index.mjs' }
    const nodeRes = await probeRealNode24Esm(t, {
      exportsObj: { '.': condObj },
      subpath: 'probe-pkg',
    })
    assert.equal(nodeRes.ok, false, `Node 24.22.2 must reject numeric condition key ${JSON.stringify(key)}`)
    assert.equal(nodeRes.code, 'ERR_INVALID_PACKAGE_CONFIG', `Node 24.22.2 error mismatch for key ${JSON.stringify(key)}`)

    assertRejectedAcrossAllVerifiers(t, real9, {
      label: `numeric condition key ${JSON.stringify(key)} at root export`,
      mutate: pkg => { pkg.exports['.'] = condObj },
    })
  }

  // Also reject decimal numeric condition keys nested inside fallback arrays & inactive branches
  for (const [label, rootExport] of [
    ['decimal condition key "1.5" inside fallback array', [{ 1.5: './index.mjs' }, './index.mjs']],
    ['decimal condition key "0.5" nested under inactive types branch', { types: { 0.5: './index.mjs' }, default: './index.mjs' }],
    ['scientific condition key "1e-7" under subpath export', { '1e-7': './index.mjs', default: './index.mjs' }],
  ]) {
    assertRejectedAcrossAllVerifiers(t, real9, {
      label,
      mutate: pkg => { pkg.exports['.'] = rootExport },
    })
  }

  // (b) Keys ACCEPTED as non-numeric custom conditions by Node 24.22.2
  //     (note: dot-prefixed keys like ".5" are intentionally disallowed by the
  //      condition-key "." prefix guard in pack-line.mjs)
  const acceptedConditionKeys = [
    '4294967295',
    '4294967295.5',
    '-1',
    '-0.5',
    '-0',
    '01',
    '0.0',
    '1.0',
    '1e5',
    '1e-6',
    '0x1',
    'Infinity',
    '-Infinity',
    'NaN',
    ' 1 ',
  ]

  for (const key of acceptedConditionKeys) {
    const condObj = { [key]: './index.mjs', default: './index.mjs' }
    const nodeRes = await probeRealNode24Esm(t, {
      exportsObj: { '.': condObj },
      subpath: 'probe-pkg',
    })
    assert.equal(nodeRes.ok, true, `Node 24.22.2 must accept non-array-index condition key ${JSON.stringify(key)} (got ${nodeRes.code})`)
    assert.equal(nodeRes.value, 'index')

    assertAcceptedAcrossAllVerifiers(t, real9, {
      label: `non-array-index condition key ${JSON.stringify(key)} falls through to default`,
      mutate: pkg => { pkg.exports['.'] = condObj },
    })
  }
})
