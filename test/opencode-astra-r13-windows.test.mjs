// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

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


const native = name => fileURLToPath(new URL('../platform/native/' + name, import.meta.url))
const sha256 = value => createHash('sha256').update(value, 'utf8').digest('hex')

function mkTmpDir(t, prefix) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  t.after(() => __ufWinSafeRm(dir))
  return dir
}

// Minimal .NET BinaryWriter / BinaryReader codec for .acl journal round-trip tests
function encode7BitInt(value) {
  const bytes = []
  let v = value >>> 0
  while (v >= 0x80) {
    bytes.push((v | 0x80) & 0xff)
    v >>>= 7
  }
  bytes.push(v & 0xff)
  return Buffer.from(bytes)
}

function makeBinaryWriter() {
  const chunks = []
  return {
    writeString(s) {
      const buf = Buffer.from(s, 'utf8')
      chunks.push(encode7BitInt(buf.length), buf)
    },
    writeBool(b) {
      chunks.push(Buffer.from([b ? 1 : 0]))
    },
    writeInt32(n) {
      const buf = Buffer.alloc(4)
      buf.writeInt32LE(n, 0)
      chunks.push(buf)
    },
    toBuffer() {
      return Buffer.concat(chunks)
    },
  }
}

function makeBinaryReader(buf) {
  let pos = 0
  return {
    get position() { return pos },
    get length() { return buf.length },
    readBool() {
      assert.ok(pos < buf.length, 'unexpected EOF reading bool')
      return buf[pos++] !== 0
    },
    readInt32() {
      assert.ok(pos + 4 <= buf.length, 'unexpected EOF reading int32')
      const n = buf.readInt32LE(pos)
      pos += 4
      return n
    },
    readString() {
      let len = 0
      let shift = 0
      while (true) {
        assert.ok(pos < buf.length, 'unexpected EOF reading 7-bit string length')
        const b = buf[pos++]
        len |= (b & 0x7f) << shift
        if ((b & 0x80) === 0) break
        shift += 7
      }
      assert.ok(pos + len <= buf.length, 'unexpected EOF reading string payload')
      const s = buf.subarray(pos, pos + len).toString('utf8')
      pos += len
      return s
    },
  }
}

function writeV6AclJournal(filePath, opts) {
  const {
    id,
    sid,
    app = false,
    workspace,
    readOnly = false,
    deniedPaths = [],
    readPaths = [],
    restoreLabel = false,
    originalLabel = '',
    skipWorkspaceAcl = false,
    workspaceFileId = '',
    deniedFileIds = [],
    readPathFileIds = [],
    workspaceWasNullDacl = false,
    deniedWasNullDacl = [],
    readPathWasNullDacl = [],
    workspaceReleased = false,
  } = opts
  const w = makeBinaryWriter()
  w.writeString(id)
  w.writeString(sid)
  w.writeBool(app)
  w.writeString(workspace)
  w.writeBool(readOnly)
  w.writeInt32(deniedPaths.length)
  for (const p of deniedPaths) w.writeString(p)
  for (const p of readPaths) w.writeString(p)
  w.writeString('')
  w.writeBool(restoreLabel)
  w.writeString(originalLabel)
  w.writeBool(skipWorkspaceAcl)
  w.writeInt32(0)
  w.writeString(workspaceFileId)
  w.writeInt32(deniedFileIds.length)
  for (const fid of deniedFileIds) w.writeString(fid)
  w.writeInt32(readPathFileIds.length)
  for (const fid of readPathFileIds) w.writeString(fid)
  w.writeBool(workspaceWasNullDacl)
  w.writeInt32(deniedWasNullDacl.length)
  for (const fl of deniedWasNullDacl) w.writeBool(fl)
  w.writeInt32(readPathWasNullDacl.length)
  for (const fl of readPathWasNullDacl) w.writeBool(fl)
  w.writeBool(workspaceReleased)
  fs.writeFileSync(filePath, w.toBuffer())
}

function readAclJournal(filePath) {
  const buf = fs.readFileSync(filePath)
  const r = makeBinaryReader(buf)
  const id = r.readString()
  const sid = r.readString()
  const app = r.readBool()
  const workspace = r.readString()
  const readOnly = r.readBool()
  const count = r.readInt32()
  const deniedPaths = []
  for (let i = 0; i < count; ++i) deniedPaths.push(r.readString())
  const extraReadPaths = []
  let restoreLabel = false
  let originalLabel = ''
  let skipWorkspaceAcl = false
  let workspaceFileId = ''
  let deniedFileIds = null
  let extraReadFileIds = null
  let workspaceWasNullDacl = false
  let deniedWasNullDacl = null
  let extraReadWasNullDacl = null
  let workspaceReleased = false
  while (r.position < r.length) {
    const entry = r.readString()
    if (entry.length === 0) {
      restoreLabel = r.readBool()
      originalLabel = r.readString()
      if (r.position < r.length) {
        skipWorkspaceAcl = r.readBool()
        const nullCount = r.readInt32()
        for (let i = 0; i < nullCount; ++i) r.readString()
        if (r.position < r.length) workspaceFileId = r.readString()
        if (r.position < r.length) {
          const dCount = r.readInt32()
          deniedFileIds = []
          for (let i = 0; i < dCount; ++i) deniedFileIds.push(r.readString())
        }
        if (r.position < r.length) {
          const rCount = r.readInt32()
          extraReadFileIds = []
          for (let i = 0; i < rCount; ++i) extraReadFileIds.push(r.readString())
        }
        if (r.position < r.length) {
          workspaceWasNullDacl = r.readBool()
          const dnCount = r.readInt32()
          deniedWasNullDacl = []
          for (let i = 0; i < dnCount; ++i) deniedWasNullDacl.push(r.readBool())
          const rnCount = r.readInt32()
          extraReadWasNullDacl = []
          for (let i = 0; i < rnCount; ++i) extraReadWasNullDacl.push(r.readBool())
          if (r.position < r.length) {
            workspaceReleased = r.readBool()
          }
        }
      }
      break
    }
    extraReadPaths.push(entry)
  }
  return {
    id, sid, app, workspace, readOnly, deniedPaths, extraReadPaths,
    restoreLabel, originalLabel, skipWorkspaceAcl, workspaceFileId,
    deniedFileIds, extraReadFileIds, workspaceWasNullDacl, deniedWasNullDacl,
    extraReadWasNullDacl, workspaceReleased,
  }
}

// =============================================================================
// 1. [OC R13 #10 (P1)] Eliminate mixed-binary NTFS rolling-upgrade split in BOTH
//    launch orders (old -> new AND new -> old) using SINGLE canonical 64-bit
//    NTFS state-<fid64>.json (legacyCompat JSON) while still adopting & retiring
//    stray intermediate FID128: files on NTFS, keeping ReFS strictly 128-bit ONLY
//    (ExtendedFileIdType = 2), and preserving OC R12 #16 active sandbox SIDs!
// =============================================================================
test('[OC R13 #10] Confirmed NTFS uses SINGLE canonical 64-bit state-<fid64>.json (legacyCompat JSON) eliminating old->new & new->old split, retires stray FID128 on NTFS, keeps ReFS strictly 128-bit ONLY, and preserves OC R12 #16', t => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const handleIdFn = cs.match(/static bool TryGetHandleFileIdentity\([\s\S]*?\n    \}/)
  const peerFn = cs.match(/static bool TryGetHandleNtfsUpgradePeerFileId\([\s\S]*?\n    \}/)
  const preferCanonFn = cs.match(/static string PreferCanonicalFileId\([\s\S]*?\n    \}/)
  const pickExtFn = cs.match(/static string PickExtendedFileId\([\s\S]*?\n    \}/)
  const pickLegFn = cs.match(/static string PickLegacyNtfsFileId\([\s\S]*?\n    \}/)
  const saveRollFn = cs.match(/static void SaveRollingNtfsStateAndRetireSuperseded\([\s\S]*?\n    \}/)
  const acqFn = cs.match(/static SharedPathState AcquirePathState\([\s\S]*?\n    \}/)
  const acqSecFn = cs.match(/static bool AcquireSecondaryNullDaclStateIfNeeded\([\s\S]*?\n    \}/)
  const relFn = cs.match(/static void ReleasePathState\([\s\S]*?\n    \}/)
  const sweepFn = cs.match(/static void SweepOrphanSharedStates\([\s\S]*?\n    \}/)
  const singleVolFn = cs.match(/static bool TryOpenSingleVolumeByFileId\([\s\S]*?\n    \}/)
  const collectKnownFn = cs.match(/static List<SecurityIdentifier> CollectKnownActiveSandboxSids\([\s\S]*?\n    \}/)
  const collectOwnFn = cs.match(/static void CollectTrackedActiveOwnRestrictedSids\([\s\S]*?\n    \}/)
  assert.ok(
    handleIdFn && peerFn && preferCanonFn && pickExtFn && pickLegFn && saveRollFn &&
    acqFn && acqSecFn && relFn && sweepFn && singleVolFn && collectKnownFn && collectOwnFn,
  )

  // Structural checks:
  // 1) TryGetHandleFileIdentity uses 64-bit NTFS FRN ("FID:") for fresh capture on confirmed NTFS,
  //    rejects 64-bit FID: on ReFS, and strictly requires 128-bit FILE_ID_INFO on ReFS!
  assert.match(handleIdFn[0], /if \(IsLegacyFileIdentityFormat\(expectedFileId\) \|\| \(isNtfs && String\.IsNullOrEmpty\(expectedFileId\)\)\)/)
  assert.match(handleIdFn[0], /if \(!isNtfs\)\s*\{\s*return false;\s*\}/)
  assert.match(handleIdFn[0], /GetFileInformationByHandleEx\(handle, FileIdInfo, out idInfo/)
  assert.match(handleIdFn[0], /ReFS handle returned zero 128-bit FILE_ID_INFO; refusing 64-bit fallback/)
  assert.match(handleIdFn[0], /Failed to read required 128-bit FILE_ID_INFO on ReFS handle/)

  // 2) PreferCanonicalFileId selects confirmed-NTFS FID: first, then FID128: (ReFS);
  //    old PreferExtendedFileId and dual-write HasLegacyIdentityHolders branches are gone!
  assert.doesNotMatch(cs, /static string PreferExtendedFileId\s*\(/)
  assert.doesNotMatch(cs, /HasLegacyIdentityHolders|HasCurrentIdentityHolders/)
  assert.match(preferCanonFn[0], /if \(IsLegacyFileIdentityFormat\(a\)\) return a;\s*if \(IsLegacyFileIdentityFormat\(b\)\) return b;\s*if \(IsExtendedFileIdentityFormat\(a\)\) return a;\s*if \(IsExtendedFileIdentityFormat\(b\)\) return b;/)

  // 3) SaveRollingNtfsStateAndRetireSuperseded writes ONE SINGLE state-<fid64>.json (legacyCompat: true) on NTFS
  //    and ALWAYS retires any stray state-<fid128>.json; writes state-<fid128>.json (legacyCompat: false) on ReFS!
  assert.match(saveRollFn[0], /if \(hasLegacy\)\s*\{\s*string legacyPath = SharedStateFile\(authDir, legacyHash\);\s*state\.FileId = legacyNtfsFileId;\s*SaveSharedState\(legacyPath, state, workspaceOwner, isPerUser, extraWriters, workspaceHandle, true\);\s*keepCanonicalPaths\.Add\(CanonicalTargetPath\(legacyPath\)\);\s*if \(hasExt && !String\.Equals\(extHash, legacyHash, StringComparison\.OrdinalIgnoreCase\)\)\s*\{\s*toRetire\.Add\(SharedStateFile\(authDir, extHash\)\);\s*\}\s*\}/)
  assert.match(saveRollFn[0], /else if \(hasExt\)\s*\{\s*string extPath = SharedStateFile\(authDir, extHash\);\s*state\.FileId = extFileId;\s*SaveSharedState\(extPath, state, workspaceOwner, isPerUser, extraWriters, workspaceHandle, false\);\s*keepCanonicalPaths\.Add\(CanonicalTargetPath\(extPath\)\);\s*\}/)
  assert.doesNotMatch(saveRollFn[0], /canSyncMixedNtfs|legacyCopy/, 'ZERO dual-write mirror logic may remain in SaveRollingNtfsStateAndRetireSuperseded')

  // 4) ReFS OpenFileById strictly requires ExtendedFileIdType=2 and forbids 64-bit FID:
  assert.match(singleVolFn[0], /if \(isReFS\)\s*\{\s*throw new IOException\("Legacy 64-bit File-ID/)
  assert.match(singleVolFn[0], /Type = ExtendedFileIdType,/)

  // 5) All state lifecycle methods wire PreferCanonicalFileId / PickExtendedFileId / PickLegacyNtfsFileId
  for (const [name, fn] of [['AcquirePathState', acqFn], ['AcquireSecondaryNullDaclStateIfNeeded', acqSecFn], ['ReleasePathState', relFn], ['SweepOrphanSharedStates', sweepFn]]) {
    assert.match(fn[0], /PickExtendedFileId\(/, `${name} must call PickExtendedFileId`)
    assert.match(fn[0], /PickLegacyNtfsFileId\(/, `${name} must call PickLegacyNtfsFileId`)
    assert.match(fn[0], /SaveRollingNtfsStateAndRetireSuperseded\(/, `${name} must persist via SaveRollingNtfsStateAndRetireSuperseded`)
  }

  // 6) OC R12 #16 + cross-account NTFS deterministic SID derivation:
  //    TryDeriveRestrictedTokenSid(profile) derives S-1-5-21-<u0>-<u1>-<u2>-<u3> via SHA-256("UnitFlow-RestrictedToken-SID:" + profile)
  //    in BOTH Run() AND CollectKnownActiveSandboxSids so cross-account User B on NTFS recognizes User A's active synthetic SID
  //    strictly from legacy {pid, startTimeUtc, id} JSON with zero extra fields!
  const isProfFn = cs.match(/static bool IsUnitFlowProfileName\(string profile\)\s*\{[\s\S]*?\n    \}/)
  const deriveSidFn = cs.match(/static SecurityIdentifier TryDeriveRestrictedTokenSid\(string profile\)\s*\{[\s\S]*?\n    \}/)
  const runFn = cs.match(/public static int Run\([\s\S]*?\n    \}/)
  assert.ok(isProfFn && deriveSidFn && runFn)
  assert.match(isProfFn[0], /UnitFlowProfileNameRegex\.IsMatch\(profile\)/)
  assert.match(deriveSidFn[0], /if \(!IsUnitFlowProfileName\(profile\)\) return null;/)
  assert.match(deriveSidFn[0], /SHA256\.Create\(\)/)
  assert.match(deriveSidFn[0], /"UnitFlow-RestrictedToken-SID:" \+ profile/)
  assert.match(deriveSidFn[0], /"S-1-5-21-\{0\}-\{1\}-\{2\}-\{3\}"/)
  assert.match(runFn[0], /principal = TryDeriveRestrictedTokenSid\(profile\);/)
  assert.match(collectKnownFn[0], /if \(IsUnitFlowProfileName\(h\.Id\)\)\s*\{\s*SecurityIdentifier derivedSid = TryDeriveRestrictedTokenSid\(h\.Id\);/)
  assert.match(collectKnownFn[0], /CollectTrackedActiveOwnRestrictedSids\(/)
  assert.match(collectOwnFn[0], /FileIdMatchesLiveOrLegacyNtfs\(journalTargetFileIds\[f\], targetFileId, targetPeerFileId\)/)

  // File-backed mixed-binary NTFS + ReFS state-machine traces:
  const root = mkTmpDir(t, 'opencode-r13-10-ntfs-singlekey-')
  const grantsDir = path.join(root, 'grants')
  fs.mkdirSync(grantsDir)

  const FID64 = 'FID:11223344:00000001:00000002'
  const FID128 = 'FID128:aabbccdd11223344:00000000000000000000000100000002'
  const REFS_FID128 = 'FID128:fedcba9876543210:0102030405060708090a0b0c0d0e0f10'
  const MEDIUM = 'S:(ML;;NW;;;ME)'
  const LOW = 'S:(ML;OICI;NW;;;LW)'

  const statePath64 = path.join(grantsDir, `state-${sha256(FID64)}.json`)
  const statePath128 = path.join(grantsDir, `state-${sha256(FID128)}.json`)
  const statePathRefs = path.join(grantsDir, `state-${sha256(REFS_FID128)}.json`)

  // Strict pre-upgrade binary parser: throws on ANY unknown holder field (sandboxSid / identityVersion)!
  function parseStrictPreUpgradeState(raw) {
    const parsed = JSON.parse(raw)
    const allowedHolderKeys = new Set(['pid', 'startTimeUtc', 'id'])
    for (const h of parsed.holders || []) {
      for (const k of Object.keys(h)) {
        if (!allowedHolderKeys.has(k)) {
          throw new Error(`Unknown holder field: ${k}`)
        }
      }
    }
    return parsed
  }

  function serializeState(st, legacyCompat) {
    return JSON.stringify({
      canonicalPath: st.canonicalPath,
      fileId: st.fileId,
      originalLabelSddl: st.originalLabelSddl,
      appliedLowLabel: st.appliedLowLabel,
      wasNullDacl: st.wasNullDacl,
      holders: st.holders.map(h => (legacyCompat
        ? { pid: h.pid, startTimeUtc: h.startTimeUtc, id: h.id }
        : {
            pid: h.pid,
            startTimeUtc: h.startTimeUtc,
            id: h.id,
            ...(h.sandboxSid ? { sandboxSid: h.sandboxSid } : {}),
            ...(h.identityVersion ? { identityVersion: h.identityVersion } : {}),
          })),
    })
  }

  function captureIds(fsName) {
    if (fsName === 'NTFS') return { primary: FID64, peer: FID128 }
    if (fsName === 'ReFS') return { primary: REFS_FID128, peer: null }
    throw new Error(`Unsupported FS ${fsName}`)
  }

  function mergeHolders(lists, excludeId, liveSet) {
    const byId = new Map()
    for (const list of lists) {
      for (const h of list) {
        if (excludeId && h.id === excludeId) continue
        if (!liveSet.has(h.id)) continue
        const prev = byId.get(h.id)
        if (prev) {
          if ((h.identityVersion || 0) > (prev.identityVersion || 0)) prev.identityVersion = h.identityVersion
          if (!prev.sandboxSid && h.sandboxSid) prev.sandboxSid = h.sandboxSid
        } else {
          byId.set(h.id, { ...h })
        }
      }
    }
    return [...byId.values()]
  }

  // Pre-upgrade ("old") binary ONLY knows 64-bit NTFS FID64 & strict 3-field holder parser!
  function oldBinaryAcquire(profile, env) {
    const loaded = fs.existsSync(statePath64)
      ? parseStrictPreUpgradeState(fs.readFileSync(statePath64, 'utf8'))
      : null
    const liveHolders = loaded ? loaded.holders.filter(h => h.id !== profile && env.live.has(h.id)) : []
    const appliedLow = Boolean(loaded && loaded.appliedLowLabel)
    const originalLabelSddl = appliedLow ? loaded.originalLabelSddl : env.liveLabel
    const next = {
      canonicalPath: 'C:\\Work',
      fileId: FID64,
      originalLabelSddl,
      appliedLowLabel: true,
      wasNullDacl: Boolean(loaded && loaded.wasNullDacl),
      holders: [...liveHolders, { pid: 100, startTimeUtc: 1, id: profile }],
    }
    fs.writeFileSync(statePath64, serializeState(next, true))
    env.liveLabel = LOW
  }

  function oldBinaryRelease(profile, env) {
    if (!fs.existsSync(statePath64)) return
    const loaded = parseStrictPreUpgradeState(fs.readFileSync(statePath64, 'utf8'))
    loaded.holders = loaded.holders.filter(h => h.id !== profile && env.live.has(h.id))
    if (loaded.holders.length === 0) {
      if (loaded.appliedLowLabel) {
        env.restores.push({ by: profile, to: loaded.originalLabelSddl })
        env.liveLabel = loaded.originalLabelSddl
      }
      fs.rmSync(statePath64, { force: true })
    } else {
      fs.writeFileSync(statePath64, serializeState(loaded, true))
    }
  }

  // Upgraded R13 ("new") binary:
  // - On confirmed NTFS: single canonical state-<fid64>.json (legacyCompat: true) + adopts/retires stray state-<fid128>.json
  // - On confirmed ReFS: strictly 128-bit state-<fid128>.json (legacyCompat: false)
  function newR13Acquire(fsName, profile, env, sandboxSid = null) {
    const { primary, peer } = captureIds(fsName)
    const candidateFiles = [primary, ...(peer ? [peer] : [])].map(fid => path.join(grantsDir, `state-${sha256(fid)}.json`))
    const existingFiles = candidateFiles.filter(f => fs.existsSync(f))
    const loaded = existingFiles.map(f => JSON.parse(fs.readFileSync(f, 'utf8')))
    const holders = mergeHolders(loaded.map(s => s.holders), profile, env.live)
    holders.push({ pid: 200, startTimeUtc: 2, id: profile, sandboxSid, identityVersion: 2 })
    const appliedLowCarrier = loaded.find(s => s.appliedLowLabel)
    const out = {
      canonicalPath: fsName === 'ReFS' ? 'R:\\RefsWork' : 'C:\\Work',
      fileId: primary,
      originalLabelSddl: appliedLowCarrier ? appliedLowCarrier.originalLabelSddl : env.liveLabel,
      appliedLowLabel: true,
      wasNullDacl: loaded.some(s => s.wasNullDacl),
      holders,
    }
    const isNtfs = fsName === 'NTFS'
    const keepFile = path.join(grantsDir, `state-${sha256(primary)}.json`)
    fs.writeFileSync(keepFile, serializeState(out, isNtfs))
    for (const f of candidateFiles) {
      if (f !== keepFile && fs.existsSync(f)) fs.rmSync(f, { force: true })
    }
    env.liveLabel = LOW
  }

  function newR13Release(fsName, profile, env) {
    const { primary, peer } = captureIds(fsName)
    const candidateFiles = [primary, ...(peer ? [peer] : [])].map(fid => path.join(grantsDir, `state-${sha256(fid)}.json`))
    const existingFiles = candidateFiles.filter(f => fs.existsSync(f))
    if (existingFiles.length === 0) return
    const loaded = existingFiles.map(f => JSON.parse(fs.readFileSync(f, 'utf8')))
    const holders = mergeHolders(loaded.map(s => s.holders), profile, env.live)
    if (holders.length === 0) {
      const carrier = loaded.find(s => s.appliedLowLabel)
      if (carrier) {
        env.restores.push({ by: profile, to: carrier.originalLabelSddl })
        env.liveLabel = carrier.originalLabelSddl
      }
      for (const f of existingFiles) fs.rmSync(f, { force: true })
      return
    }
    const carrier = loaded.find(s => s.appliedLowLabel)
    const out = {
      canonicalPath: fsName === 'ReFS' ? 'R:\\RefsWork' : 'C:\\Work',
      fileId: primary,
      originalLabelSddl: carrier ? carrier.originalLabelSddl : MEDIUM,
      appliedLowLabel: Boolean(carrier),
      wasNullDacl: loaded.some(s => s.wasNullDacl),
      holders,
    }
    const isNtfs = fsName === 'NTFS'
    const keepFile = path.join(grantsDir, `state-${sha256(primary)}.json`)
    fs.writeFileSync(keepFile, serializeState(out, isNtfs))
    for (const f of candidateFiles) {
      if (f !== keepFile && fs.existsSync(f)) fs.rmSync(f, { force: true })
    }
  }

  // Trace A: NTFS `old -> new` in BOTH exit orders (new exits first, AND old exits first)
  for (const exitFirst of ['new', 'old']) {
    const env = { live: new Set(['OldH1', 'NewH2']), liveLabel: MEDIUM, restores: [] }
    oldBinaryAcquire('OldH1', env)
    newR13Acquire('NTFS', 'NewH2', env, 'S-1-5-21-1-2-3-50')
    assert.equal(fs.existsSync(statePath64), true, `old->new (${exitFirst}): canonical state-<fid64>.json MUST exist`)
    assert.equal(fs.existsSync(statePath128), false, `old->new (${exitFirst}): ZERO state-<fid128>.json may be written on NTFS`)
    // Pre-upgrade binary MUST parse the shared state file with zero unknown holder fields!
    const parsedByOld = parseStrictPreUpgradeState(fs.readFileSync(statePath64, 'utf8'))
    assert.deepEqual(parsedByOld.holders.map(h => h.id), ['OldH1', 'NewH2'])

    if (exitFirst === 'new') {
      env.live.delete('NewH2')
      newR13Release('NTFS', 'NewH2', env)
      assert.deepEqual(env.restores, [], 'old->new: MUST NOT restore while OldH1 is still running')
      assert.equal(env.liveLabel, LOW)
      assert.equal(fs.existsSync(statePath64), true)
      assert.equal(fs.existsSync(statePath128), false)
      env.live.delete('OldH1')
      oldBinaryRelease('OldH1', env)
      assert.deepEqual(env.restores, [{ by: 'OldH1', to: MEDIUM }])
    } else {
      env.live.delete('OldH1')
      oldBinaryRelease('OldH1', env)
      assert.deepEqual(env.restores, [], 'old->new: OldH1 MUST see NewH2 in shared state-<fid64>.json and NOT restore early')
      assert.equal(env.liveLabel, LOW)
      assert.equal(fs.existsSync(statePath64), true)
      env.live.delete('NewH2')
      newR13Release('NTFS', 'NewH2', env)
      assert.deepEqual(env.restores, [{ by: 'NewH2', to: MEDIUM }])
    }
    assert.equal(env.liveLabel, MEDIUM)
    assert.equal(fs.existsSync(statePath64), false)
    assert.equal(fs.existsSync(statePath128), false)
  }

  // Trace B: NTFS `new -> old` in BOTH exit orders (old exits first, AND new exits first) — exact R13 #10 counterexample!
  for (const exitFirst of ['old', 'new']) {
    const env = { live: new Set(['NewH1', 'OldH2']), liveLabel: MEDIUM, restores: [] }
    newR13Acquire('NTFS', 'NewH1', env, 'S-1-5-21-1-2-3-51')
    assert.equal(fs.existsSync(statePath64), true, `new->old (${exitFirst}): NewH1 MUST write canonical state-<fid64>.json on NTFS`)
    assert.equal(fs.existsSync(statePath128), false, `new->old (${exitFirst}): NewH1 MUST NOT write state-<fid128>.json on NTFS`)

    // Pre-upgrade OldH2 joins AFTER NewH1 -> MUST read the exact same state-<fid64>.json cleanly with ZERO split!
    oldBinaryAcquire('OldH2', env)
    const shared = parseStrictPreUpgradeState(fs.readFileSync(statePath64, 'utf8'))
    assert.deepEqual(shared.holders.map(h => h.id), ['NewH1', 'OldH2'],
      `new->old (${exitFirst}): OldH2 MUST join NewH1 in ONE single state-<fid64>.json (zero split!)`)
    assert.equal(shared.originalLabelSddl, MEDIUM,
      `new->old (${exitFirst}): OldH2 MUST preserve NewH1's original MEDIUM label instead of capturing LOW!`)

    if (exitFirst === 'old') {
      env.live.delete('OldH2')
      oldBinaryRelease('OldH2', env)
      assert.deepEqual(env.restores, [], 'new->old: OldH2 exiting first MUST see NewH1 alive and NOT prematurely restore MEDIUM!')
      assert.equal(env.liveLabel, LOW)
      assert.equal(fs.existsSync(statePath64), true)
      env.live.delete('NewH1')
      newR13Release('NTFS', 'NewH1', env)
      assert.deepEqual(env.restores, [{ by: 'NewH1', to: MEDIUM }])
    } else {
      env.live.delete('NewH1')
      newR13Release('NTFS', 'NewH1', env)
      assert.deepEqual(env.restores, [], 'new->old: NewH1 exiting first MUST see OldH2 alive and preserve state-<fid64>.json')
      assert.equal(env.liveLabel, LOW)
      assert.equal(fs.existsSync(statePath64), true)
      assert.equal(fs.existsSync(statePath128), false)
      env.live.delete('OldH2')
      oldBinaryRelease('OldH2', env)
      assert.deepEqual(env.restores, [{ by: 'OldH2', to: MEDIUM }])
    }
    assert.equal(env.liveLabel, MEDIUM)
    assert.equal(fs.existsSync(statePath64), false)
    assert.equal(fs.existsSync(statePath128), false)
  }

  // Trace C: Stray intermediate R12 `state-<fid128>.json` on NTFS is adopted, merged into `state-<fid64>.json`, and retired!
  fs.writeFileSync(statePath128, JSON.stringify({
    canonicalPath: 'C:\\Work',
    fileId: FID128,
    originalLabelSddl: MEDIUM,
    appliedLowLabel: true,
    wasNullDacl: true,
    holders: [{ pid: 150, startTimeUtc: 15, id: 'StrayR12H1', sandboxSid: 'S-1-5-21-9-9-9-1', identityVersion: 2 }],
  }))
  const envStray = { live: new Set(['StrayR12H1', 'NewR13H2', 'OldH3']), liveLabel: LOW, restores: [] }
  newR13Acquire('NTFS', 'NewR13H2', envStray)
  assert.equal(fs.existsSync(statePath64), true, 'Canonical state-<fid64>.json created after adopting stray FID128')
  assert.equal(fs.existsSync(statePath128), false, 'Stray intermediate state-<fid128>.json on NTFS MUST be retired immediately')
  const consolidated = parseStrictPreUpgradeState(fs.readFileSync(statePath64, 'utf8'))
  assert.equal(consolidated.fileId, FID64)
  assert.equal(consolidated.originalLabelSddl, MEDIUM)
  assert.equal(consolidated.wasNullDacl, true)
  assert.deepEqual(consolidated.holders.map(h => h.id), ['StrayR12H1', 'NewR13H2'])
  // Pre-upgrade OldH3 joining next immediately sees BOTH StrayR12H1 & NewR13H2!
  oldBinaryAcquire('OldH3', envStray)
  assert.deepEqual(
    parseStrictPreUpgradeState(fs.readFileSync(statePath64, 'utf8')).holders.map(h => h.id),
    ['StrayR12H1', 'NewR13H2', 'OldH3'],
  )
  envStray.live.delete('StrayR12H1')
  envStray.live.delete('NewR13H2')
  newR13Release('NTFS', 'NewR13H2', envStray)
  assert.deepEqual(envStray.restores, [])
  envStray.live.delete('OldH3')
  oldBinaryRelease('OldH3', envStray)
  assert.deepEqual(envStray.restores, [{ by: 'OldH3', to: MEDIUM }])
  assert.equal(fs.existsSync(statePath64), false)

  // Trace D: Confirmed ReFS stays strictly 128-bit ONLY (persists SandboxSid + IdentityVersion, NEVER 64-bit!)
  const envRefs = { live: new Set(['RefsH1']), liveLabel: MEDIUM, restores: [] }
  newR13Acquire('ReFS', 'RefsH1', envRefs, 'S-1-5-21-77-88-99-1')
  assert.equal(fs.existsSync(statePathRefs), true, 'ReFS MUST persist 128-bit state-<fid128>.json')
  assert.equal(fs.existsSync(statePath64), false, 'ReFS MUST NEVER create 64-bit state-<fid64>.json')
  const refsJson = JSON.parse(fs.readFileSync(statePathRefs, 'utf8'))
  assert.equal(refsJson.fileId, REFS_FID128)
  assert.equal(refsJson.holders[0].sandboxSid, 'S-1-5-21-77-88-99-1', 'ReFS persists SandboxSid for cross-account OC R12 #16')
  assert.equal(refsJson.holders[0].identityVersion, 2)
  envRefs.live.delete('RefsH1')
  newR13Release('ReFS', 'RefsH1', envRefs)
  assert.deepEqual(envRefs.restores, [{ by: 'RefsH1', to: MEDIUM }])
  assert.equal(fs.existsSync(statePathRefs), false)

  // Trace E: Cross-account NTFS Tier 3 overlap — User A writes strictly legacy {pid, startTimeUtc, id} JSON
  //          (no sandboxSid field!) and User B cannot read User A's %LOCALAPPDATA% .acl journal, yet User B
  //          derives User A's EXACT synthetic S-1-5-21-* SID via TryDeriveRestrictedTokenSid(holder.Id)!
  const deriveRestrictedSid = profile => {
    if (!/^UnitFlow\.[0-9a-f]{32}$/.test(profile)) return null
    const digest = createHash('sha256').update('UnitFlow-RestrictedToken-SID:' + profile, 'utf8').digest()
    return `S-1-5-21-${digest.readUInt32LE(0)}-${digest.readUInt32LE(4)}-${digest.readUInt32LE(8)}-${digest.readUInt32LE(12)}`
  }
  const userAProfile = 'UnitFlow.0123456789abcdef0123456789abcdef'
  const userASid = deriveRestrictedSid(userAProfile)
  assert.match(userASid, /^S-1-5-21-\d+-\d+-\d+-\d+$/)
  assert.equal(deriveRestrictedSid('InvalidProfile'), null, 'Non-UnitFlow profile IDs MUST return null')

  const envCross = { live: new Set([userAProfile]), liveLabel: MEDIUM, restores: [] }
  newR13Acquire('NTFS', userAProfile, envCross, userASid)
  const crossOnDisk = parseStrictPreUpgradeState(fs.readFileSync(statePath64, 'utf8'))
  assert.equal('sandboxSid' in crossOnDisk.holders[0], false, 'NTFS state-<fid64>.json stays strictly 3-field legacy JSON')
  const userBKnownActiveSids = new Set(
    crossOnDisk.holders
      .filter(h => envCross.live.has(h.id))
      .map(h => deriveRestrictedSid(h.id))
      .filter(Boolean),
  )
  assert.equal(userBKnownActiveSids.has(userASid), true,
    'Cross-account User B on NTFS MUST derive User A active synthetic SID strictly from legacy {pid, startTimeUtc, id} holder JSON!')
  assert.equal(userBKnownActiveSids.has('S-1-5-21-999-888-777-1001'), false,
    'Unknown S-1-5-21-* domain SIDs MUST NOT be admitted')
  envCross.live.delete(userAProfile)
  newR13Release('NTFS', userAProfile, envCross)
  assert.equal(fs.existsSync(statePath64), false)
})

// =============================================================================
// 2. [OC R13 #11 (P2)] Failed GetVolumeInformationByHandleW (INCLUDING Win32
//    errors 2, 3, 123, 5, or empty name) MUST fail closed in strict mode —
//    NEVER swallowing volume-query failures or returning true with null peer!
// =============================================================================
test('[OC R13 #11] GetHandleFileSystemNameStrict throws UnauthorizedAccessException (5) / IOException on ANY GetVolumeInformationByHandleW failure (including Win32 errors 2, 3, 123, and empty name) — never returning true with null peer', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const fsStrictFn = cs.match(/static string GetHandleFileSystemNameStrict\(SafeFileHandle handle, string contextPath\)\s*\{[\s\S]*?\n    \}/)
  const handleIdFn = cs.match(/static bool TryGetHandleFileIdentity\([\s\S]*?\n    \}/)
  const peerFn = cs.match(/static bool TryGetHandleNtfsUpgradePeerFileId\([\s\S]*?\n    \}/)
  const identitiesFn = cs.match(/static bool TryGetNtfsFileIdentities\([\s\S]*?\n    \}/)
  const singleVolFn = cs.match(/static bool TryOpenSingleVolumeByFileId\([\s\S]*?\n    \}/)
  assert.ok(fsStrictFn && handleIdFn && peerFn && identitiesFn && singleVolFn)

  // Structural checks:
  // 1) GetHandleFileSystemNameStrict NEVER treats 2/3/123 as path absence; throws UnauthorizedAccessException on 5 and IOException on ALL other errors or empty name!
  assert.doesNotMatch(fsStrictFn[0], /IsDefinitivePathAbsenceWin32Error/, 'Already-open handle volume query MUST NEVER treat 2/3/123 as path absence')
  assert.match(fsStrictFn[0], /if \(!TryGetHandleFileSystemName\(handle, out fsName, out fsErr\) \|\| String\.IsNullOrEmpty\(fsName\)\)/)
  assert.match(fsStrictFn[0], /if \(fsErr == 5\)\s*throw new UnauthorizedAccessException/)
  assert.match(fsStrictFn[0], /throw new IOException\(\s*"Indeterminate volume filesystem type from GetVolumeInformationByHandleW/)

  // 2) TryGetHandleFileIdentity & TryGetHandleNtfsUpgradePeerFileId call GetHandleFileSystemNameStrict and NEVER swallow 2/3/123 on open handles!
  assert.match(handleIdFn[0], /string fsName = GetHandleFileSystemNameStrict\(handle, contextPath\);/)
  assert.doesNotMatch(handleIdFn[0], /IsDefinitivePathAbsenceWin32Error/, 'TryGetHandleFileIdentity on an already-open handle MUST NOT swallow 2/3/123')
  assert.match(peerFn[0], /string fsName = GetHandleFileSystemNameStrict\(handle, contextPath\);/)
  assert.doesNotMatch(peerFn[0], /IsDefinitivePathAbsenceWin32Error/, 'TryGetHandleNtfsUpgradePeerFileId on an already-open handle MUST NOT swallow 2/3/123')
  assert.match(singleVolFn[0], /volFsName = GetHandleFileSystemNameStrict\(volHandle, volumeLabel\);/)

  // 3) TryGetNtfsFileIdentities passes contextPath to BOTH helpers and only uses IsDefinitivePathAbsenceWin32Error on CreateFileW pathname open!
  assert.match(identitiesFn[0], /TryGetHandleFileIdentity\(handle, expectedFileId, strictErrors, out primaryFileId, out isReparse, path\)/)
  assert.match(identitiesFn[0], /TryGetHandleNtfsUpgradePeerFileId\(handle, primaryFileId, strictErrors, out peerId, path\)/)

  // Behavioral simulation reproducing OC R13 #11:
  class UnauthorizedAccessErr extends Error {}
  class IOErr extends Error {}

  function getHandleFileSystemNameStrict(volQueryResult, contextPath) {
    if (!volQueryResult.ok || !volQueryResult.fsName) {
      if (volQueryResult.win32Error === 5) {
        throw new UnauthorizedAccessErr(`Access denied reading volume filesystem name via GetVolumeInformationByHandleW for ${contextPath}`)
      }
      throw new IOErr(
        `Indeterminate volume filesystem type from GetVolumeInformationByHandleW for ${contextPath}: win32=${volQueryResult.win32Error || 'empty'}`,
      )
    }
    return volQueryResult.fsName
  }

  function tryGetNtfsFileIdentitiesStrict({ openResult, volQuery1, volQuery2, fid64, fid128 }, contextPath) {
    // Only CreateFileW pathname open may map 2/3/123 to definitive path absence (false)!
    if (!openResult.ok) {
      if ([2, 3, 123].includes(openResult.win32Error)) return { ok: false, primary: null, peer: null }
      if (openResult.win32Error === 5) throw new UnauthorizedAccessErr('CreateFileW denied')
      throw new IOErr(`CreateFileW err ${openResult.win32Error}`)
    }
    // Once handle is OPEN, BOTH primary capture and peer capture call GetHandleFileSystemNameStrict!
    const fs1 = getHandleFileSystemNameStrict(volQuery1, contextPath)
    const primary = fs1 === 'NTFS' ? fid64 : fid128
    const fs2 = getHandleFileSystemNameStrict(volQuery2, contextPath)
    const peer = fs2 === 'NTFS' ? fid128 : null
    return { ok: true, primary, peer }
  }

  const FID64 = 'FID:11223344:00000001:00000002'
  const FID128 = 'FID128:aabbccdd11223344:00000000000000000000000100000002'

  // Case 1: Pathname CreateFileW returns 2/3/123 -> genuine path absence (false)
  for (const errCode of [2, 3, 123]) {
    const res = tryGetNtfsFileIdentitiesStrict({
      openResult: { ok: false, win32Error: errCode },
    }, 'C:\\Missing')
    assert.deepEqual(res, { ok: false, primary: null, peer: null })
  }

  // Case 2: Handle OPENED, primary ID obtained, then GetVolumeInformationByHandleW fails with 2, 3, 123, 32, or empty string on peer query ->
  //         MUST throw IOException (NEVER returning { ok: true, peer: null }!)
  for (const failQuery of [
    { ok: false, win32Error: 2, fsName: '' },
    { ok: false, win32Error: 3, fsName: '' },
    { ok: false, win32Error: 123, fsName: '' },
    { ok: false, win32Error: 32, fsName: '' },
    { ok: true, win32Error: 0, fsName: '' },
  ]) {
    assert.throws(
      () => tryGetNtfsFileIdentitiesStrict({
        openResult: { ok: true },
        volQuery1: { ok: true, fsName: 'NTFS' },
        volQuery2: failQuery,
        fid64: FID64,
        fid128: FID128,
      }, 'C:\\Work'),
      IOErr,
      `Peer GetVolumeInformationByHandleW failure (${JSON.stringify(failQuery)}) MUST throw IOException instead of returning true with null peer!`,
    )
    assert.throws(
      () => tryGetNtfsFileIdentitiesStrict({
        openResult: { ok: true },
        volQuery1: failQuery,
        volQuery2: { ok: true, fsName: 'NTFS' },
        fid64: FID64,
        fid128: FID128,
      }, 'C:\\Work'),
      IOErr,
      `Primary GetVolumeInformationByHandleW failure (${JSON.stringify(failQuery)}) MUST throw IOException!`,
    )
  }

  // Case 3: GetVolumeInformationByHandleW error 5 -> throws UnauthorizedAccessException!
  assert.throws(
    () => tryGetNtfsFileIdentitiesStrict({
      openResult: { ok: true },
      volQuery1: { ok: true, fsName: 'NTFS' },
      volQuery2: { ok: false, win32Error: 5, fsName: '' },
      fid64: FID64,
      fid128: FID128,
    }, 'C:\\Work'),
    UnauthorizedAccessErr,
  )

  // Case 4: Healthy NTFS handle returns BOTH primary FID64 and peer FID128; healthy ReFS returns primary FID128 and peer null
  assert.deepEqual(
    tryGetNtfsFileIdentitiesStrict({
      openResult: { ok: true },
      volQuery1: { ok: true, fsName: 'NTFS' },
      volQuery2: { ok: true, fsName: 'NTFS' },
      fid64: FID64,
      fid128: FID128,
    }, 'C:\\Work'),
    { ok: true, primary: FID64, peer: FID128 },
  )
  assert.deepEqual(
    tryGetNtfsFileIdentitiesStrict({
      openResult: { ok: true },
      volQuery1: { ok: true, fsName: 'ReFS' },
      volQuery2: { ok: true, fsName: 'ReFS' },
      fid64: FID64,
      fid128: FID128,
    }, 'R:\\Work'),
    { ok: true, primary: FID128, peer: null },
  )
})

// =============================================================================
// 3. [OC R13 #12 (P1)] Pinned-handle live-label idempotency guard
//    (liveLabel == LowIntegritySddl) & preserve fallback OriginalLabel intact
//    in .acl journal until File.Delete(record) runs AFTER ReleasePathState!
// =============================================================================
test('[OC R13 #12] RestoreMandatoryLabelOnHandle checks live Mandatory Integrity Label == Low on the same pinned handle before SetSecurityInfo, and Undo preserves restoreLabel/OriginalLabel intact until File.Delete across ALL 4 crash & admin-change scenarios', t => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const readLabelFn = cs.match(/static string ReadMandatoryLabelSddlFromHandle\(SafeFileHandle handle, string pathHint\)\s*\{[\s\S]*?\n    \}/)
  const restoreHandleFn = cs.match(/static void RestoreMandatoryLabelOnHandle\(SafeFileHandle handle, string pathHint, string originalSddl\)\s*\{[\s\S]*?\n    \}/)
  const restoreLabelFn = cs.match(/static void RestoreMandatoryLabel\(string path, string originalSddl, string expectedFileId, SafeFileHandle liveVolumeHintHandle = null\)\s*\{[\s\S]*?\n    \}/)
  const isLauncherLowFn = cs.match(/static bool IsLauncherAppliedLowIntegrityLabelSddl\(string sddl\)\s*\{[\s\S]*?\n    \}/)
  const undoFn = cs.match(/static void Undo\(string directory, string userDirectory, FileStream journal\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(readLabelFn && restoreHandleFn && restoreLabelFn && isLauncherLowFn && undoFn)

  // Structural checks:
  // 1) RestoreMandatoryLabel requests READ_CONTROL | WRITE_OWNER | FILE_READ_ATTRIBUTES on BOTH direct & OpenFileById handles
  const maskMatches = restoreLabelFn[0].match(/READ_CONTROL \| WRITE_OWNER \| FILE_READ_ATTRIBUTES/g) || []
  assert.equal(maskMatches.length, 2, 'RestoreMandatoryLabel MUST request READ_CONTROL | WRITE_OWNER | FILE_READ_ATTRIBUTES on BOTH direct CreateFileW and TryOpenPinnedHandleByNtfsFileId')

  // 2) ReadMandatoryLabelSddlFromHandle uses GetSecurityInfo(handle, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION, ...) with zero pathname APIs
  assert.match(readLabelFn[0], /GetSecurityInfo\(handle, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION,/)
  assert.doesNotMatch(readLabelFn[0], /GetNamedSecurityInfoW/)

  // 3) [Pi R17 #4 & #5] IsLauncherAppliedLowIntegrityLabelSddl strictly requires BOTH OI & CI flags (OICI/CIOI ONLY, non-inherited), NW/0x1 rights, and LW/S-1-16-4096 trustee!
  assert.ok(
    cs.includes('@"\\AS:(?:[A-Za-z]*)\\(ML;(?:OICI|CIOI);(?:NW|0x1);;;(?:LW|S-1-16-4096)\\)\\z"'),
    'LauncherAppliedLowLabelSddlRegex MUST require BOTH OI & CI (OICI|CIOI), NW|0x1 rights, and LW|S-1-16-4096 trustee',
  )
  assert.match(isLauncherLowFn[0], /LauncherAppliedLowLabelSddlRegex\.IsMatch\(sddl\.Trim\(\)\)/)

  // 4) RestoreMandatoryLabelOnHandle reads liveLabelSddl on the exact same pinned handle and guards with IsLauncherAppliedLowIntegrityLabelSddl BEFORE SetSecurityInfo
  const readIdx = restoreHandleFn[0].indexOf('string liveLabelSddl = ReadMandatoryLabelSddlFromHandle(handle, pathHint);')
  const guardIdx = restoreHandleFn[0].indexOf('if (!IsLauncherAppliedLowIntegrityLabelSddl(liveLabelSddl) || IsLauncherAppliedLowIntegrityLabelSddl(originalSddl))')
  const setSecIdx = restoreHandleFn[0].indexOf('SetSecurityInfo(handle, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION,')
  assert.ok(readIdx > 0 && guardIdx > readIdx && setSecIdx > guardIdx,
    'RestoreMandatoryLabelOnHandle MUST read liveLabelSddl and guard !IsLauncherAppliedLowIntegrityLabelSddl(liveLabelSddl) || IsLauncherAppliedLowIntegrityLabelSddl(originalSddl) BEFORE SetSecurityInfo!')

  // 5) Undo NEVER wipes restoreLabel / originalLabel from the .acl journal before ReleasePathState
  assert.doesNotMatch(cs, /MarkJournalWorkspaceLabelReleased/, 'Pre-release journal wipe helper MarkJournalWorkspaceLabelReleased must be removed')
  assert.doesNotMatch(undoFn[0], /journal\.WriteByte\(/, 'Undo must NEVER overwrite bytes in the .acl journal before ReleasePathState')
  assert.match(undoFn[0], /ReleasePathState\(directory, userDirectory, workspace, id, legacyRestoreLabelForCall, originalLabel, workspaceFileId\);/)

  // File-backed behavioral simulation of ALL 4+ crash, admin-change, and Pi R17 #4/#5 scenarios:
  const root = mkTmpDir(t, 'opencode-r13-12-label-idempotency-')
  const FID_WS = 'FID:11223344:00000001:00000009'
  const LOW_NON_INHERIT = 'S:(ML;;NW;;;LW)'
  const LOW_OICI = 'S:(ML;OICI;NW;;;LW)'
  const LOW_CIOI = 'S:(ML;CIOI;0x1;;;LW)'
  const LOW_SID = 'S:(ML;OICI;NW;;;S-1-16-4096)'
  const MEDIUM = 'S:(ML;;NW;;;ME)'
  const HIGH = 'S:(ML;;NW;;;HI)'

  const launcherLowRe = /^S:(?:[A-Za-z]*)\(ML;(?:OICI|CIOI);(?:NW|0x1);;;(?:LW|S-1-16-4096)\)$/i
  function isLauncherAppliedLowLabelSddl(sddl) {
    if (!sddl) return false
    return launcherLowRe.test(sddl.trim())
  }

  // Verify Pi R17 #4 & #5 exact flag/rights/trustee precision:
  for (const exact of [LOW_OICI, LOW_CIOI, LOW_SID, 's:(ml;oici;nw;;;lw)', 'S:AI(ML;OICI;0X1;;;S-1-16-4096)']) {
    assert.equal(isLauncherAppliedLowLabelSddl(exact), true, `${exact} MUST match as launcher-applied OICI Low Integrity`)
  }
  for (const nonMatch of [
    '', 'S:', MEDIUM, HIGH,
    LOW_NON_INHERIT,                 // empty flags "" — non-inheritable!
    'S:(ML;OI;NW;;;LW)',             // OI-only!
    'S:(ML;CI;NW;;;LW)',             // CI-only!
    'S:(ML;OICIID;NW;;;LW)',         // ID inherited!
    'S:(ML;OICI;NR;;;LW)',           // NR rights instead of NW!
    'S:(ML;OICI;NW;;;S-1-16-40960)', // prefix collision!
    'S:(ML;OICI;NW;;;LW)(ML;;NW;;;HI)',
  ]) {
    assert.equal(isLauncherAppliedLowLabelSddl(nonMatch), false, `${nonMatch} MUST NOT match as launcher-applied OICI Low Integrity`)
  }

  function restoreMandatoryLabelOnPinnedHandle(env, originalSddl) {
    const liveLabel = env.liveLabel
    if (!isLauncherAppliedLowLabelSddl(liveLabel) || isLauncherAppliedLowLabelSddl(originalSddl)) {
      return false // idempotent skip — ZERO SetSecurityInfo calls!
    }
    env.setSecurityInfoCalls.push({ from: liveLabel, to: originalSddl })
    env.liveLabel = originalSddl
    return true
  }

  function runUndoAndDelete(aclPath, statePath, env) {
    // Undo does NOT mutate/wipe aclPath before ReleasePathState!
    const parsed = readAclJournal(aclPath)
    if (env.crashBeforeRelease) {
      env.crashBeforeRelease = false
      throw new Error('Crash before ReleasePathState')
    }
    const legacyRestore = !parsed.workspaceReleased && parsed.restoreLabel
    if (fs.existsSync(statePath)) {
      const st = JSON.parse(fs.readFileSync(statePath, 'utf8'))
      st.holders = st.holders.filter(h => h.id !== parsed.id)
      if (st.holders.length === 0) {
        if (st.appliedLowLabel) {
          restoreMandatoryLabelOnPinnedHandle(env, st.originalLabelSddl)
        }
        if (env.failStateDeleteOnce) {
          env.failStateDeleteOnce = false
          throw new Error('Crash / EACCES deleting shared state AFTER RestoreMandatoryLabel succeeded')
        }
        fs.rmSync(statePath)
      }
    } else if (legacyRestore) {
      restoreMandatoryLabelOnPinnedHandle(env, parsed.originalLabel)
    }
    if (env.failJournalDeleteOnce) {
      env.failJournalDeleteOnce = false
      throw new Error('Crash / EACCES deleting .acl journal AFTER ReleasePathState succeeded')
    }
    fs.rmSync(aclPath)
  }

  // Scenario 1: Interrupted no-shared-state fallback BEFORE ReleasePathState ->
  //             .acl journal STILL preserves restoreLabel=true & originalLabel=MEDIUM -> replay restores ONCE!
  {
    const acl1 = path.join(root, 's1.acl')
    const st1 = path.join(root, 's1-missing-state.json') // absent -> no-shared-state fallback!
    writeV6AclJournal(acl1, {
      id: 'UnitFlow.s1',
      sid: 'S-1-5-21-1-2-3-1',
      workspace: 'C:\\Work',
      restoreLabel: true,
      originalLabel: MEDIUM,
      workspaceFileId: FID_WS,
      workspaceReleased: false,
    })
    const env = { liveLabel: LOW_OICI, setSecurityInfoCalls: [], crashBeforeRelease: true }
    assert.throws(() => runUndoAndDelete(acl1, st1, env), /Crash before ReleasePathState/)
    // Journal MUST still contain restoreLabel=true & originalLabel=MEDIUM untouched!
    const afterCrash = readAclJournal(acl1)
    assert.equal(afterCrash.restoreLabel, true)
    assert.equal(afterCrash.originalLabel, MEDIUM)
    assert.equal(env.liveLabel, LOW_OICI)
    assert.equal(env.setSecurityInfoCalls.length, 0)

    // Replay restores ONCE from preserved journal fallback and deletes journal cleanly!
    runUndoAndDelete(acl1, st1, env)
    assert.deepEqual(env.setSecurityInfoCalls, [{ from: LOW_OICI, to: MEDIUM }])
    assert.equal(env.liveLabel, MEDIUM)
    assert.equal(fs.existsSync(acl1), false)
  }

  // Scenario 2: Interrupted AFTER RestoreMandatoryLabel restored Low -> Medium, BEFORE DeleteStateFileDirect
  //             (shared-state delete failed), AND admin changes Medium -> High ->
  //             replay MUST see liveLabel == High (!= Low), skip SetSecurityInfo (ZERO double-restore!),
  //             and delete stale shared state & journal cleanly!
  {
    const acl2 = path.join(root, 's2.acl')
    const st2 = path.join(root, 's2-state.json')
    writeV6AclJournal(acl2, {
      id: 'UnitFlow.s2',
      sid: 'S-1-5-21-1-2-3-2',
      workspace: 'C:\\Work',
      restoreLabel: true,
      originalLabel: MEDIUM,
      workspaceFileId: FID_WS,
      workspaceReleased: false,
    })
    fs.writeFileSync(st2, JSON.stringify({
      canonicalPath: 'C:\\Work',
      fileId: FID_WS,
      originalLabelSddl: MEDIUM,
      appliedLowLabel: true,
      holders: [{ pid: 1, startTimeUtc: 1, id: 'UnitFlow.s2' }],
    }))
    const env = { liveLabel: LOW_OICI, setSecurityInfoCalls: [], failStateDeleteOnce: true }
    assert.throws(() => runUndoAndDelete(acl2, st2, env), /deleting shared state/)
    assert.equal(env.setSecurityInfoCalls.length, 1)
    assert.equal(env.liveLabel, MEDIUM)
    assert.equal(fs.existsSync(st2), true, 'Shared state survived failed delete')
    assert.equal(fs.existsSync(acl2), true, '.acl journal survived failed delete')

    // Admin upgrades workspace label Medium -> High before replay!
    env.liveLabel = HIGH

    // Replay MUST skip SetSecurityInfo and clean up BOTH stale state and .acl journal!
    runUndoAndDelete(acl2, st2, env)
    assert.equal(env.setSecurityInfoCalls.length, 1, 'ZERO double-restore after shared-state delete failure!')
    assert.equal(env.liveLabel, HIGH, 'Admin High label MUST NOT be overwritten back to Medium!')
    assert.equal(fs.existsSync(st2), false)
    assert.equal(fs.existsSync(acl2), false)
  }

  // Scenario 3: Interrupted AFTER ReleasePathState restored Low -> Medium AND deleted shared state,
  //             BEFORE File.Delete(record) (journal delete failed), AND admin changes Medium -> High ->
  //             replay sees no shared state, keeps fallback label intact, checks liveLabel == High (!= Low),
  //             skips SetSecurityInfo (ZERO double-restore!), and deletes .acl journal cleanly!
  {
    const acl3 = path.join(root, 's3.acl')
    const st3 = path.join(root, 's3-state.json')
    writeV6AclJournal(acl3, {
      id: 'UnitFlow.s3',
      sid: 'S-1-5-21-1-2-3-3',
      workspace: 'C:\\Work',
      restoreLabel: true,
      originalLabel: MEDIUM,
      workspaceFileId: FID_WS,
      workspaceReleased: false,
    })
    fs.writeFileSync(st3, JSON.stringify({
      canonicalPath: 'C:\\Work',
      fileId: FID_WS,
      originalLabelSddl: MEDIUM,
      appliedLowLabel: true,
      holders: [{ pid: 1, startTimeUtc: 1, id: 'UnitFlow.s3' }],
    }))
    const env = { liveLabel: LOW_SID, setSecurityInfoCalls: [], failJournalDeleteOnce: true }
    assert.throws(() => runUndoAndDelete(acl3, st3, env), /deleting \.acl journal/)
    assert.equal(env.setSecurityInfoCalls.length, 1)
    assert.equal(env.liveLabel, MEDIUM)
    assert.equal(fs.existsSync(st3), false, 'Shared state already deleted')
    assert.equal(fs.existsSync(acl3), true, '.acl journal still on disk with restoreLabel intact')

    // Admin upgrades workspace label Medium -> High before replay!
    env.liveLabel = HIGH

    runUndoAndDelete(acl3, st3, env)
    assert.equal(env.setSecurityInfoCalls.length, 1, 'ZERO double-restore after journal delete failure!')
    assert.equal(env.liveLabel, HIGH, 'Admin High label MUST NOT be clobbered by .acl fallback replay!')
    assert.equal(fs.existsSync(acl3), false)
  }

  // Scenario 4: Interrupted after restoring default Medium ("") with NO admin change, plus pre-existing Low workspace ->
  //             replay sees liveLabel == "" (!= Low) -> skips redundant SetSecurityInfo; originalSddl == Low -> skips SetSecurityInfo!
  {
    const acl4 = path.join(root, 's4.acl')
    const st4 = path.join(root, 's4-state.json')
    writeV6AclJournal(acl4, {
      id: 'UnitFlow.s4',
      sid: 'S-1-5-21-1-2-3-4',
      workspace: 'C:\\Work',
      restoreLabel: true,
      originalLabel: '',
      workspaceFileId: FID_WS,
      workspaceReleased: false,
    })
    fs.writeFileSync(st4, JSON.stringify({
      canonicalPath: 'C:\\Work',
      fileId: FID_WS,
      originalLabelSddl: '',
      appliedLowLabel: true,
      holders: [{ pid: 1, startTimeUtc: 1, id: 'UnitFlow.s4' }],
    }))
    const env = { liveLabel: LOW_OICI, setSecurityInfoCalls: [], failStateDeleteOnce: true }
    assert.throws(() => runUndoAndDelete(acl4, st4, env), /deleting shared state/)
    assert.equal(env.setSecurityInfoCalls.length, 1)
    assert.equal(env.liveLabel, '')

    // Replay skips redundant SetSecurityInfo when liveLabel is already "" (!= Low)
    runUndoAndDelete(acl4, st4, env)
    assert.equal(env.setSecurityInfoCalls.length, 1, 'MUST skip redundant SetSecurityInfo when label is already restored')
    assert.equal(fs.existsSync(st4), false)
    assert.equal(fs.existsSync(acl4), false)

    // Pre-existing exact launcher-applied OICI Low Integrity originalSddl never invokes SetSecurityInfo
    const envAlreadyLow = { liveLabel: LOW_OICI, setSecurityInfoCalls: [] }
    assert.equal(restoreMandatoryLabelOnPinnedHandle(envAlreadyLow, LOW_OICI), false)
    assert.equal(envAlreadyLow.setSecurityInfoCalls.length, 0)

    // [Pi R17 #4] Originally non-inheritable S:(ML;;NW;;;LW) workspace IS restored back to S:(ML;;NW;;;LW)
    // after provisioning applied S:(ML;OICI;NW;;;LW)!
    const envPi17_4 = { liveLabel: LOW_OICI, setSecurityInfoCalls: [] }
    assert.equal(restoreMandatoryLabelOnPinnedHandle(envPi17_4, LOW_NON_INHERIT), true)
    assert.deepEqual(envPi17_4.setSecurityInfoCalls, [{ from: LOW_OICI, to: LOW_NON_INHERIT }])
    assert.equal(envPi17_4.liveLabel, LOW_NON_INHERIT)

    // [Pi R17 #5] If an admin changes the live launcher label S:(ML;OICI;NW;;;LW) -> non-inheritable S:(ML;;NW;;;LW)
    // (or OI-only / CI-only), cleanup MUST NOT overwrite the admin's change back to MEDIUM!
    for (const adminEdited of [LOW_NON_INHERIT, 'S:(ML;OI;NW;;;LW)', 'S:(ML;CI;NW;;;LW)']) {
      const envPi17_5 = { liveLabel: adminEdited, setSecurityInfoCalls: [] }
      assert.equal(restoreMandatoryLabelOnPinnedHandle(envPi17_5, MEDIUM), false,
        `Admin-edited live label ${adminEdited} MUST NOT be overwritten back to MEDIUM!`)
      assert.equal(envPi17_5.setSecurityInfoCalls.length, 0)
      assert.equal(envPi17_5.liveLabel, adminEdited)
    }
  }
})

// =============================================================================
// 4. [DSH R16 #13 (P2) — Proactive Cross-Pollination] Secondary
//    AcquireSecondaryNullDaclStateIfNeeded AND AcquirePathState MUST verify
//    pre-captured expectedFileId via HandleMatchesExpectedFileIdentity &
//    state.FileId == expectedFileId fail-closed against A -> B TOCTOU swaps!
// =============================================================================
test('[DSH R16 #13] AcquireSecondaryNullDaclStateIfNeeded and AcquirePathState verify pre-captured expectedFileId via HandleMatchesExpectedFileIdentity fail-closed so A -> B swaps NEVER register holder B while recording A', t => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const matchFn = cs.match(/static bool HandleMatchesExpectedFileIdentity\([\s\S]*?\n    \}/)
  const acqFn = cs.match(/static SharedPathState AcquirePathState\([\s\S]*?\n    \}/)
  const acqSecFn = cs.match(/static bool AcquireSecondaryNullDaclStateIfNeeded\([\s\S]*?\n    \}/)
  const provFn = cs.match(/static void Provision\(Resources resources,[\s\S]*?\n    \}/)
  assert.ok(matchFn && acqFn && acqSecFn && provFn)

  // Structural checks:
  // 1) HandleMatchesExpectedFileIdentity checks non-reparse + exact File-ID equality on pinned handle
  assert.match(matchFn[0], /TryGetHandleFileIdentity\(handle, expectedFileId, true, out liveFileId, out isReparse, contextPath\)/)
  assert.match(matchFn[0], /if \(isReparse\) return false;/)
  assert.match(matchFn[0], /String\.Equals\(liveFileId, expectedFileId, StringComparison\.Ordinal\)/)

  // 2) AcquirePathState accepts optional expectedFileId, checks pre-lock AND under-lock pinned HandleMatchesExpectedFileIdentity,
  //    and verifies final state.FileId == expectedFileId fail-closed!
  assert.match(acqFn[0], /string expectedFileId = null\)/)
  assert.match(acqFn[0], /if \(!String\.IsNullOrEmpty\(expectedFileId\) &&\s*\(!hasLiveFileId \|\| String\.IsNullOrEmpty\(liveFileId\) \|\| !String\.Equals\(liveFileId, expectedFileId, StringComparison\.Ordinal\)\)\)/)
  assert.match(acqFn[0], /if \(!HandleMatchesExpectedFileIdentity\(pinnedWorkspaceHandle, pinnedExpectedFileId, out pinnedLiveFileId, out pinnedIsReparse, workspace\)\)/)
  assert.match(acqFn[0], /if \(!String\.IsNullOrEmpty\(expectedFileId\) && !String\.Equals\(state\.FileId, expectedFileId, StringComparison\.Ordinal\)\)/)
  assert.ok(
    acqFn[0].indexOf('HandleMatchesExpectedFileIdentity(') < acqFn[0].indexOf('SaveRollingNtfsStateAndRetireSuperseded('),
    'AcquirePathState MUST verify HandleMatchesExpectedFileIdentity on pinned handle BEFORE registering any holder!',
  )

  // 3) AcquireSecondaryNullDaclStateIfNeeded verifies pre-lock File-ID, under-lock pinned HandleMatchesExpectedFileIdentity,
  //    AND stateToSave.FileId == expectedFileId BEFORE & AFTER SaveRollingNtfsStateAndRetireSuperseded!
  assert.match(acqSecFn[0], /if \(!TryGetNtfsFileIdentities\(targetPath, expectedFileId, true, out liveFileId, out peerNtfsFileId\) \|\|\s*String\.IsNullOrEmpty\(liveFileId\) \|\|\s*!String\.Equals\(liveFileId, expectedFileId, StringComparison\.Ordinal\)\)/)
  assert.match(acqSecFn[0], /if \(!HandleMatchesExpectedFileIdentity\(pinnedHandle, expectedFileId, out pinnedFileId, out isReparse, targetPath\)\)/)
  assert.match(acqSecFn[0], /if \(!String\.Equals\(stateToSave\.FileId, expectedFileId, StringComparison\.Ordinal\)/)
  assert.ok(
    acqSecFn[0].indexOf('HandleMatchesExpectedFileIdentity(') < acqSecFn[0].indexOf('GetSecurityInfo(pinnedHandle,'),
    'AcquireSecondaryNullDaclStateIfNeeded MUST verify HandleMatchesExpectedFileIdentity BEFORE reading DACL or registering holder!',
  )
  assert.ok(
    acqSecFn[0].indexOf('HandleMatchesExpectedFileIdentity(') < acqSecFn[0].indexOf('SaveRollingNtfsStateAndRetireSuperseded('),
    'AcquireSecondaryNullDaclStateIfNeeded MUST verify HandleMatchesExpectedFileIdentity BEFORE saving state!',
  )

  // 4) Provision passes pre-captured File-IDs into AcquireSecondaryNullDaclStateIfNeeded
  assert.match(provFn[0], /AcquireSecondaryNullDaclStateIfNeeded\(\s*sharedDirectory, userDirectory, effectiveDenied\[i\], fid,/)
  assert.match(provFn[0], /AcquireSecondaryNullDaclStateIfNeeded\(\s*sharedDirectory, userDirectory, readPaths\[i\], fid,/)

  // File-backed behavioral simulation reproducing A -> B TOCTOU swap!
  const root = mkTmpDir(t, 'opencode-r13-dsh16-13-toctou-')
  const grantsDir = path.join(root, 'grants')
  fs.mkdirSync(grantsDir)

  const FID_A = 'FID:11223344:00000001:0000000a'
  const FID_B = 'FID:11223344:00000001:0000000b'
  const TARGET_PATH = 'C:\\Work\\Secondary'
  const statePathFor = fid => path.join(grantsDir, `state-${sha256(fid)}.json`)

  function simulateAcquireSecondary({ liveFs, swapAfterPreLock = null }, targetPath, expectedFileId, profile) {
    // Step 1: Pre-lock identity check
    const preObj = liveFs.get(targetPath)
    if (!preObj || preObj.reparse || preObj.fileId !== expectedFileId) {
      throw new Error(`Secondary target NTFS/ReFS File-ID mismatch inspecting NULL-DACL state on ${targetPath}`)
    }
    // Optional attacker race: swap directory A -> B AFTER pre-lock check and BEFORE opening pinnedHandle under lock!
    if (swapAfterPreLock) {
      liveFs.set(targetPath, swapAfterPreLock)
    }
    // Step 2: Under lock, open pinned handle & run HandleMatchesExpectedFileIdentity
    const pinnedObj = liveFs.get(targetPath)
    if (!pinnedObj) throw new Error('Secondary target unavailable')
    if (pinnedObj.reparse) throw new Error('Reparse point in sandbox grant')
    if (pinnedObj.fileId !== expectedFileId) {
      throw new Error(`Secondary target NTFS/ReFS File-ID mismatch on pinned handle inspecting NULL-DACL state on ${targetPath}`)
    }
    if (!pinnedObj.nullDacl) return false
    const secState = {
      canonicalPath: targetPath,
      fileId: pinnedObj.fileId,
      wasNullDacl: true,
      holders: [{ id: profile }],
    }
    if (secState.fileId !== expectedFileId) {
      throw new Error('Secondary target persisted File-ID diverged from expectedFileId')
    }
    fs.writeFileSync(statePathFor(secState.fileId), JSON.stringify(secState))
    return true
  }

  // Case A: A -> B swap BEFORE AcquireSecondaryNullDaclStateIfNeeded -> rejects fail-closed, ZERO state written for B!
  {
    const liveFs = new Map([[TARGET_PATH, { fileId: FID_B, reparse: false, nullDacl: true }]])
    assert.throws(
      () => simulateAcquireSecondary({ liveFs }, TARGET_PATH, FID_A, 'Launch1'),
      /File-ID mismatch inspecting NULL-DACL state/,
    )
    assert.equal(fs.existsSync(statePathFor(FID_B)), false, 'MUST NEVER register holder under swapped directory B!')
    assert.equal(fs.existsSync(statePathFor(FID_A)), false, 'MUST NOT create stale state for A on failed swap!')
  }

  // Case B: A -> B swap BETWEEN pre-lock capture and pinned handle open under lock -> HandleMatchesExpectedFileIdentity rejects!
  {
    const liveFs = new Map([[TARGET_PATH, { fileId: FID_A, reparse: false, nullDacl: true }]])
    assert.throws(
      () => simulateAcquireSecondary({
        liveFs,
        swapAfterPreLock: { fileId: FID_B, reparse: false, nullDacl: true },
      }, TARGET_PATH, FID_A, 'Launch2'),
      /File-ID mismatch on pinned handle/,
    )
    assert.equal(fs.existsSync(statePathFor(FID_B)), false, 'Under-lock A -> B swap MUST NEVER register holder under B!')
    assert.equal(fs.existsSync(statePathFor(FID_A)), false)
  }

  // Case C: A -> Junction swap under lock -> HandleMatchesExpectedFileIdentity rejects reparse point!
  {
    const liveFs = new Map([[TARGET_PATH, { fileId: FID_A, reparse: false, nullDacl: true }]])
    assert.throws(
      () => simulateAcquireSecondary({
        liveFs,
        swapAfterPreLock: { fileId: FID_B, reparse: true, nullDacl: true },
      }, TARGET_PATH, FID_A, 'Launch3'),
      /Reparse point in sandbox grant/,
    )
    assert.equal(fs.existsSync(statePathFor(FID_B)), false)
    assert.equal(fs.existsSync(statePathFor(FID_A)), false)
  }

  // Case D: Unswapped A (fileId === expectedFileId) succeeds cleanly and registers strictly under FID_A
  {
    const liveFs = new Map([[TARGET_PATH, { fileId: FID_A, reparse: false, nullDacl: true }]])
    assert.equal(simulateAcquireSecondary({ liveFs }, TARGET_PATH, FID_A, 'Launch4'), true)
    assert.equal(fs.existsSync(statePathFor(FID_A)), true)
    assert.equal(JSON.parse(fs.readFileSync(statePathFor(FID_A), 'utf8')).fileId, FID_A)
    assert.equal(fs.existsSync(statePathFor(FID_B)), false)
  }
})

// =============================================================================
// 5. Strict C# 5.0 syntax, zero prohibited APIs, and balanced raw & lexed delimiters
// =============================================================================
test('[OC R13 Windows] WindowsLauncher.cs enforces strict C# 5.0 syntax, zero prohibited APIs, and balanced raw & lexed delimiters', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  assert.doesNotMatch(cs, /SetAccessControl/)
  assert.doesNotMatch(cs, /\$"/)
  assert.doesNotMatch(cs, /\?\./)
  assert.doesNotMatch(cs, /\bout var\b/)
  assert.doesNotMatch(cs, /\bnameof\s*\(/)
  assert.doesNotMatch(cs, /%PUBLIC%|Environment\.GetEnvironmentVariable\("PUBLIC"\)/)
  assert.doesNotMatch(cs, /File\.ReadAllText/)
  assert.doesNotMatch(cs, /File\.Replace/)
  assert.doesNotMatch(cs, /@"Local\\"/)
  assert.equal((cs.match(/\{/g) || []).length, (cs.match(/\}/g) || []).length, 'balanced raw braces')

  // Lexed C# 5.0 delimiter balance + zero `=>` lambdas outside comments/strings
  const pairs = { '{': '}', '(': ')', '[': ']' }
  const closing = new Set(['}', ')', ']'])
  const stack = []
  let i = 0
  let line = 1
  while (i < cs.length) {
    const ch = cs[i]
    const nxt = cs[i + 1]
    if (ch === '\n') { line++; i++; continue }
    if (ch === '/' && nxt === '/') { while (i < cs.length && cs[i] !== '\n') i++; continue }
    if (ch === '/' && nxt === '*') {
      i += 2
      while (i < cs.length && !(cs[i] === '*' && cs[i + 1] === '/')) {
        if (cs[i] === '\n') line++
        i++
      }
      i += 2
      continue
    }
    if (ch === '@' && nxt === '"') {
      i += 2
      while (i < cs.length) {
        if (cs[i] === '\n') line++
        if (cs[i] === '"') {
          if (cs[i + 1] === '"') { i += 2; continue }
          i++
          break
        }
        i++
      }
      continue
    }
    if (ch === '"') {
      i++
      while (i < cs.length) {
        if (cs[i] === '\\') { i += 2; continue }
        if (cs[i] === '"') { i++; break }
        i++
      }
      continue
    }
    if (ch === '\'') {
      i++
      while (i < cs.length) {
        if (cs[i] === '\\') { i += 2; continue }
        if (cs[i] === '\'') { i++; break }
        i++
      }
      continue
    }
    if (ch === '=' && nxt === '>') {
      assert.fail(`Unexpected C# lambda/expression-body token '=>' at line ${line}; keep strict C# 5.0 delegate style`)
    }
    if (pairs[ch]) {
      stack.push({ ch, line })
    } else if (closing.has(ch)) {
      const top = stack.pop()
      assert.ok(top && pairs[top.ch] === ch, `Mismatched delimiter ${ch} at line ${line}`)
    }
    i++
  }
  assert.deepEqual(stack, [], 'All C# delimiters {}, (), [] must be cleanly closed')
})
