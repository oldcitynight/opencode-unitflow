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

// =============================================================================
// 1. [Pi R13 #1 (P1)] Never classify a reparse handle returned by OpenFileById
//    as ConfirmedDeletedOnMatchingVolume — return ByIdOpenStatus.BlockedReparse
//    and fail closed preserving state & .acl journals across ALL callers!
// =============================================================================
test('[Pi R13 #1] OpenFileById reparse handles return ByIdOpenStatus.BlockedReparse (never ConfirmedDeletedOnMatchingVolume) and fail closed across ChangeRule, RestoreMandatoryLabel, ReleasePathState, LoadSharedState, IsSharedStateNullDacl, and SweepOrphanSharedStates', t => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) Structural checks: distinct ByIdOpenStatus.BlockedReparse & UnexpectedTarget enum values
  assert.match(cs, /enum ByIdOpenStatus\s*\{\s*Found,\s*ConfirmedDeletedOnMatchingVolume,\s*VolumeUnavailable,\s*BlockedReparse,(?:\s*UnexpectedTarget,)?\s*\}/)

  // TryOpenSingleVolumeByFileId sets sawBlockedReparse (NEVER confirmedDeletedOnMatchingVolume!) on reparse
  const singleVolFn = cs.match(/static bool TryOpenSingleVolumeByFileId\([\s\S]*?\n    \}/)
  const byIdFn = cs.match(/static bool TryOpenPinnedHandleByNtfsFileId\([\s\S]*?\n    \}/)
  assert.ok(singleVolFn && byIdFn)
  assert.match(singleVolFn[0], /if \(isReparse\)\s*\{\s*candidate\.Dispose\(\);\s*sawBlockedReparse = true;\s*return false;\s*\}/)
  assert.match(byIdFn[0], /if \(sawBlockedReparse\)\s*\{(?:\s*if \(foundHandle != null\) \{ foundHandle\.Dispose\(\); foundHandle = null; \})?\s*status = ByIdOpenStatus\.BlockedReparse;\s*return false;\s*\}/)
  const blockedReparseIdx = byIdFn[0].lastIndexOf('if (sawBlockedReparse)')
  const confirmedDeletedIdx = byIdFn[0].lastIndexOf('if ((confirmedDeletedOnMatchingVolume || sawGuardedNtfsDeleted)')
  assert.ok(
    blockedReparseIdx > 0 && confirmedDeletedIdx > blockedReparseIdx,
    'TryOpenPinnedHandleByNtfsFileId MUST prioritize BlockedReparse BEFORE ConfirmedDeletedOnMatchingVolume',
  )

  // Every caller MUST fail closed on ByIdOpenStatus.BlockedReparse (preserving state & .acl journals!)
  const changeFn = cs.match(/static void ChangeRule\([\s\S]*?\n    \}/)
  const restoreFn = cs.match(/static void RestoreMandatoryLabel\(string path, string originalSddl, string expectedFileId, SafeFileHandle liveVolumeHintHandle = null\)\s*\{[\s\S]*?\n    \}/)
  const loadFn = cs.match(/static SharedPathState LoadSharedState\(string file, SecurityIdentifier workspaceOwnerSid, string workspacePath, SafeFileHandle workspaceHandle = null\)\s*\{[\s\S]*?\n    \}/)
  const nullDaclFn = cs.match(/static bool IsSharedStateNullDacl\([\s\S]*?\n    \}/)
  const relFn = cs.match(/static void ReleasePathState\([\s\S]*?\n    \}/)
  const sweepFn = cs.match(/static void SweepOrphanSharedStates\([\s\S]*?\n    \}/)
  assert.ok(changeFn && restoreFn && loadFn && nullDaclFn && relFn && sweepFn)

  assert.match(changeFn[0], /else if \(byIdStatus == ByIdOpenStatus\.BlockedReparse\)\s*\{\s*throw new IOException\("Reparse point in sandbox grant/)
  assert.match(restoreFn[0], /else if \(byIdStatus == ByIdOpenStatus\.BlockedReparse\)\s*\{\s*throw new IOException\("Reparse point in sandbox grant/)
  assert.match(loadFn[0], /else if \(byIdStatus == ByIdOpenStatus\.BlockedReparse\)\s*\{\s*throw new IOException\("Reparse point in sandbox target/)
  assert.match(nullDaclFn[0], /else if \(byIdStatus == ByIdOpenStatus\.BlockedReparse\)\s*\{\s*throw new IOException\("Reparse point in sandbox target/)
  assert.match(relFn[0], /else if \(byIdStatus == ByIdOpenStatus\.BlockedReparse\)\s*\{\s*throw new IOException\("Reparse point in sandbox target during release/)
  assert.match(sweepFn[0], /peekStatus == ByIdOpenStatus\.BlockedReparse/)
  assert.match(sweepFn[0], /sweepByIdStatus == ByIdOpenStatus\.BlockedReparse/)
  assert.match(sweepFn[0], /activeStatus == ByIdOpenStatus\.BlockedReparse \|\|(?:\s*activeStatus == ByIdOpenStatus\.UnexpectedTarget \|\|)?\s*activeStatus == ByIdOpenStatus\.VolumeUnavailable/)

  // 2) File-backed behavioral simulation reproducing Pi R13 #1:
  //    Original directory retains its EXACT File-ID while acquiring FILE_ATTRIBUTE_REPARSE_POINT
  //    (e.g. cloud-files / OneDrive reparse tag). OpenFileById succeeds on the handle,
  //    sees FILE_ATTRIBUTE_REPARSE_POINT -> MUST return BlockedReparse (NOT ConfirmedDeletedOnMatchingVolume)!
  const root = mkTmpDir(t, 'opencode-pre-r12-reparse-byid-')
  const FID = 'FID128:1122334455667788:00112233445566778899aabbccddeeff'
  const MEDIUM = 'S:(ML;;NW;;;ME)'
  const LOW = 'S:(ML;OICI;NW;;;LW)'
  const INV_SID = 'S-1-5-21-999-888-777-1'

  const stateFile = path.join(root, `state-${sha256(FID)}.json`)
  const aclFile = path.join(root, 'UnitFlow.reparse.acl')
  const writeArtifacts = () => {
    fs.writeFileSync(stateFile, JSON.stringify({
      canonicalPath: 'C:\\Users\\Alice\\OneDriveRepo',
      fileId: FID,
      originalLabelSddl: MEDIUM,
      appliedLowLabel: true,
      holders: [],
    }))
    fs.writeFileSync(aclFile, JSON.stringify({
      workspace: 'C:\\Users\\Alice\\OneDriveRepo',
      workspaceFileId: FID,
      sid: INV_SID,
    }))
  }

  function openById(volumeObj, expectedFid) {
    if (!volumeObj.mounted) return { ok: false, status: 'VolumeUnavailable', handle: null }
    const obj = volumeObj.objects.get(expectedFid)
    if (!obj) return { ok: false, status: 'ConfirmedDeletedOnMatchingVolume', handle: null }
    if (obj.reparse) return { ok: false, status: 'BlockedReparse', handle: null }
    return { ok: true, status: 'Found', handle: obj }
  }

  function runUndoAndRelease(volumeObj) {
    const acl = JSON.parse(fs.readFileSync(aclFile, 'utf8'))
    const resAce = openById(volumeObj, acl.workspaceFileId)
    if (resAce.status === 'Found') {
      resAce.handle.aces.delete(acl.sid)
    } else if (resAce.status !== 'ConfirmedDeletedOnMatchingVolume') {
      throw new Error(`ChangeRule fail-closed: ${resAce.status}`)
    }
    const st = JSON.parse(fs.readFileSync(stateFile, 'utf8'))
    const resLbl = openById(volumeObj, st.fileId)
    if (resLbl.status === 'Found') {
      resLbl.handle.label = st.originalLabelSddl
    } else if (resLbl.status !== 'ConfirmedDeletedOnMatchingVolume') {
      throw new Error(`ReleasePathState fail-closed: ${resLbl.status}`)
    }
    fs.unlinkSync(stateFile)
    fs.unlinkSync(aclFile)
    return resLbl.status
  }

  function runSweep(volumeObj) {
    const st = JSON.parse(fs.readFileSync(stateFile, 'utf8'))
    const res = openById(volumeObj, st.fileId)
    if (res.status === 'BlockedReparse' || res.status === 'VolumeUnavailable') {
      return `preserved:${res.status}`
    }
    if (res.status === 'Found') {
      res.handle.label = st.originalLabelSddl
    }
    fs.unlinkSync(stateFile)
    return `retired:${res.status}`
  }

  // Case A: Directory acquired FILE_ATTRIBUTE_REPARSE_POINT while keeping FID ->
  //         MUST return BlockedReparse, MUST NOT delete stateFile or aclFile, MUST NOT mutate label/ACE!
  writeArtifacts()
  const reparseDir = { fileId: FID, reparse: true, label: LOW, aces: new Set(['USER_A', INV_SID]) }
  const volReparse = { mounted: true, objects: new Map([[FID, reparseDir]]) }
  assert.equal(openById(volReparse, FID).status, 'BlockedReparse')
  assert.throws(() => runUndoAndRelease(volReparse), /BlockedReparse/)
  assert.equal(fs.existsSync(stateFile), true, 'State file MUST be preserved on BlockedReparse')
  assert.equal(fs.existsSync(aclFile), true, '.acl journal MUST be preserved on BlockedReparse')
  assert.equal(reparseDir.label, LOW, 'Reparse directory label must not be modified')
  assert.equal(reparseDir.aces.has(INV_SID), true, 'Reparse directory ACE remains tracked in preserved .acl')
  assert.equal(runSweep(volReparse), 'preserved:BlockedReparse')
  assert.equal(fs.existsSync(stateFile), true, 'SweepOrphanSharedStates MUST preserve state file on BlockedReparse')

  // Case B: Once reparse attribute is cleared (back to regular dir), recovery succeeds cleanly!
  reparseDir.reparse = false
  assert.equal(runUndoAndRelease(volReparse), 'Found')
  assert.equal(reparseDir.label, MEDIUM)
  assert.equal(reparseDir.aces.has(INV_SID), false)
  assert.equal(fs.existsSync(stateFile), false)
  assert.equal(fs.existsSync(aclFile), false)

  // Case C: Genuine MFT/ReFS deletion on matching mounted volume -> ConfirmedDeletedOnMatchingVolume retires cleanly!
  writeArtifacts()
  const volEmpty = { mounted: true, objects: new Map() }
  assert.equal(runUndoAndRelease(volEmpty), 'ConfirmedDeletedOnMatchingVolume')
  assert.equal(fs.existsSync(stateFile), false)
  assert.equal(fs.existsSync(aclFile), false)
})

// =============================================================================
// 2. [Pi R13 #2 (P1)] ReFS 128-bit File-ID (FILE_ID_INFO) & OpenFileById
//    (ExtendedFileIdType = 2), GetVolumeInformationByHandleW NTFS vs ReFS
//    enforcement, and full 64-bit VolumeSerialNumber volume enumeration!
// =============================================================================
test('[Pi R13 #2] 128-bit FILE_ID_INFO + ExtendedFileIdType=2 is required on ReFS, legacy FID: is restricted strictly to confirmed NTFS, and FindMountedVolumesMatchingSerial matches full 64-bit VolumeSerialNumber', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) Structural checks: Win32 constants, 24-byte FILE_ID_INFO & explicit 24-byte FILE_ID_DESCRIPTOR, P/Invokes
  assert.match(cs, /const int FileIdInfo = 18;/)
  assert.match(cs, /const int FileIdType = 0;/)
  assert.match(cs, /const int ExtendedFileIdType = 2;/)
  assert.match(cs, /struct FILE_ID_128\s*\{[\s\S]*?public byte B0, B1, B2, B3, B4, B5, B6, B7;\s*public byte B8, B9, B10, B11, B12, B13, B14, B15;/)
  assert.match(cs, /struct FILE_ID_INFO\s*\{\s*public ulong VolumeSerialNumber;\s*public FILE_ID_128 FileId;\s*\}/)
  assert.match(cs, /\[StructLayout\(LayoutKind\.Explicit, Size=24\)\]\s*struct FILE_ID_DESCRIPTOR\s*\{[\s\S]*?\[FieldOffset\(0\)\] public uint dwSize;[\s\S]*?\[FieldOffset\(4\)\] public int Type;[\s\S]*?\[FieldOffset\(8\)\] public long FileId;[\s\S]*?\[FieldOffset\(16\)\] public long Reserved;[\s\S]*?\[FieldOffset\(8\)\] public FILE_ID_128 ExtendedFileId;\s*\}/)
  assert.match(cs, /static extern bool GetVolumeInformationByHandleW\(SafeFileHandle hFile,/)
  assert.match(cs, /static extern bool GetFileInformationByHandleEx\(SafeFileHandle hFile, int fileInformationClass,\s*out FILE_ID_INFO fileInformation, uint dwBufferSize\);/)

  // Formatting, parsing, and hashing of FID128:<16-hex-vol>:<32-hex-id>
  const fmtExtFn = cs.match(/static string FormatExtendedFileIdentity\(FILE_ID_INFO info\)\s*\{[\s\S]*?\n    \}/)
  const parseExtFn = cs.match(/static bool TryParseExtendedFileIdentity\([\s\S]*?\n    \}/)
  const hashFn = cs.match(/static string ComputeStateHashFromFileId\(string fileId\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(fmtExtFn && parseExtFn && hashFn)
  assert.match(fmtExtFn[0], /sb\.Append\("FID128:"\);/)
  assert.match(fmtExtFn[0], /info\.VolumeSerialNumber\.ToString\("x16", CultureInfo\.InvariantCulture\)/)
  assert.match(parseExtFn[0], /IsStrictHexString\(parts\[1\], 16\)/)
  assert.match(parseExtFn[0], /TryParseHexBytes\(parts\[2\], 16, out idBytes\)/)
  assert.match(hashFn[0], /if \(fileId\.StartsWith\("FID128:", StringComparison\.Ordinal\)\)\s*\{\s*return Sha256Hex\(fileId\);\s*\}/)

  // TryGetHandleFileIdentity checks GetVolumeInformationByHandleW, requires FileIdInfo on ReFS, rejects legacy FID: on ReFS
  const handleIdFn = cs.match(/static bool TryGetHandleFileIdentity\([\s\S]*?\n    \}/)
  assert.ok(handleIdFn)
  const hb = handleIdFn[0]
  assert.match(hb, /GetHandleFileSystemNameStrict\(handle, contextPath\)|TryGetHandleFileSystemName\(handle, out fsName, out fsErr\)/)
  assert.match(hb, /bool isReFS = (?:gotFsName && )?String\.Equals\(fsName, "ReFS", StringComparison\.OrdinalIgnoreCase\);/)
  assert.match(hb, /bool isNtfs = (?:gotFsName && )?String\.Equals\(fsName, "NTFS", StringComparison\.OrdinalIgnoreCase\);/)
  assert.match(hb, /if \(IsLegacyFileIdentityFormat\(expectedFileId\)(?: \|\| \(isNtfs && String\.IsNullOrEmpty\(expectedFileId\)\))?\)\s*\{[\s\S]*?if \(!isNtfs\)\s*\{\s*return false;\s*\}/)
  assert.match(hb, /GetFileInformationByHandleEx\(handle, FileIdInfo, out idInfo, \(uint\)Marshal\.SizeOf\(typeof\(FILE_ID_INFO\)\)\)/)
  assert.match(hb, /if \(isReFS\)\s*\{[\s\S]*?Failed to read required 128-bit FILE_ID_INFO on ReFS handle/)

  // Volume matching & OpenFileById enforce 64-bit VolumeSerialNumber + ExtendedFileIdType on ReFS and reject legacy FID: on ReFS
  const volInfoFn = cs.match(/static bool TryGetVolumeIdentityInfo\([\s\S]*?\n    \}/)
  const volMatchFn = cs.match(/static bool VolumeMatchesExpectedSerial\([\s\S]*?\n    \}/)
  const singleVolFn = cs.match(/static bool TryOpenSingleVolumeByFileId\([\s\S]*?\n    \}/)
  assert.ok(volInfoFn && volMatchFn && singleVolFn)
  assert.match(volInfoFn[0], /GetVolumeInformationByHandleW\(volHandle,/)
  assert.match(volInfoFn[0], /GetFileInformationByHandleEx\(volHandle, FileIdInfo, out idInfo/)
  assert.match(volMatchFn[0], /if \(extended128\)\s*\{\s*return hasCandSerial64 && candSerial64 == expectedVolSerial;\s*\}/)
  assert.match(volMatchFn[0], /String\.Equals\(candFsName, "NTFS", StringComparison\.OrdinalIgnoreCase\)/)
  assert.match(singleVolFn[0], /if \(isReFS\)\s*\{\s*throw new IOException\("Legacy 64-bit File-ID/)
  assert.match(singleVolFn[0], /if \(volIdInfo\.VolumeSerialNumber != parsed\.VolumeSerial64\)/)
  assert.match(singleVolFn[0], /Type = ExtendedFileIdType,/)

  // 2) Deterministic simulation of 128-bit ReFS File-IDs, 64-bit volume serial disambiguation,
  //    and legacy 64-bit FID: rejection on ReFS vs acceptance on confirmed NTFS!
  const formatFid128 = (vol64, id16Bytes) => {
    const hexVol = vol64.toString(16).padStart(16, '0')
    const hexId = Buffer.from(id16Bytes).toString('hex')
    if (vol64 === 0n && id16Bytes.every(b => b === 0)) return null
    return `FID128:${hexVol}:${hexId}`
  }

  const parseFid = fid => {
    if (fid.startsWith('FID128:')) {
      const parts = fid.split(':')
      if (parts.length !== 3 || !/^[0-9a-fA-F]{16}$/.test(parts[1]) || !/^[0-9a-fA-F]{32}$/.test(parts[2])) return null
      const vol64 = BigInt('0x' + parts[1])
      const idBytes = Buffer.from(parts[2], 'hex')
      if (vol64 === 0n && idBytes.every(b => b === 0)) return null
      return { extended128: true, vol64, idHex: parts[2].toLowerCase() }
    }
    if (fid.startsWith('FID:')) {
      const parts = fid.split(':')
      if (parts.length !== 4 || !parts.slice(1).every(p => /^[0-9a-fA-F]{8}$/.test(p))) return null
      const vol32 = parseInt(parts[1], 16) >>> 0
      const hi = parseInt(parts[2], 16) >>> 0
      const lo = parseInt(parts[3], 16) >>> 0
      if (vol32 === 0 && hi === 0 && lo === 0) return null
      return { extended128: false, vol32, hi, lo }
    }
    return null
  }

  // Two distinct ReFS directories whose low 64 bits collide, differing ONLY in upper 64 bits of FILE_ID_128!
  const VOL_REFS_A = 0xaabbccdd11223344n
  const VOL_REFS_B_SAME_LOW32 = 0x9988776611223344n // same low-32 bits 0x11223344 as VOL_REFS_A!
  const VOL_NTFS_C = 0x0000000011223344n

  const fidRefs1 = formatFid128(VOL_REFS_A, Buffer.from('01000000000000000100000000000042', 'hex'))
  const fidRefs2 = formatFid128(VOL_REFS_A, Buffer.from('01000000000000000200000000000042', 'hex'))
  assert.notEqual(fidRefs1, fidRefs2, '128-bit ReFS IDs differing only in upper 64 bits MUST remain distinct')
  assert.notEqual(sha256(fidRefs1), sha256(fidRefs2))
  assert.equal(parseFid('FID128:0000000000000000:00000000000000000000000000000000'), null, 'all-zero FID128 rejected')
  assert.equal(parseFid('FID128: 000000000000001:00112233445566778899aabbccddeeff'), null, 'whitespace-padded hex rejected')
  assert.equal(parseFid('FID128:1234:00112233445566778899aabbccddeeff'), null, 'short serial rejected')

  const mountedVolumes = [
    {
      drive: 'X:\\',
      fs: 'ReFS',
      vol64: VOL_REFS_B_SAME_LOW32,
      vol32: Number(VOL_REFS_B_SAME_LOW32 & 0xffffffffn),
      fileIdInfoSupported: true,
      byExtId: new Map(), // would falsely return ConfirmedDeleted if matched by 32-bit serial!
      byLegacyId: new Map(),
    },
    {
      drive: 'W:\\',
      fs: 'ReFS',
      vol64: VOL_REFS_A,
      vol32: Number(VOL_REFS_A & 0xffffffffn),
      fileIdInfoSupported: true,
      byExtId: new Map([[fidRefs1, { path: 'W:\\MovedReFSWork', label: 'LOW' }]]),
      byLegacyId: new Map([['FID:11223344:00000001:00000042', { path: 'W:\\TruncatedDanger' }]]),
    },
    {
      drive: 'N:\\',
      fs: 'NTFS',
      vol64: VOL_NTFS_C,
      vol32: Number(VOL_NTFS_C & 0xffffffffn),
      fileIdInfoSupported: true,
      byExtId: new Map(),
      byLegacyId: new Map([['FID:11223344:00000001:00000077', { path: 'N:\\LegacyNtfsWork', label: 'LOW' }]]),
    },
  ]

  function findVolumesAndOpenById(expectedFid, vols) {
    const parsed = parseFid(expectedFid)
    if (!parsed) return { status: 'VolumeUnavailable', obj: null }
    const matched = vols.filter(v => {
      if (parsed.extended128) return v.fileIdInfoSupported && v.vol64 === parsed.vol64
      return v.fs === 'NTFS' && v.vol32 === parsed.vol32
    })
    if (matched.length === 0) return { status: 'VolumeUnavailable', obj: null }
    for (const v of matched) {
      if (parsed.extended128) {
        const obj = v.byExtId.get(expectedFid)
        if (obj) return { status: 'Found', obj, drive: v.drive, descriptorType: 2 }
      } else {
        if (v.fs === 'ReFS') throw new Error('Legacy 64-bit File-ID forbidden on ReFS')
        const obj = v.byLegacyId.get(expectedFid)
        if (obj) return { status: 'Found', obj, drive: v.drive, descriptorType: 0 }
      }
    }
    return { status: 'ConfirmedDeletedOnMatchingVolume', obj: null }
  }

  // Full 64-bit serial skips X:\ (same low-32 bits!) and finds W:\ via ExtendedFileIdType=2!
  const refsRes = findVolumesAndOpenById(fidRefs1, mountedVolumes)
  assert.equal(refsRes.status, 'Found')
  assert.equal(refsRes.drive, 'W:\\')
  assert.equal(refsRes.descriptorType, 2)
  assert.equal(refsRes.obj.path, 'W:\\MovedReFSWork')

  // Legacy 64-bit FID: on ReFS-only volumes -> NEVER opens ReFS volume and NEVER reports ConfirmedDeleted!
  const refsOnly = mountedVolumes.filter(v => v.fs === 'ReFS')
  assert.equal(findVolumesAndOpenById('FID:11223344:00000001:00000042', refsOnly).status, 'VolumeUnavailable')

  // Legacy 64-bit FID: on confirmed NTFS volume -> backward-compatible read-only lookup succeeds via FileIdType=0!
  const ntfsRes = findVolumesAndOpenById('FID:11223344:00000001:00000077', mountedVolumes)
  assert.equal(ntfsRes.status, 'Found')
  assert.equal(ntfsRes.drive, 'N:\\')
  assert.equal(ntfsRes.descriptorType, 0)
  assert.equal(ntfsRes.obj.path, 'N:\\LegacyNtfsWork')

  // ReFS handle capture where FileIdInfo fails -> MUST fail closed (zero 64-bit fallback!)
  function captureHandleFileId(handle) {
    if (handle.fileIdInfoOk) return handle.fid128
    if (handle.fs === 'ReFS') throw new Error('Failed to read required 128-bit FILE_ID_INFO on ReFS handle')
    if (handle.fs === 'NTFS' && [1, 50, 87].includes(handle.fileIdInfoErr)) return handle.legacyFid64
    return null
  }
  assert.throws(
    () => captureHandleFileId({ fs: 'ReFS', fileIdInfoOk: false, fileIdInfoErr: 50, legacyFid64: 'FID:11223344:00000001:00000042' }),
    /required 128-bit FILE_ID_INFO on ReFS/,
  )
  assert.equal(
    captureHandleFileId({ fs: 'NTFS', fileIdInfoOk: false, fileIdInfoErr: 50, legacyFid64: 'FID:11223344:00000001:00000042' }),
    'FID:11223344:00000001:00000042',
  )
})

// =============================================================================
// 3 & 4. [Pi R13 #3 (P2) & DSH R14 #8 (P2)] Transient LookupAccountSidW errors
//        (RPC 1722 & ERROR_NONE_MAPPED on S-1-5-21-* / S-1-12-1-*) MUST fail
//        closed (throw IOException) during state-file DACL construction
//        (propagateTransientErrors == true), including on earlier DENY ACEs,
//        while keeping conservative return false when propagateTransientErrors == false!
// =============================================================================
test('[Pi R13 #3 + DSH R14 #8] propagateTransientErrors propagates RPC 1722 and S-1-5-21-* ERROR_NONE_MAPPED during state-file DACL publication (including earlier DENY ACEs) while keeping conservative return false on untrusted state validation', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) Structural checks across SID classification & authorization helpers
  const domainSidFn = cs.match(/static bool IsDomainOrLocalAccountSid\(SecurityIdentifier sid\)\s*\{[\s\S]*?\n    \}/)
  const indPtrFn = cs.match(/static bool IsIndividualUserSidPtr\(IntPtr sidPtr, bool propagateTransientErrors = false(?:, List<SecurityIdentifier> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  const indFn = cs.match(/static bool IsIndividualUserSid\(SecurityIdentifier sid, bool propagateTransientErrors = false(?:, List<SecurityIdentifier> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  const diffFn = cs.match(/static bool IsProvablyDifferentIndividualUserSid\([\s\S]*?\n    \}/)
  const authFn = cs.match(/static bool WorkspaceAuthorizesUserSid\(string workspacePath, SecurityIdentifier candidateSid, bool propagateTransientErrors = false(?:, List<SecurityIdentifier> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  const authHandleFn = cs.match(/static bool WorkspaceAuthorizesUserSidOnHandle\(SafeFileHandle workspaceHandle, SecurityIdentifier candidateSid, bool propagateTransientErrors = false(?:, List<SecurityIdentifier> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  const enumPathFn = cs.match(/static List<SecurityIdentifier> GetWorkspaceAuthorizedUserSids\(string workspacePath(?:, List<SecurityIdentifier> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  const enumHandleFn = cs.match(/static List<SecurityIdentifier> GetWorkspaceAuthorizedUserSidsOnHandle\(SafeFileHandle workspaceHandle(?:, List<SecurityIdentifier> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  const saveFn = cs.match(/static void SaveSharedState\([\s\S]*?\n    \}/)
  assert.ok(domainSidFn && indPtrFn && indFn && diffFn && authFn && authHandleFn && enumPathFn && enumHandleFn && saveFn)

  // IsDomainOrLocalAccountSid includes S-1-5-21-* & S-1-12-1-* and excludes well-known/logon/service/AppContainer
  assert.match(domainSidFn[0], /val\.StartsWith\("S-1-15-", StringComparison\.OrdinalIgnoreCase\)\) return false;/)
  assert.match(domainSidFn[0], /val\.StartsWith\("S-1-5-5-", StringComparison\.OrdinalIgnoreCase\)\) return false;/)
  assert.match(domainSidFn[0], /val\.StartsWith\("S-1-5-32-", StringComparison\.OrdinalIgnoreCase\)\) return false;/)
  assert.match(domainSidFn[0], /val\.StartsWith\("S-1-5-80-", StringComparison\.OrdinalIgnoreCase\)\) return false;/)
  assert.match(domainSidFn[0], /val\.StartsWith\("S-1-5-21-", StringComparison\.OrdinalIgnoreCase\)/)

  // IsIndividualUserSidPtr throws IOException on ERROR_NONE_MAPPED for unknown S-1-5-21-* AND transient errors when propagateTransientErrors == true,
  // and returns false when propagateTransientErrors == false!
  assert.match(indPtrFn[0], /if \(propagateTransientErrors\)\s*\{\s*if \(win32Error == ERROR_NONE_MAPPED\)\s*\{[\s\S]*?if \(IsDomainOrLocalAccountSid\(sid\)\)\s*\{\s*throw new IOException/)
  assert.match(indPtrFn[0], /if \(win32Error != 0\)\s*\{\s*throw new IOException\(\s*"Transient LookupAccountSidW failure classifying SID "/)
  assert.match(indPtrFn[0], /return false;\s*\}$/)

  // IsProvablyDifferentIndividualUserSid NEVER catches/swallows IOException or UnauthorizedAccessException!
  assert.match(diffFn[0], /bool propagateTransientErrors = false/)
  assert.match(diffFn[0], /return IsIndividualUserSidPtr\(aceSid, propagateTransientErrors(?:, knownActiveSandboxSids)?\);/)
  assert.doesNotMatch(diffFn[0], /catch\s*\(/)

  // WorkspaceAuthorizesUserSid & OnHandle wire propagateTransientErrors to IsIndividualUserSid & IsProvablyDifferentIndividualUserSid
  for (const fn of [authFn[0], authHandleFn[0]]) {
    assert.match(fn, /if \(!IsIndividualUserSid\(candidateSid, propagateTransientErrors(?:, knownActiveSandboxSids)?\)\) return false;/)
    assert.match(fn, /if \(!IsProvablyDifferentIndividualUserSid\(aceSid, acePrincipal, candidateSid, propagateTransientErrors(?:, knownActiveSandboxSids)?\)\)\s*\{\s*return false;\s*\}/)
  }

  // GetWorkspaceAuthorizedUserSids*, SaveSharedState pass propagateTransientErrors = true!
  assert.match(enumPathFn[0], /IsIndividualUserSidPtr\(aceSid, true(?:, knownActiveSandboxSids)?\) && WorkspaceAuthorizesUserSid\(workspacePath, acePrincipal, true(?:, knownActiveSandboxSids)?\)/)
  assert.match(enumHandleFn[0], /IsIndividualUserSidPtr\(aceSid, true(?:, knownActiveSandboxSids)?\) && WorkspaceAuthorizesUserSidOnHandle\(workspaceHandle, acePrincipal, true(?:, knownActiveSandboxSids)?\)/)
  assert.match(saveFn[0], /BuildWorkspaceBoundStateFileSecurity\(workspaceOwnerSid, true(?:, knownActiveSandboxSids)?\)/)
  assert.match(saveFn[0], /TrustedStateSids\(workspaceOwnerSid, true(?:, knownActiveSandboxSids)?\)/)
  assert.match(saveFn[0], /!IsIndividualUserSid\(writerSid, true(?:, knownActiveSandboxSids)?\)/)

  // 2) Deterministic counterexample simulation reproducing Pi R13 #3 + DSH R14 #8
  const SID_TYPE_USER = 1
  const SID_TYPE_GROUP = 2
  const ERROR_NONE_MAPPED = 1332
  const RPC_S_SERVER_UNAVAILABLE = 1722
  const READ_MASK = 0x00120089

  const USER_A = 'S-1-5-21-1000-2000-3000-1001'
  const USER_B = 'S-1-5-21-1000-2000-3000-1002'
  const USER_C = 'S-1-5-21-1000-2000-3000-1003'
  const ENTRA_B = 'S-1-12-1-100-200-300-400'
  const GROUP_DEVS = 'S-1-5-21-1000-2000-3000-513'
  const LOGON_SID = 'S-1-5-5-0-98765'
  const SERVICE_SID = 'S-1-5-80-111-222-333-444'
  const APPCAP_SID = 'S-1-15-3-1024-1-2-3-4-5-6'

  class LookupFailClosedErr extends Error {}

  const isDomainOrLocalAccountSid = sid => {
    if (sid.startsWith('S-1-15-') || sid.startsWith('S-1-5-5-') || sid.startsWith('S-1-5-32-') ||
        sid.startsWith('S-1-5-80-') || sid.startsWith('S-1-5-82-') || sid.startsWith('S-1-5-83-') ||
        sid.startsWith('S-1-5-90-') || sid.startsWith('S-1-5-96-')) return false
    return sid.startsWith('S-1-5-21-') || sid.startsWith('S-1-12-1-')
  }

  function isIndividualUserSid(sid, propagateTransientErrors, lookupMock) {
    if (sid.startsWith('S-1-15-')) return false
    const res = lookupMock(sid)
    if (res.ok) return res.sidUse === SID_TYPE_USER
    if (propagateTransientErrors) {
      if (res.win32Error === ERROR_NONE_MAPPED) {
        if (isDomainOrLocalAccountSid(sid)) {
          throw new LookupFailClosedErr(`ERROR_NONE_MAPPED (1332) on account SID ${sid}`)
        }
        return false
      }
      if (res.win32Error !== 0) {
        throw new LookupFailClosedErr(`Transient Win32 ${res.win32Error} on SID ${sid}`)
      }
    }
    return false
  }

  function workspaceAuthorizes(dacl, candidateSid, propagateTransientErrors, lookupMock) {
    if (!isIndividualUserSid(candidateSid, propagateTransientErrors, lookupMock)) return false
    let remaining = READ_MASK
    for (const ace of dacl) {
      if (ace.type === 'deny') {
        if ((ace.mask & remaining) !== 0) {
          const diffUser = ace.sid !== candidateSid &&
            isIndividualUserSid(ace.sid, propagateTransientErrors, lookupMock)
          if (!diffUser) return false
        }
      } else if (ace.sid === candidateSid) {
        remaining &= ~ace.mask
        if (remaining === 0) return true
      }
    }
    return remaining === 0
  }

  function publishStateFileAuthorizedUsers(dacl, lookupMock) {
    const out = []
    for (const ace of dacl) {
      if (ace.type !== 'allow') continue
      if (isIndividualUserSid(ace.sid, true, lookupMock) &&
          workspaceAuthorizes(dacl, ace.sid, true, lookupMock)) {
        out.push(ace.sid)
      }
    }
    return out
  }

  // Scenario 1 (Pi R13 #3): Workspace DACL has [DENY User C, ALLOW User B].
  // LookupAccountSidW(User C) hits RPC 1722 while User B succeeds!
  const daclWithEarlierDeny = [
    { type: 'deny', sid: USER_C, mask: READ_MASK },
    { type: 'allow', sid: USER_B, mask: READ_MASK },
  ]
  const rpc1722OnDenyC = sid => {
    if (sid === USER_B) return { ok: true, sidUse: SID_TYPE_USER }
    if (sid === USER_C) return { ok: false, win32Error: RPC_S_SERVER_UNAVAILABLE }
    return { ok: false, win32Error: ERROR_NONE_MAPPED }
  }
  // During state-file DACL construction (propagateTransientErrors = true): MUST throw (NOT silently omit User B!)
  assert.throws(
    () => publishStateFileAuthorizedUsers(daclWithEarlierDeny, rpc1722OnDenyC),
    LookupFailClosedErr,
    'RPC 1722 on earlier DENY User C MUST abort state-file publication instead of silently omitting User B',
  )
  // During incoming untrusted state-file validation (propagateTransientErrors = false): MUST conservatively return false!
  assert.equal(
    workspaceAuthorizes(daclWithEarlierDeny, USER_B, false, rpc1722OnDenyC),
    false,
    'Untrusted state-file validation MUST conservatively return false on unverified DENY ACE',
  )

  // Scenario 2 (DSH R14 #8): ERROR_NONE_MAPPED (1332) on S-1-5-21-* (User C DENY or User B ALLOW) or S-1-12-1-* (Entra ID)
  // during DC timeout -> MUST throw fail-closed when propagateTransientErrors = true, return false when false!
  const noneMappedOnDenyC = sid => {
    if (sid === USER_B) return { ok: true, sidUse: SID_TYPE_USER }
    if (sid === USER_C) return { ok: false, win32Error: ERROR_NONE_MAPPED }
    return { ok: false, win32Error: ERROR_NONE_MAPPED }
  }
  assert.throws(
    () => publishStateFileAuthorizedUsers(daclWithEarlierDeny, noneMappedOnDenyC),
    /ERROR_NONE_MAPPED/,
    'ERROR_NONE_MAPPED on earlier DENY S-1-5-21-* MUST abort publication fail-closed',
  )
  assert.equal(workspaceAuthorizes(daclWithEarlierDeny, USER_B, false, noneMappedOnDenyC), false)

  for (const acctSid of [USER_B, ENTRA_B]) {
    const daclAcct = [{ type: 'allow', sid: acctSid, mask: READ_MASK }]
    const noneMappedAcct = () => ({ ok: false, win32Error: ERROR_NONE_MAPPED })
    assert.throws(
      () => publishStateFileAuthorizedUsers(daclAcct, noneMappedAcct),
      /ERROR_NONE_MAPPED/,
      `ERROR_NONE_MAPPED on explicit ALLOW ${acctSid} MUST fail closed during state-file publication`,
    )
    assert.equal(workspaceAuthorizes(daclAcct, acctSid, false, noneMappedAcct), false)
  }

  // Scenario 3: Non-account SIDs (logon S-1-5-5-*, service S-1-5-80-*, AppContainer S-1-15-*) returning ERROR_NONE_MAPPED
  //             and resolved groups (SidTypeGroup) MUST NOT falsely abort state-file publication!
  const mixedDacl = [
    { type: 'allow', sid: LOGON_SID, mask: READ_MASK },
    { type: 'allow', sid: SERVICE_SID, mask: READ_MASK },
    { type: 'allow', sid: APPCAP_SID, mask: READ_MASK },
    { type: 'allow', sid: GROUP_DEVS, mask: READ_MASK },
    { type: 'deny', sid: USER_C, mask: READ_MASK },
    { type: 'allow', sid: USER_A, mask: READ_MASK },
    { type: 'allow', sid: USER_B, mask: READ_MASK },
  ]
  const healthyLookup = sid => {
    if (sid === USER_A || sid === USER_B || sid === USER_C) return { ok: true, sidUse: SID_TYPE_USER }
    if (sid === GROUP_DEVS) return { ok: true, sidUse: SID_TYPE_GROUP }
    return { ok: false, win32Error: ERROR_NONE_MAPPED }
  }
  assert.deepEqual(publishStateFileAuthorizedUsers(mixedDacl, healthyLookup), [USER_A, USER_B])
})

// =============================================================================
// 5. [Pi R13 #4 (P2)] Unreadable replacement (ERROR_ACCESS_DENIED = 5) at
//    oldPath MUST NOT block last-holder mandatory integrity label restoration
//    in RestoreMandatoryLabel, ReleasePathState, SweepOrphanSharedStates, & Undo!
// =============================================================================
test('[Pi R13 #4] Unreadable replacement (ERROR_ACCESS_DENIED = 5) at oldPath restores mandatory integrity label directly via OpenFileById / liveVolumeHintHandle across RestoreMandatoryLabel, ReleasePathState, SweepOrphanSharedStates, and Undo', t => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) Structural checks
  const restoreOrigFn = cs.match(/static void RestoreSharedPathOriginals\(string targetPath, SharedPathState state, SafeFileHandle liveVolumeHintHandle = null\)\s*\{[\s\S]*?\n    \}/)
  const restoreLabelFn = cs.match(/static void RestoreMandatoryLabel\(string path, string originalSddl, string expectedFileId, SafeFileHandle liveVolumeHintHandle = null\)\s*\{[\s\S]*?\n    \}/)
  const relFn = cs.match(/static void ReleasePathState\([\s\S]*?\n    \}/)
  const sweepFn = cs.match(/static void SweepOrphanSharedStates\([\s\S]*?\n    \}/)
  assert.ok(restoreOrigFn && restoreLabelFn && relFn && sweepFn)

  // RestoreSharedPathOriginals MUST NOT pre-gate behind VerifyLiveNtfsFileIdentity (which throws 5 on unreadable oldPath!)
  assert.doesNotMatch(restoreOrigFn[0], /VerifyLiveNtfsFileIdentity/, 'RestoreSharedPathOriginals must NOT throw on unreadable oldPath before OpenFileById runs')
  assert.match(restoreOrigFn[0], /if \(String\.IsNullOrEmpty\(state\.FileId\)\) return;/)
  assert.match(restoreOrigFn[0], /RestoreMandatoryLabel\(targetPath, state\.OriginalLabelSddl, state\.FileId, liveVolumeHintHandle\);/)

  // RestoreMandatoryLabel allows empty path when expectedFileId is present, catches direct open 5 / inspection error into directOpenError,
  // and falls through to TryOpenPinnedHandleByNtfsFileId(..., liveVolumeHintHandle)!
  assert.doesNotMatch(restoreLabelFn[0], /if \(String\.IsNullOrEmpty\(path\)\) return;/, 'RestoreMandatoryLabel must still recover via OpenFileById even if path is empty')
  assert.match(restoreLabelFn[0], /if \(openErr == 5\)\s*directOpenError = new UnauthorizedAccessException/)
  assert.match(restoreLabelFn[0], /catch \(UnauthorizedAccessException e\)\s*\{[\s\S]*?directOpenError = e;/)
  assert.match(restoreLabelFn[0], /TryOpenPinnedHandleByNtfsFileId\(\s*path, expectedFileId, (?:READ_CONTROL \| )?WRITE_OWNER \| FILE_READ_ATTRIBUTES,\s*out byIdHandle, out byIdStatus, liveVolumeHintHandle\)/)

  // ReleasePathState & SweepOrphanSharedStates pass pinned handles into RestoreSharedPathOriginals / RestoreMandatoryLabel!
  assert.match(relFn[0], /RestoreSharedPathOriginals\(workspace, unified, resolvedWorkspaceHandle\);/)
  assert.match(relFn[0], /RestoreMandatoryLabel\(!String\.IsNullOrEmpty\(resolvedLivePath\) \? resolvedLivePath : workspace, legacyOriginalLabel, expectedWorkspaceFileId, resolvedWorkspaceHandle\);/)
  assert.match(sweepFn[0], /RestoreMandatoryLabel\(\s*!String\.IsNullOrEmpty\(liveFinalPath\) \? liveFinalPath : targetCanonical,\s*unified\.OriginalLabelSddl,\s*unified\.FileId,\s*activeHandle\);/)

  // 2) File-backed end-to-end simulation reproducing Pi R13 #4:
  //    Original workspace OldPath (FID_ORIG, LOW) was moved to NewPath (FID_ORIG), AND
  //    an unreadable replacement directory (ERROR_ACCESS_DENIED = 5, HIGH) was placed at OldPath!
  const dir = mkTmpDir(t, 'opencode-pre-r12-unreadable-oldpath-')
  const FID_ORIG = 'FID128:feed0001deadbeef:00112233445566778899aabbccddeeff'
  const OLD_PATH = 'C:\\Users\\Alice\\OldWork'
  const NEW_PATH = 'C:\\Users\\Alice\\MovedWork'
  const MEDIUM = 'S:(ML;;NW;;;ME)'
  const HIGH = 'S:(ML;;NW;;;HI)'
  const LOW = 'S:(ML;OICI;NW;;;LW)'

  const unreadableOld = { path: OLD_PATH, openErr: 5, label: HIGH, aces: new Set(['OTHER_USER']) }
  const movedReal = { path: NEW_PATH, fileId: FID_ORIG, reparse: false, label: LOW, aces: new Set(['USER_A', 'INV_SID']) }

  function restoreLabelWithFallback(targetPath, originalSddl, expectedFid, { pathMap, volMounted, byIdMap, liveHandleHint = null }) {
    if (!expectedFid) return 'skipped-no-fid'
    let directErr = null
    let handle = null
    if (targetPath) {
      const entry = pathMap.get(targetPath)
      if (!entry) {
        // missing (2/3)
      } else if (entry.openErr === 5) {
        directErr = new Error('ERROR_ACCESS_DENIED (5) on ' + targetPath)
      } else if (!entry.reparse && entry.fileId === expectedFid) {
        handle = entry
      }
    }
    if (!handle) {
      if (liveHandleHint && !liveHandleHint.reparse && liveHandleHint.fileId === expectedFid) {
        handle = liveHandleHint
      } else if (!volMounted) {
        throw directErr ?? new Error('VolumeUnavailable')
      } else {
        const obj = byIdMap.get(expectedFid)
        if (!obj) return 'confirmed-deleted'
        if (obj.reparse) throw new Error('BlockedReparse')
        handle = obj
      }
    }
    handle.label = originalSddl
    return 'restored-by-id'
  }

  const stateFile = path.join(dir, `state-${sha256(FID_ORIG)}.json`)
  const writeState = () => fs.writeFileSync(stateFile, JSON.stringify({
    canonicalPath: OLD_PATH,
    fileId: FID_ORIG,
    originalLabelSddl: MEDIUM,
    appliedLowLabel: true,
    holders: [],
  }))

  // Case A: Direct RestoreMandatoryLabel / ReleasePathState / SweepOrphanSharedStates / Undo with unreadable OldPath (5)
  //         and NO liveHandleHint -> falls back to OpenFileById, restores MEDIUM on NewPath, leaves unreadable OldPath untouched!
  writeState()
  const pathMap = new Map([[OLD_PATH, unreadableOld], [NEW_PATH, movedReal]])
  const byIdMap = new Map([[FID_ORIG, movedReal]])
  const outcomeA = restoreLabelWithFallback(OLD_PATH, MEDIUM, FID_ORIG, { pathMap, volMounted: true, byIdMap })
  assert.equal(outcomeA, 'restored-by-id')
  assert.equal(movedReal.label, MEDIUM, 'Moved real directory MUST be restored to Medium despite unreadable OldPath (5)')
  assert.equal(unreadableOld.label, HIGH, 'Unreadable replacement at OldPath MUST NOT be modified')
  fs.unlinkSync(stateFile)

  // Case B: Unlettered volume where resolvedLivePath is null (so workspace stays unreadable OldPath)
  //         WITH liveHandleHint already pinned -> restores immediately via pinned liveHandleHint!
  movedReal.label = LOW
  writeState()
  const outcomeB = restoreLabelWithFallback(OLD_PATH, MEDIUM, FID_ORIG, {
    pathMap,
    volMounted: false, // even without drive letter / path lookup, pinned liveHandleHint succeeds!
    byIdMap: new Map(),
    liveHandleHint: movedReal,
  })
  assert.equal(outcomeB, 'restored-by-id')
  assert.equal(movedReal.label, MEDIUM)
  fs.unlinkSync(stateFile)

  // Case C: Target volume IS offline (VolumeUnavailable) and no liveHandleHint -> propagates directOpenError fail-closed & preserves stateFile!
  movedReal.label = LOW
  writeState()
  assert.throws(
    () => restoreLabelWithFallback(OLD_PATH, MEDIUM, FID_ORIG, { pathMap, volMounted: false, byIdMap: new Map() }),
    /ERROR_ACCESS_DENIED/,
  )
  assert.equal(movedReal.label, LOW)
  assert.equal(fs.existsSync(stateFile), true, 'State file MUST be preserved when target volume is offline')
})

// =============================================================================
// 6. [Pi R13 #5 (P2)] Persist & use verified File-IDs for EVERY extra-read and
//    denied directory in .acl journal (backward-compatible binary format), pass
//    to ChangeRule in Provision & Undo, remove ACEs across directory moves via
//    OpenFileById, and preserve .acl journal on VolumeUnavailable / BlockedReparse / 5!
// =============================================================================
test('[Pi R13 #5] Provision persists verified File-IDs for every denied and extra-read directory in .acl journal and Undo removes ACEs across directory moves via OpenFileById while preserving .acl on faults', t => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) Structural checks in Provision and Undo
  const provFn = cs.match(/static void Provision\([\s\S]*?\n    \}/)
  const undoFn = cs.match(/static void Undo\([\s\S]*?\n    \}/)
  assert.ok(provFn && undoFn)
  const pb = provFn[0]
  const ub = undoFn[0]

  // Provision captures File-IDs for effectiveDenied & readPaths via TryGetNtfsFileIdentityStrict BEFORE writing .acl,
  // persists both arrays in .acl after sharedState.FileId, and passes them to ChangeRule!
  assert.match(pb, /string\[\] deniedFileIds = new string\[effectiveDenied\.Length\];/)
  assert.match(pb, /string\[\] readPathFileIds = new string\[readPaths\.Length\];/)
  assert.match(pb, /TryGetNtfsFileIdentityStrict\(effectiveDenied\[i\],(?: null,)? out fid(?:, out targetExists)?\)/)
  assert.match(pb, /TryGetNtfsFileIdentityStrict\(readPaths\[i\],(?: null,)? out fid(?:, out targetExists)?\)/)
  assert.match(pb, /writer\.Write\(deniedFileIds\.Length\);\s*foreach \(var fid in deniedFileIds\) writer\.Write\(fid != null \? fid : ""\);/)
  assert.match(pb, /writer\.Write\(readPathFileIds\.Length\);\s*foreach \(var fid in readPathFileIds\) writer\.Write\(fid != null \? fid : ""\);/)
  assert.match(pb, /foreach \(var path in effectiveDenied\) ChangeRule\(path, principal, FileSystemRights\.FullControl, AccessControlType\.Deny, true, false, deniedFileIds\[deniedIdx\+\+\]\);/)
  assert.match(pb, /foreach \(var path in readPaths\) ChangeRule\(path, principal, FileSystemRights\.ReadAndExecute, AccessControlType\.Allow, true, false, readPathFileIds\[readIdx\+\+\]\);/)
  assert.ok(
    pb.indexOf('writer.Write(deniedFileIds.Length)') < pb.indexOf('File.Move(pending, record)'),
    'Provision MUST persist deniedFileIds & readPathFileIds inside atomic .acl.pending before File.Move',
  )

  // Undo reads optional deniedFileIds & extraReadFileIds (backward-compatible) and passes each expectedFileId to ChangeRule(!add)!
  assert.match(ub, /string\[\] deniedFileIds = null;\s*string\[\] extraReadFileIds = null;/)
  assert.match(ub, /int deniedFidCount = reader\.ReadInt32\(\);\s*if \(deniedFidCount < 0 \|\| deniedFidCount > (?:4096|MaxJournalPathListCount)\)/)
  assert.match(ub, /int readFidCount = reader\.ReadInt32\(\);\s*if \(readFidCount < 0 \|\| readFidCount > (?:4096|MaxJournalPathListCount)\)/)
  assert.match(ub, /ChangeRule\(path, sid, FileSystemRights\.FullControl, AccessControlType\.Deny, false, (?:nullDaclPaths\.Contains\(ComputeFallbackPathHash\(path\)\)|deniedEntryWasNull), deniedFileId\);/)
  assert.match(ub, /ChangeRule\(path, sid, FileSystemRights\.ReadAndExecute, AccessControlType\.Allow, false, (?:nullDaclPaths\.Contains\(ComputeFallbackPathHash\(path\)\)|readEntryWasNull), readFileId\);/)

  // 2) Binary .acl journal v4 (legacy) + v5 (Pi R13 #5) round-trip & Undo simulation
  const dir = mkTmpDir(t, 'opencode-pre-r12-acl-fids-')
  const FID_WS = 'FID128:aaaa000011112222:00000000000000010000000000000010'
  const FID_DENIED = 'FID128:aaaa000011112222:00000000000000010000000000000020'
  const FID_READ = 'FID128:bbbb000033334444:00000000000000020000000000000030'
  const INV_SID = 'S-1-5-21-500-600-700-800'

  function writeAclJournal(filePath, rec) {
    const w = makeBinaryWriter()
    w.writeString(rec.id)
    w.writeString(rec.sid)
    w.writeBool(rec.app)
    w.writeString(rec.workspace)
    w.writeBool(rec.readOnly)
    w.writeInt32(rec.deniedPaths.length)
    for (const p of rec.deniedPaths) w.writeString(p)
    for (const p of rec.extraReadPaths) w.writeString(p)
    w.writeString('') // sentinel
    w.writeBool(rec.restoreLabel)
    w.writeString(rec.originalLabel)
    w.writeBool(rec.skipWorkspaceAcl)
    w.writeInt32(rec.nullDaclPaths.length)
    for (const p of rec.nullDaclPaths) w.writeString(p)
    w.writeString(rec.workspaceFileId)
    if (rec.deniedFileIds) {
      w.writeInt32(rec.deniedFileIds.length)
      for (const f of rec.deniedFileIds) w.writeString(f)
    }
    if (rec.extraReadFileIds) {
      w.writeInt32(rec.extraReadFileIds.length)
      for (const f of rec.extraReadFileIds) w.writeString(f)
    }
    fs.writeFileSync(filePath, w.toBuffer())
  }

  function readAclJournal(filePath) {
    const r = makeBinaryReader(fs.readFileSync(filePath))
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
    const nullDaclPaths = []
    let workspaceFileId = ''
    let deniedFileIds = null
    let extraReadFileIds = null
    while (r.position < r.length) {
      const entry = r.readString()
      if (entry.length === 0) {
        restoreLabel = r.readBool()
        originalLabel = r.readString()
        if (r.position < r.length) {
          skipWorkspaceAcl = r.readBool()
          const nullCount = r.readInt32()
          for (let i = 0; i < nullCount; ++i) nullDaclPaths.push(r.readString())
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
        }
        break
      }
      extraReadPaths.push(entry)
    }
    return {
      id, sid, app, workspace, readOnly, deniedPaths, extraReadPaths,
      restoreLabel, originalLabel, skipWorkspaceAcl, nullDaclPaths,
      workspaceFileId, deniedFileIds, extraReadFileIds,
    }
  }

  // Legacy v4 journal (no deniedFileIds / extraReadFileIds) parses cleanly with null arrays (backward compatible!)
  const v4File = path.join(dir, 'legacy-v4.acl')
  writeAclJournal(v4File, {
    id: 'UnitFlow.0123456789abcdef0123456789abcdef',
    sid: INV_SID,
    app: true,
    workspace: 'C:\\Work',
    readOnly: false,
    deniedPaths: ['C:\\Work\\Secrets'],
    extraReadPaths: ['E:\\SharedDocs'],
    restoreLabel: false,
    originalLabel: '',
    skipWorkspaceAcl: false,
    nullDaclPaths: [],
    workspaceFileId: FID_WS,
  })
  const parsedV4 = readAclJournal(v4File)
  assert.equal(parsedV4.workspaceFileId, FID_WS)
  assert.equal(parsedV4.deniedFileIds, null)
  assert.equal(parsedV4.extraReadFileIds, null)

  // New v5 journal round-trips workspaceFileId + deniedFileIds + extraReadFileIds cleanly!
  const v5File = path.join(dir, 'v5-moved.acl')
  const writeV5 = () => writeAclJournal(v5File, {
    id: 'UnitFlow.fedcba9876543210fedcba9876543210',
    sid: INV_SID,
    app: true,
    workspace: 'C:\\Work',
    readOnly: false,
    deniedPaths: ['C:\\Work\\Secrets', 'C:\\Work\\AbsentPrivate'],
    extraReadPaths: ['E:\\SharedDocs'],
    restoreLabel: false,
    originalLabel: '',
    skipWorkspaceAcl: false,
    nullDaclPaths: [],
    workspaceFileId: FID_WS,
    deniedFileIds: [FID_DENIED, ''],
    extraReadFileIds: [FID_READ],
  })
  writeV5()
  const parsedV5 = readAclJournal(v5File)
  assert.deepEqual(parsedV5.deniedFileIds, [FID_DENIED, ''])
  assert.deepEqual(parsedV5.extraReadFileIds, [FID_READ])

  function runUndoV5(journalPath, { pathMap, byIdLookup }) {
    const j = readAclJournal(journalPath)
    let failure = null
    const removeAce = (targetPath, expectedFid) => {
      const direct = pathMap.get(targetPath)
      let target = null
      if (direct && !direct.reparse && !direct.openErr && (!expectedFid || direct.fileId === expectedFid)) {
        target = direct
      } else if (expectedFid) {
        const res = byIdLookup(expectedFid)
        if (res.status === 'Found') {
          target = res.obj
        } else if (res.status === 'ConfirmedDeletedOnMatchingVolume') {
          return
        } else {
          throw new Error(`ChangeRule(!add) fail-closed on ${targetPath}: ${res.status}`)
        }
      } else if (!direct) {
        return
      }
      target.aces.delete(j.sid)
    }
    const items = [
      [j.workspace, j.workspaceFileId],
      ...j.deniedPaths.map((p, i) => [p, j.deniedFileIds?.[i] || null]),
      ...j.extraReadPaths.map((p, i) => [p, j.extraReadFileIds?.[i] || null]),
    ]
    for (const [p, fid] of items) {
      try { removeAce(p, fid) } catch (e) { if (!failure) failure = e }
    }
    if (failure) throw failure
    fs.unlinkSync(journalPath)
  }

  // Case A: BOTH denied dir AND extra-read dir were moved while sandbox ran (old paths absent or replaced by unreadable stub)!
  //         Undo MUST remove temporary ACEs on the moved directories via OpenFileById and retire .acl!
  const wsDir = { fileId: FID_WS, aces: new Set(['USER_A', INV_SID]) }
  const movedDeniedDir = { fileId: FID_DENIED, aces: new Set(['USER_A', INV_SID]) }
  const movedReadDir = { fileId: FID_READ, aces: new Set(['USER_A', INV_SID]) }
  const pathMapMoved = new Map([
    ['C:\\Work', wsDir],
    ['C:\\Work\\Secrets', { openErr: 5, aces: new Set(['UNRELATED']) }], // unreadable stub at old denied path!
    // E:\SharedDocs is completely missing (moved to E:\MovedDocs)!
  ])
  const byIdMapMoved = new Map([
    [FID_WS, wsDir],
    [FID_DENIED, movedDeniedDir],
    [FID_READ, movedReadDir],
  ])
  runUndoV5(v5File, {
    pathMap: pathMapMoved,
    byIdLookup: fid => {
      const obj = byIdMapMoved.get(fid)
      return obj ? { status: 'Found', obj } : { status: 'ConfirmedDeletedOnMatchingVolume' }
    },
  })
  assert.equal(wsDir.aces.has(INV_SID), false)
  assert.equal(movedDeniedDir.aces.has(INV_SID), false, 'Temporary DENY ACE MUST be removed from moved denied dir via OpenFileById')
  assert.equal(movedReadDir.aces.has(INV_SID), false, 'Temporary ReadAndExecute ACE MUST be removed from moved extra-read dir via OpenFileById')
  assert.equal(fs.existsSync(v5File), false, '.acl journal retired after all moved ACEs removed')

  // Case B: Extra-read volume is VolumeUnavailable, OR denied dir acquired reparse metadata (BlockedReparse),
  //         OR OpenFileById returns ERROR_ACCESS_DENIED (5) -> MUST throw fail-closed & PRESERVE .acl journal!
  for (const faultStatus of ['VolumeUnavailable', 'BlockedReparse', 'ERROR_ACCESS_DENIED (5)']) {
    writeV5()
    wsDir.aces.add(INV_SID)
    movedDeniedDir.aces.add(INV_SID)
    movedReadDir.aces.add(INV_SID)
    assert.throws(() => runUndoV5(v5File, {
      pathMap: new Map([['C:\\Work', wsDir]]),
      byIdLookup: fid => {
        if (fid === FID_READ) return { status: faultStatus }
        const obj = byIdMapMoved.get(fid)
        return obj ? { status: 'Found', obj } : { status: 'ConfirmedDeletedOnMatchingVolume' }
      },
    }), new RegExp(faultStatus.replace(/[()]/g, '\\$&')))
    assert.equal(fs.existsSync(v5File), true, `.acl journal MUST be preserved on ${faultStatus} for moved extra-read dir`)
    assert.equal(movedReadDir.aces.has(INV_SID), true)
  }

  // Case C: Moved extra-read & denied dirs were genuinely deleted on matching mounted volume ->
  //         ConfirmedDeletedOnMatchingVolume retires .acl cleanly!
  writeV5()
  wsDir.aces.add(INV_SID)
  runUndoV5(v5File, {
    pathMap: new Map([['C:\\Work', wsDir]]),
    byIdLookup: fid => (fid === FID_WS ? { status: 'Found', obj: wsDir } : { status: 'ConfirmedDeletedOnMatchingVolume' }),
  })
  assert.equal(fs.existsSync(v5File), false)
})

// =============================================================================
// 7. Strict C# 5.0 syntax, zero prohibited APIs, and balanced raw & lexed delimiters
// =============================================================================
test('[OC pre-R12 Windows] WindowsLauncher.cs enforces strict C# 5.0 syntax, zero prohibited APIs, and balanced raw & lexed delimiters', () => {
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
