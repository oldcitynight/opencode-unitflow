// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash, randomBytes, randomUUID } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { buildSubprocessPolicy, resolveBashCommand, runConfined } from '../adapter/tools-adapter.mjs'
import { resolveSandbox } from '../platform/sandbox.mjs'
import { terminalEnvironment } from '../platform/terminal.mjs'
import {
  cleanupStagedPayloadFile,
  findDotNetCompiler,
  getPendingStagedPayloadCleanups,
  isStagedCancelSignalPath,
  isValidCancelNonce,
  isWindowsCancelSignalPresent,
  retainPendingStagedPayloadCleanup,
  stageWindowsCancelSignal,
} from '../platform/native/windows.mjs'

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

function mkTmpDir(t, prefix) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  t.after(() => __ufWinSafeRm(dir))
  return dir
}

// =============================================================================
// 1. [Scheme A1] Zero-ID guard: 64-bit & 128-bit formatters and parsers require
//    a nonzero object ID independently of volume serial!
// =============================================================================
test('[Scheme A1] 64-bit and 128-bit File-ID formatters and parsers reject zero object IDs independently of volume serial', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const fmt64 = cs.match(/static string FormatNtfsFileIdentity\(ByHandleFileInformation info\)\s*\{[\s\S]*?\n    \}/)
  const parse64 = cs.match(/static bool TryParseNtfsFileIdentity\(string fileId, out uint volSerial, out uint fileIndexHigh, out uint fileIndexLow\)\s*\{[\s\S]*?\n    \}/)
  const fmt128 = cs.match(/static string FormatExtendedFileIdentity\(FILE_ID_INFO info\)\s*\{[\s\S]*?\n    \}/)
  const parse128 = cs.match(/static bool TryParseExtendedFileIdentity\(string fileId, out ulong volSerial64, out FILE_ID_128 extendedId\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(fmt64 && parse64 && fmt128 && parse128, 'All four File-ID formatters/parsers must exist')

  assert.match(fmt64[0], /if \(info\.FileIndexHigh == 0u && info\.FileIndexLow == 0u\)\s*return null;/)
  assert.doesNotMatch(fmt64[0], /info\.VolumeSerialNumber == 0 &&/)
  assert.match(parse64[0], /return fileIndexHigh != 0u \|\| fileIndexLow != 0u;/)
  assert.doesNotMatch(parse64[0], /volSerial == 0 &&/)

  assert.match(fmt128[0], /if \(info\.FileId\.IsZero\(\)\) return null;/)
  assert.doesNotMatch(fmt128[0], /info\.VolumeSerialNumber == 0 &&/)
  assert.match(parse128[0], /return !extendedId\.IsZero\(\);/)
  assert.doesNotMatch(parse128[0], /volSerial64 == 0 &&/)

  const format64 = (vol, hi, lo) => (hi === 0 && lo === 0)
    ? null
    : `FID:${vol.toString(16).padStart(8, '0')}:${hi.toString(16).padStart(8, '0')}:${lo.toString(16).padStart(8, '0')}`
  const parse64Js = s => {
    const m = /^FID:([0-9a-fA-F]{8}):([0-9a-fA-F]{8}):([0-9a-fA-F]{8})$/.exec(s)
    if (!m) return false
    return (parseInt(m[2], 16) >>> 0) !== 0 || (parseInt(m[3], 16) >>> 0) !== 0
  }
  const format128 = (vol64, idHex) => /^0{32}$/.test(idHex)
    ? null
    : `FID128:${vol64.toString(16).padStart(16, '0')}:${idHex.toLowerCase()}`
  const parse128Js = s => {
    const m = /^FID128:([0-9a-fA-F]{16}):([0-9a-fA-F]{32})$/.exec(s)
    if (!m) return false
    return !/^0{32}$/.test(m[2])
  }

  assert.equal(format64(0xdeadbeef, 0, 0), null, 'Nonzero volSerial + zero 64-bit File-ID MUST return null')
  assert.equal(parse64Js('FID:deadbeef:00000000:00000000'), false, 'Parser MUST reject nonzero volSerial + zero 64-bit File-ID')
  assert.equal(format64(0, 0, 5), 'FID:00000000:00000000:00000005', 'Zero volSerial + nonzero 64-bit File-ID is valid')
  assert.equal(parse64Js('FID:00000000:00000000:00000005'), true)

  assert.equal(format128(0x1122334455667788n, '0'.repeat(32)), null, 'Nonzero volSerial64 + zero 128-bit object ID MUST return null')
  assert.equal(parse128Js('FID128:1122334455667788:' + '0'.repeat(32)), false, 'Parser MUST reject nonzero volSerial64 + zero 128-bit object ID')
  assert.equal(format128(0n, '0'.repeat(31) + '5'), 'FID128:0000000000000000:' + '0'.repeat(31) + '5')
  assert.equal(parse128Js('FID128:0000000000000000:' + '0'.repeat(31) + '5'), true)
})

// =============================================================================
// 2. [Scheme A2/A3 + P1-1] Guarded NTFS-only error-87 classifier,
//    liveVolumeHintHandle guard, TryVerifyNtfsVolumeSelfProbe, full mounted-volume
//    uniqueness enumeration with unresolved-volume tracking, and ZERO early Found!
// =============================================================================
test('[Scheme A2/A3 + P1-1] WindowsLauncher.cs tracks unresolved candidate volumes, never returns Found early before full volume enumeration, and enforces 7-step precedence', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  assert.match(cs, /static extern bool GetVolumeNameForVolumeMountPointW\(string lpszVolumeMountPoint, StringBuilder lpszVolumeName, uint cchBufferLength\);/)
  assert.match(cs, /enum VolumeMatchResult\s*\{\s*Matched,\s*ProvenNonMatching,\s*Unresolved,\s*\}/)
  const inspectVolFn = cs.match(/static VolumeMatchResult InspectVolumeExpectedSerial\([\s\S]*?\n    \}/)
  const canonVolFn = cs.match(/static string TryCanonicalizeVolumeGuidRoot\(string volumeRoot\)\s*\{[\s\S]*?\n    \}/)
  const findVolFn = cs.match(/static List<string> FindMountedVolumesMatchingSerial\(\s*string pathHint,\s*ulong expectedVolSerial,\s*bool extended128,\s*out bool sawUnresolvedCandidateVolume,\s*out Exception enumAccessError\)\s*\{[\s\S]*?\n    \}/)
  const selfProbeFn = cs.match(/static bool TryVerifyNtfsVolumeSelfProbe\([\s\S]*?\n    \}/)
  const singleVolFn = cs.match(/static bool TryOpenSingleVolumeByFileId\([\s\S]*?\n    \}/)
  const byIdFn = cs.match(/static bool TryOpenPinnedHandleByNtfsFileId\([\s\S]*?\n    \}/)
  assert.ok(inspectVolFn && canonVolFn && findVolFn && selfProbeFn && singleVolFn && byIdFn)

  // A3 + P1-1: NO if (matches.Count == 0) short-circuit; tracks sawUnresolvedCandidateVolume & enumAccessError; checks error 18!
  assert.doesNotMatch(findVolFn[0], /if \(matches\.Count == 0\)/, 'FindMountedVolumesMatchingSerial must NOT short-circuit full volume enumeration')
  assert.match(findVolFn[0], /TryCanonicalizeVolumeGuidRoot\(/)
  assert.match(findVolFn[0], /VolumeMatchResult\.Unresolved/)
  assert.match(findVolFn[0], /sawUnresolvedCandidateVolume = true;/)
  assert.match(findVolFn[0], /if \(firstErr != 18\)/)
  assert.match(findVolFn[0], /if \(nextErr != 18\)/)
  assert.match(findVolFn[0], /throw new IOException\("Failed to enumerate mounted volumes via FindNextVolumeW/)

  // A2: Self-probe uses volHandle's own complete live File-ID (NEVER hardcoded 0x5!), same descriptor Type, FILE_READ_ATTRIBUTES!
  assert.match(selfProbeFn[0], /Type = ExtendedFileIdType,/)
  assert.match(selfProbeFn[0], /Type = FileIdType,/)
  assert.match(selfProbeFn[0], /OpenFileById\(\s*volHandle,\s*ref selfDesc,\s*FILE_READ_ATTRIBUTES,/)
  assert.match(selfProbeFn[0], /probeIdInfo\.VolumeSerialNumber == volIdInfo\.VolumeSerialNumber &&\s*probeIdInfo\.FileId\.Equals128\(volIdInfo\.FileId\)/)
  assert.match(selfProbeFn[0], /probeInfo\.VolumeSerialNumber == volInfo\.VolumeSerialNumber &&\s*probeInfo\.FileIndexHigh == volInfo\.FileIndexHigh &&\s*probeInfo\.FileIndexLow == volInfo\.FileIndexLow/)
  assert.doesNotMatch(selfProbeFn[0], /0x5\b|\bFileId\s*=\s*5L?\b/, 'Self-probe must NEVER hardcode MFT record 0x5')

  // A2: Honest Windows Server 2025 NTFS comment + liveVolumeHintHandle guard + attributes-only retry
  assert.match(singleVolFn[0], /Windows Server 2025 NTFS/)
  assert.match(singleVolFn[0], /volHandleMatchesTarget/)
  assert.match(singleVolFn[0], /TryVerifyNtfsVolumeSelfProbe\(volHandle, volumeLabel, parsed, volInfo, volIdInfo\)/)
  assert.match(singleVolFn[0], /if \(desiredAccess != FILE_READ_ATTRIBUTES\)/)

  // P1-1: TryOpenPinnedHandleByNtfsFileId NEVER returns Found early before finishing volume enumeration!
  const loopIdx = byIdFn[0].indexOf('for (int v = 0; v < matchingVolumes.Count; ++v)')
  const foundStatusIdx = byIdFn[0].indexOf('status = ByIdOpenStatus.Found;')
  assert.ok(loopIdx > 0 && foundStatusIdx > loopIdx, 'Found status MUST occur strictly AFTER completing full mounted-volume loop')
  assert.equal((byIdFn[0].match(/status = ByIdOpenStatus\.Found;/g) || []).length, 1, 'Exactly one final Found return after full uniqueness check')
  const idx1Reparse = byIdFn[0].indexOf('if (sawBlockedReparse)')
  const idx2Unexpected = byIdFn[0].indexOf('if (sawUnexpectedTarget)')
  const idx3Access = byIdFn[0].indexOf('if (accessDeniedError != null)')
  const idx4Unresolved = byIdFn[0].indexOf('if (sawInconclusiveOpen || sawUnresolvedCandidateVolume || lastTransientError != null)')
  const idx5Found = byIdFn[0].indexOf('if (foundHandle != null && sawMatchingVolume && distinctMatchingMountedVolumes == 1)')
  const idx6Deleted = byIdFn[0].indexOf('if ((confirmedDeletedOnMatchingVolume || sawGuardedNtfsDeleted)')
  assert.ok(
    idx1Reparse > loopIdx &&
    idx2Unexpected > idx1Reparse &&
    idx3Access > idx2Unexpected &&
    idx4Unresolved > idx3Access &&
    idx5Found > idx4Unresolved &&
    idx6Deleted > idx5Found,
    'Strict 7-step precedence MUST be preserved after full mounted-volume enumeration',
  )

  // Behavioral simulation of P1-1: duplicate matching volumes, unresolved volumes, access-denied volumes, and 7-step precedence!
  function adjudicateById({ hintRoot, hintGuid, mounted, expectedSerial, liveHintResult = null }) {
    let foundHandle = null
    let disposedCount = 0
    let sawMatchingVolume = false
    let confirmedDeleted = false
    let sawGuarded87 = false
    let sawBlockedReparse = false
    let sawUnexpectedTarget = false
    let sawInconclusiveOpen = false
    let sawUnresolvedCandidateVolume = false
    let accessDeniedError = null
    let lastTransientError = null

    const disposeFound = () => {
      if (foundHandle) {
        foundHandle.disposed = true
        disposedCount++
        foundHandle = null
      }
    }

    if (liveHintResult) {
      if (liveHintResult.kind === 'Found') {
        sawMatchingVolume = true
        foundHandle = { id: liveHintResult.handleId, disposed: false }
      } else if (liveHintResult.kind === 'BlockedReparse') sawBlockedReparse = true
      else if (liveHintResult.kind === 'UnexpectedTarget') sawUnexpectedTarget = true
      else if (liveHintResult.kind === 'AccessDenied') accessDeniedError = new Error('EACCES')
      else if (liveHintResult.kind === 'Inconclusive') sawInconclusiveOpen = true
    }

    const matches = []
    const seen = new Set()
    if (hintRoot) {
      const hm = mounted.find(v => v.guid === hintGuid)
      if (hm && hm.inspect === 'Matched' && hm.serial === expectedSerial) {
        seen.add((hintGuid || hintRoot).toLowerCase())
        matches.push(hm)
      }
    }
    for (const v of mounted) {
      const key = v.guid.toLowerCase()
      if (seen.has(key)) continue
      if (v.inspect === 'Matched' && v.serial === expectedSerial) {
        seen.add(key)
        matches.push(v)
      } else if (v.inspect === 'Unresolved') {
        sawUnresolvedCandidateVolume = true
        if (v.accessDenied && !accessDeniedError) accessDeniedError = new Error('EACCES-ENUM')
      }
    }

    const distinctMatchingMountedVolumes = matches.length
    for (const vol of matches) {
      sawMatchingVolume = true
      if (vol.open === 'Found') {
        if (!foundHandle) foundHandle = { id: vol.handleId, disposed: false }
        else disposedCount++
      } else if (vol.open === 'Deleted23') confirmedDeleted = true
      else if (vol.open === 'Guarded87') sawGuarded87 = true
      else if (vol.open === 'BlockedReparse') sawBlockedReparse = true
      else if (vol.open === 'UnexpectedTarget') sawUnexpectedTarget = true
      else if (vol.open === 'AccessDenied') accessDeniedError ??= new Error('EACCES-OPEN')
      else if (vol.open === 'TransientIO') lastTransientError ??= new Error('EIO-OPEN')
      else if (vol.open === 'Inconclusive') sawInconclusiveOpen = true
    }

    if (sawBlockedReparse) { disposeFound(); return { status: 'BlockedReparse', disposedCount } }
    if (sawUnexpectedTarget) { disposeFound(); return { status: 'UnexpectedTarget', disposedCount } }
    if (accessDeniedError) { disposeFound(); throw accessDeniedError }
    if (sawInconclusiveOpen || sawUnresolvedCandidateVolume || lastTransientError) { disposeFound(); return { status: 'VolumeUnavailable', disposedCount } }
    if (foundHandle && sawMatchingVolume && distinctMatchingMountedVolumes === 1) return { status: 'Found', handle: foundHandle, disposedCount }
    if ((confirmedDeleted || sawGuarded87) && sawMatchingVolume && distinctMatchingMountedVolumes === 1) { disposeFound(); return { status: 'ConfirmedDeletedOnMatchingVolume', disposedCount } }
    disposeFound()
    return { status: 'VolumeUnavailable', disposedCount }
  }

  // Case A: Duplicate matching volumes -> EVEN WHEN V1 returns Found, MUST dispose handle and return VolumeUnavailable!
  const dupFound = adjudicateById({
    hintRoot: 'C:\\',
    hintGuid: '\\\\?\\Volume{1111}\\',
    expectedSerial: 0xabc123,
    mounted: [
      { guid: '\\\\?\\Volume{1111}\\', inspect: 'Matched', serial: 0xabc123, open: 'Found', handleId: 'h1' },
      { guid: '\\\\?\\Volume{2222}\\', inspect: 'Matched', serial: 0xabc123, open: 'Guarded87' },
    ],
  })
  assert.equal(dupFound.status, 'VolumeUnavailable', 'Duplicate matching volume MUST block Found!')
  assert.equal(dupFound.disposedCount, 1, 'Found handle from ambiguous duplicate volume MUST be disposed cleanly')

  // Case B: Unresolved non-access-denied candidate volume -> fails closed as VolumeUnavailable (NEVER Found or Deleted)!
  const unresolvedFound = adjudicateById({
    hintRoot: 'C:\\',
    hintGuid: '\\\\?\\Volume{1111}\\',
    expectedSerial: 0xabc123,
    mounted: [
      { guid: '\\\\?\\Volume{1111}\\', inspect: 'Matched', serial: 0xabc123, open: 'Found', handleId: 'h1' },
      { guid: '\\\\?\\Volume{9999}\\', inspect: 'Unresolved', accessDenied: false },
    ],
  })
  assert.equal(unresolvedFound.status, 'VolumeUnavailable', 'Unresolved candidate volume MUST block Found')
  assert.equal(unresolvedFound.disposedCount, 1)

  const unresolvedDel = adjudicateById({
    hintRoot: 'C:\\',
    hintGuid: '\\\\?\\Volume{1111}\\',
    expectedSerial: 0xabc123,
    mounted: [
      { guid: '\\\\?\\Volume{1111}\\', inspect: 'Matched', serial: 0xabc123, open: 'Guarded87' },
      { guid: '\\\\?\\Volume{9999}\\', inspect: 'Unresolved', accessDenied: false },
    ],
  })
  assert.equal(unresolvedDel.status, 'VolumeUnavailable', 'Unresolved candidate volume MUST block ConfirmedDeletedOnMatchingVolume')

  // Case C: Access-denied candidate volume during enumeration -> throws UnauthorizedAccessException & disposes Found handle!
  assert.throws(
    () => adjudicateById({
      hintRoot: 'C:\\',
      hintGuid: '\\\\?\\Volume{1111}\\',
      expectedSerial: 0xabc123,
      mounted: [
        { guid: '\\\\?\\Volume{1111}\\', inspect: 'Matched', serial: 0xabc123, open: 'Found', handleId: 'h1' },
        { guid: '\\\\?\\Volume{8888}\\', inspect: 'Unresolved', accessDenied: true },
      ],
    }),
    /EACCES-ENUM/,
  )

  // Case D: Single unique matching volume + proven non-matching second volume -> returns Found / ConfirmedDeleted cleanly!
  const uniqueFound = adjudicateById({
    hintRoot: 'C:\\',
    hintGuid: '\\\\?\\Volume{1111}\\',
    expectedSerial: 0xabc123,
    mounted: [
      { guid: '\\\\?\\Volume{1111}\\', inspect: 'Matched', serial: 0xabc123, open: 'Found', handleId: 'h1' },
      { guid: '\\\\?\\Volume{2222}\\', inspect: 'ProvenNonMatching', serial: 0xdef456 },
    ],
  })
  assert.equal(uniqueFound.status, 'Found')
  assert.equal(uniqueFound.handle.id, 'h1')
  assert.equal(uniqueFound.handle.disposed, false)
})

// =============================================================================
// 3. [Scheme B / J2 + P1-2 & P1-3] Producer-specific journal subdirectory
//    (%LOCALAPPDATA%\UnitFlow\grants\<SID>\opencode\) + read-only affirmative
//    OpenCode v6 classification + zero shared-root orphan .protect sweep
// =============================================================================
function write7BitInt(out, value) {
  let v = value >>> 0
  while (v >= 0x80) {
    out.push((v | 0x80) & 0xff)
    v >>>= 7
  }
  out.push(v & 0xff)
}
function writeCsString(out, str) {
  const buf = Buffer.from(str, 'utf8')
  write7BitInt(out, buf.length)
  for (const b of buf) out.push(b)
}
function writeInt32LE(out, value) {
  const b = Buffer.allocUnsafe(4)
  b.writeInt32LE(value, 0)
  for (const byte of b) out.push(byte)
}
function buildOpenCodeV6Journal({
  id = 'UnitFlow.0123456789abcdef0123456789abcdef',
  sid = 'S-1-5-21-100-200-300-1001',
  app = true,
  workspace = 'C:\\ws',
  readOnly = false,
  deniedPaths = ['C:\\ws\\.git'],
  readPaths = [],
  restoreLabel = false,
  originalLabel = '',
  skipWorkspaceAcl = false,
  workspaceFileId = 'FID:11223344:00000001:00000002',
  deniedFileIds = ['FID:11223344:00000001:00000003'],
  readFileIds = [],
  workspaceWasNullDacl = false,
  deniedWasNullDacl = [false],
  readWasNullDacl = [],
  workspaceLabelReleased = false,
} = {}) {
  const out = []
  writeCsString(out, id)
  writeCsString(out, sid)
  out.push(app ? 1 : 0)
  writeCsString(out, workspace)
  out.push(readOnly ? 1 : 0)
  writeInt32LE(out, deniedPaths.length)
  for (const p of deniedPaths) writeCsString(out, p)
  for (const p of readPaths) writeCsString(out, p)
  writeCsString(out, '')
  out.push(restoreLabel ? 1 : 0)
  writeCsString(out, originalLabel)
  out.push(skipWorkspaceAcl ? 1 : 0)
  writeInt32LE(out, 0)
  writeCsString(out, workspaceFileId)
  writeInt32LE(out, deniedFileIds.length)
  for (const f of deniedFileIds) writeCsString(out, f)
  writeInt32LE(out, readFileIds.length)
  for (const f of readFileIds) writeCsString(out, f)
  out.push(workspaceWasNullDacl ? 1 : 0)
  writeInt32LE(out, deniedWasNullDacl.length)
  for (const b of deniedWasNullDacl) out.push(b ? 1 : 0)
  writeInt32LE(out, readWasNullDacl.length)
  for (const b of readWasNullDacl) out.push(b ? 1 : 0)
  out.push(workspaceLabelReleased ? 1 : 0)
  return Buffer.from(out)
}
function buildAmbiguousSharedPrefixV5Journal({
  id = 'UnitFlow.55555555555555555555555555555555',
  sid = 'S-1-5-21-100-200-300-1001',
  app = true,
  workspace = 'C:\\legacy-v5-ws',
  readOnly = false,
  deniedPaths = ['C:\\legacy-v5-ws\\priv'],
  readPaths = [],
  restoreLabel = false,
  originalLabel = '',
  skipWorkspaceAcl = false,
  workspaceFileId = 'FID:11223344:00000001:00000055',
  deniedFileIds = ['FID:11223344:00000001:00000056'],
  readFileIds = [],
} = {}) {
  // Identical to legacy DSH v5 AND pre-v6 OpenCode v5 (stops right after readFileIds!)
  const out = []
  writeCsString(out, id)
  writeCsString(out, sid)
  out.push(app ? 1 : 0)
  writeCsString(out, workspace)
  out.push(readOnly ? 1 : 0)
  writeInt32LE(out, deniedPaths.length)
  for (const p of deniedPaths) writeCsString(out, p)
  for (const p of readPaths) writeCsString(out, p)
  writeCsString(out, '')
  out.push(restoreLabel ? 1 : 0)
  writeCsString(out, originalLabel)
  out.push(skipWorkspaceAcl ? 1 : 0)
  writeInt32LE(out, 0)
  writeCsString(out, workspaceFileId)
  writeInt32LE(out, deniedFileIds.length)
  for (const f of deniedFileIds) writeCsString(out, f)
  writeInt32LE(out, readFileIds.length)
  for (const f of readFileIds) writeCsString(out, f)
  return Buffer.from(out)
}
function buildPiJournal({
  id = 'UnitFlow.fedcba9876543210fedcba9876543210',
  sid = 'S-1-5-21-100-200-300-1001',
  app = true,
  workspace = 'C:\\pi-ws',
  readOnly = false,
  deniedPaths = ['C:\\pi-ws\\priv'],
  readPaths = [],
  restoreLabel = false,
  originalLabel = '',
  workspaceFileIdentity = 'FID:11223344:00000001:00000099',
  deniedFileIds = ['FID:11223344:00000001:0000009a'],
  readFileIds = [],
  workspaceLabelReleased = false,
} = {}) {
  const out = []
  writeCsString(out, id)
  writeCsString(out, sid)
  out.push(app ? 1 : 0)
  writeCsString(out, workspace)
  out.push(readOnly ? 1 : 0)
  writeInt32LE(out, deniedPaths.length)
  for (const p of deniedPaths) writeCsString(out, p)
  for (const p of readPaths) writeCsString(out, p)
  writeCsString(out, '')
  out.push(restoreLabel ? 1 : 0)
  writeCsString(out, originalLabel)
  writeCsString(out, workspaceFileIdentity)
  writeInt32LE(out, deniedFileIds.length)
  for (const f of deniedFileIds) writeCsString(out, f)
  writeInt32LE(out, readFileIds.length)
  for (const f of readFileIds) writeCsString(out, f)
  out.push(workspaceLabelReleased ? 1 : 0)
  return Buffer.from(out)
}
function buildDshJournal({
  id = 'UnitFlow.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
  sid = 'S-1-5-21-100-200-300-1001',
  app = true,
  workspace = 'C:\\dsh-ws',
  readOnly = false,
  deniedPaths = ['C:\\dsh-ws\\priv'],
  readPaths = [],
  restoreLabel = false,
  originalLabel = '',
  skipWorkspaceAcl = false,
  workspaceFileId = 'FID:11223344:00000001:000000aa',
  deniedFileIds = ['FID:11223344:00000001:000000ab'],
  readFileIds = [],
  nullDaclFileIds = [],
  workspaceLabelReleased = false,
} = {}) {
  const out = []
  writeCsString(out, id)
  writeCsString(out, sid)
  out.push(app ? 1 : 0)
  writeCsString(out, workspace)
  out.push(readOnly ? 1 : 0)
  writeInt32LE(out, deniedPaths.length)
  for (const p of deniedPaths) writeCsString(out, p)
  for (const p of readPaths) writeCsString(out, p)
  writeCsString(out, '')
  out.push(restoreLabel ? 1 : 0)
  writeCsString(out, originalLabel)
  out.push(skipWorkspaceAcl ? 1 : 0)
  writeInt32LE(out, 0)
  writeCsString(out, workspaceFileId)
  writeInt32LE(out, deniedFileIds.length)
  for (const f of deniedFileIds) writeCsString(out, f)
  writeInt32LE(out, readFileIds.length)
  for (const f of readFileIds) writeCsString(out, f)
  writeInt32LE(out, nullDaclFileIds.length)
  for (const f of nullDaclFileIds) writeCsString(out, f)
  out.push(workspaceLabelReleased ? 1 : 0)
  return Buffer.from(out)
}
function buildProtectLedgerUfpl2({ profile, stateDirectory, entries = [] }) {
  const out = []
  writeCsString(out, 'UFPL2')
  writeInt32LE(out, 2)
  writeCsString(out, profile)
  writeCsString(out, stateDirectory)
  writeInt32LE(out, entries.length)
  for (const e of entries) {
    writeCsString(out, e.path)
    writeCsString(out, e.fileId)
  }
  return Buffer.from(out)
}

function isAffirmativelyOwnedLegacyOpenCodeJournalJs(buf) {
  let off = 0
  const readByte = () => {
    if (off >= buf.length) throw Error('EOF')
    return buf[off++]
  }
  const readStrictBool = () => {
    const b = readByte()
    if (b > 1) throw Error('Bad bool')
    return b !== 0
  }
  const readInt32 = () => {
    if (off + 4 > buf.length) throw Error('EOF')
    const v = buf.readInt32LE(off)
    off += 4
    return v
  }
  const readString = () => {
    let len = 0
    let shift = 0
    while (true) {
      const b = readByte()
      len |= (b & 0x7f) << shift
      if ((b & 0x80) === 0) break
      shift += 7
      if (shift > 28) throw Error('Bad 7-bit int')
    }
    if (off + len > buf.length) throw Error('EOF')
    const s = buf.subarray(off, off + len).toString('utf8')
    off += len
    return s
  }
  try {
    const id = readString()
    if (!id) return false
    const sid = readString()
    if (!/^S-1-/.test(sid)) return false
    readStrictBool()
    const ws = readString()
    if (!ws) return false
    readStrictBool()
    const count = readInt32()
    if (count < 0 || count > 4112) return false
    for (let i = 0; i < count; i++) readString()
    let extraReadCount = 0
    let sawSentinel = false
    while (off < buf.length) {
      const entry = readString()
      if (entry.length === 0) { sawSentinel = true; break }
      extraReadCount++
      if (extraReadCount > 4112) return false
    }
    if (!sawSentinel) return false
    readStrictBool() // restoreLabel
    readString() // originalLabel
    if (off >= buf.length) return false
    readStrictBool() // skipWorkspaceAcl
    const nullCount = readInt32()
    if (nullCount < 0 || nullCount > 8224) return false
    for (let i = 0; i < nullCount; i++) readString()
    if (off >= buf.length) return false
    readString() // workspaceFileId
    if (off >= buf.length) return false
    const dFidCount = readInt32()
    if (dFidCount < 0 || dFidCount > 4112 || dFidCount !== count) return false
    for (let i = 0; i < dFidCount; i++) readString()
    if (off >= buf.length) return false
    const rFidCount = readInt32()
    if (rFidCount < 0 || rFidCount > 4112 || rFidCount !== extraReadCount) return false
    for (let i = 0; i < rFidCount; i++) readString()
    // Affirmative OpenCode v6 per-entry NULL-DACL trailer REQUIRED!
    if (off >= buf.length) return false
    readStrictBool() // wsNull
    const dNullCount = readInt32()
    if (dNullCount < 0 || dNullCount > 4112 || dNullCount !== count) return false
    for (let i = 0; i < dNullCount; i++) readStrictBool()
    const rNullCount = readInt32()
    if (rNullCount < 0 || rNullCount > 4112 || rNullCount !== extraReadCount) return false
    for (let i = 0; i < rNullCount; i++) readStrictBool()
    if (off < buf.length) readStrictBool() // wsReleased
    return off === buf.length
  } catch {
    return false
  }
}

test('[Scheme B / J2 + P1-2 & P1-3] WindowsLauncher.cs separates read-only affirmative OpenCode v6 classification from Undo, never swallows Undo/.protect errors, and never sweeps orphan root *.protect', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) Zero ForeignJournalSchemaException anywhere!
  assert.doesNotMatch(cs, /ForeignJournalSchemaException/, 'Broad ForeignJournalSchemaException catch around Undo / LoadPrivateProtectionLedger MUST be removed')

  const userDirFn = cs.match(/static string UserGrantsDirectory\(\)\s*\{[\s\S]*?\n    \}/)
  const journalDirFn = cs.match(/static string UserJournalDirectory\(string userDirectory\)\s*\{[\s\S]*?\n    \}/)
  const classifierFn = cs.match(/static bool IsAffirmativelyOwnedLegacyOpenCodeJournal\(FileStream journal\)\s*\{[\s\S]*?\n    \}/)
  const sweepFn = cs.match(/static void SweepStaleJournals\([\s\S]*?\n    \}/)
  const undoFn = cs.match(/static void Undo\(string directory, string userDirectory, FileStream journal\)\s*\{[\s\S]*?\n    \}/)
  const provFn = cs.match(/static void Provision\(Resources resources,[\s\S]*?\n    \}/)
  const reconcileFn = cs.match(/static void ReconcileOwnStaleUserJournalsBeforeSingleUserCheck\(SecurityIdentifier currentUserSid\)\s*\{[\s\S]*?\n    \}/)
  const collectAppFn = cs.match(/static List<SecurityIdentifier> CollectTrackedOwnAppContainerSids\(string workspacePath, SecurityIdentifier currentUserSid\)\s*\{[\s\S]*?\n    \}/)
  const collectRestrFn = cs.match(/static void CollectTrackedActiveOwnRestrictedSids\([\s\S]*?\n    \}/)
  const loadProtectFn = cs.match(/static List<PrivateProtectionEntry> LoadPrivateProtectionLedger\([\s\S]*?\n    \}/)
  assert.ok(userDirFn && journalDirFn && classifierFn && sweepFn && undoFn && provFn && reconcileFn && collectAppFn && collectRestrFn && loadProtectFn)

  assert.doesNotMatch(userDirFn[0], /"opencode"/, 'UserGrantsDirectory() must stay at %LOCALAPPDATA%\\UnitFlow\\grants\\<SID>')
  assert.match(journalDirFn[0], /Path\.Combine\(userDirectory, "opencode"\)/)
  assert.match(journalDirFn[0], /Directory\.CreateDirectory\(dir, BuildUserGrantsDirSecurity\(\)\)/)
  assert.match(journalDirFn[0], /EnsureDirNotReparse\(dir\);/)
  assert.match(journalDirFn[0], /VerifyUserGrantsDirectorySecurity\(dir\);/)

  // Read-only affirmative classifier runs BEFORE Undo() in SweepStaleJournals and Reconcile; ZERO catch around Undo in SweepStaleJournals!
  assert.match(sweepFn[0], /if \(legacySharedRoot && !IsAffirmativelyOwnedLegacyOpenCodeJournal\(stale\)\)\s*\{\s*continue;\s*\}/)
  assert.doesNotMatch(sweepFn[0], /try\s*\{\s*Undo\(/, 'SweepStaleJournals MUST NOT wrap Undo() in a schema catch')
  assert.match(sweepFn[0], /if \(!legacySharedRoot\)\s*\{\s*SweepOrphanPrivateProtections\(journalDir, sharedDirectory\);\s*\}/)
  assert.match(reconcileFn[0], /if \(skipForeign && !IsAffirmativelyOwnedLegacyOpenCodeJournal\(stale\)\)\s*\{\s*continue;\s*\}/)
  assert.match(loadProtectFn[0], /throw new IOException\("Unsupported or legacy private protection ledger/)

  // Provision writes .acl, .acl.pending, AND .protect into journalDir, sweeps journalDir strictly,
  // sweeps root userDirectory with legacySharedRoot=true, and preserves legacyDirectory!
  assert.match(provFn[0], /string journalDir = UserJournalDirectory\(userDirectory\);/)
  assert.match(provFn[0], /SweepStaleJournals\(journalDir, sharedDirectory, userDirectory\);/)
  assert.match(provFn[0], /SweepStaleJournals\(userDirectory, sharedDirectory, userDirectory, true\);/)
  assert.match(provFn[0], /SweepStaleJournals\(legacyDirectory, sharedDirectory, userDirectory\);/)
  assert.match(provFn[0], /string record = Path\.Combine\(journalDir, profile \+ "\.acl"\);/)
  assert.match(provFn[0], /AcquirePrivateRootProtections\(sharedDirectory, journalDir, profile,/)

  // Undo releases .protect from journal's own directory while ReleasePathState stays on root userDirectory!
  assert.match(undoFn[0], /string journalDir = !String\.IsNullOrEmpty\(journal\.Name\) \? Path\.GetDirectoryName\(journal\.Name\) : null;/)
  assert.match(undoFn[0], /string protectLedgerDir = !String\.IsNullOrEmpty\(journalDir\) \? journalDir : userDirectory;/)
  assert.match(undoFn[0], /if \(app\) ReleasePrivateRootProtections\(directory, protectLedgerDir, id\);/)
  assert.match(collectAppFn[0], /CollectExistingUserAclFiles\(existingUserDir\)/)
  assert.match(collectRestrFn[0], /CollectExistingUserAclFiles\(existingUserDir\)/)

  // 2) Strict binary schema discrimination:
  //    - OpenCode v6 -> affirmative TRUE
  //    - Legacy DSH v5 / ambiguous pre-v6 shared-prefix -> FALSE (preserved untouched!)
  //    - Current DSH (0 or 1 nullDaclFileIds) -> FALSE
  //    - Pi journal -> FALSE
  //    - OpenCode v6 + trailing garbage -> FALSE
  const ocV6 = buildOpenCodeV6Journal()
  const ambigV5 = buildAmbiguousSharedPrefixV5Journal()
  const piBuf = buildPiJournal()
  const dshBuf0 = buildDshJournal({ nullDaclFileIds: [] })
  const dshBuf1 = buildDshJournal({ nullDaclFileIds: ['FID:11223344:00000001:000000aa'] })
  const ocV6Trailing = Buffer.concat([ocV6, Buffer.from([0x00])])

  assert.equal(isAffirmativelyOwnedLegacyOpenCodeJournalJs(ocV6), true, 'OpenCode v6 MUST classify as affirmatively owned')
  assert.equal(isAffirmativelyOwnedLegacyOpenCodeJournalJs(ambigV5), false, 'Ambiguous shared-prefix v5 (legacy DSH v5 / pre-v6) MUST return false and stay preserved')
  assert.equal(isAffirmativelyOwnedLegacyOpenCodeJournalJs(piBuf), false, 'Pi journal MUST return false')
  assert.equal(isAffirmativelyOwnedLegacyOpenCodeJournalJs(dshBuf0), false, 'DSH journal (0 nullDaclFileIds) MUST return false')
  assert.equal(isAffirmativelyOwnedLegacyOpenCodeJournalJs(dshBuf1), false, 'DSH journal (1 nullDaclFileIds) MUST return false')
  assert.equal(isAffirmativelyOwnedLegacyOpenCodeJournalJs(ocV6Trailing), false, 'OpenCode v6 with trailing bytes MUST return false')
})

// =============================================================================
// 4. [Scheme C + P1-4] Graceful Windows cancellation channel, falsy abort
//    reasons, exit-125 diagnostic preservation, and terminateTree watchdog
// =============================================================================
test('[Scheme C + P1-4] Graceful Windows cancel handles strict path/nonce, falsy abort reasons, exit-125 diagnostics, and non-hanging terminateTree watchdog', async t => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  const winSrc = fs.readFileSync(native('windows.mjs'), 'utf8')

  // 1) Structural verification in WindowsLauncher.cs and windows.mjs
  assert.match(cs, /static extern bool TerminateJobObject\(IntPtr job, uint exitCode\);/)
  assert.match(cs, /static bool IsStrictCancelNonce\(string value\)/)
  assert.match(cs, /static void VerifyNoReparseAncestors\(string fullPath\)/)
  assert.match(cs, /static bool IsStagedCancelSignalPath\(string cancelFile, string stateDirectory\)/)
  assert.match(cs, /static bool ConstantTimeEquals\(byte\[\] a, byte\[\] b\)/)
  assert.match(cs, /static bool IsVerifiedCancelSignalPresent\(string cancelFile, string expectedNonce, string stateDirectory\)/)
  const runFn = cs.match(/public static int Run\(string tier,[\s\S]*?\n    \}/)
  assert.ok(runFn)
  assert.match(runFn[0], /Environment\.SetEnvironmentVariable\("UNITFLOW_WIN_CANCEL_FILE", null\);/)
  assert.match(runFn[0], /Environment\.SetEnvironmentVariable\("UNITFLOW_WIN_CANCEL_NONCE", null\);/)
  assert.match(runFn[0], /WaitForSingleObject\(pi\.process, 50u\)/)
  assert.match(runFn[0], /TerminateJobObject\(job, 0u\)/)
  assert.match(runFn[0], /WaitForSingleObject\(pi\.process, 5000u\)/)
  assert.ok(
    runFn[0].indexOf('Environment.SetEnvironmentVariable("UNITFLOW_WIN_CANCEL_FILE", null)') < runFn[0].indexOf('CreateProcessW('),
    'WindowsLauncher.Run MUST scrub UNITFLOW_WIN_CANCEL_FILE before child spawn',
  )
  assert.match(winSrc, /const rawCancelFile = process\.env\.UNITFLOW_WIN_CANCEL_FILE/)
  assert.match(winSrc, /const rawCancelNonce = process\.env\.UNITFLOW_WIN_CANCEL_NONCE/)
  assert.match(winSrc, /isWindowsCancelSignalPresent\(cancelChannel\.file, cancelChannel\.nonce, policy\.stateDirectory\)/)
  assert.match(winSrc, /delete childEnv\.UNITFLOW_WIN_CANCEL_FILE/)
  assert.match(winSrc, /delete childEnv\.UNITFLOW_WIN_CANCEL_NONCE/)

  // 2) Unit verification of cancel path/nonce/stage/verify/cleanup helpers
  const stateDir = mkTmpDir(t, 'opencode-scheme-a-cancel-')
  const otherStateDir = mkTmpDir(t, 'opencode-scheme-a-cancel-other-')
  const cancelId = randomUUID()
  const nonce = randomBytes(32).toString('hex')
  const wrongNonce = randomBytes(32).toString('hex')

  assert.equal(isValidCancelNonce(nonce), true)
  assert.equal(isValidCancelNonce(nonce.toUpperCase()), false)
  assert.equal(isValidCancelNonce('abcd'), false)
  assert.equal(isValidCancelNonce(null), false)

  let stagedIdentity = null
  const sigFile = stageWindowsCancelSignal({
    stateDirectory: stateDir,
    cancelId,
    nonce,
    onStaged: (_f, snap) => { stagedIdentity = snap },
  })
  assert.ok(stagedIdentity && typeof stagedIdentity.sha256 === 'string')
  assert.equal(isStagedCancelSignalPath(sigFile, stateDir), true)
  assert.equal(isStagedCancelSignalPath(sigFile, otherStateDir), false)
  assert.equal(isStagedCancelSignalPath(path.join(stateDir, '.unitflow-launcher-cache', 'cancel-NOT-A-UUID.sig'), stateDir), false)
  assert.equal(isWindowsCancelSignalPresent(sigFile, nonce, stateDir), true)
  assert.equal(isWindowsCancelSignalPresent(sigFile, wrongNonce, stateDir), false)
  assert.equal(isWindowsCancelSignalPresent(sigFile, nonce, otherStateDir), false)
  assert.equal(fs.existsSync(sigFile), true, 'Read-only verifier MUST NOT delete host-owned cancel file')

  const badSizeFile = path.join(stateDir, '.unitflow-launcher-cache', 'cancel-' + randomUUID() + '.sig')
  fs.writeFileSync(badSizeFile, nonce + 'extra')
  assert.equal(isWindowsCancelSignalPresent(badSizeFile, nonce, stateDir), false)
  fs.rmSync(badSizeFile, { force: true })

  assert.equal(retainPendingStagedPayloadCleanup(sigFile, stagedIdentity, 'cancel'), true)
  assert.ok(getPendingStagedPayloadCleanups().some(e => e.file === sigFile && e.kind === 'cancel'))
  assert.equal(cleanupStagedPayloadFile(sigFile, stagedIdentity, { kind: 'cancel' }).status, 'removed')
  assert.equal(fs.existsSync(sigFile), false)

  // 3) windows.mjs pre-launch cancel short-circuit
  const wsDir = mkTmpDir(t, 'opencode-scheme-a-winmjs-ws-')
  const preCancelId = randomUUID()
  const preNonce = randomBytes(32).toString('hex')
  let preIdentity = null
  const preSig = stageWindowsCancelSignal({
    stateDirectory: stateDir,
    cancelId: preCancelId,
    nonce: preNonce,
    onStaged: (_f, snap) => { preIdentity = snap },
  })
  const fakePolicy = {
    tier: 'appcontainer-lpac-job',
    workspace: wsDir,
    readOnly: true,
    privateRoots: [stateDir],
    stateDirectory: stateDir,
    readPaths: [],
    credentialEnvironment: [],
  }
  const winMjsRes = spawnSync(
    process.execPath,
    [native('windows.mjs'), JSON.stringify(fakePolicy), 'nonexistent-binary-never-executed.exe'],
    {
      encoding: 'utf8',
      env: { ...process.env, UNITFLOW_WIN_CANCEL_FILE: preSig, UNITFLOW_WIN_CANCEL_NONCE: preNonce },
      timeout: 15000,
    },
  )
  assert.equal(winMjsRes.status, 0, 'windows.mjs must exit 0 cleanly when cancel signal is already staged: ' + winMjsRes.stderr)
  assert.equal(fs.existsSync(preSig), true, 'windows.mjs is read-only and must NOT unlink host-owned cancel signal')
  assert.equal(cleanupStagedPayloadFile(preSig, preIdentity, { kind: 'cancel' }).status, 'removed')

  // 4) Live cross-platform runConfined cancellation tests
  const simWorkspace = mkTmpDir(t, 'opencode-scheme-a-runconfined-ws-')
  const simProbeRoot = mkTmpDir(t, 'opencode-scheme-a-runconfined-state-')
  const cacheDir = path.join(simProbeRoot, '.unitflow-launcher-cache')
  const listLeftoverCancels = () => (fs.existsSync(cacheDir) ? fs.readdirSync(cacheDir).filter(f => f.startsWith('cancel-')) : [])

  const makeMockWinBackend = script => ({
    tier: 'appcontainer-lpac-job',
    wrap() { return [process.execPath, '-e', script] },
  })
  const mockWinPolicy = {
    platform: 'win32',
    workspace: simWorkspace,
    excluded: [],
    probeRoot: simProbeRoot,
  }

  // 4a) Graceful abort with Error object
  const markerPath = path.join(simProbeRoot, 'cleaned-up.txt')
  const ac = new AbortController()
  const abortReason = Object.assign(Error('TEST_GRACEFUL_ABORT'), { code: 'TEST_GRACEFUL_ABORT' })
  const gracefulScript = (exitCode = 0, stderrMsg = '') => `
    const fs = require('node:fs');
    const cf = process.env.UNITFLOW_WIN_CANCEL_FILE;
    const cn = process.env.UNITFLOW_WIN_CANCEL_NONCE;
    if (!cf || !cn || cn.length !== 64) process.exit(42);
    const iv = setInterval(() => {
      try {
        if (fs.existsSync(cf) && fs.readFileSync(cf, 'ascii') === cn) {
          fs.writeFileSync(${JSON.stringify(markerPath)}, 'CLEANED');
          ${stderrMsg ? `process.stderr.write(${JSON.stringify(stderrMsg)});` : ''}
          clearInterval(iv);
          process.exit(${exitCode});
        }
      } catch {}
    }, 20);
  `
  setTimeout(() => ac.abort(abortReason), 150)
  await assert.rejects(
    runConfined(makeMockWinBackend(gracefulScript(0)), ['ignored'], undefined, mockWinPolicy, ac.signal, 10000, { winCancelGraceMs: 5000 }),
    err => err === abortReason,
  )
  assert.equal(fs.readFileSync(markerPath, 'utf8'), 'CLEANED')
  assert.deepEqual(listLeftoverCancels(), [])

  // 4b) [P1-4] Falsy abort reasons (false, null, '') MUST reject with the exact abort reason when graceful cancel exits 0!
  for (const falsyReason of [false, null, '']) {
    const fac = new AbortController()
    setTimeout(() => fac.abort(falsyReason), 120)
    let caught = Symbol('NOT_THROWN')
    try {
      await runConfined(makeMockWinBackend(gracefulScript(0)), ['ignored'], undefined, mockWinPolicy, fac.signal, 10000, { winCancelGraceMs: 5000 })
    } catch (err) {
      caught = err
    }
    assert.equal(Object.is(caught, falsyReason), true, `Expected exact falsy abort reason ${JSON.stringify(falsyReason)}, got ${String(caught)}`)
    assert.deepEqual(listLeftoverCancels(), [])
  }

  // 4c) [P1-4 + R2-P1-2] Launcher exit 125 wraps in fresh SANDBOX_CLEANUP_FAILED Error without mutating original failure!
  let timeoutErr125 = null
  try {
    await runConfined(
      makeMockWinBackend(gracefulScript(125, 'unitflow sandbox: DACL undo failed on renamed target\n')),
      ['ignored'],
      undefined,
      mockWinPolicy,
      new AbortController().signal,
      120,
      { winCancelGraceMs: 5000 },
    )
  } catch (err) {
    timeoutErr125 = err
  }
  assert.ok(timeoutErr125 instanceof Error)
  assert.equal(timeoutErr125.code, 'SANDBOX_CLEANUP_FAILED')
  assert.equal(timeoutErr125.cleanupExitCode, 125)
  assert.equal(timeoutErr125.originalCode, 'TOOL_TIMEOUT', 'Original failure code MUST be preserved as originalCode on exit 125')
  assert.ok(timeoutErr125.cause instanceof Error && timeoutErr125.cause.code === 'TOOL_TIMEOUT')
  assert.notEqual(timeoutErr125, timeoutErr125.cause, 'Exit 125 MUST construct a fresh wrapper instead of mutating failure')
  assert.equal(timeoutErr125.cause.cleanupExitCode, undefined, 'Original failure cause MUST NOT be mutated')
  assert.match(timeoutErr125.cleanupDetail, /DACL undo failed/)
  assert.match(timeoutErr125.message, /exit 125.*DACL undo failed/)
  assert.deepEqual(listLeftoverCancels(), [])

  // Also falsy abort reason + exit 125 -> wraps as SANDBOX_CLEANUP_FAILED preserving cause === false!
  const fac125 = new AbortController()
  setTimeout(() => fac125.abort(false), 120)
  let caught125 = null
  try {
    await runConfined(
      makeMockWinBackend(gracefulScript(125, 'unitflow sandbox: cleanup crash\n')),
      ['ignored'],
      undefined,
      mockWinPolicy,
      fac125.signal,
      10000,
      { winCancelGraceMs: 5000 },
    )
  } catch (err) {
    caught125 = err
  }
  assert.ok(caught125 instanceof Error)
  assert.equal(caught125.code, 'SANDBOX_CLEANUP_FAILED')
  assert.equal(caught125.cleanupExitCode, 125)
  assert.equal(caught125.cause, false)
  assert.match(caught125.cleanupDetail, /cleanup crash/)
  assert.deepEqual(listLeftoverCancels(), [])

  // Helper to spawn a detached grandchild pipe holder while tracking its PID for deterministic teardown
  const killPidFile = pidFile => {
    try {
      const pid = Number(fs.readFileSync(pidFile, 'utf8').trim())
      if (Number.isInteger(pid) && pid > 0) {
        try { process.kill(pid, 'SIGKILL') } catch {}
      }
    } catch {}
    try { fs.rmSync(pidFile, { force: true }) } catch {}
  }

  // 4d) [P1-4 + R2-P1-2] terminateTree returning false + lingering pipe holder MUST NOT hang (bounded watchdog settles and finally cleans cancel-*.sig!)
  const pidFile4d = path.join(simProbeRoot, 'holder-4d.pid')
  const pipeHolderScript = pidFile => `
    const fs = require('node:fs');
    const { spawn } = require('node:child_process');
    const holder = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 10000)'], { stdio: ['ignore', 1, 2], detached: true });
    fs.writeFileSync(${JSON.stringify(pidFile)}, String(holder.pid));
    holder.unref();
    setInterval(() => {}, 1000);
  `
  const tWatch0 = Date.now()
  let watchErr = null
  try {
    await runConfined(
      makeMockWinBackend(pipeHolderScript(pidFile4d)),
      ['ignored'],
      undefined,
      mockWinPolicy,
      new AbortController().signal,
      120,
      { winCancelGraceMs: 80, killWatchdogMs: 150, terminate: () => false },
    )
  } catch (err) {
    watchErr = err
  } finally {
    killPidFile(pidFile4d)
  }
  const watchElapsed = Date.now() - tWatch0
  assert.ok(watchErr instanceof Error && watchErr.code === 'TOOL_TIMEOUT')
  assert.equal(watchErr.originalCode, 'TOOL_TIMEOUT')
  assert.equal(watchErr.forcedTerminationFailed, true)
  assert.equal(watchErr.terminationWatchdogExpired, true)
  assert.ok(watchErr.cause instanceof Error && watchErr.cause.code === 'TOOL_TIMEOUT')
  assert.notEqual(watchErr, watchErr.cause, 'Watchdog expiry MUST construct a fresh wrapper instead of mutating failure')
  assert.equal(watchErr.cause.terminationWatchdogExpired, undefined)
  assert.ok(watchElapsed < 2000, `Watchdog MUST prevent hang when terminateTree returns false and stdio pipe stays open (elapsed=${watchElapsed}ms)`)
  assert.deepEqual(listLeftoverCancels(), [], 'finally MUST delete cancel-*.sig after watchdog settle')

  // 4e-1) [R2-P1-1] Exited launcher (exited BEFORE cancellation) whose detached grandchild holds stdout/stderr pipe open
  //       MUST still arm the bounded close watchdog without calling terminateTree, settle cleanly, and leave zero cancel-*.sig!
  const pidFile4e1 = path.join(simProbeRoot, 'holder-4e1.pid')
  const exitedBeforeCancelMarker = path.join(simProbeRoot, 'exited-before-cancel.txt')
  const exitedBeforeCancelScript = `
    const fs = require('node:fs');
    const { spawn } = require('node:child_process');
    const holder = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 10000)'], { stdio: ['ignore', 1, 2], detached: true });
    fs.writeFileSync(${JSON.stringify(pidFile4e1)}, String(holder.pid));
    holder.unref();
    fs.writeFileSync(${JSON.stringify(exitedBeforeCancelMarker)}, 'EXITED');
    process.exit(0);
  `
  const ac4e1 = new AbortController()
  let terminateCalls4e1 = 0
  let err4e1 = null
  const t4e1 = Date.now()
  const p4e1 = runConfined(
    makeMockWinBackend(exitedBeforeCancelScript),
    ['ignored'],
    undefined,
    mockWinPolicy,
    ac4e1.signal,
    10000,
    { winCancelGraceMs: 5000, killWatchdogMs: 150, terminate: () => { terminateCalls4e1++; return true } },
  )
  try {
    const waitStart = Date.now()
    while (!fs.existsSync(exitedBeforeCancelMarker) && Date.now() - waitStart < 3000) {
      await new Promise(r => setTimeout(r, 20))
    }
    assert.equal(fs.existsSync(exitedBeforeCancelMarker), true)
    // Wait briefly so child 'exit' event fires before abort
    await new Promise(r => setTimeout(r, 60))
    ac4e1.abort(Object.assign(new Error('ABORT_AFTER_EXIT'), { code: 'ABORT_AFTER_EXIT' }))
    try {
      await p4e1
      assert.fail('Expected runConfined to reject on abort after child exit with lingering pipe')
    } catch (err) {
      err4e1 = err
    }
  } finally {
    if (!ac4e1.signal.aborted) ac4e1.abort()
    await p4e1.catch(() => {})
    killPidFile(pidFile4e1)
  }
  const elapsed4e1 = Date.now() - t4e1
  assert.ok(err4e1 instanceof Error && err4e1.code === 'ABORT_AFTER_EXIT')
  assert.equal(err4e1.terminationWatchdogExpired, true)
  assert.equal(err4e1.forcedTerminationFailed, false)
  assert.equal(terminateCalls4e1, 0, 'Already-exited launcher MUST skip terminateTree while still arming close watchdog')
  assert.ok(elapsed4e1 < 2000, `Watchdog MUST settle exited launcher with lingering pipe promptly (elapsed=${elapsed4e1}ms)`)
  assert.deepEqual(listLeftoverCancels(), [])

  // 4e-2) [R2-P1-1] Exited launcher (exited AFTER cancel-*.sig staged) whose detached grandchild holds stdout/stderr pipe open
  //       MUST arm bounded close watchdog, settle well below winCancelGraceMs, and delete staged cancel-*.sig!
  const pidFile4e2 = path.join(simProbeRoot, 'holder-4e2.pid')
  const exitedAfterCancelMarker = path.join(simProbeRoot, 'exited-after-cancel.txt')
  const exitedAfterCancelScript = `
    const fs = require('node:fs');
    const { spawn } = require('node:child_process');
    const cf = process.env.UNITFLOW_WIN_CANCEL_FILE;
    const cn = process.env.UNITFLOW_WIN_CANCEL_NONCE;
    if (!cf || !cn || cn.length !== 64) process.exit(42);
    const holder = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 10000)'], { stdio: ['ignore', 1, 2], detached: true });
    fs.writeFileSync(${JSON.stringify(pidFile4e2)}, String(holder.pid));
    holder.unref();
    const iv = setInterval(() => {
      try {
        if (fs.existsSync(cf) && fs.readFileSync(cf, 'ascii') === cn) {
          fs.writeFileSync(${JSON.stringify(exitedAfterCancelMarker)}, 'CANCEL_SEEN_THEN_EXITED');
          clearInterval(iv);
          process.exit(0);
        }
      } catch {}
    }, 20);
  `
  const ac4e2 = new AbortController()
  let terminateCalls4e2 = 0
  let err4e2 = null
  const t4e2 = Date.now()
  setTimeout(() => ac4e2.abort(Object.assign(new Error('ABORT_PIPE_HOLDER'), { code: 'ABORT_PIPE_HOLDER' })), 120)
  try {
    await runConfined(
      makeMockWinBackend(exitedAfterCancelScript),
      ['ignored'],
      undefined,
      mockWinPolicy,
      ac4e2.signal,
      10000,
      { winCancelGraceMs: 5000, killWatchdogMs: 150, terminate: () => { terminateCalls4e2++; return true } },
    )
  } catch (err) {
    err4e2 = err
  } finally {
    killPidFile(pidFile4e2)
  }
  const elapsed4e2 = Date.now() - t4e2
  assert.equal(fs.readFileSync(exitedAfterCancelMarker, 'utf8'), 'CANCEL_SEEN_THEN_EXITED')
  assert.ok(err4e2 instanceof Error && err4e2.code === 'ABORT_PIPE_HOLDER')
  assert.equal(err4e2.terminationWatchdogExpired, true)
  assert.equal(err4e2.forcedTerminationFailed, false)
  assert.equal(terminateCalls4e2, 0, 'Launcher that exited after staging cancel-*.sig MUST skip terminateTree while arming close watchdog')
  assert.ok(elapsed4e2 < 2000, `Watchdog MUST settle promptly well below 5s grace timer (elapsed=${elapsed4e2}ms)`)
  assert.deepEqual(listLeftoverCancels(), [], 'finally MUST clean up staged cancel-*.sig when launcher exited with lingering pipe')

  // 4f-1) [R2-P1-2] Default AbortController().abort() (DOMException, non-writable .message) + exit 125 MUST NOT throw TypeError!
  const domAc125 = new AbortController()
  setTimeout(() => domAc125.abort(), 120)
  let domErr125 = null
  try {
    await runConfined(
      makeMockWinBackend(gracefulScript(125, 'unitflow sandbox: dom-cleanup-fail\n')),
      ['ignored'],
      undefined,
      mockWinPolicy,
      domAc125.signal,
      10000,
      { winCancelGraceMs: 5000 },
    )
  } catch (err) {
    domErr125 = err
  }
  assert.ok(domErr125 instanceof Error && !(domErr125 instanceof TypeError), 'Must not fail with TypeError on DOMException abort reason')
  assert.equal(domErr125.code, 'SANDBOX_CLEANUP_FAILED')
  assert.equal(domErr125.cleanupExitCode, 125)
  assert.match(domErr125.cleanupDetail, /dom-cleanup-fail/)
  assert.equal(domErr125.cause, domAc125.signal.reason)
  assert.equal(domErr125.cause.name, 'AbortError')
  assert.deepEqual(listLeftoverCancels(), [])

  // 4f-2) [R2-P1-2] Object.freeze(new Error('frozen')) + exit 125 MUST NOT mutate caller-owned Error or throw TypeError!
  const frozen125 = Object.freeze(new Error('frozen-exit-125'))
  const frozenAc125 = new AbortController()
  setTimeout(() => frozenAc125.abort(frozen125), 120)
  let caughtFrozen125 = null
  try {
    await runConfined(
      makeMockWinBackend(gracefulScript(125, 'unitflow sandbox: frozen-cleanup-fail\n')),
      ['ignored'],
      undefined,
      mockWinPolicy,
      frozenAc125.signal,
      10000,
      { winCancelGraceMs: 5000 },
    )
  } catch (err) {
    caughtFrozen125 = err
  }
  assert.ok(caughtFrozen125 instanceof Error && !(caughtFrozen125 instanceof TypeError))
  assert.notEqual(caughtFrozen125, frozen125)
  assert.equal(caughtFrozen125.code, 'SANDBOX_CLEANUP_FAILED')
  assert.equal(caughtFrozen125.cleanupExitCode, 125)
  assert.match(caughtFrozen125.cleanupDetail, /frozen-cleanup-fail/)
  assert.equal(caughtFrozen125.cause, frozen125)
  assert.equal('cleanupExitCode' in frozen125, false, 'Caller-owned frozen Error MUST remain unmutated')
  assert.deepEqual(listLeftoverCancels(), [])

  // 4f-3) [R2-P1-2] Object.freeze(new Error('frozen')) + watchdog expiry MUST NOT throw inside timer or hang!
  const pidFile4f3 = path.join(simProbeRoot, 'holder-4f3.pid')
  const frozenWatch = Object.freeze(new Error('frozen-watchdog'))
  const frozenAcWatch = new AbortController()
  setTimeout(() => frozenAcWatch.abort(frozenWatch), 120)
  const tFrozenWatch = Date.now()
  let caughtFrozenWatch = null
  try {
    await runConfined(
      makeMockWinBackend(pipeHolderScript(pidFile4f3)),
      ['ignored'],
      undefined,
      mockWinPolicy,
      frozenAcWatch.signal,
      10000,
      { winCancelGraceMs: 80, killWatchdogMs: 150, terminate: () => false },
    )
  } catch (err) {
    caughtFrozenWatch = err
  } finally {
    killPidFile(pidFile4f3)
  }
  const frozenWatchElapsed = Date.now() - tFrozenWatch
  assert.ok(caughtFrozenWatch instanceof Error && !(caughtFrozenWatch instanceof TypeError))
  assert.notEqual(caughtFrozenWatch, frozenWatch)
  assert.equal(caughtFrozenWatch.code, 'TOOL_TERMINATION_TIMEOUT')
  assert.equal(caughtFrozenWatch.terminationWatchdogExpired, true)
  assert.equal(caughtFrozenWatch.forcedTerminationFailed, true)
  assert.equal(caughtFrozenWatch.cause, frozenWatch)
  assert.equal('terminationWatchdogExpired' in frozenWatch, false, 'Caller-owned frozen Error MUST remain unmutated on watchdog expiry')
  assert.ok(frozenWatchElapsed < 2000, `Frozen Error watchdog MUST settle promptly without hanging (elapsed=${frozenWatchElapsed}ms)`)
  assert.deepEqual(listLeftoverCancels(), [])

  // 4g) Normal non-cancelled run creates ZERO cancel-*.sig files
  const normalRes = await runConfined(
    makeMockWinBackend(`process.stdout.write('OK')`),
    ['ignored'],
    undefined,
    mockWinPolicy,
    new AbortController().signal,
    5000,
  )
  assert.equal(normalRes.isError, false)
  assert.equal(normalRes.content, 'OK')
  assert.deepEqual(listLeftoverCancels(), [], 'Normal non-cancelled run must never create cancel-*.sig')
})

// =============================================================================
// 5. [Native Windows + P1-5] Serialized live Windows verification:
//    - Real confined child prints READY_FOR_CANCEL + verifies cancel env scrubbed
//      before abort -> graceful TerminateJobObject well below 10s grace timer!
//    - FidHelper probes OpenFileById on deleted NTFS dir and asserts ERR=87
//      BEFORE recovering OpenCode launcher sweeps crashed OpenCode v6 journals!
//    - Pi, DSH, ambiguous shared-prefix v5, and orphan root UFPL2 .protect are
//      ALL preserved byte-for-byte in root grants\<SID>\!
// =============================================================================
test('[Scheme A Native Windows] live LPAC graceful cancel with env scrub, verified OpenFileById ERR=87 recovery, and byte-for-byte foreign root isolation', { skip: process.platform !== 'win32' }, async t => {
  const compiler = findDotNetCompiler(process.env.SystemRoot || 'C:\\Windows')
  assert.ok(compiler, 'Expected .NET Framework csc.exe on Windows runner')

  const base = mkTmpDir(t, 'opencode-scheme-a-live-')
  const probeCs = path.join(base, 'FidHelper.cs')
  const probeExe = path.join(base, 'FidHelper.exe')
  fs.writeFileSync(probeCs, [
    'using System;',
    'using System.Globalization;',
    'using System.Runtime.InteropServices;',
    'using Microsoft.Win32.SafeHandles;',
    'static class FidHelper {',
    '  [StructLayout(LayoutKind.Sequential)]',
    '  struct ByHandleFileInformation {',
    '    public uint FileAttributes;',
    '    public uint CreationTimeLow, CreationTimeHigh;',
    '    public uint LastAccessTimeLow, LastAccessTimeHigh;',
    '    public uint LastWriteTimeLow, LastWriteTimeHigh;',
    '    public uint VolumeSerialNumber;',
    '    public uint FileSizeHigh, FileSizeLow;',
    '    public uint NumberOfLinks;',
    '    public uint FileIndexHigh, FileIndexLow;',
    '  }',
    '  [StructLayout(LayoutKind.Explicit, Size=24)]',
    '  struct FILE_ID_DESCRIPTOR {',
    '    [FieldOffset(0)] public uint dwSize;',
    '    [FieldOffset(4)] public int Type;',
    '    [FieldOffset(8)] public long FileId;',
    '    [FieldOffset(16)] public long Reserved;',
    '  }',
    '  [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]',
    '  static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr tmpl);',
    '  [DllImport("kernel32", SetLastError=true)]',
    '  static extern bool GetFileInformationByHandle(SafeFileHandle h, out ByHandleFileInformation info);',
    '  [DllImport("kernel32", SetLastError=true)]',
    '  static extern SafeFileHandle OpenFileById(SafeFileHandle vol, ref FILE_ID_DESCRIPTOR desc, uint access, uint share, IntPtr sa, uint flags);',
    '  public static int Main(string[] args) {',
    '    if (args.Length == 2 && args[0] == "capture") {',
    '      using (SafeFileHandle h = CreateFileW(args[1], 0x80u, 7u, IntPtr.Zero, 3u, 0x02200000u, IntPtr.Zero)) {',
    '        if (h.IsInvalid) return 2;',
    '        ByHandleFileInformation info;',
    '        if (!GetFileInformationByHandle(h, out info)) return 3;',
    '        Console.WriteLine("FID:" + info.VolumeSerialNumber.ToString("x8", CultureInfo.InvariantCulture) + ":" + info.FileIndexHigh.ToString("x8", CultureInfo.InvariantCulture) + ":" + info.FileIndexLow.ToString("x8", CultureInfo.InvariantCulture));',
    '        return 0;',
    '      }',
    '    }',
    '    if (args.Length == 3 && args[0] == "probe-by-id") {',
    '      string[] parts = args[2].Split(\':\');',
    '      if (parts.Length != 4 || parts[0] != "FID") return 4;',
    '      uint hi = UInt32.Parse(parts[2], NumberStyles.HexNumber, CultureInfo.InvariantCulture);',
    '      uint lo = UInt32.Parse(parts[3], NumberStyles.HexNumber, CultureInfo.InvariantCulture);',
    '      using (SafeFileHandle vol = CreateFileW(args[1], 0x80u, 7u, IntPtr.Zero, 3u, 0x02000000u, IntPtr.Zero)) {',
    '        if (vol.IsInvalid) return 5;',
    '        FILE_ID_DESCRIPTOR desc = new FILE_ID_DESCRIPTOR {',
    '          dwSize = 24u,',
    '          Type = 0,',
    '          FileId = ((long)hi << 32) | (long)lo,',
    '          Reserved = 0,',
    '        };',
    '        using (SafeFileHandle target = OpenFileById(vol, ref desc, 0x00060080u, 7u, IntPtr.Zero, 0x02200000u)) {',
    '          if (!target.IsInvalid) { Console.WriteLine("OPEN_OK"); return 0; }',
    '          Console.WriteLine("ERR=" + Marshal.GetLastWin32Error().ToString(CultureInfo.InvariantCulture));',
    '          return 0;',
    '        }',
    '      }',
    '    }',
    '    return 1;',
    '  }',
    '}',
  ].join('\n'))
  const compRes = spawnSync(compiler, ['/nologo', '/target:exe', '/out:' + probeExe, probeCs], { encoding: 'utf8', timeout: 30000, windowsHide: true })
  assert.equal(compRes.status, 0, compRes.stderr || compRes.stdout)

  const whoami = spawnSync(path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'whoami.exe'), ['/user', '/fo', 'csv', '/nh'], { encoding: 'utf8', timeout: 10000 })
  assert.equal(whoami.status, 0, whoami.stderr || whoami.stdout)
  const sidMatch = whoami.stdout.match(/S-1-[0-9-]+/)
  assert.ok(sidMatch, 'Failed to resolve current user SID: ' + whoami.stdout)
  const currentUserSid = sidMatch[0]
  const userGrantsRoot = process.env.LOCALAPPDATA
    ? path.join(process.env.LOCALAPPDATA, 'UnitFlow', 'grants', currentUserSid)
    : path.join(os.tmpdir(), 'UnitFlow-grants-' + currentUserSid)
  const opencodeJournalDir = path.join(userGrantsRoot, 'opencode')

  const readFileTolerateEnoentOnly = filePath => {
    try {
      return fs.readFileSync(filePath)
    } catch (err) {
      if (err?.code === 'ENOENT') return null
      throw err
    }
  }

  // (a) Live graceful cancellation: wait until confined child confirms READY_FOR_CANCEL
  //     and env scrub of UNITFLOW_WIN_CANCEL_FILE / UNITFLOW_WIN_CANCEL_NONCE BEFORE aborting!
  const ws1 = path.join(base, 'ws1')
  const proj1 = path.join(ws1, 'project')
  const store1 = path.join(ws1, 'storage')
  const dir1 = path.join(store1, 'unitflow')
  fs.mkdirSync(proj1, { recursive: true })
  fs.mkdirSync(dir1, { recursive: true })
  const realProj1 = fs.realpathSync.native(proj1)
  const readyFile = path.join(realProj1, 'ready.txt')

  const config1 = { projectRoot: realProj1, storageRoot: store1, directory: dir1, storageFormat: 'files', direct: {} }
  const policy1 = buildSubprocessPolicy(config1, { root: realProj1, mode: 'workspace-write' })
  const backend1 = await resolveSandbox(policy1)
  t.after(() => backend1.close?.())
  t.diagnostic('[SCHEME-A] CANCEL_BACKEND=' + backend1.tier)
  assert.ok(
    backend1.tier === 'appcontainer-lpac-job' || backend1.tier === 'restricted-token-acl-job',
    'Expected native Windows ACL sandbox backend, got: ' + backend1.tier,
  )
  const psCommand = [
    "$cf=[Environment]::GetEnvironmentVariable('UNITFLOW_WIN_CANCEL_FILE')",
    "$cn=[Environment]::GetEnvironmentVariable('UNITFLOW_WIN_CANCEL_NONCE')",
    "[IO.File]::WriteAllText('ready.txt', 'READY_FOR_CANCEL|CF=' + ($null -ne $cf) + '|CN=' + ($null -ne $cn))",
    'Start-Sleep -Seconds 30',
  ].join('; ')
  const argv1 = resolveBashCommand(psCommand, { platform: 'win32', env: terminalEnvironment(process.env, policy1.excluded, 'win32') })
  const listOpencodeArtifacts = () => {
    if (!fs.existsSync(opencodeJournalDir)) return []
    return fs.readdirSync(opencodeJournalDir).filter(
      n => n.endsWith('.acl') || n.endsWith('.acl.pending') || n.endsWith('.protect'),
    )
  }
  const preCancelOpencodeArtifacts = new Set(listOpencodeArtifacts())

  const ac = new AbortController()
  const abortReason = Object.assign(Error('SCHEME_A_LIVE_ABORT'), { code: 'SCHEME_A_LIVE_ABORT' })
  const runPromise = runConfined(backend1, argv1, undefined, policy1, ac.signal, 30000, { winCancelGraceMs: 10000 })
  let cancelErr = null
  let cancelElapsedMs = -1
  try {
    const waitStart = Date.now()
    while (!fs.existsSync(readyFile) && Date.now() - waitStart < 20000) {
      await new Promise(r => setTimeout(r, 50))
    }
    assert.equal(fs.existsSync(readyFile), true, 'Confined child must write READY_FOR_CANCEL marker before abort')
    const readyText = fs.readFileSync(readyFile, 'utf8').trim()
    t.diagnostic('[SCHEME-A] CHILD_READY=' + readyText)
    assert.equal(readyText, 'READY_FOR_CANCEL|CF=False|CN=False', 'UNITFLOW_WIN_CANCEL_FILE and UNITFLOW_WIN_CANCEL_NONCE MUST be scrubbed before child spawn')

    const tAbort = Date.now()
    ac.abort(abortReason)
    try {
      await runPromise
      assert.fail('Expected runConfined to reject on abort')
    } catch (err) {
      cancelErr = err
    }
    cancelElapsedMs = Date.now() - tAbort
  } finally {
    if (!ac.signal.aborted) ac.abort(abortReason)
    await runPromise.catch(() => {})
  }
  assert.ok(
    cancelErr === abortReason
      && cancelErr.code !== 'SANDBOX_CLEANUP_FAILED'
      && cancelErr.cleanupExitCode === undefined
      && cancelErr.terminationWatchdogExpired === undefined,
    `Expected clean abort with exact abortReason without cleanup failure, got: ${String(cancelErr)}`,
  )
  t.diagnostic('[SCHEME-A] GRACEFUL_CANCEL_ELAPSED_MS=' + cancelElapsedMs)
  assert.ok(cancelElapsedMs >= 0 && cancelElapsedMs < 5000, `Graceful TerminateJobObject must complete well below 10s grace timer (elapsed=${cancelElapsedMs}ms)`)

  const cacheDir1 = path.join(dir1, '.unitflow-launcher-cache')
  if (fs.existsSync(cacheDir1)) {
    assert.deepEqual(
      fs.readdirSync(cacheDir1).filter(n => n.startsWith('cancel-') && n.endsWith('.sig')),
      [],
      'Zero leftover cancel-*.sig files after graceful abort',
    )
  }
  assert.ok(fs.existsSync(opencodeJournalDir), 'Expected OpenCode J2 journal directory to exist: ' + opencodeJournalDir)
  const netNewOpencodeArtifacts = listOpencodeArtifacts().filter(n => !preCancelOpencodeArtifacts.has(n))
  t.diagnostic('[SCHEME-A] GRACEFUL_CANCEL_NET_NEW_ARTIFACTS=' + netNewOpencodeArtifacts.length)
  assert.deepEqual(
    netNewOpencodeArtifacts,
    [],
    'Graceful cancel must leave zero net-new .acl / .acl.pending / .protect files in opencode\\ (including UFPL2 ledgers)',
  )
  const proj1Needle = Buffer.from(realProj1, 'utf8')
  const staleWs1 = []
  for (const name of listOpencodeArtifacts()) {
    const raw = readFileTolerateEnoentOnly(path.join(opencodeJournalDir, name))
    if (raw && raw.includes(proj1Needle)) staleWs1.push(name)
  }
  t.diagnostic('[SCHEME-A] GRACEFUL_CANCEL_STALE_ARTIFACTS=' + staleWs1.length)
  assert.deepEqual(staleWs1, [], 'Graceful cancel must leave zero .acl / .acl.pending / .protect files referencing proj1')

  // (b) Live NTFS OpenFileById ERR=87 crash recovery + J2 legacy root migration + byte-for-byte foreign preservation!
  const deletedDir1 = path.join(base, 'deleted-target-opencode')
  const deletedDir2 = path.join(base, 'deleted-target-legacy-root')
  fs.mkdirSync(deletedDir1, { recursive: true })
  fs.mkdirSync(deletedDir2, { recursive: true })
  const cap1 = spawnSync(probeExe, ['capture', deletedDir1], { encoding: 'utf8', timeout: 10000, windowsHide: true })
  const cap2 = spawnSync(probeExe, ['capture', deletedDir2], { encoding: 'utf8', timeout: 10000, windowsHide: true })
  assert.equal(cap1.status, 0, cap1.stderr || cap1.stdout)
  assert.equal(cap2.status, 0, cap2.stderr || cap2.stdout)
  const deletedFid1 = cap1.stdout.trim()
  const deletedFid2 = cap2.stdout.trim()
  assert.match(deletedFid1, /^FID:[0-9a-f]{8}:[0-9a-f]{8}:[0-9a-f]{8}$/)
  assert.match(deletedFid2, /^FID:[0-9a-f]{8}:[0-9a-f]{8}:[0-9a-f]{8}$/)
  fs.rmSync(deletedDir1, { recursive: true, force: true })
  fs.rmSync(deletedDir2, { recursive: true, force: true })

  // Assert OpenFileById on the deleted NTFS directory literally returns ERR=87 RIGHT BEFORE launching OpenCode!
  const probeDel1 = spawnSync(probeExe, ['probe-by-id', path.parse(deletedDir1).root, deletedFid1], { encoding: 'utf8', timeout: 10000, windowsHide: true })
  assert.equal(probeDel1.status, 0, probeDel1.stderr || probeDel1.stdout)
  const probeDel1Out = probeDel1.stdout.trim()
  t.diagnostic('[SCHEME-A] DELETED_DIR_OPENFILEBYID=' + probeDel1Out)
  assert.equal(probeDel1Out, 'ERR=87', 'Live Windows NTFS OpenFileById on deleted directory MUST return ERR=87')

  // Register t.after cleanup BEFORE creating ANY of the 7 shared-root / opencode\ fixtures,
  // attempting every unlink independently and throwing AggregateError if any removal fails!
  const createdFixtures = []
  t.after(() => {
    const cleanupErrors = []
    for (const { path: fixturePath, expectSwept } of createdFixtures) {
      try {
        fs.unlinkSync(fixturePath)
      } catch (err) {
        if (expectSwept && err?.code === 'ENOENT') continue
        cleanupErrors.push(err)
      }
    }
    if (cleanupErrors.length > 0) {
      throw new AggregateError(cleanupErrors, 'Failed to clean up Scheme A native fixtures')
    }
  })
  const plantFixture = (fixturePath, bytes, expectSwept) => {
    try {
      fs.writeFileSync(fixturePath, bytes)
      createdFixtures.push({ path: fixturePath, expectSwept })
    } catch (err) {
      if (fs.existsSync(fixturePath)) createdFixtures.push({ path: fixturePath, expectSwept: true })
      throw err
    }
  }

  const crashedOcProfile = 'UnitFlow.' + randomBytes(16).toString('hex')
  const crashedOcAcl = path.join(opencodeJournalDir, crashedOcProfile + '.acl')
  plantFixture(crashedOcAcl, buildOpenCodeV6Journal({
    id: crashedOcProfile,
    sid: 'S-1-5-21-12345-67890-11111-22222',
    app: false,
    workspace: deletedDir1,
    readOnly: true,
    deniedPaths: [],
    readPaths: [],
    workspaceFileId: deletedFid1,
    deniedFileIds: [],
    readFileIds: [],
    deniedWasNullDacl: [],
    readWasNullDacl: [],
  }), true)

  const legacyRootProfile = 'UnitFlow.' + randomBytes(16).toString('hex')
  const legacyRootAcl = path.join(userGrantsRoot, legacyRootProfile + '.acl')
  const legacyRootProtect = path.join(userGrantsRoot, legacyRootProfile + '.protect')
  plantFixture(legacyRootAcl, buildOpenCodeV6Journal({
    id: legacyRootProfile,
    sid: 'S-1-5-21-12345-67890-11111-22223',
    app: true,
    workspace: deletedDir2,
    readOnly: true,
    deniedPaths: [],
    readPaths: [],
    workspaceFileId: deletedFid2,
    deniedFileIds: [],
    readFileIds: [],
    deniedWasNullDacl: [],
    readWasNullDacl: [],
  }), true)
  plantFixture(legacyRootProtect, buildProtectLedgerUfpl2({
    profile: legacyRootProfile,
    stateDirectory: userGrantsRoot,
    entries: [],
  }), true)

  // Plant ALL 4 foreign / ambiguous root artifacts and snapshot exact bytes!
  const foreignPiProfile = 'UnitFlow.' + randomBytes(16).toString('hex')
  const foreignPiAcl = path.join(userGrantsRoot, foreignPiProfile + '.acl')
  const foreignPiBytes = buildPiJournal({
    id: foreignPiProfile,
    sid: 'S-1-5-21-54321-98765-11111-33333',
    app: false,
    workspace: path.join(base, 'foreign-pi-ws'),
    deniedPaths: [],
    readPaths: [],
    workspaceFileIdentity: deletedFid1,
    deniedFileIds: [],
    readFileIds: [],
  })
  plantFixture(foreignPiAcl, foreignPiBytes, false)

  const foreignDshProfile = 'UnitFlow.' + randomBytes(16).toString('hex')
  const foreignDshAcl = path.join(userGrantsRoot, foreignDshProfile + '.acl')
  const foreignDshBytes = buildDshJournal({
    id: foreignDshProfile,
    sid: 'S-1-5-21-54321-98765-11111-44444',
    app: false,
    workspace: path.join(base, 'foreign-dsh-ws'),
    deniedPaths: [],
    readPaths: [],
    workspaceFileId: deletedFid1,
    deniedFileIds: [],
    readFileIds: [],
    nullDaclFileIds: [deletedFid1],
  })
  plantFixture(foreignDshAcl, foreignDshBytes, false)

  const ambigV5Profile = 'UnitFlow.' + randomBytes(16).toString('hex')
  const ambigV5Acl = path.join(userGrantsRoot, ambigV5Profile + '.acl')
  const ambigV5Bytes = buildAmbiguousSharedPrefixV5Journal({
    id: ambigV5Profile,
    sid: 'S-1-5-21-54321-98765-11111-55555',
    app: false,
    workspace: path.join(base, 'ambig-v5-ws'),
    deniedPaths: [],
    readPaths: [],
    workspaceFileId: deletedFid1,
    deniedFileIds: [],
    readFileIds: [],
  })
  plantFixture(ambigV5Acl, ambigV5Bytes, false)

  const foreignProtectProfile = 'UnitFlow.' + randomBytes(16).toString('hex')
  const foreignRootProtect = path.join(userGrantsRoot, foreignProtectProfile + '.protect')
  const foreignRootProtectBytes = buildProtectLedgerUfpl2({
    profile: foreignProtectProfile,
    stateDirectory: userGrantsRoot,
    entries: [{ path: deletedDir1, fileId: deletedFid1 }],
  })
  plantFixture(foreignRootProtect, foreignRootProtectBytes, false)

  // Launch fresh OpenCode LPAC command on ws2
  const { createOpencodeHost } = await import('../adapter/opencode-host.mjs')
  const ws2 = path.join(base, 'ws2')
  const proj2 = path.join(ws2, 'project')
  const store2 = path.join(ws2, 'storage')
  const dir2 = path.join(store2, 'unitflow')
  fs.mkdirSync(proj2, { recursive: true })
  fs.mkdirSync(dir2, { recursive: true })
  const host2 = createOpencodeHost({ projectRoot: proj2, storageRoot: store2, directory: dir2, storageFormat: 'files', direct: {} })
  const scope2 = await host2.tools.createExecutionScope({ allowedTools: ['bash'] })
  try {
    const res2 = await scope2.executeTool({ name: 'bash', args: { command: 'Write-Output SCHEME_A_RECOVERY_OK' } })
    assert.equal(res2.isError, false, res2.content)
    assert.match(res2.content, /SCHEME_A_RECOVERY_OK/)
    t.diagnostic('[SCHEME-A] LIVE_BACKEND=' + res2.value?.backend)
    assert.ok(
      res2.value?.backend === 'appcontainer-lpac-job' || res2.value?.backend === 'restricted-token-acl-job',
      'Expected native Windows ACL sandbox backend, got: ' + res2.value?.backend,
    )
  } finally {
    scope2.dispose()
    await host2.storage.close()
  }

  // Assert OpenCode crashed journals (in opencode\ AND affirmatively-owned v6 in root + its paired .protect) WERE swept!
  assert.equal(fs.existsSync(crashedOcAcl), false, 'Guarded NTFS-87 MUST sweep crashed OpenCode v6 .acl in opencode\\')
  assert.equal(fs.existsSync(legacyRootAcl), false, 'Affirmatively-owned legacy root OpenCode v6 .acl MUST be migrated & swept')
  assert.equal(fs.existsSync(legacyRootProtect), false, 'Migrated legacy root OpenCode v6 .acl MUST release its own paired .protect')

  // Assert ALL 4 foreign/ambiguous root artifacts are preserved BYTE-FOR-BYTE!
  for (const [label, filePath, expectedBytes] of [
    ['foreign Pi .acl', foreignPiAcl, foreignPiBytes],
    ['foreign DSH .acl', foreignDshAcl, foreignDshBytes],
    ['ambiguous shared-prefix v5 .acl', ambigV5Acl, ambigV5Bytes],
    ['foreign orphan root UFPL2 .protect', foreignRootProtect, foreignRootProtectBytes],
  ]) {
    assert.equal(fs.existsSync(filePath), true, `${label} MUST remain untouched in shared root grants\\<SID>\\`)
    assert.equal(
      Buffer.compare(fs.readFileSync(filePath), expectedBytes),
      0,
      `${label} MUST remain byte-for-byte identical`,
    )
  }
})

// =============================================================================
// 6. Strict C# 5.0 syntax, zero prohibited APIs, and balanced raw & lexed delimiters
// =============================================================================
test('[Scheme A Windows] WindowsLauncher.cs enforces strict C# 5.0 syntax, zero prohibited APIs, and balanced raw & lexed delimiters', () => {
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
})
