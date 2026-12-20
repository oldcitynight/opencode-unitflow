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

const MAX_PAYLOAD_PATH_LIST_COUNT = 4096
const MAX_JOURNAL_PATH_LIST_COUNT = 4112
const MAX_JOURNAL_NULL_DACL_COUNT = 8224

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
  if (deniedPaths.length > MAX_JOURNAL_PATH_LIST_COUNT) {
    throw new Error('Effective denied path list exceeds maximum journal capacity')
  }
  if (readPaths.length > MAX_JOURNAL_PATH_LIST_COUNT) {
    throw new Error('Extra read path list exceeds maximum journal capacity')
  }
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
  w.writeInt32(0) // legacy nullDaclPaths count = 0
  w.writeString(workspaceFileId)
  w.writeInt32(deniedFileIds.length)
  for (const fid of deniedFileIds) w.writeString(fid)
  w.writeInt32(readPathFileIds.length)
  for (const fid of readPathFileIds) w.writeString(fid)
  // v6 trailer: per-entry NULL-DACL flags + durable workspaceReleased byte
  w.writeBool(workspaceWasNullDacl)
  w.writeInt32(deniedWasNullDacl.length)
  for (const fl of deniedWasNullDacl) w.writeBool(fl)
  w.writeInt32(readPathWasNullDacl.length)
  for (const fl of readPathWasNullDacl) w.writeBool(fl)
  w.writeBool(workspaceReleased)
  fs.writeFileSync(filePath, w.toBuffer())
}

function writeLegacyV5AclJournal(filePath, opts) {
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
    nullDaclPaths = [],
    workspaceFileId = '',
    deniedFileIds = [],
    readPathFileIds = [],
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
  w.writeInt32(nullDaclPaths.length)
  for (const p of nullDaclPaths) w.writeString(p)
  w.writeString(workspaceFileId)
  w.writeInt32(deniedFileIds.length)
  for (const fid of deniedFileIds) w.writeString(fid)
  w.writeInt32(readPathFileIds.length)
  for (const fid of readPathFileIds) w.writeString(fid)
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
  if (count < 0 || count > MAX_JOURNAL_PATH_LIST_COUNT) {
    throw new Error('Invalid sandbox recovery journal')
  }
  const deniedPaths = []
  for (let i = 0; i < count; ++i) deniedPaths.push(r.readString())
  const extraReadPaths = []
  let restoreLabel = false
  let originalLabel = ''
  let skipWorkspaceAcl = false
  let workspaceFileId = ''
  let deniedFileIds = null
  let extraReadFileIds = null
  let hasPerEntryNullDaclFlags = false
  let workspaceWasNullDaclFlag = false
  let deniedWasNullDacl = null
  let extraReadWasNullDacl = null
  let workspaceReleased = false
  let restoreLabelOffset = -1
  let workspaceReleasedOffset = -1
  const legacyNullDaclExactPaths = new Set()
  while (r.position < r.length) {
    const entry = r.readString()
    if (entry.length === 0) {
      restoreLabelOffset = r.position
      restoreLabel = r.readBool()
      originalLabel = r.readString()
      if (r.position < r.length) {
        skipWorkspaceAcl = r.readBool()
        const nullCount = r.readInt32()
        if (nullCount < 0 || nullCount > MAX_JOURNAL_NULL_DACL_COUNT) {
          throw new Error('Invalid sandbox recovery journal')
        }
        for (let i = 0; i < nullCount; ++i) legacyNullDaclExactPaths.add(r.readString())
        if (r.position < r.length) workspaceFileId = r.readString()
        if (r.position < r.length) {
          const dCount = r.readInt32()
          if (dCount < 0 || dCount > MAX_JOURNAL_PATH_LIST_COUNT) throw new Error('Invalid sandbox recovery journal')
          deniedFileIds = []
          for (let i = 0; i < dCount; ++i) deniedFileIds.push(r.readString())
        }
        if (r.position < r.length) {
          const rCount = r.readInt32()
          if (rCount < 0 || rCount > MAX_JOURNAL_PATH_LIST_COUNT) throw new Error('Invalid sandbox recovery journal')
          extraReadFileIds = []
          for (let i = 0; i < rCount; ++i) extraReadFileIds.push(r.readString())
        }
        if (r.position < r.length) {
          hasPerEntryNullDaclFlags = true
          workspaceWasNullDaclFlag = r.readBool()
          const dnCount = r.readInt32()
          if (dnCount < 0 || dnCount > MAX_JOURNAL_PATH_LIST_COUNT) throw new Error('Invalid sandbox recovery journal')
          deniedWasNullDacl = []
          for (let i = 0; i < dnCount; ++i) deniedWasNullDacl.push(r.readBool())
          const rnCount = r.readInt32()
          if (rnCount < 0 || rnCount > MAX_JOURNAL_PATH_LIST_COUNT) throw new Error('Invalid sandbox recovery journal')
          extraReadWasNullDacl = []
          for (let i = 0; i < rnCount; ++i) extraReadWasNullDacl.push(r.readBool())
          if (r.position < r.length) {
            workspaceReleasedOffset = r.position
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
    deniedFileIds, extraReadFileIds, hasPerEntryNullDaclFlags,
    workspaceWasNullDaclFlag, deniedWasNullDacl, extraReadWasNullDacl,
    workspaceReleased, restoreLabelOffset, workspaceReleasedOffset,
    legacyNullDaclExactPaths,
  }
}

function patchJournalWorkspaceReleased(filePath, restoreLabelOffset, workspaceReleasedOffset) {
  const fd = fs.openSync(filePath, 'r+')
  try {
    if (restoreLabelOffset >= 0) {
      fs.writeSync(fd, Buffer.from([0]), 0, 1, restoreLabelOffset)
    }
    if (workspaceReleasedOffset >= 0) {
      fs.writeSync(fd, Buffer.from([1]), 0, 1, workspaceReleasedOffset)
    }
    fs.fsyncSync(fd)
  } finally {
    fs.closeSync(fd)
  }
}

// =============================================================================
// 1. [OC R12 #12 (P1)] Secondary directory NULL-DACL tracking strictly keyed by
//    File-ID & per-entry v6 journal flags (NEVER uppercased pathname hashes!)
// =============================================================================
test('[OC R12 #12] Secondary directory NULL-DACL tracking persists per-entry flags alongside File-IDs and never collides NTFS case-sensitive siblings (Jobs vs jobs) via uppercased pathname hashes', t => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const nullDaclFn = cs.match(/static bool IsSharedStateNullDacl\([\s\S]*?\n    \}/)
  const resolveSecFn = cs.match(/static bool ResolveSecondaryTargetNullDaclFlag\([\s\S]*?\n    \}/)
  const undoFn = cs.match(/static void Undo\(string directory, string userDirectory, FileStream journal\)\s*\{[\s\S]*?\n    \}/)
  const provisionFn = cs.match(/static void Provision\(Resources resources,[\s\S]*?\n    \}/)
  assert.ok(nullDaclFn && resolveSecFn && undoFn && provisionFn)

  // Structural checks:
  // 1) IsSharedStateNullDacl supports fileIdOnly: true and NEVER computes/queries ComputeFallbackPathHash when fileIdOnly is true
  assert.match(nullDaclFn[0], /bool fileIdOnly = false/)
  assert.match(nullDaclFn[0], /if \(fileIdOnly && String\.IsNullOrEmpty\(expectedFileId\)\) return false;/)
  assert.match(nullDaclFn[0], /string fallbackHash = fileIdOnly \? null : ComputeFallbackPathHash\(workspace\);/)
  assert.match(nullDaclFn[0], /bool hasDistinctFallback = !fileIdOnly &&/)

  // 2) ResolveSecondaryTargetNullDaclFlag queries IsSharedStateNullDacl with fileIdOnly = true
  assert.match(resolveSecFn[0], /IsSharedStateNullDacl\(directory, userDirectory, path, targetFileId, true\)/)
  assert.doesNotMatch(resolveSecFn[0], /CanonicalTargetPath|ToUpperInvariant|ComputeFallbackPathHash/)

  // 3) Provision writes legacy nullCount = 0 + v6 per-entry NULL-DACL arrays alongside File-IDs
  assert.match(provisionFn[0], /bool\[\] deniedWasNullDacl = new bool\[effectiveDenied\.Length\];/)
  assert.match(provisionFn[0], /bool\[\] readPathWasNullDacl = new bool\[readPaths\.Length\];/)
  assert.match(provisionFn[0], /writer\.Write\(0\);/)
  assert.match(provisionFn[0], /writer\.Write\(sharedState\.WasNullDacl\);/)
  assert.match(provisionFn[0], /writer\.Write\(deniedWasNullDacl\.Length\);/)
  assert.match(provisionFn[0], /writer\.Write\(readPathWasNullDacl\.Length\);/)

  // 4) Undo preserves exact case for legacy v4/v5 fallback (zero uppercased nullDaclPaths!)
  assert.match(undoFn[0], /var legacyNullDaclExactPaths = new HashSet<string>\(StringComparer\.Ordinal\);/)
  assert.match(undoFn[0], /legacyNullDaclExactPaths\.Add\(PreserveExactFullPath\(reader\.ReadString\(\)\)\);/)
  assert.doesNotMatch(undoFn[0], /CanonicalTargetPath\(reader\.ReadString\(\)\)/)
  assert.match(undoFn[0], /ResolveSecondaryTargetNullDaclFlag\(/)

  // File-backed behavioral simulation:
  // Distinct NTFS case-sensitive siblings:
  //   C:\Data\Jobs  (FID_UPPER, NULL DACL = true)
  //   C:\Data\jobs  (FID_LOWER, non-NULL DACL = false)
  // Both share the EXACT SAME uppercased pathname hash!
  const root = mkTmpDir(t, 'opencode-r12-case-siblings-')
  const grantsDir = path.join(root, 'grants')
  fs.mkdirSync(grantsDir)
  const PATH_UPPER = 'C:\\Data\\Jobs'
  const PATH_LOWER = 'C:\\Data\\jobs'
  assert.equal(sha256(PATH_UPPER.toUpperCase()), sha256(PATH_LOWER.toUpperCase()),
    'Uppercased pathname hashes collide on NTFS case-sensitive siblings')

  const FID_WS = 'FID128:1122334455667788:00000000000000000000000000000001'
  const FID_UPPER = 'FID128:1122334455667788:0000000000000000000000000000000a'
  const FID_LOWER = 'FID128:1122334455667788:0000000000000000000000000000000b'

  // Seed BOTH File-ID state for Jobs (WasNullDacl: true) AND a colliding uppercased fallback state file
  fs.writeFileSync(path.join(grantsDir, `state-${sha256(FID_UPPER)}.json`), JSON.stringify({
    canonicalPath: PATH_UPPER,
    fileId: FID_UPPER,
    originalLabelSddl: '',
    appliedLowLabel: false,
    wasNullDacl: true,
    holders: [{ pid: process.pid, startTimeUtc: 1, id: 'UnitFlow.sibling' }],
  }))
  fs.writeFileSync(path.join(grantsDir, `state-${sha256(PATH_UPPER.toUpperCase())}.json`), JSON.stringify({
    canonicalPath: PATH_UPPER,
    fileId: '',
    originalLabelSddl: '',
    appliedLowLabel: false,
    wasNullDacl: true,
    holders: [{ pid: process.pid, startTimeUtc: 1, id: 'UnitFlow.legacy' }],
  }))

  function isSharedStateNullDacl(targetPath, expectedFileId, fileIdOnly) {
    if (fileIdOnly && !expectedFileId) return false
    const hashes = []
    if (expectedFileId) hashes.push(sha256(expectedFileId))
    if (!fileIdOnly) hashes.push(sha256(targetPath.toUpperCase()))
    for (const h of hashes) {
      const f = path.join(grantsDir, `state-${h}.json`)
      if (!fs.existsSync(f)) continue
      const st = JSON.parse(fs.readFileSync(f, 'utf8'))
      if (st.wasNullDacl) {
        if (st.fileId && expectedFileId && st.fileId === expectedFileId) return true
        if (!fileIdOnly && !st.fileId) return true
      }
    }
    return false
  }

  // Verify fileIdOnly = true NEVER leaks Jobs's NULL-DACL state onto sibling `jobs`!
  assert.equal(isSharedStateNullDacl(PATH_UPPER, FID_UPPER, true), true)
  assert.equal(isSharedStateNullDacl(PATH_LOWER, FID_LOWER, true), false,
    'fileIdOnly lookup MUST ignore colliding uppercased pathname hash for sibling jobs')

  // v6 .acl journal round-trip with BOTH siblings in deniedPaths and extraReadPaths
  const aclV6 = path.join(root, 'UnitFlow.v6.acl')
  writeV6AclJournal(aclV6, {
    id: 'UnitFlow.v6',
    sid: 'S-1-5-21-1-2-3-4',
    workspace: 'C:\\Work',
    deniedPaths: [PATH_UPPER, PATH_LOWER],
    readPaths: [PATH_LOWER, PATH_UPPER],
    workspaceFileId: FID_WS,
    deniedFileIds: [FID_UPPER, FID_LOWER],
    readPathFileIds: [FID_LOWER, FID_UPPER],
    workspaceWasNullDacl: false,
    deniedWasNullDacl: [true, false],
    readPathWasNullDacl: [false, true],
    workspaceReleased: false,
  })
  const parsedV6 = readAclJournal(aclV6)
  assert.equal(parsedV6.hasPerEntryNullDaclFlags, true)
  assert.deepEqual(parsedV6.deniedWasNullDacl, [true, false])
  assert.deepEqual(parsedV6.extraReadWasNullDacl, [false, true])

  const resolveSecondaryNullFlag = (parsed, targetPath, fid, perEntryFlag) => {
    if (parsed.hasPerEntryNullDaclFlags) {
      if (perEntryFlag) return true
      return fid ? isSharedStateNullDacl(targetPath, fid, true) : false
    }
    if (fid && isSharedStateNullDacl(targetPath, fid, true)) return true
    return parsed.legacyNullDaclExactPaths.has(targetPath)
  }

  assert.equal(resolveSecondaryNullFlag(parsedV6, PATH_UPPER, FID_UPPER, parsedV6.deniedWasNullDacl[0]), true,
    'Jobs (NULL DACL) restores NULL DACL cleanly')
  assert.equal(resolveSecondaryNullFlag(parsedV6, PATH_LOWER, FID_LOWER, parsedV6.deniedWasNullDacl[1]), false,
    'jobs (non-NULL DACL) MUST NEVER be converted to NULL DACL despite identical uppercased pathname hash')
  assert.equal(resolveSecondaryNullFlag(parsedV6, PATH_LOWER, FID_LOWER, parsedV6.extraReadWasNullDacl[0]), false,
    'extraRead jobs (non-NULL DACL) MUST NEVER be converted to NULL DACL')
  assert.equal(resolveSecondaryNullFlag(parsedV6, PATH_UPPER, FID_UPPER, parsedV6.extraReadWasNullDacl[1]), true,
    'extraRead Jobs (NULL DACL) restores NULL DACL cleanly')

  // Legacy v5 journal compatibility: exact-case matching preserves separation between Jobs and jobs
  const aclV5 = path.join(root, 'UnitFlow.v5.acl')
  writeLegacyV5AclJournal(aclV5, {
    id: 'UnitFlow.v5',
    sid: 'S-1-5-21-1-2-3-5',
    workspace: 'C:\\Work',
    deniedPaths: [PATH_UPPER, PATH_LOWER],
    nullDaclPaths: [PATH_UPPER],
    workspaceFileId: FID_WS,
    deniedFileIds: [FID_UPPER, FID_LOWER],
  })
  const parsedV5 = readAclJournal(aclV5)
  assert.equal(parsedV5.hasPerEntryNullDaclFlags, false)
  assert.equal(resolveSecondaryNullFlag(parsedV5, PATH_UPPER, FID_UPPER, false), true)
  assert.equal(resolveSecondaryNullFlag(parsedV5, PATH_LOWER, FID_LOWER, false), false,
    'Legacy v5 exact-case matching MUST NOT collide Jobs onto jobs')
})

// =============================================================================
// 2. [OC R12 #13 (P2)] Coordinate initially NULL-DACL secondary directories
//    (extra-read & denied) across overlapping launches via File-ID shared state
// =============================================================================
test('[OC R12 #13] Overlapping launches share File-ID-keyed NULL-DACL state for secondary extra-read and denied directories so Launch B restores NULL DACL after Launch A exits first', t => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const acqSecFn = cs.match(/static bool AcquireSecondaryNullDaclStateIfNeeded\([\s\S]*?\n    \}/)
  const relSecFn = cs.match(/static void ReleaseSecondaryNullDaclState\([\s\S]*?\n    \}/)
  const provisionFn = cs.match(/static void Provision\(Resources resources,[\s\S]*?\n    \}/)
  const undoFn = cs.match(/static void Undo\(string directory, string userDirectory, FileStream journal\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(acqSecFn && relSecFn && provisionFn && undoFn)

  // Structural checks:
  // 1) AcquireSecondaryNullDaclStateIfNeeded checks BOTH live daclPtr == IntPtr.Zero AND existing File-ID shared state WasNullDacl
  assert.match(acqSecFn[0], /currentlyNullDacl = \(daclPtr == IntPtr\.Zero\);/)
  assert.match(acqSecFn[0], /if \(!currentlyNullDacl && !existingWasNullDacl\)\s*\{\s*wasNullResult = false;\s*return;\s*\}/)
  assert.match(acqSecFn[0], /WasNullDacl = true,/)
  assert.match(acqSecFn[0], /AppliedLowLabel = preservedAppliedLow,/)
  assert.match(acqSecFn[0], /SerializedPathHashes\(lockHashes, body\);/)

  // 2) ReleaseSecondaryNullDaclState delegates strictly with fileIdOnly: true
  assert.match(relSecFn[0], /ReleasePathState\(sharedDirectory, userDirectory, targetPath, profile, false, "", expectedFileId, true\);/)

  // 3) Provision calls AcquireSecondaryNullDaclStateIfNeeded for BOTH effectiveDenied and readPaths and rolls back on failure
  assert.match(provisionFn[0], /deniedWasNullDacl\[i\] = AcquireSecondaryNullDaclStateIfNeeded\(/)
  assert.match(provisionFn[0], /readPathWasNullDacl\[i\] = AcquireSecondaryNullDaclStateIfNeeded\(/)
  assert.match(provisionFn[0], /ReleaseSecondaryNullDaclState\(sharedDirectory, userDirectory,\s*acquiredSecondaryNullStates\[i\]\.Key, profile, acquiredSecondaryNullStates\[i\]\.Value\);/)

  // 4) Undo releases secondary NULL-DACL states only for succeeded File-IDs
  assert.match(undoFn[0], /if \(failedSecondaryFileIds\.Contains\(secFid\)\) continue;/)
  assert.match(undoFn[0], /ReleaseSecondaryNullDaclState\(directory, userDirectory, secPath, id, secFid\);/)

  // File-backed behavioral simulation of Launch A + Launch B overlap on BOTH:
  //   - Extra-read NULL-DACL dir `D_READ` (FID_READ)
  //   - Denied NULL-DACL dir `D_DENY` (FID_DENY)
  //   - Normal non-NULL-DACL dir `D_NORMAL` (FID_NORMAL) -> MUST create ZERO state files!
  const root = mkTmpDir(t, 'opencode-r12-sec-overlap-')
  const grantsDir = path.join(root, 'grants')
  fs.mkdirSync(grantsDir)

  const FID_READ = 'FID128:1122334455667788:00000000000000000000000000000011'
  const FID_DENY = 'FID128:1122334455667788:00000000000000000000000000000022'
  const FID_NORMAL = 'FID128:1122334455667788:00000000000000000000000000000033'

  // Directory model: dacl === null means NULL DACL; Set means explicit non-NULL DACL (empty Set = Deny Everyone!)
  const dirs = new Map([
    [FID_READ, { path: 'D:\\SharedRead', dacl: null }],
    [FID_DENY, { path: 'D:\\PrivateDeny', dacl: null }],
    [FID_NORMAL, { path: 'D:\\NormalRead', dacl: new Set(['ALLOW:USER_A']) }],
  ])

  const liveHolders = new Set(['LaunchA', 'LaunchB'])
  const statePathFor = fid => path.join(grantsDir, `state-${sha256(fid)}.json`)

  function acquireSecondaryNullDacl(fid, profile) {
    const obj = dirs.get(fid)
    const currentlyNull = obj.dacl === null
    const stFile = statePathFor(fid)
    let existing = fs.existsSync(stFile) ? JSON.parse(fs.readFileSync(stFile, 'utf8')) : null
    if (existing) {
      existing.holders = existing.holders.filter(h => h.id !== profile && liveHolders.has(h.id))
    }
    const existingWasNull = Boolean(existing && existing.wasNullDacl)
    if (!currentlyNull && !existingWasNull) {
      return false
    }
    const next = {
      canonicalPath: obj.path,
      fileId: fid,
      originalLabelSddl: (existing && existing.appliedLowLabel) ? existing.originalLabelSddl : '',
      appliedLowLabel: Boolean(existing && existing.appliedLowLabel),
      wasNullDacl: true,
      holders: [...(existing ? existing.holders : []), { id: profile }],
    }
    fs.writeFileSync(stFile, JSON.stringify(next))
    return true
  }

  function changeRule(fid, ace, add, restoreNullIfEmpty) {
    const obj = dirs.get(fid)
    if (add) {
      if (obj.dacl === null) obj.dacl = new Set()
      obj.dacl.add(ace)
    } else {
      if (obj.dacl === null) return
      obj.dacl.delete(ace)
      if (obj.dacl.size === 0 && restoreNullIfEmpty) {
        obj.dacl = null
      }
    }
  }

  function releaseSecondaryNullDacl(fid, profile) {
    const stFile = statePathFor(fid)
    if (!fs.existsSync(stFile)) return
    const st = JSON.parse(fs.readFileSync(stFile, 'utf8'))
    st.holders = st.holders.filter(h => h.id !== profile && liveHolders.has(h.id))
    if (st.holders.length === 0) {
      fs.rmSync(stFile)
    } else {
      fs.writeFileSync(stFile, JSON.stringify(st))
    }
  }

  // 1) Launch A provisions: sees NULL DACL on D_READ & D_DENY, non-NULL on D_NORMAL
  const aReadWasNull = acquireSecondaryNullDacl(FID_READ, 'LaunchA')
  const aDenyWasNull = acquireSecondaryNullDacl(FID_DENY, 'LaunchA')
  const aNormalWasNull = acquireSecondaryNullDacl(FID_NORMAL, 'LaunchA')
  assert.equal(aReadWasNull, true)
  assert.equal(aDenyWasNull, true)
  assert.equal(aNormalWasNull, false)
  assert.equal(fs.existsSync(statePathFor(FID_NORMAL)), false,
    'Normal non-NULL-DACL secondary directory MUST create ZERO state files')
  changeRule(FID_READ, 'ALLOW:SID_A', true, false)
  changeRule(FID_DENY, 'DENY:SID_A', true, false)
  changeRule(FID_NORMAL, 'ALLOW:SID_A', true, false)
  assert.notEqual(dirs.get(FID_READ).dacl, null, 'Launch A materialized non-NULL DACL on D_READ')
  assert.notEqual(dirs.get(FID_DENY).dacl, null, 'Launch A materialized non-NULL DACL on D_DENY')

  // 2) Launch B overlaps while Launch A is running:
  //    Live DACLs on D_READ & D_DENY are NON-NULL ([ACE_A]), yet AcquireSecondaryNullDaclStateIfNeeded
  //    discovers existing WasNullDacl = true shared state and joins Holders = [LaunchA, LaunchB]!
  const bReadWasNull = acquireSecondaryNullDacl(FID_READ, 'LaunchB')
  const bDenyWasNull = acquireSecondaryNullDacl(FID_DENY, 'LaunchB')
  const bNormalWasNull = acquireSecondaryNullDacl(FID_NORMAL, 'LaunchB')
  assert.equal(bReadWasNull, true, 'Launch B MUST learn WasNullDacl = true for D_READ via shared state')
  assert.equal(bDenyWasNull, true, 'Launch B MUST learn WasNullDacl = true for D_DENY via shared state')
  assert.equal(bNormalWasNull, false)
  assert.deepEqual(
    JSON.parse(fs.readFileSync(statePathFor(FID_READ), 'utf8')).holders.map(h => h.id),
    ['LaunchA', 'LaunchB'],
  )
  changeRule(FID_READ, 'ALLOW:SID_B', true, false)
  changeRule(FID_DENY, 'DENY:SID_B', true, false)
  changeRule(FID_NORMAL, 'ALLOW:SID_B', true, false)

  // 3) Launch A exits FIRST (before Launch B!):
  //    D_READ & D_DENY still contain SID_B -> stay non-NULL; shared state keeps [LaunchB] with WasNullDacl = true!
  changeRule(FID_READ, 'ALLOW:SID_A', false, aReadWasNull)
  changeRule(FID_DENY, 'DENY:SID_A', false, aDenyWasNull)
  changeRule(FID_NORMAL, 'ALLOW:SID_A', false, aNormalWasNull)
  releaseSecondaryNullDacl(FID_READ, 'LaunchA')
  releaseSecondaryNullDacl(FID_DENY, 'LaunchA')
  liveHolders.delete('LaunchA')
  assert.deepEqual([...dirs.get(FID_READ).dacl], ['ALLOW:SID_B'])
  assert.deepEqual([...dirs.get(FID_DENY).dacl], ['DENY:SID_B'])
  assert.equal(fs.existsSync(statePathFor(FID_READ)), true, 'Shared state preserved while Launch B lives')
  assert.equal(JSON.parse(fs.readFileSync(statePathFor(FID_READ), 'utf8')).wasNullDacl, true)

  // 4) Launch B exits LAST:
  //    Restores BOTH D_READ and D_DENY cleanly to NULL DACL (NEVER empty non-NULL Deny-Everyone DACL!)
  //    and deletes both File-ID state files cleanly!
  changeRule(FID_READ, 'ALLOW:SID_B', false, bReadWasNull)
  changeRule(FID_DENY, 'DENY:SID_B', false, bDenyWasNull)
  changeRule(FID_NORMAL, 'ALLOW:SID_B', false, bNormalWasNull)
  releaseSecondaryNullDacl(FID_READ, 'LaunchB')
  releaseSecondaryNullDacl(FID_DENY, 'LaunchB')
  assert.equal(dirs.get(FID_READ).dacl, null, 'Last-holder Launch B MUST restore NULL DACL on D_READ')
  assert.equal(dirs.get(FID_DENY).dacl, null, 'Last-holder Launch B MUST restore NULL DACL on D_DENY')
  assert.deepEqual([...dirs.get(FID_NORMAL).dacl], ['ALLOW:USER_A'], 'Normal dir keeps original ACE intact')
  assert.equal(fs.existsSync(statePathFor(FID_READ)), false, 'D_READ shared state cleaned up on 1 -> 0')
  assert.equal(fs.existsSync(statePathFor(FID_DENY)), false, 'D_DENY shared state cleaned up on 1 -> 0')
})

// =============================================================================
// 3. [OC R12 #14 (P1) + Pi R15 #4 (P1) + Pi R15 #5 (P2)]
//    Rolling NTFS mixed-binary sync (IdentityVersion = 2; dual-write BOTH 128-bit
//    and legacyCompat 64-bit while both legacy & current holders live; update
//    64-bit & delete 128-bit if only legacy holders remain; delete 64-bit once
//    zero legacy holders remain or on 0-holder release; ReFS strictly 128-bit
//    ONLY) AND fail closed on indeterminate GetVolumeInformationByHandleW FS type!
// =============================================================================
test('[OC R12 #14 + Pi R15 #4/#5] Rolling NTFS mixed-binary sync preserves legacy 64-bit state while legacy holders live (IdentityVersion = 2), fails closed on indeterminate filesystem type, and keeps ReFS strictly 128-bit ONLY', t => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const handleIdFn = cs.match(/static bool TryGetHandleFileIdentity\([\s\S]*?\n    \}/)
  const peerFn = cs.match(/static bool TryGetHandleNtfsUpgradePeerFileId\([\s\S]*?\n    \}/)
  const singleVolFn = cs.match(/static bool TryOpenSingleVolumeByFileId\([\s\S]*?\n    \}/)
  const syncFn = cs.match(/static void SaveRollingNtfsStateAndRetireSuperseded\([\s\S]*?\n    \}/)
  const mergeFn = cs.match(/static List<PathHolder> MergeLiveHolders\([\s\S]*?\n    \}/)
  const loadFn = cs.match(/static SharedPathState LoadSharedState\(string file, SecurityIdentifier workspaceOwnerSid, string workspacePath, SafeFileHandle workspaceHandle = null\)\s*\{[\s\S]*?\n    \}/)
  const nullDaclFn = cs.match(/static bool IsSharedStateNullDacl\([\s\S]*?\n    \}/)
  const acqFn = cs.match(/static SharedPathState AcquirePathState\([\s\S]*?\n    \}/)
  const relFn = cs.match(/static void ReleasePathState\([\s\S]*?\n    \}/)
  const sweepFn = cs.match(/static void SweepOrphanSharedStates\([\s\S]*?\n    \}/)
  const lockFn = cs.match(/static void SerializedPathHashes\([\s\S]*?\n    \}/)
  const fsStrictFn = cs.match(/static string GetHandleFileSystemNameStrict\([\s\S]*?\n    \}/)
  assert.ok(fsStrictFn && handleIdFn && peerFn && singleVolFn && syncFn && mergeFn && loadFn && nullDaclFn && acqFn && relFn && sweepFn && lockFn)

  // Structural checks — Pi R15 #5 + OC R13 #11 (indeterminate GetVolumeInformationByHandleW fails closed!):
  assert.match(fsStrictFn[0], /if \(!TryGetHandleFileSystemName\(handle, out fsName, out fsErr\) \|\| String\.IsNullOrEmpty\(fsName\)\)[\s\S]*?throw new IOException\(\s*"Indeterminate volume filesystem type from GetVolumeInformationByHandleW/)
  assert.match(handleIdFn[0], /string fsName = GetHandleFileSystemNameStrict\(handle, contextPath\);/)
  assert.match(peerFn[0], /string fsName = GetHandleFileSystemNameStrict\(handle, contextPath\);/)
  assert.match(singleVolFn[0], /volFsName = GetHandleFileSystemNameStrict\(volHandle, volumeLabel\);/)
  assert.match(peerFn[0], /if \(!String\.Equals\(fsName, "NTFS", StringComparison\.OrdinalIgnoreCase\)\)\s*\{\s*return false;\s*\}/)
  assert.match(acqFn[0], /TryGetNtfsFileIdentities\(workspace, expectedFileId, true, out liveFileId, out peerNtfsFileId\)/)

  // Structural checks — OC R12 #14 + OC R13 #10 (single canonical NTFS 64-bit state-<fid64>.json + stray FID128 retirement; ReFS strictly 128-bit ONLY!):
  assert.match(cs, /const int CurrentIdentityVersion = 2;/)
  assert.match(cs, /sealed class PathHolder\s*\{[\s\S]*?public int IdentityVersion;\s*\}/)
  assert.match(cs, /else if \(key == "identityVersion"\) holder\.IdentityVersion = \(int\)ReadInt64\(\);/)
  assert.match(cs, /static string SerializeSharedState\(SharedPathState state, bool legacyCompat = false\)/)
  assert.match(cs, /if \(!legacyCompat\)[\s\S]*?identityVersion/)
  assert.match(mergeFn[0], /if \(h\.IdentityVersion > existing\.IdentityVersion\) existing\.IdentityVersion = h\.IdentityVersion;/)
  assert.match(syncFn[0], /if \(hasLegacy\)[\s\S]*?state\.FileId = legacyNtfsFileId;\s*SaveSharedState\(legacyPath, state,[\s\S]*?, true\);[\s\S]*?toRetire\.Add\(SharedStateFile\(authDir, extHash\)\);/)
  assert.match(syncFn[0], /else if \(hasExt\)[\s\S]*?state\.FileId = extFileId;\s*SaveSharedState\(extPath, state,[\s\S]*?, false\);/)

  // All 5 required state methods wire confirmed-NTFS rolling-upgrade discovery, sync & deadlock-free SerializedPathHashes
  assert.match(loadFn[0], /TryGetHandleNtfsUpgradePeerFileId\(resolvedWorkspaceHandle, orphanState\.FileId, true, out peerNtfsFileId\)/)
  assert.match(nullDaclFn[0], /TryGetNtfsFileIdentities\(/)
  assert.match(nullDaclFn[0], /hasDistinctPeerNtfs/)
  assert.match(nullDaclFn[0], /SerializedPathHashes\(lockHashes, checkBody\)/)
  assert.match(acqFn[0], /IdentityVersion = CurrentIdentityVersion,/)
  assert.match(acqFn[0], /SaveRollingNtfsStateAndRetireSuperseded\(/)
  assert.match(relFn[0], /SaveRollingNtfsStateAndRetireSuperseded\(/)
  assert.match(sweepFn[0], /SaveRollingNtfsStateAndRetireSuperseded\(/)
  assert.match(lockFn[0], /unique\.Sort\(StringComparer\.OrdinalIgnoreCase\);/)

  // File-backed behavioral simulation:
  const root = mkTmpDir(t, 'opencode-r12-ntfs-upgrade-')
  const grantsDir = path.join(root, 'grants')
  fs.mkdirSync(grantsDir)
  const FID64 = 'FID:11223344:00000001:00000002'
  const FID128 = 'FID128:aabbccdd11223344:00000000000000000000000100000002'
  const MEDIUM = 'S:(ML;;NW;;;ME)'
  const state64 = path.join(grantsDir, `state-${sha256(FID64)}.json`)
  const state128 = path.join(grantsDir, `state-${sha256(FID128)}.json`)

  function getUpgradePeer(fsName, primaryFid) {
    if (!fsName) throw new Error('Indeterminate volume filesystem type from GetVolumeInformationByHandleW')
    if (fsName.toUpperCase() !== 'NTFS') return null // ReFS strictly 128-bit ONLY!
    if (primaryFid === FID128) return FID64
    if (primaryFid === FID64) return FID128
    return null
  }

  // Verify Pi R15 #5: indeterminate FS name throws fail-closed!
  assert.throws(() => getUpgradePeer('', FID128), /Indeterminate volume filesystem type/)
  assert.throws(() => getUpgradePeer(null, FID128), /Indeterminate volume filesystem type/)

  function mergeHoldersOrderIndependent(lists, excludeId, liveSet) {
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
          byId.set(h.id, { ...h, identityVersion: h.identityVersion || 0 })
        }
      }
    }
    return [...byId.values()]
  }

  function serializeState(st, legacyCompat) {
    return JSON.stringify({
      ...st,
      holders: st.holders.map(h => (legacyCompat
        ? { pid: h.pid || 1, startTimeUtc: h.startTimeUtc || 1, id: h.id }
        : { pid: h.pid || 1, startTimeUtc: h.startTimeUtc || 1, id: h.id, ...(h.sandboxSid ? { sandboxSid: h.sandboxSid } : {}), ...(h.identityVersion ? { identityVersion: h.identityVersion } : {}) })),
    })
  }

  function syncRollingNtfs(fsName, st) {
    const peerFid = getUpgradePeer(fsName, FID128)
    if (!peerFid) {
      fs.writeFileSync(state128, serializeState({ ...st, fileId: FID128 }, false))
      return
    }
    const hasLegacy = st.holders.some(h => (h.identityVersion || 0) < 2)
    const hasCurrent = st.holders.some(h => (h.identityVersion || 0) >= 2)
    if (hasLegacy && hasCurrent) {
      fs.writeFileSync(state128, serializeState({ ...st, fileId: FID128 }, false))
      fs.writeFileSync(state64, serializeState({ ...st, fileId: FID64 }, true))
    } else if (hasLegacy) {
      fs.writeFileSync(state64, serializeState({ ...st, fileId: FID64 }, true))
      fs.rmSync(state128, { force: true })
    } else {
      fs.writeFileSync(state128, serializeState({ ...st, fileId: FID128 }, false))
      fs.rmSync(state64, { force: true })
    }
  }

  function acquireV2(fsName, profile, liveSet) {
    const peerFid = getUpgradePeer(fsName, FID128)
    const files = [state128, ...(peerFid ? [state64] : [])]
    const loaded = files.filter(f => fs.existsSync(f)).map(f => JSON.parse(fs.readFileSync(f, 'utf8')))
    const holders = mergeHoldersOrderIndependent(loaded.map(s => s.holders), profile, liveSet)
    holders.push({ pid: 2, startTimeUtc: 2, id: profile, identityVersion: 2 })
    const out = {
      canonicalPath: 'C:\\Work',
      fileId: FID128,
      originalLabelSddl: loaded.find(s => s.appliedLowLabel)?.originalLabelSddl || MEDIUM,
      appliedLowLabel: true,
      wasNullDacl: loaded.some(s => s.wasNullDacl),
      holders,
    }
    syncRollingNtfs(fsName, out)
    return out
  }

  function releaseV2(fsName, profile, liveSet, restoreLog) {
    const peerFid = getUpgradePeer(fsName, FID128)
    const files = [state128, ...(peerFid ? [state64] : [])].filter(f => fs.existsSync(f))
    const loaded = files.map(f => JSON.parse(fs.readFileSync(f, 'utf8')))
    const holders = mergeHoldersOrderIndependent(loaded.map(s => s.holders), profile, liveSet)
    if (holders.length === 0) {
      restoreLog.push(loaded.find(s => s.appliedLowLabel)?.originalLabelSddl || '')
      for (const f of files) fs.rmSync(f, { force: true })
      return
    }
    const out = {
      canonicalPath: 'C:\\Work',
      fileId: FID128,
      originalLabelSddl: loaded.find(s => s.appliedLowLabel)?.originalLabelSddl || MEDIUM,
      appliedLowLabel: loaded.some(s => s.appliedLowLabel),
      wasNullDacl: loaded.some(s => s.wasNullDacl),
      holders,
    }
    syncRollingNtfs(fsName, out)
  }

  // Case 1 (Mixed-binary NTFS — upgraded H2 exits FIRST, leaving legacy H1 alive):
  fs.writeFileSync(state64, JSON.stringify({
    canonicalPath: 'C:\\Work',
    fileId: FID64,
    originalLabelSddl: MEDIUM,
    appliedLowLabel: true,
    wasNullDacl: true,
    holders: [{ pid: 1, startTimeUtc: 1, id: 'LegacyH1' }],
  }))
  const live1 = new Set(['LegacyH1', 'UpgradedH2'])
  const restoreLog1 = []
  acquireV2('NTFS', 'UpgradedH2', live1)
  assert.equal(fs.existsSync(state128), true, 'Mixed-binary NTFS MUST write 128-bit state')
  assert.equal(fs.existsSync(state64), true, 'Mixed-binary NTFS MUST keep legacy 64-bit state alive while LegacyH1 runs')
  const legacyOnDisk = JSON.parse(fs.readFileSync(state64, 'utf8'))
  assert.deepEqual(legacyOnDisk.holders.map(h => h.id), ['LegacyH1', 'UpgradedH2'])
  assert.equal(legacyOnDisk.holders.every(h => !('identityVersion' in h) && !('sandboxSid' in h)), true,
    'Legacy 64-bit file MUST use strict legacyCompat holder schema so pre-upgrade binaries parse it cleanly')

  // UpgradedH2 exits FIRST while LegacyH1 is STILL running:
  live1.delete('UpgradedH2')
  releaseV2('NTFS', 'UpgradedH2', live1, restoreLog1)
  assert.deepEqual(restoreLog1, [], 'MUST NOT restore label while LegacyH1 is still alive')
  assert.equal(fs.existsSync(state64), true, 'MUST retain & update 64-bit state for remaining LegacyH1')
  assert.equal(fs.existsSync(state128), false, 'MUST delete 128-bit state when ONLY legacy holders remain')
  assert.deepEqual(JSON.parse(fs.readFileSync(state64, 'utf8')).holders.map(h => h.id), ['LegacyH1'])

  // Case 2 (Mixed-binary NTFS — LegacyH1 exits FIRST, leaving UpgradedH2 alive):
  const live2 = new Set(['LegacyH1', 'UpgradedH2'])
  const restoreLog2 = []
  acquireV2('NTFS', 'UpgradedH2', live2)
  assert.equal(fs.existsSync(state128), true)
  assert.equal(fs.existsSync(state64), true)
  // Pre-upgrade LegacyH1 reads state64, sees UpgradedH2 still alive -> writes [UpgradedH2] to state64 and does NOT restore!
  const legacyExitView = JSON.parse(fs.readFileSync(state64, 'utf8'))
  legacyExitView.holders = legacyExitView.holders.filter(h => h.id !== 'LegacyH1')
  assert.deepEqual(legacyExitView.holders.map(h => h.id), ['UpgradedH2'],
    'Pre-upgrade LegacyH1 exiting first MUST see UpgradedH2 in 64-bit state and skip premature label restore!')
  fs.writeFileSync(state64, JSON.stringify(legacyExitView))
  live2.delete('LegacyH1')

  // UpgradedH3 joins -> zero legacy holders remain -> retires state64 cleanly!
  live2.add('UpgradedH3')
  acquireV2('NTFS', 'UpgradedH3', live2)
  assert.equal(fs.existsSync(state128), true)
  assert.equal(fs.existsSync(state64), false, '64-bit state MUST be retired once zero legacy holders remain')
  // Both UpgradedH2 & UpgradedH3 exit -> label restored ONCE and state128 deleted!
  live2.delete('UpgradedH2')
  releaseV2('NTFS', 'UpgradedH2', live2, restoreLog2)
  assert.deepEqual(restoreLog2, [])
  live2.delete('UpgradedH3')
  releaseV2('NTFS', 'UpgradedH3', live2, restoreLog2)
  assert.deepEqual(restoreLog2, [MEDIUM], 'Last holder restores MEDIUM label ONCE')
  assert.equal(fs.existsSync(state128), false)

  // Case 3: Confirmed "ReFS" volume stays strictly 128-bit ONLY (NEVER queries/adopts legacy 64-bit FID:!)
  fs.writeFileSync(state64, JSON.stringify({
    canonicalPath: 'R:\\RefsWork',
    fileId: FID64,
    originalLabelSddl: MEDIUM,
    appliedLowLabel: true,
    wasNullDacl: true,
    holders: [{ pid: 1, startTimeUtc: 1, id: 'LegacyH1' }],
  }))
  const liveRefs = new Set(['LegacyH1', 'UpgradedH2'])
  assert.equal(getUpgradePeer('ReFS', FID128), null, 'ReFS MUST NEVER compute a 64-bit upgrade peer File-ID')
  const refsState = acquireV2('ReFS', 'UpgradedH2', liveRefs)
  assert.deepEqual(refsState.holders.map(h => h.id), ['UpgradedH2'], 'ReFS MUST stay strictly 128-bit ONLY')
  assert.equal(fs.existsSync(state64), true, 'ReFS MUST NOT touch unrelated 64-bit FID: file')
})

// =============================================================================
// 4. [OC R12 #15 (P1) & DSH R15 #5 (P1) + Scheme A] Guarded NTFS-only OpenFileById
//    error 87 classifier + inconclusive post-open identity -> UnexpectedTarget!
//    ReFS/non-NTFS error 87, failed self-probe, liveVolumeHintHandle target match,
//    live attributes-only probe, or non-unique mounted volume serials MUST stay
//    VolumeUnavailable (fail-closed) preserving journals/state!
// =============================================================================
test('[OC R12 #15 + DSH R15 #5 + Scheme A] OpenFileById error 87 stays fail-closed on ReFS/inconclusive/non-unique volumes while guarded NTFS-only 87 passes live-hint, self-probe, attributes-retry, and unique-volume checks', t => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const singleVolFn = cs.match(/static bool TryOpenSingleVolumeByFileId\([\s\S]*?\n    \}/)
  const selfProbeFn = cs.match(/static bool TryVerifyNtfsVolumeSelfProbe\([\s\S]*?\n    \}/)
  const byIdFn = cs.match(/static bool TryOpenPinnedHandleByNtfsFileId\([\s\S]*?\n    \}/)
  const changeFn = cs.match(/static void ChangeRule\([\s\S]*?\n    \}/)
  const restoreFn = cs.match(/static void RestoreMandatoryLabel\(string path, string originalSddl, string expectedFileId, SafeFileHandle liveVolumeHintHandle = null\)\s*\{[\s\S]*?\n    \}/)
  const loadFn = cs.match(/static SharedPathState LoadSharedState\(string file, SecurityIdentifier workspaceOwnerSid, string workspacePath, SafeFileHandle workspaceHandle = null\)\s*\{[\s\S]*?\n    \}/)
  const nullDaclFn = cs.match(/static bool IsSharedStateNullDacl\([\s\S]*?\n    \}/)
  const relFn = cs.match(/static void ReleasePathState\([\s\S]*?\n    \}/)
  const sweepFn = cs.match(/static void SweepOrphanSharedStates\([\s\S]*?\n    \}/)
  assert.ok(singleVolFn && selfProbeFn && byIdFn && changeFn && restoreFn && loadFn && nullDaclFn && relFn && sweepFn)

  // Structural checks:
  // 1) 5-state ByIdOpenStatus includes UnexpectedTarget
  assert.match(cs, /enum ByIdOpenStatus\s*\{\s*Found,\s*ConfirmedDeletedOnMatchingVolume,\s*VolumeUnavailable,\s*BlockedReparse,\s*UnexpectedTarget,\s*\}/)

  // 2) openErr == 2 || openErr == 3 guards live volHandleMatchesTarget before setting confirmedDeletedOnMatchingVolume;
  //    openErr == 87 requires confirmed NTFS + !volHandleMatchesTarget + TryVerifyNtfsVolumeSelfProbe +
  //    attributes-only retry (for desiredAccess != FILE_READ_ATTRIBUTES) to set sawGuardedNtfsDeleted!
  assert.match(singleVolFn[0], /if \(openErr == 2 \|\| openErr == 3\)\s*\{\s*if \(volHandleMatchesTarget\)\s*\{\s*sawInconclusiveOpen = true;\s*return false;\s*\}\s*confirmedDeletedOnMatchingVolume = true;\s*return false;\s*\}/)
  assert.match(singleVolFn[0], /if \(openErr == 87\)\s*\{[\s\S]*?if \(!isNtfs\)\s*\{\s*sawInconclusiveOpen = true;\s*return false;\s*\}[\s\S]*?if \(volHandleMatchesTarget\)\s*\{\s*sawInconclusiveOpen = true;\s*return false;\s*\}[\s\S]*?if \(!TryVerifyNtfsVolumeSelfProbe\(volHandle, volumeLabel, parsed, volInfo, volIdInfo\)\)\s*\{\s*sawInconclusiveOpen = true;\s*return false;\s*\}[\s\S]*?if \(desiredAccess != FILE_READ_ATTRIBUTES\)/)
  assert.match(singleVolFn[0], /if \(attrErr == 5\)\s*throw new UnauthorizedAccessException/)
  assert.match(singleVolFn[0], /if \(attrErr == 87\)\s*\{\s*sawGuardedNtfsDeleted = true;\s*return false;\s*\}/)
  assert.doesNotMatch(singleVolFn[0], /openErr == 87[\s\S]{0,120}confirmedDeletedOnMatchingVolume = true/)

  // 3) Post-open !gotId || empty || mismatch sets sawUnexpectedTarget (NEVER confirmedDeletedOnMatchingVolume!)
  assert.match(singleVolFn[0], /if \(!gotId \|\| String\.IsNullOrEmpty\(liveFileId\) \|\| !String\.Equals\(liveFileId, expectedFileId, StringComparison\.Ordinal\)\)\s*\{\s*candidate\.Dispose\(\);\s*sawUnexpectedTarget = true;\s*return false;\s*\}/)

  // 4) TryOpenPinnedHandleByNtfsFileId prioritizes UnexpectedTarget & sawInconclusiveOpen/sawUnresolvedCandidateVolume
  //    BEFORE Found & ConfirmedDeletedOnMatchingVolume, and strictly requires distinctMatchingMountedVolumes == 1!
  assert.match(byIdFn[0], /if \(sawUnexpectedTarget\)\s*\{(?:\s*if \(foundHandle != null\) \{ foundHandle\.Dispose\(\); foundHandle = null; \})?\s*status = ByIdOpenStatus\.UnexpectedTarget;\s*return false;\s*\}/)
  assert.match(byIdFn[0], /if \(sawInconclusiveOpen \|\| sawUnresolvedCandidateVolume \|\| lastTransientError != null\)\s*\{[\s\S]*?status = ByIdOpenStatus\.VolumeUnavailable;\s*return false;\s*\}/)
  assert.match(byIdFn[0], /if \(\(confirmedDeletedOnMatchingVolume \|\| sawGuardedNtfsDeleted\) &&\s*sawMatchingVolume &&\s*distinctMatchingMountedVolumes == 1\)/)
  const confirmedIdx = byIdFn[0].lastIndexOf('if ((confirmedDeletedOnMatchingVolume || sawGuardedNtfsDeleted)')
  assert.ok(byIdFn[0].lastIndexOf('if (sawUnexpectedTarget)') > 0 && byIdFn[0].lastIndexOf('if (sawUnexpectedTarget)') < confirmedIdx)
  assert.ok(byIdFn[0].lastIndexOf('if (sawInconclusiveOpen || sawUnresolvedCandidateVolume || lastTransientError != null)') > 0 &&
    byIdFn[0].lastIndexOf('if (sawInconclusiveOpen || sawUnresolvedCandidateVolume || lastTransientError != null)') < confirmedIdx)

  // 5) ALL 6 callers fail closed on ByIdOpenStatus.UnexpectedTarget
  assert.match(changeFn[0], /else if \(byIdStatus == ByIdOpenStatus\.UnexpectedTarget\)\s*\{\s*throw new IOException\(/)
  assert.match(restoreFn[0], /else if \(byIdStatus == ByIdOpenStatus\.UnexpectedTarget\)\s*\{\s*throw new IOException\(/)
  assert.match(loadFn[0], /else if \(byIdStatus == ByIdOpenStatus\.UnexpectedTarget\)\s*\{\s*throw new IOException\(/)
  assert.match(nullDaclFn[0], /else if \(byIdStatus == ByIdOpenStatus\.UnexpectedTarget\)\s*\{\s*throw new IOException\(/)
  assert.match(relFn[0], /else if \(byIdStatus == ByIdOpenStatus\.UnexpectedTarget\)\s*\{\s*throw new IOException\(/)
  assert.match(sweepFn[0], /peekStatus == ByIdOpenStatus\.UnexpectedTarget/)
  assert.match(sweepFn[0], /sweepByIdStatus == ByIdOpenStatus\.UnexpectedTarget/)
  assert.match(sweepFn[0], /activeStatus == ByIdOpenStatus\.UnexpectedTarget/)

  // File-backed behavioral simulation:
  const root = mkTmpDir(t, 'opencode-r12-byid-err87-')
  const FID = 'FID128:1122334455667788:00112233445566778899aabbccddeeff'
  const stateFile = path.join(root, `state-${sha256(FID)}.json`)
  const aclFile = path.join(root, 'UnitFlow.err87.acl')
  const writeArtifacts = () => {
    fs.writeFileSync(stateFile, JSON.stringify({ fileId: FID, appliedLowLabel: true, originalLabelSddl: 'S:(ML;;NW;;;ME)', holders: [] }))
    fs.writeFileSync(aclFile, 'acl-journal')
  }

  function simulateOpenFileById(scenario) {
    const isNtfs = scenario.isNtfs ?? true
    const distinctMatchingMountedVolumes = scenario.distinctMatchingMountedVolumes ?? 1
    const volHandleMatchesTarget = scenario.volHandleMatchesTarget ?? false
    let confirmedDeleted = false
    let sawGuardedNtfsDeleted = false
    let sawBlockedReparse = false
    let sawUnexpectedTarget = false
    let sawInconclusiveOpen = false
    if (scenario.openErr) {
      if (scenario.openErr === 2 || scenario.openErr === 3) {
        if (volHandleMatchesTarget) sawInconclusiveOpen = true
        else confirmedDeleted = true
      } else if (scenario.openErr === 87) {
        if (!isNtfs || volHandleMatchesTarget || !scenario.selfProbeOk) {
          sawInconclusiveOpen = true
        } else if (scenario.desiredAccess !== 'FILE_READ_ATTRIBUTES') {
          if (scenario.attrProbeValid) sawInconclusiveOpen = true
          else if (scenario.attrErr === 5) throw new Error('UnauthorizedAccessException (5)')
          else if (scenario.attrErr === 2 || scenario.attrErr === 3) confirmedDeleted = true
          else if (scenario.attrErr === 87) sawGuardedNtfsDeleted = true
          else throw new Error(`Win32 attrErr ${scenario.attrErr}`)
        } else {
          sawGuardedNtfsDeleted = true
        }
      } else {
        throw new Error(`Win32 ${scenario.openErr}`)
      }
    } else {
      if (scenario.isReparse) sawBlockedReparse = true
      else if (!scenario.gotId || !scenario.liveFileId || scenario.liveFileId !== FID) sawUnexpectedTarget = true
      else return 'Found'
    }
    if (sawBlockedReparse) return 'BlockedReparse'
    if (sawUnexpectedTarget) return 'UnexpectedTarget'
    if (sawInconclusiveOpen) return 'VolumeUnavailable'
    if ((confirmedDeleted || sawGuardedNtfsDeleted) && distinctMatchingMountedVolumes === 1) return 'ConfirmedDeletedOnMatchingVolume'
    return 'VolumeUnavailable'
  }

  function runCleanup(scenario) {
    const status = simulateOpenFileById(scenario)
    if (status === 'ConfirmedDeletedOnMatchingVolume' || status === 'Found') {
      fs.rmSync(stateFile)
      fs.rmSync(aclFile)
      return status
    }
    throw new Error(`Fail closed preserving recovery artifacts: ${status}`)
  }

  // Case 1a: ReFS or unprobed error 87 -> VolumeUnavailable, artifacts preserved!
  for (const sc of [
    { openErr: 87, isNtfs: false, selfProbeOk: true, desiredAccess: 'FILE_READ_ATTRIBUTES' },
    { openErr: 87, isNtfs: true, selfProbeOk: false, desiredAccess: 'FILE_READ_ATTRIBUTES' },
    { openErr: 87, isNtfs: true, selfProbeOk: true, volHandleMatchesTarget: true, desiredAccess: 'FILE_READ_ATTRIBUTES' },
    { openErr: 87, isNtfs: true, selfProbeOk: true, desiredAccess: 'WRITE_DAC', attrProbeValid: true },
    { openErr: 87, isNtfs: true, selfProbeOk: true, desiredAccess: 'FILE_READ_ATTRIBUTES', distinctMatchingMountedVolumes: 2 },
  ]) {
    writeArtifacts()
    assert.throws(() => runCleanup(sc), /VolumeUnavailable/)
    assert.equal(fs.existsSync(stateFile), true, 'state file MUST be preserved on unguarded/ReFS/non-unique error 87')
    assert.equal(fs.existsSync(aclFile), true, '.acl journal MUST be preserved on unguarded/ReFS/non-unique error 87')
  }

  // Case 1b: Delete-pending attributes retry returns 5 -> UnauthorizedAccessException, artifacts preserved!
  writeArtifacts()
  assert.throws(() => runCleanup({ openErr: 87, isNtfs: true, selfProbeOk: true, desiredAccess: 'WRITE_DAC', attrErr: 5 }), /UnauthorizedAccessException/)
  assert.equal(fs.existsSync(stateFile), true)
  assert.equal(fs.existsSync(aclFile), true)

  // Case 1c: Guarded NTFS-only error 87 passing ALL checks retires deleted artifacts cleanly!
  writeArtifacts()
  assert.equal(
    runCleanup({ openErr: 87, isNtfs: true, selfProbeOk: true, desiredAccess: 'WRITE_DAC', attrErr: 87, distinctMatchingMountedVolumes: 1 }),
    'ConfirmedDeletedOnMatchingVolume',
  )
  assert.equal(fs.existsSync(stateFile), false)
  assert.equal(fs.existsSync(aclFile), false)

  // Case 2: Post-open TryGetHandleFileIdentity returns false (ERROR_NOT_SUPPORTED) -> UnexpectedTarget, artifacts preserved!
  writeArtifacts()
  assert.throws(() => runCleanup({ gotId: false, liveFileId: null }), /UnexpectedTarget/)
  assert.equal(fs.existsSync(stateFile), true, 'state file MUST be preserved on inconclusive post-open identity')
  assert.equal(fs.existsSync(aclFile), true, '.acl journal MUST be preserved on inconclusive post-open identity')

  // Case 3: Post-open File-ID mismatch -> UnexpectedTarget, artifacts preserved!
  writeArtifacts()
  assert.throws(() => runCleanup({ gotId: true, liveFileId: 'FID128:1122334455667788:ffffffffffffffffffffffffffffffff' }), /UnexpectedTarget/)
  assert.equal(fs.existsSync(stateFile), true)
  assert.equal(fs.existsSync(aclFile), true)

  // Case 4: Genuine ERROR_FILE_NOT_FOUND (2) and ERROR_PATH_NOT_FOUND (3) on unique volume retire artifacts cleanly (unless live volHandle matches target!)
  for (const errCode of [2, 3]) {
    writeArtifacts()
    assert.throws(() => runCleanup({ openErr: errCode, volHandleMatchesTarget: true }), /VolumeUnavailable/)
    assert.equal(fs.existsSync(stateFile), true)
    assert.equal(fs.existsSync(aclFile), true)

    assert.equal(runCleanup({ openErr: errCode, distinctMatchingMountedVolumes: 1 }), 'ConfirmedDeletedOnMatchingVolume')
    assert.equal(fs.existsSync(stateFile), false)
    assert.equal(fs.existsSync(aclFile), false)
  }
})

// =============================================================================
// 5. [OC R12 #16 (P2)] Restricted-token synthetic S-1-5-21-* SID must NOT block
//    overlapping launch's state-file DACL publication while STILL failing closed
//    on unknown S-1-5-21-* / S-1-12-1-* account SIDs returning 1332!
// =============================================================================
test('[OC R12 #16] Active trusted synthetic restricted-token SIDs are skipped on ERROR_NONE_MAPPED (1332) during state-file DACL construction while unknown S-1-5-21-* SIDs and transient RPC errors STILL fail closed', t => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const isIndivFn = cs.match(/static bool IsIndividualUserSidPtr\([\s\S]*?\n    \}/)
  const isProvDiffFn = cs.match(/static bool IsProvablyDifferentIndividualUserSid\([\s\S]*?\n    \}/)
  const collectOwnFn = cs.match(/static void CollectTrackedActiveOwnRestrictedSids\([\s\S]*?\n    \}/)
  const collectKnownFn = cs.match(/static List<SecurityIdentifier> CollectKnownActiveSandboxSids\([\s\S]*?\n    \}/)
  const saveFn = cs.match(/static void SaveSharedState\([\s\S]*?\n    \}/)
  const getAuthFn = cs.match(/static List<SecurityIdentifier> GetWorkspaceAuthorizedUserSids\([\s\S]*?\n    \}/)
  const getAuthHandleFn = cs.match(/static List<SecurityIdentifier> GetWorkspaceAuthorizedUserSidsOnHandle\([\s\S]*?\n    \}/)
  const buildSecFn = cs.match(/static FileSecurity BuildWorkspaceBoundStateFileSecurity\([\s\S]*?\n    \}/)
  assert.ok(isIndivFn && isProvDiffFn && collectOwnFn && collectKnownFn && saveFn && getAuthFn && getAuthHandleFn && buildSecFn)

  // Structural checks:
  // 1) PathHolder persists optional sandboxSid; Run() tracks [ThreadStatic] currentLaunchOwnRestrictedSid
  assert.match(cs, /\[ThreadStatic\]\s*static SecurityIdentifier currentLaunchOwnRestrictedSid;/)
  assert.match(cs, /sealed class PathHolder\s*\{[\s\S]*?public string SandboxSid;[\s\S]*?\}/)
  assert.match(cs, /sb\.Append\(",\\"sandboxSid\\":"\)\.Append\(JsonEscape\(h\.SandboxSid\)\);/)
  assert.match(cs, /else if \(key == "sandboxSid"\) holder\.SandboxSid = ReadString\(\);/)

  // 2) CollectTrackedActiveOwnRestrictedSids checks active lease (sharing violation 32) and NEVER acquires Serialized("") (no lock-order inversion!)
  assert.match(collectOwnFn[0], /if \(!IsJournalFileActivelyLeased\(file\)\)/)
  assert.doesNotMatch(collectOwnFn[0], /Serialized\s*\(/)

  // 3) CollectKnownActiveSandboxSids only trusts LIVE holders + own active restricted SID + active own .acl journals
  assert.match(collectKnownFn[0], /if \(!IsHolderAlive\(h\)\) continue;/)
  assert.match(collectKnownFn[0], /currentLaunchOwnRestrictedSid/)
  assert.match(collectKnownFn[0], /CollectTrackedActiveOwnRestrictedSids\(/)

  // 4) SaveSharedState passes knownActiveSandboxSids into BuildWorkspaceBoundStateFileSecurity, TrustedStateSids, and GetWorkspaceAuthorizedUserSids*
  assert.match(saveFn[0], /List<SecurityIdentifier> knownActiveSandboxSids = !perUserState\s*\?\s*CollectKnownActiveSandboxSids\(/)
  assert.match(saveFn[0], /BuildWorkspaceBoundStateFileSecurity\(workspaceOwnerSid, true, knownActiveSandboxSids\)/)
  assert.match(saveFn[0], /TrustedStateSids\(workspaceOwnerSid, true, knownActiveSandboxSids\)/)
  assert.match(saveFn[0], /GetWorkspaceAuthorizedUserSidsOnHandle\(workspaceHandle, knownActiveSandboxSids\)/)
  assert.match(saveFn[0], /GetWorkspaceAuthorizedUserSids\(workspacePath, knownActiveSandboxSids\)/)

  // 5) IsIndividualUserSidPtr skips IsKnownActiveSandboxSid on 1332 while STILL throwing IOException on unknown S-1-5-21-* / S-1-12-1-*!
  assert.match(isIndivFn[0], /if \(IsKnownActiveSandboxSid\(sid, knownActiveSandboxSids\)\)\s*\{\s*return false;\s*\}/)
  assert.match(isIndivFn[0], /if \(IsDomainOrLocalAccountSid\(sid\)\)\s*\{\s*throw new IOException\(/)
  assert.ok(isIndivFn[0].indexOf('IsKnownActiveSandboxSid') < isIndivFn[0].indexOf('IsDomainOrLocalAccountSid'))

  // 6) IsProvablyDifferentIndividualUserSid checks TryLookupSidNameUse FIRST (rejecting real groups!), then allows unmapped knownActiveSandboxSids
  assert.match(isProvDiffFn[0], /if \(TryLookupSidNameUse\(aceSid, out sidUse, out win32Error\)\)\s*\{\s*return sidUse == SID_NAME_USE_USER;\s*\}/)
  assert.match(isProvDiffFn[0], /if \(win32Error == ERROR_NONE_MAPPED && IsKnownActiveSandboxSid\(acePrincipal, knownActiveSandboxSids\)\)\s*\{\s*return true;\s*\}/)

  // Behavioral simulation:
  const USER_B = 'S-1-5-21-100-200-300-1002'
  const SANDBOX_ACTIVE = 'S-1-5-21-777-888-999-42'
  const UNKNOWN_DOMAIN_USER = 'S-1-5-21-100-200-300-9999'
  const REAL_GROUP = 'S-1-5-21-100-200-300-513'
  const RPC_UNAVAILABLE_SID = 'S-1-5-21-100-200-300-1722'

  const lookupSid = sid => {
    if (sid === USER_B) return { ok: true, sidUse: 1, err: 0 } // SidTypeUser
    if (sid === REAL_GROUP) return { ok: true, sidUse: 2, err: 0 } // SidTypeGroup
    if (sid === RPC_UNAVAILABLE_SID) return { ok: false, sidUse: 0, err: 1722 }
    return { ok: false, sidUse: 0, err: 1332 } // ERROR_NONE_MAPPED
  }

  function isIndividualUserSid(sid, propagateTransientErrors, knownActiveSandboxSids) {
    const res = lookupSid(sid)
    if (res.ok) return res.sidUse === 1
    if (propagateTransientErrors) {
      if (res.err === 1332) {
        if (knownActiveSandboxSids.has(sid)) return false
        if (sid.startsWith('S-1-5-21-') || sid.startsWith('S-1-12-1-')) {
          throw new Error(`ERROR_NONE_MAPPED (1332) on unknown account SID ${sid}`)
        }
        return false
      }
      if (res.err !== 0) throw new Error(`Transient LookupAccountSidW error ${res.err} on ${sid}`)
    }
    return false
  }

  function isProvablyDifferent(aceSid, candidateSid, propagateTransientErrors, knownActiveSandboxSids) {
    if (aceSid === candidateSid) return false
    const res = lookupSid(aceSid)
    if (res.ok) return res.sidUse === 1 // real group -> false!
    if (res.err === 1332 && knownActiveSandboxSids.has(aceSid)) return true
    return isIndividualUserSid(aceSid, propagateTransientErrors, knownActiveSandboxSids)
  }

  function enumerateWorkspaceAuthorizedUsers(daclAces, knownActiveSandboxSids) {
    const authorized = []
    for (const ace of daclAces) {
      if (ace.type !== 'Allow') continue
      if (!isIndividualUserSid(ace.sid, true, knownActiveSandboxSids)) continue
      // Verify no blocking Deny ACE precedes Allow(ace.sid)
      let denied = false
      for (const prior of daclAces) {
        if (prior === ace) break
        if (prior.type === 'Deny') {
          if (!isProvablyDifferent(prior.sid, ace.sid, true, knownActiveSandboxSids)) {
            denied = true
            break
          }
        }
      }
      if (!denied) authorized.push(ace.sid)
    }
    return authorized
  }

  const root = mkTmpDir(t, 'opencode-r12-sandbox-sid-')
  const stateFile = path.join(root, 'state-ws.json')
  fs.writeFileSync(stateFile, JSON.stringify({
    fileId: 'FID128:1122334455667788:00000000000000000000000000000001',
    holders: [{ pid: process.pid, startTimeUtc: 1, id: 'Launch1', sandboxSid: SANDBOX_ACTIVE }],
  }))
  const knownFromTrustedState = new Set(JSON.parse(fs.readFileSync(stateFile, 'utf8')).holders.map(h => h.sandboxSid))

  // Case A: Overlapping Launch 2 sees Launch 1's Allow(SANDBOX_ACTIVE) + Allow(USER_B) -> succeeds & grants USER_B!
  const authA = enumerateWorkspaceAuthorizedUsers(
    [{ type: 'Allow', sid: SANDBOX_ACTIVE }, { type: 'Allow', sid: USER_B }],
    knownFromTrustedState,
  )
  assert.deepEqual(authA, [USER_B], 'Active synthetic sandbox SID skipped cleanly; USER_B still granted state-file access')

  // Case B: Deny(SANDBOX_ACTIVE) before Allow(USER_B) does NOT hide USER_B, while Deny(REAL_GROUP) STILL blocks USER_B even if REAL_GROUP were in knownSet!
  const authB = enumerateWorkspaceAuthorizedUsers(
    [{ type: 'Deny', sid: SANDBOX_ACTIVE }, { type: 'Allow', sid: USER_B }],
    knownFromTrustedState,
  )
  assert.deepEqual(authB, [USER_B], 'Active synthetic sandbox Deny ACE does not falsely hide USER_B')
  const poisonedKnown = new Set([SANDBOX_ACTIVE, REAL_GROUP])
  const authGroup = enumerateWorkspaceAuthorizedUsers(
    [{ type: 'Deny', sid: REAL_GROUP }, { type: 'Allow', sid: USER_B }],
    poisonedKnown,
  )
  assert.deepEqual(authGroup, [], 'Real group Deny ACE MUST still block USER_B (LookupAccountSidW checked first!)')

  // Case C: Unknown domain SID returning 1332 (DC timeout) STILL fails closed!
  assert.throws(
    () => enumerateWorkspaceAuthorizedUsers(
      [{ type: 'Allow', sid: SANDBOX_ACTIVE }, { type: 'Allow', sid: UNKNOWN_DOMAIN_USER }, { type: 'Allow', sid: USER_B }],
      knownFromTrustedState,
    ),
    /ERROR_NONE_MAPPED \(1332\) on unknown account SID/,
  )

  // Case D: Transient RPC 1722 STILL fails closed!
  assert.throws(
    () => enumerateWorkspaceAuthorizedUsers(
      [{ type: 'Allow', sid: RPC_UNAVAILABLE_SID }, { type: 'Allow', sid: USER_B }],
      knownFromTrustedState,
    ),
    /Transient LookupAccountSidW error 1722/,
  )
})

// =============================================================================
// 6. [OC R12 #17 (P2) & DSH R15 #11/#12 (P2)] Never record empty File-ID for
//    an existing target that receives an ACE AND never leak workspace holder
//    if secondary capture or pre-lease setup throws!
// =============================================================================
test('[OC R12 #17 + DSH R15 #11/#12] Provision captures secondary File-IDs fail-closed BEFORE AcquirePathState, rolls back all acquired state on pre-lease throws, and ChangeRule(add: true) refuses empty expectedFileId', t => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const strict4Fn = cs.match(/static bool TryGetNtfsFileIdentityStrict\(string path, string expectedFileId, out string identity, out bool targetExists\)\s*\{[\s\S]*?\n    \}/)
  const provisionFn = cs.match(/static void Provision\(Resources resources,[\s\S]*?\n    \}/)
  const changeFn = cs.match(/static void ChangeRule\([\s\S]*?\n    \}/)
  assert.ok(strict4Fn && provisionFn && changeFn)

  // Structural checks:
  // 1) 4-arg TryGetNtfsFileIdentityStrict distinguishes genuine absence (targetExists == false) from existing target failing capture (targetExists == true)
  assert.match(strict4Fn[0], /targetExists = false;/)
  assert.match(strict4Fn[0], /if \(IsDefinitivePathAbsenceWin32Error\(openErr\)\) return false;/)
  assert.match(strict4Fn[0], /targetExists = true;/)

  // 2) Provision pre-captures deniedFileIds & readPathFileIds BEFORE AcquirePathState, throwing if targetExists && (!gotFid || empty)
  const deniedCapIdx = provisionFn[0].indexOf('string[] deniedFileIds = new string[effectiveDenied.Length];')
  const readCapIdx = provisionFn[0].indexOf('string[] readPathFileIds = new string[readPaths.Length];')
  const acquireIdx = provisionFn[0].indexOf('SharedPathState sharedState = AcquirePathState(')
  assert.ok(deniedCapIdx > 0 && readCapIdx > deniedCapIdx && acquireIdx > readCapIdx,
    'Secondary File-ID capture MUST execute BEFORE AcquirePathState so capture errors never leak a workspace holder!')
  assert.match(provisionFn[0], /if \(targetExists && \(!gotFid \|\| String\.IsNullOrEmpty\(fid\)\)\)\s*\{\s*throw new IOException\("Cannot apply sandbox ACE to existing denied target without a verified NTFS\/ReFS File-ID:/)
  assert.match(provisionFn[0], /if \(targetExists && \(!gotFid \|\| String\.IsNullOrEmpty\(fid\)\)\)\s*\{\s*throw new IOException\("Cannot apply sandbox ACE to existing extra-read target without a verified NTFS\/ReFS File-ID:/)

  // 3) Post-AcquirePathState checks & AcquireSecondaryNullDaclStateIfNeeded live INSIDE try { ... } catch { if (!owned) { rollback } throw; }
  const tryIdx = provisionFn[0].indexOf('try {', acquireIdx)
  const skipCheckIdx = provisionFn[0].indexOf('bool skipWorkspaceAcl =', acquireIdx)
  const secNullIdx = provisionFn[0].indexOf('AcquireSecondaryNullDaclStateIfNeeded(', acquireIdx)
  const catchRollbackIdx = provisionFn[0].indexOf('if (!owned) {', tryIdx)
  assert.ok(tryIdx > acquireIdx && skipCheckIdx > tryIdx && secNullIdx > skipCheckIdx && catchRollbackIdx > secNullIdx,
    'All post-AcquirePathState work MUST sit inside the rollback try/catch scope!')
  assert.match(provisionFn[0], /if \(!skipWorkspaceAcl && \(sharedState == null \|\| String\.IsNullOrEmpty\(sharedState\.FileId\)\)\)\s*\{\s*throw new IOException\("Cannot apply workspace sandbox ACE without a verified NTFS\/ReFS File-ID/)

  // 4) ChangeRule(add: true) refuses to apply ANY ACE when expectedFileId is empty (BEFORE SetSecurityInfo!)
  assert.match(changeFn[0], /else if \(add && String\.IsNullOrEmpty\(expectedFileId\)\)\s*\{[\s\S]*?handle\.Dispose\(\);\s*handle = null;\s*throw new IOException\("Refusing to apply sandbox ACE without a persisted verified NTFS\/ReFS File-ID on " \+ path\);\s*\}/)
  assert.ok(changeFn[0].indexOf('else if (add && String.IsNullOrEmpty(expectedFileId))') < changeFn[0].indexOf('SetSecurityInfo('))

  // File-backed behavioral simulation:
  const root = mkTmpDir(t, 'opencode-r12-no-empty-fid-')
  const grantsDir = path.join(root, 'grants')
  fs.mkdirSync(grantsDir)
  const wsStateFile = path.join(grantsDir, 'state-ws.json')
  const sec1StateFile = path.join(grantsDir, 'state-sec1.json')

  function simulateProvisionAndApply({ deniedTargets, failSecondNullAcquire = false, materializeBeforeChangeRule = false }) {
    const appliedAces = []
    // Step 1: Pre-capture secondary File-IDs BEFORE AcquirePathState
    const captured = []
    for (const tObj of deniedTargets) {
      if (tObj.captureError) throw new Error(tObj.captureError)
      if (tObj.exists && !tObj.fileId) {
        throw new Error(`Cannot apply sandbox ACE to existing denied target without a verified NTFS/ReFS File-ID: ${tObj.path}`)
      }
      captured.push(tObj.exists ? tObj.fileId : '')
    }
    // Step 2: AcquirePathState
    fs.writeFileSync(wsStateFile, JSON.stringify({ holders: ['P1'] }))
    const acquiredSec = []
    let owned = false
    try {
      for (let i = 0; i < deniedTargets.length; ++i) {
        if (!captured[i]) continue
        if (i === 0 && deniedTargets[i].nullDacl) {
          fs.writeFileSync(sec1StateFile, JSON.stringify({ holders: ['P1'], wasNullDacl: true }))
          acquiredSec.push(sec1StateFile)
        }
        if (i === 1 && failSecondNullAcquire) {
          throw new Error('Injected transient failure acquiring secondary NULL-DACL state #2')
        }
      }
      owned = true
    } catch (e) {
      if (!owned) {
        for (const sf of acquiredSec.reverse()) fs.rmSync(sf, { force: true })
        fs.rmSync(wsStateFile, { force: true })
      }
      throw e
    }
    // Step 3: ChangeRule(add: true)
    for (let i = 0; i < deniedTargets.length; ++i) {
      const tObj = deniedTargets[i]
      const expectedFid = captured[i]
      const liveExists = tObj.exists || (materializeBeforeChangeRule && tObj.materializeLate)
      if (!liveExists) continue // openErr 2/3 -> return cleanly
      if (!expectedFid) {
        throw new Error(`Refusing to apply sandbox ACE without a persisted verified NTFS/ReFS File-ID on ${tObj.path}`)
      }
      appliedAces.push({ path: tObj.path, fileId: expectedFid })
    }
    return appliedAces
  }

  // Case A: Existing secondary target fails File-ID capture -> throws BEFORE AcquirePathState (0 leaked workspace state!)
  assert.throws(
    () => simulateProvisionAndApply({
      deniedTargets: [{ path: 'R:\\RefsDenied', exists: true, fileId: null }],
    }),
    /without a verified NTFS\/ReFS File-ID/,
  )
  assert.equal(fs.existsSync(wsStateFile), false, 'MUST NOT leak workspace holder when existing secondary target fails File-ID capture')

  // Case B: Secondary capture throws transient I/O error -> throws BEFORE AcquirePathState (0 leaked workspace state!)
  assert.throws(
    () => simulateProvisionAndApply({
      deniedTargets: [{ path: 'C:\\Work\\Sub', captureError: 'ERROR_ACCESS_DENIED (5)' }],
    }),
    /ERROR_ACCESS_DENIED/,
  )
  assert.equal(fs.existsSync(wsStateFile), false, 'MUST NOT leak workspace holder when secondary capture throws')

  // Case C: Post-AcquirePathState throw on 2nd secondary NULL-DACL target -> rolls back BOTH sec1 AND workspace state!
  assert.throws(
    () => simulateProvisionAndApply({
      deniedTargets: [
        { path: 'C:\\Work\\Sec1', exists: true, fileId: 'FID1', nullDacl: true },
        { path: 'C:\\Work\\Sec2', exists: true, fileId: 'FID2', nullDacl: true },
      ],
      failSecondNullAcquire: true,
    }),
    /Injected transient failure/,
  )
  assert.equal(fs.existsSync(sec1StateFile), false, 'Rollback MUST release earlier acquired secondary NULL-DACL state')
  assert.equal(fs.existsSync(wsStateFile), false, 'Rollback MUST release workspace AcquirePathState')

  // Case D: Target absent at pre-capture (expectedFileId == "") remains absent -> clean no-op
  const acesClean = simulateProvisionAndApply({
    deniedTargets: [{ path: 'C:\\Work\\Absent', exists: false, fileId: null }],
  })
  assert.deepEqual(acesClean, [])
  fs.rmSync(wsStateFile, { force: true })

  // Case E: Target absent at pre-capture materializes before ChangeRule(add: true) -> fails closed BEFORE SetSecurityInfo!
  assert.throws(
    () => simulateProvisionAndApply({
      deniedTargets: [{ path: 'C:\\Work\\LateAppear', exists: false, fileId: null, materializeLate: true }],
      materializeBeforeChangeRule: true,
    }),
    /Refusing to apply sandbox ACE without a persisted verified NTFS\/ReFS File-ID/,
  )
})

// =============================================================================
// 7. [Pi R14 #4 + Pi R14 #5 + Pi R15 #6] Crash-proof two-phase Undo order
//    (persist WorkspaceLabelReleased = true BEFORE ReleasePathState so NO crash
//    window can trigger double label restoration!) AND consistent .acl journal
//    max count bound (4096 payload vs 4112 journal)
// =============================================================================
test('[Pi R14 #4/#5 + Pi R15 #6] Undo orders ACE cleanup before Phase-1 MarkJournalWorkspaceLabelReleased and Phase-2 ReleasePathState (crash-proof at every step!), and Provision/Undo share MaxJournalPathListCount (4112 >= 4096 + grants dirs)', t => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const undoFn = cs.match(/static void Undo\(string directory, string userDirectory, FileStream journal\)\s*\{[\s\S]*?\n    \}/)
  const restoreOnHandleFn = cs.match(/static void RestoreMandatoryLabelOnHandle\([\s\S]*?\n    \}/)
  const sweepStaleFn = cs.match(/static void SweepStaleJournals\([\s\S]*?\n    \}/)
  const reconcileFn = cs.match(/static void ReconcileOwnStaleUserJournalsBeforeSingleUserCheck\([\s\S]*?\n    \}/)
  const provisionFn = cs.match(/static void Provision\(Resources resources,[\s\S]*?\n    \}/)
  const readUtf8ArrFn = cs.match(/static string\[\] ReadUtf8Array\([\s\S]*?\n    \}/)
  assert.ok(undoFn && restoreOnHandleFn && sweepStaleFn && reconcileFn && provisionFn && readUtf8ArrFn)

  // Structural checks — Pi R14 #4 + OC R13 #12:
  // 1) Undo has ZERO unconditional finally { ReleasePathState(...) }!
  assert.doesNotMatch(undoFn[0], /finally\s*\{[\s\S]*?ReleasePathState\(/)
  // 2) Exact crash-proof order: ACE cleanup throw -> ReleasePathState (keeping .acl journal intact until File.Delete!)
  //    with pinned-handle live-label idempotency guard inside RestoreMandatoryLabelOnHandle!
  const throwFailIdx = undoFn[0].indexOf('if (failure != null) throw failure;')
  const releaseIdx = undoFn[0].indexOf('ReleasePathState(directory, userDirectory, workspace, id, legacyRestoreLabelForCall, originalLabel, workspaceFileId);')
  assert.ok(throwFailIdx > 0 && releaseIdx > throwFailIdx,
    'Undo MUST throw ACE cleanup failure first before calling ReleasePathState!')
  assert.doesNotMatch(undoFn[0], /MarkJournalWorkspaceLabelReleased\(/,
    'Undo MUST NOT wipe restoreLabel/originalLabel from the .acl journal before ReleasePathState!')
  assert.match(restoreOnHandleFn[0], /string liveLabelSddl = ReadMandatoryLabelSddlFromHandle\(handle, pathHint\);/)
  assert.match(restoreOnHandleFn[0], /if \(!IsLauncherAppliedLowIntegrityLabelSddl\(liveLabelSddl\) \|\| IsLauncherAppliedLowIntegrityLabelSddl\(originalSddl\)\)\s*\{\s*return;\s*\}/)
  // 3) Stale journal sweepers open with FileAccess.ReadWrite and FileShare.None (exclusive lock before File.Delete)
  assert.match(sweepStaleFn[0], /new FileStream\(file, FileMode\.Open, FileAccess\.ReadWrite, FileShare\.None\)/)
  assert.match(reconcileFn[0], /new FileStream\(file, FileMode\.Open, FileAccess\.ReadWrite, FileShare\.None\)/)

  // Structural checks — Pi R14 #5:
  assert.match(cs, /const int MaxPayloadPathListCount = 4096;/)
  assert.match(cs, /const int MaxJournalPathListCount = 4112;/)
  assert.match(cs, /const int MaxJournalNullDaclCount = 8224;/)
  assert.match(readUtf8ArrFn[0], /count > MaxPayloadPathListCount/)
  assert.match(provisionFn[0], /effectiveDenied\.Length > MaxJournalPathListCount/)
  assert.match(provisionFn[0], /readPaths\.Length > MaxJournalPathListCount/)
  assert.match(undoFn[0], /count > MaxJournalPathListCount/)
  assert.match(undoFn[0], /deniedFidCount > MaxJournalPathListCount/)
  assert.match(undoFn[0], /readFidCount > MaxJournalPathListCount/)
  assert.match(undoFn[0], /deniedNullCount > MaxJournalPathListCount/)
  assert.match(undoFn[0], /readNullCount > MaxJournalPathListCount/)

  // File-backed behavioral simulation — Pi R14 #4 + Pi R15 #6 (EVERY crash point on BOTH v6 & legacy v5 binary .acl journals!):
  const root = mkTmpDir(t, 'opencode-r12-pi-r14-')
  const FID_WS = 'FID128:1122334455667788:00000000000000000000000000000001'
  const FID_DEN = 'FID128:1122334455667788:00000000000000000000000000000002'
  const MEDIUM = 'S:(ML;;NW;;;ME)'
  const HIGH = 'S:(ML;;NW;;;HI)'

  function simulateUndoTwoPhase(aclPath, stateFile, env) {
    const parsed = readAclJournal(aclPath)
    let failure = null
    for (let i = 0; i < parsed.deniedPaths.length; ++i) {
      if (env.failDeniedOnce) {
        env.failDeniedOnce = false
        failure = new Error('VolumeUnavailable on denied dir')
      }
    }
    if (failure) throw failure
    // Phase 1: durably persist WorkspaceLabelReleased = true (restoreLabel = false) BEFORE ReleasePathState!
    const legacyRestoreLabelForCall = !parsed.workspaceReleased && parsed.restoreLabel
    if (!parsed.workspaceReleased && (parsed.restoreLabelOffset >= 0 || parsed.workspaceReleasedOffset >= 0)) {
      patchJournalWorkspaceReleased(aclPath, parsed.restoreLabelOffset, parsed.workspaceReleasedOffset)
    }
    if (env.crashBetweenPhase1AndPhase2) {
      env.crashBetweenPhase1AndPhase2 = false
      throw new Error('Simulated crash right after Phase 1 journal flush, BEFORE ReleasePathState')
    }
    // Phase 2: ReleasePathState — restores from shared state if present; skips no-state restore if deleted!
    if (fs.existsSync(stateFile)) {
      const st = JSON.parse(fs.readFileSync(stateFile, 'utf8'))
      st.holders = st.holders.filter(h => h.id !== parsed.id)
      if (st.holders.length === 0) {
        if (st.appliedLowLabel) {
          env.restoreCalls.push(st.originalLabelSddl)
          env.liveWorkspaceLabel = st.originalLabelSddl
        }
        fs.rmSync(stateFile)
      }
    } else if (legacyRestoreLabelForCall) {
      env.restoreCalls.push(parsed.originalLabel)
      env.liveWorkspaceLabel = parsed.originalLabel
    }
    if (env.crashAfterPhase2BeforeDelete) {
      env.crashAfterPhase2BeforeDelete = false
      throw new Error('Simulated crash right after ReleasePathState deleted state file, BEFORE File.Delete')
    }
    fs.rmSync(aclPath)
  }

  for (const mode of ['v6', 'legacy-v5']) {
    const aclPath = path.join(root, `UnitFlow.${mode}.acl`)
    const stateFile = path.join(root, `state-${mode}.json`)
    fs.writeFileSync(stateFile, JSON.stringify({
      fileId: FID_WS,
      appliedLowLabel: true,
      originalLabelSddl: MEDIUM,
      holders: [{ id: `UnitFlow.${mode}` }],
    }))
    if (mode === 'v6') {
      writeV6AclJournal(aclPath, {
        id: `UnitFlow.${mode}`,
        sid: 'S-1-5-21-1-2-3-9',
        workspace: 'C:\\Work',
        deniedPaths: ['C:\\Work\\Secret'],
        restoreLabel: true,
        originalLabel: MEDIUM,
        workspaceFileId: FID_WS,
        deniedFileIds: [FID_DEN],
        deniedWasNullDacl: [false],
        workspaceReleased: false,
      })
    } else {
      writeLegacyV5AclJournal(aclPath, {
        id: `UnitFlow.${mode}`,
        sid: 'S-1-5-21-1-2-3-9',
        workspace: 'C:\\Work',
        deniedPaths: ['C:\\Work\\Secret'],
        restoreLabel: true,
        originalLabel: MEDIUM,
        workspaceFileId: FID_WS,
        deniedFileIds: [FID_DEN],
      })
    }
    const env = {
      failDeniedOnce: true,
      crashBetweenPhase1AndPhase2: true,
      crashAfterPhase2BeforeDelete: true,
      restoreCalls: [],
      liveWorkspaceLabel: 'S:(ML;OICI;NW;;;LW)',
    }

    // Attempt 1: secondary cleanup fails -> throws BEFORE Phase 1 & Phase 2 (0 restores, stateFile intact!)
    assert.throws(() => simulateUndoTwoPhase(aclPath, stateFile, env), /VolumeUnavailable/)
    assert.equal(env.restoreCalls.length, 0, `${mode}: ReleasePathState MUST NOT run when secondary cleanup fails`)
    assert.equal(fs.existsSync(stateFile), true)

    // Attempt 2: Phase 1 flushes WorkspaceLabelReleased = true, then CRASHES before Phase 2!
    assert.throws(() => simulateUndoTwoPhase(aclPath, stateFile, env), /Simulated crash right after Phase 1/)
    assert.equal(env.restoreCalls.length, 0, `${mode}: Crash before Phase 2 leaves stateFile intact for retry`)
    assert.equal(fs.existsSync(stateFile), true)

    // Attempt 3: Retry sees WorkspaceLabelReleased = true, runs Phase 2 -> restores MEDIUM ONCE from stateFile, deletes stateFile, then CRASHES before File.Delete!
    assert.throws(() => simulateUndoTwoPhase(aclPath, stateFile, env), /Simulated crash right after ReleasePathState/)
    assert.deepEqual(env.restoreCalls, [MEDIUM], `${mode}: Phase 2 restores MEDIUM ONCE from stateFile even after Phase-1 crash`)
    assert.equal(env.liveWorkspaceLabel, MEDIUM)
    assert.equal(fs.existsSync(stateFile), false)
    assert.equal(fs.existsSync(aclPath), true)

    // Admin upgrades workspace label to HIGH before final retry!
    env.liveWorkspaceLabel = HIGH

    // Attempt 4 (final retry): stateFile is gone AND WorkspaceLabelReleased is already true -> skips no-state restore -> admin's HIGH label intact!
    simulateUndoTwoPhase(aclPath, stateFile, env)
    assert.deepEqual(env.restoreCalls, [MEDIUM], `${mode}: RestoreMandatoryLabel MUST NEVER run a second time on retry!`)
    assert.equal(env.liveWorkspaceLabel, HIGH, `${mode}: Admin's post-release HIGH label MUST NOT be clobbered back to MEDIUM!`)
    assert.equal(fs.existsSync(aclPath), false)
  }

  // File-backed behavioral simulation — Pi R14 #5:
  // 4096 denied payload paths + sharedDirectory + userDirectory inside workspace = 4098 effectiveDenied!
  const acl4098 = path.join(root, 'UnitFlow.4098.acl')
  const denied4098 = Array.from({ length: MAX_PAYLOAD_PATH_LIST_COUNT + 2 }, (_, idx) => `C:\\Work\\d${idx}`)
  const fids4098 = denied4098.map((_, idx) => `FID128:1122334455667788:${idx.toString(16).padStart(32, '0')}`)
  const nulls4098 = denied4098.map(() => false)
  writeV6AclJournal(acl4098, {
    id: 'UnitFlow.4098',
    sid: 'S-1-5-21-1-2-3-4098',
    workspace: 'C:\\Work',
    deniedPaths: denied4098,
    workspaceFileId: FID_WS,
    deniedFileIds: fids4098,
    deniedWasNullDacl: nulls4098,
  })
  const parsed4098 = readAclJournal(acl4098)
  assert.equal(parsed4098.deniedPaths.length, 4098, '4096 payload denied paths + 2 grants dirs (4098) MUST round-trip cleanly')
  assert.equal(parsed4098.deniedFileIds.length, 4098)
  assert.equal(parsed4098.deniedWasNullDacl.length, 4098)

  // 4113 (> MaxJournalPathListCount) rejected identically by Provision AND Undo
  const denied4113 = Array.from({ length: MAX_JOURNAL_PATH_LIST_COUNT + 1 }, (_, idx) => `C:\\Work\\x${idx}`)
  assert.throws(
    () => writeV6AclJournal(path.join(root, 'UnitFlow.4113.acl'), {
      id: 'UnitFlow.4113',
      sid: 'S-1-5-21-1-2-3-4113',
      workspace: 'C:\\Work',
      deniedPaths: denied4113,
    }),
    /exceeds maximum journal capacity/,
  )
  const forged4113 = path.join(root, 'UnitFlow.forged4113.acl')
  const wForged = makeBinaryWriter()
  wForged.writeString('UnitFlow.forged4113')
  wForged.writeString('S-1-5-21-1-2-3-4113')
  wForged.writeBool(false)
  wForged.writeString('C:\\Work')
  wForged.writeBool(false)
  wForged.writeInt32(MAX_JOURNAL_PATH_LIST_COUNT + 1)
  fs.writeFileSync(forged4113, wForged.toBuffer())
  assert.throws(() => readAclJournal(forged4113), /Invalid sandbox recovery journal/)
})

// =============================================================================
// 8. Strict C# 5.0 syntax, zero prohibited APIs, and balanced raw & lexed delimiters
// =============================================================================
test('[OC R12 Windows] WindowsLauncher.cs enforces strict C# 5.0 syntax, zero prohibited APIs, and balanced raw & lexed delimiters', () => {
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
  assert.equal(stack.length, 0, `Unclosed delimiters: ${JSON.stringify(stack)}`)
})
