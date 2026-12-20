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

// =============================================================================
// 1. [OC R11 #2 (P1)] Unreadable Windows peer directory (Directory.Exists
//    returning false on ERROR_ACCESS_DENIED) MUST NOT cause false 0-holder
//    restoration — remove ALL Directory.Exists pre-filters on peer grant dirs!
// =============================================================================
test('[OC R11 #2] Peer grant directory discovery and probing have zero Directory.Exists pre-filters and fail closed on ERROR_ACCESS_DENIED / transient I/O', t => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) Structural checks: ZERO Directory.Exists across CollectStateDirectories, AcquirePathState,
  //    ReleasePathState, IsSharedStateNullDacl, SweepOrphanSharedStates, TryGetVerifiedAdminSharedGrantsDir,
  //    TryEnsureAdminSharedGrantsDir, TryGetExistingUserGrantsDir!
  const fns = [
    ['CollectStateDirectories', /static List<string> CollectStateDirectories\([\s\S]*?\n    \}/],
    ['AcquirePathState', /static SharedPathState AcquirePathState\([\s\S]*?\n    \}/],
    ['ReleasePathState', /static void ReleasePathState\([\s\S]*?\n    \}/],
    ['IsSharedStateNullDacl', /static bool IsSharedStateNullDacl\([\s\S]*?\n    \}/],
    ['SweepOrphanSharedStates', /static void SweepOrphanSharedStates\([\s\S]*?\n    \}/],
    ['TryGetVerifiedAdminSharedGrantsDir', /static string TryGetVerifiedAdminSharedGrantsDir\(\)\s*\{[\s\S]*?\n    \}/],
    ['TryEnsureAdminSharedGrantsDir', /static string TryEnsureAdminSharedGrantsDir\(\)\s*\{[\s\S]*?\n    \}/],
    ['TryGetExistingUserGrantsDir', /static string TryGetExistingUserGrantsDir\(\)\s*\{[\s\S]*?\n    \}/],
  ]
  for (const [name, rx] of fns) {
    const m = cs.match(rx)
    assert.ok(m, `${name} must exist`)
    assert.doesNotMatch(m[0], /\bDirectory\.Exists\s*\(/, `${name} must NEVER pre-filter peer grant directories with Directory.Exists`)
  }

  // 2) TryProbeExistingDirectoryPinned uses pinned CreateFileW, returns false ONLY on 2/3,
  //    and propagates 5 (UnauthorizedAccessException) / other Win32 errors (IOException)!
  const probeFn = cs.match(/static bool TryProbeExistingDirectoryPinned\(string dir, out bool isReparseOrNonDir\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(probeFn, 'TryProbeExistingDirectoryPinned must exist')
  assert.match(probeFn[0], /FILE_FLAG_BACKUP_SEMANTICS \| FILE_FLAG_OPEN_REPARSE_POINT/)
  assert.match(probeFn[0], /if \(openErr == 2 \|\| openErr == 3\) return false;/)
  assert.match(probeFn[0], /if \(openErr == 5\)\s*throw new UnauthorizedAccessException/)
  assert.match(probeFn[0], /throw new IOException\("Transient failure inspecting sandbox grants directory "/)

  // 3) SweepOrphanSharedStates tracks peerDiscoveryUnreadable -> peerUnreadable = true and aborts before restoration/deletion!
  const sweepFn = cs.match(/static void SweepOrphanSharedStates\([\s\S]*?\n    \}/)
  assert.ok(sweepFn)
  assert.match(sweepFn[0], /bool peerDiscoveryUnreadable = false;/)
  assert.match(sweepFn[0], /bool peerUnreadable = peerDiscoveryUnreadable;/)
  assert.match(sweepFn[0], /catch \(UnauthorizedAccessException\) \{ peerUnreadable = true; continue; \}/)
  assert.match(sweepFn[0], /catch \(IOException\) \{ peerUnreadable = true; continue; \}/)
  assert.match(sweepFn[0], /if \(peerUnreadable\)\s*\{\s*return;\s*\}/)

  // 4) File-backed & fault-injected simulation reproducing OC R11 #2:
  //    Primary dir has dead holder (0 live), peer dir holds live holder #2,
  //    and peer dir transiently returns ERROR_ACCESS_DENIED (5) (for which .NET Directory.Exists returns false!).
  const root = mkTmpDir(t, 'opencode-r11-2-peer-eacces-')
  const primaryDir = path.join(root, 'user-grants')
  const peerDir = path.join(root, 'admin-grants')
  fs.mkdirSync(primaryDir, { recursive: true })
  fs.mkdirSync(peerDir, { recursive: true })

  const FID = 'FID:1122aabb:00000001:00000033'
  const hash = sha256(FID)
  const MEDIUM = 'S:(ML;;NW;;;ME)'
  const LOW = 'S:(ML;OICI;NW;;;LW)'
  const primaryFile = path.join(primaryDir, `state-${hash}.json`)
  const peerFile = path.join(peerDir, `state-${hash}.json`)

  fs.writeFileSync(primaryFile, JSON.stringify({
    canonicalPath: 'C:\\Users\\Alice\\Work',
    fileId: FID,
    originalLabelSddl: MEDIUM,
    appliedLowLabel: true,
    holders: [{ pid: 99911, id: 'UnitFlow.Dead1' }],
  }))
  fs.writeFileSync(peerFile, JSON.stringify({
    canonicalPath: 'C:\\Users\\Alice\\Work',
    fileId: FID,
    originalLabelSddl: MEDIUM,
    appliedLowLabel: true,
    holders: [{ pid: process.pid, id: 'UnitFlow.LivePeer2' }],
  }))

  class AccessDeniedErr extends Error {}
  class FileNotFoundErr extends Error {}
  class PathNotFoundErr extends Error {}
  class TransientIOErr extends Error {}

  function openPinnedState(filePath, dirFaultMap) {
    const dir = path.dirname(filePath)
    const fault = dirFaultMap.get(dir) ?? 0
    if (fault === 2) throw new FileNotFoundErr('ERROR_FILE_NOT_FOUND (2)')
    if (fault === 3) throw new PathNotFoundErr('ERROR_PATH_NOT_FOUND (3)')
    if (fault === 5) throw new AccessDeniedErr('ERROR_ACCESS_DENIED (5)')
    if (fault !== 0) throw new TransientIOErr(`Win32 ${fault}`)
    if (!fs.existsSync(filePath)) throw new FileNotFoundErr('ERROR_FILE_NOT_FOUND (2)')
    return JSON.parse(fs.readFileSync(filePath, 'utf8'))
  }

  function simSweep(dirFaultMap, labelBox) {
    const state = openPinnedState(primaryFile, dirFaultMap)
    const liveSelf = state.holders.filter(h => h.pid === process.pid)
    let peerUnreadable = false
    const peerHolders = []
    try {
      // NEVER pre-filter peerDir with Directory.Exists! Always open directly via CreateFileW:
      const pState = openPinnedState(peerFile, dirFaultMap)
      for (const h of pState.holders) {
        if (h.pid === process.pid) peerHolders.push(h)
      }
    } catch (e) {
      if (e instanceof FileNotFoundErr || e instanceof PathNotFoundErr) {
        // genuinely absent
      } else {
        peerUnreadable = true
      }
    }
    if (peerUnreadable) return 'aborted-peer-unreadable'
    if (liveSelf.length + peerHolders.length === 0) {
      labelBox.label = state.originalLabelSddl
      fs.unlinkSync(primaryFile)
      return 'restored'
    }
    return 'live-holder-preserved'
  }

  function simRelease(dirFaultMap, labelBox) {
    const loaded = []
    for (const f of [primaryFile, peerFile]) {
      try {
        loaded.push({ file: f, state: openPinnedState(f, dirFaultMap) })
      } catch (e) {
        if (e instanceof FileNotFoundErr || e instanceof PathNotFoundErr) continue
        throw e // propagate ERROR_ACCESS_DENIED / IOException fail-closed!
      }
    }
    const live = loaded.flatMap(e => e.state.holders.filter(h => h.pid === process.pid))
    if (live.length === 0) {
      labelBox.label = MEDIUM
      for (const e of loaded) fs.unlinkSync(e.file)
      return 'restored'
    }
    return 'live-holder-preserved'
  }

  const labelBox = { label: LOW }
  // Peer dir returns ERROR_ACCESS_DENIED (5) or transient IO (1117):
  // Sweep MUST abort fail-closed and Release MUST throw — NEVER falsely restoring Medium!
  for (const errCode of [5, 32, 1117]) {
    const faults = new Map([[peerDir, errCode]])
    assert.equal(simSweep(faults, labelBox), 'aborted-peer-unreadable')
    assert.equal(labelBox.label, LOW, `Win32 ${errCode} on peer dir MUST NOT prematurely restore Medium during sweep`)
    assert.equal(fs.existsSync(primaryFile), true)
    assert.throws(() => simRelease(faults, labelBox), errCode === 5 ? AccessDeniedErr : TransientIOErr)
    assert.equal(labelBox.label, LOW, `Win32 ${errCode} on peer dir MUST NOT prematurely restore Medium during release`)
  }

  // When peer dir is readable -> live peer holder is discovered and Low integrity is preserved!
  assert.equal(simSweep(new Map(), labelBox), 'live-holder-preserved')
  assert.equal(labelBox.label, LOW)

  // ONLY when peer dir returns definitive ERROR_PATH_NOT_FOUND (3) (absent) does 0-holder restoration proceed!
  assert.equal(simSweep(new Map([[peerDir, 3]]), labelBox), 'restored')
  assert.equal(labelBox.label, MEDIUM)
  assert.equal(fs.existsSync(primaryFile), false)
})

// =============================================================================
// 2. [OC R11 #3 (P1)] ReleasePathState derives pathHash directly from already-
//    verified File-ID via ComputeStateHashFromFileId — NEVER calling non-strict
//    ComputePathStateHash a second time!
// =============================================================================
test('[OC R11 #3] ComputeStateHashFromFileId derives File-ID hash directly without re-querying filesystem or silently falling back to pathname hash', t => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) Structural checks: ComputeStateHashFromFileId exists and normalizes "FID:" prefix cleanly
  const fidHashFn = cs.match(/static string ComputeStateHashFromFileId\(string fileId\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(fidHashFn, 'ComputeStateHashFromFileId(string fileId) must exist')
  assert.match(fidHashFn[0], /fileId\.StartsWith\("FID:", StringComparison\.Ordinal\)/)
  assert.match(fidHashFn[0], /Sha256Hex\(fileId\)/)
  assert.match(fidHashFn[0], /Sha256Hex\("FID:" \+ fileId\)/)

  // 2) ReleasePathState, AcquirePathState, IsSharedStateNullDacl, SweepOrphanSharedStates,
  //    SetLowIntegrityLabel NEVER call non-strict ComputePathStateHash after obtaining a File-ID!
  for (const [name, rx] of [
    ['ReleasePathState', /static void ReleasePathState\([\s\S]*?\n    \}/],
    ['AcquirePathState', /static SharedPathState AcquirePathState\([\s\S]*?\n    \}/],
    ['IsSharedStateNullDacl', /static bool IsSharedStateNullDacl\([\s\S]*?\n    \}/],
    ['SweepOrphanSharedStates', /static void SweepOrphanSharedStates\([\s\S]*?\n    \}/],
    ['SetLowIntegrityLabel', /static void SetLowIntegrityLabel\([\s\S]*?\n    \}/],
  ]) {
    const fn = cs.match(rx)
    assert.ok(fn, `${name} must exist`)
    assert.match(fn[0], /ComputeStateHashFromFileId\(/, `${name} must derive File-ID hash via ComputeStateHashFromFileId`)
    assert.doesNotMatch(fn[0], /ComputePathStateHash\(/, `${name} must NEVER call non-strict ComputePathStateHash a second time`)
  }

  // 3) Deterministic counterexample simulation reproducing OC R11 #3:
  const stateDir = mkTmpDir(t, 'opencode-r11-3-fid-hash-')
  const wsPath = 'C:\\Users\\Alice\\Repo'
  const FID = 'FID:abcd1234:00000001:00000042'
  const MEDIUM = 'S:(ML;;NW;;;ME)'
  const LOW = 'S:(ML;OICI;NW;;;LW)'

  const computeStateHashFromFileId = fileId =>
    sha256(fileId.startsWith('FID:') ? fileId : `FID:${fileId}`)

  // Verify exact parity with primary File-ID hash format for BOTH prefixed and raw inputs!
  assert.equal(computeStateHashFromFileId(FID), sha256(FID))
  assert.equal(computeStateHashFromFileId('abcd1234:00000001:00000042'), sha256(FID))

  const fidFile = path.join(stateDir, `state-${computeStateHashFromFileId(FID)}.json`)
  fs.writeFileSync(fidFile, JSON.stringify({
    canonicalPath: wsPath,
    fileId: FID,
    originalLabelSddl: MEDIUM,
    appliedLowLabel: true,
    holders: [{ pid: 99999, id: 'UnitFlow.H1' }],
  }))

  // Simulate filesystem where Call #1 (TryGetNtfsFileIdentityStrict) succeeds returning FID,
  // while Call #2 (buggy second ComputePathStateHash) transiently returns false!
  let queryCount = 0
  function flakyTryGetFid() {
    queryCount++
    return queryCount === 1 ? FID : null
  }

  // Contrast buggy second-lookup vs fixed ComputeStateHashFromFileId:
  queryCount = 0
  const strictFid1 = flakyTryGetFid()
  assert.equal(strictFid1, FID)
  const buggySecondHash = sha256(flakyTryGetFid() ?? wsPath.toUpperCase())
  assert.notEqual(buggySecondHash, computeStateHashFromFileId(FID), 'Buggy second query fell back to pathname hash and missed FID record!')

  queryCount = 0
  const strictFid2 = flakyTryGetFid()
  assert.equal(strictFid2, FID)
  const fixedHash = computeStateHashFromFileId(strictFid2)
  assert.equal(queryCount, 1, 'Fixed ReleasePathState must NOT perform a second File-ID filesystem query')
  assert.equal(fixedHash, computeStateHashFromFileId(FID))
  const loaded = JSON.parse(fs.readFileSync(path.join(stateDir, `state-${fixedHash}.json`), 'utf8'))
  assert.equal(loaded.originalLabelSddl, MEDIUM)
  let label = LOW
  label = loaded.originalLabelSddl
  fs.unlinkSync(fidFile)
  assert.equal(label, MEDIUM)
  assert.equal(fs.existsSync(fidFile), false)
})

// =============================================================================
// 3. [OC R11 #4 (P1)] Multi-account workspace rename (OldName -> NewName)
//    validates workspace owner AND User B's ACE directly on live pinned
//    workspaceHandle via WorkspaceAuthorizesUserSidOnHandle!
// =============================================================================
test('[OC R11 #4] WorkspaceAuthorizesUserSidOnHandle validates owner and User B ACE directly on OpenFileById-resolved workspaceHandle in ReleasePathState and SweepOrphanSharedStates', t => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) Structural checks: WorkspaceAuthorizesUserSidOnHandle reads OWNER + DACL directly from workspaceHandle via GetSecurityInfo
  const onHandleFn = cs.match(/static bool WorkspaceAuthorizesUserSidOnHandle\(SafeFileHandle workspaceHandle, SecurityIdentifier candidateSid(?:, bool propagateTransientErrors = false)?(?:, List<SecurityIdentifier> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(onHandleFn, 'WorkspaceAuthorizesUserSidOnHandle must exist')
  const hb = onHandleFn[0]
  assert.match(hb, /GetFileInformationByHandle\(workspaceHandle, out info\)/)
  assert.match(hb, /\(info\.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT\) != 0/)
  assert.match(hb, /GetSecurityInfo\(workspaceHandle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION \| DACL_SECURITY_INFORMATION/)
  assert.match(hb, /if \(daclPtr == IntPtr\.Zero\) return false;/)
  assert.match(hb, /header\.AceType == ACCESS_DENIED_ACE_TYPE/)
  assert.match(hb, /IsProvablyDifferentIndividualUserSid\(aceSid, acePrincipal, candidateSid, propagateTransientErrors(?:, knownActiveSandboxSids)?\)/)

  // 2) VerifyTrustedSharedStateFileAndGetAuthorizedWriters uses WorkspaceAuthorizesUserSidOnHandle when workspaceHandle is provided
  const verifyFn = cs.match(/static List<SecurityIdentifier> VerifyTrustedSharedStateFileAndGetAuthorizedWriters\([\s\S]*?\n    \}/)
  assert.ok(verifyFn)
  assert.match(verifyFn[0], /SafeFileHandle workspaceHandle = null/)
  assert.match(verifyFn[0], /WorkspaceAuthorizesUserSidOnHandle\(workspaceHandle, fileOwner\)/)
  assert.match(verifyFn[0], /WorkspaceAuthorizesUserSidOnHandle\(workspaceHandle, acePrincipal\)/)

  // 3) ReleasePathState & SweepOrphanSharedStates & LoadSharedState resolve pinned handle via OpenFileById
  //    and NEVER pass null for workspacePath when FileId resolves!
  const relFn = cs.match(/static void ReleasePathState\([\s\S]*?\n    \}/)
  const sweepFn = cs.match(/static void SweepOrphanSharedStates\([\s\S]*?\n    \}/)
  const loadFn = cs.match(/static SharedPathState LoadSharedState\(string file, SecurityIdentifier workspaceOwnerSid, string workspacePath, SafeFileHandle workspaceHandle = null\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(relFn && sweepFn && loadFn)
  assert.match(relFn[0], /TryOpenPinnedHandleByNtfsFileId\(\s*workspace, expectedWorkspaceFileId, READ_CONTROL \| FILE_READ_ATTRIBUTES,\s*out resolvedWorkspaceHandle, out byIdStatus\)/)
  assert.match(relFn[0], /LoadSharedState\(stateFile, workspaceOwner, validationWorkspacePath, resolvedWorkspaceHandle\)/)
  assert.doesNotMatch(sweepFn[0], /VerifyTrustedSharedStateFile\([^,]+,\s*renamedOwner,\s*null\)/, 'SweepOrphanSharedStates must NEVER pass null instead of pinned workspaceHandle')
  assert.match(sweepFn[0], /VerifyTrustedSharedStateFile\(statePath, resolvedOwner, liveFinalPath, activeHandle\)/)
  assert.match(loadFn[0], /TryResolvePinnedWorkspaceHandle\(\s*orphanState\.CanonicalPath, orphanState\.FileId, READ_CONTROL \| FILE_READ_ATTRIBUTES,\s*out resolvedWorkspaceHandle, out byIdStatus\)/)
  assert.match(loadFn[0], /VerifyTrustedSharedStateFileAndGetAuthorizedWriters\(\s*handle, resolvedWorkspaceOwner, resolvedWorkspacePath, out postOwnerSid, out postInfo, perUserState, resolvedWorkspaceHandle\)/)

  // 4) Deterministic multi-account rename simulation reproducing OC R11 #4:
  //    Owner A creates machine-wide state file granting workspace-authorized B access.
  //    Workspace OldName -> NewName (OldName missing!). Both ReleasePathState and SweepOrphanSharedStates
  //    validate A (owner) + B's ACE directly on OpenFileById handle to NewName, restoring Medium on NewName,
  //    while unauthorized User C's ACE is STILL rejected fail-closed!
  const stateDir = mkTmpDir(t, 'opencode-r11-4-multiaccount-rename-')
  const SYSTEM = 'S-1-5-18'
  const ADMINS = 'S-1-5-32-544'
  const USER_A = 'S-1-5-21-1000-2000-3000-1001'
  const USER_B = 'S-1-5-21-1000-2000-3000-1002'
  const USER_C = 'S-1-5-21-1000-2000-3000-1003'
  const FID = 'FID:cafe0001:00000001:00000042'
  const OLD_PATH = 'C:\\Users\\Alice\\OldName'
  const NEW_PATH = 'C:\\Users\\Alice\\NewName'
  const MEDIUM = 'S:(ML;;NW;;;ME)'
  const LOW = 'S:(ML;OICI;NW;;;LW)'

  // Live NTFS volume: OldName is GONE, NewName has FID with Owner=A and DACL authorizing B (NOT C!)
  const newDirObj = {
    fileId: FID,
    path: NEW_PATH,
    reparse: false,
    owner: USER_A,
    authorizedUsers: new Set([USER_A, USER_B]),
    label: LOW,
  }
  const volumeById = new Map([[FID, newDirObj]])
  const fsByPath = new Map([[NEW_PATH, newDirObj]]) // OLD_PATH does NOT exist!

  function openWorkspaceHandleById(expectedFid) {
    const obj = volumeById.get(expectedFid)
    if (!obj) return { status: 'ConfirmedDeletedOnMatchingVolume', handle: null }
    return { status: 'Found', handle: obj }
  }

  function workspaceAuthorizesOnHandle(wsHandle, sid) {
    return Boolean(wsHandle && !wsHandle.reparse && wsHandle.authorizedUsers.has(sid))
  }

  function verifyStateFileAgainstHandle(stateMeta, currentUser, wsHandle) {
    const wsOwner = wsHandle ? wsHandle.owner : null
    const trusted = new Set([SYSTEM, ADMINS, currentUser, ...(wsOwner ? [wsOwner] : [])])
    if (!trusted.has(stateMeta.owner)) {
      if (!workspaceAuthorizesOnHandle(wsHandle, stateMeta.owner)) {
        throw new Error(`Untrusted state file owner: ${stateMeta.owner}`)
      }
      trusted.add(stateMeta.owner)
    }
    for (const writer of stateMeta.writers) {
      if (!trusted.has(writer)) {
        if (!workspaceAuthorizesOnHandle(wsHandle, writer)) {
          throw new Error(`Untrusted state file writer ACE: ${writer}`)
        }
        trusted.add(writer)
      }
    }
    return true
  }

  const stateFile = path.join(stateDir, `state-${sha256(FID)}.json`)
  const stateMeta = {
    owner: USER_A,
    writers: [SYSTEM, ADMINS, USER_A, USER_B],
  }
  fs.writeFileSync(stateFile, JSON.stringify({
    canonicalPath: OLD_PATH,
    fileId: FID,
    originalLabelSddl: MEDIUM,
    appliedLowLabel: true,
    holders: [{ pid: 99901, id: 'UnitFlow.DeadA' }],
  }))

  // Old buggy path-only check fails because OLD_PATH is gone:
  assert.equal(fsByPath.has(OLD_PATH), false)
  assert.throws(() => verifyStateFileAgainstHandle(stateMeta, USER_A, fsByPath.get(OLD_PATH) ?? null), /Untrusted state file writer ACE/)

  // Fixed handle-pinned OpenFileById resolution validates B's ACE directly on NewName handle for BOTH A and B!
  const { status, handle } = openWorkspaceHandleById(FID)
  assert.equal(status, 'Found')
  assert.equal(verifyStateFileAgainstHandle(stateMeta, USER_A, handle), true, 'Owner A release/sweep must accept User B ACE via pinned NewName handle')
  assert.equal(verifyStateFileAgainstHandle(stateMeta, USER_B, handle), true, 'User B release/sweep must accept Owner A + User B ACE via pinned NewName handle')

  // Unauthorized User C ACE MUST still be rejected even with live NewName handle!
  assert.throws(
    () => verifyStateFileAgainstHandle({ owner: USER_A, writers: [SYSTEM, ADMINS, USER_A, USER_C] }, USER_A, handle),
    /Untrusted state file writer ACE/,
  )

  // Restoration applies directly onto NewName handle and deletes state file!
  const parsed = JSON.parse(fs.readFileSync(stateFile, 'utf8'))
  handle.label = parsed.originalLabelSddl
  fs.unlinkSync(stateFile)
  assert.equal(newDirObj.label, MEDIUM)
  assert.equal(fs.existsSync(stateFile), false)
})

// =============================================================================
// 4. [OC R11 #9 (P2) + Pi R12 #3] Undo + ChangeRule remove invocation-specific
//    workspace ACE on a same-volume renamed directory via OpenFileById!
// =============================================================================
test('[OC R11 #9 + Pi R12 #3] Undo unconditionally calls ChangeRule(!add) with expectedFileId and ChangeRule falls back to OpenFileById across missing/replaced/reparse/denied old paths', t => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) Structural checks in Undo & ChangeRule
  const undoFn = cs.match(/static void Undo\([\s\S]*?\n    \}/)
  const changeFn = cs.match(/static void ChangeRule\([\s\S]*?\n    \}/)
  assert.ok(undoFn && changeFn)

  assert.doesNotMatch(undoFn[0], /if \(!skipWorkspaceAcl && workspaceIdentityMatches\)/, 'Undo must NEVER skip workspace ChangeRule on renamed workspace')
  assert.match(undoFn[0], /if \(!skipWorkspaceAcl\)\s*\{[\s\S]*?ChangeRule\(workspace, sid, readOnly \? FileSystemRights\.ReadAndExecute : FileSystemRights\.Modify, AccessControlType\.Allow, false, workspaceWasNullDacl, workspaceFileId\);/)

  const cb = changeFn[0]
  assert.match(cb, /string pathHash = !String\.IsNullOrEmpty\(expectedFileId\)\s*\?\s*ComputeStateHashFromFileId\(expectedFileId\)\s*:\s*ComputePathStateHash\(path\);/)
  assert.match(cb, /if \(!add && !String\.IsNullOrEmpty\(expectedFileId\)\)/)
  assert.match(cb, /TryOpenPinnedHandleByNtfsFileId\(\s*path, expectedFileId, READ_CONTROL \| WRITE_DAC \| FILE_READ_ATTRIBUTES,\s*out pinnedHandle, out byIdStatus\)/)
  assert.match(cb, /else if \(byIdStatus == ByIdOpenStatus\.ConfirmedDeletedOnMatchingVolume\)\s*\{\s*return;\s*\}/)
  assert.match(cb, /if \(directOpenError != null\) throw directOpenError;\s*throw new IOException\("Target NTFS volume unavailable removing invocation-specific sandbox ACE/)

  // 2) File-backed .acl journal simulation covering ALL rename/fault scenarios
  const journalDir = mkTmpDir(t, 'opencode-r11-9-acl-rename-')
  const FID_ORIG = 'FID:deed1234:00000001:00000055'
  const FID_REPL = 'FID:deed1234:00000001:00000099'
  const INVOCATION_SID = 'S-1-5-21-999-888-777-666'
  const OLD_PATH = 'C:\\Users\\Alice\\OldName'
  const NEW_PATH = 'C:\\Users\\Alice\\NewName'

  function runUndoWorkspaceAce({ pathMap, volMounted, byIdMap, byIdErr = 0, journalFile }) {
    const j = JSON.parse(fs.readFileSync(journalFile, 'utf8'))
    const removeAce = () => {
      const entry = pathMap.get(j.workspace)
      let target = null
      let directErr = null
      if (!entry) {
        // missing (2/3) -> fallback
      } else if (entry.openErr === 5) {
        directErr = new Error('ERROR_ACCESS_DENIED (5)')
      } else if (entry.reparse || entry.fileId !== j.workspaceFileId) {
        // reparse or File-ID mismatch -> fallback without touching replacement/junction!
      } else {
        target = entry
      }
      if (!target) {
        if (!volMounted) {
          throw directErr ?? new Error('VolumeUnavailable')
        }
        if (byIdErr === 5) throw new Error('OpenFileById ERROR_ACCESS_DENIED (5)')
        const orig = byIdMap.get(j.workspaceFileId)
        if (!orig) return 'confirmed-deleted'
        target = orig
      }
      target.aces.delete(j.sid)
      return 'removed'
    }
    const outcome = removeAce()
    fs.unlinkSync(journalFile)
    return outcome
  }

  // Case A: Same-volume rename OldName -> NewName (OldName missing) -> ACE removed from NewName, journal retired!
  const jA = path.join(journalDir, 'a.acl')
  fs.writeFileSync(jA, JSON.stringify({ workspace: OLD_PATH, workspaceFileId: FID_ORIG, sid: INVOCATION_SID }))
  const newDirA = { fileId: FID_ORIG, aces: new Set(['USER_A', INVOCATION_SID]) }
  assert.equal(runUndoWorkspaceAce({ pathMap: new Map([[NEW_PATH, newDirA]]), volMounted: true, byIdMap: new Map([[FID_ORIG, newDirA]]), journalFile: jA }), 'removed')
  assert.equal(newDirA.aces.has(INVOCATION_SID), false, 'Invocation ACE MUST be removed from renamed NewName')
  assert.equal(newDirA.aces.has('USER_A'), true, 'Unrelated ACEs MUST be preserved')
  assert.equal(fs.existsSync(jA), false)

  // Case B: OldName replaced by unrelated directory (FID_REPL) OR junction OR access-denied dir ->
  //         replacement untouched, NewName ACE removed!
  for (const oldStub of [
    { fileId: FID_REPL, aces: new Set(['USER_A', INVOCATION_SID]) },
    { reparse: true, fileId: FID_REPL, aces: new Set(['USER_A', INVOCATION_SID]) },
    { openErr: 5, fileId: FID_REPL, aces: new Set(['USER_A', INVOCATION_SID]) },
  ]) {
    const jB = path.join(journalDir, `b-${Math.random().toString(16).slice(2)}.acl`)
    fs.writeFileSync(jB, JSON.stringify({ workspace: OLD_PATH, workspaceFileId: FID_ORIG, sid: INVOCATION_SID }))
    const newDirB = { fileId: FID_ORIG, aces: new Set(['USER_A', INVOCATION_SID]) }
    assert.equal(
      runUndoWorkspaceAce({
        pathMap: new Map([[OLD_PATH, oldStub], [NEW_PATH, newDirB]]),
        volMounted: true,
        byIdMap: new Map([[FID_ORIG, newDirB]]),
        journalFile: jB,
      }),
      'removed',
    )
    assert.equal(newDirB.aces.has(INVOCATION_SID), false, 'NewName invocation ACE MUST be removed')
    assert.equal(oldStub.aces.has(INVOCATION_SID), true, 'Unrelated replacement/junction at OldName MUST NOT be touched')
  }

  // Case C: VolumeUnavailable OR OpenFileById ERROR_ACCESS_DENIED (5) -> throws fail-closed & PRESERVES .acl journal!
  for (const [volMounted, byIdErr] of [[false, 0], [true, 5]]) {
    const jFail = path.join(journalDir, `fail-${volMounted}-${byIdErr}.acl`)
    fs.writeFileSync(jFail, JSON.stringify({ workspace: OLD_PATH, workspaceFileId: FID_ORIG, sid: INVOCATION_SID }))
    const newDirFail = { fileId: FID_ORIG, aces: new Set(['USER_A', INVOCATION_SID]) }
    assert.throws(() => runUndoWorkspaceAce({
      pathMap: new Map(),
      volMounted,
      byIdMap: new Map([[FID_ORIG, newDirFail]]),
      byIdErr,
      journalFile: jFail,
    }))
    assert.equal(fs.existsSync(jFail), true, '.acl journal MUST be preserved when volume unavailable or access denied')
    assert.equal(newDirFail.aces.has(INVOCATION_SID), true)
  }

  // Case D: ConfirmedDeletedOnMatchingVolume -> returns cleanly & deletes .acl journal!
  const jDel = path.join(journalDir, 'deleted.acl')
  fs.writeFileSync(jDel, JSON.stringify({ workspace: OLD_PATH, workspaceFileId: FID_ORIG, sid: INVOCATION_SID }))
  assert.equal(runUndoWorkspaceAce({ pathMap: new Map(), volMounted: true, byIdMap: new Map(), journalFile: jDel }), 'confirmed-deleted')
  assert.equal(fs.existsSync(jDel), false)
})

// =============================================================================
// 5. [OC R11 #10 (P2)] Transient LookupAccountSidW error fails closed
//    (IOException) instead of silently omitting authorized User B from state DACL
// =============================================================================
test('[OC R11 #10] TryLookupSidNameUse distinguishes definitive ERROR_NONE_MAPPED (1332) from transient Win32 errors and fails closed in GetWorkspaceAuthorizedUserSids / SaveSharedState', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) Structural checks
  assert.match(cs, /const int ERROR_INSUFFICIENT_BUFFER = 122;/)
  assert.match(cs, /const int ERROR_NONE_MAPPED = 1332;/)

  const lookup3 = cs.match(/static bool TryLookupSidNameUse\(IntPtr sidPtr, out int sidUse, out int win32Error\)\s*\{[\s\S]*?\n    \}/)
  const lookup2 = cs.match(/static bool TryLookupSidNameUse\(IntPtr sidPtr, out int sidUse\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(lookup3 && lookup2, 'Both 3-arg and 2-arg TryLookupSidNameUse overloads must exist')
  assert.match(lookup3[0], /if \(err == ERROR_NONE_MAPPED\)\s*\{\s*win32Error = err;\s*return false;\s*\}/)
  assert.match(lookup3[0], /if \(err != ERROR_INSUFFICIENT_BUFFER\)\s*\{\s*win32Error = err != 0 \? err : 1;\s*return false;\s*\}/)
  assert.match(lookup3[0], /int err2 = Marshal\.GetLastWin32Error\(\);\s*win32Error = err2 != 0 \? err2 : 1;\s*return false;/)
  assert.match(lookup2[0], /if \(win32Error == 0 \|\| win32Error == ERROR_NONE_MAPPED\) return false;/)
  assert.match(lookup2[0], /throw new IOException\(\s*"Transient LookupAccountSidW failure classifying SID: "/)

  // AppContainer/capability SIDs (S-1-15-*) short-circuit cleanly before LookupAccountSidW
  const indPtrFn = cs.match(/static bool IsIndividualUserSidPtr\(IntPtr sidPtr(?:, bool propagateTransientErrors = false)?(?:, List<SecurityIdentifier> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  const indFn = cs.match(/static bool IsIndividualUserSid\(SecurityIdentifier sid(?:, bool propagateTransientErrors = false)?(?:, List<SecurityIdentifier> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(indPtrFn && indFn)
  assert.match(indPtrFn[0], /sid\.Value\.StartsWith\("S-1-15-", StringComparison\.OrdinalIgnoreCase\)/)
  assert.match(indFn[0], /sid\.Value\.StartsWith\("S-1-15-", StringComparison\.OrdinalIgnoreCase\)/)

  // 2) Deterministic counterexample simulation reproducing OC R11 #10
  const ERROR_NONE_MAPPED = 1332
  const SID_TYPE_USER = 1
  const SID_TYPE_GROUP = 2

  class TransientLookupIOErr extends Error {}

  function lookupSidStrict(sid, lookupMock) {
    if (sid.startsWith('S-1-15-')) return { ok: false, sidUse: 0 }
    const res = lookupMock(sid)
    if (res.ok) return { ok: true, sidUse: res.sidUse }
    if (res.win32Error === ERROR_NONE_MAPPED) return { ok: false, sidUse: 0 }
    throw new TransientLookupIOErr(`Transient LookupAccountSidW Win32 error ${res.win32Error} for ${sid}`)
  }

  function enumerateWorkspaceAuthorizedUsers(daclSids, lookupMock) {
    const authorized = []
    for (const sid of daclSids) {
      const r = lookupSidStrict(sid, lookupMock)
      if (r.ok && r.sidUse === SID_TYPE_USER) {
        authorized.push(sid)
      }
    }
    return authorized
  }

  const USER_B = 'S-1-5-21-1000-2000-3000-1002'
  const GROUP_DEVS = 'S-1-5-21-1000-2000-3000-513'
  const DELETED_SID = 'S-1-5-21-1000-2000-3000-9999'
  const CAP_SID = 'S-1-15-3-1024-1-2-3-4-5-6'

  // Healthy lookup: includes USER_B, skips GROUP_DEVS, skips DELETED_SID (1332), skips CAP_SID (S-1-15-*)
  const healthy = enumerateWorkspaceAuthorizedUsers([GROUP_DEVS, DELETED_SID, CAP_SID, USER_B], sid => {
    if (sid === USER_B) return { ok: true, sidUse: SID_TYPE_USER }
    if (sid === GROUP_DEVS) return { ok: true, sidUse: SID_TYPE_GROUP }
    if (sid === DELETED_SID) return { ok: false, win32Error: ERROR_NONE_MAPPED }
    throw new Error(`Unexpected LookupAccountSidW call for ${sid}`)
  })
  assert.deepEqual(healthy, [USER_B])

  // Transient DC/LSA errors (ERROR_ACCESS_DENIED=5, RPC_S_SERVER_UNAVAILABLE=1722, ERROR_TRUSTED_RELATIONSHIP_FAILURE=1789):
  // MUST throw IOException fail-closed instead of publishing a state file that silently omits USER_B!
  for (const transientErr of [5, 1722, 1789]) {
    let published = false
    assert.throws(() => {
      enumerateWorkspaceAuthorizedUsers([USER_B], () => ({ ok: false, win32Error: transientErr }))
      published = true
    }, TransientLookupIOErr)
    assert.equal(published, false, `Transient Win32 ${transientErr} MUST prevent publishing state file without USER_B`)
  }
})

// =============================================================================
// 6. [OC R11 #11 (P2)] Final release MUST NOT gate File.Delete(stateFile) on
//    File.Exists — call File.Delete directly catching ONLY FileNotFound /
//    DirectoryNotFound and propagating UnauthorizedAccess / IO fail-closed!
// =============================================================================
test('[OC R11 #11] DeleteStateFileDirect removes ALL File.Exists gates before File.Delete on state files and propagates access/IO failures fail-closed', t => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) Structural checks
  const delFn = cs.match(/static void DeleteStateFileDirect\(string stateFile\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(delFn, 'DeleteStateFileDirect must exist')
  assert.doesNotMatch(delFn[0], /File\.Exists/)
  assert.match(delFn[0], /File\.Delete\(stateFile\);/)
  assert.match(delFn[0], /catch \(FileNotFoundException\)/)
  assert.match(delFn[0], /catch \(DirectoryNotFoundException\)/)
  assert.doesNotMatch(delFn[0], /catch \(UnauthorizedAccessException\)|catch \(IOException\)/, 'DeleteStateFileDirect MUST propagate UnauthorizedAccessException and IOException')

  for (const [name, rx] of [
    ['AcquirePathState', /static SharedPathState AcquirePathState\([\s\S]*?\n    \}/],
    ['ReleasePathState', /static void ReleasePathState\([\s\S]*?\n    \}/],
    ['SweepOrphanSharedStates', /static void SweepOrphanSharedStates\([\s\S]*?\n    \}/],
    ['SaveSharedState', /static void SaveSharedState\([\s\S]*?\n    \}/],
    ['SaveRollingNtfsStateAndRetireSuperseded', /static void SaveRollingNtfsStateAndRetireSuperseded\([\s\S]*?\n    \}/],
  ]) {
    const fn = cs.match(rx)
    assert.ok(fn)
    assert.doesNotMatch(fn[0], /File\.Exists\s*\([^)]*\)\s*\)?\s*\{?\s*File\.Delete/, `${name} must NEVER gate state-file File.Delete behind File.Exists`)
    assert.match(fn[0], /DeleteStateFileDirect\(|SaveRollingNtfsStateAndRetireSuperseded\(/, `${name} must retire state files via DeleteStateFileDirect`)
  }

  // 2) Deterministic counterexample simulation reproducing OC R11 #11
  const dir = mkTmpDir(t, 'opencode-r11-11-delete-direct-')
  const stateFile = path.join(dir, 'state-completed.json')
  fs.writeFileSync(stateFile, '{"appliedLowLabel":true,"originalLabelSddl":"S:(ML;;NW;;;ME)","holders":[]}')

  class AccessDeniedErr extends Error {}
  class SharingViolationErr extends Error {}
  class FileNotFoundErr extends Error {}
  class DirNotFoundErr extends Error {}

  function deleteStateFileDirect(filePath, faultMode) {
    try {
      if (faultMode === 2) throw new FileNotFoundErr('ERROR_FILE_NOT_FOUND')
      if (faultMode === 3) throw new DirNotFoundErr('ERROR_PATH_NOT_FOUND')
      if (faultMode === 5) throw new AccessDeniedErr('ERROR_ACCESS_DENIED (5)')
      if (faultMode === 32) throw new SharingViolationErr('ERROR_SHARING_VIOLATION (32)')
      fs.unlinkSync(filePath)
    } catch (e) {
      if (e instanceof FileNotFoundErr || e instanceof DirNotFoundErr) return 'already-absent'
      throw e
    }
    return 'deleted'
  }

  // Under ERROR_ACCESS_DENIED (5) or ERROR_SHARING_VIOLATION (32), teardown MUST fail closed
  // (never reporting success while leaving the completed state file on disk for replay)!
  assert.throws(() => deleteStateFileDirect(stateFile, 5), AccessDeniedErr)
  assert.equal(fs.existsSync(stateFile), true)
  assert.throws(() => deleteStateFileDirect(stateFile, 32), SharingViolationErr)
  assert.equal(fs.existsSync(stateFile), true)

  // Genuine absence (2/3) returns cleanly
  assert.equal(deleteStateFileDirect(stateFile, 2), 'already-absent')
  assert.equal(deleteStateFileDirect(stateFile, 3), 'already-absent')

  // Healthy delete removes state file cleanly
  assert.equal(deleteStateFileDirect(stateFile, 0), 'deleted')
  assert.equal(fs.existsSync(stateFile), false)
})

// =============================================================================
// 7. [Pi R12 #1 (P1)] Read BOTH NTFS File-ID AND original Mandatory Integrity
//    Label from ONE SINGLE pinned non-reparse handle (GetMandatoryLabelSddlPinned)
// =============================================================================
test('[Pi R12 #1] GetMandatoryLabelSddlPinned reads File-ID and Mandatory Integrity Label from ONE single pinned handle and rejects mid-acquisition directory swaps', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) Structural checks
  const pinnedLabelFn = cs.match(/static string GetMandatoryLabelSddlPinned\(string path, string expectedFileId, out string verifiedFileId\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(pinnedLabelFn, 'GetMandatoryLabelSddlPinned must exist')
  const pb = pinnedLabelFn[0]
  assert.doesNotMatch(pb, /Directory\.Exists|File\.Exists|GetNamedSecurityInfoW/)
  assert.match(pb, /CreateFileW\(\s*path,\s*READ_CONTROL \| FILE_READ_ATTRIBUTES,[\s\S]*?FILE_FLAG_BACKUP_SEMANTICS \| FILE_FLAG_OPEN_REPARSE_POINT/)
  assert.match(pb, /TryGetHandleFileIdentity\(handle, expectedFileId, true, out liveFileId, out isReparse\)/)
  assert.match(pb, /if \(isReparse\)\s*throw new IOException\("Reparse point in sandbox grant"\);/)
  assert.match(pb, /!String\.Equals\(liveFileId, expectedFileId, StringComparison\.Ordinal\)/)
  assert.match(pb, /GetSecurityInfo\(handle, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION/)
  assert.ok(
    pb.indexOf('TryGetHandleFileIdentity(handle, expectedFileId, true, out liveFileId, out isReparse)') < pb.indexOf('GetSecurityInfo(handle, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION'),
    'GetMandatoryLabelSddlPinned MUST verify handle File-ID == expectedFileId BEFORE reading LABEL_SECURITY_INFORMATION on the exact same handle',
  )

  const acqFn = cs.match(/static SharedPathState AcquirePathState\([\s\S]*?\n    \}/)
  assert.ok(acqFn)
  assert.match(acqFn[0], /GetMandatoryLabelSddlPinned\(workspace, pinnedExpectedFileId\)/)
  assert.doesNotMatch(acqFn[0], /GetMandatoryLabelSddl\(/, 'AcquirePathState must use GetMandatoryLabelSddlPinned exclusively')

  // 2) Deterministic TOCTOU directory-swap simulation reproducing Pi R12 #1
  const FID_REAL = 'FID:aaaa0001:00000001:00000010'
  const FID_DECOY = 'FID:aaaa0001:00000001:00000099'
  const MEDIUM = 'S:(ML;;NW;;;ME)'
  const HIGH = 'S:(ML;;NW;;;HI)'

  function readLabelPinned(liveObj, expectedFileId) {
    if (liveObj.reparse) throw new Error('Reparse point in sandbox grant')
    if (expectedFileId && liveObj.fileId !== expectedFileId) {
      throw new Error('Workspace NTFS File-ID mismatch during pinned mandatory label inspection')
    }
    return { fileId: liveObj.fileId, label: liveObj.label }
  }

  // Same pinned object -> returns matching File-ID and original Medium label
  assert.deepEqual(
    readLabelPinned({ fileId: FID_REAL, reparse: false, label: MEDIUM }, FID_REAL),
    { fileId: FID_REAL, label: MEDIUM },
  )
  // Attacker swaps workspace to FID_DECOY (HIGH) or junction between File-ID check and label read -> REJECTED!
  assert.throws(
    () => readLabelPinned({ fileId: FID_DECOY, reparse: false, label: HIGH }, FID_REAL),
    /File-ID mismatch/,
  )
  assert.throws(
    () => readLabelPinned({ fileId: FID_REAL, reparse: true, label: MEDIUM }, FID_REAL),
    /Reparse point/,
  )
})

// =============================================================================
// 8. [Pi R12 #2 (P1)] Volume enumeration (FindFirstVolumeW / FindNextVolumeW /
//    FindVolumeClose / GetVolumeInformationW) + 3-state ByIdOpenStatus across
//    drive-letter reassignment (V:\ -> W:\) and offline volumes!
// =============================================================================
test('[Pi R12 #2] TryOpenPinnedHandleByNtfsFileId enumerates mounted volumes by serial across V->W reassignment and preserves state on VolumeUnavailable', t => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) Structural checks: Win32 volume enumeration P/Invokes + 5-state ByIdOpenStatus enum (incl. BlockedReparse & UnexpectedTarget)
  assert.match(cs, /enum ByIdOpenStatus\s*\{\s*Found,\s*ConfirmedDeletedOnMatchingVolume,\s*VolumeUnavailable,\s*BlockedReparse,(?:\s*UnexpectedTarget,)?\s*\}/)
  assert.match(cs, /static extern IntPtr FindFirstVolumeW\(StringBuilder lpszVolumeName, uint cchBufferLength\);/)
  assert.match(cs, /static extern bool FindNextVolumeW\(IntPtr hFindVolume, StringBuilder lpszVolumeName, uint cchBufferLength\);/)
  assert.match(cs, /static extern bool FindVolumeClose\(IntPtr hFindVolume\);/)
  assert.match(cs, /static extern bool GetVolumeInformationW\(string lpRootPathName/)

  const findVolFn = cs.match(/static List<string> FindMountedVolumesMatchingSerial\(\s*string pathHint,\s*ulong expectedVolSerial,\s*bool extended128,\s*out bool sawUnresolvedCandidateVolume,\s*out Exception enumAccessError\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(findVolFn, 'FindMountedVolumesMatchingSerial must exist')
  assert.match(findVolFn[0], /FindFirstVolumeW\(/)
  assert.match(findVolFn[0], /FindNextVolumeW\(/)
  assert.match(findVolFn[0], /FindVolumeClose\(findHandle\)/)
  assert.match(findVolFn[0], /InspectVolumeExpectedSerial\(/)

  const byIdFn = cs.match(/static bool TryOpenPinnedHandleByNtfsFileId\([\s\S]*?\n    \}/)
  assert.ok(byIdFn)
  assert.match(byIdFn[0], /out SafeFileHandle pinnedHandle,\s*out ByIdOpenStatus status/)
  assert.match(byIdFn[0], /FindMountedVolumesMatchingSerial\(/)
  assert.match(byIdFn[0], /status = ByIdOpenStatus\.Found;/)
  assert.match(byIdFn[0], /status = ByIdOpenStatus\.ConfirmedDeletedOnMatchingVolume;/)
  assert.match(byIdFn[0], /status = ByIdOpenStatus\.BlockedReparse;/)
  assert.match(byIdFn[0], /status = ByIdOpenStatus\.VolumeUnavailable;/)

  // 2) File-backed simulation reproducing Pi R12 #2 (V:\ -> W:\ reassignment, offline V:\, genuine deletion)
  const stateDir = mkTmpDir(t, 'opencode-pi-r12-2-vol-enum-')
  const VOL_SERIAL_V = 0x55aa1234
  const VOL_SERIAL_OTHER = 0x99990001
  const FID_V = 'FID:55aa1234:00000001:00000077'
  const MEDIUM = 'S:(ML;;NW;;;ME)'
  const LOW = 'S:(ML;OICI;NW;;;LW)'

  function tryOpenById(pathHint, expectedFid, mountedVolumes) {
    const [, serialHex] = expectedFid.split(':')
    const expectedSerial = parseInt(serialHex, 16) >>> 0
    // Enumerate mounted volumes matching expectedSerial (even if drive letter changed V:\ -> W:\!)
    const matchingVols = mountedVolumes.filter(v => v.serial === expectedSerial)
    if (matchingVols.length === 0) {
      return { ok: false, status: 'VolumeUnavailable', obj: null }
    }
    for (const v of matchingVols) {
      const obj = v.files.get(expectedFid)
      if (obj) return { ok: true, status: 'Found', obj }
    }
    return { ok: false, status: 'ConfirmedDeletedOnMatchingVolume', obj: null }
  }

  function releaseWithById(stateFile, mountedVolumes) {
    const st = JSON.parse(fs.readFileSync(stateFile, 'utf8'))
    const res = tryOpenById(st.canonicalPath, st.fileId, mountedVolumes)
    if (res.status === 'VolumeUnavailable') {
      throw new Error('VolumeUnavailable: preserving state file for retry')
    }
    if (res.status === 'Found' && st.appliedLowLabel) {
      res.obj.label = st.originalLabelSddl
    }
    // Delete ONLY on ConfirmedDeletedOnMatchingVolume or after successful Found restoration!
    fs.unlinkSync(stateFile)
    return res.status
  }

  const stateFile = path.join(stateDir, `state-${sha256(FID_V)}.json`)
  const writeState = () => fs.writeFileSync(stateFile, JSON.stringify({
    canonicalPath: 'V:\\Project\\Work',
    fileId: FID_V,
    originalLabelSddl: MEDIUM,
    appliedLowLabel: true,
    holders: [],
  }))

  // Case A: Volume V:\ is temporarily dismounted (another disk now uses V:\ with VOL_SERIAL_OTHER) ->
  //         VolumeUnavailable MUST fail closed and preserve stateFile!
  writeState()
  const otherDiskAtV = { drive: 'V:\\', guid: '\\\\?\\Volume{other}\\', serial: VOL_SERIAL_OTHER, files: new Map() }
  assert.throws(() => releaseWithById(stateFile, [otherDiskAtV]), /VolumeUnavailable/)
  assert.equal(fs.existsSync(stateFile), true, 'State file MUST be preserved when target volume is offline')

  // Case B: Original volume is reattached under drive letter W:\ (different letter, SAME VOL_SERIAL_V!) ->
  //         FindFirstVolumeW/FindNextVolumeW finds it, restores MEDIUM on W:\, and deletes stateFile!
  const targetDirOnW = { fileId: FID_V, label: LOW }
  const origDiskAtW = { drive: 'W:\\', guid: '\\\\?\\Volume{orig}\\', serial: VOL_SERIAL_V, files: new Map([[FID_V, targetDirOnW]]) }
  assert.equal(releaseWithById(stateFile, [otherDiskAtV, origDiskAtW]), 'Found')
  assert.equal(targetDirOnW.label, MEDIUM, 'Renamed/reassigned W:\\ directory MUST be restored to Medium via volume enumeration + OpenFileById')
  assert.equal(fs.existsSync(stateFile), false)

  // Case C: Original volume IS mounted at W:\, and MFT record FID_V was genuinely deleted ->
  //         ConfirmedDeletedOnMatchingVolume retires stateFile cleanly!
  writeState()
  const emptyOrigDiskAtW = { drive: 'W:\\', guid: '\\\\?\\Volume{orig}\\', serial: VOL_SERIAL_V, files: new Map() }
  assert.equal(releaseWithById(stateFile, [emptyOrigDiskAtW]), 'ConfirmedDeletedOnMatchingVolume')
  assert.equal(fs.existsSync(stateFile), false)
})

// =============================================================================
// 9. [Pi R12 #4 (P2)] SweepOrphanSharedStates skips re-querying OldName
//    (which may now be a junction throwing reparse IOException) once OpenFileById
//    resolves state.FileId to the live non-reparse original directory!
// =============================================================================
test('[Pi R12 #4] SweepOrphanSharedStates resolves state.FileId via OpenFileById without crashing on a junction planted at stale state.CanonicalPath', t => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) Structural checks: SweepOrphanSharedStates & RestoreMandatoryLabel & TryResolvePinnedWorkspaceHandle
  //    handle junction-at-OldName cleanly without re-querying stale state.CanonicalPath after OpenFileById succeeds!
  const sweepFn = cs.match(/static void SweepOrphanSharedStates\([\s\S]*?\n    \}/)
  const resolveFn = cs.match(/static bool TryResolvePinnedWorkspaceHandle\([\s\S]*?\n    \}/)
  const restoreFn = cs.match(/static void RestoreMandatoryLabel\(string path, string originalSddl, string expectedFileId(?:, SafeFileHandle liveVolumeHintHandle = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(sweepFn && resolveFn && restoreFn)

  assert.match(resolveFn[0], /if \(isReparse\)\s*\{\s*direct\.Dispose\(\);\s*\}/)
  assert.match(restoreFn[0], /if \(isReparse \|\| !gotFileId \|\| String\.IsNullOrEmpty\(liveFileId\) \|\| !String\.Equals\(liveFileId, expectedFileId, StringComparison\.Ordinal\)\)\s*\{\s*handle\.Dispose\(\);\s*handle = null;\s*\}/)
  assert.match(sweepFn[0], /if \(!String\.IsNullOrEmpty\(peek\.FileId\)\)\s*\{[\s\S]*?TryResolvePinnedWorkspaceHandle\(\s*peek\.CanonicalPath, peek\.FileId, READ_CONTROL \| FILE_READ_ATTRIBUTES/)
  assert.match(sweepFn[0], /if \(!String\.IsNullOrEmpty\(unified\.FileId\)\)\s*\{[\s\S]*?MatchesOrphanStateHash\(pathHash, ComputeStateHashFromFileId\(unified\.FileId\)/)

  // 2) File-backed simulation reproducing Pi R12 #4:
  //    OldName (FID) was renamed to NewName (same FID), AND a junction (reparse point!) was planted at OldName!
  //    SweepOrphanSharedStates MUST NOT throw on OldName junction; it prunes dead holders, validates state
  //    file against NewName handle, restores MEDIUM onto NewName, leaves junction untouched, and deletes stateFile!
  const stateDir = mkTmpDir(t, 'opencode-pi-r12-4-junction-sweep-')
  const FID = 'FID:beee4444:00000001:00000088'
  const OLD_PATH = 'C:\\Users\\Alice\\OldName'
  const NEW_PATH = 'C:\\Users\\Alice\\NewName'
  const MEDIUM = 'S:(ML;;NW;;;ME)'
  const LOW = 'S:(ML;OICI;NW;;;LW)'

  const junctionAtOld = { path: OLD_PATH, reparse: true, label: 'S:(ML;;NW;;;HI)' }
  const liveDirAtNew = { path: NEW_PATH, fileId: FID, reparse: false, owner: 'USER_A', label: LOW }
  const byPath = new Map([[OLD_PATH, junctionAtOld], [NEW_PATH, liveDirAtNew]])
  const byId = new Map([[FID, liveDirAtNew]])

  const stateFile = path.join(stateDir, `state-${sha256(FID)}.json`)
  fs.writeFileSync(stateFile, JSON.stringify({
    canonicalPath: OLD_PATH,
    fileId: FID,
    originalLabelSddl: MEDIUM,
    appliedLowLabel: true,
    holders: [{ pid: 99998, id: 'UnitFlow.DeadOrphan' }],
  }))

  let queriedOldPathAfterById = false
  function simSweepWithJunctionAtOld() {
    const st = JSON.parse(fs.readFileSync(stateFile, 'utf8'))
    // Resolve via direct open (non-throwing on reparse -> fallback to OpenFileById)
    let resolved = null
    const direct = byPath.get(st.canonicalPath)
    if (direct && !direct.reparse && direct.fileId === st.fileId) {
      resolved = direct
    } else {
      const candidate = byId.get(st.fileId)
      if (candidate) {
        if (candidate.reparse) throw new Error('Reparse point in sandbox grant')
        resolved = candidate
      }
    }
    assert.ok(resolved, 'OpenFileById must resolve live non-reparse NewName')
    // Once OpenFileById resolves, NEVER re-query st.canonicalPath (OldName junction)!
    const liveHolders = st.holders.filter(h => h.pid === process.pid)
    if (liveHolders.length === 0 && st.appliedLowLabel) {
      // Restore directly on resolved by-ID handle
      resolved.label = st.originalLabelSddl
    }
    fs.unlinkSync(stateFile)
    return { restoredPath: resolved.path, queriedOldPathAfterById }
  }

  const out = simSweepWithJunctionAtOld()
  assert.equal(out.restoredPath, NEW_PATH)
  assert.equal(out.queriedOldPathAfterById, false)
  assert.equal(liveDirAtNew.label, MEDIUM, 'NewName MUST be restored to Medium despite junction at OldName')
  assert.equal(junctionAtOld.label, 'S:(ML;;NW;;;HI)', 'Junction at OldName MUST remain completely untouched')
  assert.equal(fs.existsSync(stateFile), false, 'Completed orphan state file MUST be deleted')
})

// =============================================================================
// 10. Strict C# 5.0 syntax, zero prohibited APIs, and balanced lexed delimiters
// =============================================================================
test('[OC R11 Windows] WindowsLauncher.cs enforces strict C# 5.0 syntax, zero prohibited APIs, and balanced lexed delimiters', () => {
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
