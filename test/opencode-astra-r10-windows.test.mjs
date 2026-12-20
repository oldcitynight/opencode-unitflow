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
// 1. [OC R10 #4 (P1)] Non-owner Windows user B who creates/replaces machine-wide
//    state file MUST NOT retain implicit WRITE_DAC: enforce Vista+ OWNER RIGHTS
//    (S-1-3-4) <= AUTHORIZED_USER_STATE_FILE_RIGHTS in builder AND Phase-1/2!
// =============================================================================
test('[OC R10 #4] Machine-wide state files strip non-owner implicit WRITE_DAC via OWNER RIGHTS (S-1-3-4) and Phase-1/2 verifiers enforce it strictly', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) OwnerRightsSid (S-1-3-4) & restrictive mask helper exist
  assert.match(cs, /static readonly SecurityIdentifier OwnerRightsSid = new SecurityIdentifier\("S-1-3-4"\);/)
  assert.match(cs, /const uint AUTHORIZED_USER_STATE_FILE_MASK = unchecked\(\(uint\)AUTHORIZED_USER_STATE_FILE_RIGHTS\);/)
  const maskHelper = cs.match(/static bool IsRestrictiveOwnerRightsMask\(uint expandedMask\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(maskHelper, 'IsRestrictiveOwnerRightsMask must exist')
  assert.match(maskHelper[0], /\(expandedMask & \(WRITE_DAC \| WRITE_OWNER\)\) != 0/)
  assert.match(maskHelper[0], /\(expandedMask & ~AUTHORIZED_USER_STATE_FILE_MASK\) != 0/)

  // 2) BuildWorkspaceBoundStateFileSecurity unconditionally adds OwnerRightsSid with
  //    AUTHORIZED_USER_STATE_FILE_RIGHTS while keeping FullControl for SYSTEM, Admins, trustedWorkspaceOwner
  const buildFn = cs.match(/static FileSecurity BuildWorkspaceBoundStateFileSecurity\(SecurityIdentifier workspaceOwnerSid(?:, bool propagateTransientErrors = false)?(?:, List<SecurityIdentifier> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(buildFn, 'BuildWorkspaceBoundStateFileSecurity must exist')
  assert.match(buildFn[0], /fs\.AddAccessRule\(new FileSystemAccessRule\(OwnerRightsSid, AUTHORIZED_USER_STATE_FILE_RIGHTS, AccessControlType\.Allow\)\);/)
  assert.match(buildFn[0], /fs\.AddAccessRule\(new FileSystemAccessRule\(systemSid, FileSystemRights\.FullControl, AccessControlType\.Allow\)\);/)
  assert.match(buildFn[0], /fs\.AddAccessRule\(new FileSystemAccessRule\(adminsSid, FileSystemRights\.FullControl, AccessControlType\.Allow\)\);/)
  assert.match(buildFn[0], /fs\.AddAccessRule\(new FileSystemAccessRule\(trustedWorkspaceOwner, FileSystemRights\.FullControl, AccessControlType\.Allow\)\);/)

  // 3) Phase-1 VerifySharedStateHandlePreliminary accepts restrictive OwnerRightsSid and rejects excessive OwnerRightsSid
  const prelimFn = cs.match(/static SecurityIdentifier VerifySharedStateHandlePreliminary\(SafeFileHandle handle, out ByHandleFileInformation fileInfo\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(prelimFn)
  assert.match(prelimFn[0], /if \(acePrincipal\.Equals\(OwnerRightsSid\)\)/)
  assert.match(prelimFn[0], /if \(!IsRestrictiveOwnerRightsMask\(ownerRightsMask\)\)/)
  assert.match(prelimFn[0], /throw new UntrustedStateFileException\("Shared sandbox state file grants excessive OWNER RIGHTS \(S-1-3-4\) permissions"\);/)

  // 4) Phase-2 VerifyTrustedSharedStateFileAndGetAuthorizedWriters accepts restrictive OwnerRightsSid,
  //    rejects excessive OwnerRightsSid, rejects non-owner WRITE_DAC/WRITE_OWNER, and REQUIRES a
  //    non-inherit-only restrictive OwnerRightsSid ACE when machine-wide file owner is NOT SYSTEM/Admins/trustedWorkspaceOwner!
  const verifyFn = cs.match(/static List<SecurityIdentifier> VerifyTrustedSharedStateFileAndGetAuthorizedWriters\([\s\S]*?\n    \}/)
  assert.ok(verifyFn)
  const vb = verifyFn[0]
  assert.match(vb, /if \(acePrincipal\.Equals\(OwnerRightsSid\)\)/)
  assert.match(vb, /if \(!IsRestrictiveOwnerRightsMask\(expandedMask\)\)/)
  assert.match(vb, /if \(\(header\.AceFlags & INHERIT_ONLY_ACE\) == 0\)\s*\{\s*hasRestrictiveOwnerRightsAce = true;\s*\}/)
  assert.match(vb, /bool ownerIsPrivilegedOrWorkspaceOwner = IsAdminOrSystemSid\(fileOwner\) \|\|\s*\(trustedWorkspaceOwner != null && fileOwner\.Equals\(trustedWorkspaceOwner\)\);/)
  assert.match(vb, /if \(!perUserState && !ownerIsPrivilegedOrWorkspaceOwner && !hasRestrictiveOwnerRightsAce\)/)
  assert.match(vb, /lacks restrictive OWNER RIGHTS \(S-1-3-4\) ACE/)

  // 5) Deterministic Vista+ OWNER RIGHTS effective-access & Phase-1/Phase-2 verifier simulation
  const SYSTEM = 'S-1-5-18'
  const ADMINS = 'S-1-5-32-544'
  const OWNER_RIGHTS = 'S-1-3-4'
  const USER_A = 'S-1-5-21-1000-2000-3000-1001'
  const USER_B = 'S-1-5-21-1000-2000-3000-1002'
  const GROUP_DEVS = 'S-1-5-21-1000-2000-3000-513'

  const READ_CONTROL = 0x00020000
  const WRITE_DAC = 0x00040000
  const WRITE_OWNER = 0x00080000
  const AUTH_RIGHTS = 0x0013019f // Read | Write | Delete | ReadPermissions | Synchronize
  const FULL_CONTROL = 0x001f01ff

  assert.equal(AUTH_RIGHTS & (WRITE_DAC | WRITE_OWNER), 0, 'AUTHORIZED_USER_STATE_FILE_RIGHTS must have zero WRITE_DAC/WRITE_OWNER')

  const isRestrictiveOwnerRights = mask =>
    (mask & (WRITE_DAC | WRITE_OWNER)) === 0 && (mask & ~AUTH_RIGHTS) === 0

  // Windows Vista+ effective access calculation for an object's owner:
  // Without S-1-3-4 ACE, owner implicitly gains READ_CONTROL | WRITE_DAC.
  // With non-inherit-only S-1-3-4 Allow ACE(s), implicit owner rights are REPLACED by S-1-3-4 mask,
  // unioned with any explicit ACEs matching the principal's SID!
  function effectiveRightsForPrincipal({ owner, dacl }, principalSid) {
    let mask = 0
    let hasOwnerRightsAce = false
    let ownerRightsMask = 0
    for (const ace of dacl) {
      if (ace.inheritOnly) continue
      if (ace.sid === OWNER_RIGHTS) {
        hasOwnerRightsAce = true
        ownerRightsMask |= ace.mask
      } else if (ace.sid === principalSid) {
        mask |= ace.mask
      }
    }
    if (principalSid === owner) {
      mask |= hasOwnerRightsAce ? ownerRightsMask : (READ_CONTROL | WRITE_DAC)
    }
    return mask
  }

  function verifyMachineWideState({ owner, dacl, trustedWorkspaceOwner, authorizedUsers }) {
    // Phase 1
    for (const ace of dacl) {
      if (ace.sid === OWNER_RIGHTS) {
        if (!isRestrictiveOwnerRights(ace.mask)) return { ok: false, phase: 1, reason: 'excessive-owner-rights' }
      }
    }
    // Phase 2
    const ownerIsPrivilegedOrWsOwner =
      owner === SYSTEM || owner === ADMINS || (trustedWorkspaceOwner !== null && owner === trustedWorkspaceOwner)
    let hasRestrictiveOwnerRights = false
    for (const ace of dacl) {
      if (ace.sid === OWNER_RIGHTS) {
        if (!isRestrictiveOwnerRights(ace.mask)) return { ok: false, phase: 2, reason: 'excessive-owner-rights' }
        if (!ace.inheritOnly) hasRestrictiveOwnerRights = true
        continue
      }
      const aceIsPrivOrWs =
        ace.sid === SYSTEM || ace.sid === ADMINS || (trustedWorkspaceOwner !== null && ace.sid === trustedWorkspaceOwner)
      if (!aceIsPrivOrWs && (ace.mask & (WRITE_DAC | WRITE_OWNER)) !== 0) {
        return { ok: false, phase: 2, reason: 'non-owner-write-dac' }
      }
      if (!aceIsPrivOrWs && !authorizedUsers.has(ace.sid)) {
        return { ok: false, phase: 2, reason: 'untrusted-writer' }
      }
    }
    if (!ownerIsPrivilegedOrWsOwner && !hasRestrictiveOwnerRights) {
      return { ok: false, phase: 2, reason: 'missing-owner-rights-ace' }
    }
    return { ok: true }
  }

  // Case A: Non-owner User B creates state file using BuildWorkspaceBoundStateFileSecurity(A):
  //         B loses implicit WRITE_DAC while Owner A, SYSTEM, and Admins retain FullControl!
  const bCreatedFile = {
    owner: USER_B,
    dacl: [
      { sid: SYSTEM, mask: FULL_CONTROL, inheritOnly: false },
      { sid: ADMINS, mask: FULL_CONTROL, inheritOnly: false },
      { sid: OWNER_RIGHTS, mask: AUTH_RIGHTS, inheritOnly: false },
      { sid: USER_A, mask: FULL_CONTROL, inheritOnly: false },
      { sid: USER_B, mask: AUTH_RIGHTS, inheritOnly: false },
    ],
  }
  assert.equal(effectiveRightsForPrincipal(bCreatedFile, USER_B) & WRITE_DAC, 0, 'Non-owner creator B MUST have ZERO WRITE_DAC')
  assert.equal(effectiveRightsForPrincipal(bCreatedFile, USER_B) & WRITE_OWNER, 0, 'Non-owner creator B MUST have ZERO WRITE_OWNER')
  assert.equal(effectiveRightsForPrincipal(bCreatedFile, USER_A), FULL_CONTROL, 'Workspace owner A MUST keep FullControl')
  assert.equal(effectiveRightsForPrincipal(bCreatedFile, SYSTEM), FULL_CONTROL)
  assert.equal(effectiveRightsForPrincipal(bCreatedFile, ADMINS), FULL_CONTROL)
  assert.deepEqual(
    verifyMachineWideState({ ...bCreatedFile, trustedWorkspaceOwner: USER_A, authorizedUsers: new Set([USER_B]) }),
    { ok: true },
  )

  // Case B: Non-owner User B crafts a state file WITHOUT S-1-3-4 (retaining implicit WRITE_DAC!) -> REJECTED!
  const bNoOwnerRights = {
    owner: USER_B,
    dacl: [
      { sid: SYSTEM, mask: FULL_CONTROL, inheritOnly: false },
      { sid: ADMINS, mask: FULL_CONTROL, inheritOnly: false },
      { sid: USER_A, mask: FULL_CONTROL, inheritOnly: false },
      { sid: USER_B, mask: AUTH_RIGHTS, inheritOnly: false },
    ],
  }
  assert.notEqual(effectiveRightsForPrincipal(bNoOwnerRights, USER_B) & WRITE_DAC, 0, 'Without S-1-3-4 Windows grants implicit WRITE_DAC')
  assert.deepEqual(
    verifyMachineWideState({ ...bNoOwnerRights, trustedWorkspaceOwner: USER_A, authorizedUsers: new Set([USER_B]) }),
    { ok: false, phase: 2, reason: 'missing-owner-rights-ace' },
  )

  // Case C: Non-owner User B plants INHERIT_ONLY S-1-3-4 (does NOT apply to file!) -> REJECTED!
  assert.deepEqual(
    verifyMachineWideState({
      owner: USER_B,
      dacl: [
        { sid: SYSTEM, mask: FULL_CONTROL, inheritOnly: false },
        { sid: OWNER_RIGHTS, mask: AUTH_RIGHTS, inheritOnly: true },
        { sid: USER_A, mask: FULL_CONTROL, inheritOnly: false },
        { sid: USER_B, mask: AUTH_RIGHTS, inheritOnly: false },
      ],
      trustedWorkspaceOwner: USER_A,
      authorizedUsers: new Set([USER_B]),
    }),
    { ok: false, phase: 2, reason: 'missing-owner-rights-ace' },
  )

  // Case D: Excessive S-1-3-4 granting WRITE_DAC, WRITE_OWNER, or FullControl -> REJECTED in Phase 1!
  for (const badMask of [AUTH_RIGHTS | WRITE_DAC, AUTH_RIGHTS | WRITE_OWNER, FULL_CONTROL]) {
    assert.deepEqual(
      verifyMachineWideState({
        owner: USER_B,
        dacl: [
          { sid: SYSTEM, mask: FULL_CONTROL, inheritOnly: false },
          { sid: OWNER_RIGHTS, mask: badMask, inheritOnly: false },
          { sid: USER_A, mask: FULL_CONTROL, inheritOnly: false },
          { sid: USER_B, mask: AUTH_RIGHTS, inheritOnly: false },
        ],
        trustedWorkspaceOwner: USER_A,
        authorizedUsers: new Set([USER_B]),
      }),
      { ok: false, phase: 1, reason: 'excessive-owner-rights' },
    )
  }

  // Case E: Non-owner User B has restrictive S-1-3-4 PLUS explicit B: WRITE_DAC -> REJECTED in Phase 2!
  assert.deepEqual(
    verifyMachineWideState({
      owner: USER_B,
      dacl: [
        { sid: SYSTEM, mask: FULL_CONTROL, inheritOnly: false },
        { sid: OWNER_RIGHTS, mask: AUTH_RIGHTS, inheritOnly: false },
        { sid: USER_A, mask: FULL_CONTROL, inheritOnly: false },
        { sid: USER_B, mask: AUTH_RIGHTS | WRITE_DAC, inheritOnly: false },
      ],
      trustedWorkspaceOwner: USER_A,
      authorizedUsers: new Set([USER_B]),
    }),
    { ok: false, phase: 2, reason: 'non-owner-write-dac' },
  )

  // Case F: Group-owned workspace (trustedWorkspaceOwner = null) where B creates file -> REQUIRES S-1-3-4!
  assert.deepEqual(
    verifyMachineWideState({
      owner: USER_B,
      dacl: [
        { sid: SYSTEM, mask: FULL_CONTROL, inheritOnly: false },
        { sid: ADMINS, mask: FULL_CONTROL, inheritOnly: false },
        { sid: USER_B, mask: AUTH_RIGHTS, inheritOnly: false },
      ],
      trustedWorkspaceOwner: null,
      authorizedUsers: new Set([USER_B]),
    }),
    { ok: false, phase: 2, reason: 'missing-owner-rights-ace' },
  )
  assert.deepEqual(
    verifyMachineWideState({
      owner: USER_B,
      dacl: [
        { sid: SYSTEM, mask: FULL_CONTROL, inheritOnly: false },
        { sid: ADMINS, mask: FULL_CONTROL, inheritOnly: false },
        { sid: OWNER_RIGHTS, mask: AUTH_RIGHTS, inheritOnly: false },
        { sid: USER_B, mask: AUTH_RIGHTS, inheritOnly: false },
      ],
      trustedWorkspaceOwner: null,
      authorizedUsers: new Set([USER_B]),
    }),
    { ok: true },
  )

  // Case G: Owner A's own state file (with or without S-1-3-4) retains Owner A FullControl and passes!
  const aCreatedFile = {
    owner: USER_A,
    dacl: [
      { sid: SYSTEM, mask: FULL_CONTROL, inheritOnly: false },
      { sid: ADMINS, mask: FULL_CONTROL, inheritOnly: false },
      { sid: OWNER_RIGHTS, mask: AUTH_RIGHTS, inheritOnly: false },
      { sid: USER_A, mask: FULL_CONTROL, inheritOnly: false },
      { sid: USER_B, mask: AUTH_RIGHTS, inheritOnly: false },
    ],
  }
  assert.equal(effectiveRightsForPrincipal(aCreatedFile, USER_A), FULL_CONTROL)
  assert.deepEqual(
    verifyMachineWideState({ ...aCreatedFile, trustedWorkspaceOwner: USER_A, authorizedUsers: new Set([USER_B]) }),
    { ok: true },
  )
  assert.ok(GROUP_DEVS)
})

// =============================================================================
// 2. [OC R10 #5 (P1) + DSH R13 #6] Transient GetNamedSecurityInfoW failure MUST
//    propagate as UnauthorizedAccessException/IOException (NOT false / NOT
//    UntrustedStateFileException!) and ZERO File.Exists gating remains before
//    state-file loads!
// =============================================================================
test('[OC R10 #5 + DSH R13 #6] WorkspaceAuthorizesUserSid & ACL helpers propagate transient GetNamedSecurityInfoW failures and state loads have zero File.Exists gating', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) WorkspaceAuthorizesUserSid does NOT gate on Directory.Exists/File.Exists and propagates non-(2/3/123) GetNamedSecurityInfoW errors!
  const authFn = cs.match(/static bool WorkspaceAuthorizesUserSid\(string workspacePath, SecurityIdentifier candidateSid(?:, bool propagateTransientErrors = false)?(?:, List<SecurityIdentifier> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(authFn, 'WorkspaceAuthorizesUserSid must exist')
  const ab = authFn[0]
  assert.doesNotMatch(ab, /Directory\.Exists|File\.Exists/, 'WorkspaceAuthorizesUserSid must not swallow errors via Exists()')
  assert.doesNotMatch(ab, /if \(err != 0\) return false;/, 'WorkspaceAuthorizesUserSid must NEVER turn transient Win32 errors into false')
  assert.match(ab, /if \(IsDefinitivePathAbsenceWin32Error\(\(int\)err\)\) return false;/)
  assert.match(ab, /if \(err == 5\)\s*throw new UnauthorizedAccessException/)
  assert.match(ab, /throw new IOException\("Failed to inspect workspace DACL on "/)

  // 2) GetOwnerSid & GetWorkspaceAuthorizedUserSids distinguish absence (2/3/123) from access denied (5) and transient I/O errors
  const ownerFn = cs.match(/static SecurityIdentifier GetOwnerSid\(string path\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(ownerFn)
  assert.doesNotMatch(ownerFn[0], /Directory\.Exists|File\.Exists/)
  assert.match(ownerFn[0], /if \(err == 5\)\s*throw new UnauthorizedAccessException/)

  const enumFn = cs.match(/static List<SecurityIdentifier> GetWorkspaceAuthorizedUserSids\(string workspacePath(?:, List<SecurityIdentifier> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(enumFn)
  assert.doesNotMatch(enumFn[0], /Directory\.Exists|File\.Exists/)
  assert.doesNotMatch(enumFn[0], /if \(err != 0\) return authorized;/)
  assert.match(enumFn[0], /if \(err == 5\)\s*throw new UnauthorizedAccessException/)

  // 3) ZERO File.Exists gating before state-file loads across CollectAuthorizedWritersFromFile,
  //    IsTrustedStateFile, SaveSharedState, LoadSharedState, TryLoadMatchingFallbackState, SweepOrphanSharedStates!
  const collectFn = cs.match(/static void CollectAuthorizedWritersFromFile\([\s\S]*?\n    \}/)
  const isTrustedFn = cs.match(/static bool IsTrustedStateFile\([\s\S]*?\n    \}/)
  const saveFn = cs.match(/static void SaveSharedState\([\s\S]*?\n    \}/)
  const loadFn = cs.match(/static SharedPathState LoadSharedState\(string file, SecurityIdentifier workspaceOwnerSid, string workspacePath(?:, SafeFileHandle workspaceHandle = null)?\)\s*\{[\s\S]*?\n    \}/)
  const sweepFn = cs.match(/static void SweepOrphanSharedStates\([\s\S]*?\n    \}/)
  assert.ok(collectFn && isTrustedFn && saveFn && loadFn && sweepFn)
  assert.doesNotMatch(collectFn[0], /File\.Exists/)
  assert.doesNotMatch(isTrustedFn[0], /File\.Exists/)
  assert.doesNotMatch(saveFn[0], /File\.Exists\(file\)/)
  assert.doesNotMatch(loadFn[0], /File\.Exists|Directory\.Exists/)
  assert.doesNotMatch(sweepFn[0], /if \(!File\.Exists\(statePath\)\) return;/)

  // 4) Deterministic counterexample simulation reproducing OC R10 #5:
  class FileNotFoundErr extends Error {}
  class UntrustedStateErr extends Error {}
  class AccessDeniedErr extends Error {}
  class TransientIOErr extends Error {}

  function simulateWorkspaceAuthorizes({ win32Err, explicitlyAuthorized }) {
    if (win32Err === 2 || win32Err === 3 || win32Err === 123) return false
    if (win32Err === 5) throw new AccessDeniedErr('ERROR_ACCESS_DENIED (5)')
    if (win32Err !== 0) throw new TransientIOErr(`Win32 error ${win32Err}`)
    return explicitlyAuthorized
  }

  function simulateTryLoadFallback({ win32Err, explicitlyAuthorized, fileMissing = false }) {
    try {
      if (fileMissing) throw new FileNotFoundErr('ERROR_FILE_NOT_FOUND')
      const ownerAuthorized = simulateWorkspaceAuthorizes({ win32Err, explicitlyAuthorized })
      if (!ownerAuthorized) {
        throw new UntrustedStateErr('Untrusted state file owner')
      }
      return { holders: [{ pid: 7777, id: 'UnitFlow.LiveHolderB' }] }
    } catch (e) {
      if (e instanceof FileNotFoundErr || e instanceof UntrustedStateErr) return null
      throw e
    }
  }

  // Transient GetNamedSecurityInfoW failures (5, 32, 1117) MUST propagate fail-closed (NEVER return null!)
  assert.throws(() => simulateTryLoadFallback({ win32Err: 5, explicitlyAuthorized: true }), AccessDeniedErr)
  assert.throws(() => simulateTryLoadFallback({ win32Err: 32, explicitlyAuthorized: true }), TransientIOErr)
  assert.throws(() => simulateTryLoadFallback({ win32Err: 1117, explicitlyAuthorized: true }), TransientIOErr)

  // Healthy authorized User B loads cleanly
  assert.deepEqual(simulateTryLoadFallback({ win32Err: 0, explicitlyAuthorized: true }), {
    holders: [{ pid: 7777, id: 'UnitFlow.LiveHolderB' }],
  })
  // Definitive unauthorized User C or missing workspace (2/3) or missing file -> cleanly returns null
  assert.equal(simulateTryLoadFallback({ win32Err: 0, explicitlyAuthorized: false }), null)
  assert.equal(simulateTryLoadFallback({ win32Err: 2, explicitlyAuthorized: true }), null)
  assert.equal(simulateTryLoadFallback({ win32Err: 3, explicitlyAuthorized: true }), null)
  assert.equal(simulateTryLoadFallback({ win32Err: 0, explicitlyAuthorized: true, fileMissing: true }), null)
})

// =============================================================================
// 3. [OC R10 #6 (P1) + DSH R13 #5 (P1)] Never lower workspace integrity without
//    a verified non-empty NTFS File-ID, AND never bind an unverified legacy
//    label onto a replacement directory's newly assigned liveFileId!
// =============================================================================
test('[OC R10 #6 + DSH R13 #5] Integrity lowering fails closed without verified File-ID, and migrating File-ID-less legacy records clears OriginalLabelSddl/AppliedLowLabel', t => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) OC R10 #6 structural checks: AcquirePathState, Provision, SetLowIntegrityLabel all require non-empty File-ID!
  const acqFn = cs.match(/static SharedPathState AcquirePathState\([\s\S]*?\n    \}/)
  const provFn = cs.match(/static void Provision\([\s\S]*?\n    \}/)
  const setLowFn = cs.match(/static void SetLowIntegrityLabel\([\s\S]*?\n    \}/)
  assert.ok(acqFn && provFn && setLowFn)

  assert.match(acqFn[0], /bool hasLiveFileId = (?:setLabel\s*\?\s*TryGetNtfsFileIdentityStrict\(workspace, out liveFileId\)\s*:\s*TryGetNtfsFileIdentity\(workspace, out liveFileId\)|TryGetNtfsFileIdentities\(workspace, (?:null|expectedFileId), (?:setLabel|true), out liveFileId, out (?:legacyNtfsFileId|peerNtfsFileId)\));/)
  assert.match(acqFn[0], /if \(setLabel && \(!hasLiveFileId \|\| String\.IsNullOrEmpty\(liveFileId\)\)\)\s*\{\s*throw new IOException\("Cannot lower workspace integrity to Low without a verified NTFS File-ID for "/)
  assert.match(acqFn[0], /if \(setLabel && String\.IsNullOrEmpty\(state\.FileId\)\)\s*\{\s*throw new IOException/)

  assert.match(provFn[0], /if \(setLabel && \(sharedState == null \|\| String\.IsNullOrEmpty\(sharedState\.FileId\)\)\)\s*\{\s*throw new IOException/)
  assert.match(provFn[0], /if \(setLabel\) SetLowIntegrityLabel\(workspace, sharedState\.FileId\);/)
  assert.ok(
    provFn[0].indexOf('if (setLabel && (sharedState == null || String.IsNullOrEmpty(sharedState.FileId)))') <
      provFn[0].indexOf('SetLowIntegrityLabel(workspace, sharedState.FileId)'),
    'Provision MUST fail closed on empty File-ID BEFORE writing journal or calling SetLowIntegrityLabel',
  )

  assert.match(setLowFn[0], /if \(!TryGetNtfsFileIdentityStrict\(path(?:, expectedFileId)?, out verifiedFileId\) \|\| String\.IsNullOrEmpty\(verifiedFileId\)\)\s*throw new IOException/)
  assert.match(setLowFn[0], /SetSecurityInfo\(handle, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION/)
  assert.doesNotMatch(setLowFn[0], /SetNamedSecurityInfoW/)

  // 2) DSH R13 #5 structural checks: ReleasePathState, AcquirePathState, SweepOrphanSharedStates clear
  //    OriginalLabelSddl = null / AppliedLowLabel = false whenever migrating a File-ID-less legacy record onto liveFileId!
  const relFn = cs.match(/static void ReleasePathState\([\s\S]*?\n    \}/)
  const sweepFn = cs.match(/static void SweepOrphanSharedStates\([\s\S]*?\n    \}/)
  assert.ok(relFn && sweepFn)
  assert.match(relFn[0], /if \(!hasVerifiedFileIdState \|\| String\.IsNullOrEmpty\(unified\.FileId\)\)\s*\{\s*unified\.OriginalLabelSddl = null;\s*unified\.AppliedLowLabel = false;\s*\}/)
  assert.match(acqFn[0], /if \(String\.IsNullOrEmpty\(state\.FileId\)\)\s*\{[\s\S]*?state\.OriginalLabelSddl = null;\s*state\.AppliedLowLabel = false;\s*\}/)
  assert.match(acqFn[0], /if \(String\.IsNullOrEmpty\(fb\.FileId\)\) continue;/)
  assert.match(sweepFn[0], /if \(!hasVerifiedFileIdState \|\| String\.IsNullOrEmpty\(unified\.FileId\)\)\s*\{[\s\S]*?unified\.OriginalLabelSddl = null;\s*unified\.AppliedLowLabel = false;\s*\}/)
  assert.match(sweepFn[0], /if \(String\.IsNullOrEmpty\(state\.FileId\)\)\s*\{[\s\S]*?state\.OriginalLabelSddl = null;\s*state\.AppliedLowLabel = false;\s*\}/)

  // 3) Counterexample simulation (a): OC R10 #6 — transient File-ID failure when setLabel=true MUST throw
  //    BEFORE persisting state/journal or lowering workspace integrity!
  const MEDIUM = 'S:(ML;;NW;;;ME)'
  const LOW = 'S:(ML;OICI;NW;;;LW)'
  const HIGH = 'S:(ML;;NW;;;HI)'
  const stateDir = mkTmpDir(t, 'opencode-r10-6-fid-')
  let workspaceLabel = MEDIUM
  let journalWritten = false

  function simProvisionWritable({ fidLookupResult }) {
    const setLabel = true
    if (setLabel && !fidLookupResult) {
      throw new Error('Cannot lower workspace integrity to Low without a verified NTFS File-ID')
    }
    const stateFile = path.join(stateDir, `state-${sha256(fidLookupResult)}.json`)
    fs.writeFileSync(stateFile, JSON.stringify({
      canonicalPath: 'C:\\Work',
      fileId: fidLookupResult,
      originalLabelSddl: workspaceLabel,
      appliedLowLabel: true,
      holders: [{ pid: 9001, id: 'UnitFlow.P1' }],
    }))
    journalWritten = true
    workspaceLabel = LOW
    return stateFile
  }

  assert.throws(() => simProvisionWritable({ fidLookupResult: '' }), /verified NTFS File-ID/)
  assert.equal(workspaceLabel, MEDIUM, 'Workspace label MUST stay Medium when File-ID lookup fails')
  assert.equal(journalWritten, false, 'Journal must NOT be written without verified File-ID')
  assert.equal(fs.readdirSync(stateDir).length, 0, 'No empty-FileId state file may be created for writable Low launch')

  // 4) Counterexample simulation (b): DSH R13 #5 — File-ID-less legacy record with 2 holders
  //    migrates onto replacement directory's NEW_FID -> MUST clear OriginalLabelSddl/AppliedLowLabel
  //    so final release NEVER overwrites replacement directory's HIGH label!
  const REPLACEMENT_FID = 'FID:dddd4444:00000001:00000088'
  const wsPath = 'C:\\Users\\Alice\\RecreatedWork'
  const legacyPath = path.join(stateDir, `state-${sha256(wsPath.toUpperCase())}.json`)
  const migratedPath = path.join(stateDir, `state-${sha256(REPLACEMENT_FID)}.json`)
  let replacementDirLabel = HIGH
  let replacementSaclWrites = 0

  fs.writeFileSync(legacyPath, JSON.stringify({
    canonicalPath: wsPath,
    fileId: '',
    originalLabelSddl: MEDIUM,
    appliedLowLabel: true,
    holders: [
      { pid: 8001, id: 'UnitFlow.Legacy1' },
      { pid: 8002, id: 'UnitFlow.Legacy2' },
    ],
  }))

  const livePids = new Set([8002]) // Legacy1 exited, Legacy2 survives
  function simReleaseDshR13_5(releasingId) {
    const candidates = [migratedPath, legacyPath].filter(f => fs.existsSync(f))
    const loaded = candidates.map(f => {
      const st = JSON.parse(fs.readFileSync(f, 'utf8'))
      st.holders = st.holders.filter(h => h.id !== releasingId && livePids.has(h.pid))
      return { file: f, state: st }
    })
    const hasVerifiedFidState = loaded.some(e => Boolean(e.state.fileId))
    const combinedHolders = loaded.flatMap(e => e.state.holders)
    const unified = {
      canonicalPath: wsPath,
      fileId: loaded.find(e => e.state.fileId)?.state.fileId ?? '',
      originalLabelSddl: hasVerifiedFidState ? loaded.find(e => e.state.fileId).state.originalLabelSddl : null,
      appliedLowLabel: hasVerifiedFidState ? loaded.some(e => e.state.fileId && e.state.appliedLowLabel) : false,
      holders: combinedHolders,
    }
    if (combinedHolders.length === 0) {
      if (unified.appliedLowLabel && unified.fileId === REPLACEMENT_FID) {
        replacementDirLabel = unified.originalLabelSddl
        replacementSaclWrites++
      }
      for (const e of loaded) fs.unlinkSync(e.file)
    } else {
      if (!hasVerifiedFidState || !unified.fileId) {
        unified.originalLabelSddl = null
        unified.appliedLowLabel = false
      }
      unified.fileId = REPLACEMENT_FID
      fs.writeFileSync(migratedPath, JSON.stringify(unified))
      for (const e of loaded) {
        if (e.file !== migratedPath && fs.existsSync(e.file)) fs.unlinkSync(e.file)
      }
    }
  }

  // Holder 1 exits -> surviving Holder 2 migrates onto REPLACEMENT_FID with label CLEARED!
  simReleaseDshR13_5('UnitFlow.Legacy1')
  assert.equal(fs.existsSync(migratedPath), true)
  assert.equal(fs.existsSync(legacyPath), false)
  const afterMigrate = JSON.parse(fs.readFileSync(migratedPath, 'utf8'))
  assert.equal(afterMigrate.fileId, REPLACEMENT_FID)
  assert.equal(afterMigrate.originalLabelSddl, null, 'Migrated File-ID-less legacy record MUST clear OriginalLabelSddl')
  assert.equal(afterMigrate.appliedLowLabel, false, 'Migrated File-ID-less legacy record MUST clear AppliedLowLabel')
  assert.equal(afterMigrate.holders.length, 1)

  // Holder 2 exits -> replacement directory's HIGH label MUST remain untouched!
  livePids.delete(8002)
  simReleaseDshR13_5('UnitFlow.Legacy2')
  assert.equal(replacementDirLabel, HIGH, 'Replacement directory HIGH label MUST NOT be overwritten by legacy record')
  assert.equal(replacementSaclWrites, 0)
  assert.equal(fs.existsSync(migratedPath), false)
})

// =============================================================================
// 4. [OC R10 #12 (P2)] Renamed Windows workspace after File-ID migration MUST
//    NOT strand surviving holders or fail final release when old CanonicalPath
//    disappeared!
// =============================================================================
test('[OC R10 #12] SameTargetFileOrPath, AcquirePathState, and ReleasePathState accept matching live NTFS File-ID across workspace renames', t => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) Structural checks in SameTargetFileOrPath, AcquirePathState, ReleasePathState
  const sameFn = cs.match(/static bool SameTargetFileOrPath\([\s\S]*?\n    \}/)
  assert.ok(sameFn, 'SameTargetFileOrPath must exist')
  assert.match(sameFn[0], /string recordedFileId = null/)
  assert.match(sameFn[0], /if \(haveTarget && !String\.IsNullOrEmpty\(targetFid\) && !String\.IsNullOrEmpty\(recordedFileId\)\)\s*\{\s*return String\.Equals\(recordedFileId, targetFid, StringComparison\.Ordinal\);\s*\}/)
  assert.doesNotMatch(sameFn[0], /Directory\.Exists|File\.Exists/)
  assert.ok(
    sameFn[0].indexOf('String.Equals(recordedFileId, targetFid, StringComparison.Ordinal)') <
      sameFn[0].indexOf('if (recordedAbsent)'),
    'SameTargetFileOrPath MUST accept matching recordedFileId === live targetFid BEFORE rejecting vanished recordedPath',
  )

  const relFn = cs.match(/static void ReleasePathState\([\s\S]*?\n    \}/)
  const acqFn = cs.match(/static SharedPathState AcquirePathState\([\s\S]*?\n    \}/)
  assert.ok(relFn && acqFn)
  assert.match(relFn[0], /bool matchedByLiveFileId = !workspaceReplaced && hasLiveFileId &&\s*!String\.IsNullOrEmpty\(st\.FileId\) &&\s*(?:String\.Equals\(st\.FileId, liveFileId, StringComparison\.Ordinal\)|FileIdMatchesLiveOrLegacyNtfs\(st\.FileId, liveFileId, activePeerNtfsFileId\));/)
  assert.match(relFn[0], /!matchedByLiveFileId && !matchedByExpectedFileId &&\s*!String\.IsNullOrEmpty\(st\.CanonicalPath\) &&\s*!SameTargetFileOrPath\(st\.CanonicalPath, (?:!String\.IsNullOrEmpty\(resolvedLivePath\) \? resolvedLivePath : )?workspace, pathHash, st\.FileId\)/)
  assert.match(acqFn[0], /bool primaryMatchedByLiveFileId = hasLiveFileId && !String\.IsNullOrEmpty\(primaryState\.FileId\) &&\s*(?:String\.Equals\(primaryState\.FileId, liveFileId, StringComparison\.Ordinal\)|FileIdMatchesLiveOrLegacyNtfs\(primaryState\.FileId, liveFileId, (?:legacyNtfsFileId|peerNtfsFileId)\));/)

  // 2) File-backed simulation reproducing OC R10 #12 WITH SameTargetFileOrPath enforcement!
  const stateDir = mkTmpDir(t, 'opencode-r10-12-rename-')
  const OLD_PATH = 'C:\\Users\\Alice\\WorkOld'
  const NEW_PATH = 'C:\\Users\\Alice\\WorkNew'
  const UNRELATED_PATH = 'C:\\Users\\Alice\\Unrelated'
  const FID_1 = 'FID:cafebabe:00000001:00000042'
  const FID_OTHER = 'FID:cafebabe:00000001:00000099'
  const MEDIUM = 'S:(ML;;NW;;;ME)'
  const LOW = 'S:(ML;OICI;NW;;;LW)'

  // Live filesystem map: OLD_PATH disappeared after rename to NEW_PATH (same FID_1)!
  const liveFs = new Map([
    [NEW_PATH, { fileId: FID_1, label: LOW }],
    [UNRELATED_PATH, { fileId: FID_OTHER, label: MEDIUM }],
  ])

  const stateFile = path.join(stateDir, `state-${sha256(FID_1)}.json`)
  fs.writeFileSync(stateFile, JSON.stringify({
    canonicalPath: OLD_PATH, // retained pre-rename CanonicalPath!
    fileId: FID_1,
    originalLabelSddl: MEDIUM,
    appliedLowLabel: true,
    holders: [
      { pid: 6001, id: 'UnitFlow.H1' },
      { pid: 6002, id: 'UnitFlow.H2' },
    ],
  }))

  function sameTargetFileOrPath(recordedPath, targetPath, recordedFileId) {
    const targetObj = liveFs.get(targetPath)
    if (targetObj?.fileId && recordedFileId) {
      return recordedFileId === targetObj.fileId
    }
    const recordedObj = liveFs.get(recordedPath)
    if (recordedObj?.fileId && targetObj?.fileId) return recordedObj.fileId === targetObj.fileId
    if (targetObj && !recordedObj) return false
    return recordedPath.toUpperCase() === targetPath.toUpperCase()
  }

  const livePids = new Set([6001, 6002])
  function simRelease(targetPath, releasingId) {
    const targetObj = liveFs.get(targetPath)
    assert.ok(targetObj, 'target exists')
    const f = path.join(stateDir, `state-${sha256(targetObj.fileId)}.json`)
    if (!fs.existsSync(f)) return 'not-found'
    const st = JSON.parse(fs.readFileSync(f, 'utf8'))
    const matchedByLiveFid = Boolean(st.fileId && st.fileId === targetObj.fileId)
    if (!matchedByLiveFid && !sameTargetFileOrPath(st.canonicalPath, targetPath, st.fileId)) {
      throw new Error('Shared sandbox state canonical path mismatch during release')
    }
    st.holders = st.holders.filter(h => h.id !== releasingId && livePids.has(h.pid))
    st.canonicalPath = targetPath
    if (st.holders.length === 0) {
      if (st.appliedLowLabel && st.fileId === targetObj.fileId) {
        targetObj.label = st.originalLabelSddl
      }
      fs.unlinkSync(f)
      return 'restored'
    }
    fs.writeFileSync(f, JSON.stringify(st))
    return 'updated'
  }

  // Even when OLD_PATH disappeared (and even if someone creates an unrelated dir at OLD_PATH with FID_OTHER!),
  // SameTargetFileOrPath & ReleasePathState accept NEW_PATH cleanly via liveFileId === FID_1!
  liveFs.set(OLD_PATH, { fileId: FID_OTHER, label: MEDIUM })
  assert.equal(sameTargetFileOrPath(OLD_PATH, NEW_PATH, FID_1), true, 'Matching recordedFileId === live targetFid MUST succeed even if old path was replaced')
  assert.equal(sameTargetFileOrPath(OLD_PATH, UNRELATED_PATH, FID_1), false, 'Mismatched File-ID MUST still be rejected')

  // Holder 1 exits while Holder 2 survives -> updates CanonicalPath to NEW_PATH without stranding!
  livePids.delete(6001)
  assert.equal(simRelease(NEW_PATH, 'UnitFlow.H1'), 'updated')
  const updated = JSON.parse(fs.readFileSync(stateFile, 'utf8'))
  assert.equal(updated.canonicalPath, NEW_PATH, 'Surviving-holder save MUST update CanonicalPath to live renamed path')
  assert.equal(liveFs.get(NEW_PATH).label, LOW)

  // Holder 2 exits -> restores MEDIUM onto live renamed NEW_PATH via pinned File-ID handle!
  livePids.delete(6002)
  assert.equal(simRelease(NEW_PATH, 'UnitFlow.H2'), 'restored')
  assert.equal(liveFs.get(NEW_PATH).label, MEDIUM, 'Final release on renamed workspace MUST restore Medium label')
  assert.equal(fs.existsSync(stateFile), false)
})

// =============================================================================
// 5. [OC R10 #13 (P2)] Existing %ProgramData%\UnitFlow\grants MUST require
//    non-inherited ListDirectory (alongside CreateFiles | Traverse, zero
//    forbidden bits); Admin/SYSTEM upgrades via pinned handle SetSecurityInfo
//    (zero managed ACL setters), non-admin fails closed!
// =============================================================================
test('[OC R10 #13] VerifySharedGrantsDirectorySecurity requires non-inherited ListDirectory and EnsureSharedGrantsDir upgrades legacy 0x001200A6 only as Admin/SYSTEM via pinned SetSecurityInfo', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) Structural checks
  assert.match(cs, /const uint SHARED_DIR_AUTH_REQUIRED_MASK =\s*unchecked\(\(uint\)\(FileSystemRights\.ListDirectory \| FileSystemRights\.CreateFiles \| FileSystemRights\.Traverse\)\);/)
  assert.match(cs, /sealed class SharedGrantsDirMissingListDirectoryException : IOException/)

  const verifyFn = cs.match(/static void VerifySharedGrantsDirectorySecurity\(string grantsDir\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(verifyFn)
  assert.match(verifyFn[0], /if \(appliesToDir && \(header\.AceFlags & INHERITED_ACE\) == 0\)\s*\{\s*authGrantedMask \|= \(expandedMask & ~authDeniedMask\);\s*\}/)
  assert.match(verifyFn[0], /uint missingRequired = SHARED_DIR_AUTH_REQUIRED_MASK & ~authGrantedMask;/)
  assert.match(verifyFn[0], /if \(missingRequired == unchecked\(\(uint\)FileSystemRights\.ListDirectory\)\)\s*\{\s*throw new SharedGrantsDirMissingListDirectoryException/)

  const upgradeFn = cs.match(/static void UpgradeSharedGrantsDirectoryDaclPinned\(string grantsDir\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(upgradeFn, 'UpgradeSharedGrantsDirectoryDaclPinned must exist')
  const ub = upgradeFn[0]
  assert.match(ub, /if \(!IsCurrentProcessAdminOrSystem\(\)\)/)
  assert.match(ub, /FILE_FLAG_BACKUP_SEMANTICS \| FILE_FLAG_OPEN_REPARSE_POINT/)
  assert.match(ub, /GetFileInformationByHandle\(handle, out info\)/)
  assert.match(ub, /GetSecurityInfo\(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION \| DACL_SECURITY_INFORMATION/)
  assert.match(ub, /DirectorySecurity canonical = BuildStickySharedGrantsDirSecurity\(\);/)
  assert.match(ub, /GetSecurityDescriptorBinaryForm\(\)/)
  assert.match(ub, /GetSecurityDescriptorDacl\(sdBuf, out daclPresent, out newDaclPtr, out daclDefaulted\)/)
  assert.match(ub, /SetSecurityInfo\(\s*handle,\s*SE_FILE_OBJECT,\s*DACL_SECURITY_INFORMATION \| PROTECTED_DACL_SECURITY_INFORMATION/)

  const ensureFn = cs.match(/static string EnsureSharedGrantsDir\(string baseDir\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(ensureFn)
  assert.match(ensureFn[0], /catch \(SharedGrantsDirMissingListDirectoryException\)\s*\{\s*if \(IsCurrentProcessAdminOrSystem\(\)\)\s*\{\s*UpgradeSharedGrantsDirectoryDaclPinned\(grantsDir\);\s*VerifySharedGrantsDirectorySecurity\(grantsDir\);\s*\} else \{\s*throw;\s*\}\s*\}/)

  // 2) Deterministic admission & upgrade simulation
  const LIST_DIRECTORY = 0x00000001
  const CREATE_FILES = 0x00000002
  const TRAVERSE = 0x00000020
  const REQUIRED_AUTH = LIST_DIRECTORY | CREATE_FILES | TRAVERSE // 0x23
  const LEGACY_001200A6 = 0x001200a6 // missing ListDirectory!
  const CANONICAL_001200A7 = 0x001200a7 // includes ListDirectory!
  const FORBIDDEN = 0x030d0150

  class MissingListDirErr extends Error {}

  function verifyGrantsDir(dir) {
    if (dir.reparse) throw new Error('reparse')
    if (dir.owner !== 'SYSTEM' && dir.owner !== 'ADMINS') throw new Error('untrusted-owner')
    let granted = 0
    let denied = 0
    for (const ace of dir.dacl) {
      if (ace.type === 'deny' && !ace.inheritOnly && (ace.sid === 'AUTH_USERS' || ace.sid === 'WORLD')) {
        denied |= ace.mask
        continue
      }
      if (ace.sid === 'AUTH_USERS') {
        if (!ace.inheritOnly && (ace.mask & FORBIDDEN) !== 0) throw new Error('forbidden-bits')
        if (!ace.inheritOnly && !ace.inherited) granted |= (ace.mask & ~denied)
      }
    }
    const missing = REQUIRED_AUTH & ~granted
    if (missing === LIST_DIRECTORY) throw new MissingListDirErr('missing-list-directory')
    if (missing !== 0) throw new Error('missing-other-required')
    return true
  }

  function ensureGrantsDir(dir, isAdmin) {
    try {
      verifyGrantsDir(dir)
      return { admitted: true, upgraded: false }
    } catch (e) {
      if (e instanceof MissingListDirErr && isAdmin) {
        // Pinned-handle upgrade to canonical BuildStickySharedGrantsDirSecurity (0x001200A7)
        dir.dacl = [{ type: 'allow', sid: 'AUTH_USERS', mask: CANONICAL_001200A7, inherited: false, inheritOnly: false }]
        verifyGrantsDir(dir)
        return { admitted: true, upgraded: true }
      }
      return { admitted: false, upgraded: false, reason: e.message }
    }
  }

  // Legacy 0x001200A6 dir: non-admin MUST fail closed!
  const legacyDirNonAdmin = {
    owner: 'ADMINS',
    reparse: false,
    dacl: [{ type: 'allow', sid: 'AUTH_USERS', mask: LEGACY_001200A6, inherited: false, inheritOnly: false }],
  }
  assert.deepEqual(ensureGrantsDir(legacyDirNonAdmin, false), {
    admitted: false,
    upgraded: false,
    reason: 'missing-list-directory',
  })

  // Legacy 0x001200A6 dir: elevated Admin/SYSTEM upgrades pinned handle to 0x001200A7 and succeeds!
  const legacyDirAdmin = {
    owner: 'ADMINS',
    reparse: false,
    dacl: [{ type: 'allow', sid: 'AUTH_USERS', mask: LEGACY_001200A6, inherited: false, inheritOnly: false }],
  }
  assert.deepEqual(ensureGrantsDir(legacyDirAdmin, true), { admitted: true, upgraded: true })
  assert.equal(legacyDirAdmin.dacl[0].mask, CANONICAL_001200A7)

  // Inherited-only ListDirectory (INHERITED_ACE) -> REJECTED!
  const inheritedOnly = {
    owner: 'ADMINS',
    reparse: false,
    dacl: [
      { type: 'allow', sid: 'AUTH_USERS', mask: LEGACY_001200A6, inherited: false, inheritOnly: false },
      { type: 'allow', sid: 'AUTH_USERS', mask: LIST_DIRECTORY, inherited: true, inheritOnly: false },
    ],
  }
  assert.equal(ensureGrantsDir(inheritedOnly, false).admitted, false)

  // Preceding Deny ACE blocking ListDirectory -> REJECTED for non-admin!
  const deniedList = {
    owner: 'ADMINS',
    reparse: false,
    dacl: [
      { type: 'deny', sid: 'AUTH_USERS', mask: LIST_DIRECTORY, inherited: false, inheritOnly: false },
      { type: 'allow', sid: 'AUTH_USERS', mask: CANONICAL_001200A7, inherited: false, inheritOnly: false },
    ],
  }
  assert.equal(ensureGrantsDir(deniedList, false).admitted, false)

  // Untrusted owner, reparse point, or forbidden bit -> NEVER auto-upgraded even as Admin!
  for (const badDir of [
    { owner: 'USER_A', reparse: false, dacl: [{ type: 'allow', sid: 'AUTH_USERS', mask: LEGACY_001200A6, inherited: false, inheritOnly: false }] },
    { owner: 'ADMINS', reparse: true, dacl: [{ type: 'allow', sid: 'AUTH_USERS', mask: LEGACY_001200A6, inherited: false, inheritOnly: false }] },
    { owner: 'ADMINS', reparse: false, dacl: [{ type: 'allow', sid: 'AUTH_USERS', mask: LEGACY_001200A6 | 0x00010000, inherited: false, inheritOnly: false }] },
  ]) {
    const res = ensureGrantsDir(badDir, true)
    assert.equal(res.admitted, false)
    assert.equal(res.upgraded, false)
  }
})

// =============================================================================
// 6. [OC R10 #14 (P2)] SaveSharedState publishes directly via MoveFileExW
//    (ZERO File.Replace!), preserving newly authorized User B's ACE & S-1-3-4!
// =============================================================================
test('[OC R10 #14] SaveSharedState uses atomic MoveFileExW directly (zero File.Replace) so freshly built DACLs with newly authorized User B are preserved', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  assert.doesNotMatch(cs, /File\.Replace/, 'WindowsLauncher.cs must have ZERO File.Replace calls')
  const saveFn = cs.match(/static void SaveSharedState\([\s\S]*?\n    \}/)
  assert.ok(saveFn)
  const sb = saveFn[0]
  assert.match(sb, /VerifyTrustedSharedStateFile\(file, workspaceOwnerSid, workspacePath\);/)
  assert.match(sb, /MoveFileExW\(tmp, file, MOVEFILE_REPLACE_EXISTING \| MOVEFILE_WRITE_THROUGH\)/)
  assert.match(sb, /MoveFileExW\(tmp, file, MOVEFILE_WRITE_THROUGH\)/)
  assert.doesNotMatch(sb, /File\.Exists\(file\)/)
  assert.ok(
    sb.indexOf('VerifyTrustedSharedStateFile(file, workspaceOwnerSid, workspacePath);') <
      sb.indexOf('MoveFileExW(tmp, file, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)'),
  )

  // Deterministic counterexample simulation reproducing OC R10 #14:
  // Step 1: Owner A creates state before B has workspace access -> dest DACL = {SYSTEM, ADMINS, S-1-3-4, A}
  // Step 2: Owner A grants B access on workspace, then saves state again -> tmp DACL = {SYSTEM, ADMINS, S-1-3-4, A, B}
  // ReplaceFileW (File.Replace) would KEEP dest's stale DACL (discarding B!),
  // whereas MoveFileExW atomically installs tmp's fresh DACL (preserving B + S-1-3-4)!
  const dest = {
    body: '{"holders":["A1"]}',
    dacl: new Set(['SYSTEM:FC', 'ADMINS:FC', 'S-1-3-4:AUTH', 'USER_A:FC']),
  }
  const tmp = {
    body: '{"holders":["A1","A2"]}',
    dacl: new Set(['SYSTEM:FC', 'ADMINS:FC', 'S-1-3-4:AUTH', 'USER_A:FC', 'USER_B:AUTH']),
  }

  // Contrast buggy ReplaceFileW semantics vs fixed MoveFileExW semantics:
  const afterBuggyReplaceFileW = { body: tmp.body, dacl: new Set(dest.dacl) }
  assert.equal(afterBuggyReplaceFileW.dacl.has('USER_B:AUTH'), false, 'ReplaceFileW discards newly authorized User B ACE')

  const afterMoveFileExW = { body: tmp.body, dacl: new Set(tmp.dacl) }
  assert.equal(afterMoveFileExW.dacl.has('USER_B:AUTH'), true, 'MoveFileExW MUST preserve newly authorized User B ACE')
  assert.equal(afterMoveFileExW.dacl.has('S-1-3-4:AUTH'), true, 'MoveFileExW MUST preserve OWNER RIGHTS (S-1-3-4) ACE')
  assert.equal(afterMoveFileExW.dacl.has('USER_A:FC'), true)
})

// =============================================================================
// 7. [Pi R10 #9 (P1)] Transient Windows File-ID IOException / AccessDenied MUST
//    abort BEFORE File.Delete(...) in ReleasePathState & SweepOrphanSharedStates
//    so the recorded OriginalLabelSddl state file is preserved for retry!
// =============================================================================
test('[Pi R10 #9] Transient File-ID Win32 errors propagate BEFORE File.Delete in ReleasePathState and SweepOrphanSharedStates while definitive absence/mismatch retires cleanly', t => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) Structural checks
  const absFn = cs.match(/static bool IsDefinitivePathAbsenceWin32Error\(int win32Error\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(absFn, 'IsDefinitivePathAbsenceWin32Error must exist')
  assert.match(absFn[0], /win32Error == 2/)
  assert.match(absFn[0], /win32Error == 3/)
  assert.match(absFn[0], /win32Error == 123/)

  const strictFidFn = cs.match(/static bool TryGetNtfsFileIdentityStrict\(string path, string expectedFileId, out string identity(?:, out bool targetExists)?\)\s*\{[\s\S]*?\n    \}/g)
  assert.ok(strictFidFn && strictFidFn.length > 0, 'TryGetNtfsFileIdentityStrict must exist')
  const strictFidBody = strictFidFn[strictFidFn.length - 1]
  assert.match(strictFidBody, /if \(IsDefinitivePathAbsenceWin32Error\(openErr\)\) return false;/)
  assert.match(strictFidBody, /if \(openErr == 5\)\s*throw new UnauthorizedAccessException/)
  assert.match(strictFidBody, /throw new IOException\("Transient failure inspecting NTFS File-ID on "/)

  const verifyFidFn = cs.match(/static bool VerifyLiveNtfsFileIdentity\(string path, string expectedFileId\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(verifyFidFn)
  assert.match(verifyFidFn[0], /if \(!TryGetNtfsFileIdentityStrict\(path(?:, expectedFileId)?, out liveFileId\)\) return false;/)

  const restoreFn = cs.match(/static void RestoreMandatoryLabel\(string path, string originalSddl, string expectedFileId(?:, SafeFileHandle liveVolumeHintHandle = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(restoreFn)
  assert.doesNotMatch(restoreFn[0], /Directory\.Exists|File\.Exists/)
  assert.match(restoreFn[0], /if \(!IsDefinitivePathAbsenceWin32Error\(openErr\)\)/)

  const relFn = cs.match(/static void ReleasePathState\([\s\S]*?\n    \}/)
  const sweepFn = cs.match(/static void SweepOrphanSharedStates\([\s\S]*?\n    \}/)
  assert.ok(relFn && sweepFn)
  assert.match(relFn[0], /hasLiveFileId = (?:TryGetNtfsFileIdentityStrict\(workspace, out liveFileId\)|TryGetNtfsFileIdentities\(workspace, null, true, out liveFileId, out peerNtfsFileId\));/)
  assert.ok(
    relFn[0].indexOf('RestoreSharedPathOriginals(workspace, unified);') <
      relFn[0].indexOf('DeleteStateFileDirect(loaded[i].FilePath);'),
    'ReleasePathState MUST run RestoreSharedPathOriginals (throwing on transient File-ID error) BEFORE DeleteStateFileDirect',
  )
  assert.doesNotMatch(
    sweepFn[0],
    /if \(Directory\.Exists\(targetCanonical\) \|\| File\.Exists\(targetCanonical\)\)/,
    'SweepOrphanSharedStates 0-holder cleanup MUST NOT hide transient errors behind Directory.Exists/File.Exists',
  )
  assert.match(sweepFn[0], /try \{\s*if \(MatchesTargetStateHash\(targetCanonical, unified\.FileId, pathHash\)\)[\s\S]*?bool liveIdentityMatches = VerifyLiveNtfsFileIdentity\(targetCanonical, unified\.FileId\);/)

  // 2) File-backed simulation for BOTH last-holder ReleasePathState AND SweepOrphanSharedStates!
  const stateDir = mkTmpDir(t, 'opencode-r10-pi9-fid-io-')
  const FID = 'FID:abcd1234:00000001:00000055'
  const OTHER_FID = 'FID:abcd1234:00000001:00000099'
  const MEDIUM = 'S:(ML;;NW;;;ME)'
  const LOW = 'S:(ML;OICI;NW;;;LW)'

  class AccessDeniedErr extends Error {}
  class TransientIOErr extends Error {}

  function queryFidStrict(faultMode) {
    if (faultMode === 2 || faultMode === 3 || faultMode === 123) return null // definitive absence
    if (faultMode === 5) throw new AccessDeniedErr('ERROR_ACCESS_DENIED (5)')
    if (faultMode === 32 || faultMode === 1117) throw new TransientIOErr(`Win32 ${faultMode}`)
    if (faultMode === 'replaced') return OTHER_FID
    return FID
  }

  function runCleanup({ stateFile, faultMode, isOrphanSweep, labelBox }) {
    const st = JSON.parse(fs.readFileSync(stateFile, 'utf8'))
    const doRestore = () => {
      const liveFid = queryFidStrict(faultMode)
      if (liveFid && liveFid === st.fileId && st.appliedLowLabel) {
        labelBox.label = st.originalLabelSddl
      }
    }
    if (isOrphanSweep) {
      try {
        doRestore()
      } catch (e) {
        if (e instanceof AccessDeniedErr || e instanceof TransientIOErr) {
          return 'aborted-preserved'
        }
        throw e
      }
      fs.unlinkSync(stateFile)
      return 'deleted'
    }
    // Last-holder ReleasePathState propagates transient error BEFORE File.Delete!
    doRestore()
    fs.unlinkSync(stateFile)
    return 'deleted'
  }

  const stateFile = path.join(stateDir, `state-${sha256(FID)}.json`)
  const writeRecord = () =>
    fs.writeFileSync(stateFile, JSON.stringify({
      canonicalPath: 'C:\\Users\\Alice\\Repo',
      fileId: FID,
      originalLabelSddl: MEDIUM,
      appliedLowLabel: true,
      holders: [],
    }))

  // Transient errors (5, 32, 1117) during last-holder release MUST propagate AND preserve state file!
  const labelBox = { label: LOW }
  writeRecord()
  for (const transientErr of [5, 32, 1117]) {
    assert.throws(() => runCleanup({ stateFile, faultMode: transientErr, isOrphanSweep: false, labelBox }))
    assert.equal(fs.existsSync(stateFile), true, `Release transient Win32 ${transientErr} MUST preserve state record for retry`)
    assert.equal(labelBox.label, LOW)
  }

  // Transient errors (5, 32, 1117) during orphan sweep MUST abort BEFORE File.Delete AND preserve state file!
  for (const transientErr of [5, 32, 1117]) {
    assert.equal(runCleanup({ stateFile, faultMode: transientErr, isOrphanSweep: true, labelBox }), 'aborted-preserved')
    assert.equal(fs.existsSync(stateFile), true, `Sweep transient Win32 ${transientErr} MUST preserve state record for retry`)
    assert.equal(labelBox.label, LOW)
  }

  // Retry once transient error clears -> restores authentic MEDIUM label AND deletes state file!
  assert.equal(runCleanup({ stateFile, faultMode: 0, isOrphanSweep: false, labelBox }), 'deleted')
  assert.equal(labelBox.label, MEDIUM, 'Retry after transient error MUST restore authentic Medium label')
  assert.equal(fs.existsSync(stateFile), false)

  // Definitive absence (2, 3, 123) and definitive File-ID mismatch -> skip restoration & retire stale state cleanly!
  for (const defMode of [2, 3, 123, 'replaced']) {
    const untouched = { label: 'S:(ML;;NW;;;HI)' }
    writeRecord()
    assert.equal(runCleanup({ stateFile, faultMode: defMode, isOrphanSweep: true, labelBox: untouched }), 'deleted')
    assert.equal(untouched.label, 'S:(ML;;NW;;;HI)', `Definitive ${defMode} must not touch label`)
    assert.equal(fs.existsSync(stateFile), false, `Definitive ${defMode} must retire stale state record`)
  }
})

// =============================================================================
// 8. [Pi R11 #2 & #3 (P1)] SetLowIntegrityLabel verifies FormatNtfsFileIdentity
//    == expectedFileId on pinned handle AND record merge NEVER adopts
//    OriginalLabelSddl / AppliedLowLabel from ANY File-ID-less legacy record!
// =============================================================================
test('[Pi R11 #2 & #3] SetLowIntegrityLabel pins expectedFileId on handle and multi-record merge ignores File-ID-less legacy label metadata', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const setLowFn = cs.match(/static void SetLowIntegrityLabel\([\s\S]*?\n    \}/)
  assert.ok(setLowFn)
  assert.match(setLowFn[0], /TryGetHandleFileIdentity\(handle, targetFileId, true, out pinnedFileId, out isReparse\)/)
  assert.match(setLowFn[0], /!String\.IsNullOrEmpty\(expectedFileId\) && !String\.Equals\(pinnedFileId, expectedFileId, StringComparison\.Ordinal\)/)
  assert.ok(
    setLowFn[0].indexOf('TryGetHandleFileIdentity(handle, targetFileId, true, out pinnedFileId, out isReparse)') <
      setLowFn[0].indexOf('SetSecurityInfo(handle, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION'),
    'SetLowIntegrityLabel MUST compare handle File-ID == expectedFileId on pinned handle BEFORE SetSecurityInfo',
  )

  const relFn = cs.match(/static void ReleasePathState\([\s\S]*?\n    \}/)
  const acqFn = cs.match(/static SharedPathState AcquirePathState\([\s\S]*?\n    \}/)
  const sweepFn = cs.match(/static void SweepOrphanSharedStates\([\s\S]*?\n    \}/)
  assert.ok(relFn && acqFn && sweepFn)
  assert.match(relFn[0], /if \(!String\.IsNullOrEmpty\(st\.FileId\) &&\s*\(String\.IsNullOrEmpty\(combinedFileId\) \|\|[\s\S]*?FileIdMatchesLiveOrLegacyNtfs\(st\.FileId, combinedFileId, activePeerNtfsFileId\)/)
  assert.match(acqFn[0], /if \(String\.IsNullOrEmpty\(fb\.FileId\)\) continue;\s*if \(hasLiveFileId && !FileIdMatchesLiveOrLegacyNtfs\(fb\.FileId, liveFileId, (?:legacyNtfsFileId|peerNtfsFileId)\)\) continue;/)
  assert.match(sweepFn[0], /if \(!String\.IsNullOrEmpty\(pState\.FileId\) &&\s*\(String\.IsNullOrEmpty\(combinedFileId\) \|\|[\s\S]*?FileIdMatchesLiveOrLegacyNtfs\(pState\.FileId, combinedFileId, sweepPeerNtfsFileId\)/)

  // Counterexample simulation reproducing Pi R11 #3:
  // Verified record for F has OriginalLabel = HIGH (or LOW), PLUS a path-only legacy record
  // with empty FileId has OriginalLabel = MEDIUM & AppliedLowLabel = true.
  // Merging MUST keep surviving holders from both, while NEVER taking OriginalLabelSddl/AppliedLowLabel
  // from the File-ID-less legacy record!
  const FID_F = 'FID:11223344:00000001:00000077'
  const MEDIUM = 'S:(ML;;NW;;;ME)'
  const HIGH = 'S:(ML;;NW;;;HI)'
  const LOW = 'S:(ML;OICI;NW;;;LW)'

  function mergeLoadedRecords(records, expectedFid) {
    let combinedFileId = expectedFid || ''
    let appliedLow = false
    let originalLabel = null
    const holders = []
    for (const r of records) {
      for (const h of r.holders) {
        if (!holders.some(x => x.id === h.id)) holders.push(h)
      }
      if (r.fileId && (!combinedFileId || r.fileId === combinedFileId)) {
        if (!combinedFileId) combinedFileId = r.fileId
        if (r.appliedLowLabel) appliedLow = true
        if (originalLabel === null || (!appliedLow && r.appliedLowLabel)) {
          originalLabel = r.originalLabelSddl
        }
      }
    }
    return { combinedFileId, appliedLow, originalLabel, holders }
  }

  // Verified F record has OriginalLabel = LOW / appliedLow = true + unverified legacy record has MEDIUM ->
  // MUST NOT let unverified legacy MEDIUM overwrite verified F record!
  const m1 = mergeLoadedRecords([
    { fileId: FID_F, appliedLowLabel: true, originalLabelSddl: LOW, holders: [{ id: 'H1' }] },
    { fileId: '', appliedLowLabel: true, originalLabelSddl: MEDIUM, holders: [{ id: 'H2' }] },
  ], FID_F)
  assert.equal(m1.originalLabel, LOW, 'File-ID-less legacy record MUST NEVER override verified File-ID record label')
  assert.equal(m1.holders.length, 2, 'Live holders from both records are still preserved')

  // Verified F record (non-low, e.g. read-only on replacement dir with HIGH) + unverified legacy record (appliedLow=true, MEDIUM) ->
  // MUST NOT set appliedLow=true or adopt MEDIUM onto F!
  const m2 = mergeLoadedRecords([
    { fileId: FID_F, appliedLowLabel: false, originalLabelSddl: HIGH, holders: [{ id: 'H1' }] },
    { fileId: '', appliedLowLabel: true, originalLabelSddl: MEDIUM, holders: [{ id: 'H2' }] },
  ], FID_F)
  assert.equal(m2.appliedLow, false)
  assert.equal(m2.originalLabel, HIGH)
})

// =============================================================================
// 9. [Pi R11 #4 (P1)] Transient workspace identity lookup error inside legacy /
//    fallback matcher MUST propagate fail-closed instead of returning false and
//    hiding live legacy holders!
// =============================================================================
test('[Pi R11 #4] SameTargetFileOrPath and MatchesCompanionState propagate transient File-ID lookup errors fail-closed instead of hiding live legacy holders', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const sameFn = cs.match(/static bool SameTargetFileOrPath\([\s\S]*?\n    \}/)
  const compFn = cs.match(/static bool MatchesCompanionState\([\s\S]*?\n    \}/)
  const sweepFn = cs.match(/static void SweepOrphanSharedStates\([\s\S]*?\n    \}/)
  assert.ok(sameFn && compFn && sweepFn)
  assert.match(sameFn[0], /bool haveTarget =[\s\S]*?TryGetNtfsFileIdentityStrict\(targetPath,(?: recordedFileId,)? out targetFid\)/)
  assert.match(sameFn[0], /bool haveRecorded = TryGetNtfsFileIdentityStrict\(recordedPath, out recordedFid\);/)
  assert.doesNotMatch(sameFn[0], /Directory\.Exists|File\.Exists/)
  assert.match(compFn[0], /if \((?:TryGetNtfsFileIdentityStrict\(anchorTarget, out liveFid\)|TryGetNtfsFileIdentities\(anchorTarget, null, true, out liveFid, out livePeerNtfsFid\))\)/)
  assert.match(sweepFn[0], /companionMatched = MatchesCompanionState\(cState, state, (?:state\.CanonicalPath|companionAnchorPath), companionHash(?:, sweepPeerNtfsFileId)?\);[\s\S]*?catch \(UnauthorizedAccessException\)\s*\{\s*peerUnreadable = true;/)

  // Deterministic counterexample simulation reproducing Pi R11 #4:
  class AccessDeniedErr extends Error {}
  class TransientIOErr extends Error {}

  function queryFidStrict(mode) {
    if (mode === 'absent') return null
    if (mode === 'eacces') throw new AccessDeniedErr('ERROR_ACCESS_DENIED (5)')
    if (mode === 'eio') throw new TransientIOErr('ERROR_IO_DEVICE (1117)')
    return mode // e.g. 'FID:1' or 'FID:2'
  }

  function sameTargetStrict(recordedMode, targetMode, recordedPath, targetPath) {
    const targetFid = queryFidStrict(targetMode)
    const recordedFid = queryFidStrict(recordedMode)
    if (recordedFid && targetFid) return recordedFid === targetFid
    if (targetFid && !recordedFid) return false // definitive absence only!
    return recordedPath.toUpperCase() === targetPath.toUpperCase()
  }

  // Transient error on recordedPath or targetPath MUST throw fail-closed (NEVER return false!)
  assert.throws(() => sameTargetStrict('eacces', 'FID:1', 'C:\\Work', 'C:\\Work'), AccessDeniedErr)
  assert.throws(() => sameTargetStrict('eio', 'FID:1', 'C:\\Work', 'C:\\Work'), TransientIOErr)
  assert.throws(() => sameTargetStrict('FID:1', 'eacces', 'C:\\Work', 'C:\\Work'), AccessDeniedErr)

  // Definitive sibling mismatch or definitive absence returns false cleanly
  assert.equal(sameTargetStrict('FID:1', 'FID:2', 'C:\\Jobs', 'C:\\jobs'), false)
  assert.equal(sameTargetStrict('absent', 'FID:1', 'C:\\Old', 'C:\\New'), false)
  assert.equal(sameTargetStrict('FID:1', 'FID:1', 'C:\\Work', 'c:\\work'), true)
})

// =============================================================================
// 10. [Pi R11 #5 (P1)] Single-holder workspace rename (OldName -> NewName, same
//     NTFS File-ID) restores OriginalLabel directly onto NewName via Win32
//     OpenFileById (FILE_ID_DESCRIPTOR dwSize=24, Type=0)!
// =============================================================================
test('[Pi R11 #5] Single-holder workspace rename restores OriginalLabel onto renamed directory via Win32 OpenFileById while skipping genuinely deleted dirs and preserving state on transient errors', t => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) Structural checks for FILE_ID_DESCRIPTOR (24 bytes), GetVolumePathNameW, OpenFileById, TryOpenPinnedHandleByNtfsFileId
  assert.match(cs, /\[StructLayout\(LayoutKind\.Explicit, Size=24\)\]\s*struct FILE_ID_DESCRIPTOR\s*\{[\s\S]*?\[FieldOffset\(0\)\] public uint dwSize;[\s\S]*?\[FieldOffset\(4\)\] public int Type;[\s\S]*?\[FieldOffset\(8\)\] public long FileId;[\s\S]*?\[FieldOffset\(16\)\] public long Reserved;[\s\S]*?\[FieldOffset\(8\)\] public FILE_ID_128 ExtendedFileId;\s*\}/)
  assert.match(cs, /static extern bool GetVolumePathNameW\(string lpszFileName, StringBuilder lpszVolumePathName, uint cchBufferLength\);/)
  assert.match(cs, /static extern SafeFileHandle OpenFileById\(SafeFileHandle hVolumeHint, ref FILE_ID_DESCRIPTOR lpFileId,/)

  const singleVolFn = cs.match(/static bool TryOpenSingleVolumeByFileId\([\s\S]*?\n    \}/)
  const byIdFn = cs.match(/static bool TryOpenPinnedHandleByNtfsFileId\([\s\S]*?\n    \}/)
  assert.ok(singleVolFn && byIdFn, 'TryOpenSingleVolumeByFileId and TryOpenPinnedHandleByNtfsFileId must exist')
  const sb = singleVolFn[0]
  assert.match(sb, /dwSize = \(uint\)Marshal\.SizeOf\(typeof\(FILE_ID_DESCRIPTOR\)\),/)
  assert.match(sb, /Type = ExtendedFileIdType,/)
  assert.match(sb, /Type = FileIdType,/)
  assert.match(sb, /FileId = \(\(long\)parsed\.LegacyFileIndexHigh << 32\) \| \(long\)parsed\.LegacyFileIndexLow,/)
  assert.match(sb, /OpenFileById\(\s*volHandle,\s*ref desc,\s*desiredAccess,[\s\S]*?FILE_FLAG_BACKUP_SEMANTICS \| FILE_FLAG_OPEN_REPARSE_POINT\)/)
  assert.match(sb, /if \(openErr == 2 \|\| openErr == 3\)/)
  assert.match(sb, /if \(openErr == 5\)\s*throw new UnauthorizedAccessException/)
  assert.match(sb, /TryGetHandleFileIdentity\(candidate, expectedFileId, true, out liveFileId, out isReparse\)/)
  assert.match(sb, /!String\.Equals\(liveFileId, expectedFileId, StringComparison\.Ordinal\)/)

  const restoreFn = cs.match(/static void RestoreMandatoryLabel\(string path, string originalSddl, string expectedFileId(?:, SafeFileHandle liveVolumeHintHandle = null)?\)\s*\{[\s\S]*?\n    \}/)
  const restoreOrigFn = cs.match(/static void RestoreSharedPathOriginals\(string targetPath, SharedPathState state(?:, SafeFileHandle liveVolumeHintHandle = null)?\)\s*\{[\s\S]*?\n    \}/)
  const relFn = cs.match(/static void ReleasePathState\([\s\S]*?\n    \}/)
  const sweepFn = cs.match(/static void SweepOrphanSharedStates\([\s\S]*?\n    \}/)
  assert.ok(restoreFn && restoreOrigFn && relFn && sweepFn)
  assert.match(restoreFn[0], /TryOpenPinnedHandleByNtfsFileId\(\s*path, expectedFileId, (?:READ_CONTROL \| )?WRITE_OWNER \| FILE_READ_ATTRIBUTES,\s*out byIdHandle, out byIdStatus, liveVolumeHintHandle\)/)
  assert.match(restoreOrigFn[0], /RestoreMandatoryLabel\(targetPath, state\.OriginalLabelSddl, state\.FileId, liveVolumeHintHandle\);/)
  assert.match(relFn[0], /RestoreSharedPathOriginals\(workspace, unified(?:, resolvedWorkspaceHandle)?\);/)
  assert.match(sweepFn[0], /TryResolvePinnedWorkspaceHandle\(\s*targetCanonical, unified\.FileId, READ_CONTROL \| FILE_READ_ATTRIBUTES/)

  // 2) File-backed simulation reproducing Pi R11 #5 single-holder rename counterexample:
  const stateDir = mkTmpDir(t, 'opencode-r11-5-openfilebyid-')
  const OLD_NAME = 'C:\\Users\\Alice\\OldName'
  const NEW_NAME = 'C:\\Users\\Alice\\NewName'
  const FID_ORIG = 'FID:feed1234:00000001:80000042'
  const FID_REPL = 'FID:feed1234:00000001:80000099'
  const MEDIUM = 'S:(ML;;NW;;;ME)'
  const HIGH = 'S:(ML;;NW;;;HI)'
  const LOW = 'S:(ML;OICI;NW;;;LW)'

  // Verify 64-bit FileId packing preserves unsigned low 32 bits (no sign extension when bit 31 is set!)
  const [, , hiHex, loHex] = FID_ORIG.split(':')
  const packed64 = (BigInt(parseInt(hiHex, 16)) << 32n) | BigInt(parseInt(loHex, 16) >>> 0)
  assert.equal(packed64, 0x0000000180000042n, 'FileId 64-bit packing must zero-extend uint fileIndexLow')

  class AccessDeniedErr extends Error {}
  class TransientIOErr extends Error {}

  const byIdVolume = new Map()
  const byPath = new Map()

  function restoreMandatoryLabelModel(targetPath, originalSddl, expectedFileId, openByIdFault = 0) {
    if (!expectedFileId) return
    const pathObj = byPath.get(targetPath)
    if (pathObj && pathObj.fileId === expectedFileId) {
      pathObj.label = originalSddl
      return
    }
    // Path missing OR replaced by a different NTFS directory -> fall back to OpenFileById!
    if (openByIdFault === 2 || openByIdFault === 87) return // genuinely deleted
    if (openByIdFault === 5) throw new AccessDeniedErr('OpenFileById ERROR_ACCESS_DENIED (5)')
    if (openByIdFault !== 0) throw new TransientIOErr(`OpenFileById error ${openByIdFault}`)
    const obj = byIdVolume.get(expectedFileId)
    if (!obj || obj.fileId !== expectedFileId) return
    obj.label = originalSddl
  }

  // Case A: Single holder lowers OldName (FID_ORIG) to LOW -> user renames OldName -> NewName
  //         AND even creates unrelated replacement OldName (FID_REPL, HIGH)!
  //         Holder exits releasing OldName -> OpenFileById restores MEDIUM onto NewName without touching replacement OldName!
  const origDir = { fileId: FID_ORIG, label: LOW }
  const replDir = { fileId: FID_REPL, label: HIGH }
  byIdVolume.set(FID_ORIG, origDir)
  byIdVolume.set(FID_REPL, replDir)
  byPath.set(NEW_NAME, origDir)
  byPath.set(OLD_NAME, replDir)

  const stateFile = path.join(stateDir, `state-${sha256(FID_ORIG)}.json`)
  fs.writeFileSync(stateFile, JSON.stringify({
    canonicalPath: OLD_NAME,
    fileId: FID_ORIG,
    originalLabelSddl: MEDIUM,
    appliedLowLabel: true,
    holders: [],
  }))

  // First simulate transient OpenFileById ERROR_ACCESS_DENIED (5) -> MUST propagate & preserve stateFile!
  assert.throws(() => {
    restoreMandatoryLabelModel(OLD_NAME, MEDIUM, FID_ORIG, 5)
    fs.unlinkSync(stateFile)
  }, AccessDeniedErr)
  assert.equal(fs.existsSync(stateFile), true, 'Transient OpenFileById error MUST preserve state file')
  assert.equal(origDir.label, LOW)

  // Retry succeeds -> restores MEDIUM onto NewName via OpenFileById and leaves replacement OldName at HIGH!
  restoreMandatoryLabelModel(OLD_NAME, MEDIUM, FID_ORIG, 0)
  fs.unlinkSync(stateFile)
  assert.equal(origDir.label, MEDIUM, 'Renamed directory NewName MUST be restored to Medium via OpenFileById')
  assert.equal(replDir.label, HIGH, 'Replacement directory at OldName MUST remain completely untouched at HIGH')
  assert.equal(fs.existsSync(stateFile), false)

  // Case B: Original directory genuinely deleted (OpenFileById returns 2 or 87) -> skips cleanly & retires state file!
  for (const delErr of [2, 87]) {
    fs.writeFileSync(stateFile, '{}')
    restoreMandatoryLabelModel(OLD_NAME, MEDIUM, FID_ORIG, delErr)
    fs.unlinkSync(stateFile)
    assert.equal(fs.existsSync(stateFile), false)
    assert.equal(replDir.label, HIGH)
  }
})

// =============================================================================
// 11. [Pi R11 #6 (P1)] ChangeRule MUST NOT skip existing inaccessible paths via
//     Directory.Exists / File.Exists gates — open directly via pinned CreateFileW
//     and return early ONLY on ERROR_FILE_NOT_FOUND (2) / ERROR_PATH_NOT_FOUND (3)!
// =============================================================================
test('[Pi R11 #6] ChangeRule removes Directory.Exists/File.Exists gates and propagates ERROR_ACCESS_DENIED (5) / IO errors fail-closed', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const changeFn = cs.match(/static void ChangeRule\([\s\S]*?\n    \}/)
  assert.ok(changeFn, 'ChangeRule must exist')
  const cb = changeFn[0]
  assert.doesNotMatch(cb, /Directory\.Exists|File\.Exists/, 'ChangeRule MUST NOT gate on Directory.Exists/File.Exists')
  assert.match(cb, /if \(openErr == 2 \|\| openErr == 3\) return;/)
  assert.match(cb, /if \(openErr == 5\)\s*throw new UnauthorizedAccessException\("Access denied opening pinned handle for DACL update on "/)
  assert.match(cb, /throw new IOException\("Failed to open pinned handle for DACL update on "/)

  // Deterministic counterexample simulation reproducing Pi R11 #6:
  class AccessDeniedErr extends Error {}
  class TransientIOErr extends Error {}

  function simChangeRuleOpen(openErr) {
    if (openErr === 2 || openErr === 3) return 'absent-noop'
    if (openErr === 5) throw new AccessDeniedErr('ERROR_ACCESS_DENIED (5)')
    if (openErr !== 0) throw new TransientIOErr(`Win32 ${openErr}`)
    return 'updated'
  }

  // Absent privateRoot (2 or 3) cleanly returns no-op
  assert.equal(simChangeRuleOpen(2), 'absent-noop')
  assert.equal(simChangeRuleOpen(3), 'absent-noop')
  // Existing inaccessible privateRoot / workspace (5) or sharing/IO error (32/1117) MUST fail closed!
  assert.throws(() => simChangeRuleOpen(5), AccessDeniedErr)
  assert.throws(() => simChangeRuleOpen(32), TransientIOErr)
  assert.throws(() => simChangeRuleOpen(1117), TransientIOErr)
  assert.equal(simChangeRuleOpen(0), 'updated')
})

// =============================================================================
// 12. Strict C# 5.0 syntax, zero prohibited APIs, and balanced lexed delimiters
// =============================================================================
test('[OC R10 Windows] WindowsLauncher.cs enforces strict C# 5.0 syntax, zero prohibited APIs, and balanced lexed delimiters', () => {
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
