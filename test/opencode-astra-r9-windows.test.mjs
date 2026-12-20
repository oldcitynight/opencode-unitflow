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
// 1. [OC R9 #4 (P1)] Transient IOException / UnauthorizedAccessException when
//    reading fallback/legacy state record MUST propagate fail-closed — ONLY
//    FileNotFoundException / DirectoryNotFoundException and explicit
//    UntrustedStateFileException may be treated as absent (null).
// =============================================================================
test('[OC R9 #4] TryLoadMatchingFallbackState & legacy load paths propagate transient IOException/UnauthorizedAccessException fail-closed instead of returning null', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) Dedicated UntrustedStateFileException subclass of IOException separates
  //    explicit security/trust rejection from transient I/O errors!
  assert.match(cs, /sealed class UntrustedStateFileException : IOException/)

  // 2) TryLoadMatchingFallbackState MUST NOT catch generic IOException or
  //    UnauthorizedAccessException, and MUST NOT mask sharing violations via File.Exists!
  const tryFbFn = cs.match(/static SharedPathState TryLoadMatchingFallbackState\([\s\S]*?\n    \}/)
  assert.ok(tryFbFn, 'TryLoadMatchingFallbackState must exist')
  const fb = tryFbFn[0]
  assert.match(fb, /catch \(FileNotFoundException\)\s*\{\s*return null;\s*\}/)
  assert.match(fb, /catch \(DirectoryNotFoundException\)\s*\{\s*return null;\s*\}/)
  assert.match(fb, /catch \(UntrustedStateFileException\)\s*\{\s*return null;\s*\}/)
  assert.doesNotMatch(
    fb,
    /catch \(IOException\)\s*\{\s*return null;\s*\}/,
    'TryLoadMatchingFallbackState MUST NEVER swallow transient IOException as null',
  )
  assert.doesNotMatch(
    fb,
    /catch \(UnauthorizedAccessException\)\s*\{\s*return null;\s*\}/,
    'TryLoadMatchingFallbackState MUST NEVER swallow UnauthorizedAccessException as null',
  )
  assert.doesNotMatch(
    fb,
    /!File\.Exists\(fallbackFile\)/,
    'TryLoadMatchingFallbackState must not let File.Exists swallow sharing violation / access denied',
  )

  // 3) OpenPinnedStateFile maps Win32 error 2 -> FileNotFoundException, 3 -> DirectoryNotFoundException,
  //    5 -> UnauthorizedAccessException, and sharing violation / other errors -> plain IOException!
  const openFn = cs.match(/static SafeFileHandle OpenPinnedStateFile\(string file, uint desiredAccess\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(openFn, 'OpenPinnedStateFile must exist')
  assert.match(openFn[0], /if \(openErr == 2\)\s*throw new FileNotFoundException/)
  assert.match(openFn[0], /if \(openErr == 3\)\s*throw new DirectoryNotFoundException/)
  assert.match(openFn[0], /if \(openErr == 5\)\s*throw new UnauthorizedAccessException/)
  assert.match(openFn[0], /throw new IOException\("Failed to open shared sandbox state file: "/)

  // 4) AcquirePathState & ReleasePathState do not hide primary/fallback files behind File.Exists
  //    and SweepOrphanSharedStates marks peerUnreadable = true for ANY transient companion I/O error!
  const acqFn = cs.match(/static SharedPathState AcquirePathState\([\s\S]*?\n    \}/)
  const relFn = cs.match(/static void ReleasePathState\([\s\S]*?\n    \}/)
  const sweepFn = cs.match(/static void SweepOrphanSharedStates\([\s\S]*?\n    \}/)
  assert.ok(acqFn && relFn && sweepFn)
  assert.match(acqFn[0], /catch \(FileNotFoundException\)\s*\{\s*primaryExisted = false;\s*\}/)
  assert.match(relFn[0], /if \(seenFiles\.Add\(CanonicalTargetPath\(fallbackFile\)\)\)/)
  assert.doesNotMatch(relFn[0], /if \(File\.Exists\(fallbackFile\) && seenFiles\.Add/)
  assert.match(sweepFn[0], /catch \(UntrustedStateFileException\)\s*\{\s*continue;\s*\}/)
  assert.doesNotMatch(sweepFn[0], /if \(companionIsPrimary\) peerUnreadable = true;/)

  // 5) Deterministic counterexample simulation reproducing OC R9 #4
  class FileNotFoundErr extends Error {}
  class DirNotFoundErr extends Error {}
  class UntrustedStateErr extends Error {}
  class SharingViolationIOErr extends Error {}
  class AccessDeniedErr extends Error {}

  const MEDIUM = 'S:(ML;;NW;;;ME)'
  const LOW = 'S:(ML;OICI;NW;;;LW)'

  function simulateFallbackLookup(faultMode) {
    const loadFallback = () => {
      if (faultMode === 'not-found') throw new FileNotFoundErr('ERROR_FILE_NOT_FOUND')
      if (faultMode === 'dir-not-found') throw new DirNotFoundErr('ERROR_PATH_NOT_FOUND')
      if (faultMode === 'untrusted') throw new UntrustedStateErr('Untrusted owner User C')
      if (faultMode === 'sharing-violation') throw new SharingViolationIOErr('ERROR_SHARING_VIOLATION (32)')
      if (faultMode === 'access-denied') throw new AccessDeniedErr('ERROR_ACCESS_DENIED (5)')
      return {
        canonicalPath: 'C:\\Users\\Alice\\Work',
        fileId: '',
        originalLabelSddl: MEDIUM,
        appliedLowLabel: true,
        holders: [{ pid: 4001, id: 'UnitFlow.ActiveFallback' }],
      }
    }
    try {
      return loadFallback()
    } catch (e) {
      if (e instanceof FileNotFoundErr || e instanceof DirNotFoundErr || e instanceof UntrustedStateErr) {
        return null
      }
      throw e
    }
  }

  // Acquire & Release with transient sharing violation on fallback MUST throw (fail closed)
  // and NEVER sample LOW as OriginalLabel or restore label prematurely!
  let liveLabel = LOW
  let primaryCreated = false
  let restoredLabel = null

  const simAcquireWithFault = faultMode => {
    const fb = simulateFallbackLookup(faultMode)
    const holders = fb ? [...fb.holders] : []
    const originalLabel = fb ? fb.originalLabelSddl : liveLabel // if fb returned null, would sample LOW!
    holders.push({ pid: 4002, id: 'UnitFlow.NewHolder' })
    primaryCreated = true
    return { holders, originalLabel }
  }

  const simReleaseWithFault = faultMode => {
    const fb = simulateFallbackLookup(faultMode)
    const holders = fb ? fb.holders.filter(h => h.id !== 'UnitFlow.Releasing') : []
    if (holders.length === 0) {
      restoredLabel = MEDIUM
    }
    return { holders, restoredLabel }
  }

  // Transient sharing violation & access denied MUST propagate fail-closed!
  assert.throws(() => simAcquireWithFault('sharing-violation'), SharingViolationIOErr)
  assert.equal(primaryCreated, false, 'Sharing violation must NOT create duplicate primary record with LOW OriginalLabel')
  assert.throws(() => simAcquireWithFault('access-denied'), AccessDeniedErr)
  assert.equal(primaryCreated, false, 'AccessDenied must NOT create duplicate primary record')

  assert.throws(() => simReleaseWithFault('sharing-violation'), SharingViolationIOErr)
  assert.equal(restoredLabel, null, 'Sharing violation during release must NOT restore OriginalLabel prematurely')
  assert.throws(() => simReleaseWithFault('access-denied'), AccessDeniedErr)
  assert.equal(restoredLabel, null, 'AccessDenied during release must NOT restore OriginalLabel prematurely')

  // Healthy fallback read adopts active holder and authentic MEDIUM OriginalLabel!
  const okAcq = simAcquireWithFault('ok')
  assert.equal(okAcq.holders.length, 2)
  assert.equal(okAcq.originalLabel, MEDIUM)

  // Genuine absence (not-found / dir-not-found) and explicit untrusted squatter cleanly return null
  assert.equal(simulateFallbackLookup('not-found'), null)
  assert.equal(simulateFallbackLookup('dir-not-found'), null)
  assert.equal(simulateFallbackLookup('untrusted'), null)
})

// =============================================================================
// 2. [OC R9 #16 (P2)] Per-user %LOCALAPPDATA% fallback reconciles own stale
//    .acl journals and admits tracked non-broad UnitFlow AppContainer SIDs
//    while strictly rejecting broad S-1-15-2-1/S-1-15-2-2, foreign AppContainers,
//    other users, and groups!
// =============================================================================
test('[OC R9 #16] Per-user %LOCALAPPDATA% fallback reconciles stale .acl journals and allows verified tracked own UnitFlow AppContainer SIDs while blocking broad/foreign SIDs', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) Structural checks in WindowsLauncher.cs
  const nonBroadFn = cs.match(/static bool IsNonBroadAppContainerOrCapabilitySid\(SecurityIdentifier sid\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(nonBroadFn, 'IsNonBroadAppContainerOrCapabilitySid must exist')
  assert.match(nonBroadFn[0], /IsBroadUntrustedPrincipal\(sid\)/)
  assert.match(nonBroadFn[0], /S-1-15-2-1/)
  assert.match(nonBroadFn[0], /S-1-15-2-2/)
  assert.match(nonBroadFn[0], /S-1-15-2-/)
  assert.match(nonBroadFn[0], /S-1-15-3-1024-/)

  const trackedFn = cs.match(/static bool IsTrackedOwnAppContainerSid\(SecurityIdentifier candidate, List<SecurityIdentifier> trackedOwnAppContainerSids\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(trackedFn, 'IsTrackedOwnAppContainerSid must exist')
  assert.match(trackedFn[0], /if \(!IsNonBroadAppContainerOrCapabilitySid\(candidate\)\) return false;/)
  assert.match(trackedFn[0], /return IsSidInList\(candidate, trackedOwnAppContainerSids\);/)

  const reconcileFn = cs.match(/static void ReconcileOwnStaleUserJournalsBeforeSingleUserCheck\(SecurityIdentifier currentUserSid\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(reconcileFn, 'ReconcileOwnStaleUserJournalsBeforeSingleUserCheck must exist')
  assert.match(reconcileFn[0], /VerifyTrustedUserJournalHandle\(metaHandle, currentUserSid\)/)
  assert.match(reconcileFn[0], /new FileStream\(file, FileMode\.Open, FileAccess\.Read(?:Write)?, FileShare\.None\)/)
  assert.match(reconcileFn[0], /Undo\(existingUserDir, existingUserDir, stale\)/)

  const collectFn = cs.match(/static List<SecurityIdentifier> CollectTrackedOwnAppContainerSids\(string workspacePath, SecurityIdentifier currentUserSid\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(collectFn, 'CollectTrackedOwnAppContainerSids must exist')
  assert.match(collectFn[0], /UnitFlowProfileNameRegex\.IsMatch\(fileNameNoExt\)/)
  assert.match(collectFn[0], /VerifyTrustedUserJournalHandle\(handle, currentUserSid\)/)
  assert.match(collectFn[0], /SameTargetFileOrPath\(journalWorkspace, workspacePath, null\)/)
  assert.match(collectFn[0], /AddDerivedUnitFlowAppContainerSids\(id, derived\)/)
  assert.match(collectFn[0], /!IsNonBroadAppContainerOrCapabilitySid\(recordedSid\) \|\| !IsSidInList\(recordedSid, derived\)/)

  const sharedFn = cs.match(/static string SharedGrantsDirectory\(string workspacePath, bool needsIntegrityLabelLock\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(sharedFn)
  assert.ok(
    sharedFn[0].indexOf('ReconcileOwnStaleUserJournalsBeforeSingleUserCheck(currentUserSid);') > 0 &&
      sharedFn[0].indexOf('ReconcileOwnStaleUserJournalsBeforeSingleUserCheck(currentUserSid);') <
        sharedFn[0].indexOf('if (IsStrictlySingleUserWorkspace(workspacePath, currentUserSid))'),
    'SharedGrantsDirectory MUST reconcile stale per-user .acl journals BEFORE IsStrictlySingleUserWorkspace runs',
  )

  const singleFn = cs.match(/static bool IsStrictlySingleUserWorkspace\(string workspacePath, SecurityIdentifier currentUserSid\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(singleFn)
  assert.match(singleFn[0], /CollectTrackedOwnAppContainerSids\(workspacePath, currentUserSid\)/)
  assert.match(singleFn[0], /IsStrictlySingleUserDacl\(daclPtr, currentUserSid, isTarget \? trackedOwnAppContainerSids : null\)/)

  // Provision opens lease with FileAccess.ReadWrite, FileShare.Read so concurrent launch can inspect it
  // while SweepStaleJournals (FileShare.None) still gets ERROR_SHARING_VIOLATION (32)!
  const provFn = cs.match(/static void Provision\([\s\S]*?\n    \}/)
  assert.ok(provFn)
  assert.match(provFn[0], /var lease = new FileStream\(record, FileMode\.Open, FileAccess\.ReadWrite, FileShare\.Read\);/)

  // Run() registers own AppContainer profile & capability SIDs in currentLaunchOwnAppContainerSids
  const runFn = cs.match(/public static int Run\(string tier,[\s\S]*?\n    \}/)
  assert.ok(runFn)
  assert.match(runFn[0], /currentLaunchOwnAppContainerSids = ownAppSids;/)

  // 2) Deterministic simulation covering concurrent launch, crash recovery, and adversarial rejections
  const SYSTEM = 'S-1-5-18'
  const ADMINS = 'S-1-5-32-544'
  const USER_A = 'S-1-5-21-1000-2000-3000-1001'
  const USER_B = 'S-1-5-21-1000-2000-3000-1002'
  const ALL_APP_PACKAGES = 'S-1-15-2-1'
  const ALL_RESTRICTED_APP_PACKAGES = 'S-1-15-2-2'
  const OWN_AC_PROFILE_1 = 'S-1-15-2-111111-222222-333333-444444-555555-666666-777777'
  const OWN_AC_CAP_1 = 'S-1-15-3-1024-111111-222222-333333-444444-555555-666666-777777-888888'
  const FOREIGN_AC_PROFILE = 'S-1-15-2-999999-888888-777777-666666-555555-444444-333333'
  const OTHER_WS_AC_CAP = 'S-1-15-3-1024-900001-900002-900003-900004-900005-900006-900007-900008'
  const BUILTIN_USERS = 'S-1-5-32-545'
  const AUTH_USERS = 'S-1-5-11'
  const DEV_GROUP = 'S-1-5-21-1000-2000-3000-513'

  const isNonBroadAc = sid => {
    if (!sid || sid === ALL_APP_PACKAGES || sid === ALL_RESTRICTED_APP_PACKAGES) return false
    if (sid.startsWith('S-1-15-2-')) return sid.split('-').length >= 8
    if (sid.startsWith('S-1-15-3-1024-')) return sid.split('-').length >= 10
    return false
  }

  function simulateSingleUserFallback({ workspacePath, currentUser, workspaceNode, ancestorNode, journals }) {
    // Step (a): sweep stale (unlocked) journals owned by currentUser BEFORE checking workspace DACL!
    const remainingJournals = []
    for (const j of journals) {
      if (j.owner === currentUser && !j.lockedLive) {
        // Stale crashed journal -> Undo removes stranded ACE from workspace DACL!
        workspaceNode.dacl = workspaceNode.dacl.filter(a => a.sid !== j.sid)
      } else {
        remainingJournals.push(j)
      }
    }
    // Step (b): collect tracked own UnitFlow AppContainer SIDs from remaining live trusted journals for THIS workspace
    const tracked = new Set()
    for (const j of remainingJournals) {
      if (j.owner !== currentUser || !j.app || j.workspace !== workspacePath) continue
      for (const s of j.derivedSids) {
        if (isNonBroadAc(s)) tracked.add(s)
      }
    }
    const checkDacl = (dacl, allowTracked) => {
      if (!dacl) return false
      for (const ace of dacl) {
        if (ace.type === 'deny') continue
        if (ace.type !== 'allow') return false
        if (ace.sid === SYSTEM || ace.sid === ADMINS || ace.sid === currentUser) continue
        if (allowTracked && isNonBroadAc(ace.sid) && tracked.has(ace.sid)) continue
        return false
      }
      return true
    }
    if (workspaceNode.owner !== currentUser) return { ok: false, reason: 'not-self-owned' }
    if (!checkDacl(workspaceNode.dacl, true)) return { ok: false, reason: 'workspace-dacl-rejected' }
    if (!workspaceNode.protected) {
      if (!ancestorNode || ![SYSTEM, ADMINS, currentUser].includes(ancestorNode.owner)) {
        return { ok: false, reason: 'ancestor-owner-rejected' }
      }
      // Ancestors NEVER allow tracked AppContainer SIDs!
      if (!checkDacl(ancestorNode.dacl, false) || !ancestorNode.protected) {
        return { ok: false, reason: 'ancestor-dacl-rejected' }
      }
    }
    return { ok: true, dir: `UserGrants(${currentUser})` }
  }

  const wsPath = 'C:\\Users\\Alice\\PrivateRepo'
  const baseDacl = [{ type: 'allow', sid: SYSTEM }, { type: 'allow', sid: ADMINS }, { type: 'allow', sid: USER_A }]

  // Case A: Concurrent second launch while Launch 1 (AppContainer) is STILL ALIVE with its capability SID on DACL -> ALLOWED!
  assert.deepEqual(
    simulateSingleUserFallback({
      workspacePath: wsPath,
      currentUser: USER_A,
      workspaceNode: { owner: USER_A, protected: true, dacl: [...baseDacl, { type: 'allow', sid: OWN_AC_CAP_1 }] },
      ancestorNode: null,
      journals: [{ owner: USER_A, lockedLive: true, app: true, workspace: wsPath, sid: OWN_AC_CAP_1, derivedSids: [OWN_AC_PROFILE_1, OWN_AC_CAP_1] }],
    }),
    { ok: true, dir: `UserGrants(${USER_A})` },
    'Concurrent second AppContainer launch MUST succeed on single-user workspace',
  )

  // Case B: Concurrent second launch when Launch 1 granted its specific AppContainer profile SID (S-1-15-2-...) -> ALLOWED!
  assert.deepEqual(
    simulateSingleUserFallback({
      workspacePath: wsPath,
      currentUser: USER_A,
      workspaceNode: { owner: USER_A, protected: true, dacl: [...baseDacl, { type: 'allow', sid: OWN_AC_PROFILE_1 }] },
      ancestorNode: null,
      journals: [{ owner: USER_A, lockedLive: true, app: true, workspace: wsPath, sid: OWN_AC_PROFILE_1, derivedSids: [OWN_AC_PROFILE_1, OWN_AC_CAP_1] }],
    }),
    { ok: true, dir: `UserGrants(${USER_A})` },
  )

  // Case C: Interrupted/crashed first launch left stranded AppContainer SID + unlocked stale .acl journal ->
  //         reconciled BEFORE single-user gate -> recovery succeeds AND stranded ACE is removed!
  const strandedWs = { owner: USER_A, protected: true, dacl: [...baseDacl, { type: 'allow', sid: OWN_AC_PROFILE_1 }] }
  assert.deepEqual(
    simulateSingleUserFallback({
      workspacePath: wsPath,
      currentUser: USER_A,
      workspaceNode: strandedWs,
      ancestorNode: null,
      journals: [{ owner: USER_A, lockedLive: false, app: true, workspace: wsPath, sid: OWN_AC_PROFILE_1, derivedSids: [OWN_AC_PROFILE_1, OWN_AC_CAP_1] }],
    }),
    { ok: true, dir: `UserGrants(${USER_A})` },
    'Crash recovery MUST reconcile stranded AppContainer journal before single-user check',
  )
  assert.equal(strandedWs.dacl.some(a => a.sid === OWN_AC_PROFILE_1), false, 'Stranded ACE must be swept cleanly')

  // Case D: Broad App Packages (S-1-15-2-1, S-1-15-2-2), foreign AppContainer SID,
  //         another workspace's AppContainer SID, User B, and groups -> ALL REJECTED FAIL-CLOSED!
  for (const forbiddenSid of [
    ALL_APP_PACKAGES,
    ALL_RESTRICTED_APP_PACKAGES,
    FOREIGN_AC_PROFILE,
    OTHER_WS_AC_CAP,
    USER_B,
    BUILTIN_USERS,
    AUTH_USERS,
    DEV_GROUP,
  ]) {
    const res = simulateSingleUserFallback({
      workspacePath: wsPath,
      currentUser: USER_A,
      workspaceNode: { owner: USER_A, protected: true, dacl: [...baseDacl, { type: 'allow', sid: forbiddenSid }] },
      ancestorNode: null,
      journals: [
        { owner: USER_A, lockedLive: true, app: true, workspace: wsPath, sid: OWN_AC_CAP_1, derivedSids: [OWN_AC_PROFILE_1, OWN_AC_CAP_1, ALL_APP_PACKAGES, ALL_RESTRICTED_APP_PACKAGES] },
        { owner: USER_A, lockedLive: true, app: true, workspace: 'C:\\Users\\Alice\\OtherRepo', sid: OTHER_WS_AC_CAP, derivedSids: [OTHER_WS_AC_CAP] },
      ],
    })
    assert.equal(res.ok, false, `Workspace DACL with forbidden SID ${forbiddenSid} MUST fail closed`)
  }

  // Case E: Ancestor directory containing even own tracked AppContainer SID -> REJECTED!
  assert.equal(
    simulateSingleUserFallback({
      workspacePath: wsPath,
      currentUser: USER_A,
      workspaceNode: { owner: USER_A, protected: false, dacl: [...baseDacl] },
      ancestorNode: { owner: USER_A, protected: true, dacl: [...baseDacl, { type: 'allow', sid: OWN_AC_CAP_1 }] },
      journals: [{ owner: USER_A, lockedLive: true, app: true, workspace: wsPath, sid: OWN_AC_CAP_1, derivedSids: [OWN_AC_PROFILE_1, OWN_AC_CAP_1] }],
    }).ok,
    false,
    'Ancestor DACLs must NEVER admit tracked AppContainer SIDs',
  )
})

// =============================================================================
// 3. [OC R9 #17 (P2)] ReleasePathState saves surviving holders to the primary
//    File-ID state path (with FileId = liveFileId) and deletes the superseded
//    legacy pathname-hash file so a later directory rename NEVER strands them!
// =============================================================================
test('[OC R9 #17] ReleasePathState migrates surviving holders from legacy pathname hash to primary File-ID path and deletes superseded fallback file', t => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const relFn = cs.match(/static void ReleasePathState\([\s\S]*?\n    \}/)
  assert.ok(relFn, 'ReleasePathState must exist')
  const rb = relFn[0]
  assert.match(rb, /string primaryPath = primary\.FilePath;/)
  assert.match(rb, /unified\.FileId = (?:liveFileId|preferredFileId);\s*primaryPath = SharedStateFile\(primary\.Directory, (?:pathHash|ComputeStateHashFromFileId\(preferredFileId\))\);/)
  const syncFn = cs.match(/static void SaveRollingNtfsStateAndRetireSuperseded\([\s\S]*?\n    \}/)
  assert.ok(syncFn, 'SaveRollingNtfsStateAndRetireSuperseded must exist')
  assert.match(rb, /SaveRollingNtfsStateAndRetireSuperseded\(|SaveSharedState\(primaryPath, unified, workspaceOwner, primary\.IsPerUser, extraWriters(?:, resolvedWorkspaceHandle)?\);/)
  // Must collect writers from ALL loaded files (starting from i = 0, not i = 1!)
  assert.match(rb, /for \(int i = 0; i < loaded\.Count; \+\+i\)[\s\S]*CollectAuthorizedWritersFromFile\(loaded\[i\]\.FilePath/)
  // Must delete ALL superseded files AFTER saving authoritative File-ID state!
  assert.ok(
    syncFn[0].lastIndexOf('SaveSharedState(') < syncFn[0].indexOf('DeleteStateFileDirect(cand);'),
    'ReleasePathState MUST save primary File-ID state BEFORE deleting superseded legacy fallback file',
  )

  // File-backed simulation reproducing OC R9 #17 counterexample:
  // Legacy pathname-keyed record has 2 live holders -> File-ID lookup now works ->
  // Holder 1 releases -> surviving Holder 2 is saved to primary File-ID path, legacy file deleted ->
  // Directory is renamed -> Holder 2 releases via File-ID and restores authentic MEDIUM label!
  const stateDir = mkTmpDir(t, 'opencode-r9-17-migrate-')
  const wsPath = 'C:\\Users\\Alice\\WorkBeforeRename'
  const renamedPath = 'C:\\Users\\Alice\\WorkAfterRename'
  const FID = 'FID:feedface:00000001:00000077'
  const MEDIUM = 'S:(ML;;NW;;;ME)'
  const LOW = 'S:(ML;OICI;NW;;;LW)'

  const fallbackPath = path.join(stateDir, `state-${sha256(wsPath.toUpperCase())}.json`)
  const primaryPath = path.join(stateDir, `state-${sha256(FID)}.json`)

  let currentDirPath = wsPath
  let currentLabel = LOW
  const livePids = new Set([5001, 5002])

  fs.writeFileSync(fallbackPath, JSON.stringify({
    canonicalPath: wsPath,
    fileId: '',
    originalLabelSddl: MEDIUM,
    appliedLowLabel: true,
    wasNullDacl: false,
    holders: [
      { pid: 5001, id: 'UnitFlow.Holder1' },
      { pid: 5002, id: 'UnitFlow.Holder2' },
    ],
  }))

  function simReleaseMigrating(targetPath, releasingId) {
    const liveFileId = targetPath === currentDirPath ? FID : null
    const primaryHash = sha256(liveFileId ?? targetPath.toUpperCase())
    const fbHash = sha256(targetPath.toUpperCase())
    const loaded = []
    for (const h of [primaryHash, ...(fbHash !== primaryHash ? [fbHash] : [])]) {
      const f = path.join(stateDir, `state-${h}.json`)
      if (!fs.existsSync(f)) continue
      const st = JSON.parse(fs.readFileSync(f, 'utf8'))
      st.holders = st.holders.filter(x => x.id !== releasingId && livePids.has(x.pid))
      loaded.push({ filePath: f, state: st })
    }
    if (!loaded.length) return
    const combinedHolders = []
    let combinedFileId = ''
    for (const entry of loaded) {
      if (!combinedFileId && entry.state.fileId) combinedFileId = entry.state.fileId
      for (const h of entry.state.holders) {
        if (!combinedHolders.some(x => x.id === h.id)) combinedHolders.push(h)
      }
    }
    const unified = {
      canonicalPath: targetPath,
      fileId: combinedFileId,
      originalLabelSddl: loaded[0].state.originalLabelSddl,
      appliedLowLabel: loaded.some(e => e.state.appliedLowLabel),
      wasNullDacl: loaded.some(e => e.state.wasNullDacl),
      holders: combinedHolders,
    }
    if (combinedHolders.length === 0) {
      if (unified.appliedLowLabel && unified.fileId && unified.fileId === liveFileId) {
        currentLabel = unified.originalLabelSddl
      }
      for (const entry of loaded) fs.unlinkSync(entry.filePath)
    } else {
      let savePath = loaded[0].filePath
      if (liveFileId) {
        unified.fileId = liveFileId
        savePath = path.join(stateDir, `state-${primaryHash}.json`)
      }
      fs.writeFileSync(savePath, JSON.stringify(unified))
      for (const entry of loaded) {
        if (entry.filePath !== savePath && fs.existsSync(entry.filePath)) {
          fs.unlinkSync(entry.filePath)
        }
      }
    }
  }

  // Release Holder 1 while Holder 2 is alive -> MUST migrate to primaryPath & delete fallbackPath!
  livePids.delete(5001)
  simReleaseMigrating(wsPath, 'UnitFlow.Holder1')
  assert.equal(fs.existsSync(primaryPath), true, 'Surviving holder MUST be migrated to primary File-ID state path')
  assert.equal(fs.existsSync(fallbackPath), false, 'Superseded legacy pathname-hash file MUST be deleted')
  const migrated = JSON.parse(fs.readFileSync(primaryPath, 'utf8'))
  assert.equal(migrated.fileId, FID)
  assert.equal(migrated.originalLabelSddl, MEDIUM)
  assert.deepEqual(migrated.holders, [{ pid: 5002, id: 'UnitFlow.Holder2' }])
  assert.equal(currentLabel, LOW)

  // Now workspace directory is renamed! Holder 2 releases via renamedPath (same FID!) ->
  // finds primaryPath and restores authentic MEDIUM label cleanly!
  currentDirPath = renamedPath
  livePids.delete(5002)
  simReleaseMigrating(renamedPath, 'UnitFlow.Holder2')
  assert.equal(currentLabel, MEDIUM, 'Surviving holder after directory rename MUST still find migrated File-ID record and restore Medium label')
  assert.equal(fs.existsSync(primaryPath), false)
})

// =============================================================================
// 4. [OC R9 #18 (P2)] 1 MiB state-file limit bounds actual reads on the EXACT
//    pinned SafeFileHandle via ReadPinnedBoundedStateFile (ZERO File.ReadAllText!)
// =============================================================================
test('[OC R9 #18] WindowsLauncher.cs replaces ALL File.ReadAllText state reads with pinned-handle bounded ReadPinnedBoundedStateFile', t => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) ZERO File.ReadAllText anywhere in WindowsLauncher.cs!
  assert.doesNotMatch(cs, /File\.ReadAllText/, 'WindowsLauncher.cs must have ZERO unbounded File.ReadAllText calls')

  // 2) ReadPinnedBoundedStateFile reads from the pinned SafeFileHandle via FileStream(..., FileAccess.Read, 4096, false)
  //    bounded strictly to maxBytes + 1 bytes and throws before allocating any unbounded string!
  const readerFn = cs.match(/static string ReadPinnedBoundedStateFile\(SafeFileHandle handle, int maxBytes = MAX_SHARED_STATE_BYTES\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(readerFn, 'ReadPinnedBoundedStateFile(SafeFileHandle handle, int maxBytes = MAX_SHARED_STATE_BYTES) must exist')
  const rb = readerFn[0]
  assert.match(rb, /DuplicatePinnedFileHandle\(handle\)/)
  assert.match(rb, /new FileStream\(dup, FileAccess\.Read, 4096, false\)/)
  assert.match(rb, /int remaining = \(maxBytes \+ 1\) - totalBytes;/)
  assert.match(rb, /if \(totalBytes > maxBytes\)\s*throw new IOException\("Shared sandbox state file exceeds maximum allowed size"\);/)
  assert.match(rb, /new UTF8Encoding\(false, true\)\.GetString\(rawBytes, offset, rawBytes\.Length - offset\)/)

  // 3) LoadSharedState opens ONE pinned SafeFileHandle per load, verifies pre-read & post-read metadata/owner
  //    on THAT SAME handle, and uses ReadPinnedBoundedStateFile for BOTH initial and post-read verification reads!
  const loadFn = cs.match(/static SharedPathState LoadSharedState\(string file, SecurityIdentifier workspaceOwnerSid, string workspacePath(?:, SafeFileHandle workspaceHandle = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(loadFn)
  const lb = loadFn[0]
  const readCalls = lb.match(/ReadPinnedBoundedStateFile\(handle, MAX_SHARED_STATE_BYTES\)/g) || []
  assert.equal(readCalls.length, 3, 'LoadSharedState must use ReadPinnedBoundedStateFile for orphan pre-read, orphan post-read, and direct read')
  assert.match(lb, /postInfo\.FileSizeHigh != preInfo\.FileSizeHigh/)
  assert.match(lb, /postInfo\.LastWriteTimeHigh != preInfo\.LastWriteTimeHigh/)
  assert.match(lb, /postInfo\.NumberOfLinks != 1/)

  // 4) Real file-backed bounded reader test verifying exact 1 MiB passes, 1 MiB + 1 rejects BEFORE decoding,
  //    and mid-stream file growth (> 1 MiB) is caught immediately!
  const dir = mkTmpDir(t, 'opencode-r9-18-bounded-')
  const MAX_BYTES = 1024 * 1024

  function readPinnedBoundedFd(fd, maxBytes = MAX_BYTES) {
    const chunks = []
    let totalBytes = 0
    let pos = 0
    const buf = Buffer.alloc(4096)
    while (true) {
      const remaining = (maxBytes + 1) - totalBytes
      const toRead = Math.min(buf.length, remaining)
      const n = fs.readSync(fd, buf, 0, toRead, pos)
      if (n <= 0) break
      pos += n
      totalBytes += n
      if (totalBytes > maxBytes) {
        throw new Error('Shared sandbox state file exceeds maximum allowed size')
      }
      chunks.push(Buffer.from(buf.subarray(0, n)))
    }
    let raw = Buffer.concat(chunks, totalBytes)
    if (raw.length >= 3 && raw[0] === 0xef && raw[1] === 0xbb && raw[2] === 0xbf) {
      raw = raw.subarray(3)
    }
    return new TextDecoder('utf-8', { fatal: true }).decode(raw)
  }

  // Exact 1 MiB succeeds cleanly
  const exactFile = path.join(dir, 'exact.json')
  fs.writeFileSync(exactFile, 'a'.repeat(MAX_BYTES))
  const exactFd = fs.openSync(exactFile, 'r')
  try {
    assert.equal(readPinnedBoundedFd(exactFd).length, MAX_BYTES)
  } finally {
    fs.closeSync(exactFd)
  }

  // 1 MiB + 1 fails immediately without reading beyond MAX_BYTES + 1
  const overFile = path.join(dir, 'over.json')
  fs.writeFileSync(overFile, 'b'.repeat(MAX_BYTES + 8192))
  const overFd = fs.openSync(overFile, 'r')
  try {
    assert.throws(() => readPinnedBoundedFd(overFd), /exceeds maximum allowed size/)
  } finally {
    fs.closeSync(overFd)
  }

  // UTF-8 BOM stripped cleanly; invalid UTF-8 rejected!
  const bomFile = path.join(dir, 'bom.json')
  fs.writeFileSync(bomFile, Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('{"ok":true}', 'utf8')]))
  const bomFd = fs.openSync(bomFile, 'r')
  try {
    assert.equal(readPinnedBoundedFd(bomFd), '{"ok":true}')
  } finally {
    fs.closeSync(bomFd)
  }

  const badUtf8File = path.join(dir, 'badutf8.json')
  fs.writeFileSync(badUtf8File, Buffer.from([0xff, 0xfe, 0xfd]))
  const badFd = fs.openSync(badUtf8File, 'r')
  try {
    assert.throws(() => readPinnedBoundedFd(badFd))
  } finally {
    fs.closeSync(badFd)
  }
})

// =============================================================================
// 5. [DSH R12 #3 (P1)] VerifyLiveNtfsFileIdentity & RestoreMandatoryLabel MUST
//    strictly FAIL CLOSED on null/empty expectedFileId so legacy .acl journals
//    or legacy state files missing File-ID NEVER relabel a recreated directory!
// =============================================================================
test('[DSH R12 #3] VerifyLiveNtfsFileIdentity, RestoreMandatoryLabel, RestoreSharedPathOriginals, and ReleasePathState fail closed on missing/empty File-ID', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) VerifyLiveNtfsFileIdentity returns false on null/empty expectedFileId
  const verifyFidFn = cs.match(/static bool VerifyLiveNtfsFileIdentity\(string path, string expectedFileId\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(verifyFidFn, 'VerifyLiveNtfsFileIdentity must exist')
  assert.match(verifyFidFn[0], /if \(String\.IsNullOrEmpty\(path\) \|\| String\.IsNullOrEmpty\(expectedFileId\)\) return false;/)
  assert.doesNotMatch(verifyFidFn[0], /if \(String\.IsNullOrEmpty\(expectedFileId\)\) return true;/)

  // 2) RestoreMandatoryLabel returns immediately when expectedFileId is null/empty AND unconditionally checks liveFileId === expectedFileId!
  const restoreLabelFn = cs.match(/static void RestoreMandatoryLabel\(string path, string originalSddl, string expectedFileId(?:, SafeFileHandle liveVolumeHintHandle = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(restoreLabelFn)
  assert.match(restoreLabelFn[0], /if \(String\.IsNullOrEmpty\(expectedFileId\)\) return;/)
  assert.doesNotMatch(restoreLabelFn[0], /if \(!String\.IsNullOrEmpty\(expectedFileId\)\)\s*\{/)

  // 3) RestoreSharedPathOriginals unconditionally fails closed on missing/empty state.FileId before RestoreMandatoryLabel
  const restoreOrigFn = cs.match(/static void RestoreSharedPathOriginals\(string targetPath, SharedPathState state(?:, SafeFileHandle liveVolumeHintHandle = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(restoreOrigFn)
  assert.match(restoreOrigFn[0], /if \(String\.IsNullOrEmpty\(state\.FileId\)\) return;/)
  assert.match(restoreOrigFn[0], /RestoreMandatoryLabel\(targetPath, state\.OriginalLabelSddl, state\.FileId(?:, liveVolumeHintHandle)?\);/)
  assert.doesNotMatch(restoreOrigFn[0], /if \(!String\.IsNullOrEmpty\(state\.FileId\) && !VerifyLiveNtfsFileIdentity/)

  // 4) ReleasePathState MUST NOT backfill combinedFileId = liveFileId before RestoreSharedPathOriginals!
  const relFn = cs.match(/static void ReleasePathState\([\s\S]*?\n    \}/)
  assert.ok(relFn)
  const beforeRestoreSlice = relFn[0].slice(0, relFn[0].indexOf('RestoreSharedPathOriginals(workspace, unified);'))
  assert.doesNotMatch(
    beforeRestoreSlice,
    /combinedFileId = liveFileId;/,
    'ReleasePathState must NEVER synthesize combinedFileId from live directory before restoring label',
  )

  // 5) Deterministic simulation: recreated replacement directory with custom HIGH label
  //    MUST NEVER be relabeled by legacy .acl journal or legacy state file lacking File-ID!
  const HIGH = 'S:(ML;;NW;;;HI)'
  const MEDIUM = 'S:(ML;;NW;;;ME)'
  const NEW_FID = 'FID:11223344:00000001:00000099'
  const liveDir = { path: 'C:\\Users\\Alice\\Recreated', fileId: NEW_FID, label: HIGH, saclWrites: 0 }

  function verifyLiveFid(targetPath, expectedFileId) {
    if (!targetPath || !expectedFileId) return false
    return targetPath === liveDir.path && liveDir.fileId === expectedFileId
  }
  function restoreLabelStrict(targetPath, originalSddl, expectedFileId) {
    if (!verifyLiveFid(targetPath, expectedFileId)) return false
    liveDir.label = originalSddl
    liveDir.saclWrites++
    return true
  }

  for (const emptyFid of [null, undefined, '']) {
    assert.equal(verifyLiveFid(liveDir.path, emptyFid), false)
    assert.equal(restoreLabelStrict(liveDir.path, MEDIUM, emptyFid), false)
  }
  assert.equal(liveDir.label, HIGH, 'Recreated directory label MUST remain untouched when expectedFileId is missing/empty')
  assert.equal(liveDir.saclWrites, 0)

  // Matching explicit File-ID restores cleanly!
  assert.equal(restoreLabelStrict(liveDir.path, MEDIUM, NEW_FID), true)
  assert.equal(liveDir.label, MEDIUM)
  assert.equal(liveDir.saclWrites, 1)
})

// =============================================================================
// 6. [DSH R12 #8 (P2)] %ProgramData%\UnitFlow\grants ACL grants non-inheriting
//    ListDirectory | CreateFiles | AppendData | Traverse | ReadPermissions |
//    ReadAttributes | Synchronize to AuthenticatedUsers (zero Delete /
//    WriteAttributes / ChangePermissions / TakeOwnership) so Owner A can
//    enumerate and sweep User B's orphan state files!
// =============================================================================
test('[DSH R12 #8] BuildStickySharedGrantsDirSecurity grants non-inheriting ListDirectory to AuthenticatedUsers without forbidden bits', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const stickyFn = cs.match(/static DirectorySecurity BuildStickySharedGrantsDirSecurity\(\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(stickyFn)
  const sb = stickyFn[0]
  assert.match(sb, /WellKnownSidType\.AuthenticatedUserSid, null\),\s*FileSystemRights\.ListDirectory \| FileSystemRights\.CreateFiles \| FileSystemRights\.AppendData \|\s*FileSystemRights\.Traverse \| FileSystemRights\.ReadPermissions \| FileSystemRights\.ReadAttributes \|\s*FileSystemRights\.Synchronize,\s*InheritanceFlags\.None,\s*PropagationFlags\.None,\s*AccessControlType\.Allow/)
  assert.doesNotMatch(sb, /FileSystemRights\.(?:Modify|Delete|DeleteSubdirectoriesAndFiles|WriteAttributes|WriteExtendedAttributes|ChangePermissions|TakeOwnership)/)

  // Verify exact Win32 permission bit math with ListDirectory (0x1):
  const LIST_DIRECTORY = 0x00000001
  const CREATE_FILES = 0x00000002
  const APPEND_DATA = 0x00000004
  const TRAVERSE = 0x00000020
  const READ_ATTRIBUTES = 0x00000080
  const READ_PERMISSIONS = 0x00020000
  const SYNCHRONIZE = 0x00100000
  const authMask = LIST_DIRECTORY | CREATE_FILES | APPEND_DATA | TRAVERSE | READ_ATTRIBUTES | READ_PERMISSIONS | SYNCHRONIZE
  assert.equal(authMask, 0x001200a7)

  const forbidden = Number.parseInt(cs.match(/const uint SHARED_DIR_FORBIDDEN_MASK = 0x([0-9A-Fa-f]+)u;/)[1], 16)
  const untrustedWrite = Number.parseInt(cs.match(/const uint SHARED_DIR_UNTRUSTED_WRITE_MASK = 0x([0-9A-Fa-f]+)u;/)[1], 16)

  assert.equal(authMask & forbidden, 0, 'AuthenticatedUsers grants dir mask including ListDirectory must have zero overlap with SHARED_DIR_FORBIDDEN_MASK')
  assert.equal(LIST_DIRECTORY & untrustedWrite, 0, 'ListDirectory must remain allowed on grants dir')
  // Forbidden bits must still be rejected on AuthenticatedUsers!
  for (const [name, bit] of [
    ['Delete', 0x00010000],
    ['DeleteChild', 0x00000040],
    ['WriteAttributes', 0x00000100],
    ['WriteExtendedAttributes', 0x00000010],
    ['ChangePermissions', 0x00040000],
    ['TakeOwnership', 0x00080000],
  ]) {
    assert.equal(authMask & bit, 0, `AuthenticatedUsers must NOT hold ${name}`)
    assert.notEqual(forbidden & bit, 0, `SHARED_DIR_FORBIDDEN_MASK must reject ${name}`)
  }
})

// =============================================================================
// 7 & 8. [DSH R12 #9 (P2) + Pi R9 #8 (P1)] Machine-wide %ProgramData% state
//    files grant FullControl ONLY to SYSTEM, Administrators, and a verified
//    individual SidTypeUser (or SYSTEM/Admin) workspaceOwnerSid — NEVER to a
//    named non-admin group owner AND NEVER to non-owner authorized user B!
// =============================================================================
test('[DSH R12 #9 + Pi R9 #8] TrustedStateSids, BuildWorkspaceBoundStateFileSecurity, and SaveSharedState never grant FullControl to non-owner B or ANY ACE to a group workspace owner', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) IsTrustedWorkspaceOwnerSid admits ONLY SYSTEM, Administrators, or verified SidTypeUser!
  const ownerHelper = cs.match(/static bool IsTrustedWorkspaceOwnerSid\(SecurityIdentifier sid(?:, bool propagateTransientErrors = false)?(?:, List<SecurityIdentifier> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(ownerHelper, 'IsTrustedWorkspaceOwnerSid must exist')
  assert.match(ownerHelper[0], /if \(IsAdminOrSystemSid\(sid\)\) return true;/)
  assert.match(ownerHelper[0], /if \(IsBroadUntrustedPrincipal\(sid\)\) return false;/)
  assert.match(ownerHelper[0], /return IsIndividualUserSid\(sid(?:, propagateTransientErrors)?(?:, knownActiveSandboxSids)?\);/)

  // 2) TrustedStateSids includes workspaceOwnerSid ONLY when IsTrustedWorkspaceOwnerSid(workspaceOwnerSid)!
  const trustedFn = cs.match(/static List<SecurityIdentifier> TrustedStateSids\(SecurityIdentifier workspaceOwnerSid(?:, bool propagateTransientErrors = false)?(?:, List<SecurityIdentifier> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(trustedFn)
  assert.match(trustedFn[0], /IsTrustedWorkspaceOwnerSid\(workspaceOwnerSid(?:, propagateTransientErrors)?(?:, knownActiveSandboxSids)?\)/)

  // 3) BuildWorkspaceBoundStateFileSecurity grants FullControl ONLY to SYSTEM, Admins, and trustedWorkspaceOwner,
  //    and grants non-owner currentUserSid strictly AUTHORIZED_USER_STATE_FILE_RIGHTS!
  const wsSecFn = cs.match(/static FileSecurity BuildWorkspaceBoundStateFileSecurity\(SecurityIdentifier workspaceOwnerSid(?:, bool propagateTransientErrors = false)?(?:, List<SecurityIdentifier> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(wsSecFn)
  assert.match(wsSecFn[0], /SecurityIdentifier trustedWorkspaceOwner = IsTrustedWorkspaceOwnerSid\(workspaceOwnerSid(?:, propagateTransientErrors)?(?:, knownActiveSandboxSids)?\)\s*\? workspaceOwnerSid : null;/)
  assert.match(wsSecFn[0], /new FileSystemAccessRule\(trustedWorkspaceOwner, FileSystemRights\.FullControl, AccessControlType\.Allow\)/)
  assert.match(wsSecFn[0], /new FileSystemAccessRule\(currentUserSid, AUTHORIZED_USER_STATE_FILE_RIGHTS, AccessControlType\.Allow\)/)
  assert.doesNotMatch(
    wsSecFn[0],
    /new FileSystemAccessRule\(currentUserSid, FileSystemRights\.FullControl/,
    'Non-owner currentUserSid MUST NEVER receive FullControl in BuildWorkspaceBoundStateFileSecurity',
  )

  // 4) SaveSharedState NEVER grants FullControl to preservedAuthorizedWriters or additionalAuthorizedWriters
  //    (even when a non-owner previously owned the state file!) and requires IsIndividualUserSid!
  const saveFn = cs.match(/static void SaveSharedState\([\s\S]*?\n    \}/)
  assert.ok(saveFn)
  assert.doesNotMatch(
    saveFn[0],
    /FileSystemRights\.FullControl/,
    'SaveSharedState must NEVER escalate preserved/additional non-owner writers to FullControl',
  )
  assert.match(saveFn[0], /!IsIndividualUserSid\(writerSid(?:, true)?(?:, knownActiveSandboxSids)?\)/)

  // 5) Exhaustive multi-user + group-owned workspace ACL simulation
  const SID_TYPE_USER = 1
  const SID_TYPE_GROUP = 2
  const SID_TYPE_ALIAS = 4
  const SYSTEM = 'S-1-5-18'
  const ADMINS = 'S-1-5-32-544'
  const USER_A = 'S-1-5-21-1000-2000-3000-1001'
  const USER_B = 'S-1-5-21-1000-2000-3000-1002'
  const GROUP_DEVS = 'S-1-5-21-1000-2000-3000-513'
  const LOCAL_GROUP_TEAM = 'S-1-5-21-1000-2000-3000-1100'

  const sidUse = new Map([
    [USER_A, SID_TYPE_USER],
    [USER_B, SID_TYPE_USER],
    [GROUP_DEVS, SID_TYPE_GROUP],
    [LOCAL_GROUP_TEAM, SID_TYPE_ALIAS],
  ])
  const isAdminOrSys = s => s === SYSTEM || s === ADMINS
  const isIndividual = s => !isAdminOrSys(s) && sidUse.get(s) === SID_TYPE_USER
  const isTrustedOwner = s => Boolean(s && (isAdminOrSys(s) || isIndividual(s)))

  function buildSharedAclModel({ currentUser, workspaceOwner, existingWriters = [], wsAuthorizedUsers = [] }) {
    const acl = new Map([
      [SYSTEM, 'FullControl'],
      [ADMINS, 'FullControl'],
    ])
    const trustedOwner = isTrustedOwner(workspaceOwner) ? workspaceOwner : null
    if (trustedOwner && !acl.has(trustedOwner)) {
      acl.set(trustedOwner, 'FullControl')
    }
    if (currentUser && !acl.has(currentUser)) {
      acl.set(currentUser, 'AuthorizedUserStateFileRights')
    }
    for (const w of [...existingWriters, ...wsAuthorizedUsers]) {
      if (isIndividual(w) && !acl.has(w)) {
        acl.set(w, 'AuthorizedUserStateFileRights')
      }
    }
    return acl
  }

  // DSH R12 #9: Non-owner authorized User B saves/updates state on Owner A's workspace ->
  //             Owner A gets FullControl; User B gets STRICTLY AuthorizedUserStateFileRights (NO FullControl/WRITE_DAC)!
  const aclByB = buildSharedAclModel({ currentUser: USER_B, workspaceOwner: USER_A, wsAuthorizedUsers: [USER_B] })
  assert.equal(aclByB.get(SYSTEM), 'FullControl')
  assert.equal(aclByB.get(ADMINS), 'FullControl')
  assert.equal(aclByB.get(USER_A), 'FullControl')
  assert.equal(aclByB.get(USER_B), 'AuthorizedUserStateFileRights', 'Non-owner User B MUST NOT receive FullControl')

  // DSH R12 #9: Owner A subsequently updates the state file User B originally created ->
  //             User B STILL gets strictly AuthorizedUserStateFileRights (NEVER escalated to FullControl)!
  const aclByAAfterB = buildSharedAclModel({ currentUser: USER_A, workspaceOwner: USER_A, existingWriters: [USER_B], wsAuthorizedUsers: [USER_B] })
  assert.equal(aclByAAfterB.get(USER_A), 'FullControl')
  assert.equal(aclByAAfterB.get(USER_B), 'AuthorizedUserStateFileRights', 'Updating B-created file MUST NOT escalate B to FullControl')

  // Pi R9 #8: Named non-admin domain group (GROUP_DEVS) or local group (LOCAL_GROUP_TEAM) owns workspace ->
  //           Group MUST receive ZERO ACE (not FullControl, not even read/write)!
  for (const groupOwner of [GROUP_DEVS, LOCAL_GROUP_TEAM]) {
    const aclGroupOwned = buildSharedAclModel({
      currentUser: USER_B,
      workspaceOwner: groupOwner,
      existingWriters: [groupOwner],
      wsAuthorizedUsers: [USER_A, USER_B],
    })
    assert.equal(aclGroupOwned.has(groupOwner), false, `Named non-admin group owner ${groupOwner} MUST NOT receive ANY state-file ACE`)
    assert.equal(aclGroupOwned.get(SYSTEM), 'FullControl')
    assert.equal(aclGroupOwned.get(ADMINS), 'FullControl')
    assert.equal(aclGroupOwned.get(USER_B), 'AuthorizedUserStateFileRights')
    assert.equal(aclGroupOwned.get(USER_A), 'AuthorizedUserStateFileRights')
  }
})

// =============================================================================
// 9. Strict C# 5.0 syntax, zero prohibited constructs, and lexed delimiter nesting
// =============================================================================
test('[OC R9 Windows] WindowsLauncher.cs enforces strict C# 5.0 syntax, zero prohibited APIs, and balanced lexed delimiters', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  assert.doesNotMatch(cs, /SetAccessControl/)
  assert.doesNotMatch(cs, /\$"/)
  assert.doesNotMatch(cs, /\?\./)
  assert.doesNotMatch(cs, /\bout var\b/)
  assert.doesNotMatch(cs, /\bnameof\s*\(/)
  assert.doesNotMatch(cs, /%PUBLIC%|Environment\.GetEnvironmentVariable\("PUBLIC"\)/)
  assert.doesNotMatch(cs, /File\.ReadAllText/)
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
