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
// 1. [OC R8 P2 #15] Windows orphan sweep accepts non-broad user owner (e.g.
//    authorized User B on Owner A's workspace) in Phase 1, then enforces strict
//    workspace authorization in Phase 2 so Owner A prunes dead holders and
//    restores OriginalLabel while rejecting unauthorized User C & broad ACLs.
// =============================================================================
test('[OC R8 P2 #15] WindowsLauncher.cs Phase-1 pre-read check admits non-broad user account owners for Phase-2 WorkspaceAuthorizesUserSid verification while rejecting broad/reparse/tampered files', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) IsBroadUntrustedPrincipal rejects Everyone, Users, Authenticated Users,
  //    Interactive, Anonymous, Guests, non-admin BUILTIN\* groups, and App Packages.
  const broadFn = cs.match(/static bool IsBroadUntrustedPrincipal\(SecurityIdentifier sid\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(broadFn, 'IsBroadUntrustedPrincipal must exist')
  const bb = broadFn[0]
  assert.match(bb, /WellKnownSidType\.WorldSid/)
  assert.match(bb, /WellKnownSidType\.AuthenticatedUserSid/)
  assert.match(bb, /WellKnownSidType\.BuiltinUsersSid/)
  assert.match(bb, /WellKnownSidType\.AnonymousSid/)
  assert.match(bb, /WellKnownSidType\.InteractiveSid/)
  assert.match(bb, /WellKnownSidType\.BuiltinGuestsSid/)
  assert.match(bb, /S-1-5-32-/)
  assert.match(bb, /S-1-15-2-1/)
  assert.match(bb, /S-1-15-2-2/)

  const acctFn = cs.match(/static bool IsSpecificUserAccountSid\(SecurityIdentifier sid\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(acctFn, 'IsSpecificUserAccountSid must exist')
  assert.match(acctFn[0], /IsBroadUntrustedPrincipal\(sid\)/)
  assert.match(acctFn[0], /sid\.IsAccountSid\(\)/)
  assert.match(acctFn[0], /S-1-12-1-/)

  // 2) VerifySharedStateHandlePreliminary enforces handle-pinned non-reparse,
  //    non-directory, single-link, bounded size, non-NULL DACL, rejects broad
  //    owners and broad/non-account Allow ACEs, and admits non-broad user account
  //    SIDs (NOT throwing solely because !IsSidInList(fileOwner, baseTrusted)!).
  const openFn = cs.match(/static SafeFileHandle OpenPinnedStateFile\(string file, uint desiredAccess\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(openFn, 'OpenPinnedStateFile must exist')
  assert.match(openFn[0], /FILE_FLAG_OPEN_REPARSE_POINT/)
  const prelimFn = cs.match(/static SecurityIdentifier VerifySharedStateHandlePreliminary\(SafeFileHandle handle, out ByHandleFileInformation fileInfo\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(prelimFn, 'VerifySharedStateHandlePreliminary must exist')
  const pb = prelimFn[0]
  assert.match(pb, /FILE_ATTRIBUTE_REPARSE_POINT/)
  assert.match(pb, /GetFileInformationByHandle\(handle, out fileInfo\)/)
  assert.match(pb, /fileInfo\.NumberOfLinks != 1/)
  assert.match(pb, /MAX_SHARED_STATE_BYTES/)
  assert.match(pb, /GetSecurityInfo\(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION \| DACL_SECURITY_INFORMATION/)
  assert.match(pb, /if \(IsBroadUntrustedPrincipal\(fileOwner\)\)/)
  assert.match(pb, /bool ownerInBaseTrusted = IsSidInList\(fileOwner, baseTrusted\);/)
  assert.match(pb, /if \(!ownerInBaseTrusted && !IsSpecificUserAccountSid\(fileOwner\)\)/)
  assert.doesNotMatch(
    pb,
    /if \(!IsSidInList\(fileOwner, baseTrusted\)\)\s*throw/,
    'Phase 1 must NOT unconditionally reject a non-broad user account owner before Phase 2 workspace authorization',
  )
  assert.match(pb, /if \(daclPtr == IntPtr\.Zero\)/)
  assert.match(pb, /if \(IsBroadUntrustedPrincipal\(acePrincipal\)\)/)
  assert.match(pb, /!IsSpecificUserAccountSid\(acePrincipal\)/)

  // 3) LoadSharedState opens ONE pinned handle -> Phase 1 -> bounded read -> Phase 2 workspace resolution +
  //    VerifyTrustedSharedStateFileAndGetAuthorizedWriters + post-owner & post-content TOCTOU verification.
  const loadFn = cs.match(/static SharedPathState LoadSharedState\(string file, SecurityIdentifier workspaceOwnerSid, string workspacePath(?:, SafeFileHandle workspaceHandle = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(loadFn, 'LoadSharedState must exist')
  const lb = loadFn[0]
  assert.match(lb, /OpenPinnedStateFile\(file, GENERIC_READ \| READ_CONTROL \| FILE_READ_ATTRIBUTES\)/)
  assert.match(lb, /SecurityIdentifier preliminaryOwnerSid = VerifySharedStateHandlePreliminary\(handle, out preInfo\);/)
  assert.match(lb, /string orphanRaw = ReadPinnedBoundedStateFile\(handle, MAX_SHARED_STATE_BYTES\);/)
  assert.match(lb, /VerifyTrustedSharedStateFileAndGetAuthorizedWriters\(\s*handle, resolvedWorkspaceOwner, resolvedWorkspacePath, out postOwnerSid, out postInfo, perUserState(?:, resolvedWorkspaceHandle)?\);/)
  assert.match(lb, /!postOwnerSid\.Equals\(preliminaryOwnerSid\)/)
  assert.match(lb, /string postRaw = ReadPinnedBoundedStateFile\(handle, MAX_SHARED_STATE_BYTES\);/)
  assert.match(lb, /!String\.Equals\(postRaw, orphanRaw, StringComparison\.Ordinal\)/)

  // 4) Deterministic 2-phase orphan sweep security model reproducing OC R8 #15
  const SYSTEM = 'S-1-5-18'
  const ADMINS = 'S-1-5-32-544'
  const USER_A = 'S-1-5-21-1000-2000-3000-1001'
  const USER_B = 'S-1-5-21-1000-2000-3000-1002'
  const USER_C = 'S-1-5-21-1000-2000-3000-1003'
  const EVERYONE = 'S-1-1-0'
  const AUTH_USERS = 'S-1-5-11'
  const BUILTIN_USERS = 'S-1-5-32-545'
  const INTERACTIVE = 'S-1-5-4'
  const ANONYMOUS = 'S-1-5-7'
  const BACKUP_OPS = 'S-1-5-32-551'
  const ALL_APP_PKGS = 'S-1-15-2-1'
  const ENTRA_USER = 'S-1-12-1-12345-67890-1001'
  const LOCAL_SERVICE = 'S-1-5-19'

  const isBroad = sid => {
    if (!sid) return true
    if ([EVERYONE, AUTH_USERS, BUILTIN_USERS, INTERACTIVE, ANONYMOUS, ALL_APP_PKGS, 'S-1-15-2-2', 'S-1-5-32-546', 'S-1-5-2', 'S-1-5-3', 'S-1-5-13', 'S-1-3-0'].includes(sid)) {
      return true
    }
    if (sid.startsWith('S-1-5-32-') && sid !== ADMINS) return true
    return false
  }
  const isAccountSid = sid => Boolean(sid && !isBroad(sid) && (sid.startsWith('S-1-5-21-') || sid.startsWith('S-1-12-1-')))

  function simulateTwoPhaseOrphanSweep({
    currentUser,
    stateFile,
    workspaces,
    livePids,
    concurrentMutation = null,
  }) {
    // Phase 1: pre-read trust check
    if (stateFile.reparse) return { ok: false, phase: 1, reason: 'reparse' }
    if (stateFile.isDir) return { ok: false, phase: 1, reason: 'directory' }
    if (stateFile.links !== 1) return { ok: false, phase: 1, reason: 'hardlink' }
    if (stateFile.size > 1024 * 1024) return { ok: false, phase: 1, reason: 'oversized' }
    if (stateFile.nullDacl) return { ok: false, phase: 1, reason: 'null-dacl' }
    if (isBroad(stateFile.owner)) return { ok: false, phase: 1, reason: 'broad-owner' }
    const baseTrusted = new Set([SYSTEM, ADMINS, currentUser])
    if (!baseTrusted.has(stateFile.owner) && !isAccountSid(stateFile.owner)) {
      return { ok: false, phase: 1, reason: 'non-account-owner' }
    }
    for (const ace of stateFile.allowAces) {
      if (isBroad(ace.sid)) return { ok: false, phase: 1, reason: `broad-ace:${ace.sid}` }
      if (!baseTrusted.has(ace.sid) && ace.sid !== stateFile.owner && !isAccountSid(ace.sid)) {
        return { ok: false, phase: 1, reason: `non-account-ace:${ace.sid}` }
      }
    }
    const prelimOwner = stateFile.owner
    const preRaw = JSON.stringify(stateFile.body)

    if (concurrentMutation) concurrentMutation(stateFile)

    // Phase 2: resolve workspace + verify hash + enforce strict workspace authorization
    const ws = workspaces.get(stateFile.body.canonicalPath) ?? null
    let resolvedWs = null
    if (ws) {
      const validHashes = new Set([sha256(ws.fileId), sha256(stateFile.body.canonicalPath.toUpperCase())])
      if (stateFile.body.fileId) validHashes.add(sha256(stateFile.body.fileId))
      if (!validHashes.has(stateFile.fileNameHash)) {
        return { ok: false, phase: 2, reason: 'hash-mismatch' }
      }
      if (!stateFile.body.fileId || stateFile.body.fileId === ws.fileId) {
        resolvedWs = ws
      }
    }

    const trusted = new Set([SYSTEM, ADMINS, currentUser, ...(resolvedWs ? [resolvedWs.owner] : [])])
    const wsAuthorizes = sid => Boolean(resolvedWs && !isBroad(sid) && resolvedWs.authorizedUsers.has(sid))

    if (!trusted.has(stateFile.owner)) {
      if (!wsAuthorizes(stateFile.owner)) {
        return { ok: false, phase: 2, reason: `untrusted-owner:${stateFile.owner}` }
      }
      trusted.add(stateFile.owner)
    }
    for (const ace of stateFile.allowAces) {
      if (!ace.write) continue
      if (isBroad(ace.sid)) return { ok: false, phase: 2, reason: `broad-writer:${ace.sid}` }
      if (!trusted.has(ace.sid)) {
        if (!wsAuthorizes(ace.sid)) {
          return { ok: false, phase: 2, reason: `untrusted-writer:${ace.sid}` }
        }
        trusted.add(ace.sid)
      }
    }
    if (stateFile.owner !== prelimOwner) return { ok: false, phase: 2, reason: 'owner-toctou' }
    if (JSON.stringify(stateFile.body) !== preRaw) return { ok: false, phase: 2, reason: 'content-toctou' }

    const remainingHolders = stateFile.body.holders.filter(h => livePids.has(h.pid))
    const restoredLabel = remainingHolders.length === 0 && resolvedWs && stateFile.body.appliedLowLabel
      ? stateFile.body.originalLabelSddl
      : null
    return {
      ok: true,
      remainingHolders,
      deleted: remainingHolders.length === 0,
      restoredLabel,
    }
  }

  const wsPath = 'C:\\Users\\Alice\\SharedProject'
  const wsFid = 'FID:1234abcd:00000001:00000042'
  const wsHash = sha256(wsFid)
  const workspaces = new Map([
    [wsPath, { owner: USER_A, fileId: wsFid, authorizedUsers: new Set([USER_B, ENTRA_USER]) }],
  ])

  const makeState = overrides => ({
    reparse: false,
    isDir: false,
    links: 1,
    size: 256,
    nullDacl: false,
    owner: USER_B,
    allowAces: [
      { sid: SYSTEM, write: true },
      { sid: ADMINS, write: true },
      { sid: USER_A, write: true },
      { sid: USER_B, write: true },
    ],
    fileNameHash: wsHash,
    body: {
      canonicalPath: wsPath,
      fileId: wsFid,
      originalLabelSddl: 'S:(ML;;NW;;;ME)',
      appliedLowLabel: true,
      holders: [{ pid: 99901, id: 'UnitFlow.DeadB' }],
    },
    ...overrides,
  })

  // Counterexample from OC R8 #15: Owner A sweeps dead record owned by authorized User B on Owner A's workspace ->
  // MUST succeed, prune dead holders, restore OriginalLabel, and delete stale record!
  assert.deepEqual(
    simulateTwoPhaseOrphanSweep({
      currentUser: USER_A,
      stateFile: makeState(),
      workspaces,
      livePids: new Set(),
    }),
    {
      ok: true,
      remainingHolders: [],
      deleted: true,
      restoredLabel: 'S:(ML;;NW;;;ME)',
    },
    'Owner A orphan sweep MUST accept authorized User B record, restore Medium label, and retire dead state',
  )

  // Entra ID / Azure AD authorized user account owner also works cleanly
  assert.equal(
    simulateTwoPhaseOrphanSweep({
      currentUser: USER_A,
      stateFile: makeState({
        owner: ENTRA_USER,
        allowAces: [
          { sid: SYSTEM, write: true },
          { sid: ADMINS, write: true },
          { sid: USER_A, write: true },
          { sid: ENTRA_USER, write: true },
        ],
      }),
      workspaces,
      livePids: new Set(),
    }).ok,
    true,
  )

  // Unauthorized User C planting a record claiming Owner A's workspace -> REJECTED in Phase 2!
  assert.deepEqual(
    simulateTwoPhaseOrphanSweep({
      currentUser: USER_A,
      stateFile: makeState({
        owner: USER_C,
        allowAces: [
          { sid: SYSTEM, write: true },
          { sid: ADMINS, write: true },
          { sid: USER_A, write: true },
          { sid: USER_C, write: true },
        ],
      }),
      workspaces,
      livePids: new Set(),
    }),
    { ok: false, phase: 2, reason: `untrusted-owner:${USER_C}` },
  )

  // Broad well-known owners & non-account owners -> ALL rejected in Phase 1 before reading JSON!
  for (const badOwner of [EVERYONE, AUTH_USERS, BUILTIN_USERS, INTERACTIVE, ANONYMOUS, BACKUP_OPS, ALL_APP_PKGS, LOCAL_SERVICE]) {
    const res = simulateTwoPhaseOrphanSweep({
      currentUser: USER_A,
      stateFile: makeState({ owner: badOwner }),
      workspaces,
      livePids: new Set(),
    })
    assert.equal(res.ok, false, `Phase 1 must reject owner ${badOwner}`)
    assert.equal(res.phase, 1, `owner ${badOwner} must fail in Phase 1 before reading bytes`)
  }

  // Broad Allow ACEs (even read-only!), reparse points, hardlinks, oversized files, NULL DACL -> Phase 1 rejects!
  assert.equal(simulateTwoPhaseOrphanSweep({ currentUser: USER_A, stateFile: makeState({ reparse: true }), workspaces, livePids: new Set() }).phase, 1)
  assert.equal(simulateTwoPhaseOrphanSweep({ currentUser: USER_A, stateFile: makeState({ links: 2 }), workspaces, livePids: new Set() }).phase, 1)
  assert.equal(simulateTwoPhaseOrphanSweep({ currentUser: USER_A, stateFile: makeState({ size: 2 * 1024 * 1024 }), workspaces, livePids: new Set() }).phase, 1)
  assert.equal(simulateTwoPhaseOrphanSweep({ currentUser: USER_A, stateFile: makeState({ nullDacl: true }), workspaces, livePids: new Set() }).phase, 1)
  for (const broadSid of [EVERYONE, AUTH_USERS, BUILTIN_USERS, INTERACTIVE, ANONYMOUS, ALL_APP_PKGS]) {
    const res = simulateTwoPhaseOrphanSweep({
      currentUser: USER_A,
      stateFile: makeState({
        allowAces: [{ sid: SYSTEM, write: true }, { sid: USER_A, write: true }, { sid: USER_B, write: true }, { sid: broadSid, write: false }],
      }),
      workspaces,
      livePids: new Set(),
    })
    assert.equal(res.ok, false)
    assert.equal(res.phase, 1, `broad ACE ${broadSid} must be rejected in Phase 1`)
  }

  // Workspace deleted -> User B's record cannot be workspace-authorized by User A -> rejected fail-closed in Phase 2!
  assert.deepEqual(
    simulateTwoPhaseOrphanSweep({
      currentUser: USER_A,
      stateFile: makeState(),
      workspaces: new Map(),
      livePids: new Set(),
    }),
    { ok: false, phase: 2, reason: `untrusted-owner:${USER_B}` },
  )

  // Concurrent swap of owner or content between Phase 1 and Phase 2 -> rejected!
  assert.equal(
    simulateTwoPhaseOrphanSweep({
      currentUser: USER_A,
      stateFile: makeState(),
      workspaces,
      livePids: new Set(),
      concurrentMutation: sf => { sf.owner = USER_A },
    }).reason,
    'owner-toctou',
  )
  assert.equal(
    simulateTwoPhaseOrphanSweep({
      currentUser: USER_A,
      stateFile: makeState(),
      workspaces,
      livePids: new Set(),
      concurrentMutation: sf => { sf.body.originalLabelSddl = 'S:(ML;;NW;;;LW)' },
    }).reason,
    'content-toctou',
  )
})

// =============================================================================
// 2. [OC R8 P2 #16] Dual-key discovery & seamless consolidation across NTFS
//    File-ID hash and legacy/fallback uppercased pathname hash.
// =============================================================================
test('[OC R8 P2 #16] WindowsLauncher.cs discovers, adopts, consolidates, and sweeps state records across BOTH primary File-ID hash and fallback uppercased pathname hash', t => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) Dual-key helpers exist and handle primary File-ID hash + fallback pathname hash
  const fbHashFn = cs.match(/static string ComputeFallbackPathHash\(string path\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(fbHashFn, 'ComputeFallbackPathHash must exist')
  assert.match(fbHashFn[0], /Sha256Hex\(CanonicalTargetPath\(path\)\)/)

  const matchOrphanFn = cs.match(/static bool MatchesOrphanStateHash\([\s\S]*?\n    \}/)
  assert.ok(matchOrphanFn, 'MatchesOrphanStateHash must exist')
  assert.match(matchOrphanFn[0], /livePrimaryHash/)
  assert.match(matchOrphanFn[0], /liveFallbackHash/)
  assert.match(matchOrphanFn[0], /(?:ComputeStateHashFromFileId|Sha256Hex)\(stateFileId\)/)

  const tryFbFn = cs.match(/static SharedPathState TryLoadMatchingFallbackState\([\s\S]*?\n    \}/)
  assert.ok(tryFbFn, 'TryLoadMatchingFallbackState must exist')
  assert.match(tryFbFn[0], /SameTargetFileOrPath\(fbState\.CanonicalPath, workspace, fallbackHash(?:, fbState\.FileId)?\)/)

  // 2) AcquirePathState, ReleasePathState, IsSharedStateNullDacl, LoadSharedState,
  //    and SweepOrphanSharedStates all check BOTH primary File-ID hash AND fallback pathname hash
  //    with deadlock-free canonical lexicographical dual-mutex ordering!
  const acqFn = cs.match(/static SharedPathState AcquirePathState\([\s\S]*?\n    \}/)
  const relFn = cs.match(/static void ReleasePathState\([\s\S]*?\n    \}/)
  const nullFn = cs.match(/static bool IsSharedStateNullDacl\([\s\S]*?\n    \}/)
  const loadFn = cs.match(/static SharedPathState LoadSharedState\(string file, SecurityIdentifier workspaceOwnerSid, string workspacePath(?:, SafeFileHandle workspaceHandle = null)?\)\s*\{[\s\S]*?\n    \}/)
  const sweepFn = cs.match(/static void SweepOrphanSharedStates\([\s\S]*?\n    \}/)

  for (const [name, fn] of [
    ['AcquirePathState', acqFn],
    ['ReleasePathState', relFn],
    ['IsSharedStateNullDacl', nullFn],
  ]) {
    assert.ok(fn, `${name} must exist`)
    assert.match(fn[0], /ComputeStateHashFromFileId\(|ComputePathStateHash\(workspace\)/, `${name} must compute primary File-ID hash`)
    assert.match(fn[0], /ComputeFallbackPathHash\(workspace\)/, `${name} must compute fallback pathname hash`)
    assert.match(fn[0], /TryLoadMatchingFallbackState\(/, `${name} must probe fallback record`)
    assert.match(fn[0], /SerializedPathHashes\(lockHashes,|String\.Compare\(fallbackHash, pathHash, StringComparison\.OrdinalIgnoreCase\) < 0/, `${name} must lock dual/triple path mutexes in canonical order`)
  }
  assert.match(acqFn[0], /CollectAuthorizedWritersFromFile\(fbFile, workspaceOwner, workspace, adoptedAuthorizedWriters(?:, pinnedWorkspaceHandle)?\)/)
  assert.match(acqFn[0], /fallbackFilesToRetire/)
  assert.ok(
    acqFn[0].indexOf('SaveSharedState(primaryStateFile, state, workspaceOwner, primaryIsPerUser);') <
      acqFn[0].indexOf('for (int f = 0; f < fallbackFilesToRetire.Count; ++f)'),
    'AcquirePathState MUST save primary File-ID state BEFORE retiring legacy fallback state files',
  )
  assert.match(loadFn[0], /MatchesOrphanStateHash\(expectedHash, livePrimaryHash, liveFallbackHash, orphanState\.FileId(?:, liveLegacyNtfsHash)?\)/)
  assert.match(sweepFn[0], /ComputeFallbackPathHash\(peek\.CanonicalPath\)/)
  assert.match(sweepFn[0], /MatchesCompanionState\(cState, state, (?:state\.CanonicalPath|companionAnchorPath), companionHash(?:, sweepPeerNtfsFileId)?\)/)
  assert.match(sweepFn[0], /MatchesTargetStateHash\(targetCanonical, unified\.FileId, pathHash\)/)
  assert.match(sweepFn[0], /SerializedPathHashes\(lockHashes, sweepBody\)|String\.Compare\(companionHash, pathHash, StringComparison\.OrdinalIgnoreCase\) < 0/)

  // 3) Real file-backed dual-key state machine simulation reproducing OC R8 #16
  const stateDir = mkTmpDir(t, 'opencode-r8-16-dualkey-')
  const wsPath = 'C:\\Users\\Alice\\Work'
  const wsFid = 'FID:99887766:00000002:00000100'
  const siblingPath = 'C:\\Users\\Alice\\work' // case-sensitive sibling with distinct FID!
  const siblingFid = 'FID:99887766:00000002:00000200'

  const MEDIUM_LABEL = 'S:(ML;;NW;;;ME)'
  const LOW_LABEL = 'S:(ML;OICI;NW;;;LW)'

  let fidLookupEnabled = false
  const fidByExactPath = new Map([
    [wsPath, wsFid],
    [siblingPath, siblingFid],
  ])
  const labelByFid = new Map([
    [wsFid, MEDIUM_LABEL],
    [siblingFid, MEDIUM_LABEL],
  ])
  const livePids = new Set()

  const tryGetFid = p => (fidLookupEnabled ? (fidByExactPath.get(p) ?? null) : null)
  const primaryHashOf = p => sha256(tryGetFid(p) ?? p.toUpperCase())
  const fallbackHashOf = p => sha256(p.toUpperCase())
  const stateFileOf = hash => path.join(stateDir, `state-${hash}.json`)
  const sameTarget = (recordedPath, targetPath) => {
    const rFid = tryGetFid(recordedPath)
    const tFid = tryGetFid(targetPath)
    if (rFid && tFid) return rFid === tFid
    return recordedPath.toUpperCase() === targetPath.toUpperCase()
  }
  const isLow = sddl => Boolean(sddl && (/S-1-16-4096/i.test(sddl) || /;;;LW\)/i.test(sddl)))
  const selectOriginal = (a, b) => {
    if (!a && !b) return ''
    if (!a) return b.originalLabelSddl ?? ''
    if (!b) return a.originalLabelSddl ?? ''
    if (b.appliedLowLabel && !a.appliedLowLabel) return b.originalLabelSddl ?? ''
    if (a.appliedLowLabel && !b.appliedLowLabel) return a.originalLabelSddl ?? ''
    if (a.appliedLowLabel && b.appliedLowLabel && isLow(a.originalLabelSddl) && !isLow(b.originalLabelSddl)) {
      return b.originalLabelSddl ?? ''
    }
    return a.originalLabelSddl ?? ''
  }

  function simAcquire(target, pid, profile, setLabel, wasNullDacl = false) {
    const liveFid = tryGetFid(target)
    const pHash = primaryHashOf(target)
    const fbHash = fallbackHashOf(target)
    const pFile = stateFileOf(pHash)
    const fbFile = fbHash !== pHash ? stateFileOf(fbHash) : null

    const loaded = []
    const toRetire = []
    if (fs.existsSync(pFile)) {
      const st = JSON.parse(fs.readFileSync(pFile, 'utf8'))
      st.holders = st.holders.filter(h => h.id !== profile && livePids.has(h.pid))
      loaded.push(st)
    }
    if (fbFile && fs.existsSync(fbFile)) {
      const fb = JSON.parse(fs.readFileSync(fbFile, 'utf8'))
      const fidOk = !fb.fileId || !liveFid || fb.fileId === liveFid
      if (fidOk && sameTarget(fb.canonicalPath, target)) {
        fb.holders = fb.holders.filter(h => h.id !== profile && livePids.has(h.pid))
        loaded.push(fb)
        toRetire.push(fbFile)
      }
    }

    let state
    if (loaded.length === 0) {
      state = {
        canonicalPath: target,
        fileId: liveFid ?? '',
        originalLabelSddl: labelByFid.get(fidByExactPath.get(target)),
        appliedLowLabel: false,
        wasNullDacl,
        holders: [],
      }
    } else {
      let holders = []
      let appliedLow = false
      let wasNull = false
      let carrier = null
      for (const st of loaded) {
        for (const h of st.holders) {
          if (!holders.some(x => x.id === h.id)) holders.push(h)
        }
        appliedLow = appliedLow || st.appliedLowLabel
        wasNull = wasNull || st.wasNullDacl
        carrier = !carrier ? st : {
          originalLabelSddl: selectOriginal(carrier, st),
          appliedLowLabel: carrier.appliedLowLabel || st.appliedLowLabel,
        }
      }
      state = {
        canonicalPath: target,
        fileId: liveFid ?? loaded[0].fileId ?? '',
        originalLabelSddl: carrier.originalLabelSddl,
        appliedLowLabel: appliedLow,
        wasNullDacl: wasNull,
        holders,
      }
    }
    state.holders.push({ pid, id: profile })
    if (setLabel) {
      state.appliedLowLabel = true
      labelByFid.set(fidByExactPath.get(target), LOW_LABEL)
    }
    fs.writeFileSync(pFile, JSON.stringify(state))
    for (const old of toRetire) {
      if (old !== pFile && fs.existsSync(old)) fs.unlinkSync(old)
    }
    return state
  }

  function simIsNullDacl(target) {
    const liveFid = tryGetFid(target)
    const hashes = [primaryHashOf(target)]
    const fbHash = fallbackHashOf(target)
    if (!hashes.includes(fbHash)) hashes.push(fbHash)
    for (const h of hashes) {
      const f = stateFileOf(h)
      if (!fs.existsSync(f)) continue
      const st = JSON.parse(fs.readFileSync(f, 'utf8'))
      if (st.fileId && liveFid && st.fileId !== liveFid) continue
      if (sameTarget(st.canonicalPath, target) && st.wasNullDacl) return true
    }
    return false
  }

  function simRelease(target, profile) {
    const liveFid = tryGetFid(target)
    const hashes = [primaryHashOf(target)]
    const fbHash = fallbackHashOf(target)
    if (!hashes.includes(fbHash)) hashes.push(fbHash)
    const loaded = []
    for (const h of hashes) {
      const f = stateFileOf(h)
      if (!fs.existsSync(f)) continue
      const st = JSON.parse(fs.readFileSync(f, 'utf8'))
      if (st.fileId && liveFid && st.fileId !== liveFid) continue
      if (!sameTarget(st.canonicalPath, target)) continue
      st.holders = st.holders.filter(x => x.id !== profile && livePids.has(x.pid))
      loaded.push({ file: f, state: st })
    }
    if (!loaded.length) return
    const holders = []
    let appliedLow = false
    let carrier = null
    for (const entry of loaded) {
      for (const h of entry.state.holders) {
        if (!holders.some(x => x.id === h.id)) holders.push(h)
      }
      appliedLow = appliedLow || entry.state.appliedLowLabel
      carrier = !carrier ? entry.state : {
        originalLabelSddl: selectOriginal(carrier, entry.state),
        appliedLowLabel: carrier.appliedLowLabel || entry.state.appliedLowLabel,
      }
    }
    if (holders.length === 0) {
      if (appliedLow) labelByFid.set(fidByExactPath.get(target), carrier.originalLabelSddl)
      for (const entry of loaded) fs.unlinkSync(entry.file)
    } else {
      fs.writeFileSync(loaded[0].file, JSON.stringify({
        ...loaded[0].state,
        originalLabelSddl: carrier.originalLabelSddl,
        appliedLowLabel: appliedLow,
        holders,
      }))
      for (let i = 1; i < loaded.length; i++) fs.unlinkSync(loaded[i].file)
    }
  }

  function simSweep() {
    for (const name of fs.readdirSync(stateDir)) {
      if (!name.startsWith('state-') || !name.endsWith('.json')) continue
      const f = path.join(stateDir, name)
      if (!fs.existsSync(f)) continue
      const fileHash = name.slice('state-'.length, -'.json'.length)
      const st = JSON.parse(fs.readFileSync(f, 'utf8'))
      const pHash = primaryHashOf(st.canonicalPath)
      const fbHash = fallbackHashOf(st.canonicalPath)
      const validHashes = new Set([pHash, fbHash, ...(st.fileId ? [sha256(st.fileId)] : [])])
      if (!validHashes.has(fileHash)) continue

      const companionHash = pHash !== fileHash ? pHash : (fbHash !== fileHash ? fbHash : null)
      const entries = [{ file: f, state: st }]
      if (companionHash) {
        const cf = stateFileOf(companionHash)
        if (fs.existsSync(cf)) {
          const csObj = JSON.parse(fs.readFileSync(cf, 'utf8'))
          if (sameTarget(csObj.canonicalPath, st.canonicalPath)) {
            entries.push({ file: cf, state: csObj })
          }
        }
      }
      const holders = []
      let appliedLow = false
      let carrier = null
      for (const entry of entries) {
        for (const h of entry.state.holders) {
          if (livePids.has(h.pid) && !holders.some(x => x.id === h.id)) holders.push(h)
        }
        appliedLow = appliedLow || entry.state.appliedLowLabel
        carrier = !carrier ? entry.state : {
          originalLabelSddl: selectOriginal(carrier, entry.state),
          appliedLowLabel: carrier.appliedLowLabel || entry.state.appliedLowLabel,
        }
      }
      if (holders.length === 0) {
        if (appliedLow) labelByFid.set(fidByExactPath.get(st.canonicalPath), carrier.originalLabelSddl)
        for (const entry of entries) {
          if (fs.existsSync(entry.file)) fs.unlinkSync(entry.file)
        }
      } else if (entries.length > 1) {
        const authFile = stateFileOf(pHash)
        fs.writeFileSync(authFile, JSON.stringify({
          canonicalPath: st.canonicalPath,
          fileId: tryGetFid(st.canonicalPath) ?? st.fileId ?? '',
          originalLabelSddl: carrier.originalLabelSddl,
          appliedLowLabel: appliedLow,
          wasNullDacl: entries.some(e => e.state.wasNullDacl),
          holders,
        }))
        for (const entry of entries) {
          if (entry.file !== authFile && fs.existsSync(entry.file)) fs.unlinkSync(entry.file)
        }
      }
    }
  }

  // Scenario A: File-ID lookup fails on Launch 1 -> writes fallback pathname-hash record with wasNullDacl=true & MEDIUM label.
  // Later File-ID lookup succeeds: IsSharedStateNullDacl finds fallback record; Launch 2 adopts & consolidates into File-ID record!
  fidLookupEnabled = false
  livePids.add(1001)
  simAcquire(wsPath, 1001, 'UnitFlow.Fallback1', true, true)
  const fallbackFile = stateFileOf(fallbackHashOf(wsPath))
  assert.equal(fs.existsSync(fallbackFile), true)
  assert.equal(labelByFid.get(wsFid), LOW_LABEL)

  // Now NTFS File-ID lookup succeeds!
  fidLookupEnabled = true
  const primaryFile = stateFileOf(primaryHashOf(wsPath))
  assert.notEqual(primaryFile, fallbackFile)
  assert.equal(simIsNullDacl(wsPath), true, 'IsSharedStateNullDacl must discover WasNullDacl in fallback record after File-ID recovers')

  // Case-sensitive sibling `C:\Users\Alice\work` (different FID!) MUST NOT adopt `C:\Users\Alice\Work`'s fallback record!
  livePids.add(2001)
  const sibState = simAcquire(siblingPath, 2001, 'UnitFlow.Sib1', true, false)
  assert.equal(sibState.holders.length, 1, 'Case-sensitive sibling must NOT steal unrelated fallback holders')
  assert.equal(fs.existsSync(fallbackFile), true, 'Case-sensitive sibling must NOT retire unrelated fallback file')
  livePids.delete(2001)
  simRelease(siblingPath, 'UnitFlow.Sib1')

  // Now Launch 2 on the SAME workspace `wsPath` adopts & consolidates `fallbackFile` into `primaryFile` atomically!
  livePids.add(1002)
  const consolidated = simAcquire(wsPath, 1002, 'UnitFlow.Fid2', true, false)
  assert.equal(consolidated.holders.length, 2, 'AcquirePathState must adopt active holder from fallback record')
  assert.equal(consolidated.originalLabelSddl, MEDIUM_LABEL, 'AcquirePathState must preserve authentic pre-Low Medium label from fallback record')
  assert.equal(consolidated.wasNullDacl, true, 'AcquirePathState must preserve WasNullDacl from fallback record')
  assert.equal(consolidated.fileId, wsFid)
  assert.equal(fs.existsSync(primaryFile), true)
  assert.equal(fs.existsSync(fallbackFile), false, 'Legacy fallback file must be retired after atomic consolidation into File-ID record')

  // Process 1 exits -> label stays LOW; Process 2 exits -> authentic MEDIUM label restored!
  livePids.delete(1001)
  simRelease(wsPath, 'UnitFlow.Fallback1')
  assert.equal(labelByFid.get(wsFid), LOW_LABEL)
  livePids.delete(1002)
  simRelease(wsPath, 'UnitFlow.Fid2')
  assert.equal(labelByFid.get(wsFid), MEDIUM_LABEL)
  assert.equal(fs.existsSync(primaryFile), false)

  // Scenario B: Dead fallback record swept AFTER File-ID lookup recovers -> MUST NOT be rejected as hash mismatch!
  fidLookupEnabled = false
  livePids.add(3001)
  simAcquire(wsPath, 3001, 'UnitFlow.DeadFb', true, false)
  assert.equal(fs.existsSync(fallbackFile), true)
  assert.equal(labelByFid.get(wsFid), LOW_LABEL)
  livePids.delete(3001) // process crashed!
  fidLookupEnabled = true // File-ID now works!
  simSweep()
  assert.equal(labelByFid.get(wsFid), MEDIUM_LABEL, 'Orphan sweep must rediscover dead fallback record and restore original Medium label')
  assert.equal(fs.existsSync(fallbackFile), false, 'Orphan sweep must retire dead fallback record')

  // Scenario C: Dead fallback record (authentic MEDIUM) + live File-ID record (corrupted LOW) ->
  // sweep must NOT prematurely restore Medium; it repairs & consolidates into File-ID record!
  labelByFid.set(wsFid, LOW_LABEL)
  livePids.add(4002)
  fs.writeFileSync(fallbackFile, JSON.stringify({
    canonicalPath: wsPath,
    fileId: '',
    originalLabelSddl: MEDIUM_LABEL,
    appliedLowLabel: true,
    wasNullDacl: false,
    holders: [{ pid: 99999, id: 'UnitFlow.DeadFb2' }],
  }))
  fs.writeFileSync(primaryFile, JSON.stringify({
    canonicalPath: wsPath,
    fileId: wsFid,
    originalLabelSddl: LOW_LABEL,
    appliedLowLabel: true,
    wasNullDacl: false,
    holders: [{ pid: 4002, id: 'UnitFlow.LiveFid' }],
  }))
  simSweep()
  assert.equal(labelByFid.get(wsFid), LOW_LABEL, 'Sweep of dead fallback file MUST NOT restore Medium while live File-ID holder exists')
  assert.equal(fs.existsSync(fallbackFile), false)
  assert.equal(JSON.parse(fs.readFileSync(primaryFile, 'utf8')).originalLabelSddl, MEDIUM_LABEL)
})

// =============================================================================
// 3. [DSH R11 #5] Orphan cleanup & release MUST verify live NTFS File-ID ===
//    state.FileId on the pinned directory handle before restoring integrity
//    label or modifying DACL/SACL — never corrupting a replacement directory!
// =============================================================================
test('[DSH R11 #5] WindowsLauncher.cs verifies live NTFS File-ID === state.FileId on pinned handle before restoring label or DACL and skips replacement directories', t => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) SharedPathState persists & parses FileId
  const stateClass = cs.match(/sealed class SharedPathState\s*\{[\s\S]*?\n    \}/)
  assert.ok(stateClass)
  assert.match(stateClass[0], /public string FileId;/)
  const serFn = cs.match(/static string SerializeSharedState\(SharedPathState state(?:, bool legacyCompat = false)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(serFn)
  assert.match(serFn[0], /\\"fileId\\":/)
  const readStateFn = cs.match(/public SharedPathState ReadState\(\)\s*\{[\s\S]*?\n      \}/)
  assert.ok(readStateFn)
  assert.match(readStateFn[0], /else if \(key == "fileId"\) state\.FileId = ReadString\(\);/)

  // 2) RestoreMandatoryLabel pins handle with WRITE_OWNER | FILE_READ_ATTRIBUTES and
  //    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, verifies handle File-ID
  //    === expectedFileId (128-bit FILE_ID_INFO or legacy confirmed-NTFS FID:),
  //    and writes LABEL_SECURITY_INFORMATION strictly via SetSecurityInfo(handle, ...) — ZERO SetNamedSecurityInfoW!
  const restoreLabelFn = cs.match(/static void RestoreMandatoryLabel\(string path, string originalSddl, string expectedFileId(?:, SafeFileHandle liveVolumeHintHandle = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(restoreLabelFn, '3-arg handle-pinned RestoreMandatoryLabel must exist')
  const rlb = restoreLabelFn[0]
  assert.match(rlb, /WRITE_OWNER \| FILE_READ_ATTRIBUTES/)
  assert.match(rlb, /FILE_FLAG_BACKUP_SEMANTICS \| FILE_FLAG_OPEN_REPARSE_POINT/)
  assert.match(rlb, /TryGetHandleFileIdentity\(handle, expectedFileId, true, out liveFileId, out isReparse\)/)
  assert.match(rlb, /!String\.Equals\(liveFileId, expectedFileId, StringComparison\.Ordinal\)/)
  assert.match(rlb, /RestoreMandatoryLabelOnHandle\(handle, path, originalSddl\);/)
  const restoreOnHandleFn = cs.match(/static void RestoreMandatoryLabelOnHandle\(SafeFileHandle handle, string pathHint, string originalSddl\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(restoreOnHandleFn, 'RestoreMandatoryLabelOnHandle must exist')
  assert.match(restoreOnHandleFn[0], /SetSecurityInfo\(handle, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION/)
  assert.doesNotMatch(rlb, /SetNamedSecurityInfoW/, 'RestoreMandatoryLabel must be handle-pinned, never pathname SetNamedSecurityInfoW')
  assert.doesNotMatch(restoreOnHandleFn[0], /SetNamedSecurityInfoW/, 'RestoreMandatoryLabelOnHandle must be handle-pinned, never pathname SetNamedSecurityInfoW')
  assert.ok(
    rlb.indexOf('TryGetHandleFileIdentity(handle, expectedFileId, true, out liveFileId, out isReparse)') <
      rlb.indexOf('RestoreMandatoryLabelOnHandle(handle, path, originalSddl)'),
    'RestoreMandatoryLabel MUST verify live File-ID BEFORE SetSecurityInfo',
  )

  // 3) RestoreSharedPathOriginals, ChangeRule, Undo, ReleasePathState, SweepOrphanSharedStates, LoadSharedState all enforce File-ID identity!
  const restoreOrigFn = cs.match(/static void RestoreSharedPathOriginals\(string targetPath, SharedPathState state(?:, SafeFileHandle liveVolumeHintHandle = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(restoreOrigFn)
  assert.match(restoreOrigFn[0], /if \(String\.IsNullOrEmpty\(state\.FileId\)\) return;/)
  assert.match(restoreOrigFn[0], /RestoreMandatoryLabel\(targetPath, state\.OriginalLabelSddl, state\.FileId(?:, liveVolumeHintHandle)?\)/)

  const changeRuleFn = cs.match(/static void ChangeRule\([\s\S]*?\n    \}/)
  assert.ok(changeRuleFn)
  assert.match(changeRuleFn[0], /string expectedFileId = null/)
  assert.match(changeRuleFn[0], /TryGetHandleFileIdentity\(handle, expectedFileId, true, out liveFileId, out isReparse\)/)
  assert.match(changeRuleFn[0], /!String\.Equals\(liveFileId, expectedFileId, StringComparison\.Ordinal\)/)

  const undoFn = cs.match(/static void Undo\([\s\S]*?\n    \}/)
  assert.ok(undoFn)
  assert.match(undoFn[0], /ChangeRule\(workspace, sid,[\s\S]*?workspaceFileId\)/)
  assert.match(undoFn[0], /ReleasePathState\(directory, userDirectory, workspace, id, (?:restoreLabel|legacyRestoreLabelForCall), originalLabel, workspaceFileId\)/)

  const relFn = cs.match(/static void ReleasePathState\([\s\S]*?\n    \}/)
  assert.ok(relFn)
  assert.match(relFn[0], /bool workspaceReplaced = !String\.IsNullOrEmpty\(expectedWorkspaceFileId\) &&/)
  assert.match(relFn[0], /RestoreMandatoryLabel\((?:!String\.IsNullOrEmpty\(resolvedLivePath\) \? resolvedLivePath : )?workspace, legacyOriginalLabel, expectedWorkspaceFileId(?:, resolvedWorkspaceHandle)?\)/)

  const sweepFn = cs.match(/static void SweepOrphanSharedStates\([\s\S]*?\n    \}/)
  assert.ok(sweepFn)
  assert.match(sweepFn[0], /bool liveIdentityMatches = VerifyLiveNtfsFileIdentity\(targetCanonical, unified\.FileId\);/)
  assert.match(sweepFn[0], /if \(liveIdentityMatches\)/)

  // 4) File-backed simulation of deleted-and-replaced workspace directory
  const stateDir = mkTmpDir(t, 'opencode-r11-5-replaced-')
  const wsPath = 'C:\\Users\\Alice\\EphemeralRepo'
  const OLD_FID = 'FID:aaaa1111:00000001:00000010'
  const NEW_FID = 'FID:aaaa1111:00000001:00000099'
  const MEDIUM_LABEL = 'S:(ML;;NW;;;ME)'
  const HIGH_LABEL = 'S:(ML;;NW;;;HI)'
  const LOW_LABEL = 'S:(ML;OICI;NW;;;LW)'

  // Live filesystem state: original OLD_FID was deleted and replaced by NEW_FID with custom HIGH_LABEL!
  const liveDir = { path: wsPath, fileId: NEW_FID, label: HIGH_LABEL, saclWrites: 0 }

  function restoreMandatoryLabelPinned(targetPath, originalSddl, expectedFileId) {
    if (targetPath !== liveDir.path) return false
    if (expectedFileId && liveDir.fileId !== expectedFileId) {
      // Mismatched NTFS File-ID -> SKIP restoration completely!
      return false
    }
    liveDir.label = originalSddl
    liveDir.saclWrites++
    return true
  }

  // Case A: Stale File-ID state record for deleted OLD_FID swept while NEW_FID exists at same pathname
  const staleFidFile = path.join(stateDir, `state-${sha256(OLD_FID)}.json`)
  fs.writeFileSync(staleFidFile, JSON.stringify({
    canonicalPath: wsPath,
    fileId: OLD_FID,
    originalLabelSddl: MEDIUM_LABEL,
    appliedLowLabel: true,
    wasNullDacl: false,
    holders: [{ pid: 999001, id: 'UnitFlow.DeadOld' }],
  }))
  // Also an active state record for the brand-new replacement directory NEW_FID!
  const newFidFile = path.join(stateDir, `state-${sha256(NEW_FID)}.json`)
  fs.writeFileSync(newFidFile, JSON.stringify({
    canonicalPath: wsPath,
    fileId: NEW_FID,
    originalLabelSddl: HIGH_LABEL,
    appliedLowLabel: false,
    wasNullDacl: false,
    holders: [{ pid: process.pid, id: 'UnitFlow.LiveNew' }],
  }))

  // Sweep stale OLD_FID record
  {
    const st = JSON.parse(fs.readFileSync(staleFidFile, 'utf8'))
    const liveMatches = !st.fileId || liveDir.fileId === st.fileId
    if (liveMatches && st.appliedLowLabel) {
      restoreMandatoryLabelPinned(st.canonicalPath, st.originalLabelSddl, st.fileId)
    }
    fs.unlinkSync(staleFidFile)
  }
  assert.equal(liveDir.label, HIGH_LABEL, 'Replacement directory HIGH label MUST NEVER be overwritten by stale OLD_FID MEDIUM label')
  assert.equal(liveDir.saclWrites, 0, 'Replacement directory SACL must receive ZERO writes')
  assert.equal(fs.existsSync(staleFidFile), false, 'Stale OLD_FID state record must be retired cleanly')
  assert.equal(fs.existsSync(newFidFile), true, 'Active NEW_FID state record must remain intact')

  // Case B: ReleasePathState for OLD_FID after directory replaced by NEW_FID (including fallback record with OLD_FID)
  const staleFbFile = path.join(stateDir, `state-${sha256(wsPath.toUpperCase())}.json`)
  fs.writeFileSync(staleFbFile, JSON.stringify({
    canonicalPath: wsPath,
    fileId: OLD_FID,
    originalLabelSddl: MEDIUM_LABEL,
    appliedLowLabel: true,
    wasNullDacl: false,
    holders: [],
  }))
  {
    const st = JSON.parse(fs.readFileSync(staleFbFile, 'utf8'))
    const restored = restoreMandatoryLabelPinned(wsPath, st.originalLabelSddl, st.fileId)
    assert.equal(restored, false)
    fs.unlinkSync(staleFbFile)
  }
  assert.equal(liveDir.label, HIGH_LABEL)
  assert.equal(liveDir.saclWrites, 0)
  assert.equal(fs.existsSync(staleFbFile), false)

  // Case C: Matching live File-ID (NEW_FID === NEW_FID) DOES restore label cleanly!
  liveDir.label = LOW_LABEL
  const restoredMatching = restoreMandatoryLabelPinned(wsPath, HIGH_LABEL, NEW_FID)
  assert.equal(restoredMatching, true)
  assert.equal(liveDir.label, HIGH_LABEL)
  assert.equal(liveDir.saclWrites, 1)
})

// =============================================================================
// 4. [DSH R11 #15] IsStrictlySingleUserWorkspace gates per-user %LOCALAPPDATA%
//    fallback so even Owner A fails closed on shared/multi-user workspaces
//    unless machine-wide %ProgramData%\UnitFlow\grants is admin-provisioned.
// =============================================================================
test('[DSH R11 #15] WindowsLauncher.cs gates per-user %LOCALAPPDATA% fallback strictly via IsStrictlySingleUserWorkspace', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) IsStrictlySingleUserDacl rejects NULL DACL, unknown ACE types, and ANY Allow ACE
  //    outside {SYSTEM, Administrators, currentUserSid} plus verified tracked own AppContainer SIDs.
  const daclFn = cs.match(/static bool IsStrictlySingleUserDacl\(IntPtr daclPtr, SecurityIdentifier currentUserSid, List<SecurityIdentifier> trackedOwnAppContainerSids = null\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(daclFn, 'IsStrictlySingleUserDacl must exist')
  const db = daclFn[0]
  assert.match(db, /if \(daclPtr == IntPtr\.Zero \|\| currentUserSid == null\) return false;/)
  assert.match(db, /if \(header\.AceType == ACCESS_DENIED_ACE_TYPE\) continue;/)
  assert.match(db, /if \(header\.AceType != ACCESS_ALLOWED_ACE_TYPE \|\| header\.AceSize < 16\) return false;/)
  assert.match(db, /if \(IsAdminOrSystemSid\(acePrincipal\)\) continue;/)
  assert.match(db, /if \(acePrincipal\.Equals\(currentUserSid\)\) continue;/)
  assert.match(db, /if \(IsTrackedOwnAppContainerSid\(acePrincipal, trackedOwnAppContainerSids\)\) continue;/)
  assert.match(db, /return false;/)

  // 2) IsStrictlySingleUserWorkspace verifies handle-pinned non-reparse, owner,
  //    non-NULL single-user DACL, and SE_DACL_PROTECTED boundary along inheritance chain.
  const singleFn = cs.match(/static bool IsStrictlySingleUserWorkspace\(string workspacePath, SecurityIdentifier currentUserSid\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(singleFn, 'IsStrictlySingleUserWorkspace must exist')
  const swb = singleFn[0]
  assert.match(swb, /FILE_FLAG_BACKUP_SEMANTICS \| FILE_FLAG_OPEN_REPARSE_POINT/)
  assert.match(swb, /FILE_ATTRIBUTE_REPARSE_POINT/)
  assert.match(swb, /GetSecurityInfo\(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION \| DACL_SECURITY_INFORMATION/)
  assert.match(swb, /if \(!ownerSid\.Equals\(currentUserSid\)\) return false;/)
  assert.match(swb, /if \(daclPtr == IntPtr\.Zero\) return false;/)
  assert.match(swb, /if \(!IsStrictlySingleUserDacl\(daclPtr, currentUserSid, isTarget \? trackedOwnAppContainerSids : null\)\) return false;/)
  assert.match(swb, /GetSecurityDescriptorControl\(sd, out control, out revision\)/)
  assert.match(swb, /if \(\(control & SE_DACL_PROTECTED\) != 0\)/)

  // 3) SharedGrantsDirectory strictly gates UserGrantsDirectory() behind IsStrictlySingleUserWorkspace!
  const sharedFn = cs.match(/static string SharedGrantsDirectory\(string workspacePath, bool needsIntegrityLabelLock\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(sharedFn, 'SharedGrantsDirectory must exist')
  const sgb = sharedFn[0]
  assert.match(sgb, /if \(IsStrictlySingleUserWorkspace\(workspacePath, currentUserSid\)\)/)
  assert.match(sgb, /Shared or multi-user workspace launch requires an administrator-provisioned/)
  assert.ok(
    sgb.indexOf('if (IsStrictlySingleUserWorkspace(workspacePath, currentUserSid))') <
      sgb.indexOf('return UserGrantsDirectory();'),
    'UserGrantsDirectory() fallback MUST be strictly gated by IsStrictlySingleUserWorkspace',
  )

  // 4) Exhaustive single-user vs shared workspace decision matrix
  const SYSTEM = 'S-1-5-18'
  const ADMINS = 'S-1-5-32-544'
  const USER_A = 'S-1-5-21-1000-2000-3000-1001'
  const USER_B = 'S-1-5-21-1000-2000-3000-1002'
  const USERS = 'S-1-5-32-545'
  const AUTH_USERS = 'S-1-5-11'
  const EVERYONE = 'S-1-1-0'
  const DEV_GROUP = 'S-1-5-21-1000-2000-3000-513'
  const ALL_APP_PKGS = 'S-1-15-2-1'

  function isStrictlySingleUserChain(chain, currentUser) {
    // chain[0] is workspace, chain[1..] are parent ancestors up to root
    for (let i = 0; i < chain.length; i++) {
      const node = chain[i]
      if (node.reparse) return false
      if (i === 0) {
        if (node.owner !== currentUser) return false
      } else {
        if (node.owner !== SYSTEM && node.owner !== ADMINS && node.owner !== currentUser) return false
      }
      if (!node.dacl) return false // NULL DACL
      for (const ace of node.dacl) {
        if (ace.type === 'deny') continue
        if (ace.type !== 'allow') return false // unknown/callback ACE -> fail closed
        if (ace.sid !== SYSTEM && ace.sid !== ADMINS && ace.sid !== currentUser) return false
      }
      if (node.protected) return true
    }
    return false
  }

  function resolveGrantsDir({ adminSharedAvailable, chain, currentUser }) {
    if (adminSharedAvailable) return 'ProgramData\\UnitFlow\\grants'
    const wsOwner = chain[0]?.owner ?? null
    if (isStrictlySingleUserChain(chain, currentUser) && wsOwner === currentUser) {
      return `UserGrants(${currentUser})`
    }
    return 'FAIL_CLOSED'
  }

  const privateDaclA = [
    { type: 'allow', sid: SYSTEM },
    { type: 'allow', sid: ADMINS },
    { type: 'allow', sid: USER_A },
  ]

  // Allowed: strictly private protected workspace owned by Owner A
  assert.equal(
    resolveGrantsDir({
      adminSharedAvailable: false,
      currentUser: USER_A,
      chain: [{ owner: USER_A, dacl: privateDaclA, protected: true, reparse: false }],
    }),
    `UserGrants(${USER_A})`,
  )

  // Allowed: private repo C:\Users\Alice\Projects\repo inheriting cleanly from protected C:\Users\Alice
  assert.equal(
    resolveGrantsDir({
      adminSharedAvailable: false,
      currentUser: USER_A,
      chain: [
        { owner: USER_A, dacl: privateDaclA, protected: false, reparse: false },
        { owner: USER_A, dacl: privateDaclA, protected: false, reparse: false },
        { owner: SYSTEM, dacl: privateDaclA, protected: true, reparse: false },
      ],
    }),
    `UserGrants(${USER_A})`,
  )

  // Allowed: explicit Deny ACE does not grant foreign access
  assert.equal(
    resolveGrantsDir({
      adminSharedAvailable: false,
      currentUser: USER_A,
      chain: [{ owner: USER_A, dacl: [{ type: 'deny', sid: USER_B }, ...privateDaclA], protected: true, reparse: false }],
    }),
    `UserGrants(${USER_A})`,
  )

  // Rejected (FAIL CLOSED) even for Owner A when workspace grants access to ANY other principal!
  for (const extraSid of [USER_B, USERS, AUTH_USERS, EVERYONE, DEV_GROUP, ALL_APP_PKGS, 'S-1-3-0']) {
    assert.equal(
      resolveGrantsDir({
        adminSharedAvailable: false,
        currentUser: USER_A,
        chain: [{ owner: USER_A, dacl: [...privateDaclA, { type: 'allow', sid: extraSid }], protected: true, reparse: false }],
      }),
      'FAIL_CLOSED',
      `Owner A MUST fail closed without %ProgramData% when workspace DACL allows ${extraSid}`,
    )
    // Once admin provisions %ProgramData%\UnitFlow\grants, shared workspace succeeds using machine-wide dir!
    assert.equal(
      resolveGrantsDir({
        adminSharedAvailable: true,
        currentUser: USER_A,
        chain: [{ owner: USER_A, dacl: [...privateDaclA, { type: 'allow', sid: extraSid }], protected: true, reparse: false }],
      }),
      'ProgramData\\UnitFlow\\grants',
    )
  }

  // Rejected: NULL DACL, unprotected chain reaching root without protected boundary, ancestor owned by User B,
  //           reparse point in workspace or unprotected ancestor, or unknown/callback ACE type!
  assert.equal(
    resolveGrantsDir({ adminSharedAvailable: false, currentUser: USER_A, chain: [{ owner: USER_A, dacl: null, protected: true, reparse: false }] }),
    'FAIL_CLOSED',
  )
  assert.equal(
    resolveGrantsDir({
      adminSharedAvailable: false,
      currentUser: USER_A,
      chain: [
        { owner: USER_A, dacl: privateDaclA, protected: false, reparse: false },
        { owner: SYSTEM, dacl: privateDaclA, protected: false, reparse: false },
      ],
    }),
    'FAIL_CLOSED',
    'Unprotected chain without a SE_DACL_PROTECTED boundary must fail closed',
  )
  assert.equal(
    resolveGrantsDir({
      adminSharedAvailable: false,
      currentUser: USER_A,
      chain: [
        { owner: USER_A, dacl: privateDaclA, protected: false, reparse: false },
        { owner: USER_B, dacl: privateDaclA, protected: true, reparse: false },
      ],
    }),
    'FAIL_CLOSED',
    'Unprotected workspace under User B-owned ancestor must fail closed',
  )
  assert.equal(
    resolveGrantsDir({
      adminSharedAvailable: false,
      currentUser: USER_A,
      chain: [
        { owner: USER_A, dacl: privateDaclA, protected: false, reparse: false },
        { owner: USER_A, dacl: privateDaclA, protected: true, reparse: true },
      ],
    }),
    'FAIL_CLOSED',
    'Reparse point in unprotected ancestor chain must fail closed',
  )
  assert.equal(
    resolveGrantsDir({
      adminSharedAvailable: false,
      currentUser: USER_A,
      chain: [{ owner: USER_A, dacl: [...privateDaclA, { type: 'callback', sid: USER_A }], protected: true, reparse: false }],
    }),
    'FAIL_CLOSED',
    'Unknown/callback ACE type must fail closed',
  )
})

// =============================================================================
// 5. [Pi R8 P1 #6] WorkspaceAuthorizesUserSid resolves SID_NAME_USE via
//    LookupAccountSidW (SidTypeUser = 1) and fails closed on ANY AccessDenied
//    ACE covering remaining required rights unless the denied trustee is
//    provably a strictly different individual SidTypeUser (defeating group/alias/
//    domain/unknown DENY bypasses!).
// =============================================================================
test('[Pi R8 P1 #6] WindowsLauncher.cs WorkspaceAuthorizesUserSid requires SidTypeUser via LookupAccountSidW and fails closed on group/unknown DENY ACEs', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) Structural checks: LookupAccountSidW P/Invoke, SID_NAME_USE_USER = 1,
  //    TryLookupSidNameUse, IsIndividualUserSid, IsIndividualUserSidPtr,
  //    IsSpecificUserAccountSid, and WorkspaceAuthorizesUserSid.
  assert.match(cs, /const int SID_NAME_USE_USER = 1;/)
  assert.match(cs, /static extern bool LookupAccountSidW\(string lpSystemName, IntPtr lpSid, StringBuilder lpName, ref uint cchName/)

  const lookupFn = cs.match(/static bool TryLookupSidNameUse\(IntPtr sidPtr, out int sidUse, out int win32Error\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(lookupFn, 'TryLookupSidNameUse must exist')
  assert.match(lookupFn[0], /LookupAccountSidW\(null, sidPtr, null, ref nameLen, null, ref domainLen, out use\)/)
  assert.match(lookupFn[0], /if \(err != ERROR_INSUFFICIENT_BUFFER\)/)
  assert.match(lookupFn[0], /LookupAccountSidW\(null, sidPtr, nameBuf, ref nameLen, domainBuf, ref domainLen, out use\)/)

  const indPtrFn = cs.match(/static bool IsIndividualUserSidPtr\(IntPtr sidPtr(?:, bool propagateTransientErrors = false)?(?:, List<SecurityIdentifier> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(indPtrFn, 'IsIndividualUserSidPtr must exist')
  assert.match(indPtrFn[0], /TryLookupSidNameUse\(sidPtr, out sidUse, out win32Error\)/)
  assert.match(indPtrFn[0], /return sidUse == SID_NAME_USE_USER;/)

  const indFn = cs.match(/static bool IsIndividualUserSid\(SecurityIdentifier sid(?:, bool propagateTransientErrors = false)?(?:, List<SecurityIdentifier> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(indFn, 'IsIndividualUserSid must exist')
  assert.match(indFn[0], /IsIndividualUserSidPtr\(ptr, propagateTransientErrors(?:, knownActiveSandboxSids)?\)/)

  const specFn = cs.match(/static bool IsSpecificUserAccountSid\(SecurityIdentifier sid\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(specFn)
  assert.match(specFn[0], /return IsIndividualUserSid\(sid(?:, false)?\);/)

  const diffFn = cs.match(/static bool IsProvablyDifferentIndividualUserSid\([\s\S]*?\n    \}/)
  assert.ok(diffFn, 'IsProvablyDifferentIndividualUserSid must exist')
  assert.match(diffFn[0], /if \(acePrincipal\.Equals\(candidateSid\)\) return false;/)
  assert.match(diffFn[0], /if \(IsBroadUntrustedPrincipal\(acePrincipal\) \|\| IsAdminOrSystemSid\(acePrincipal\)\) return false;/)
  assert.match(diffFn[0], /return IsIndividualUserSidPtr\(aceSid, propagateTransientErrors(?:, knownActiveSandboxSids)?\);/)

  const authFn = cs.match(/static bool WorkspaceAuthorizesUserSid\(string workspacePath, SecurityIdentifier candidateSid(?:, bool propagateTransientErrors = false)?(?:, List<SecurityIdentifier> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(authFn, 'WorkspaceAuthorizesUserSid must exist')
  const ab = authFn[0]
  assert.match(ab, /if \(!IsIndividualUserSid\(candidateSid(?:, propagateTransientErrors)?(?:, knownActiveSandboxSids)?\)\) return false;/)
  assert.match(ab, /if \(header\.AceType != ACCESS_ALLOWED_ACE_TYPE && header\.AceType != ACCESS_DENIED_ACE_TYPE\) return false;/)
  assert.match(ab, /if \(!IsProvablyDifferentIndividualUserSid\(aceSid, acePrincipal, candidateSid, propagateTransientErrors(?:, knownActiveSandboxSids)?\)\)\s*\{\s*return false;\s*\}/)

  // 2) Deterministic DACL simulation reproducing Pi R8 #6 group-DENY bypass & edge cases
  const SID_TYPE_USER = 1
  const SID_TYPE_GROUP = 2
  const SID_TYPE_ALIAS = 4
  const SID_TYPE_WELL_KNOWN = 5
  const READ_MASK = 0x00120089

  const USER_A = 'S-1-5-21-1000-2000-3000-1001'
  const USER_B = 'S-1-5-21-1000-2000-3000-1002'
  const USER_D = 'S-1-5-21-1000-2000-3000-1004'
  const LOCAL_GROUP_CONTRACTORS = 'S-1-5-21-1000-2000-3000-1100'
  const DOMAIN_GROUP_DEVS = 'S-1-5-21-1000-2000-3000-513'
  const UNMAPPED_SID = 'S-1-5-21-9999-9999-9999-9999'
  const AUTH_USERS = 'S-1-5-11'
  const ADMINS = 'S-1-5-32-544'

  const sidUseTable = new Map([
    [USER_A, SID_TYPE_USER],
    [USER_B, SID_TYPE_USER],
    [USER_D, SID_TYPE_USER],
    [LOCAL_GROUP_CONTRACTORS, SID_TYPE_ALIAS],
    [DOMAIN_GROUP_DEVS, SID_TYPE_GROUP],
    [AUTH_USERS, SID_TYPE_WELL_KNOWN],
    [ADMINS, SID_TYPE_ALIAS],
    // UNMAPPED_SID intentionally absent (simulates LookupAccountSidW failure)
  ])
  const broad = new Set(['S-1-1-0', AUTH_USERS, 'S-1-5-32-545', 'S-1-5-7'])
  const isIndividualUser = sid =>
    !broad.has(sid) && sid !== ADMINS && sid !== 'S-1-5-18' && sidUseTable.get(sid) === SID_TYPE_USER

  function workspaceAuthorizesStrict(dacl, candidateSid) {
    if (!dacl || !isIndividualUser(candidateSid)) return false
    let remaining = READ_MASK
    for (const ace of dacl) {
      if (ace.inheritOnly) continue
      if (ace.type !== 'allow' && ace.type !== 'deny') return false
      if (ace.type === 'deny') {
        if ((ace.mask & remaining) !== 0) {
          const strictlyDifferentUser = ace.sid !== candidateSid && !broad.has(ace.sid) && isIndividualUser(ace.sid)
          if (!strictlyDifferentUser) return false
        }
      } else if (ace.sid === candidateSid) {
        remaining &= ~ace.mask
        if (remaining === 0) return true
      }
    }
    return remaining === 0
  }

  // Counterexample (Pi R8 #6): Named local group DENY followed by direct User B ALLOW -> MUST return false!
  assert.equal(
    workspaceAuthorizesStrict([
      { type: 'deny', sid: LOCAL_GROUP_CONTRACTORS, mask: READ_MASK },
      { type: 'allow', sid: USER_B, mask: 0x001301BF },
    ], USER_B),
    false,
    'DENY ACE for named local group (SidTypeAlias) before User B ALLOW must fail closed',
  )

  // Named domain group DENY (SidTypeGroup) before User B ALLOW -> MUST return false!
  assert.equal(
    workspaceAuthorizesStrict([
      { type: 'deny', sid: DOMAIN_GROUP_DEVS, mask: READ_MASK },
      { type: 'allow', sid: USER_B, mask: 0x001301BF },
    ], USER_B),
    false,
    'DENY ACE for domain group (SidTypeGroup) before User B ALLOW must fail closed',
  )

  // Unresolvable/deleted SID DENY (LookupAccountSidW fails) -> MUST return false!
  assert.equal(
    workspaceAuthorizesStrict([
      { type: 'deny', sid: UNMAPPED_SID, mask: READ_MASK },
      { type: 'allow', sid: USER_B, mask: 0x001301BF },
    ], USER_B),
    false,
    'DENY ACE for unresolvable SID must fail closed',
  )

  // Callback/unknown ACE type before User B ALLOW -> MUST fail closed!
  assert.equal(
    workspaceAuthorizesStrict([
      { type: 'deny-callback', sid: USER_D, mask: READ_MASK },
      { type: 'allow', sid: USER_B, mask: 0x001301BF },
    ], USER_B),
    false,
  )

  // Direct DENY for User B -> MUST return false!
  assert.equal(
    workspaceAuthorizesStrict([
      { type: 'deny', sid: USER_B, mask: READ_MASK },
      { type: 'allow', sid: USER_B, mask: 0x001301BF },
    ], USER_B),
    false,
  )

  // Candidate itself is a group SID (NOT SidTypeUser) with direct ALLOW -> MUST return false!
  assert.equal(
    workspaceAuthorizesStrict([
      { type: 'allow', sid: DOMAIN_GROUP_DEVS, mask: 0x001F01FF },
    ], DOMAIN_GROUP_DEVS),
    false,
  )

  // DENY for strictly different individual user (User D, SidTypeUser = 1) before User B ALLOW -> ACCEPTED!
  assert.equal(
    workspaceAuthorizesStrict([
      { type: 'deny', sid: USER_D, mask: READ_MASK },
      { type: 'allow', sid: USER_B, mask: 0x001301BF },
    ], USER_B),
    true,
    'DENY ACE targeting strictly different individual SidTypeUser must not block User B',
  )

  // Non-overlapping DENY on WriteData only (does not overlap remaining read mask) -> ACCEPTED!
  assert.equal(
    workspaceAuthorizesStrict([
      { type: 'deny', sid: LOCAL_GROUP_CONTRACTORS, mask: 0x00000002 },
      { type: 'allow', sid: USER_B, mask: READ_MASK },
    ], USER_B),
    true,
  )
})

// =============================================================================
// 6. [Pi R8 P2 #14] Symmetric cross-account joining: Owner A launching first
//    grants co-authorized individual users least-privilege state-file rights
//    (Read|Write|Delete|ReadPermissions|Synchronize — NO ChangePermissions/
//    WRITE_DAC, NO TakeOwnership/WRITE_OWNER, NEVER broad groups) and
//    SaveSharedState handles atomic MoveFileExW replace when File.Replace lacks
//    WRITE_DAC!
// =============================================================================
test('[Pi R8 P2 #14] WindowsLauncher.cs grants least-privilege state-file access to workspace-authorized SidTypeUser principals and atomically replaces via MoveFileExW fallback', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) Least-privilege rights constant: includes Read|Write|Delete|ReadPermissions|Synchronize,
  //    explicitly excludes ChangePermissions, TakeOwnership, FullControl.
  const rightsDecl = cs.match(/const FileSystemRights AUTHORIZED_USER_STATE_FILE_RIGHTS =[\s\S]*?;/)
  assert.ok(rightsDecl, 'AUTHORIZED_USER_STATE_FILE_RIGHTS must exist')
  assert.match(rightsDecl[0], /FileSystemRights\.Read\b/)
  assert.match(rightsDecl[0], /FileSystemRights\.Write\b/)
  assert.match(rightsDecl[0], /FileSystemRights\.Delete\b/)
  assert.match(rightsDecl[0], /FileSystemRights\.ReadPermissions\b/)
  assert.match(rightsDecl[0], /FileSystemRights\.Synchronize\b/)
  assert.doesNotMatch(rightsDecl[0], /ChangePermissions|TakeOwnership|FullControl/)

  // 2) MoveFileExW P/Invoke & flags exist
  assert.match(cs, /const uint MOVEFILE_REPLACE_EXISTING = 0x00000001u;/)
  assert.match(cs, /const uint MOVEFILE_WRITE_THROUGH = 0x00000008u;/)
  assert.match(cs, /static extern bool MoveFileExW\(string lpExistingFileName, string lpNewFileName, uint dwFlags\);/)

  // 3) GetWorkspaceAuthorizedUserSids enumerates strictly non-broad SidTypeUser principals
  //    passing WorkspaceAuthorizesUserSid (never broad groups or named groups!)
  const enumFn = cs.match(/static List<SecurityIdentifier> GetWorkspaceAuthorizedUserSids\(string workspacePath(?:, List<SecurityIdentifier> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(enumFn, 'GetWorkspaceAuthorizedUserSids must exist')
  const eb = enumFn[0]
  assert.match(eb, /if \(daclPtr == IntPtr\.Zero\) return authorized;/)
  assert.match(eb, /if \(IsBroadUntrustedPrincipal\(acePrincipal\) \|\| IsAdminOrSystemSid\(acePrincipal\)\) continue;/)
  assert.match(eb, /if \(IsIndividualUserSidPtr\(aceSid(?:, true)?(?:, knownActiveSandboxSids)?\) && WorkspaceAuthorizesUserSid\(workspacePath, acePrincipal(?:, true)?(?:, knownActiveSandboxSids)?\)\)/)

  // 4) SaveSharedState grants AUTHORIZED_USER_STATE_FILE_RIGHTS to workspace-authorized users
  //    and publishes directly via atomic MoveFileExW (never File.Replace, which preserves stale DACLs!).
  const saveFn = cs.match(/static void SaveSharedState\([\s\S]*?\n    \}/)
  assert.ok(saveFn, 'SaveSharedState must exist')
  const sb = saveFn[0]
  assert.match(sb, /workspaceAuthorizedUsers = GetWorkspaceAuthorizedUserSids\(workspacePath(?:, knownActiveSandboxSids)?\);/)
  assert.match(sb, /fileSecurity\.AddAccessRule\(new FileSystemAccessRule\(wsUserSid, AUTHORIZED_USER_STATE_FILE_RIGHTS, AccessControlType\.Allow\)\);/)
  assert.doesNotMatch(sb, /File\.Replace\(/, 'SaveSharedState must NOT use File.Replace (preserves old destination DACL)')
  assert.match(sb, /VerifyTrustedSharedStateFile\(file, workspaceOwnerSid, workspacePath\);/)
  assert.match(sb, /MoveFileExW\(tmp, file, MOVEFILE_REPLACE_EXISTING \| MOVEFILE_WRITE_THROUGH\)/)
  assert.ok(
    sb.indexOf('VerifyTrustedSharedStateFile(file, workspaceOwnerSid, workspacePath);') <
      sb.indexOf('MoveFileExW(tmp, file, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)'),
    'SaveSharedState MUST verify target state file trust immediately before MoveFileExW',
  )

  // 5) Symmetric A-first and B-first multi-user ACL & atomic replace simulation
  const SYSTEM = 'S-1-5-18'
  const ADMINS = 'S-1-5-32-544'
  const USER_A = 'S-1-5-21-1000-2000-3000-1001'
  const USER_B = 'S-1-5-21-1000-2000-3000-1002'
  const USER_B2 = 'S-1-5-21-1000-2000-3000-1004'
  const USER_C = 'S-1-5-21-1000-2000-3000-1003'
  const GROUP_DEVS = 'S-1-5-21-1000-2000-3000-513'
  const USERS = 'S-1-5-32-545'

  const FULL_CONTROL = new Set(['read', 'write', 'delete', 'readControl', 'synchronize', 'writeDac', 'writeOwner'])
  const LEAST_PRIV = new Set(['read', 'write', 'delete', 'readControl', 'synchronize'])

  const isIndividual = sid => [USER_A, USER_B, USER_B2, USER_C].includes(sid)
  const wsAcl = [
    { type: 'allow', sid: SYSTEM },
    { type: 'allow', sid: ADMINS },
    { type: 'allow', sid: USER_A },
    { type: 'allow', sid: USER_B },
    { type: 'allow', sid: USER_B2 },
    { type: 'allow', sid: GROUP_DEVS },
    { type: 'allow', sid: USERS },
  ]
  const workspaceAuthorizedUsers = wsAcl
    .filter(a => a.type === 'allow' && isIndividual(a.sid) && a.sid !== USER_A)
    .map(a => a.sid)

  function buildSharedStateAcl({ currentUser, workspaceOwner, existingFile }) {
    const acl = new Map([
      [SYSTEM, new Set(FULL_CONTROL)],
      [ADMINS, new Set(FULL_CONTROL)],
      [workspaceOwner, new Set(FULL_CONTROL)],
      [currentUser, new Set(FULL_CONTROL)],
    ])
    if (existingFile) {
      for (const [sid] of existingFile.acl) {
        if (!acl.has(sid) && isIndividual(sid)) {
          acl.set(sid, sid === existingFile.owner ? new Set(FULL_CONTROL) : new Set(LEAST_PRIV))
        }
      }
    }
    for (const sid of workspaceAuthorizedUsers) {
      if (!acl.has(sid)) acl.set(sid, new Set(LEAST_PRIV))
    }
    return acl
  }

  function saveAtomic({ currentUser, workspaceOwner, existingFile, payload }) {
    const newAcl = buildSharedStateAcl({ currentUser, workspaceOwner, existingFile })
    if (existingFile) {
      const callerRights = existingFile.acl.get(currentUser)
      if (!callerRights || !callerRights.has('readControl') || !callerRights.has('read')) {
        throw new Error('ACCESS_DENIED_INSPECT')
      }
      // File.Replace requires writeDac; when absent, MoveFileExW fallback requires only delete!
      const usedMoveFileEx = !callerRights.has('writeDac')
      if (usedMoveFileEx && !callerRights.has('delete')) {
        throw new Error('ACCESS_DENIED_REPLACE')
      }
      return {
        file: { owner: currentUser, acl: newAcl, payload },
        usedMoveFileEx,
      }
    }
    return {
      file: { owner: currentUser, acl: newAcl, payload },
      usedMoveFileEx: false,
    }
  }

  // Order 1 (Pi R8 #14 counterexample): Owner A launches FIRST!
  const stepA1 = saveAtomic({ currentUser: USER_A, workspaceOwner: USER_A, existingFile: null, payload: { holders: ['A1'] } })
  assert.equal(stepA1.file.owner, USER_A)
  assert.equal(stepA1.file.acl.has(USER_B), true, 'Owner A creating state file first MUST grant authorized User B access')
  assert.equal(stepA1.file.acl.get(USER_B).has('readControl'), true)
  assert.equal(stepA1.file.acl.get(USER_B).has('read'), true)
  assert.equal(stepA1.file.acl.get(USER_B).has('write'), true)
  assert.equal(stepA1.file.acl.get(USER_B).has('delete'), true)
  assert.equal(stepA1.file.acl.get(USER_B).has('writeDac'), false, 'Co-authorized User B MUST NOT receive ChangePermissions/WRITE_DAC')
  assert.equal(stepA1.file.acl.get(USER_B).has('writeOwner'), false, 'Co-authorized User B MUST NOT receive TakeOwnership/WRITE_OWNER')
  assert.equal(stepA1.file.acl.has(GROUP_DEVS), false, 'Named group MUST NOT be granted state-file ACE')
  assert.equal(stepA1.file.acl.has(USERS), false, 'Broad group BUILTIN\\Users MUST NOT be granted state-file ACE')
  assert.equal(stepA1.file.acl.has(USER_C), false, 'Unauthorized User C MUST NOT be granted state-file ACE')

  // Owner A updates a second time -> User B is NEVER escalated to writeDac/writeOwner!
  const stepA2 = saveAtomic({ currentUser: USER_A, workspaceOwner: USER_A, existingFile: stepA1.file, payload: { holders: ['A1', 'A2'] } })
  assert.equal(stepA2.usedMoveFileEx, false)
  assert.equal(stepA2.file.acl.get(USER_B).has('writeDac'), false, 'Re-saving by Owner A must NEVER escalate User B to WRITE_DAC')
  assert.equal(stepA2.file.acl.get(USER_B).has('writeOwner'), false, 'Re-saving by Owner A must NEVER escalate User B to WRITE_OWNER')

  // Authorized User B joins Owner A's live state file -> succeeds via MoveFileExW fallback without WRITE_DAC!
  const stepBJoin = saveAtomic({ currentUser: USER_B, workspaceOwner: USER_A, existingFile: stepA2.file, payload: { holders: ['A1', 'A2', 'B1'] } })
  assert.equal(stepBJoin.usedMoveFileEx, true, 'Non-owner User B without WRITE_DAC must atomically replace via MoveFileExW fallback')
  assert.equal(stepBJoin.file.owner, USER_B)
  assert.equal(stepBJoin.file.acl.get(USER_A).has('writeDac'), true, 'Workspace Owner A must retain FullControl after User B updates state file')
  assert.equal(stepBJoin.file.acl.get(USER_B2).has('delete'), true, 'Co-authorized User B2 must retain least-privilege access')
  assert.equal(stepBJoin.file.acl.get(USER_B2).has('writeDac'), false)

  // Unauthorized User C trying to join Owner A's or User B's state file -> ACCESS_DENIED!
  assert.throws(
    () => saveAtomic({ currentUser: USER_C, workspaceOwner: USER_A, existingFile: stepA1.file, payload: {} }),
    /ACCESS_DENIED_INSPECT/,
  )
  assert.throws(
    () => saveAtomic({ currentUser: USER_C, workspaceOwner: USER_A, existingFile: stepBJoin.file, payload: {} }),
    /ACCESS_DENIED_INSPECT/,
  )

  // Order 2 (B launches FIRST -> Owner A joins SECOND): still works symmetrically!
  const stepBFirst = saveAtomic({ currentUser: USER_B, workspaceOwner: USER_A, existingFile: null, payload: { holders: ['B1'] } })
  assert.equal(stepBFirst.file.acl.get(USER_A).has('writeDac'), true)
  const stepAJoin = saveAtomic({ currentUser: USER_A, workspaceOwner: USER_A, existingFile: stepBFirst.file, payload: { holders: ['B1', 'A1'] } })
  assert.equal(stepAJoin.usedMoveFileEx, false)
  assert.equal(stepAJoin.file.acl.has(USER_B), true)
})

// =============================================================================
// 7. Strict C# 5.0 compatibility & structural integrity invariant
// =============================================================================
test('[OC R8 Windows] WindowsLauncher.cs preserves strict C# 5.0 syntax, zero SetAccessControl, and lexed delimiter nesting', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  assert.doesNotMatch(cs, /SetAccessControl/)
  assert.doesNotMatch(cs, /\$"/)
  assert.doesNotMatch(cs, /\?\./)
  assert.doesNotMatch(cs, /\bout var\b/)
  assert.doesNotMatch(cs, /\bnameof\s*\(/)
  assert.equal((cs.match(/\{/g) || []).length, (cs.match(/\}/g) || []).length, 'balanced raw braces')

  // Single-pass C# lexer verifying exact {}, (), [] nesting across entire file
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
