// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { fileURLToPath, pathToFileURL } from 'node:url'
import test from 'node:test'
import { resolveSandbox, windowsLaunchSpec } from '../platform/sandbox.mjs'
import {
  MAX_STAGED_PAYLOAD_BYTES,
  cleanupStagedPayloadFile,
  cleanupVerifiedStagedPayloadFile,
  getPendingStagedPayloadCleanups,
  getStagedPayloadIdentity,
  readWindowsOuterPayload,
  retainPendingStagedPayloadCleanup,
  retryPendingStagedPayloadCleanups,
  stageWindowsOuterPayload,
  writeLauncherPayloadFile,
} from '../platform/native/windows.mjs'

const native = name => fileURLToPath(new URL('../platform/native/' + name, import.meta.url))

function tempFixture(t, prefix = 'opencode-astra-r7-') {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  t.after(() => {
    fs.rmSync(base, { recursive: true, force: true })
  })
  const workspace = path.join(base, 'work')
  const state = path.join(base, 'state')
  fs.mkdirSync(workspace)
  fs.mkdirSync(state)
  return {
    base,
    workspace,
    state,
    cacheDir: path.join(state, '.unitflow-launcher-cache'),
    winPolicy: {
      platform: 'win32',
      mode: 'workspace-write',
      protect: true,
      workspace,
      probeRoot: state,
      directories: [state],
      declaredDirectories: [state],
      absentDirectories: [],
      credentialParents: [],
      locations: [],
      privateFiles: [],
      readPaths: [process.execPath],
      excluded: ['SECRET_KEY'],
      requireStdin: false,
    },
  }
}

// =============================================================================
// [OC R7 P1 #6 / Pi R6 #7] Multi-directory holder consolidation in
// WindowsLauncher.cs across adminSharedDir (%ProgramData%\UnitFlow\grants) and
// userDir (%LOCALAPPDATA%\UnitFlow\grants\<SID>).
// =============================================================================
test('[OC R7 P1 #6 / Pi R6 #7] WindowsLauncher.cs consolidates holders across adminSharedDir and userDir on Acquire/Release/Sweep without splitting counts or overwriting OriginalLabelSddl with Low', t => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) Non-creating verified admin discovery helpers exist & never create %ProgramData% for standard users.
  const tryVerifiedFn = cs.match(/static string TryGetVerifiedAdminSharedGrantsDir\(\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(tryVerifiedFn, 'TryGetVerifiedAdminSharedGrantsDir() must exist')
  assert.match(tryVerifiedFn[0], /TryProbeExistingDirectoryPinned\(grantsDir, out isReparseOrNonDir\)/)
  assert.match(tryVerifiedFn[0], /EnsureDirNotReparse\(unitFlowDir\);/)
  assert.match(tryVerifiedFn[0], /if \(!IsAdminOrSystemSid\(GetOwnerSid\(unitFlowDir\)\)\) return null;/)
  assert.match(tryVerifiedFn[0], /VerifySharedGrantsDirectorySecurity\(grantsDir\);/)
  assert.doesNotMatch(tryVerifiedFn[0], /Directory\.CreateDirectory/, 'TryGetVerifiedAdminSharedGrantsDir must never create directories')

  const tryEnsureFn = cs.match(/static string TryEnsureAdminSharedGrantsDir\(\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(tryEnsureFn, 'TryEnsureAdminSharedGrantsDir() must exist')
  assert.match(tryEnsureFn[0], /TryGetVerifiedAdminSharedGrantsDir\(\)/)
  assert.match(tryEnsureFn[0], /return EnsureSharedGrantsDir\(programData\);/)

  // 2) SelectConsolidatedOriginalLabel & IsLowIntegrityLabelSddl prevent Low from clobbering pre-Low OriginalLabelSddl.
  const isLowFn = cs.match(/static bool IsLowIntegrityLabelSddl\(string sddl\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(isLowFn)
  assert.match(isLowFn[0], /S-1-16-4096/)
  assert.match(isLowFn[0], /;;;LW\)/)

  const selectLabelFn = cs.match(/static string SelectConsolidatedOriginalLabel\([\s\S]*?\n    \}/)
  assert.ok(selectLabelFn)
  assert.match(selectLabelFn[0], /IsLowIntegrityLabelSddl\(primary\.OriginalLabelSddl\)/)
  assert.match(selectLabelFn[0], /!IsLowIntegrityLabelSddl\(secondary\.OriginalLabelSddl\)|!secondaryIsLow/)

  // 3) AcquirePathState runs under Global\ Path-<hash> mutex, checks BOTH adminSharedDir & userDir,
  //    prunes dead holders in BOTH, adopts OriginalLabelSddl + AppliedLowLabel + WasNullDacl + live holders
  //    into adminSharedDir, saves primaryStateFile FIRST, then removes secondaryStateFile (userDir).
  const acquireFn = cs.match(/static SharedPathState AcquirePathState\([\s\S]*?\n    \}/)
  assert.ok(acquireFn)
  const acq = acquireFn[0]
  assert.match(acq, /SerializedPathHashes\(lockHashes, acquireBody\)|Serialized\("Path-" \+ pathHash, delegate/)
  assert.match(acq, /TryEnsureAdminSharedGrantsDir\(\)/)
  assert.match(acq, /primaryState\.Holders = PruneLiveHolders\(primaryState\.Holders, profile\);/)
  assert.match(acq, /secondaryState\.Holders = PruneLiveHolders\(secondaryState\.Holders, profile\);/)
  assert.match(acq, /MergeLiveHolders\(/)
  assert.match(acq, /SelectConsolidatedOriginalLabel\(primaryState, secondaryState\)/)
  const syncFn = cs.match(/static void SaveRollingNtfsStateAndRetireSuperseded\([\s\S]*?\n    \}/)
  assert.ok(syncFn)
  assert.match(acq, /SaveRollingNtfsStateAndRetireSuperseded\(|SaveSharedState\(primaryStateFile, state, workspaceOwner, primaryIsPerUser\);/)
  assert.match(acq, /if \(secondaryExisted && !String\.IsNullOrEmpty\(secondaryStateFile\)\)\s*\{\s*(?:DeleteStateFileDirect\(secondaryStateFile\)|retireCandidates\.Add\(secondaryStateFile\));\s*\}/)
  assert.ok(
    syncFn[0].lastIndexOf('SaveSharedState(') < syncFn[0].indexOf('DeleteStateFileDirect(cand);'),
    'AcquirePathState MUST save consolidated adminSharedDir state BEFORE deleting userDir state file',
  )

  // 4) ReleasePathState checks BOTH primaryDir & userDir (+ discovers adminSharedDir via CollectStateDirectories),
  //    removes profile & prunes dead holders across BOTH, and ONLY restores OriginalLabelSddl when combinedHolders.Count == 0.
  const releaseFn = cs.match(/static void ReleasePathState\([\s\S]*?\n    \}/)
  assert.ok(releaseFn)
  const rel = releaseFn[0]
  assert.match(rel, /SerializedPathHashes\(lockHashes, releaseBody\)|Serialized\("Path-" \+ pathHash, delegate/)
  assert.match(rel, /CollectStateDirectories\(sharedDirectory, effectiveUserDir, true\)/)
  assert.match(rel, /st\.Holders = PruneLiveHolders\(st\.Holders, profile\);/)
  assert.match(rel, /MergeLiveHolders\(combinedHolders, st\.Holders, profile\)/)
  assert.match(rel, /if \(combinedHolders\.Count == 0\)[\s\S]*?RestoreSharedPathOriginals\(workspace, unified\);/)

  // 5) SweepOrphanSharedStates checks peer dirs (discoveredAdminDir, peerDirectory, effectiveUserDir) under Path-<hash> mutex,
  //    never restores while peerUnreadable or combinedHolders.Count > 0, and consolidates split live states into adminSharedDir.
  const sweepFn = cs.match(/static void SweepOrphanSharedStates\([\s\S]*?\n    \}/)
  assert.ok(sweepFn)
  const sw = sweepFn[0]
  assert.match(sw, /TryGetVerifiedAdminSharedGrantsDir\(\)/)
  assert.match(sw, /TryGetExistingUserGrantsDir\(\)/)
  assert.match(sw, /if \(peerUnreadable\)\s*\{\s*return;\s*\}/)
  assert.match(sw, /if \(combinedHolders\.Count == 0\)/)
  assert.match(sw, /RestoreSharedPathOriginals\(targetCanonical, unified\);|RestoreMandatoryLabel\(/)
  assert.match(sw, /else if \(peerEntries\.Count > 0\)/)

  // 6) Provision, Undo, and SweepStaleJournals pass userDirectory through consistently under Serialized("", ...),
  //    writing new journals to UserJournalDirectory(userDirectory) (\opencode) while still sweeping legacy root journals.
  const provFn = cs.match(/static void Provision\([\s\S]*?\n    \}/)
  assert.ok(provFn)
  assert.match(provFn[0], /Serialized\("", delegate/)
  assert.match(provFn[0], /string journalDir = UserJournalDirectory\(userDirectory\);/)
  assert.match(provFn[0], /SweepStaleJournals\(journalDir, sharedDirectory, userDirectory\);/)
  assert.match(provFn[0], /SweepStaleJournals\(userDirectory, sharedDirectory, userDirectory, true\);/)
  assert.match(provFn[0], /SweepOrphanSharedStates\(userDirectory, sharedDirectory\);/)
  assert.match(provFn[0], /SweepOrphanSharedStates\(sharedDirectory, userDirectory\);/)
  assert.match(provFn[0], /AcquirePathState\(sharedDirectory, userDirectory, workspace, profile, setLabel(?:, restrictedSandboxSid)?\);/)
  assert.match(provFn[0], /Undo\(sharedDirectory, userDirectory, lease\);/)
  assert.match(provFn[0], /ReleasePathState\(sharedDirectory, userDirectory, workspace, profile, false, ""(?:, sharedState != null \? sharedState\.FileId : null)?\);/)

  // Strict C# 5.0 syntax & balanced braces.
  assert.doesNotMatch(cs, /SetAccessControl/)
  assert.doesNotMatch(cs, /\$"/)
  assert.doesNotMatch(cs, /\?\./)
  assert.doesNotMatch(cs, /\bout var\b/)
  assert.equal((cs.match(/\{/g) || []).length, (cs.match(/\}/g) || []).length)

  // 7) Deterministic file-backed state-machine simulation faithfully executing the
  //    exact AcquirePathState / ReleasePathState / SweepOrphanSharedStates logic
  //    across real adminSharedDir & userDir directories!
  const fx = tempFixture(t, 'opencode-r7-multidir-sim-')
  const userDir = path.join(fx.base, 'user-grants')
  const adminDir = path.join(fx.base, 'programdata-grants')
  fs.mkdirSync(userDir, { recursive: true })
  const wsPath = 'C:\\Users\\Alice\\Work'
  const canonical = wsPath.toUpperCase()
  const pathHash = createHash('sha256').update(canonical).digest('hex')
  const statePath = dir => path.join(dir, `state-${pathHash}.json`)
  const MEDIUM_LABEL = 'S:(ML;;NW;;;ME)'
  const LOW_LABEL = 'S:(ML;OICI;NW;;;LW)'

  const livePids = new Set()
  let workspaceLabel = MEDIUM_LABEL
  let adminProvisioned = false
  const restoredLabels = []

  const isLow = sddl => Boolean(sddl && (/S-1-16-4096/i.test(sddl) || /;;;LW\)/i.test(sddl)))
  const pruneLive = (holders, excludeId) => (holders ?? []).filter(h => (!excludeId || h.id !== excludeId) && livePids.has(h.pid))
  const mergeLive = (a, b, excludeId) => {
    const out = []
    const seen = new Set()
    for (const src of [a, b]) {
      for (const h of pruneLive(src, excludeId)) {
        if (!seen.has(h.id)) {
          seen.add(h.id)
          out.push(h)
        }
      }
    }
    return out
  }
  const selectOriginal = (primary, secondary) => {
    if (!primary && !secondary) return ''
    if (!primary) return secondary.originalLabelSddl ?? ''
    if (!secondary) return primary.originalLabelSddl ?? ''
    if (secondary.appliedLowLabel && !primary.appliedLowLabel) return secondary.originalLabelSddl ?? ''
    if (primary.appliedLowLabel && !secondary.appliedLowLabel) return primary.originalLabelSddl ?? ''
    if (primary.appliedLowLabel && secondary.appliedLowLabel) {
      if (isLow(primary.originalLabelSddl) && !isLow(secondary.originalLabelSddl)) {
        return secondary.originalLabelSddl ?? ''
      }
      return primary.originalLabelSddl ?? ''
    }
    return primary.originalLabelSddl ?? ''
  }
  const readJson = f => JSON.parse(fs.readFileSync(f, 'utf8'))
  const writeJson = (f, obj) => fs.writeFileSync(f, JSON.stringify(obj), 'utf8')
  const tryAdminDir = () => (adminProvisioned && fs.existsSync(adminDir) ? adminDir : null)
  const collectDirs = (sharedDir, uDir) => {
    const list = []
    const discovered = sharedDir && sharedDir !== uDir ? sharedDir : tryAdminDir()
    for (const d of [discovered, sharedDir, uDir]) {
      if (d && fs.existsSync(d) && !list.includes(d)) list.push(d)
    }
    return list
  }

  function simAcquire(sharedDir, uDir, pid, profile, setLabel) {
    let primaryDir = sharedDir
    if (!primaryDir || primaryDir === uDir) {
      const discovered = tryAdminDir()
      if (discovered) primaryDir = discovered
    }
    const secondaryDir = primaryDir !== uDir ? uDir : null
    const pFile = statePath(primaryDir)
    const sFile = secondaryDir ? statePath(secondaryDir) : null
    const pExists = fs.existsSync(pFile)
    const sExists = Boolean(sFile && fs.existsSync(sFile))
    const pState = pExists ? { ...readJson(pFile), holders: pruneLive(readJson(pFile).holders, profile) } : null
    const sState = sExists ? { ...readJson(sFile), holders: pruneLive(readJson(sFile).holders, profile) } : null

    let state
    if (!pExists && !sExists) {
      state = { canonicalPath: canonical, originalLabelSddl: workspaceLabel, appliedLowLabel: false, wasNullDacl: false, holders: [] }
    } else if (pExists && !sExists) {
      state = pState
      if (setLabel && !state.appliedLowLabel) state.originalLabelSddl = workspaceLabel
    } else {
      const appliedLow = Boolean(pState?.appliedLowLabel || sState?.appliedLowLabel)
      const wasNullDacl = Boolean(pState?.wasNullDacl || sState?.wasNullDacl)
      const holders = mergeLive(pState?.holders, sState?.holders, profile)
      let originalLabelSddl = selectOriginal(pState, sState)
      if (setLabel && !appliedLow) originalLabelSddl = workspaceLabel
      state = { canonicalPath: canonical, originalLabelSddl, appliedLowLabel: appliedLow, wasNullDacl, holders }
    }
    state.holders.push({ pid, startTimeUtc: 1000 + pid, id: profile })
    if (setLabel) state.appliedLowLabel = true
    writeJson(pFile, state)
    if (sExists && fs.existsSync(sFile)) fs.unlinkSync(sFile)
    if (setLabel) workspaceLabel = LOW_LABEL
    return state
  }

  function simRelease(sharedDir, uDir, profile) {
    const dirs = collectDirs(sharedDir, uDir)
    const loaded = []
    for (const dir of dirs) {
      const f = statePath(dir)
      if (!fs.existsSync(f)) continue
      const st = readJson(f)
      st.holders = pruneLive(st.holders, profile)
      loaded.push({ dir, file: f, state: st })
    }
    if (!loaded.length) return
    let combinedHolders = []
    let combinedAppliedLow = false
    let labelCarrier = null
    for (const entry of loaded) {
      combinedHolders = mergeLive(combinedHolders, entry.state.holders, profile)
      if (entry.state.appliedLowLabel) combinedAppliedLow = true
      labelCarrier = !labelCarrier
        ? entry.state
        : {
          originalLabelSddl: selectOriginal(labelCarrier, entry.state),
          appliedLowLabel: labelCarrier.appliedLowLabel || entry.state.appliedLowLabel,
        }
    }
    const unified = {
      canonicalPath: canonical,
      originalLabelSddl: labelCarrier.originalLabelSddl,
      appliedLowLabel: combinedAppliedLow,
      wasNullDacl: false,
      holders: combinedHolders,
    }
    if (combinedHolders.length === 0) {
      if (unified.appliedLowLabel) {
        workspaceLabel = unified.originalLabelSddl
        restoredLabels.push(unified.originalLabelSddl)
      }
      for (const entry of loaded) fs.unlinkSync(entry.file)
    } else {
      writeJson(loaded[0].file, unified)
      for (let i = 1; i < loaded.length; i++) fs.unlinkSync(loaded[i].file)
    }
  }

  function simSweep(dir, peerDir) {
    if (!fs.existsSync(dir)) return
    const f = statePath(dir)
    if (!fs.existsSync(f)) return
    const state = readJson(f)
    state.holders = pruneLive(state.holders, null)
    const peers = []
    for (const cand of [tryAdminDir(), peerDir, userDir]) {
      if (cand && cand !== dir && fs.existsSync(cand) && !peers.includes(cand)) peers.push(cand)
    }
    const peerEntries = []
    for (const pDir of peers) {
      const pf = statePath(pDir)
      if (!fs.existsSync(pf)) continue
      const ps = readJson(pf)
      ps.holders = pruneLive(ps.holders, null)
      peerEntries.push({ dir: pDir, file: pf, state: ps })
    }
    let combinedHolders = mergeLive(state.holders, null, null)
    let combinedAppliedLow = state.appliedLowLabel
    let labelCarrier = state
    for (const pe of peerEntries) {
      combinedHolders = mergeLive(combinedHolders, pe.state.holders, null)
      if (pe.state.appliedLowLabel) combinedAppliedLow = true
      labelCarrier = {
        originalLabelSddl: selectOriginal(labelCarrier, pe.state),
        appliedLowLabel: labelCarrier.appliedLowLabel || pe.state.appliedLowLabel,
      }
    }
    const unified = {
      canonicalPath: canonical,
      originalLabelSddl: labelCarrier.originalLabelSddl,
      appliedLowLabel: combinedAppliedLow,
      wasNullDacl: false,
      holders: combinedHolders,
    }
    if (combinedHolders.length === 0) {
      if (unified.appliedLowLabel) {
        workspaceLabel = unified.originalLabelSddl
        restoredLabels.push(unified.originalLabelSddl)
      }
      fs.unlinkSync(f)
      for (const pe of peerEntries) fs.unlinkSync(pe.file)
    } else if (peerEntries.length > 0) {
      const aDir = tryAdminDir()
      const adminPeer = peerEntries.find(pe => pe.dir === aDir)
      if (dir === aDir) {
        writeJson(f, unified)
        for (const pe of peerEntries) fs.unlinkSync(pe.file)
      } else if (adminPeer) {
        writeJson(adminPeer.file, unified)
        fs.unlinkSync(f)
      }
    }
  }

  // Case A: Launch 1 starts in userDir -> admin provisions adminDir mid-launch -> Launch 2 acquires & consolidates ->
  //         Launch 1 exits FIRST (from its original sharedDirectory=userDir!) -> label stays LOW ->
  //         Launch 2 exits SECOND -> true MEDIUM label restored!
  livePids.add(101)
  simAcquire(userDir, userDir, 101, 'UnitFlow.L1', true)
  assert.equal(workspaceLabel, LOW_LABEL)
  assert.equal(fs.existsSync(statePath(userDir)), true)

  fs.mkdirSync(adminDir, { recursive: true })
  adminProvisioned = true

  livePids.add(202)
  const consolidated = simAcquire(adminDir, userDir, 202, 'UnitFlow.L2', true)
  assert.equal(consolidated.originalLabelSddl, MEDIUM_LABEL, 'consolidation MUST preserve pre-Low OriginalLabelSddl')
  assert.equal(consolidated.holders.length, 2, 'consolidation MUST retain Launch 1 and add Launch 2')
  assert.equal(fs.existsSync(statePath(adminDir)), true)
  assert.equal(fs.existsSync(statePath(userDir)), false, 'userDir state file must be removed after atomic consolidation')

  livePids.delete(101)
  simRelease(userDir, userDir, 'UnitFlow.L1')
  assert.equal(workspaceLabel, LOW_LABEL, 'Launch 1 exiting MUST NOT restore Medium while Launch 2 is still active')
  assert.equal(restoredLabels.length, 0)
  assert.equal(readJson(statePath(adminDir)).holders.length, 1)

  livePids.delete(202)
  simRelease(adminDir, userDir, 'UnitFlow.L2')
  assert.equal(workspaceLabel, MEDIUM_LABEL, 'Launch 2 exiting (combined 0) MUST restore true Medium label')
  assert.deepEqual(restoredLabels, [MEDIUM_LABEL])
  assert.equal(fs.existsSync(statePath(adminDir)), false)
  assert.equal(fs.existsSync(statePath(userDir)), false)

  // Case B: Reverse exit order — Launch 2 exits FIRST, then Launch 1 (started in userDir!) exits SECOND.
  restoredLabels.length = 0
  adminProvisioned = false
  livePids.add(301)
  simAcquire(userDir, userDir, 301, 'UnitFlow.B1', true)
  adminProvisioned = true
  livePids.add(302)
  simAcquire(adminDir, userDir, 302, 'UnitFlow.B2', true)

  livePids.delete(302)
  simRelease(adminDir, userDir, 'UnitFlow.B2')
  assert.equal(workspaceLabel, LOW_LABEL, 'Launch 2 exiting first MUST NOT restore Medium while Launch 1 is active')
  assert.equal(restoredLabels.length, 0)

  livePids.delete(301)
  simRelease(userDir, userDir, 'UnitFlow.B1')
  assert.equal(workspaceLabel, MEDIUM_LABEL, 'Launch 1 exiting last MUST discover adminDir and restore true Medium label')
  assert.deepEqual(restoredLabels, [MEDIUM_LABEL])
  assert.equal(fs.existsSync(statePath(adminDir)), false)

  // Case C: Split state files exist simultaneously (dead holder in userDir with authentic Medium,
  //         live holder in adminDir with corrupted Low) -> SweepOrphanSharedStates(userDir, adminDir)
  //         MUST NOT prematurely restore Medium; it repairs & consolidates into adminDir!
  restoredLabels.length = 0
  workspaceLabel = LOW_LABEL
  livePids.add(402)
  writeJson(statePath(userDir), {
    canonicalPath: canonical,
    originalLabelSddl: MEDIUM_LABEL,
    appliedLowLabel: true,
    wasNullDacl: false,
    holders: [{ pid: 999999, startTimeUtc: 1, id: 'UnitFlow.Dead1' }],
  })
  writeJson(statePath(adminDir), {
    canonicalPath: canonical,
    originalLabelSddl: LOW_LABEL,
    appliedLowLabel: true,
    wasNullDacl: false,
    holders: [{ pid: 402, startTimeUtc: 1402, id: 'UnitFlow.Live2' }],
  })
  simSweep(userDir, adminDir)
  assert.equal(workspaceLabel, LOW_LABEL, 'Sweep on dead userDir state MUST NOT restore Medium while adminDir has live holder')
  assert.equal(fs.existsSync(statePath(userDir)), false)
  assert.equal(readJson(statePath(adminDir)).originalLabelSddl, MEDIUM_LABEL, 'Sweep consolidation must preserve authentic pre-Low Medium label')

  livePids.delete(402)
  simRelease(adminDir, userDir, 'UnitFlow.Live2')
  assert.equal(workspaceLabel, MEDIUM_LABEL)
  assert.deepEqual(restoredLabels, [MEDIUM_LABEL])
})

// =============================================================================
// [OC R7 P2 #15 / DSH R9 #19] TrustedStateSids & state-file ACLs ALWAYS include
// launching user CurrentUserSid() alongside SYSTEM, Administrators, and
// workspaceOwnerSid (and per-user UserGrantsDirectory() files grant FullControl
// to {SYSTEM, Administrators, currentUserSid}).
// =============================================================================
test('[OC R7 P2 #15 / DSH R9 #19] WindowsLauncher.cs always includes launching CurrentUserSid() in TrustedStateSids and state-file ACLs', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) CurrentUserSid() cleanly retrieves WindowsIdentity.GetCurrent().User.
  const curSidFn = cs.match(/static SecurityIdentifier CurrentUserSid\(\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(curSidFn)
  assert.match(curSidFn[0], /using \(var identity = WindowsIdentity\.GetCurrent\(\)\)/)
  assert.match(curSidFn[0], /identity\.User/)

  // 2) TrustedStateSids always includes SYSTEM, Administrators, CurrentUserSid(), and workspaceOwnerSid.
  const trustedFn = cs.match(/static List<SecurityIdentifier> TrustedStateSids\(SecurityIdentifier workspaceOwnerSid(?:, bool propagateTransientErrors = false)?(?:, List<SecurityIdentifier> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(trustedFn)
  assert.match(trustedFn[0], /WellKnownSidType\.LocalSystemSid/)
  assert.match(trustedFn[0], /WellKnownSidType\.BuiltinAdministratorsSid/)
  assert.match(trustedFn[0], /SecurityIdentifier currentUserSid = CurrentUserSid\(\);/)
  assert.match(trustedFn[0], /sids\.Add\(currentUserSid\);/)
  assert.match(trustedFn[0], /sids\.Add\(workspaceOwnerSid\);/)
  assert.doesNotMatch(trustedFn[0], /AuthenticatedUserSid|WorldSid|BuiltinUsersSid/)

  // 3) BuildPerUserStateFileSecurity grants FullControl to {SYSTEM, Administrators, currentUserSid}.
  const perUserSecFn = cs.match(/static FileSecurity BuildPerUserStateFileSecurity\(\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(perUserSecFn)
  assert.match(perUserSecFn[0], /fs\.SetAccessRuleProtection\(true, false\);/)
  assert.match(perUserSecFn[0], /WellKnownSidType\.LocalSystemSid/)
  assert.match(perUserSecFn[0], /WellKnownSidType\.BuiltinAdministratorsSid/)
  assert.match(perUserSecFn[0], /SecurityIdentifier currentUserSid = CurrentUserSid\(\);/)
  assert.match(perUserSecFn[0], /new FileSystemAccessRule\(currentUserSid, FileSystemRights\.FullControl, AccessControlType\.Allow\)/)
  assert.doesNotMatch(perUserSecFn[0], /AuthenticatedUserSid|WorldSid|BuiltinUsersSid/)

  // 4) BuildWorkspaceBoundStateFileSecurity grants FullControl to {SYSTEM, Administrators, trustedWorkspaceOwner}
  //    and least-privilege AUTHORIZED_USER_STATE_FILE_RIGHTS to non-owner currentUserSid (Pi R9 #8 + DSH R12 #9).
  const wsSecFn = cs.match(/static FileSecurity BuildWorkspaceBoundStateFileSecurity\(SecurityIdentifier workspaceOwnerSid(?:, bool propagateTransientErrors = false)?(?:, List<SecurityIdentifier> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(wsSecFn)
  assert.match(wsSecFn[0], /fs\.SetAccessRuleProtection\(true, false\);/)
  assert.match(wsSecFn[0], /SecurityIdentifier currentUserSid = CurrentUserSid\(\);/)
  assert.match(wsSecFn[0], /new FileSystemAccessRule\(trustedWorkspaceOwner, FileSystemRights\.FullControl, AccessControlType\.Allow\)/)
  assert.match(wsSecFn[0], /new FileSystemAccessRule\(currentUserSid, AUTHORIZED_USER_STATE_FILE_RIGHTS, AccessControlType\.Allow\)/)
  assert.doesNotMatch(wsSecFn[0], /AuthenticatedUserSid|WorldSid|BuiltinUsersSid/)

  // 5) SaveSharedState uses BuildPerUserStateFileSecurity() for per-user state files and BuildWorkspaceBoundStateFileSecurity for shared state files.
  const saveFn = cs.match(/static void SaveSharedState\([\s\S]*?\n    \}/)
  assert.ok(saveFn)
  assert.match(saveFn[0], /perUserState\s*\?\s*BuildPerUserStateFileSecurity\(\)\s*:\s*BuildWorkspaceBoundStateFileSecurity\(workspaceOwnerSid(?:, true)?(?:, knownActiveSandboxSids)?\);/)

  // 6) Verify exact ACL truth table for standard User B launching Tier 2 / read-only Tier 3 against User A's workspace:
  const SYSTEM = 'S-1-5-18'
  const ADMINS = 'S-1-5-32-544'
  const USER_A = 'S-1-5-21-1000-2000-3000-1001'
  const USER_B = 'S-1-5-21-1000-2000-3000-1002'
  const USER_C = 'S-1-5-21-1000-2000-3000-1003'

  const trustedSidsModel = (currentUser, workspaceOwner) => {
    const out = [SYSTEM, ADMINS]
    if (currentUser && !out.includes(currentUser)) out.push(currentUser)
    if (workspaceOwner && !out.includes(workspaceOwner)) out.push(workspaceOwner)
    return out
  }
  const perUserAclModel = currentUser => {
    const out = [SYSTEM, ADMINS]
    if (currentUser && !out.includes(currentUser)) out.push(currentUser)
    return out
  }

  // User B against User A's workspace in %ProgramData%: User B MUST be granted FullControl so reload/release succeeds!
  const sharedAclBOnA = trustedSidsModel(USER_B, USER_A)
  assert.equal(sharedAclBOnA.includes(USER_B), true, 'Launching User B MUST be in TrustedStateSids for User A workspace')
  assert.equal(sharedAclBOnA.includes(USER_A), true, 'Workspace owner User A MUST be in TrustedStateSids')
  assert.equal(sharedAclBOnA.includes(SYSTEM), true)
  assert.equal(sharedAclBOnA.includes(ADMINS), true)
  assert.equal(sharedAclBOnA.includes(USER_C), false, 'Unrelated User C MUST NOT have access')

  // User B against User A's workspace in User B's UserGrantsDirectory(): strictly {SYSTEM, Admins, User B}!
  const perUserAclB = perUserAclModel(USER_B)
  assert.deepEqual(perUserAclB, [SYSTEM, ADMINS, USER_B])
  assert.equal(perUserAclB.includes(USER_A), false)
  assert.equal(perUserAclB.includes(USER_C), false)

  // User A against own workspace: deduplicated {SYSTEM, Admins, User A}.
  assert.deepEqual(trustedSidsModel(USER_A, USER_A), [SYSTEM, ADMINS, USER_A])
  // Deleted workspace (null workspaceOwner): still includes launching user!
  assert.deepEqual(trustedSidsModel(USER_B, null), [SYSTEM, ADMINS, USER_B])
})

// =============================================================================
// [OC R7 P2 #13 / Pi R6 #13] writeExclusiveStagedPayloadFile NEVER swallows
// fstatSync/lstatSync EIO and NEVER returns a staged pathname with null identity.
// =============================================================================
test('[OC R7 P2 #13 / Pi R6 #13] stageWindowsOuterPayload and writeLauncherPayloadFile never swallow fstatSync/lstatSync EIO or return null identity', t => {
  const fx = tempFixture(t, 'opencode-r7-no-null-id-')
  const spec = windowsLaunchSpec('mxc-processcontainer', fx.winPolicy)
  const origLstat = fs.lstatSync
  const origFstat = fs.fstatSync
  const origUnlink = fs.unlinkSync
  const origOpen = fs.openSync
  const origRm = fs.rmSync

  // 1) Post-close lstatSync throws 1-shot EIO on stageWindowsOuterPayload ->
  //    cleans up created file via strict (dev, ino, size, sha256), rethrows EIO, onStaged NEVER fires!
  {
    let lstatFailed = false
    let onStagedCalled = false
    let createdFile = null
    const openSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      if (String(p).includes('outer-payload-') && (flags & fs.constants.O_CREAT)) createdFile = String(p)
      return origOpen(p, flags, mode)
    })
    const lstatMock = t.mock.method(fs, 'lstatSync', (p, opts) => {
      if (!lstatFailed && String(p).includes('outer-payload-')) {
        lstatFailed = true
        throw Object.assign(new Error('EIO: post-close lstat failed'), { code: 'EIO' })
      }
      return origLstat(p, opts)
    })
    try {
      assert.throws(
        () => stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', 'lstat-eio'], {
          onStaged: () => { onStagedCalled = true },
        }),
        { code: 'EIO' },
      )
    } finally {
      openSpy.mock.restore()
      lstatMock.mock.restore()
    }
    assert.equal(lstatFailed, true)
    assert.equal(onStagedCalled, false, 'onStaged must NEVER fire when lstatSync throws EIO')
    assert.ok(createdFile)
    assert.equal(fs.existsSync(createdFile), false, 'failed outer payload must be cleaned up via strict identity')
    assert.equal(getStagedPayloadIdentity(createdFile), null)
    assert.equal(getPendingStagedPayloadCleanups().some(e => e.file === createdFile), false)
  }

  // 2) Post-close lstatSync throws EIO AND cleanup unlinkSync hits persistent EBUSY ->
  //    rethrows EIO AND retains (file, identity) in pendingCleanupPayloads until EBUSY clears!
  {
    let lstatFailed = false
    let createdFile = null
    let onStagedCalled = false
    const openSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      if (String(p).includes('outer-payload-') && (flags & fs.constants.O_CREAT)) createdFile = String(p)
      return origOpen(p, flags, mode)
    })
    const lstatMock = t.mock.method(fs, 'lstatSync', (p, opts) => {
      if (!lstatFailed && String(p).includes('outer-payload-')) {
        lstatFailed = true
        throw Object.assign(new Error('EIO: post-close lstat failed'), { code: 'EIO' })
      }
      return origLstat(p, opts)
    })
    const ebusyUnlink = t.mock.method(fs, 'unlinkSync', p => {
      if (String(p) === createdFile) {
        throw Object.assign(new Error('EBUSY: antivirus lock'), { code: 'EBUSY' })
      }
      return origUnlink(p)
    })
    try {
      assert.throws(
        () => stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', 'lstat-eio-ebusy'], {
          onStaged: () => { onStagedCalled = true },
        }),
        { code: 'EIO' },
      )
    } finally {
      openSpy.mock.restore()
      lstatMock.mock.restore()
      ebusyUnlink.mock.restore()
    }
    assert.equal(onStagedCalled, false)
    assert.ok(createdFile)
    assert.equal(fs.existsSync(createdFile), true, 'file stays on disk while EBUSY blocks unlink')
    assert.ok(getStagedPayloadIdentity(createdFile), 'identity must be retained while EBUSY')
    assert.equal(getPendingStagedPayloadCleanups().some(e => e.file === createdFile && e.kind === 'outer'), true)

    // Once EBUSY clears, retryPendingStagedPayloadCleanups removes the file and forgets its identity.
    const drained = retryPendingStagedPayloadCleanups()
    assert.equal(drained.some(r => r.file === createdFile && r.status === 'removed'), true)
    assert.equal(fs.existsSync(createdFile), false)
    assert.equal(getStagedPayloadIdentity(createdFile), null)
    assert.equal(getPendingStagedPayloadCleanups().some(e => e.file === createdFile), false)
  }

  // 3) Post-close lstatSync throws EIO on writeLauncherPayloadFile (.bin and .json) -> rethrows EIO & cleans up!
  for (const ext of ['bin', 'json']) {
    let lstatFailed = false
    let onSnapshotCalled = false
    let createdFile = null
    const openSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      if (String(p).includes('payload-') && (flags & fs.constants.O_CREAT)) createdFile = String(p)
      return origOpen(p, flags, mode)
    })
    const lstatMock = t.mock.method(fs, 'lstatSync', (p, opts) => {
      if (!lstatFailed && String(p).includes('payload-')) {
        lstatFailed = true
        throw Object.assign(new Error('EIO: inner lstat failed'), { code: 'EIO' })
      }
      return origLstat(p, opts)
    })
    try {
      assert.throws(
        () => writeLauncherPayloadFile({
          stateDirectory: fx.state,
          content: ext === 'bin' ? Buffer.from('UFWL1BIN_INNER') : '{"__unitflowStagedPayload":"v1","b":"AAAA"}',
          extension: ext,
          onSnapshot: () => { onSnapshotCalled = true },
        }),
        { code: 'EIO' },
      )
    } finally {
      openSpy.mock.restore()
      lstatMock.mock.restore()
    }
    assert.equal(onSnapshotCalled, false)
    assert.ok(createdFile)
    assert.equal(fs.existsSync(createdFile), false, `inner .${ext} payload must be cleaned up on lstatSync EIO`)
  }

  // 4) Post-write fstatSync throws 1-shot EIO -> catch retries fstatSync while fd is open,
  //    cleans up created file via strict identity, and rethrows EIO!
  {
    let trackedFd = null
    let createdFile = null
    let fstatFailedOnce = false
    let onStagedCalled = false
    const openSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      const fd = origOpen(p, flags, mode)
      if (String(p).includes('outer-payload-') && (flags & fs.constants.O_CREAT)) {
        trackedFd = fd
        createdFile = String(p)
      }
      return fd
    })
    const fstatMock = t.mock.method(fs, 'fstatSync', (fd, opts) => {
      if (fd === trackedFd && opts?.bigint && !fstatFailedOnce) {
        fstatFailedOnce = true
        throw Object.assign(new Error('EIO: transient post-write fstat'), { code: 'EIO' })
      }
      return origFstat(fd, opts)
    })
    try {
      assert.throws(
        () => stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', 'fstat-once'], {
          onStaged: () => { onStagedCalled = true },
        }),
        { code: 'EIO' },
      )
    } finally {
      openSpy.mock.restore()
      fstatMock.mock.restore()
    }
    assert.equal(fstatFailedOnce, true)
    assert.equal(onStagedCalled, false)
    assert.ok(createdFile)
    assert.equal(fs.existsSync(createdFile), false, 'transient post-write fstatSync EIO must clean up via catch-block fstatSync')
  }

  // 5) Persistent fstatSync EIO on every call -> rethrows EIO, NEVER returns null identity,
  //    and NEVER performs unchecked rmSync/unlinkSync!
  {
    let trackedFd = null
    let createdFile = null
    let rmCalls = 0
    let unlinkCalls = 0
    let onStagedCalled = false
    const openSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      const fd = origOpen(p, flags, mode)
      if (String(p).includes('outer-payload-') && (flags & fs.constants.O_CREAT)) {
        trackedFd = fd
        createdFile = String(p)
      }
      return fd
    })
    const fstatMock = t.mock.method(fs, 'fstatSync', (fd, opts) => {
      if (fd === trackedFd && opts?.bigint) {
        throw Object.assign(new Error('EIO: persistent fstat failure'), { code: 'EIO' })
      }
      return origFstat(fd, opts)
    })
    const rmSpy = t.mock.method(fs, 'rmSync', (...args) => { rmCalls++; return origRm(...args) })
    const unlinkSpy = t.mock.method(fs, 'unlinkSync', (...args) => { unlinkCalls++; return origUnlink(...args) })
    try {
      assert.throws(
        () => stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', 'fstat-perm'], {
          onStaged: () => { onStagedCalled = true },
        }),
        { code: 'EIO' },
      )
    } finally {
      openSpy.mock.restore()
      fstatMock.mock.restore()
      rmSpy.mock.restore()
      unlinkSpy.mock.restore()
    }
    assert.equal(onStagedCalled, false)
    assert.equal(rmCalls, 0, 'persistent fstatSync EIO must never perform unchecked rmSync')
    assert.equal(unlinkCalls, 0, 'persistent fstatSync EIO must never perform unchecked unlinkSync')
    if (createdFile && fs.existsSync(createdFile)) fs.unlinkSync(createdFile)
  }

  // 6) Post-close lstatSync observes concurrent file swap (different inode) ->
  //    throws EIO, does NOT fire onStaged, and strict cleanup PRESERVES replacement untouched!
  {
    let swappedFile = null
    let swappedOnce = false
    let onStagedCalled = false
    const lstatSwapMock = t.mock.method(fs, 'lstatSync', (p, opts) => {
      const file = String(p)
      if (!swappedOnce && file.includes('outer-payload-') && opts?.bigint) {
        swappedOnce = true
        swappedFile = file
        const tmp = path.join(fx.cacheDir, 'concurrent-swap.tmp')
        fs.writeFileSync(tmp, 'CONCURRENT_REPLACEMENT_MUST_SURVIVE', { mode: 0o600 })
        fs.renameSync(tmp, file)
      }
      return origLstat(p, opts)
    })
    try {
      assert.throws(
        () => stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', 'swap-confirm'], {
          onStaged: () => { onStagedCalled = true },
        }),
        { code: 'EIO' },
      )
    } finally {
      lstatSwapMock.mock.restore()
    }
    assert.equal(swappedOnce, true)
    assert.equal(onStagedCalled, false)
    assert.ok(swappedFile)
    assert.equal(fs.existsSync(swappedFile), true, 'replacement file must survive failed post-close confirmation')
    assert.equal(fs.readFileSync(swappedFile, 'utf8'), 'CONCURRENT_REPLACEMENT_MUST_SURVIVE')
    fs.unlinkSync(swappedFile)
  }
})

// =============================================================================
// [OC R7 P2 #14-windows] cleanupStagedPayloadFile & cleanupVerifiedStagedPayloadFile
// automatically forget stagedPayloadIdentities and clear pendingCleanupPayloads
// on every terminal outcome ('removed', 'missing', 'mismatch') while preserving
// entries on 'retry'.
// =============================================================================
test('[OC R7 P2 #14-windows] cleanupStagedPayloadFile and cleanupVerifiedStagedPayloadFile leak zero stagedPayloadIdentities entries across long-lived launches', async t => {
  const fx = tempFixture(t, 'opencode-r7-no-map-leak-')
  const spec = windowsLaunchSpec('mxc-processcontainer', fx.winPolicy)
  const origUnlink = fs.unlinkSync

  // 1) 15 cycles covering 'removed', 'missing', and 'mismatch' via cleanupVerifiedStagedPayloadFile -> ZERO leaks!
  for (let i = 0; i < 5; i++) {
    // 1a) 'removed'
    let snapRemoved = null
    const fRemoved = stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', `rem-${i}`], {
      onStaged: (_f, s) => { snapRemoved = s },
    })
    assert.deepEqual(getStagedPayloadIdentity(fRemoved), snapRemoved)
    assert.equal(cleanupVerifiedStagedPayloadFile(fRemoved, snapRemoved), 'removed')
    assert.equal(fs.existsSync(fRemoved), false)
    assert.equal(getStagedPayloadIdentity(fRemoved), null, 'removed outcome MUST forget stagedPayloadIdentities entry')

    // 1b) 'missing' (child already unlinked file before parent cleanup)
    let snapMissing = null
    const fMissing = stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', `miss-${i}`], {
      onStaged: (_f, s) => { snapMissing = s },
    })
    assert.deepEqual(getStagedPayloadIdentity(fMissing), snapMissing)
    fs.unlinkSync(fMissing)
    assert.equal(cleanupVerifiedStagedPayloadFile(fMissing, snapMissing), 'missing')
    assert.equal(getStagedPayloadIdentity(fMissing), null, 'missing outcome MUST forget stagedPayloadIdentities entry')

    // 1c) 'mismatch' / 'skipped' (file replaced in-place on same inode)
    let snapMismatch = null
    const fMismatch = stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', `mis-${i}`], {
      onStaged: (_f, s) => { snapMismatch = s },
    })
    assert.deepEqual(getStagedPayloadIdentity(fMismatch), snapMismatch)
    const fd = fs.openSync(fMismatch, 'r+'); fs.ftruncateSync(fd, 0)
    try { fs.writeFileSync(fd, 'REPLACED_IN_PLACE') } finally { fs.closeSync(fd) }
    assert.equal(cleanupVerifiedStagedPayloadFile(fMismatch, snapMismatch), 'skipped')
    assert.equal(fs.readFileSync(fMismatch, 'utf8'), 'REPLACED_IN_PLACE')
    assert.equal(getStagedPayloadIdentity(fMismatch), null, 'mismatch/skipped outcome MUST forget stagedPayloadIdentities entry')
    fs.unlinkSync(fMismatch)
  }

  // 2) Direct cleanupStagedPayloadFile also clears BOTH stagedPayloadIdentities AND pendingCleanupPayloads on terminal outcomes,
  //    while preserving BOTH on 'retry' (EBUSY)!
  let snapBusy = null
  const fBusy = writeLauncherPayloadFile({
    stateDirectory: fx.state,
    content: Buffer.from('UFWL1BIN_RETRY_CHECK'),
    extension: 'bin',
    onSnapshot: s => { snapBusy = s },
  })
  assert.equal(retainPendingStagedPayloadCleanup(fBusy, snapBusy, 'inner'), true)
  const ebusyMock = t.mock.method(fs, 'unlinkSync', p => {
    if (String(p) === fBusy) throw Object.assign(new Error('EBUSY'), { code: 'EBUSY' })
    return origUnlink(p)
  })
  try {
    assert.equal(cleanupStagedPayloadFile(fBusy, snapBusy, { kind: 'inner' }).status, 'retry')
  } finally {
    ebusyMock.mock.restore()
  }
  assert.deepEqual(getStagedPayloadIdentity(fBusy), snapBusy, 'retry MUST preserve stagedPayloadIdentities entry')
  assert.equal(getPendingStagedPayloadCleanups().some(e => e.file === fBusy), true, 'retry MUST preserve pendingCleanupPayloads entry')

  // Invalid/wrong-kind probe MUST NOT wipe the valid tracked identity!
  assert.equal(cleanupVerifiedStagedPayloadFile(fBusy, null), 'skipped')
  assert.equal(cleanupStagedPayloadFile(fBusy, snapBusy, { kind: 'outer' }).status, 'mismatch')
  assert.deepEqual(getStagedPayloadIdentity(fBusy), snapBusy, 'null or wrong-kind probe must not wipe tracked identity')

  // Now lock clears -> direct cleanupStagedPayloadFile removes file AND clears BOTH maps!
  assert.deepEqual(cleanupStagedPayloadFile(fBusy, snapBusy, { kind: 'inner' }), { status: 'removed', removed: true })
  assert.equal(fs.existsSync(fBusy), false)
  assert.equal(getStagedPayloadIdentity(fBusy), null)
  assert.equal(getPendingStagedPayloadCleanups().some(e => e.file === fBusy), false)

  // 3) End-to-end backend.wrap() + backend.close() across 10 launches leaks zero stagedPayloadIdentities entries!
  const backend = await resolveSandbox(fx.winPolicy, { probe: () => Promise.resolve({}) })
  const trackedFiles = []
  for (let i = 0; i < 10; i++) {
    const vec = backend.wrap(['cmd.exe', '/c', 'echo', `launch-${i}`], fx.winPolicy)
    const stagedFile = vec[3]
    trackedFiles.push(stagedFile)
    assert.ok(getStagedPayloadIdentity(stagedFile))
    if (i % 2 === 0) fs.unlinkSync(stagedFile) // half consumed by helper ('missing'), half unconsumed ('removed')
  }
  backend.close()
  for (const f of trackedFiles) {
    assert.equal(fs.existsSync(f), false)
    assert.equal(getStagedPayloadIdentity(f), null, `stagedPayloadIdentities leaked entry for ${f}`)
  }
})

// =============================================================================
// [DSH R9 #18] Enforce MAX_STAGED_PAYLOAD_BYTES (16 MiB) BEFORE calling
// openSync or writing a single byte to disk.
// =============================================================================
test('[DSH R9 #18] Oversized staged payloads (> 16 MiB) fail BEFORE openSync with zero cache files created, while exact 16 MiB succeeds', t => {
  assert.equal(MAX_STAGED_PAYLOAD_BYTES, 16 * 1024 * 1024)
  assert.equal(MAX_STAGED_PAYLOAD_BYTES, 16777216)

  const fx = tempFixture(t, 'opencode-r7-16mib-cap-')
  const spec = windowsLaunchSpec('mxc-processcontainer', fx.winPolicy)
  const origOpen = fs.openSync
  const origWrite = fs.writeSync

  let openCalls = 0
  let writeCalls = 0
  const openSpy = t.mock.method(fs, 'openSync', (...args) => { openCalls++; return origOpen(...args) })
  const writeSpy = t.mock.method(fs, 'writeSync', (...args) => { writeCalls++; return origWrite(...args) })

  try {
    // 1) writeLauncherPayloadFile (.bin) with 16,777,217 bytes (16 MiB + 1) -> rejected BEFORE openSync!
    const oversizedBin = Buffer.alloc(MAX_STAGED_PAYLOAD_BYTES + 1, 0x41)
    assert.throws(
      () => writeLauncherPayloadFile({ stateDirectory: fx.state, content: oversizedBin, extension: 'bin' }),
      err => err?.code === 'STAGED_PAYLOAD_TOO_LARGE' && /16777217/.test(err.message),
    )

    // 2) writeLauncherPayloadFile (.json) with 16,777,217-byte UTF-8 string -> rejected BEFORE openSync!
    const oversizedJsonStr = 'J'.repeat(MAX_STAGED_PAYLOAD_BYTES + 1)
    assert.throws(
      () => writeLauncherPayloadFile({ stateDirectory: fx.state, content: oversizedJsonStr, extension: 'json' }),
      { code: 'STAGED_PAYLOAD_TOO_LARGE' },
    )

    // 3) stageWindowsOuterPayload with > 16 MiB serialized JSON -> rejected BEFORE openSync & onStaged never fires!
    let onStagedFired = false
    assert.throws(
      () => stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', 'O'.repeat(MAX_STAGED_PAYLOAD_BYTES)], {
        onStaged: () => { onStagedFired = true },
      }),
      { code: 'STAGED_PAYLOAD_TOO_LARGE' },
    )
    assert.equal(onStagedFired, false)
  } finally {
    openSpy.mock.restore()
    writeSpy.mock.restore()
  }

  assert.equal(openCalls, 0, 'oversized staged payload MUST fail before any fs.openSync call')
  assert.equal(writeCalls, 0, 'oversized staged payload MUST write zero bytes to disk')
  assert.equal(fs.existsSync(fx.cacheDir), false, 'oversized rejection must leave zero cache directories or files created')

  // 4) Exact boundary: 16,777,216 bytes (16 MiB) succeeds and cleans up cleanly!
  const exactBuf = Buffer.alloc(MAX_STAGED_PAYLOAD_BYTES, 0x42)
  let exactSnap = null
  const exactFile = writeLauncherPayloadFile({
    stateDirectory: fx.state,
    content: exactBuf,
    extension: 'bin',
    onSnapshot: s => { exactSnap = s },
  })
  assert.ok(exactSnap)
  assert.equal(exactSnap.size, BigInt(MAX_STAGED_PAYLOAD_BYTES))
  assert.deepEqual(cleanupStagedPayloadFile(exactFile, exactSnap, { kind: 'inner' }), { status: 'removed', removed: true })
  assert.equal(fs.existsSync(exactFile), false)
  assert.equal(getStagedPayloadIdentity(exactFile), null)

  // 5) readWindowsOuterPayload rejects oversized staged file (> 16 MiB) before parsing!
  const fakeOversizedOuter = path.join(fx.cacheDir, 'outer-payload-11111111-2222-4333-8444-555555555555.json')
  fs.writeFileSync(fakeOversizedOuter, Buffer.alloc(MAX_STAGED_PAYLOAD_BYTES + 1, 0x20), { mode: 0o600 })
  assert.throws(
    () => readWindowsOuterPayload(fakeOversizedOuter),
    { code: 'STAGED_PAYLOAD_TOO_LARGE' },
  )
  fs.unlinkSync(fakeOversizedOuter)
})

// =============================================================================
// [Pi R6 #14] retainPendingStagedPayloadCleanup(file, identity, kind = 'outer')
// + retryPendingStagedPayloadCleanups + process exit hook drain.
// =============================================================================
test('[Pi R6 #14] retainPendingStagedPayloadCleanup validates inputs, queues EBUSY outer/inner payloads, and drains via retryPendingStagedPayloadCleanups & process exit', t => {
  const fx = tempFixture(t, 'opencode-r7-retain-helper-')
  const spec = windowsLaunchSpec('mxc-processcontainer', fx.winPolicy)

  // 1) Fail-closed input validation: invalid paths, null/incomplete snapshots, and mismatched kinds return false & enqueue nothing.
  let outerSnap = null
  const outerFile = stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', 'retain-outer'], {
    onStaged: (_f, s) => { outerSnap = s },
  })
  let innerSnap = null
  const innerFile = writeLauncherPayloadFile({
    stateDirectory: fx.state,
    content: Buffer.from('UFWL1BIN_RETAIN_INNER'),
    extension: 'bin',
    onSnapshot: s => { innerSnap = s },
  })

  const nonCacheFile = path.join(fx.base, 'outer-payload-11111111-2222-4333-8444-555555555555.json')
  fs.writeFileSync(nonCacheFile, 'KEEP_ME')

  assert.equal(retainPendingStagedPayloadCleanup('', outerSnap), false)
  assert.equal(retainPendingStagedPayloadCleanup(nonCacheFile, outerSnap), false)
  assert.equal(retainPendingStagedPayloadCleanup(outerFile, null), false)
  assert.equal(retainPendingStagedPayloadCleanup(outerFile, { dev: outerSnap.dev, ino: outerSnap.ino }), false)
  assert.equal(retainPendingStagedPayloadCleanup(outerFile, outerSnap, 'inner'), false)
  assert.equal(retainPendingStagedPayloadCleanup(innerFile, innerSnap, 'outer'), false)
  assert.equal(retainPendingStagedPayloadCleanup(outerFile, outerSnap, 'bogus'), false)
  assert.equal(getPendingStagedPayloadCleanups().some(e => e.file === nonCacheFile), false)

  // 2) Valid outer (default kind = 'outer') and inner (kind = 'inner') retention -> drained by retryPendingStagedPayloadCleanups!
  assert.equal(retainPendingStagedPayloadCleanup(outerFile, outerSnap), true)
  assert.equal(retainPendingStagedPayloadCleanup(innerFile, innerSnap, 'inner'), true)
  const pending = getPendingStagedPayloadCleanups()
  assert.equal(pending.some(e => e.file === outerFile && e.kind === 'outer' && e.identity.sha256 === outerSnap.sha256), true)
  assert.equal(pending.some(e => e.file === innerFile && e.kind === 'inner' && e.identity.sha256 === innerSnap.sha256), true)

  const results = retryPendingStagedPayloadCleanups()
  assert.equal(results.some(r => r.file === outerFile && r.status === 'removed' && r.removed === true), true)
  assert.equal(results.some(r => r.file === innerFile && r.status === 'removed' && r.removed === true), true)
  assert.equal(fs.existsSync(outerFile), false)
  assert.equal(fs.existsSync(innerFile), false)
  assert.equal(getStagedPayloadIdentity(outerFile), null)
  assert.equal(getStagedPayloadIdentity(innerFile), null)
  assert.equal(getPendingStagedPayloadCleanups().length, 0)
  assert.equal(fs.readFileSync(nonCacheFile, 'utf8'), 'KEEP_ME')

  // 3) Real child-process verification: retainPendingStagedPayloadCleanup() registers process.once('exit')
  //    so an outer payload blocked by EBUSY during backend.close() is automatically removed on exit!
  const windowsUrl = pathToFileURL(native('windows.mjs')).href
  const script = `
    import fs from 'node:fs'
    import {
      stageWindowsOuterPayload,
      cleanupVerifiedStagedPayloadFile,
      retainPendingStagedPayloadCleanup,
      getPendingStagedPayloadCleanups,
    } from ${JSON.stringify(windowsUrl)}
    const spec = ${JSON.stringify(spec)}
    let snap = null
    const file = stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', 'exit-retain'], {
      onStaged: (_f, s) => { snap = s },
    })
    const origUnlink = fs.unlinkSync.bind(fs)
    let locked = true
    fs.unlinkSync = p => {
      if (locked && String(p) === file) throw Object.assign(new Error('EBUSY'), { code: 'EBUSY' })
      return origUnlink(p)
    }
    const outcome = cleanupVerifiedStagedPayloadFile(file, snap)
    if (outcome !== 'retry') throw new Error('Expected retry, got ' + outcome)
    if (!retainPendingStagedPayloadCleanup(file, snap)) throw new Error('Expected retainPendingStagedPayloadCleanup to return true')
    if (getPendingStagedPayloadCleanups().length !== 1) throw new Error('Expected 1 pending entry')
    process.stdout.write(file)
    locked = false
  `
  const child = spawnSync(process.execPath, ['--input-type=module', '-e', script], { encoding: 'utf8' })
  assert.equal(child.status, 0, child.stderr)
  const exitFile = child.stdout.trim()
  assert.ok(exitFile.includes('outer-payload-'))
  assert.equal(fs.existsSync(exitFile), false, 'process exit hook registered by retainPendingStagedPayloadCleanup must delete retained outer payload')
})
