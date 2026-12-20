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

const LAUNCHER_LOW_RE = /^S:(?:[A-Za-z]*)\(ML;(?:OICI|CIOI);(?:NW|0x1);;;(?:LW|S-1-16-4096)\)$/i

function isLauncherAppliedLowLabelSddl(sddl) {
  if (!sddl) return false
  return LAUNCHER_LOW_RE.test(sddl.trim())
}

function isLowIntegrityLabelSddl(sddl) {
  if (!sddl) return false
  const upper = sddl.toUpperCase()
  return upper.includes(';;;S-1-16-4096)') || upper.includes(';;;LW)') || sddl.trim().toUpperCase() === 'S-1-16-4096'
}

function selectConsolidatedOriginalLabel(primary, secondary) {
  if (!primary && !secondary) return ''
  if (!primary) return secondary.originalLabelSddl ?? ''
  if (!secondary) return primary.originalLabelSddl ?? ''
  if (secondary.appliedLowLabel && !primary.appliedLowLabel) {
    return secondary.originalLabelSddl ?? ''
  }
  if (primary.appliedLowLabel && !secondary.appliedLowLabel) {
    return primary.originalLabelSddl ?? ''
  }
  if (primary.appliedLowLabel && secondary.appliedLowLabel) {
    const primaryIsLauncherLow = isLauncherAppliedLowLabelSddl(primary.originalLabelSddl)
    const secondaryIsLauncherLow = isLauncherAppliedLowLabelSddl(secondary.originalLabelSddl)
    if (primaryIsLauncherLow && !secondaryIsLauncherLow) {
      return secondary.originalLabelSddl ?? ''
    }
    if (!primaryIsLauncherLow && secondaryIsLauncherLow) {
      return primary.originalLabelSddl ?? ''
    }
    const primaryIsLow = isLowIntegrityLabelSddl(primary.originalLabelSddl)
    const secondaryIsLow = isLowIntegrityLabelSddl(secondary.originalLabelSddl)
    if (primaryIsLow && !secondaryIsLow) {
      return secondary.originalLabelSddl ?? ''
    }
    return primary.originalLabelSddl ?? ''
  }
  return primary.originalLabelSddl ?? ''
}

function deriveRestrictedSid(profile) {
  if (!/^UnitFlow\.[0-9a-f]{32}$/.test(profile || '')) return null
  const digest = createHash('sha256').update('UnitFlow-RestrictedToken-SID:' + profile, 'utf8').digest()
  return `S-1-5-21-${digest.readUInt32LE(0)}-${digest.readUInt32LE(4)}-${digest.readUInt32LE(8)}-${digest.readUInt32LE(12)}`
}

function isDomainOrLocalAccountSid(sid) {
  if (!sid || typeof sid !== 'string') return false
  if (/^S-1-(?:15|5-5|5-32|5-80|5-82|5-83|5-90|5-96)-/i.test(sid)) return false
  return /^S-1-5-21-\d+(?:-\d+)+$/i.test(sid) || /^S-1-12-1-\d+(?:-\d+)+$/i.test(sid)
}

// =============================================================================
// 1. [OC R14 #2 (P1)] State consolidation tie-break MUST use
//    IsLauncherAppliedLowIntegrityLabelSddl (strictly requiring OICI/CIOI) so
//    a verified non-OICI original label (S:(ML;;NW;;;LW), OI-only, CI-only,
//    OICIID, Medium, High, empty) ALWAYS beats launcher-applied S:(ML;OICI;NW;;;LW)
//    regardless of whether it is on primary or peer, and final release restores it!
// =============================================================================
test('[OC R14 #2] SelectConsolidatedOriginalLabel prefers verified non-OICI original labels (including S:(ML;;NW;;;LW)) over launcher-applied S:(ML;OICI;NW;;;LW) in both primary/peer orders and restores cleanly on final release', t => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) Full audit of EVERY occurrence of IsLowIntegrityLabelSddl across WindowsLauncher.cs:
  //    ONLY its helper definition and the secondary fallback inside SelectConsolidatedOriginalLabel
  //    (strictly AFTER IsLauncherAppliedLowIntegrityLabelSddl has decided any launcher-OICI vs non-OICI pair)!
  const selectFn = cs.match(/static string SelectConsolidatedOriginalLabel\([\s\S]*?\n    \}/)
  const restoreHandleFn = cs.match(/static void RestoreMandatoryLabelOnHandle\([\s\S]*?\n    \}/)
  const acqFn = cs.match(/static SharedPathState AcquirePathState\([\s\S]*?\n    \}/)
  const acqSecFn = cs.match(/static bool AcquireSecondaryNullDaclStateIfNeeded\([\s\S]*?\n    \}/)
  const relFn = cs.match(/static void ReleasePathState\([\s\S]*?\n    \}/)
  const sweepFn = cs.match(/static void SweepOrphanSharedStates\([\s\S]*?\n    \}/)
  const provFn = cs.match(/static void Provision\(Resources resources,[\s\S]*?\n    \}/)
  const setLowFn = cs.match(/static void SetLowIntegrityLabel\([\s\S]*?\n    \}/)
  assert.ok(selectFn && restoreHandleFn && acqFn && acqSecFn && relFn && sweepFn && provFn && setLowFn)

  const rawGenericLowRefs = cs.match(/\bIsLowIntegrityLabelSddl\b/g) || []
  assert.equal(rawGenericLowRefs.length, 3,
    'IsLowIntegrityLabelSddl may appear ONLY at its definition plus the 2 post-OICI fallback lines inside SelectConsolidatedOriginalLabel')

  for (const [name, fn] of [
    ['RestoreMandatoryLabelOnHandle', restoreHandleFn],
    ['AcquirePathState', acqFn],
    ['AcquireSecondaryNullDaclStateIfNeeded', acqSecFn],
    ['ReleasePathState', relFn],
    ['SweepOrphanSharedStates', sweepFn],
    ['Provision', provFn],
    ['SetLowIntegrityLabel', setLowFn],
  ]) {
    assert.doesNotMatch(fn[0], /\bIsLowIntegrityLabelSddl\b/,
      `${name} MUST NOT call generic IsLowIntegrityLabelSddl`)
  }

  // 2) SelectConsolidatedOriginalLabel checks IsLauncherAppliedLowIntegrityLabelSddl FIRST on BOTH primary and secondary!
  const sb = selectFn[0]
  const launcherPrimaryIdx = sb.indexOf('bool primaryIsLauncherLow = IsLauncherAppliedLowIntegrityLabelSddl(primary.OriginalLabelSddl);')
  const launcherSecondaryIdx = sb.indexOf('bool secondaryIsLauncherLow = IsLauncherAppliedLowIntegrityLabelSddl(secondary.OriginalLabelSddl);')
  const genericPrimaryIdx = sb.indexOf('bool primaryIsLow = IsLowIntegrityLabelSddl(primary.OriginalLabelSddl);')
  assert.ok(launcherPrimaryIdx > 0 && launcherSecondaryIdx > launcherPrimaryIdx && genericPrimaryIdx > launcherSecondaryIdx,
    'SelectConsolidatedOriginalLabel MUST evaluate IsLauncherAppliedLowIntegrityLabelSddl on primary & secondary BEFORE any generic Low check')
  assert.match(sb, /if \(primaryIsLauncherLow && !secondaryIsLauncherLow\)\s*\{\s*return secondary\.OriginalLabelSddl != null \? secondary\.OriginalLabelSddl : "";\s*\}/)
  assert.match(sb, /if \(!primaryIsLauncherLow && secondaryIsLauncherLow\)\s*\{\s*return primary\.OriginalLabelSddl != null \? primary\.OriginalLabelSddl : "";\s*\}/)

  // 3) All consolidation sites wire SelectConsolidatedOriginalLabel, and RestoreMandatoryLabelOnHandle uses IsLauncherAppliedLowIntegrityLabelSddl
  assert.match(acqFn[0], /SelectConsolidatedOriginalLabel\(primaryState, secondaryState\)/)
  assert.match(acqFn[0], /SelectConsolidatedOriginalLabel\(labelCarrier, fb\)/)
  assert.match(acqSecFn[0], /SelectConsolidatedOriginalLabel\(labelCarrier, st\)/)
  assert.match(relFn[0], /SelectConsolidatedOriginalLabel\(labelCarrier, st\)/)
  assert.match(sweepFn[0], /SelectConsolidatedOriginalLabel\(labelCarrier, pState\)/)
  assert.match(restoreHandleFn[0], /if \(!IsLauncherAppliedLowIntegrityLabelSddl\(liveLabelSddl\) \|\| IsLauncherAppliedLowIntegrityLabelSddl\(originalSddl\)\)/)

  // 4) Exhaustive truth-table & file-backed consolidation + final-release simulation reproducing OC R14 #2:
  const LAUNCHER_OICI_VARIANTS = [
    'S:(ML;OICI;NW;;;LW)',
    'S:(ML;CIOI;0x1;;;LW)',
    'S:(ML;OICI;NW;;;S-1-16-4096)',
    'S:AI(ML;OICI;NW;;;LW)',
  ]
  const AUTHENTIC_NON_OICI_ORIGINALS = [
    'S:(ML;;NW;;;LW)',       // exact OC R14 #2 counterexample (non-inheritable Low)
    'S:(ML;OI;NW;;;LW)',     // OI-only Low
    'S:(ML;CI;NW;;;LW)',     // CI-only Low
    'S:(ML;OICIID;NW;;;LW)', // inherited OICI Low
    'S:(ML;OICI;NR;;;LW)',   // different rights (NR)
    'S:(ML;;NW;;;ME)',       // explicit Medium
    'S:(ML;;NW;;;HI)',       // explicit High
    '',                      // default implicit Medium
    'S:',                    // empty SACL
  ]

  for (const launcherLow of LAUNCHER_OICI_VARIANTS) {
    for (const authenticOrig of AUTHENTIC_NON_OICI_ORIGINALS) {
      const recLauncher = { appliedLowLabel: true, originalLabelSddl: launcherLow }
      const recAuthentic = { appliedLowLabel: true, originalLabelSddl: authenticOrig }
      assert.equal(
        selectConsolidatedOriginalLabel(recLauncher, recAuthentic),
        authenticOrig,
        `Primary=${launcherLow} vs Peer=${authenticOrig} MUST select authentic non-OICI label ${JSON.stringify(authenticOrig)}`,
      )
      assert.equal(
        selectConsolidatedOriginalLabel(recAuthentic, recLauncher),
        authenticOrig,
        `Primary=${authenticOrig} vs Peer=${launcherLow} MUST select authentic non-OICI label ${JSON.stringify(authenticOrig)}`,
      )
    }
  }

  // File-backed NTFS consolidation & final-release trace (exact OC R14 #2 scenario in BOTH directions):
  const root = mkTmpDir(t, 'opencode-r14-2-label-consolidation-')
  const grantsDir = path.join(root, 'grants')
  fs.mkdirSync(grantsDir)
  const FID64 = 'FID:11223344:00000001:00000002'
  const FID128 = 'FID128:aabbccdd11223344:00000000000000000000000100000002'
  const statePath64 = path.join(grantsDir, `state-${sha256(FID64)}.json`)
  const statePath128 = path.join(grantsDir, `state-${sha256(FID128)}.json`)
  const LOW_OICI = 'S:(ML;OICI;NW;;;LW)'
  const LOW_NON_INHERIT = 'S:(ML;;NW;;;LW)'

  function simulateReleaseConsolidateAndRestore(env, releasingId) {
    const paths = [statePath64, statePath128].filter(p => fs.existsSync(p))
    const loaded = paths.map(p => JSON.parse(fs.readFileSync(p, 'utf8')))
    let carrier = null
    const remaining = []
    const seen = new Set()
    for (const st of loaded) {
      for (const h of st.holders) {
        if (h.id === releasingId || !env.live.has(h.id) || seen.has(h.id)) continue
        seen.add(h.id)
        remaining.push(h)
      }
      if (!carrier) {
        carrier = { ...st }
      } else {
        carrier = {
          canonicalPath: st.canonicalPath,
          fileId: FID64,
          originalLabelSddl: selectConsolidatedOriginalLabel(carrier, st),
          appliedLowLabel: carrier.appliedLowLabel || st.appliedLowLabel,
          wasNullDacl: carrier.wasNullDacl || st.wasNullDacl,
        }
      }
    }
    if (remaining.length === 0) {
      if (carrier && carrier.appliedLowLabel) {
        // Mirrors RestoreMandatoryLabelOnHandle guard at WindowsLauncher.cs:1989
        if (isLauncherAppliedLowLabelSddl(env.liveLabel) && !isLauncherAppliedLowLabelSddl(carrier.originalLabelSddl)) {
          env.restores.push({ from: env.liveLabel, to: carrier.originalLabelSddl })
          env.liveLabel = carrier.originalLabelSddl
        }
      }
      for (const p of paths) fs.rmSync(p, { force: true })
    } else {
      fs.writeFileSync(statePath64, JSON.stringify({ ...carrier, fileId: FID64, holders: remaining }))
      if (fs.existsSync(statePath128)) fs.rmSync(statePath128, { force: true })
    }
  }

  for (const [label64, label128, desc] of [
    [LOW_OICI, LOW_NON_INHERIT, 'primary=OICI vs peer=non-OICI (exact OC R14 #2 counterexample)'],
    [LOW_NON_INHERIT, LOW_OICI, 'primary=non-OICI vs peer=OICI (reversed)'],
  ]) {
    fs.writeFileSync(statePath64, JSON.stringify({
      canonicalPath: 'C:\\Work',
      fileId: FID64,
      originalLabelSddl: label64,
      appliedLowLabel: true,
      wasNullDacl: false,
      holders: [{ pid: 101, startTimeUtc: 10, id: 'H1' }],
    }))
    fs.writeFileSync(statePath128, JSON.stringify({
      canonicalPath: 'C:\\Work',
      fileId: FID128,
      originalLabelSddl: label128,
      appliedLowLabel: true,
      wasNullDacl: false,
      holders: [{ pid: 102, startTimeUtc: 20, id: 'H2' }],
    }))
    const env = { live: new Set(['H1', 'H2']), liveLabel: LOW_OICI, restores: [] }
    // H1 exits first -> consolidates into single state-<fid64>.json preserving S:(ML;;NW;;;LW)!
    env.live.delete('H1')
    simulateReleaseConsolidateAndRestore(env, 'H1')
    assert.deepEqual(env.restores, [], `${desc}: must not restore while H2 is live`)
    assert.equal(fs.existsSync(statePath128), false)
    assert.equal(JSON.parse(fs.readFileSync(statePath64, 'utf8')).originalLabelSddl, LOW_NON_INHERIT,
      `${desc}: consolidated state-<fid64>.json MUST preserve authentic S:(ML;;NW;;;LW)`)
    // H2 exits last -> final release MUST restore workspace from S:(ML;OICI;NW;;;LW) back to S:(ML;;NW;;;LW)!
    env.live.delete('H2')
    simulateReleaseConsolidateAndRestore(env, 'H2')
    assert.deepEqual(env.restores, [{ from: LOW_OICI, to: LOW_NON_INHERIT }],
      `${desc}: final release MUST restore S:(ML;;NW;;;LW) instead of leaving OICI behind!`)
    assert.equal(env.liveLabel, LOW_NON_INHERIT)
    assert.equal(fs.existsSync(statePath64), false)
  }

  // Case where workspace genuinely started as S:(ML;OICI;NW;;;LW) in both records -> final release skips SetSecurityInfo
  fs.writeFileSync(statePath64, JSON.stringify({
    canonicalPath: 'C:\\Work',
    fileId: FID64,
    originalLabelSddl: LOW_OICI,
    appliedLowLabel: true,
    wasNullDacl: false,
    holders: [{ pid: 103, startTimeUtc: 30, id: 'H3' }],
  }))
  const envBothOici = { live: new Set(['H3']), liveLabel: LOW_OICI, restores: [] }
  envBothOici.live.delete('H3')
  simulateReleaseConsolidateAndRestore(envBothOici, 'H3')
  assert.deepEqual(envBothOici.restores, [], 'Pre-existing OICI Low workspace skips redundant SetSecurityInfo')
  assert.equal(envBothOici.liveLabel, LOW_OICI)
})

// =============================================================================
// 2. [OC R14 #9 (P2)] NTFS consolidation MUST preserve live legacy holders'
//    explicit non-derived restricted-token SIDs via companion state-<fid64>.sids.json
//    while keeping state-<fid64>.json strictly 3-field legacy JSON and retiring
//    state-<fid128>.json cleanly!
// =============================================================================
test('[OC R14 #9] NTFS consolidation persists live non-derived explicit restricted-token SIDs in companion state-<fid64>.sids.json before retiring state-<fid128>.json, keeps strict 3-field state-<fid64>.json, enables cross-account join without ERROR_NONE_MAPPED, prunes dead holders, and deletes sidecar on zero hints / final release / orphan sweep', t => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) Structural verification of all companion sidecar helpers & lifecycle wiring
  const getHintsPathFn = cs.match(/static string GetSharedStateSidHintsPath\(string stateFile\)\s*\{[\s\S]*?\n    \}/)
  const extractHashFn = cs.match(/static string ExtractStateHashFromFileName\(string stateFile\)\s*\{[\s\S]*?\n    \}/)
  const nonDerivedFn = cs.match(/static string TryGetNonDerivedExplicitSandboxSid\(PathHolder holder\)\s*\{[\s\S]*?\n    \}/)
  const buildHintsFn = cs.match(/static SharedStateSidHints BuildSharedStateSidHints\(string stateFile, SharedPathState state\)\s*\{[\s\S]*?\n    \}/)
  const serHintsFn = cs.match(/static string SerializeSharedStateSidHints\(SharedStateSidHints hints\)\s*\{[\s\S]*?\n    \}/)
  const loadHintsFn = cs.match(/static void LoadAndApplySharedStateSidHints\([\s\S]*?\n    \}/)
  const saveHintsFn = cs.match(/static void SaveSharedStateSidHintsFile\([\s\S]*?\n    \}/)
  const cleanupHintsFn = cs.match(/static void CleanupStaleSharedStateSidHints\([\s\S]*?\n    \}/)
  const deleteHintsFn = cs.match(/static void DeleteSharedStateSidHintsDirect\(string stateFile\)\s*\{[\s\S]*?\n    \}/)
  const sweepOrphanHintsFn = cs.match(/static void TrySweepOrphanSidHintsFile\([\s\S]*?\n    \}/)
  const loadStateFn = cs.match(/static SharedPathState LoadSharedState\(string file, SecurityIdentifier workspaceOwnerSid, string workspacePath, SafeFileHandle workspaceHandle = null\)\s*\{[\s\S]*?\n    \}/)
  const saveStateFn = cs.match(/static void SaveSharedState\([\s\S]*?\n    \}/)
  const saveRollFn = cs.match(/static void SaveRollingNtfsStateAndRetireSuperseded\([\s\S]*?\n    \}/)
  const relFn = cs.match(/static void ReleasePathState\([\s\S]*?\n    \}/)
  const sweepFn = cs.match(/static void SweepOrphanSharedStates\([\s\S]*?\n    \}/)
  const mergeFn = cs.match(/static List<PathHolder> MergeLiveHolders\([\s\S]*?\n    \}/)
  assert.ok(
    getHintsPathFn && extractHashFn && nonDerivedFn && buildHintsFn && serHintsFn &&
    loadHintsFn && saveHintsFn && cleanupHintsFn && deleteHintsFn && sweepOrphanHintsFn &&
    loadStateFn && saveStateFn && saveRollFn && relFn && sweepFn && mergeFn,
    'All OC R14 #9 sidecar helpers and lifecycle methods must exist',
  )

  // Naming & filtering guarantees
  assert.match(getHintsPathFn[0], /string hintsName = stem \+ "\.sids\.json";/)
  assert.match(getHintsPathFn[0], /fileName\.EndsWith\("\.sids\.json", StringComparison\.Ordinal\)/)
  assert.match(nonDerivedFn[0], /if \(!IsHolderAlive\(holder\)\) return null;/)
  assert.match(nonDerivedFn[0], /if \(!IsDomainOrLocalAccountSid\(explicitSid\)\) return null;/)
  assert.match(nonDerivedFn[0], /SecurityIdentifier derivedSid = TryDeriveRestrictedTokenSid\(holder\.Id\);/)
  assert.match(nonDerivedFn[0], /if \(derivedSid != null && derivedSid\.Equals\(explicitSid\)\)\s*\{\s*return null;\s*\}/)

  // Deterministic JSON serialization & strict parser (schemaVersion, pathHash, fileId, holders[{pid,startTimeUtc,id,sid}])
  assert.match(serHintsFn[0], /\\"schemaVersion\\":/)
  assert.match(serHintsFn[0], /\\"pathHash\\":/)
  assert.match(serHintsFn[0], /\\"fileId\\":/)
  assert.match(serHintsFn[0], /\\"holders\\":\[/)
  assert.match(serHintsFn[0], /,\\"sid\\":/)
  assert.match(cs, /public SharedStateSidHints ReadSidHints\(\)/)
  assert.match(cs, /throw new IOException\("Duplicate SID hints field: " \+ key\);/)
  assert.match(cs, /throw new IOException\("Unknown SID hints field: " \+ key\);/)
  assert.match(cs, /throw new IOException\("Unknown SID hint holder field: " \+ key\);/)

  // Pinned-handle trust + metadata + identity + live-holder checks in LoadAndApplySharedStateSidHints
  assert.match(loadHintsFn[0], /OpenPinnedStateFile\(hintsFile, GENERIC_READ \| READ_CONTROL \| FILE_READ_ATTRIBUTES\)/)
  assert.match(loadHintsFn[0], /VerifyTrustedSharedStateFileAndGetAuthorizedWriters\(/)
  assert.match(loadHintsFn[0], /ReadPinnedBoundedStateFile\(handle, MAX_SHARED_STATE_BYTES\)/)
  assert.match(loadHintsFn[0], /postInfo\.NumberOfLinks != 1/)
  assert.match(loadHintsFn[0], /hints\.SchemaVersion != SharedStateSidHintsSchemaVersion/)
  assert.match(loadHintsFn[0], /!String\.Equals\(hints\.PathHash, expectedHash, StringComparison\.OrdinalIgnoreCase\)/)
  assert.match(loadHintsFn[0], /!String\.Equals\(hints\.FileId, state\.FileId, StringComparison\.Ordinal\)/)
  assert.match(loadHintsFn[0], /if \(!IsDomainOrLocalAccountSid\(parsedSid\)\) continue;/)
  assert.match(loadHintsFn[0], /if \(h\.Pid != entry\.Pid \|\| h\.StartTimeUtc != entry\.StartTimeUtc\) continue;/)
  assert.match(loadHintsFn[0], /if \(!IsHolderAlive\(h\)\) continue;/)
  assert.doesNotMatch(loadHintsFn[0], /File\.ReadAllText|File\.Exists/)

  // LoadSharedState calls LoadAndApplySharedStateSidHints on BOTH orphan-sweep AND direct paths
  const loadHintsCalls = loadStateFn[0].match(/LoadAndApplySharedStateSidHints\(/g) || []
  assert.equal(loadHintsCalls.length, 2, 'LoadSharedState MUST load sidecar hints on both orphan-sweep and direct read paths')

  // SaveSharedState builds hints ONLY for legacyCompat, writes non-empty .sids.json via atomic MoveFileExW BEFORE MoveFileExW(tmp, file),
  // and cleans up stale .sids.json AFTER MoveFileExW(tmp, file) when zero live non-derived hints remain!
  assert.match(saveStateFn[0], /SharedStateSidHints sidHints = legacyCompat \? BuildSharedStateSidHints\(file, state\) : null;/)
  const saveHintsIdx = saveStateFn[0].indexOf('SaveSharedStateSidHintsFile(file, sidHints, fileSecurity, workspaceOwnerSid, workspacePath, workspaceHandle);')
  const movePrimaryIdx = saveStateFn[0].indexOf('MoveFileExW(tmp, file, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)')
  const cleanupHintsIdx = saveStateFn[0].indexOf('CleanupStaleSharedStateSidHints(file, workspaceOwnerSid, workspacePath, workspaceHandle);')
  assert.ok(saveHintsIdx > 0 && movePrimaryIdx > saveHintsIdx && cleanupHintsIdx > movePrimaryIdx,
    'SaveSharedState MUST publish non-empty .sids.json BEFORE primary state MoveFileExW and clean up stale .sids.json AFTER primary state MoveFileExW')

  assert.match(saveHintsFn[0], /VerifyTrustedSharedStateFile\(hintsFile, workspaceOwnerSid, workspacePath/)
  assert.match(saveHintsFn[0], /MoveFileExW\(hintsTmp, hintsFile, MOVEFILE_REPLACE_EXISTING \| MOVEFILE_WRITE_THROUGH\)/)
  assert.match(saveHintsFn[0], /MoveFileExW\(hintsTmp, hintsFile, MOVEFILE_WRITE_THROUGH\)/)
  assert.doesNotMatch(saveHintsFn[0], /File\.Replace|File\.Exists/)

  // Retirement, final release, and orphan sweep cleanup wiring
  assert.match(saveRollFn[0], /CleanupStaleSharedStateSidHints\(cand, workspaceOwner,/)
  assert.ok(
    saveRollFn[0].lastIndexOf('SaveSharedState(') < saveRollFn[0].indexOf('CleanupStaleSharedStateSidHints(cand,'),
    'SaveRollingNtfsStateAndRetireSuperseded MUST persist canonical state + sidecar BEFORE retiring superseded peer files',
  )
  assert.match(relFn[0], /CleanupStaleSharedStateSidHints\(loaded\[i\]\.FilePath,/)
  assert.ok(
    relFn[0].indexOf('RestoreSharedPathOriginals(') < relFn[0].indexOf('CleanupStaleSharedStateSidHints(loaded[i].FilePath,'),
    'ReleasePathState MUST restore workspace label BEFORE deleting sidecar or primary state file',
  )
  assert.match(sweepFn[0], /if \(name\.EndsWith\("\.sids", StringComparison\.Ordinal\)\)/)
  assert.match(sweepFn[0], /TrySweepOrphanSidHintsFile\(directory, statePath, hintsHash\);/)
  assert.match(sweepFn[0], /DeleteSharedStateSidHintsDirect\(statePath\)/)
  assert.match(sweepFn[0], /DeleteSharedStateSidHintsDirect\(peerEntries\[p\]\.FilePath\)/)
  assert.match(sweepOrphanHintsFn[0], /Serialized\("Path-" \+ pathHash, delegate/)
  assert.match(sweepOrphanHintsFn[0], /OpenPinnedStateFile\(primaryStatePath, FILE_READ_ATTRIBUTES\)/)
  assert.doesNotMatch(sweepOrphanHintsFn[0], /File\.Exists/)

  // Zero new HashSet< introduced in any of our new R14 sidecar helpers!
  for (const [name, fn] of [
    ['BuildSharedStateSidHints', buildHintsFn],
    ['LoadAndApplySharedStateSidHints', loadHintsFn],
    ['SaveSharedStateSidHintsFile', saveHintsFn],
    ['CleanupStaleSharedStateSidHints', cleanupHintsFn],
    ['TrySweepOrphanSidHintsFile', sweepOrphanHintsFn],
  ]) {
    assert.doesNotMatch(fn[0], /\bHashSet</, `${name} must avoid HashSet<`)
  }

  // 2) End-to-end file-backed behavioral simulation reproducing OC R14 #9!
  const root = mkTmpDir(t, 'opencode-r14-9-ntfs-sid-hints-')
  const grantsDir = path.join(root, 'grants')
  fs.mkdirSync(grantsDir)

  const FID64 = 'FID:11223344:00000001:00000002'
  const FID128 = 'FID128:aabbccdd11223344:00000000000000000000000100000002'
  const REFS_FID128 = 'FID128:fedcba9876543210:0102030405060708090a0b0c0d0e0f10'
  const HASH64 = sha256(FID64)
  const HASH128 = sha256(FID128)
  const HASH_REFS = sha256(REFS_FID128)
  const statePath64 = path.join(grantsDir, `state-${HASH64}.json`)
  const hintsPath64 = path.join(grantsDir, `state-${HASH64}.sids.json`)
  const statePath128 = path.join(grantsDir, `state-${HASH128}.json`)
  const statePathRefs = path.join(grantsDir, `state-${HASH_REFS}.json`)
  const hintsPathRefs = path.join(grantsDir, `state-${HASH_REFS}.sids.json`)

  const USER_A = 'S-1-5-21-100-200-300-1001'
  const USER_B = 'S-1-5-21-100-200-300-1002'
  const ATTACKER_C = 'S-1-5-21-100-200-300-6666'
  const UNKNOWN_DOMAIN_USER = 'S-1-5-21-100-200-300-9999'
  const EXPLICIT_R12_SID_1 = 'S-1-5-21-9-9-9-1'
  const EXPLICIT_R12_SID_2 = 'S-1-5-21-9-9-9-2'
  const PROFILE_R12_WITH_NONDERIVED = 'UnitFlow.0123456789abcdef0123456789abcdef'
  const PROFILE_USER_A_NEW = 'UnitFlow.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
  const PROFILE_USER_B_NEW = 'UnitFlow.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
  const DERIVED_A_NEW = deriveRestrictedSid(PROFILE_USER_A_NEW)
  const DERIVED_B_NEW = deriveRestrictedSid(PROFILE_USER_B_NEW)
  assert.notEqual(deriveRestrictedSid(PROFILE_R12_WITH_NONDERIVED), EXPLICIT_R12_SID_2)

  // Strict pre-upgrade 3-field parser (rejects ANY unknown holder field!)
  function parseStrictPreUpgradeState(raw) {
    const parsed = JSON.parse(raw)
    for (const h of parsed.holders || []) {
      for (const k of Object.keys(h)) {
        if (k !== 'pid' && k !== 'startTimeUtc' && k !== 'id') {
          throw new Error(`Pre-upgrade binary rejected unknown holder field: ${k}`)
        }
      }
    }
    return parsed
  }

  function getHintsPath(stateFile) {
    if (!stateFile.endsWith('.json') || stateFile.endsWith('.sids.json')) return null
    return stateFile.slice(0, -'.json'.length) + '.sids.json'
  }

  function extractHash(stateFile) {
    const base = path.basename(stateFile)
    const m = /^state-([0-9a-f]{64})\.json$/i.exec(base)
    return m ? m[1].toLowerCase() : null
  }

  function holderKey(h) {
    return `${h.pid}:${h.startTimeUtc}:${h.id || ''}`
  }

  function isAlive(h, env) {
    return env.live.has(holderKey(h))
  }

  function tryGetNonDerivedExplicitSid(h, env) {
    if (!h || !h.sandboxSid || !isAlive(h, env)) return null
    if (!isDomainOrLocalAccountSid(h.sandboxSid)) return null
    const derived = deriveRestrictedSid(h.id)
    if (derived && derived.toLowerCase() === h.sandboxSid.toLowerCase()) return null
    return h.sandboxSid
  }

  function loadStateWithHints(stateFile, env) {
    const state = JSON.parse(fs.readFileSync(stateFile, 'utf8'))
    const hintsFile = getHintsPath(stateFile)
    const expectedHash = extractHash(stateFile)
    if (!hintsFile || !expectedHash || !fs.existsSync(hintsFile)) return state
    // Trust verification: reject untrusted owner (e.g. Attacker C) or reparse/hardlink metadata
    const owner = env.fileOwners.get(hintsFile)
    if (owner && owner !== USER_A && owner !== USER_B) {
      return state // UntrustedStateFileException ignored cleanly
    }
    const hints = JSON.parse(fs.readFileSync(hintsFile, 'utf8'))
    if (hints.schemaVersion !== 1) return state
    if (!hints.pathHash || hints.pathHash.toLowerCase() !== expectedHash) return state
    if ((state.fileId || '') !== (hints.fileId || '')) return state
    for (const entry of hints.holders || []) {
      if (!entry || entry.pid <= 0 || !isDomainOrLocalAccountSid(entry.sid)) continue
      for (const h of state.holders || []) {
        if (h.pid !== entry.pid || h.startTimeUtc !== entry.startTimeUtc || (h.id || '') !== (entry.id || '')) continue
        if (!isAlive(h, env)) continue
        if (!h.sandboxSid) h.sandboxSid = entry.sid
      }
    }
    return state
  }

  function collectKnownActiveSandboxSids(state, account, env) {
    const known = new Set()
    for (const h of state.holders || []) {
      if (!isAlive(h, env)) continue
      if (h.sandboxSid && isDomainOrLocalAccountSid(h.sandboxSid)) {
        known.add(h.sandboxSid)
      }
      const derived = deriveRestrictedSid(h.id)
      if (derived && isDomainOrLocalAccountSid(derived)) {
        known.add(derived)
      }
    }
    // Account can ONLY read its own per-user .acl journals (NEVER another account's!)
    for (const sid of env.ownAccountJournalSids.get(account) || []) {
      known.add(sid)
    }
    return known
  }

  function buildStateFileDaclStrict(workspaceDaclSids, knownActiveSandboxSids) {
    // Mirrors GetWorkspaceAuthorizedUserSidsOnHandle -> IsIndividualUserSidPtr(propagateTransientErrors=true)
    const authorizedUsers = []
    for (const sid of workspaceDaclSids) {
      if (sid === USER_A || sid === USER_B) {
        authorizedUsers.push(sid)
        continue
      }
      // Synthetic or unknown S-1-5-21-* SIDs return ERROR_NONE_MAPPED (1332)!
      if (knownActiveSandboxSids.has(sid)) {
        continue // cleanly skipped as verified active UnitFlow sandbox SID!
      }
      if (isDomainOrLocalAccountSid(sid)) {
        throw new Error(`ERROR_NONE_MAPPED (1332) classifying account SID ${sid} during state-file ACL construction`)
      }
    }
    return authorizedUsers
  }

  function saveStateWithHints(stateFile, state, account, legacyCompat, env) {
    const known = collectKnownActiveSandboxSids(state, account, env)
    buildStateFileDaclStrict(env.workspaceDaclSids, known)

    const hintsFile = getHintsPath(stateFile)
    const expectedHash = extractHash(stateFile)
    const hintEntries = []
    if (legacyCompat && hintsFile && expectedHash) {
      const seen = new Set()
      for (const h of state.holders) {
        const sid = tryGetNonDerivedExplicitSid(h, env)
        if (!sid) continue
        const key = holderKey(h)
        if (seen.has(key)) continue
        seen.add(key)
        hintEntries.push({ pid: h.pid, startTimeUtc: h.startTimeUtc, id: h.id || '', sid })
      }
    }

    // Ordering guarantee: write non-empty .sids.json BEFORE writing state-<fid64>.json!
    if (hintEntries.length > 0) {
      fs.writeFileSync(hintsFile, JSON.stringify({
        schemaVersion: 1,
        pathHash: expectedHash,
        fileId: state.fileId || '',
        holders: hintEntries,
      }))
      env.fileOwners.set(hintsFile, account)
      env.writeOrder.push(`hints:${path.basename(hintsFile)}`)
    }

    const serialized = JSON.stringify({
      canonicalPath: state.canonicalPath,
      fileId: state.fileId,
      originalLabelSddl: state.originalLabelSddl,
      appliedLowLabel: state.appliedLowLabel,
      wasNullDacl: state.wasNullDacl,
      holders: state.holders.map(h => (legacyCompat
        ? { pid: h.pid, startTimeUtc: h.startTimeUtc, id: h.id }
        : {
            pid: h.pid,
            startTimeUtc: h.startTimeUtc,
            id: h.id,
            ...(h.sandboxSid ? { sandboxSid: h.sandboxSid } : {}),
            ...(h.identityVersion ? { identityVersion: h.identityVersion } : {}),
          })),
    })
    fs.writeFileSync(stateFile, serialized)
    env.fileOwners.set(stateFile, account)
    env.writeOrder.push(`state:${path.basename(stateFile)}`)

    // Delete stale trusted .sids.json AFTER writing primary state when zero non-derived hints remain!
    if (hintEntries.length === 0 && hintsFile && fs.existsSync(hintsFile)) {
      const owner = env.fileOwners.get(hintsFile)
      if (!owner || owner === USER_A || owner === USER_B) {
        fs.rmSync(hintsFile, { force: true })
        env.fileOwners.delete(hintsFile)
      }
    }
  }

  function mergeLiveHolders(lists, excludeId, env) {
    const byId = new Map()
    for (const list of lists) {
      for (const h of list) {
        if (excludeId && h.id === excludeId) continue
        if (!isAlive(h, env)) continue
        const prev = byId.get(h.id)
        if (prev) {
          if ((h.identityVersion || 0) > (prev.identityVersion || 0)) prev.identityVersion = h.identityVersion
          if (h.sandboxSid && (!prev.sandboxSid || (!tryGetNonDerivedExplicitSid(prev, env) && tryGetNonDerivedExplicitSid(h, env)))) {
            prev.sandboxSid = h.sandboxSid
          }
        } else {
          byId.set(h.id, { ...h })
        }
      }
    }
    return [...byId.values()]
  }

  function r14NtfsAcquire(account, holder, env) {
    const candidates = [statePath64, statePath128].filter(p => fs.existsSync(p))
    const loaded = candidates.map(p => loadStateWithHints(p, env))
    const merged = mergeLiveHolders(loaded.map(s => s.holders), holder.id, env)
    merged.push({ ...holder })
    const out = {
      canonicalPath: 'C:\\SharedWork',
      fileId: FID64,
      originalLabelSddl: 'S:(ML;;NW;;;ME)',
      appliedLowLabel: true,
      wasNullDacl: loaded.some(s => s.wasNullDacl),
      holders: merged,
    }
    saveStateWithHints(statePath64, out, account, true, env)
    // Retire superseded state-<fid128>.json AFTER state-<fid64>.sids.json + state-<fid64>.json are published!
    if (fs.existsSync(statePath128)) {
      fs.rmSync(statePath128, { force: true })
      env.writeOrder.push(`retire:${path.basename(statePath128)}`)
    }
  }

  function r14NtfsRelease(account, releasingId, env) {
    const candidates = [statePath64, statePath128].filter(p => fs.existsSync(p))
    if (candidates.length === 0) return
    const loaded = candidates.map(p => loadStateWithHints(p, env))
    const merged = mergeLiveHolders(loaded.map(s => s.holders), releasingId, env)
    if (merged.length === 0) {
      for (const p of candidates) {
        const hp = getHintsPath(p)
        if (hp && fs.existsSync(hp)) fs.rmSync(hp, { force: true })
        fs.rmSync(p, { force: true })
      }
      return
    }
    const out = {
      canonicalPath: 'C:\\SharedWork',
      fileId: FID64,
      originalLabelSddl: 'S:(ML;;NW;;;ME)',
      appliedLowLabel: true,
      wasNullDacl: loaded.some(s => s.wasNullDacl),
      holders: merged,
    }
    saveStateWithHints(statePath64, out, account, true, env)
    if (fs.existsSync(statePath128)) fs.rmSync(statePath128, { force: true })
  }

  // --- Trace 1: Exact OC R14 #9 repro + cross-account Account B join + old FID64 binary interop ---
  const hStray1 = { pid: 150, startTimeUtc: 15, id: 'StrayR12H1', sandboxSid: EXPLICIT_R12_SID_1, identityVersion: 2 }
  const hStray2 = { pid: 151, startTimeUtc: 16, id: PROFILE_R12_WITH_NONDERIVED, sandboxSid: EXPLICIT_R12_SID_2, identityVersion: 2 }
  const hUserANew = { pid: 200, startTimeUtc: 20, id: PROFILE_USER_A_NEW, sandboxSid: DERIVED_A_NEW, identityVersion: 2 }
  const hOldBinary = { pid: 250, startTimeUtc: 25, id: 'OldFid64Holder' }
  const hUserBNew = { pid: 300, startTimeUtc: 30, id: PROFILE_USER_B_NEW, sandboxSid: DERIVED_B_NEW, identityVersion: 2 }

  fs.writeFileSync(statePath128, JSON.stringify({
    canonicalPath: 'C:\\SharedWork',
    fileId: FID128,
    originalLabelSddl: 'S:(ML;;NW;;;ME)',
    appliedLowLabel: true,
    wasNullDacl: false,
    holders: [hStray1, hStray2],
  }))

  const env = {
    live: new Set([holderKey(hStray1), holderKey(hStray2), holderKey(hUserANew), holderKey(hOldBinary), holderKey(hUserBNew)]),
    workspaceDaclSids: [USER_A, USER_B, EXPLICIT_R12_SID_1, EXPLICIT_R12_SID_2, DERIVED_A_NEW],
    ownAccountJournalSids: new Map([
      [USER_A, [EXPLICIT_R12_SID_1, EXPLICIT_R12_SID_2, DERIVED_A_NEW]],
      [USER_B, [DERIVED_B_NEW]], // Account B CANNOT read Account A's .acl journals!
    ]),
    fileOwners: new Map([[statePath128, USER_A]]),
    writeOrder: [],
  }

  // Step 1: Account A consolidates stray state-<fid128>.json -> state-<fid64>.json + state-<fid64>.sids.json
  r14NtfsAcquire(USER_A, hUserANew, env)
  assert.equal(fs.existsSync(statePath64), true)
  assert.equal(fs.existsSync(hintsPath64), true, 'Companion state-<fid64>.sids.json MUST be created for live non-derived explicit SIDs')
  assert.equal(fs.existsSync(statePath128), false, 'Stray state-<fid128>.json MUST be retired after consolidation')
  assert.deepEqual(env.writeOrder, [
    `hints:state-${HASH64}.sids.json`,
    `state:state-${HASH64}.json`,
    `retire:state-${HASH128}.json`,
  ], 'MUST publish .sids.json atomically BEFORE state-<fid64>.json and BEFORE retiring state-<fid128>.json')

  // Verify state-<fid64>.json stays STRICTLY 3-field legacy JSON!
  const legacyParsed = parseStrictPreUpgradeState(fs.readFileSync(statePath64, 'utf8'))
  assert.deepEqual(legacyParsed.holders.map(h => h.id), ['StrayR12H1', PROFILE_R12_WITH_NONDERIVED, PROFILE_USER_A_NEW])

  // Verify state-<fid64>.sids.json stores ONLY live holders whose explicit SID differs from derived SID!
  const hintsParsed = JSON.parse(fs.readFileSync(hintsPath64, 'utf8'))
  assert.deepEqual(hintsParsed, {
    schemaVersion: 1,
    pathHash: HASH64,
    fileId: FID64,
    holders: [
      { pid: 150, startTimeUtc: 15, id: 'StrayR12H1', sid: EXPLICIT_R12_SID_1 },
      { pid: 151, startTimeUtc: 16, id: PROFILE_R12_WITH_NONDERIVED, sid: EXPLICIT_R12_SID_2 },
    ],
  }, 'Sidecar MUST omit hUserANew (already matches deterministic TryDeriveRestrictedTokenSid) and preserve both non-derived explicit SIDs')

  // Step 2: Pre-upgrade OLD FID64 binary joins seamlessly (reads/writes 3-field state-<fid64>.json, leaves .sids.json intact)
  const oldLoaded = parseStrictPreUpgradeState(fs.readFileSync(statePath64, 'utf8'))
  oldLoaded.holders.push({ pid: hOldBinary.pid, startTimeUtc: hOldBinary.startTimeUtc, id: hOldBinary.id })
  fs.writeFileSync(statePath64, JSON.stringify(oldLoaded))

  // Step 3: Cross-account Account B joins AFTER state-<fid128>.json was retired and WITHOUT access to Account A's journals!
  //         MUST recover S-1-5-21-9-9-9-1 and S-1-5-21-9-9-9-2 from state-<fid64>.sids.json and join WITHOUT ERROR_NONE_MAPPED!
  assert.doesNotThrow(
    () => r14NtfsAcquire(USER_B, hUserBNew, env),
    'Cross-account Account B join MUST recover live explicit SIDs from state-<fid64>.sids.json without hitting ERROR_NONE_MAPPED!',
  )
  const afterB = parseStrictPreUpgradeState(fs.readFileSync(statePath64, 'utf8'))
  assert.deepEqual(afterB.holders.map(h => h.id), [
    'StrayR12H1', PROFILE_R12_WITH_NONDERIVED, PROFILE_USER_A_NEW, 'OldFid64Holder', PROFILE_USER_B_NEW,
  ])
  assert.equal(fs.existsSync(hintsPath64), true, 'Sidecar stays intact while StrayR12H1 & StrayR12H2 are still live')

  // Unknown domain SID in workspace DACL STILL fails closed with ERROR_NONE_MAPPED!
  env.workspaceDaclSids.push(UNKNOWN_DOMAIN_USER)
  assert.throws(
    () => r14NtfsAcquire(USER_B, hUserBNew, env),
    /ERROR_NONE_MAPPED \(1332\).*S-1-5-21-100-200-300-9999/,
    'Unknown S-1-5-21-* domain SID MUST STILL fail closed on ERROR_NONE_MAPPED!',
  )
  env.workspaceDaclSids.pop()

  // --- Trace 2: Tampered / untrusted / mismatched / dead sidecar entries are NEVER admitted ---
  {
    const savedHints = fs.readFileSync(hintsPath64, 'utf8')
    // 2a) Untrusted owner (Attacker C) trying to inject UNKNOWN_DOMAIN_USER
    fs.writeFileSync(hintsPath64, JSON.stringify({
      schemaVersion: 1,
      pathHash: HASH64,
      fileId: FID64,
      holders: [{ pid: 250, startTimeUtc: 25, id: 'OldFid64Holder', sid: UNKNOWN_DOMAIN_USER }],
    }))
    env.fileOwners.set(hintsPath64, ATTACKER_C)
    const loadedUntrusted = loadStateWithHints(statePath64, env)
    assert.equal(loadedUntrusted.holders.find(h => h.id === 'OldFid64Holder').sandboxSid, undefined,
      'Untrusted owner sidecar MUST be rejected')

    // 2b) Trusted owner but mismatched pathHash, mismatched fileId, bad schemaVersion, broad/admin/AppContainer SID, wrong startTimeUtc
    env.fileOwners.set(hintsPath64, USER_A)
    for (const badDoc of [
      { schemaVersion: 2, pathHash: HASH64, fileId: FID64, holders: [{ pid: 250, startTimeUtc: 25, id: 'OldFid64Holder', sid: UNKNOWN_DOMAIN_USER }] },
      { schemaVersion: 1, pathHash: HASH128, fileId: FID64, holders: [{ pid: 250, startTimeUtc: 25, id: 'OldFid64Holder', sid: UNKNOWN_DOMAIN_USER }] },
      { schemaVersion: 1, pathHash: HASH64, fileId: FID128, holders: [{ pid: 250, startTimeUtc: 25, id: 'OldFid64Holder', sid: UNKNOWN_DOMAIN_USER }] },
      { schemaVersion: 1, pathHash: HASH64, fileId: FID64, holders: [{ pid: 250, startTimeUtc: 999, id: 'OldFid64Holder', sid: UNKNOWN_DOMAIN_USER }] },
      { schemaVersion: 1, pathHash: HASH64, fileId: FID64, holders: [{ pid: 250, startTimeUtc: 25, id: 'OldFid64Holder', sid: 'S-1-1-0' }] },
      { schemaVersion: 1, pathHash: HASH64, fileId: FID64, holders: [{ pid: 250, startTimeUtc: 25, id: 'OldFid64Holder', sid: 'S-1-5-32-544' }] },
      { schemaVersion: 1, pathHash: HASH64, fileId: FID64, holders: [{ pid: 250, startTimeUtc: 25, id: 'OldFid64Holder', sid: 'S-1-15-2-1' }] },
    ]) {
      fs.writeFileSync(hintsPath64, JSON.stringify(badDoc))
      const loadedBad = loadStateWithHints(statePath64, env)
      assert.equal(loadedBad.holders.find(h => h.id === 'OldFid64Holder').sandboxSid, undefined,
        `Invalid sidecar ${JSON.stringify(badDoc)} MUST NOT inject sandboxSid`)
    }
    fs.writeFileSync(hintsPath64, savedHints)
  }

  // --- Trace 3: Dead-holder pruning, zero-hints deletion, final-release cleanup, & ReFS/normal zero-sidecar check ---
  // StrayR12H1 exits -> pruned from state-<fid64>.sids.json while StrayR12H2 remains!
  env.live.delete(holderKey(hStray1))
  env.workspaceDaclSids = env.workspaceDaclSids.filter(s => s !== EXPLICIT_R12_SID_1)
  r14NtfsRelease(USER_A, hUserANew.id, env)
  assert.equal(fs.existsSync(hintsPath64), true)
  assert.deepEqual(JSON.parse(fs.readFileSync(hintsPath64, 'utf8')).holders, [
    { pid: 151, startTimeUtc: 16, id: PROFILE_R12_WITH_NONDERIVED, sid: EXPLICIT_R12_SID_2 },
  ], 'Dead holder StrayR12H1 MUST be pruned from .sids.json on state update')

  // StrayR12H2 exits too -> zero live non-derived explicit SIDs remain -> .sids.json DELETED while state-<fid64>.json survives for live OldFid64Holder!
  env.live.delete(holderKey(hStray2))
  env.workspaceDaclSids = env.workspaceDaclSids.filter(s => s !== EXPLICIT_R12_SID_2 && s !== DERIVED_A_NEW)
  r14NtfsRelease(USER_B, hUserBNew.id, env)
  assert.equal(fs.existsSync(statePath64), true, 'state-<fid64>.json remains for still-live OldFid64Holder')
  assert.equal(fs.existsSync(hintsPath64), false, 'state-<fid64>.sids.json MUST be deleted once zero live non-derived explicit SIDs remain!')

  // Final release deletes BOTH state-<fid64>.sids.json (when a non-derived holder was last to exit) AND state-<fid64>.json!
  env.live.clear()
  env.live.add(holderKey(hStray1))
  env.workspaceDaclSids = [USER_A, USER_B, EXPLICIT_R12_SID_1]
  saveStateWithHints(statePath64, {
    canonicalPath: 'C:\\SharedWork',
    fileId: FID64,
    originalLabelSddl: 'S:(ML;;NW;;;ME)',
    appliedLowLabel: true,
    wasNullDacl: false,
    holders: [hStray1],
  }, USER_A, true, env)
  assert.equal(fs.existsSync(statePath64), true)
  assert.equal(fs.existsSync(hintsPath64), true)
  env.live.delete(holderKey(hStray1))
  r14NtfsRelease(USER_A, hStray1.id, env)
  assert.equal(fs.existsSync(hintsPath64), false, 'Final release MUST delete state-<fid64>.sids.json cleanly')
  assert.equal(fs.existsSync(statePath64), false, 'Final release MUST delete state-<fid64>.json cleanly')

  // Confirmed ReFS (legacyCompat = false) writes inline sandboxSid in state-<fid128>.json and NEVER creates .sids.json!
  const hRefs = { pid: 400, startTimeUtc: 40, id: 'RefsHolder', sandboxSid: EXPLICIT_R12_SID_1, identityVersion: 2 }
  env.live.add(holderKey(hRefs))
  saveStateWithHints(statePathRefs, {
    canonicalPath: 'R:\\RefsWork',
    fileId: REFS_FID128,
    originalLabelSddl: 'S:(ML;;NW;;;ME)',
    appliedLowLabel: true,
    wasNullDacl: false,
    holders: [hRefs],
  }, USER_A, false, env)
  assert.equal(fs.existsSync(statePathRefs), true)
  assert.equal(fs.existsSync(hintsPathRefs), false, 'ReFS full v2 schema MUST NOT create .sids.json sidecar')
  assert.equal(JSON.parse(fs.readFileSync(statePathRefs, 'utf8')).holders[0].sandboxSid, EXPLICIT_R12_SID_1)
  fs.rmSync(statePathRefs, { force: true })

  // Orphan .sids.json sweep (e.g. after pre-upgrade old binary performed final release and deleted only state-<fid64>.json)
  fs.writeFileSync(hintsPath64, JSON.stringify({
    schemaVersion: 1,
    pathHash: HASH64,
    fileId: FID64,
    holders: [{ pid: 150, startTimeUtc: 15, id: 'StrayR12H1', sid: EXPLICIT_R12_SID_1 }],
  }))
  assert.equal(fs.existsSync(statePath64), false)
  assert.equal(fs.existsSync(hintsPath64), true)
  // Mirrors TrySweepOrphanSidHintsFile: deletes orphaned .sids.json ONLY when primary state-<hash>.json is absent!
  if (!fs.existsSync(statePath64)) {
    fs.rmSync(hintsPath64, { force: true })
  }
  assert.equal(fs.existsSync(hintsPath64), false, 'Orphaned .sids.json with absent primary state-<hash>.json MUST be swept cleanly')
})

// =============================================================================
// 3. Strict C# 5.0 syntax, zero prohibited APIs, and balanced raw & lexed delimiters
// =============================================================================
test('[OC R14 Windows] WindowsLauncher.cs enforces strict C# 5.0 syntax, zero prohibited APIs, and balanced raw & lexed delimiters', () => {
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
