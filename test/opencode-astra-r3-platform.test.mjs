// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { execFileSync, spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import test from 'node:test'
import { acquireFileLease } from '../platform/lease.mjs'
import { probeConfinement } from '../platform/probe.mjs'
import { resolveSandbox, sandboxLaunch, windowsLaunchSpec } from '../platform/sandbox.mjs'
import { windowsCommandLine } from '../platform/terminal.mjs'
import {
  LAUNCHER_PAYLOAD_MAGIC,
  WINDOWS_MAX_COMMAND_LINE,
  buildPowerShellFallbackCommand,
  buildPowerShellFallbackLaunch,
  cleanupVerifiedStagedPayloadFile,
  encodeLauncherPayload,
  encodeLauncherPayloadBuffer,
  isStagedInnerPayloadPath,
  isStagedOuterPayloadPath,
  readWindowsOuterPayload,
  resolveWindowsExecutable,
  resolveWindowsLauncherCommand,
  resolveWindowsPowerShell,
  stageWindowsOuterPayload,
  writeLauncherPayloadFile,
} from '../platform/native/windows.mjs'

const linux = { skip: process.platform !== 'linux' }
const native = name => fileURLToPath(new URL('../platform/native/' + name, import.meta.url))
const leaseURL = new URL('../platform/lease.mjs', import.meta.url).href

function tempFixture(t, prefix = 'opencode-astra-r3-') {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  const restoreModes = []
  t.after(() => {
    for (const entry of restoreModes.reverse()) {
      try { fs.chmodSync(entry.target, entry.mode) } catch {}
    }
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
    chmod(target, mode, restore = 0o755) {
      fs.chmodSync(target, mode)
      restoreModes.push({ target, mode: restore })
    },
    policy: {
      platform: process.platform,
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
      readPaths: [],
      excluded: [],
    },
  }
}

function captureDeadOwnerFromChild(leasePath) {
  execFileSync(process.execPath, [
    '--input-type=module',
    '-e',
    'import {acquireFileLease} from ' + JSON.stringify(leaseURL) +
      '; acquireFileLease(process.argv[1], {nativeLock:false}); process.exit(0)',
    leasePath,
  ])
  return JSON.parse(fs.readFileSync(leasePath + '.owner', 'utf8'))
}

// =============================================================================
// [OC R3 P2 #7 / R4 #16] MXC enforces Windows 32,766 text limit (CreateProcessW
// 32,767 UTF-16 including terminating NUL) while legal 31,000-char workload +
// 45 exclusions fits under 1,024-char outer command.
// =============================================================================
test('[OC R3 P2 #7] MXC allows legal 31,000-char workload + 45 exclusions (< 1024 outer, <= 32766 inner) and explicitly rejects >= 32,767 inner commands', t => {
  assert.equal(WINDOWS_MAX_COMMAND_LINE, 32766)
  const fx = tempFixture(t, 'opencode-r3-mxc-limit-')
  const exclusions = Array.from({ length: 45 }, (_, i) => path.join(fx.base, `private-dir-${String(i).padStart(2, '0')}`))
  const policy = {
    platform: 'win32',
    mode: 'workspace-write',
    protect: true,
    workspace: fx.workspace,
    probeRoot: fx.state,
    directories: [fx.state, ...exclusions],
    declaredDirectories: [fx.state, ...exclusions],
    absentDirectories: [],
    locations: [],
    privateFiles: [],
    readPaths: [process.execPath],
    excluded: ['SECRET_KEY'],
    requireStdin: false,
  }

  // 1) Legal 31,000-char workload + 45 exclusions: outer < 1024 chars, inner <= 32766 chars.
  const legalArgv = ['cmd.exe', '/c', 'echo', 'M'.repeat(31_000)]
  const expectedInner = windowsCommandLine(legalArgv)
  assert.ok(expectedInner.length > 31_000 && expectedInner.length <= WINDOWS_MAX_COMMAND_LINE)

  const legalVec = sandboxLaunch('mxc-processcontainer', policy, legalArgv)
  assert.equal(legalVec.length, 4)
  assert.equal(legalVec[2], '--payload-file')
  assert.ok(windowsCommandLine(legalVec).length < 1024, `Expected outer MXC command < 1024 chars, got ${windowsCommandLine(legalVec).length}`)
  assert.equal(isStagedOuterPayloadPath(legalVec[3]), true)

  const sdk = `import { PassThrough } from 'node:stream'
    export const getPlatformSupport = () => ({ isSupported: true, availableMethods: ['processcontainer'] })
    export async function spawn(request) {
      if (request.command.length > 32766) throw new Error('SDK_RECEIVED_OVERSIZED_COMMAND:' + request.command.length)
      const stdout = new PassThrough(), stderr = new PassThrough(), stdin = new PassThrough()
      stdout.end(JSON.stringify({ len: request.command.length, deniedCount: request.filesystem.deniedPaths.length }))
      stderr.end()
      return { standardInput: stdin, standardOutput: stdout, standardError: stderr,
        wait: async () => ({ exitCode: 0, timedOut: false }), dispose() {} }
    }`
  const hook = `import {registerHooks} from 'node:module'; registerHooks({resolve(s,c,next){return s==='@microsoft/mxc-sdk/v1'?{url:${JSON.stringify('data:text/javascript,' + encodeURIComponent(sdk))},shortCircuit:true}:next(s,c)}})`
  const legalRun = spawnSync(legalVec[0], ['--import', 'data:text/javascript,' + encodeURIComponent(hook), ...legalVec.slice(1)], { encoding: 'utf8' })
  assert.equal(legalRun.status, 0, legalRun.stderr)
  const legalOut = JSON.parse(legalRun.stdout.trim())
  assert.equal(legalOut.len, expectedInner.length)
  assert.ok(legalOut.len <= WINDOWS_MAX_COMMAND_LINE)
  assert.ok(legalOut.deniedCount >= 46, `Expected 45 exclusions + state dir in deniedPaths, got ${legalOut.deniedCount}`)
  assert.equal(fs.existsSync(legalVec[3]), false, 'staged outer payload must be unlinked after reading')

  // 2) Exact 32,766-char boundary passes; 32,767 and 35,000-char inner commands are rejected BEFORE staging!
  const prefixLen = windowsCommandLine(['cmd.exe', '/c', 'echo', '']).length
  const exactArg = 'E'.repeat(WINDOWS_MAX_COMMAND_LINE - prefixLen)
  assert.equal(windowsCommandLine(['cmd.exe', '/c', 'echo', exactArg]).length, 32766)
  const exactVec = sandboxLaunch('mxc-processcontainer', policy, ['cmd.exe', '/c', 'echo', exactArg])
  const exactRun = spawnSync(exactVec[0], ['--import', 'data:text/javascript,' + encodeURIComponent(hook), ...exactVec.slice(1)], { encoding: 'utf8' })
  assert.equal(exactRun.status, 0, exactRun.stderr)
  assert.equal(JSON.parse(exactRun.stdout.trim()).len, 32766)

  const cacheDir = path.join(fx.state, '.unitflow-launcher-cache')
  for (const oversizedArg of ['O'.repeat(32767 - prefixLen), 'M'.repeat(35_000)]) {
    const beforeFiles = fs.existsSync(cacheDir) ? fs.readdirSync(cacheDir) : []
    assert.throws(
      () => sandboxLaunch('mxc-processcontainer', policy, ['cmd.exe', '/c', 'echo', oversizedArg]),
      err => err?.code === 'MXC_COMMAND_TOO_LONG' && /32,766/.test(err.message),
    )
    const afterFiles = fs.existsSync(cacheDir) ? fs.readdirSync(cacheDir) : []
    assert.deepEqual(afterFiles, beforeFiles, 'rejected oversized MXC command must NOT leave staged outer-payload files')
  }

  // 3) Direct mxc.mjs invocation with manually staged 35,000-char inner command ALSO rejects with MXC_COMMAND_TOO_LONG
  //    before calling SDK AND cleans up the verified staged payload file!
  const spec = windowsLaunchSpec('mxc-processcontainer', policy)
  const directOversizedFile = stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', 'M'.repeat(35_000)])
  const failIfCalledSdk = `
    export const getPlatformSupport = () => { throw new Error('SDK_SHOULD_NOT_BE_CALLED') }
    export async function spawn() { throw new Error('SDK_SHOULD_NOT_BE_CALLED') }
    export async function run() { throw new Error('SDK_SHOULD_NOT_BE_CALLED') }`
  const failHook = `import {registerHooks} from 'node:module'; registerHooks({resolve(s,c,next){return s==='@microsoft/mxc-sdk/v1'?{url:${JSON.stringify('data:text/javascript,' + encodeURIComponent(failIfCalledSdk))},shortCircuit:true}:next(s,c)}})`
  const directRes = spawnSync(
    process.execPath,
    ['--import', 'data:text/javascript,' + encodeURIComponent(failHook), native('mxc.mjs'), '--payload-file', directOversizedFile],
    { encoding: 'utf8' },
  )
  assert.equal(directRes.status, 125)
  assert.match(directRes.stderr, /MXC_COMMAND_TOO_LONG/)
  assert.doesNotMatch(directRes.stderr, /SDK_SHOULD_NOT_BE_CALLED/)
  assert.equal(fs.existsSync(directOversizedFile), false, 'mxc.mjs must unlink verified staged payload even when rejecting oversized inner command')
})

// =============================================================================
// [OC R3 P2 #8] Unified canonical resolveWindowsPowerShell across probe & bash
// =============================================================================
test('[OC R3 P2 #8] Unified resolveWindowsPowerShell resolves D:\\Tools\\powershell.exe, System32 pwsh.exe, case-insensitive env keys, and aligns probe.mjs', async t => {
  // 1) Only D:\Tools\powershell.exe available on absolute PATH -> resolves D:\Tools\powershell.exe!
  for (const envVariant of [
    { SystemRoot: 'C:\\Windows', PATH: 'D:\\Tools' },
    { SYSTEMROOT: 'C:\\Windows', Path: 'relative\\dir; D:\\Tools ;C:drive-rel' },
    { systemroot: 'C:\\Windows', path: 'D:\\Tools' },
    { WinDir: 'C:\\Windows', path: 'D:\\Tools' },
  ]) {
    const resolved = resolveWindowsPowerShell(envVariant, p => p === 'D:\\Tools\\powershell.exe')
    assert.equal(resolved, 'D:\\Tools\\powershell.exe', `Failed for env ${JSON.stringify(envVariant)}`)
  }

  // 2) pwsh.exe in System32 is found even when PATH is empty!
  assert.equal(
    resolveWindowsPowerShell(
      { SystemRoot: 'C:\\Windows', PATH: '' },
      p => p === 'C:\\Windows\\System32\\pwsh.exe',
    ),
    'C:\\Windows\\System32\\pwsh.exe',
  )

  // 3) Preference order: pwsh.exe (System32, then PATH) > inbox powershell.exe > PATH powershell.exe.
  assert.equal(
    resolveWindowsPowerShell(
      { SystemRoot: 'C:\\Windows', PATH: 'D:\\PS7;D:\\Tools' },
      p => p === 'D:\\PS7\\pwsh.exe' ||
        p === 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe' ||
        p === 'D:\\Tools\\powershell.exe',
    ),
    'D:\\PS7\\pwsh.exe',
  )
  assert.equal(
    resolveWindowsPowerShell(
      { SystemRoot: 'C:\\Windows', PATH: 'D:\\Tools' },
      p => p === 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe' ||
        p === 'D:\\Tools\\powershell.exe',
    ),
    'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
  )

  // 4) Case-insensitive WinDir fallback when SystemRoot is absent or blank.
  assert.equal(
    resolveWindowsPowerShell({ SystemRoot: '  ', WinDir: 'E:\\Win', path: '' }, () => false),
    'E:\\Win\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
  )
  assert.equal(
    resolveWindowsExecutable('powershell', { WinDir: 'E:\\Win', path: 'D:\\Tools' }, p => p === 'D:\\Tools\\powershell.exe'),
    'D:\\Tools\\powershell.exe',
  )

  // 5) probe.mjs calls resolveWindowsPowerShell(process.env) directly with zero diverging filter.
  const probeSrc = fs.readFileSync(fileURLToPath(new URL('../platform/probe.mjs', import.meta.url)), 'utf8')
  assert.match(probeSrc, /const program = windows \? resolveWindowsPowerShell\(process\.env\) : '\/bin\/sh'/)

  const fx = tempFixture(t, 'opencode-r3-ps-align-')
  const fakeWinRoot = path.join(fx.base, 'winroot')
  const fakeTools = path.join(fx.base, 'tools')
  fs.mkdirSync(fakeWinRoot, { recursive: true })
  fs.mkdirSync(fakeTools, { recursive: true })
  const toolsPs = path.join(fakeTools, 'powershell.exe')
  fs.writeFileSync(toolsPs, 'stub')

  const savedEnv = { SystemRoot: process.env.SystemRoot, WINDIR: process.env.WINDIR, PATH: process.env.PATH, Path: process.env.Path }
  t.after(() => {
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
  })
  delete process.env.WINDIR
  delete process.env.Path
  process.env.SystemRoot = fakeWinRoot
  process.env.PATH = fakeTools

  const expectedFromCanonical = resolveWindowsPowerShell(process.env)
  assert.equal(expectedFromCanonical, toolsPs)

  let observedFromProbe = null
  await assert.rejects(
    () => probeConfinement(
      {
        platform: 'win32',
        workspace: fx.workspace,
        probeRoot: fx.state,
        directories: [fx.state],
        declaredDirectories: [fx.state],
        absentDirectories: [],
        locations: [],
        privateFiles: [],
        excluded: [],
        protect: true,
        mode: 'workspace-write',
      },
      (_challenge, argv) => { observedFromProbe = argv[0]; throw new Error('CAPTURED_PROBE_PROGRAM') },
    ),
    /CAPTURED_PROBE_PROGRAM/,
  )
  assert.equal(observedFromProbe, expectedFromCanonical, 'probeConfinement MUST select the exact same executable as resolveWindowsPowerShell(process.env)')
})

// =============================================================================
// [OC R3 P2 #17] Missing optional MXC SDK leaves ZERO orphaned outer-payload files
// =============================================================================
test('[OC R3 P2 #17] Missing optional MXC SDK and failed launch/probe paths leave zero orphaned outer-payload-*.json files', async t => {
  const fx = tempFixture(t, 'opencode-r3-mxc-cleanup-')
  const cacheDir = path.join(fx.state, '.unitflow-launcher-cache')
  const listStaged = () => fs.existsSync(cacheDir)
    ? fs.readdirSync(cacheDir).filter(name => name.startsWith('outer-payload-'))
    : []

  // 1) mxc.mjs uses dynamic import('@microsoft/mxc-sdk/v1') inside try/finally AFTER verified identity-bound cleanup.
  const mxcSrc = fs.readFileSync(native('mxc.mjs'), 'utf8')
  assert.doesNotMatch(mxcSrc, /^import\s+.*['"]@microsoft\/mxc-sdk\/v1['"]/m)
  const unlinkIdx = mxcSrc.indexOf("cleanupStagedPayloadFile(outerPayloadFile, outerPayloadIdentity, { kind: 'outer' })")
  const importIdx = mxcSrc.indexOf("await import('@microsoft/mxc-sdk/v1')")
  assert.ok(unlinkIdx > 0 && importIdx > unlinkIdx, 'mxc.mjs must dynamically import @microsoft/mxc-sdk/v1 strictly AFTER identity-verified cleanup of outerPayloadFile')

  const winPolicy = {
    platform: 'win32',
    mode: 'workspace-write',
    protect: true,
    workspace: fx.workspace,
    probeRoot: fx.state,
    directories: [fx.state],
    declaredDirectories: [fx.state],
    absentDirectories: [],
    locations: [],
    privateFiles: [],
    readPaths: [],
    excluded: [],
    requireStdin: false,
  }

  // 2) Direct mxc.mjs launch WITHOUT mocked SDK (optional SDK genuinely absent!): unlinks staged payload & exits 125!
  const stagedVec = sandboxLaunch('mxc-processcontainer', winPolicy, ['cmd.exe', '/d', '/c', 'exit', '0'])
  assert.equal(listStaged().length, 1)
  const missingSdkRes = spawnSync(stagedVec[0], stagedVec.slice(1), { encoding: 'utf8' })
  assert.equal(missingSdkRes.status, 125)
  assert.match(missingSdkRes.stderr, /unitflow sandbox:/)
  assert.deepEqual(listStaged(), [], 'mxc.mjs must clean up staged outer-payload-*.json even when optional MXC SDK is missing')

  // 3) Unverified file is STILL never unlinked even when optional MXC SDK is missing!
  const victim = path.join(cacheDir, 'outer-payload-11111111-1111-4111-8111-111111111111.json')
  fs.writeFileSync(victim, JSON.stringify({ version: 1, spec: windowsLaunchSpec('mxc-processcontainer', winPolicy), argv: ['cmd.exe'] }))
  const victimRes = spawnSync(process.execPath, [native('mxc.mjs'), '--payload-file', victim], { encoding: 'utf8' })
  assert.equal(victimRes.status, 125)
  assert.equal(fs.existsSync(victim), true, 'unverified payload file must NEVER be unlinked when SDK is absent')
  fs.unlinkSync(victim)

  // 4) Full default resolveSandbox(winPolicy) probe path leaves ZERO orphaned outer-payload-*.json files
  //    both when optional MXC fails and LPAC succeeds (real Windows) AND when all Windows tiers fail!
  if (process.platform === 'win32') {
    const resolved = await resolveSandbox(winPolicy)
    try {
      assert.ok(['mxc-processcontainer', 'appcontainer-lpac-job', 'restricted-token-acl-job'].includes(resolved.tier))
    } finally {
      resolved.close?.()
    }
    assert.deepEqual(listStaged(), [], 'resolveSandbox() win32 probe (MXC missing -> LPAC fallback) must leave zero orphaned outer-payload-*.json files')
    await assert.rejects(
      () => resolveSandbox({ ...winPolicy, workspace: path.join(fx.base, 'nonexistent-win-workspace-r3') }),
      err => err?.code === 'DIRECT_SANDBOX_UNAVAILABLE',
    )
    assert.deepEqual(listStaged(), [], 'resolveSandbox() win32 all-tiers-failed probe must leave zero orphaned outer-payload-*.json files')
  } else {
    await assert.rejects(
      () => resolveSandbox(winPolicy),
      err => err?.code === 'DIRECT_SANDBOX_UNAVAILABLE',
    )
    assert.deepEqual(listStaged(), [], 'resolveSandbox() win32 probe failure must leave zero orphaned outer-payload-*.json files')
  }

  // 5) Parent spawn failure BEFORE helper ever executes (nonexistent executable):
  //    probeConfinement MUST NOT blindly delete by argv (--payload-file); staged outer
  //    payload cleanup is owned strictly by the enclosing onStagedOuterPayload + identity-bound cleanup!
  let createdStagedFile = null
  let createdSnapshot = null
  await assert.rejects(
    () => probeConfinement(
      { ...winPolicy, platform: 'linux' },
      (_challenge, argv) => {
        const realVec = sandboxLaunch('mxc-processcontainer', winPolicy, argv, {
          onStagedOuterPayload(file, snapshot) {
            createdStagedFile = file
            createdSnapshot = snapshot
          },
        })
        assert.equal(realVec[3], createdStagedFile)
        assert.equal(fs.existsSync(createdStagedFile), true)
        return ['/nonexistent-unitflow-spawn-binary-r3', ...realVec.slice(1)]
      },
    ),
  )
  assert.ok(createdStagedFile && createdSnapshot)
  assert.equal(fs.existsSync(createdStagedFile), true, 'probeConfinement must NOT blindly unlink --payload-file by bare argv pathname')
  assert.equal(cleanupVerifiedStagedPayloadFile(createdStagedFile, createdSnapshot, { kind: 'outer' }), 'removed')
  assert.equal(fs.existsSync(createdStagedFile), false, 'enclosing identity-bound cleanup must remove the staged outer payload')
  assert.deepEqual(listStaged(), [])
})

// =============================================================================
// [Pi R2 #14] Lease recovers dead/stale incomplete-owner reaper records cleanly
// =============================================================================
test('[Pi R2 #14] Lease reclaims crashed dead incomplete-owner reaper records without wedging while preserving live reapers', t => {
  const fx = tempFixture(t, 'opencode-r3-lease-reaper-')
  const noHardLink = t.mock.method(fs, 'linkSync', () => {
    throw Object.assign(Error('hard links unsupported'), { code: 'ENOTSUP' })
  })
  t.after(() => noHardLink.mock.restore())

  // 1) Dead owner + dead incomplete-reaper process -> reclaims BOTH cleanly, never wedges!
  {
    const leaseFile = path.join(fx.state, 'dead-reaper.lock')
    const sentinel = leaseFile + '.owner'
    captureDeadOwnerFromChild(leaseFile)
    const deadReaperMeta = captureDeadOwnerFromChild(path.join(fx.state, 'dead-reaper-donor.lock'))
    const sentinelStat = fs.lstatSync(sentinel, { bigint: true })
    const incompleteReaper = sentinel + '.reap-incomplete-' + sentinelStat.dev + '-' + sentinelStat.ino
    fs.writeFileSync(incompleteReaper, JSON.stringify(deadReaperMeta), { mode: 0o600 })

    const lease = acquireFileLease(leaseFile, { nativeLock: false, incompleteGraceMs: 5000 })
    try {
      lease.check()
      assert.equal(JSON.parse(fs.readFileSync(sentinel, 'utf8')).pid, process.pid)
      assert.equal(fs.existsSync(incompleteReaper), false, 'dead incomplete-reaper file must be removed after recovery')
      assert.deepEqual(fs.readdirSync(fx.state).filter(n => n.startsWith('dead-reaper.lock.owner.reap-')), [])
    } finally {
      lease.release()
    }
  }

  // 2) Dead owner + corrupt/aged incomplete-reaper file -> reclaims cleanly!
  {
    const leaseFile = path.join(fx.state, 'corrupt-reaper.lock')
    const sentinel = leaseFile + '.owner'
    captureDeadOwnerFromChild(leaseFile)
    const sentinelStat = fs.lstatSync(sentinel, { bigint: true })
    const incompleteReaper = sentinel + '.reap-incomplete-' + sentinelStat.dev + '-' + sentinelStat.ino
    fs.writeFileSync(incompleteReaper, '{"broken": true}', { mode: 0o600 })
    fs.utimesSync(incompleteReaper, 1, 1)

    const lease = acquireFileLease(leaseFile, { nativeLock: false, incompleteGraceMs: 5000 })
    try {
      lease.check()
      assert.equal(fs.existsSync(incompleteReaper), false)
    } finally {
      lease.release()
    }
  }

  // 3) Dead owner + LIVE incomplete-reaper process -> MUST fail closed (DIRECT_EXECUTION_LEASE_HELD) and preserve live reaper!
  {
    const leaseFile = path.join(fx.state, 'live-reaper.lock')
    const sentinel = leaseFile + '.owner'
    captureDeadOwnerFromChild(leaseFile)
    const liveHolder = acquireFileLease(path.join(fx.state, 'live-donor.lock'), { nativeLock: false })
    const liveMeta = JSON.parse(fs.readFileSync(path.join(fx.state, 'live-donor.lock.owner'), 'utf8'))
    liveHolder.release()
    const sentinelStat = fs.lstatSync(sentinel, { bigint: true })
    const incompleteReaper = sentinel + '.reap-incomplete-' + sentinelStat.dev + '-' + sentinelStat.ino
    fs.writeFileSync(incompleteReaper, JSON.stringify(liveMeta), { mode: 0o600 })

    assert.throws(
      () => acquireFileLease(leaseFile, { nativeLock: false, incompleteGraceMs: 5000 }),
      { code: 'DIRECT_EXECUTION_LEASE_HELD' },
    )
    assert.equal(fs.existsSync(incompleteReaper), true, 'live incomplete-reaper file must NEVER be unlinked')
    fs.unlinkSync(incompleteReaper)
    const recovered = acquireFileLease(leaseFile, { nativeLock: false, incompleteGraceMs: 5000 })
    recovered.release()
  }

  // 4) Dead owner + symlink at incompleteReaper -> rejects with LOCK_OWNERSHIP_CHANGED without unlinking target!
  if (process.platform !== 'win32') {
    const leaseFile = path.join(fx.state, 'symlink-reaper.lock')
    const sentinel = leaseFile + '.owner'
    captureDeadOwnerFromChild(leaseFile)
    const sentinelStat = fs.lstatSync(sentinel, { bigint: true })
    const target = path.join(fx.state, 'victim-reaper-target')
    fs.writeFileSync(target, 'KEEP_ME')
    const incompleteReaper = sentinel + '.reap-incomplete-' + sentinelStat.dev + '-' + sentinelStat.ino
    fs.symlinkSync(target, incompleteReaper)

    assert.throws(
      () => acquireFileLease(leaseFile, { nativeLock: false, incompleteGraceMs: 5000 }),
      { code: 'LOCK_OWNERSHIP_CHANGED' },
    )
    assert.equal(fs.readFileSync(target, 'utf8'), 'KEEP_ME')
  }

  // 5) Dekker barrier in wx publish() encountering a dead reaper file on a reused inode reclaims & succeeds!
  {
    const leaseFile = path.join(fx.state, 'reused-inode-reaper.lock')
    const sentinel = leaseFile + '.owner'
    const deadReaperMeta = captureDeadOwnerFromChild(path.join(fx.state, 'dead-dekker-donor.lock'))
    const origWriteFileSync = fs.writeFileSync
    let injectedReaper = null
    const writeSpy = t.mock.method(fs, 'writeFileSync', (target, data, ...rest) => {
      if (!injectedReaper && typeof target === 'number') {
        const fdStat = fs.fstatSync(target, { bigint: true })
        const liveStat = fs.lstatSync(sentinel, { throwIfNoEntry: false, bigint: true })
        if (liveStat && fdStat.dev === liveStat.dev && fdStat.ino === liveStat.ino) {
          injectedReaper = sentinel + '.reap-incomplete-' + liveStat.dev + '-' + liveStat.ino
          origWriteFileSync(injectedReaper, JSON.stringify(deadReaperMeta), { mode: 0o600, flag: 'wx' })
        }
      }
      return origWriteFileSync(target, data, ...rest)
    })
    let lease = null
    try {
      lease = acquireFileLease(leaseFile, { nativeLock: false, incompleteGraceMs: 5000 })
      lease.check()
      assert.ok(injectedReaper)
      assert.equal(fs.existsSync(injectedReaper), false, 'dead reaper discovered at wx barrier must be reclaimed and removed')
    } finally {
      writeSpy.mock.restore()
      lease?.release()
    }
  }
})

// =============================================================================
// [DSH R5 #5/#6/#13/#14/#17/#18/#19] WindowsLauncher.cs + windows.mjs hardening
// =============================================================================
test('[DSH R5 parity] WindowsLauncher.cs enforces sticky-dir ACL, zero split fallbacks, NULL DACL + unrelated ACE verification, UFWL1BIN magic, RFC 4122 UUIDs, and < 1,500-char PS fallback', t => {
  const fx = tempFixture(t, 'opencode-r3-win-harden-')
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) Sticky-dir ACL on %ProgramData%\UnitFlow\grants (ZERO Authenticated Users: Modify!)
  const stickyFn = cs.match(/static DirectorySecurity BuildStickySharedGrantsDirSecurity\(\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(stickyFn)
  assert.match(stickyFn[0], /ds\.SetAccessRuleProtection\(true, false\);/)
  assert.match(stickyFn[0], /WellKnownSidType\.LocalSystemSid[\s\S]*FileSystemRights\.FullControl/)
  assert.match(stickyFn[0], /WellKnownSidType\.BuiltinAdministratorsSid[\s\S]*FileSystemRights\.FullControl/)
  assert.match(stickyFn[0], /WellKnownSidType\.CreatorOwnerSid[\s\S]*FileSystemRights\.FullControl[\s\S]*PropagationFlags\.InheritOnly/)
  assert.match(stickyFn[0], /WellKnownSidType\.AuthenticatedUserSid, null\),\s*FileSystemRights\.ListDirectory \| FileSystemRights\.CreateFiles \| FileSystemRights\.AppendData \|\s*FileSystemRights\.Traverse \| FileSystemRights\.ReadPermissions \| FileSystemRights\.ReadAttributes \|\s*FileSystemRights\.Synchronize,\s*InheritanceFlags\.None,\s*PropagationFlags\.None/)
  assert.doesNotMatch(stickyFn[0], /FileSystemRights\.Modify/)

  // 2) Workspace-owner protected ACL on state-<pathHash>.json + ownership/ACL validation including orphan recovery.
  const fileSecFn = cs.match(/static FileSecurity BuildWorkspaceBoundStateFileSecurity\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(fileSecFn)
  assert.match(fileSecFn[0], /fs\.SetAccessRuleProtection\(true, false\);/)
  assert.match(fileSecFn[0], /new FileSystemAccessRule\(trustedWorkspaceOwner, FileSystemRights\.FullControl, AccessControlType\.Allow\)/)
  assert.doesNotMatch(fileSecFn[0], /AuthenticatedUserSid|WorldSid|BuiltinUsersSid/)
  assert.match(cs, /VerifySharedGrantsDirectorySecurity\(grantsDir\);/)
  assert.match(cs, /VerifyTrustedSharedStateFile\(file, workspaceOwnerSid/)
  assert.match(cs, /VerifyTrustedSharedStateFile\(statePath, targetOwner/)

  // 3) ZERO silent split fallbacks (%PUBLIC%, Local\ mutex) and strict fail-closed on cross-account workspaces (DSH R10 #16).
  const sharedFn = cs.match(/static string SharedGrantsDirectory\(string workspacePath, bool needsIntegrityLabelLock\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(sharedFn)
  assert.match(sharedFn[0], /EnsureSharedGrantsDir\(programData\)/)
  assert.doesNotMatch(cs, /Environment\.GetEnvironmentVariable\("PUBLIC"\)/)
  assert.match(sharedFn[0], /workspaceOwner != null && currentUserSid != null && workspaceOwner\.Equals\(currentUserSid\)/)
  assert.match(sharedFn[0], /return UserGrantsDirectory\(\);/)
  assert.match(sharedFn[0], /Cross-account workspace launch requires an administrator-provisioned/)
  assert.doesNotMatch(cs, /@"Local\\"/)
  assert.match(cs, /refusing to split synchronization across namespaces/)

  // 4) Preserve NULL DACL (wasNullDacl), skip redundant workspace DACL write, verify pre/post unrelated ACEs verbatim.
  assert.match(cs, /public bool WasNullDacl;/)
  assert.match(cs, /"\\"wasNullDacl\\":/)
  assert.match(cs, /state\.WasNullDacl = IsNullDacl\(workspace\);/)
  assert.match(cs, /bool skipWorkspaceAcl = !app && DaclAlreadyGrantsRestrictedAccess\(workspace, workspaceRights, principal\);/)
  assert.match(cs, /if \(!skipWorkspaceAcl\) ChangeRule\(workspace, principal, workspaceRights, AccessControlType\.Allow, true(?:, false, sharedState\.FileId)?\);/)
  assert.match(cs, /beforeUnrelatedAces = SnapshotUnrelatedAces\(oldDacl, sidPtr, targetAceType\);/)
  assert.match(cs, /if \(\(add \? nowPresent : !nowPresent\) && AllUnrelatedAcesPreserved\(beforeUnrelatedAces, afterUnrelatedAces\)\) return;/)
  assert.match(cs, /if \(!add && restoreNullDaclIfEmpty && beforeUnrelatedAces\.Count == 0 && GetAclAceCount\(writeAcl\) == 0\)/)

  // 5) 8-byte "UFWL1BIN" magic header + validate-before-delete in Main + strict lowercase RFC 4122 UUIDs.
  assert.deepEqual(LAUNCHER_PAYLOAD_MAGIC, Buffer.from('UFWL1BIN', 'ascii'))
  const sampleSpec = {
    policy: {
      tier: 'restricted-token-acl-job',
      workspace: 'C:\\work',
      readOnly: true,
      privateRoots: ['C:\\state'],
      stateDirectory: fx.state,
      readPaths: ['C:\\runtime'],
    },
    program: 'C:\\Windows\\System32\\cmd.exe',
    commandLine: '"C:\\Windows\\System32\\cmd.exe" /c echo ok',
    cwd: 'C:\\work',
    systemRoot: 'C:\\Windows',
  }
  const encodedBuf = encodeLauncherPayloadBuffer(sampleSpec)
  assert.equal(encodedBuf.subarray(0, 8).toString('ascii'), 'UFWL1BIN')
  assert.equal(encodedBuf.readInt32LE(8), 1)
  assert.equal(encodeLauncherPayload(sampleSpec), encodedBuf.toString('base64'))

  const innerBin = writeLauncherPayloadFile({ stateDirectory: fx.state, content: encodedBuf, extension: 'bin' })
  assert.equal(isStagedInnerPayloadPath(innerBin), true)
  assert.match(path.basename(innerBin), /^payload-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.bin$/)
  for (const badName of ['payload-a.bin', 'p-123456789abc.bin', 'payload-11111111-2222-4333-8444-55555555555A.bin']) {
    assert.equal(isStagedInnerPayloadPath(path.join(fx.state, '.unitflow-launcher-cache', badName)), false)
  }
  for (const badOuter of ['outer-payload-a.json', 'outer-payload----.json', 'outer-payload-11111111-2222-4333-8444-55555555555A.json']) {
    const badPath = path.join(fx.state, '.unitflow-launcher-cache', badOuter)
    fs.writeFileSync(badPath, JSON.stringify({ __unitflowStagedPayload: 'v1', version: 1, spec: sampleSpec.policy, argv: ['cmd.exe'] }))
    assert.equal(isStagedOuterPayloadPath(badPath), false)
    assert.throws(() => readWindowsOuterPayload(badPath), /not in launcher cache/)
    const cliRes = spawnSync(process.execPath, [native('windows.mjs'), '--payload-file', badPath], { encoding: 'utf8' })
    assert.equal(cliRes.status, 125)
    assert.equal(fs.existsSync(badPath), true, `windows.mjs must never delete rejected ${badOuter}`)
  }

  assert.match(cs, /static readonly byte\[\] BinaryPayloadMagic = Encoding\.ASCII\.GetBytes\("UFWL1BIN"\);/)
  assert.match(cs, /\\Apayload-\[0-9a-f\]\{8\}-\[0-9a-f\]\{4\}-\[0-9a-f\]\{4\}-\[0-9a-f\]\{4\}-\[0-9a-f\]\{12\}\\\.bin\\z/)
  const consumeFn = cs.match(/static ParsedLauncherPayload ConsumeStagedBinaryPayload\(string payloadFile\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(consumeFn)
  const consumeBody = consumeFn[0]
  const idxPath = consumeBody.indexOf('IsStagedBinaryPayloadPath(payloadFile)')
  const idxParse = consumeBody.indexOf('ParseBinaryPayload(raw)')
  const idxDelete = consumeBody.indexOf('SetFileInformationByHandle(handle, FileDispositionInfo')
  assert.ok(idxPath > 0 && idxParse > idxPath && idxDelete > idxParse,
    'WindowsLauncher.cs ConsumeStagedBinaryPayload must validate path, UUID, magic, and full structure BEFORE handle-pinned FileDispositionInfo deletion')

  // 6) Constant < 1,800-char PowerShell fallback for 350+ char Chinese + apostrophe paths (zero embedded path literals, full payload validation before delete, scrubbed env).
  const psExe = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'
  const chineseApostrophePath =
    'C:\\Users\\' + "测试'O'Brien's路径\\".repeat(22) + '.unitflow-launcher-cache\\payload-11111111-2222-4333-8444-555555555555.json'
  const longSourcePath = 'C:\\Program Files\\' + "中文'O'Reilly's\\".repeat(20) + 'WindowsLauncher.cs'
  assert.ok(chineseApostrophePath.length >= 350, `fixture must be >= 350 chars, got ${chineseApostrophePath.length}`)
  assert.ok((chineseApostrophePath.match(/'/g) || []).length >= 22)

  const shortLaunch = buildPowerShellFallbackLaunch(psExe, 'C:\\s\\.unitflow-launcher-cache\\payload-11111111-2222-4333-8444-555555555555.json', 'C:\\WindowsLauncher.cs')
  const longLaunch = buildPowerShellFallbackLaunch(psExe, chineseApostrophePath, longSourcePath)
  const shortLen = windowsCommandLine(shortLaunch.argv).length
  const longLen = windowsCommandLine(longLaunch.argv).length
  assert.equal(longLen, shortLen, 'PowerShell fallback command length must be strictly constant')
  assert.ok(longLen < 1800, `PowerShell fallback must be < 1,800 chars, got ${longLen}`)
  assert.equal(longLaunch.env.UNITFLOW_WIN_PAYLOAD, chineseApostrophePath)
  assert.equal(longLaunch.env.UNITFLOW_WIN_CS, longSourcePath)

  const compatVec = buildPowerShellFallbackCommand(psExe, Buffer.from(chineseApostrophePath, 'utf8').toString('base64'), longSourcePath)
  assert.deepEqual(compatVec, longLaunch.argv)
  assert.deepEqual(compatVec.env, longLaunch.env)
  const decodedPs = Buffer.from(compatVec[7], 'base64').toString('utf16le')
  assert.match(decodedPs, /\$p=\$env:UNITFLOW_WIN_PAYLOAD;/)
  assert.match(decodedPs, /\$s=\$env:UNITFLOW_WIN_CS;/)
  assert.ok(!decodedPs.includes(chineseApostrophePath))
  assert.ok(!decodedPs.includes(longSourcePath))
  assert.ok(!decodedPs.includes('$f::Delete($p)'), 'PowerShell fallback must not delete by pathname; deletion is handle-pinned in ConsumeStagedJsonPayload')
  assert.ok(decodedPs.indexOf('Reparse') < decodedPs.indexOf('ConsumeStagedJsonPayload($p,$c.b)'))
  assert.ok(decodedPs.indexOf('__unitflowStagedPayload') < decodedPs.indexOf('ConsumeStagedJsonPayload($p,$c.b)'))

  let deliveredEnv = null
  const resolvedPs = resolveWindowsLauncherCommand({
    ...sampleSpec,
    sourcePath: longSourcePath,
    findCompiler: () => null,
    onEnv: e => { deliveredEnv = e },
  })
  assert.equal(windowsCommandLine(resolvedPs).length, longLen)
  assert.equal(deliveredEnv.UNITFLOW_WIN_CS, longSourcePath)
  assert.equal(isStagedInnerPayloadPath(deliveredEnv.UNITFLOW_WIN_PAYLOAD), true)

  const winSrc = fs.readFileSync(native('windows.mjs'), 'utf8')
  assert.match(winSrc, /delete childEnv\.UNITFLOW_WIN_PAYLOAD/)
  assert.match(winSrc, /delete childEnv\.UNITFLOW_WIN_CS/)
  assert.match(cs, /Environment\.SetEnvironmentVariable\("UNITFLOW_WIN_PAYLOAD", null\);/)
  assert.match(cs, /Environment\.SetEnvironmentVariable\("UNITFLOW_WIN_CS", null\);/)

  // Strict C# 5.0 syntax & balanced braces.
  assert.doesNotMatch(cs, /SetAccessControl/)
  assert.doesNotMatch(cs, /\$"/)
  assert.doesNotMatch(cs, /\?\./)
  assert.doesNotMatch(cs, /\bout var\b/)
  assert.equal((cs.match(/\{/g) || []).length, (cs.match(/\}/g) || []).length)
})

// =============================================================================
// [Pi R2 #10] AppSandboxHelper.swift sandbox_check + probe.mjs 0o555 root with
// writable descendant detection in read-only mode.
// =============================================================================
test('[Pi R2 #10] AppSandboxHelper.swift enforces sandbox_check + descendant checks and probe.mjs catches writable descendants under 0o555 root', linux, async t => {
  // 1) AppSandboxHelper.swift uses sandbox_check("file-write-data" & "file-write-create") + bounded descendant walk.
  const swift = fs.readFileSync(native('AppSandboxHelper.swift'), 'utf8')
  assert.match(swift, /@_silgen_name\("sandbox_check"\)/)
  assert.match(swift, /SANDBOX_FILTER_PATH \| SANDBOX_CHECK_NO_REPORT/)
  assert.match(swift, /for op in \["file-write-data", "file-write-create"\]/)
  assert.match(swift, /if rc == 0 \|\| rc != 1/)
  assert.match(swift, /access\(childPath, W_OK\) == 0 \|\| sandboxCheckPath\("file-write-data", childPath\) != 1/)
  assert.match(swift, /sandboxCheckPath\("file-write-create", subProbe\) != 1/)
  assert.match(swift, /visited < 512/)
  assert.equal((swift.match(/\{/g) || []).length, (swift.match(/\}/g) || []).length)

  // 2) 0o555 workspace root with a writable 0o644 file inside: disguised workspace-write MUST be rejected with exit 5
  //    without mutating the file, while genuine read-only passes cleanly!
  const fx = tempFixture(t, 'opencode-r3-ro-0555-')
  const roRootWithWritableFile = path.join(fx.base, 'ro-root-writable-file')
  fs.mkdirSync(roRootWithWritableFile)
  const writableNote = path.join(roRootWithWritableFile, 'notes.txt')
  fs.writeFileSync(writableNote, 'PRESERVE_ME', { mode: 0o644 })
  fx.chmod(roRootWithWritableFile, 0o555, 0o755)

  for (const controlInWorkspace of [true, false]) {
    await assert.rejects(
      () => probeConfinement(
        { ...fx.policy, workspace: roRootWithWritableFile, mode: 'read-only' },
        (challenge, argv) => sandboxLaunch('landlock-seccomp', { ...challenge, mode: 'workspace-write' }, argv),
        { controlInWorkspace },
      ),
      /canary exit 5 \(unexpected workspace write access\)/,
    )
    assert.equal(fs.readFileSync(writableNote, 'utf8'), 'PRESERVE_ME', 'probe write-open check must never modify existing file content')

    await probeConfinement(
      { ...fx.policy, workspace: roRootWithWritableFile, mode: 'read-only' },
      (challenge, argv) => sandboxLaunch('landlock-seccomp', challenge, argv),
      { controlInWorkspace },
    )
    assert.equal(fs.readFileSync(writableNote, 'utf8'), 'PRESERVE_ME')
  }

  // 3) 0o555 workspace root with an empty writable 0o755 subdirectory: disguised workspace-write MUST be rejected with exit 5
  //    and leave zero probe files inside sub/, while genuine read-only passes cleanly!
  const roRootWithWritableSub = path.join(fx.base, 'ro-root-writable-sub')
  const writableSub = path.join(roRootWithWritableSub, 'sub')
  fs.mkdirSync(writableSub, { recursive: true })
  fx.chmod(writableSub, 0o755, 0o755)
  fx.chmod(roRootWithWritableSub, 0o555, 0o755)

  await assert.rejects(
    () => probeConfinement(
      { ...fx.policy, workspace: roRootWithWritableSub, mode: 'read-only' },
      (challenge, argv) => sandboxLaunch('landlock-seccomp', { ...challenge, mode: 'workspace-write' }, argv),
      { controlInWorkspace: true },
    ),
    /canary exit 5 \(unexpected workspace write access\)/,
  )
  assert.deepEqual(fs.readdirSync(writableSub), [], 'probeConfinement must clean up probe child file inside writable subdirectory')

  await probeConfinement(
    { ...fx.policy, workspace: roRootWithWritableSub, mode: 'read-only' },
    (challenge, argv) => sandboxLaunch('landlock-seccomp', challenge, argv),
    { controlInWorkspace: true },
  )
  assert.deepEqual(fs.readdirSync(writableSub), [])
})
