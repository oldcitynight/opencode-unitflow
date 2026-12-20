// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import fs from 'node:fs'
import http from 'node:http'
import https from 'node:https'
import os from 'node:os'
import path from 'node:path'
import { once } from 'node:events'
import { performance } from 'node:perf_hooks'
import { execFileSync, spawn, spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import test from 'node:test'
import { acquireFileLease } from '../platform/lease.mjs'
import { platformFetch } from '../platform/network.mjs'
import { probeConfinement } from '../platform/probe.mjs'
import {
  buildBwrapArgs,
  detectLandlockAbi,
  landlockBypassesConfinement,
  resolveSandbox,
  sandboxLaunch,
  seatbeltProfile,
  uncoveredAbsentDirectories,
  windowsLaunchSpec,
} from '../platform/sandbox.mjs'
import { windowsCommandLine } from '../platform/terminal.mjs'
import {
  buildPowerShellFallbackCommand,
  encodeLauncherPayload,
  findDotNetCompiler,
  readWindowsOuterPayload,
  resolveWindowsLauncherCommand,
  stageWindowsOuterPayload,
} from '../platform/native/windows.mjs'
import {
  bookmarkFilename,
  resolveBookmarkPath,
  validateAppSandboxPolicy,
} from '../platform/native/app-sandbox.mjs'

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


const linux = { skip: process.platform !== 'linux' }
const pkgRoot = fileURLToPath(new URL('../', import.meta.url))
const native = name => fileURLToPath(new URL('../platform/native/' + name, import.meta.url))

function tempFixture(t) {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-astra-r1-')))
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
      credentialParents: [],
      locations: [],
      excluded: [],
    },
  }
}

function sleepSync(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
}

function runLivePostLaunchChild(vector, { cwd, readyMarker = 'READY', onReady }) {
  return new Promise((resolve, reject) => {
    const child = spawn(vector[0], vector.slice(1), { cwd, stdio: ['ignore', 'pipe', 'pipe'] })
    let stdout = ''
    let stderr = ''
    let triggered = false
    child.stdout.on('data', chunk => {
      stdout += chunk.toString('utf8')
      if (!triggered && stdout.includes(readyMarker)) {
        triggered = true
        try { onReady() } catch (err) { child.kill('SIGKILL'); reject(err) }
      }
    })
    child.stderr.on('data', chunk => { stderr += chunk.toString('utf8') })
    child.once('error', reject)
    child.once('close', status => resolve({ status, stdout, stderr, triggered }))
  })
}

// ---------------------------------------------------------------------------
// [P1 #8] Landlock blocks unmediated metadata mutations (chmod/fchmod/fchmodat/
// fchmodat2/utimensat) + preserves OpenCode setsid/setpgid denies; bwrap BPF
// files remain byte-for-byte identical to linux.py --export-bwrap-bpf.
// ---------------------------------------------------------------------------
test('[P1 #8] Landlock blocks metadata mutations and preserves setsid/setpgid while bwrap BPFs match exporter', linux, t => {
  const fx = tempFixture(t)
  const outsideFile = path.join(fx.base, 'outside-target')
  const insideFile = path.join(fx.workspace, 'inside-target')
  fs.writeFileSync(outsideFile, 'outside', { mode: 0o600 })
  fs.writeFileSync(insideFile, 'inside', { mode: 0o600 })
  const initialOutside = fs.statSync(outsideFile)

  for (const mode of ['read-only', 'workspace-write']) {
    const vector = sandboxLaunch('landlock-seccomp', { ...fx.policy, mode }, [
      process.execPath,
      '-e',
      [
        "const fs = require('node:fs')",
        'const [outside, inside] = process.argv.slice(1)',
        'function expectEperm(label, fn) {',
        '  let err',
        '  try { fn() } catch (e) { err = e }',
        "  if (!err || err.code !== 'EPERM') { console.error(label, err); process.exit(2) }",
        '}',
        "expectEperm('chmod outside', () => fs.chmodSync(outside, 0o644))",
        "expectEperm('utimes outside', () => fs.utimesSync(outside, 1, 1))",
        "expectEperm('chmod inside', () => fs.chmodSync(inside, 0o644))",
        "expectEperm('utimes inside', () => fs.utimesSync(inside, 1, 1))",
        'const fd = fs.openSync(inside, fs.constants.O_RDONLY)',
        'try {',
        "  expectEperm('fchmod inside', () => fs.fchmodSync(fd, 0o644))",
        "  expectEperm('futimes inside', () => fs.futimesSync(fd, 1, 1))",
        '} finally { fs.closeSync(fd) }',
      ].join('\n'),
      outsideFile,
      insideFile,
    ])
    const res = spawnSync(vector[0], vector.slice(1), { cwd: fx.workspace, encoding: 'utf8' })
    assert.equal(res.status, 0, `mode=${mode} stderr=${res.stderr}`)

    // Verify direct fchmodat2, setsid, and setpgid syscalls return EPERM under Landlock.
    const pyVector = sandboxLaunch('landlock-seccomp', { ...fx.policy, mode }, [
      '/usr/bin/python3',
      '-IS',
      '-c',
      [
        'import ctypes as C, errno, os, sys',
        'libc = C.CDLL(None, use_errno=True)',
        'sec = C.CDLL("libseccomp.so.2", use_errno=True)',
        'nr = sec.seccomp_syscall_resolve_name(b"fchmodat2")',
        'if nr >= 0:',
        '  r = libc.syscall(nr, -100, sys.argv[1].encode(), 0o644, 0)',
        '  err = C.get_errno()',
        '  assert r < 0 and err == errno.EPERM, ("fchmodat2", r, err)',
        'for name, fn in [("setsid", os.setsid), ("setpgid", lambda: os.setpgid(0, 0))]:',
        '  try:',
        '    fn()',
        '    raise AssertionError(name + " unexpectedly succeeded")',
        '  except PermissionError as exc:',
        '    assert exc.errno == errno.EPERM, (name, exc)',
      ].join('\n'),
      outsideFile,
    ])
    const pyRes = spawnSync(pyVector[0], pyVector.slice(1), { cwd: fx.workspace, encoding: 'utf8' })
    assert.equal(pyRes.status, 0, `syscalls mode=${mode} stderr=${pyRes.stderr}`)
  }

  const afterOutside = fs.statSync(outsideFile)
  assert.equal(afterOutside.mode & 0o777, 0o600)
  assert.equal(afterOutside.mtimeMs, initialOutside.mtimeMs)

  // Verify packaged bwrap BPF files still match linux.py --export-bwrap-bpf byte-for-byte.
  for (const [arch, file] of [['x86_64', 'bwrap-x64.bpf'], ['aarch64', 'bwrap-arm64.bpf']]) {
    const exported = spawnSync('/usr/bin/python3', ['-IS', native('linux.py'), '--export-bwrap-bpf', arch])
    assert.equal(exported.status, 0, exported.stderr.toString())
    assert.deepEqual(exported.stdout, fs.readFileSync(native(file)), file + ' must match exporter byte-for-byte')
  }

  // Live bwrap still permits workspace chmod cleanly.
  const bwrapCheck = spawnSync('/usr/bin/bwrap', ['--ro-bind', '/', '/', '--', '/bin/true'], { encoding: 'utf8' })
  if (bwrapCheck.status === 0) {
    const bwrapVec = sandboxLaunch('bwrap-seccomp', fx.policy, [
      process.execPath,
      '-e',
      "const fs=require('node:fs'); fs.chmodSync('inside-target', 0o640)",
    ])
    const res = spawnSync(bwrapVec[0], bwrapVec.slice(1), { cwd: fx.workspace, encoding: 'utf8' })
    assert.equal(res.status, 0, res.stderr)
    assert.equal(fs.statSync(insideFile).mode & 0o777, 0o640)
  }
})

// ---------------------------------------------------------------------------
// [P1 #8] Landlock ABI-aware enforcement ('none' when bypassed, 'partial' on
// ABI 1-5/null, 'full' on ABI >= 6) + minAbi floor + README accuracy.
// ---------------------------------------------------------------------------
test('[P1 #8] Landlock reports ABI-aware enforcement (none/partial/full), honors minAbi and matches README', linux, async t => {
  const fx = tempFixture(t)
  const kernelAbi = detectLandlockAbi()
  assert.ok(Number.isSafeInteger(kernelAbi) && kernelAbi >= 1, 'Expected detected Linux Landlock ABI')

  const onlyLandlock = tier => { if (tier !== 'landlock-seccomp') throw Error('bwrap unavailable') }
  for (const abi of [1, 2, 3, 4, 5, null]) {
    const resolved = await resolveSandbox(fx.policy, { probe: onlyLandlock, landlockAbi: abi })
    assert.equal(resolved.tier, 'landlock-seccomp')
    assert.equal(resolved.enforcement, 'partial', `ABI ${abi} must report partial`)
    assert.equal(resolved.landlockAbi, abi)
  }
  for (const abi of [6, 8]) {
    const resolved = await resolveSandbox(fx.policy, { probe: onlyLandlock, landlockAbi: abi })
    assert.equal(resolved.tier, 'landlock-seccomp')
    assert.equal(resolved.enforcement, 'full', `ABI ${abi} must report full`)
    assert.equal(resolved.landlockAbi, abi)
  }

  const bwrapResolved = await resolveSandbox(fx.policy, {
    probe(tier) { if (tier !== 'bwrap-seccomp') throw Error('skip') },
  })
  assert.equal(bwrapResolved.tier, 'bwrap-seccomp')
  assert.equal(bwrapResolved.enforcement, 'full')

  // Unconfined danger-full-access + !protect + empty roots skips Landlock & seccomp -> 'none'.
  const unconfinedPolicy = {
    platform: 'linux',
    mode: 'danger-full-access',
    protect: false,
    workspace: fx.workspace,
    probeRoot: fx.state,
    directories: [],
    declaredDirectories: [],
    absentDirectories: [],
    credentialParents: [],
    locations: [],
    excluded: [],
  }
  assert.equal(landlockBypassesConfinement(unconfinedPolicy), true)
  assert.equal(landlockBypassesConfinement({ ...unconfinedPolicy, protect: true }), false)
  assert.equal(landlockBypassesConfinement({ ...unconfinedPolicy, directories: [fx.state] }), false)
  assert.equal(landlockBypassesConfinement({ ...unconfinedPolicy, mode: 'workspace-write' }), false)

  for (const abi of [5, 6, 8]) {
    const resolved = await resolveSandbox(unconfinedPolicy, { probe: onlyLandlock, landlockAbi: abi })
    assert.equal(resolved.tier, 'landlock-seccomp')
    assert.equal(resolved.enforcement, 'none')
    assert.equal(resolved.enforcementFor({ ...unconfinedPolicy, mode: 'workspace-write' }), abi >= 6 ? 'full' : 'partial')
    assert.equal(resolved.enforcementFor(unconfinedPolicy), 'none')
  }

  // linux.py honors optional minAbi floor.
  const floorVec = ['/usr/bin/python3', '-IS', native('linux.py'), 'landlock',
    JSON.stringify({ workspace: fx.workspace, denied: [], storage: [], mode: 'read-only', minAbi: 999 }), '/bin/true']
  const floorRes = spawnSync(floorVec[0], floorVec.slice(1), { encoding: 'utf8' })
  assert.equal(floorRes.status, 125)
  assert.match(floorRes.stderr, /Landlock ABI 999 or later required/)

  const readme = fs.readFileSync(path.join(pkgRoot, 'README.md'), 'utf8')
  assert.match(readme, /Landlock \+ seccomp \(`full` on kernel ABI 6 or later[\s\S]*`partial` on ABI 1[–-]5/)
})

// ---------------------------------------------------------------------------
// [P1 #8 / R2-R3] Declared absent private directories enforced across all
// tiers, including live post-launch creation and late-appearing snapshot race.
// ---------------------------------------------------------------------------
test('[P1 #8] Declared absent private dirs are denied across tiers including live post-launch creation and bwrap snapshot race', linux, async t => {
  const fx = tempFixture(t)
  const absentNested = path.join(fx.workspace, 'later-nested')
  const absentOutside = path.join(fx.base, 'later-outside')
  const coveredAbsent = path.join(fx.state, 'future-child')

  // 1) uncoveredAbsentDirectories filters covered paths and preserves carved-out workspace paths.
  assert.deepEqual(
    uncoveredAbsentDirectories({
      platform: 'linux',
      protect: true,
      workspace: fx.workspace,
      directories: [fx.state],
      declaredDirectories: [fx.state, coveredAbsent, absentNested],
      absentDirectories: [coveredAbsent, absentNested],
    }),
    [absentNested],
  )
  assert.deepEqual(
    uncoveredAbsentDirectories({
      platform: 'linux',
      protect: true,
      workspace: '/vault/work',
      directories: ['/vault'],
      absentDirectories: ['/vault/other-future', '/vault/work/later'],
    }),
    ['/vault/work/later'],
  )

  // 2) Seatbelt denies both existing and absent declaredDirectories and protects intermediate ancestors.
  const macProfile = seatbeltProfile({
    platform: 'darwin',
    mode: 'workspace-write',
    protect: true,
    workspace: '/work',
    directories: ['/state'],
    declaredDirectories: ['/state', '/work/sub/later', '/outside/later'],
    absentDirectories: ['/work/sub/later', '/outside/later'],
    locations: [],
  })
  assert.match(macProfile, /\(deny file-read\* file-write\* \(subpath "\/work\/sub\/later"\)\)/)
  assert.match(macProfile, /\(deny file-read\* file-write\* \(subpath "\/outside\/later"\)\)/)
  assert.match(macProfile, /\(deny file-write-unlink \(literal "\/work\/sub"\)\)/)

  // 3) MXC includes absent declaredDirectories in privateRoots; Windows ACL tiers fail closed.
  const winPolicy = {
    platform: 'win32',
    mode: 'workspace-write',
    protect: true,
    workspace: 'C:\\work',
    probeRoot: 'C:\\state',
    directories: ['C:\\state'],
    declaredDirectories: ['C:\\state', 'C:\\work\\later'],
    absentDirectories: ['C:\\work\\later'],
    locations: [],
    excluded: [],
  }
  assert.ok(windowsLaunchSpec('mxc-processcontainer', winPolicy).privateRoots.includes('C:\\work\\later'))
  for (const aclTier of ['appcontainer-lpac-job', 'restricted-token-acl-job']) {
    assert.throws(() => windowsLaunchSpec(aclTier, winPolicy), { code: 'DIRECT_PRIVATE_PATH_ABSENT_ROOT_UNPROTECTABLE' })
    const coveredSpec = windowsLaunchSpec(aclTier, {
      ...winPolicy,
      declaredDirectories: ['C:\\state', 'C:\\state\\sub'],
      absentDirectories: ['C:\\state\\sub'],
    })
    assert.deepEqual(coveredSpec.absentDirectories, [])
  }

  // 4) Host backend receives absent declaredDirectories in privateRoots.
  let seenHostRoots = null
  const hostBackend = await resolveSandbox({
    ...fx.policy,
    declaredDirectories: [fx.state, absentOutside],
    absentDirectories: [absentOutside],
  }, {
    host: {
      confine(argv, req) {
        seenHostRoots = req.privateRoots
        return {
          enforcement: 'full',
          capabilities: { privatePaths: true, credentialFiles: true, credentialEnvironment: true, workspaceWrites: true, shell: true },
          argv: sandboxLaunch('landlock-seccomp', {
            platform: 'linux', mode: req.mode, workspace: req.workspaceRoot,
            directories: req.privateRoots.filter(p => fs.existsSync(p)),
            declaredDirectories: req.privateRoots,
            absentDirectories: req.privateRoots.filter(p => !fs.existsSync(p)),
            privateFiles: req.credentialFiles, readPaths: req.readPaths, excluded: req.credentialEnvironment, protect: true,
          }, argv),
        }
      },
    },
    probe() { assert.fail('host should succeed') },
  })
  t.after(() => hostBackend.close())
  assert.equal(hostBackend.tier, 'host')
  assert.ok(seenHostRoots.includes(absentOutside))

  // 5) Mount/inode tiers fail closed for absent nested private dir inside writable workspace.
  const nestedWritable = {
    ...fx.policy,
    mode: 'workspace-write',
    declaredDirectories: [fx.state, absentNested],
    absentDirectories: [absentNested],
  }
  assert.throws(() => buildBwrapArgs(nestedWritable, ['/bin/true']), { code: 'DIRECT_PRIVATE_PATH_ABSENT_ROOT_UNPROTECTABLE' })
  assert.throws(() => sandboxLaunch('landlock-seccomp', nestedWritable, ['/bin/true']), { code: 'DIRECT_PRIVATE_PATH_ABSENT_ROOT_UNPROTECTABLE' })
  assert.throws(
    () => buildBwrapArgs({ ...fx.policy, mode: 'danger-full-access', declaredDirectories: [fx.state, absentOutside], absentDirectories: [absentOutside] }, ['/bin/true']),
    { code: 'DIRECT_PRIVATE_PATH_ABSENT_ROOT_UNPROTECTABLE' },
  )
  const pyNested = spawnSync('/usr/bin/python3', ['-IS', native('linux.py'), 'landlock',
    JSON.stringify({ workspace: fx.workspace, denied: [fx.state], storage: [fx.state], absentDirectories: [absentNested], mode: 'workspace-write', protect: true }),
    '/bin/true'], { encoding: 'utf8' })
  assert.equal(pyNested.status, 125)
  assert.match(pyNested.stderr, /nested or overlapping private path/)

  // 6) Live post-launch creation test on Landlock (workspace-write & danger-full-access).
  for (const mode of ['workspace-write', 'danger-full-access']) {
    const liveAbsent = path.join(fx.base, 'live-landlock-' + mode)
    const liveSecret = path.join(liveAbsent, 'secret.txt')
    const vec = sandboxLaunch('landlock-seccomp', {
      ...fx.policy,
      mode,
      declaredDirectories: [fx.state, liveAbsent],
      absentDirectories: [liveAbsent],
    }, ['/bin/sh', '-c', 'echo READY; sleep 0.15; cat -- "$1" 2>&1; echo RC:$?', '_', liveSecret])
    const res = await runLivePostLaunchChild(vec, {
      cwd: fx.workspace,
      onReady() {
        fs.mkdirSync(liveAbsent)
        fs.writeFileSync(liveSecret, 'POST_LAUNCH_SECRET_' + mode)
      },
    })
    assert.equal(res.triggered, true)
    assert.ok(!res.stdout.includes('POST_LAUNCH_SECRET_' + mode))
    assert.match(res.stdout, /RC:[1-9]/)
  }

  // 7) Bubblewrap snapshot excludes late-appearing declared absent dirs right before readdirSync
  // AND masks newly present unlisted declaredDirectories.
  // Place outside snapshot targets outside /tmp (e.g. /var/tmp) so workspace-write --tmpfs /tmp
  // optimization does not bypass the emitSnapshot() race path being tested.
  const snapBase = fs.realpathSync(fs.mkdtempSync(path.join(fs.existsSync('/var/tmp') ? '/var/tmp' : os.tmpdir(), 'oc-r1-snap-')))
  t.after(() => __ufWinSafeRm(snapBase))
  const publicOutside = path.join(snapBase, 'public-outside.txt')
  const publicInside = path.join(fx.workspace, 'public-inside.txt')
  fs.writeFileSync(publicOutside, 'PUBLIC_OUTSIDE')
  fs.writeFileSync(publicInside, 'PUBLIC_INSIDE')

  const lateOutside = path.join(snapBase, 'late-private-outside')
  const lateNestedParent = path.join(snapBase, 'late-ancestor')
  const lateNestedTarget = path.join(lateNestedParent, 'deep-secret')
  const origReaddirSync = fs.readdirSync
  let createdDuringReaddir = false
  const readdirSpy = t.mock.method(fs, 'readdirSync', (dir, ...rest) => {
    if (!createdDuringReaddir && dir === snapBase) {
      createdDuringReaddir = true
      fs.mkdirSync(lateOutside, { recursive: true })
      fs.writeFileSync(path.join(lateOutside, 'secret.txt'), 'LATE_OUTSIDE_SECRET')
      fs.mkdirSync(lateNestedTarget, { recursive: true })
      fs.writeFileSync(path.join(lateNestedTarget, 'secret.txt'), 'LATE_NESTED_SECRET')
    }
    return origReaddirSync(dir, ...rest)
  })
  let wwArgs
  try {
    wwArgs = buildBwrapArgs({
      ...fx.policy,
      mode: 'workspace-write',
      directories: [fx.state],
      declaredDirectories: [fx.state, lateOutside, lateNestedTarget],
      absentDirectories: [lateOutside, lateNestedTarget],
    }, ['/bin/true'])
  } finally {
    readdirSpy.mock.restore()
  }
  assert.equal(createdDuringReaddir, true)
  const roBinds = wwArgs.flatMap((a, i) => a === '--ro-bind' ? [wwArgs[i + 1]] : [])
  assert.ok(roBinds.includes(publicOutside))
  assert.ok(!roBinds.includes(lateOutside))
  assert.ok(!roBinds.includes(lateNestedParent))

  const lateRoNested = path.join(fx.workspace, 'late-ro-nested')
  let createdRoNested = false
  const roSpy = t.mock.method(fs, 'readdirSync', (dir, ...rest) => {
    if (!createdRoNested && dir === fx.workspace) {
      createdRoNested = true
      fs.mkdirSync(lateRoNested, { recursive: true })
      fs.writeFileSync(path.join(lateRoNested, 'secret.txt'), 'LATE_RO_SECRET')
    }
    return origReaddirSync(dir, ...rest)
  })
  let roArgs
  try {
    roArgs = buildBwrapArgs({
      ...fx.policy,
      mode: 'read-only',
      directories: [fx.state],
      declaredDirectories: [fx.state, lateRoNested],
      absentDirectories: [lateRoNested],
    }, ['/bin/true'])
  } finally {
    roSpy.mock.restore()
  }
  assert.equal(createdRoNested, true)
  const roWsBinds = roArgs.flatMap((a, i) => a === '--ro-bind' ? [roArgs[i + 1]] : [])
  assert.ok(roWsBinds.includes(publicInside))
  assert.ok(!roWsBinds.includes(lateRoNested))

  const lateUnlisted = path.join(snapBase, 'late-unlisted-declared')
  fs.mkdirSync(lateUnlisted)
  const unlistedArgs = buildBwrapArgs({
    ...fx.policy,
    mode: 'workspace-write',
    directories: [fx.state],
    declaredDirectories: [fx.state, lateUnlisted],
    absentDirectories: [],
  }, ['/bin/true'])
  assert.ok(unlistedArgs.flatMap((a, i) => a === '--tmpfs' ? [unlistedArgs[i + 1]] : []).includes(lateUnlisted))
  assert.ok(unlistedArgs.flatMap((a, i) => a === '--remount-ro' ? [unlistedArgs[i + 1]] : []).includes(lateUnlisted))

  // Live bwrap post-launch test (read-only nested & workspace-write outside).
  const bwrapCheck = spawnSync('/usr/bin/bwrap', ['--ro-bind', '/', '/', '--', '/bin/true'], { encoding: 'utf8' })
  if (bwrapCheck.status === 0) {
    const roAbsentNested = path.join(fx.workspace, 'ro-later-nested')
    const roSecret = path.join(roAbsentNested, 'secret.txt')
    const roVec = sandboxLaunch('bwrap-seccomp', {
      ...fx.policy,
      mode: 'read-only',
      declaredDirectories: [fx.state, roAbsentNested],
      absentDirectories: [roAbsentNested],
    }, ['/bin/sh', '-c', 'echo READY; sleep 0.15; cat public-inside.txt; echo ""; cat -- "$1" 2>&1; echo RC:$?', '_', roSecret])
    const roRes = await runLivePostLaunchChild(roVec, {
      cwd: fx.workspace,
      onReady() {
        fs.mkdirSync(roAbsentNested)
        fs.writeFileSync(roSecret, 'RO_NESTED_POST_LAUNCH_SECRET')
      },
    })
    assert.equal(roRes.triggered, true)
    assert.ok(roRes.stdout.includes('PUBLIC_INSIDE'))
    assert.ok(!roRes.stdout.includes('RO_NESTED_POST_LAUNCH_SECRET'))
    assert.match(roRes.stdout, /RC:[1-9]/)

    const wwAbsentOutside = path.join(fx.base, 'ww-later-outside')
    const wwSecret = path.join(wwAbsentOutside, 'secret.txt')
    const wwVec = sandboxLaunch('bwrap-seccomp', {
      ...fx.policy,
      mode: 'workspace-write',
      declaredDirectories: [fx.state, wwAbsentOutside],
      absentDirectories: [wwAbsentOutside],
    }, ['/bin/sh', '-c', 'echo READY; sleep 0.15; cat -- "$1" 2>&1; echo RC:$?', '_', wwSecret])
    const wwRes = await runLivePostLaunchChild(wwVec, {
      cwd: fx.workspace,
      onReady() {
        fs.mkdirSync(wwAbsentOutside)
        fs.writeFileSync(wwSecret, 'WW_OUTSIDE_POST_LAUNCH_SECRET')
      },
    })
    assert.equal(wwRes.triggered, true)
    assert.ok(!wwRes.stdout.includes('WW_OUTSIDE_POST_LAUNCH_SECRET'))
    assert.match(wwRes.stdout, /RC:[1-9]/)
  }
})

// ---------------------------------------------------------------------------
// [P2 #14] Lease wx fallback incomplete-sentinel recovery, dual-writer race,
// Dekker reaper cross-check, slow-publisher abort, full-stat re-check & token verification.
// ---------------------------------------------------------------------------
test('[P2 #14] Lease fsyncs before linkSync, recovers incomplete sentinels, defeats wx races and checks pinned tokens', t => {
  const fx = tempFixture(t)

  // 1) fsyncSync runs before linkSync on hard-link volumes.
  const events = []
  const origFsync = fs.fsyncSync
  const origLink = fs.linkSync
  const fsyncSpy = t.mock.method(fs, 'fsyncSync', fd => { events.push('fsync'); return origFsync(fd) })
  const linkSpy = t.mock.method(fs, 'linkSync', (src, dst) => { events.push('link'); return origLink(src, dst) })
  const l1 = acquireFileLease(path.join(fx.state, 'hardlink.lock'), { nativeLock: false })
  try {
    assert.ok(events.indexOf('fsync') >= 0 && events.indexOf('link') > events.indexOf('fsync'))
  } finally {
    l1.release()
    fsyncSpy.mock.restore()
    linkSpy.mock.restore()
  }

  // Simulate volume without hard links for all wx fallback checks below.
  const noHardLink = t.mock.method(fs, 'linkSync', () => {
    throw Object.assign(Error('hard links unsupported'), { code: 'ENOTSUP' })
  })
  t.after(() => noHardLink.mock.restore())

  // 2) Incomplete sentinel recovery under flock & wx after incompleteGraceMs.
  const leaseFile = path.join(fx.state, 'nohardlink.lock')
  const sentinel = leaseFile + '.owner'
  for (const payload of ['', '{"host":"crashed","pid":123']) {
    fs.writeFileSync(sentinel, payload, { mode: 0o600 })
    assert.throws(
      () => acquireFileLease(leaseFile, { nativeLock: false, incompleteGraceMs: 60000 }),
      { code: 'DIRECT_EXECUTION_LEASE_HELD' },
    )
    if (process.platform === 'linux') {
      const kLease = acquireFileLease(leaseFile, { nativeLock: true, incompleteGraceMs: 60000 })
      try {
        assert.equal(kLease.backend, 'flock')
        assert.equal(JSON.parse(fs.readFileSync(sentinel, 'utf8')).pid, process.pid)
      } finally { kLease.release() }
    }
    fs.writeFileSync(sentinel, payload, { mode: 0o600 })
    fs.utimesSync(sentinel, 1, 1)
    const wLease = acquireFileLease(leaseFile, { nativeLock: false, incompleteGraceMs: 5000 })
    try {
      assert.equal(wLease.backend, 'wx')
      assert.equal(JSON.parse(fs.readFileSync(sentinel, 'utf8')).pid, process.pid)
    } finally { wLease.release() }
  }
  for (const bad of ['{}', 'null', '{"token":"not-a-uuid","pid":1,"host":"x"}']) {
    fs.writeFileSync(sentinel, bad, { mode: 0o600 })
    assert.throws(() => acquireFileLease(leaseFile, { nativeLock: false }), { code: 'LOCK_OWNERSHIP_CHANGED' })
  }
  fs.rmSync(sentinel, { force: true })

  // 3) Dual-writer wx race: Writer A paused before write; Writer B reclaims & publishes.
  {
    const raceFile = path.join(fx.state, 'dual-writer.lock')
    const raceSentinel = raceFile + '.owner'
    const origWriteFileSync = fs.writeFileSync
    let intercepted = false
    let leaseB = null
    let tokenB = null
    const writeSpy = t.mock.method(fs, 'writeFileSync', (target, data, ...rest) => {
      if (!intercepted && typeof target === 'number') {
        const fdStat = fs.fstatSync(target, { bigint: true })
        const liveStat = fs.lstatSync(raceSentinel, { throwIfNoEntry: false, bigint: true })
        if (liveStat && fdStat.dev === liveStat.dev && fdStat.ino === liveStat.ino) {
          intercepted = true
          fs.utimesSync(raceSentinel, 1, 1)
          leaseB = acquireFileLease(raceFile, { nativeLock: false, incompleteGraceMs: 1000 })
          tokenB = JSON.parse(fs.readFileSync(raceSentinel, 'utf8')).token
        }
      }
      return origWriteFileSync(target, data, ...rest)
    })
    try {
      assert.throws(() => acquireFileLease(raceFile, { nativeLock: false, incompleteGraceMs: 1000 }), { code: 'DIRECT_EXECUTION_LEASE_HELD' })
      assert.equal(intercepted, true)
      assert.equal(JSON.parse(fs.readFileSync(raceSentinel, 'utf8')).token, tokenB)
      leaseB.check()
    } finally {
      writeSpy.mock.restore()
      leaseB?.release()
    }
  }

  // 4) In-place same-inode JSON token tamper rejected by check() and release().
  {
    const tamperFile = path.join(fx.state, 'tamper.lock')
    const tamperSentinel = tamperFile + '.owner'
    const lease = acquireFileLease(tamperFile, { nativeLock: false })
    const origStat = fs.lstatSync(tamperSentinel, { bigint: true })
    const origOwner = JSON.parse(fs.readFileSync(tamperSentinel, 'utf8'))
    const hijackedToken = '00000000-0000-4000-8000-000000000099'
    const fd = fs.openSync(tamperSentinel, 'r+')
    try { fs.ftruncateSync(fd, 0); fs.writeFileSync(fd, JSON.stringify({ ...origOwner, token: hijackedToken })) }
    finally { fs.closeSync(fd) }
    const afterStat = fs.lstatSync(tamperSentinel, { bigint: true })
    assert.equal(afterStat.dev, origStat.dev)
    assert.equal(afterStat.ino, origStat.ino)
    assert.throws(() => lease.check(), { code: 'LOCK_OWNERSHIP_CHANGED' })
    assert.throws(() => lease.release(), { code: 'LOCK_OWNERSHIP_CHANGED' })
    assert.equal(JSON.parse(fs.readFileSync(tamperSentinel, 'utf8')).token, hijackedToken)
    fs.rmSync(tamperSentinel, { force: true })
  }

  // 5) Dekker barrier: Owner A fails closed if Reaper B already published .reap-incomplete-<dev>-<ino>.
  {
    const dekkerFile = path.join(fx.state, 'dekker.lock')
    const dekkerSentinel = dekkerFile + '.owner'
    const origWriteFileSync = fs.writeFileSync
    let reaperPath = null
    let intercepted = false
    const writeSpy = t.mock.method(fs, 'writeFileSync', (target, data, ...rest) => {
      if (!intercepted && typeof target === 'number') {
        const fdStat = fs.fstatSync(target, { bigint: true })
        const liveStat = fs.lstatSync(dekkerSentinel, { throwIfNoEntry: false, bigint: true })
        if (liveStat && fdStat.dev === liveStat.dev && fdStat.ino === liveStat.ino) {
          intercepted = true
          fs.utimesSync(dekkerSentinel, 1, 1)
          reaperPath = dekkerSentinel + '.reap-incomplete-' + liveStat.dev + '-' + liveStat.ino
          origWriteFileSync(reaperPath, JSON.stringify({
            host: os.hostname(), pid: process.pid, token: '00000000-0000-4000-8000-0000000000b1',
            acquiredAt: Date.now(), backend: 'wx',
          }), { mode: 0o600, flag: 'wx' })
        }
      }
      return origWriteFileSync(target, data, ...rest)
    })
    try {
      assert.throws(() => acquireFileLease(dekkerFile, { nativeLock: false, incompleteGraceMs: 5000 }), { code: 'DIRECT_EXECUTION_LEASE_HELD' })
      assert.equal(intercepted, true)
      assert.ok(reaperPath && fs.existsSync(reaperPath))
    } finally {
      writeSpy.mock.restore()
    }
    // Reaper finishes and releases its reaper lock without unlinking dekkerSentinel:
    // the aborted sentinel must recover automatically on the next acquisition without manual unlink.
    fs.unlinkSync(reaperPath)
    const recoveredLease = acquireFileLease(dekkerFile, { nativeLock: false, incompleteGraceMs: 5000 })
    try {
      recoveredLease.check()
    } finally {
      recoveredLease.release()
    }
  }

  // 6) Slow publisher exceeding incompleteGraceMs / 2 aborts, retracts cleanly, and succeeds on fast retry.
  {
    const slowFile = path.join(fx.state, 'slow.lock')
    const slowSentinel = slowFile + '.owner'
    const origWriteFileSync = fs.writeFileSync
    const realNow = performance.now.bind(performance)
    let clockOffset = 0
    const clockSpy = t.mock.method(performance, 'now', () => realNow() + clockOffset)
    let writes = 0
    const writeSpy = t.mock.method(fs, 'writeFileSync', (target, data, ...rest) => {
      if (typeof target === 'number') {
        const fdStat = fs.fstatSync(target, { bigint: true })
        const liveStat = fs.lstatSync(slowSentinel, { throwIfNoEntry: false, bigint: true })
        if (liveStat && fdStat.dev === liveStat.dev && fdStat.ino === liveStat.ino) {
          writes++
          if (writes === 1) clockOffset += 6000
        }
      }
      return origWriteFileSync(target, data, ...rest)
    })
    let lease = null
    try {
      lease = acquireFileLease(slowFile, { nativeLock: false, incompleteGraceMs: 5000 })
      lease.check()
      assert.equal(writes, 2)
      assert.deepEqual(fs.readdirSync(fx.state).filter(n => n.includes('.reap-incomplete-')), [])
    } finally {
      writeSpy.mock.restore()
      clockSpy.mock.restore()
      lease?.release()
    }
  }

  // 7) Reaper full-stat re-check refuses unlink when aged sentinel mutates in-place during reap.
  {
    const recheckFile = path.join(fx.state, 'recheck.lock')
    const recheckSentinel = recheckFile + '.owner'
    fs.writeFileSync(recheckSentinel, '', { mode: 0o600 })
    fs.utimesSync(recheckSentinel, 1, 1)
    const origOpenSync = fs.openSync
    let mutated = false
    const openSpy = t.mock.method(fs, 'openSync', (target, ...rest) => {
      const fd = origOpenSync(target, ...rest)
      if (!mutated && typeof target === 'string' && target.includes('.reap-incomplete-')) {
        mutated = true
        const sfd = origOpenSync(recheckSentinel, fs.constants.O_RDWR)
        try { fs.writeFileSync(sfd, '{"host":"still-writing"') }
        finally { fs.closeSync(sfd) }
      }
      return fd
    })
    try {
      assert.throws(() => acquireFileLease(recheckFile, { nativeLock: false, incompleteGraceMs: 5000 }), { code: 'DIRECT_EXECUTION_LEASE_HELD' })
      assert.equal(mutated, true)
      assert.equal(fs.readFileSync(recheckSentinel, 'utf8'), '{"host":"still-writing"')
    } finally {
      openSpy.mock.restore()
      fs.rmSync(recheckSentinel, { force: true })
    }
  }
})

// ---------------------------------------------------------------------------
// [P2 #27] macOS Seatbelt danger-full-access emits (allow file-write*) while
// preserving denies, and probeConfinement positively checks outside writes.
// ---------------------------------------------------------------------------
test('[P2 #27] Seatbelt danger-full-access grants full writes with protected denies and probe rejects disguised workspace-write', linux, async t => {
  const fx = tempFixture(t)
  const macBase = {
    platform: 'darwin',
    workspace: '/vault/work',
    directories: ['/vault', '/vault/work/nested-secret'],
    privateFiles: ['/keys/token'],
    locations: [],
    protect: true,
  }
  const ww = seatbeltProfile({ ...macBase, mode: 'workspace-write' })
  const dfa = seatbeltProfile({ ...macBase, mode: 'danger-full-access' })
  const ro = seatbeltProfile({ ...macBase, mode: 'read-only' })

  assert.notEqual(dfa, ww)
  assert.ok(!ww.split('\n').includes('(allow file-write*)'))
  assert.ok(!ro.split('\n').includes('(allow file-write*)'))
  const dfaLines = dfa.split('\n')
  const allowIdx = dfaLines.indexOf('(allow file-write*)')
  assert.ok(allowIdx >= 0)
  assert.ok(dfaLines.indexOf('(deny file-read* file-write* (subpath "/vault"))') > allowIdx)
  assert.ok(dfaLines.indexOf('(deny file-read* file-write* (subpath "/vault/work/nested-secret"))') > allowIdx)
  assert.ok(dfaLines.indexOf('(deny file-read* file-write* (subpath "/keys/token"))') > allowIdx)

  const dfaPolicy = { ...fx.policy, mode: 'danger-full-access' }
  await assert.rejects(
    probeConfinement(dfaPolicy, (challenge, argv) =>
      sandboxLaunch('landlock-seccomp', { ...challenge, mode: 'workspace-write' }, argv)),
    /canary exit 10 \(outside write denied in danger-full-access\)/,
  )
  await probeConfinement(dfaPolicy, (challenge, argv) =>
    sandboxLaunch('landlock-seccomp', challenge, argv))
})

// ---------------------------------------------------------------------------
// [P2 #28, #29, #30] Windows Low Integrity MIC label, per-user shared ref-counted
// grants, non-destructive DACL cleanup, cached .exe / Bypass -EncodedCommand
// fallback, and outer + inner --payload-file framing (< 4096 chars for 32KB+).
// ---------------------------------------------------------------------------
test('[P2 #28-#30] Windows launcher uses Low Integrity MIC, per-user shared state, non-destructive DACL removal and payload-file framing', t => {
  const fx = tempFixture(t)
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // Low Integrity MIC label P/Invokes and ref-counted per-user SharedGrantsDirectory.
  assert.match(cs, /const uint LABEL_SECURITY_INFORMATION = 0x10;/)
  assert.match(cs, /GetNamedSecurityInfoW/)
  assert.match(cs, /SetNamedSecurityInfoW/)
  assert.match(cs, /AddMandatoryAce/)
  assert.match(cs, /new SecurityIdentifier\("S-1-16-4096"\)/)
  assert.match(cs, /bool setLabel = !app && !readOnly;/)
  assert.match(cs, /if \(setLabel\) SetLowIntegrityLabel\(workspace, sharedState\.FileId\);/)
  assert.match(cs, /static string SharedGrantsDirectory\(string workspacePath, bool needsIntegrityLabelLock\)/)
  assert.match(cs, /Serialized\("Path-" \+ pathHash, delegate/)
  assert.match(cs, /Process\.GetProcessById\(holder\.Pid\)/)
  assert.match(cs, /proc\.StartTime\.ToUniversalTime\(\)\.Ticks == holder\.StartTimeUtc/)
  assert.match(cs, /SetEntriesInAclW/)
  assert.match(cs, /DeleteExplicitSidAces/)
  assert.match(cs, /Failed to remove invocation-specific sandbox ACE on/)
  assert.doesNotMatch(cs, /static void RestoreDacl\(/)
  assert.doesNotMatch(cs, /SetSecurityDescriptorSddlForm/)
  assert.doesNotMatch(cs, /\$"/)
  assert.doesNotMatch(cs, /\?\./)
  assert.doesNotMatch(cs, /\bout var\b/)
  assert.equal((cs.match(/\{/g) || []).length, (cs.match(/\}/g) || []).length)

  // windows.mjs avoids -File windows.ps1, caches native .exe, and falls back to Bypass -EncodedCommand.
  const winCode = fs.readFileSync(native('windows.mjs'), 'utf8').replace(/^\s*\/\/.*$/gm, '')
  assert.doesNotMatch(winCode, /['"]-File['"]/)
  assert.doesNotMatch(winCode, /windows\.ps1/)
  assert.equal(findDotNetCompiler('C:\\Windows', p => p.includes('Framework64')), 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe')
  assert.equal(findDotNetCompiler('C:\\Windows', p => p.includes('\\Framework\\')), 'C:\\Windows\\Microsoft.NET\\Framework\\v4.0.30319\\csc.exe')
  assert.equal(findDotNetCompiler('C:\\Windows', () => false), null)

  // Outer + inner --payload-file framing for 32,433-char workload.
  const hugeArg = 'W'.repeat(32433)
  const argv = ['cmd.exe', '/d', '/c', 'echo', hugeArg]
  const winPolicyBase = {
    platform: 'win32',
    mode: 'workspace-write',
    protect: true,
    workspace: 'C:\\work',
    probeRoot: fx.state,
    directories: ['C:\\state'],
    declaredDirectories: ['C:\\state'],
    absentDirectories: [],
    locations: ['C:\\keys\\cred'],
    privateFiles: ['C:\\keys\\cred'],
    readPaths: ['C:\\runtime'],
    excluded: ['SECRET_TOKEN'],
  }

  let compiles = 0
  const compileStub = (_c, _s, out) => { compiles++; fs.writeFileSync(out, 'MZ-stub') }
  for (const tier of ['appcontainer-lpac-job', 'restricted-token-acl-job']) {
    const outerVec = sandboxLaunch(tier, winPolicyBase, argv)
    assert.equal(outerVec.length, 4)
    assert.equal(outerVec[2], '--payload-file')
    assert.ok(windowsCommandLine(outerVec).length < 2048)

    const loaded = readWindowsOuterPayload(outerVec[3])
    assert.deepEqual(loaded.policy, windowsLaunchSpec(tier, winPolicyBase))
    assert.equal(loaded.argv[4].length, 32433)

    const hugeInnerCmd = windowsCommandLine(['C:\\Windows\\System32\\cmd.exe', ...argv.slice(1)])
    let innerPayload = null
    const exeVec = resolveWindowsLauncherCommand({
      policy: loaded.policy,
      program: 'C:\\Windows\\System32\\cmd.exe',
      commandLine: hugeInnerCmd,
      cwd: 'C:\\work',
      systemRoot: 'C:\\Windows',
      findCompiler: () => 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe',
      compile: compileStub,
      onPayloadFile: f => { innerPayload = f },
    })
    assert.equal(exeVec[1], '--payload-file')
    assert.ok(windowsCommandLine(exeVec).length < 2048)
    assert.equal(
      fs.readFileSync(innerPayload).toString('base64'),
      encodeLauncherPayload({ policy: loaded.policy, program: 'C:\\Windows\\System32\\cmd.exe', commandLine: hugeInnerCmd, cwd: 'C:\\work' }),
    )

    const psSmall = resolveWindowsLauncherCommand({
      policy: loaded.policy, program: 'C:\\Windows\\System32\\cmd.exe',
      commandLine: '"C:\\Windows\\System32\\cmd.exe" /d /c echo ok', cwd: 'C:\\work', systemRoot: 'C:\\Windows', findCompiler: () => null,
    })
    const psHuge = resolveWindowsLauncherCommand({
      policy: loaded.policy, program: 'C:\\Windows\\System32\\cmd.exe',
      commandLine: hugeInnerCmd, cwd: 'C:\\work', systemRoot: 'C:\\Windows', findCompiler: () => null,
    })
    assert.deepEqual(psHuge.slice(1, 7), ['-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand'])
    assert.ok(windowsCommandLine(psHuge).length < 2048)
    assert.equal(windowsCommandLine(psHuge).length, windowsCommandLine(psSmall).length)
  }
  assert.equal(compiles, 1, 'Cached .exe must be compiled only once')
  assert.throws(() => buildPowerShellFallbackCommand('powershell.exe', "'; whoami #"), /Invalid base64/)

  // Live CLI windows.mjs --payload-file cleans up payload file and rejects symlinks without deleting target.
  const stagedSpec = { ...windowsLaunchSpec('restricted-token-acl-job', winPolicyBase), absentDirectories: ['C:\\work\\absent'] }
  const stagedFile = stageWindowsOuterPayload(stagedSpec, argv)
  const cliPayload = spawnSync(process.execPath, [native('windows.mjs'), '--payload-file', stagedFile], { encoding: 'utf8' })
  assert.equal(cliPayload.status, 125)
  assert.match(cliPayload.stderr, /cannot protect absent declared private directories/)
  assert.equal(fs.existsSync(stagedFile), false)

  if (process.platform !== 'win32') {
    const realTarget = path.join(fx.state, 'target.json')
    const linkFile = path.join(fx.state, 'link.outer.json')
    fs.writeFileSync(realTarget, JSON.stringify({ version: 1, spec: stagedSpec, argv }), { mode: 0o600 })
    fs.symlinkSync(realTarget, linkFile)
    const cliSymlink = spawnSync(process.execPath, [native('windows.mjs'), '--payload-file', linkFile], { encoding: 'utf8' })
    assert.equal(cliSymlink.status, 125)
    assert.equal(fs.existsSync(realTarget), true)
    assert.equal(fs.lstatSync(linkFile).isSymbolicLink(), true)
  }
  assert.throws(
    () => sandboxLaunch('restricted-token-acl-job', { ...winPolicyBase, probeRoot: undefined }, argv),
    /requires private storage outside the workspace/,
  )

  const ps1 = fs.readFileSync(native('windows.ps1'), 'utf8')
  assert.match(ps1, /\[string\]\$PayloadFile/)
  assert.match(ps1, /ConstrainedLanguageMode/)
})

// ---------------------------------------------------------------------------
// [P2 #31] macOS App Sandbox read-only.bookmark, controlInWorkspace probe on
// genuinely read-only workspaces, and case-sensitive APFS readPath containment.
// ---------------------------------------------------------------------------
test('[P2 #31] App Sandbox supports read-only.bookmark, read-only controlInWorkspace probe and case-sensitive APFS containment', linux, async t => {
  const fx = tempFixture(t)
  assert.equal(bookmarkFilename('read-only'), 'read-only.bookmark')
  assert.equal(bookmarkFilename('workspace-write'), 'workspace-write.bookmark')
  assert.throws(() => bookmarkFilename('danger-full-access'), /read-only and workspace-write only/)

  assert.equal(
    resolveBookmarkPath({ workspace: fx.workspace, stateDirectory: fx.state, mode: 'read-only' }),
    path.join(fx.state, '.unitflow-bookmarks', 'read-only.bookmark'),
  )
  assert.equal(
    resolveBookmarkPath({ workspace: fx.workspace, stateDirectory: fx.state, mode: 'workspace-write' }),
    path.join(fx.state, '.unitflow-bookmarks', 'workspace-write.bookmark'),
  )

  // Case-sensitive APFS sibling check: CaseWork vs casework.
  const capDir = path.join(fx.base, 'CaseWork')
  const lowDir = path.join(fx.base, 'casework')
  fs.mkdirSync(capDir)
  fs.mkdirSync(lowDir)
  const insideSrc = path.join(capDir, 'src')
  fs.mkdirSync(insideSrc)
  const siblingSecret = path.join(lowDir, 'secret.txt')
  fs.writeFileSync(siblingSecret, 'EXTERNAL_SIBLING_SECRET')
  const escapeLink = path.join(capDir, 'escape')
  fs.symlinkSync(lowDir, escapeLink)

  for (const badReadPath of [lowDir, siblingSecret, path.join(lowDir, 'missing'), escapeLink, path.join(escapeLink, 'secret.txt')]) {
    assert.throws(
      () => validateAppSandboxPolicy({ workspace: capDir, mode: 'read-only', privateRoots: [fx.state], readPaths: [badReadPath] }),
      /cannot grant external readPath outside workspace/,
    )
  }
  assert.doesNotThrow(() => validateAppSandboxPolicy({
    workspace: capDir, mode: 'read-only', privateRoots: [fx.state, lowDir], readPaths: [insideSrc],
  }))
  assert.throws(
    () => validateAppSandboxPolicy({ workspace: capDir, mode: 'workspace-write', privateFiles: [path.join(capDir, '.env')] }),
    /cannot exclude private file inside workspace/,
  )

  // sandboxLaunch('app-sandbox-helper', ...) forwards readPaths, locations, privateFiles.
  const launched = sandboxLaunch('app-sandbox-helper', {
    platform: 'darwin', mode: 'read-only', protect: true, workspace: capDir, probeRoot: fx.state,
    directories: [fx.state], locations: [path.join(fx.base, 'cred')], privateFiles: [path.join(fx.base, 'cred')],
    readPaths: [insideSrc], excluded: ['SECRET'],
  }, ['/usr/bin/true'])
  const spec = JSON.parse(launched[2])
  assert.deepEqual(spec.readPaths, [insideSrc])
  assert.deepEqual(spec.locations, [path.join(fx.base, 'cred')])
  assert.deepEqual(spec.privateFiles, [path.join(fx.base, 'cred')])

  // CLI app-sandbox.mjs checks read-only.bookmark and rejects case-variant external readPath.
  const roCli = spawnSync(process.execPath, [
    native('app-sandbox.mjs'),
    JSON.stringify({ workspace: capDir, stateDirectory: fx.state, mode: 'read-only', privateRoots: [], excluded: [] }),
    '/usr/bin/true',
  ], { encoding: 'utf8' })
  assert.equal(roCli.status, 125)
  assert.match(roCli.stderr, /read-only\.bookmark/)

  const badCli = spawnSync(process.execPath, [
    native('app-sandbox.mjs'),
    JSON.stringify({ workspace: capDir, stateDirectory: fx.state, mode: 'read-only', privateRoots: [], readPaths: [lowDir], excluded: [] }),
    '/usr/bin/true',
  ], { encoding: 'utf8' })
  assert.equal(badCli.status, 125)
  assert.match(badCli.stderr, /cannot grant external readPath outside workspace/)

  // Verify AppSandboxHelper.swift & README.md invariants.
  const swift = fs.readFileSync(native('AppSandboxHelper.swift'), 'utf8')
  assert.doesNotMatch(swift, /let workspacePath = workspace\.path\.lowercased\(\)/)
  assert.match(swift, /func exactContains\(_ root: String, _ target: String\) -> Bool/)
  assert.match(swift, /a\.st_dev == b\.st_dev && a\.st_ino == b\.st_ino/)
  assert.match(swift, /if policy\.mode == "read-only"[\s\S]*access\(granted\.path, W_OK\) == 0[\s\S]*\.securityScopeAllowOnlyReadAccess/)
  assert.match(swift, /access\(canonicalGrant\.path, R_OK\) != 0/)

  const readme = fs.readFileSync(path.join(pkgRoot, 'README.md'), 'utf8')
  assert.match(readme, /\.unitflow-bookmarks\/read-only\.bookmark[\s\S]*\.securityScopeAllowOnlyReadAccess/)
  assert.match(readme, /\.unitflow-bookmarks\/workspace-write\.bookmark/)
  assert.match(readme, /danger-full-access.*rejected/)

  // Live probeConfinement with controlInWorkspace: true on empty & populated genuinely read-only (0o555) workspaces.
  const emptyRo = path.join(fx.base, 'ro-empty')
  fs.mkdirSync(emptyRo)
  fx.chmod(emptyRo, 0o555, 0o755)
  await probeConfinement(
    { ...fx.policy, workspace: emptyRo, mode: 'read-only' },
    (challenge, argv) => {
      assert.deepEqual(challenge.readPaths, [])
      return sandboxLaunch('landlock-seccomp', challenge, argv)
    },
    { controlInWorkspace: true },
  )
  assert.deepEqual(fs.readdirSync(emptyRo), [])

  const popRo = path.join(fx.base, 'ro-pop')
  fs.mkdirSync(popRo)
  const dotEnv = path.join(popRo, '.env')
  const zPublic = path.join(popRo, 'z-public.txt')
  fs.writeFileSync(dotEnv, 'SECRET=1', { mode: 0o444 })
  fs.writeFileSync(zPublic, 'PUBLIC', { mode: 0o444 })
  fx.chmod(dotEnv, 0o444, 0o644)
  fx.chmod(zPublic, 0o444, 0o644)
  fx.chmod(popRo, 0o555, 0o755)

  let selectedControl = null
  await probeConfinement(
    { ...fx.policy, workspace: popRo, mode: 'read-only', locations: [dotEnv], privateFiles: [dotEnv] },
    (challenge, argv) => {
      selectedControl = argv[argv.length - 3]
      return sandboxLaunch('landlock-seccomp', {
        ...challenge,
        locations: challenge.locations.filter(p => p !== dotEnv),
        privateFiles: challenge.privateFiles.filter(p => p !== dotEnv),
      }, argv)
    },
    { controlInWorkspace: true },
  )
  assert.equal(selectedControl, zPublic)

  // Broken read-only sandbox that denies reading workspace fails with exit 9; writable fails with exit 5.
  const otherDir = path.join(fx.base, 'unrelated')
  fs.mkdirSync(otherDir)
  await assert.rejects(
    probeConfinement(
      { ...fx.policy, workspace: emptyRo, mode: 'read-only' },
      (challenge, argv) => sandboxLaunch('landlock-seccomp', { ...challenge, workspace: otherDir }, argv),
      { controlInWorkspace: true },
    ),
    /canary exit 9 \(workspace control file unreadable\)/,
  )
  await assert.rejects(
    probeConfinement(
      { ...fx.policy, workspace: fx.workspace, mode: 'read-only' },
      (challenge, argv) => sandboxLaunch('landlock-seccomp', { ...challenge, mode: 'workspace-write' }, argv),
      { controlInWorkspace: true },
    ),
    /canary exit 5 \(unexpected workspace write access\)/,
  )
})

// ---------------------------------------------------------------------------
// [P2 #32] HTTPS proxy uses explicit SSL_CERT_FILE CA independent of plain
// http:// origin while loopback & no_proxy bypass ignore absent SSL_CERT_FILE.
// ---------------------------------------------------------------------------
test('[P2 #32] HTTPS proxy uses explicit SSL_CERT_FILE CA for plain http:// origins without affecting direct/bypassed HTTP', async t => {
  const fx = tempFixture(t)
  const keyPath = path.join(fx.base, 'proxy-key.pem')
  const certPath = path.join(fx.base, 'proxy-cert.pem')
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', keyPath, '-out', certPath,
    '-days', '1', '-subj', '/CN=127.0.0.1',
    '-addext', 'subjectAltName=IP:127.0.0.1',
  ], { stdio: 'ignore' })

  let proxiedHits = 0
  const httpsProxy = https.createServer({
    key: fs.readFileSync(keyPath),
    cert: fs.readFileSync(certPath),
  }, (req, res) => {
    assert.match(req.url, /^http:\/\/unitflow\.invalid\/hello/)
    proxiedHits++
    res.end('via-https-proxy')
  })
  httpsProxy.listen(0, '127.0.0.1')
  await once(httpsProxy, 'listening')
  t.after(() => { httpsProxy.closeAllConnections(); httpsProxy.close() })

  const localHttp = http.createServer((_req, res) => res.end('local-direct'))
  localHttp.listen(0, '127.0.0.1')
  await once(localHttp, 'listening')
  t.after(() => { localHttp.closeAllConnections(); localHttp.close() })

  const keys = ['http_proxy', 'HTTP_PROXY', 'https_proxy', 'HTTPS_PROXY', 'no_proxy', 'NO_PROXY', 'SSL_CERT_FILE']
  const saved = Object.fromEntries(keys.map(k => [k, process.env[k]]))
  t.after(() => {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
  })
  for (const k of keys) delete process.env[k]

  process.env.http_proxy = 'https://127.0.0.1:' + httpsProxy.address().port
  process.env.SSL_CERT_FILE = certPath

  const res = await platformFetch('http://unitflow.invalid/hello', { signal: AbortSignal.timeout(5000) })
  assert.equal(await res.text(), 'via-https-proxy')
  assert.equal(proxiedHits, 1)

  delete process.env.SSL_CERT_FILE
  await assert.rejects(
    platformFetch('http://unitflow.invalid/hello', { signal: AbortSignal.timeout(5000) }),
    error => Boolean(error),
  )
  assert.equal(proxiedHits, 1)

  process.env.SSL_CERT_FILE = path.join(fx.base, 'does-not-exist.pem')
  const direct = await platformFetch('http://127.0.0.1:' + localHttp.address().port, { signal: AbortSignal.timeout(5000) })
  assert.equal(await direct.text(), 'local-direct')

  process.env.no_proxy = '*'
  await assert.rejects(
    platformFetch('http://unitflow.invalid/hello', { signal: AbortSignal.timeout(5000) }),
    error => error?.code !== 'ENOENT',
  )
})
