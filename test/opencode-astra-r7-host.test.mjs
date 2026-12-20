// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { gzipSync } from 'node:zlib'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import plugin from '../index.mjs'
import { drainRetainedStagedPayloads, runConfined } from '../adapter/tools-adapter.mjs'
import { probeConfinement } from '../platform/probe.mjs'
import { resolveSandbox, sandboxLaunch } from '../platform/sandbox.mjs'
import {
  getPendingStagedPayloadCleanups,
  getStagedPayloadIdentity,
  retryPendingStagedPayloadCleanups,
} from '../platform/native/windows.mjs'
import lines from '../compat/lines.json' with { type: 'json' }
import manifest from '../package.json' with { type: 'json' }
import {
  packLines,
  publishPackArtifacts,
  readPublishedPack,
  recoverPackPublication,
} from '../scripts/pack-line.mjs'
import { createTempWorkspace } from './fixtures.mjs'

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


const rootDir = fileURLToPath(new URL('../', import.meta.url))
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex')
const sha512 = bytes => createHash('sha512').update(bytes).digest('hex')

function workspace(t) {
  const ws = createTempWorkspace('opencode-astra-r7-')
  const cleanups = []
  t.after(async () => {
    try { for (const close of cleanups.reverse()) await close() }
    finally { ws.cleanup() }
  })
  return { ...ws, defer: close => cleanups.push(close) }
}

function sampleReceipt(slot) {
  const line = lines[slot]
  const packageVersion = `${manifest.version}${slot}`
  return {
    ...line,
    packageVersion,
    peer: '~' + line.minimum,
    protocol: { major: 1, minor: 0 },
    platforms: manifest.os,
  }
}

function slotArchiveName(slot) {
  return `${manifest.name}-${manifest.version}${slot}.tgz`
}

function buildTarHeader(name, size) {
  const header = Buffer.alloc(512, 0)
  header.write(name, 0, 100, 'utf8')
  header.write('0000644\0', 100, 8, 'ascii')
  header.write('0000000\0', 108, 8, 'ascii')
  header.write('0000000\0', 116, 8, 'ascii')
  header.write(size.toString(8).padStart(11, '0') + '\0', 124, 12, 'ascii')
  header.write('00000000000\0', 136, 12, 'ascii')
  header.fill(0x20, 148, 156)
  header[156] = 0x30
  header.write('ustar\0', 257, 6, 'ascii')
  header.write('00', 263, 2, 'ascii')
  let sum = 0
  for (let i = 0; i < 512; i++) sum += header[i]
  header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii')
  return header
}

function makeSlotTgz(slot, { marker = 'v1', receipt = sampleReceipt(slot) } = {}) {
  const era = receipt.era ?? lines[slot]?.era
  const entry = era <= 1 ? './server.mjs' : './index.mjs'
  const peerPkg = receipt.peerPackage ?? (era === 0 ? '@opencode/plugin' : '@opencode-ai/plugin')
  const pkg = {
    name: manifest.name,
    version: receipt.packageVersion,
    opencodeSlot: receipt.slot,
    main: entry,
    exports: {
      '.': entry,
      ...(era !== 4 ? { './tui': './tui.mjs' } : {}),
      './host': './adapter/opencode-host.mjs',
      './package.json': './package.json',
    },
    peerDependencies: { [peerPkg]: receipt.peer },
  }
  const chunks = []
  for (const [name, text] of [
    ['package/package.json', JSON.stringify(pkg, null, 2) + '\n'],
    ['package/OPENCODE-COMPATIBILITY.json', JSON.stringify(receipt, null, 2) + '\n'],
    ['package/index.mjs', 'export default {}\n'],
    ['package/adapter/opencode-host.mjs', 'export default {}\n'],
    ...(era <= 1 ? [['package/server.mjs', 'export default {}\n']] : []),
    ...(era !== 4 ? [['package/tui.mjs', 'export default {}\n']] : []),
    ['package/marker.txt', String(marker) + '\n'],
  ]) {
    const body = Buffer.from(text, 'utf8')
    chunks.push(buildTarHeader(name, body.byteLength))
    chunks.push(body)
    const rem = body.byteLength % 512
    if (rem !== 0) chunks.push(Buffer.alloc(512 - rem, 0))
  }
  chunks.push(Buffer.alloc(1024, 0))
  return gzipSync(Buffer.concat(chunks))
}

function makeWinPolicy(ws, stateDir) {
  return {
    platform: 'win32',
    workspace: ws.projectRoot,
    mode: 'workspace-write',
    protect: true,
    directories: [],
    declaredDirectories: [],
    absentDirectories: [],
    locations: [],
    privateFiles: [],
    excluded: [],
    probeRoot: stateDir,
  }
}

// =============================================================================
// 1. [OC R7 P2 #12] Late toast failure must NEVER erase a newer same-fingerprint
//    question's reply instructions (both in-process and nodeWorker=true)
// =============================================================================
for (const nodeWorker of [false, true]) {
  test(`[OC R7 #12] late toast rejection for earlier overlapping same-fingerprint question never erases newer question instructions (nodeWorker=${nodeWorker})`, async t => {
    const ws = workspace(t)
    const sid = `r7-late-toast-${nodeWorker ? 'worker' : 'inproc'}`

    const toast1Entered = Promise.withResolvers()
    const toast1Gate = Promise.withResolvers()
    const toast2Entered = Promise.withResolvers()
    const toast2Gate = Promise.withResolvers()
    const toastMessages = []
    let toastCall = 0

    const input = {
      directory: ws.projectRoot,
      client: {
        tui: {
          async showToast(payload) {
            toastCall++
            toastMessages.push(payload.body.message)
            if (toastCall === 1) {
              toast1Entered.resolve(payload.body.message)
              await toast1Gate.promise
            } else if (toastCall === 2) {
              toast2Entered.resolve(payload.body.message)
              await toast2Gate.promise
            }
          },
        },
      },
    }

    const hooks = await plugin(input, {
      version: '1.19.6',
      nodeWorker,
      config: { storageRoot: ws.storageRoot, supervision: false },
    })
    ws.defer(() => hooks.dispose())

    const ctx1 = { sessionID: sid, abort: new AbortController().signal, callID: 'call-1' }
    const ctx2 = { sessionID: sid, abort: new AbortController().signal, callID: 'call-2' }

    // Call 1 opens toast #1 and suspends while toast #1 is still in flight
    const run1 = hooks.tool.dynamic_context_workflow.execute({ action: 'start' }, ctx1)
    const msg1 = await toast1Entered.promise
    const fp1 = /answer ([a-f0-9]{12})/.exec(msg1)?.[1]
    assert.ok(fp1, 'toast #1 must display a 12-hex answer fingerprint')

    // Call 2 overlaps on the SAME session with the IDENTICAL question fingerprint -> installs entry #2
    const run2 = hooks.tool.dynamic_context_workflow.execute({ action: 'start' }, ctx2)
    const msg2 = await toast2Entered.promise
    const fp2 = /answer ([a-f0-9]{12})/.exec(msg2)?.[1]
    assert.equal(fp2, fp1, 'overlapping same-question call must share exact fingerprint')

    // NOW toast #1 rejects LATE after entry #2 has already been installed!
    toast1Gate.reject(new Error('LATE_TOAST_1_FAILURE'))
    await assert.rejects(run1, /LATE_TOAST_1_FAILURE/)

    // Now toast #2 resolves cleanly -> Call 2 MUST still return { result, question } with reply instructions!
    toast2Gate.resolve()
    const res2 = JSON.parse(await run2)
    assert.equal(res2.result?.phase, 'NEEDS_EXECUTION_CHOICE')
    assert.equal(typeof res2.question, 'string', 'newer same-fingerprint question instructions must NOT be erased by late toast #1 failure')
    assert.match(res2.question, new RegExp(`answer ${fp2} <number>`))

    // Answering the surviving question succeeds cleanly
    const ansOut = { parts: [] }
    await hooks['command.execute.before'](
      { sessionID: sid, command: 'task-graph', arguments: `answer ${fp2} 2` },
      ansOut,
    )
    assert.match(ansOut.parts[0].text, /user answered/)

    const next = JSON.parse(await hooks.tool.dynamic_context_workflow.execute({ action: 'start' }, ctx2))
    assert.equal(next.afterPlanning, 'await_approval')
  })
}

test('[OC R7 #12] single non-overlapping toast rejection still cleans up its own entry and does not leak stale question to next tool call', async t => {
  const ws = workspace(t)
  const sid = 'r7-single-toast-fail'
  let shouldFailToast = true

  const input = {
    directory: ws.projectRoot,
    client: {
      tui: {
        async showToast() {
          if (shouldFailToast) throw new Error('TOAST_UNAVAILABLE')
        },
      },
    },
  }

  const hooks = await plugin(input, {
    version: '1.19.6',
    config: { storageRoot: ws.storageRoot, supervision: false },
  })
  ws.defer(() => hooks.dispose())

  const ctx = { sessionID: sid, abort: new AbortController().signal, callID: 'call-fail' }
  await assert.rejects(
    hooks.tool.dynamic_context_workflow.execute({ action: 'start' }, ctx),
    /TOAST_UNAVAILABLE/,
  )

  shouldFailToast = false
  const status = JSON.parse(await hooks.tool.dynamic_context_status.execute({}, ctx))
  assert.equal(status.question, undefined, 'failed toast entry must not leak into subsequent non-question tool output')
})

// =============================================================================
// 2. [OC R7 P2 #11] probeConfinement() MUST NOT scan argv for --payload-file
//    or unlink staged outer payloads by bare pathname
// =============================================================================
test('[OC R7 #11] probeConfinement never scans argv for --payload-file or deletes staged paths by bare pathname', async t => {
  const ws = workspace(t)
  const stateDir = path.join(ws.storageRoot, 'r7-probe-no-argv-delete')
  const cacheDir = path.join(stateDir, '.unitflow-launcher-cache')
  fs.mkdirSync(cacheDir, { recursive: true })

  // Static contract check on platform/probe.mjs
  const probeSrc = fs.readFileSync(path.join(rootDir, 'platform/probe.mjs'), 'utf8')
  assert.doesNotMatch(probeSrc, /isStagedOuterPayloadPath/, 'probe.mjs must not import or invoke isStagedOuterPayloadPath')
  assert.doesNotMatch(probeSrc, /--payload-file/, 'probe.mjs must never scan argv for --payload-file')

  // Create a real decoy outer-payload-<uuid>.json file
  const decoyPath = path.join(cacheDir, `outer-payload-${randomUUID()}.json`)
  const decoyBytes = Buffer.from(JSON.stringify({ __unitflowStagedPayload: 'v1', version: 1, keep: true }), 'utf8')
  fs.writeFileSync(decoyPath, decoyBytes, { mode: 0o600 })

  const linuxPolicy = {
    platform: 'linux',
    workspace: ws.projectRoot,
    mode: 'workspace-write',
    protect: true,
    directories: [],
    declaredDirectories: [],
    absentDirectories: [],
    locations: [],
    privateFiles: [],
    excluded: [],
    probeRoot: stateDir,
  }

  // Case A: probeConfinement spawn fails with ENOENT with exact 4-element ['...', '...', '--payload-file', decoyPath]
  await assert.rejects(
    () => probeConfinement(linuxPolicy, () => ['/nonexistent-unitflow-r7-probe-bin', 'mxc.mjs', '--payload-file', decoyPath]),
  )
  assert.equal(fs.existsSync(decoyPath), true, 'probeConfinement must NEVER unlink --payload-file from argv on failure')
  assert.deepEqual(fs.readFileSync(decoyPath), decoyBytes)

  // Case B: probeConfinement wrapper throws synchronously after returning/staging -> decoy STILL untouched
  await assert.rejects(
    () => probeConfinement(linuxPolicy, () => {
      throw new Error('WRAP_FAILED_SYNCHRONOUSLY')
    }),
    /WRAP_FAILED_SYNCHRONOUSLY/,
  )
  assert.equal(fs.existsSync(decoyPath), true)
  assert.deepEqual(fs.readFileSync(decoyPath), decoyBytes)

  // Case C: Real resolveSandbox win32 probe cleans up ONLY its own staged payloads via onStagedPayload,
  // leaving decoyPath untouched and forgetting its own staged identities!
  const winPolicy = makeWinPolicy(ws, stateDir)
  if (process.platform === 'win32') {
    const resolved = await resolveSandbox(winPolicy)
    try {
      assert.ok(['mxc-processcontainer', 'appcontainer-lpac-job', 'restricted-token-acl-job'].includes(resolved.tier))
    } finally {
      resolved.close?.()
    }
    const afterResolved = fs.readdirSync(cacheDir).filter(name => name.startsWith('outer-payload-'))
    assert.deepEqual(afterResolved, [path.basename(decoyPath)], 'resolveSandbox must clean up its own staged files while leaving unrelated decoy intact')
    assert.deepEqual(fs.readFileSync(decoyPath), decoyBytes)
    await assert.rejects(
      () => resolveSandbox({ ...winPolicy, workspace: path.join(ws.base, 'nonexistent-win-workspace-r7') }),
      err => err?.code === 'DIRECT_SANDBOX_UNAVAILABLE',
    )
  } else {
    await assert.rejects(
      () => resolveSandbox(winPolicy),
      err => err?.code === 'DIRECT_SANDBOX_UNAVAILABLE',
    )
  }
  const remaining = fs.readdirSync(cacheDir).filter(name => name.startsWith('outer-payload-'))
  assert.deepEqual(remaining, [path.basename(decoyPath)], 'resolveSandbox must clean up its own staged files while leaving unrelated decoy intact')
  assert.deepEqual(fs.readFileSync(decoyPath), decoyBytes)
})

// =============================================================================
// 3. [OC R7 P2 #14-tools & Pi R6 #14] Parent cleanup forgets staged identity
//    on non-retry (zero identity map leaks) AND registers EBUSY retries into
//    windows.mjs shared pendingCleanupPayloads so discarding backend never loses them
// =============================================================================
test('[OC R7 #14-tools & Pi R6 #14] tools-adapter and sandbox forget identities on non-retry and retain EBUSY retries in shared pendingCleanupPayloads across discarded backends and exit', async t => {
  const ws = workspace(t)
  const stateDir = path.join(ws.storageRoot, 'r7-identity-lifecycle')
  fs.mkdirSync(stateDir, { recursive: true })
  const winPolicy = makeWinPolicy(ws, stateDir)
  const realUnlinkSync = fs.unlinkSync

  // --- Part A (#14-tools): tools-adapter runConfined forgets identity on removed, missing, and mismatch ---
  {
    const mxcBackend = await resolveSandbox(winPolicy, { probe: async () => ({}) })
    let stagedRemoved = null
    const enoentBackend = {
      tier: mxcBackend.tier,
      wrap(argv, active, wrapOpts) {
        const vec = mxcBackend.wrap(argv, active, wrapOpts)
        stagedRemoved = vec[3]
        assert.ok(getStagedPayloadIdentity(stagedRemoved), 'staged file must have recorded identity immediately after staging')
        return ['/nonexistent-r7-removed', ...vec.slice(1)]
      },
    }
    await assert.rejects(
      runConfined(enoentBackend, ['C:\\Windows\\System32\\cmd.exe', '/c', 'echo removed'], undefined, winPolicy, new AbortController().signal, 5000),
      err => err?.code === 'ENOENT',
    )
    assert.equal(fs.existsSync(stagedRemoved), false)
    assert.equal(getStagedPayloadIdentity(stagedRemoved), null, 'runConfined must call forgetStagedPayloadIdentity after removing staged payload')
    mxcBackend.close()
  }

  {
    // Clean exit where child already deleted staged payload ('missing') -> identity MUST still be forgotten!
    const mxcBackend = await resolveSandbox(winPolicy, { probe: async () => ({}) })
    let stagedMissing = null
    const consumeBackend = {
      tier: mxcBackend.tier,
      wrap(argv, active, wrapOpts) {
        const vec = mxcBackend.wrap(argv, active, wrapOpts)
        stagedMissing = vec[3]
        assert.ok(getStagedPayloadIdentity(stagedMissing))
        return [process.execPath, '-e', 'require("node:fs").unlinkSync(process.argv[1])', stagedMissing]
      },
    }
    const res = await runConfined(consumeBackend, ['C:\\Windows\\System32\\cmd.exe', '/c', 'echo missing'], undefined, winPolicy, new AbortController().signal, 5000)
    assert.equal(res.isError, false)
    assert.equal(fs.existsSync(stagedMissing), false)
    assert.equal(getStagedPayloadIdentity(stagedMissing), null, 'runConfined must forget staged identity when child already consumed payload')
    mxcBackend.close()
  }

  {
    // Tampered replacement ('mismatch'/'skipped') -> replacement preserved AND identity forgotten!
    const mxcBackend = await resolveSandbox(winPolicy, { probe: async () => ({}) })
    let stagedTampered = null
    const tamperBackend = {
      tier: mxcBackend.tier,
      wrap(argv, active, wrapOpts) {
        const vec = mxcBackend.wrap(argv, active, wrapOpts)
        stagedTampered = vec[3]
        assert.ok(getStagedPayloadIdentity(stagedTampered))
        return [process.execPath, '-e', 'require("node:fs").writeFileSync(process.argv[1], "TAMPERED_R7")', stagedTampered]
      },
    }
    const res = await runConfined(tamperBackend, ['C:\\Windows\\System32\\cmd.exe', '/c', 'echo tamper'], undefined, winPolicy, new AbortController().signal, 5000)
    assert.equal(res.isError, false)
    assert.equal(fs.readFileSync(stagedTampered, 'utf8'), 'TAMPERED_R7')
    assert.equal(getStagedPayloadIdentity(stagedTampered), null, 'runConfined must forget staged identity after mismatch/skipped')
    fs.unlinkSync(stagedTampered)
    mxcBackend.close()
  }

  // --- Part B (#14-tools): sandbox.mjs backend.close() forgets identity on removal ---
  {
    const mxcBackend = await resolveSandbox(winPolicy, { probe: async () => ({}) })
    const vec = mxcBackend.wrap(['C:\\Windows\\System32\\cmd.exe', '/c', 'echo close-forget'], winPolicy)
    const file = vec[3]
    assert.ok(getStagedPayloadIdentity(file))
    mxcBackend.close()
    assert.equal(fs.existsSync(file), false)
    assert.equal(getStagedPayloadIdentity(file), null, 'backend.close() must forget staged identity after removal')
  }

  // --- Part C (Pi R6 #14): backend.close() hits EBUSY, backend is DISCARDED -> shared pending queue retains & cleans it! ---
  {
    let discardedBackend = await resolveSandbox(winPolicy, { probe: async () => ({}) })
    const vec = discardedBackend.wrap(['C:\\Windows\\System32\\cmd.exe', '/c', 'echo discard-ebusy'], winPolicy)
    const file = vec[3]
    const expectedId = getStagedPayloadIdentity(file)
    assert.ok(expectedId)

    const ebusyMock = t.mock.method(fs, 'unlinkSync', p => {
      if (String(p) === file) throw Object.assign(new Error('EBUSY: antivirus lock'), { code: 'EBUSY' })
      return realUnlinkSync(p)
    })
    try {
      discardedBackend.close()
    } finally {
      ebusyMock.mock.restore()
    }
    // Discard the backend reference without ever calling close() on it again!
    discardedBackend = null

    assert.equal(fs.existsSync(file), true, 'EBUSY kept file on disk')
    assert.deepEqual(getStagedPayloadIdentity(file), expectedId, 'identity MUST NOT be forgotten while retry is pending')
    assert.equal(
      getPendingStagedPayloadCleanups().some(entry => entry.file === file && entry.kind === 'outer'),
      true,
      'backend.close() EBUSY must register { file, identity, kind: outer } in shared pendingCleanupPayloads',
    )

    // Once EBUSY clears, shared retryPendingStagedPayloadCleanups() removes it and forgets its identity!
    const results = retryPendingStagedPayloadCleanups()
    assert.equal(results.some(r => r.file === file && r.status === 'removed' && r.removed === true), true)
    assert.equal(fs.existsSync(file), false)
    assert.equal(getStagedPayloadIdentity(file), null)
    assert.equal(getPendingStagedPayloadCleanups().some(entry => entry.file === file), false)
  }

  // --- Part D (Pi R6 #14): verifyLaunch() inside resolveSandbox hits EBUSY -> retained in shared pending queue & drained on exit! ---
  {
    const sandboxSrc = fs.readFileSync(path.join(rootDir, 'platform/sandbox.mjs'), 'utf8')
    const toolsSrc = fs.readFileSync(path.join(rootDir, 'adapter/tools-adapter.mjs'), 'utf8')
    assert.match(sandboxSrc, /retainPendingStagedPayloadCleanup\(/)
    assert.match(sandboxSrc, /forgetStagedPayloadIdentity\(/)
    assert.match(toolsSrc, /retainPendingStagedPayloadCleanup\(/)
    assert.match(toolsSrc, /forgetStagedPayloadIdentity\(/)

    // Child process repro for BOTH verifyLaunch() EBUSY retention AND process.once('exit') automatic drain!
    const sandboxUrl = pathToFileURL(path.join(rootDir, 'platform/sandbox.mjs')).href
    const windowsUrl = pathToFileURL(path.join(rootDir, 'platform/native/windows.mjs')).href
    const verifyExitScript = `
      import fs from 'node:fs'
      import { resolveSandbox } from ${JSON.stringify(sandboxUrl)}
      import { getPendingStagedPayloadCleanups, getStagedPayloadIdentity } from ${JSON.stringify(windowsUrl)}

      const policy = ${JSON.stringify(winPolicy)}
      const origUnlink = fs.unlinkSync.bind(fs)
      let blockedFile = null
      let block = true
      fs.unlinkSync = p => {
        const s = String(p)
        if (block && s.includes('outer-payload-')) {
          blockedFile = s
          throw Object.assign(new Error('EBUSY in verifyLaunch'), { code: 'EBUSY' })
        }
        return origUnlink(p)
      }
      // Make process.execPath nonexistent during resolveSandbox so verifyLaunch fails before helper runs!
      const origExecPath = process.execPath
      Object.defineProperty(process, 'execPath', { value: '/nonexistent-unitflow-r7-verify-node', configurable: true })
      try {
        await resolveSandbox(policy)
        throw new Error('expected DIRECT_SANDBOX_UNAVAILABLE')
      } catch (err) {
        if (err?.code !== 'DIRECT_SANDBOX_UNAVAILABLE') throw err
      } finally {
        Object.defineProperty(process, 'execPath', { value: origExecPath, configurable: true })
      }
      if (!blockedFile || !fs.existsSync(blockedFile)) throw new Error('expected EBUSY staged file to remain')
      if (!getStagedPayloadIdentity(blockedFile)) throw new Error('expected identity to be preserved while EBUSY')
      const pending = getPendingStagedPayloadCleanups()
      if (!pending.some(e => e.file === blockedFile && e.kind === 'outer')) {
        throw new Error('expected verifyLaunch EBUSY entry in shared pendingCleanupPayloads')
      }
      process.stdout.write(blockedFile)
      // Release EBUSY right before natural process exit -> exit hook must delete it automatically!
      block = false
    `
    const child = spawnSync(process.execPath, ['--input-type=module', '-e', verifyExitScript], { encoding: 'utf8' })
    assert.equal(child.status, 0, child.stderr)
    const exitDrainedFile = child.stdout.trim()
    assert.ok(exitDrainedFile.includes('outer-payload-'))
    assert.equal(fs.existsSync(exitDrainedFile), false, 'process.once(exit) must drain verifyLaunch EBUSY entry automatically')
  }

  // --- Part E (Pi R6 #14): tools-adapter runConfined EBUSY registers into windows.mjs shared pendingCleanupPayloads ---
  {
    const mxcBackend = await resolveSandbox(winPolicy, { probe: async () => ({}) })
    let ebusyFile = null
    let ebusyInjected = false
    const mockUnlink = t.mock.method(fs, 'unlinkSync', p => {
      if (ebusyFile && String(p) === ebusyFile && !ebusyInjected) {
        ebusyInjected = true
        throw Object.assign(new Error('EBUSY in tools-adapter'), { code: 'EBUSY' })
      }
      return realUnlinkSync(p)
    })
    const ebusyBackend = {
      tier: mxcBackend.tier,
      wrap(argv, active, wrapOpts) {
        const vec = mxcBackend.wrap(argv, active, wrapOpts)
        ebusyFile = vec[3]
        return ['/nonexistent-r7-tools-ebusy', ...vec.slice(1)]
      },
    }
    try {
      await assert.rejects(
        runConfined(ebusyBackend, ['C:\\Windows\\System32\\cmd.exe', '/c', 'echo tools-ebusy'], undefined, winPolicy, new AbortController().signal, 5000),
        err => err?.code === 'ENOENT',
      )
      assert.equal(ebusyInjected, true)
      assert.equal(fs.existsSync(ebusyFile), true)
      assert.ok(getStagedPayloadIdentity(ebusyFile), 'identity must stay alive while tools-adapter retry is pending')
      assert.equal(
        getPendingStagedPayloadCleanups().some(entry => entry.file === ebusyFile && entry.kind === 'outer'),
        true,
        'tools-adapter EBUSY must register in windows.mjs shared pendingCleanupPayloads',
      )

      mockUnlink.mock.restore()
      // Draining via shared retryPendingStagedPayloadCleanups removes file & forgets identity!
      retryPendingStagedPayloadCleanups()
      assert.equal(fs.existsSync(ebusyFile), false)
      assert.equal(getStagedPayloadIdentity(ebusyFile), null)
      assert.equal(drainRetainedStagedPayloads(), 0)
    } finally {
      mockUnlink.mock.restore()
      mxcBackend.close()
      if (ebusyFile) fs.rmSync(ebusyFile, { force: true })
    }
  }
})

// =============================================================================
// 4. [OC R7 P1 #5] Partial --slots publication MUST verify every retained
//    archive's measured size/SHA-256/SHA-512 against prior SHA256SUMS.json AND
//    OPENCODE-COMPATIBILITY.json — NEVER silently certifying damaged bytes!
// =============================================================================
test('[OC R7 P1 #5] partial publication fails closed with PACK_INTEGRITY_MISMATCH when retained archive is damaged or disagrees with prior manifests', t => {
  const slot0File = slotArchiveName(0)
  const slot4File = slotArchiveName(4)
  const slot0Bytes = makeSlotTgz(0, { marker: 'HEALTHY-SLOT-0-BYTES-V1' })
  const slot4V1Bytes = makeSlotTgz(4, { marker: 'HEALTHY-SLOT-4-BYTES-V1' })
  const slot4V2Bytes = makeSlotTgz(4, { marker: 'HEALTHY-SLOT-4-BYTES-V2' })

  const seed = out => {
    publishPackArtifacts(out, {
      archives: [
        { file: slot0File, bytes: slot0Bytes },
        { file: slot4File, bytes: slot4V1Bytes },
      ],
      admitted: [
        { ...sampleReceipt(0), size: slot0Bytes.byteLength, sha256: sha256(slot0Bytes), sha512: sha512(slot0Bytes) },
        { ...sampleReceipt(4), size: slot4V1Bytes.byteLength, sha256: sha256(slot4V1Bytes), sha512: sha512(slot4V1Bytes) },
      ],
    })
  }

  // Case A: Retained slot 0 archive bytes damaged/tampered on disk (same size, flipped byte)
  {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r7-p1-5-tampered-bytes-'))
    t.after(() => __ufWinSafeRm(out))
    seed(out)
    const damaged = Buffer.from(slot0Bytes)
    damaged[0] ^= 0xff
    fs.writeFileSync(path.join(out, slot0File), damaged)
    const sumsBefore = fs.readFileSync(path.join(out, 'SHA256SUMS.json'), 'utf8')
    const compatBefore = fs.readFileSync(path.join(out, 'OPENCODE-COMPATIBILITY.json'), 'utf8')

    assert.throws(
      () => publishPackArtifacts(out, {
        archives: [{ file: slot4File, bytes: slot4V2Bytes }],
        admitted: [sampleReceipt(4)],
      }),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH',
    )
    assert.equal(fs.readFileSync(path.join(out, 'SHA256SUMS.json'), 'utf8'), sumsBefore, 'SHA256SUMS.json must not certify damaged slot 0')
    assert.equal(fs.readFileSync(path.join(out, 'OPENCODE-COMPATIBILITY.json'), 'utf8'), compatBefore)
    assert.deepEqual(fs.readFileSync(path.join(out, slot4File)), slot4V1Bytes)
  }

  // Case B: Retained slot 0 archive truncated on disk (different size)
  {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r7-p1-5-truncated-'))
    t.after(() => __ufWinSafeRm(out))
    seed(out)
    fs.writeFileSync(path.join(out, slot0File), slot0Bytes.subarray(0, 5))

    assert.throws(
      () => publishPackArtifacts(out, {
        archives: [{ file: slot4File, bytes: slot4V2Bytes }],
        admitted: [sampleReceipt(4)],
      }),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH',
    )
  }

  // Case C: Prior OPENCODE-COMPATIBILITY.json size / sha256 / sha512 disagrees with retained archive bytes
  for (const fieldMutator of [
    row => ({ ...row, size: row.size + 1 }),
    row => ({ ...row, sha256: 'a'.repeat(64) }),
    row => ({ ...row, sha512: 'b'.repeat(128) }),
  ]) {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r7-p1-5-compat-'))
    t.after(() => __ufWinSafeRm(out))
    seed(out)
    const compatPath = path.join(out, 'OPENCODE-COMPATIBILITY.json')
    const compat = JSON.parse(fs.readFileSync(compatPath, 'utf8'))
    compat[0] = fieldMutator(compat[0])
    fs.writeFileSync(compatPath, JSON.stringify(compat, null, 2) + '\n')

    assert.throws(
      () => publishPackArtifacts(out, {
        archives: [{ file: slot4File, bytes: slot4V2Bytes }],
        admitted: [sampleReceipt(4)],
      }),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH',
    )
  }

  // Case D: Untampered retained slot 0 passes verification and partial publish of slot 4 succeeds!
  {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r7-p1-5-healthy-'))
    t.after(() => __ufWinSafeRm(out))
    seed(out)
    publishPackArtifacts(out, {
      archives: [{ file: slot4File, bytes: slot4V2Bytes }],
      admitted: [{ ...sampleReceipt(4), size: slot4V2Bytes.byteLength, sha256: sha256(slot4V2Bytes), sha512: sha512(slot4V2Bytes) }],
    })
    const snap = readPublishedPack(out)
    assert.equal(snap.verified, true)
    assert.equal(snap.sums[slot0File], sha256(slot0Bytes))
    assert.equal(snap.sums[slot4File], sha256(slot4V2Bytes))
  }
})

// =============================================================================
// 5. [OC R7 P2 #18 & DSH R9 #13] Partial publication fails closed when an
//    unselected archive is missing (PACK_ARCHIVE_MISSING) or when an existing
//    manifest is missing while unselected slots exist (PACK_MANIFEST_MISSING)
// =============================================================================
test('[OC R7 #18 & DSH R9 #13] partial publication fails closed on missing unselected archive or missing manifest', t => {
  const slot0File = slotArchiveName(0)
  const slot4File = slotArchiveName(4)
  const slot0Bytes = makeSlotTgz(0, { marker: 'SLOT-0-PRESENT-BYTES' })
  const slot4V1Bytes = makeSlotTgz(4, { marker: 'SLOT-4-V1-BYTES' })
  const slot4V2Bytes = makeSlotTgz(4, { marker: 'SLOT-4-V2-BYTES' })

  const seed = out => {
    publishPackArtifacts(out, {
      archives: [
        { file: slot0File, bytes: slot0Bytes },
        { file: slot4File, bytes: slot4V1Bytes },
      ],
      admitted: [sampleReceipt(0), sampleReceipt(4)],
    })
  }

  // Case A: Unselected slot 0 archive deleted on disk -> PACK_ARCHIVE_MISSING (never silently drop slot 0!)
  {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r7-18-missing-arch-'))
    t.after(() => __ufWinSafeRm(out))
    seed(out)
    fs.unlinkSync(path.join(out, slot0File))
    const compatBefore = fs.readFileSync(path.join(out, 'OPENCODE-COMPATIBILITY.json'), 'utf8')
    const sumsBefore = fs.readFileSync(path.join(out, 'SHA256SUMS.json'), 'utf8')

    assert.throws(
      () => publishPackArtifacts(out, {
        archives: [{ file: slot4File, bytes: slot4V2Bytes }],
        admitted: [sampleReceipt(4)],
      }),
      err => err?.code === 'PACK_ARCHIVE_MISSING' && err?.file === slot0File,
    )
    assert.equal(fs.readFileSync(path.join(out, 'OPENCODE-COMPATIBILITY.json'), 'utf8'), compatBefore)
    assert.equal(fs.readFileSync(path.join(out, 'SHA256SUMS.json'), 'utf8'), sumsBefore)
    assert.deepEqual(fs.readFileSync(path.join(out, slot4File)), slot4V1Bytes)
  }

  // Case B: OPENCODE-COMPATIBILITY.json missing while unselected slot 0 exists in SHA256SUMS.json + disk -> PACK_MANIFEST_MISSING
  {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r7-18-nocompat-'))
    t.after(() => __ufWinSafeRm(out))
    seed(out)
    fs.unlinkSync(path.join(out, 'OPENCODE-COMPATIBILITY.json'))

    assert.throws(
      () => publishPackArtifacts(out, {
        archives: [{ file: slot4File, bytes: slot4V2Bytes }],
        admitted: [sampleReceipt(4)],
      }),
      err => err?.code === 'PACK_MANIFEST_MISSING' && err?.file === 'OPENCODE-COMPATIBILITY.json',
    )
    assert.deepEqual(fs.readFileSync(path.join(out, slot4File)), slot4V1Bytes)
  }

  // Case C: SHA256SUMS.json missing while unselected slot 0 exists in OPENCODE-COMPATIBILITY.json + disk -> PACK_MANIFEST_MISSING
  {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r7-18-nosums-'))
    t.after(() => __ufWinSafeRm(out))
    seed(out)
    fs.unlinkSync(path.join(out, 'SHA256SUMS.json'))

    assert.throws(
      () => publishPackArtifacts(out, {
        archives: [{ file: slot4File, bytes: slot4V2Bytes }],
        admitted: [sampleReceipt(4)],
      }),
      err => err?.code === 'PACK_MANIFEST_MISSING' && err?.file === 'SHA256SUMS.json',
    )
  }

  // Case D: BOTH manifests missing while unselected slot 0 archive sits on disk -> PACK_MANIFEST_MISSING
  {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r7-18-noboth-'))
    t.after(() => __ufWinSafeRm(out))
    seed(out)
    fs.unlinkSync(path.join(out, 'OPENCODE-COMPATIBILITY.json'))
    fs.unlinkSync(path.join(out, 'SHA256SUMS.json'))

    assert.throws(
      () => publishPackArtifacts(out, {
        archives: [{ file: slot4File, bytes: slot4V2Bytes }],
        admitted: [sampleReceipt(4)],
      }),
      err => err?.code === 'PACK_MANIFEST_MISSING',
    )
  }

  // Case E: Unselected archive listed in SHA256SUMS.json (not in OPENCODE-COMPATIBILITY.json)
  {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r7-18-mismatch-'))
    t.after(() => __ufWinSafeRm(out))
    seed(out)
    // Remove slot 0 row from OPENCODE-COMPATIBILITY.json only
    fs.writeFileSync(path.join(out, 'OPENCODE-COMPATIBILITY.json'), JSON.stringify([sampleReceipt(4)], null, 2) + '\n')

    assert.throws(
      () => publishPackArtifacts(out, {
        archives: [{ file: slot4File, bytes: slot4V2Bytes }],
        admitted: [sampleReceipt(4)],
      }),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH',
    )

    // If that orphan archive in SHA256SUMS.json is ALSO absent on disk -> PACK_ARCHIVE_MISSING
    fs.unlinkSync(path.join(out, slot0File))
    assert.throws(
      () => publishPackArtifacts(out, {
        archives: [{ file: slot4File, bytes: slot4V2Bytes }],
        admitted: [sampleReceipt(4)],
      }),
      err => err?.code === 'PACK_ARCHIVE_MISSING',
    )
  }
})

// =============================================================================
// 6. [OC R7 P2 #16] Read-only (EROFS/EACCES/EPERM) distributions work cleanly
//    in BOTH readPublishedPack() and recoverPackPublication(), and fail closed
//    if .pack-tx.json or .pack-manifest.lock.owner exists before OR after read!
// =============================================================================
test('[OC R7 #16] readPublishedPack and recoverPackPublication support read-only (EACCES/EROFS/EPERM) distributions and verify quiescent lock/WAL state before and after', t => {
  const slot0File = slotArchiveName(0)
  const slot0Bytes = makeSlotTgz(0, { marker: 'READONLY-DIST-SLOT-0-BYTES' })

  // Case A: Real chmod 0o555 read-only distribution on POSIX
  if (process.platform !== 'win32' && typeof process.getuid === 'function' && process.getuid() !== 0) {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r7-ro-chmod-'))
    t.after(() => {
      try { fs.chmodSync(out, 0o700) } catch {}
      try { fs.chmodSync(path.join(out, '.pack-manifest.lock'), 0o600) } catch {}
      fs.rmSync(out, { recursive: true, force: true })
    })
    publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: slot0Bytes }], admitted: [sampleReceipt(0)] })
    fs.chmodSync(path.join(out, '.pack-manifest.lock'), 0o444)
    fs.chmodSync(out, 0o555)

    assert.deepEqual(recoverPackPublication(out), { status: 'clean', action: 'none' })
    const snap = readPublishedPack(out)
    assert.equal(snap.verified, true)
    assert.equal(snap.sums[slot0File], sha256(slot0Bytes))
    assert.deepEqual(snap.archives[slot0File].bytes, slot0Bytes)
  }

  // Case B: Mocked EROFS and EPERM lock open errors succeed on clean distribution
  for (const errCode of ['EROFS', 'EPERM', 'EACCES']) {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), `opencode-r7-ro-${errCode}-`))
    t.after(() => __ufWinSafeRm(out))
    publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: slot0Bytes }], admitted: [sampleReceipt(0)] })

    const lockFile = path.join(out, '.pack-manifest.lock')
    const realOpenSync = fs.openSync
    const mockOpen = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      if (String(p) === lockFile) {
        throw Object.assign(new Error(`injected ${errCode} on lock open`), { code: errCode })
      }
      return realOpenSync(p, flags, mode)
    })
    try {
      assert.deepEqual(recoverPackPublication(out), { status: 'clean', action: 'none' })
      const snap = readPublishedPack(out)
      assert.equal(snap.verified, true)
      assert.equal(snap.sums[slot0File], sha256(slot0Bytes))
    } finally {
      mockOpen.mock.restore()
    }
  }

  // Case C: Read-only distribution with .pack-manifest.lock.owner present -> PACK_LOCK_BUSY
  {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r7-ro-owner-'))
    t.after(() => __ufWinSafeRm(out))
    publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: slot0Bytes }], admitted: [sampleReceipt(0)] })
    fs.writeFileSync(path.join(out, '.pack-manifest.lock.owner'), JSON.stringify({ pid: process.pid }))

    const lockFile = path.join(out, '.pack-manifest.lock')
    const realOpenSync = fs.openSync
    const mockOpen = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      if (String(p) === lockFile) throw Object.assign(new Error('EROFS'), { code: 'EROFS' })
      return realOpenSync(p, flags, mode)
    })
    try {
      assert.throws(() => recoverPackPublication(out), err => err?.code === 'PACK_LOCK_BUSY')
      assert.throws(() => readPublishedPack(out), err => err?.code === 'PACK_LOCK_BUSY')
    } finally {
      mockOpen.mock.restore()
    }
  }

  // Case D: Read-only distribution with pending .pack-tx.json present -> fails closed (never silent clean!)
  {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r7-ro-wal-'))
    t.after(() => __ufWinSafeRm(out))
    publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: slot0Bytes }], admitted: [sampleReceipt(0)] })
    const tx = {
      version: 1,
      txId: 'rotx1',
      phase: 'COMMITTED',
      stageDir: '.pack-stage-rotx1',
      backupDir: '.pack-backup-rotx1',
      entries: [{
        name: slot0File,
        stagedSize: slot0Bytes.byteLength,
        stagedSha256: sha256(slot0Bytes),
        preImage: { kind: 'absent' },
      }],
    }
    fs.writeFileSync(path.join(out, '.pack-tx.json'), JSON.stringify(tx, null, 2) + '\n')

    const lockFile = path.join(out, '.pack-manifest.lock')
    const realOpenSync = fs.openSync
    const mockOpen = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      if (String(p) === lockFile) throw Object.assign(new Error('EROFS'), { code: 'EROFS' })
      return realOpenSync(p, flags, mode)
    })
    try {
      assert.throws(() => recoverPackPublication(out), err => err?.code === 'PACK_READONLY_RECOVERY_REQUIRED')
      assert.throws(() => readPublishedPack(out), err => err?.code === 'PACK_READONLY_RECOVERY_REQUIRED')
    } finally {
      mockOpen.mock.restore()
    }
  }

  // Case E: Post-read re-verification catches .pack-manifest.lock.owner or .pack-tx.json appearing MID-READ!
  {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r7-ro-midread-'))
    t.after(() => __ufWinSafeRm(out))
    publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: slot0Bytes }], admitted: [sampleReceipt(0)] })

    const lockFile = path.join(out, '.pack-manifest.lock')
    const ownerFile = path.join(out, '.pack-manifest.lock.owner')
    const archivePath = path.join(out, slot0File)
    const realOpenSync = fs.openSync
    const realReadFileSync = fs.readFileSync

    const mockOpen = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      if (String(p) === lockFile) throw Object.assign(new Error('EROFS'), { code: 'EROFS' })
      return realOpenSync(p, flags, mode)
    })
    let injectedOwner = false
    const mockRead = t.mock.method(fs, 'readFileSync', (p, opts) => {
      const res = realReadFileSync(p, opts)
      if (!injectedOwner && String(p) === archivePath) {
        injectedOwner = true
        fs.writeFileSync(ownerFile, JSON.stringify({ pid: process.pid }))
      }
      return res
    })
    try {
      assert.throws(() => readPublishedPack(out), err => err?.code === 'PACK_LOCK_BUSY')
      assert.equal(injectedOwner, true)
    } finally {
      mockRead.mock.restore()
      mockOpen.mock.restore()
    }
  }
})

// =============================================================================
// 7. [OC R7 P2 #17 & Pi R6 #11 & DSH R9 #14] readPublishedPack() enforces
//    unique slots/archives, 1-to-1 key bijection with SHA256SUMS.json,
//    slot-to-archive filename binding, and compat/lines.json host/range checks
// =============================================================================
test('[OC R7 #17 & Pi R6 #11 & DSH R9 #14] readPublishedPack enforces slot/archive bijection, slot binding, and host/range metadata against compat/lines.json', t => {
  const slot0File = slotArchiveName(0)
  const slot1File = slotArchiveName(1)
  const slot0Bytes = makeSlotTgz(0, { marker: 'SLOT-0-BIJECTION-BYTES' })
  const slot1Bytes = makeSlotTgz(1, { marker: 'SLOT-1-BIJECTION-BYTES' })

  const makeValidDist = () => {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r7-17-bijection-'))
    t.after(() => __ufWinSafeRm(out))
    publishPackArtifacts(out, {
      archives: [
        { file: slot0File, bytes: slot0Bytes },
        { file: slot1File, bytes: slot1Bytes },
      ],
      admitted: [sampleReceipt(0), sampleReceipt(1)],
    })
    return out
  }

  // Case A: Two slots sharing the same archive (slot 1 points to slot 0's packageVersion) -> PACK_INTEGRITY_MISMATCH
  {
    const out = makeValidDist()
    const tampered = [
      sampleReceipt(0),
      { ...sampleReceipt(1), packageVersion: sampleReceipt(0).packageVersion },
    ]
    fs.writeFileSync(path.join(out, 'OPENCODE-COMPATIBILITY.json'), JSON.stringify(tampered, null, 2) + '\n')
    assert.throws(() => readPublishedPack(out), err => err?.code === 'PACK_INTEGRITY_MISMATCH')
  }

  // Case B: Extra archive present in SHA256SUMS.json missing from OPENCODE-COMPATIBILITY.json (broken bijection)
  {
    const out = makeValidDist()
    fs.writeFileSync(path.join(out, 'OPENCODE-COMPATIBILITY.json'), JSON.stringify([sampleReceipt(0)], null, 2) + '\n')
    assert.throws(() => readPublishedPack(out), err => err?.code === 'PACK_INTEGRITY_MISMATCH')
  }

  // Case C: Slot-to-archive mismatch (slot 0 bound to line.1, double .line., mismatched explicit archive, unknown slot 99)
  const bindingTamperCases = [
    { label: 'slot 0 pointing to line.1 packageVersion', rows: [{ ...sampleReceipt(0), packageVersion: sampleReceipt(1).packageVersion }], sums: { [slot1File]: sha256(slot1Bytes) } },
    { label: 'slot 0 explicit archive mismatch', rows: [{ ...sampleReceipt(0), archive: slot1File }], sums: { [slot0File]: sha256(slot0Bytes) } },
    { label: 'double .line. suffix spoof', rows: [{ ...sampleReceipt(0), packageVersion: `${manifest.version}.line.1.line.0` }], sums: null },
    { label: 'unknown slot 99', rows: [{ ...sampleReceipt(0), slot: 99, packageVersion: `${manifest.version}.line.99` }], sums: null },
  ]
  for (const tc of bindingTamperCases) {
    const out = makeValidDist()
    if (tc.sums) {
      fs.writeFileSync(path.join(out, 'SHA256SUMS.json'), JSON.stringify(tc.sums, null, 2) + '\n')
    } else {
      const spoofFile = `${manifest.name}-${tc.rows[0].packageVersion}.tgz`
      fs.writeFileSync(path.join(out, spoofFile), slot0Bytes)
      fs.writeFileSync(path.join(out, 'SHA256SUMS.json'), JSON.stringify({ [spoofFile]: sha256(slot0Bytes) }, null, 2) + '\n')
    }
    fs.writeFileSync(path.join(out, 'OPENCODE-COMPATIBILITY.json'), JSON.stringify(tc.rows, null, 2) + '\n')
    assert.throws(
      () => readPublishedPack(out),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH',
      `expected PACK_INTEGRITY_MISMATCH for ${tc.label}`,
    )
  }

  // Case D: Host/range metadata tampering against compat/lines.json
  const baseRow = sampleReceipt(0)
  const expectedLine0 = lines[0]
  const metadataTamperCases = [
    { label: 'tampered peer range', row: { ...baseRow, peer: '~1.18.0' } },
    { label: 'tampered minor', row: { ...baseRow, minor: '1.18' } },
    { label: 'tampered minimum', row: { ...baseRow, minimum: '1.18.0' } },
    { label: 'tampered era', row: { ...baseRow, era: 2 } },
    { label: 'tampered verified version', row: { ...baseRow, verified: '1.18.35' } },
    { label: 'tampered patches array', row: { ...baseRow, patches: [0, 99] } },
    { label: 'tampered opencodeRange', row: { ...baseRow, opencodeRange: '~1.18.0' } },
    { label: 'tampered range', row: { ...baseRow, range: '>=1.0.0' } },
    { label: 'tampered versions list', row: { ...baseRow, versions: ['1.19.0'] } },
    { label: 'tampered features', row: { ...baseRow, features: {} } },
    { label: 'missing core peer field', row: Object.fromEntries(Object.entries(baseRow).filter(([k]) => k !== 'peer')) },
  ]
  for (const tc of metadataTamperCases) {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r7-17-meta-'))
    t.after(() => __ufWinSafeRm(out))
    publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: slot0Bytes }], admitted: [baseRow] })
    fs.writeFileSync(path.join(out, 'OPENCODE-COMPATIBILITY.json'), JSON.stringify([tc.row], null, 2) + '\n')
    assert.throws(
      () => readPublishedPack(out),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH',
      `expected PACK_INTEGRITY_MISMATCH for ${tc.label}`,
    )
  }

  // Case E: Valid explicit archive + opencodeRange + range + versions matching compat/lines.json passes!
  {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r7-17-valid-meta-'))
    t.after(() => __ufWinSafeRm(out))
    const richRow = {
      ...baseRow,
      archive: slot0File,
      opencodeRange: '~' + expectedLine0.minimum,
      range: '~' + expectedLine0.minimum,
      versions: expectedLine0.patches.map(p => `${expectedLine0.minor}.${p}`),
    }
    publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: makeSlotTgz(0, { marker: 'RICH-META', receipt: richRow }) }], admitted: [richRow] })
    const snap = readPublishedPack(out)
    assert.equal(snap.verified, true)
    assert.equal(snap.compatibility[0].archive, slot0File)
  }
})

// =============================================================================
// 8. [OC R7 P2 #19 & DSH R9 #5, #16] WAL validation rejects duplicate targets,
//    missing preImage/prior, cross-tx backupDir/stageDir names, unsafe targets,
//    and symlinked WAL dirs — all with PACK_WAL_CORRUPT
// =============================================================================
test('[OC R7 #19 & DSH R9 #5, #16] WAL validation rejects duplicate targets, missing preImage, and mismatched txId backupDir/stageDir', t => {
  const slot0File = slotArchiveName(0)
  const v1Bytes = makeSlotTgz(0, { marker: 'WAL-STRICT-V1-BYTES' })

  const makeWalDir = tx => {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r7-19-wal-'))
    t.after(() => __ufWinSafeRm(out))
    publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: v1Bytes }], admitted: [sampleReceipt(0)] })
    fs.writeFileSync(path.join(out, '.pack-tx.json'), JSON.stringify(tx, null, 2) + '\n')
    return out
  }

  // Case A: Duplicate/contradictory target entries naming the same target file
  {
    const out = makeWalDir({
      version: 1,
      txId: 'duptarget1',
      phase: 'ABORTING',
      stageDir: '.pack-stage-duptarget1',
      backupDir: '.pack-backup-duptarget1',
      entries: [
        { name: slot0File, stagedSize: v1Bytes.byteLength, stagedSha256: sha256(v1Bytes), preImage: { kind: 'absent' } },
        { name: slot0File, stagedSize: v1Bytes.byteLength, stagedSha256: sha256(v1Bytes), preImage: { kind: 'file', backupName: slot0File, size: v1Bytes.byteLength, sha256: sha256(v1Bytes) } },
      ],
    })
    assert.throws(() => recoverPackPublication(out), err => err?.code === 'PACK_WAL_CORRUPT')
    assert.throws(() => readPublishedPack(out), err => err?.code === 'PACK_WAL_CORRUPT')
    assert.deepEqual(fs.readFileSync(path.join(out, slot0File)), v1Bytes)
  }

  // Case B: Missing explicit preImage object on a target entry
  for (const badPre of [undefined, null, {}, { kind: 'unknown' }, { kind: 'symlink', target: '' }]) {
    const entry = { name: slot0File, stagedSize: v1Bytes.byteLength, stagedSha256: sha256(v1Bytes) }
    if (badPre !== undefined) entry.preImage = badPre
    const out = makeWalDir({
      version: 1,
      txId: 'nopre1',
      phase: 'ABORTING',
      stageDir: '.pack-stage-nopre1',
      backupDir: '.pack-backup-nopre1',
      entries: [entry],
    })
    assert.throws(() => recoverPackPublication(out), err => err?.code === 'PACK_WAL_CORRUPT')
  }

  // Case C: tx A's WAL referencing tx B's backupDir or stageDir MUST be rejected and NEVER delete tx B's dirs!
  for (const badDirs of [
    { stageDir: '.pack-stage-txA', backupDir: '.pack-backup-txB' },
    { stageDir: '.pack-stage-txB', backupDir: '.pack-backup-txA' },
  ]) {
    const out = makeWalDir({
      version: 1,
      txId: 'txA',
      phase: 'COMMITTED',
      ...badDirs,
      entries: [{ name: slot0File, stagedSize: v1Bytes.byteLength, stagedSha256: sha256(v1Bytes), preImage: { kind: 'absent' } }],
    })
    const txBBackup = path.join(out, '.pack-backup-txB')
    const txBStage = path.join(out, '.pack-stage-txB')
    fs.mkdirSync(txBBackup)
    fs.mkdirSync(txBStage)
    fs.writeFileSync(path.join(txBBackup, 'keep.txt'), 'TX_B_BACKUP_KEEP')
    fs.writeFileSync(path.join(txBStage, 'keep.txt'), 'TX_B_STAGE_KEEP')

    assert.throws(() => recoverPackPublication(out), err => err?.code === 'PACK_WAL_CORRUPT')
    assert.equal(fs.readFileSync(path.join(txBBackup, 'keep.txt'), 'utf8'), 'TX_B_BACKUP_KEEP', 'tx A WAL must never delete tx B backupDir')
    assert.equal(fs.readFileSync(path.join(txBStage, 'keep.txt'), 'utf8'), 'TX_B_STAGE_KEEP', 'tx A WAL must never delete tx B stageDir')
  }

  // Case D: Unsafe reserved target name (.pack-tx.json) rejected with PACK_WAL_CORRUPT
  {
    const out = makeWalDir({
      version: 1,
      txId: 'unsafetarget1',
      phase: 'ABORTING',
      stageDir: '.pack-stage-unsafetarget1',
      backupDir: '.pack-backup-unsafetarget1',
      entries: [{ name: '.pack-tx.json', stagedSize: 2, stagedSha256: sha256(Buffer.from('{}')), preImage: { kind: 'absent' } }],
    })
    assert.throws(() => recoverPackPublication(out), err => err?.code === 'PACK_WAL_CORRUPT')
  }
})

// =============================================================================
// 9. [DSH R9 #6 & #12] Strict post-commit cleanup ordering:
//    (1) COMMITTED WAL + syncDir -> (2) rm backupDir & stageDir + syncDir ->
//    (3) ONLY THEN unlink .pack-tx.json + syncDir!
// =============================================================================
test('[DSH R9 #6 & #12] post-commit cleanup enforces COMMITTED->sync->rm dirs->sync->unlink WAL->sync ordering on EIO and EBUSY', { skip: process.platform === 'win32' ? 'POSIX directory fsync (syncDirectory) is a documented no-op on Win32 (MoveFileExW WRITE_THROUGH)' : false }, t => {
  const slot0File = slotArchiveName(0)
  const receiptV2 = { ...sampleReceipt(0), verified: '2.5.1-v2' }
  const v1Bytes = makeSlotTgz(0, { marker: 'POST-COMMIT-ORDER-V1' })
  const v2Bytes = makeSlotTgz(0, { marker: 'POST-COMMIT-ORDER-V2', receipt: receiptV2 })

  // Case A: EIO on COMMITTED WAL write (Step 1) -> backupDir & stageDir NOT deleted, does NOT return success, v2 intact!
  {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r7-dshr9-step1-eio-'))
    t.after(() => __ufWinSafeRm(out))
    publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: v1Bytes }], admitted: [sampleReceipt(0)] })

    const sumsPath = path.join(out, 'SHA256SUMS.json')
    const txPath = path.join(out, '.pack-tx.json')
    const realRenameSync = fs.renameSync
    let sumsRenamed = false
    let injectedCommittedEio = false

    const mockRename = t.mock.method(fs, 'renameSync', (from, to) => {
      if (sumsRenamed && !injectedCommittedEio && String(to) === txPath) {
        injectedCommittedEio = true
        throw Object.assign(new Error('injected EIO writing COMMITTED WAL'), { code: 'EIO', syscall: 'rename' })
      }
      const res = realRenameSync(from, to)
      if (String(to) === sumsPath) sumsRenamed = true
      return res
    })
    try {
      assert.throws(
        () => publishPackArtifacts(out, {
          archives: [{ file: slot0File, bytes: v2Bytes }],
          admitted: [{ ...sampleReceipt(0), verified: '2.5.1-v2' }],
        }),
        err => err?.code === 'EIO',
      )
      assert.equal(injectedCommittedEio, true)
    } finally {
      mockRename.mock.restore()
    }

    assert.deepEqual(fs.readFileSync(path.join(out, slot0File)), v2Bytes, 'committed v2 must NOT be rolled back')
    assert.equal(fs.existsSync(txPath), true)
    const tx = JSON.parse(fs.readFileSync(txPath, 'utf8'))
    assert.equal(fs.existsSync(path.join(out, tx.backupDir)), true, 'Step 1 EIO must NOT delete backupDir')
    assert.equal(fs.existsSync(path.join(out, tx.stageDir)), true, 'Step 1 EIO must NOT delete stageDir')

    // Recovery finishes cleanly!
    const rec = recoverPackPublication(out)
    assert.equal(rec.status, 'recovered')
    const snap = readPublishedPack(out)
    assert.deepEqual(snap.archives[slot0File].bytes, v2Bytes)
  }

  // Case B: EBUSY deleting backupDir in Step 2 -> MUST NOT unlink .pack-tx.json; COMMITTED WAL stays on disk so recovery retries!
  {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r7-dshr9-step2-ebusy-'))
    t.after(() => __ufWinSafeRm(out))
    publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: v1Bytes }], admitted: [sampleReceipt(0)] })

    const txPath = path.join(out, '.pack-tx.json')
    const realRmSync = fs.rmSync
    let injectedBackupEbusy = false
    const mockRm = t.mock.method(fs, 'rmSync', (p, opts) => {
      const target = String(p)
      if (!injectedBackupEbusy && path.dirname(target) === out && path.basename(target).startsWith('.pack-backup-')) {
        injectedBackupEbusy = true
        throw Object.assign(new Error('EBUSY removing backupDir'), { code: 'EBUSY', syscall: 'rm' })
      }
      return realRmSync(p, opts)
    })
    try {
      assert.throws(
        () => publishPackArtifacts(out, {
          archives: [{ file: slot0File, bytes: v2Bytes }],
          admitted: [{ ...sampleReceipt(0), verified: '2.5.1-v2' }],
        }),
        err => err?.code === 'EBUSY',
      )
      assert.equal(injectedBackupEbusy, true)
    } finally {
      mockRm.mock.restore()
    }

    // COMMITTED WAL and backupDir MUST still be on disk (WAL NOT unlinked prematurely!)
    assert.equal(fs.existsSync(txPath), true, 'EBUSY on backupDir removal must leave COMMITTED .pack-tx.json on disk')
    const tx = JSON.parse(fs.readFileSync(txPath, 'utf8'))
    assert.equal(tx.phase, 'COMMITTED')
    assert.equal(fs.existsSync(path.join(out, tx.backupDir)), true)

    // Next recoverPackPublication retries cleanly and removes backupDir, stageDir, and .pack-tx.json!
    const rec = recoverPackPublication(out)
    assert.deepEqual(rec, { status: 'recovered', action: 'cleaned_committed', txId: tx.txId })
    assert.equal(fs.existsSync(txPath), false)
    assert.equal(fs.existsSync(path.join(out, tx.backupDir)), false)
    assert.equal(fs.existsSync(path.join(out, tx.stageDir)), false)
    const snap = readPublishedPack(out)
    assert.deepEqual(snap.archives[slot0File].bytes, v2Bytes)
  }

  // Case C: Exact syscall sequence trace on healthy post-commit cleanup
  {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r7-dshr9-order-trace-'))
    t.after(() => __ufWinSafeRm(out))
    publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: v1Bytes }], admitted: [sampleReceipt(0)] })

    const sumsPath = path.join(out, 'SHA256SUMS.json')
    const txPath = path.join(out, '.pack-tx.json')
    const events = []
    let postCommit = false
    const realRename = fs.renameSync
    const realRm = fs.rmSync
    const realFsync = fs.fsyncSync

    const mRename = t.mock.method(fs, 'renameSync', (from, to) => {
      const res = realRename(from, to)
      if (String(to) === sumsPath) postCommit = true
      else if (postCommit && String(to) === txPath) events.push('write-committed-wal')
      return res
    })
    const mRm = t.mock.method(fs, 'rmSync', (p, opts) => {
      if (postCommit && path.dirname(String(p)) === out) {
        const base = path.basename(String(p))
        if (base.startsWith('.pack-backup-')) events.push('rm-backupDir')
        else if (base.startsWith('.pack-stage-')) events.push('rm-stageDir')
        else if (base === '.pack-tx.json') events.push('rm-wal')
      }
      return realRm(p, opts)
    })
    const mFsync = t.mock.method(fs, 'fsyncSync', fd => {
      if (postCommit && fs.fstatSync(fd).isDirectory()) {
        events.push('syncDir')
      }
      return realFsync(fd)
    })
    try {
      publishPackArtifacts(out, {
        archives: [{ file: slot0File, bytes: v2Bytes }],
        admitted: [{ ...sampleReceipt(0), verified: '2.5.1-v2' }],
      })
    } finally {
      mRename.mock.restore()
      mRm.mock.restore()
      mFsync.mock.restore()
    }
    assert.deepEqual(events, [
      'syncDir',             // commit point syncDirectory(out)
      'write-committed-wal', // Step 1: persist COMMITTED WAL
      'syncDir',             // Step 1: syncDirectory(out)
      'rm-backupDir',        // Step 2: remove backupDir
      'rm-stageDir',         // Step 2: remove stageDir
      'syncDir',             // Step 2: syncDirectory(out) BEFORE unlinking WAL
      'rm-wal',              // Step 3: unlink .pack-tx.json
      'syncDir',             // Step 3: final syncDirectory(out)
    ])
  }
})

// =============================================================================
// 10. [Pi R6 #10] packLines({ check: true }) ALWAYS invokes readPublishedPack(out, { verify: true })
//     unconditionally so missing BOTH manifests fails closed with PACK_MANIFEST_MISSING
// =============================================================================
test('[Pi R6 #10] packLines({ out, check: true }) unconditionally verifies published pack and fails closed with PACK_MANIFEST_MISSING when both manifests are absent', t => {
  // Case A: Empty out dir (missing BOTH OPENCODE-COMPATIBILITY.json and SHA256SUMS.json) -> PACK_MANIFEST_MISSING
  {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r7-pir6-10-empty-'))
    t.after(() => __ufWinSafeRm(out))
    assert.throws(
      () => packLines([0], { out, check: true }),
      err => err?.code === 'PACK_MANIFEST_MISSING',
      'packLines({ out, check: true }) must fail closed with PACK_MANIFEST_MISSING on empty out dir',
    )
  }

  // Case B: Out dir with archive present but BOTH manifests deleted -> PACK_MANIFEST_MISSING
  {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r7-pir6-10-nomanifests-'))
    t.after(() => __ufWinSafeRm(out))
    const slot0File = slotArchiveName(0)
    publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: makeSlotTgz(0, { marker: 'ARCHIVE' }) }], admitted: [sampleReceipt(0)] })
    fs.unlinkSync(path.join(out, 'OPENCODE-COMPATIBILITY.json'))
    fs.unlinkSync(path.join(out, 'SHA256SUMS.json'))
    assert.throws(
      () => packLines([0], { out, check: true }),
      err => err?.code === 'PACK_MANIFEST_MISSING',
    )
  }

  // Case C: Out dir with tampered archive -> PACK_INTEGRITY_MISMATCH
  {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r7-pir6-10-tampered-'))
    t.after(() => __ufWinSafeRm(out))
    const slot0File = slotArchiveName(0)
    publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: makeSlotTgz(0, { marker: 'VALID' }) }], admitted: [sampleReceipt(0)] })
    fs.writeFileSync(path.join(out, slot0File), Buffer.from('TAMPERED\n'))
    assert.throws(
      () => packLines([0], { out, check: true }),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH',
    )
  }

  // Case D: Valid published pack (even read-only chmod 0o555!) passes packLines([0], { out, check: true })
  {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r7-pir6-10-valid-'))
    t.after(() => {
      try { fs.chmodSync(out, 0o700) } catch {}
      try { fs.chmodSync(path.join(out, '.pack-manifest.lock'), 0o600) } catch {}
      fs.rmSync(out, { recursive: true, force: true })
    })
    packLines([0], { out })
    if (process.platform !== 'win32' && typeof process.getuid === 'function' && process.getuid() !== 0) {
      fs.chmodSync(path.join(out, '.pack-manifest.lock'), 0o444)
      fs.chmodSync(out, 0o555)
    }
    const checked = packLines([0], { out, check: true })
    assert.equal(checked.admitted.length, 1)
    assert.equal(checked.admitted[0].slot, 0)
  }
})
