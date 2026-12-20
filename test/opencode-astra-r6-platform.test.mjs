// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { fileURLToPath, pathToFileURL } from 'node:url'
import test from 'node:test'
import { windowsLaunchSpec } from '../platform/sandbox.mjs'
import {
  buildPowerShellFallbackLaunch,
  cleanupStagedPayloadFile,
  cleanupStagedPayloadWithRetry,
  encodeLauncherPayloadBuffer,
  forgetStagedPayloadIdentity,
  getPendingStagedPayloadCleanups,
  getStagedPayloadIdentity,
  retryPendingStagedPayloadCleanups,
  runStagedWindowsLauncher,
  stageWindowsOuterPayload,
  writeLauncherPayloadFile,
} from '../platform/native/windows.mjs'

const native = name => fileURLToPath(new URL('../platform/native/' + name, import.meta.url))

function tempFixture(t, prefix = 'opencode-astra-r6-') {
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

function makeSuccessMxcSdkHook() {
  const sdk = `import { PassThrough } from 'node:stream'
    export const getPlatformSupport = () => ({ isSupported: true, availableMethods: ['processcontainer'] })
    export async function spawn(request) {
      const stdout = new PassThrough(), stderr = new PassThrough(), stdin = new PassThrough()
      stdout.end(JSON.stringify({ ok: true, command: request.command }))
      stderr.end()
      return { standardInput: stdin, standardOutput: stdout, standardError: stderr,
        wait: async () => ({ exitCode: 0, timedOut: false }), dispose() {} }
    }`
  return `import { registerHooks } from 'node:module'
    registerHooks({
      resolve(s, c, next) {
        return s === '@microsoft/mxc-sdk/v1'
          ? { url: ${JSON.stringify('data:text/javascript,' + encodeURIComponent(sdk))}, shortCircuit: true }
          : next(s, c)
      },
    })`
}

// =============================================================================
// [OC R6 P2 #16] MXC consumer preserves validated outerPayloadIdentity and uses
// strict identity-bound cleanupStagedPayloadFile in BOTH initial removal AND
// finally (never bare pathname fs.rmSync/unlinkSync).
// =============================================================================
test('[OC R6 P2 #16] mxc.mjs preserves full validated outerPayloadIdentity and never deletes replaced files on EBUSY retry in finally', t => {
  const fx = tempFixture(t, 'opencode-r6-mxc-identity-')
  const mxcSrc = fs.readFileSync(native('mxc.mjs'), 'utf8')

  // 1) Static contract checks: zero boolean outerPayloadOwned, zero pathname rmSync/unlinkSync on outerPayloadFile.
  assert.doesNotMatch(mxcSrc, /\bouterPayloadOwned\b/, 'mxc.mjs must not reduce validated identity to a boolean flag')
  assert.doesNotMatch(mxcSrc, /rmSync\(\s*outerPayloadFile/, 'mxc.mjs must never unlink outerPayloadFile by bare pathname')
  assert.doesNotMatch(mxcSrc, /unlinkSync\(\s*outerPayloadFile/, 'mxc.mjs must never unlink outerPayloadFile by bare pathname')
  assert.match(mxcSrc, /readWindowsOuterPayload\(outerPayloadFile, identity => \{ outerPayloadIdentity = identity \}\)/)
  assert.match(mxcSrc, /cleanupStagedPayloadFile\(outerPayloadFile, outerPayloadIdentity, \{ kind: 'outer' \}\)/)
  assert.match(mxcSrc, /cleanupStagedPayloadWithRetry\(outerPayloadFile, outerPayloadIdentity,[\s\S]*kind: 'outer'/)

  const spec = windowsLaunchSpec('mxc-processcontainer', fx.winPolicy)
  const sdkHook = makeSuccessMxcSdkHook()

  // 2) Live child-process repro (different-inode replacement after initial EBUSY):
  //    First unlinkSync fails with EBUSY AND replaces outerPayloadFile with a new file;
  //    mxc.mjs's finally retry MUST detect identity mismatch and preserve the replacement!
  const stagedDiffInode = stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', 'orig-diff'])
  const swapDiffHook = `import fs from 'node:fs'
    const target = ${JSON.stringify(stagedDiffInode)}
    const tmpSwap = ${JSON.stringify(path.join(fx.cacheDir, 'replacement-diff.tmp'))}
    const origUnlink = fs.unlinkSync.bind(fs)
    let triggered = false
    fs.unlinkSync = function(p) {
      if (!triggered && String(p) === target) {
        triggered = true
        fs.writeFileSync(tmpSwap, 'REPLACEMENT_DIFFERENT_INODE_MUST_SURVIVE', { mode: 0o600 })
        fs.renameSync(tmpSwap, target)
        throw Object.assign(new Error('EBUSY: initial unlink busy'), { code: 'EBUSY' })
      }
      return origUnlink(p)
    }`
  const resDiff = spawnSync(
    process.execPath,
    [
      '--import', 'data:text/javascript,' + encodeURIComponent(sdkHook),
      '--import', 'data:text/javascript,' + encodeURIComponent(swapDiffHook),
      native('mxc.mjs'), '--payload-file', stagedDiffInode,
    ],
    { encoding: 'utf8' },
  )
  assert.equal(resDiff.status, 0, resDiff.stderr)
  assert.equal(fs.existsSync(stagedDiffInode), true, 'replacement file on new inode must survive mxc.mjs finally retry')
  assert.equal(fs.readFileSync(stagedDiffInode, 'utf8'), 'REPLACEMENT_DIFFERENT_INODE_MUST_SURVIVE')
  fs.unlinkSync(stagedDiffInode)

  // 3) Live child-process repro (SAME-inode replacement after initial EBUSY):
  //    First unlinkSync fails with EBUSY AND overwrites outerPayloadFile in-place (same dev+ino);
  //    mxc.mjs's finally retry MUST detect size/SHA-256 mismatch and preserve the replacement!
  const stagedSameInode = stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', 'orig-same'])
  const origBytesLen = fs.statSync(stagedSameInode).size
  const sameLenReplacement = 'X'.repeat(origBytesLen)
  const swapSameHook = `import fs from 'node:fs'
    const target = ${JSON.stringify(stagedSameInode)}
    const replacement = ${JSON.stringify(sameLenReplacement)}
    const origUnlink = fs.unlinkSync.bind(fs)
    let triggered = false
    fs.unlinkSync = function(p) {
      if (!triggered && String(p) === target) {
        triggered = true
        const fd = fs.openSync(target, 'r+'); fs.ftruncateSync(fd, 0)
        try { fs.writeFileSync(fd, replacement) } finally { fs.closeSync(fd) }
        throw Object.assign(new Error('EBUSY: initial unlink busy'), { code: 'EBUSY' })
      }
      return origUnlink(p)
    }`
  const resSame = spawnSync(
    process.execPath,
    [
      '--import', 'data:text/javascript,' + encodeURIComponent(sdkHook),
      '--import', 'data:text/javascript,' + encodeURIComponent(swapSameHook),
      native('mxc.mjs'), '--payload-file', stagedSameInode,
    ],
    { encoding: 'utf8' },
  )
  assert.equal(resSame.status, 0, resSame.stderr)
  assert.equal(fs.existsSync(stagedSameInode), true, 'same-inode same-size replacement must survive mxc.mjs finally retry via SHA-256')
  assert.equal(fs.readFileSync(stagedSameInode, 'utf8'), sameLenReplacement)
  fs.unlinkSync(stagedSameInode)

  // 4) Live child-process repro (transient EBUSY clears before finally, original unchanged):
  //    Initial cleanup returns retry, mxc.mjs still runs cleanly, and finally removes the original!
  const stagedTransient = stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', 'orig-transient'])
  const transientHook = `import fs from 'node:fs'
    const target = ${JSON.stringify(stagedTransient)}
    const origUnlink = fs.unlinkSync.bind(fs)
    let failedOnce = false
    fs.unlinkSync = function(p) {
      if (!failedOnce && String(p) === target) {
        failedOnce = true
        throw Object.assign(new Error('EBUSY: transient antivirus lock'), { code: 'EBUSY' })
      }
      return origUnlink(p)
    }`
  const resTransient = spawnSync(
    process.execPath,
    [
      '--import', 'data:text/javascript,' + encodeURIComponent(sdkHook),
      '--import', 'data:text/javascript,' + encodeURIComponent(transientHook),
      native('mxc.mjs'), '--payload-file', stagedTransient,
    ],
    { encoding: 'utf8' },
  )
  assert.equal(resTransient.status, 0, resTransient.stderr)
  assert.equal(fs.existsSync(stagedTransient), false, 'transient EBUSY must be retried and removed in mxc.mjs finally once lock clears')
})

// =============================================================================
// [OC R6 P2 #17] Pre-create EACCES / EEXIST / EPERM before openSync(O_CREAT | O_EXCL)
// creates a file MUST NEVER call rmSync, unlinkSync, or any cleanup helper.
// =============================================================================
test('[OC R6 P2 #17] Pre-create EACCES/EEXIST/EPERM before openSync(O_CREAT|O_EXCL) never invokes rmSync, unlinkSync, or cleanup', t => {
  const fx = tempFixture(t, 'opencode-r6-precreate-eacces-')
  const spec = windowsLaunchSpec('mxc-processcontainer', fx.winPolicy)
  const binContent = encodeLauncherPayloadBuffer({
    policy: { ...spec, tier: 'restricted-token-acl-job' },
    program: 'C:\\Windows\\System32\\cmd.exe',
    commandLine: '"C:\\Windows\\System32\\cmd.exe" /c echo ok',
    cwd: 'C:\\work',
  })

  // Structural verification: windows.mjs tracks createdFd = false -> true only after openSync,
  // and has ZERO fs.rmSync(file in staging helpers.
  const winSrc = fs.readFileSync(native('windows.mjs'), 'utf8')
  const writeHelper = winSrc.match(/function writeExclusiveStagedPayloadFile\([\s\S]*?\n\}/)
  assert.ok(writeHelper)
  const writeHelperCode = writeHelper[0].replace(/^\s*\/\/.*$/gm, '')
  assert.match(writeHelperCode, /let createdFd = false/)
  assert.match(writeHelperCode, /fd = fs\.openSync\(file, openFlags, 0o600\)\s*createdFd = true/)
  assert.doesNotMatch(writeHelperCode, /rmSync|unlinkSync/, 'writeExclusiveStagedPayloadFile must never call rmSync or unlinkSync directly')

  const origOpenSync = fs.openSync
  const origRmSync = fs.rmSync
  const origUnlinkSync = fs.unlinkSync

  for (const errorCode of ['EACCES', 'EEXIST', 'EPERM']) {
    let rmCalls = 0
    let unlinkCalls = 0
    const createdPreexisting = []

    const rmSpy = t.mock.method(fs, 'rmSync', (...args) => {
      rmCalls++
      return origRmSync(...args)
    })
    const unlinkSpy = t.mock.method(fs, 'unlinkSync', (...args) => {
      unlinkCalls++
      return origUnlinkSync(...args)
    })
    const openMock = t.mock.method(fs, 'openSync', (target, flags, mode) => {
      const file = String(target)
      if (file.includes('.unitflow-launcher-cache') && (flags & fs.constants.O_CREAT)) {
        // Place a real pre-existing file at target BEFORE throwing pre-create error
        // to prove zero cleanup touches an uncreated path!
        fs.writeFileSync(file, `PREEXISTING_${errorCode}`, { mode: 0o600 })
        createdPreexisting.push(file)
        throw Object.assign(new Error(`${errorCode}: open failed before creation`), { code: errorCode })
      }
      return origOpenSync(target, flags, mode)
    })

    try {
      assert.throws(
        () => stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', errorCode]),
        { code: errorCode },
      )
      assert.throws(
        () => writeLauncherPayloadFile({ stateDirectory: fx.state, content: binContent, extension: 'bin' }),
        { code: errorCode },
      )
      assert.throws(
        () => writeLauncherPayloadFile({
          stateDirectory: fx.state,
          content: '{"__unitflowStagedPayload":"v1","b":"AAAA"}',
          extension: 'json',
        }),
        { code: errorCode },
      )
    } finally {
      openMock.mock.restore()
      rmSpy.mock.restore()
      unlinkSpy.mock.restore()
    }

    assert.equal(rmCalls, 0, `pre-create ${errorCode} MUST make zero fs.rmSync calls`)
    assert.equal(unlinkCalls, 0, `pre-create ${errorCode} MUST make zero fs.unlinkSync calls`)
    assert.equal(createdPreexisting.length, 3)
    for (const file of createdPreexisting) {
      assert.equal(fs.existsSync(file), true, `pre-existing file must survive pre-create ${errorCode}`)
      assert.equal(fs.readFileSync(file, 'utf8'), `PREEXISTING_${errorCode}`)
      assert.equal(getStagedPayloadIdentity(file), null, 'pre-create error must not register staged identity')
      fs.unlinkSync(file)
    }
  }
})

// =============================================================================
// [DSH R8 #18] Staging captures (dev, ino, size) via fstatSync(fd) WHILE holding
// open O_CREAT | O_EXCL handle BEFORE closing fd, hashes Buffer BEFORE writing,
// and in catch blocks uses ONLY strict identity+size+SHA-256 cleanup so
// concurrent replacement files survive staging failures untouched.
// =============================================================================
test('[DSH R8 #18] Staging captures (dev, ino, size) from fstatSync(fd) before closeSync and preserves replacement files on post-create staging failure', t => {
  const fx = tempFixture(t, 'opencode-r6-staging-identity-')
  const spec = windowsLaunchSpec('mxc-processcontainer', fx.winPolicy)
  const origOpenSync = fs.openSync
  const origWriteSync = fs.writeSync
  const origFstatSync = fs.fstatSync
  const origCloseSync = fs.closeSync

  // 1) Normal staging calls fstatSync(fd, { bigint: true }) strictly BEFORE closeSync(fd) on the exact O_CREAT|O_EXCL fd.
  const events = []
  let trackedFd = null
  const openTrace = t.mock.method(fs, 'openSync', (target, flags, mode) => {
    const fd = origOpenSync(target, flags, mode)
    if (String(target).includes('outer-payload-') && (flags & fs.constants.O_CREAT) && (flags & fs.constants.O_EXCL)) {
      trackedFd = fd
      events.push('open-excl')
    }
    return fd
  })
  const fstatTrace = t.mock.method(fs, 'fstatSync', (fd, opts) => {
    if (fd === trackedFd && opts?.bigint) events.push('fstat-bigint')
    return origFstatSync(fd, opts)
  })
  const closeTrace = t.mock.method(fs, 'closeSync', fd => {
    if (fd === trackedFd) events.push('close')
    return origCloseSync(fd)
  })
  let normalFile
  try {
    normalFile = stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', 'order-check'])
  } finally {
    openTrace.mock.restore()
    fstatTrace.mock.restore()
    closeTrace.mock.restore()
  }
  assert.deepEqual(events, ['open-excl', 'fstat-bigint', 'close'],
    'fstatSync(fd, { bigint: true }) MUST occur while holding the open O_CREAT|O_EXCL fd BEFORE closeSync(fd)')
  fs.unlinkSync(normalFile)

  // 2) Post-create ENOSPC where file is replaced on a DIFFERENT inode right after closeSync(fd) ->
  //    strict cleanup detects mismatch and PRESERVES replacement!
  let swappedDiffFile = null
  let createdFdDiff = null
  const openDiff = t.mock.method(fs, 'openSync', (target, flags, mode) => {
    const fd = origOpenSync(target, flags, mode)
    if (String(target).includes('outer-payload-') && (flags & fs.constants.O_CREAT)) {
      createdFdDiff = fd
      swappedDiffFile = String(target)
    }
    return fd
  })
  const writeDiff = t.mock.method(fs, 'writeSync', (fd, buf, off, len, pos) => {
    if (fd === createdFdDiff) {
      origWriteSync(fd, buf, off ?? 0, 12, pos)
      throw Object.assign(new Error('ENOSPC: partial write'), { code: 'ENOSPC' })
    }
    return origWriteSync(fd, buf, off, len, pos)
  })
  const closeDiff = t.mock.method(fs, 'closeSync', fd => {
    const res = origCloseSync(fd)
    if (fd === createdFdDiff && swappedDiffFile) {
      createdFdDiff = null
      const tmp = path.join(fx.cacheDir, 'r8-swap-diff.tmp')
      fs.writeFileSync(tmp, 'DIFFERENT_INODE_REPLACEMENT', { mode: 0o600 })
      fs.renameSync(tmp, swappedDiffFile)
    }
    return res
  })
  try {
    assert.throws(
      () => stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', 'swap-diff']),
      { code: 'ENOSPC' },
    )
  } finally {
    openDiff.mock.restore()
    writeDiff.mock.restore()
    closeDiff.mock.restore()
  }
  assert.ok(swappedDiffFile)
  assert.equal(fs.existsSync(swappedDiffFile), true, 'replacement on new inode must survive post-create ENOSPC rollback')
  assert.equal(fs.readFileSync(swappedDiffFile, 'utf8'), 'DIFFERENT_INODE_REPLACEMENT')
  fs.unlinkSync(swappedDiffFile)

  // 3) Post-create ENOSPC where file is overwritten IN-PLACE on the EXACT SAME INODE
  //    with the EXACT SAME 12-BYTE LENGTH right after closeSync(fd) ->
  //    strict SHA-256 verification (against pre-computed Buffer prefix!) MUST preserve replacement!
  let swappedSameFile = null
  let createdFdSame = null
  const openSame = t.mock.method(fs, 'openSync', (target, flags, mode) => {
    const fd = origOpenSync(target, flags, mode)
    if (String(target).includes('payload-') && (flags & fs.constants.O_CREAT)) {
      createdFdSame = fd
      swappedSameFile = String(target)
    }
    return fd
  })
  const writeSame = t.mock.method(fs, 'writeSync', (fd, buf, off, len, pos) => {
    if (fd === createdFdSame) {
      origWriteSync(fd, buf, off ?? 0, 12, pos)
      throw Object.assign(new Error('ENOSPC: partial write same inode'), { code: 'ENOSPC' })
    }
    return origWriteSync(fd, buf, off, len, pos)
  })
  const closeSame = t.mock.method(fs, 'closeSync', fd => {
    const res = origCloseSync(fd)
    if (fd === createdFdSame && swappedSameFile) {
      createdFdSame = null
      const wfd = origOpenSync(swappedSameFile, 'r+'); fs.ftruncateSync(wfd, 0)
      try { fs.writeFileSync(wfd, 'KEEP_12BYTES') } finally { origCloseSync(wfd) }
    }
    return res
  })
  try {
    assert.throws(
      () => writeLauncherPayloadFile({
        stateDirectory: fx.state,
        content: '{"__unitflowStagedPayload":"v1","b":"AAAA"}',
        extension: 'json',
      }),
      { code: 'ENOSPC' },
    )
  } finally {
    openSame.mock.restore()
    writeSame.mock.restore()
    closeSame.mock.restore()
  }
  assert.ok(swappedSameFile)
  assert.equal(fs.existsSync(swappedSameFile), true, 'same-inode same-size replacement must survive ENOSPC rollback via Buffer SHA-256')
  assert.equal(fs.readFileSync(swappedSameFile, 'utf8'), 'KEEP_12BYTES')
  fs.unlinkSync(swappedSameFile)
})

// =============================================================================
// [DSH R8 #19] cleanupStagedPayloadFile checks st.size !== expectedIdentity.size
// BEFORE reading ANY bytes (zero-read short-circuit!) and bounds reads to
// Number(expectedIdentity.size) + 1 bytes via fs.readSync loop (returning
// 'mismatch', NEVER 'retry', if file grew during read!).
// =============================================================================
test('[DSH R8 #19] cleanupStagedPayloadFile short-circuits with zero bytes read on size mismatch and bounds readSync to expectedSize + 1 bytes', t => {
  const fx = tempFixture(t, 'opencode-r6-bounded-read-')
  const spec = windowsLaunchSpec('mxc-processcontainer', fx.winPolicy)

  // 1) Grown file on disk (same inode): ZERO bytes read, returns { status: 'mismatch', removed: false }.
  let outerId = null
  const grownFile = stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', 'small'], {
    onStaged: (_f, snap) => { outerId = snap },
  })
  assert.ok(outerId)
  assert.equal(typeof outerId.size, 'bigint')
  const origSize = outerId.size
  // Grow file in-place (preserving dev/ino) to 2 MiB!
  const appendFd = fs.openSync(grownFile, fs.constants.O_WRONLY | fs.constants.O_APPEND)
  try { fs.writeSync(appendFd, Buffer.alloc(2 * 1024 * 1024, 0x41)) } finally { fs.closeSync(appendFd) }
  assert.ok(fs.statSync(grownFile, { bigint: true }).size > origSize)

  const origReadSync = fs.readSync
  const origReadFileSync = fs.readFileSync
  const origLstatSync = fs.lstatSync
  const origFstatSync = fs.fstatSync

  let readSyncCalls = 0
  let readFileSyncCalls = 0
  const rSpy1 = t.mock.method(fs, 'readSync', (...args) => { readSyncCalls++; return origReadSync(...args) })
  const rfSpy1 = t.mock.method(fs, 'readFileSync', (...args) => { readFileSyncCalls++; return origReadFileSync(...args) })
  let res1
  try {
    res1 = cleanupStagedPayloadFile(grownFile, outerId, { kind: 'outer' })
  } finally {
    rSpy1.mock.restore()
    rfSpy1.mock.restore()
  }
  assert.deepEqual(res1, { status: 'mismatch', removed: false })
  assert.equal(readSyncCalls, 0, 'grown file must short-circuit with ZERO fs.readSync calls')
  assert.equal(readFileSyncCalls, 0, 'cleanupStagedPayloadFile must never call unbounded fs.readFileSync')
  assert.equal(fs.existsSync(grownFile), true)

  // 2) TOCTOU growth between pre-open lstatSync and handle fstatSync(fd):
  //    lstatSync reports old size so openNoFollow runs, THEN fstatSync(fd) sees grown st.size ->
  //    MUST short-circuit BEFORE reading ANY bytes!
  let readSyncAfterFstat = 0
  let fstatSeen = 0
  const lstatLie = t.mock.method(fs, 'lstatSync', (p, opts) => {
    const res = origLstatSync(p, opts)
    if (res && String(p) === grownFile && opts?.bigint) {
      return Object.assign(Object.create(Object.getPrototypeOf(res)), res, { size: origSize })
    }
    return res
  })
  const fstatSpy = t.mock.method(fs, 'fstatSync', (fd, opts) => {
    if (opts?.bigint) fstatSeen++
    return origFstatSync(fd, opts)
  })
  const rSpy2 = t.mock.method(fs, 'readSync', (...args) => { readSyncAfterFstat++; return origReadSync(...args) })
  let res2
  try {
    res2 = cleanupStagedPayloadFile(grownFile, outerId, { kind: 'outer' })
  } finally {
    lstatLie.mock.restore()
    fstatSpy.mock.restore()
    rSpy2.mock.restore()
  }
  assert.ok(fstatSeen >= 1, 'fstatSync(fd, { bigint: true }) must inspect the opened handle')
  assert.deepEqual(res2, { status: 'mismatch', removed: false })
  assert.equal(readSyncAfterFstat, 0, 'fstatSync size mismatch MUST short-circuit with ZERO bytes read')
  assert.equal(fs.existsSync(grownFile), true)
  fs.unlinkSync(grownFile)

  // 3) Concurrent growth AFTER fstatSync matched:
  //    Both lstatSync & fstatSync report expectedSize (64n), while actual file has 256 KiB ->
  //    bounded fs.readSync loop MUST read AT MOST expectedSize + 1 = 65 bytes and return
  //    { status: 'mismatch', removed: false } (NEVER 'retry'!)!
  const payload64 = Buffer.alloc(64, 0x42)
  let id64 = null
  const file64 = writeLauncherPayloadFile({
    stateDirectory: fx.state,
    content: payload64,
    extension: 'bin',
    onSnapshot: snap => { id64 = snap },
  })
  assert.equal(id64.size, 64n)
  // Grow on disk to 256 KiB + 64 bytes on same inode:
  const afd = fs.openSync(file64, fs.constants.O_WRONLY | fs.constants.O_APPEND)
  try { fs.writeSync(afd, Buffer.alloc(256 * 1024, 0x43)) } finally { fs.closeSync(afd) }

  let bytesRequested = 0
  let bytesRead = 0
  const lstatLie64 = t.mock.method(fs, 'lstatSync', (p, opts) => {
    const res = origLstatSync(p, opts)
    if (res && String(p) === file64 && opts?.bigint) {
      return Object.assign(Object.create(Object.getPrototypeOf(res)), res, { size: 64n })
    }
    return res
  })
  const fstatLie64 = t.mock.method(fs, 'fstatSync', (fd, opts) => {
    const res = origFstatSync(fd, opts)
    if (res && opts?.bigint && res.dev === id64.dev && res.ino === id64.ino) {
      return Object.assign(Object.create(Object.getPrototypeOf(res)), res, { size: 64n })
    }
    return res
  })
  const readSpy64 = t.mock.method(fs, 'readSync', (fd, buf, off, len, pos) => {
    bytesRequested += len
    const n = origReadSync(fd, buf, off, len, pos)
    bytesRead += n
    return n
  })
  let res3
  try {
    res3 = cleanupStagedPayloadFile(file64, id64, { kind: 'inner' })
  } finally {
    lstatLie64.mock.restore()
    fstatLie64.mock.restore()
    readSpy64.mock.restore()
  }
  assert.deepEqual(res3, { status: 'mismatch', removed: false }, 'file growing during read must return mismatch, NEVER retry')
  assert.ok(bytesRequested <= 65, `bounded read must request at most expectedSize + 1 (65) bytes, requested ${bytesRequested}`)
  assert.equal(bytesRead, 65, `bounded read must stop immediately at 65 bytes (expectedSize + 1), read ${bytesRead}`)
  assert.equal(fs.existsSync(file64), true)
  fs.unlinkSync(file64)

  // 4) Kind enforcement & missing-size identity rejection:
  let innerId = null
  const innerFile = writeLauncherPayloadFile({
    stateDirectory: fx.state,
    content: Buffer.from('UFWL1BIN_KIND_TEST'),
    extension: 'bin',
    onSnapshot: snap => { innerId = snap },
  })
  assert.deepEqual(cleanupStagedPayloadFile(innerFile, innerId, { kind: 'outer' }), { status: 'mismatch', removed: false })
  assert.deepEqual(
    cleanupStagedPayloadFile(innerFile, { dev: innerId.dev, ino: innerId.ino, sha256: innerId.sha256 }, { kind: 'inner' }),
    { status: 'mismatch', removed: false },
    'identity without bigint size must be rejected',
  )
  assert.deepEqual(cleanupStagedPayloadFile(innerFile, innerId, { kind: 'inner' }), { status: 'removed', removed: true })
  assert.equal(fs.existsSync(innerFile), false)
})

// =============================================================================
// [Pi R5 #14] runStagedWindowsLauncher & main() retry on EBUSY/EPERM/EACCES
// with bounded retries, preserve identity without forgetStagedPayloadIdentity
// when still retry, enqueue in pendingCleanupPayloads, and drain via
// retryPendingStagedPayloadCleanups(), subsequent runs, & process.once('exit').
// =============================================================================
test('[Pi R5 #14] runStagedWindowsLauncher retries transient EBUSY, retains persistent EBUSY in pendingCleanupPayloads without forgetting identity, and drains on retry/next-run/exit', async t => {
  const fx = tempFixture(t, 'opencode-r6-ebusy-queue-')
  const spec = windowsLaunchSpec('restricted-token-acl-job', fx.winPolicy)
  const binBytes = encodeLauncherPayloadBuffer({
    policy: spec,
    program: 'C:\\Windows\\System32\\cmd.exe',
    commandLine: '"C:\\Windows\\System32\\cmd.exe" /c echo pi-r5-14',
    cwd: 'C:\\work',
  })
  const origUnlinkSync = fs.unlinkSync

  // 1) Transient EBUSY clears on attempt 3 within bounded maxCleanupRetries -> removed & forgotten!
  const transientFile = writeLauncherPayloadFile({
    stateDirectory: fx.state,
    content: binBytes,
    extension: 'bin',
  })
  assert.ok(getStagedPayloadIdentity(transientFile))
  let transientFailures = 0
  const transientMock = t.mock.method(fs, 'unlinkSync', p => {
    if (String(p) === transientFile && transientFailures < 2) {
      transientFailures++
      throw Object.assign(new Error('EBUSY: busy during retry'), { code: 'EBUSY' })
    }
    return origUnlinkSync(p)
  })
  try {
    const code = await runStagedWindowsLauncher({
      launchVector: ['WindowsLauncher.exe', '--payload-file', transientFile],
      env: {},
      payloadFile: transientFile,
      maxCleanupRetries: 3,
      cleanupRetryDelayMs: 0,
      spawn: () => {
        const child = new EventEmitter()
        queueMicrotask(() => child.emit('close', 125))
        return child
      },
    })
    assert.equal(code, 125)
  } finally {
    transientMock.mock.restore()
  }
  assert.equal(transientFailures, 2)
  assert.equal(fs.existsSync(transientFile), false, 'transient EBUSY clearing within bounded retries must remove file')
  assert.equal(getStagedPayloadIdentity(transientFile), null, 'identity must be forgotten once removed')
  assert.equal(getPendingStagedPayloadCleanups().some(e => e.file === transientFile), false)

  // 2) Persistent EBUSY exhausts maxCleanupRetries -> DO NOT forgetStagedPayloadIdentity;
  //    retain in pendingCleanupPayloads; later retryPendingStagedPayloadCleanups() removes it!
  const persistentFile = writeLauncherPayloadFile({
    stateDirectory: fx.state,
    content: binBytes,
    extension: 'bin',
  })
  const persistentId = getStagedPayloadIdentity(persistentFile)
  assert.ok(persistentId)
  let persistentAttempts = 0
  const persistentMock = t.mock.method(fs, 'unlinkSync', p => {
    if (String(p) === persistentFile) {
      persistentAttempts++
      throw Object.assign(new Error('EBUSY: still locked'), { code: 'EBUSY' })
    }
    return origUnlinkSync(p)
  })
  try {
    await assert.rejects(
      () => runStagedWindowsLauncher({
        launchVector: ['missing.exe', '--payload-file', persistentFile],
        env: {},
        payloadFile: persistentFile,
        maxCleanupRetries: 2,
        cleanupRetryDelayMs: 0,
        spawn: () => { throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' }) },
      }),
      { code: 'ENOENT' },
    )
  } finally {
    persistentMock.mock.restore()
  }
  assert.equal(persistentAttempts, 3, 'should perform 1 initial + 2 retry attempts')
  assert.equal(fs.existsSync(persistentFile), true)
  assert.deepEqual(
    getStagedPayloadIdentity(persistentFile),
    persistentId,
    'forgetStagedPayloadIdentity MUST NOT be called when cleanup still returns retry',
  )
  assert.equal(
    getPendingStagedPayloadCleanups().some(e => e.file === persistentFile),
    true,
    'file still blocked by EBUSY must be retained in pendingCleanupPayloads',
  )

  // Now lock clears -> explicit retryPendingStagedPayloadCleanups() removes & forgets it!
  const drained = retryPendingStagedPayloadCleanups()
  assert.equal(drained.some(r => r.file === persistentFile && r.status === 'removed' && r.removed === true), true)
  assert.equal(fs.existsSync(persistentFile), false)
  assert.equal(getStagedPayloadIdentity(persistentFile), null)
  assert.equal(getPendingStagedPayloadCleanups().some(e => e.file === persistentFile), false)

  // 3) Persistent EPERM retained -> automatically drained on subsequent runStagedWindowsLauncher()!
  const queuedFile = writeLauncherPayloadFile({
    stateDirectory: fx.state,
    content: binBytes,
    extension: 'bin',
  })
  const epermMock = t.mock.method(fs, 'unlinkSync', p => {
    if (String(p) === queuedFile) {
      throw Object.assign(new Error('EPERM: transient lock'), { code: 'EPERM' })
    }
    return origUnlinkSync(p)
  })
  try {
    await runStagedWindowsLauncher({
      launchVector: ['WindowsLauncher.exe', '--payload-file', queuedFile],
      env: {},
      payloadFile: queuedFile,
      maxCleanupRetries: 1,
      cleanupRetryDelayMs: 0,
      spawn: () => {
        const child = new EventEmitter()
        queueMicrotask(() => child.emit('close', 1))
        return child
      },
    })
  } finally {
    epermMock.mock.restore()
  }
  assert.equal(fs.existsSync(queuedFile), true)
  assert.equal(getPendingStagedPayloadCleanups().some(e => e.file === queuedFile), true)

  // Subsequent run (exiting cleanly) automatically retries pending cleanups and removes queuedFile!
  await runStagedWindowsLauncher({
    launchVector: ['WindowsLauncher.exe'],
    env: {},
    spawn: () => {
      const child = new EventEmitter()
      queueMicrotask(() => child.emit('close', 0))
      return child
    },
  })
  assert.equal(fs.existsSync(queuedFile), false, 'subsequent runStagedWindowsLauncher must drain pendingCleanupPayloads')
  assert.equal(getPendingStagedPayloadCleanups().some(e => e.file === queuedFile), false)

  // 4) Replacement while queued in pendingCleanupPayloads -> retry detects mismatch,
  //    preserves replacement, and removes entry from queue + identity map!
  const replacedQueued = writeLauncherPayloadFile({
    stateDirectory: fx.state,
    content: binBytes,
    extension: 'bin',
  })
  const replacedId = getStagedPayloadIdentity(replacedQueued)
  const eaccesMock = t.mock.method(fs, 'unlinkSync', p => {
    if (String(p) === replacedQueued) {
      throw Object.assign(new Error('EACCES: locked'), { code: 'EACCES' })
    }
    return origUnlinkSync(p)
  })
  try {
    const res = cleanupStagedPayloadWithRetry(replacedQueued, replacedId, {
      kind: 'inner',
      maxRetries: 1,
      retryDelayMs: 0,
    })
    assert.equal(res.status, 'retry')
  } finally {
    eaccesMock.mock.restore()
  }
  assert.equal(getPendingStagedPayloadCleanups().some(e => e.file === replacedQueued), true)
  const wfd = fs.openSync(replacedQueued, 'r+'); fs.ftruncateSync(wfd, 0)
  try { fs.writeFileSync(wfd, 'REPLACED_WHILE_QUEUED') } finally { fs.closeSync(wfd) }
  const afterReplace = retryPendingStagedPayloadCleanups()
  assert.equal(afterReplace.some(r => r.file === replacedQueued && r.status === 'mismatch' && r.removed === false), true)
  assert.equal(fs.existsSync(replacedQueued), true)
  assert.equal(fs.readFileSync(replacedQueued, 'utf8'), 'REPLACED_WHILE_QUEUED')
  assert.equal(getPendingStagedPayloadCleanups().some(e => e.file === replacedQueued), false)
  assert.equal(getStagedPayloadIdentity(replacedQueued), null)
  fs.unlinkSync(replacedQueued)

  // 5) Real child-process verification of process.once('exit', ...) automatic drain!
  const windowsUrl = pathToFileURL(native('windows.mjs')).href
  const exitDrainScript = `
    import fs from 'node:fs'
    import { EventEmitter } from 'node:events'
    import { writeLauncherPayloadFile, runStagedWindowsLauncher, getPendingStagedPayloadCleanups } from ${JSON.stringify(windowsUrl)}
    const file = writeLauncherPayloadFile({
      stateDirectory: ${JSON.stringify(fx.state)},
      content: Buffer.from('UFWL1BIN_EXIT_HOOK_TEST'),
      extension: 'bin',
    })
    const origUnlink = fs.unlinkSync.bind(fs)
    let block = true
    fs.unlinkSync = p => {
      if (block && String(p) === file) throw Object.assign(new Error('EBUSY'), { code: 'EBUSY' })
      return origUnlink(p)
    }
    await runStagedWindowsLauncher({
      launchVector: ['WindowsLauncher.exe', '--payload-file', file],
      env: {},
      payloadFile: file,
      maxCleanupRetries: 1,
      cleanupRetryDelayMs: 0,
      spawn: () => {
        const child = new EventEmitter()
        queueMicrotask(() => child.emit('close', 125))
        return child
      },
    })
    if (!fs.existsSync(file)) throw new Error('Expected file to remain while EBUSY')
    if (getPendingStagedPayloadCleanups().length !== 1) throw new Error('Expected 1 pending cleanup entry')
    process.stdout.write(file)
    // Clear lock right before natural process exit WITHOUT manually calling retryPendingStagedPayloadCleanups!
    block = false
  `
  const childRes = spawnSync(process.execPath, ['--input-type=module', '-e', exitDrainScript], { encoding: 'utf8' })
  assert.equal(childRes.status, 0, childRes.stderr)
  const exitHookFile = childRes.stdout.trim()
  assert.ok(exitHookFile.includes('payload-'))
  assert.equal(fs.existsSync(exitHookFile), false, 'process.once(exit) hook MUST drain pendingCleanupPayloads automatically on exit')

  // 6) Static check on windows.mjs main() for handedOff & outerPayloadIdentity retry cleanup.
  const winSrc = fs.readFileSync(native('windows.mjs'), 'utf8')
  const mainFn = winSrc.match(/async function main\(\)\s*\{[\s\S]*?\n\}/)
  assert.ok(mainFn)
  assert.match(mainFn[0], /retryPendingStagedPayloadCleanups\(/)
  assert.match(mainFn[0], /cleanupStagedPayloadWithRetry\(outerPayloadFile, outerPayloadIdentity, \{ kind: 'outer' \}\)/)
  assert.match(mainFn[0], /let handedOff = false/)
  assert.match(mainFn[0], /if \(!handedOff && payloadFile && payloadIdentity\)\s*\{\s*cleanupStagedPayloadWithRetry\(payloadFile, payloadIdentity, \{ kind: 'inner' \}\)/)
  assert.match(winSrc, /process\.once\('exit',/)
})

// =============================================================================
// [Pi R5 P2 #15 == DSH R8 P2 #20] Multi-user safe Windows ACL grants directory
// in WindowsLauncher.cs + pinned JSON envelope validation.
// =============================================================================
test('[Pi R5 #15 / DSH R8 #20] WindowsLauncher.cs enforces admin-only %ProgramData% grants provisioning, verified per-user fallback, and cross-account writable Tier 3 fail-closed', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) IsCurrentProcessAdminOrSystem checks LocalSystemSid or WindowsBuiltInRole.Administrator.
  const isAdminFn = cs.match(/static bool IsCurrentProcessAdminOrSystem\(\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(isAdminFn)
  assert.match(isAdminFn[0], /WellKnownSidType\.LocalSystemSid/)
  assert.match(isAdminFn[0], /new WindowsPrincipal\(identity\)/)
  assert.match(isAdminFn[0], /WindowsBuiltInRole\.Administrator/)

  // 2) VerifySharedGrantsDirectorySecurity requires owner strictly in {SYSTEM, Administrators}
  //    (NEVER currentUserSid!) + non-reparse + non-null DACL + ALL-trustee inspection.
  const verifySharedFn = cs.match(/static void VerifySharedGrantsDirectorySecurity\(string grantsDir\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(verifySharedFn)
  const sharedCheck = verifySharedFn[0]
  assert.match(sharedCheck, /EnsureDirNotReparse\(grantsDir\);/)
  assert.match(sharedCheck, /if \(!IsAdminOrSystemSid\(dirOwner\)\)/)
  assert.doesNotMatch(sharedCheck, /dirOwner\.Equals\(currentUserSid\)/,
    'VerifySharedGrantsDirectorySecurity must NEVER accept a standard user SID as owner of machine-wide %ProgramData%\\UnitFlow\\grants')
  assert.match(sharedCheck, /if \(daclPtr == IntPtr\.Zero\)/)
  assert.match(sharedCheck, /SHARED_DIR_UNTRUSTED_WRITE_MASK/)
  assert.match(sharedCheck, /SHARED_DIR_FORBIDDEN_MASK/)

  // 3) BuildUserGrantsDirSecurity & VerifyUserGrantsDirectorySecurity lock down per-user grants dir
  //    to {SYSTEM, Administrators, currentUserSid} only.
  const buildUserFn = cs.match(/static DirectorySecurity BuildUserGrantsDirSecurity\(\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(buildUserFn)
  assert.match(buildUserFn[0], /ds\.SetAccessRuleProtection\(true, false\);/)
  assert.match(buildUserFn[0], /WellKnownSidType\.LocalSystemSid/)
  assert.match(buildUserFn[0], /WellKnownSidType\.BuiltinAdministratorsSid/)
  assert.match(buildUserFn[0], /currentUserSid/)
  assert.doesNotMatch(buildUserFn[0], /AuthenticatedUserSid|WorldSid|BuiltinUsersSid/)

  const verifyUserFn = cs.match(/static void VerifyUserGrantsDirectorySecurity\(string dir\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(verifyUserFn)
  const userCheck = verifyUserFn[0]
  assert.match(userCheck, /EnsureDirNotReparse\(dir\);/)
  assert.match(userCheck, /bool trustedOwner = IsAdminOrSystemSid\(dirOwner\) \|\|\s*\(currentUserSid != null && dirOwner\.Equals\(currentUserSid\)\);/)
  assert.match(userCheck, /if \(!trustedOwner\)/)
  assert.match(userCheck, /if \(daclPtr == IntPtr\.Zero\)/)
  assert.match(userCheck, /if \(IsAdminOrSystemSid\(acePrincipal\) \|\| \(currentUserSid != null && acePrincipal\.Equals\(currentUserSid\)\)\) continue;/)
  assert.match(userCheck, /if \(\(expandedMask & SHARED_DIR_UNTRUSTED_WRITE_MASK\) != 0\)/)

  const userDirFn = cs.match(/static string UserGrantsDirectory\(\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(userDirFn)
  assert.match(userDirFn[0], /Directory\.CreateDirectory\(dir, BuildUserGrantsDirSecurity\(\)\);/)
  assert.match(userDirFn[0], /VerifyUserGrantsDirectorySecurity\(dir\);/)

  // 4) EnsureSharedGrantsDir: verifies existing grantsDir with VerifySharedGrantsDirectorySecurity;
  //    when absent and !IsCurrentProcessAdminOrSystem(), returns null WITHOUT creating %ProgramData%\UnitFlow\grants;
  //    when absent and IsCurrentProcessAdminOrSystem(), creates with BuildStickySharedGrantsDirSecurity() + explicit owner!
  const ensureFn = cs.match(/static string EnsureSharedGrantsDir\(string baseDir\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(ensureFn)
  const eb = ensureFn[0]
  assert.match(eb, /if \(Directory\.Exists\(grantsDir\)\)/)
  assert.match(eb, /VerifySharedGrantsDirectorySecurity\(grantsDir\);/)
  assert.match(eb, /if \(!IsCurrentProcessAdminOrSystem\(\)\)\s*\{[\s\S]*return null;/)
  assert.match(eb, /DirectorySecurity ds = BuildStickySharedGrantsDirSecurity\(\);/)
  assert.match(eb, /ds\.SetOwner\(explicitOwner\);/)
  assert.match(eb, /Directory\.CreateDirectory\(grantsDir, ds\);/)
  // Ensure the non-admin return null happens strictly BEFORE any Directory.CreateDirectory call!
  const idxNotAdminReturn = eb.indexOf('if (!IsCurrentProcessAdminOrSystem())')
  const idxCreateDir = eb.indexOf('Directory.CreateDirectory(')
  assert.ok(idxNotAdminReturn > 0 && idxCreateDir > idxNotAdminReturn,
    'EnsureSharedGrantsDir MUST return null for non-admin BEFORE any Directory.CreateDirectory call in %ProgramData%')

  // 5) SharedGrantsDirectory(string workspacePath, bool needsIntegrityLabelLock) decision logic:
  //    [DSH R10 P2 #16] Per-user UserGrantsDirectory() fallback is allowed ONLY for self-owned workspaces;
  //    ANY cross-account launch (even Tier 2 or read-only Tier 3) fails closed requiring admin %ProgramData%.
  const sharedDirFn = cs.match(/static string SharedGrantsDirectory\(string workspacePath, bool needsIntegrityLabelLock\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(sharedDirFn)
  const sb = sharedDirFn[0]
  assert.match(sb, /sharedDir = EnsureSharedGrantsDir\(programData\);/)
  assert.match(sb, /if \(!String\.IsNullOrEmpty\(sharedDir\)\)\s*\{\s*return sharedDir;\s*\}/)
  assert.doesNotMatch(sb, /if \(!needsIntegrityLabelLock\)\s*\{\s*return UserGrantsDirectory\(\);\s*\}/)
  assert.match(sb, /SecurityIdentifier workspaceOwner = GetOwnerSid\(workspacePath\);/)
  assert.match(sb, /if \(workspaceOwner != null && currentUserSid != null && workspaceOwner\.Equals\(currentUserSid\)\)\s*\{\s*return UserGrantsDirectory\(\);\s*\}/)
  assert.match(sb, /throw new IOException\([\s\S]*Cross-account workspace launch requires an administrator-provisioned/)

  // Run() computes needsIntegrityLabelLock = !app && !readOnly and passes it to SharedGrantsDirectory!
  const runFn = cs.match(/public static int Run\(string tier,[\s\S]*?\n    \}/)
  assert.ok(runFn)
  assert.match(runFn[0], /bool needsIntegrityLabelLock = !app && !readOnly;/)
  assert.match(runFn[0], /string sharedDirectory = SharedGrantsDirectory\(workspace, needsIntegrityLabelLock\);/)

  // 6) Exhaustive multi-user decision matrix verification mirroring SharedGrantsDirectory():
  const SYSTEM = 'S-1-5-18'
  const ADMINS = 'S-1-5-32-544'
  const USER_A = 'S-1-5-21-1000-2000-3000-1001'
  const USER_B = 'S-1-5-21-1000-2000-3000-1002'

  function resolveGrantsDirModel({ programDataState, isAdmin, currentUser, workspaceOwner, tier, readOnly }) {
    const isAdminOrSystemOwner = owner => owner === SYSTEM || owner === ADMINS
    let sharedDir = null
    if (programDataState.exists) {
      if (isAdminOrSystemOwner(programDataState.owner) && programDataState.validStickyDacl && !programDataState.reparse) {
        sharedDir = 'ProgramData\\UnitFlow\\grants'
      }
    } else if (isAdmin) {
      programDataState.exists = true
      programDataState.owner = currentUser === SYSTEM ? SYSTEM : ADMINS
      programDataState.validStickyDacl = true
      programDataState.reparse = false
      sharedDir = 'ProgramData\\UnitFlow\\grants'
    }
    if (sharedDir) return { outcome: 'shared', dir: sharedDir }
    if (workspaceOwner && currentUser && workspaceOwner === currentUser) {
      return { outcome: 'user', dir: `UserGrants(${currentUser})` }
    }
    return { outcome: 'fail-closed' }
  }

  // Case A: Fresh non-admin install — User A runs, does NOT squat %ProgramData%; User B is NEVER DoS'd on own workspace,
  //         while ANY cross-account launch (even Tier 2 or read-only Tier 3) fails closed requiring admin %ProgramData%!
  const freshState = { exists: false, owner: null, validStickyDacl: false, reparse: false }
  assert.deepEqual(
    resolveGrantsDirModel({ programDataState: freshState, isAdmin: false, currentUser: USER_A, workspaceOwner: USER_A, tier: 'restricted-token-acl-job', readOnly: false }),
    { outcome: 'user', dir: `UserGrants(${USER_A})` },
  )
  assert.equal(freshState.exists, false, 'Standard User A MUST NOT create %ProgramData%\\UnitFlow\\grants')
  assert.deepEqual(
    resolveGrantsDirModel({ programDataState: freshState, isAdmin: false, currentUser: USER_B, workspaceOwner: USER_B, tier: 'restricted-token-acl-job', readOnly: false }),
    { outcome: 'user', dir: `UserGrants(${USER_B})` },
  )
  assert.deepEqual(
    resolveGrantsDirModel({ programDataState: freshState, isAdmin: false, currentUser: USER_B, workspaceOwner: USER_A, tier: 'appcontainer-lpac-job', readOnly: false }),
    { outcome: 'fail-closed' },
    'Cross-account Tier 2 LPAC without admin-provisioned %ProgramData% MUST fail closed (#16)',
  )
  assert.deepEqual(
    resolveGrantsDirModel({ programDataState: freshState, isAdmin: false, currentUser: USER_B, workspaceOwner: USER_A, tier: 'restricted-token-acl-job', readOnly: true }),
    { outcome: 'fail-closed' },
    'Cross-account read-only Tier 3 without admin-provisioned %ProgramData% MUST fail closed (#16)',
  )
  assert.deepEqual(
    resolveGrantsDirModel({ programDataState: freshState, isAdmin: false, currentUser: USER_B, workspaceOwner: USER_A, tier: 'restricted-token-acl-job', readOnly: false }),
    { outcome: 'fail-closed' },
    'Cross-account writable Tier 3 without admin-provisioned %ProgramData% MUST fail closed',
  )

  // Case B: Malicious User A manually squats %ProgramData%\UnitFlow\grants — User B is NOT DoS'd for own workspace,
  //         and User B fails closed for ANY cross-account launch (never trusting User A's squatted dir)!
  const squattedState = { exists: true, owner: USER_A, validStickyDacl: true, reparse: false }
  assert.deepEqual(
    resolveGrantsDirModel({ programDataState: squattedState, isAdmin: false, currentUser: USER_B, workspaceOwner: USER_B, tier: 'restricted-token-acl-job', readOnly: false }),
    { outcome: 'user', dir: `UserGrants(${USER_B})` },
  )
  assert.deepEqual(
    resolveGrantsDirModel({ programDataState: squattedState, isAdmin: false, currentUser: USER_B, workspaceOwner: USER_A, tier: 'appcontainer-lpac-job', readOnly: false }),
    { outcome: 'fail-closed' },
  )
  assert.deepEqual(
    resolveGrantsDirModel({ programDataState: squattedState, isAdmin: false, currentUser: USER_B, workspaceOwner: USER_A, tier: 'restricted-token-acl-job', readOnly: false }),
    { outcome: 'fail-closed' },
  )
  // Even User A themselves cannot use their own standard-user-owned %ProgramData%\UnitFlow\grants for cross-account writable Tier 3!
  assert.deepEqual(
    resolveGrantsDirModel({ programDataState: squattedState, isAdmin: false, currentUser: USER_A, workspaceOwner: USER_B, tier: 'restricted-token-acl-job', readOnly: false }),
    { outcome: 'fail-closed' },
  )

  // Case C: Admin provisions %ProgramData%\UnitFlow\grants with explicit BuiltinAdministratorsSid owner ->
  //         ALL users (Admin, User A, User B) including cross-account writable Tier 3 share it safely!
  const adminProvisionedState = { exists: false, owner: null, validStickyDacl: false, reparse: false }
  assert.deepEqual(
    resolveGrantsDirModel({ programDataState: adminProvisionedState, isAdmin: true, currentUser: USER_A, workspaceOwner: USER_B, tier: 'restricted-token-acl-job', readOnly: false }),
    { outcome: 'shared', dir: 'ProgramData\\UnitFlow\\grants' },
  )
  assert.equal(adminProvisionedState.owner, ADMINS)
  assert.deepEqual(
    resolveGrantsDirModel({ programDataState: adminProvisionedState, isAdmin: false, currentUser: USER_B, workspaceOwner: USER_A, tier: 'restricted-token-acl-job', readOnly: false }),
    { outcome: 'shared', dir: 'ProgramData\\UnitFlow\\grants' },
  )

  // 7) Verify pinned JSON envelope parser validates __unitflowStagedPayload == "v1" and b matching buildPowerShellFallbackLaunch,
  //    plus strict C# 5.0 compatibility & balanced braces.
  const psLaunch = buildPowerShellFallbackLaunch(
    'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
    'C:\\state\\.unitflow-launcher-cache\\payload-11111111-2222-4333-8444-555555555555.json',
    'C:\\app\\WindowsLauncher.cs',
  )
  const decodedPs = Buffer.from(psLaunch.argv[7], 'base64').toString('utf16le')
  assert.match(decodedPs, /__unitflowStagedPayload -ne 'v1' -or !\$c\.b/)
  assert.match(cs, /if \(key == "__unitflowStagedPayload"\) marker = ReadString\(\);/)
  assert.match(cs, /else if \(key == "b"\) base64Payload = ReadString\(\);/)
  assert.match(cs, /if \(!String\.Equals\(marker, "v1", StringComparison\.Ordinal\)\)/)
  assert.match(cs, /if \(String\.IsNullOrEmpty\(base64Payload\)\)/)
  assert.doesNotMatch(cs, /SetAccessControl/)
  assert.doesNotMatch(cs, /\$"/)
  assert.doesNotMatch(cs, /\?\./)
  assert.doesNotMatch(cs, /\bout var\b/)
  assert.equal((cs.match(/\{/g) || []).length, (cs.match(/\}/g) || []).length)
})
