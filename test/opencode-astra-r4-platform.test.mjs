// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import test from 'node:test'
import { resolveSandbox, sandboxLaunch, windowsLaunchSpec } from '../platform/sandbox.mjs'
import { windowsCommandLine } from '../platform/terminal.mjs'
import {
  MXC_MAX_COMMAND_LINE,
  WINDOWS_MAX_COMMAND_LINE,
  buildPowerShellFallbackLaunch,
  encodeLauncherPayloadBuffer,
  isStagedOuterPayloadPath,
  stageWindowsOuterPayload,
  writeLauncherPayloadFile,
} from '../platform/native/windows.mjs'

const native = name => fileURLToPath(new URL('../platform/native/' + name, import.meta.url))

function tempFixture(t, prefix = 'opencode-astra-r4-') {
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
// [OC R4 P2 #16] MXC command-length guard uses exact 32,766 UTF-16 text limit
// (Win32 CreateProcessW's 32,767 limit includes the terminating NUL '\0').
// =============================================================================
test('[OC R4 P2 #16] MXC enforces 32,766 UTF-16 max command text (32,766 passes, 32,767 rejected in sandboxLaunch and mxc.mjs)', t => {
  assert.equal(WINDOWS_MAX_COMMAND_LINE, 32766)
  assert.equal(MXC_MAX_COMMAND_LINE, 32766)

  const fx = tempFixture(t, 'opencode-r4-mxc-32766-')
  const prefixLen = windowsCommandLine(['cmd.exe', '/c', 'echo', '']).length

  const sdk = `import { PassThrough } from 'node:stream'
    export const getPlatformSupport = () => ({ isSupported: true, availableMethods: ['processcontainer'] })
    export async function spawn(request) {
      if (request.command.length > 32766) throw new Error('SDK_RECEIVED_OVERSIZED:' + request.command.length)
      const stdout = new PassThrough(), stderr = new PassThrough(), stdin = new PassThrough()
      stdout.end(JSON.stringify({ len: request.command.length }))
      stderr.end()
      return { standardInput: stdin, standardOutput: stdout, standardError: stderr,
        wait: async () => ({ exitCode: 0, timedOut: false }), dispose() {} }
    }`
  const sdkHook = `import {registerHooks} from 'node:module'; registerHooks({resolve(s,c,next){return s==='@microsoft/mxc-sdk/v1'?{url:${JSON.stringify('data:text/javascript,' + encodeURIComponent(sdk))},shortCircuit:true}:next(s,c)}})`

  // 1) Exact 32,766 UTF-16 code units passes both sandboxLaunch and mxc.mjs!
  const arg32766 = 'A'.repeat(32766 - prefixLen)
  const argv32766 = ['cmd.exe', '/c', 'echo', arg32766]
  assert.equal(windowsCommandLine(argv32766).length, 32766)

  const vec32766 = sandboxLaunch('mxc-processcontainer', fx.winPolicy, argv32766)
  assert.equal(vec32766.length, 4)
  assert.equal(isStagedOuterPayloadPath(vec32766[3]), true)
  const run32766 = spawnSync(vec32766[0], ['--import', 'data:text/javascript,' + encodeURIComponent(sdkHook), ...vec32766.slice(1)], { encoding: 'utf8' })
  assert.equal(run32766.status, 0, run32766.stderr)
  assert.equal(JSON.parse(run32766.stdout.trim()).len, 32766)
  assert.equal(fs.existsSync(vec32766[3]), false, 'staged outer payload must be removed after 32,766-char execution')

  // 2) Exact 32,767 UTF-16 code units (needs 32,768 with NUL!) MUST fail BEFORE staging in sandboxLaunch!
  const arg32767 = 'B'.repeat(32767 - prefixLen)
  const argv32767 = ['cmd.exe', '/c', 'echo', arg32767]
  assert.equal(windowsCommandLine(argv32767).length, 32767)
  const beforeFiles = fs.existsSync(fx.cacheDir) ? fs.readdirSync(fx.cacheDir) : []
  assert.throws(
    () => sandboxLaunch('mxc-processcontainer', fx.winPolicy, argv32767),
    err => err?.code === 'MXC_COMMAND_TOO_LONG' && /32,766/.test(err.message) && /32,767/.test(err.message),
  )
  assert.deepEqual(fs.existsSync(fx.cacheDir) ? fs.readdirSync(fx.cacheDir) : [], beforeFiles,
    '32,767-char rejection must leave zero staged outer payloads')

  // 3) UTF-16 surrogate pair crossing 32,766 -> 32,767+ code units MUST fail with MXC_COMMAND_TOO_LONG!
  const surrogateArg = 'A'.repeat(32765 - prefixLen) + '\u{1F680}' // rocket = 2 UTF-16 code units -> total 32,767!
  assert.equal(windowsCommandLine(['cmd.exe', '/c', 'echo', surrogateArg]).length, 32767)
  assert.throws(
    () => sandboxLaunch('mxc-processcontainer', fx.winPolicy, ['cmd.exe', '/c', 'echo', surrogateArg]),
    err => err?.code === 'MXC_COMMAND_TOO_LONG',
  )

  // 4) Direct mxc.mjs invocation with manually staged 32,767-char command MUST fail BEFORE calling SDK and unlink staged file!
  const spec = windowsLaunchSpec('mxc-processcontainer', fx.winPolicy)
  const direct32767File = stageWindowsOuterPayload(spec, argv32767)
  const failSdk = `
    export const getPlatformSupport = () => { throw new Error('SDK_MUST_NOT_RUN') }
    export async function spawn() { throw new Error('SDK_MUST_NOT_RUN') }
    export async function run() { throw new Error('SDK_MUST_NOT_RUN') }`
  const failHook = `import {registerHooks} from 'node:module'; registerHooks({resolve(s,c,next){return s==='@microsoft/mxc-sdk/v1'?{url:${JSON.stringify('data:text/javascript,' + encodeURIComponent(failSdk))},shortCircuit:true}:next(s,c)}})`
  const directRes = spawnSync(
    process.execPath,
    ['--import', 'data:text/javascript,' + encodeURIComponent(failHook), native('mxc.mjs'), '--payload-file', direct32767File],
    { encoding: 'utf8' },
  )
  assert.equal(directRes.status, 125)
  assert.match(directRes.stderr, /MXC_COMMAND_TOO_LONG/)
  assert.doesNotMatch(directRes.stderr, /SDK_MUST_NOT_RUN/)
  assert.equal(fs.existsSync(direct32767File), false, 'mxc.mjs must clean up verified staged 32,767-char payload before exiting')
})

// =============================================================================
// [OC R4 P2 #17] Failed Windows payload write (ENOSPC mid-write) leaves ZERO
// partial outer-payload-*.json or payload-*.bin/.json files behind.
// =============================================================================
test('[OC R4 P2 #17] Failed Windows payload write (ENOSPC mid-write) cleans up partial outer and inner payload files without deleting EEXIST targets', t => {
  const fx = tempFixture(t, 'opencode-r4-enospc-')
  const spec = windowsLaunchSpec('mxc-processcontainer', fx.winPolicy)
  const origOpenSync = fs.openSync
  const origWriteSync = fs.writeSync
  const origWriteFileSync = fs.writeFileSync

  // 1) Simulate ENOSPC after openSync(O_CREAT|O_EXCL) creates the file and writes 10 partial bytes!
  let injectedPaths = []
  const openedFdToPath = new Map()
  const openMock = t.mock.method(fs, 'openSync', (target, flags, mode) => {
    const fd = origOpenSync(target, flags, mode)
    const file = String(target)
    if (file.includes('.unitflow-launcher-cache') && (flags & fs.constants.O_CREAT)) {
      openedFdToPath.set(fd, file)
    }
    return fd
  })
  const writeMock = t.mock.method(fs, 'writeSync', (fd, buffer, offset, length, position) => {
    const file = openedFdToPath.get(fd)
    if (file) {
      openedFdToPath.delete(fd)
      injectedPaths.push(file)
      const partialLen = Math.min(10, length ?? buffer.length)
      origWriteSync(fd, buffer, offset ?? 0, partialLen, position)
      assert.equal(fs.statSync(file).size, 10, 'fault injector must leave a real 10-byte partial file before throwing')
      throw Object.assign(new Error('ENOSPC: no space left on device, write'), { code: 'ENOSPC' })
    }
    return origWriteSync(fd, buffer, offset, length, position)
  })
  t.after(() => {
    openMock.mock.restore()
    writeMock.mock.restore()
  })

  // 1a) stageWindowsOuterPayload ENOSPC -> rejects and removes the 10-byte partial outer-payload-*.json!
  assert.throws(
    () => stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', 'hello']),
    { code: 'ENOSPC' },
  )
  assert.equal(injectedPaths.length, 1)
  assert.equal(fs.existsSync(injectedPaths[0]), false, 'stageWindowsOuterPayload must unlink partial outer-payload-*.json after ENOSPC')
  assert.deepEqual(fs.readdirSync(fx.cacheDir), [])

  // 1b) writeLauncherPayloadFile (bin) ENOSPC -> rejects and removes the 10-byte partial payload-*.bin!
  const binContent = encodeLauncherPayloadBuffer({
    policy: { ...spec, tier: 'restricted-token-acl-job' },
    program: 'C:\\Windows\\System32\\cmd.exe',
    commandLine: '"C:\\Windows\\System32\\cmd.exe" /c echo ok',
    cwd: 'C:\\work',
  })
  assert.throws(
    () => writeLauncherPayloadFile({ stateDirectory: fx.state, content: binContent, extension: 'bin' }),
    { code: 'ENOSPC' },
  )
  assert.equal(injectedPaths.length, 2)
  assert.equal(fs.existsSync(injectedPaths[1]), false, 'writeLauncherPayloadFile(.bin) must unlink partial payload-*.bin after ENOSPC')
  assert.deepEqual(fs.readdirSync(fx.cacheDir), [])

  // 1c) writeLauncherPayloadFile (json) ENOSPC -> rejects and removes the 10-byte partial payload-*.json!
  assert.throws(
    () => writeLauncherPayloadFile({ stateDirectory: fx.state, content: '{"__unitflowStagedPayload":"v1","b":"AAAA"}', extension: 'json' }),
    { code: 'ENOSPC' },
  )
  assert.equal(injectedPaths.length, 3)
  assert.equal(fs.existsSync(injectedPaths[2]), false, 'writeLauncherPayloadFile(.json) must unlink partial payload-*.json after ENOSPC')
  assert.deepEqual(fs.readdirSync(fx.cacheDir), [])

  openMock.mock.restore()
  writeMock.mock.restore()

  // 2) EEXIST protection: if openSync(O_CREAT|O_EXCL) throws EEXIST against an existing file, do NOT unlink it!
  const existing = path.join(fx.cacheDir, 'payload-existing.bin')
  fs.writeFileSync(existing, 'DO_NOT_DELETE', { mode: 0o600 })
  const eexistMock = t.mock.method(fs, 'openSync', (target, flags, mode) => {
    const file = String(target)
    if (file.includes('.unitflow-launcher-cache') && (flags & fs.constants.O_CREAT)) {
      // Simulate collision with an existing file at target path.
      origWriteFileSync(file, 'PREEXISTING', { mode: 0o600 })
      const err = Object.assign(new Error('EEXIST: file already exists'), { code: 'EEXIST' })
      err.targetFile = file
      throw err
    }
    return origOpenSync(target, flags, mode)
  })
  t.after(() => eexistMock.mock.restore())

  let collisionFile = null
  assert.throws(
    () => writeLauncherPayloadFile({ stateDirectory: fx.state, content: binContent, extension: 'bin' }),
    err => { collisionFile = err.targetFile; return err?.code === 'EEXIST' },
  )
  assert.ok(collisionFile)
  assert.equal(fs.existsSync(collisionFile), true, 'EEXIST collision must NEVER unlink a pre-existing file')
  assert.equal(fs.readFileSync(collisionFile, 'utf8'), 'PREEXISTING')
  fs.rmSync(collisionFile, { force: true })
  assert.equal(fs.readFileSync(existing, 'utf8'), 'DO_NOT_DELETE')
})

// =============================================================================
// [OC R4 P2 #18] Native backend tracks staged outer-payload-*.json files from
// backend.wrap() and backend.close() cleans up unconsumed files after ENOENT.
// =============================================================================
test('[OC R4 P2 #18] Native backend.close() cleans up unconsumed staged outer-payload-*.json files when spawn fails with ENOENT after wrap()', async t => {
  const fx = tempFixture(t, 'opencode-r4-mxc-close-')
  const listStaged = () => fs.existsSync(fx.cacheDir)
    ? fs.readdirSync(fx.cacheDir).filter(name => name.startsWith('outer-payload-'))
    : []

  // 1) Resolve native MXC backend, stage payload via wrap(), simulate ENOENT before wrapper runs, then call close()!
  const mxcBackend = await resolveSandbox(fx.winPolicy, { probe: () => Promise.resolve({}) })
  assert.equal(mxcBackend.tier, 'mxc-processcontainer')
  assert.equal(typeof mxcBackend.close, 'function')

  const wrapped = mxcBackend.wrap(['cmd.exe', '/c', 'echo', 'hello'], fx.winPolicy)
  assert.equal(wrapped[2], '--payload-file')
  const stagedFile = wrapped[3]
  assert.equal(isStagedOuterPayloadPath(stagedFile), true)
  assert.equal(fs.existsSync(stagedFile), true)
  assert.equal(listStaged().length, 1)

  // Simulate spawnProcess ENOENT failure after wrap() before wrapper ever executes:
  const spawnAttempt = spawnSync('/nonexistent-unitflow-spawn-enoent-r4', wrapped.slice(1), { encoding: 'utf8' })
  assert.equal(spawnAttempt.error?.code, 'ENOENT')
  assert.equal(fs.existsSync(stagedFile), true, 'payload still exists before backend.close()')

  // finally { backend.close?.() } runs -> staged file MUST be cleaned up!
  mxcBackend.close()
  assert.equal(fs.existsSync(stagedFile), false, 'backend.close() must unlink unconsumed staged outer-payload-*.json after spawn ENOENT')
  assert.deepEqual(listStaged(), [])
  // Idempotent second close()
  mxcBackend.close()
  assert.deepEqual(listStaged(), [])

  // 2) Multiple wrap() calls: one consumed normally, one leaked by ENOENT -> close() removes only the unconsumed one.
  const vecConsumed = mxcBackend.wrap(['cmd.exe', '/c', 'echo', 'one'], fx.winPolicy)
  const vecLeaked = mxcBackend.wrap(['cmd.exe', '/c', 'echo', 'two'], fx.winPolicy)
  assert.equal(listStaged().length, 2)
  fs.rmSync(vecConsumed[3], { force: true }) // simulate normal wrapper consumption
  mxcBackend.close()
  assert.equal(fs.existsSync(vecLeaked[3]), false)
  assert.deepEqual(listStaged(), [])

  // 3) Symlink and inode-swap safety: close() MUST NOT unlink a symlink or swapped replacement file!
  if (process.platform !== 'win32') {
    const victim = path.join(fx.base, 'victim-keep.txt')
    fs.writeFileSync(victim, 'PRESERVE_ME')

    // 3a) Path replaced with symlink -> neither symlink nor victim unlinked!
    const vecSym = mxcBackend.wrap(['cmd.exe', '/c', 'echo', 'sym'], fx.winPolicy)
    const symPath = vecSym[3]
    fs.rmSync(symPath, { force: true })
    fs.symlinkSync(victim, symPath)
    mxcBackend.close()
    assert.equal(fs.lstatSync(symPath).isSymbolicLink(), true, 'backend.close() must never unlink a symlink')
    assert.equal(fs.readFileSync(victim, 'utf8'), 'PRESERVE_ME')
    fs.unlinkSync(symPath)

    // 3b) Path replaced with a different regular file (different inode) -> NOT unlinked!
    const vecSwap = mxcBackend.wrap(['cmd.exe', '/c', 'echo', 'swap'], fx.winPolicy)
    const swapPath = vecSwap[3]
    const replacement = path.join(fx.cacheDir, 'replacement-inode.tmp')
    fs.writeFileSync(replacement, 'DIFFERENT_OWNER_CONTENT', { mode: 0o600 })
    fs.renameSync(replacement, swapPath)
    mxcBackend.close()
    assert.equal(fs.existsSync(swapPath), true, 'backend.close() must not unlink a path whose inode changed after wrap()')
    assert.equal(fs.readFileSync(swapPath, 'utf8'), 'DIFFERENT_OWNER_CONTENT')
    fs.unlinkSync(swapPath)
  }

  // 4) Non-MXC Windows tier (restricted-token-acl-job) ALSO tracks & cleans up staged outer-payload-*.json on close()!
  const aclBackend = await resolveSandbox(fx.winPolicy, {
    probe: tier => tier === 'restricted-token-acl-job' ? Promise.resolve({}) : Promise.reject(new Error('skip')),
  })
  assert.equal(aclBackend.tier, 'restricted-token-acl-job')
  const aclVec = aclBackend.wrap(['cmd.exe', '/c', 'echo', 'acl'], fx.winPolicy)
  assert.equal(fs.existsSync(aclVec[3]), true)
  aclBackend.close()
  assert.equal(fs.existsSync(aclVec[3]), false, 'restricted-token-acl-job backend.close() must clean up unconsumed outer payload')
  assert.deepEqual(listStaged(), [])
})

// =============================================================================
// [DSH R6 #8 & #20] WindowsLauncher.cs sticky-dir READ_CONTROL + strict owner
// (LocalSystemSid | BuiltinAdministratorsSid) + ALL-trustee validation.
// =============================================================================
test('[DSH R6 #8 & #20] WindowsLauncher.cs grants READ_CONTROL on sticky grants dir and validates directory owner + EVERY Allow ACE trustee', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) DSH R6 #8 + DSH R12 #8: Authenticated Users gets directory-only (InheritanceFlags.None)
  //    ListDirectory | CreateFiles | AppendData | Traverse | ReadPermissions | ReadAttributes | Synchronize.
  const stickyFn = cs.match(/static DirectorySecurity BuildStickySharedGrantsDirSecurity\(\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(stickyFn)
  assert.match(stickyFn[0], /ds\.SetAccessRuleProtection\(true, false\);/)
  assert.match(stickyFn[0], /WellKnownSidType\.AuthenticatedUserSid, null\),\s*FileSystemRights\.ListDirectory \| FileSystemRights\.CreateFiles \| FileSystemRights\.AppendData \|\s*FileSystemRights\.Traverse \| FileSystemRights\.ReadPermissions \| FileSystemRights\.ReadAttributes \|\s*FileSystemRights\.Synchronize,\s*InheritanceFlags\.None,\s*PropagationFlags\.None,\s*AccessControlType\.Allow/)
  assert.doesNotMatch(stickyFn[0], /FileSystemRights\.(?:Modify|Delete|DeleteSubdirectoriesAndFiles|ChangePermissions|TakeOwnership|WriteAttributes|WriteExtendedAttributes)/)

  // Verify exact Win32 permission bit math:
  // ListDirectory (0x1) | CreateFiles (0x2) | AppendData (0x4) | Traverse (0x20) |
  // ReadAttributes (0x80) | ReadPermissions/READ_CONTROL (0x20000) | Synchronize (0x100000) = 0x001200A7
  const authUsersMask = 0x00000001 | 0x00000002 | 0x00000004 | 0x00000020 | 0x00000080 | 0x00020000 | 0x00100000
  assert.equal(authUsersMask, 0x001200A7)
  const sharedDirForbiddenMatch = cs.match(/const uint SHARED_DIR_FORBIDDEN_MASK = 0x([0-9A-Fa-f]+)u;/)
  assert.ok(sharedDirForbiddenMatch)
  const sharedDirForbidden = Number.parseInt(sharedDirForbiddenMatch[1], 16)
  assert.equal(authUsersMask & sharedDirForbidden, 0, 'Authenticated Users sticky rights MUST have zero overlap with SHARED_DIR_FORBIDDEN_MASK')

  const untrustedWriteMatch = cs.match(/const uint SHARED_DIR_UNTRUSTED_WRITE_MASK = 0x([0-9A-Fa-f]+)u;/)
  assert.ok(untrustedWriteMatch)
  const untrustedWriteMask = Number.parseInt(untrustedWriteMatch[1], 16)
  for (const [name, bits] of [
    ['CreateFiles/FILE_WRITE_DATA', 0x00000002],
    ['AppendData/FILE_APPEND_DATA', 0x00000004],
    ['WriteExtendedAttributes', 0x00000010],
    ['DeleteSubdirectoriesAndFiles/FILE_DELETE_CHILD', 0x00000040],
    ['WriteAttributes', 0x00000100],
    ['Delete', 0x00010000],
    ['ChangePermissions/WRITE_DAC', 0x00040000],
    ['TakeOwnership/WRITE_OWNER', 0x00080000],
    ['Modify', 0x001301BF],
    ['FullControl', 0x001F01FF],
  ]) {
    assert.notEqual(untrustedWriteMask & bits, 0, `SHARED_DIR_UNTRUSTED_WRITE_MASK must reject ${name}`)
  }
  assert.equal(untrustedWriteMask & 0x001200A9, 0, 'strictly read-only ReadAndExecute must remain permitted')

  // 2) DSH R6 #20 + Pi R5 #15/DSH R8 #20: VerifySharedGrantsDirectorySecurity validates owner strictly as
  //    LocalSystemSid or BuiltinAdministratorsSid AND inspects EVERY Allow ACE trustee!
  const adminHelper = cs.match(/static bool IsAdminOrSystemSid\(SecurityIdentifier sid\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(adminHelper)
  assert.match(adminHelper[0], /WellKnownSidType\.LocalSystemSid/)
  assert.match(adminHelper[0], /WellKnownSidType\.BuiltinAdministratorsSid/)

  const verifyFn = cs.match(/static void VerifySharedGrantsDirectorySecurity\(string grantsDir\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(verifyFn)
  const body = verifyFn[0]
  assert.match(body, /if \(ownerPtr == IntPtr\.Zero \|\| !IsValidSid\(ownerPtr\)\)/)
  assert.match(body, /var dirOwner = new SecurityIdentifier\(ownerPtr\);/)
  assert.match(body, /if \(!IsAdminOrSystemSid\(dirOwner\)\)/)
  assert.match(body, /if \(daclPtr == IntPtr\.Zero\)/)
  assert.doesNotMatch(body, /if \(!IsBroadUntrustedPrincipal\(acePrincipal\)\) continue;/,
    'VerifySharedGrantsDirectorySecurity MUST inspect EVERY Allow ACE trustee, never skip named accounts!')
  assert.match(body, /if \(IsAdminOrSystemSid\(acePrincipal\)\) continue;/)
  assert.match(body, /if \(acePrincipal\.IsWellKnown\(WellKnownSidType\.CreatorOwnerSid\) && !appliesToDir\) continue;/)
  assert.match(body, /if \(acePrincipal\.IsWellKnown\(WellKnownSidType\.AuthenticatedUserSid\)\)/)
  assert.match(body, /if \(inheritedByChildren && \(expandedMask & SHARED_DIR_UNTRUSTED_WRITE_MASK\) != 0\)/)
  assert.match(body, /if \(appliesToDir && \(expandedMask & SHARED_DIR_UNTRUSTED_WRITE_MASK\) != 0\)/)
})

// =============================================================================
// [DSH R6 #7 / Pi R3 #9] Handle-pinned OCC in ChangeRule + skip external
// privateRoots Deny ACEs for appcontainer-lpac-job + honest Tier 1/Win32 docs.
// =============================================================================
test('[DSH R6 #7 / Pi R3 #9] WindowsLauncher.cs uses single pinned CreateFileW handle with ChangeTime+GetSecurityInfo OCC in ChangeRule and skips external privateRoots Deny for LPAC', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) Honest documentation on Tier 1 zero-DACL-write and Win32 SetSecurityInfo CAS limit.
  assert.match(cs, /Tier 1 \(mxc-processcontainer\) performs zero workspace DACL writes/)
  assert.match(cs, /SetSecurityInfo has no kernel compare-and-swap single-ACE/)

  // 2) ChangeRule opens ONE pinned handle with CreateFileW, checks non-reparse on handle,
  //    reads ChangeTime + GetSecurityInfo, re-verifies ChangeTime + GetSecurityInfo before
  //    SetSecurityInfo(handle), and verifies post-write on the same handle (ZERO SetNamedSecurityInfoW!).
  const changeRuleFn = cs.match(/static void ChangeRule\([\s\S]*?\n    \}/)
  assert.ok(changeRuleFn)
  const cr = changeRuleFn[0]
  assert.match(cr, /CreateFileW\(\s*path,\s*READ_CONTROL \| WRITE_DAC \| FILE_READ_ATTRIBUTES,\s*FILE_SHARE_READ \| FILE_SHARE_WRITE \| FILE_SHARE_DELETE,\s*IntPtr\.Zero,\s*OPEN_EXISTING,\s*FILE_FLAG_BACKUP_SEMANTICS \| FILE_FLAG_OPEN_REPARSE_POINT,\s*IntPtr\.Zero\)/)
  assert.match(cr, /GetFileInformationByHandleEx\(handle, FileBasicInfo, out initBasic/)
  assert.match(cr, /if \(\(initBasic\.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT\) != 0\)/)
  assert.match(cr, /GetFileInformationByHandleEx\(handle, FileBasicInfo, out preBasic/)
  assert.match(cr, /long preChangeTime = preBasic\.ChangeTime;/)
  assert.match(cr, /GetSecurityInfo\(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,\s*out owner, out group, out oldDacl/)
  assert.match(cr, /GetFileInformationByHandleEx\(handle, FileBasicInfo, out checkBasic/)
  assert.match(cr, /GetSecurityInfo\(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,\s*out cOwner, out cGroup, out checkDacl/)
  assert.match(cr, /checkBasic\.ChangeTime != preChangeTime/)
  assert.match(cr, /!AceListsEqualExact\(beforeAllAces, SnapshotAllAces\(checkDacl\)\)/)
  assert.match(cr, /SetSecurityInfo\(handle, SE_FILE_OBJECT, secInfo/)
  assert.match(cr, /GetSecurityInfo\(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,\s*out vOwner, out vGroup, out verifyDacl/)
  assert.doesNotMatch(cr, /GetNamedSecurityInfoW|SetNamedSecurityInfoW/,
    'ChangeRule must operate strictly on the pinned handle via GetSecurityInfo/SetSecurityInfo')

  // Verify ordering inside ChangeRule: pre-read -> build -> OCC re-check -> SetSecurityInfo -> post-verify.
  const idxPreRead = cr.indexOf('long preChangeTime = preBasic.ChangeTime;')
  const idxBuild = cr.indexOf('SetEntriesInAclW(1, ref ea, oldDacl')
  const idxReCheck = cr.indexOf('checkBasic.ChangeTime != preChangeTime')
  const idxWrite = cr.indexOf('SetSecurityInfo(handle, SE_FILE_OBJECT, secInfo')
  const idxPostVerify = cr.indexOf('out vOwner, out vGroup, out verifyDacl')
  assert.ok(idxPreRead > 0 && idxBuild > idxPreRead && idxReCheck > idxBuild && idxWrite > idxReCheck && idxPostVerify > idxWrite,
    'ChangeRule must execute pre-read -> build -> pre-write OCC re-verify -> SetSecurityInfo(handle) -> post-verify in strict order')

  // 3) Both appcontainer-lpac-job and restricted-token-acl-job resolve ONE shared
  //    effectiveDenied list (including external privateRoots!) for BOTH preflight and Provision.
  const resolveDeniedFn = cs.match(/static string\[\] ResolveEffectiveDeniedPaths\([\s\S]*?\n    \}/)
  assert.ok(resolveDeniedFn)
  assert.doesNotMatch(cs, /static bool RequiresDenyAce\(/, 'LPAC must never unconditionally skip external privateRoots')
  const provFn = cs.match(/static void Provision\([\s\S]*?\n    \}/)
  assert.ok(provFn)
  assert.match(provFn[0], /foreach \(var path in effectiveDenied\) ChangeRule\(path, principal, FileSystemRights\.FullControl, AccessControlType\.Deny, true(?:, false, deniedFileIds\[deniedIdx\+\+\])?\);/)
  const runFn = cs.match(/public static int Run\(string tier,[\s\S]*?\n    \}/)
  assert.ok(runFn)
  assert.match(runFn[0], /string\[\] effectiveDenied = ResolveEffectiveDeniedPaths\(denied, workspace, sharedDirectory, userDirectory\);/)
  assert.match(runFn[0], /foreach \(string path in effectiveDenied\)/)
})

// =============================================================================
// [Pi R3 #19] Handle-pinned full validation + SetFileInformationByHandle
// (FileDispositionInfo) deletion in WindowsLauncher.cs AND full decoded payload
// validation before delete in windows.mjs PowerShell fallback.
// =============================================================================
test('[Pi R3 #19] WindowsLauncher.cs uses handle-pinned FileDispositionInfo deletion after full ParseBinaryPayload and PowerShell fallback validates full payload before deleting', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) Struct layout & P/Invoke for FileDispositionInfo (1-byte Win32 BOOLEAN).
  assert.match(cs, /const int FileDispositionInfo = 4;/)
  assert.match(cs, /struct FileDispositionInfoStruct\s*\{\s*\[MarshalAs\(UnmanagedType\.U1\)\]\s*public bool DeleteFile;\s*\}/)
  assert.match(cs, /static extern bool SetFileInformationByHandle\(SafeFileHandle hFile, int fileInformationClass,\s*ref FileDispositionInfoStruct fileInformation, uint dwBufferSize\);/)

  // 2) ConsumeStagedBinaryPayload: CreateFileW(GENERIC_READ | DELETE_ACCESS, FILE_SHARE_READ | FILE_SHARE_DELETE,
  //    OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT) -> zero FILE_SHARE_WRITE -> non-reparse + NumberOfLinks == 1
  //    -> ReadAllBytesFromHandle -> ParseBinaryPayload(raw) -> VerifyPayloadParentMatchesStateDir
  //    -> SetFileInformationByHandle(handle, FileDispositionInfo, { DeleteFile = true }) while holding handle!
  const consumeFn = cs.match(/static ParsedLauncherPayload ConsumeStagedBinaryPayload\(string payloadFile\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(consumeFn)
  const cb = consumeFn[0]
  const cbCode = cb.replace(/^\s*\/\/.*$/gm, '')
  assert.match(cbCode, /CreateFileW\(\s*payloadFile,\s*GENERIC_READ \| DELETE_ACCESS,\s*FILE_SHARE_READ \| FILE_SHARE_DELETE,\s*IntPtr\.Zero,\s*OPEN_EXISTING,\s*FILE_FLAG_OPEN_REPARSE_POINT,\s*IntPtr\.Zero\)/)
  assert.doesNotMatch(cbCode, /FILE_SHARE_WRITE/, 'payload handle MUST NOT allow concurrent writers (zero FILE_SHARE_WRITE)')
  assert.doesNotMatch(cbCode, /File\.ReadAllBytes|File\.Delete/, 'ConsumeStagedBinaryPayload must read and delete strictly via the pinned handle')
  assert.match(cb, /if \(\(fileInfo\.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT\) != 0\)/)
  assert.match(cb, /if \(\(fileInfo\.FileAttributes & FILE_ATTRIBUTE_DIRECTORY\) != 0\)/)
  assert.match(cb, /if \(fileInfo\.NumberOfLinks != 1\)/)
  assert.match(cb, /byte\[\] raw = ReadAllBytesFromHandle\(handle/)
  assert.match(cb, /ParsedLauncherPayload parsed = ParseBinaryPayload\(raw\);/)
  assert.match(cb, /VerifyPayloadParentMatchesStateDir\(payloadFile, parsed\.StateDirectory\);/)
  assert.match(cb, /var disposition = new FileDispositionInfoStruct \{ DeleteFile = true \};/)
  assert.match(cb, /SetFileInformationByHandle\(handle, FileDispositionInfo, ref disposition, \(uint\)Marshal\.SizeOf\(typeof\(FileDispositionInfoStruct\)\)\)/)

  const idxUuid = cb.indexOf('IsStagedBinaryPayloadPath(payloadFile)')
  const idxOpen = cb.indexOf('CreateFileW(')
  const idxInfo = cb.indexOf('GetFileInformationByHandle(handle, out fileInfo)')
  const idxRead = cb.indexOf('ReadAllBytesFromHandle(handle')
  const idxParse = cb.indexOf('ParseBinaryPayload(raw)')
  const idxState = cb.indexOf('VerifyPayloadParentMatchesStateDir(payloadFile, parsed.StateDirectory)')
  const idxDisp = cb.indexOf('SetFileInformationByHandle(handle, FileDispositionInfo')
  assert.ok(idxUuid > 0 && idxOpen > idxUuid && idxInfo > idxOpen && idxRead > idxInfo && idxParse > idxRead && idxState > idxParse && idxDisp > idxState,
    'ConsumeStagedBinaryPayload must enforce strict validation order before handle-pinned FileDispositionInfo deletion')

  // Main delegates --payload-file cleanly to ConsumeStagedBinaryPayload with zero pathname File.Delete.
  const mainFn = cs.match(/public static int Main\(string\[\] args\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(mainFn)
  assert.match(mainFn[0], /parsed = ConsumeStagedBinaryPayload\(args\[1\]\);/)
  assert.doesNotMatch(mainFn[0], /File\.Delete/)

  // 3) PowerShell fallback in windows.mjs delegates full validation + handle-pinned
  //    SetFileInformationByHandle(FileDispositionInfo) deletion to ConsumeStagedJsonPayload($p,$c.b)
  //    with ZERO pathname $f::Delete($p)!
  const psLaunch = buildPowerShellFallbackLaunch(
    'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
    'C:\\state\\.unitflow-launcher-cache\\payload-11111111-2222-4333-8444-555555555555.json',
    'C:\\app\\WindowsLauncher.cs',
  )
  const psCmdLen = windowsCommandLine(psLaunch.argv).length
  assert.ok(psCmdLen < 1650, `PowerShell fallback command should stay constant and < 1,650 chars, got ${psCmdLen}`)
  const decodedPs = Buffer.from(psLaunch.argv[7], 'base64').toString('utf16le')
  assert.ok(!decodedPs.includes('$f::Delete($p)'), 'PowerShell fallback must NOT delete by pathname after closing handle')
  const idxAddType = decodedPs.indexOf('Add-Type(')
  const idxConsume = decodedPs.indexOf('$b=$l::ConsumeStagedJsonPayload($p,$c.b)')
  const idxPsRun = decodedPs.indexOf('Run($b)')
  assert.ok(idxAddType > 0 && idxConsume > idxAddType && idxPsRun > idxConsume,
    'PowerShell fallback MUST compile WindowsLauncher and execute verified pinned $b returned by ConsumeStagedJsonPayload($p,$c.b)')

  const consumeJsonFn = cs.match(/static ParsedLauncherPayload ConsumeStagedJsonEnvelope\([\s\S]*?\n    \}/)
  assert.ok(consumeJsonFn)
  const cjCode = consumeJsonFn[0].replace(/^\s*\/\/.*$/gm, '')
  assert.match(cjCode, /IsStagedJsonPayloadPath\(payloadFile\)/)
  assert.match(cjCode, /CreateFileW\(\s*payloadFile,\s*GENERIC_READ \| DELETE_ACCESS,\s*FILE_SHARE_READ \| FILE_SHARE_DELETE,\s*IntPtr\.Zero,\s*OPEN_EXISTING,\s*FILE_FLAG_OPEN_REPARSE_POINT,\s*IntPtr\.Zero\)/)
  assert.doesNotMatch(cjCode, /FILE_SHARE_WRITE/)
  assert.doesNotMatch(cjCode, /File\.ReadAllBytes|File\.Delete/)
  assert.match(cjCode, /fileInfo\.NumberOfLinks != 1/)
  assert.match(cjCode, /ReadStagedJsonEnvelope\(\)/)
  assert.match(cjCode, /ParseBinaryPayload\(Convert\.FromBase64String\(envelope\.Base64Payload\)\)/)
  assert.match(cjCode, /VerifyPayloadParentMatchesStateDir\(payloadFile, parsed\.StateDirectory\)/)
  assert.match(cjCode, /var disposition = new FileDispositionInfoStruct \{ DeleteFile = true \};/)
  assert.match(cjCode, /if \(!SetFileInformationByHandle\(handle, FileDispositionInfo, ref disposition, \(uint\)Marshal\.SizeOf\(typeof\(FileDispositionInfoStruct\)\)\)\)/)
  const idxJsonEnv = cjCode.indexOf('ReadStagedJsonEnvelope()')
  const idxJsonParse = cjCode.indexOf('ParseBinaryPayload(Convert.FromBase64String(envelope.Base64Payload))')
  const idxJsonState = cjCode.indexOf('VerifyPayloadParentMatchesStateDir(payloadFile, parsed.StateDirectory)')
  const idxJsonDisp = cjCode.indexOf('SetFileInformationByHandle(handle, FileDispositionInfo')
  assert.ok(idxJsonEnv > 0 && idxJsonParse > idxJsonEnv && idxJsonState > idxJsonParse && idxJsonDisp > idxJsonState,
    'ConsumeStagedJsonEnvelope must structurally parse pinned JSON envelope, decode pinned b, and validate stateDirectory BEFORE checked handle-pinned FileDispositionInfo deletion')

  // 4) Strict C# 5.0 syntax (csc.exe v4.0.30319 compatibility) and balanced braces.
  assert.doesNotMatch(cs, /SetAccessControl/)
  assert.doesNotMatch(cs, /\$"/)
  assert.doesNotMatch(cs, /\?\./)
  assert.doesNotMatch(cs, /\bout var\b/)
  assert.equal((cs.match(/\{/g) || []).length, (cs.match(/\}/g) || []).length, 'WindowsLauncher.cs must have balanced braces')
})
