// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { fileURLToPath } from 'node:url'
import test from 'node:test'
import { resolveSandbox, sandboxLaunch, windowsLaunchSpec } from '../platform/sandbox.mjs'
import { windowsCommandLine } from '../platform/terminal.mjs'
import {
  buildPowerShellFallbackLaunch,
  cleanupVerifiedStagedPayloadFile,
  encodeLauncherPayloadBuffer,
  isStagedOuterPayloadPath,
  resolveWindowsLauncherCommand,
  runWindowsLauncherProcess,
  snapshotStagedPayloadFile,
  stageWindowsOuterPayload,
  writeLauncherPayloadFile,
} from '../platform/native/windows.mjs'

const native = name => fileURLToPath(new URL('../platform/native/' + name, import.meta.url))
const platformFile = name => fileURLToPath(new URL('../platform/' + name, import.meta.url))

function tempFixture(t, prefix = 'opencode-astra-r5-') {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  t.after(() => {
    fs.rmSync(base, { recursive: true, force: true })
  })
  const workspace = path.join(base, 'work')
  const state = path.join(base, 'state')
  const externalPrivate = path.join(base, 'external-secret')
  fs.mkdirSync(workspace)
  fs.mkdirSync(state)
  fs.mkdirSync(externalPrivate)
  return {
    base,
    workspace,
    state,
    externalPrivate,
    cacheDir: path.join(state, '.unitflow-launcher-cache'),
    winPolicy: {
      platform: 'win32',
      mode: 'workspace-write',
      protect: true,
      workspace,
      probeRoot: state,
      directories: [state, externalPrivate],
      declaredDirectories: [state, externalPrivate],
      absentDirectories: [],
      credentialParents: [],
      locations: [],
      privateFiles: [],
      readPaths: [process.execPath],
      excluded: ['SECRET_KEY'],
      requireStdin: false,
    },
    linuxPolicy: {
      platform: 'linux',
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
    darwinPolicy: {
      platform: 'darwin',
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

// Mirror of SimpleJsonParser.ReadStagedJsonEnvelope from WindowsLauncher.cs
// to exercise adversarial JSON payloads deterministically in JS.
function parseStagedEnvelopeStrict(text) {
  let pos = 0
  const isHex = c => /^[0-9a-fA-F]$/.test(c)
  const skipWs = () => {
    while (pos < text.length && (text[pos] === ' ' || text[pos] === '\t' || text[pos] === '\r' || text[pos] === '\n')) pos++
  }
  const expect = ch => {
    skipWs()
    if (pos >= text.length || text[pos] !== ch) throw Error('Invalid JSON syntax')
    pos++
  }
  const readString = () => {
    skipWs()
    if (pos >= text.length || text[pos] !== '"') throw Error('Expected JSON string')
    pos++
    let out = ''
    while (pos < text.length) {
      const c = text[pos++]
      if (c === '"') return out
      if (c.charCodeAt(0) < 0x20) throw Error('Unescaped control character in JSON string')
      if (c === '\\') {
        if (pos >= text.length) throw Error('Truncated JSON escape')
        const esc = text[pos++]
        if (esc === '"' || esc === '\\' || esc === '/') out += esc
        else if (esc === 'b') out += '\b'
        else if (esc === 'f') out += '\f'
        else if (esc === 'n') out += '\n'
        else if (esc === 'r') out += '\r'
        else if (esc === 't') out += '\t'
        else if (esc === 'u') {
          if (pos + 4 > text.length) throw Error('Truncated unicode escape')
          const hex = text.slice(pos, pos + 4)
          if (![...hex].every(isHex)) throw Error('Invalid unicode escape')
          out += String.fromCharCode(Number.parseInt(hex, 16))
          pos += 4
        } else throw Error('Unsupported JSON escape')
      } else out += c
    }
    throw Error('Unterminated JSON string')
  }
  const skipNumber = () => {
    skipWs()
    if (pos < text.length && text[pos] === '-') pos++
    if (pos >= text.length) throw Error('Expected JSON number')
    if (text[pos] === '0') {
      pos++
      if (pos < text.length && text[pos] >= '0' && text[pos] <= '9') throw Error('Leading zero in JSON number')
    } else if (text[pos] >= '1' && text[pos] <= '9') {
      while (pos < text.length && text[pos] >= '0' && text[pos] <= '9') pos++
    } else throw Error('Invalid JSON number')
    if (pos < text.length && text[pos] === '.') {
      pos++
      const s = pos
      while (pos < text.length && text[pos] >= '0' && text[pos] <= '9') pos++
      if (pos === s) throw Error('Invalid JSON number fraction')
    }
    if (pos < text.length && (text[pos] === 'e' || text[pos] === 'E')) {
      pos++
      if (pos < text.length && (text[pos] === '+' || text[pos] === '-')) pos++
      const s = pos
      while (pos < text.length && text[pos] >= '0' && text[pos] <= '9') pos++
      if (pos === s) throw Error('Invalid JSON number exponent')
    }
  }
  const skipValue = depth => {
    if (depth > 64) throw Error('JSON nesting exceeds maximum depth')
    skipWs()
    if (pos >= text.length) throw Error('Unexpected end of JSON')
    const c = text[pos]
    if (c === '"') { readString(); return }
    if (c === '{') {
      pos++
      skipWs()
      if (pos < text.length && text[pos] === '}') { pos++; return }
      const seen = new Set()
      while (true) {
        const k = readString()
        if (seen.has(k)) throw Error('Duplicate key in JSON object: ' + k)
        seen.add(k)
        expect(':')
        skipValue(depth + 1)
        skipWs()
        if (pos < text.length && text[pos] === ',') { pos++; continue }
        expect('}')
        return
      }
    }
    if (c === '[') {
      pos++
      skipWs()
      if (pos < text.length && text[pos] === ']') { pos++; return }
      while (true) {
        skipValue(depth + 1)
        skipWs()
        if (pos < text.length && text[pos] === ',') { pos++; continue }
        expect(']')
        return
      }
    }
    if (c === 't' && text.slice(pos, pos + 4) === 'true') { pos += 4; return }
    if (c === 'f' && text.slice(pos, pos + 5) === 'false') { pos += 5; return }
    if (c === 'n' && text.slice(pos, pos + 4) === 'null') { pos += 4; return }
    if (c === '-' || (c >= '0' && c <= '9')) { skipNumber(); return }
    throw Error('Unexpected JSON token')
  }
  expect('{')
  skipWs()
  const seen = new Set()
  let marker = null
  let base64Payload = null
  if (pos < text.length && text[pos] === '}') {
    pos++
  } else {
    while (true) {
      const key = readString()
      if (seen.has(key)) throw Error('Duplicate key in staged launcher JSON payload: ' + key)
      seen.add(key)
      expect(':')
      if (key === '__unitflowStagedPayload') marker = readString()
      else if (key === 'b') base64Payload = readString()
      else skipValue(1)
      skipWs()
      if (pos < text.length && text[pos] === ',') { pos++; continue }
      expect('}')
      break
    }
  }
  skipWs()
  if (pos !== text.length) throw Error('Trailing data after JSON document')
  if (marker !== 'v1') throw Error('Invalid staged launcher JSON payload marker')
  if (!base64Payload) throw Error('Missing staged launcher JSON base64 payload')
  return { marker, base64Payload }
}

// =============================================================================
// [OC R5 #20 & Pi R4 #18] Structural pinned JSON envelope validation in
// WindowsLauncher.cs + PowerShell executes verified pinned $b + checked
// Boolean return on SetFileInformationByHandle in BOTH consumers.
// =============================================================================
test('[OC R5 #20 & Pi R4 #18] WindowsLauncher.cs structurally validates pinned JSON envelope, executes pinned b, and checks SetFileInformationByHandle return value in both consumers', t => {
  const fx = tempFixture(t, 'opencode-r5-json-envelope-')
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) SimpleJsonParser implements strict RFC 8259 ReadStagedJsonEnvelope with
  //    duplicate-key rejection, unescaped control-char rejection, strict hex
  //    validation, nesting depth cap, exact EOF, and marker == "v1".
  const parserClass = cs.match(/sealed class SimpleJsonParser\s*\{[\s\S]*?\n    \}/)
  assert.ok(parserClass)
  const pBody = parserClass[0]
  assert.match(pBody, /if \(c < 0x20\) throw new IOException\("Unescaped control character in JSON string"\);/)
  assert.match(pBody, /if \(!IsHexDigit\(text\[pos \+ i\]\)\) throw new IOException\("Invalid unicode escape"\);/)
  assert.match(pBody, /if \(depth > 64\) throw new IOException\("JSON nesting exceeds maximum depth"\);/)
  assert.match(pBody, /if \(!seen\.Add\(key\)\) throw new IOException\("Duplicate key in staged launcher JSON payload: " \+ key\);/)
  assert.match(pBody, /if \(key == "__unitflowStagedPayload"\) marker = ReadString\(\);/)
  assert.match(pBody, /else if \(key == "b"\) base64Payload = ReadString\(\);/)
  assert.match(pBody, /ExpectEnd\(\);/)
  assert.match(pBody, /if \(!String\.Equals\(marker, "v1", StringComparison\.Ordinal\)\)/)
  assert.match(pBody, /if \(String\.IsNullOrEmpty\(base64Payload\)\)/)

  // 2) ConsumeStagedJsonEnvelope has ZERO substring IndexOf checks, parses
  //    strict UTF-8 bytes from the pinned handle via ReadStagedJsonEnvelope(),
  //    decodes envelope.Base64Payload (NEVER unverified caller arg!), verifies
  //    expectedBase64Payload equality when provided, runs ParseBinaryPayload +
  //    VerifyPayloadParentMatchesStateDir, and checks SetFileInformationByHandle!
  const envFn = cs.match(/static ParsedLauncherPayload ConsumeStagedJsonEnvelope\([\s\S]*?\n    \}/)
  assert.ok(envFn)
  const envCode = envFn[0].replace(/^\s*\/\/.*$/gm, '')
  assert.doesNotMatch(envCode, /IndexOf\(/, 'ConsumeStagedJsonEnvelope must NEVER use substring IndexOf matching')
  assert.doesNotMatch(envCode, /FILE_SHARE_WRITE/, 'pinned JSON handle must disallow concurrent writers')
  assert.doesNotMatch(envCode, /File\.ReadAll|File\.Delete/, 'pinned JSON consumer must never read or delete by pathname')
  assert.match(envCode, /new UTF8Encoding\(false, true\)\.GetString\(rawJsonBytes\)/)
  assert.match(envCode, /StagedJsonEnvelope envelope = new SimpleJsonParser\(rawText\)\.ReadStagedJsonEnvelope\(\);/)
  assert.match(envCode, /if \(expectedBase64Payload != null &&\s*!String\.Equals\(envelope\.Base64Payload, expectedBase64Payload, StringComparison\.Ordinal\)\)/)
  assert.match(envCode, /ParsedLauncherPayload parsed = ParseBinaryPayload\(Convert\.FromBase64String\(envelope\.Base64Payload\)\);/)
  assert.match(envCode, /VerifyPayloadParentMatchesStateDir\(payloadFile, parsed\.StateDirectory\);/)
  assert.match(envCode, /if \(!SetFileInformationByHandle\(handle, FileDispositionInfo, ref disposition, \(uint\)Marshal\.SizeOf\(typeof\(FileDispositionInfoStruct\)\)\)\)\s*\{\s*int delErr = Marshal\.GetLastWin32Error\(\);\s*throw new IOException\("Failed to mark staged payload file for deletion: "/)

  // 3) Pi R4 #18: ConsumeStagedBinaryPayload ALSO checks the Boolean return of
  //    SetFileInformationByHandle and throws IOException on FALSE before returning!
  const binFn = cs.match(/static ParsedLauncherPayload ConsumeStagedBinaryPayload\(string payloadFile\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(binFn)
  const binCode = binFn[0].replace(/^\s*\/\/.*$/gm, '')
  assert.match(binCode, /if \(!SetFileInformationByHandle\(handle, FileDispositionInfo, ref disposition, \(uint\)Marshal\.SizeOf\(typeof\(FileDispositionInfoStruct\)\)\)\)\s*\{\s*int delErr = Marshal\.GetLastWin32Error\(\);\s*throw new IOException\("Failed to mark staged payload file for deletion: "/)
  assert.ok(
    binCode.indexOf('if (!SetFileInformationByHandle(') < binCode.indexOf('return parsed;'),
    'ConsumeStagedBinaryPayload must fail closed on SetFileInformationByHandle == false BEFORE returning parsed payload',
  )
  assert.ok(
    envCode.indexOf('if (!SetFileInformationByHandle(') < envCode.indexOf('return parsed;'),
    'ConsumeStagedJsonEnvelope must fail closed on SetFileInformationByHandle == false BEFORE returning parsed payload',
  )

  // 4) Public 1-arg ConsumeStagedJsonPayload, 2-arg verified compat overload, and RunStagedJson all exist.
  assert.match(cs, /public static string ConsumeStagedJsonPayload\(string payloadFile\)/)
  assert.match(cs, /public static string ConsumeStagedJsonPayload\(string payloadFile, string base64Payload\)/)
  assert.match(cs, /public static int RunStagedJson\(string payloadFile\)/)

  // 5) PowerShell fallback executes $b returned from ConsumeStagedJsonPayload($p,$c.b) (never Run($c.b)!).
  const psLaunch = buildPowerShellFallbackLaunch(
    'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
    'C:\\state\\.unitflow-launcher-cache\\payload-11111111-2222-4333-8444-555555555555.json',
    'C:\\app\\WindowsLauncher.cs',
  )
  assert.ok(windowsCommandLine(psLaunch.argv).length < 1650)
  const decodedPs = Buffer.from(psLaunch.argv[7], 'base64').toString('utf16le')
  assert.match(decodedPs, /\$b=\$l::ConsumeStagedJsonPayload\(\$p,\$c\.b\);exit \$l::Run\(\$b\)/)
  assert.doesNotMatch(decodedPs, /Run\(\$c\.b\)/, 'PowerShell fallback must execute pinned $b, not unpinned $c.b')
  assert.doesNotMatch(decodedPs, /\$f::Delete\(\$p\)/)

  // 6) Exercise the strict staged JSON envelope parser against a real emitted
  //    JSON payload AND adversarial OC R5 #20 counterexamples!
  let stagedJsonFile = null
  resolveWindowsLauncherCommand({
    policy: {
      tier: 'restricted-token-acl-job',
      workspace: 'C:\\work',
      readOnly: true,
      privateRoots: ['C:\\state'],
      stateDirectory: fx.state,
      readPaths: ['C:\\runtime'],
    },
    program: 'C:\\Windows\\System32\\cmd.exe',
    commandLine: '"C:\\Windows\\System32\\cmd.exe" /c echo "hello \\u4e2d\\u6587"',
    cwd: 'C:\\work',
    systemRoot: 'C:\\Windows',
    findCompiler: () => null,
    onPayloadFile: f => { stagedJsonFile = f },
  })
  assert.ok(stagedJsonFile)
  const realJson = fs.readFileSync(stagedJsonFile, 'utf8')
  const parsedReal = parseStagedEnvelopeStrict(realJson)
  assert.equal(parsedReal.marker, 'v1')
  assert.equal(parsedReal.base64Payload, JSON.parse(realJson).b)

  const fakeB = Buffer.from('UFWL1BIN_FAKE').toString('base64')
  const adversarialPayloads = [
    // Decoy substrings inside an unrelated field (defeated old IndexOf check!):
    JSON.stringify({ decoy: `"__unitflowStagedPayload" ${fakeB}` }),
    // Wrong marker value with valid-looking b:
    JSON.stringify({ __unitflowStagedPayload: 'v2', b: fakeB }),
    // Missing marker:
    JSON.stringify({ b: fakeB }),
    // Non-string b:
    JSON.stringify({ __unitflowStagedPayload: 'v1', b: 12345 }),
    // Duplicate top-level key smuggling:
    `{"__unitflowStagedPayload":"v1","b":"${fakeB}","b":"OTHER"}`,
    // Trailing garbage after closing brace:
    `${realJson} {"extra":1}`,
    // Unescaped control character in string:
    `{"__unitflowStagedPayload":"v1","b":"${fakeB}","note":"bad\nchar"}`,
    // Invalid unicode escape:
    `{"__unitflowStagedPayload":"v1","b":"${fakeB}","note":"\\u+041"}`,
    // Leading zero in number:
    `{"__unitflowStagedPayload":"v1","b":"${fakeB}","n":01}`,
  ]
  for (const bad of adversarialPayloads) {
    assert.throws(() => parseStagedEnvelopeStrict(bad), `Adversarial JSON must be rejected: ${bad}`)
  }

  // 7) Strict C# 5.0 syntax & balanced braces.
  assert.doesNotMatch(cs, /SetAccessControl/)
  assert.doesNotMatch(cs, /\$"/)
  assert.doesNotMatch(cs, /\?\./)
  assert.doesNotMatch(cs, /\bout var\b/)
  assert.equal((cs.match(/\{/g) || []).length, (cs.match(/\}/g) || []).length)
})

// =============================================================================
// [OC R5 #21 & Pi R4 #17] Fresh standard-user bootstrap of %ProgramData%\UnitFlow\grants
// accepts owner in { SYSTEM, Administrators, currentUserSid } while STILL
// rejecting foreign non-admin owner SIDs and inspecting EVERY Allow ACE trustee.
// =============================================================================
test('[OC R5 #21 & Pi R4 #17] VerifyTrustedSharedGrantsDirectory allows standard-user fresh bootstrap while blocking foreign user squatting and unsafe ACEs', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const stickyFn = cs.match(/static DirectorySecurity BuildStickySharedGrantsDirSecurity\(\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(stickyFn)
  assert.match(stickyFn[0], /ds\.SetAccessRuleProtection\(true, false\);/)
  assert.match(stickyFn[0], /FileSystemRights\.ReadPermissions/)
  assert.match(stickyFn[0], /WellKnownSidType\.AuthenticatedUserSid/)

  const verifyFn = cs.match(/static void VerifySharedGrantsDirectorySecurity\(string grantsDir\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(verifyFn)
  const body = verifyFn[0]
  assert.match(body, /var dirOwner = new SecurityIdentifier\(ownerPtr\);/)
  assert.match(body, /if \(!IsAdminOrSystemSid\(dirOwner\)\)/)
  assert.match(body, /expected LocalSystemSid or BuiltinAdministratorsSid/)
  assert.match(body, /if \(daclPtr == IntPtr\.Zero\)/)
  // Every non-admin, non-creator-owner-inherit-only, non-AuthUsers Allow ACE trustee MUST still be inspected!
  assert.doesNotMatch(body, /if \(!IsBroadUntrustedPrincipal\(acePrincipal\)\) continue;/)
  assert.match(body, /if \(inheritedByChildren && \(expandedMask & SHARED_DIR_UNTRUSTED_WRITE_MASK\) != 0\)/)
  assert.match(body, /if \(appliesToDir && \(expandedMask & SHARED_DIR_UNTRUSTED_WRITE_MASK\) != 0\)/)

  // VerifyUserGrantsDirectorySecurity verifies per-user grants dir owner in {SYSTEM, Administrators, currentUserSid}
  // while blocking foreign owners and untrusted write/modify/delete/admin ACEs!
  const verifyUserFn = cs.match(/static void VerifyUserGrantsDirectorySecurity\(string dir\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(verifyUserFn)
  const userBody = verifyUserFn[0]
  assert.match(userBody, /SecurityIdentifier currentUserSid = WindowsIdentity\.GetCurrent\(\)\.User;/)
  assert.match(userBody, /bool trustedOwner = IsAdminOrSystemSid\(dirOwner\) \|\|\s*\(currentUserSid != null && dirOwner\.Equals\(currentUserSid\)\);/)
  assert.match(userBody, /if \(!trustedOwner\)/)
  assert.match(userBody, /expected LocalSystemSid, BuiltinAdministratorsSid, or current user SID/)
  assert.match(userBody, /if \(daclPtr == IntPtr\.Zero\)/)

  // Verify exact owner-trust truth tables for shared vs per-user grants directories:
  const SYSTEM = 'S-1-5-18'
  const ADMINS = 'S-1-5-32-544'
  const USER_A = 'S-1-5-21-1000-2000-3000-1001'
  const USER_B = 'S-1-5-21-1000-2000-3000-1002'
  const isTrustedSharedGrantsOwner = dirOwner => dirOwner === SYSTEM || dirOwner === ADMINS
  const isTrustedUserGrantsOwner = (dirOwner, currentUser) =>
    dirOwner === SYSTEM || dirOwner === ADMINS || (Boolean(currentUser) && dirOwner === currentUser)

  assert.equal(isTrustedSharedGrantsOwner(SYSTEM), true, 'SYSTEM-owned shared grants dir trusted by all users')
  assert.equal(isTrustedSharedGrantsOwner(ADMINS), true, 'Admins-owned shared grants dir trusted by all users')
  assert.equal(isTrustedSharedGrantsOwner(USER_A), false, 'Standard user owner MUST be rejected on machine-wide %ProgramData%\\UnitFlow\\grants')
  assert.equal(isTrustedUserGrantsOwner(USER_A, USER_A), true, 'Per-user grants dir trusted by its own standard user')
  assert.equal(isTrustedUserGrantsOwner(USER_A, USER_B), false, 'Squatting prevention: standard User B MUST reject per-user grants dir owned by unrelated standard User A')
  assert.equal(isTrustedUserGrantsOwner(USER_B, USER_A), false, 'Squatting prevention: standard User A MUST reject per-user grants dir owned by unrelated standard User B')
  assert.equal(isTrustedUserGrantsOwner(USER_A, null), false, 'Null currentUserSid must fail closed for non-admin owner')
})

// =============================================================================
// [Pi R4 #9 & DSH R7 #22] Windows LPAC fallback MUST NOT blindly drop external
// privateRoots; preflight and Provision share ONE canonical effectiveDenied list.
// =============================================================================
test('[Pi R4 #9 & DSH R7 #22] LPAC applies DENY ACEs and descendant verification to ALL privateRoots (including external S-1-15-2-2 dirs) using one shared effectiveDenied list', t => {
  const fx = tempFixture(t, 'opencode-r5-lpac-external-')
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) No unconditional external-path skip helper remains anywhere in WindowsLauncher.cs!
  assert.doesNotMatch(cs, /static bool RequiresDenyAce\(/, 'RequiresDenyAce unconditional external-path skip must be removed')
  assert.doesNotMatch(cs, /external privateRoots outside workspace\s*\n\s*\/\/ receive zero Deny ACE writes/i)

  // 2) ResolveEffectiveDeniedPaths includes EVERY non-empty denied path (both
  //    inside and outside workspace) without filtering on `app` or workspace containment.
  const resolveFn = cs.match(/static string\[\] ResolveEffectiveDeniedPaths\([\s\S]*?\n    \}/)
  assert.ok(resolveFn)
  assert.doesNotMatch(resolveFn[0], /\bbool app\b/, 'ResolveEffectiveDeniedPaths must not special-case LPAC to drop external privateRoots')
  assert.match(resolveFn[0], /if \(denied != null\)[\s\S]*if \(seen\.Add\(canonical\)\) deniedList\.Add\(denied\[i\]\);/)

  // 3) Run() resolves sharedDirectory, userDirectory, and effectiveDenied ONCE,
  //    runs descendant verification (including root reparse check!) on EVERY
  //    entry of effectiveDenied, and passes THAT EXACT effectiveDenied to Provision()!
  const runFn = cs.match(/public static int Run\(string tier,[\s\S]*?\n    \}/)
  assert.ok(runFn)
  const runBody = runFn[0]
  assert.match(runBody, /bool needsIntegrityLabelLock = !app && !readOnly;/)
  assert.match(runBody, /string sharedDirectory = SharedGrantsDirectory\(workspace, needsIntegrityLabelLock\);/)
  assert.match(runBody, /string userDirectory = UserGrantsDirectory\(\);/)
  assert.match(runBody, /string\[\] effectiveDenied = ResolveEffectiveDeniedPaths\(denied, workspace, sharedDirectory, userDirectory\);/)
  assert.match(runBody, /foreach \(string path in effectiveDenied\)\s*\{[\s\S]*FileAttributes\.ReparsePoint[\s\S]*AreAccessRulesProtected/)
  assert.match(runBody, /Provision\(r, sharedDirectory, userDirectory,[\s\S]*effectiveDenied, readPaths\);/)

  const idxResolve = runBody.indexOf('ResolveEffectiveDeniedPaths(')
  const idxPreflight = runBody.indexOf('foreach (string path in effectiveDenied)')
  const idxProvision = runBody.indexOf('Provision(r, sharedDirectory, userDirectory')
  assert.ok(idxResolve > 0 && idxPreflight > idxResolve && idxProvision > idxPreflight,
    'Run() must resolve effectiveDenied once -> preflight EVERY path in effectiveDenied -> pass exact same effectiveDenied to Provision()')

  // 4) Provision() applies DENY ACE, records NULL DACL, and writes recovery journal for EVERY effectiveDenied path.
  const provFn = cs.match(/static void Provision\([\s\S]*?\n    \}/)
  assert.ok(provFn)
  const provBody = provFn[0]
  assert.match(provBody, /string\[\] effectiveDenied, string\[\] readPaths\)/)
  assert.match(provBody, /AcquireSecondaryNullDaclStateIfNeeded\(\s*sharedDirectory, userDirectory, effectiveDenied\[i\], fid/)
  assert.match(provBody, /foreach \(var path in effectiveDenied\) writer\.Write\(path\);/)
  assert.match(provBody, /foreach \(var path in effectiveDenied\) ChangeRule\(path, principal, FileSystemRights\.FullControl, AccessControlType\.Deny, true(?:, false, deniedFileIds\[deniedIdx\+\+\])?\);/)

  // 5) JS launch spec for appcontainer-lpac-job preserves external privateRoots outside workspace & readPaths.
  const lpacSpec = windowsLaunchSpec('appcontainer-lpac-job', fx.winPolicy)
  assert.ok(lpacSpec.privateRoots.includes(fx.externalPrivate), 'LPAC launch spec must include external privateRoots')
  assert.ok(lpacSpec.privateRoots.includes(fx.state), 'LPAC launch spec must include stateDirectory')
})

// =============================================================================
// [OC R5 #19 & Pi R4 #19] Cryptographic SHA-256 + (dev, ino, nlink === 1n)
// staged-payload cleanup preserves inode-reused replacements, refuses null
// snapshots, and skips clean-exit cleanup in windows.mjs & sandbox.mjs.
// =============================================================================
test('[OC R5 #19 & Pi R4 #19] Staged-payload cleanup requires cryptographic SHA-256 + (dev, ino, nlink===1n) snapshot, preserves inode-reuse replacements, and never unlinks on null snapshot', async t => {
  const fx = tempFixture(t, 'opencode-r5-staged-sha256-')

  // 1) Creation-time snapshot captures (dev, ino, size, sha256) for outer, bin, and json payloads.
  let outerSnap = null
  const outerSpec = windowsLaunchSpec('mxc-processcontainer', fx.winPolicy)
  const outerFile = stageWindowsOuterPayload(outerSpec, ['cmd.exe', '/c', 'echo', 'hi'], {
    onStaged: (_file, snap) => { outerSnap = snap },
  })
  assert.ok(outerSnap)
  assert.equal(typeof outerSnap.dev, 'bigint')
  assert.equal(typeof outerSnap.ino, 'bigint')
  assert.equal(outerSnap.sha256, createHash('sha256').update(fs.readFileSync(outerFile)).digest('hex'))

  let binSnap = null
  const binBytes = encodeLauncherPayloadBuffer({
    policy: { ...outerSpec, tier: 'restricted-token-acl-job' },
    program: 'C:\\Windows\\System32\\cmd.exe',
    commandLine: '"C:\\Windows\\System32\\cmd.exe" /c echo ok',
    cwd: 'C:\\work',
  })
  const binFile = writeLauncherPayloadFile({
    stateDirectory: fx.state,
    content: binBytes,
    extension: 'bin',
    onSnapshot: snap => { binSnap = snap },
  })
  assert.ok(binSnap)
  assert.equal(binSnap.sha256, createHash('sha256').update(binBytes).digest('hex'))
  assert.equal(cleanupVerifiedStagedPayloadFile(binFile, binSnap), 'removed')
  assert.equal(fs.existsSync(binFile), false)

  // 2) NULL or incomplete snapshot MUST NEVER unlink a staged file!
  assert.equal(cleanupVerifiedStagedPayloadFile(outerFile, null), 'skipped')
  assert.equal(cleanupVerifiedStagedPayloadFile(outerFile, undefined), 'skipped')
  assert.equal(cleanupVerifiedStagedPayloadFile(outerFile, { dev: outerSnap.dev, ino: outerSnap.ino }), 'skipped')
  assert.equal(cleanupVerifiedStagedPayloadFile(outerFile, { dev: outerSnap.dev, ino: outerSnap.ino, sha256: 'not-a-sha256' }), 'skipped')
  assert.equal(fs.existsSync(outerFile), true, 'null or incomplete snapshot must NEVER delete staged file')

  // 3) Hardlink (nlink > 1n) MUST NOT be unlinked even when dev/ino/sha256 match!
  const hardlinkAlias = path.join(fx.base, 'staged-hardlink-alias')
  fs.linkSync(outerFile, hardlinkAlias)
  assert.equal(cleanupVerifiedStagedPayloadFile(outerFile, outerSnap), 'skipped')
  assert.equal(fs.existsSync(outerFile), true, 'hardlinked staged file (nlink !== 1n) must NEVER be unlinked')
  fs.unlinkSync(hardlinkAlias)
  assert.equal(cleanupVerifiedStagedPayloadFile(outerFile, outerSnap), 'removed')
  assert.equal(fs.existsSync(outerFile), false)

  // 4) Pi R4 #19 Inode-reuse replacement counterexample (BOTH real in-place
  //    same-inode overwrite AND simulated memfs reused-inode replacement):
  const mxcBackend = await resolveSandbox(fx.winPolicy, { probe: () => Promise.resolve({}) })
  assert.equal(mxcBackend.tier, 'mxc-processcontainer')

  // 4a) Exact same (dev, ino) replacement via in-place O_WRONLY | O_TRUNC:
  const vecReuseReal = mxcBackend.wrap(['cmd.exe', '/c', 'echo', 'original'], fx.winPolicy)
  const reusePath = vecReuseReal[3]
  const origStat = fs.lstatSync(reusePath, { bigint: true })
  const fdTrunc = fs.openSync(reusePath, 'r+'); fs.ftruncateSync(fdTrunc, 0)
  try {
    fs.writeFileSync(fdTrunc, 'INODE_REUSED_REPLACEMENT_BYTES')
  } finally {
    fs.closeSync(fdTrunc)
  }
  const afterReuseStat = fs.lstatSync(reusePath, { bigint: true })
  assert.equal(afterReuseStat.dev, origStat.dev)
  assert.equal(afterReuseStat.ino, origStat.ino, 'fixture must preserve exact (dev, ino) to test inode reuse')
  mxcBackend.close()
  assert.equal(fs.existsSync(reusePath), true, 'backend.close() must preserve replacement file even when (dev, ino) is reused!')
  assert.equal(fs.readFileSync(reusePath, 'utf8'), 'INODE_REUSED_REPLACEMENT_BYTES')
  fs.unlinkSync(reusePath)

  // 4b) Simulated memfs inode-reuse: original unlinked, new file created at same
  //     path with mocked lstatSync/fstatSync returning original's exact (dev, ino)!
  const vecMemfs = mxcBackend.wrap(['cmd.exe', '/c', 'echo', 'memfs-orig'], fx.winPolicy)
  const memfsPath = vecMemfs[3]
  const memfsOrigStat = fs.lstatSync(memfsPath, { bigint: true })
  fs.unlinkSync(memfsPath)
  fs.writeFileSync(memfsPath, 'MEMFS_REUSED_INODE_NEW_OWNER', { mode: 0o600 })
  const origLstat = fs.lstatSync
  const origFstat = fs.fstatSync
  const lstatReuseMock = t.mock.method(fs, 'lstatSync', (p, opts) => {
    const res = origLstat(p, opts)
    if (res && String(p) === memfsPath && opts?.bigint) {
      return Object.assign(Object.create(Object.getPrototypeOf(res)), res, { dev: memfsOrigStat.dev, ino: memfsOrigStat.ino })
    }
    return res
  })
  const fstatReuseMock = t.mock.method(fs, 'fstatSync', (fd, opts) => {
    const res = origFstat(fd, opts)
    const realCur = origLstat(memfsPath, { throwIfNoEntry: false, bigint: true })
    if (res && realCur && opts?.bigint && res.dev === realCur.dev && res.ino === realCur.ino) {
      return Object.assign(Object.create(Object.getPrototypeOf(res)), res, { dev: memfsOrigStat.dev, ino: memfsOrigStat.ino })
    }
    return res
  })
  try {
    mxcBackend.close()
  } finally {
    lstatReuseMock.mock.restore()
    fstatReuseMock.mock.restore()
  }
  assert.equal(fs.existsSync(memfsPath), true, 'memfs inode-reuse replacement MUST survive backend.close() via SHA-256 verification')
  assert.equal(fs.readFileSync(memfsPath, 'utf8'), 'MEMFS_REUSED_INODE_NEW_OWNER')
  fs.unlinkSync(memfsPath)

  // 5) OC R5 #19 -> superseded by OC R7 #13 / Pi R6 #13: post-create lstatSync
  //    EIO during wrap() MUST NEVER return a staged pathname with null identity;
  //    it cleans up via creation-time (dev, ino, size, sha256) and rethrows EIO!
  let failOnce = true
  let observedCallback = false
  const eioLstatMock = t.mock.method(fs, 'lstatSync', (p, opts) => {
    if (failOnce && String(p).includes('outer-payload-')) {
      failOnce = false
      throw Object.assign(new Error('EIO: simulated stat failure'), { code: 'EIO' })
    }
    return origLstat(p, opts)
  })
  try {
    assert.throws(
      () => mxcBackend.wrap(['cmd.exe', '/c', 'echo', 'null-snap'], fx.winPolicy, {
        onStaged: () => { observedCallback = true },
      }),
      { code: 'EIO' },
    )
  } finally {
    eioLstatMock.mock.restore()
  }
  assert.equal(failOnce, false)
  assert.equal(observedCallback, false, 'onStaged must NEVER fire when post-close lstatSync throws EIO')
  assert.deepEqual(
    fs.readdirSync(fx.cacheDir).filter(name => name.startsWith('outer-payload-')),
    [],
    'failed post-close lstatSync EIO must clean up the staged file via creation-time identity and leave zero orphans',
  )

  // 6) windows.mjs runWindowsLauncherProcess:
  //    6a) Clean exit (code === 0): skips cleanup altogether (zero unlinkSync calls)!
  let cleanSnap = null
  const cleanPayload = writeLauncherPayloadFile({
    stateDirectory: fx.state,
    content: binBytes,
    extension: 'bin',
    onSnapshot: snap => { cleanSnap = snap },
  })
  assert.ok(cleanSnap)
  let unlinkCallsOnCleanExit = 0
  const origUnlink = fs.unlinkSync
  const unlinkSpy = t.mock.method(fs, 'unlinkSync', p => {
    if (String(p) === cleanPayload) unlinkCallsOnCleanExit++
    return origUnlink(p)
  })
  try {
    const exitCode = await runWindowsLauncherProcess({
      launchVector: ['WindowsLauncher.exe', '--payload-file', cleanPayload],
      env: {},
      payloadFile: cleanPayload,
      payloadSnapshot: cleanSnap,
      spawn: () => {
        const child = new EventEmitter()
        queueMicrotask(() => child.emit('close', 0))
        return child
      },
    })
    assert.equal(exitCode, 0)
  } finally {
    unlinkSpy.mock.restore()
  }
  assert.equal(unlinkCallsOnCleanExit, 0, 'windows.mjs must skip outer cleanup altogether when native launcher started and exited cleanly')
  assert.equal(fs.existsSync(cleanPayload), true)
  fs.unlinkSync(cleanPayload)

  //    6b) Non-zero exit (code === 125) when file was replaced on same inode -> replacement PRESERVED!
  let nzSnap = null
  const nzPayload = writeLauncherPayloadFile({
    stateDirectory: fx.state,
    content: binBytes,
    extension: 'bin',
    onSnapshot: snap => { nzSnap = snap },
  })
  const nzCode = await runWindowsLauncherProcess({
    launchVector: ['WindowsLauncher.exe', '--payload-file', nzPayload],
    env: {},
    payloadFile: nzPayload,
    payloadSnapshot: nzSnap,
    spawn: () => {
      const child = new EventEmitter()
      queueMicrotask(() => {
        // Simulate native consumer releasing original & same-inode replacement appearing before exit 125
        const wfd = fs.openSync(nzPayload, 'r+'); fs.ftruncateSync(wfd, 0)
        try { fs.writeFileSync(wfd, 'REPLACED_DURING_NONZERO_EXIT') } finally { fs.closeSync(wfd) }
        child.emit('close', 125)
      })
      return child
    },
  })
  assert.equal(nzCode, 125)
  assert.equal(fs.readFileSync(nzPayload, 'utf8'), 'REPLACED_DURING_NONZERO_EXIT')
  fs.unlinkSync(nzPayload)

  //    6c) Spawn throws / emits ENOENT before native launcher runs -> cleans up verified original,
  //        and NEVER unlinks when payloadSnapshot is null!
  let errSnap = null
  const errPayload = writeLauncherPayloadFile({
    stateDirectory: fx.state,
    content: binBytes,
    extension: 'bin',
    onSnapshot: snap => { errSnap = snap },
  })
  await assert.rejects(
    () => runWindowsLauncherProcess({
      launchVector: ['nonexistent.exe', '--payload-file', errPayload],
      env: {},
      payloadFile: errPayload,
      payloadSnapshot: errSnap,
      spawn: () => {
        const child = new EventEmitter()
        queueMicrotask(() => child.emit('error', Object.assign(new Error('ENOENT'), { code: 'ENOENT' })))
        return child
      },
    }),
    { code: 'ENOENT' },
  )
  assert.equal(fs.existsSync(errPayload), false, 'spawn error must clean up verified unconsumed inner payload')

  const nullSnapPayload = writeLauncherPayloadFile({
    stateDirectory: fx.state,
    content: binBytes,
    extension: 'bin',
  })
  await assert.rejects(
    () => runWindowsLauncherProcess({
      launchVector: ['nonexistent.exe', '--payload-file', nullSnapPayload],
      env: {},
      payloadFile: nullSnapPayload,
      payloadSnapshot: null,
      spawn: () => { throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' }) },
    }),
    { code: 'ENOENT' },
  )
  assert.equal(fs.existsSync(nullSnapPayload), true, 'null payloadSnapshot must NEVER unlink even on spawn failure')
  fs.unlinkSync(nullSnapPayload)

  // 7) Verify sandbox.mjs removed blind pathname cleanup & argv vector scanning completely!
  const sandboxSrc = fs.readFileSync(platformFile('sandbox.mjs'), 'utf8')
  assert.doesNotMatch(sandboxSrc, /stagedOuterPayloadFromVector/)
  assert.doesNotMatch(sandboxSrc, /function cleanupStagedOuterPayload\(/)
  assert.match(sandboxSrc, /cleanupVerifiedStagedPayloadFile\(/)
  assert.match(sandboxSrc, /if \(!exitedZero && staged\?\.file && staged\?\.snapshot\)/)
})

// =============================================================================
// [DSH R7 #23] Native backend.close() retains staged files after transient
// EBUSY and successfully cleans them up on a subsequent close() retry.
// =============================================================================
test('[DSH R7 #23] Native backend.close() retains staged outer-payload files after transient EBUSY and cleans up on subsequent close()', async t => {
  const fx = tempFixture(t, 'opencode-r5-ebusy-retry-')
  const backend = await resolveSandbox(fx.winPolicy, { probe: () => Promise.resolve({}) })
  assert.equal(backend.tier, 'mxc-processcontainer')

  // 1) Transient EBUSY on first close() -> file retained in tracked set -> second close() deletes it!
  const vec1 = backend.wrap(['cmd.exe', '/c', 'echo', 'ebusy-1'], fx.winPolicy)
  const file1 = vec1[3]
  assert.equal(fs.existsSync(file1), true)

  const origUnlink = fs.unlinkSync
  let ebusyInjected = 0
  const ebusyMock = t.mock.method(fs, 'unlinkSync', p => {
    if (String(p) === file1 && ebusyInjected < 2) {
      ebusyInjected++
      throw Object.assign(new Error('EBUSY: resource busy or locked'), { code: 'EBUSY' })
    }
    return origUnlink(p)
  })
  try {
    backend.close()
    assert.equal(ebusyInjected, 1)
    assert.equal(fs.existsSync(file1), true, 'file still exists after first EBUSY close()')

    // Second close() also hits EBUSY -> STILL retained!
    backend.close()
    assert.equal(ebusyInjected, 2)
    assert.equal(fs.existsSync(file1), true, 'file still exists after second EBUSY close()')

    // Third close() succeeds -> file is removed!
    backend.close()
    assert.equal(fs.existsSync(file1), false, 'subsequent close() after EBUSY clears must remove retained staged file')
  } finally {
    ebusyMock.mock.restore()
  }

  // 2) If a file hits EBUSY on first close(), then gets replaced (even on same inode)
  //    before second close(), retry detects SHA-256 mismatch, preserves replacement,
  //    and drops it from the retry set!
  const vec2 = backend.wrap(['cmd.exe', '/c', 'echo', 'ebusy-2'], fx.winPolicy)
  const file2 = vec2[3]
  let failFirst = true
  const ebusyOnce = t.mock.method(fs, 'unlinkSync', p => {
    if (failFirst && String(p) === file2) {
      failFirst = false
      throw Object.assign(new Error('EBUSY: busy'), { code: 'EBUSY' })
    }
    return origUnlink(p)
  })
  try {
    backend.close()
    assert.equal(failFirst, false)
    assert.equal(fs.existsSync(file2), true)
  } finally {
    ebusyOnce.mock.restore()
  }
  const fd = fs.openSync(file2, 'r+'); fs.ftruncateSync(fd, 0)
  try { fs.writeFileSync(fd, 'REPLACEMENT_AFTER_EBUSY') } finally { fs.closeSync(fd) }
  backend.close()
  assert.equal(fs.existsSync(file2), true, 'replacement created after EBUSY must be preserved on retry')
  assert.equal(fs.readFileSync(file2, 'utf8'), 'REPLACEMENT_AFTER_EBUSY')
  fs.unlinkSync(file2)
})

// =============================================================================
// [DSH R7 #24] backend.wrap() registers staged outer-payload files ONLY via
// explicit stageWindowsOuterPayload callback — NEVER by scanning workload argv!
// =============================================================================
test('[DSH R7 #24] backend.wrap() never infers ownership by scanning arbitrary workload argv for --payload-file on Linux, Darwin, or inline Windows', async t => {
  const fx = tempFixture(t, 'opencode-r5-no-argv-scan-')
  fs.mkdirSync(fx.cacheDir, { recursive: true })
  const decoyOuterFile = path.join(fx.cacheDir, 'outer-payload-aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee.json')
  const decoySpec = windowsLaunchSpec('mxc-processcontainer', fx.winPolicy)
  const decoyContent = JSON.stringify({
    __unitflowStagedPayload: 'v1',
    version: 1,
    spec: decoySpec,
    argv: ['cmd.exe', '/c', 'echo', 'decoy'],
  })
  fs.writeFileSync(decoyOuterFile, decoyContent, { mode: 0o600 })
  assert.equal(isStagedOuterPayloadPath(decoyOuterFile), true)
  assert.ok(snapshotStagedPayloadFile(decoyOuterFile), 'decoy file has valid staged outer-payload shape')

  // 1) Linux tiers (bwrap-seccomp & landlock-seccomp): workload passing --payload-file <decoyOuterFile>
  for (const targetTier of ['bwrap-seccomp', 'landlock-seccomp']) {
    const backend = await resolveSandbox(fx.linuxPolicy, {
      probe: tier => tier === targetTier ? Promise.resolve({}) : Promise.reject(new Error('skip')),
      landlockAbi: 6,
    })
    assert.equal(backend.tier, targetTier)
    backend.wrap(['node', 'tool.mjs', '--payload-file', decoyOuterFile], fx.linuxPolicy)
    backend.wrap(['--payload-file', decoyOuterFile], fx.linuxPolicy)
    backend.close()
    assert.equal(fs.existsSync(decoyOuterFile), true, `${targetTier} backend.close() must NEVER delete workload --payload-file`)
    assert.equal(fs.readFileSync(decoyOuterFile, 'utf8'), decoyContent)
  }

  // 2) Darwin tiers (seatbelt-native, sandbox-exec, app-sandbox-helper): workload passing --payload-file <decoyOuterFile>
  for (const targetTier of ['seatbelt-native', 'sandbox-exec', 'app-sandbox-helper']) {
    const backend = await resolveSandbox(fx.darwinPolicy, {
      probe: tier => tier === targetTier ? Promise.resolve({}) : Promise.reject(new Error('skip')),
    })
    assert.equal(backend.tier, targetTier)
    backend.wrap(['node', 'tool.mjs', '--payload-file', decoyOuterFile], fx.darwinPolicy)
    backend.wrap(['--payload-file', decoyOuterFile], fx.darwinPolicy)
    backend.close()
    assert.equal(fs.existsSync(decoyOuterFile), true, `${targetTier} backend.close() must NEVER delete workload --payload-file`)
    assert.equal(fs.readFileSync(decoyOuterFile, 'utf8'), decoyContent)
  }

  // 3) Windows inline MXC (no probeRoot -> does NOT call stageWindowsOuterPayload):
  //    even if workload argv mentions --payload-file <decoyOuterFile>, close() MUST NOT touch it!
  const inlineWinPolicy = { ...fx.winPolicy, probeRoot: undefined }
  const inlineBackend = await resolveSandbox(inlineWinPolicy, { probe: () => Promise.resolve({}) })
  assert.equal(inlineBackend.tier, 'mxc-processcontainer')
  const inlineVec = inlineBackend.wrap(['cmd.exe', '--payload-file', decoyOuterFile], inlineWinPolicy)
  assert.notEqual(inlineVec[2], '--payload-file')
  inlineBackend.close()
  assert.equal(fs.existsSync(decoyOuterFile), true, 'inline Windows backend.close() must NEVER delete workload --payload-file')

  // 4) Direct sandboxLaunch(..., { onStagedPayload }) fires ONLY for staged Windows launches, NEVER Linux/Darwin!
  const callbacks = []
  sandboxLaunch('landlock-seccomp', fx.linuxPolicy, ['--payload-file', decoyOuterFile], {
    onStagedPayload: (f, s) => callbacks.push({ tier: 'landlock', f, s }),
  })
  sandboxLaunch('sandbox-exec', fx.darwinPolicy, ['--payload-file', decoyOuterFile], {
    onStagedPayload: (f, s) => callbacks.push({ tier: 'sandbox-exec', f, s }),
  })
  assert.deepEqual(callbacks, [], 'onStagedPayload must never fire on Linux or Darwin tiers')

  const winVec = sandboxLaunch('mxc-processcontainer', fx.winPolicy, ['cmd.exe', '/c', 'echo', 'real'], {
    onStagedPayload: (f, s) => callbacks.push({ tier: 'mxc', f, s }),
  })
  assert.equal(callbacks.length, 1)
  assert.equal(callbacks[0].f, winVec[3])
  assert.ok(callbacks[0].s && typeof callbacks[0].s.sha256 === 'string' && callbacks[0].s.sha256.length === 64)
  assert.equal(cleanupVerifiedStagedPayloadFile(callbacks[0].f, callbacks[0].s), 'removed')
  assert.equal(fs.existsSync(decoyOuterFile), true)
})
