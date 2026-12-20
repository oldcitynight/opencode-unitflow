// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import path from 'node:path'
import { createHash, randomBytes, randomUUID } from 'node:crypto'
import { z } from 'zod'
import { digest } from 'unitflow-core/graph'
import { observeStagedPayloads, resolveSandbox } from '../platform/sandbox.mjs'
import {
  cleanupStagedPayloadFile,
  cleanupVerifiedStagedPayloadFile,
  forgetStagedPayloadIdentity,
  resolveWindowsPowerShell,
  retainPendingStagedPayloadCleanup,
  retryPendingStagedPayloadCleanups,
  stageWindowsCancelSignal,
} from '../platform/native/windows.mjs'
import { credentialNames } from '../platform/credentials.mjs'
import { openNoFollow, pathContains } from '../platform/fs.mjs'
import { workspacePrivacy } from './privacy.mjs'
import { createWorkspace } from './workspace.mjs'
import {
  applyPatchCommand,
  parseApplyPatch,
  runConfinedGlob,
  runConfinedGrep,
  runHostWorkspaceDiff,
  runHostWorkspaceStatus,
} from './patch-and-search.mjs'
import { shellTool, terminalEnvironment } from '../platform/terminal.mjs'
import { spawnProcess, terminateTree } from '../platform/process.mjs'
import defaults from '../policies/opencode-native-tool-defaults.json' with { type: 'json' }
import errors from '../policies/tool-errors.json' with { type: 'json' }

const inputs = {
  read: z.object({ filePath: z.string(), offset: z.number().int().positive().optional(), limit: z.number().int().positive().max(2000).optional() }).strict(),
  grep: z.object({
    pattern: z.string().min(1),
    path: z.string().optional(),
    include: z.string().optional(),
    ignoreCase: z.boolean().optional(),
    offset: z.number().int().nonnegative().optional(),
    maxResults: z.number().int().positive().max(500).optional(),
  }).strict(),
  glob: z.object({
    pattern: z.string().min(1),
    path: z.string().optional(),
    maxResults: z.number().int().positive().max(1000).optional(),
  }).strict(),
  workspace_status: z.object({}).strict(),
  workspace_diff: z.object({
    filePath: z.string().optional(),
    statOnly: z.boolean().optional(),
  }).strict(),
  apply_patch: z.object({ patchText: z.string().min(1) }).strict(),
  edit: z.object({
    filePath: z.string(),
    oldString: z.string().min(1),
    newString: z.string(),
    replaceAll: z.boolean().optional(),
  }).strict(),
  write: z.object({ filePath: z.string(), content: z.string() }).strict(),
  bash: z.object({ command: z.string(), description: z.string().optional(), timeout: z.number().int().positive().max(600000).optional() }).strict(),
}
const descriptions = {
  read: 'Read UTF-8 lines from a public workspace file.',
  grep: 'Search text across public workspace files using a regex pattern. Fast, read-only, privacy-respecting.',
  glob: 'Find public workspace files matching a glob pattern (e.g. "**/*.go", "src/**/*.ts").',
  workspace_status: 'Show modified, deleted, and untracked public workspace files relative to HEAD (read-only).',
  workspace_diff: 'Show unified diff (or --stat) of tracked public workspace changes against HEAD (read-only).',
  apply_patch: 'Apply a multi-file, multi-hunk unified patch using "*** Begin Patch" / "*** Update File:" / "*** Add File:" / "*** Delete File:" / "@@" / "*** End Patch". Prefer apply_patch to batch edits cleanly in one call.',
  edit: 'Apply an exact incremental string replacement to an existing workspace file.',
  write: 'Create or fully overwrite a workspace file.',
  bash: 'Run a confined shell command in the workspace.',
}
const nativeToolEffects = {
  read: ['read'],
  grep: ['read'],
  glob: ['read'],
  workspace_status: ['read'],
  workspace_diff: ['read'],
  apply_patch: ['work'],
  edit: ['work'],
  write: ['work'],
  bash: ['work'],
}
const nativeTools = Object.entries(inputs).map(([name, schema]) => ({
  name,
  description: descriptions[name],
  parameters: z.toJSONSchema(schema),
  origin: 'native',
  effects: nativeToolEffects[name] ?? ['work'],
  // Astra Stage-0 Pass-11 P10-NEW-P0-03: explicit positive verification capability (ONLY bash can run verification probes/tests; read/grep/glob/edit/write/apply_patch are NEVER verification-capable!).
  verificationCapable: name === 'bash',
}))
const denied = code => Object.assign(new Error(code), { code })

// Write via an exclusive sibling and rename. Never truncate an existing hard
// link or follow a destination symlink in the parent Node process.
const writeProgram = `
const fs = require('node:fs'), path = require('node:path')
const target = process.argv[1], dir = path.dirname(target)
const bytes = fs.readFileSync(0)
if (bytes.length !== Number(process.argv[2]) || require('node:crypto').createHash('sha256').update(bytes).digest('hex') !== process.argv[3])
  throw Error('WRITE_STDIN_MISMATCH')
fs.mkdirSync(dir, {recursive:true})
const tmp = path.join(dir, '.unitflow-' + require('node:crypto').randomUUID())
const fd = fs.openSync(tmp, 'wx', 0o600)
try {
  try { fs.writeFileSync(fd, bytes); fs.fsyncSync(fd) } finally { fs.closeSync(fd) }
  fs.renameSync(tmp, target)
} finally { fs.rmSync(tmp, {force:true}) }
`

// Exact incremental edit inside the confined child process. Never follow a
// target symlink; write atomically via exclusive sibling + fsync + rename.
const editProgram = `
const fs = require('node:fs'), path = require('node:path'), crypto = require('node:crypto')
const target = process.argv[1], dir = path.dirname(target)
const raw = fs.readFileSync(0)
if (raw.length !== Number(process.argv[2]) || crypto.createHash('sha256').update(raw).digest('hex') !== process.argv[3])
  throw Error('EDIT_STDIN_MISMATCH')
const { oldString, newString, replaceAll } = JSON.parse(raw.toString('utf8'))
if (oldString === newString) {
  process.stderr.write('EDIT_NO_CHANGE: oldString and newString are identical\\n')
  process.exit(2)
}
const noFollow = fs.constants.O_NOFOLLOW ?? 0
let mode = 0o644, original
const rfd = fs.openSync(target, fs.constants.O_RDONLY | noFollow)
try {
  const st = fs.fstatSync(rfd)
  if (!st.isFile()) {
    process.stderr.write('EDIT_NOT_A_FILE: target is not a regular file\\n')
    process.exit(2)
  }
  mode = (st.mode & 0o777) || 0o644
  original = fs.readFileSync(rfd, 'utf8')
} finally { fs.closeSync(rfd) }
const parts = original.split(oldString)
const count = parts.length - 1
if (count === 0) {
  process.stderr.write('EDIT_OLD_STRING_NOT_FOUND: oldString did not match target file; re-read target lines and provide exact matching text\\n')
  process.exit(2)
}
if (count > 1 && !replaceAll) {
  process.stderr.write('EDIT_OLD_STRING_NOT_UNIQUE: matched ' + count + ' occurrences; include more surrounding context or pass replaceAll: true\\n')
  process.exit(2)
}
const updated = replaceAll ? parts.join(newString) : parts[0] + newString + parts.slice(1).join(oldString)
const replaced = replaceAll ? count : 1
const bytes = Buffer.from(updated, 'utf8')
const tmp = path.join(dir, '.unitflow-' + crypto.randomUUID())
const wfd = fs.openSync(tmp, 'wx', mode)
try {
  try {
    fs.writeFileSync(wfd, bytes)
    if (process.platform !== 'win32') fs.fchmodSync(wfd, mode)
    fs.fsyncSync(wfd)
  } finally { fs.closeSync(wfd) }
  fs.renameSync(tmp, target)
} finally { fs.rmSync(tmp, {force:true}) }
const oldLines = original.split('\\n').length
const newLines = updated.split('\\n').length
process.stdout.write('Edited ' + target + ' (' + replaced + ' replacement' + (replaced === 1 ? '' : 's') + ', ' + oldLines + ' -> ' + newLines + ' lines)\\n')
`

function writeCommand(target, content) {
  return [process.execPath, '-e', writeProgram, target, String(Buffer.byteLength(content)), createHash('sha256').update(content).digest('hex')]
}

function editCommand(target, payloadText) {
  return [process.execPath, '-e', editProgram, target, String(Buffer.byteLength(payloadText)), createHash('sha256').update(payloadText).digest('hex')]
}

function truncateReadText(text, firstLineIndex, maxBytes) {
  if (!Number.isFinite(maxBytes) || maxBytes <= 0 || Buffer.byteLength(text, 'utf8') <= maxBytes) return text
  const lines = text.split('\n')
  const kept = []
  let used = 0
  for (let i = 0; i < lines.length; i++) {
    const lineBytes = Buffer.byteLength(lines[i], 'utf8') + (i > 0 ? 1 : 0)
    if (kept.length > 0 && used + lineBytes > maxBytes) {
      const lastLineNum = firstLineIndex + kept.length
      kept.push(`[... read output truncated at ~${maxBytes} bytes (line ${lastLineNum} of ${firstLineIndex + lines.length}); call read with offset=${lastLineNum + 1} to inspect more ...]`)
      return kept.join('\n')
    }
    if (kept.length === 0 && lineBytes > maxBytes) {
      kept.push(Buffer.from(lines[i], 'utf8').subarray(0, maxBytes).toString('utf8') + `\n[... single line exceeded ${maxBytes} bytes and was truncated ...]`)
      return kept.join('\n')
    }
    kept.push(lines[i])
    used += lineBytes
  }
  return kept.join('\n')
}

const retainedStagedPayloads = new Map()

function cleanupOuterStagedPayload(file, snapshot) {
  const outcome = cleanupVerifiedStagedPayloadFile(file, snapshot, { kind: 'outer' })
  if (outcome === 'retry') {
    retainPendingStagedPayloadCleanup(file, snapshot, 'outer')
  } else if (snapshot) {
    forgetStagedPayloadIdentity(file)
  }
  return outcome
}

export function drainRetainedStagedPayloads() {
  for (const [file, snapshot] of [...retainedStagedPayloads]) {
    const outcome = cleanupOuterStagedPayload(file, snapshot)
    if (outcome !== 'retry') {
      retainedStagedPayloads.delete(file)
    }
  }
  return retainedStagedPayloads.size
}

function cleanupRunStagedPayloads(stagedPayloads) {
  for (const [file, snapshot] of [...stagedPayloads]) {
    const outcome = cleanupOuterStagedPayload(file, snapshot)
    if (outcome === 'retry') {
      retainedStagedPayloads.set(file, snapshot)
    } else {
      retainedStagedPayloads.delete(file)
      stagedPayloads.delete(file)
    }
  }
  for (const [file, snapshot] of [...retainedStagedPayloads]) {
    if (stagedPayloads.has(file)) continue
    const outcome = cleanupOuterStagedPayload(file, snapshot)
    if (outcome !== 'retry') {
      retainedStagedPayloads.delete(file)
    }
  }
}

async function run(argv, data, policy, signal, timeout, hostSandbox) {
  signal?.throwIfAborted()
  const isNode = argv[0] === process.execPath
  policy = {
    ...policy,
    requireStdin: data !== undefined,
    readPaths: isNode ? [process.execPath] : [],
    ...(policy.platform === 'win32' && isNode ? { windowsProbeRuntime: 'node' } : {}),
  }
  const backend = await resolveSandbox(policy, { host: hostSandbox })
  try {
    return await runConfined(backend, argv, data, policy, signal, timeout)
  } finally { backend.close?.() }
}

export async function runConfined(
  backend,
  argv,
  data,
  policy,
  signal,
  timeout,
  { winCancelGraceMs, killWatchdogMs, terminate = terminateTree } = {},
) {
  signal?.throwIfAborted()
  retryPendingStagedPayloadCleanups({ maxRetries: 0, retryDelayMs: 0 })
  let wrapped
  const stagedPayloads = new Map()
  const recordStaged = (file, snapshot) => {
    if (typeof file === 'string' && file && snapshot && typeof snapshot === 'object') {
      stagedPayloads.set(file, snapshot)
    }
  }
  const useWindowsGracefulCancel =
    policy.platform === 'win32' &&
    (backend.tier === 'appcontainer-lpac-job' || backend.tier === 'restricted-token-acl-job') &&
    typeof policy.probeRoot === 'string' &&
    policy.probeRoot.length > 0
  const graceMs = Number.isInteger(winCancelGraceMs) && winCancelGraceMs >= 50 ? winCancelGraceMs : 10000
  const watchdogMs = Number.isInteger(killWatchdogMs) && killWatchdogMs >= 50 ? killWatchdogMs : 3000
  const winCancel = useWindowsGracefulCancel
    ? {
        stateDirectory: policy.probeRoot,
        cancelId: randomUUID(),
        nonce: randomBytes(32).toString('hex'),
        graceMs,
      }
    : null
  let timer
  let graceTimer = null
  let killWatchdog = null
  let stagedCancel = null
  let abort
  try {
    wrapped = observeStagedPayloads(recordStaged, () => backend.wrap(argv, policy, {
      onStaged: recordStaged,
      onStagedOuterPayload: recordStaged,
    }))
    const spawnEnv = terminalEnvironment(process.env, policy.excluded)
    if (winCancel) {
      spawnEnv.UNITFLOW_WIN_CANCEL_FILE = path.join(
        winCancel.stateDirectory,
        '.unitflow-launcher-cache',
        'cancel-' + winCancel.cancelId + '.sig',
      )
      spawnEnv.UNITFLOW_WIN_CANCEL_NONCE = winCancel.nonce
    }
    const child = spawnProcess(wrapped, {
      cwd: policy.workspace, env: spawnEnv, stdio: ['pipe', 'pipe', 'pipe'],
    })
    let hasFailure = false
    let failure
    let size = 0
    let terminationRequested = false
    let watchdogExpired = false
    let forcedTerminationFailed = false
    let terminationError = null
    const stopErrChunks = []
    let stopErrSize = 0
    const maxOutputBytes = Number.isInteger(policy.maxToolOutputBytes) && policy.maxToolOutputBytes >= 1024
      ? policy.maxToolOutputBytes
      : null
    const hardLimit = maxOutputBytes ? 32 * 1024 * 1024 : 1024 * 1024
    const headBudget = maxOutputBytes ? Math.floor(maxOutputBytes * 0.45) : 0
    const tailBudget = maxOutputBytes ? Math.floor(maxOutputBytes * 0.45) : 0
    const chunks = []
    const headChunks = []
    let headSize = 0
    let tailBuf = Buffer.alloc(0)
    let truncated = false
    let settleExit = null
    let exitSettled = false
    const exit = new Promise((resolve, reject) => {
      settleExit = (err, code) => {
        if (exitSettled) return
        exitSettled = true
        if (err) reject(err)
        else resolve(code)
      }
      child.once('error', err => settleExit(err))
      child.once('close', code => settleExit(null, code))
    })
    const armKillWatchdog = (killSucceeded, killError = null) => {
      if (exitSettled || killWatchdog !== null) return
      const waitMs = killSucceeded ? watchdogMs : Math.min(watchdogMs, 250)
      killWatchdog = setTimeout(() => {
        if (exitSettled) return
        let settledCode = null
        try {
          try { child.stdout?.destroy() } catch {}
          try { child.stderr?.destroy() } catch {}
          try { child.stdin?.destroy() } catch {}
          try { child.unref?.() } catch {}
          watchdogExpired = true
          if (!killSucceeded) forcedTerminationFailed = true
          if (killError && !terminationError) terminationError = killError
          settledCode = child.exitCode
        } finally {
          if (hasFailure) {
            settleExit(null, settledCode)
          } else {
            settleExit(
              killError ?? Object.assign(
                new Error('Timed out waiting for confined child process to close after termination'),
                { code: 'TOOL_TERMINATION_TIMEOUT' },
              ),
            )
          }
        }
      }, waitMs)
      killWatchdog.unref?.()
    }
    child.once('exit', () => {
      if (!terminationRequested || exitSettled) return
      if (graceTimer !== null) {
        clearTimeout(graceTimer)
        graceTimer = null
      }
      armKillWatchdog(true, null)
    })
    const forceHardKill = () => {
      if (exitSettled) return
      if (child.exitCode != null || child.signalCode != null) {
        armKillWatchdog(true, null)
        return
      }
      let killed = false
      let killError = null
      try {
        killed = Boolean(terminate(child, 'SIGKILL'))
      } catch (err) {
        killError = err
        killed = false
      }
      if (!killed) {
        try { child.kill('SIGKILL') } catch {}
      }
      armKillWatchdog(killed, killError)
    }
    const requestTermination = () => {
      if (terminationRequested) return
      terminationRequested = true
      if (exitSettled) return
      if (child.exitCode != null || child.signalCode != null) {
        armKillWatchdog(true, null)
        return
      }
      if (winCancel) {
        try {
          let cancelIdentity = null
          const written = stageWindowsCancelSignal({
            stateDirectory: winCancel.stateDirectory,
            cancelId: winCancel.cancelId,
            nonce: winCancel.nonce,
            onStaged: (_file, identity) => { cancelIdentity = identity },
          })
          if (written && cancelIdentity) {
            stagedCancel = { file: written, identity: cancelIdentity }
          }
          if (child.exitCode != null || child.signalCode != null) {
            armKillWatchdog(true, null)
            return
          }
          graceTimer = setTimeout(() => {
            forceHardKill()
          }, winCancel.graceMs)
          graceTimer.unref?.()
          return
        } catch {
          // Fall back to hard kill if staging the cancel signal failed
        }
      }
      forceHardKill()
    }
    const stop = reason => {
      if (!hasFailure) {
        hasFailure = true
        failure = reason
      }
      requestTermination()
    }
    abort = () => stop(signal.reason)
    timer = setTimeout(() => stop(denied('TOOL_TIMEOUT')), timeout)
    signal?.addEventListener('abort', abort, { once: true })
    child.stdin.on('error', () => {})
    const handleOutputChunk = chunk => {
      size += chunk.length
      if (!maxOutputBytes) {
        if (size <= hardLimit) chunks.push(chunk)
        else stop(denied('TOOL_OUTPUT_LIMIT'))
        return
      }
      if (size > hardLimit) {
        stop(denied('TOOL_OUTPUT_LIMIT'))
        return
      }
      if (!truncated && size <= maxOutputBytes) {
        chunks.push(chunk)
        return
      }
      if (!truncated) {
        truncated = true
        const combined = Buffer.concat([...chunks, chunk])
        chunks.length = 0
        headChunks.push(combined.subarray(0, headBudget))
        headSize = headChunks[0].length
        tailBuf = combined.length > tailBudget ? Buffer.from(combined.subarray(combined.length - tailBudget)) : Buffer.from(combined)
        return
      }
      if (headSize < headBudget) {
        const take = chunk.subarray(0, headBudget - headSize)
        headChunks.push(take)
        headSize += take.length
      }
      if (chunk.length >= tailBudget) {
        tailBuf = Buffer.from(chunk.subarray(chunk.length - tailBudget))
      } else {
        const merged = Buffer.concat([tailBuf, chunk])
        tailBuf = merged.length > tailBudget ? merged.subarray(merged.length - tailBudget) : merged
      }
    }
    child.stdout.on('data', chunk => {
      if (hasFailure) return
      handleOutputChunk(chunk)
    })
    child.stderr.on('data', chunk => {
      if (hasFailure) {
        if (stopErrSize < 65536) {
          const take = chunk.subarray(0, 65536 - stopErrSize)
          stopErrChunks.push(take)
          stopErrSize += take.length
        }
        return
      }
      handleOutputChunk(chunk)
    })
    child.stdin.end(data)
    const code = await exit
    if (graceTimer !== null) clearTimeout(graceTimer)
    if (killWatchdog !== null) clearTimeout(killWatchdog)
    if (hasFailure) {
      const describeFailureMessage = reason => {
        if (reason && typeof reason === 'object') {
          try {
            if (typeof reason.message === 'string' && reason.message) return reason.message
            if (typeof reason.name === 'string' && reason.name) return reason.name
          } catch {}
        }
        if (typeof reason === 'string' && reason) return reason
        return 'Cancellation requested'
      }
      const readFailureCode = reason => {
        if (reason && typeof reason === 'object') {
          try {
            return typeof reason.code === 'string' || typeof reason.code === 'number' ? reason.code : undefined
          } catch {}
        }
        return undefined
      }
      if (code === 125) {
        const cleanupDetail = Buffer.concat(stopErrChunks).toString('utf8').trim()
        const baseMsg = describeFailureMessage(failure)
        const msg = cleanupDetail
          ? `${baseMsg} (sandbox cleanup failed, exit 125: ${cleanupDetail})`
          : `${baseMsg} (sandbox cleanup failed, exit 125)`
        throw Object.assign(new Error(msg), {
          code: 'SANDBOX_CLEANUP_FAILED',
          cleanupExitCode: 125,
          cleanupDetail,
          originalCode: readFailureCode(failure),
          ...(watchdogExpired ? { terminationWatchdogExpired: true, forcedTerminationFailed } : {}),
          ...(terminationError ? { terminationError } : {}),
          cause: failure,
        })
      }
      if (watchdogExpired) {
        const baseMsg = describeFailureMessage(failure)
        const origCode = readFailureCode(failure)
        const msg = forcedTerminationFailed
          ? `${baseMsg} (confined process failed forced termination and close watchdog expired)`
          : `${baseMsg} (confined process close watchdog expired after cancellation)`
        throw Object.assign(new Error(msg), {
          code: typeof origCode === 'string' && origCode ? origCode : 'TOOL_TERMINATION_TIMEOUT',
          originalCode: origCode,
          terminationWatchdogExpired: true,
          forcedTerminationFailed,
          ...(terminationError ? { terminationError } : {}),
          cause: failure,
        })
      }
      throw failure
    }
    let content
    if (!truncated) {
      content = Buffer.concat(chunks).toString('utf8')
    } else {
      const headText = Buffer.concat(headChunks).toString('utf8')
      const tailText = tailBuf.toString('utf8')
      const omitted = Math.max(0, size - headSize - tailBuf.length)
      content = `${headText}\n\n[... output truncated: omitted ${omitted} bytes of ${size} total bytes; narrow command or filter output if needed ...]\n\n${tailText}`
    }
    return { content, isError: code !== 0, value: { exitCode: code, backend: backend.tier } }
  } finally {
    if (timer !== undefined) clearTimeout(timer)
    if (graceTimer !== null) clearTimeout(graceTimer)
    if (killWatchdog !== null) clearTimeout(killWatchdog)
    if (abort) signal?.removeEventListener('abort', abort)
    if (stagedCancel) {
      const outcome = cleanupStagedPayloadFile(stagedCancel.file, stagedCancel.identity, { kind: 'cancel' })
      if (outcome.status === 'retry') {
        retainPendingStagedPayloadCleanup(stagedCancel.file, stagedCancel.identity, 'cancel')
      }
    }
    cleanupRunStagedPayloads(stagedPayloads)
  }
}

const SANDBOX_MODES = new Set(['read-only', 'workspace-write', 'danger-full-access'])

export function resolveScopedPath(projectRoot, scopeRoot, requested) {
  if (path.isAbsolute(requested)) return path.resolve(requested)
  const cwdCandidate = path.resolve(scopeRoot, requested)
  if (!pathContains(scopeRoot, cwdCandidate)) return cwdCandidate
  if (scopeRoot !== projectRoot) {
    const projectCandidate = path.resolve(projectRoot, requested)
    if (pathContains(scopeRoot, projectCandidate) && projectCandidate !== scopeRoot) {
      return projectCandidate
    }
  }
  return cwdCandidate
}

export function resolveWindowsShellExecutable({
  env = process.env,
  exists,
} = {}) {
  return resolveWindowsPowerShell(env, exists)
}

export function resolveBashCommand(command, {
  platform = process.platform,
  env = process.env,
  exists,
} = {}) {
  if (shellTool('bash', platform) === 'pwsh') {
    const shell = resolveWindowsShellExecutable({ env, exists })
    return [shell, '-NoProfile', '-NonInteractive', '-Command', command]
  }
  return ['/bin/bash', '--noprofile', '--norc', '-c', command]
}

export function buildSubprocessPolicy(config, { runtime = {}, root, mode, extraCredentialEnv = [], credentialFiles = [], ensureMask = true } = {}) {
  const { directories, declaredDirectories, absentDirectories, privateFiles, locations } = workspacePrivacy(config, {
    runtime,
    workspaceRoot: root,
    credentialFiles,
    subprocess: true,
  })
  if (declaredDirectories.some(dir => pathContains(dir, root))) throw denied('DIRECT_PRIVATE_PATH_OVERLAP')
  const mask = path.join(config.directory, '.empty-mask')
  if (ensureMask && privateFiles.length) {
    const fd = openNoFollow(mask, fs.constants.O_CREAT | fs.constants.O_RDONLY)
    try {
      const stat = fs.fstatSync(fd)
      if (!stat.isFile() || stat.size || stat.nlink !== 1) throw denied('DIRECT_MASK_UNSAFE')
    } finally { fs.closeSync(fd) }
  }
  const excluded = [...credentialNames(process.env, extraCredentialEnv)]
  let scratchDir
  if (mode === 'workspace-write' && typeof runtime.scratchDir === 'string' && runtime.scratchDir.trim()) {
    const candidate = path.resolve(runtime.scratchDir.trim())
    fs.mkdirSync(candidate, { recursive: true })
    const realScratch = fs.realpathSync(candidate)
    if (!pathContains(root, realScratch) && !pathContains(realScratch, root)) {
      scratchDir = realScratch
    }
  }
  return {
    platform: process.platform,
    workspace: root,
    mode,
    protect: true,
    directories,
    declaredDirectories,
    absentDirectories,
    locations,
    privateFiles,
    maskFile: mask,
    credentialParents: [],
    excluded,
    probeRoot: config.directory,
    ...(scratchDir ? { scratchDir } : {}),
    ...(Number.isInteger(runtime.maxToolOutputBytes) && runtime.maxToolOutputBytes >= 1024
      ? { maxToolOutputBytes: runtime.maxToolOutputBytes }
      : {}),
  }
}

export function createTools(config, workspace, services) {
  const projectRoot = fs.realpathSync(config.projectRoot)
  const prepareCallV2 = ({ toolId, rawArguments }) => {
    if (!rawArguments || typeof rawArguments !== 'object' || Array.isArray(rawArguments)) {
      return { arguments: rawArguments, normalizations: [] }
    }
    const normalized = { ...rawArguments }
    const normalizations = []
    if (toolId === 'read' && normalized.offset === 0) {
      normalized.offset = 1
      normalizations.push({
        field: '/offset',
        from: 0,
        to: 1,
        reason: 'Normalized 0-based offset to 1-based line offset for read.',
      })
    }
    return { arguments: normalized, normalizations }
  }
  const validateArgs = (schema, value) => {
    const parsed = z.fromJSONSchema(schema).safeParse(value)
    if (parsed.success) return { valid: true, violations: [] }
    const violations = parsed.error.issues.map(issue => {
      const segs = Array.isArray(issue.path) ? issue.path : []
      const ptr = segs.length
        ? '/' + segs.map(s => String(s).replaceAll('~', '~0').replaceAll('/', '~1')).join('/')
        : '/'
      const isReadLimit = ptr === '/limit' && issue.code === 'too_big'
      return {
        path: ptr,
        code: issue.code,
        message: issue.message,
        ...(issue.expected !== undefined ? { expected: issue.expected } : {}),
        ...(issue.received !== undefined ? { received: issue.received } : {}),
        ...(issue.minimum !== undefined ? { minimum: issue.minimum } : {}),
        ...(issue.maximum !== undefined ? { maximum: issue.maximum } : {}),
        ...(isReadLimit ? { repairHint: `Paginate with offset and limit <= ${issue.maximum ?? 2000}` } : {}),
      }
    })
    return { valid: false, violations }
  }
  const catalog = { nativeTools, nativeRoleDefaults: { roles: defaults.nativeRoleDefaults, catalog: defaults.nativeTools },
    defaultToolErrorRules: errors.rules, toolAliases: {}, nativeLeafImageAvailable: false,
    prepareCallV2, validateArgs }
  return {
    catalog: () => catalog,
    async createExecutionScope(spec) {
      const allowed = new Set(spec.allowedTools)
      const core = new Map((spec.coreTools ?? []).map(tool => [tool.name, tool]))
      const tools = new Map([...nativeTools.map(tool => [tool.name, tool]), ...core])
      const baseRuntime = config.direct?.runtime ?? {}
      const specRuntime = spec.config?.direct?.runtime ?? {}
      const mergedPrivateReadRoots = [...new Set([
        ...(baseRuntime.privateReadRoots ?? []),
        ...(specRuntime.privateReadRoots ?? []),
      ])]
      const mergedCredentialFiles = [...new Set([
        ...(baseRuntime.credentialFiles ?? []),
        ...(specRuntime.credentialFiles ?? []),
        ...(spec.credentialFiles ?? []),
      ])]
      const runtime = {
        ...baseRuntime,
        ...specRuntime,
        ...(mergedPrivateReadRoots.length ? { privateReadRoots: mergedPrivateReadRoots } : {}),
        ...(mergedCredentialFiles.length ? { credentialFiles: mergedCredentialFiles } : {}),
      }
      const root = fs.realpathSync(workspace.resolvePublicPath(runtime.cwd ?? '.'))
      if (!fs.statSync(root).isDirectory()) throw denied('WORKSPACE_PATH_OUTSIDE_PROJECT')
      const scopeConfig = {
        ...config,
        direct: {
          ...(config.direct ?? {}),
          ...(spec.config?.direct ?? {}),
          runtime: { ...runtime, cwd: root },
        },
      }
      const scopeWorkspace = createWorkspace(scopeConfig)
      const resolveScopePath = filePath => resolveScopedPath(projectRoot, root, filePath)
      const session = spec.sourceSessionId ?? spec.ownerSessionId ?? services.sessionId
      const authority = () => services.authority(session)
      const pin = structuredClone(authority())
      const controller = new AbortController()
      const change = () => digest(authority()) === digest(pin) ? null : { code: 'DIRECT_PERMISSION_CHANGED' }
      const assertCurrent = () => { if (change()) throw denied('DIRECT_PERMISSION_CHANGED'); controller.signal.throwIfAborted() }
      return {
        scopeId: spec.sessionId ?? randomUUID(), permissionsSnapshot: pin,
        toolSchemas: [...allowed].filter(name => tools.has(name)).map(name => {
          const { description, parameters } = tools.get(name); return { name, description, parameters }
        }),
        checkPermissionsChanged: change,
        async executeTool(call, ctx = {}) {
          assertCurrent()
          if (!allowed.has(call.name) || !tools.has(call.name)) throw denied('TOOL_OUTSIDE_SCOPE')
          const signals = [controller.signal, spec.control?.signal, spec.signal, ctx.signal].filter(Boolean)
          const signal = AbortSignal.any(signals)
          signal.throwIfAborted()
          if (core.has(call.name)) {
            const value = await core.get(call.name).execute(call.args, { ...ctx, signal })
            signal.throwIfAborted()
            const isCoreError = Boolean(value && typeof value === 'object' && typeof value.error === 'string' && value.error.length > 0)
            return { content: typeof value === 'string' ? value : JSON.stringify(value), value, isError: isCoreError }
          }
          const prepared = prepareCallV2({ toolId: call.name, rawArguments: call.args })
          const args = inputs[call.name].parse(prepared.arguments)
          await services.authorize?.(session, call.name, args, signal)
          assertCurrent()
          signal.throwIfAborted()
          const maxReadBytes = Number.isInteger(runtime.maxToolOutputBytes) && runtime.maxToolOutputBytes >= 1024
            ? runtime.maxToolOutputBytes
            : null
          if (call.name === 'read') {
            try {
              const page = scopeWorkspace.readTextPage(resolveScopePath(args.filePath), {
                limit: 16 * 1024 * 1024,
                signal,
              })
              if (page.text === undefined) {
                return { content: `WORKSPACE_TEXT_REQUIRED: cannot read non-text file "${args.filePath}"`, isError: true }
              }
              const first = (args.offset ?? 1) - 1
              const sliced = page.text.split('\n').slice(first, first + (args.limit ?? 2000)).join('\n')
              return { content: maxReadBytes ? truncateReadText(sliced, first, maxReadBytes) : sliced, isError: false }
            } catch (err) {
              if (['ENOENT', 'EISDIR', 'ENOTDIR', 'EACCES', 'WORKSPACE_TEXT_REQUIRED'].includes(err?.code)) {
                return { content: `${err.code}: cannot read "${args.filePath}"`, isError: true }
              }
              throw err
            }
          }
          if (call.name === 'grep' || call.name === 'glob' || call.name === 'workspace_status' || call.name === 'workspace_diff') {
            const privacy = workspacePrivacy(scopeConfig, { runtime, workspaceRoot: root, credentialFiles: mergedCredentialFiles })
            if (call.name === 'grep' || call.name === 'glob') {
              let target = root
              if (args.path) {
                try {
                  target = scopeWorkspace.resolvePublicPath(resolveScopePath(args.path))
                } catch (err) {
                  if (['ENOENT', 'ENOTDIR'].includes(err?.code)) {
                    return { content: `${err.code}: cannot search "${args.path}"`, isError: true }
                  }
                  throw err
                }
              }
              return call.name === 'grep'
                ? runConfinedGrep(root, target, privacy, args, maxReadBytes)
                : runConfinedGlob(root, target, privacy, args, maxReadBytes)
            }
            if (call.name === 'workspace_status') {
              return runHostWorkspaceStatus(root, privacy, maxReadBytes)
            }
            return runHostWorkspaceDiff(root, privacy, args, maxReadBytes)
          }
          const requestedMode = runtime.sandboxMode ?? 'workspace-write'
          if (!SANDBOX_MODES.has(requestedMode)) throw denied('DIRECT_RUNTIME_UNKNOWN_HOST_POLICY')
          const readOnly = pin.planMode === true || spec.readOnly === true || spec.role === 'preplanning' || requestedMode === 'read-only'
          const mode = readOnly ? 'read-only' : requestedMode
          if (readOnly && (call.name === 'write' || call.name === 'edit' || call.name === 'apply_patch')) throw denied('WORKSPACE_READ_ONLY')
          const extraCredentialEnv = [
            config.direct?.apiKeyEnv,
            spec.config?.direct?.apiKeyEnv,
            ...(spec.credentialEnvironment?.() ?? []),
          ].filter(Boolean)
          const policy = buildSubprocessPolicy(scopeConfig, {
            runtime,
            root,
            mode,
            extraCredentialEnv,
            credentialFiles: mergedCredentialFiles,
          })
          let argv, stdinData
          if (call.name === 'write') {
            argv = writeCommand(scopeWorkspace.resolvePublicPath(resolveScopePath(args.filePath), { fileOnly: true }), args.content)
            stdinData = args.content
          } else if (call.name === 'edit') {
            stdinData = JSON.stringify({ oldString: args.oldString, newString: args.newString, replaceAll: Boolean(args.replaceAll) })
            argv = editCommand(scopeWorkspace.resolvePublicPath(resolveScopePath(args.filePath), { fileOnly: true }), stdinData)
          } else if (call.name === 'apply_patch') {
            let ops
            try {
              ops = parseApplyPatch(args.patchText)
            } catch (err) {
              return { content: err.message, isError: true }
            }
            const resolvedOps = ops.map(op => {
              const absPath = scopeWorkspace.resolvePublicPath(resolveScopePath(op.filePath), { fileOnly: true })
              const absMoveTo = op.moveTo
                ? scopeWorkspace.resolvePublicPath(resolveScopePath(op.moveTo), { fileOnly: true })
                : undefined
              return { ...op, absPath, ...(absMoveTo ? { absMoveTo } : {}) }
            })
            stdinData = JSON.stringify(resolvedOps)
            argv = applyPatchCommand(stdinData)
          } else {
            argv = resolveBashCommand(args.command, { platform: policy.platform, env: terminalEnvironment(process.env, policy.excluded, policy.platform) })
            stdinData = undefined
          }
          return run(argv, stdinData, policy, signal, args.timeout ?? 60000, services.sandbox)
        },
        dispose() { controller.abort(denied('SCOPE_CLOSED')) },
      }
    },
  }
}
