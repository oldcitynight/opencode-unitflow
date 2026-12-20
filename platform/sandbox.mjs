// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnSync } from 'node:child_process'
import { pathContains } from './fs.mjs'
import { probeConfinement } from './probe.mjs'
import { terminalEnvironment, windowsCommandLine } from './terminal.mjs'
import {
  MXC_MAX_COMMAND_LINE,
  cleanupVerifiedStagedPayloadFile,
  forgetStagedPayloadIdentity,
  resolveWindowsPowerShell,
  retainPendingStagedPayloadCleanup,
  stageWindowsOuterPayload,
} from './native/windows.mjs'

export const sandboxTiers = Object.freeze({
  linux: ['bwrap-seccomp', 'landlock-seccomp'],
  win32: ['mxc-processcontainer', 'appcontainer-lpac-job', 'restricted-token-acl-job'],
  darwin: ['seatbelt-native', 'sandbox-exec', 'app-sandbox-helper'],
})
const native = name => fileURLToPath(new URL('./native/' + name, import.meta.url))
const py = ['/usr/bin/python3', '-IS', native('linux.py')]
const required = ['privatePaths', 'credentialFiles', 'credentialEnvironment', 'workspaceWrites', 'shell']
const errorText = error => String(error?.message ?? error).slice(0, 640)

const SYSTEM_ANCESTORS = new Set(['/', '/usr', '/bin', '/sbin', '/lib', '/lib64', '/etc', '/dev', '/proc', '/sys', '/run'])
const coveredBy = (roots, target, workspace, platform) => roots.some(root =>
  pathContains(root, target, platform) && !(pathContains(root, workspace, platform) && pathContains(workspace, target, platform)))

function declaredDirs(policy) {
  return [...new Set([...(policy.directories ?? []), ...(policy.declaredDirectories ?? [])])]
}

export function uncoveredAbsentDirectories(policy) {
  if (!policy?.protect) return []
  const platform = policy.platform ?? process.platform
  const directories = policy.directories ?? []
  const workspace = policy.workspace
  const candidates = policy.absentDirectories ?? (policy.declaredDirectories ?? [])
  return [...new Set(candidates)].filter(p => !coveredBy(directories, p, workspace, platform))
}

export function landlockBypassesConfinement(policy) {
  return Boolean(
    policy &&
    policy.mode === 'danger-full-access' &&
    !policy.protect &&
    !(policy.directories?.length) &&
    !(policy.declaredDirectories?.length) &&
    !(policy.absentDirectories?.length) &&
    !(policy.storage?.length) &&
    !(policy.locations?.length) &&
    !(policy.privateFiles?.length),
  )
}

export function buildBwrapArgs(policy, argv) {
  const { workspace, credentialParents = [], locations = [] } = policy
  // Binding the workspace back into masked storage starts a new mount tree.
  // Descendant exclusions in that tree must survive pruning of the outer tree.
  const directories = []
  for (const root of [...new Set(policy.directories)].sort((a, b) => a.length - b.length)) {
    if (!directories.some(parent => pathContains(parent, root) &&
        pathContains(workspace, parent) === pathContains(workspace, root))) directories.push(root)
  }
  const allPrivateDirs = []
  for (const root of [...new Set([...directories, ...(policy.declaredDirectories ?? []), ...(policy.absentDirectories ?? [])])]
    .sort((a, b) => a.length - b.length)) {
    if (!allPrivateDirs.some(parent => pathContains(parent, root, 'linux') &&
        pathContains(workspace, parent, 'linux') === pathContains(workspace, root, 'linux'))) allPrivateDirs.push(root)
  }
  const covered = target => coveredBy(directories, target, workspace, 'linux')
  const allCovered = target => coveredBy(allPrivateDirs, target, workspace, 'linux')
  if (credentialParents.some(p => !covered(p) && pathContains(p, workspace) && !(policy.mode === 'read-only' && p === workspace)))
    throw Error('Credential parent contains workspace; cannot snapshot it')
  const uncoveredAbsent = uncoveredAbsentDirectories({ ...policy, platform: 'linux', directories })
  const snapshotParentSet = new Set()
  const rejectAbsent = (absent, detail) => {
    throw Object.assign(Error('Bubblewrap cannot protect absent declared private directory ' + absent + (detail ? ' (' + detail + ')' : '')), {
      code: 'DIRECT_PRIVATE_PATH_ABSENT_ROOT_UNPROTECTABLE',
    })
  }
  for (const absent of uncoveredAbsent) {
    if (policy.mode === 'danger-full-access') rejectAbsent(absent, 'danger-full-access root is writable')
    if (pathContains(absent, workspace, 'linux')) rejectAbsent(absent, 'overlaps workspace')
    if (policy.mode === 'workspace-write') {
      if (pathContains(workspace, absent, 'linux')) rejectAbsent(absent, 'inside writable workspace')
      // workspace-write mounts a private --tmpfs /tmp before binding workspace,
      // hiding any absent host path under /tmp outside workspace.
      if (pathContains('/tmp', absent, 'linux')) continue
    }
    let ancestor = path.posix.dirname(absent)
    let st = fs.lstatSync(ancestor, { throwIfNoEntry: false })
    while (!st) {
      const next = path.posix.dirname(ancestor)
      if (next === ancestor) break
      ancestor = next
      st = fs.lstatSync(ancestor, { throwIfNoEntry: false })
    }
    if (!st || st.isSymbolicLink() || !st.isDirectory()) rejectAbsent(absent, 'ancestor unavailable or symlink')
    const realAncestor = fs.realpathSync(ancestor)
    if (SYSTEM_ANCESTORS.has(realAncestor)) rejectAbsent(absent, 'ancestor is a system root')
    if (policy.mode === 'workspace-write' && pathContains(workspace, realAncestor, 'linux')) {
      rejectAbsent(absent, 'inside writable workspace')
    }
    snapshotParentSet.add(realAncestor)
  }
  const snapshotParents = [...snapshotParentSet].sort((a, b) => a.length - b.length)
  const maskFile = policy.maskFile ?? policy.ensureMask?.()
  const args = [policy.mode === 'danger-full-access' ? '--bind' : '--ro-bind', '/', '/',
    '--dev', '/dev', '--unshare-pid', '--proc', '/proc', '--die-with-parent', '--new-session']
  if (policy.mode === 'workspace-write') {
    if (typeof policy.scratchDir === 'string' && policy.scratchDir) {
      const realScratch = fs.realpathSync(policy.scratchDir)
      if (pathContains(workspace, realScratch, 'linux') || pathContains(realScratch, workspace, 'linux')) {
        throw Object.assign(Error('DIRECT_SCRATCH_OVERLAPS_WORKSPACE'), { code: 'DIRECT_SCRATCH_OVERLAPS_WORKSPACE' })
      }
      if (!directories.includes('/tmp')) args.push('--bind', realScratch, '/tmp')
    } else if (!directories.includes('/tmp')) {
      args.push('--tmpfs', '/tmp')
    }
    args.push('--setenv', 'TMPDIR', '/tmp')
  }
  for (const key of policy.excluded ?? []) args.push('--unsetenv', key)
  for (const root of directories.filter(p => pathContains(p, workspace))) args.push('--tmpfs', root)
  const privateFiles = policy.privateFiles ?? []
  const snapshotCovered = new Set()
  const snapshotMaskedFiles = new Set()
  const emittedSnapshots = new Set()
  const snapshotTmpfsRoots = []
  const bindFlagFor = target => {
    if (policy.mode === 'danger-full-access') return '--bind'
    if (policy.mode === 'workspace-write' && pathContains(workspace, target, 'linux')) return '--bind'
    return '--ro-bind'
  }
  const hasDescendantPrivate = source => {
    const containsWs = pathContains(source, workspace, 'linux')
    const underSource = p => p !== source && pathContains(source, p, 'linux') &&
      !(containsWs && pathContains(workspace, p, 'linux'))
    if (snapshotParentSet.has(source)) return true
    if (credentialParents.some(p => p === source || underSource(p))) return true
    if (allPrivateDirs.some(underSource)) return true
    if (uncoveredAbsent.some(p => pathContains(source, p, 'linux') && !(containsWs && pathContains(workspace, p, 'linux')))) return true
    if (locations.some(underSource)) return true
    if (privateFiles.some(underSource)) return true
    return false
  }
  const emitSnapshot = (parent, { skipExactWorkspace = false, mountTmpfs = true, depth = 0, budget = { count: 0 }, isCredential = false } = {}) => {
    if (emittedSnapshots.has(parent)) return
    if (depth > 64) {
      throw Object.assign(Error('Directory nesting is too deep to snapshot: ' + parent), {
        code: 'DIRECT_PRIVATE_PATH_ABSENT_ROOT_UNPROTECTABLE',
      })
    }
    emittedSnapshots.add(parent)
    if (mountTmpfs) {
      args.push('--tmpfs', parent)
      snapshotTmpfsRoots.push(parent)
    } else {
      args.push('--dir', parent)
    }
    const entries = fs.readdirSync(parent, { withFileTypes: true })
    budget.count += entries.length
    if (budget.count > 4096) {
      if (isCredential) throw Error('Credential directory is too large to mask')
      throw Object.assign(Error('Directory is too large to snapshot absent private root: ' + parent), {
        code: 'DIRECT_PRIVATE_PATH_ABSENT_ROOT_UNPROTECTABLE',
      })
    }
    for (const entry of entries) {
      const source = path.join(parent, entry.name)
      if (skipExactWorkspace && source === workspace) continue
      if (locations.some(p => source === p || source.startsWith(p + '.'))) continue
      if (allCovered(source)) {
        snapshotCovered.add(source)
        continue
      }
      // Symlinks can expose an alias of a masked tree or future private path. Never re-bind or traverse one.
      if (!(entry.isDirectory() || entry.isFile())) continue
      if (entry.isFile() && privateFiles.includes(source)) {
        args.push('--ro-bind', maskFile, source)
        snapshotMaskedFiles.add(source)
        continue
      }
      if (entry.isDirectory() && hasDescendantPrivate(source)) {
        // Recurse into non-private directories containing nested private paths
        // so public siblings stay accessible while nested private paths stay masked/excluded.
        emitSnapshot(source, { skipExactWorkspace, mountTmpfs: false, depth: depth + 1, budget, isCredential })
        continue
      }
      const flag = bindFlagFor(source)
      args.push(flag, source, source)
    }
    for (const file of locations.filter(p => path.dirname(p) === parent)) {
      args.push('--ro-bind', maskFile, file)
      snapshotMaskedFiles.add(file)
    }
  }
  for (const parent of snapshotParents.filter(p => p !== workspace && pathContains(p, workspace, 'linux'))) {
    emitSnapshot(parent, { skipExactWorkspace: true })
  }
  if (policy.mode === 'read-only' && (snapshotParentSet.has(workspace) || credentialParents.includes(workspace))) {
    emitSnapshot(workspace, { isCredential: credentialParents.includes(workspace) && !snapshotParentSet.has(workspace) })
  } else {
    args.push(policy.mode === 'read-only' ? '--ro-bind' : '--bind', workspace, workspace)
  }
  for (const parent of snapshotParents.filter(p => !pathContains(p, workspace, 'linux'))) {
    emitSnapshot(parent)
  }
  const isCoveredBySnapshot = target =>
    snapshotCovered.has(target) ||
    snapshotTmpfsRoots.some(parent =>
      pathContains(parent, target, 'linux') &&
      parent !== target &&
      !(pathContains(parent, workspace, 'linux') && pathContains(workspace, target, 'linux') && !emittedSnapshots.has(workspace)),
    )
  const newlyPresentDirs = []
  for (const root of allPrivateDirs) {
    if (directories.includes(root)) continue
    if (pathContains(root, workspace, 'linux')) continue
    if (isCoveredBySnapshot(root)) continue
    if (policy.mode === 'workspace-write' && !directories.includes('/tmp') &&
        pathContains('/tmp', root, 'linux') && !pathContains(workspace, root, 'linux')) continue
    const st = fs.lstatSync(root, { throwIfNoEntry: false })
    if (!st) continue
    if (st.isDirectory()) newlyPresentDirs.push(root)
    else {
      throw Object.assign(Error('Declared private directory is not a directory: ' + root), {
        code: 'DIRECT_PRIVATE_PATH_INVALID_ROOT',
      })
    }
  }
  const willBeCredentialSnapshotted = root =>
    credentialParents.some(p => !covered(p) && !emittedSnapshots.has(p) && pathContains(p, root, 'linux'))
  for (const root of [...directories, ...newlyPresentDirs].filter(p =>
      !pathContains(p, workspace) && !snapshotCovered.has(p) && !willBeCredentialSnapshotted(p))) {
    args.push('--tmpfs', root)
  }
  for (const parent of credentialParents.filter(p => !covered(p) && !emittedSnapshots.has(p))) {
    const before = snapshotTmpfsRoots.length
    emitSnapshot(parent, { mountTmpfs: true, isCredential: true })
    if (snapshotTmpfsRoots.length > before) {
      const root = snapshotTmpfsRoots.pop()
      args.push('--remount-ro', root)
    }
  }
  for (const file of privateFiles) {
    if (!allCovered(file) && !snapshotMaskedFiles.has(file) && !emittedSnapshots.has(path.dirname(file)) &&
        !(credentialParents.includes(path.dirname(file)) && locations.includes(file)))
      args.push('--ro-bind', maskFile, file)
  }
  for (const root of [...directories, ...newlyPresentDirs]) {
    if (!snapshotCovered.has(root) && !credentialParents.some(p => !covered(p) && pathContains(p, root))) args.push('--remount-ro', root)
  }
  for (const parent of snapshotTmpfsRoots) args.push('--remount-ro', parent)
  return [...args, '--', ...argv]
}

function denyRoots(policy) {
  // A storage ancestor of the workspace requires an explicit workspace carve-out.
  // Allowlist backends grant only the workspace and system runtime by default.
  const api = policy.platform === 'win32' ? path.win32 : path.posix
  const files = new Set(policy.privateFiles ?? [])
  const parents = (policy.locations ?? []).filter(p => !files.has(p)).map(p => api.dirname(p))
  return [...new Set([...declaredDirs(policy).filter(p => !pathContains(p, policy.workspace, policy.platform)),
    ...files, ...parents])]
}

export function seatbeltProfile(policy) {
  const q = value => {
    if (/[\x00-\x1f]/.test(value)) throw Error('Invalid Seatbelt path')
    return JSON.stringify(value)
  }
  const subtree = p => '(subpath ' + q(p) + ')'
  const allDirs = [...new Set([...declaredDirs(policy), ...(policy.declaredTargets ?? [])])]
  const forms = ['(version 1)', '(deny default)', '(allow process-exec process-fork sysctl-read file-read*)',
    '(allow file-map-executable)', '(allow signal (target self))', '(allow process-info* (target self))',
    '(allow file-write* (literal "/dev/null"))']
  if (policy.mode === 'danger-full-access') forms.push('(allow file-write*)')
  for (const root of allDirs.filter(p => pathContains(p, policy.workspace, 'darwin')))
    forms.push('(deny file-read* file-write* ' + subtree(root) + ')')
  forms.push('(allow file-read* ' + subtree(policy.workspace) + ')')
  if (policy.mode !== 'read-only') {
    forms.push('(allow file-write* ' + subtree(policy.workspace) + ')')
    if (policy.tempDirectory) forms.push('(allow file-write* ' + subtree(policy.tempDirectory) + ')')
  }
  const ancestors = new Set()
  const denies = [...new Set([...denyRoots({ ...policy, platform: 'darwin' }),
    ...allDirs.filter(p => !pathContains(p, policy.workspace, 'darwin'))])]
  for (const root of denies) {
    forms.push('(deny file-read* file-write* ' + subtree(root) + ')')
    let ancestor = path.posix.dirname(root)
    while (policy.mode === 'danger-full-access'
      ? ancestor && ancestor !== '/' && !pathContains(ancestor, policy.workspace, 'darwin')
      : pathContains(policy.workspace, ancestor, 'darwin') && !pathContains(ancestor, policy.workspace, 'darwin')) {
      ancestors.add(ancestor)
      ancestor = path.posix.dirname(ancestor)
    }
  }
  for (const ancestor of ancestors) forms.push('(deny file-write-unlink (literal ' + q(ancestor) + '))')
  return forms.join('\n')
}

export function windowsLaunchSpec(tier, policy) {
  const allDirs = declaredDirs(policy)
  if (allDirs.some(p => pathContains(p, policy.workspace, 'win32')))
    throw Error('Windows grant overlaps an excluded storage ancestor')
  const absent = uncoveredAbsentDirectories({ ...policy, platform: 'win32' })
  if (tier !== 'mxc-processcontainer' && absent.length) {
    throw Object.assign(Error('Windows ACL sandbox cannot protect absent declared private directories: ' + absent.join(', ')), {
      code: 'DIRECT_PRIVATE_PATH_ABSENT_ROOT_UNPROTECTABLE',
    })
  }
  return { version: 1, tier, mode: policy.mode, workspace: policy.workspace,
    readOnly: policy.mode === 'read-only', privateRoots: denyRoots({ ...policy, platform: 'win32' }),
    absentDirectories: absent, stateDirectory: policy.probeRoot,
    requireStdin: Boolean(policy.requireStdin || policy.requiresStdin), readPaths: policy.readPaths ?? [],
    credentialFiles: [...new Set([...(policy.locations ?? []), ...(policy.privateFiles ?? [])])], credentialEnvironment: [...(policy.excluded ?? [])],
    ...(tier !== 'mxc-processcontainer' && { jobLimit: 'JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE',
      token: tier === 'appcontainer-lpac-job' ? 'LPAC' : 'restricted', privateAccess: 'deny-ace' }) }
}

const stagedPayloadObservers = []

export function observeStagedPayloads(onStaged, fn) {
  if (typeof onStaged !== 'function') return fn()
  stagedPayloadObservers.push(onStaged)
  try {
    return fn()
  } finally {
    stagedPayloadObservers.pop()
  }
}

function notifyStagedPayload(callbacks, file, snapshot) {
  const seen = new Set()
  for (const cb of callbacks) {
    if (typeof cb === 'function' && !seen.has(cb)) {
      seen.add(cb)
      cb(file, snapshot)
    }
  }
}

export function sandboxLaunch(tier, policy, argv, options = undefined) {
  const onStagedPayload = typeof options?.onStagedPayload === 'function'
    ? options.onStagedPayload
    : (typeof options?.onStaged === 'function'
      ? options.onStaged
      : (typeof options?.onStagedOuterPayload === 'function' ? options.onStagedOuterPayload : undefined))
  const handleStaged = (file, snapshot) => {
    notifyStagedPayload([onStagedPayload, stagedPayloadObservers.at(-1)], file, snapshot)
  }
  if (tier === 'bwrap-seccomp') {
    const args = buildBwrapArgs(policy, argv)
    if (['x64', 'arm64'].includes(process.arch)) {
      // Pass the packaged cBPF file by inherited fd. The shell program is
      // constant; no workspace path or payload argument becomes shell source.
      return ['/bin/sh', '-c', 'exec 3<"$1" || exit 125; shift; exec /usr/bin/bwrap --seccomp 3 "$@"',
        'unitflow-bwrap', native('bwrap-' + process.arch + '.bpf'), ...args]
    }
    return [...py, 'bwrap', ...args]
  }
  if (tier === 'landlock-seccomp') {
    const absent = uncoveredAbsentDirectories({ ...policy, platform: 'linux' })
    if (absent.some(root => pathContains(policy.workspace, root, 'linux') || pathContains(root, policy.workspace, 'linux'))) {
      throw Object.assign(Error('Landlock cannot protect absent declared private directory overlapping workspace: ' + absent.join(', ')), {
        code: 'DIRECT_PRIVATE_PATH_ABSENT_ROOT_UNPROTECTABLE',
      })
    }
    return [...py, 'landlock',
      JSON.stringify({ workspace: policy.workspace, denied: denyRoots({ ...policy, platform: 'linux' }),
        storage: policy.directories, absentDirectories: absent, mode: policy.mode,
        protect: policy.protect, excluded: policy.excluded, readPaths: policy.readPaths }), ...argv]
  }
  if ((tier === 'sandbox-exec' || tier === 'seatbelt-native') && policy.excluded?.length) {
    argv = ['/usr/bin/env', ...policy.excluded.flatMap(key => ['-u', key]), '--', ...argv]
  }
  if (tier === 'sandbox-exec') return ['/usr/bin/sandbox-exec', '-p', seatbeltProfile(policy), ...argv]
  if (tier === 'seatbelt-native') return [process.execPath, native('seatbelt.mjs'), seatbeltProfile(policy), ...argv]
  if (tier === 'mxc-processcontainer') {
    const spec = windowsLaunchSpec(tier, policy)
    if (!Array.isArray(argv) || !argv.length) {
      throw Error('ProcessContainer requires a non-empty command vector')
    }
    const innerCommand = windowsCommandLine(argv)
    if (innerCommand.length > MXC_MAX_COMMAND_LINE) {
      throw Object.assign(
        Error(`MXC_COMMAND_TOO_LONG: child command (${innerCommand.length} UTF-16 code units) exceeds Windows CreateProcessW 32,766-character text limit (32,767 including terminating NUL)`),
        { code: 'MXC_COMMAND_TOO_LONG' },
      )
    }
    if (spec.stateDirectory) {
      return [process.execPath, native('mxc.mjs'), '--payload-file', stageWindowsOuterPayload(spec, argv, { onStaged: handleStaged })]
    }
    const inline = [process.execPath, native('mxc.mjs'), JSON.stringify(spec), ...argv]
    if (windowsCommandLine(inline).length > 2048) {
      throw Error('Windows ProcessContainer requires private storage outside the workspace for large command payloads')
    }
    return inline
  }
  if (policy.platform === 'win32') {
    const spec = windowsLaunchSpec(tier, policy)
    if (spec.stateDirectory) {
      return [process.execPath, native('windows.mjs'), '--payload-file', stageWindowsOuterPayload(spec, argv, { onStaged: handleStaged })]
    }
    const inline = [process.execPath, native('windows.mjs'), JSON.stringify(spec), ...argv]
    if (windowsCommandLine(inline).length > 2048) {
      throw Error('Windows ACL recovery requires private storage outside the workspace')
    }
    return inline
  }
  if (tier !== 'app-sandbox-helper') throw Error('Unknown sandbox tier')
  const spec = { version: 1, workspace: policy.workspace, mode: policy.mode,
    privateRoots: denyRoots({ ...policy, platform: 'darwin' }),
    readPaths: policy.readPaths ?? [],
    locations: policy.locations ?? [],
    privateFiles: policy.privateFiles ?? [],
    stateDirectory: policy.probeRoot, excluded: policy.excluded }
  return [process.execPath, native('app-sandbox.mjs'), JSON.stringify(spec), ...argv]
}

function cleanupOuterStagedPayload(file, snapshot) {
  const outcome = cleanupVerifiedStagedPayloadFile(file, snapshot, { kind: 'outer' })
  if (outcome === 'retry') {
    retainPendingStagedPayloadCleanup(file, snapshot, 'outer')
  } else if (snapshot) {
    forgetStagedPayloadIdentity(file)
  }
  return outcome
}

function drainStagedPayloads(stagedPayloads) {
  for (const [file, snapshot] of [...stagedPayloads]) {
    const outcome = cleanupOuterStagedPayload(file, snapshot)
    // Keep entries that hit transient errors (e.g. EBUSY) so a subsequent
    // close() retries instead of forgetting an unconsumed staged file.
    // On 'retry', cleanupOuterStagedPayload also retains { file, identity, kind: 'outer' }
    // in windows.mjs's shared pendingCleanupPayloads + exit hook so discarding
    // the backend never loses the retry entry.
    if (outcome !== 'retry') {
      stagedPayloads.delete(file)
    }
  }
}
function probeArgv(platform, windowsProbeRuntime) {
  if (platform !== 'win32') return ['/usr/bin/true']
  if (windowsProbeRuntime === 'node') return [process.execPath, '-e', 'process.exit(0)']
  return [
    resolveWindowsPowerShell(process.env),
    '-NoLogo', '-NonInteractive', '-NoProfile', '-EncodedCommand',
    Buffer.from('exit 0', 'utf16le').toString('base64'),
  ]
}
function verifyLaunch(argv, policy, staged = null) {
  let exitedZero = false
  try {
    const result = spawnSync(argv[0], argv.slice(1), { timeout: policy.platform === 'win32' ? 30000 : 5000, maxBuffer: 16384, encoding: 'utf8',
      windowsHide: true, cwd: policy.workspace, env: terminalEnvironment(process.env, [...policy.excluded]) })
    if (result.status !== 0) throw Error(result.error?.message || result.stderr?.trim() || 'probe exit ' + result.status)
    exitedZero = true
  } finally {
    // NEVER unlink by pathname when creation-time snapshot is null; skip
    // cleanup entirely if the helper started and exited 0 cleanly.
    if (!exitedZero && staged?.file && staged?.snapshot) {
      cleanupOuterStagedPayload(staged.file, staged.snapshot)
    } else if (exitedZero && staged?.file && staged?.snapshot) {
      forgetStagedPayloadIdentity(staged.file)
    }
  }
}

// Only reuse a provider whose policy
// produces an argv prefix that leaves the original vector intact.
async function hostBackend(host, policy) {
  if (!host?.confine) throw Error('Host sandbox service unavailable')
  const cache = new Map(), pending = new Map(), cleanups = new Set()
  let closed = false
  const signature = active => JSON.stringify([active.platform, active.mode, active.protect, active.workspace,
    active.directories, active.declaredDirectories ?? [], active.absentDirectories ?? [],
    active.locations, active.privateFiles, active.readPaths, active.windowsProbeRuntime ?? null, active.excluded])
  async function inspect(active, key) {
    let prefix
    await probeConfinement(active, async (challenge, argv) => {
      const value = await host.confine([...argv], { mode: challenge.mode, workspaceRoot: challenge.workspace,
        privateRoots: [...new Set([...(challenge.declaredDirectories ?? []), ...challenge.directories])],
        requireStdin: true, readPaths: challenge.readPaths,
        credentialFiles: [...new Set([...challenge.locations, ...challenge.privateFiles])],
        credentialEnvironment: challenge.excluded })
      if (value?.enforcement !== 'full') throw Error('Host enforcement: ' + (value?.enforcement ?? 'unknown'))
      if (active.protect && !required.every(name => value.capabilities?.[name] === true))
        throw Error('Host does not attest to all private path and credential controls')
      if (!Array.isArray(value.argv) || value.argv.length <= argv.length ||
          !argv.every((arg, i) => arg === value.argv.at(i - argv.length))) throw Error('Host wrapper is not reusable for subprocess argv')
      prefix = value.argv.slice(0, -argv.length)
      return [...prefix, ...argv]
    }, { challengeEnvironment: true, retain(release) {
      if (closed) { release(); throw Error('Host sandbox closed') }
      cleanups.add(release)
    } })
    cache.set(key, prefix)
  }
  function prepare(active) {
    const key = signature(active)
    if (closed) throw Error('Host sandbox closed')
    if (cache.has(key)) return
    if (!pending.has(key)) pending.set(key, inspect(active, key).finally(() => pending.delete(key)))
    return pending.get(key)
  }
  await prepare(policy)
  return { tier: 'host', enforcement: 'full', enforcementFor: () => 'full', prepare, close() {
    closed = true
    cache.clear()
    for (const release of cleanups) release()
    cleanups.clear()
  }, wrap(argv, active) {
    const prefix = cache.get(signature(active))
    if (!prefix || closed) throw Error('Host sandbox policy has not been probed for this launch')
    return [...prefix, ...argv]
  } }
}

export function detectLandlockAbi() {
  if (process.platform !== 'linux') return null
  const result = spawnSync(py[0], [...py.slice(1), '--landlock-abi'], { encoding: 'utf8', timeout: 5000 })
  if (result.status !== 0) return null
  const abi = Number.parseInt(result.stdout.trim(), 10)
  return Number.isSafeInteger(abi) && abi >= 1 ? abi : null
}

const verifiedTierCache = new Map()

function defaultProbeCacheKey(policy) {
  if (!policy || typeof policy !== 'object') return null
  const bwrapStat = policy.platform === 'linux' ? fs.lstatSync('/usr/bin/bwrap', { throwIfNoEntry: false }) : null
  const bwrapSig = bwrapStat ? `${bwrapStat.dev}:${bwrapStat.ino}:${bwrapStat.size}:${bwrapStat.mtimeMs}` : 'none'
  return JSON.stringify([
    policy.platform,
    policy.mode,
    Boolean(policy.protect),
    Boolean(policy.scratchDir),
    policy.probeRoot ?? '',
    bwrapSig,
  ])
}

export async function resolveSandbox(policy, options = {}) {
  const useDefaultProbe = options.probe === undefined && !options.host && options.inspect === undefined && options.skipCache !== true
  const { host, inspect = hostBackend, landlockAbi, probe = (tier, p) => {
  let verifyStaged = null
  const verifyVector = sandboxLaunch(tier, p, probeArgv(p.platform, p.windowsProbeRuntime), {
    onStagedPayload(file, snapshot) {
      if (snapshot) verifyStaged = { file, snapshot }
    },
  })
  verifyLaunch(verifyVector, p, verifyStaged)
  const stagedPayloads = new Map()
  return Promise.resolve(probeConfinement(p, (challenge, argv) => {
    return sandboxLaunch(tier, challenge, argv, {
      onStagedPayload(file, snapshot) {
        if (snapshot) stagedPayloads.set(file, snapshot)
      },
    })
  }, {
    challengeEnvironment: true,
    controlInWorkspace: tier === 'app-sandbox-helper',
  })).finally(() => {
    drainStagedPayloads(stagedPayloads)
  })
} } = options
  const cacheKey = useDefaultProbe ? defaultProbeCacheKey(policy) : null
  if (cacheKey && verifiedTierCache.has(cacheKey)) {
    const cached = verifiedTierCache.get(cacheKey)
    const { tier, detectedAbi } = cached
    const enforcementFor = active => {
      if (tier === 'landlock-seccomp') {
        if (landlockBypassesConfinement(active)) return 'none'
        return Number.isSafeInteger(detectedAbi) && detectedAbi >= 6 ? 'full' : 'partial'
      }
      return 'full'
    }
    const stagedPayloads = new Map()
    return {
      tier,
      enforcement: enforcementFor(policy),
      enforcementFor,
      ...(detectedAbi !== undefined ? { landlockAbi: detectedAbi } : {}),
      probes: [],
      wrap(argv, active, wrapOptions = undefined) {
        const externalOnStaged = typeof wrapOptions?.onStaged === 'function'
          ? wrapOptions.onStaged
          : (typeof wrapOptions?.onStagedOuterPayload === 'function'
            ? wrapOptions.onStagedOuterPayload
            : (typeof wrapOptions?.onStagedPayload === 'function' ? wrapOptions.onStagedPayload : undefined))
        return sandboxLaunch(tier, active, argv, {
          onStagedPayload(file, snapshot) {
            if (snapshot) stagedPayloads.set(file, snapshot)
            if (externalOnStaged && externalOnStaged !== stagedPayloadObservers.at(-1)) {
              externalOnStaged(file, snapshot)
            }
          },
        })
      },
      close() {
        drainStagedPayloads(stagedPayloads)
      },
    }
  }
  const probes = []
  try { return await inspect(host, policy) } catch (error) { probes.push({ tier: 'host', reason: errorText(error) }) }
  for (const tier of sandboxTiers[policy.platform] ?? []) {
    try {
      const probeResult = await probe(tier, policy)
      let detectedAbi
      if (tier === 'landlock-seccomp') {
        detectedAbi = typeof landlockAbi === 'function' ? landlockAbi()
          : landlockAbi !== undefined ? landlockAbi
          : probeResult?.abi !== undefined ? probeResult.abi
          : detectLandlockAbi()
      }
      if (cacheKey && (tier === 'bwrap-seccomp' || tier === 'landlock-seccomp')) {
        verifiedTierCache.set(cacheKey, { tier, detectedAbi })
      }
      const enforcementFor = active => {
        if (tier === 'landlock-seccomp') {
          if (landlockBypassesConfinement(active)) return 'none'
          // Landlock signal and abstract-UNIX-socket scoping arrived in ABI 6.
          return Number.isSafeInteger(detectedAbi) && detectedAbi >= 6 ? 'full' : 'partial'
        }
        return 'full'
      }
      const enforcement = enforcementFor(policy)
      const stagedPayloads = new Map()
      return {
        tier,
        enforcement,
        enforcementFor,
        ...(detectedAbi !== undefined ? { landlockAbi: detectedAbi } : {}),
        probes,
        wrap(argv, active, wrapOptions = undefined) {
          const externalOnStaged = typeof wrapOptions?.onStaged === 'function'
            ? wrapOptions.onStaged
            : (typeof wrapOptions?.onStagedOuterPayload === 'function'
              ? wrapOptions.onStagedOuterPayload
              : (typeof wrapOptions?.onStagedPayload === 'function' ? wrapOptions.onStagedPayload : undefined))
          return sandboxLaunch(tier, active, argv, {
            onStagedPayload(file, snapshot) {
              if (snapshot) stagedPayloads.set(file, snapshot)
              if (externalOnStaged && externalOnStaged !== stagedPayloadObservers.at(-1)) {
                externalOnStaged(file, snapshot)
              }
            },
          })
        },
        close() {
          drainStagedPayloads(stagedPayloads)
        },
      }
    } catch (error) { probes.push({ tier, reason: errorText(error) }) }
  }
  if (policy.mode === 'danger-full-access' && !policy.protect) return { tier: 'unconfined', enforcement: 'none', enforcementFor: () => 'none', probes, wrap(argv, active) {
    if (active.mode !== 'danger-full-access' || active.protect) throw Object.assign(Error('Sandbox policy tightened'), {
      code: 'DIRECT_SANDBOX_UNAVAILABLE', probes })
    return argv
  } }
  throw Object.assign(Error('No usable sandbox: ' + probes.map(p => p.tier + ': ' + p.reason).join(' | ')), {
    code: 'DIRECT_SANDBOX_UNAVAILABLE', platform: policy.platform, probes })
}
