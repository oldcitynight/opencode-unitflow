// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import path from 'node:path'
import { createHash, randomUUID, timingSafeEqual } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { terminalEnvironment, windowsCommandLine } from '../terminal.mjs'
import { assertDirectoryChain, assertNoReparse, openNoFollow, pathContains } from '../fs.mjs'
import { spawnProcess } from '../process.mjs'

export function validateWorkspaceLinks(workspace, denied) {
  const links = new Map()
  const pending = [workspace]
  while (pending.length) {
    const target = pending.pop()
    const stat = fs.lstatSync(target, { bigint: true })
    if (stat.isSymbolicLink()) {
      const real = fs.realpathSync(target)
      if (!pathContains(workspace, real) || denied.some(root => pathContains(root, real)))
        throw Error('Workspace link resolves outside the workspace or into a private path')
      continue // The normal directory walk visits the target without following cycles.
    }
    assertNoReparse(target)
    if (stat.isDirectory()) {
      for (const name of fs.readdirSync(target)) pending.push(path.join(target, name))
    } else if (!stat.isFile()) throw Error('Workspace contains a non-regular file')
    else if (stat.nlink > 1n) {
      const id = stat.dev + ':' + stat.ino
      const isPrivate = denied.some(root => pathContains(root, target))
      const record = links.get(id) ?? { count: 0n, total: stat.nlink, private: isPrivate }
      if (record.private !== isPrivate) throw Error('Workspace hardlink crosses a private path')
      record.count++
      links.set(id, record)
    }
  }
  for (const { count, total } of links.values()) {
    if (count !== total) throw Error('Workspace hardlink has an alias outside the workspace')
  }
}

export const LAUNCHER_PAYLOAD_MAGIC = Buffer.from('UFWL1BIN', 'ascii')
// Win32 CreateProcessW's 32,767 UTF-16 character limit includes the
// terminating NUL ('\0'), so the maximum admissible command text is 32,766.
export const WINDOWS_MAX_COMMAND_LINE = 32766
export const MXC_MAX_COMMAND_LINE = WINDOWS_MAX_COMMAND_LINE
// Matches WindowsLauncher.cs's 16 MiB staged payload cap; enforced BEFORE
// opening or writing any cache file on disk (DSH R9 #18).
export const MAX_STAGED_PAYLOAD_BYTES = 16 * 1024 * 1024

export function encodeLauncherPayloadBuffer({ policy, program, commandLine, cwd }) {
  const parts = [LAUNCHER_PAYLOAD_MAGIC]
  const writeInt = value => { const b = Buffer.allocUnsafe(4); b.writeInt32LE(value, 0); parts.push(b) }
  const writeUtf8 = value => { const raw = Buffer.from(String(value), 'utf8'); writeInt(raw.length); parts.push(raw) }
  const writeArray = values => { writeInt(values.length); for (const item of values) writeUtf8(item) }
  writeInt(1)
  writeUtf8(policy.tier)
  writeUtf8(policy.workspace)
  parts.push(Buffer.from([policy.readOnly ? 1 : 0]))
  writeArray(policy.privateRoots ?? [])
  writeUtf8(program)
  writeUtf8(commandLine)
  writeUtf8(cwd)
  writeUtf8(policy.stateDirectory)
  writeArray(policy.readPaths ?? [])
  return Buffer.concat(parts)
}

export function encodeLauncherPayload(spec) {
  return encodeLauncherPayloadBuffer(spec).toString('base64')
}

export function findDotNetCompiler(systemRoot, exists = file => Boolean(fs.statSync(file, { throwIfNoEntry: false })?.isFile())) {
  if (!systemRoot) return null
  const api = systemRoot.startsWith('/') ? path.posix : path.win32
  for (const dir of ['Framework64', 'Framework']) {
    const candidate = api.join(systemRoot, 'Microsoft.NET', dir, 'v4.0.30319', 'csc.exe')
    if (exists(candidate)) return candidate
  }
  return null
}

function ensureLauncherCache(stateDirectory) {
  const cache = path.join(stateDirectory, '.unitflow-launcher-cache')
  fs.mkdirSync(cache, { recursive: true })
  assertDirectoryChain(cache)
  assertNoReparse(cache)
  return cache
}

function assertStagedPayloadSize(rawBytes) {
  if (!Buffer.isBuffer(rawBytes) || rawBytes.length > MAX_STAGED_PAYLOAD_BYTES) {
    throw Object.assign(
      Error(`Staged Windows launcher payload (${rawBytes?.length ?? 0} bytes) exceeds maximum allowed size of ${MAX_STAGED_PAYLOAD_BYTES} bytes`),
      { code: 'STAGED_PAYLOAD_TOO_LARGE' },
    )
  }
}

export function writeLauncherPayloadFile({ stateDirectory, content, extension = 'bin', onSnapshot }) {
  if (extension !== 'bin' && extension !== 'json') throw Error('Invalid launcher payload extension')
  const rawBytes = Buffer.isBuffer(content) ? content : Buffer.from(String(content), 'utf8')
  assertStagedPayloadSize(rawBytes)
  retryPendingStagedPayloadCleanups({ maxRetries: 0, retryDelayMs: 0 })
  const cache = ensureLauncherCache(stateDirectory)
  const file = path.join(cache, 'payload-' + randomUUID() + '.' + extension)
  const snapshot = writeExclusiveStagedPayloadFile(file, rawBytes, 'inner')
  if (!isValidStagedSnapshot(snapshot)) {
    throw Object.assign(Error('Staged Windows launcher payload failed identity verification'), { code: 'EIO' })
  }
  onSnapshot?.(snapshot)
  return file
}

const OUTER_PAYLOAD_MARKER = 'v1'
const STRICT_UUID_PATTERN = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
const STRICT_UUID_EXACT = new RegExp('^' + STRICT_UUID_PATTERN + '$')
const OUTER_PAYLOAD_BASENAME = /^outer-payload-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.json$/
const INNER_PAYLOAD_BASENAME = /^payload-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.(?:bin|json)$/
const CANCEL_SIGNAL_BASENAME = new RegExp('^cancel-' + STRICT_UUID_PATTERN + '\\.sig$')
const CANCEL_NONCE_HEX = /^[0-9a-f]{64}$/
const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/
const DEFAULT_CLEANUP_MAX_RETRIES = 3
const DEFAULT_CLEANUP_RETRY_DELAY_MS = 10

const stagedPayloadIdentities = new Map()
const pendingCleanupPayloads = new Map()
let exitCleanupHookRegistered = false

function sleepSync(ms) {
  if (!(ms > 0)) return
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
}

function ensureExitCleanupHook() {
  if (exitCleanupHookRegistered) return
  exitCleanupHookRegistered = true
  process.once('exit', () => {
    try {
      retryPendingStagedPayloadCleanups({ maxRetries: 1, retryDelayMs: 0 })
    } catch {}
  })
}

function rememberStagedPayloadIdentity(payloadFile, identity, kind) {
  if (!payloadFile || !isValidStagedSnapshot(identity)) return
  stagedPayloadIdentities.set(payloadFile, { identity, kind })
}

export function getStagedPayloadIdentity(payloadFile) {
  return stagedPayloadIdentities.get(payloadFile)?.identity ?? null
}

export function forgetStagedPayloadIdentity(payloadFile) {
  stagedPayloadIdentities.delete(payloadFile)
}

export function getPendingStagedPayloadCleanups() {
  return [...pendingCleanupPayloads.entries()].map(([file, entry]) => ({
    file,
    identity: entry.identity,
    kind: entry.kind,
  }))
}

export function retainPendingStagedPayloadCleanup(file, identity, kind = 'outer') {
  if (typeof file !== 'string' || !file) return false
  if (kind !== 'outer' && kind !== 'inner' && kind !== 'cancel') return false
  const pathAllowed = kind === 'outer'
    ? isStagedOuterPayloadPath(file)
    : kind === 'inner'
      ? isStagedInnerPayloadPath(file)
      : isStagedCancelSignalPath(file)
  if (!pathAllowed) return false
  const effectiveIdentity = identity !== undefined ? identity : getStagedPayloadIdentity(file)
  if (!isValidStagedSnapshot(effectiveIdentity)) return false
  rememberStagedPayloadIdentity(file, effectiveIdentity, kind)
  pendingCleanupPayloads.set(file, { identity: effectiveIdentity, kind })
  ensureExitCleanupHook()
  return true
}

export function isStagedOuterPayloadPath(payloadFile) {
  if (typeof payloadFile !== 'string' || !payloadFile) return false
  const resolved = path.resolve(payloadFile)
  return path.basename(path.dirname(resolved)) === '.unitflow-launcher-cache' &&
    OUTER_PAYLOAD_BASENAME.test(path.basename(resolved))
}

export function isStagedInnerPayloadPath(payloadFile) {
  if (typeof payloadFile !== 'string' || !payloadFile) return false
  const resolved = path.resolve(payloadFile)
  return path.basename(path.dirname(resolved)) === '.unitflow-launcher-cache' &&
    INNER_PAYLOAD_BASENAME.test(path.basename(resolved))
}

export function isValidCancelNonce(nonce) {
  return typeof nonce === 'string' && CANCEL_NONCE_HEX.test(nonce)
}

export function isStagedCancelSignalPath(cancelFile, stateDirectory) {
  if (typeof cancelFile !== 'string' || !cancelFile) return false
  const resolved = path.resolve(cancelFile)
  const parent = path.dirname(resolved)
  if (path.basename(parent) !== '.unitflow-launcher-cache') return false
  if (!CANCEL_SIGNAL_BASENAME.test(path.basename(resolved))) return false
  if (typeof stateDirectory === 'string' && stateDirectory) {
    const expectedParent = path.resolve(stateDirectory, '.unitflow-launcher-cache')
    const equalPath = (a, b) => process.platform === 'win32'
      ? a.toLowerCase() === b.toLowerCase()
      : a === b
    if (!equalPath(parent, expectedParent)) {
      try {
        if (!equalPath(fs.realpathSync(parent), fs.realpathSync(expectedParent))) return false
      } catch {
        return false
      }
    }
  }
  return true
}

export function stageWindowsCancelSignal({ stateDirectory, cancelId, nonce, onStaged }) {
  if (typeof stateDirectory !== 'string' || !stateDirectory) {
    throw Error('Windows cancel signal requires a stateDirectory')
  }
  if (typeof cancelId !== 'string' || !STRICT_UUID_EXACT.test(cancelId)) {
    throw Error('Windows cancel signal requires a strict lowercase UUID')
  }
  if (!isValidCancelNonce(nonce)) {
    throw Error('Windows cancel signal requires a 64-char lowercase hex nonce')
  }
  retryPendingStagedPayloadCleanups({ maxRetries: 0, retryDelayMs: 0 })
  const cache = ensureLauncherCache(stateDirectory)
  const file = path.join(cache, 'cancel-' + cancelId + '.sig')
  const snapshot = writeExclusiveStagedPayloadFile(file, Buffer.from(nonce, 'ascii'), 'cancel')
  if (!isValidStagedSnapshot(snapshot)) {
    throw Object.assign(Error('Staged Windows cancel signal failed identity verification'), { code: 'EIO' })
  }
  onStaged?.(file, snapshot)
  return file
}

export function isWindowsCancelSignalPresent(cancelFile, expectedNonce, stateDirectory) {
  if (!isValidCancelNonce(expectedNonce) || !isStagedCancelSignalPath(cancelFile, stateDirectory)) {
    return false
  }
  let pre
  try {
    pre = fs.lstatSync(cancelFile, { throwIfNoEntry: false, bigint: true })
  } catch {
    return false
  }
  if (!pre || pre.isSymbolicLink() || !pre.isFile() || pre.nlink !== 1n || pre.size !== 64n) {
    return false
  }
  let fd = null
  try {
    assertDirectoryChain(path.dirname(cancelFile))
    assertNoReparse(cancelFile)
    fd = openNoFollow(cancelFile, fs.constants.O_RDONLY)
    const st = fs.fstatSync(fd, { bigint: true })
    if (!st.isFile() || st.nlink !== 1n || st.dev !== pre.dev || st.ino !== pre.ino || st.size !== 64n) {
      return false
    }
    const raw = Buffer.allocUnsafe(64)
    let offset = 0
    while (offset < 64) {
      const n = fs.readSync(fd, raw, offset, 64 - offset, null)
      if (n <= 0) return false
      offset += n
    }
    const expected = Buffer.from(expectedNonce, 'ascii')
    return timingSafeEqual(raw, expected)
  } catch {
    return false
  } finally {
    if (fd !== null) {
      try { fs.closeSync(fd) } catch {}
    }
  }
}

function isValidStagedSnapshot(snapshot) {
  return Boolean(
    snapshot &&
    typeof snapshot === 'object' &&
    typeof snapshot.dev === 'bigint' &&
    typeof snapshot.ino === 'bigint' &&
    typeof snapshot.size === 'bigint' &&
    snapshot.size >= 0n &&
    snapshot.size <= BigInt(Number.MAX_SAFE_INTEGER - 1) &&
    typeof snapshot.sha256 === 'string' &&
    SHA256_HEX_PATTERN.test(snapshot.sha256),
  )
}

function writeExclusiveStagedPayloadFile(file, rawBytes, kind) {
  // DSH R9 #18: Enforce 16 MiB cap BEFORE opening or writing any bytes to disk.
  assertStagedPayloadSize(rawBytes)
  // Compute expected SHA-256 from the Buffer BEFORE writing and capture
  // (dev, ino, size) from fstatSync(fd, { bigint: true }) WHILE holding the
  // open O_CREAT | O_EXCL handle BEFORE closing fd.
  const expectedSha256 = createHash('sha256').update(rawBytes).digest('hex')
  const openFlags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL |
    (process.platform !== 'win32' && fs.constants.O_NOFOLLOW ? fs.constants.O_NOFOLLOW : 0)
  let fd = null
  let createdFd = false
  let writtenBytes = 0
  let createdIdentity = null
  try {
    fd = fs.openSync(file, openFlags, 0o600)
    createdFd = true
    while (writtenBytes < rawBytes.length) {
      const n = fs.writeSync(fd, rawBytes, writtenBytes, rawBytes.length - writtenBytes)
      if (n <= 0) throw Object.assign(Error('Short write while staging Windows launcher payload'), { code: 'EIO' })
      writtenBytes += n
    }
    const st = fs.fstatSync(fd, { bigint: true })
    if (!st.isFile() || st.nlink !== 1n || st.size !== BigInt(rawBytes.length)) {
      if (st.isFile() && st.nlink === 1n && st.size >= 0n && st.size <= BigInt(rawBytes.length)) {
        const partialLen = Number(st.size)
        createdIdentity = Object.freeze({
          path: file,
          dev: st.dev,
          ino: st.ino,
          size: st.size,
          sha256: partialLen === rawBytes.length
            ? expectedSha256
            : createHash('sha256').update(rawBytes.subarray(0, partialLen)).digest('hex'),
        })
      }
      throw Object.assign(Error('Staged launcher payload failed creation-time handle verification'), { code: 'EIO' })
    }
    createdIdentity = Object.freeze({
      path: file,
      dev: st.dev,
      ino: st.ino,
      size: st.size,
      sha256: expectedSha256,
    })
  } catch (error) {
    // Capture creation-time identity WHILE STILL holding the open fd BEFORE closing it.
    if (createdFd && fd !== null && !createdIdentity) {
      try {
        const st = fs.fstatSync(fd, { bigint: true })
        if (st.isFile() && st.nlink === 1n && st.size >= 0n && st.size <= BigInt(rawBytes.length)) {
          const partialLen = Number(st.size)
          createdIdentity = Object.freeze({
            path: file,
            dev: st.dev,
            ino: st.ino,
            size: st.size,
            sha256: partialLen === rawBytes.length
              ? expectedSha256
              : createHash('sha256').update(rawBytes.subarray(0, partialLen)).digest('hex'),
          })
        }
      } catch {}
    }
    if (fd !== null) {
      try { fs.closeSync(fd) } catch {}
      fd = null
    }
    // OC R6 #17 & DSH R8 #18: ONLY attempt cleanup if openSync(O_CREAT | O_EXCL)
    // actually created a file (createdFd === true), and ONLY via strict
    // identity+size+SHA-256 cleanupStagedPayloadFile (NEVER unchecked rmSync/unlinkSync!).
    if (createdFd && createdIdentity) {
      cleanupStagedPayloadWithRetry(file, createdIdentity, { kind })
    }
    throw error
  } finally {
    if (fd !== null) {
      try { fs.closeSync(fd) } catch {}
      fd = null
    }
  }
  // OC R7 #13 / Pi R6 #13: NEVER swallow assertNoReparse/lstatSync errors or
  // return a staged pathname with a null identity. On any post-close failure or
  // EIO, clean up via strict (dev, ino, size, sha256) identity (retaining in
  // pendingCleanupPayloads on EBUSY) and rethrow.
  try {
    assertNoReparse(file)
    const post = fs.lstatSync(file, { throwIfNoEntry: false, bigint: true })
    if (!post || post.isSymbolicLink() || !post.isFile() || post.nlink !== 1n ||
        post.dev !== createdIdentity.dev || post.ino !== createdIdentity.ino ||
        post.size !== createdIdentity.size) {
      throw Object.assign(Error('Staged launcher payload failed post-close identity confirmation'), { code: 'EIO' })
    }
  } catch (error) {
    cleanupStagedPayloadWithRetry(file, createdIdentity, { kind })
    throw error
  }
  rememberStagedPayloadIdentity(file, createdIdentity, kind)
  return createdIdentity
}

export function snapshotStagedPayloadFile(payloadFile, expectedSha256 = null) {
  if (!isStagedOuterPayloadPath(payloadFile) && !isStagedInnerPayloadPath(payloadFile) && !isStagedCancelSignalPath(payloadFile)) return null
  let fd = null
  try {
    assertNoReparse(payloadFile)
    const pre = fs.lstatSync(payloadFile, { throwIfNoEntry: false, bigint: true })
    if (!pre || pre.isSymbolicLink() || !pre.isFile() || pre.nlink !== 1n) return null
    fd = openNoFollow(payloadFile, fs.constants.O_RDONLY)
    const st = fs.fstatSync(fd, { bigint: true })
    if (!st.isFile() || st.nlink !== 1n || st.dev !== pre.dev || st.ino !== pre.ino) return null
    const bytes = fs.readFileSync(fd)
    const sha256 = createHash('sha256').update(bytes).digest('hex')
    if (expectedSha256 && sha256 !== expectedSha256) return null
    return Object.freeze({ path: payloadFile, dev: st.dev, ino: st.ino, size: st.size, sha256 })
  } catch {
    return null
  } finally {
    if (fd !== null) {
      try { fs.closeSync(fd) } catch {}
    }
  }
}

function cleanupStagedPayloadFileCore(payloadFile, expectedIdentity, { kind } = {}) {
  // NEVER unlink any staged payload whose creation-time identity, size & SHA-256
  // were not established (null/incomplete identities are NEVER optional).
  const pathAllowed = kind === 'outer'
    ? isStagedOuterPayloadPath(payloadFile)
    : kind === 'inner'
      ? isStagedInnerPayloadPath(payloadFile)
      : kind === 'cancel'
        ? isStagedCancelSignalPath(payloadFile)
        : (isStagedOuterPayloadPath(payloadFile) || isStagedInnerPayloadPath(payloadFile) || isStagedCancelSignalPath(payloadFile))
  if (!pathAllowed) return { status: 'mismatch', removed: false }
  if (!isValidStagedSnapshot(expectedIdentity)) return { status: 'mismatch', removed: false }
  let fd = null
  try {
    assertNoReparse(payloadFile)
    const pre = fs.lstatSync(payloadFile, { throwIfNoEntry: false, bigint: true })
    if (!pre) return { status: 'missing', removed: false }
    if (pre.isSymbolicLink() || !pre.isFile() || pre.nlink !== 1n) return { status: 'mismatch', removed: false }
    if (pre.dev !== expectedIdentity.dev || pre.ino !== expectedIdentity.ino) return { status: 'mismatch', removed: false }
    if (pre.size !== expectedIdentity.size) return { status: 'mismatch', removed: false }
    fd = openNoFollow(payloadFile, fs.constants.O_RDONLY)
    const st = fs.fstatSync(fd, { bigint: true })
    if (!st.isFile() || st.nlink !== 1n || st.dev !== expectedIdentity.dev || st.ino !== expectedIdentity.ino) {
      return { status: 'mismatch', removed: false }
    }
    // DSH R8 #19: Short-circuit BEFORE reading ANY bytes if on-handle size differs!
    if (st.size !== expectedIdentity.size) {
      return { status: 'mismatch', removed: false }
    }
    const expectedLen = Number(expectedIdentity.size)
    const readCap = expectedLen + 1
    const chunkSize = Math.min(65536, readCap)
    const buf = Buffer.allocUnsafe(chunkSize)
    const hash = createHash('sha256')
    let totalRead = 0
    while (true) {
      const remaining = readCap - totalRead
      const toRead = Math.min(buf.length, remaining)
      const n = fs.readSync(fd, buf, 0, toRead, null)
      if (n === 0) break
      totalRead += n
      if (totalRead > expectedLen) {
        return { status: 'mismatch', removed: false }
      }
      hash.update(buf.subarray(0, n))
    }
    if (totalRead !== expectedLen) {
      return { status: 'mismatch', removed: false }
    }
    const currentSha256 = hash.digest('hex')
    if (currentSha256 !== expectedIdentity.sha256) {
      return { status: 'mismatch', removed: false }
    }
  } catch (error) {
    if (error?.code === 'ENOENT') return { status: 'missing', removed: false }
    if (error?.code === 'ELOOP' || error?.code === 'EISDIR' || error?.code === 'WORKFLOW_STORAGE_UNSAFE_FILE') {
      return { status: 'mismatch', removed: false }
    }
    return { status: 'retry', removed: false, code: error?.code }
  } finally {
    if (fd !== null) {
      try { fs.closeSync(fd) } catch {}
      fd = null
    }
  }
  try {
    assertNoReparse(payloadFile)
    const post = fs.lstatSync(payloadFile, { throwIfNoEntry: false, bigint: true })
    if (!post) return { status: 'missing', removed: false }
    if (post.isSymbolicLink() || !post.isFile() || post.nlink !== 1n) return { status: 'mismatch', removed: false }
    if (post.dev !== expectedIdentity.dev || post.ino !== expectedIdentity.ino) return { status: 'mismatch', removed: false }
    if (post.size !== expectedIdentity.size) return { status: 'mismatch', removed: false }
    fs.unlinkSync(payloadFile)
    return { status: 'removed', removed: true }
  } catch (error) {
    if (error?.code === 'ENOENT') return { status: 'missing', removed: false }
    if (error?.code === 'ELOOP' || error?.code === 'EISDIR') return { status: 'mismatch', removed: false }
    return { status: 'retry', removed: false, code: error?.code }
  }
}

export function cleanupStagedPayloadFile(payloadFile, expectedIdentity, options = undefined) {
  const outcome = cleanupStagedPayloadFileCore(payloadFile, expectedIdentity, options)
  // OC R7 #14: Release tracked identity and any pending cleanup queue entry
  // whenever verified cleanup reaches a terminal outcome ('removed', 'missing',
  // or 'mismatch'), preventing unbounded stagedPayloadIdentities Map leaks in
  // long-lived processes. Preserve entries on 'retry' (EBUSY/EPERM/EACCES) and
  // do not wipe a tracked identity on an invalid/wrong-kind caller probe.
  if (outcome.status !== 'retry' && isValidStagedSnapshot(expectedIdentity)) {
    const tracked = stagedPayloadIdentities.get(payloadFile)
    const kindMatches = !options?.kind || !tracked?.kind || tracked.kind === options.kind
    if (kindMatches) {
      pendingCleanupPayloads.delete(payloadFile)
      forgetStagedPayloadIdentity(payloadFile)
    }
  }
  return outcome
}

export function cleanupVerifiedStagedPayloadFile(payloadFile, expectedSnapshot, options = undefined) {
  const outcome = cleanupStagedPayloadFile(payloadFile, expectedSnapshot, options)
  if (outcome.status === 'mismatch') return 'skipped'
  return outcome.status
}

export function cleanupStagedPayloadWithRetry(payloadFile, expectedIdentity, {
  kind,
  maxRetries = DEFAULT_CLEANUP_MAX_RETRIES,
  retryDelayMs = DEFAULT_CLEANUP_RETRY_DELAY_MS,
  sleep = sleepSync,
  cleanup = cleanupStagedPayloadFile,
  retainOnRetry = true,
} = {}) {
  if (!payloadFile || !isValidStagedSnapshot(expectedIdentity)) {
    return { status: 'mismatch', removed: false, attempts: 0 }
  }
  const boundedRetries = Number.isInteger(maxRetries) && maxRetries >= 0 ? maxRetries : DEFAULT_CLEANUP_MAX_RETRIES
  let last = { status: 'mismatch', removed: false }
  let attempts = 0
  for (let attempt = 0; attempt <= boundedRetries; attempt++) {
    attempts++
    last = cleanup(payloadFile, expectedIdentity, kind ? { kind } : undefined)
    if (last.status !== 'retry') {
      pendingCleanupPayloads.delete(payloadFile)
      forgetStagedPayloadIdentity(payloadFile)
      return { ...last, attempts }
    }
    if (attempt < boundedRetries && retryDelayMs > 0) {
      sleep(retryDelayMs * (attempt + 1))
    }
  }
  // Pi R5 #14: If cleanup is still blocked by transient EBUSY/EPERM/EACCES
  // after bounded retries, NEVER forgetStagedPayloadIdentity(payloadFile);
  // retain it in pendingCleanupPayloads for subsequent runs & process exit.
  if (retainOnRetry) {
    const resolvedKind = kind === 'outer' || kind === 'inner' || kind === 'cancel'
      ? kind
      : (isStagedCancelSignalPath(payloadFile)
        ? 'cancel'
        : (isStagedInnerPayloadPath(payloadFile) ? 'inner' : 'outer'))
    retainPendingStagedPayloadCleanup(payloadFile, expectedIdentity, resolvedKind)
  }
  return { ...last, attempts }
}

export function retryPendingStagedPayloadCleanups({
  maxRetries = 0,
  retryDelayMs = 0,
  sleep = sleepSync,
  cleanup = cleanupStagedPayloadFile,
} = {}) {
  const results = []
  for (const [file, entry] of [...pendingCleanupPayloads]) {
    const res = cleanupStagedPayloadWithRetry(file, entry.identity, {
      kind: entry.kind,
      maxRetries,
      retryDelayMs,
      sleep,
      cleanup,
      retainOnRetry: true,
    })
    results.push({ file, ...res })
  }
  return results
}

export function stageWindowsOuterPayload(spec, argv, { onStaged } = {}) {
  if (!spec?.stateDirectory || pathContains(spec.workspace, spec.stateDirectory, 'win32'))
    throw Error('Windows ACL recovery requires private storage outside the workspace')
  if (!Array.isArray(argv) || !argv.length)
    throw Error('Windows launcher requires a non-empty command vector')
  const serialized = JSON.stringify({
    __unitflowStagedPayload: OUTER_PAYLOAD_MARKER,
    version: 1,
    spec,
    argv,
  })
  const rawBytes = Buffer.from(serialized, 'utf8')
  assertStagedPayloadSize(rawBytes)
  retryPendingStagedPayloadCleanups({ maxRetries: 0, retryDelayMs: 0 })
  const cache = ensureLauncherCache(spec.stateDirectory)
  const file = path.join(cache, 'outer-payload-' + randomUUID() + '.json')
  const snapshot = writeExclusiveStagedPayloadFile(file, rawBytes, 'outer')
  if (!isValidStagedSnapshot(snapshot)) {
    throw Object.assign(Error('Staged Windows outer payload failed identity verification'), { code: 'EIO' })
  }
  onStaged?.(file, snapshot)
  return file
}

export function readWindowsOuterPayload(payloadFile, onValidated) {
  if (typeof payloadFile !== 'string' || !payloadFile) throw Error('Invalid outer launcher payload file')
  assertDirectoryChain(path.dirname(payloadFile))
  assertNoReparse(payloadFile)
  const pre = fs.lstatSync(payloadFile, { bigint: true })
  if (pre.isSymbolicLink() || !pre.isFile() || pre.nlink !== 1n) throw Error('Invalid outer launcher payload file')
  if (!isStagedOuterPayloadPath(payloadFile)) throw Error('Outer launcher payload file is not in launcher cache')
  const fd = openNoFollow(payloadFile, fs.constants.O_RDONLY)
  let rawBytes, raw, st
  try {
    st = fs.fstatSync(fd, { bigint: true })
    if (!st.isFile() || st.nlink !== 1n || st.dev !== pre.dev || st.ino !== pre.ino) {
      throw Error('Invalid outer launcher payload file')
    }
    if (st.size > BigInt(MAX_STAGED_PAYLOAD_BYTES)) {
      throw Object.assign(
        Error(`Outer launcher payload (${st.size} bytes) exceeds maximum allowed size of ${MAX_STAGED_PAYLOAD_BYTES} bytes`),
        { code: 'STAGED_PAYLOAD_TOO_LARGE' },
      )
    }
    rawBytes = fs.readFileSync(fd)
    raw = rawBytes.toString('utf8')
  } finally {
    fs.closeSync(fd)
  }
  const parsed = JSON.parse(raw)
  if (!parsed || typeof parsed !== 'object' ||
      parsed.__unitflowStagedPayload !== OUTER_PAYLOAD_MARKER ||
      parsed.version !== 1 || !parsed.spec || typeof parsed.spec !== 'object' ||
      !Array.isArray(parsed.argv) || !parsed.argv.length) {
    throw Error('Invalid outer launcher payload content')
  }
  if (typeof parsed.spec.stateDirectory !== 'string' || !parsed.spec.stateDirectory ||
      pathContains(parsed.spec.workspace, parsed.spec.stateDirectory, 'win32')) {
    throw Error('Invalid outer launcher state directory')
  }
  const actualParent = fs.realpathSync(path.dirname(payloadFile))
  const expectedParent = fs.realpathSync(path.join(parsed.spec.stateDirectory, '.unitflow-launcher-cache'))
  const sameCache = process.platform === 'win32'
    ? actualParent.toLowerCase() === expectedParent.toLowerCase()
    : actualParent === expectedParent
  if (!sameCache) {
    throw Error('Outer launcher payload file does not belong to spec stateDirectory')
  }
  const post = fs.lstatSync(payloadFile, { bigint: true })
  if (post.isSymbolicLink() || !post.isFile() || post.nlink !== 1n || post.dev !== st.dev || post.ino !== st.ino) {
    throw Error('Outer launcher payload file changed during validation')
  }
  const snapshot = Object.freeze({
    path: payloadFile,
    dev: st.dev,
    ino: st.ino,
    size: st.size,
    sha256: createHash('sha256').update(rawBytes).digest('hex'),
  })
  onValidated?.(snapshot)
  return { policy: parsed.spec, argv: parsed.argv }
}

export function ensureCompiledLauncher({ sourcePath, stateDirectory, compiler, compile }) {
  const hash = createHash('sha256').update(fs.readFileSync(sourcePath)).digest('hex')
  const cache = ensureLauncherCache(stateDirectory)
  const exe = path.join(cache, hash + '.exe')
  if (!fs.existsSync(exe)) {
    const pending = path.join(cache, randomUUID() + '.exe')
    try {
      if (compile) {
        compile(compiler, sourcePath, pending)
      } else {
        const result = spawnSync(compiler, ['/nologo', '/target:exe', '/out:' + pending, sourcePath], {
          encoding: 'utf8', timeout: 30000, windowsHide: true,
        })
        if (result.status !== 0) {
          throw Error('WindowsLauncher compilation failed: ' + (result.error?.message || result.stderr?.trim() || result.stdout?.trim() || 'exit ' + result.status))
        }
      }
      try { fs.renameSync(pending, exe) }
      catch (error) { if (!fs.existsSync(exe)) throw error }
    } finally {
      try { fs.rmSync(pending, { force: true }) } catch {}
    }
  }
  assertNoReparse(exe)
  return exe
}

const POWERSHELL_FALLBACK_ENCODED = Buffer.from([
  "$ErrorActionPreference='Stop';$f=[IO.File];",
  'trap{[Console]::Error.WriteLine("unitflow sandbox: $_");exit 125};',
  "if($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage'){throw 'GPO'};",
  '$p=$env:UNITFLOW_WIN_PAYLOAD;$s=$env:UNITFLOW_WIN_CS;',
  "if($f::GetAttributes($p) -band 1024){throw 'Reparse'};",
  '$c=$f::ReadAllText($p)|ConvertFrom-Json;',
  "if($c.__unitflowStagedPayload -ne 'v1' -or !$c.b){throw 2};",
  'if(!$s){$s=$c.sourcePath};Add-Type($f::ReadAllText($s));',
  '$l=[UnitFlow.WindowsLauncher];$b=$l::ConsumeStagedJsonPayload($p,$c.b);',
  'exit $l::Run($b)',
].join(''), 'utf16le').toString('base64')

// Never invoke `-File windows.ps1`: default Windows clients set ExecutionPolicy
// to Restricted and refuse unsigned script files. Prefer direct native csc.exe
// compilation above, and use `-ExecutionPolicy Bypass -EncodedCommand` as the
// PowerShell fallback with explicit GPO / ConstrainedLanguageMode diagnostics.
// Pass staged paths via dedicated UNITFLOW_WIN_PAYLOAD / UNITFLOW_WIN_CS env
// vars (scrubbed inside WindowsLauncher.Run before child spawn) so the
// PowerShell command line has a constant length (< 1,650 chars) regardless of
// path length, Unicode, quotes, or workload size, and validate + delete the
// staged payload on a single pinned handle via WindowsLauncher.ConsumeStagedJsonPayload
// (SetFileInformationByHandle(FileDispositionInfo)) with zero pathname File.Delete.
export function buildPowerShellFallbackLaunch(powershell, payloadPath, sourcePath) {
  if (typeof payloadPath !== 'string' || !payloadPath || payloadPath.includes('\0'))
    throw Error('Invalid launcher payload path')
  if (sourcePath !== undefined && (typeof sourcePath !== 'string' || !sourcePath || sourcePath.includes('\0')))
    throw Error('Invalid launcher source path')
  const argv = [powershell, '-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
    '-EncodedCommand', POWERSHELL_FALLBACK_ENCODED]
  const env = { UNITFLOW_WIN_PAYLOAD: payloadPath }
  if (sourcePath) env.UNITFLOW_WIN_CS = sourcePath
  return { argv, env }
}

export function buildPowerShellFallbackCommand(powershell, payloadFileB64, sourcePath) {
  if (typeof payloadFileB64 !== 'string' || !payloadFileB64 || !/^[A-Za-z0-9+/=]+$/.test(payloadFileB64))
    throw Error('Invalid base64 launcher payload path')
  const payloadPath = Buffer.from(payloadFileB64, 'base64').toString('utf8')
  const { argv, env } = buildPowerShellFallbackLaunch(powershell, payloadPath, sourcePath)
  Object.defineProperty(argv, 'env', { value: env, enumerable: false })
  return argv
}

function defaultIsFile(file) {
  try { return Boolean(fs.statSync(file, { throwIfNoEntry: false })?.isFile()) }
  catch { return false }
}

function findWindowsEnv(env, ...names) {
  if (!env || typeof env !== 'object') return ''
  const entries = Object.entries(env)
  for (const name of names) {
    const exact = env[name]
    if (typeof exact === 'string' && exact.trim()) return exact.trim()
    const upper = name.toUpperCase()
    const match = entries.find(([key, value]) => key.toUpperCase() === upper && typeof value === 'string' && value.trim())
    if (match) return match[1].trim()
  }
  return ''
}

function isAbsoluteDirForApi(dir, api) {
  if (!dir || !api.isAbsolute(dir)) return false
  if (api === path.win32) {
    if (!/^(?:[A-Za-z]:[\\/]|\\\\[^\\/]+[\\/][^\\/]+)/.test(dir)) return false
    if (dir.slice(2).includes(':')) return false
  }
  return true
}

export function resolveWindowsPowerShell(env = process.env, exists = defaultIsFile) {
  const systemRoot = findWindowsEnv(env, 'SystemRoot', 'WINDIR') || 'C:\\Windows'
  const api = systemRoot.startsWith('/') ? path.posix : path.win32
  const system32 = api.join(systemRoot, 'System32')
  const rawPath = findWindowsEnv(env, 'PATH')
  const pathDirs = rawPath
    ? rawPath.split(';').map(p => p.trim()).filter(p => isAbsoluteDirForApi(p, api))
    : []
  for (const dir of new Set([system32, ...pathDirs])) {
    const pwsh = api.join(dir, 'pwsh.exe')
    if (exists(pwsh)) return pwsh
  }
  const inbox = api.join(system32, 'WindowsPowerShell', 'v1.0', 'powershell.exe')
  if (exists(inbox)) return inbox
  for (const dir of new Set(pathDirs)) {
    const ps = api.join(dir, 'powershell.exe')
    if (exists(ps)) return ps
  }
  return inbox
}

export function resolveWindowsExecutable(arg0, env = process.env, exists = defaultIsFile) {
  if (typeof arg0 !== 'string' || !arg0) return null
  const systemRoot = findWindowsEnv(env, 'SystemRoot', 'WINDIR') || 'C:\\Windows'
  const api = systemRoot.startsWith('/') ? path.posix : path.win32
  const system = api.join(systemRoot, 'System32')
  const inboxPowerShellDir = api.join(system, 'WindowsPowerShell', 'v1.0')
  const rawPath = findWindowsEnv(env, 'PATH')
  const pathDirs = rawPath
    ? rawPath.split(';').map(p => p.trim()).filter(p => isAbsoluteDirForApi(p, api))
    : []
  const roots = [system, inboxPowerShellDir, ...pathDirs]
  const names = api.extname(arg0) ? [arg0] : [arg0 + '.exe']
  const candidate = names
    .flatMap(name => api.isAbsolute(name) ? [name] : roots.map(dir => api.join(dir, name)))
    .find(p => exists(p))
  if (!candidate || api.extname(candidate).toLowerCase() !== '.exe') return null
  return candidate
}

export function resolveWindowsLauncherCommand({ policy, program, commandLine, cwd, systemRoot,
  sourcePath = fileURLToPath(new URL('./WindowsLauncher.cs', import.meta.url)),
  findCompiler = findDotNetCompiler, compile, onPayloadFile, onPayloadSnapshot, onEnv }) {
  const compiler = findCompiler(systemRoot)
  if (compiler) {
    const exe = ensureCompiledLauncher({ sourcePath, stateDirectory: policy.stateDirectory, compiler, compile })
    const payloadFile = writeLauncherPayloadFile({
      stateDirectory: policy.stateDirectory,
      content: encodeLauncherPayloadBuffer({ policy, program, commandLine, cwd }),
      extension: 'bin',
      onSnapshot: onPayloadSnapshot,
    })
    onPayloadFile?.(payloadFile)
    onEnv?.({})
    return [exe, '--payload-file', payloadFile]
  }
  const api = systemRoot.startsWith('/') ? path.posix : path.win32
  const powershell = api.join(systemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe')
  const payloadFile = writeLauncherPayloadFile({
    stateDirectory: policy.stateDirectory,
    content: JSON.stringify({
      __unitflowStagedPayload: OUTER_PAYLOAD_MARKER,
      policy, program, commandLine, cwd, sourcePath,
      b: encodeLauncherPayload({ policy, program, commandLine, cwd }),
    }),
    extension: 'json',
    onSnapshot: onPayloadSnapshot,
  })
  onPayloadFile?.(payloadFile)
  const fallbackArgv = buildPowerShellFallbackCommand(powershell, Buffer.from(payloadFile, 'utf8').toString('base64'), sourcePath)
  onEnv?.(fallbackArgv.env)
  return fallbackArgv
}

export async function runStagedWindowsLauncher({
  launchVector,
  env,
  payloadFile = null,
  payloadSnapshot = undefined,
  payloadIdentity = undefined,
  spawn = spawnProcess,
  maxCleanupRetries = DEFAULT_CLEANUP_MAX_RETRIES,
  cleanupRetryDelayMs = DEFAULT_CLEANUP_RETRY_DELAY_MS,
  sleep = sleepSync,
  cleanup = cleanupStagedPayloadFile,
}) {
  retryPendingStagedPayloadCleanups({ maxRetries: 0, retryDelayMs: 0, sleep, cleanup })
  const hasExplicitIdentity = payloadIdentity !== undefined || payloadSnapshot !== undefined
  const effectiveIdentity = hasExplicitIdentity
    ? (payloadIdentity !== undefined ? payloadIdentity : payloadSnapshot)
    : (payloadFile ? getStagedPayloadIdentity(payloadFile) : null)
  let launcherStarted = false
  let launcherExitedCleanly = false
  try {
    const child = spawn(launchVector, { env, stdio: 'inherit' })
    launcherStarted = true
    return await new Promise((resolve, reject) => {
      child.once('error', error => {
        launcherStarted = false
        reject(error)
      })
      child.once('close', code => {
        launcherExitedCleanly = code === 0
        resolve(code ?? 125)
      })
    })
  } finally {
    // Skip cleanup altogether once the native launcher started and exited
    // cleanly (its pinned handle already marked deletion). Only fall back to
    // cleanup when spawn failed or exited non-zero, AND require a verified
    // creation-time identity with matching (dev, ino, nlink === 1n, size, sha256).
    // Pi R5 #14: On transient 'retry' (EBUSY/EPERM/EACCES), retry with bounded
    // retries and retain in pendingCleanupPayloads without calling
    // forgetStagedPayloadIdentity(payloadFile).
    if (payloadFile) {
      if (launcherStarted && launcherExitedCleanly) {
        pendingCleanupPayloads.delete(payloadFile)
        forgetStagedPayloadIdentity(payloadFile)
      } else if (effectiveIdentity) {
        cleanupStagedPayloadWithRetry(payloadFile, effectiveIdentity, {
          kind: 'inner',
          maxRetries: maxCleanupRetries,
          retryDelayMs: cleanupRetryDelayMs,
          sleep,
          cleanup,
          retainOnRetry: true,
        })
      }
    }
  }
}

export async function runWindowsLauncherProcess(options) {
  return runStagedWindowsLauncher(options)
}

async function main() {
  const rawArgs = process.argv.slice(2)
  const rawCancelFile = process.env.UNITFLOW_WIN_CANCEL_FILE
  const rawCancelNonce = process.env.UNITFLOW_WIN_CANCEL_NONCE
  let outerPayloadFile = null
  let outerPayloadIdentity = null
  let policy, argv
  try {
    retryPendingStagedPayloadCleanups({ maxRetries: 0, retryDelayMs: 0 })
    if (rawArgs[0] === '--payload-file') {
      if (rawArgs.length !== 2 || !rawArgs[1]) throw Error('Expected --payload-file <path>')
      outerPayloadFile = rawArgs[1]
      ;({ policy, argv } = readWindowsOuterPayload(outerPayloadFile, identity => { outerPayloadIdentity = identity }))
      if (outerPayloadIdentity) {
        const outcome = cleanupStagedPayloadWithRetry(outerPayloadFile, outerPayloadIdentity, { kind: 'outer' })
        if (outcome.status !== 'retry') {
          outerPayloadIdentity = null
        }
      }
    } else {
      const [encoded, ...rest] = rawArgs
      policy = JSON.parse(encoded)
      argv = rest
    }
    if (!policy.stateDirectory || pathContains(policy.workspace, policy.stateDirectory, 'win32'))
      throw Error('Windows ACL recovery requires private storage outside the workspace')
    if (policy.absentDirectories?.length)
      throw Object.assign(Error('Windows ACL sandbox cannot protect absent declared private directories: ' + policy.absentDirectories.join(', ')), {
        code: 'DIRECT_PRIVATE_PATH_ABSENT_ROOT_UNPROTECTABLE',
      })
    assertDirectoryChain(policy.stateDirectory)
    const cancelChannel = (isValidCancelNonce(rawCancelNonce) && isStagedCancelSignalPath(rawCancelFile, policy.stateDirectory))
      ? { file: path.resolve(rawCancelFile), nonce: rawCancelNonce }
      : null
    if (cancelChannel && isWindowsCancelSignalPresent(cancelChannel.file, cancelChannel.nonce, policy.stateDirectory)) {
      process.exitCode = 0
      return
    }
    if (!policy.privateRoots.includes(policy.stateDirectory)) policy.privateRoots.push(policy.stateDirectory)
    const env = terminalEnvironment(process.env, policy.credentialEnvironment)
    const systemRoot = findWindowsEnv(env, 'SystemRoot', 'WINDIR') || findWindowsEnv(process.env, 'SystemRoot', 'WINDIR') || 'C:\\Windows'
    const system = path.join(systemRoot, 'System32')
    const candidate = resolveWindowsExecutable(argv[0], { ...env, SystemRoot: systemRoot })
    if (!candidate) throw Error('Windows executable unavailable')
    const program = fs.realpathSync(candidate)
    validateWorkspaceLinks(policy.workspace, policy.privateRoots)
    const reads = new Set((policy.readPaths ?? []).map(p => fs.realpathSync(p)))
    const runtime = path.dirname(program)
    if ((policy.tier === 'appcontainer-lpac-job' || policy.tier === 'restricted-token-acl-job') && !pathContains(system, runtime) && !pathContains(policy.workspace, runtime)) {
      if (policy.privateRoots.some(root => pathContains(runtime, root))) throw Error('Executable runtime overlaps private paths')
      reads.add(runtime)
    }
    if ([program, ...reads].some(p => policy.privateRoots.some(root => pathContains(root, p))))
      throw Error('Executable or read grant is private')
    policy.readPaths = [...reads].filter(p => !pathContains(policy.workspace, p))
    let payloadFile = null
    let payloadIdentity = null
    let launcherEnv = {}
    let handedOff = false
    try {
      if (cancelChannel && isWindowsCancelSignalPresent(cancelChannel.file, cancelChannel.nonce, policy.stateDirectory)) {
        process.exitCode = 0
        return
      }
      const launchVector = resolveWindowsLauncherCommand({
        policy, program, commandLine: windowsCommandLine([program, ...argv.slice(1)]),
        cwd: process.cwd(), systemRoot,
        onPayloadFile: file => { payloadFile = file },
        onPayloadSnapshot: snapshot => { payloadIdentity = snapshot },
        onEnv: extra => { launcherEnv = extra ?? {} },
      })
      const childEnv = { ...env }
      delete childEnv.UNITFLOW_WIN_PAYLOAD
      delete childEnv.UNITFLOW_WIN_CS
      delete childEnv.UNITFLOW_WIN_CANCEL_FILE
      delete childEnv.UNITFLOW_WIN_CANCEL_NONCE
      if (policy.tier === 'appcontainer-lpac-job') {
        if (childEnv.DOTNET_EnableDiagnostics === undefined) childEnv.DOTNET_EnableDiagnostics = '0'
        if (childEnv.COMPlus_EnableDiagnostics === undefined) childEnv.COMPlus_EnableDiagnostics = '0'
        if (childEnv.POWERSHELL_TELEMETRY_OPTOUT === undefined) childEnv.POWERSHELL_TELEMETRY_OPTOUT = '1'
        if (childEnv.POWERSHELL_UPDATECHECK === undefined) childEnv.POWERSHELL_UPDATECHECK = 'Off'
      }
      Object.assign(childEnv, launcherEnv)
      if (cancelChannel) {
        childEnv.UNITFLOW_WIN_CANCEL_FILE = cancelChannel.file
        childEnv.UNITFLOW_WIN_CANCEL_NONCE = cancelChannel.nonce
      }
      handedOff = true
      process.exitCode = await runStagedWindowsLauncher({
        launchVector,
        env: childEnv,
        payloadFile,
        payloadIdentity,
      })
    } finally {
      if (!handedOff && payloadFile && payloadIdentity) {
        cleanupStagedPayloadWithRetry(payloadFile, payloadIdentity, { kind: 'inner' })
      }
    }
  } finally {
    if (outerPayloadIdentity && outerPayloadFile) {
      const outcome = cleanupStagedPayloadWithRetry(outerPayloadFile, outerPayloadIdentity, { kind: 'outer' })
      if (outcome.status !== 'retry') {
        outerPayloadIdentity = null
      }
    }
  }
}

if (process.argv[1] && path.relative(process.argv[1], fileURLToPath(import.meta.url)) === '') {
  main().catch(error => { console.error('unitflow sandbox:', error.message); process.exitCode = 125 })
}
