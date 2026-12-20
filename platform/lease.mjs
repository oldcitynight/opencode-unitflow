// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { randomUUID } from 'node:crypto'
import { performance } from 'node:perf_hooks'
import { spawnSync } from 'node:child_process'
import { DatabaseSync } from 'node:sqlite'
import { GraphError } from 'unitflow-core/graph'
import { assertNoReparse, openNoFollow } from './fs.mjs'

const same = (a, b) => a && b && a.dev === b.dev && a.ino === b.ino
const sameIncompleteState = (a, b) =>
  same(a, b) && a.size === b.size && a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs
export const supportsDurableLease = (platform = process.platform) => ['linux', 'win32', 'darwin'].includes(platform)
const reject = (code, message = code) => { throw new GraphError(code, message) }
const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/
function command(executable, args) {
  const result = spawnSync(executable, args, { encoding: 'utf8', timeout: 5000, windowsHide: true,
    env: { ...process.env, LC_ALL: 'C' } })
  return result.status === 0 ? result.stdout.trim() || undefined : undefined
}
function powershell(expression) {
  if (!process.env.SystemRoot) return
  const exe = path.join(process.env.SystemRoot, 'System32/WindowsPowerShell/v1.0/powershell.exe')
  return command(exe, ['-NoProfile', '-NonInteractive', '-Command', expression])
}
function startToken(pid) {
  if (process.platform === 'linux') {
    try {
      const stat = fs.readFileSync('/proc/' + pid + '/stat', 'utf8')
      // comm may contain spaces and parentheses. Field 3 follows its final ')'.
      return stat.slice(stat.lastIndexOf(')') + 2).split(' ')[19]
    } catch { return }
  }
  if (process.platform === 'darwin') return command('/bin/ps', ['-p', String(pid), '-o', 'lstart='])
  if (process.platform === 'win32') return powershell(`(Get-Process -Id ${pid} -ErrorAction Stop).StartTime.ToUniversalTime().Ticks`)
}
let processOwner
function localIdentity() {
  if (processOwner) return processOwner
  const owner = { host: os.hostname(), pid: process.pid, start: startToken(process.pid) }
  if (process.platform === 'linux') {
    try { owner.boot = fs.readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim() } catch {}
    try { owner.pidNamespace = fs.readlinkSync('/proc/self/ns/pid') } catch {}
    try { owner.machine = fs.readFileSync('/etc/machine-id', 'utf8').trim() } catch {}
  } else if (process.platform === 'darwin') {
    owner.boot = command('/usr/sbin/sysctl', ['-n', 'kern.bootsessionuuid'])
  } else if (process.platform === 'win32') {
    owner.boot = powershell('(Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime.ToUniversalTime().Ticks')
  }
  processOwner = owner
  return owner
}

function staleOwner(prior, current) {
  // DSH R16 #8: Normalize `boot`/`bootId`, `machine`/`machineId`, and `acquiredAt`/`createdAt`
  // AND compare `boot`/`bootId` ONLY when the owner record belongs to the SAME host/machine;
  // a foreign host or machine owner record is always treated as potentially LIVE (`return false`).
  const priorBoot = prior.boot ?? prior.bootId
  const priorMachine = prior.machine ?? prior.machineId
  const priorAcquiredAt = prior.acquiredAt ?? prior.createdAt
  // A Linux boot UUID is shared by containers on the same kernel. Hostnames
  // and PID namespaces can change across a container restart.
  const sameKernel = process.platform === 'linux' && current.boot && priorBoot === current.boot
  if (!sameKernel) {
    if (priorMachine && current.machine && priorMachine !== current.machine) return false
    if (prior.host !== current.host && !(priorMachine && priorMachine === current.machine)) return false
    if (priorBoot && current.boot && priorBoot !== current.boot) return true
  }
  // Only a local owner that actually acquired this same kernel gate is fenced
  // by our acquisition. Remote owners and wx-only owners may still be live.
  if (current.backend !== 'wx' && current.backend === prior.backend) return true
  if (prior.pidNamespace !== current.pidNamespace) return false
  try { process.kill(prior.pid, 0) } catch (error) { return error.code === 'ESRCH' }
  if (prior.start) {
    const start = prior.pid === current.pid ? current.start : startToken(prior.pid)
    return Boolean(start && String(prior.start) !== String(start))
  }
  // Older sentinels have only acquiredAt. A process born after that instant
  // cannot be their owner, including after reboot. Allow for ps rounding.
  if (!Number.isSafeInteger(priorAcquiredAt)) return false
  let birth
  if (process.platform === 'win32') {
    const ticks = prior.pid === current.pid ? current.start : startToken(prior.pid)
    // .NET DateTime.Ticks counts 100ns intervals since 0001-01-01T00:00:00Z
    // (62135596800000 ms before Unix epoch 1970-01-01T00:00:00Z).
    if (ticks && /^\d+$/.test(ticks)) birth = Number(BigInt(ticks) / 10000n) - 62135596800000
  } else {
    birth = Date.parse(command('/bin/ps', ['-p', String(prior.pid), '-o', 'lstart=']))
  }
  return birth > priorAcquiredAt + 2000
}

function unlinkLease(file, platform) {
  for (let attempt = 0; ; attempt++) {
    try { fs.unlinkSync(file); return } catch (error) {
      if (platform !== 'win32' || attempt >= 5 || !['EPERM', 'EBUSY', 'EACCES'].includes(error.code)) throw error
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5 * 2 ** attempt)
    }
  }
}

function readOwnerRecord(file, invalid, allowCorrupt = false) {
  let fd
  try { fd = openNoFollow(file, fs.constants.O_RDONLY) }
  catch (e) {
    if (e.code === 'ENOENT') return null
    if (e.code === 'ELOOP') reject(invalid)
    throw e
  }
  try {
    const stat = fs.fstatSync(fd, { bigint: true })
    if (!stat.isFile() || stat.size > 4096n) reject(invalid)
    const incompleteRecord = () => {
      const after = fs.fstatSync(fd, { bigint: true })
      const mutated = !sameIncompleteState(stat, after)
      return { owner: { incomplete: true, mutated, stat: after, mtimeMs: Number(after.mtimeMs) }, stat: after }
    }
    // Pi R11 #1: Keep fs.readFileSync OUTSIDE the JSON.parse catch so transient
    // OS/FS read errors (EIO, ESTALE, EACCES, EPERM, EBUSY, etc.) propagate and
    // NEVER misclassify a live wx lease as `incomplete` / reclaimable!
    const raw = fs.readFileSync(fd, 'utf8')
    let data
    try { data = JSON.parse(raw) } catch (parseError) {
      if (!(parseError instanceof SyntaxError)) throw parseError
      return incompleteRecord()
    }
    if (!data || typeof data !== 'object' || !uuid.test(data.token) || !Number.isSafeInteger(data.pid) || data.pid < 1 || !data.host) {
      if (allowCorrupt) return incompleteRecord()
      reject(invalid)
    }
    return { owner: data, stat }
  } finally { fs.closeSync(fd) }
}

function readOwner(file, invalid) {
  return readOwnerRecord(file, invalid)?.owner ?? null
}

function readPinnedOwner(fd, stat, invalid) {
  if (!stat.isFile() || stat.nlink !== 1n || stat.size < 1n || stat.size > 4096n) reject(invalid)
  const expected = Number(stat.size)
  const buffer = Buffer.allocUnsafe(expected)
  let offset = 0
  while (offset < expected) {
    const bytes = fs.readSync(fd, buffer, offset, expected - offset, offset)
    if (bytes === 0) break
    offset += bytes
  }
  let data
  try { data = JSON.parse(buffer.subarray(0, offset).toString('utf8')) } catch (parseError) {
    if (!(parseError instanceof SyntaxError)) throw parseError
    reject(invalid)
  }
  if (!data || typeof data !== 'object' || data.aborted === true || !uuid.test(data.token) || !Number.isSafeInteger(data.pid) || data.pid < 1 || !data.host) reject(invalid)
  return data
}

function recoverableIncomplete(prior, metadata, incompleteGraceMs) {
  if (prior.mutated) return false
  // Holding the exclusive kernel lock gate (flock/LockFileEx) proves no live
  // kernel-gated claimant is writing this sentinel. For wx-only acquisition,
  // allow a short grace window so a live writer between wx open and write is
  // not disturbed, then reclaim crashed empty/truncated claims.
  if (metadata.backend !== 'wx') return true
  return Date.now() - prior.mtimeMs >= incompleteGraceMs
}

const DEFAULT_FLOCK_CANDIDATES = ['/usr/bin/flock', '/opt/homebrew/bin/flock', '/usr/local/bin/flock']

/**
 * Pi R12 #6: Read-only probe to determine whether a live process currently
 * holds `file`'s lease (via its `.owner` sentinel metadata or live POSIX flock)
 * WITHOUT creating or mutating any files on disk.
 */
export function hasLiveFileLeaseOwner(file, {
  invalid = 'LOCK_OWNERSHIP_CHANGED',
  platform = process.platform,
  flock = DEFAULT_FLOCK_CANDIDATES.find(f => fs.existsSync(f)),
  incompleteGraceMs = 5000,
} = {}) {
  const sentinel = file + '.owner'
  const record = readOwnerRecord(sentinel, invalid, true)
  if (record) {
    const prior = record.owner
    if (prior.incomplete) {
      if (!recoverableIncomplete(prior, { backend: 'wx' }, incompleteGraceMs)) return true
    } else if (prior.aborted !== true) {
      if (!staleOwner(prior, { ...localIdentity(), backend: 'wx' })) return true
    }
  }
  if (platform !== 'win32' && process.platform !== 'win32' && flock) {
    const st = fs.lstatSync(file, { throwIfNoEntry: false })
    if (st && st.isFile() && !st.isSymbolicLink()) {
      let probeFd
      try {
        probeFd = openNoFollow(file, fs.constants.O_RDONLY)
      } catch (error) {
        if (['ENOENT', 'EACCES', 'EPERM', 'EROFS'].includes(error?.code)) return false
        throw error
      }
      try {
        const result = spawnSync(flock, ['-x', '-n', '3'], {
          stdio: ['ignore', 'ignore', 'ignore', probeFd],
          timeout: 5000,
        })
        if (result.status === 1) return true
      } finally {
        fs.closeSync(probeFd)
      }
    }
  }
  return false
}

// Elect one reaper per *dead ownership token* (or per incomplete inode). Two
// stale readers can never unlink a replacement. A reaper killed during recovery
// is recovered by the same protocol on its own unique token or inode.
function claim(file, metadata, publish, busy, invalid, platform, incompleteGraceMs, depth = 0, allowCorrupt = false) {
  if (depth > 8) reject(busy)
  const unlinkOwnedReaper = reaper => {
    try {
      if (readOwner(reaper, invalid)?.token === metadata.token) unlinkLease(reaper, platform)
    } catch (error) { if (error.code !== 'ENOENT') throw error }
  }
  for (let attempt = 0; attempt < 3; attempt++) {
    try { return publish(file, depth) }
    catch (error) { if (error.code !== 'EEXIST') throw error }
    const priorRecord = readOwnerRecord(file, invalid, allowCorrupt)
    if (!priorRecord) continue
    const prior = priorRecord.owner
    if (prior.incomplete) {
      if (!recoverableIncomplete(prior, metadata, incompleteGraceMs)) reject(busy, 'Owner metadata incomplete')
      const reaper = file + '.reap-incomplete-' + prior.stat.dev + '-' + prior.stat.ino
      claim(reaper, metadata, publish, busy, invalid, platform, incompleteGraceMs, depth + 1, true)
      try {
        const current = readOwnerRecord(file, invalid, allowCorrupt)
        if (current && same(current.stat, prior.stat) && (
          (current.owner.incomplete && !current.owner.mutated && sameIncompleteState(current.stat, prior.stat)) ||
          current.owner.aborted === true
        )) {
          unlinkLease(file, platform)
        }
      } finally { unlinkOwnedReaper(reaper) }
      continue
    }
    if (prior.aborted === true) {
      // An aborted wx sentinel synchronizes on the SAME per-inode reaper lock
      // as incomplete-reapers so no unlink can ever race an active reaper.
      const reaper = file + '.reap-incomplete-' + priorRecord.stat.dev + '-' + priorRecord.stat.ino
      claim(reaper, metadata, publish, busy, invalid, platform, incompleteGraceMs, depth + 1, true)
      try {
        const current = readOwnerRecord(file, invalid, allowCorrupt)
        if (current && same(current.stat, priorRecord.stat) && current.owner.aborted === true && current.owner.token === prior.token) {
          unlinkLease(file, platform)
        }
      } finally { unlinkOwnedReaper(reaper) }
      continue
    }
    if (!staleOwner(prior, metadata)) reject(busy)
    const incompleteReaper = file + '.reap-incomplete-' + priorRecord.stat.dev + '-' + priorRecord.stat.ino
    let ownedIncompleteReaper = false
    const incompleteReaperRecord = readOwnerRecord(incompleteReaper, invalid, true)
    if (incompleteReaperRecord) {
      const reaperOwner = incompleteReaperRecord.owner
      const deadReaper = reaperOwner.incomplete
        ? recoverableIncomplete(reaperOwner, metadata, incompleteGraceMs)
        : (reaperOwner.aborted === true || staleOwner(reaperOwner, metadata))
      if (!deadReaper) reject(busy)
      claim(incompleteReaper, metadata, publish, busy, invalid, platform, incompleteGraceMs, depth + 1, true)
      ownedIncompleteReaper = true
    }
    try {
      const reaper = file + '.reap-' + prior.token
      claim(reaper, metadata, publish, busy, invalid, platform, incompleteGraceMs, depth + 1, true)
      try {
        if (ownedIncompleteReaper) {
          if (readOwner(incompleteReaper, invalid)?.token !== metadata.token) reject(busy)
        } else if (fs.lstatSync(incompleteReaper, { throwIfNoEntry: false })) {
          reject(busy)
        }
        const current = readOwnerRecord(file, invalid, allowCorrupt)
        if (current && same(current.stat, priorRecord.stat) && current.owner.token === prior.token) unlinkLease(file, platform)
      } finally { unlinkOwnedReaper(reaper) }
    } finally {
      if (ownedIncompleteReaper) unlinkOwnedReaper(incompleteReaper)
    }
  }
  reject(busy)
}

function windowsLock(file, busy, invalid) {
  // The Windows SQLite VFS acquires LockFileEx on a persistent, zero-byte
  // guard. Never open and close another raw fd on an active SQLite inode.
  const prior = fs.lstatSync(file, { throwIfNoEntry: false, bigint: true })
  if (prior) {
    assertNoReparse(file)
    if (!prior.isFile() || prior.nlink !== 1n || prior.size) reject(invalid)
  }
  const sqliteFile = process.platform === 'win32' && file.length >= 240 && !file.startsWith('\\\\?\\')
    ? path.win32.toNamespacedPath(file)
    : file
  const db = new DatabaseSync(sqliteFile)
  try {
    const pin = fs.lstatSync(file, { bigint: true })
    assertNoReparse(file)
    if (!pin.isFile() || pin.nlink !== 1n || pin.size || (prior && !same(pin, prior))) reject(invalid)
    if (!prior) fs.chmodSync(file, 0o600)
    db.exec('PRAGMA journal_mode=MEMORY; BEGIN EXCLUSIVE')
    db.prepare('PRAGMA schema_version').get()
    return db
  } catch (e) {
    db.close()
    if ([5, 6].includes(e.errcode & 255)) reject(busy)
    // IOERR_LOCK / IOERR_RDLOCK on volumes without byte-range locking.
    if ([3850, 2314].includes(e.errcode)) return null
    throw e
  }
}

export function acquireFileLease(file, { busy = 'DIRECT_EXECUTION_LEASE_HELD', invalid = 'LOCK_OWNERSHIP_CHANGED',
  unavailable = 'DIRECT_EXECUTION_LEASE_UNAVAILABLE', platform = process.platform, flock = ['/usr/bin/flock', '/opt/homebrew/bin/flock', '/usr/local/bin/flock'].find(f => fs.existsSync(f)),
  nativeLock = true, heartbeatMs = 30000, incompleteGraceMs = 5000 } = {}) {
  if (!supportsDurableLease(platform)) reject(unavailable)
  const metadata = { ...localIdentity(), token: randomUUID(), acquiredAt: Date.now() }
  const sentinel = file + '.owner', candidate = sentinel + '.' + metadata.token
  let fd, gate, owner, published = false, sentinelRemoved = false, temporary = false, timer
  const checkFile = () => {
    const st = fs.fstatSync(fd, { bigint: true })
    if (!st.isFile() || st.nlink !== 1n || st.size || !same(st, fs.lstatSync(file, { throwIfNoEntry: false, bigint: true }))) reject(invalid)
  }
  function cleanup() {
    clearInterval(timer)
    try {
      if (owner !== undefined) {
        const curOwner = owner
        owner = undefined
        fs.closeSync(curOwner)
      }
      // Pi R12 #5: Track `sentinelRemoved` separately from `fd` closure so if a
      // first `release()` hits transient EIO reading/unlinking `.owner`, a retry
      // `release()` re-opens `.owner` read-only, verifies our `token`, unlinks
      // `.owner`, and marks `sentinelRemoved = true`.
      if (published && !sentinelRemoved) {
        const current = readOwner(sentinel, invalid)
        if (current === null) {
          sentinelRemoved = true
        } else if (current.token === metadata.token) {
          try {
            unlinkLease(sentinel, platform)
          } catch (unlinkError) {
            if (unlinkError?.code !== 'ENOENT') throw unlinkError
          }
          sentinelRemoved = true
        } else {
          // Sentinel belongs to a different owner; never unlink theirs.
          sentinelRemoved = true
        }
      }
    } finally {
      try {
        if (temporary) {
          try {
            unlinkLease(candidate, platform)
          } catch (unlinkError) {
            if (unlinkError?.code !== 'ENOENT') throw unlinkError
          }
          temporary = false
        }
      } finally {
        try {
          if (gate) {
            const curGate = gate
            gate = undefined
            curGate.close()
          }
        } finally {
          if (fd !== undefined) {
            const curFd = fd
            fd = undefined
            fs.closeSync(curFd)
          }
        }
      }
    }
  }
  try {
    try { fd = openNoFollow(file, fs.constants.O_RDWR | fs.constants.O_CREAT) }
    catch (e) {
      if (e.code === 'EISDIR') reject(busy)
      if (e.code === 'ELOOP') reject(invalid)
      throw e
    }
    checkFile()
    // [OC R10 #17] Ensure newly created lock files stay owner-readable/writable
    // even under restrictive umasks (e.g. 0400 stripping owner-read).
    if (process.platform !== 'win32') {
      const lockStat = fs.fstatSync(fd)
      if ((lockStat.mode & 0o600) !== 0o600) {
        fs.fchmodSync(fd, (lockStat.mode & 0o777) | 0o600)
      }
    }
    let backend = 'wx'
    if (nativeLock && platform === 'win32') {
      gate = windowsLock(file + '.gate', busy, invalid)
      if (gate) backend = 'LockFileEx'
    } else if (nativeLock && flock) {
      const result = spawnSync(flock, ['-x', '-n', '3'], { stdio: ['ignore', 'ignore', 'ignore', fd], timeout: 5000 })
      if (result.status === 1) reject(busy)
      if (result.status === 0) backend = 'flock'
      else if (result.error?.code !== 'ENOENT') reject(unavailable)
    }
    // wx pins the owner inode. Write+fsync complete metadata to a sibling temp
    // file first, then publish atomically via hard link when supported.
    metadata.backend = backend
    const candidateFd = fs.openSync(candidate, 'wx', 0o600)
    temporary = true
    try {
      if (process.platform !== 'win32') fs.fchmodSync(candidateFd, 0o600)
      fs.writeFileSync(candidateFd, JSON.stringify(metadata))
      fs.fsyncSync(candidateFd)
    } finally { fs.closeSync(candidateFd) }
    const publish = (target, depth = 0) => {
      try { fs.linkSync(candidate, target) }
      catch (error) {
        if (!['EPERM', 'ENOTSUP', 'ENOSYS', 'EOPNOTSUPP', 'EXDEV'].includes(error.code)) throw error
        // On a volume without hard links use the target's atomic wx creation.
        // An empty/truncated file left by a crash between open and write is
        // recovered by claim() under the kernel gate or after incompleteGraceMs.
        // Bound wx open -> fsync -> verify to strictly < incompleteGraceMs / 2
        // AND cross-check the per-inode reaper sentinel so no reaper can ever
        // unlink a sentinel whose creator succeeded.
        const maxPublishMs = incompleteGraceMs / 2
        const createdAtMono = performance.now()
        const handle = fs.openSync(target, 'wx', 0o600)
        let createdStat, writtenStat, reaperPath, racedWithReaper = false, handleOpen = true
        const closeHandle = () => {
          if (handleOpen) { handleOpen = false; fs.closeSync(handle) }
        }
        const markAborted = () => {
          if (!handleOpen) return
          try {
            const buf = Buffer.from(JSON.stringify({ ...metadata, aborted: true }), 'utf8')
            let written = 0
            while (written < buf.length) {
              written += fs.writeSync(handle, buf, written, buf.length - written, written)
            }
            fs.ftruncateSync(handle, buf.length)
            fs.fsyncSync(handle)
          } catch {}
        }
        const retractAborted = () => {
          if (!createdStat || !reaperPath) return false
          const waitBudgetMs = Math.min(Math.max(Math.ceil(incompleteGraceMs), 50), 250)
          const deadline = performance.now() + waitBudgetMs
          let acquired = false
          while (true) {
            try {
              claim(reaperPath, metadata, publish, busy, invalid, platform, incompleteGraceMs, depth + 1, true)
              acquired = true
              break
            } catch (err) {
              if (err?.code !== busy || performance.now() >= deadline) break
              Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5)
            }
          }
          if (!acquired) return false
          try {
            const live = fs.lstatSync(target, { throwIfNoEntry: false, bigint: true })
            if (same(createdStat, live)) {
              const current = readOwnerRecord(target, invalid)
              if (current && same(createdStat, current.stat) && (
                current.owner.token === metadata.token || current.owner.incomplete
              )) {
                unlinkLease(target, platform)
              }
            }
          } finally {
            try {
              if (readOwner(reaperPath, invalid)?.token === metadata.token) unlinkLease(reaperPath, platform)
            } catch (e) { if (e.code !== 'ENOENT') throw e }
          }
          return true
        }
        const checkReaperBarrier = () => {
          const reaperRecord = readOwnerRecord(reaperPath, invalid, true)
          if (!reaperRecord) return
          const reaperOwner = reaperRecord.owner
          const deadReaper = reaperOwner.incomplete
            ? recoverableIncomplete(reaperOwner, metadata, incompleteGraceMs)
            : (reaperOwner.aborted === true || staleOwner(reaperOwner, metadata))
          if (deadReaper) {
            throw Object.assign(Error('Lease wx publish encountered stale incomplete reaper'), {
              code: 'EEXIST',
              lostRace: true,
              abortOwned: true,
            })
          }
          racedWithReaper = true
          reject(busy)
        }
        try {
          if (process.platform !== 'win32') fs.fchmodSync(handle, 0o600)
          createdStat = fs.fstatSync(handle, { bigint: true })
          reaperPath = target + '.reap-incomplete-' + createdStat.dev + '-' + createdStat.ino
          fs.writeFileSync(handle, JSON.stringify(metadata))
          fs.fsyncSync(handle)
          writtenStat = fs.fstatSync(handle, { bigint: true })
          const liveStat = fs.lstatSync(target, { throwIfNoEntry: false, bigint: true })
          // Verify our written fd is STILL the live directory entry at target
          // (not unlinked & replaced by another writer during a pause).
          if (!writtenStat.isFile() || writtenStat.nlink !== 1n || !same(writtenStat, liveStat)) {
            throw Object.assign(Error('Lease sentinel unlinked during wx publish'), { code: 'EEXIST', lostRace: true })
          }
          // Dekker barrier: if a reaper already published the per-inode
          // incomplete-reaper lock before we verified, abort ownership and
          // retract our own abandoned sentinel once the reaper releases its lock
          // (or immediately reclaim & retry if the reaper process is dead).
          checkReaperBarrier()
          const elapsedMono = performance.now() - createdAtMono
          const writtenMtimeDelta = Number(writtenStat.mtimeMs) - Number(createdStat.mtimeMs)
          if (
            !(elapsedMono < maxPublishMs) ||
            writtenStat.mtimeNs < createdStat.mtimeNs ||
            !(writtenMtimeDelta < maxPublishMs)
          ) {
            throw Object.assign(Error('Lease wx publish exceeded incomplete grace safety margin'), {
              code: 'EEXIST',
              lostRace: true,
              abortOwned: true,
            })
          }
          // Verify the published path still points to our inode AND holds our token,
          // no reaper claimed our inode, and total duration stayed within margin.
          const record = readOwnerRecord(target, invalid)
          if (!record || record.owner.incomplete || !same(writtenStat, record.stat) || record.owner.token !== metadata.token) {
            throw Object.assign(Error('Lease sentinel superseded during wx publish'), { code: 'EEXIST', lostRace: true })
          }
          checkReaperBarrier()
          const postVerifyMono = performance.now() - createdAtMono
          const postVerifyMtimeDelta = Number(record.stat.mtimeMs) - Number(createdStat.mtimeMs)
          if (!(postVerifyMono < maxPublishMs) || !(postVerifyMtimeDelta < maxPublishMs)) {
            throw Object.assign(Error('Lease wx publish verification exceeded incomplete grace safety margin'), {
              code: 'EEXIST',
              lostRace: true,
              abortOwned: true,
            })
          }
          closeHandle()
        } catch (writeError) {
          if (racedWithReaper || writeError.abortOwned || (!writeError.lostRace && createdStat)) {
            markAborted()
          }
          closeHandle()
          if (racedWithReaper) {
            retractAborted()
            throw writeError
          }
          if (writeError.abortOwned && createdStat && reaperPath) {
            if (!retractAborted()) reject(busy)
            throw writeError
          }
          if (!writeError.lostRace && createdStat) {
            if (reaperPath) {
              retractAborted()
            } else {
              const current = fs.lstatSync(target, { throwIfNoEntry: false, bigint: true })
              if (same(createdStat, current)) {
                try { unlinkLease(target, platform) } catch {}
              }
            }
          }
          throw writeError
        } finally {
          closeHandle()
        }
      }
    }
    claim(sentinel, metadata, publish, busy, invalid, platform, incompleteGraceMs)
    published = true
    unlinkLease(candidate, platform)
    temporary = false
    owner = openNoFollow(sentinel, fs.constants.O_RDWR)
    const check = () => {
      checkFile()
      const ownerStat = fs.fstatSync(owner, { bigint: true })
      const liveStat = fs.lstatSync(sentinel, { throwIfNoEntry: false, bigint: true })
      if (!same(ownerStat, liveStat)) reject(invalid)
      const pinned = readPinnedOwner(owner, ownerStat, invalid)
      if (pinned.token !== metadata.token) reject(invalid)
    }
    check()
    timer = setInterval(() => { try { const now = new Date(); fs.futimesSync(owner, now, now) } catch {} }, heartbeatMs)
    timer.unref()
    return {
      backend,
      check,
      release() {
        if (fd !== undefined) {
          try { check() } finally { cleanup() }
        } else if (published && !sentinelRemoved) {
          cleanup()
        }
      },
    }
  } catch (error) { cleanup(); throw error }
}
