// SPDX-License-Identifier: GPL-3.0-only
import { isRealPath, openNoFollow, syncDirectory as directorySync, atomicRename, publishExclusiveFile } from '../platform/fs.mjs'
import fs from 'node:fs'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { pathToFileURL } from 'node:url'
import { randomUUID, createHash } from 'node:crypto'
import { zstdCompressSync, zstdDecompressSync } from 'node:zlib'
import {
  privateFile,
  reconcileStrandedRestoreHardLinks,
  sha256,
  sqliteLockContention,
  storageError,
  withStorageLock,
} from './workflow-database.mjs'
import { managedRecordDirectory } from './workflow-record-paths.mjs'

const groupBytes = 64 * 1024,
  segmentBytes = 8 * 1024 * 1024
const empty = () => ({ version: 1, generations: [], objects: {} })
// DSH R14 #6: Explicit transient OS/FS and SQLite error classification so
// `ESTALE` and other transient POSIX errors ALWAYS propagate cleanly during
// segment verification, reuse, delta base decoding, and compaction (never
// misclassified as `WORKFLOW_BACKUP_BLOCK_CHANGED` and never rewriting/deleting
// a healthy segment).
const TRANSIENT_BACKUP_IO_CODES = new Set([
  'ESTALE',
  'EAGAIN',
  'EWOULDBLOCK',
  'ETIMEDOUT',
  'EINTR',
  'EBUSY',
  'EMFILE',
  'ENFILE',
  'ENOMEM',
  'EIO',
  'EACCES',
  'EPERM',
  'ENOSPC',
  'ERR_MEMORY_ALLOCATION_FAILED',
])
const TRANSIENT_SQLITE_PRIMARY_CODES = new Set([
  3,  // SQLITE_PERM
  5,  // SQLITE_BUSY
  6,  // SQLITE_LOCKED
  7,  // SQLITE_NOMEM
  8,  // SQLITE_READONLY
  10, // SQLITE_IOERR
  13, // SQLITE_FULL
  14, // SQLITE_CANTOPEN
])
function isTransientBackupIoError(error) {
  if (!error || typeof error !== 'object') return false
  if (typeof error.code === 'string' && TRANSIENT_BACKUP_IO_CODES.has(error.code)) return true
  if (Number.isInteger(error.errcode) && TRANSIENT_SQLITE_PRIMARY_CODES.has(error.errcode & 255)) return true
  return false
}
const DEFINITE_BACKUP_DAMAGE_CODES = new Set([
  'ENOENT',
  'WORKFLOW_BACKUP_BLOCK_CHANGED',
  'WORKFLOW_BACKUP_PIN_CHANGED',
  'WORKFLOW_BACKUP_PIN_MISSING',
  'WORKFLOW_BACKUP_TRUNCATED',
  'WORKFLOW_BACKUP_SEGMENT_INVALID',
  'WORKFLOW_BACKUP_BASE_INVALID',
  'WORKFLOW_BACKUP_MANIFEST_INVALID',
  'WORKFLOW_BACKUP_CONTENT_CHANGED',
])
function isDefiniteBackupDamage(error) {
  if (isTransientBackupIoError(error)) return false
  return Boolean(error && typeof error.code === 'string' && DEFINITE_BACKUP_DAMAGE_CODES.has(error.code))
}
function manifest(dir) {
  const file = path.join(dir, 'manifest.json')
  let raw
  try {
    privateFile(file)
    raw = fs.readFileSync(file, 'utf8')
  } catch (error) {
    if (error?.code === 'ENOENT') {
      // Fail closed if backup segment files already exist without a manifest:
      // never treat a missing manifest alongside live segments as an empty repo.
      const entries = fs.readdirSync(dir)
      if (entries.some(name => /^part-[a-f0-9-]{36}$/.test(name))) {
        storageError('WORKFLOW_BACKUP_MANIFEST_MISSING')
      }
      return empty()
    }
    throw error
  }
  const { content, checksum } = JSON.parse(raw)
  if (content?.version !== 1 || sha256(JSON.stringify(content)) !== checksum)
    storageError('WORKFLOW_BACKUP_MANIFEST_INVALID')
  return content
}
function publish(dir, content, { onManifestRenamed } = {}) {
  const tmp = path.join(dir, '.manifest-' + randomUUID())
  let fd = fs.openSync(tmp, 'wx', 0o600)
  let published = false
  try {
    try {
      fs.writeFileSync(fd, JSON.stringify({ content, checksum: sha256(JSON.stringify(content)) }))
      fs.fsyncSync(fd)
    } finally {
      const cur = fd
      fd = undefined
      fs.closeSync(cur)
    }
    atomicRename(tmp, path.join(dir, 'manifest.json'))
    published = true
    onManifestRenamed?.()
    directorySync(dir)
  } finally {
    if (!published) {
      try { fs.unlinkSync(tmp) } catch {}
    }
  }
}
function segment(dir, name) {
  if (!/^part-[a-f0-9-]{36}$/.test(name)) storageError('WORKFLOW_BACKUP_SEGMENT_INVALID')
  return path.join(dir, name)
}
function readBlock(dir, obj) {
  if (
    !obj ||
    !Number.isSafeInteger(obj.n) ||
    obj.n < 1 ||
    obj.n > groupBytes ||
    !Number.isSafeInteger(obj.at) ||
    obj.at < 0 ||
    obj.at + obj.n > segmentBytes
  )
    storageError('WORKFLOW_BACKUP_SEGMENT_INVALID')
  const fd = openNoFollow(segment(dir, obj.part), fs.constants.O_RDONLY)
  const bytes = Buffer.alloc(obj.n)
  try {
    let offset = 0
    while (offset < bytes.length) {
      const read = fs.readSync(fd, bytes, offset, bytes.length - offset, obj.at + offset)
      if (read <= 0) storageError('WORKFLOW_BACKUP_TRUNCATED')
      offset += read
    }
  } finally {
    fs.closeSync(fd)
  }
  return bytes
}
function xorBlocks(left, right) {
  if (left.length !== right.length) storageError('WORKFLOW_BACKUP_BLOCK_CHANGED')
  const delta = Buffer.allocUnsafe(left.length)
  for (let i = 0; i < delta.length; i++) delta[i] = left[i] ^ right[i]
  return delta
}
function decodeFull(dir, object) {
  if (!object || object.base || ![0, 1].includes(object.codec)) storageError('WORKFLOW_BACKUP_BASE_INVALID')
  const bytes = readBlock(dir, object)
  if (!object.codec) return bytes
  try {
    return zstdDecompressSync(bytes, { maxOutputLength: groupBytes })
  } catch (error) {
    if (isTransientBackupIoError(error)) throw error
    storageError('WORKFLOW_BACKUP_BLOCK_CHANGED')
  }
}
function restoreBlock(dir, objects, key) {
  const row = objects[key]
  if (!row?.base) return decodeFull(dir, row)
  if (row.codec !== 2 || !/^[a-f0-9]{64}$/.test(row.base)) storageError('WORKFLOW_BACKUP_BASE_INVALID')
  const base = decodeFull(dir, objects[row.base])
  if (sha256(base) !== row.base) storageError('WORKFLOW_BACKUP_BLOCK_CHANGED')
  const deltaBytes = readBlock(dir, row)
  let delta
  try {
    delta = zstdDecompressSync(deltaBytes, { maxOutputLength: groupBytes })
  } catch (error) {
    if (isTransientBackupIoError(error)) throw error
    storageError('WORKFLOW_BACKUP_BLOCK_CHANGED')
  }
  return xorBlocks(base, delta)
}
function verifyGenerationBlocks(dir, objects, gen) {
  const keys = new Set(gen.groups)
  for (const key of [...keys]) {
    const row = objects[key]
    if (!row) storageError('WORKFLOW_BACKUP_BLOCK_CHANGED')
    if (row.base) keys.add(row.base)
  }
  for (const key of keys) {
    const decoded = restoreBlock(dir, objects, key)
    if (sha256(decoded) !== key) storageError('WORKFLOW_BACKUP_BLOCK_CHANGED')
  }
}
function writer(dir) {
  let fd,
    part,
    pos = 0
  const createdParts = new Set()
  function close() {
    if (fd !== undefined) {
      const cur = fd
      fd = undefined
      try {
        fs.fsyncSync(cur)
      } finally {
        fs.closeSync(cur)
      }
    }
  }
  return {
    createdParts,
    close,
    add(bytes, codec) {
      if (fd === undefined || pos + bytes.length > segmentBytes) {
        close()
        part = 'part-' + randomUUID()
        // Record newly opened part BEFORE opening/writing so ENOSPC on the first
        // block always cleans up the partial segment file.
        createdParts.add(part)
        fd = fs.openSync(segment(dir, part), 'wx', 0o600)
        pos = 0
      }
      const at = pos
      fs.writeFileSync(fd, bytes)
      pos += bytes.length
      return { part, at, n: bytes.length, codec }
    }
  }
}
function clean(dir, content) {
  const used = new Set(Object.values(content.objects).map((o) => o.part))
  for (const file of fs.readdirSync(dir))
    if ((/^part-[a-f0-9-]{36}$/.test(file) && !used.has(file)) || /^\.manifest-[a-f0-9-]{36}$/.test(file))
      fs.unlinkSync(path.join(dir, file))
}
// SQLite snapshots the committed database, including WAL pages. The backup
// lock serializes generation publication and pin reclamation.
export function backupWorkflow(db) {
  if (db.inTransaction) storageError('WORKFLOW_BACKUP_WRITER_ACTIVE')
  const dir = path.join(db.directory, 'recovery')
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
  if (!isRealPath(dir)) storageError('WORKFLOW_BACKUP_DIRECTORY_INVALID')
  return withBackupLock(dir, () => {
    try {
      const result = capture(db, dir)
      reclaimPins(db, manifest(dir))
      return result
    } catch (error) {
      if (sqliteLockContention(error)) storageError('WORKFLOW_BACKUP_CHECKPOINT_BUSY')
      throw error
    }
  })
}
function withBackupLock(dir, operation) {
  return withStorageLock(
    path.join(dir, '.backup.lock'),
    false,
    0,
    'WORKFLOW_BACKUP_CHECKPOINT_BUSY',
    operation
  )
}
function verifyReachablePinsForCapture(workflowDir, reachableRows) {
  if (!reachableRows.length) return
  const pinDir = path.join(workflowDir, 'media-pins')
  const pinDirStat = fs.lstatSync(pinDir, { throwIfNoEntry: false })
  if (!pinDirStat) storageError('WORKFLOW_BACKUP_PIN_MISSING')
  if (pinDirStat.isSymbolicLink() || !pinDirStat.isDirectory() || !isRealPath(pinDir)) {
    storageError('WORKFLOW_BACKUP_PIN_CHANGED')
  }
  for (const row of reachableRows) {
    if (!/^[a-f0-9]{64}$/.test(row.sha) || row.pin !== row.sha) {
      storageError('WORKFLOW_BACKUP_MANIFEST_INVALID')
    }
    const pin = path.join(pinDir, row.sha)
    const pinStat = fs.lstatSync(pin, { throwIfNoEntry: false })
    if (!pinStat) storageError('WORKFLOW_BACKUP_PIN_MISSING')
    if (pinStat.isSymbolicLink()) storageError('WORKFLOW_BACKUP_PIN_CHANGED')
    if (!pinStat.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    let handle
    try {
      handle = openNoFollow(pin, fs.constants.O_RDONLY)
    } catch (error) {
      if (error.code === 'ENOENT') storageError('WORKFLOW_BACKUP_PIN_MISSING')
      if (error.code === 'ELOOP') storageError('WORKFLOW_BACKUP_PIN_CHANGED')
      throw error
    }
    try {
      if (!isRealPath(pin)) storageError('WORKFLOW_BACKUP_PIN_CHANGED')
      const stat = fs.fstatSync(handle)
      if (!stat.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      if (stat.size !== row.size) storageError('WORKFLOW_BACKUP_PIN_CHANGED')
      if (sha256(fs.readFileSync(handle)) !== row.sha) storageError('WORKFLOW_BACKUP_PIN_CHANGED')
    } finally {
      const cur = handle
      handle = undefined
      fs.closeSync(cur)
    }
  }
}

function isLegacySchemaCorruptionError(error, primary) {
  if (primary === 11 || primary === 26) return true // SQLITE_CORRUPT | SQLITE_NOTADB
  if (primary === 1) {
    const msg = String(error?.message ?? '')
    return /no such (?:table|column)|malformed|not a database/i.test(msg)
  }
  return false
}

function deriveLegacyGenerationPins(recoveryDir, objects, gen, cache) {
  const cacheKey = `${gen?.id ?? ''}:${gen?.sha ?? ''}`
  if (cache?.has(cacheKey)) return cache.get(cacheKey)
  if (!gen || !Array.isArray(gen.groups) || !Number.isSafeInteger(gen.bytes) || typeof gen.sha !== 'string') {
    storageError('WORKFLOW_BACKUP_MANIFEST_INVALID')
  }
  const temp = path.join(recoveryDir, '.verify-legacy-' + randomUUID())
  let fd = fs.openSync(temp, 'wx', 0o600)
  const hash = createHash('sha256')
  try {
    let size = 0
    for (const key of gen.groups) {
      const raw = restoreBlock(recoveryDir, objects, key)
      if (sha256(raw) !== key) storageError('WORKFLOW_BACKUP_BLOCK_CHANGED')
      hash.update(raw)
      size += raw.length
      fs.writeFileSync(fd, raw)
    }
    if (size !== gen.bytes || hash.digest('hex') !== gen.sha) {
      storageError('WORKFLOW_BACKUP_CONTENT_CHANGED')
    }
    const cur = fd
    fd = undefined
    fs.closeSync(cur)
    const isLongWin32 = process.platform === 'win32' && temp.length >= 240
    const uri = pathToFileURL(temp)
    uri.search = isLongWin32 ? 'mode=ro&immutable=1&vfs=win32-longpath' : 'mode=ro&immutable=1'
    let snapshot
    try {
      try {
        snapshot = new DatabaseSync(uri.href, { readOnly: true })
      } catch (openErr) {
        const primary = Number.isInteger(openErr?.errcode) ? openErr.errcode & 255 : null
        if (isLongWin32 && (primary === 14 || primary === 10)) {
          snapshot = new DatabaseSync(path.win32.toNamespacedPath(temp), { readOnly: true })
        } else {
          throw openErr
        }
      }
    } catch (error) {
      const primary = Number.isInteger(error?.errcode) ? error.errcode & 255 : null
      if (primary !== null && TRANSIENT_SQLITE_PRIMARY_CODES.has(primary)) throw error
      if (primary === 11 || primary === 26) storageError('WORKFLOW_BACKUP_CONTENT_CHANGED')
      throw error
    }
    let reachableRows
    try {
      reachableRows = snapshot.prepare(
        'SELECT DISTINCT i.sha, i.pin, i.size FROM images i JOIN layout_images l ON l.image=i.id ORDER BY i.sha'
      ).all()
    } catch (error) {
      const primary = Number.isInteger(error?.errcode) ? error.errcode & 255 : null
      if (primary !== null && TRANSIENT_SQLITE_PRIMARY_CODES.has(primary)) throw error
      if (isLegacySchemaCorruptionError(error, primary)) storageError('WORKFLOW_BACKUP_CONTENT_CHANGED')
      throw error
    } finally {
      try { snapshot.close() } catch {}
    }
    if (
      reachableRows.some(
        row =>
          row.pin !== row.sha ||
          !/^[a-f0-9]{64}$/.test(row.sha) ||
          !Number.isSafeInteger(row.size) ||
          row.size < 0,
      )
    ) {
      storageError('WORKFLOW_BACKUP_MANIFEST_INVALID')
    }
    cache?.set(cacheKey, reachableRows)
    return reachableRows
  } finally {
    try {
      if (fd !== undefined) {
        const cur = fd
        fd = undefined
        try { fs.closeSync(cur) } catch {}
      }
    } finally {
      try { fs.unlinkSync(temp) } catch {}
    }
  }
}

function verifyGenerationPins(workflowDir, gen, { recoveryDir = null, objects = null, legacyPinCache = null } = {}) {
  if (gen.pins === undefined || gen.pins === null) {
    if (!recoveryDir || !objects) storageError('WORKFLOW_BACKUP_MANIFEST_INVALID')
    const derivedRows = deriveLegacyGenerationPins(recoveryDir, objects, gen, legacyPinCache)
    verifyReachablePinsForCapture(workflowDir, derivedRows)
    return
  }
  if (!Array.isArray(gen.pins)) storageError('WORKFLOW_BACKUP_MANIFEST_INVALID')
  if (!gen.pins.length) return
  const pinDir = path.join(workflowDir, 'media-pins')
  const pinDirStat = fs.lstatSync(pinDir, { throwIfNoEntry: false })
  if (!pinDirStat) storageError('WORKFLOW_BACKUP_PIN_MISSING')
  if (pinDirStat.isSymbolicLink() || !pinDirStat.isDirectory() || !isRealPath(pinDir)) {
    storageError('WORKFLOW_BACKUP_PIN_CHANGED')
  }
  for (const sha of gen.pins) {
    if (typeof sha !== 'string' || !/^[a-f0-9]{64}$/.test(sha)) {
      storageError('WORKFLOW_BACKUP_MANIFEST_INVALID')
    }
    const pin = path.join(pinDir, sha)
    const pinStat = fs.lstatSync(pin, { throwIfNoEntry: false })
    if (!pinStat) storageError('WORKFLOW_BACKUP_PIN_MISSING')
    if (pinStat.isSymbolicLink()) storageError('WORKFLOW_BACKUP_PIN_CHANGED')
    if (!pinStat.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    let handle
    try {
      handle = openNoFollow(pin, fs.constants.O_RDONLY)
    } catch (error) {
      if (error.code === 'ENOENT') storageError('WORKFLOW_BACKUP_PIN_MISSING')
      if (error.code === 'ELOOP') storageError('WORKFLOW_BACKUP_PIN_CHANGED')
      throw error
    }
    try {
      if (!isRealPath(pin)) storageError('WORKFLOW_BACKUP_PIN_CHANGED')
      const stat = fs.fstatSync(handle)
      if (!stat.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      if (sha256(fs.readFileSync(handle)) !== sha) storageError('WORKFLOW_BACKUP_PIN_CHANGED')
    } finally {
      const cur = handle
      handle = undefined
      fs.closeSync(cur)
    }
  }
}

function capture(db, dir) {
  db.check()
  for (const name of fs.readdirSync(dir)) {
    if (/^\.(?:snapshot|verify-legacy)-[a-f0-9-]{36}$/.test(name)) fs.unlinkSync(path.join(dir, name))
  }
  const image = path.join(dir, '.snapshot-' + randomUUID())
  const sqliteImage = process.platform === 'win32' && image.length >= 240 ? path.win32.toNamespacedPath(image) : image
  const temp = fs.openSync(image, 'wx', 0o600)
  fs.closeSync(temp)
  try {
    db.q('VACUUM INTO ?').run(sqliteImage)
    // Prune unreachable orphan image rows inside the isolated snapshot before
    // hashing and storing it, so every `images` row in the backed-up DB matches
    // the manifest `pins` set and cannot reference a later-reclaimed media pin.
    const snapshot = new DatabaseSync(sqliteImage)
    let reachableRows
    let pins
    try {
      snapshot.exec('PRAGMA journal_mode=MEMORY; PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF')
      const pruned = snapshot.prepare(
        'DELETE FROM images WHERE NOT EXISTS (SELECT 1 FROM layout_images WHERE image=images.id)'
      ).run()
      if (pruned.changes > 0) {
        snapshot.exec('VACUUM')
      }
      reachableRows = snapshot.prepare(
        'SELECT DISTINCT i.sha, i.pin, i.size FROM images i JOIN layout_images l ON l.image=i.id ORDER BY i.sha'
      ).all()
      if (reachableRows.some(row => row.pin !== row.sha || !/^[a-f0-9]{64}$/.test(row.sha))) {
        storageError('WORKFLOW_BACKUP_MANIFEST_INVALID')
      }
      const reachable = reachableRows.map(row => row.sha)
      const stored = snapshot.prepare('SELECT DISTINCT sha FROM images ORDER BY sha').all().map(row => row.sha)
      if (reachable.length !== stored.length || reachable.some((sha, index) => sha !== stored[index])) {
        storageError('WORKFLOW_BACKUP_MANIFEST_INVALID')
      }
      pins = stored
    } finally { snapshot.close() }
    // Verify EVERY reachable physical media pin exists and matches its SHA-256
    // BEFORE writing backup blocks or publishing a new generation (so broken
    // captures can never publish unrestorable generations or evict healthy ones).
    verifyReachablePinsForCapture(db.directory, reachableRows)
    const state = manifest(dir)
    clean(dir, state)
    const out = writer(dir),
      hash = createHash('sha256'),
      groups = []
    const verifiedExistingKeys = new Set()
    const writtenInThisCapture = new Set()
    const legacyPinCache = new Map()
    let bytes = 0,
      newGroups = 0,
      fullRepresentationBytes = 0,
      manifestPublished = false,
      generation
    try {
      let fd = openNoFollow(image, fs.constants.O_RDONLY)
      try {
        const buf = Buffer.alloc(groupBytes)
        while (true) {
          let filled = 0
          while (filled < buf.length) {
            const r = fs.readSync(fd, buf, filled, buf.length - filled, null)
            if (r <= 0) break
            filled += r
          }
          if (filled === 0) break
          const raw = buf.subarray(0, filled),
            key = sha256(raw)
          hash.update(raw)
          bytes += filled
          groups.push(key)
          if (writtenInThisCapture.has(key) || verifiedExistingKeys.has(key)) continue
          let selfHealed = false
          if (state.objects[key]) {
            let retainedIntact = false
            try {
              const decoded = restoreBlock(dir, state.objects, key)
              retainedIntact = decoded.length === raw.length && sha256(decoded) === key && decoded.equals(raw)
            } catch (error) {
              if (!isDefiniteBackupDamage(error)) throw error
              retainedIntact = false
            }
            if (retainedIntact) {
              verifiedExistingKeys.add(key)
              continue
            }
            // Retained segment block is corrupted or unreadable: self-heal by writing
            // the freshly verified live block as a full (non-delta) block in `out`.
            delete state.objects[key]
            selfHealed = true
          }
          const compressed = zstdCompressSync(raw),
            codec = compressed.length < raw.length
          const full = codec ? compressed : raw
          if (!selfHealed) {
            const priorKey = state.generations[0]?.groups[groups.length - 1]
            const prior = state.objects[priorKey]
            const baseKey = prior?.base ?? priorKey
            if (baseKey && state.objects[baseKey]) {
              let base = null
              try {
                const candidate = decodeFull(dir, state.objects[baseKey])
                if (sha256(candidate) === baseKey) base = candidate
              } catch (error) {
                if (!isDefiniteBackupDamage(error)) throw error
                base = null
              }
              if (base && base.length === raw.length) {
                const diff = zstdCompressSync(xorBlocks(raw, base))
                if (diff.length + 128 < full.length * 0.85) {
                  state.objects[key] = { ...out.add(diff, 2), base: baseKey, fullLength: full.length }
                }
              }
            }
          }
          state.objects[key] ??= out.add(full, codec ? 1 : 0)
          writtenInThisCapture.add(key)
          newGroups++
        }
      } finally {
        try {
          if (fd !== undefined) {
            const cur = fd
            fd = undefined
            fs.closeSync(cur)
          }
        } finally {
          out.close()
        }
      }
      generation = { id: randomUUID(), sha: hash.digest('hex'), bytes, groups, pins }
      // Verify EVERY reachable block (and delta base) of the new generation first.
      verifyGenerationBlocks(dir, state.objects, generation)
      // Verify prior retained generations (BOTH database blocks AND media pins,
      // including deriving pins for legacy generations whose manifest omits `pins`!)
      // BEFORE publishing. Scan all prior generations until finding up to 1 healthy
      // prior generation so a broken legacy G2 never evicts healthy G1. Only explicit
      // corruption/missing codes drop a prior generation; transient I/O errors abort.
      const healthyPrior = []
      for (const priorGen of state.generations) {
        if (healthyPrior.length >= 1) break
        try {
          verifyGenerationBlocks(dir, state.objects, priorGen)
          verifyGenerationPins(db.directory, priorGen, {
            recoveryDir: dir,
            objects: state.objects,
            legacyPinCache,
          })
          healthyPrior.push(priorGen)
        } catch (error) {
          if (!isDefiniteBackupDamage(error)) throw error
          // Drop genuinely corrupted/missing prior generation while self-healing with the newly verified generation.
        }
      }
      state.generations = [generation, ...healthyPrior]
      const retained = new Set(state.generations.flatMap((g) => g.groups))
      for (const key of [...retained]) {
        const row = state.objects[key]
        if (!row) storageError('WORKFLOW_BACKUP_BLOCK_CHANGED')
        if (row.base) retained.add(row.base)
      }
      for (const key of Object.keys(state.objects)) if (!retained.has(key)) delete state.objects[key]
      fullRepresentationBytes = Array.from(
        new Set(state.generations.flatMap((g) => g.groups)),
        (key) => state.objects[key].fullLength ?? state.objects[key].n
      ).reduce((a, b) => a + b, 0)
      // Final pre-publication check across ALL retained generations' reachable blocks AND media pins.
      for (const key of retained) {
        const decoded = restoreBlock(dir, state.objects, key)
        if (sha256(decoded) !== key) storageError('WORKFLOW_BACKUP_BLOCK_CHANGED')
      }
      db.check()
      verifyReachablePinsForCapture(db.directory, reachableRows)
      for (const retainedGen of state.generations) {
        verifyGenerationPins(db.directory, retainedGen, {
          recoveryDir: dir,
          objects: state.objects,
          legacyPinCache,
        })
      }
      directorySync(dir)
      publish(dir, state, { onManifestRenamed: () => { manifestPublished = true } })
    } catch (error) {
      if (!manifestPublished) {
        for (const createdPart of out.createdParts) {
          try { fs.unlinkSync(segment(dir, createdPart)) } catch {}
        }
      }
      throw error
    }
    clean(dir, state)
    const parts = Map.groupBy(Object.entries(state.objects), (entry) => entry[1].part)
    for (const [part, entries] of parts) {
      const used = entries.reduce((n, [, o]) => n + o.n, 0)
      if (used >= privateFile(segment(dir, part)).size) continue
      const nextObjects = { ...state.objects }
      const compact = writer(dir)
      let compactPublished = false
      try {
        try {
          for (const [key, old] of entries) {
            nextObjects[key] = { ...old, ...compact.add(readBlock(dir, old), old.codec) }
          }
        } finally {
          compact.close()
        }
        // Verify EVERY relocated block AND every retained generation's reachable blocks & pins
        // BEFORE publishing the compacted manifest or deleting the original segment.
        for (const [key] of entries) {
          const decoded = restoreBlock(dir, nextObjects, key)
          if (sha256(decoded) !== key) storageError('WORKFLOW_BACKUP_BLOCK_CHANGED')
        }
        for (const retainedGen of state.generations) {
          verifyGenerationBlocks(dir, nextObjects, retainedGen)
          verifyGenerationPins(db.directory, retainedGen, {
            recoveryDir: dir,
            objects: nextObjects,
            legacyPinCache,
          })
        }
        directorySync(dir)
        state.objects = nextObjects
        publish(dir, state, { onManifestRenamed: () => { compactPublished = true } })
      } catch (error) {
        if (!compactPublished) {
          for (const createdPart of compact.createdParts) {
            try { fs.unlinkSync(segment(dir, createdPart)) } catch {}
          }
        }
        throw error
      }
      clean(dir, state)
    }
    return {
      generation: generation.id,
      sha: generation.sha,
      bytes,
      newGroups,
      fullRepresentationBytes,
      storedBlockBytes: Object.values(state.objects).reduce((sum, o) => sum + o.n, 0),
      deltaGroups: Object.values(state.objects).filter((o) => o.base).length,
      groups: groups.length,
      retained: state.generations.length
    }
  } finally {
    try { fs.unlinkSync(image) } catch (error) { if (error.code !== 'ENOENT') throw error }
  }
}
function reclaimPins(db, state) {
  const pinDirectory = path.join(db.directory, 'media-pins')
  if (!fs.existsSync(pinDirectory) || state.generations.some((g) => !Array.isArray(g.pins))) return
  const retained = new Set(state.generations.flatMap((g) => g.pins))
  // First commit the removable row set (only if orphans exist). A crash between
  // phases leaves only an extra link.
  if (db.q('SELECT 1 FROM images WHERE NOT EXISTS (SELECT 1 FROM layout_images WHERE image=images.id) LIMIT 1').get()) {
    db.transaction(() =>
      db.q('DELETE FROM images WHERE NOT EXISTS (SELECT 1 FROM layout_images WHERE image=images.id)').run()
    )
  }
  db.transaction(() => {
    for (const sha of fs.readdirSync(pinDirectory)) {
      if (
        !/^[0-9a-f]{64}$/.test(sha) ||
        retained.has(sha) ||
        db.q('SELECT 1 FROM images WHERE sha=?').get(sha)
      )
        continue
      fs.unlinkSync(path.join(pinDirectory, sha))
    }
  })
}
// The caller chooses a new destination beside the original persistent media pins.
// Never overwrite an existing database, even when a second restorer is racing.
export function restoreWorkflow(dir, destination, generation) {
  if (!isRealPath(dir)) storageError('WORKFLOW_BACKUP_DIRECTORY_INVALID')
  return withBackupLock(dir, () => restoreLocked(dir, destination, generation))
}
function verifyRestorePins(parent, requiredPins) {
  if (!requiredPins.length) return
  const pinDir = path.join(parent, 'media-pins')
  const pinDirStat = fs.lstatSync(pinDir, { throwIfNoEntry: false })
  if (pinDirStat) {
    if (pinDirStat.isSymbolicLink() || !isRealPath(pinDir)) {
      storageError('WORKFLOW_STORAGE_PIN_CONTENT_CHANGED')
    }
    if (!pinDirStat.isDirectory()) {
      storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    }
  }
  for (const entry of requiredPins) {
    const sha = typeof entry === 'string' ? entry : entry.sha
    const expectedSize = typeof entry === 'string' ? undefined : entry.size
    if (!/^[a-f0-9]{64}$/.test(sha)) storageError('WORKFLOW_BACKUP_MANIFEST_INVALID')
    const pin = path.join(pinDir, sha)
    const pinStat = fs.lstatSync(pin, { throwIfNoEntry: false })
    if (pinStat && !pinStat.isSymbolicLink() && !pinStat.isFile()) {
      storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    }
    let handle = openNoFollow(pin, fs.constants.O_RDONLY)
    try {
      const stat = fs.fstatSync(handle)
      if (!stat.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      if (
        !isRealPath(pin) ||
        (expectedSize !== undefined && stat.size !== expectedSize) ||
        sha256(fs.readFileSync(handle)) !== sha
      ) {
        storageError('WORKFLOW_STORAGE_PIN_CONTENT_CHANGED')
      }
    } finally {
      const cur = handle
      handle = undefined
      if (cur !== undefined) fs.closeSync(cur)
    }
  }
}
// Legacy-compatible callers enumerate role and attempt directories physically. The
// authoritative records are virtual, so an offline restore can recreate empty
// directory scaffolding from its own verified database without copying a sidecar tree.
function prepareRestoredImage(image, parent, declaredPins) {
  const isLongWin32 = process.platform === 'win32' && image.length >= 240
  const uri = pathToFileURL(image)
  uri.search = isLongWin32 ? 'mode=ro&immutable=1&vfs=win32-longpath' : 'mode=ro&immutable=1'
  let snapshot
  try {
    snapshot = new DatabaseSync(uri.href, { readOnly: true })
  } catch (error) {
    const primary = Number.isInteger(error?.errcode) ? error.errcode & 255 : null
    if (isLongWin32 && (primary === 14 || primary === 10)) {
      snapshot = new DatabaseSync(path.win32.toNamespacedPath(image), { readOnly: true })
    } else {
      throw error
    }
  }
  let hasOrphanImages = false
  let reachableRows = []
  const recordParents = []
  try {
    reachableRows = snapshot.prepare(
      'SELECT DISTINCT i.sha, i.pin, i.size FROM images i JOIN layout_images l ON l.image=i.id ORDER BY i.sha'
    ).all()
    if (
      reachableRows.some(
        row =>
          row.pin !== row.sha ||
          !/^[a-f0-9]{64}$/.test(row.sha) ||
          !Number.isSafeInteger(row.size) ||
          row.size < 0,
      )
    ) {
      storageError('WORKFLOW_BACKUP_MANIFEST_INVALID')
    }
    const reachablePins = reachableRows.map(row => row.sha)
    if (Array.isArray(declaredPins)) {
      const manifestPins = [...new Set(declaredPins)].sort()
      if (reachablePins.length !== manifestPins.length || reachablePins.some((sha, index) => sha !== manifestPins[index])) {
        storageError('WORKFLOW_BACKUP_MANIFEST_INVALID')
      }
    } else if (declaredPins !== undefined && declaredPins !== null) {
      storageError('WORKFLOW_BACKUP_MANIFEST_INVALID')
    }
    hasOrphanImages = Boolean(
      snapshot.prepare(
        'SELECT 1 FROM images WHERE NOT EXISTS (SELECT 1 FROM layout_images WHERE image=images.id) LIMIT 1'
      ).get()
    )
    for (const { parent: recordParent } of snapshot.prepare('SELECT DISTINCT parent FROM files').iterate()) {
      if (!managedRecordDirectory(recordParent)) continue
      for (const part of recordParent.split('/')) {
        if (!part || part === '.' || part === '..' || part.includes('\0'))
          storageError('WORKFLOW_BACKUP_DIRECTORY_INVALID')
      }
      recordParents.push(recordParent)
    }
  } finally {
    snapshot.close()
  }
  verifyRestorePins(parent, reachableRows)
  if (hasOrphanImages) {
    // Recoverable older v1 snapshots may carry unreachable orphan rows in
    // `images` whose pins were already reclaimed. Prune them cleanly on the
    // staged database before final publication.
    const sqliteStaged = process.platform === 'win32' && image.length >= 240 ? path.win32.toNamespacedPath(image) : image
    const staged = new DatabaseSync(sqliteStaged)
    try {
      staged.exec('PRAGMA journal_mode=MEMORY; PRAGMA temp_store=MEMORY; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF')
      staged.prepare(
        'DELETE FROM images WHERE NOT EXISTS (SELECT 1 FROM layout_images WHERE image=images.id)'
      ).run()
      const remaining = staged.prepare('SELECT DISTINCT sha FROM images ORDER BY sha').all().map(row => row.sha)
      const reachable = staged.prepare(
        'SELECT DISTINCT i.sha FROM images i JOIN layout_images l ON l.image=i.id ORDER BY i.sha'
      ).all().map(row => row.sha)
      if (remaining.length !== reachable.length || remaining.some((sha, index) => sha !== reachable[index])) {
        storageError('WORKFLOW_BACKUP_MANIFEST_INVALID')
      }
    } finally {
      staged.close()
    }
    let syncFd = openNoFollow(image, process.platform === 'win32' ? fs.constants.O_RDWR : fs.constants.O_RDONLY)
    try {
      fs.fsyncSync(syncFd)
    } finally {
      const cur = syncFd
      syncFd = undefined
      fs.closeSync(cur)
    }
  }
  return recordParents
}
function createRecordDirectories(root, recordParents, created) {
  const verified = new Set()
  for (const parent of recordParents) {
    let dir = root
    for (const part of parent.split('/')) {
      if (!part || part === '.' || part === '..' || part.includes('\0'))
        storageError('WORKFLOW_BACKUP_DIRECTORY_INVALID')
      dir = path.join(dir, part)
      if (verified.has(dir)) continue
      let existing = fs.lstatSync(dir, { throwIfNoEntry: false })
      if (!existing) {
        try {
          fs.mkdirSync(dir, { mode: 0o700 })
          created.push(dir)
        } catch (error) {
          if (error.code !== 'EEXIST') throw error
        }
        existing = fs.lstatSync(dir)
      }
      if (!existing.isDirectory() || existing.isSymbolicLink())
        storageError('WORKFLOW_BACKUP_DIRECTORY_INVALID')
      verified.add(dir)
    }
  }
}
function restoreLocked(dir, destination, generation) {
  const state = manifest(dir),
    g = generation ? state.generations.find((row) => row.id === generation) : state.generations[0]
  if (!g) storageError('WORKFLOW_BACKUP_GENERATION_MISSING')
  const parent = path.dirname(destination)
  if (!isRealPath(parent)) storageError('WORKFLOW_BACKUP_DIRECTORY_INVALID')
  reconcileStrandedRestoreHardLinks(parent, destination)
  if (fs.lstatSync(destination, { throwIfNoEntry: false })) storageError('EEXIST')
  if (Array.isArray(g.pins)) {
    verifyRestorePins(parent, g.pins)
  } else if (g.pins !== undefined && g.pins !== null) {
    storageError('WORKFLOW_BACKUP_MANIFEST_INVALID')
  }
  const temp = path.join(parent, '.restore-' + randomUUID())
  let fd = fs.openSync(temp, 'wx', 0o600)
  const hash = createHash('sha256')
  let published = false
  try {
    let size = 0
    for (const key of g.groups) {
      const raw = restoreBlock(dir, state.objects, key)
      if (sha256(raw) !== key) storageError('WORKFLOW_BACKUP_BLOCK_CHANGED')
      hash.update(raw)
      size += raw.length
      fs.writeFileSync(fd, raw)
    }
    if (size !== g.bytes || hash.digest('hex') !== g.sha) storageError('WORKFLOW_BACKUP_CONTENT_CHANGED')
    fs.fsyncSync(fd)
    const curFd = fd
    fd = undefined
    fs.closeSync(curFd)
    const recordParents = prepareRestoredImage(temp, parent, g.pins)
    const openLock = path.join(parent, '.workflow-open.lock')
    withStorageLock(
      openLock,
      false,
      3000,
      'WORKFLOW_STORAGE_INITIALIZATION_BUSY',
      () => {
        if (!isRealPath(parent)) storageError('WORKFLOW_BACKUP_DIRECTORY_INVALID')
        reconcileStrandedRestoreHardLinks(parent, destination)
        if (fs.lstatSync(destination, { throwIfNoEntry: false })) storageError('EEXIST')
        for (const suffix of ['-wal', '-shm', '-journal', '.lock']) {
          const sidecar = destination + suffix
          if (sidecar === openLock) continue
          if (fs.lstatSync(sidecar, { throwIfNoEntry: false })) {
            storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
          }
        }
        const created = []
        try {
          createRecordDirectories(parent, recordParents, created)
          for (const createdDir of created) directorySync(path.dirname(createdDir))
          publishExclusiveFile(temp, destination, {
            syncDir: directorySync,
            onPublished: () => { published = true },
          })
        } catch (error) {
          if (!published) {
            for (const createdDir of created.reverse()) {
              try {
                fs.rmdirSync(createdDir)
              } catch (rmError) {
                if (!['ENOENT', 'ENOTEMPTY'].includes(rmError.code)) throw rmError
              }
            }
          }
          throw error
        }
      },
    )
  } finally {
    try {
      if (fd !== undefined) {
        const curFd = fd
        fd = undefined
        try { fs.closeSync(curFd) } catch {}
      }
    } finally {
      // ALWAYS attempt to unlink the staged `temp` path (NEVER `destination`!),
      // even when `published === true`: on Tier 1 hard-link publish, `onPublished`
      // fires immediately after `linkSync(temp, destination)` before `unlinkSync(temp)`,
      // so retrying `unlinkSync(temp)` prevents stranding `destination` at nlink === 2.
      try {
        fs.unlinkSync(temp)
        if (published) {
          try { directorySync(parent) } catch {}
        }
      } catch (error) {
        if (error.code !== 'ENOENT' && !published) throw error
      }
      for (const suffix of ['-wal', '-shm', '-journal']) {
        try { fs.unlinkSync(temp + suffix) } catch {}
      }
    }
  }
  return g.id
}
