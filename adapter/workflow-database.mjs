// SPDX-License-Identifier: GPL-3.0-only
import { documentKind, childSpans } from './workflow-format.mjs'
import { AsyncLocalStorage } from 'node:async_hooks'
import { DatabaseSync } from 'node:sqlite'
import { createHash } from 'node:crypto'
import { zstdCompressSync, zstdDecompressSync } from 'node:zlib'
import { digest } from 'unitflow-core/graph'
import { unitWitnessCodec } from 'unitflow-core/engine/unit-storage.mjs'
import { isRealPath, openNoFollow, assertNoReparse, assertDirectoryChain, logicalKey as canonicalKey, syncDirectory } from '../platform/fs.mjs'
import fs from 'node:fs'
import path from 'node:path'
import { pathToFileURL } from 'node:url'

const txAsyncStorage = new AsyncLocalStorage()
const SHA256_HEX = /^[a-f0-9]{64}$/
const FORBIDDEN_TX_LIFECYCLE_PROPS = new Set([
  'close',
  'open',
  ...(Symbol.dispose ? [Symbol.dispose] : []),
  ...(Symbol.asyncDispose ? [Symbol.asyncDispose] : []),
])
const FORBIDDEN_STATEMENT_LIFECYCLE_PROPS = new Set([
  'close',
  ...(Symbol.dispose ? [Symbol.dispose] : []),
  ...(Symbol.asyncDispose ? [Symbol.asyncDispose] : []),
])

export const sha256 = (data) => createHash('sha256').update(data).digest('hex')
export function storageError(code) {
  throw Object.assign(new Error(code), { code })
}
export function sqliteLockContention(error) {
  const code = Number.isInteger(error?.errcode) ? error.errcode & 255 : null
  return code === 5 || code === 6
}
const word = new Uint32Array(256)
let seed = 11711
for (let i = 0; i < word.length; i++) {
  seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0
  word[i] = seed
}
const schema = `
CREATE TABLE instance(id INTEGER PRIMARY KEY CHECK(id=1), binding TEXT NOT NULL);
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE chunks(id INTEGER PRIMARY KEY, hash BLOB NOT NULL UNIQUE, codec INTEGER NOT NULL, data BLOB NOT NULL);
CREATE TABLE layouts(id INTEGER PRIMARY KEY, hash BLOB NOT NULL UNIQUE, entries BLOB NOT NULL);
CREATE TABLE documents(id INTEGER PRIMARY KEY, sha TEXT NOT NULL UNIQUE, size INTEGER NOT NULL);
CREATE TABLE spans(doc INTEGER NOT NULL REFERENCES documents ON DELETE CASCADE, at INTEGER NOT NULL,
  layout INTEGER NOT NULL REFERENCES layouts, PRIMARY KEY(doc,at)) WITHOUT ROWID;
CREATE INDEX spans_layout ON spans(layout);
CREATE TABLE members(layout INTEGER NOT NULL REFERENCES layouts ON DELETE CASCADE, chunk INTEGER NOT NULL REFERENCES chunks,
 PRIMARY KEY(layout,chunk)) WITHOUT ROWID;
CREATE INDEX members_chunk ON members(chunk);
CREATE TABLE nested(layout INTEGER NOT NULL REFERENCES layouts ON DELETE CASCADE, child INTEGER NOT NULL REFERENCES documents,
 PRIMARY KEY(layout,child)) WITHOUT ROWID;
CREATE INDEX nested_child ON nested(child);
CREATE TABLE versions(kind TEXT NOT NULL,doc INTEGER NOT NULL REFERENCES documents ON DELETE CASCADE,PRIMARY KEY(kind,doc)) WITHOUT ROWID;
CREATE TABLE files(name TEXT PRIMARY KEY, parent TEXT NOT NULL, doc INTEGER NOT NULL REFERENCES documents,
  generation INTEGER NOT NULL, updated INTEGER NOT NULL, origin TEXT NOT NULL DEFAULT 'public') WITHOUT ROWID;
CREATE TABLE blob_tombstones(name TEXT PRIMARY KEY) WITHOUT ROWID;
CREATE INDEX file_directory ON files(parent,name);
CREATE TABLE display_index(name TEXT PRIMARY KEY REFERENCES files(name) ON DELETE CASCADE,id TEXT NOT NULL UNIQUE,
 recorded_key TEXT NOT NULL,seq INTEGER NOT NULL,rev INTEGER NOT NULL,state TEXT NOT NULL) WITHOUT ROWID;
CREATE INDEX display_seq ON display_index(seq);
CREATE INDEX display_rev ON display_index(rev);
CREATE INDEX display_key ON display_index(recorded_key,seq);
CREATE INDEX display_state ON display_index(state);
CREATE TABLE state_history(series TEXT NOT NULL, ordinal INTEGER NOT NULL, rev INTEGER NOT NULL, doc INTEGER NOT NULL REFERENCES documents,
  PRIMARY KEY(series,ordinal)) WITHOUT ROWID;
CREATE INDEX history_revision ON state_history(series,rev,ordinal);
CREATE INDEX files_doc ON files(doc); CREATE INDEX history_doc ON state_history(doc);
CREATE TABLE streams(name TEXT PRIMARY KEY,size INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE stream_parts(name TEXT NOT NULL REFERENCES streams, at INTEGER NOT NULL, doc INTEGER NOT NULL REFERENCES documents,
 PRIMARY KEY(name,at)) WITHOUT ROWID;
CREATE INDEX stream_doc ON stream_parts(doc);
CREATE TABLE images(id INTEGER PRIMARY KEY, sha TEXT NOT NULL UNIQUE, size INTEGER NOT NULL, pin TEXT NOT NULL);
CREATE TABLE layout_images(layout INTEGER NOT NULL REFERENCES layouts ON DELETE CASCADE, image INTEGER NOT NULL REFERENCES images,
 PRIMARY KEY(layout,image)) WITHOUT ROWID;
CREATE INDEX layout_images_image ON layout_images(image);
PRAGMA application_id=1146308663; PRAGMA user_version=1;
`
export function privateFile(file, options, unsafe = 'WORKFLOW_STORAGE_UNSAFE_FILE') {
  const stat = fs.lstatSync(file, options)
  assertNoReparse(file)
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== (options?.bigint ? 1n : 1))
    storageError(unsafe)
  return stat
}

function countMatchingRestoreHardLinks(directory, destination, destStat) {
  if (typeof directory !== 'string' || !directory || typeof destination !== 'string' || !destination) {
    return 0n
  }
  let entries
  try {
    entries = fs.readdirSync(directory)
  } catch {
    return 0n
  }
  const resolvedDest = path.resolve(destination)
  let count = 0n
  for (const name of entries) {
    if (!name.startsWith('.restore-')) continue
    const candidate = path.join(directory, name)
    if (path.resolve(candidate) === resolvedDest) continue
    const candStat = fs.lstatSync(candidate, { throwIfNoEntry: false, bigint: true })
    if (!candStat || candStat.isSymbolicLink() || !candStat.isFile()) continue
    if (candStat.dev === destStat.dev && candStat.ino === destStat.ino) {
      count += 1n
    }
  }
  return count
}

/**
 * Heal a restored database stranded at `nlink === 2n` after Tier-1 hard-link
 * publication hit `EBUSY` unlinking its own `.restore-*` staging file.
 * Unlinks ONLY `.restore-*` regular files in `directory` matching `destination`'s
 * exact `(dev, ino)` — NEVER touches arbitrary external hard links.
 */
export function reconcileStrandedRestoreHardLinks(directory, destination) {
  if (typeof directory !== 'string' || !directory || typeof destination !== 'string' || !destination) {
    return false
  }
  const destStat = fs.lstatSync(destination, { throwIfNoEntry: false, bigint: true })
  if (!destStat || destStat.isSymbolicLink() || !destStat.isFile() || destStat.nlink <= 1n) {
    return false
  }
  let entries
  try {
    entries = fs.readdirSync(directory)
  } catch {
    return false
  }
  const resolvedDest = path.resolve(destination)
  let unlinkedAny = false
  for (const name of entries) {
    if (!name.startsWith('.restore-')) continue
    const candidate = path.join(directory, name)
    if (path.resolve(candidate) === resolvedDest) continue
    const candStat = fs.lstatSync(candidate, { throwIfNoEntry: false, bigint: true })
    if (!candStat || candStat.isSymbolicLink() || !candStat.isFile()) continue
    if (candStat.dev === destStat.dev && candStat.ino === destStat.ino) {
      try {
        fs.unlinkSync(candidate)
        unlinkedAny = true
      } catch (error) {
        if (error?.code !== 'ENOENT') throw error
      }
    }
  }
  if (unlinkedAny) {
    syncDirectory(directory)
  }
  return unlinkedAny
}
// Only SQLite opens an existing database or guard. Even a brief raw-fd
// inspection can release another connection's POSIX locks in this process.
export function openPrivateDatabase(file, { empty = false, unsafe, readOnly = false } = {}) {
  assertDirectoryChain(path.dirname(file))
  const prior = fs.lstatSync(file, { throwIfNoEntry: false, bigint: true })
  function verify() {
    const current = privateFile(file, { bigint: true }, unsafe)
    if (prior && !same(prior, current)) storageError('WORKFLOW_STORAGE_IDENTITY_CHANGED')
    if (empty && current.size !== 0n) storageError('WORKFLOW_STORAGE_INVALID_LOCK')
  }
  if (readOnly) {
    // OC R10 #10: Read-only open NEVER creates an absent database file or runs write DDL!
    if (!prior) {
      throw Object.assign(new Error(`ENOENT: no such file or directory, open '${file}'`), { code: 'ENOENT' })
    }
    verify()
    for (const suffix of ['-wal', '-shm', '-journal']) {
      if (fs.lstatSync(file + suffix, { throwIfNoEntry: false })) privateFile(file + suffix, undefined, unsafe)
    }
    const db = openReadOnlySqlite(file)
    try {
      verify()
      return db
    } catch (error) {
      try { db.close() } catch {}
      throw error
    }
  }
  if (prior) verify()
  const sqliteTarget = process.platform === 'win32' && typeof file === 'string' && file.length >= 240 && !file.startsWith('\\\\?\\')
    ? path.win32.toNamespacedPath(file) : file
  const db = new DatabaseSync(sqliteTarget)
  try {
    verify()
    if (!prior) fs.chmodSync(file, 0o600)
    return db
  } catch (error) { db.close(); throw error }
}
// SQLite supplies cross-process, crash-released advisory locking through an
// empty guard file. It stays zero bytes: no schema, journal or business data.
export function withStorageLock(file, shared, timeoutMs, busyCode, operation) {
  const guard = openPrivateDatabase(file, { empty: true })
  try {
    guard.exec('PRAGMA busy_timeout=' + timeoutMs)
    try {
      guard.exec('PRAGMA journal_mode=MEMORY')
      guard.exec(shared ? 'BEGIN' : 'BEGIN EXCLUSIVE')
      guard.prepare('PRAGMA schema_version').get()
    } catch (error) {
      if (sqliteLockContention(error)) storageError(busyCode)
      throw error
    }
    return operation()
  } finally {
    try {
      if (guard.isTransaction) guard.exec('ROLLBACK')
    } finally {
      guard.close()
    }
  }
}
const minChunkBytes = 2048
const maxChunkBytes = 32768
const addressedChildren = new Set(['message', 'tools', 'system', 'graph'])

// Pack small structural fields with their parent, but keep addressable descendants
// even when the enclosing request, message list or checkpoint fits on one page.
function* storedChildren(bytes, kind, pageBytes, offset = 0) {
  for (const { start, end, kind: childKind } of childSpans(bytes, kind)) {
    if (end - start >= pageBytes || addressedChildren.has(childKind))
      yield { start: offset + start, end: offset + end, kind: childKind }
    else
      yield* storedChildren(bytes.subarray(start, end), childKind, pageBytes, offset + start)
  }
}
function* textPieces(bytes) {
  let begin = 0,
    hash = 0
  for (let i = 0; i < bytes.length; i++) {
    hash = ((hash << 1) + word[bytes[i]]) >>> 0
    const length = i + 1 - begin
    if (length < minChunkBytes || ((hash & 8191) !== 0 && length < maxChunkBytes)) continue
    yield bytes.subarray(begin, i + 1)
    begin = i + 1
    hash = 0
  }
  if (begin !== bytes.length) yield bytes.subarray(begin)
}
const is64 = (c) =>
  (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 43 || c === 47 || c === 61
const same = (a, b) => a.dev === b.dev && a.ino === b.ino

function toSqlitePath(file) {
  if (process.platform === 'win32' && typeof file === 'string' && file.length >= 240 && !file.startsWith('\\\\?\\')) {
    return path.win32.toNamespacedPath(file)
  }
  return file
}

// Never infer immutable=1 from filesystem errors (including EACCES/EPERM/EROFS):
// even a read-only bind mount can expose a database written concurrently via a
// writable mount. Reserve immutable=1 strictly for explicit caller opt-in on an
// owned, isolated snapshot file.
export function openReadOnlySqlite(file, { immutable = false, busyTimeoutMs = 1500 } = {}) {
  const isLongWin32 = process.platform === 'win32' && typeof file === 'string' && file.length >= 240
  const uri = pathToFileURL(file)
  if (immutable) {
    uri.search = isLongWin32 ? 'mode=ro&immutable=1&vfs=win32-longpath' : 'mode=ro&immutable=1'
    let db
    try {
      db = new DatabaseSync(uri.href, { readOnly: true })
    } catch (error) {
      const primary = Number.isInteger(error?.errcode) ? error.errcode & 255 : null
      if (isLongWin32 && (primary === 14 || primary === 10)) {
        db = new DatabaseSync(toSqlitePath(file), { readOnly: true })
      } else {
        throw error
      }
    }
    try {
      db.exec('PRAGMA query_only=ON; PRAGMA trusted_schema=OFF')
      return db
    } catch (error) {
      db.close()
      throw error
    }
  }
  let db = null
  try {
    if (isLongWin32) {
      db = new DatabaseSync(toSqlitePath(file), { readOnly: true })
    } else {
      uri.search = 'mode=ro'
      db = new DatabaseSync(uri.href, { readOnly: true })
    }
    db.exec(`PRAGMA busy_timeout=${busyTimeoutMs}; PRAGMA query_only=ON; PRAGMA trusted_schema=OFF`)
    // Probe schema_version so read-only-media WAL init failures surface immediately.
    db.prepare('PRAGMA schema_version').get()
    return db
  } catch (error) {
    try { db?.close() } catch {}
    throw error
  }
}

/**
 * OC R10 #18: On clean close of the last writable connection, checkpoint WAL
 * and switch journal_mode back from WAL (header 0x02) to DELETE (header 0x01)
 * so subsequent `mode=ro` readers create ZERO `-wal`/`-shm` sidecars!
 * Uses `busy_timeout=0` so if another connection is still open, SQLite returns
 * SQLITE_BUSY immediately (caught & ignored) without stalling or breaking WAL.
 */
export function finalizeSqliteWalBeforeClose(db) {
  if (!db) return
  try {
    if (db.isTransaction) return
    db.exec('PRAGMA busy_timeout=0')
  } catch {
    return
  }
  // PRAGMA journal_mode = DELETE atomically checkpoints all WAL frames into the
  // main DB, resets header bytes 18-19 from WAL (0x02) to rollback (0x01), and
  // removes -wal/-shm ONLY when no other connection holds the DB; if another live
  // connection exists (e.g., main thread during backup worker close), SQLite
  // returns SQLITE_BUSY immediately WITHOUT truncating WAL or bumping the other
  // connection's PRAGMA data_version!
  try {
    db.exec('PRAGMA journal_mode = DELETE')
  } catch {}
}

function isAsyncCallable(fn) {
  if (typeof fn !== 'function') return false
  const tag = Object.prototype.toString.call(fn)
  return tag === '[object AsyncFunction]' || tag === '[object AsyncGeneratorFunction]'
}

/** A logical document is an ordered sequence of shared layouts. Each layout holds
 * (object id, rendered length, encoding) tuples; positive object ids refer to chunks.
 * Negative ids pin verified native media. Image range reads align to 4:3 boundaries. */
export class WorkflowDatabase {
  #win32ReadOnlySyncEnabled = false
  #syncingReadOnlyViews = false
  #inReadSnapshot = false
  #readOnlySyncedVersion = null
  #hasTempKeyMap = false
  #activeTempViews = new Set()
  constructor(directory, binding, {
    create = false,
    readOnly = false,
    immutable = false,
    mediaLookup,
    acceptedBindings = null,
    defaultLedgerBindings = null,
    platform = process.platform,
  } = {}) {
    this.directory = directory
    this.platform = platform
    this.file = path.join(directory, 'workflow.sqlite')
    this.readOnly = Boolean(readOnly)
    if (this.readOnly && create) storageError('WORKFLOW_STORAGE_READ_ONLY')
    if (!isRealPath(directory, this.platform)) storageError('WORKFLOW_STORAGE_DIRECTORY_CHANGED')
    assertDirectoryChain(directory)
    this.directoryIdentity = fs.statSync(directory, { bigint: true })
    this.generation = 0
    this.writeGeneration = 0
    this.savepointSeq = 0
    this.mediaLookup = mediaLookup
    this.verifiedPins = new Map()
    this.shortHashes = new Map()
    this.shortHashBytes = 0
    this.defaultLedgerBindings = defaultLedgerBindings instanceof Set
      ? defaultLedgerBindings
      : (Array.isArray(defaultLedgerBindings) ? new Set(defaultLedgerBindings) : null)
    const allowedBindings = acceptedBindings instanceof Set
      ? new Set([binding, ...acceptedBindings])
      : (Array.isArray(acceptedBindings) ? new Set([binding, ...acceptedBindings]) : new Set([binding]))
    if (create) fs.closeSync(fs.openSync(this.file, 'wx', 0o600))
    else if (!this.readOnly) {
      // OC R9 #5: Never reconcile/delete `.restore-*` files or mutate disk on readOnly open!
      reconcileStrandedRestoreHardLinks(directory, this.file)
    }
    this.identity = this.#verifyDatabaseFile()
    for (const suffix of ['-wal', '-shm', '-journal']) {
      if (fs.lstatSync(this.file + suffix, { throwIfNoEntry: false })) privateFile(this.file + suffix)
    }
    if (this.readOnly) {
      this.db = openReadOnlySqlite(this.file, { immutable })
    } else {
      const sqliteMainFile = process.platform === 'win32' && typeof this.file === 'string' && this.file.length >= 240 && !this.file.startsWith('\\\\?\\')
        ? path.win32.toNamespacedPath(this.file) : this.file
      this.db = new DatabaseSync(sqliteMainFile)
    }
    try {
      this.statements = new Map()
      this.fencedStatements = new WeakMap()
      this.hasTombstonesTable = false
      this.hasMetaTable = false
      this.posixLiteralKeys = false
      if (this.readOnly) {
        this.db.exec('PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY')
      } else {
        this.db.exec('PRAGMA busy_timeout=1500; PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF')
        if (create)
          this.transaction(() => {
            this.db.exec(schema)
            this.q('INSERT INTO instance VALUES(1,?)').run(binding)
          })
      }
      const storedBinding = this.q('SELECT binding FROM instance WHERE id=1').get()?.binding
      if (
        this.q('PRAGMA application_id').get().application_id !== 1146308663 ||
        ![1, 2].includes(this.q('PRAGMA user_version').get().user_version) ||
        !allowedBindings.has(storedBinding)
      )
        storageError('WORKFLOW_STORAGE_IDENTITY_MISMATCH')
      if (!this.readOnly) {
        this.db.exec('PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA wal_autocheckpoint=512')
        if (storedBinding !== binding) {
          this.transaction(() => {
            this.q('UPDATE instance SET binding=? WHERE id=1').run(binding)
          })
        }
      }
      this.pageBytes = this.q('PRAGMA page_size').get().page_size
      // ALWAYS inspect `meta('posix_literal_keys')` AND repair legacy backslash
      // paths (e.g. `graph\state` -> `graph/state`) inside ONE single SQLite
      // transaction snapshot BEFORE `origin` classification and legacy ledger migration!
      // On writable opens, `blob_tombstones` and `meta` are created atomically inside
      // that same transaction so already-open read-only `TEMP VIEW` guards never
      // observe `meta` existing before legacy rows have been migrated (Pi R15 #2).
      this.repairLegacyPaths()
      // OC R13 #3: Inspect unqualified `PRAGMA table_info(files)` so `this.hasOriginColumn`
      // ALWAYS reflects the effective `files` relation (`temp.files` view when present,
      // `main.files` otherwise) even if a concurrent writer adds `origin` after `temp.files`
      // was built with 5 columns.
      const hasOrigin = () => this.db.prepare('PRAGMA table_info(files)').all().some(c => c.name === 'origin')
      this.hasOriginColumn = hasOrigin()
      if (!this.readOnly) {
        if (!this.hasOriginColumn) {
          this.transaction(() => {
            // Re-check inside BEGIN IMMEDIATE so two concurrent first openers
            // never race on `ALTER TABLE files ADD COLUMN origin`.
            if (hasOrigin()) return
            try {
              this.db.exec("ALTER TABLE files ADD COLUMN origin TEXT NOT NULL DEFAULT 'public'")
            } catch (error) {
              if (!/duplicate column name/i.test(String(error?.message ?? ''))) throw error
              return
            }
            this.q("UPDATE files SET origin='ledger' WHERE name LIKE '.workflow-ledger/%'").run()
            const { stateIsLegacy, witnessIsLegacy } = this.#legacyLedgerClassification()
            if (stateIsLegacy) {
              this.q("UPDATE files SET origin='legacy_ledger' WHERE name='graph/state'").run()
            }
            if (witnessIsLegacy) {
              this.q("UPDATE files SET origin='legacy_ledger' WHERE name='graph/witness'").run()
            }
          })
          this.statements.clear()
          this.hasOriginColumn = true
        }
        // Older writers hashed even a single 12-byte layout. Index just those
        // legacy keys so a byte-for-byte lookup can reuse them on an upgraded DB.
        this.db.exec(`CREATE INDEX IF NOT EXISTS layouts_compact_legacy ON layouts(entries)
          WHERE length(hash)=32 AND length(entries)<32`)
      }
    } catch (error) {
      try { this.db.close() } catch {}
      throw error
    }
  }
  #markPosixLiteralKeys(name) {
    if (this.platform === 'win32' || this.posixLiteralKeys || !this.hasMetaTable) return
    if (typeof name !== 'string' || !name.includes('\\')) return
    this.q("INSERT OR IGNORE INTO meta(key, value) VALUES('posix_literal_keys', '1')").run()
    this.onCommit(() => {
      this.posixLiteralKeys = true
    })
  }
  #detectOriginColumn() {
    return this.db.prepare('PRAGMA table_info(files)').all().some(c => c.name === 'origin')
  }
  #readMainVersion() {
    const dv = this.#rawStatement('PRAGMA data_version').get().data_version
    const sv = this.#rawStatement('PRAGMA schema_version').get().schema_version
    return `${dv}:${sv}`
  }
  #inspectLegacyPathsSnapshot() {
    const isWin = this.platform === 'win32'
    const LEGACY_WINDOWS_DISPLAY_KEY_RE = /^execution-view-v1\\[a-f0-9-]{36}\.json$/
    const legacyQuery = (table, column) => `SELECT DISTINCT ${column} AS old FROM main.${table} WHERE instr(${column}, char(92)) > 0`
    this.hasTombstonesTable = Boolean(
      this.q("SELECT 1 FROM main.sqlite_master WHERE type='table' AND name='blob_tombstones'").get()
    )
    this.hasMetaTable = Boolean(
      this.q("SELECT 1 FROM main.sqlite_master WHERE type='table' AND name='meta'").get()
    )
    this.posixLiteralKeys = this.hasMetaTable
      && this.q("SELECT value FROM main.meta WHERE key='posix_literal_keys'").get()?.value === '1'
    const legacyMigrationGen = this.hasMetaTable
      ? (this.q("SELECT value FROM main.meta WHERE key='legacy_paths_migrated'").get()?.value ?? null)
      : null
    const filesWithBackslash = this.q("SELECT name, parent FROM main.files WHERE instr(name, char(92)) > 0").all()
    const legacyDisplayNames = new Set()
    if (!isWin) {
      for (const row of this.q("SELECT name FROM main.display_index WHERE instr(name, char(92)) > 0").all()) {
        if (LEGACY_WINDOWS_DISPLAY_KEY_RE.test(row.name)) legacyDisplayNames.add(row.name)
      }
    }
    const legacyFilesRows = isWin
      ? filesWithBackslash
      : filesWithBackslash.filter(row => row.parent !== path.posix.dirname(row.name) || legacyDisplayNames.has(row.name))
    const legacyFileNames = new Set(legacyFilesRows.map(row => row.name))
    const posixFileNames = isWin
      ? new Set()
      : new Set(filesWithBackslash.filter(row => !legacyFileNames.has(row.name)).map(row => row.name))
    this.detectedPosixLiteralFiles = !isWin && posixFileNames.size > 0
    const hasLegacyWinProvenance = isWin || legacyFileNames.size > 0
    const hasPosixLiteralProvenance = !isWin && (this.posixLiteralKeys || posixFileNames.size > 0)
    const otherKeys = [
      ['display_index', 'name'],
      ['state_history', 'series'],
      ['streams', 'name'],
      ['stream_parts', 'name'],
    ]
    // OC R12 #6 + DSH R17 #4: Migrate `blob_tombstones` on `win32` AND on pure
    // unstamped legacy Windows DBs opened on POSIX (proven via `files.parent`,
    // with ZERO POSIX literal backslash files). In a mixed POSIX DB (or any DB
    // containing valid POSIX literal backslash keys), NEVER blindly migrate
    // uncorroborated `blob_tombstones` backslash rows onto slash paths!
    if (this.hasTombstonesTable && (isWin || (!hasPosixLiteralProvenance && hasLegacyWinProvenance))) {
      otherKeys.push(['blob_tombstones', 'name'])
    }
    let streamsLegacySet = new Set()
    const legacyOtherRowsFor = (table, column) => {
      if (isWin) {
        const rows = this.q(legacyQuery(table, column)).all()
        if (table === 'streams') streamsLegacySet = new Set(rows.map(row => row.old))
        return rows
      }
      // DSH R15 #7: Keep `display_index.name` strictly synchronized with migrated
      // `files.name` rows to honor FK `display_index(name) REFERENCES files(name)`.
      if (table === 'display_index') {
        return this.q(legacyQuery(table, column)).all().filter(row => legacyFileNames.has(row.old))
      }
      if (table === 'state_history') {
        const rows = this.q(legacyQuery(table, column)).all()
        if (hasPosixLiteralProvenance) {
          return legacyFileNames.size > 0 ? rows.filter(row => legacyFileNames.has(row.old)) : []
        }
        if (legacyFileNames.size > 0) {
          return rows
        }
        // Pi R15 #9: NEVER treat identical content-deduplicated `doc` IDs in
        // `state_history` as Windows provenance for pre-R13 POSIX DBs (every real
        // POSIX series written by `put()` starts at `ordinal = 1`). Only flag a
        // synthetic split-ordinal continuation (`min(ordinal) > 1`) whose prefix
        // ordinals belong to `target`.
        return rows.filter(({ old }) => {
          if (posixFileNames.has(old)) return false
          const target = canonicalKey(old, 'win32')
          if (target === old) return false
          if (!this.q('SELECT 1 FROM main.files WHERE name=? LIMIT 1').get(target)) return false
          const minOrd = this.q('SELECT min(ordinal) AS minOrd FROM main.state_history WHERE series=?').get(old)?.minOrd
          if (!Number.isInteger(minOrd) || minOrd <= 1) return false
          return Boolean(
            this.q('SELECT 1 FROM main.state_history WHERE series=? AND ordinal < ? LIMIT 1').get(target, minOrd)
          )
        })
      }
      // Pi R14 #8 + DSH R17 #4: `streams`, `stream_parts`, and `blob_tombstones`
      // have no `parent` column — on POSIX migrate ONLY on pure unstamped legacy
      // Windows DBs (`hasLegacyWinProvenance && !hasPosixLiteralProvenance`). Keep
      // `stream_parts` strictly synchronized with `streams` (FK constraint).
      if (table === 'streams') {
        if (hasPosixLiteralProvenance || !hasLegacyWinProvenance) return []
        const rows = this.q(legacyQuery(table, column)).all()
        streamsLegacySet = new Set(rows.map(row => row.old))
        return rows
      }
      if (table === 'stream_parts') {
        if (streamsLegacySet.size === 0) return []
        return this.q(legacyQuery(table, column)).all().filter(row => streamsLegacySet.has(row.old))
      }
      if (table === 'blob_tombstones') {
        if (hasPosixLiteralProvenance || !hasLegacyWinProvenance) return []
        return this.q(legacyQuery(table, column)).all()
      }
      return []
    }
    const otherRowsByTable = otherKeys.map(([table, column]) => [table, column, legacyOtherRowsFor(table, column)])
    const hasLegacyOther = otherRowsByTable.some(([, , rows]) => rows.length > 0)
    if (legacyFilesRows.length === 0 && !hasLegacyOther) return null
    return { legacyFilesRows, legacyFileNames, posixFileNames, otherRowsByTable, legacyMigrationGen }
  }
  #checkLegacyCollisions({ legacyFilesRows, legacyFileNames, otherRowsByTable }) {
    const isWin = this.platform === 'win32'
    if (isWin) {
      if (this.q(`SELECT 1 FROM main.files GROUP BY replace(name, char(92), '/')
        HAVING min(name) <> max(name) LIMIT 1`).get()) {
        storageError('WORKFLOW_STORAGE_KEY_COLLISION')
      }
    } else if (legacyFilesRows.length > 0) {
      const targets = new Set()
      for (const row of legacyFilesRows) {
        const target = canonicalKey(row.name, 'win32')
        if (targets.has(target)) storageError('WORKFLOW_STORAGE_KEY_COLLISION')
        targets.add(target)
        if (!legacyFileNames.has(target) && this.q('SELECT 1 FROM main.files WHERE name=? LIMIT 1').get(target)) {
          storageError('WORKFLOW_STORAGE_KEY_COLLISION')
        }
      }
    }
    for (const [table, column, rows] of otherRowsByTable) {
      if (table === 'blob_tombstones' || rows.length === 0) continue
      if (isWin) {
        // Compare distinct source names, even when series ordinals or stream
        // offsets are disjoint and the composite primary key would allow a merge.
        if (this.q(`SELECT 1 FROM main.${table} GROUP BY replace(${column}, char(92), '/')
          HAVING min(${column}) <> max(${column}) LIMIT 1`).get()) {
          storageError('WORKFLOW_STORAGE_KEY_COLLISION')
        }
      } else {
        const migrating = new Set(rows.map(row => row.old))
        const targets = new Set()
        for (const { old } of rows) {
          const target = canonicalKey(old, 'win32')
          if (targets.has(target)) storageError('WORKFLOW_STORAGE_KEY_COLLISION')
          targets.add(target)
          if (!migrating.has(target) && this.q(`SELECT 1 FROM main.${table} WHERE ${column}=? LIMIT 1`).get(target)) {
            storageError('WORKFLOW_STORAGE_KEY_COLLISION')
          }
        }
      }
    }
  }
  #syncWin32ReadOnlyViewsInSnapshot() {
    if (!this.#win32ReadOnlySyncEnabled || !this.readOnly || this.platform !== 'win32' || this.#syncingReadOnlyViews) {
      return null
    }
    const version = this.#readMainVersion()
    if (version === this.#readOnlySyncedVersion) return null
    this.#syncingReadOnlyViews = true
    const prevHasTempKeyMap = this.#hasTempKeyMap
    const prevActiveTempViews = new Set(this.#activeTempViews)
    const prevHasOriginColumn = this.hasOriginColumn
    try {
      const plan = this.#inspectLegacyPathsSnapshot()
      if (plan) this.#checkLegacyCollisions(plan)
      const allViewTables = ['files', 'display_index', 'state_history', 'streams', 'stream_parts', 'blob_tombstones']
      if (!plan) {
        if (!this.#hasTempKeyMap && this.#activeTempViews.size === 0) {
          this.hasOriginColumn = this.#detectOriginColumn()
          return { version, commitTemp: false }
        }
        this.db.exec('PRAGMA query_only=OFF')
        try {
          if (this.#hasTempKeyMap) this.db.exec('DELETE FROM temp.key_map')
          for (const table of this.#activeTempViews) {
            this.db.exec(`DROP VIEW IF EXISTS temp.${table}`)
          }
          this.#activeTempViews = new Set()
          this.statements.clear()
        } finally {
          this.db.exec('PRAGMA query_only=ON')
        }
        this.hasOriginColumn = this.#detectOriginColumn()
        return { version, commitTemp: true }
      }
      this.db.exec('PRAGMA query_only=OFF')
      try {
        this.db.exec('CREATE TEMP TABLE IF NOT EXISTS key_map(tbl TEXT NOT NULL, old TEXT NOT NULL, name TEXT NOT NULL, parent TEXT NOT NULL, PRIMARY KEY(tbl, old))')
        this.db.exec('DELETE FROM temp.key_map')
        const insertMap = this.db.prepare('INSERT OR IGNORE INTO temp.key_map VALUES(?,?,?,?)')
        const mappedTables = new Set()
        if (plan.legacyFilesRows.length > 0) {
          for (const row of plan.legacyFilesRows) {
            const name = canonicalKey(row.name, 'win32')
            insertMap.run('files', row.name, name, path.posix.dirname(name))
          }
          const columns = this.q('PRAGMA main.table_info(files)').all()
          const fields = columns.map(c => c.name === 'name' ? 'coalesce(m.name,t.name) AS name' :
            c.name === 'parent' ? 'coalesce(m.parent,t.parent) AS parent' : 't.' + c.name)
          this.db.exec('DROP VIEW IF EXISTS temp.files')
          this.db.exec(`CREATE TEMP VIEW files AS SELECT ${fields.join(',')} FROM main.files t LEFT JOIN temp.key_map m ON m.tbl='files' AND m.old=t.name`)
          mappedTables.add('files')
        }
        for (const [table, column, rows] of plan.otherRowsByTable) {
          if (rows.length === 0) continue
          for (const { old } of rows) {
            const name = canonicalKey(old, 'win32')
            insertMap.run(table, old, name, path.posix.dirname(name))
          }
          this.db.exec(`DROP VIEW IF EXISTS temp.${table}`)
          if (table === 'blob_tombstones') {
            this.db.exec(`CREATE TEMP VIEW blob_tombstones AS SELECT DISTINCT coalesce(m.name,t.name) AS name FROM main.blob_tombstones t LEFT JOIN temp.key_map m ON m.tbl='blob_tombstones' AND m.old=t.name`)
            mappedTables.add('blob_tombstones')
            continue
          }
          const columns = this.q(`PRAGMA main.table_info(${table})`).all()
          const fields = columns.map(c => c.name === column ? `coalesce(m.name,t.${column}) AS ${column}` :
            c.name === 'parent' ? 'coalesce(m.parent,t.parent) AS parent' : 't.' + c.name)
          this.db.exec(`CREATE TEMP VIEW ${table} AS SELECT ${fields.join(',')} FROM main.${table} t LEFT JOIN temp.key_map m ON m.tbl='${table}' AND m.old=t.${column}`)
          mappedTables.add(table)
        }
        for (const table of allViewTables) {
          if (!mappedTables.has(table) && this.#activeTempViews.has(table)) {
            this.db.exec(`DROP VIEW IF EXISTS temp.${table}`)
          }
        }
        this.#hasTempKeyMap = true
        this.#activeTempViews = mappedTables
        this.statements.clear()
      } finally {
        this.db.exec('PRAGMA query_only=ON')
      }
      this.hasOriginColumn = this.#detectOriginColumn()
      return { version, commitTemp: true }
    } catch (error) {
      this.#hasTempKeyMap = prevHasTempKeyMap
      this.#activeTempViews = prevActiveTempViews
      this.hasOriginColumn = prevHasOriginColumn
      this.statements.clear()
      throw error
    } finally {
      this.#syncingReadOnlyViews = false
    }
  }
  #ensureWin32ReadOnlyViewsSynced() {
    if (!this.#win32ReadOnlySyncEnabled || !this.readOnly || this.platform !== 'win32' || this.#syncingReadOnlyViews || this.#inReadSnapshot) {
      return
    }
    if (this.db.isTransaction) {
      this.#syncWin32ReadOnlyViewsInSnapshot()
      return
    }
    if (this.#readMainVersion() === this.#readOnlySyncedVersion) return
    this.withReadSnapshot(() => {})
  }
  repairLegacyPaths() {
    // Repair related legacy Windows backslash keys in one atomic transaction
    // snapshot (`BEGIN IMMEDIATE` for writable opens, single `BEGIN` snapshot
    // for read-only temp views), including historical revisions whose current
    // file has been removed. Collisions roll the migration back.
    //
    // OC R11 #1 + Pi R13 #8 + OC R12 #1, #6 + Pi R14 #8 + DSH R15 #7 + OC R14 #5:
    // - Read `meta('posix_literal_keys')` AND inspect/migrate legacy rows inside
    //   ONE single SQLite transaction snapshot so a concurrent writer committing
    //   `finance\weekly` + `posix_literal_keys = '1'` can NEVER race with opening!
    // - On POSIX (`this.platform !== 'win32'`), migrate legacy Windows backslash
    //   rows ONLY when genuine legacy Windows provenance exists
    //   (`files.parent !== path.posix.dirname(files.name)`) — never corrupt
    //   pre-R13 markerless POSIX stream-only DBs!
    // - On `win32` read-only handles, dynamically refresh `temp.key_map`, `temp.*`
    //   views, and normalized-key collision checks whenever `PRAGMA data_version`
    //   changes so newly inserted POSIX backslash rows map immediately and newly
    //   introduced collisions immediately raise `WORKFLOW_STORAGE_KEY_COLLISION`!
    const isWin = this.platform === 'win32'
    if (this.readOnly) {
      if (isWin) {
        this.#win32ReadOnlySyncEnabled = true
        this.withReadSnapshot(() => {})
        return
      }
      let plan = null
      this.withReadSnapshot(() => {
        plan = this.#inspectLegacyPathsSnapshot()
        if (plan) this.#checkLegacyCollisions(plan)
      })
      if (!plan) return
      // Pi R15 #2 + OC R13 #2:
      // On POSIX (`!isWin`), guard read-only TEMP VIEW key remapping dynamically so an
      // already-open POSIX read-only connection immediately stops applying stale
      // `temp.key_map` entries as soon as another connection migrates `main` — and stays
      // disabled across subsequent migration generations ('1' -> '2' -> '3' ...).
      const activeGuardClause = ' AND ' + (!this.hasMetaTable
        ? "NOT EXISTS (SELECT 1 FROM main.sqlite_master WHERE type='table' AND name='meta')"
        : (plan.legacyMigrationGen === null
            ? "NOT EXISTS (SELECT 1 FROM main.meta WHERE key='legacy_paths_migrated')"
            : `EXISTS (SELECT 1 FROM main.meta WHERE key='legacy_paths_migrated' AND value='${String(plan.legacyMigrationGen).replace(/'/g, "''")}')`))
      // Dry-run conversion and offline inspection must see the same namespace.
      // The main DB was opened SQLITE_OPEN_READONLY; TEMP views live in memory.
      this.db.exec('PRAGMA query_only=OFF; PRAGMA temp_store=MEMORY')
      try {
        this.db.exec('CREATE TEMP TABLE IF NOT EXISTS key_map(tbl TEXT NOT NULL, old TEXT NOT NULL, name TEXT NOT NULL, parent TEXT NOT NULL, PRIMARY KEY(tbl, old))')
        this.db.exec('DELETE FROM temp.key_map')
        if (plan.legacyFilesRows.length > 0) {
          for (const row of plan.legacyFilesRows) {
            const name = canonicalKey(row.name, 'win32')
            this.q('INSERT OR IGNORE INTO temp.key_map VALUES(?,?,?,?)').run('files', row.name, name, path.posix.dirname(name))
          }
          const columns = this.q('PRAGMA main.table_info(files)').all()
          const fields = columns.map(c => c.name === 'name' ? 'coalesce(m.name,t.name) AS name' :
            c.name === 'parent' ? 'coalesce(m.parent,t.parent) AS parent' : 't.' + c.name)
          this.db.exec('DROP VIEW IF EXISTS temp.files')
          this.db.exec(`CREATE TEMP VIEW files AS SELECT ${fields.join(',')} FROM main.files t LEFT JOIN temp.key_map m ON m.tbl='files' AND m.old=t.name${activeGuardClause}`)
        }
        for (const [table, column, rows] of plan.otherRowsByTable) {
          if (rows.length === 0) continue
          for (const { old } of rows) {
            const name = canonicalKey(old, 'win32')
            this.q('INSERT OR IGNORE INTO temp.key_map VALUES(?,?,?,?)').run(table, old, name, path.posix.dirname(name))
          }
          this.db.exec(`DROP VIEW IF EXISTS temp.${table}`)
          if (table === 'blob_tombstones') {
            this.db.exec(`CREATE TEMP VIEW blob_tombstones AS SELECT DISTINCT coalesce(m.name,t.name) AS name FROM main.blob_tombstones t LEFT JOIN temp.key_map m ON m.tbl='blob_tombstones' AND m.old=t.name${activeGuardClause}`)
            continue
          }
          const columns = this.q(`PRAGMA main.table_info(${table})`).all()
          const fields = columns.map(c => c.name === column ? `coalesce(m.name,t.${column}) AS ${column}` :
            c.name === 'parent' ? 'coalesce(m.parent,t.parent) AS parent' : 't.' + c.name)
          this.db.exec(`CREATE TEMP VIEW ${table} AS SELECT ${fields.join(',')} FROM main.${table} t LEFT JOIN temp.key_map m ON m.tbl='${table}' AND m.old=t.${column}${activeGuardClause}`)
        }
        this.statements.clear()
      } finally { this.db.exec('PRAGMA query_only=ON') }
      return
    }
    const prevGeneration = this.generation
    let mutated = false
    this.transaction(() => {
      const plan = this.#inspectLegacyPathsSnapshot()
      if (plan) {
        mutated = true
        this.#checkLegacyCollisions(plan)
        this.db.exec('PRAGMA defer_foreign_keys=ON')
        for (const row of plan.legacyFilesRows) {
          const key = canonicalKey(row.name, 'win32')
          this.q('UPDATE files SET name=?,parent=? WHERE name=?').run(key, path.posix.dirname(key), row.name)
        }
        for (const [table, column, rows] of plan.otherRowsByTable) {
          for (const { old } of rows) {
            const key = canonicalKey(old, 'win32')
            if (table === 'blob_tombstones') {
              this.q('INSERT OR IGNORE INTO blob_tombstones(name) VALUES(?)').run(key)
              if (key !== old) this.q('DELETE FROM blob_tombstones WHERE name=?').run(old)
            } else {
              this.q(`UPDATE ${table} SET ${column}=? WHERE ${column}=?`).run(key, old)
            }
          }
        }
      }
      if (!this.hasTombstonesTable) {
        mutated = true
        this.db.exec('CREATE TABLE IF NOT EXISTS blob_tombstones(name TEXT PRIMARY KEY) WITHOUT ROWID')
        this.hasTombstonesTable = true
      }
      if (!this.hasMetaTable) {
        mutated = true
        this.db.exec('CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID')
        this.hasMetaTable = true
      }
      if (plan) {
        // DSH R16 #5: Preserve valid POSIX literal backslash keys (parent === posix dirname)
        // per-row during mixed legacy migration and stamp `posix_literal_keys` durably.
        if (!isWin && plan.posixFileNames.size > 0) {
          this.q("INSERT OR IGNORE INTO meta(key, value) VALUES('posix_literal_keys', '1')").run()
          this.posixLiteralKeys = true
        }
        const nextGen = plan.legacyMigrationGen === null
          ? '1'
          : String((Number.parseInt(plan.legacyMigrationGen, 10) || 1) + 1)
        this.q("INSERT OR REPLACE INTO meta(key, value) VALUES('legacy_paths_migrated', ?)").run(nextGen)
        this.writeGeneration++
      } else if (!isWin && !this.posixLiteralKeys && this.detectedPosixLiteralFiles) {
        // DSH R17 #3: Durably stamp `posix_literal_keys` when opening a markerless
        // POSIX DB containing valid POSIX backslash rows (`parent === posix dirname`),
        // without renaming or colliding any rows.
        mutated = true
        this.q("INSERT OR IGNORE INTO meta(key, value) VALUES('posix_literal_keys', '1')").run()
        this.posixLiteralKeys = true
        this.writeGeneration++
      }
    })
    if (!mutated) this.generation = prevGeneration
    this.hasTombstonesTable = true
    this.hasMetaTable = true
  }
  #verifyDatabaseFile() {
    if (!this.readOnly) return privateFile(this.file, { bigint: true })
    const stat = fs.lstatSync(this.file, { bigint: true })
    assertNoReparse(this.file)
    if (!stat.isFile() || stat.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    if (stat.nlink === 1n) return stat
    const restoreLinks = countMatchingRestoreHardLinks(this.directory, this.file, stat)
    if (1n + restoreLinks !== stat.nlink) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    return stat
  }
  check() {
    if (
      !same(this.identity, this.#verifyDatabaseFile()) ||
      !same(this.directoryIdentity, fs.lstatSync(this.directory, { bigint: true }))
    )
      storageError('WORKFLOW_STORAGE_IDENTITY_CHANGED')
  }
  #assertScopeChain(scope) {
    let cur = scope
    let closedFrame = null
    while (cur) {
      if (cur.db === this) {
        if (cur.aborted) storageError('WORKFLOW_STORAGE_ASYNC_TRANSACTION')
        if (!cur.active) closedFrame ??= cur
      }
      cur = cur.parent
    }
    if (closedFrame) storageError('WORKFLOW_STORAGE_TRANSACTION_CLOSED')
  }
  #findAsyncTxScope() {
    const top = txAsyncStorage.getStore()
    let frame = top
    let activeForThis = null
    let closedFrame = null
    while (frame) {
      if (frame.db === this) {
        if (frame.aborted) storageError('WORKFLOW_STORAGE_ASYNC_TRANSACTION')
        if (!frame.active) closedFrame ??= frame
        else activeForThis ??= frame
      }
      frame = frame.parent
    }
    if (closedFrame) storageError('WORKFLOW_STORAGE_TRANSACTION_CLOSED')
    return activeForThis
  }
  #assertAsyncTxFence() {
    this.#findAsyncTxScope()
  }
  #rawStatement(sql) {
    this.statements ??= new Map()
    let statement = this.statements.get(sql)
    if (!statement) this.statements.set(sql, (statement = this.db.prepare(sql)))
    return statement
  }
  #wrapStatement(statement, scope, { cached = false, sql = null } = {}) {
    if (!scope) {
      const cacheMap = cached
        ? (this.fencedCachedStatements ??= new WeakMap())
        : (this.fencedStatements ??= new WeakMap())
      const cachedProxy = cacheMap.get(statement)
      if (cachedProxy) return cachedProxy
    }
    const isPragma = typeof sql === 'string' && /^\s*PRAGMA\b/i.test(sql)
    const assertFence = () => {
      if (scope) this.#assertScopeChain(scope)
      this.#assertAsyncTxFence()
    }
    const ensureWin32Synced = () => {
      if (!isPragma && this.#win32ReadOnlySyncEnabled && this.readOnly && this.platform === 'win32') {
        this.#ensureWin32ReadOnlyViewsSynced()
      }
    }
    let wrapped
    wrapped = new Proxy(statement, {
      get: (target, prop) => {
        if (cached && FORBIDDEN_STATEMENT_LIFECYCLE_PROPS.has(prop)) {
          return () => {
            assertFence()
            storageError('WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN')
          }
        }
        if (scope && prop === 'db') {
          assertFence()
          return this.#wrapDbHandle(scope)
        }
        if (prop === 'valueOf') {
          return () => {
            assertFence()
            return wrapped
          }
        }
        const val = Reflect.get(target, prop, target)
        if (typeof val !== 'function') {
          if (val === target) return wrapped
          if (scope && val === this.db) return this.#wrapDbHandle(scope)
          return val
        }
        if (prop === 'iterate') {
          return (...args) => {
            assertFence()
            ensureWin32Synced()
            const iter = val.apply(target, args)
            return {
              [Symbol.iterator]() { return this },
              next(...a) { assertFence(); return iter.next(...a) },
              return(...a) {
                assertFence()
                return typeof iter.return === 'function' ? iter.return(...a) : { done: true, value: undefined }
              },
              throw(...a) {
                assertFence()
                return typeof iter.throw === 'function' ? iter.throw(...a) : { done: true, value: undefined }
              },
            }
          }
        }
        return (...args) => {
          assertFence()
          if (prop === 'get' || prop === 'all' || prop === 'run') ensureWin32Synced()
          const result = val.apply(target, args)
          if (result === target) return wrapped
          if (scope && result === this.db) return this.#wrapDbHandle(scope)
          return result
        }
      },
    })
    if (!scope) {
      const cacheMap = cached
        ? (this.fencedCachedStatements ??= new WeakMap())
        : (this.fencedStatements ??= new WeakMap())
      cacheMap.set(statement, wrapped)
    }
    return wrapped
  }
  #wrapTagStore(tagStore, scope) {
    const assertFence = () => {
      this.#assertScopeChain(scope)
      this.#assertAsyncTxFence()
    }
    let wrapped
    wrapped = new Proxy(tagStore, {
      get: (target, prop) => {
        assertFence()
        if (prop === 'db') return this.#wrapDbHandle(scope)
        if (prop === 'valueOf') {
          return () => {
            assertFence()
            return wrapped
          }
        }
        const val = Reflect.get(target, prop, target)
        if (typeof val !== 'function') {
          if (val === target) return wrapped
          if (val === this.db) return this.#wrapDbHandle(scope)
          return val
        }
        if (prop === 'iterate') {
          return (...args) => {
            assertFence()
            const iter = val.apply(target, args)
            return {
              [Symbol.iterator]() { return this },
              next(...a) { assertFence(); return iter.next(...a) },
              return(...a) {
                assertFence()
                return typeof iter.return === 'function' ? iter.return(...a) : { done: true, value: undefined }
              },
              throw(...a) {
                assertFence()
                return typeof iter.throw === 'function' ? iter.throw(...a) : { done: true, value: undefined }
              },
            }
          }
        }
        return (...args) => {
          assertFence()
          const result = val.apply(target, args)
          if (result === target) return wrapped
          if (result === this.db) return this.#wrapDbHandle(scope)
          return result
        }
      },
    })
    return wrapped
  }
  #wrapSession(session, scope) {
    const assertFence = () => {
      this.#assertScopeChain(scope)
      this.#assertAsyncTxFence()
    }
    let wrapped
    wrapped = new Proxy(session, {
      get: (target, prop) => {
        assertFence()
        if (prop === 'db') return this.#wrapDbHandle(scope)
        if (prop === 'valueOf') {
          return () => {
            assertFence()
            return wrapped
          }
        }
        const val = Reflect.get(target, prop, target)
        if (typeof val !== 'function') {
          if (val === target) return wrapped
          if (val === this.db) return this.#wrapDbHandle(scope)
          if (val === this) return this.#createTransactionScope(scope)
          return val
        }
        return (...args) => {
          assertFence()
          const result = val.apply(target, args)
          if (result === target) return wrapped
          if (result === this.db) return this.#wrapDbHandle(scope)
          if (result === this) return this.#createTransactionScope(scope)
          return result
        }
      },
    })
    return wrapped
  }
  #wrapDbHandle(scope) {
    const assertFence = () => {
      this.#assertScopeChain(scope)
      this.#assertAsyncTxFence()
    }
    let proxy
    proxy = new Proxy(this.db, {
      get: (target, prop) => {
        assertFence()
        if (FORBIDDEN_TX_LIFECYCLE_PROPS.has(prop)) {
          return () => {
            assertFence()
            storageError('WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN')
          }
        }
        if (prop === 'valueOf') {
          return () => {
            assertFence()
            return proxy
          }
        }
        const val = Reflect.get(target, prop, target)
        if (typeof val !== 'function') return val === target ? proxy : val
        if (prop === 'prepare') {
          return (...args) => {
            assertFence()
            return this.#wrapStatement(val.apply(target, args), scope)
          }
        }
        if (prop === 'createTagStore') {
          return (...args) => {
            assertFence()
            return this.#wrapTagStore(val.apply(target, args), scope)
          }
        }
        if (prop === 'createSession') {
          return (...args) => {
            assertFence()
            return this.#wrapSession(val.apply(target, args), scope)
          }
        }
        return (...args) => {
          assertFence()
          const result = val.apply(target, args)
          return result === target ? proxy : result
        }
      },
    })
    return proxy
  }
  q(sql) {
    const activeScope = this.#findAsyncTxScope()
    if (this.#win32ReadOnlySyncEnabled && this.readOnly && this.platform === 'win32' && !/^\s*PRAGMA\b/i.test(sql)) {
      this.#ensureWin32ReadOnlyViewsSynced()
    }
    return this.#wrapStatement(this.#rawStatement(sql), activeScope, { cached: true, sql })
  }
  prepare(sql) {
    const activeScope = this.#findAsyncTxScope()
    if (this.#win32ReadOnlySyncEnabled && this.readOnly && this.platform === 'win32' && !/^\s*PRAGMA\b/i.test(sql)) {
      this.#ensureWin32ReadOnlyViewsSynced()
    }
    return this.#wrapStatement(this.db.prepare(sql), activeScope, { sql })
  }
  hasTombstone(name) {
    const run = () => {
      if (!this.hasTombstonesTable) {
        // OC R13 #1: Dynamically detect a `blob_tombstones` table created by a
        // concurrent writer AFTER this read-only handle opened, instead of caching
        // `hasTombstonesTable = false` forever and resurrecting tombstoned shadows.
        if (!this.q("SELECT 1 FROM main.sqlite_master WHERE type='table' AND name='blob_tombstones' LIMIT 1").get()) {
          return false
        }
        this.hasTombstonesTable = true
      }
      return Boolean(this.q('SELECT 1 FROM blob_tombstones WHERE name=?').get(canonicalKey(name, this.platform)))
    }
    return this.readOnly && this.platform === 'win32' ? this.withReadSnapshot(run) : run()
  }
  setTombstone(name) {
    this.#assertAsyncTxFence()
    name = canonicalKey(name, this.platform)
    this.transaction(() => {
      if (!this.hasTombstonesTable) return
      this.#markPosixLiteralKeys(name)
      const res = this.q('INSERT OR IGNORE INTO blob_tombstones(name) VALUES(?)').run(name)
      if (res.changes > 0) this.writeGeneration++
    })
  }
  clearTombstone(name) {
    this.#assertAsyncTxFence()
    name = canonicalKey(name, this.platform)
    if (!this.hasTombstonesTable) return
    const res = this.q('DELETE FROM blob_tombstones WHERE name=?').run(name)
    if (res.changes > 0) this.writeGeneration++
  }
  changeWatermark() {
    const dataVersion = this.q('PRAGMA data_version').get().data_version
    const schemaVersion = this.q('PRAGMA schema_version').get().schema_version
    const userVersion = this.q('PRAGMA user_version').get().user_version
    return `${dataVersion}:${this.generation}:${schemaVersion}:${userVersion}`
  }
  #createTransactionScope(scope) {
    let proxy
    proxy = new Proxy(this, {
      get(target, prop) {
        if (FORBIDDEN_TX_LIFECYCLE_PROPS.has(prop)) {
          return () => {
            target.#assertScopeChain(scope)
            target.#assertAsyncTxFence()
            storageError('WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN')
          }
        }
        if (prop === 'valueOf') {
          return () => {
            target.#assertScopeChain(scope)
            target.#assertAsyncTxFence()
            return proxy
          }
        }
        if (prop === 'db') {
          target.#assertScopeChain(scope)
          target.#assertAsyncTxFence()
          return target.#wrapDbHandle(scope)
        }
        if (prop === 'q') {
          return sql => {
            target.#assertScopeChain(scope)
            target.#assertAsyncTxFence()
            return target.#wrapStatement(target.#rawStatement(sql), scope, { cached: true })
          }
        }
        if (prop === 'prepare') {
          return sql => {
            target.#assertScopeChain(scope)
            target.#assertAsyncTxFence()
            return target.#wrapStatement(target.db.prepare(sql), scope)
          }
        }
        const value = Reflect.get(target, prop, target)
        if (typeof value !== 'function') {
          if (value === target) return proxy
          if (value === target.db) return target.#wrapDbHandle(scope)
          return value
        }
        return (...args) => {
          target.#assertScopeChain(scope)
          target.#assertAsyncTxFence()
          const result = value.apply(target, args)
          if (result === target) return proxy
          if (result === target.db) return target.#wrapDbHandle(scope)
          return result
        }
      },
    })
    return proxy
  }
  withReadSnapshot(operation) {
    this.#assertAsyncTxFence()
    if (this.inTransaction || this.db.isTransaction) {
      if (this.#win32ReadOnlySyncEnabled && this.readOnly && this.platform === 'win32' && !this.#inReadSnapshot) {
        this.#syncWin32ReadOnlyViewsInSnapshot()
      }
      return operation()
    }
    this.db.exec('BEGIN')
    const prevInReadSnapshot = this.#inReadSnapshot
    this.#inReadSnapshot = true
    let synced = null
    try {
      if (this.#win32ReadOnlySyncEnabled && this.readOnly && this.platform === 'win32') {
        synced = this.#syncWin32ReadOnlyViewsInSnapshot()
      }
      return operation()
    } finally {
      this.#inReadSnapshot = prevInReadSnapshot
      if (this.db.isTransaction) {
        if (synced?.commitTemp) {
          try {
            // Main DB was opened SQLITE_OPEN_READONLY and `operation()` ran under
            // `PRAGMA query_only=ON`; COMMIT persists only the refreshed in-memory
            // `temp.key_map` / `temp.*` views atomically with this read snapshot.
            this.db.exec('COMMIT')
            this.#readOnlySyncedVersion = synced.version
          } catch (commitError) {
            if (this.db.isTransaction) {
              try { this.db.exec('ROLLBACK') } catch {}
            }
            throw commitError
          }
        } else {
          this.db.exec('ROLLBACK')
          if (synced?.version) this.#readOnlySyncedVersion = synced.version
        }
      }
    }
  }
  onCommit(callback) {
    if (typeof callback !== 'function') return
    this.#assertAsyncTxFence()
    if (this.inTransaction) {
      this.afterCommit ??= []
      this.afterCommit.push(callback)
    } else {
      callback()
    }
  }
  transaction(operation) {
    this.#assertAsyncTxFence()
    if (this.readOnly) storageError('WORKFLOW_STORAGE_READ_ONLY')
    if (isAsyncCallable(operation)) {
      const error = Object.assign(new Error('WORKFLOW_STORAGE_ASYNC_TRANSACTION'), {
        code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION',
      })
      if (this.inTransaction) this.rollbackReason ??= error
      throw error
    }
    if (this.inTransaction) {
      const savepoint = `wf_sp_${++this.savepointSeq}`
      const priorPinCount = this.newPins.length
      const priorAfterCommitCount = this.afterCommit.length
      const scope = { db: this, active: true, aborted: false, parent: txAsyncStorage.getStore() ?? null }
      const tx = this.#createTransactionScope(scope)
      this.db.exec(`SAVEPOINT ${savepoint}`)
      try {
        const value = txAsyncStorage.run(scope, () => operation(tx))
        if (value && typeof value.then === 'function') {
          scope.aborted = true
          scope.active = false
          try { value.then(() => {}, () => {}) } catch {}
          storageError('WORKFLOW_STORAGE_ASYNC_TRANSACTION')
        }
        this.db.exec(`RELEASE SAVEPOINT ${savepoint}`)
        return value
      } catch (error) {
        scope.active = false
        this.afterCommit.splice(priorAfterCommitCount)
        try {
          if (this.db.isTransaction && this.newPins.length > priorPinCount) {
            const addedPins = this.newPins.splice(priorPinCount)
            for (const pin of new Set(addedPins)) {
              if (!this.newPins.includes(pin)) {
                try { fs.rmSync(pin, { force: true }) } catch {}
              }
            }
            try { syncDirectory(path.join(this.directory, 'media-pins')) } catch {}
          }
        } finally {
          if (this.db.isTransaction) {
            try {
              this.db.exec(`ROLLBACK TO SAVEPOINT ${savepoint}; RELEASE SAVEPOINT ${savepoint}`)
            } catch {}
          }
        }
        this.rollbackReason ??= error
        throw error
      } finally {
        scope.active = false
      }
    }
    this.check()
    const scope = { db: this, active: true, aborted: false, parent: txAsyncStorage.getStore() ?? null }
    const tx = this.#createTransactionScope(scope)
    this.db.exec('BEGIN IMMEDIATE')
    this.inTransaction = true
    this.rollbackReason = null
    this.newPins = []
    this.afterCommit = []
    this.savepointSeq = 0
    let committedResult
    let commitCallbacks = []
    try {
      const value = txAsyncStorage.run(scope, () => operation(tx))
      if (value && typeof value.then === 'function') {
        scope.aborted = true
        scope.active = false
        try { value.then(() => {}, () => {}) } catch {}
        storageError('WORKFLOW_STORAGE_ASYNC_TRANSACTION')
      }
      if (this.rollbackReason) throw this.rollbackReason
      this.db.exec('COMMIT')
      this.generation++
      commitCallbacks = this.afterCommit
      this.afterCommit = []
      committedResult = value
    } catch (error) {
      scope.active = false
      this.afterCommit = []
      // Unlink pins freshly created by this transaction ONLY while still holding
      // SQLite's BEGIN IMMEDIATE writer lock (before ROLLBACK). Otherwise a second
      // writer could acquire BEGIN IMMEDIATE, adopt the link, commit, and then lose
      // its committed pin to our delayed unlink.
      try {
        if (this.db.isTransaction && this.newPins.length) {
          for (const pin of new Set(this.newPins)) {
            try { fs.rmSync(pin, { force: true }) } catch {}
          }
          try { syncDirectory(path.join(this.directory, 'media-pins')) } catch {}
        }
      } finally {
        this.newPins = []
        this.writeGeneration++
        if (this.db.isTransaction) this.db.exec('ROLLBACK')
      }
      throw error
    } finally {
      scope.active = false
      this.newPins = []
      this.afterCommit = []
      this.savepointSeq = 0
      this.inTransaction = false
    }
    for (const cb of commitCallbacks) cb()
    return committedResult
  }
  contentHash(bytes) {
    // Reuse only exact byte values. Every integrity check still compares the current bytes with the expected digest.
    if (bytes.length > 8192) return sha256(bytes)
    const key = bytes.toString('latin1')
    const known = this.shortHashes.get(key)
    if (known) return known
    while (this.shortHashes.size >= 2048 || this.shortHashBytes + key.length > 1024 * 1024) {
      const oldest = this.shortHashes.keys().next().value
      this.shortHashBytes -= oldest.length
      this.shortHashes.delete(oldest)
    }
    const digest = sha256(bytes)
    this.shortHashes.set(key, digest)
    this.shortHashBytes += key.length
    return digest
  }
  chunk(bytes, knownSha) {
    const hash = Buffer.from(knownSha ?? this.contentHash(bytes), 'hex')
    const old = this.q('SELECT id FROM chunks WHERE hash=?').get(hash)
    if (old) return old.id
    const compressed = bytes.length >= 256 ? zstdCompressSync(bytes) : bytes
    const codec = compressed.length < bytes.length ? 1 : 0
    return Number(
      this.q('INSERT INTO chunks(hash,codec,data) VALUES(?,?,?)').run(hash, codec, codec ? compressed : bytes)
        .lastInsertRowid
    )
  }
  *pieces(bytes, knownSha) {
    // Both Messages blocks (source.data) and Chat Completions use canonical
    // image bytes. Magic prefixes also occur inside nested JSON strings.
    const magic = /data:image\/[a-zA-Z0-9.+-]+;base64,|iVBORw0KGg|\/9j\/|R0lGOD|UklGR/g
    const text = bytes.length >= 4096 ? bytes.toString('latin1') : ''
    let start = 0,
      match
    while ((match = magic.exec(text))) {
      const explicit = match[0].startsWith('data:')
      const body = explicit ? magic.lastIndex : match.index
      if (!explicit && body && is64(bytes[body - 1])) continue
      let end = body
      while (end < bytes.length && is64(bytes[end])) end++
      if (end - body < 4096 || (end - body) % 4) continue
      const encoded = text.slice(body, end),
        raw = Buffer.from(encoded, 'base64')
      if (raw.toString('base64') !== encoded) continue
      magic.lastIndex = end
      for (const piece of textPieces(bytes.subarray(start, body))) yield [this.chunk(piece), piece.length, 0]
      const id = this.pin(raw)
      if (id) yield [-id, encoded.length, 1]
      else
        for (let i = 0; i < raw.length; i += 49152) {
          const piece = raw.subarray(i, i + 49152)
          yield [this.chunk(piece), Math.ceil(piece.length / 3) * 4, 1]
        }
      start = end
    }
    if (knownSha && start === 0 && bytes.length && bytes.length <= maxChunkBytes) {
      yield [this.chunk(bytes, knownSha), bytes.length, 0]
      return
    }
    for (const piece of textPieces(bytes.subarray(start))) yield [this.chunk(piece), piece.length, 0]
  }
  verifyPinFile(dir, target, raw, { sync = false } = {}) {
    if (!isRealPath(dir)) storageError('WORKFLOW_STORAGE_UNSAFE_PIN')
    let fd = openNoFollow(target, sync && process.platform === 'win32' ? fs.constants.O_RDWR : fs.constants.O_RDONLY)
    try {
      if (!isRealPath(target)) storageError('WORKFLOW_STORAGE_UNSAFE_PIN')
      const info = fs.fstatSync(fd)
      if (!info.isFile() || info.size !== raw.length || !fs.readFileSync(fd).equals(raw))
        storageError('WORKFLOW_STORAGE_PIN_CONTENT_CHANGED')
      if (sync) fs.fsyncSync(fd)
    } finally {
      const cur = fd
      fd = null
      fs.closeSync(cur)
    }
  }
  verifyPinBySha(dir, target, expectedSha, expectedSize, { sync = false } = {}) {
    if (!isRealPath(dir)) storageError('WORKFLOW_STORAGE_UNSAFE_PIN')
    let fd = openNoFollow(target, sync && process.platform === 'win32' ? fs.constants.O_RDWR : fs.constants.O_RDONLY)
    try {
      if (!isRealPath(target)) storageError('WORKFLOW_STORAGE_UNSAFE_PIN')
      const info = fs.fstatSync(fd)
      if (!info.isFile() || info.size !== expectedSize || sha256(fs.readFileSync(fd)) !== expectedSha)
        storageError('WORKFLOW_STORAGE_PIN_CONTENT_CHANGED')
      if (sync) fs.fsyncSync(fd)
    } finally {
      const cur = fd
      fd = null
      fs.closeSync(cur)
    }
  }
  linkAndVerifyPin(dir, source, target, raw) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
    if (!isRealPath(dir)) storageError('WORKFLOW_STORAGE_UNSAFE_PIN')
    try {
      fs.linkSync(source, target)
      this.newPins.push(target)
    } catch (error) {
      if (['EXDEV', 'ENOENT', 'ENOTSUP', 'EOPNOTSUPP', 'ENOSYS', 'EPERM'].includes(error.code)) return null
      if (error.code !== 'EEXIST') throw error
    }
    this.verifyPinFile(dir, target, raw, { sync: true })
    this.verifiedPins.delete(path.basename(target))
    syncDirectory(dir)
    return true
  }
  linkAndVerifyPinBySha(dir, source, target, expectedSha, expectedSize) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
    if (!isRealPath(dir)) storageError('WORKFLOW_STORAGE_UNSAFE_PIN')
    try {
      fs.linkSync(source, target)
      this.newPins.push(target)
    } catch (error) {
      if (['EXDEV', 'ENOENT', 'ENOTSUP', 'EOPNOTSUPP', 'ENOSYS', 'EPERM'].includes(error.code)) return null
      if (error.code !== 'EEXIST') throw error
    }
    this.verifyPinBySha(dir, target, expectedSha, expectedSize, { sync: true })
    this.verifiedPins.delete(path.basename(target))
    syncDirectory(dir)
    return true
  }
  ensureDocumentPins(docId) {
    const images = this.q(`
      WITH RECURSIVE tree(doc) AS (
        SELECT ?
        UNION
        SELECT n.child FROM tree t
        JOIN spans s ON s.doc = t.doc
        JOIN nested n ON n.layout = s.layout
      )
      SELECT DISTINCT i.id, i.sha, i.size, i.pin
      FROM tree t
      JOIN spans s ON s.doc = t.doc
      JOIN layout_images li ON li.layout = s.layout
      JOIN images i ON i.id = li.image
    `).all(docId)
    if (!images.length) return true
    const dir = path.join(this.directory, 'media-pins')
    let allPinned = true
    for (const image of images) {
      if (image.pin !== image.sha) storageError('WORKFLOW_STORAGE_PIN_CONTENT_CHANGED')
      const target = path.join(dir, image.pin)
      try {
        this.verifyPinBySha(dir, target, image.sha, image.size)
        continue
      } catch (error) {
        if (error.code !== 'ENOENT') throw error
      }
      const source = this.mediaLookup ? this.mediaLookup(image.sha, image.size) : null
      if (!source || !this.linkAndVerifyPinBySha(dir, source, target, image.sha, image.size)) {
        allPinned = false
      }
    }
    return allPinned
  }
  pin(raw) {
    if (!this.mediaLookup) return null
    const sha = sha256(raw)
    const dir = path.join(this.directory, 'media-pins')
    const known = this.q('SELECT id, size, pin FROM images WHERE sha=?').get(sha)
    if (known) {
      if (known.size !== raw.length || known.pin !== sha) {
        storageError('WORKFLOW_STORAGE_PIN_CONTENT_CHANGED')
      }
      const target = path.join(dir, known.pin)
      try {
        this.verifyPinFile(dir, target, raw)
        return known.id
      } catch (error) {
        if (error.code !== 'ENOENT') throw error
      }
      const source = this.mediaLookup(sha, raw.length)
      if (!source) return null
      if (!this.linkAndVerifyPin(dir, source, target, raw)) return null
      return known.id
    }
    const source = this.mediaLookup(sha, raw.length)
    if (!source) return null
    const target = path.join(dir, sha)
    if (!this.linkAndVerifyPin(dir, source, target, raw)) return null
    return Number(
      this.q('INSERT INTO images(sha,size,pin) VALUES(?,?,?)').run(sha, raw.length, sha).lastInsertRowid
    )
  }
  *documentPieces(bytes, kind, sha) {
    const spans = storedChildren(bytes, kind, this.pageBytes)
    let pos = 0
    for (const { start, end, kind: childKind } of spans) {
      if (start > pos) yield* this.pieces(bytes.subarray(pos, start))
      const child = this.intern(bytes.subarray(start, end), childKind)
      yield [child.id, end - start, 2]
      pos = end
    }
    if (pos < bytes.length) yield* this.pieces(bytes.subarray(pos), pos === 0 ? sha : undefined)
  }
  populateSpans(doc, bytes, kind, sha) {
    let entries = [],
      at = 0
    const flush = () => {
      if (!entries.length) return
      const data = Buffer.allocUnsafe(entries.length * 12)
      let count = 0
      for (const [index, [id, length, codec]] of entries.entries()) {
        data.writeInt32LE(id, index * 12)
        data.writeUInt32LE(length, index * 12 + 4)
        data.writeUInt32LE(codec, index * 12 + 8)
        count += length
      }
      // An ordered tuple sequence shorter than a SHA-256 key is already an
      // exact, collision-free key. The old 32-byte namespace stays disjoint.
      const compact = data.length < 32
      const hash = compact ? data : Buffer.from(this.contentHash(data), 'hex')
      const existing = compact
        ? this.q(`SELECT id FROM layouts
            WHERE hash=? OR (length(hash)=32 AND length(entries)<32 AND entries=?) LIMIT 1`).get(data, data)
        : this.q('SELECT id FROM layouts WHERE hash=?').get(hash)
      const id =
        existing?.id ??
        Number(this.q('INSERT INTO layouts(hash,entries) VALUES(?,?)').run(hash, data).lastInsertRowid)
      if (!existing)
        for (const chunk of new Set(
          entries.filter((item) => item[2] !== 2 && item[0] > 0).map((item) => item[0])
        ))
          this.q('INSERT INTO members VALUES(?,?)').run(id, chunk)
      if (!existing)
        for (const child of new Set(entries.filter((item) => item[2] === 2).map((item) => item[0])))
          this.q('INSERT INTO nested VALUES(?,?)').run(id, child)
      if (!existing)
        for (const image of new Set(entries.filter((item) => item[0] < 0).map((item) => -item[0])))
          this.q('INSERT INTO layout_images VALUES(?,?)').run(id, image)
      this.q('INSERT INTO spans(doc,at,layout) VALUES(?,?,?)').run(doc, at, id)
      at += count
      entries = []
    }
    for (const piece of this.documentPieces(bytes, kind, sha)) {
      entries.push(piece)
      if (
        entries.length >= 96 ||
        (entries.length >= 12 && ((Math.imul(piece[0], 2654435761) >>> 21) & 31) === 0)
      )
        flush()
    }
    flush()
  }
  intern(bytes, kind) {
    const sha = this.contentHash(bytes),
      old = this.q('SELECT id,size FROM documents WHERE sha=?').get(sha)
    if (old) {
      if (old.size !== bytes.length) storageError('WORKFLOW_STORAGE_CONTENT_CHANGED')
      if (kind) this.q('INSERT OR IGNORE INTO versions VALUES(?,?)').run(kind, old.id)
      // Verify/repair every image pin reachable from this existing document
      // (including nested children). If any missing pin cannot be re-linked,
      // re-materialize the document's spans inline so readers never hit ENOENT.
      if (!this.ensureDocumentPins(old.id)) {
        const oldLayouts = this.q('SELECT DISTINCT layout FROM spans WHERE doc=?').all(old.id)
        this.q('DELETE FROM spans WHERE doc=?').run(old.id)
        this.populateSpans(old.id, bytes, kind, sha)
        this.releaseUnreferencedLayouts(oldLayouts)
      }
      return { id: old.id, sha, size: old.size }
    }
    const doc = Number(
      this.q('INSERT INTO documents(sha,size) VALUES(?,?)').run(sha, bytes.length).lastInsertRowid
    )
    if (kind) this.q('INSERT INTO versions VALUES(?,?)').run(kind, doc)
    this.populateSpans(doc, bytes, kind, sha)
    return { id: doc, sha, size: bytes.length }
  }
  #verifySealedWitness(parsed) {
    if (
      !parsed
      || typeof parsed !== 'object'
      || !Number.isSafeInteger(parsed.revision)
      || parsed.revision < 1
      || typeof parsed.binding !== 'string'
      || !SHA256_HEX.test(parsed.binding)
      || !['PREPARED', 'COMMITTED'].includes(parsed.phase)
      || typeof parsed.candidateChecksum !== 'string'
      || !SHA256_HEX.test(parsed.candidateChecksum)
      || typeof parsed.checksum !== 'string'
      || !SHA256_HEX.test(parsed.checksum)
    ) {
      return null
    }
    const candidates = [parsed]
    try {
      const decoded = unitWitnessCodec.decode(parsed)
      if (decoded && decoded !== parsed) candidates.unshift(decoded)
    } catch {}
    for (const candidate of candidates) {
      const { checksum, ...body } = candidate
      if (typeof checksum === 'string' && checksum === digest(body)) {
        return candidate
      }
    }
    return null
  }
  #legacyLedgerClassification() {
    // If any modern default or relocated-legacy ledger row already exists,
    // `graph/state` and `graph/witness` belong to the public namespace.
    const hasModernDefault = Boolean(
      this.q(
        "SELECT 1 FROM files WHERE name IN ('.workflow-ledger/state','.workflow-ledger/witness','.workflow-ledger/legacy/state','.workflow-ledger/legacy/witness') LIMIT 1"
      ).get()
    )
    if (hasModernDefault) {
      return { stateIsLegacy: false, witnessIsLegacy: false }
    }
    const hasModernLedger = Boolean(
      this.q("SELECT 1 FROM files WHERE name LIKE '.workflow-ledger/%' LIMIT 1").get()
    )
    const witnessRow = this.q(
      `SELECT f.doc, d.sha, d.size FROM files f
       JOIN documents d ON d.id = f.doc
       WHERE f.name = 'graph/witness'
         AND EXISTS (SELECT 1 FROM versions v WHERE v.kind = 'witness' AND v.doc = f.doc)
       LIMIT 1`
    ).get()
    const stateRow = this.q(
      `SELECT f.doc, d.sha, d.size FROM files f
       JOIN documents d ON d.id = f.doc
       WHERE f.name = 'graph/state'
         AND EXISTS (SELECT 1 FROM versions v WHERE v.kind = 'graph' AND v.doc = f.doc)
       LIMIT 1`
    ).get()
    // Pi R5 #9 & OC R6 #2 / Pi R5 #8: Verify `graph/witness`'s cryptographic
    // default-ledger binding FIRST (before checking whether any other public row
    // like `copy.json` shares its deduplicated `doc` ID!), and NEVER swallow
    // EIO / SQLite / storage read errors (only catch SyntaxError on JSON.parse).
    let sealedWitness = null
    let witnessMatchesOtherBinding = false
    if (witnessRow) {
      const rawWitnessBytes = this.range(witnessRow)
      let parsed = null
      try {
        parsed = JSON.parse(rawWitnessBytes)
      } catch (error) {
        if (!(error instanceof SyntaxError)) throw error
      }
      if (parsed) {
        sealedWitness = this.#verifySealedWitness(parsed)
        if (sealedWitness && this.defaultLedgerBindings?.size > 0) {
          if (this.defaultLedgerBindings.has(sealedWitness.binding)) {
            return {
              stateIsLegacy: Boolean(stateRow),
              witnessIsLegacy: true,
            }
          }
          witnessMatchesOtherBinding = true
        }
      }
    }
    if (hasModernLedger || witnessMatchesOtherBinding) {
      return { stateIsLegacy: false, witnessIsLegacy: false }
    }
    const stateShared = stateRow
      ? Boolean(this.q("SELECT 1 FROM files WHERE doc = ? AND name <> 'graph/state' LIMIT 1").get(stateRow.doc))
      : false
    const witnessShared = witnessRow
      ? Boolean(this.q("SELECT 1 FROM files WHERE doc = ? AND name <> 'graph/witness' LIMIT 1").get(witnessRow.doc))
      : false
    return {
      stateIsLegacy: Boolean(stateRow && (Boolean(sealedWitness) || !stateShared)),
      witnessIsLegacy: Boolean(witnessRow && (Boolean(sealedWitness) || !witnessShared)),
    }
  }
  #effectiveOrigin(name, doc, storedOrigin) {
    if (this.hasOriginColumn && typeof storedOrigin === 'string') return storedOrigin
    if (name.startsWith('.workflow-ledger/')) return 'ledger'
    if (name === 'graph/state' || name === 'graph/witness') {
      const { stateIsLegacy, witnessIsLegacy } = this.#legacyLedgerClassification()
      if (name === 'graph/state' && stateIsLegacy) return 'legacy_ledger'
      if (name === 'graph/witness' && witnessIsLegacy) return 'legacy_ledger'
    }
    return 'public'
  }
  #relocateLegacyLedgerRows() {
    for (const [legacyKey, relocatedKey] of [
      ['graph/state', '.workflow-ledger/legacy/state'],
      ['graph/witness', '.workflow-ledger/legacy/witness'],
    ]) {
      const legacyRow = this.info(legacyKey)
      if (!legacyRow || legacyRow.origin !== 'legacy_ledger') continue
      const existingRelocated = this.info(relocatedKey)
      if (!existingRelocated) {
        this.q(
          `INSERT INTO files(name,parent,doc,generation,updated,origin) VALUES(?,?,?,?,?,?)`,
        ).run(relocatedKey, '.workflow-ledger/legacy', legacyRow.doc, legacyRow.generation, legacyRow.updated, 'legacy_ledger')
      }
      this.q("DELETE FROM files WHERE name=? AND origin='legacy_ledger'").run(legacyKey)
      if (existingRelocated && existingRelocated.doc !== legacyRow.doc) {
        this.release(legacyRow.doc)
      }
    }
  }
  put(name, data, { exclusive = false, expected, revision, kind, publicBlob = false, internal = false, origin } = {}) {
    this.#assertAsyncTxFence()
    name = canonicalKey(name, this.platform)
    const bytes = Buffer.isBuffer(data) ? data : Buffer.from(data)
    return this.transaction(() => {
      if (publicBlob && (name === 'graph' || name.startsWith('graph/'))) {
        this.#relocateLegacyLedgerRows()
      }
      let rowOrigin = origin
      if (!publicBlob && !internal && (name === 'graph/state' || name === 'graph/witness')) {
        const suffix = name === 'graph/state' ? 'state' : 'witness'
        const defaultAlias = `.workflow-ledger/${suffix}`
        const taskGraphAlias = `.workflow-ledger/named/task-graph.json/${suffix}`
        const relocatedLegacyAlias = `.workflow-ledger/legacy/${suffix}`
        if (this.info(defaultAlias)) {
          name = defaultAlias
          internal = true
          rowOrigin ??= 'ledger'
          kind ??= suffix === 'witness' ? 'witness' : 'graph'
        } else if (this.info(taskGraphAlias)) {
          name = taskGraphAlias
          internal = true
          rowOrigin ??= 'ledger'
          kind ??= suffix === 'witness' ? 'witness' : 'graph'
        } else if (this.info(relocatedLegacyAlias)) {
          name = relocatedLegacyAlias
          internal = true
          rowOrigin ??= 'legacy_ledger'
          kind ??= suffix === 'witness' ? 'witness' : 'graph'
        } else {
          const existingAtName = this.info(name)
          const existingGraphFile = this.info('graph')
          if (existingAtName?.origin === 'public' || existingGraphFile?.origin === 'public') {
            name = relocatedLegacyAlias
            internal = true
          }
          rowOrigin ??= 'legacy_ledger'
          kind ??= suffix === 'witness' ? 'witness' : 'graph'
        }
      }
      rowOrigin ??= internal ? 'ledger' : (name.startsWith('.workflow-ledger/') ? 'ledger' : 'public')
      const old = this.info(name)
      const tombstoned = this.hasTombstone(name)
      const parts = name.split('/')
      let ancestorCursor = this.directory
      let tombstonedPhysicalAncestor = false
      for (let i = 0; i < parts.length - 1; i++) {
        const ancestorKey = parts.slice(0, i + 1).join('/')
        const ancestorHit = rowOrigin === 'public' && this.hasOriginColumn
          ? this.q("SELECT 1 FROM files WHERE name = ? AND origin = 'public' LIMIT 1").get(ancestorKey)
          : this.q('SELECT 1 FROM files WHERE name = ? LIMIT 1').get(ancestorKey)
        if (ancestorHit) {
          storageError('ENOTDIR')
        }
        if (!internal && !tombstonedPhysicalAncestor) {
          ancestorCursor = path.join(ancestorCursor, parts[i])
          const st = fs.lstatSync(ancestorCursor, { throwIfNoEntry: false })
          if (st) {
            if (st.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
            if (!st.isDirectory()) {
              if (st.isFile() && this.hasTombstone(ancestorKey)) {
                tombstonedPhysicalAncestor = true
              } else {
                storageError('ENOTDIR')
              }
            }
          }
        }
      }
      const hasVirtualDir = rowOrigin === 'public' && this.hasOriginColumn
        ? this.q("SELECT 1 FROM files WHERE name >= ? AND name < ? AND origin = 'public' LIMIT 1").get(name + '/', name + '0')
        : this.q('SELECT 1 FROM files WHERE name >= ? AND name < ? LIMIT 1').get(name + '/', name + '0')
      if (hasVirtualDir) storageError(exclusive ? 'EEXIST' : 'EISDIR')
      if (!internal && !tombstonedPhysicalAncestor) {
        const physicalPath = path.join(this.directory, ...parts)
        const physical = fs.lstatSync(physicalPath, { throwIfNoEntry: false })
        if (physical) {
          if (physical.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
          if (physical.isDirectory()) storageError(exclusive ? 'EEXIST' : 'EISDIR')
          if (!physical.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
          if (exclusive && !tombstoned) storageError('EEXIST')
        }
      }
      if (exclusive && old) storageError('EEXIST')
      if (expected !== undefined && (old?.sha ?? null) !== expected) storageError('CAS_CONFLICT')
      const docKind = kind !== undefined
        ? kind
        : (publicBlob && (name === 'graph/state' || name === 'graph/witness') ? undefined : documentKind(name))
      const doc = this.intern(bytes, docKind)
      if (old?.sha !== doc.sha || old?.origin !== rowOrigin)
        this.q(
          `INSERT INTO files(name,parent,doc,generation,updated,origin) VALUES(?,?,?,?,?,?)
        ON CONFLICT(name) DO UPDATE SET doc=excluded.doc,generation=excluded.generation,updated=excluded.updated,origin=excluded.origin`
        ).run(name, path.posix.dirname(name), doc.id, (old?.generation ?? 0) + 1, Date.now(), rowOrigin)
      if (old?.sha !== doc.sha && /^execution-view-v1\/[a-f0-9-]{36}\.json$/.test(name)) {
        const row = JSON.parse(bytes)
        if (
          row.id + '.json' !== path.posix.basename(name) ||
          !Number.isSafeInteger(row.sequence) ||
          !Number.isSafeInteger(row.revision) ||
          typeof row.key !== 'string' ||
          typeof row.state !== 'string'
        )
          storageError('INVALID_DISPLAY_RECORD')
        this.q(
          `INSERT INTO display_index VALUES(?,?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET rev=excluded.rev,state=excluded.state`
        ).run(name, row.id, row.key, row.sequence, row.revision, row.state)
      }
      // A supervision-only commit legitimately keeps the graph revision. Its
      // durable ordinal still advances and both exact states remain queryable.
      if (revision !== undefined && old?.sha !== doc.sha)
        this.q(
          'INSERT INTO state_history SELECT ?,coalesce(max(ordinal),0)+1,?,? FROM state_history WHERE series=?'
        ).run(name, revision, doc.id, name)
      if (old && old.doc !== doc.id) this.release(old.doc)
      if (this.hasTombstonesTable && rowOrigin === 'public') {
        this.q('DELETE FROM blob_tombstones WHERE name=?').run(name)
        for (let i = 1; i < parts.length; i++) {
          const anc = parts.slice(0, i).join('/')
          const ancPath = path.join(this.directory, ...parts.slice(0, i))
          let ancPhysicalFile = false
          try {
            ancPhysicalFile = Boolean(fs.lstatSync(ancPath, { throwIfNoEntry: false })?.isFile())
          } catch (error) {
            if (error?.code !== 'ENOTDIR') throw error
          }
          // Keep the ancestor tombstone intact while a physical regular file still
          // occupies `ancPath` (e.g. deferred onCommit unlink in an active tx or prior EBUSY).
          if (!ancPhysicalFile) {
            this.q('DELETE FROM blob_tombstones WHERE name=?').run(anc)
          }
        }
      }
      this.#markPosixLiteralKeys(name)
      this.writeGeneration++
      return { sha: doc.sha, size: bytes.length }
    })
  }
  info(name, { publicOnly = false } = {}) {
    const run = () => {
      const key = canonicalKey(name, this.platform)
      const row = this.hasOriginColumn
        ? this.q(
          'SELECT f.doc,f.generation,f.updated,f.origin,d.sha,d.size FROM files f JOIN documents d ON d.id=f.doc WHERE f.name=?'
        ).get(key)
        : this.q(
          'SELECT f.doc,f.generation,f.updated,d.sha,d.size FROM files f JOIN documents d ON d.id=f.doc WHERE f.name=?'
        ).get(key)
      if (!row) return undefined
      const effective = this.#effectiveOrigin(key, row.doc, row.origin)
      if (publicOnly && effective !== 'public') return undefined
      return { ...row, origin: effective }
    }
    return this.readOnly && this.platform === 'win32' ? this.withReadSnapshot(run) : run()
  }
  list(directory, { publicOnly = false } = {}) {
    const run = () => {
      const root = directory === '.' ? '' : canonicalKey(directory, this.platform) + '/'
      const prefixEnd = root ? root.slice(0, -1) + '0' : null
      if (publicOnly && this.hasOriginColumn) {
        const rows = root
          ? this.q("SELECT name FROM files WHERE origin='public' AND name>=? AND name<? ORDER BY name").iterate(root, prefixEnd)
          : this.q("SELECT name FROM files WHERE origin='public' ORDER BY name").iterate()
        return [...new Set(Array.from(rows, row => row.name.slice(root.length).split('/', 1)[0]))]
      }
      if (publicOnly) {
        const rows = root
          ? this.q('SELECT name,doc FROM files WHERE name>=? AND name<? ORDER BY name').all(root, prefixEnd)
          : this.q('SELECT name,doc FROM files ORDER BY name').all()
        const out = new Set()
        for (const row of rows) {
          if (this.#effectiveOrigin(row.name, row.doc) !== 'public') continue
          out.add(row.name.slice(root.length).split('/', 1)[0])
        }
        return [...out]
      }
      const rows = root ? this.q('SELECT name FROM files WHERE name>=? AND name<? ORDER BY name').iterate(root, prefixEnd)
        : this.q('SELECT name FROM files ORDER BY name').iterate()
      return [...new Set(Array.from(rows, row => row.name.slice(root.length).split('/', 1)[0]))]
    }
    return this.readOnly && this.platform === 'win32' ? this.withReadSnapshot(run) : run()
  }
  hasPublicDirectory(norm) {
    const run = () => {
      const key = canonicalKey(norm, this.platform)
      if (this.hasOriginColumn) {
        return Boolean(
          this.q("SELECT 1 FROM files WHERE origin='public' AND (parent = ? OR (parent >= ? AND parent < ?)) LIMIT 1")
            .get(key, key + '/', key + '0'),
        )
      }
      const rows = this.q('SELECT name,doc FROM files WHERE parent = ? OR (parent >= ? AND parent < ?)').all(key, key + '/', key + '0')
      return rows.some(row => this.#effectiveOrigin(row.name, row.doc) === 'public')
    }
    return this.readOnly && this.platform === 'win32' ? this.withReadSnapshot(run) : run()
  }
  publicFileSizes(norm = '') {
    const run = () => {
      if (this.hasOriginColumn) {
        return norm
          ? this.q(
            `SELECT f.name, d.size FROM files f JOIN documents d ON d.id = f.doc
             WHERE f.origin = 'public' AND (f.name = ? OR (f.name >= ? AND f.name < ?))`,
          ).all(norm, norm + '/', norm + '0')
          : this.q("SELECT f.name, d.size FROM files f JOIN documents d ON d.id = f.doc WHERE f.origin = 'public'").all()
      }
      const rows = norm
        ? this.q(
          `SELECT f.name, f.doc, d.size FROM files f JOIN documents d ON d.id = f.doc
           WHERE f.name = ? OR (f.name >= ? AND f.name < ?)`,
        ).all(norm, norm + '/', norm + '0')
        : this.q('SELECT f.name, f.doc, d.size FROM files f JOIN documents d ON d.id = f.doc').all()
      return rows.filter(row => this.#effectiveOrigin(row.name, row.doc) === 'public')
    }
    return this.readOnly && this.platform === 'win32' ? this.withReadSnapshot(run) : run()
  }
  read(name, start = 0, length, metrics) {
    return this.withReadSnapshot(() => {
      const row = this.info(name)
      if (!row) storageError('ENOENT')
      return this.range(row, start, length, metrics)
    })
  }
  readFileRange(name, start = 0, end = undefined, metrics, { publicOnly = false } = {}) {
    return this.withReadSnapshot(() => {
      const info = this.info(name, { publicOnly })
      if (!info) return null
      if (start === Infinity) return Buffer.alloc(0)
      if (!Number.isSafeInteger(start) || start < 0) storageError('WORKFLOW_STORAGE_RANGE')
      if (end !== undefined && end !== Infinity && (!Number.isSafeInteger(end) || end < 0)) {
        storageError('WORKFLOW_STORAGE_RANGE')
      }
      if (start >= info.size) return Buffer.alloc(0)
      const clampedEnd = end === undefined || end === Infinity ? info.size : Math.min(info.size, end)
      const length = Math.max(0, clampedEnd - start)
      if (length === 0) return Buffer.alloc(0)
      return this.range(info, start, length, metrics)
    })
  }
  range(row, start = 0, length = row.size - start, metrics, verify = true) {
    if (
      !Number.isSafeInteger(start) ||
      !Number.isSafeInteger(length) ||
      start < 0 ||
      length < 0 ||
      start > row.size
    )
      storageError('WORKFLOW_STORAGE_RANGE')
    const end = Math.min(row.size, start + length)
    if (start === end) return Buffer.alloc(0)
    const full = verify && start === 0 && end === row.size
    return this.withReadSnapshot(() => {
      const base = this.q('SELECT max(at) AS at FROM spans WHERE doc=? AND at<=?').get(row.doc, start)?.at
      if (base === null || base === undefined) storageError('WORKFLOW_STORAGE_CONTENT_MISSING')
      const result = []
      for (const span of this.q(
        'SELECT s.at,l.entries FROM spans s JOIN layouts l ON l.id=s.layout WHERE s.doc=? AND s.at>=? AND s.at<? ORDER BY s.at'
      ).all(row.doc, base, end)) {
        const list = Buffer.from(span.entries)
        let cursor = span.at
        for (let i = 0; i < list.length && cursor < end; i += 12) {
          const id = list.readInt32LE(i),
            size = list.readUInt32LE(i + 4),
            encoded = list.readUInt32LE(i + 8)
          const low = Math.max(0, start - cursor),
            high = Math.min(size, end - cursor)
          cursor += size
          if (low >= high) continue
          let piece
          if (encoded === 2) {
            const child = this.q('SELECT id AS doc,size,sha FROM documents WHERE id=?').get(id)
            if (!child || child.size !== size) storageError('WORKFLOW_STORAGE_CONTENT_MISSING')
            piece = this.range(child, low, high - low, metrics, verify && !full)
          } else if (id < 0) {
            const image = this.q('SELECT pin,size FROM images WHERE id=?').get(-id)
            const from = Math.floor(low / 4) * 3,
              to = Math.min(image.size, Math.ceil(high / 4) * 3)
            const fd = openNoFollow(
              path.join(this.directory, 'media-pins', image.pin),
              fs.constants.O_RDONLY
            )
            try {
              const stat = fs.fstatSync(fd, { bigint: true }),
                signature = [stat.dev, stat.ino, stat.size, stat.ctimeNs, stat.mtimeNs].join(':')
              if (this.verifiedPins.get(image.pin) !== signature) {
                if (sha256(fs.readFileSync(fd)) !== image.pin)
                  storageError('WORKFLOW_STORAGE_PIN_CONTENT_CHANGED')
                this.verifiedPins.set(image.pin, signature)
                if (metrics) metrics.verifiedBytes = (metrics.verifiedBytes ?? 0) + Number(stat.size)
              }
              const info = fs.fstatSync(fd),
                bytes = Buffer.alloc(to - from)
              if (!info.isFile() || info.size !== image.size)
                storageError('WORKFLOW_STORAGE_PIN_CONTENT_CHANGED')
              let readOffset = 0
              while (readOffset < bytes.length) {
                const n = fs.readSync(fd, bytes, readOffset, bytes.length - readOffset, from + readOffset)
                if (n <= 0) storageError('WORKFLOW_STORAGE_PIN_CONTENT_CHANGED')
                readOffset += n
              }
              piece = Buffer.from(bytes.toString('base64').slice(low % 4, (low % 4) + high - low))
              if (metrics) metrics.decodedBytes += bytes.length
            } finally {
              fs.closeSync(fd)
            }
          } else {
            const blob = this.q('SELECT codec,data,hash FROM chunks WHERE id=?').get(id)
            if (!blob) storageError('WORKFLOW_STORAGE_CONTENT_MISSING')
            const raw = blob.codec ? zstdDecompressSync(blob.data) : Buffer.from(blob.data)
            if (verify && !full && !Buffer.from(blob.hash).equals(Buffer.from(this.contentHash(raw), 'hex')))
              storageError('WORKFLOW_STORAGE_CONTENT_CHANGED')
            if (metrics) metrics.decodedBytes += raw.length
            piece = encoded ? Buffer.from(raw.toString('base64').slice(low, high)) : raw.subarray(low, high)
          }
          result.push(piece)
        }
      }
      const data = Buffer.concat(result)
      if (data.length !== end - start || (full && this.contentHash(data) !== row.sha))
        storageError('WORKFLOW_STORAGE_CONTENT_CHANGED')
      return data
    })
  }
  releaseUnreferencedLayouts(layouts) {
    for (const { layout } of layouts) {
      if (this.q('SELECT 1 FROM spans WHERE layout=? LIMIT 1').get(layout)) continue
      const chunks = this.q('SELECT chunk FROM members WHERE layout=?').all(layout)
      const children = this.q('SELECT child FROM nested WHERE layout=?').all(layout)
      this.q('DELETE FROM layouts WHERE id=?').run(layout)
      for (const { child } of children) this.release(child)
      for (const { chunk } of chunks)
        this.q('DELETE FROM chunks WHERE id=? AND NOT EXISTS(SELECT 1 FROM members WHERE chunk=?)').run(
          chunk,
          chunk
        )
    }
  }
  release(doc) {
    if (
      this.q('SELECT 1 FROM nested WHERE child=? LIMIT 1').get(doc) ||
      this.q('SELECT 1 FROM stream_parts WHERE doc=? LIMIT 1').get(doc) ||
      this.q('SELECT 1 FROM files WHERE doc=? LIMIT 1').get(doc) ||
      this.q('SELECT 1 FROM state_history WHERE doc=? LIMIT 1').get(doc)
    )
      return
    const layouts = this.q('SELECT DISTINCT layout FROM spans WHERE doc=?').all(doc)
    this.q('DELETE FROM documents WHERE id=?').run(doc)
    this.releaseUnreferencedLayouts(layouts)
  }
  appendStream(name, offset, bytes) {
    this.#assertAsyncTxFence()
    name = canonicalKey(name, this.platform)
    return this.transaction(() => {
      this.#markPosixLiteralKeys(name)
      const inserted = this.q('INSERT OR IGNORE INTO streams VALUES(?,0)').run(name)
      const current = this.q('SELECT size FROM streams WHERE name=?').get(name)
      if (current.size !== offset) storageError('WORKFLOW_STREAM_OFFSET_CONFLICT')
      if (!bytes.length) {
        if (inserted.changes > 0) this.writeGeneration++
        return
      }
      const doc = this.intern(bytes)
      this.q('INSERT INTO stream_parts VALUES(?,?,?)').run(name, offset, doc.id)
      this.q('UPDATE streams SET size=? WHERE name=?').run(offset + bytes.length, name)
      this.writeGeneration++
    })
  }
  readStream(name, start = 0, length) {
    name = canonicalKey(name, this.platform)
    return this.withReadSnapshot(() => {
      const size = this.q('SELECT size FROM streams WHERE name=?').get(name)?.size ?? 0
      const end = Math.min(size, start + (length ?? size))
      if (start >= end) return Buffer.alloc(0)
      const base = this.q('SELECT max(at) AS at FROM stream_parts WHERE name=? AND at<=?').get(name, start).at
      const pieces = []
      for (const row of this.q(
        'SELECT p.at,p.doc,d.size,d.sha FROM stream_parts p JOIN documents d ON d.id=p.doc WHERE p.name=? AND p.at>=? AND p.at<? ORDER BY p.at'
      ).iterate(name, base, end)) {
        const lo = Math.max(0, start - row.at),
          hi = Math.min(row.size, end - row.at)
        pieces.push(this.range(row, lo, hi - lo))
      }
      return Buffer.concat(pieces)
    })
  }
  remove(name, { tombstone = true, publicOnly = false } = {}) {
    this.#assertAsyncTxFence()
    name = canonicalKey(name, this.platform)
    this.transaction(() => {
      const row = this.info(name, { publicOnly })
      let changed = false
      if (row) {
        if (publicOnly && this.hasOriginColumn) {
          this.q("DELETE FROM files WHERE name=? AND origin='public'").run(name)
        } else {
          this.q('DELETE FROM files WHERE name=?').run(name)
        }
        this.release(row.doc)
        changed = true
      }
      if (tombstone && this.hasTombstonesTable) {
        this.#markPosixLiteralKeys(name)
        const res = this.q('INSERT OR IGNORE INTO blob_tombstones(name) VALUES(?)').run(name)
        if (res.changes > 0) changed = true
      }
      if (changed) this.writeGeneration++
    })
  }
  close() {
    if (!this.readOnly && !this.inTransaction) {
      finalizeSqliteWalBeforeClose(this.db)
    }
    this.db.close()
  }
}
