// SPDX-License-Identifier: GPL-3.0-only
/**
 * SQLite-backed implementation of Host Protocol v1 FlowJournalStore.
 *
 * Supports two storage modes transparently:
 * - WorkflowDatabase mode (shared workflow.sqlite via storage.db)
 * - Standalone files mode (private flow-journal.sqlite in directory with 0o600 / O_NOFOLLOW)
 *
 * Preserves the exact 10 tables & 3 indexes from the legacy workflow journal schema.
 */
import { AsyncLocalStorage } from 'node:async_hooks'
import fs from 'node:fs'
import path from 'node:path'
import { flowError } from 'unitflow-core/registry'
import { assertDirectoryChain } from '../platform/fs.mjs'
import { finalizeSqliteWalBeforeClose, openPrivateDatabase, openReadOnlySqlite, privateFile, storageError } from './workflow-database.mjs'

const BLOCKED_FIELD_PARTS = new Set(['__proto__', 'constructor', 'prototype'])
const journalTxAsyncStorage = new AsyncLocalStorage()
const FORBIDDEN_JOURNAL_TX_LIFECYCLE_PROPS = new Set([
  'close',
  'open',
  ...(Symbol.dispose ? [Symbol.dispose] : []),
  ...(Symbol.asyncDispose ? [Symbol.asyncDispose] : []),
])

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS flow_invocation(id TEXT PRIMARY KEY,hook TEXT,scope TEXT,version TEXT,data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS flow_active ON flow_invocation(hook,scope) WHERE json_extract(data,'$.status') IN ('running','waiting');
CREATE TABLE IF NOT EXISTS flow_step(inv TEXT,k TEXT,hash TEXT,phase TEXT,value TEXT,PRIMARY KEY(inv,k));
CREATE TABLE IF NOT EXISTS flow_event(seq INTEGER PRIMARY KEY,id TEXT UNIQUE,scope TEXT,kind TEXT,value TEXT);
CREATE INDEX IF NOT EXISTS flow_event_scope ON flow_event(scope,seq);
CREATE TABLE IF NOT EXISTS flow_material(seq INTEGER PRIMARY KEY,id TEXT UNIQUE,scope TEXT,kind TEXT,preview TEXT,body TEXT);
CREATE INDEX IF NOT EXISTS flow_material_scope ON flow_material(scope,seq);
CREATE TABLE IF NOT EXISTS flow_owner(scope TEXT PRIMARY KEY,owner TEXT,generation INTEGER);
CREATE TABLE IF NOT EXISTS flow_source(id TEXT PRIMARY KEY,scope TEXT);
CREATE TABLE IF NOT EXISTS flow_index(scope TEXT PRIMARY KEY,version TEXT);
CREATE TABLE IF NOT EXISTS flow_binding(hash TEXT PRIMARY KEY,profile TEXT);
CREATE TABLE IF NOT EXISTS flow_script_archive(hash TEXT PRIMARY KEY,body BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS flow_script_recovery(origin TEXT PRIMARY KEY,bindingHash TEXT NOT NULL,sha256 TEXT NOT NULL,provenance TEXT NOT NULL);
`

function placeholders(count) {
  return Array.from({ length: count }, () => '?').join(',')
}

function parseJsonValue(raw) {
  if (raw === null || raw === undefined) return null
  return JSON.parse(raw)
}

function isAsyncCallable(fn) {
  if (typeof fn !== 'function') return false
  const tag = Object.prototype.toString.call(fn)
  return tag === '[object AsyncFunction]' || tag === '[object AsyncGeneratorFunction]'
}

function parseFieldParts(field) {
  if (typeof field !== 'string') {
    throw flowError('FLOW_INVALID_FIELD', String(field))
  }
  const parts = field.split('.')
  for (const part of parts) {
    if (BLOCKED_FIELD_PARTS.has(part)) {
      throw flowError('FLOW_INVALID_FIELD', String(field))
    }
  }
  return parts
}

function getField(obj, parts) {
  let cursor = obj
  for (const part of parts) {
    if (cursor == null || typeof cursor !== 'object') return undefined
    if (Object.prototype.hasOwnProperty.call(cursor, part) || (Array.isArray(cursor) && part === 'length')) {
      cursor = cursor[part]
    } else {
      return undefined
    }
  }
  return cursor
}

function compareStepKeys(a, b) {
  const na = a === '' ? NaN : Number(a)
  const nb = b === '' ? NaN : Number(b)
  if (Number.isFinite(na) && Number.isFinite(nb) && na !== nb) return na - nb
  return String(a).localeCompare(String(b))
}

const REQUIRED_JOURNAL_TABLES = [
  'flow_invocation',
  'flow_step',
  'flow_event',
  'flow_material',
  'flow_owner',
  'flow_source',
  'flow_index',
  'flow_binding',
  'flow_script_archive',
  'flow_script_recovery',
]

function hasJournalSchema(db) {
  const rows = db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'flow_%'").all()
  const existing = new Set(rows.map(r => r.name))
  return REQUIRED_JOURNAL_TABLES.every(name => existing.has(name))
}

function openStandaloneJournalDb(directory, { readOnly = false } = {}) {
  if (readOnly) {
    // Pi R9 #12: Read-only files-mode journal open MUST NEVER mkdirSync or create
    // `flow-journal.sqlite`! Open strictly read-only if already present, else fail closed.
    const dirStat = fs.lstatSync(directory, { throwIfNoEntry: false })
    if (!dirStat) storageError('WORKFLOW_STORAGE_READ_ONLY')
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    const dirReal = fs.realpathSync(directory)
    assertDirectoryChain(dirReal)
    const file = path.join(dirReal, 'flow-journal.sqlite')
    const fileStat = fs.lstatSync(file, { throwIfNoEntry: false })
    if (!fileStat) storageError('WORKFLOW_STORAGE_READ_ONLY')
    privateFile(file, { bigint: true })
    for (const suffix of ['-wal', '-shm', '-journal']) {
      if (fs.lstatSync(file + suffix, { throwIfNoEntry: false })) privateFile(file + suffix)
    }
    return openReadOnlySqlite(file)
  }
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 })
  const dirReal = fs.realpathSync(directory)
  const file = path.join(dirReal, 'flow-journal.sqlite')
  const db = openPrivateDatabase(file)
  try {
    db.exec('PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;')
    for (const suffix of ['', '-wal', '-shm', '-journal']) {
      const candidate = file + suffix
      if (fs.lstatSync(candidate, { throwIfNoEntry: false })) {
        try {
          fs.chmodSync(candidate, 0o600)
        } catch (error) {
          if (error?.code !== 'ENOENT') throw error
        }
      }
    }
    return db
  } catch (error) {
    try { db.close() } catch {}
    throw error
  }
}

export class SqliteFlowJournalStore {
  #host = null
  #db = null
  #ownsDb = false
  #readOnly = false
  #statements = new Map()
  #fencedStatements = new WeakMap()
  #closed = false
  #txDepth = 0
  #savepointSeq = 0

  /**
   * @param {{ db?: any, workflowDatabase?: any, directory?: string, readOnly?: boolean }} options
   */
  constructor(options = {}) {
    const host = options.workflowDatabase ?? (typeof options.db?.q === 'function' && options.db?.db ? options.db : null)
    this.#readOnly = Boolean(options.readOnly || host?.readOnly)
    if (host) {
      this.#host = host
      this.#db = host.db
      this.#ownsDb = false
      if (this.#readOnly) {
        // Pi R9 #12: Read-only SQLite open MUST NOT run DDL write transactions!
        // Open cleanly when journal tables already exist; fail read-only otherwise.
        if (!hasJournalSchema(this.#db)) {
          storageError('WORKFLOW_STORAGE_READ_ONLY')
        }
      } else {
        this.#host.transaction(() => {
          this.#db.exec(SCHEMA_SQL)
        })
      }
    } else if (options.db && typeof options.db.prepare === 'function') {
      this.#db = options.db
      this.#ownsDb = Boolean(options.ownsDb)
      try {
        if (this.#readOnly) {
          if (!hasJournalSchema(this.#db)) {
            storageError('WORKFLOW_STORAGE_READ_ONLY')
          }
        } else {
          this.#db.exec(SCHEMA_SQL)
        }
      } catch (error) {
        if (this.#ownsDb) {
          try { this.#db.close() } catch {}
        }
        throw error
      }
    } else if (typeof options.directory === 'string' && options.directory) {
      this.#db = openStandaloneJournalDb(options.directory, { readOnly: this.#readOnly })
      this.#ownsDb = true
      try {
        if (this.#readOnly) {
          if (!hasJournalSchema(this.#db)) {
            storageError('WORKFLOW_STORAGE_READ_ONLY')
          }
        } else {
          this.#db.exec(SCHEMA_SQL)
        }
      } catch (error) {
        try { this.#db.close() } catch {}
        throw error
      }
    } else {
      throw flowError('UNITFLOW_JOURNAL_STORAGE_REQUIRED')
    }
  }

  get readOnly() {
    return this.#readOnly
  }

  #assertOpen() {
    if (this.#closed) {
      throw flowError('FLOW_JOURNAL_CLOSED')
    }
  }

  #assertWritable() {
    if (this.#readOnly) {
      storageError('WORKFLOW_STORAGE_READ_ONLY')
    }
  }

  #hasActiveTxScope() {
    let frame = journalTxAsyncStorage.getStore()
    while (frame) {
      if (frame.store === this && frame.active) return true
      frame = frame.parent
    }
    return false
  }

  #assertScopeChain(startScope) {
    let frame = startScope
    while (frame) {
      if (frame.store === this && !frame.active) {
        throw flowError('FLOW_ASYNC_TRANSACTION')
      }
      frame = frame.parent
    }
  }

  #assertTxFence() {
    this.#assertScopeChain(journalTxAsyncStorage.getStore())
  }

  #wrapStatement(stmt) {
    const cached = this.#fencedStatements.get(stmt)
    if (cached) return cached
    const assertFence = () => this.#assertTxFence()
    let wrapped
    wrapped = new Proxy(stmt, {
      get(target, prop) {
        if (FORBIDDEN_JOURNAL_TX_LIFECYCLE_PROPS.has(prop)) {
          return () => {
            assertFence()
            throw flowError('FLOW_TRANSACTION_LIFECYCLE_FORBIDDEN')
          }
        }
        if (prop === 'valueOf') {
          return () => {
            assertFence()
            return wrapped
          }
        }
        const val = Reflect.get(target, prop, target)
        if (typeof val !== 'function') return val === target ? wrapped : val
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
          return result === target ? wrapped : result
        }
      },
    })
    this.#fencedStatements.set(stmt, wrapped)
    return wrapped
  }

  #q(sql) {
    this.#assertOpen()
    this.#assertTxFence()
    if (this.#host) return this.#host.q(sql)
    let stmt = this.#statements.get(sql)
    if (!stmt) {
      stmt = this.#db.prepare(sql)
      this.#statements.set(sql, stmt)
    }
    return this.#wrapStatement(stmt)
  }

  #createTxScope(scope) {
    let proxy
    proxy = new Proxy(this, {
      get(target, prop) {
        if (FORBIDDEN_JOURNAL_TX_LIFECYCLE_PROPS.has(prop)) {
          return () => {
            target.#assertScopeChain(scope)
            target.#assertTxFence()
            throw flowError('FLOW_TRANSACTION_LIFECYCLE_FORBIDDEN')
          }
        }
        if (prop === 'valueOf') {
          return () => {
            target.#assertScopeChain(scope)
            target.#assertTxFence()
            return proxy
          }
        }
        const value = Reflect.get(target, prop, target)
        if (typeof value !== 'function') return value === target ? proxy : value
        return (...args) => {
          target.#assertScopeChain(scope)
          target.#assertTxFence()
          const result = value.apply(target, args)
          return result === target ? proxy : result
        }
      },
    })
    return proxy
  }

  tx(fn) {
    this.#assertOpen()
    this.#assertWritable()
    this.#assertTxFence()
    if (isAsyncCallable(fn)) {
      const error = flowError('FLOW_ASYNC_TRANSACTION')
      if (this.#host?.inTransaction) this.#host.rollbackReason ??= error
      throw error
    }
    const scope = { store: this, active: true, aborted: false, parent: journalTxAsyncStorage.getStore() ?? null }
    const txScope = this.#createTxScope(scope)
    const rejectIfAsync = value => {
      if (value && typeof value.then === 'function') {
        scope.aborted = true
        scope.active = false
        try { value.then(() => {}, () => {}) } catch {}
        throw flowError('FLOW_ASYNC_TRANSACTION')
      }
      return value
    }
    if (this.#host) {
      return this.#host.transaction(() => {
        try {
          return rejectIfAsync(journalTxAsyncStorage.run(scope, () => fn(txScope)))
        } finally {
          scope.active = false
        }
      })
    }
    if (this.#txDepth > 0 || this.#db.isTransaction) {
      const savepoint = `flow_sp_${++this.#savepointSeq}`
      this.#db.exec(`SAVEPOINT ${savepoint}`)
      this.#txDepth++
      try {
        const value = rejectIfAsync(journalTxAsyncStorage.run(scope, () => fn(txScope)))
        this.#db.exec(`RELEASE SAVEPOINT ${savepoint}`)
        return value
      } catch (error) {
        scope.active = false
        try {
          if (this.#db.isTransaction) {
            this.#db.exec(`ROLLBACK TO SAVEPOINT ${savepoint}; RELEASE SAVEPOINT ${savepoint}`)
          }
        } catch {}
        throw error
      } finally {
        scope.active = false
        this.#txDepth--
      }
    }
    this.#db.exec('BEGIN IMMEDIATE')
    this.#txDepth++
    try {
      const value = rejectIfAsync(journalTxAsyncStorage.run(scope, () => fn(txScope)))
      this.#db.exec('COMMIT')
      return value
    } catch (error) {
      scope.active = false
      try {
        if (this.#db.isTransaction) this.#db.exec('ROLLBACK')
      } catch {}
      throw error
    } finally {
      scope.active = false
      this.#txDepth--
      if (this.#txDepth === 0) this.#savepointSeq = 0
    }
  }

  getInvocation(id) {
    this.#assertOpen()
    const row = this.#q('SELECT data FROM flow_invocation WHERE id=?').get(id)
    return row ? JSON.parse(row.data) : undefined
  }

  bindInvocation(row, profile) {
    this.#assertOpen()
    return this.tx(() => {
      const saved = this.getInvocation(row.id)
      if (saved) return saved
      this.#q('INSERT OR IGNORE INTO flow_binding(hash,profile) VALUES(?,?)')
        .run(row.profile, JSON.stringify(profile))
      this.#q('INSERT INTO flow_invocation(id,hook,scope,version,data) VALUES(?,?,?,?,?)')
        .run(row.id, row.hook, row.scope, row.profile, JSON.stringify(row))
      return structuredClone(row)
    })
  }

  saveInvocation(row) {
    this.#assertOpen()
    return this.tx(() => {
      this.#q('UPDATE flow_invocation SET data=? WHERE id=?').run(JSON.stringify(row), row.id)
      return structuredClone(row)
    })
  }

  findLatestActiveInvocation(hook, scope) {
    this.#assertOpen()
    const row = this.#q(
      `SELECT data FROM flow_invocation
       WHERE hook=? AND scope=? AND json_extract(data,'$.status') IN ('running','waiting')
       ORDER BY rowid DESC LIMIT 1`,
    ).get(hook, scope)
    return row ? JSON.parse(row.data) : undefined
  }

  findDetachedBoundaries() {
    this.#assertOpen()
    const rows = this.#q(
      `SELECT data FROM flow_invocation
       WHERE hook IN ('betweenUnits','onBlockage')
         AND json_extract(data,'$.status') IN ('running','waiting')
         AND COALESCE(json_extract(data,'$.event.kind'),'') != 'stage'
       ORDER BY rowid`,
    ).all()
    return rows.map(row => JSON.parse(row.data))
  }

  findInvocationByField(hook, scope, field, value) {
    this.#assertOpen()
    const parts = parseFieldParts(field)
    const rows = this.#q(
      'SELECT data FROM flow_invocation WHERE hook=? AND scope=? ORDER BY rowid DESC',
    ).all(hook, scope)
    for (const row of rows) {
      const parsed = JSON.parse(row.data)
      if (getField(parsed, parts) === value) return parsed
    }
    return undefined
  }

  findLatestInvocationWithField(hook, scope, field) {
    this.#assertOpen()
    const parts = parseFieldParts(field)
    const rows = this.#q(
      'SELECT data FROM flow_invocation WHERE hook=? AND scope=? ORDER BY rowid DESC',
    ).all(hook, scope)
    for (const row of rows) {
      const parsed = JSON.parse(row.data)
      const candidate = getField(parsed, parts)
      if (candidate !== undefined && candidate !== null) return parsed
    }
    return undefined
  }

  findLatestActiveStageInvocation(scope, stage) {
    this.#assertOpen()
    const row = this.#q(
      `SELECT data FROM flow_invocation
       WHERE hook='betweenUnits' AND scope=?
         AND json_extract(data,'$.status') IN ('running','waiting')
         AND json_extract(data,'$.event.stage')=?
       ORDER BY rowid DESC LIMIT 1`,
    ).get(scope, stage)
    return row ? JSON.parse(row.data) : undefined
  }

  findReadyWaitingInputInvocation() {
    this.#assertOpen()
    const row = this.#q(
      `SELECT data FROM flow_invocation
       WHERE hook='onUserInput'
         AND json_extract(data,'$.status')='waiting'
         AND json_extract(data,'$.waitKind')='event'
         AND json_extract(data,'$.wake.step') IS NOT NULL
         AND json_extract(data,'$.wake.step')=json_extract(data,'$.waitStep')
       ORDER BY rowid LIMIT 1`,
    ).get()
    return row ? JSON.parse(row.data) : undefined
  }

  listRunningInvocations({ hook, excludeHooks = [] } = {}) {
    this.#assertOpen()
    const clauses = [`json_extract(data,'$.status') IN ('running','waiting')`]
    const params = []
    if (hook) {
      clauses.push('hook=?')
      params.push(hook)
    }
    if (excludeHooks.length) {
      clauses.push(`hook NOT IN (${placeholders(excludeHooks.length)})`)
      params.push(...excludeHooks)
    }
    const sql = `SELECT data FROM flow_invocation WHERE ${clauses.join(' AND ')} ORDER BY rowid`
    return this.#q(sql).all(...params).map(row => JSON.parse(row.data))
  }

  getBindingProfile(hash) {
    this.#assertOpen()
    const row = this.#q('SELECT profile FROM flow_binding WHERE hash=?').get(hash)
    return row ? JSON.parse(row.profile) : undefined
  }

  getStep(invId, key) {
    this.#assertOpen()
    const row = this.#q('SELECT hash,phase,value FROM flow_step WHERE inv=? AND k=?').get(invId, String(key))
    return row ? { hash: row.hash, phase: row.phase, value: parseJsonValue(row.value) } : undefined
  }

  listStepKeys(invId) {
    this.#assertOpen()
    return this.#q('SELECT k FROM flow_step WHERE inv=? ORDER BY rowid').all(invId).map(row => row.k)
  }

  listStepsOrdered(invId) {
    this.#assertOpen()
    return this.#q('SELECT k,hash,phase,value FROM flow_step WHERE inv=? ORDER BY rowid')
      .all(invId)
      .map(row => ({ k: row.k, hash: row.hash, phase: row.phase, value: parseJsonValue(row.value) }))
      .sort((a, b) => compareStepKeys(a.k, b.k))
  }

  startStep(invId, key, hash) {
    this.#assertOpen()
    this.tx(() => {
      const k = String(key)
      const exists = this.#q('SELECT 1 FROM flow_step WHERE inv=? AND k=?').get(invId, k)
      if (exists) throw flowError('FLOW_STEP_DUPLICATE', key)
      this.#q("INSERT INTO flow_step(inv,k,hash,phase,value) VALUES(?,?,?,'started',NULL)").run(invId, k, hash)
    })
  }

  finishStep(invId, key, hash, value) {
    this.#assertOpen()
    return this.tx(() => {
      const res = this.#q("UPDATE flow_step SET phase='done', value=? WHERE inv=? AND k=? AND hash=? AND phase='started'")
        .run(JSON.stringify(value ?? null), invId, String(key), hash)
      return Number(res?.changes ?? 0) > 0
    })
  }

  copyStep(toInvId, step) {
    this.#assertOpen()
    this.tx(() => {
      this.#q(
        `INSERT INTO flow_step(inv,k,hash,phase,value) VALUES(?,?,?,?,?)
         ON CONFLICT(inv,k) DO UPDATE SET
           hash=excluded.hash,
           phase=excluded.phase,
           value=excluded.value`,
      ).run(toInvId, String(step.k), step.hash, step.phase, JSON.stringify(step.value ?? null))
    })
  }

  countSteps(invId) {
    this.#assertOpen()
    const row = this.#q('SELECT COUNT(*) AS count FROM flow_step WHERE inv=?').get(invId)
    return Number(row?.count ?? 0)
  }

  appendEvent(id, scope, kind, value) {
    this.#assertOpen()
    this.tx(() => {
      this.#q('INSERT OR IGNORE INTO flow_event(id,scope,kind,value) VALUES(?,?,?,?)')
        .run(id, scope, kind, JSON.stringify(value ?? null))
    })
  }

  hasWaitEvent(scope, invocationId, name) {
    this.#assertOpen()
    const row = this.#q(
      `SELECT value FROM flow_event
       WHERE scope=? AND kind='wait'
         AND json_extract(value,'$.invocation')=?
         AND json_extract(value,'$.name')=?
       ORDER BY seq LIMIT 1`,
    ).get(scope, invocationId, name)
    if (!row) return null
    const parsed = JSON.parse(row.value)
    return { step: parsed.step }
  }

  putMaterial(id, scope, kind, preview, body) {
    this.#assertOpen()
    this.tx(() => {
      this.#q('INSERT OR IGNORE INTO flow_material(id,scope,kind,preview,body) VALUES(?,?,?,?,?)')
        .run(id, scope, kind, preview, body)
    })
  }

  queryEntries(table, scopes, { cursor = 0, through, limit = 32, kinds } = {}) {
    this.#assertOpen()
    const isEvent = table === 'event'
    const tableName = isEvent ? 'flow_event' : 'flow_material'
    const maxRow = this.#q(`SELECT COALESCE(MAX(seq), 0) AS maxSeq FROM ${tableName}`).get()
    const max = through ?? Number(maxRow?.maxSeq ?? 0)
    if (!Array.isArray(scopes) || !scopes.length || (Array.isArray(kinds) && !kinds.length)) {
      return { rows: [], cursor, through: max }
    }
    const cols = isEvent ? 'seq,id,scope,kind,value' : 'seq,id,scope,kind,preview'
    const clauses = ['seq > ?', 'seq <= ?', `scope IN (${placeholders(scopes.length)})`]
    const params = [cursor, max, ...scopes]
    if (Array.isArray(kinds) && kinds.length) {
      clauses.push(`kind IN (${placeholders(kinds.length)})`)
      params.push(...kinds)
    }
    params.push(limit)
    const sql = `SELECT ${cols} FROM ${tableName} WHERE ${clauses.join(' AND ')} ORDER BY seq LIMIT ?`
    const rawRows = this.#q(sql).all(...params)
    const rows = isEvent
      ? rawRows.map(r => ({ seq: Number(r.seq), id: r.id, scope: r.scope, kind: r.kind, value: parseJsonValue(r.value) }))
      : rawRows.map(r => ({ seq: Number(r.seq), id: r.id, scope: r.scope, kind: r.kind, preview: r.preview }))
    return {
      rows,
      cursor: rows.at(-1)?.seq ?? cursor,
      through: max,
    }
  }

  readMaterial(id, scopes) {
    this.#assertOpen()
    if (!Array.isArray(scopes) || !scopes.length) return undefined
    const row = this.#q(
      `SELECT body,kind FROM flow_material WHERE id=? AND scope IN (${placeholders(scopes.length)}) LIMIT 1`,
    ).get(id, ...scopes)
    return row ? { body: row.body, kind: row.kind } : undefined
  }

  getOwner(scope) {
    this.#assertOpen()
    const row = this.#q('SELECT scope,owner,generation FROM flow_owner WHERE scope=?').get(scope)
    return row ? { scope: row.scope, owner: row.owner, generation: Number(row.generation) } : undefined
  }

  setOwner(scope, owner, generation) {
    this.#assertOpen()
    this.tx(() => {
      this.#q(
        `INSERT INTO flow_owner(scope,owner,generation) VALUES(?,?,?)
         ON CONFLICT(scope) DO UPDATE SET owner=excluded.owner, generation=excluded.generation`,
      ).run(scope, owner, generation)
    })
  }

  hasSource(id) {
    this.#assertOpen()
    return Boolean(this.#q('SELECT 1 FROM flow_source WHERE id=?').get(id))
  }

  markSource(id, scope) {
    this.#assertOpen()
    this.tx(() => {
      this.#q('INSERT OR IGNORE INTO flow_source(id,scope) VALUES(?,?)').run(id, scope)
    })
  }

  getIndexVersion(scope) {
    this.#assertOpen()
    const row = this.#q('SELECT version FROM flow_index WHERE scope=?').get(scope)
    return row?.version
  }

  setIndexVersion(scope, version) {
    this.#assertOpen()
    this.tx(() => {
      this.#q(
        `INSERT INTO flow_index(scope,version) VALUES(?,?)
         ON CONFLICT(scope) DO UPDATE SET version=excluded.version`,
      ).run(scope, version)
    })
  }

  getScriptRecovery(origin, eventId) {
    this.#assertOpen()
    const row = this.#q(
      `SELECT r.bindingHash, r.sha256, r.provenance, a.body
       FROM flow_script_recovery r
       LEFT JOIN flow_script_archive a ON a.hash = r.sha256
       WHERE r.origin=?`,
    ).get(origin)
    if (!row) return undefined
    const ev = eventId
      ? this.#q('SELECT value FROM flow_event WHERE id=?').get(eventId)
      : undefined
    const parsedEvent = ev ? parseJsonValue(ev.value) : null
    return {
      bindingHash: row.bindingHash,
      sha256: row.sha256,
      provenance: row.provenance,
      body: row.body ? new Uint8Array(row.body) : undefined,
      sourceRef: parsedEvent?.sourceRef ?? null,
    }
  }

  recordScriptRecovery(origin, bindingHash, body, receipt, eventId) {
    this.#assertOpen()
    this.tx(() => {
      const prior = this.getScriptRecovery(origin, eventId)
      if (
        prior?.bindingHash === bindingHash
        && prior.sha256 === receipt.sha256
        && prior.provenance === receipt.provenance
        && prior.sourceRef === receipt.sourceRef
      ) {
        return
      }
      if (
        prior?.sha256 !== receipt.extends
        || (prior && (prior.bindingHash !== bindingHash || prior.sourceRef !== receipt.sourceRef))
      ) {
        throw flowError('FLOW_SCRIPT_RECOVERY_CONFLICT', origin)
      }
      const bytes = Buffer.isBuffer(body) ? body : Buffer.from(body)
      this.#q('INSERT OR IGNORE INTO flow_script_archive(hash,body) VALUES(?,?)').run(receipt.sha256, bytes)
      this.#q(
        `INSERT INTO flow_script_recovery(origin,bindingHash,sha256,provenance) VALUES(?,?,?,?)
         ON CONFLICT(origin) DO UPDATE SET
           bindingHash=excluded.bindingHash,
           sha256=excluded.sha256,
           provenance=excluded.provenance`,
      ).run(origin, bindingHash, receipt.sha256, receipt.provenance)
    })
  }

  close() {
    if (this.#closed) return
    if (this.#txDepth > 0 || this.#hasActiveTxScope()) {
      throw flowError('FLOW_TRANSACTION_LIFECYCLE_FORBIDDEN')
    }
    this.#statements.clear()
    if (this.#ownsDb && this.#db) {
      if (!this.#readOnly) {
        finalizeSqliteWalBeforeClose(this.#db)
      }
      this.#db.close()
    }
    this.#closed = true
  }
}

export function openSqliteJournalStore(options) {
  return new SqliteFlowJournalStore(options)
}
