// SPDX-License-Identifier: GPL-3.0-only
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { finalizeSqliteWalBeforeClose, openPrivateDatabase, sqliteLockContention, storageError } from './workflow-database.mjs'
import { digest } from 'unitflow-core/graph'
import { installedGraphRelease } from 'unitflow-core/compatibility'
import { workflowScript } from 'unitflow-core/node-script-loader'
import manifest from '../package.json' with { type: 'json' }

const MAX_ATTACHMENT_DIGEST_BYTES = 32 * 1024 * 1024
const COMMAND_PROMPT = 'Use the UnitFlow control tools for this task. Read dynamic_context_status and use dynamic_context_workflow for the managed lifecycle.'
const ANSWER_COMMAND_RE = /^(?:\/task-graph\s+)?answer ([a-f0-9]{12}) ([1-9]\d*)$/

function stripCommandPromptPrefix(text) {
  if (typeof text !== 'string') return ''
  if (text === COMMAND_PROMPT) return ''
  if (text.startsWith(COMMAND_PROMPT + '\n')) return text.slice(COMMAND_PROMPT.length + 1)
  if (text.startsWith(COMMAND_PROMPT + '\r\n')) return text.slice(COMMAND_PROMPT.length + 2)
  const trimmedStart = text.trimStart()
  if (trimmedStart === COMMAND_PROMPT) return ''
  if (trimmedStart.startsWith(COMMAND_PROMPT + '\n')) return trimmedStart.slice(COMMAND_PROMPT.length + 1)
  if (trimmedStart.startsWith(COMMAND_PROMPT + '\r\n')) return trimmedStart.slice(COMMAND_PROMPT.length + 2)
  return text
}

function hasCommandPromptPrefix(text) {
  if (typeof text !== 'string') return false
  const trimmedStart = text.trimStart()
  return trimmedStart === COMMAND_PROMPT
    || trimmedStart.startsWith(COMMAND_PROMPT + '\n')
    || trimmedStart.startsWith(COMMAND_PROMPT + '\r\n')
}

function stripTaskGraphPrefix(text) {
  const trimmed = String(text ?? '').trim()
  if (trimmed === '/task-graph') return ''
  if (/^\/task-graph\s+/.test(trimmed)) return trimmed.replace(/^\/task-graph\s+/, '').trim()
  return trimmed
}

function rawTextFromHistoryRow(row) {
  if (!row || typeof row !== 'object') return ''
  if (typeof row.text === 'string') return row.text
  if (typeof row.content === 'string') return row.content
  if (Array.isArray(row.content)) {
    return row.content
      .filter(part => part?.type === 'text' && typeof part.text === 'string')
      .map(part => part.text)
      .join('\n')
  }
  return ''
}

function normalizeCommandEntries(commandContext, historyRows) {
  if (Array.isArray(commandContext?.entries) && commandContext.entries.length > 0) {
    return commandContext.entries
  }
  if (!Array.isArray(historyRows) || !historyRows.length) return []
  const out = []
  for (const row of historyRows) {
    if (!row || typeof row !== 'object') continue
    const id = typeof row.messageId === 'string' && row.messageId
      ? row.messageId
      : (typeof row.id === 'string' && row.id ? row.id : null)
    if (!id) continue
    const role = row.role ?? row.kind ?? null
    const parentID = typeof row.parentID === 'string' && row.parentID ? row.parentID : null
    if (role === 'user') {
      const rawText = rawTextFromHistoryRow(row)
      const body = stripCommandPromptPrefix(rawText).trim()
      const hasAttachment = (Array.isArray(row.attachments) && row.attachments.length > 0)
        || (Array.isArray(row.content) && row.content.some(p => p && typeof p === 'object' && p.type !== 'text'))
      const isAnswer = !hasAttachment && ANSWER_COMMAND_RE.test(body)
      const args = stripTaskGraphPrefix(body)
      const hasMarker = hasCommandPromptPrefix(rawText)
        || /^\/task-graph(?:\s|$)/.test(rawText.trim())
        || row.command === 'task-graph'
        || row.command === '/task-graph'
      const explicitMarker = hasMarker && !isAnswer && (hasAttachment || !/^answer\b/.test(args))
      out.push({ id, role: 'user', body, args, explicitMarker, isAnswer })
    } else {
      out.push({ id, role, ...(parentID ? { parentID } : {}) })
    }
  }
  return out
}

export function resolveCommandMessageIdFromContext(
  cmd,
  commandContext,
  historyRows = null,
  claimedIds = new Set(),
  { isLatestCommand = false } = {},
) {
  const entries = normalizeCommandEntries(commandContext, historyRows)
  if (!entries.length) return null
  const beforeSet = new Set(Array.isArray(cmd?.beforeMessageIds) ? cmd.beforeMessageIds : [])
  const isEligible = entry => Boolean(
    entry
    && entry.role === 'user'
    && typeof entry.id === 'string'
    && entry.id.length > 0
    && !claimedIds.has(entry.id)
    && !beforeSet.has(entry.id)
    && !entry.isAnswer
  )
  const cmdArgs = String(cmd?.args ?? '').trim()
  const matchesArgs = entry => {
    const body = String(entry?.body ?? '').trim()
    const args = String(entry?.args ?? stripTaskGraphPrefix(body)).trim()
    if (cmdArgs) return body === cmdArgs || args === cmdArgs || body === `/task-graph ${cmdArgs}`
    return body === '' || body === '/task-graph'
  }
  const ctxMessageId = isLatestCommand && typeof commandContext?.ctxMessageId === 'string' && commandContext.ctxMessageId
    ? commandContext.ctxMessageId
    : null
  let directTarget = null
  let ctxIdx = -1
  if (ctxMessageId) {
    ctxIdx = entries.findIndex(entry => entry.id === ctxMessageId)
    const direct = ctxIdx >= 0 ? entries[ctxIdx] : null
    if (direct && isEligible(direct)) {
      directTarget = direct
    } else if (typeof direct?.parentID === 'string' && direct.parentID) {
      const parent = entries.find(entry => entry.id === direct.parentID)
      if (parent && isEligible(parent)) directTarget = parent
    }
  }

  // 0. Prefer direct `ctx.messageID` / assistant `parentID` FIRST whenever it is a
  //    matching marked command message or exact non-empty args match (OC R14 #3, #4).
  if (directTarget) {
    if (directTarget.explicitMarker && matchesArgs(directTarget)) return directTarget.id
    if (cmdArgs && matchesArgs(directTarget)) return directTarget.id
  }

  const pools = ctxIdx >= 0 ? [entries.slice(0, ctxIdx + 1), entries] : [entries]

  // 1. Latest eligible user message carrying an explicit UnitFlow command/prompt marker
  for (const pool of pools) {
    const markerMatches = pool.filter(entry => isEligible(entry) && entry.explicitMarker)
    if (markerMatches.length) {
      const exact = markerMatches.findLast(matchesArgs)
      if (exact) return exact.id
      if (directTarget && markerMatches.includes(directTarget)) return directTarget.id
      return markerMatches.at(-1).id
    }
  }

  // 2. Latest eligible user message whose stripped body matches command invocation or non-empty args
  const expectedSlash = cmdArgs ? `/task-graph ${cmdArgs}` : '/task-graph'
  for (const pool of pools) {
    const argMatch = pool.findLast(entry => {
      if (!isEligible(entry)) return false
      const body = String(entry.body ?? '').trim()
      const args = String(entry.args ?? stripTaskGraphPrefix(body)).trim()
      return body === expectedSlash || (Boolean(cmdArgs) && (body === cmdArgs || args === cmdArgs))
    })
    if (argMatch) return argMatch.id
  }

  // 3. Direct OpenCode `ctx.messageID` (user message or assistant message's `parentID`)
  if (directTarget) return directTarget.id

  // 4. Assistant tool-call context index fallback (last eligible user message at/before ctxMessageId)
  if (ctxIdx >= 0) {
    for (let i = ctxIdx; i >= 0; i--) {
      if (isEligible(entries[i])) return entries[i].id
    }
  }

  // 5. Positional fallback strictly after the last recorded pre-command message
  if (beforeSet.size > 0) {
    let lastBeforeIdx = -1
    for (let i = 0; i < entries.length; i++) {
      if (entries[i]?.id && beforeSet.has(entries[i].id)) lastBeforeIdx = i
    }
    if (lastBeforeIdx >= 0) {
      for (let i = lastBeforeIdx + 1; i < entries.length; i++) {
        if (isEligible(entries[i])) return entries[i].id
      }
    }
  }

  return null
}

export function discoverTemplateActivationCommand(commandContext, claimedIds = new Set()) {
  const entries = Array.isArray(commandContext?.entries) ? commandContext.entries : []
  if (!entries.length) return null
  const isCandidate = entry => Boolean(
    entry
    && entry.role === 'user'
    && typeof entry.id === 'string'
    && entry.id.length > 0
    && entry.explicitMarker
    && !entry.isAnswer
    && !claimedIds.has(entry.id)
  )
  const ctxMessageId = typeof commandContext?.ctxMessageId === 'string' && commandContext.ctxMessageId
    ? commandContext.ctxMessageId
    : null
  let ctxIdx = -1
  if (ctxMessageId) {
    ctxIdx = entries.findIndex(entry => entry.id === ctxMessageId)
    const direct = ctxIdx >= 0 ? entries[ctxIdx] : null
    if (direct && isCandidate(direct)) {
      return { messageId: direct.id, args: String(direct.args ?? '').trim() }
    }
    if (typeof direct?.parentID === 'string' && direct.parentID) {
      const parent = entries.find(entry => entry.id === direct.parentID)
      if (parent && isCandidate(parent)) {
        return { messageId: parent.id, args: String(parent.args ?? '').trim() }
      }
    }
  }
  const pools = ctxIdx >= 0 ? [entries.slice(0, ctxIdx + 1), entries] : [entries]
  for (const pool of pools) {
    const latest = pool.findLast(isCandidate)
    if (latest) return { messageId: latest.id, args: String(latest.args ?? '').trim() }
  }
  return null
}

function hasExplicitSha256(part) {
  return typeof part?.sha256 === 'string' && part.sha256.trim().length > 0
}

function localAttachmentTarget(part, baseDir) {
  for (const raw of [
    part?.url,
    part?.uri,
    part?.resource?.uri,
    part?.source?.url,
    part?.source?.uri,
  ]) {
    if (typeof raw !== 'string' || raw.length === 0 || raw.trim().length === 0) continue
    if (raw.trimStart().toLowerCase().startsWith('file:')) {
      try { return { filePath: fileURLToPath(raw) } }
      catch (err) { return { unreadable: err?.code ?? 'ERR_INVALID_URL' } }
    }
  }
  for (const raw of [part?.path, part?.filePath, part?.source?.path]) {
    if (typeof raw !== 'string' || raw.length === 0 || raw.trim().length === 0) continue
    if (raw.toLowerCase().startsWith('file:')) {
      try { return { filePath: fileURLToPath(raw) } }
      catch (err) { return { unreadable: err?.code ?? 'ERR_INVALID_URL' } }
    }
    if (path.isAbsolute(raw)) return { filePath: raw }
    if (baseDir) return { filePath: path.resolve(baseDir, raw) }
  }
  return null
}

export function digestLocalAttachment(part, baseDir) {
  if (!part || typeof part !== 'object' || hasExplicitSha256(part)) return null
  const target = localAttachmentTarget(part, baseDir)
  if (!target) return null
  if (target.unreadable) return { unreadable: target.unreadable }
  const { filePath } = target
  let stat
  try {
    stat = fs.lstatSync(filePath)
  } catch (err) {
    if (err?.code === 'ENOENT' || err?.code === 'ENOTDIR') return { missing: true }
    return { unreadable: err?.code ?? 'ERR' }
  }
  if (stat.isSymbolicLink()) return { unreadable: 'ELOOP' }
  if (!stat.isFile()) return { unreadable: stat.isDirectory() ? 'EISDIR' : 'NON_REGULAR' }
  if (stat.size > MAX_ATTACHMENT_DIGEST_BYTES) {
    return { unreadable: 'EFBIG', size: stat.size, mtimeMs: Math.trunc(stat.mtimeMs) }
  }
  let fd
  try {
    const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0)
    fd = fs.openSync(filePath, flags)
    const opened = fs.fstatSync(fd)
    if (!opened.isFile()) return { unreadable: opened.isDirectory() ? 'EISDIR' : 'NON_REGULAR' }
    if (opened.size > MAX_ATTACHMENT_DIGEST_BYTES) {
      return { unreadable: 'EFBIG', size: opened.size, mtimeMs: Math.trunc(opened.mtimeMs) }
    }
    const hash = createHash('sha256')
    const buf = Buffer.allocUnsafe(65536)
    let total = 0
    while (true) {
      const n = fs.readSync(fd, buf, 0, buf.length, null)
      if (!n) break
      total += n
      if (total > MAX_ATTACHMENT_DIGEST_BYTES) return { unreadable: 'EFBIG', size: total }
      hash.update(buf.subarray(0, n))
    }
    return hash.digest('hex')
  } catch (err) {
    if (err?.code === 'ENOENT' || err?.code === 'ENOTDIR') return { missing: true }
    return { unreadable: err?.code ?? 'ERR' }
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd) } catch {}
    }
  }
}

function enrichAttachmentBlock(block, baseDir) {
  if (!block || typeof block !== 'object' || block.type === 'text') return block
  if (hasExplicitSha256(block)) return block
  const contentSha256 = digestLocalAttachment(block, baseDir)
  if (contentSha256 === null) return block
  return { ...block, contentSha256 }
}

function normalizeHistoryUserRow(row, baseDir) {
  if (!row || typeof row !== 'object') return null
  const isUser = row.kind === 'user' || (row.role === 'user' && (row.source === undefined || row.source?.kind === 'user'))
  if (!isUser) return null
  const hasContentArray = Array.isArray(row.content) && row.content.length > 0
  const hasContentString = typeof row.content === 'string' && row.content.length > 0
  const hasText = typeof row.text === 'string' && row.text.length > 0
  const hasRawContent = Array.isArray(row.raw?.content) && row.raw.content.length > 0
  const hasAttachments = Array.isArray(row.attachments) && row.attachments.length > 0
  if (!hasContentArray && !hasContentString && !hasText && !hasRawContent && !hasAttachments) return null
  if (hasAttachments) {
    const existing = Array.isArray(row.content) ? row.content : []
    const hasNonTextBlock = existing.some(block => block && typeof block === 'object' && block.type !== 'text')
    if (!hasNonTextBlock) {
      const blocks = hasContentArray
        ? [...existing]
        : (hasContentString ? [{ type: 'text', text: row.content }] : (hasText ? [{ type: 'text', text: row.text }] : []))
      return { ...row, content: [...blocks, ...row.attachments].map(block => enrichAttachmentBlock(block, baseDir)) }
    }
  }
  if (hasContentArray) {
    return { ...row, content: row.content.map(block => enrichAttachmentBlock(block, baseDir)) }
  }
  if (hasRawContent) {
    return { ...row, raw: { ...row.raw, content: row.raw.content.map(block => enrichAttachmentBlock(block, baseDir)) } }
  }
  return row
}

export function createSessionPorts(config, services) {
  const closedError = () => Object.assign(new Error('SESSION_CLOSED'), { code: 'SESSION_CLOSED' })
  const readOnlyError = () => Object.assign(new Error('WORKFLOW_STORAGE_READ_ONLY'), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
  const readOnly = Boolean(config?.readOnly)
  const boundSessionId = typeof services?.sessionId === 'string' && services.sessionId.length > 0
    ? services.sessionId
    : null
  let db
  let closing = false
  let closed = false
  let closePromise = null
  const inFlight = new Set()
  const sleepCancelers = new Set()

  function isBoundSession(sid) {
    if (boundSessionId === null) return true
    if (sid === undefined) return true
    return sid === boundSessionId
  }

  function assertOpen() {
    if (closing || closed) throw closedError()
  }

  function assertWritable() {
    assertOpen()
    if (readOnly) throw readOnlyError()
  }

  function hasRecordsTable(conn) {
    return Boolean(conn.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='records'").get())
  }

  function records({ allowMissing = readOnly } = {}) {
    assertOpen()
    if (db) return db
    const file = path.join(config.directory, 'opencode-session.sqlite')
    if (readOnly || allowMissing) {
      // OC R10 #10 + OC R12 #8: Strictly read-only OR allowMissing lookups NEVER
      // create directory or opencode-session.sqlite before a write occurs!
      const dirStat = fs.lstatSync(config.directory, { throwIfNoEntry: false })
      if (!dirStat) {
        if (allowMissing) return null
        throw readOnlyError()
      }
      if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
        storageError('SESSION_STORE_UNSAFE')
      }
      const fileStat = fs.lstatSync(file, { throwIfNoEntry: false })
      if (!fileStat) {
        if (allowMissing) return null
        throw readOnlyError()
      }
      if (readOnly) {
        const opened = openPrivateDatabase(file, { unsafe: 'SESSION_STORE_UNSAFE', readOnly: true })
        if (closing || closed) {
          opened.close()
          throw closedError()
        }
        db = opened
        return db
      }
    }
    const opened = openPrivateDatabase(file, { unsafe: 'SESSION_STORE_UNSAFE' })
    try {
      opened.exec(`PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;
        CREATE TABLE IF NOT EXISTS records(seq INTEGER PRIMARY KEY,sid TEXT NOT NULL, kind TEXT NOT NULL, data TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS session_kind ON records(sid,kind,seq)`)
    } catch (error) { opened.close(); throw error }
    if (closing || closed) {
      opened.close()
      throw closedError()
    }
    db = opened
    return db
  }

  function sleepCancellable(ms) {
    assertOpen()
    return new Promise((resolve, reject) => {
      let settled = false
      const cancel = () => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        sleepCancelers.delete(cancel)
        reject(closedError())
      }
      const timer = setTimeout(() => {
        if (settled) return
        settled = true
        sleepCancelers.delete(cancel)
        if (closing || closed) reject(closedError())
        else resolve()
      }, ms)
      timer.unref?.()
      sleepCancelers.add(cancel)
    })
  }

  async function withImmediateTransaction(fn, { maxAttempts = 20, baseDelayMs = 15 } = {}) {
    assertWritable()
    const run = (async () => {
      for (let attempt = 0; ; attempt++) {
        assertWritable()
        let conn
        let begun = false
        try {
          conn = records({ allowMissing: false })
          assertWritable()
          conn.exec('BEGIN IMMEDIATE')
          begun = true
          const outcome = fn(conn)
          if (conn.isTransaction) conn.exec(outcome?.commit === false ? 'ROLLBACK' : 'COMMIT')
          return outcome?.value
        } catch (error) {
          if (begun && conn) {
            try { if (conn.isTransaction) conn.exec('ROLLBACK') } catch {}
          }
          if (closing || closed) throw closedError()
          if (sqliteLockContention(error) && attempt + 1 < maxAttempts) {
            const delay = Math.min(250, baseDelayMs * (attempt + 1)) + Math.floor(Math.random() * 10)
            await sleepCancellable(delay)
            assertWritable()
            continue
          }
          throw error
        }
      }
    })()
    inFlight.add(run)
    const cleanup = () => inFlight.delete(run)
    run.then(cleanup, cleanup)
    return run
  }

  function activeQuestionState(conn, sid) {
    const rows = conn.prepare('SELECT seq,data FROM records WHERE sid=? AND kind=? ORDER BY seq').all(sid, 'question')
      .map(({ seq, data }) => ({ seq, data: JSON.parse(data) }))
    const lastSeq = rows.length ? rows.at(-1).seq : 0
    let activePending = null
    const answeredByFp = new Map()
    const matchesTarget = (entry, fp, promptId) => {
      if (!entry || entry.data?.fingerprint !== fp) return false
      if (!promptId || !entry.data?.promptId) return true
      return entry.data.promptId === promptId
    }
    const matchesClearedTarget = (entry, fp, promptId) => {
      if (!entry || entry.data?.fingerprint !== fp) return false
      const entryPromptId = typeof entry.data?.promptId === 'string' && entry.data.promptId ? entry.data.promptId : null
      if (entryPromptId) return Boolean(promptId && entryPromptId === promptId)
      return !promptId
    }
    for (const row of rows) {
      const data = row.data
      const status = data?.status
      const fp = typeof data?.fingerprint === 'string' && data.fingerprint ? data.fingerprint : null
      const promptId = typeof data?.promptId === 'string' && data.promptId ? data.promptId : null
      if (status === 'pending') {
        activePending = row
      } else if (status === 'answered') {
        if (fp && data.answer !== undefined) {
          answeredByFp.set(fp, row)
          if (activePending?.data?.fingerprint === fp) activePending = null
        }
      } else if (status === 'consumed' || status === 'invalidated') {
        if (!fp) {
          activePending = null
          answeredByFp.clear()
        } else {
          if (matchesTarget(activePending, fp, promptId)) activePending = null
          if (matchesTarget(answeredByFp.get(fp), fp, promptId)) answeredByFp.delete(fp)
        }
      } else if (status === 'cleared') {
        if (!fp) {
          activePending = null
          answeredByFp.clear()
        } else {
          if (matchesClearedTarget(activePending, fp, promptId)) activePending = null
          if (matchesClearedTarget(answeredByFp.get(fp), fp, promptId)) answeredByFp.delete(fp)
        }
      }
    }
    return { rows, activePending, answeredByFp, lastSeq }
  }

  let hasCloseError = false
  let closeError

  function close() {
    if (closePromise) return closePromise
    if (closed) {
      if (hasCloseError) throw closeError
      return undefined
    }
    closing = true
    for (const cancel of [...sleepCancelers]) cancel()
    sleepCancelers.clear()
    if (inFlight.size === 0) {
      closed = true
      const handle = db
      db = undefined
      if (!handle) return undefined
      try {
        if (!readOnly) finalizeSqliteWalBeforeClose(handle)
        handle.close()
        return undefined
      } catch (error) {
        hasCloseError = true
        closeError = error
        throw error
      }
    }
    closePromise = (async () => {
      try {
        while (inFlight.size) {
          await Promise.allSettled([...inFlight])
        }
      } finally {
        closed = true
        const handle = db
        db = undefined
        if (handle) {
          if (!readOnly) finalizeSqliteWalBeforeClose(handle)
          handle.close()
        }
      }
    })()
    return closePromise
  }

  const session = {
    listRecords(sid, kind) {
      assertOpen()
      const conn = records({ allowMissing: readOnly })
      if (!conn || (readOnly && !hasRecordsTable(conn))) return []
      return conn.prepare('SELECT seq,data FROM records WHERE sid=? AND kind=? ORDER BY seq').all(sid, kind)
        .map(({ seq, data }) => ({ seq, data: JSON.parse(data) }))
    },
    appendRecord(sid, kind, data) {
      assertWritable()
      let payload = data
      // OC R12 #8 + OC R13 #8: Persist the activation message's `messageId`
      // alongside `{ id, args }` when recording a `command` record, AND if a
      // durable command record for `data.id` was previously saved without
      // `messageId`, UPDATE that existing row in-place once `messageId` is resolved!
      if (
        kind === 'command'
        && data
        && typeof data === 'object'
        && typeof data.id === 'string'
        && data.id
      ) {
        let resolvedMsgId = typeof data.messageId === 'string' && data.messageId ? data.messageId : null
        if (!resolvedMsgId && isBoundSession(sid)) {
          const hist = services.history?.(sid)
          if (Array.isArray(hist)) {
            const match = hist.find(row =>
              row?.commandId === data.id
              || row?.data?.commandId === data.id
              || (row?.type === 'command/run' && row?.id === data.id)
            )
            const msgId = match?.messageId
              ?? match?.data?.messageId
              ?? (match?.id !== data.id ? match?.id : undefined)
            if (typeof msgId === 'string' && msgId) {
              resolvedMsgId = msgId
            }
          }
        }
        if (resolvedMsgId && data.messageId !== resolvedMsgId) {
          payload = { ...data, messageId: resolvedMsgId }
        } else if (!resolvedMsgId && 'messageId' in data && !data.messageId) {
          const { messageId: _omit, ...rest } = data
          payload = rest
        }
        const conn = records({ allowMissing: false })
        const existingRows = conn.prepare('SELECT seq,data FROM records WHERE sid=? AND kind=? ORDER BY seq').all(sid, 'command')
        const existing = existingRows.findLast(row => {
          try { return JSON.parse(row.data)?.id === data.id } catch { return false }
        })
        if (existing) {
          let existingData = null
          try { existingData = JSON.parse(existing.data) } catch {}
          if (existingData && typeof existingData === 'object') {
            if (!existingData.messageId && resolvedMsgId) {
              const updated = { ...existingData, ...payload, messageId: resolvedMsgId }
              conn.prepare('UPDATE records SET data=? WHERE seq=?').run(JSON.stringify(updated), existing.seq)
              return
            }
            if ((existingData.messageId ?? null) === (resolvedMsgId ?? null) && existingData.args === payload.args) {
              return
            }
          }
        }
        conn.prepare('INSERT INTO records(sid,kind,data) VALUES (?,?,?)').run(sid, kind, JSON.stringify(payload))
        return
      }
      records({ allowMissing: false }).prepare('INSERT INTO records(sid,kind,data) VALUES (?,?,?)').run(sid, kind, JSON.stringify(payload))
    },
    publishPendingQuestion(sid, { fingerprint, contractDigest, question, instruction, sinceSeq, promptId } = {}) {
      if (closing || closed) return Promise.reject(closedError())
      if (readOnly) return Promise.reject(readOnlyError())
      if (!sid || typeof fingerprint !== 'string' || !fingerprint) {
        return Promise.resolve({ status: 'invalid' })
      }
      return withImmediateTransaction(conn => {
        const { rows, activePending, answeredByFp } = activeQuestionState(conn, sid)
        const answered = answeredByFp.get(fingerprint)
        if (answered) {
          return { commit: false, value: { status: 'already_answered', answer: answered.data.answer } }
        }
        if (Number.isSafeInteger(sinceSeq)) {
          const after = rows.filter(row => row.seq > sinceSeq)
          const superseded = after.some(row => {
            const st = row.data?.status
            const rowFp = typeof row.data?.fingerprint === 'string' && row.data.fingerprint ? row.data.fingerprint : null
            if (st === 'cleared') {
              if (!rowFp) return true
              if (rowFp !== fingerprint) return false
              const rowPromptId = typeof row.data?.promptId === 'string' && row.data.promptId ? row.data.promptId : null
              if (
                activePending?.data?.fingerprint === fingerprint
                && activePending.data.promptId
                && activePending.data.promptId !== rowPromptId
              ) {
                return false
              }
              return true
            }
            if (st === 'consumed' || st === 'invalidated') return !rowFp || rowFp === fingerprint
            if ((st === 'pending' || st === 'answered') && rowFp && rowFp !== fingerprint) return true
            return false
          })
          if (superseded) {
            return { commit: false, value: { status: 'stale' } }
          }
        }
        const latest = activePending?.data ?? null
        if (
          latest?.status === 'pending'
          && latest.fingerprint === fingerprint
          && (latest.contractDigest ?? null) === (contractDigest ?? null)
        ) {
          return {
            commit: false,
            value: {
              status: 'already_pending',
              ...(typeof latest.promptId === 'string' && latest.promptId ? { promptId: latest.promptId } : {}),
            },
          }
        }
        const record = {
          status: 'pending',
          fingerprint,
          ...(contractDigest !== undefined ? { contractDigest } : {}),
          ...(typeof promptId === 'string' && promptId ? { promptId } : {}),
          question,
          instruction,
        }
        conn.prepare('INSERT INTO records(sid,kind,data) VALUES (?,?,?)').run(sid, 'question', JSON.stringify(record))
        return { commit: true, value: { status: 'published' } }
      })
    },
    answerQuestion(sid, { fingerprint, optionIndex, expectedContractDigest } = {}) {
      if (closing || closed) return Promise.reject(closedError())
      if (readOnly) return Promise.reject(readOnlyError())
      if (!sid || typeof fingerprint !== 'string' || !Number.isSafeInteger(optionIndex) || optionIndex < 1) {
        return Promise.resolve(false)
      }
      return withImmediateTransaction(conn => {
        const { activePending, answeredByFp } = activeQuestionState(conn, sid)
        if (!activePending) return { commit: false, value: false }
        if (answeredByFp.has(fingerprint)) {
          return { commit: false, value: false }
        }
        const item = activePending.data
        if (item?.status !== 'pending' || item.fingerprint !== fingerprint) return { commit: false, value: false }
        if (expectedContractDigest !== undefined && item.contractDigest != null && item.contractDigest !== expectedContractDigest) {
          return { commit: false, value: false }
        }
        const option = item.question?.options?.[optionIndex - 1]
        if (option === undefined || option === null) return { commit: false, value: false }
        const answer = option.mode ?? option.label ?? option
        const record = {
          status: 'answered',
          fingerprint: item.fingerprint,
          ...(item.contractDigest !== undefined ? { contractDigest: item.contractDigest } : {}),
          ...(item.promptId !== undefined ? { promptId: item.promptId } : {}),
          question: item.question,
          instruction: item.instruction,
          answer,
        }
        conn.prepare('INSERT INTO records(sid,kind,data) VALUES (?,?,?)').run(sid, 'question', JSON.stringify(record))
        return { commit: true, value: true }
      })
    },
    consumeQuestionAnswer(sid, { fingerprint, contractDigest } = {}) {
      if (closing || closed) return Promise.reject(closedError())
      if (readOnly) return Promise.reject(readOnlyError())
      if (!sid || typeof fingerprint !== 'string') return Promise.resolve({ status: 'none', lastSeq: 0 })
      return withImmediateTransaction(conn => {
        const { answeredByFp, lastSeq } = activeQuestionState(conn, sid)
        const answeredRow = answeredByFp.get(fingerprint) ?? [...answeredByFp.values()].at(-1) ?? null
        const item = answeredRow?.data ?? null
        if (!item) {
          return { commit: false, value: { status: 'none', lastSeq } }
        }
        if (item.fingerprint === fingerprint && (item.contractDigest ?? null) === (contractDigest ?? null)) {
          const res = conn.prepare('INSERT INTO records(sid,kind,data) VALUES (?,?,?)').run(
            sid,
            'question',
            JSON.stringify({
              status: 'consumed',
              fingerprint,
              contractDigest,
              ...(item.promptId !== undefined ? { promptId: item.promptId } : {}),
            }),
          )
          return { commit: true, value: { status: 'consumed', answer: item.answer, lastSeq: Number(res.lastInsertRowid) } }
        }
        const res = conn.prepare('INSERT INTO records(sid,kind,data) VALUES (?,?,?)').run(
          sid,
          'question',
          JSON.stringify({
            status: 'invalidated',
            fingerprint: item.fingerprint ?? null,
            contractDigest: item.contractDigest ?? null,
            currentContractDigest: contractDigest ?? null,
            ...(item.promptId !== undefined ? { promptId: item.promptId } : {}),
          }),
        )
        return { commit: true, value: { status: 'invalidated', lastSeq: Number(res.lastInsertRowid) } }
      })
    },
    history(sid, commandIdOrOptions = undefined) {
      assertOpen()
      if (!isBoundSession(sid)) return []
      const commandId = typeof commandIdOrOptions === 'string'
        ? commandIdOrOptions
        : (typeof commandIdOrOptions?.commandId === 'string' ? commandIdOrOptions.commandId : undefined)
      const rawRows = structuredClone(services.history?.(sid, commandId) ?? [])
      const rows = Array.isArray(rawRows) ? rawRows : []
      // OC R12 #8 + OC R14 #4: Rehydrate ALL persisted `command` records from
      // `opencode-session.sqlite` — including durable commands whose `messageId` is
      // still `null` across a restart — emit Core's `type: 'command/run', data: { ..., commandId }`
      // boundary on the activation command row, and slice strictly BEFORE `commandId`!
      const commandByMessageId = new Map()
      const messageIdByCommandId = new Map()
      const commandsById = new Map()
      const conn = records({ allowMissing: true })
      if (conn && hasRecordsTable(conn)) {
        const recs = conn.prepare('SELECT seq,data FROM records WHERE sid=? AND kind=? ORDER BY seq').all(sid, 'command')
        for (const rec of recs) {
          let parsed
          try { parsed = JSON.parse(rec.data) } catch { continue }
          if (parsed && typeof parsed === 'object' && typeof parsed.id === 'string' && parsed.id) {
            const msgId = typeof parsed.messageId === 'string' && parsed.messageId ? parsed.messageId : null
            const prev = commandsById.get(parsed.id)
            const effectiveMsgId = msgId ?? prev?.messageId ?? null
            const entry = {
              id: parsed.id,
              args: parsed.args ?? prev?.args ?? '',
              messageId: effectiveMsgId,
            }
            commandsById.set(parsed.id, entry)
            if (effectiveMsgId) {
              commandByMessageId.set(effectiveMsgId, entry)
              messageIdByCommandId.set(entry.id, effectiveMsgId)
            }
          }
        }
      }
      // Also account for any row already carrying an explicit commandId in `rows`
      for (const row of rows) {
        if (!row || typeof row !== 'object') continue
        const rowMsgId = typeof row.messageId === 'string' && row.messageId
          ? row.messageId
          : (typeof row.id === 'string' && row.id ? row.id : null)
        const directCmdId = (row.type === 'command/run' && typeof row.data?.commandId === 'string' && row.data.commandId)
          || (typeof row.commandId === 'string' && row.commandId)
          || (typeof row.data?.commandId === 'string' && row.data.commandId)
          || null
        if (directCmdId && rowMsgId && !messageIdByCommandId.has(directCmdId)) {
          const rec = commandsById.get(directCmdId) ?? { id: directCmdId, args: row.data?.args ?? '', messageId: rowMsgId }
          rec.messageId = rowMsgId
          commandsById.set(directCmdId, rec)
          commandByMessageId.set(rowMsgId, rec)
          messageIdByCommandId.set(directCmdId, rowMsgId)
        }
      }
      const unlinkedDurable = [...commandsById.values()].filter(rec => !rec.messageId)
      if (unlinkedDurable.length) {
        const commandContext = typeof services.commandContext === 'function'
          ? services.commandContext(sid)
          : (services.commandContext ?? null)
        const claimedIds = new Set(commandByMessageId.keys())
        const latestUnlinkedId = unlinkedDurable.at(-1)?.id
        for (let i = unlinkedDurable.length - 1; i >= 0; i--) {
          const rec = unlinkedDurable[i]
          const resolvedMsgId = resolveCommandMessageIdFromContext(
            rec,
            commandContext,
            rows,
            claimedIds,
            { isLatestCommand: rec.id === latestUnlinkedId },
          )
          if (resolvedMsgId) {
            rec.messageId = resolvedMsgId
            claimedIds.add(resolvedMsgId)
            commandByMessageId.set(resolvedMsgId, rec)
            messageIdByCommandId.set(rec.id, resolvedMsgId)
          }
        }
      }
      const annotated = rows.map(row => {
        if (!row || typeof row !== 'object') return row
        const rowMsgId = typeof row.messageId === 'string' && row.messageId
          ? row.messageId
          : (typeof row.id === 'string' && row.id ? row.id : null)
        const directCmdId = (row.type === 'command/run' && typeof row.data?.commandId === 'string' && row.data.commandId)
          || (typeof row.commandId === 'string' && row.commandId)
          || (typeof row.data?.commandId === 'string' && row.data.commandId)
          || null
        const persisted = !directCmdId && rowMsgId ? commandByMessageId.get(rowMsgId) : null
        const effectiveCmdId = directCmdId ?? persisted?.id ?? null
        if (!effectiveCmdId) return row
        const existingData = row.data && typeof row.data === 'object' ? row.data : {}
        const cmdArgs = existingData.args ?? persisted?.args
        return {
          ...row,
          type: 'command/run',
          commandId: effectiveCmdId,
          data: {
            ...existingData,
            commandId: effectiveCmdId,
            ...(rowMsgId ? { messageId: rowMsgId } : {}),
            ...(cmdArgs !== undefined ? { args: cmdArgs } : {}),
          },
        }
      })
      // Pi R13 #11 + OC R12 #8: Enforce `commandId` cutoff strictly BEFORE the activation
      // command row so neither Core's `preActivationHistory()` nor `root-entry.mjs` can
      // leak post-activation messages past `commandId`.
      if (typeof commandId === 'string' && commandId.length > 0) {
        const mappedMsgId = messageIdByCommandId.get(commandId) ?? null
        const cutoffIndex = annotated.findIndex(row =>
          (row?.type === 'command/run' && (row.data?.commandId === commandId || row.id === commandId))
          || row?.commandId === commandId
          || row?.data?.commandId === commandId
          || (mappedMsgId !== null && (row?.messageId === mappedMsgId || row?.id === mappedMsgId))
        )
        if (cutoffIndex >= 0) {
          const cutoffRow = annotated[cutoffIndex]
          const before = annotated.slice(0, cutoffIndex)
          if (typeof cutoffRow?.seq === 'number') {
            return before.filter(row => typeof row?.seq !== 'number' || row.seq < cutoffRow.seq)
          }
          return before
        }
      }
      return annotated
    },
    userMessages(sid) {
      assertOpen()
      return session.history(sid).map(row => normalizeHistoryUserRow(row, config.projectRoot)).filter(Boolean)
    },
    commandArgs(sid, id) {
      assertOpen()
      return session.listRecords(sid, 'command').findLast(row => row.data.id === id)?.data.args
    },
    authority: typeof services.authority === 'function'
      ? sid => {
          assertOpen()
          if (!isBoundSession(sid)) return null
          return services.authority(sid)
        }
      : services.authority,
    authorityHash(sid) {
      assertOpen()
      const auth = typeof services.authority === 'function'
        ? (isBoundSession(sid) ? services.authority(sid) : null)
        : services.authority
      return digest(auth ?? null)
    },
    isController(sid) {
      assertOpen()
      if (!isBoundSession(sid)) return false
      const auth = typeof services.authority === 'function' ? services.authority(sid) : services.authority
      return Boolean(auth && sid === services.sessionId && !auth.parentID)
    },
    isPlanOnly(sid) {
      assertOpen()
      if (!isBoundSession(sid)) return false
      const auth = typeof services.authority === 'function' ? services.authority(sid) : services.authority
      return auth?.planMode === true
    },
    async flush() {
      assertOpen()
      return true
    }, // Every INSERT commits synchronously with FULL durability.
    ...(services.askUser && {
      askUser(sid, ...rest) {
        if (closing || closed) return Promise.reject(closedError())
        if (!isBoundSession(sid)) return Promise.resolve(null)
        return services.askUser(sid, ...rest)
      },
    }),
  }
  return { session, close,
    env: {
      installedRelease() {
        const core = installedGraphRelease()
        return { ...core, pluginVersions: { ...core.pluginVersions, [manifest.name]: manifest.version } }
      },
      loadScript: (file, expected, recovery, signal) => typeof file === 'string' ? workflowScript(file, expected, recovery, signal)
        : workflowScript(file.file, file.expected ?? expected, file.recovery ?? recovery, file.signal ?? signal),
      readScriptArchive: (file, signal) => fs.promises.readFile(file, { signal }),
      readPolicyFile: file => fs.readFileSync(file, 'utf8'),
    },
    ui: {
      notify: typeof services.notify === 'function'
        ? (...args) => {
            assertOpen()
            return services.notify(...args)
          }
        : services.notify,
      async publishText(sid, text, meta, signal) {
        assertOpen()
        session.appendRecord(sid, 'publication', { text, meta })
        if (isBoundSession(sid)) {
          await services.publish?.(sid, text, meta, signal)
        }
      },
    },
  }
}
