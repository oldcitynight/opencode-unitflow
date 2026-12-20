// SPDX-License-Identifier: GPL-3.0-only
import { randomUUID, createHash } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { z } from 'zod'
import { detectCompatibility, modelObservation, moduleFor, normalizeHooks, shellContext } from './compat/opencode-shims.mjs'
import { credentialNames } from './platform/credentials.mjs'
import { runtimeClient } from './adapter/runtime-client.mjs'

const boots = new WeakMap()
// Concurrent plugin instances can serve the same session. Only an in-flight
// setup tool holds this guard. Core's own records govern adopted workflows.
const setupCalls = new Set()
const answerCommand = /^(?:\/task-graph\s+)?answer ([a-f0-9]{12}) ([1-9]\d*)$/

const prompt = 'Use the UnitFlow control tools for this task. Read dynamic_context_status and use dynamic_context_workflow for the managed lifecycle.'
const command = { description: 'Start or inspect a UnitFlow task graph', template: prompt + '\n$ARGUMENTS' }
const disposedError = () => Object.assign(new Error('OPENCODE_RUNTIME_DISPOSED'), { code: 'OPENCODE_RUNTIME_DISPOSED' })

async function raceAbort(signal, start) {
  signal?.throwIfAborted()
  if (!signal) return await start()
  let abort
  const cancelled = new Promise((_, reject) => {
    abort = () => reject(signal.reason)
    signal.addEventListener('abort', abort, { once: true })
  })
  const pending = Promise.resolve().then(start)
  pending.catch(() => {})
  try { return await Promise.race([cancelled, pending]) }
  finally { signal.removeEventListener('abort', abort) }
}

function stripCommandPrompt(text) {
  if (typeof text !== 'string') return ''
  if (text === prompt) return ''
  if (text.startsWith(prompt + '\n')) return text.slice(prompt.length + 1)
  if (text.startsWith(prompt + '\r\n')) return text.slice(prompt.length + 2)
  const trimmedStart = text.trimStart()
  if (trimmedStart === prompt) return ''
  if (trimmedStart.startsWith(prompt + '\n')) return trimmedStart.slice(prompt.length + 1)
  if (trimmedStart.startsWith(prompt + '\r\n')) return trimmedStart.slice(prompt.length + 2)
  return text
}

const NON_ATTACHMENT_PART_TYPES = new Set(['text', 'tool', 'reasoning', 'step-start', 'step-finish', 'snapshot', 'retry', 'compaction'])
const PART_ENVELOPE_KEYS = new Set(['sessionID', 'messageID', 'time', 'synthetic', 'ignored'])
const MAX_ATTACHMENT_DIGEST_BYTES = 32 * 1024 * 1024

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

function digestLocalAttachment(part, baseDir) {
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

function sanitizeJsonValue(value, seen = new WeakSet()) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return value
  if (typeof value === 'number') return Number.isFinite(value) ? value : String(value)
  if (typeof value === 'bigint') return value.toString()
  if (value instanceof Uint8Array || Buffer.isBuffer(value)) {
    return {
      __encoding: 'binary',
      sha256: createHash('sha256').update(value).digest('hex'),
      bytes: value.byteLength,
    }
  }
  if (typeof value !== 'object') return undefined
  if (seen.has(value)) return '[Circular]'
  seen.add(value)
  try {
    if (Array.isArray(value)) {
      return value.map(item => {
        const clean = sanitizeJsonValue(item, seen)
        return clean === undefined ? null : clean
      })
    }
    const out = {}
    for (const key of Object.keys(value).sort()) {
      const clean = sanitizeJsonValue(value[key], seen)
      if (clean !== undefined) out[key] = clean
    }
    return out
  } finally {
    seen.delete(value)
  }
}

function attachmentName(part) {
  for (const candidate of [
    part.name,
    part.filename,
    part.fileName,
    part.path,
    part.filePath,
    part.source?.path,
    part.source?.name,
    part.resource?.name,
    part.resource?.uri,
    part.title,
    part.uri,
    part.url,
  ]) {
    if (typeof candidate === 'string' && candidate.trim()) return candidate.trim()
  }
  return null
}

function isAttachmentPart(part) {
  return Boolean(
    part &&
    typeof part === 'object' &&
    !part.synthetic &&
    !part.ignored &&
    typeof part.type === 'string' &&
    !NON_ATTACHMENT_PART_TYPES.has(part.type),
  )
}

function normalizeAttachmentPart(part, baseDir) {
  const out = { type: part.type }
  const name = attachmentName(part)
  if (name !== null) out.name = name
  for (const key of Object.keys(part).sort()) {
    if (key === 'type' || key === 'name' || key === 'contentSha256' || PART_ENVELOPE_KEYS.has(key)) continue
    const clean = sanitizeJsonValue(part[key])
    if (clean !== undefined) out[key] = clean
  }
  const contentSha256 = digestLocalAttachment(part, baseDir)
  if (contentSha256 !== null) out.contentSha256 = contentSha256
  return out
}

function userMessageBody(parts) {
  return (Array.isArray(parts) ? parts : [])
    .filter(part => part?.type === 'text' && !part.synthetic && !part.ignored && typeof part.text === 'string')
    .map(part => stripCommandPrompt(part.text))
    .filter(Boolean)
    .join('\n')
    .trim()
}

// Core control specs describe requiredness on each property, including nested
// objects. OpenCode expects a Zod raw shape.
function argSchema({ required, properties, items, ...schema }) {
  if (properties) {
    schema.required = Object.keys(properties).filter(key => properties[key].required)
    schema.properties = Object.fromEntries(Object.entries(properties).map(([k, v]) => [k, argSchema(v)]))
  }
  if (items) schema.items = argSchema(items)
  return schema
}

function extractMessageId(info, parts) {
  if (typeof info?.id === 'string' && info.id) return info.id
  if (typeof info?.messageID === 'string' && info.messageID) return info.messageID
  if (Array.isArray(parts)) {
    const partId = parts.find(part => typeof part?.messageID === 'string' && part.messageID)?.messageID
    if (partId) return partId
  }
  return undefined
}

function hasCommandPromptPart(parts) {
  return Array.isArray(parts) && parts.some(part => {
    if (part?.type !== 'text' || typeof part.text !== 'string') return false
    const trimmedStart = part.text.trimStart()
    return trimmedStart === prompt
      || trimmedStart.startsWith(prompt + '\n')
      || trimmedStart.startsWith(prompt + '\r\n')
  })
}

function stripTaskGraphPrefix(text) {
  const trimmed = String(text ?? '').trim()
  if (trimmed === '/task-graph') return ''
  if (/^\/task-graph\s+/.test(trimmed)) return trimmed.replace(/^\/task-graph\s+/, '').trim()
  return trimmed
}

function isAnswerUserMessage(parts) {
  const hasAttachment = Array.isArray(parts) && parts.some(isAttachmentPart)
  if (hasAttachment) return false
  return answerCommand.test(userMessageBody(parts))
}

function hasExplicitCommandMarker(entry) {
  if (!entry || typeof entry !== 'object') return false
  if (entry.info?.command === 'task-graph' || entry.info?.command === '/task-graph') return true
  if (hasCommandPromptPart(entry.parts)) return true
  return Array.isArray(entry.parts) && entry.parts.some(part =>
    (part?.type === 'command' && (part.name === 'task-graph' || part.command === 'task-graph'))
    || (part?.type === 'text' && typeof part.text === 'string' && /^\/task-graph(?:\s|$)/.test(part.text.trim()))
  )
}

function isActivationCommandEntry(entry) {
  if (!entry || typeof entry !== 'object' || entry.info?.role !== 'user') return false
  if (!hasExplicitCommandMarker(entry)) return false
  if (isAnswerUserMessage(entry.parts)) return false
  const hasAttachment = Array.isArray(entry.parts) && entry.parts.some(isAttachmentPart)
  const cmdArgs = stripTaskGraphPrefix(userMessageBody(entry.parts))
  if (!hasAttachment && /^answer\b/.test(cmdArgs)) return false
  return true
}

function matchesCommandArgs(entry, cmdArgs) {
  const body = userMessageBody(entry?.parts)
  if (cmdArgs) return body === cmdArgs || stripTaskGraphPrefix(body) === cmdArgs || body === `/task-graph ${cmdArgs}`
  return body === '' || body === '/task-graph'
}

function buildCommandContextEntry(info, parts) {
  const id = extractMessageId(info, parts)
  if (!id) return null
  const role = info?.role ?? null
  const parentID = typeof info?.parentID === 'string' && info.parentID ? info.parentID : null
  if (role === 'user') {
    const body = userMessageBody(parts)
    const isAnswer = isAnswerUserMessage(parts)
    const explicitMarker = !isAnswer && isActivationCommandEntry({ info, parts })
    return {
      id,
      role: 'user',
      body,
      args: stripTaskGraphPrefix(body),
      explicitMarker,
      isAnswer,
    }
  }
  return {
    id,
    role,
    ...(parentID ? { parentID } : {}),
  }
}

function buildCommandContext(messages, ctxMessageId = null) {
  if (!Array.isArray(messages) || !messages.length) return null
  const entries = []
  for (const entry of messages) {
    const built = buildCommandContextEntry(entry?.info, entry?.parts)
    if (built) entries.push(built)
  }
  return {
    ctxMessageId: typeof ctxMessageId === 'string' && ctxMessageId ? ctxMessageId : null,
    entries,
  }
}

function upsertCommandContextEntry(live, info, parts) {
  const built = buildCommandContextEntry(info, parts)
  if (!built) return live.commandContext ?? null
  const prev = Array.isArray(live.commandContext?.entries) ? live.commandContext.entries : []
  return {
    ctxMessageId: live.commandContext?.ctxMessageId ?? null,
    entries: [...prev.filter(item => item.id !== built.id), built],
  }
}

function findCommandForMessage(commands, msgId) {
  if (!msgId || !Array.isArray(commands) || !commands.length) return null
  for (let i = commands.length - 1; i >= 0; i--) {
    const cmd = commands[i]
    if (cmd && cmd.messageId === msgId) return cmd
  }
  return null
}

function resolveCommandMessageIds(live, messages, ctxMessageId = null) {
  if (!live || !Array.isArray(live.commands) || !live.commands.length || !Array.isArray(messages) || !messages.length) {
    return
  }
  const claimedIds = new Set(
    live.commands
      .map(cmd => cmd?.messageId)
      .filter(id => typeof id === 'string' && id.length > 0),
  )
  // OC R14 #3: Resolve newest unbound command first so reattached sessions bind
  // the current command to the latest/parent-linked activation message rather than
  // an older historical `/task-graph` invocation!
  for (let idx = live.commands.length - 1; idx >= 0; idx--) {
    const cmd = live.commands[idx]
    if (!cmd || cmd.messageId) continue
    const beforeSet = new Set(Array.isArray(cmd.beforeMessageIds) ? cmd.beforeMessageIds : [])
    const isEligibleUser = entry => {
      const id = extractMessageId(entry?.info, entry?.parts)
      return Boolean(entry?.info?.role === 'user' && id && !claimedIds.has(id) && !beforeSet.has(id) && !isAnswerUserMessage(entry?.parts))
    }
    const cmdArgs = String(cmd.args ?? '').trim()
    let matchedId = null

    let directTarget = null
    let ctxIdx = -1
    if (cmd === live.command && typeof ctxMessageId === 'string' && ctxMessageId) {
      ctxIdx = messages.findIndex(entry => extractMessageId(entry?.info, entry?.parts) === ctxMessageId)
      const direct = ctxIdx >= 0 ? messages[ctxIdx] : null
      if (direct && isEligibleUser(direct)) {
        directTarget = direct
      } else if (typeof direct?.info?.parentID === 'string' && direct.info.parentID) {
        const parentEntry = messages.find(entry => extractMessageId(entry?.info, entry?.parts) === direct.info.parentID)
        if (parentEntry && isEligibleUser(parentEntry)) {
          directTarget = parentEntry
        }
      }
    }

    // 0. OC R14 #3: Prefer `ctx.messageID` / assistant `parentID` FIRST whenever
    //    that parent message is itself a matching marked/args command message!
    //    (OC R13 #7 stays protected because a follow-up `After` turn has neither
    //    an explicit marker nor matching `cmdArgs`!)
    if (directTarget) {
      if (isActivationCommandEntry(directTarget) && matchesCommandArgs(directTarget, cmdArgs)) {
        matchedId = extractMessageId(directTarget.info, directTarget.parts)
      } else if (cmdArgs && matchesCommandArgs(directTarget, cmdArgs)) {
        matchedId = extractMessageId(directTarget.info, directTarget.parts)
      }
    }

    const pools = ctxIdx >= 0 ? [messages.slice(0, ctxIdx + 1), messages] : [messages]

    // 1. Latest eligible user message carrying an explicit UnitFlow command/prompt marker
    if (!matchedId) {
      for (const pool of pools) {
        const markerMatches = pool.filter(entry => isEligibleUser(entry) && isActivationCommandEntry(entry))
        if (markerMatches.length) {
          const exactArgMatch = markerMatches.findLast(entry => matchesCommandArgs(entry, cmdArgs))
          const chosen = exactArgMatch
            ?? (directTarget && markerMatches.includes(directTarget) ? directTarget : markerMatches.at(-1))
          matchedId = extractMessageId(chosen.info, chosen.parts)
          break
        }
      }
    }

    // 2. Latest eligible user message whose stripped body matches command invocation or non-empty arguments
    if (!matchedId) {
      const expectedSlash = cmdArgs ? `/task-graph ${cmdArgs}` : '/task-graph'
      for (const pool of pools) {
        const argMatch = pool.findLast(entry => {
          if (!isEligibleUser(entry)) return false
          const body = userMessageBody(entry.parts)
          return body === expectedSlash || (Boolean(cmdArgs) && (body === cmdArgs || stripTaskGraphPrefix(body) === cmdArgs))
        })
        if (argMatch) {
          matchedId = extractMessageId(argMatch.info, argMatch.parts)
          break
        }
      }
    }

    // 3. Direct OpenCode `ctx.messageID` (user message or assistant message's `parentID`)
    if (!matchedId && directTarget) {
      matchedId = extractMessageId(directTarget.info, directTarget.parts)
    }

    // 4. Assistant tool-call context index fallback (last eligible user message at/before ctxMessageId)
    if (!matchedId && ctxIdx >= 0) {
      for (let i = ctxIdx; i >= 0; i--) {
        if (isEligibleUser(messages[i])) {
          matchedId = extractMessageId(messages[i].info, messages[i].parts)
          break
        }
      }
    }

    // 5. Positional fallback strictly after the last recorded pre-command message
    if (!matchedId && beforeSet.size > 0) {
      let lastBeforeIdx = -1
      for (let i = 0; i < messages.length; i++) {
        const id = extractMessageId(messages[i]?.info, messages[i]?.parts)
        if (id && beforeSet.has(id)) lastBeforeIdx = i
      }
      if (lastBeforeIdx >= 0) {
        for (let i = lastBeforeIdx + 1; i < messages.length; i++) {
          if (isEligibleUser(messages[i])) {
            matchedId = extractMessageId(messages[i].info, messages[i].parts)
            break
          }
        }
      }
    }

    if (matchedId) {
      cmd.messageId = matchedId
      claimedIds.add(matchedId)
    }
  }
}

function messageRow(info, parts, seq, baseDir, cmd = null) {
  const list = Array.isArray(parts) ? parts : []
  const role = info?.role
  const msgId = extractMessageId(info, list)
  const content = []
  let hasAttachment = false
  for (const part of list) {
    if (!part || typeof part !== 'object' || part.synthetic || part.ignored) continue
    if (part.type === 'text') {
      const rawText = typeof part.text === 'string' ? part.text : ''
      const text = role === 'user' ? stripCommandPrompt(rawText) : rawText
      if (role !== 'user' || text) content.push({ type: 'text', text })
    } else if (isAttachmentPart(part)) {
      hasAttachment = true
      content.push(normalizeAttachmentPart(part, baseDir))
    }
  }
  const textBody = content.filter(part => part.type === 'text').map(part => part.text).filter(Boolean).join('\n').trim()
  const isAnswer = role === 'user' && !hasAttachment && answerCommand.test(textBody)
  const finalContent = role === 'user' ? (isAnswer ? [] : content) : content
  const attachments = finalContent
    .filter(part => part && part.type !== 'text')
    .map(part => ({ type: part.type, name: part.name ?? null }))
  // OC R12 #8: Preserve Core's activation command boundary (`type: 'command/run'`,
  // `data: { commandId, ... }`) on the activation command message row while keeping
  // user content/attachments intact for `session.userMessages()`.
  const commandMeta = cmd && typeof cmd.id === 'string' && cmd.id
    ? {
        type: 'command/run',
        commandId: cmd.id,
        data: {
          commandId: cmd.id,
          ...(msgId !== undefined ? { messageId: msgId } : {}),
          args: cmd.args ?? '',
        },
      }
    : {}
  return {
    id: msgId,
    messageId: msgId,
    seq,
    ...commandMeta,
    kind: role,
    role,
    source: { kind: role },
    content: finalContent,
    ...(attachments.length ? { attachments } : {}),
  }
}

function historyRows(messages, baseDir, commands = null) {
  const rows = []
  for (const { info, parts } of messages) {
    const msgId = extractMessageId(info, parts)
    const matchedCmd = findCommandForMessage(commands, msgId)
    rows.push(messageRow(info, parts, rows.length + 1, baseDir, matchedCmd))
    for (const part of (Array.isArray(parts) ? parts : []).filter(p => p?.type === 'tool')) {
      const { state, tool, callID: callId } = part
      rows.push({ kind: 'tool_call', seq: rows.length + 1, callId, tool, text: JSON.stringify(state.input ?? {}) })
      if (['completed', 'error'].includes(state.status)) rows.push({ kind: 'tool_result', seq: rows.length + 1,
        callId, tool, text: state.output ?? state.error, isError: state.status === 'error' })
    }
  }
  return rows
}

async function boot(input, options) {
  const compat = await detectCompatibility(input, options)
  const sessions = new Map(), calls = new Map(), pending = new Map(), pendingByInvocation = new Map(), asking = new Set()
  const disposeController = new AbortController()
  const native = options.directClient ?? input.client?.unitflowDirect
  let permissions
  const state = sid => {
    if (!sessions.has(sid)) sessions.set(sid, {})
    return sessions.get(sid)
  }
  const toast = (message, signal) => input.client?.tui?.showToast?.({ body: { title: 'UnitFlow', message, variant: 'info' }, signal })
  async function bridge(kind, data, coreSignal) {
    const signals = [coreSignal, calls.get(data.invocation)?.abort, disposeController.signal].filter(Boolean)
    const signal = AbortSignal.any(signals)
    // Older host callbacks may ignore cancellation. Stop waiting locally as
    // well as handing the signal to callbacks that support it.
    return raceAbort(signal, () => dispatchBridge(kind, data, signal))
  }
  async function dispatchBridge(kind, data, signal) {
    const { sid } = data
    if (kind === 'rawComplete' || kind === 'measureInput') {
      const ctx = calls.get(data.invocation)
      if (!ctx) throw new Error('OPENCODE_TOOL_CONTEXT_REQUIRED')
      if (kind === 'measureInput') return native.metering.measureInput(data.payload, { signal })
      const cb = data.callbacks ?? {}
      return native.complete(data.payload, {
        ...data.options,
        ...(typeof cb.onDelta === 'function' ? { onDelta: cb.onDelta } : {}),
        ...(typeof cb.onProgress === 'function' ? { onProgress: cb.onProgress } : {}),
        ...(typeof cb.onTransportEvent === 'function' ? { onTransportEvent: cb.onTransportEvent } : {}),
        signal,
      })
    }
    if (kind === 'permission') {
      const ctx = calls.get(data.invocation)
      if (!ctx || ctx.sessionID !== sid) throw new Error('OPENCODE_TOOL_CONTEXT_REQUIRED')
      if (ctx.ask) {
        const ticket = randomUUID()
        asking.add(ticket)
        const revoke = () => asking.delete(ticket)
        signal.addEventListener('abort', revoke, { once: true })
        try {
          await ctx.ask({ permission: data.name, patterns: [data.args.filePath ?? data.args.command],
            always: [], metadata: { scope: 'UnitFlow', ticket, tool: data.name } }, { signal })
        } finally { signal.removeEventListener('abort', revoke); revoke() }
      } else if (!options.legacyAllowedTools?.includes(data.name)) {
        throw new Error('OPENCODE_TOOL_PERMISSION_UNAVAILABLE: ' + data.name)
      }
      return
    }
    if (kind === 'publish') { await toast(data.text, signal); return }
    if (kind === 'question') {
      if (typeof options.askUser === 'function') return options.askUser(sid, data.question, signal)
      const fingerprint = typeof data.fingerprint === 'string' && /^[a-f0-9]{12}$/.test(data.fingerprint)
        ? data.fingerprint
        : createHash('sha256').update(JSON.stringify(data.question)).digest('hex').slice(0, 12)
      const choices = data.question.options.map((o, i) => (i + 1) + '. ' + (o.label ?? o.mode ?? o)).join('\n')
      const instruction = typeof data.instruction === 'string' && data.instruction
        ? data.instruction
        : data.question.question + '\n' + choices + '\nReply with /task-graph answer ' + fingerprint + ' <number>.'
      const myEntry = {
        entryId: randomUUID(),
        sid,
        invocation: data.invocation ?? null,
        fingerprint,
        question: data.question,
        instruction,
      }
      pending.set(sid, myEntry)
      if (myEntry.invocation) pendingByInvocation.set(myEntry.invocation, myEntry)
      try {
        await toast(instruction, signal)
      } catch (err) {
        if (pending.get(sid) === myEntry) pending.delete(sid)
        if (myEntry.invocation && pendingByInvocation.get(myEntry.invocation) === myEntry) {
          pendingByInvocation.delete(myEntry.invocation)
        }
        throw err
      }
      return { __unitflowPendingQuestion: true, fingerprint, instruction }
    }
  }
  const baseDir = input.directory || input.worktree
  const runtime = await runtimeClient(input, { ...options, rawDirect: Boolean(native?.capabilities?.rawReasoning && native?.capabilities?.exactUsage && typeof native.complete === 'function'), exactMeter: typeof native?.metering?.measureInput === 'function' }, bridge)
  const setupKey = sid => JSON.stringify([input.directory ?? input.worktree, input.project?.id, options.config?.storageRoot, sid])
  function releaseSetup(sid, callId) {
    for (const call of setupCalls) {
      if (call.owner === sessions && (sid === undefined || sid === call.sid) && (callId === undefined || callId === call.id)) {
        clearTimeout(call.timer)
        setupCalls.delete(call)
      }
    }
  }
  function holdSetup(sid, id) {
    const call = { owner: sessions, key: setupKey(sid), sid, id }
    call.timer = setTimeout(() => setupCalls.delete(call), 60_000)
    call.timer.unref?.()
    setupCalls.add(call)
  }
  let disposed = false, disposeComplete = false, disposePromise = null
  const dispose = () => {
    if (disposeComplete) return Promise.resolve()
    if (disposePromise) return disposePromise
    disposed = true
    boots.delete(input)
    disposeController.abort(disposedError())
    releaseSetup()
    // OC R14 #6: Never permanently cache a rejected `disposePromise`! Clear it on
    // rejection so subsequent `hooks.dispose()` calls retry recoverable storage
    // lease/close operations cleanly, while sharing in-flight & resolved promises.
    let rejected = false
    let promise
    promise = (async () => {
      try {
        await runtime({ op: 'dispose' })
        disposeComplete = true
      } catch (error) {
        rejected = true
        if (disposePromise === promise) disposePromise = null
        throw error
      } finally {
        calls.clear()
        sessions.clear()
        pending.clear()
        pendingByInvocation.clear()
      }
    })()
    if (!rejected) disposePromise = promise
    return promise
  }
  const managedScope = async sid => !disposed && ([...setupCalls].some(call => call.key === setupKey(sid)) || await runtime({ op: 'managed', sid }))
  const nativeGuard = async (sid, name) => !['question','todowrite'].includes(name) && await managedScope(sid)
  const observed = async (sid, patch) => {
    if (disposed) return
    const next = Object.assign(state(sid), patch)
    await runtime({ op: 'observe', sid, state: next })
  }
  function clearSessionPending(sid) {
    pending.delete(sid)
    for (const [inv, entry] of [...pendingByInvocation]) {
      if (entry.sid === sid) pendingByInvocation.delete(inv)
    }
  }
  async function acceptAnswer(sid, args) {
    if (disposed) return false
    const accepted = await runtime({ op: 'answer', sid, args })
    if (accepted) clearSessionPending(sid)
    return Boolean(accepted)
  }
  try {
    const specs = await runtime({ op: 'describe' })
    let define = value => value
    try { ({ tool: define } = await import('@opencode-ai/plugin/tool')) }
    catch (e) { if (e.code !== 'ERR_MODULE_NOT_FOUND' && e.code !== 'MODULE_NOT_FOUND') throw e }
    const tool = Object.fromEntries(specs.map(spec => [spec.name, define({ description: spec.description,
      args: Object.fromEntries(Object.entries(spec.parameters).map(([name, value]) => {
        const schema = z.fromJSONSchema(argSchema(value))
        return [name, value.required ? schema : schema.optional()]
      })),
      async execute(args, ctx) {
        if (disposed) throw disposedError()
        const sid = ctx.sessionID, live = state(sid)
        const invocation = randomUUID()
        const callSignal = AbortSignal.any([ctx.abort, disposeController.signal].filter(Boolean))
        callSignal.throwIfAborted()
        try {
          const params = { path: { id: sid }, query: { directory: input.directory }, signal: callSignal }
          const [info, messages] = await raceAbort(callSignal, () => Promise.all([
            input.client?.session?.get?.(params, { signal: callSignal }),
            input.client?.session?.messages?.(params, { signal: callSignal }),
          ]))
          if (disposed) throw disposedError()
          callSignal.throwIfAborted()
          if (info?.error || messages?.error) throw new Error('OPENCODE_SESSION_UNAVAILABLE')
          if (info?.data) live.parentID = info.data.parentID ?? null
          live.templateCommandMode = !compat.features.command
          if (messages?.data) {
            resolveCommandMessageIds(live, messages.data, ctx?.messageID)
            live.commandContext = buildCommandContext(messages.data, ctx?.messageID)
            live.history = historyRows(messages.data, baseDir, live.commands)
          } else if (live.commandContext) {
            live.commandContext = {
              ...live.commandContext,
              ctxMessageId: typeof ctx?.messageID === 'string' && ctx.messageID ? ctx.messageID : null,
            }
          }
          live.agent = ctx.agent ?? live.agent
          live.permissions = [permissions ?? null, info?.data?.permission ?? null]
          calls.set(invocation, ctx)
          const result = await runtime({ op: 'execute', sid, state: live, name: spec.name, args, invocation }, callSignal)
          if (disposed) throw disposedError()
          const activePending = pendingByInvocation.get(invocation)
            ?? (pending.get(sid)?.invocation === invocation ? pending.get(sid) : null)
          return JSON.stringify(activePending ? { result, question: activePending.instruction } : result)
        } finally { calls.delete(invocation); pendingByInvocation.delete(invocation); releaseSetup(sid, ctx.callID) }
      },
    })]))
    if (compat.features.workspace && options.workspaceAdapter) {
      input.experimental_workspace?.register(options.workspaceAdapter.type, options.workspaceAdapter.adapter)
    }
    return normalizeHooks({ tool, dispose, provider: options.providerHook,
      'experimental.provider.small_model': options.smallModelHook,
      async config(config) {
        config.command ??= {}; config.command['task-graph'] = command
        permissions = config.permission
      },
      async 'command.execute.before'(hookInfo, out) {
        const { command: name, sessionID: sid, arguments: args } = hookInfo
        if (name !== 'task-graph' || disposed) return
        const answer = await acceptAnswer(sid, args ?? '')
        if (!answer && !/^answer\b/.test(args ?? '')) {
          const live = state(sid)
          const msgId = extractMessageId(hookInfo, out?.parts) ?? null
          const beforeMessageIds = (Array.isArray(live.history) ? live.history : [])
            .map(m => m?.messageId ?? m?.id)
            .filter(id => typeof id === 'string' && id.length > 0)
          const cmd = { id: randomUUID(), args: args ?? '', messageId: msgId, beforeMessageIds }
          live.command = cmd
          live.commands = [...(live.commands ?? []), cmd]
        }
        out.parts.push({ type: 'text', synthetic: true, text: answer ? 'The user answered the pending UnitFlow question. Repeat the pending lifecycle action.' : prompt })
      },
      async 'chat.message'(hookInfo, out) {
        const { sessionID: sid, agent } = hookInfo
        if (disposed) return
        const live = state(sid)
        const msgId = extractMessageId(out.message, out.parts)
          ?? (typeof hookInfo?.messageID === 'string' && hookInfo.messageID ? hookInfo.messageID : undefined)
        const effectiveMsg = out.message?.id || !msgId ? out.message : { ...out.message, id: msgId }
        const hasAttachment = Array.isArray(out.parts) && out.parts.some(isAttachmentPart)
        const body = userMessageBody(out.parts)
        const isAnswer = !hasAttachment && answerCommand.test(body)
        // OC R14 #1: On template-only OpenCode versions (`1.1.1`..`1.1.25`) where
        // `compat/opencode-shims.mjs` removes `command.execute.before`, recognize
        // expanded `/task-graph` template messages (as well as answers) right in
        // `chat.message` and record the activation command with its `messageId`!
        if (!compat.features.command && effectiveMsg?.role === 'user') {
          if (isAnswer) {
            await acceptAnswer(sid, body)
          } else if (isActivationCommandEntry({ info: effectiveMsg, parts: out.parts })) {
            const existingCmd = msgId ? findCommandForMessage(live.commands, msgId) : null
            if (existingCmd) {
              live.command = existingCmd
            } else {
              const beforeMessageIds = (Array.isArray(live.history) ? live.history : [])
                .map(m => m?.messageId ?? m?.id)
                .filter(id => typeof id === 'string' && id.length > 0 && id !== msgId)
              const cmd = {
                id: randomUUID(),
                args: stripTaskGraphPrefix(body),
                messageId: msgId ?? null,
                beforeMessageIds,
              }
              live.command = cmd
              live.commands = [...(live.commands ?? []), cmd]
            }
          }
        }
        if (effectiveMsg?.role === 'user' && live.command && !live.command.messageId && msgId) {
          const cmdArgs = String(live.command.args ?? '').trim()
          if (!isAnswer && (hasCommandPromptPart(out.parts) || !cmdArgs || body === cmdArgs || body === `/task-graph ${cmdArgs}`)) {
            live.command.messageId = msgId
          }
        }
        const matchedCmd = findCommandForMessage(live.commands, msgId)
        const row = messageRow(effectiveMsg, out.parts, (live.history?.length ?? 0) + 1, baseDir, matchedCmd)
        const commandContext = upsertCommandContextEntry(live, effectiveMsg, out.parts)
        await observed(sid, {
          agent,
          templateCommandMode: !compat.features.command,
          commandContext,
          history: [...(live.history ?? []).filter(m => row.id == null || m.id !== row.id), row],
        })
        if (!disposed && effectiveMsg?.role === 'user' && row.content.length) await runtime({ op: 'message', sid, state: live, args: row })
      },
      async 'chat.params'(info, out) {
        await observed(info.sessionID, { agent: info.agent, route: modelObservation(info, out, compat) })
      },
      async 'chat.headers'(info, out) {
        const route = state(info.sessionID).route
        const source = modelObservation(info, {}, compat)
        const origin = URL.parse(source.baseURL)?.origin
        if (origin && route?.provider === source.provider && origin === URL.parse(route.baseURL)?.origin) {
          await observed(info.sessionID, { route: { ...route, headers: { ...route.headers, ...out.headers } } })
        }
      },
      async 'permission.ask'(info, out) {
        const name = info.permission ?? info.type
        if (Object.hasOwn(tool, name)) return
        const scoped = asking.has(info.metadata?.ticket)
        if ((!scoped && await nativeGuard(info.sessionID, name)) || (state(info.sessionID).agent === 'plan' && ['edit','write','bash'].includes(name))) out.status = 'deny'
      },
      async 'tool.execute.before'(info) {
        if (disposed) return
        if (Object.hasOwn(tool, info.tool)) {
          const command = sessions.get(info.sessionID)?.command
          if (command && command.args.trim() !== 'status') holdSetup(info.sessionID, info.callID)
          return
        }
        if (!await managedScope(info.sessionID)) return
        if (!['question','todowrite'].includes(info.tool)) throw new Error('Use the bound UnitFlow execution scope for ' + info.tool)
        const hold = await runtime({ op: 'before', sid: info.sessionID })
        if (hold?.hold) throw new Error(hold.reason)
      },
      async 'tool.execute.after'(info, out) {
        releaseSetup(info.sessionID, info.callID)
        if (disposed) return
        await runtime({ op: 'after', sid: info.sessionID, args: { name: info.tool, callId: info.callID,
          result: { content: out.output, value: out.metadata } } })
      },
      async 'shell.env'(info, out) {
        const { cwd, sessionID } = shellContext(info, compat)
        if (sessionID && !sessions.get(sessionID)?.command && !await managedScope(sessionID)) return
        if (typeof cwd !== 'string' || !path.isAbsolute(cwd)) return
        const secrets = credentialNames(out.env, [options.config?.direct?.apiKeyEnv])
        for (const name of Object.keys(out.env)) if (secrets.has(name.toUpperCase())) delete out.env[name]
      },
      async 'tool.definition'({ toolID }, out) {
        if (Object.hasOwn(tool, toolID)) out.description = tool[toolID].description
      },
      async 'experimental.chat.messages.transform'(_info, out) {
        if (disposed) return
        // Refresh the host history projection on versions which supply it.
        const rows = new Map()
        for (const { info, parts } of out.messages) {
          if (!sessions.has(info.sessionID)) continue
          const history = rows.get(info.sessionID) ?? []
          history.push({ info, parts })
          rows.set(info.sessionID, history)
        }
        for (const [sid, history] of rows) {
          if (await managedScope(sid)) {
            const live = state(sid)
            resolveCommandMessageIds(live, history)
            await observed(sid, {
              templateCommandMode: !compat.features.command,
              commandContext: buildCommandContext(history, null),
              history: historyRows(history, baseDir, live.commands),
            })
          }
        }
      },
      async 'experimental.chat.system.transform'({ sessionID: sid }, out) {
        if (sid && state(sid).command) out.system.push(prompt)
      },
      async 'experimental.session.compacting'({ sessionID: sid }, out) {
        if (disposed) return
        const status = await runtime({ op: 'status', sid })
        if (status) out.context.push('UnitFlow lifecycle: ' + JSON.stringify(status))
      },
      async event({ event }) {
        if (event.type === 'server.instance.disposed' && (!event.properties?.directory || event.properties.directory === input.directory)) await dispose()
        if (event.type === 'session.idle' || event.type === 'session.error' ||
            event.type === 'session.status' && event.properties?.status?.type === 'idle') {
          const sid = event.properties?.sessionID
          if (sid) releaseSetup(sid)
          const live = sessions.get(sid)
          if (live) live.command = null
        }
        if (event.type === 'session.deleted') {
          const sid = event.properties.info.id
          releaseSetup(sid); sessions.delete(sid); clearSessionPending(sid)
          if (!disposed) await runtime({ op: 'remove', sid })
        }
      },
    }, compat)
  } catch (e) { await dispose(); throw e }
}

/**
 * Native OpenCode v2 (`@opencode/plugin` 2.0..2.5) plugin entrypoint:
 * `{ id: 'opencode-unitflow', async setup(ctx) { ... return cleanup } }`.
 */
export async function setupV2Plugin(ctx, overrideOptions = {}) {
  const opts = { ...(ctx?.options ?? {}), ...overrideOptions }
  const rawDir = ctx?.location?.directory || ctx?.location?.worktree || process.cwd()
  const projectDir = fs.existsSync(rawDir) ? fs.realpathSync(rawDir) : path.resolve(rawDir)
  const worktree = ctx?.location?.worktree ? (fs.existsSync(ctx.location.worktree) ? fs.realpathSync(ctx.location.worktree) : path.resolve(ctx.location.worktree)) : projectDir
  const compat = await detectCompatibility({ client: null }, { version: opts.version })
  const sessions = new Map()
  const disposeController = new AbortController()
  const native = opts.directClient
  let disposed = false
  let disposeComplete = false
  let disposePromise = null

  const stateFor = sid => {
    if (!sessions.has(sid)) sessions.set(sid, { history: [], commands: [], command: null })
    return sessions.get(sid)
  }

  const runtime = await runtimeClient(
    { directory: projectDir, worktree, project: { id: ctx?.location?.projectID ?? 'opencode-v2' } },
    {
      ...opts,
      rawDirect: Boolean(native?.capabilities?.rawReasoning && native?.capabilities?.exactUsage && typeof native.complete === 'function'),
      exactMeter: typeof native?.metering?.measureInput === 'function',
    },
    async (kind, data, coreSignal) => {
      const signal = AbortSignal.any([coreSignal, disposeController.signal].filter(Boolean))
      if (kind === 'rawComplete' && native) {
        const cb = data.callbacks ?? {}
        return native.complete(data.payload, {
          ...data.options,
          ...(typeof cb.onDelta === 'function' ? { onDelta: cb.onDelta } : {}),
          ...(typeof cb.onProgress === 'function' ? { onProgress: cb.onProgress } : {}),
          ...(typeof cb.onTransportEvent === 'function' ? { onTransportEvent: cb.onTransportEvent } : {}),
          signal,
        })
      }
      if (kind === 'measureInput' && native?.metering?.measureInput) {
        return native.metering.measureInput(data.payload, { signal })
      }
      if (kind === 'question' && typeof opts.askUser === 'function') {
        return opts.askUser(data.sid, data.question, signal)
      }
      return undefined
    },
  )

  const disposers = []
  const dispose = () => {
    if (disposeComplete) return Promise.resolve()
    if (disposePromise) return disposePromise
    disposed = true
    disposeController.abort(disposedError())
    let rejected = false
    let promise
    promise = (async () => {
      try {
        for (const fn of disposers.splice(0).reverse()) {
          try { await fn?.() } catch {}
        }
        await runtime({ op: 'dispose' })
        disposeComplete = true
      } catch (error) {
        rejected = true
        if (disposePromise === promise) disposePromise = null
        throw error
      } finally {
        sessions.clear()
      }
    })()
    if (!rejected) disposePromise = promise
    return promise
  }

  try {
    const specs = await runtime({ op: 'describe' })
    const toolNames = new Set(specs.map(s => s.name))

    if (typeof ctx?.tool?.transform === 'function') {
      const reg = await ctx.tool.transform(editor => {
        for (const spec of specs) {
          editor.add({
            name: spec.name,
            description: spec.description || `UnitFlow control tool: ${spec.name}`,
            input: spec.parameters && typeof spec.parameters === 'object'
              ? { type: 'object', ...argSchema({ properties: spec.parameters }), additionalProperties: false }
              : { type: 'object', properties: {} },
            options: { codemode: false },
            async execute(input, call = {}) {
              if (disposed) throw disposedError()
              const sid = call.sessionID ?? 'controller'
              const live = stateFor(sid)
              const callSignal = AbortSignal.any([call.signal, call.abort, disposeController.signal].filter(Boolean))
              callSignal.throwIfAborted()
              const result = await runtime({
                op: 'execute',
                sid,
                state: { ...live, parentID: live.parentID ?? null, agent: call.agent ?? live.agent ?? 'build' },
                name: spec.name,
                args: input ?? {},
                invocation: randomUUID(),
              }, callSignal)
              return { content: JSON.stringify(result) }
            },
          })
        }
      })
      if (typeof reg === 'function') disposers.push(reg)
      else if (typeof reg?.dispose === 'function') disposers.push(() => reg.dispose())
    }

    if (typeof ctx?.command?.transform === 'function') {
      const reg = await ctx.command.transform(editor => {
        editor.add({
          name: 'task-graph',
          description: command.description,
          async execute(inv = {}) {
            if (disposed) return
            const sid = inv.sessionID ?? 'controller'
            const live = stateFor(sid)
            const rawText = typeof inv.prompt?.text === 'string'
              ? inv.prompt.text.trim()
              : (typeof inv.arguments === 'string' ? inv.arguments.trim() : '')
            const answered = await runtime({ op: 'answer', sid, args: rawText })
            if (!answered && !/^answer\b/.test(rawText)) {
              const beforeMessageIds = (live.history ?? []).map(m => m.id ?? m.messageId).filter(Boolean)
              const cmd = { id: randomUUID(), args: rawText, messageId: null, beforeMessageIds }
              live.command = cmd
              live.commands = [...(live.commands ?? []), cmd]
            }
            if (typeof ctx?.session?.prompt === 'function') {
              await ctx.session.prompt({
                sessionID: sid,
                prompt: {
                  text: answered
                    ? 'The user answered the pending UnitFlow question. Repeat the pending lifecycle action.'
                    : `${prompt}\n${rawText}`.trim(),
                },
              })
            }
          },
        })
      })
      if (typeof reg === 'function') disposers.push(reg)
      else if (typeof reg?.dispose === 'function') disposers.push(() => reg.dispose())
    }

    if (typeof ctx?.session?.hook === 'function') {
      const unPrompt = await ctx.session.hook('prompt', async event => {
        if (disposed) return
        const sid = event.sessionID
        const live = stateFor(sid)
        const text = typeof event.prompt?.text === 'string' ? stripCommandPrompt(event.prompt.text) : ''
        const msgId = event.messageID ?? randomUUID()
        if (live.command && !live.command.messageId) live.command.messageId = msgId
        const matchedCmd = findCommandForMessage(live.commands, msgId)
        const row = messageRow(
          { id: msgId, role: 'user' },
          [{ type: 'text', text }],
          (live.history?.length ?? 0) + 1,
          projectDir,
          matchedCmd,
        )
        live.history = [...(live.history ?? []).filter(m => m.id !== msgId), row]
        await runtime({ op: 'observe', sid, state: live })
        if (row.content.length) await runtime({ op: 'message', sid, state: live, args: row })
      })
      if (typeof unPrompt === 'function') disposers.push(unPrompt)

      const unContext = await ctx.session.hook('context', async event => {
        if (disposed) return
        const live = sessions.get(event.sessionID)
        if (live?.command && Array.isArray(event.system)) {
          event.system.push({ type: 'text', text: prompt })
        }
      })
      if (typeof unContext === 'function') disposers.push(unContext)

      const unCompact = await ctx.session.hook('compaction', async event => {
        if (disposed) return
        const status = await runtime({ op: 'status', sid: event.sessionID })
        if (status && Array.isArray(event.system)) {
          event.system.push({ type: 'text', text: 'UnitFlow lifecycle: ' + JSON.stringify(status) })
        }
      })
      if (typeof unCompact === 'function') disposers.push(unCompact)
    }

    if (typeof ctx?.shell?.hook === 'function') {
      const unShell = await ctx.shell.hook('create.before', async event => {
        if (disposed || !event?.env || typeof event.env !== 'object') return
        const secrets = credentialNames(event.env, [opts.config?.direct?.apiKeyEnv])
        for (const name of Object.keys(event.env)) {
          if (secrets.has(name.toUpperCase())) delete event.env[name]
        }
      })
      if (typeof unShell === 'function') disposers.push(unShell)
    }

    if (typeof ctx?.tool?.hook === 'function') {
      const unBefore = await ctx.tool.hook('execute.before', async event => {
        if (disposed || toolNames.has(event?.tool)) return
        const sid = event?.sessionID
        if (!sid) return
        const managed = await runtime({ op: 'managed', sid })
        if (!managed) return
        if (!['question', 'todowrite'].includes(event.tool)) {
          throw new Error('Use the bound UnitFlow execution scope for ' + event.tool)
        }
      })
      if (typeof unBefore === 'function') disposers.push(unBefore)
    }

    // Expose compat info on returned cleanup for inspection/tests without breaking Cleanup contract.
    dispose.compat = compat
    return dispose
  } catch (error) {
    await dispose()
    throw error
  }
}

export { createOpenCodeWebUiCompanion } from './adapter/web-ui-companion.mjs'
export function unitFlowPlugin(input, options = {}) {
  if (!boots.has(input)) boots.set(input, boot(input, options).catch(e => { boots.delete(input); throw e }))
  return boots.get(input)
}
Object.assign(unitFlowPlugin, moduleFor(unitFlowPlugin, setupV2Plugin))
export default unitFlowPlugin
