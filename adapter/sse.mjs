// SPDX-License-Identifier: GPL-3.0-only
import { checkUsage } from 'unitflow-core/engine/execution/api-protocol.mjs'
import { fail } from 'unitflow-core/engine/core.mjs'
/** Match RFC 9110 exact case-insensitive media type `text/event-stream` (ignoring parameters). */
export function isEventStreamContentType(contentType) {
  if (typeof contentType !== 'string') return false
  return contentType.split(';', 1)[0].trim().toLowerCase() === 'text/event-stream'
}

export function parseRetryAfterMs(headerValue) {
  if (headerValue === null || headerValue === undefined || headerValue === '') return 0
  const trimmed = String(headerValue).trim()
  if (/^\d+(?:\.\d+)?$/.test(trimmed)) {
    return Math.min(120000, Math.max(1000, Math.ceil(Number(trimmed) * 1000)))
  }
  const ts = Date.parse(trimmed)
  if (Number.isFinite(ts)) {
    return Math.min(120000, Math.max(1000, ts - Date.now()))
  }
  return 0
}

export function extractProviderRetryAfterMs(errObj) {
  if (!errObj || typeof errObj !== 'object') return 0
  const directMs = errObj.retry_after_ms ?? errObj.retryAfterMs
  if (typeof directMs === 'number' && Number.isFinite(directMs) && directMs > 0) {
    return Math.min(120000, Math.ceil(directMs))
  }
  const directSec = errObj.retry_after ?? errObj.retryAfter ?? errObj.resets_in_seconds
  if (typeof directSec === 'number' && Number.isFinite(directSec) && directSec > 0) {
    return Math.min(120000, Math.ceil(directSec * 1000))
  }
  const hdrs = errObj.headers
  if (!hdrs || typeof hdrs !== 'object') return 0
  const msVal = hdrs['retry-after-ms'] ?? hdrs['Retry-After-Ms']
  if (msVal !== undefined && /^\d+(?:\.\d+)?$/.test(String(msVal).trim())) {
    return Math.min(120000, Math.max(1000, Math.ceil(Number(msVal))))
  }
  return parseRetryAfterMs(hdrs['retry-after'] ?? hdrs['Retry-After'])
}

const TRANSIENT_STREAM_ERROR_PATTERNS = [
  'server_is_overloaded',
  'service_unavailable',
  'server_error',
  'internal_error',
  'rate_limit_exceeded',
  'overloaded',
  'temporarily unavailable',
  'try again later',
  'bad_gateway',
  'gateway_timeout',
]

const NON_RETRYABLE_QUOTA_PATTERNS = [
  'usage_limit',
  'usage limit',
  'insufficient_quota',
  'quota_exceeded',
  'quota',
]

/**
 * Determine whether a direct LLM HTTP/SSE/transport error is transiently retryable.
 * Never retries context overflow, auth/4xx client errors, or quota exhaustion.
 * Retries transient HTTP 408/429/500/502/503/504, incomplete/idle SSE drops,
 * HTTP 200 SSE-embedded overload/rate-limit events, and transient socket failures.
 */
export function isRetryableDirectTransportError(err) {
  if (!err) return false
  if (
    err.code === 'DIRECT_CONTEXT_LENGTH_EXCEEDED' ||
    err.code === 'DIRECT_CONTEXT_TOO_LARGE' ||
    err.code === 'DIRECT_CREDENTIAL_MISSING' ||
    err.code === 'DIRECT_CREDENTIAL_ORIGIN_MISMATCH' ||
    err.code === 'DIRECT_ENDPOINT_INVALID' ||
    err.code === 'DIRECT_AUTH_SIGNED_OUT'
  ) return false
  if (err.code === 'DIRECT_INCOMPLETE_SSE' || err.code === 'DIRECT_STREAM_IDLE_TIMEOUT') return true
  const status = Number(err.httpStatus ?? err.providerError?.httpStatus ?? err.directReceipt?.httpStatus ?? 0)
  const msg = String(err.message ?? err).toLowerCase()
  let providerBlob = ''
  try { providerBlob = err.providerError ? JSON.stringify(err.providerError) : '' } catch {}
  const errBlob = `${msg} ${providerBlob}`.toLowerCase()
  if (NON_RETRYABLE_QUOTA_PATTERNS.some(token => errBlob.includes(token))) return false
  if ([408, 429, 500, 502, 503, 504].includes(status)) return true
  if (status >= 400 && status < 500) return false
  if (
    (err.code === 'DIRECT_BACKEND_ERROR' || err.code === 'DIRECT_UPSTREAM_ERROR') &&
    TRANSIENT_STREAM_ERROR_PATTERNS.some(token => errBlob.includes(token))
  ) return true
  return (
    msg.includes('fetch failed') ||
    msg.includes('econnreset') ||
    msg.includes('econnrefused') ||
    msg.includes('etimedout') ||
    msg.includes('socket') ||
    msg.includes('premature close') ||
    msg.includes('terminated')
  )
}

/**
 * Incremental WHATWG EventSource line & event framer.
 * Handles \r\n, \n, and standalone \r across arbitrary chunk boundaries,
 * dispatches events strictly on blank lines, and discards any unterminated
 * trailing event at EOF.
 */
export function createSseEventParser(onEvent) {
  let line = ''
  let pendingCR = false
  let eventLines = []

  const finishLine = () => {
    if (line === '') {
      if (eventLines.length > 0) {
        const frame = eventLines
        eventLines = []
        onEvent(frame)
      }
    } else {
      eventLines.push(line)
      line = ''
    }
  }

  return {
    push(chunk) {
      let start = 0
      const len = chunk.length
      for (let i = 0; i < len; i++) {
        const ch = chunk.charCodeAt(i)
        if (pendingCR) {
          pendingCR = false
          if (ch === 0x0a) {
            start = i + 1
            continue
          }
        }
        if (ch === 0x0a) {
          if (i > start) line += chunk.slice(start, i)
          finishLine()
          start = i + 1
        } else if (ch === 0x0d) {
          if (i > start) line += chunk.slice(start, i)
          finishLine()
          pendingCR = true
          start = i + 1
        }
      }
      if (start < len) line += chunk.slice(start)
    },
    finish() {
      // Per WHATWG EventSource spec, events dispatch only on blank lines;
      // any incomplete trailing line or event at EOF MUST be discarded.
      line = ''
      pendingCR = false
      eventLines = []
    },
  }
}

/** Parse bounded OpenAI/llama SSE. A partial stream is never a successful answer. */
export async function readCompletion(response, { signal, model, direct, maxResponseBytes, onProgress, onDelta }) {
  signal.throwIfAborted()
  if (!response.ok || !isEventStreamContentType(response.headers.get('content-type'))) {
    const chunks = [], reader = response.body?.getReader()
    const abortRead = () => { void reader?.cancel(signal.reason).catch(() => {}) }
    signal.addEventListener('abort', abortRead, { once: true })
    let bytes = 0, timer, truncated = false
    try {
      while (reader) {
        signal.throwIfAborted()
        const pending = reader.read()
        const item = direct.streamIdleTimeoutMs === undefined ? await pending : await Promise.race([pending,
          new Promise((_, reject) => { timer = setTimeout(() => reject(Object.assign(Error('DIRECT_STREAM_IDLE_TIMEOUT'), { code: 'DIRECT_STREAM_IDLE_TIMEOUT' })), direct.streamIdleTimeoutMs) })])
        clearTimeout(timer)
        signal.throwIfAborted()
        if (item.done) break
        const remaining = 65536 - bytes
        chunks.push(Buffer.from(item.value).subarray(0, remaining)); bytes += Math.min(remaining, item.value.length)
        if (bytes >= 65536) { truncated = true; break }
      }
    } finally {
      clearTimeout(timer)
      signal.removeEventListener('abort', abortRead)
      void reader?.cancel().catch(() => {})
      reader?.releaseLock()
    }
    const body = Buffer.concat(chunks).toString('utf8')
    let supplied
    try { supplied = JSON.parse(body).error } catch {}
    const providerError = { httpStatus: response.status, type: supplied?.type, code: supplied?.code,
      message: String(supplied?.message ?? body).slice(0, 4096), bodyTruncated: truncated || body.length > 4096 }
    const overflow = [400, 413].includes(response.status) && (supplied?.code === 'context_length_exceeded'
      || /maximum context length is \d+ tokens/i.test(providerError.message))
    const code = overflow ? 'DIRECT_CONTEXT_LENGTH_EXCEEDED' : response.ok ? 'DIRECT_EXPECTED_SSE' : `DIRECT_HTTP_STATUS_${response.status}`
    const retryAfterMs = parseRetryAfterMs(response.headers.get('retry-after'))
      || extractProviderRetryAfterMs(supplied)
    throw Object.assign(Error(code), { code, httpStatus: response.status, providerError,
      ...(retryAfterMs ? { retryAfterMs } : {}),
      directReceipt: { httpStatus: response.status, responseRejected: !response.ok, terminated: false } })
  }
  const decoder = new TextDecoder('utf-8', { fatal: true }), calls = new Map()
  let bytes = 0, done = false, finish = null, text = '', reasoning = '', usage = null, responseId = null
  try {
  const consume = lines => {
    const data = lines.filter(line => line.startsWith('data:')).map(line => line.slice(5).trimStart()).join('\n')
    if (!data) return
    if (done) fail('DIRECT_DATA_AFTER_DONE')
    if (data === '[DONE]') { if (finish === null) fail('DIRECT_DONE_WITHOUT_FINISH'); done = true; return }
    let event
    try { event = JSON.parse(data) } catch { fail('DIRECT_INVALID_SSE_JSON') }
    if (event.error) {
      const errObj = typeof event.error === 'object' ? event.error : { message: String(event.error) }
      const retryAfterMs = extractProviderRetryAfterMs(errObj)
      throw Object.assign(Error('DIRECT_BACKEND_ERROR'), {
        code: 'DIRECT_BACKEND_ERROR',
        httpStatus: response.status,
        providerError: errObj,
        ...(retryAfterMs ? { retryAfterMs } : {}),
      })
    }
    if (event.model !== undefined && event.model !== model && !(direct.responseModelAliases ?? []).includes(event.model)) fail('DIRECT_RESPONSE_MODEL_MISMATCH')
    if (event.id !== undefined) {
      if (typeof event.id !== 'string' || !event.id.length || event.id.length > 1024 || responseId !== null && responseId !== event.id) fail('DIRECT_RESPONSE_ID_CHANGED')
      responseId = event.id
    }
    if (event.usage) usage = checkUsage(event.usage)
    if (!Array.isArray(event.choices)) fail('DIRECT_INVALID_CHOICES')
    if (event.choices.length > 1) fail('DIRECT_MULTIPLE_CHOICES_UNSUPPORTED')
    for (const choice of event.choices) {
      if (choice.index !== 0) fail('DIRECT_INVALID_CHOICE_INDEX')
      const delta = choice.delta ?? {}
      if (delta.role !== undefined && delta.role !== 'assistant') fail('DIRECT_INVALID_RESPONSE_ROLE')
      if (delta.function_call !== undefined) fail('DIRECT_LEGACY_FUNCTION_CALL_UNSUPPORTED')
      for (const field of ['content', 'reasoning_content', 'reasoning']) {
        if (delta[field] !== undefined && delta[field] !== null && typeof delta[field] !== 'string') fail('DIRECT_NON_TEXT_RESPONSE_UNSUPPORTED')
      }
      if (finish !== null && (delta.content || delta.reasoning_content || delta.reasoning || delta.tool_calls?.length)) fail('DIRECT_CONTENT_AFTER_FINISH')
      const reasoningDelta = delta.reasoning_content || delta.reasoning || ''
      text += delta.content ?? ''; reasoning += reasoningDelta
      for (const part of delta.tool_calls ?? []) {
        if (!Number.isSafeInteger(part.index) || part.index < 0 || part.type !== undefined && part.type !== 'function') fail('DIRECT_INVALID_TOOL_FRAGMENT')
        const call = calls.get(part.index) ?? { id: '', type: 'function', function: { name: '', arguments: '' } }
        if (part.id !== undefined) {
          if (typeof part.id !== 'string' || call.id && call.id !== part.id) fail('DIRECT_TOOL_CALL_ID_CHANGED')
          call.id = part.id
        }
        if (part.function?.name !== undefined) {
          if (typeof part.function.name !== 'string') fail('DIRECT_INVALID_TOOL_NAME')
          call.function.name += part.function.name
        }
        if (part.function?.arguments !== undefined) {
          if (typeof part.function.arguments !== 'string') fail('DIRECT_INVALID_TOOL_ARGUMENTS')
          call.function.arguments += part.function.arguments
        }
        if (call.id.length > 128 || call.function.name.length > 128) fail('DIRECT_TOOL_FRAGMENT_LIMIT')
        calls.set(part.index, call)
      }
      // Observation follows validation and cannot change request execution.
      try { onDelta?.({ text: delta.content ?? '', reasoning: reasoningDelta, tools: delta.tool_calls ?? [] }) } catch {}
      if (choice.finish_reason !== null && choice.finish_reason !== undefined) {
        if (finish !== null) fail('DIRECT_DUPLICATE_FINISH')
        finish = choice.finish_reason
      }
    }
    onProgress?.({ responseId, usage, finish, outputBytes: Buffer.byteLength(text) + Buffer.byteLength(reasoning)
      + [...calls.values()].reduce((sum, call) => sum + Buffer.byteLength(call.function.name) + Buffer.byteLength(call.function.arguments) + 16, 0) })
  }
  if (!response.body) fail('DIRECT_INCOMPLETE_SSE')
  const sse = createSseEventParser(consume)
  const reader = response.body.getReader()
  let idleTimer
  const abortRead = () => { void reader.cancel(signal.reason).catch(() => {}) }
  signal.addEventListener('abort', abortRead, { once: true })
  try {
    for (;;) {
      signal.throwIfAborted()
      const pending = reader.read()
      const part = direct.streamIdleTimeoutMs === undefined ? await pending : await Promise.race([
        pending, new Promise((_, reject) => { idleTimer = setTimeout(() => reject(Object.assign(Error('DIRECT_STREAM_IDLE_TIMEOUT'), { code: 'DIRECT_STREAM_IDLE_TIMEOUT' })), direct.streamIdleTimeoutMs) }),
      ])
      clearTimeout(idleTimer)
      signal.throwIfAborted()
      if (part.done) break
      const chunk = part.value
      bytes += chunk.length
      if (maxResponseBytes !== null && bytes > maxResponseBytes) fail('DIRECT_RESPONSE_BYTE_LIMIT')
      sse.push(decoder.decode(chunk, { stream: true }))
    }
    const tail = decoder.decode()
    if (tail) sse.push(tail)
    sse.finish()
  } finally {
    clearTimeout(idleTimer); signal.removeEventListener('abort', abortRead)
    void reader.cancel().catch(() => {})
    reader.releaseLock()
  }
  if (!done || finish === null) fail('DIRECT_INCOMPLETE_SSE')
  if (!['stop', 'tool_calls'].includes(finish)) fail('DIRECT_REPORT_DID_NOT_STOP_NORMALLY')
  const toolCalls = [...calls.entries()].sort(([a], [b]) => a - b).map(([index, call], i) => {
    if (index !== i || !/^[a-zA-Z0-9_-]{1,128}$/.test(call.function.name) || !call.id) fail('DIRECT_INVALID_TOOL_CALL')
    return call
  })
  if ((finish === 'tool_calls') !== (toolCalls.length > 0)) fail('DIRECT_TOOL_FINISH_MISMATCH')
  // Flash may choose an empty reasoning turn even with thinking enabled. Keep
  // an explicit empty string on replay; never invent or require nonempty text.
  return { message: { role: 'assistant', content: text || null, ...(direct.api === 'deepseek' || reasoning ? { reasoning_content: reasoning } : {}), ...(toolCalls.length ? { tool_calls: toolCalls } : {}) },
    text, reasoning, usage, finish, responseId, responseBytes: bytes }
  } catch (error) {
    if (error && (typeof error === 'object' || typeof error === 'function')) {
      try {
        error.directReceipt = { responseId, usage, responseBytes: bytes, finish, terminated: done, reasoningCharacters: reasoning.length }
      } catch {}
    }
    throw error
  }
}
