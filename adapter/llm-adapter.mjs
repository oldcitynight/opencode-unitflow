// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import { platformFetch, isLoopback } from '../platform/network.mjs'
import { credentialFiles } from '../platform/credentials.mjs'
import { readCompletion, isRetryableDirectTransportError } from './sse.mjs'
import { inputMeter } from '../platform/meter.mjs'

const DEFAULT_RETRY_BACKOFF_MS = Object.freeze([1000, 2000, 4000, 8000])
const DEFAULT_MAX_TRANSPORT_RETRIES = 4

async function sleepAbortable(ms, signal) {
  if (signal?.aborted) signal.throwIfAborted()
  if (ms <= 0) return
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort)
      resolve()
    }, ms)
    timer.unref?.()
    function onAbort() {
      clearTimeout(timer)
      reject(signal.reason ?? new Error('Aborted'))
    }
    signal?.addEventListener('abort', onAbort, { once: true })
  })
}

function credential(provider, observed) {
  if (typeof observed.apiKey === 'string') return observed.apiKey
  for (const key of observed.env ?? []) if (process.env[key]) return process.env[key]
  for (const file of credentialFiles().filter(file => file.endsWith('/auth.json') || file.endsWith('\\auth.json'))) {
    let data
    try { data = JSON.parse(fs.readFileSync(file, 'utf8')) } catch (e) { if (e.code === 'ENOENT') continue; throw e }
    if (data[provider]?.type === 'api') return data[provider].key
  }
}

async function awaitWithAbort(promise, signal) {
  const settled = Promise.resolve(promise)
  settled.catch(() => {})
  signal?.throwIfAborted()
  if (!signal) return await settled
  let onAbort
  const aborted = new Promise((_, reject) => {
    onAbort = () => reject(signal.reason)
    signal.addEventListener('abort', onAbort, { once: true })
  })
  try {
    return await Promise.race([settled, aborted])
  } finally {
    signal.removeEventListener('abort', onAbort)
  }
}

export function createLlm(config, { observation = () => ({}), directClient } = {}) {
  // Standard session.prompt() owns a separate agent loop. Only explicit raw
  // completion bridges can supply the single exchange expected by Core.
  const native = directClient?.capabilities?.rawReasoning && directClient?.capabilities?.exactUsage &&
    typeof directClient.complete === 'function'
  function route(base = config) {
    const host = observation() ?? {}
    const provider = base.provider === 'default' || !base.provider ? host.provider : base.provider
    const compatible = host.provider === provider ? host : {}
    const model = base.model === 'default' || !base.model ? compatible.model : base.model
    const direct = base.direct ?? {}
    const url = direct.endpoint ?? direct.baseUrl ?? compatible.baseURL
    let endpoint
    if (url) {
      const parsed = new URL(url)
      if (parsed.username || parsed.password || parsed.search || parsed.hash ||
          !(parsed.protocol === 'https:' || parsed.protocol === 'http:' && isLoopback(parsed.hostname))) {
        throw new Error('DIRECT_ENDPOINT_INVALID')
      }
      if (!direct.endpoint) parsed.pathname = parsed.pathname.replace(/\/$/, '').replace(/(?:\/chat\/completions)?$/, '/chat/completions')
      endpoint = parsed.href
    }
    return { provider, model, endpoint, protocol: 'chat-completions', supportsImages: false,
      contextWindow: direct.contextWindow ?? compatible.contextWindow, reasoningEffort: direct.reasoningEffort,
      requestParameters: direct.requestParameters, transportKind: 'direct' }
  }
  const retryCounts = new Map()
  const retryChainRoot = new Map()
  function trackRetryAttempt(request) {
    const ord = request?.ordinal ?? request?.requestOrdinal
    const parent = request?.retryOf
    const root = (parent !== undefined && parent !== null)
      ? (retryChainRoot.get(parent) ?? parent)
      : (ord ?? request)
    if (ord !== undefined && ord !== null) {
      retryChainRoot.set(ord, root)
      while (retryChainRoot.size > 512) {
        retryChainRoot.delete(retryChainRoot.keys().next().value)
      }
    }
    const prev = retryCounts.get(root) ?? 0
    retryCounts.set(root, prev + 1)
    while (retryCounts.size > 256) {
      retryCounts.delete(retryCounts.keys().next().value)
    }
    return prev + 1
  }
  return {
    resolveRoute: ({ baseConfig } = {}) => route(baseConfig),
    metering: (native && directClient.metering) || inputMeter(config.direct ?? {}),
    serializeRequest: payload => payload,
    async shouldRetryTransport(request, error, options = {}) {
      const direct = options.config?.direct ?? config.direct ?? {}
      const retryCfg = direct.transportRetry
      if (retryCfg === false) return false
      const signal = options.signal
      if (signal?.aborted) return false
      if (!isRetryableDirectTransportError(error)) return false
      const maxRetries = Number.isInteger(retryCfg?.maxRetries) && retryCfg.maxRetries >= 0
        ? retryCfg.maxRetries
        : DEFAULT_MAX_TRANSPORT_RETRIES
      if (maxRetries <= 0) return false
      const attempt = trackRetryAttempt(request)
      if (attempt > maxRetries) return false
      const schedule = Array.isArray(retryCfg?.backoffMs) && retryCfg.backoffMs.length
        ? retryCfg.backoffMs
        : DEFAULT_RETRY_BACKOFF_MS
      const baseDelay = Number(schedule[Math.min(attempt - 1, schedule.length - 1)] ?? 1000)
      const retryAfterMs = Number(error?.retryAfterMs ?? 0)
      const jitter = retryCfg?.jitterMs === 0 ? 0 : Math.floor(Math.random() * Math.min(500, Math.max(0, baseDelay)))
      const delay = Math.max(baseDelay, retryAfterMs) + jitter
      try {
        await sleepAbortable(delay, signal)
      } catch {
        return false
      }
      return !signal?.aborted
    },
    async complete(payload, options = {}) {
      if (native) return directClient.complete(payload, options)
      const direct = options.config?.direct ?? config.direct ?? {}
      const current = options.route ?? route(options.config)
      const endpoint = current.endpoint ?? route(options.config).endpoint
      if (!endpoint) throw new Error('DIRECT_ENDPOINT_REQUIRED')
      const host = observation() ?? {}
      const origin = new URL(endpoint).origin
      const observedURL = URL.parse(host.baseURL ?? host.endpoint)
      const usesHost = !direct.endpoint && !direct.baseUrl && current.provider === host.provider &&
        observedURL && ['https:', 'http:'].includes(observedURL.protocol) && origin === observedURL.origin
      if (direct.protocol && direct.protocol !== 'chat-completions' ||
          usesHost && host.npm && !['@ai-sdk/openai-compatible','@ai-sdk/openai','@ai-sdk/deepseek','@ai-sdk/groq','@ai-sdk/xai'].includes(host.npm)) {
        throw new Error('DIRECT_CHAT_COMPLETIONS_ROUTE_REQUIRED')
      }
      if (direct.apiKeyEnv && origin !== URL.parse(direct.endpoint ?? direct.baseUrl ?? host.baseURL ?? host.endpoint)?.origin) {
        throw new Error('DIRECT_CREDENTIAL_ORIGIN_MISMATCH')
      }
      const key = direct.apiKeyEnv ? process.env[direct.apiKeyEnv] : usesHost ? credential(current.provider, host) : undefined
      if (direct.apiKeyEnv && !key) throw new Error('DIRECT_CREDENTIAL_MISSING')
      const signal = options.signal ?? new AbortController().signal
      const body = JSON.stringify(payload)
      const headers = new Headers()
      for (const [name, value] of Object.entries(usesHost ? host.headers ?? {} : {})) headers.set(name, value)
      headers.set('content-type', 'application/json')
      headers.set('accept', 'text/event-stream')
      if (key) headers.set('authorization', 'Bearer ' + key)
      const response = await platformFetch(endpoint, { method: 'POST', body, headers, signal, redirect: 'error' })
      const meta = { httpStatus: response.status, serverRequestId: response.headers.get('x-request-id'), endpoint }
      const callbackAbort = new AbortController()
      const streamSignal = AbortSignal.any([signal, callbackAbort.signal])
      let hasCallbackFailure = false
      let callbackFailure
      let pendingCallbacks = 0
      let callbackChain = Promise.resolve()
      const recordCallbackError = err => {
        if (!hasCallbackFailure) {
          hasCallbackFailure = true
          callbackFailure = err
          callbackAbort.abort(err)
        }
      }
      const trackCallback = fn => typeof fn !== 'function' ? undefined : value => {
        if (hasCallbackFailure || signal.aborted) return
        if (pendingCallbacks === 0) {
          let res
          try { res = fn(value) }
          catch (err) { recordCallbackError(err); throw err }
          if (res && typeof res.then === 'function') {
            pendingCallbacks++
            callbackChain = Promise.resolve(res).catch(recordCallbackError).finally(() => { pendingCallbacks-- })
          }
          return
        }
        pendingCallbacks++
        callbackChain = callbackChain.then(async () => {
          if (!hasCallbackFailure && !signal.aborted) await fn(value)
        }).catch(recordCallbackError).finally(() => { pendingCallbacks-- })
      }
      try {
        signal.throwIfAborted()
        if (typeof options.onTransportEvent === 'function') {
          await awaitWithAbort(options.onTransportEvent(meta), signal)
        }
        const result = await readCompletion(response, { signal: streamSignal, model: payload.model,
          direct: { responseModelAliases: [], ...direct }, maxResponseBytes: direct.maxResponseBytes ?? null,
          onProgress: trackCallback(options.onProgress), onDelta: trackCallback(options.onDelta) })
        await awaitWithAbort(callbackChain, signal)
        if (hasCallbackFailure) throw callbackFailure
        signal.throwIfAborted()
        return { ...result, ...meta, requestBytes: Buffer.byteLength(body), finishReason: result.finish,
          toolCalls: result.message.tool_calls ?? [] }
      } catch (error) {
        void response.body?.cancel?.().catch(() => {})
        if (!signal.aborted) {
          try { await awaitWithAbort(callbackChain, signal) } catch {}
        }
        const surfaced = signal.aborted && !hasCallbackFailure ? signal.reason : (hasCallbackFailure ? callbackFailure : error)
        if (surfaced && (typeof surfaced === 'object' || typeof surfaced === 'function')) {
          try { Object.assign(surfaced, meta) } catch {}
        }
        throw surfaced
      }
    },
  }
}
