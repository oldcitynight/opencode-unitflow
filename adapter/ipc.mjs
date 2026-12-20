// SPDX-License-Identifier: GPL-3.0-only
import { randomUUID } from 'node:crypto'

const errorFields = ['message', 'code', 'errno', 'syscall', 'path', 'probes', 'httpStatus', 'status', 'statusCode',
  'endpoint', 'serverRequestId', 'requestId', 'directReceipt', 'providerError',
  'retryAfter', 'details', 'name']

const MAX_ERROR_DEPTH = 8

function isErrorLike(value) {
  return Boolean(value && typeof value === 'object' && (
    value instanceof Error ||
    value instanceof AggregateError ||
    typeof value.message === 'string' ||
    value.name === 'AggregateError' ||
    Array.isArray(value.errors)
  ))
}

function serializeNestedErrorValue(value, depth, seen) {
  if (value === undefined) return undefined
  if (value === null || typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') return value
  if (depth >= MAX_ERROR_DEPTH) return String(value?.message ?? value)
  if (typeof value === 'object') {
    if (seen.has(value)) return '[Circular]'
    if (isErrorLike(value)) return serializeError(value, depth + 1, seen)
    const out = {}
    if (value.name !== undefined) out.name = String(value.name)
    if (value.message !== undefined) out.message = String(value.message)
    if (value.code !== undefined) out.code = value.code
    if (Object.keys(out).length) return out
  }
  return String(value)
}

export function serializeError(e, depth = 0, seen = new WeakSet()) {
  const trackObject = Boolean(e && typeof e === 'object')
  if (trackObject) {
    if (seen.has(e)) return { message: '[Circular]', name: e.name ?? 'Error' }
    seen.add(e)
  }
  try {
    const error = Object.fromEntries(errorFields.filter(key => e?.[key] !== undefined).map(key => [key, e[key]]))
    const isAggregate = e instanceof AggregateError || (e?.name === 'AggregateError' && Array.isArray(e?.errors))
    if (isAggregate) {
      error.__aggregate = true
      error.name ??= 'AggregateError'
      error.errors = depth < MAX_ERROR_DEPTH && Array.isArray(e.errors)
        ? e.errors.map(item => serializeNestedErrorValue(item, depth + 1, seen))
        : []
    }
    if (e?.cause !== undefined && e?.cause !== null) {
      const cause = serializeNestedErrorValue(e.cause, depth + 1, seen)
      if (cause !== undefined) error.cause = cause
    }
    error.message ??= String(e)
    return error
  } finally {
    if (trackObject) seen.delete(e)
  }
}

export function deserializeError(data, depth = 0) {
  if (!data || typeof data !== 'object') return new Error(String(data ?? ''))
  const { cause, errors, __aggregate, ...rest } = data
  const isAggregate = __aggregate === true || (rest.name === 'AggregateError' && Array.isArray(errors))
  let err
  if (isAggregate) {
    const innerErrors = depth < MAX_ERROR_DEPTH && Array.isArray(errors)
      ? errors.map(item => (item && typeof item === 'object' ? deserializeError(item, depth + 1) : item))
      : []
    err = new AggregateError(innerErrors, rest.message ?? '')
    for (const [key, value] of Object.entries(rest)) {
      if (key === 'message') continue
      try { err[key] = value } catch {}
    }
  } else {
    err = Object.assign(Error(rest.message ?? ''), rest)
  }
  if (cause !== undefined) {
    err.cause = depth < MAX_ERROR_DEPTH && cause && typeof cause === 'object' && ('message' in cause || cause.__aggregate)
      ? deserializeError(cause, depth + 1)
      : cause
  }
  return err
}

function serializeReason(reason) {
  if (reason === undefined) return undefined
  if (reason === null || typeof reason === 'string' || typeof reason === 'number' || typeof reason === 'boolean') return reason
  if (typeof reason === 'object') return serializeError(reason)
  return String(reason)
}

function deserializeReason(reason) {
  if (reason === undefined) return undefined
  if (reason !== null && typeof reason === 'object') return deserializeError(reason)
  return reason
}

// Both endpoints can issue requests (for example, a child asks the live tool
// context for permission). A disconnected peer rejects every outstanding call.
export function connect(channel, handle) {
  const pending = new Map(), active = new Map(), pendingEvents = new Map()
  function send(message) { if (channel.connected) channel.send(message) }
  channel.on('message', async msg => {
    if (msg.type === 'cancel') {
      if ('reason' in msg) active.get(msg.id)?.abort(deserializeReason(msg.reason))
      else active.get(msg.id)?.abort()
      return
    }
    if (msg.type === 'event-ack') {
      const ev = pendingEvents.get(msg.eventId)
      if (!ev) return
      pendingEvents.delete(msg.eventId)
      ev.cleanup()
      if (msg.ok) ev.resolve(msg.value)
      else ev.reject(msg.error ? deserializeError(msg.error) : Object.assign(Error('IPC_EVENT_FAILED'), { code: 'IPC_EVENT_FAILED' }))
      return
    }
    if (msg.type === 'event') {
      const waiter = pending.get(msg.id)
      const fn = waiter?.callbacks?.[msg.name]
      const ackOk = () => {
        if (msg.eventId !== undefined) send({ type: 'event-ack', id: msg.id, eventId: msg.eventId, ok: true })
      }
      const ackError = error => {
        if (msg.eventId !== undefined) send({ type: 'event-ack', id: msg.id, eventId: msg.eventId, ok: false, error: serializeError(error) })
      }
      if (!waiter || waiter.failed) {
        ackError(waiter?.failureError ?? Object.assign(Error('IPC_CALL_CLOSED'), { code: 'IPC_CALL_CLOSED' }))
        return
      }
      if (typeof fn !== 'function') {
        ackOk()
        return
      }
      const failCallback = error => {
        ackError(error)
        if (waiter.failed) return
        waiter.failed = true
        waiter.failureError = error
        pending.delete(msg.id)
        const reason = serializeReason(error)
        send(reason !== undefined ? { type: 'cancel', id: msg.id, reason } : { type: 'cancel', id: msg.id })
        waiter.reject(error)
      }
      waiter.pendingEvents++
      waiter.eventQueue = waiter.eventQueue.then(async () => {
        try {
          if (waiter.failed) {
            ackError(waiter.failureError ?? Object.assign(Error('IPC_CALL_CLOSED'), { code: 'IPC_CALL_CLOSED' }))
            return
          }
          await fn(msg.payload)
          ackOk()
        } catch (error) {
          failCallback(error)
        } finally {
          waiter.pendingEvents--
        }
      })
      return
    }
    if (msg.type === 'result') {
      const waiter = pending.get(msg.id)
      if (!waiter || waiter.failed) return
      const settle = () => {
        if (waiter.failed || pending.get(msg.id) !== waiter) return
        pending.delete(msg.id)
        if (msg.error) waiter.reject(deserializeError(msg.error))
        else waiter.resolve(msg.value)
      }
      if (waiter.pendingEvents > 0) {
        void waiter.eventQueue.then(settle)
      } else {
        settle()
      }
      return
    }
    if (msg.type !== 'call') return
    const controller = new AbortController()
    active.set(msg.id, controller)
    let value = msg.value
    let remoteCallbacks
    if (Array.isArray(msg.callbacks) && msg.callbacks.length) {
      remoteCallbacks = Object.fromEntries(msg.callbacks.map(name => [name, payload => {
        const ctl = active.get(msg.id)
        if (!channel.connected) {
          const p = Promise.reject(Object.assign(Error('UnitFlow Node worker disconnected'), { code: 'WORKER_DISCONNECTED' }))
          p.catch(() => {})
          return p
        }
        if (!ctl) {
          const p = Promise.reject(Object.assign(Error('IPC_CALL_CLOSED'), { code: 'IPC_CALL_CLOSED' }))
          p.catch(() => {})
          return p
        }
        if (ctl.signal.aborted) {
          const p = Promise.reject(ctl.signal.reason ?? Object.assign(Error('IPC_CALL_ABORTED'), { code: 'ABORT_ERR' }))
          p.catch(() => {})
          return p
        }
        const eventId = randomUUID()
        const p = new Promise((resolve, reject) => {
          const onAbort = () => {
            if (!pendingEvents.delete(eventId)) return
            reject(ctl.signal.reason ?? Object.assign(Error('IPC_CALL_ABORTED'), { code: 'ABORT_ERR' }))
          }
          const cleanup = () => {
            ctl.signal.removeEventListener('abort', onAbort)
          }
          ctl.signal.addEventListener('abort', onAbort, { once: true })
          pendingEvents.set(eventId, { callId: msg.id, resolve, reject, cleanup })
          try {
            send({ id: msg.id, type: 'event', eventId, name, payload })
          } catch (error) {
            if (pendingEvents.delete(eventId)) {
              cleanup()
              reject(error)
            }
          }
        })
        p.catch(() => {})
        return p
      }]))
      if (value && typeof value === 'object' && value.data && typeof value.data === 'object') {
        value = { ...value, data: { ...value.data, callbacks: remoteCallbacks } }
      }
    }
    try { send({ id: msg.id, type: 'result', value: await handle(value, controller.signal, remoteCallbacks) }) }
    catch (e) { send({ id: msg.id, type: 'result', error: serializeError(e) }) }
    finally { active.delete(msg.id) }
  })
  const close = () => {
    const err = Object.assign(Error('UnitFlow Node worker disconnected'), { code: 'WORKER_DISCONNECTED' })
    for (const ctl of active.values()) ctl.abort(err)
    for (const [eventId, ev] of pendingEvents) {
      pendingEvents.delete(eventId)
      ev.cleanup()
      ev.reject(err)
    }
    for (const waiter of pending.values()) {
      waiter.failed = true
      waiter.failureError = err
      waiter.reject(err)
    }
    active.clear(); pending.clear(); pendingEvents.clear()
  }
  channel.on('disconnect', close)
  channel.on('error', close)
  return async (value, signal, callbacks) => {
    signal?.throwIfAborted()
    if (!channel.connected) throw new Error('UnitFlow Node worker unavailable')
    const id = randomUUID()
    const callbackNames = callbacks && typeof callbacks === 'object'
      ? Object.keys(callbacks).filter(k => typeof callbacks[k] === 'function')
      : []
    const cancel = () => {
      const waiter = pending.get(id)
      if (!waiter) return
      waiter.failed = true
      waiter.failureError = signal.reason
      pending.delete(id)
      waiter.reject(signal.reason)
      const reason = serializeReason(signal.reason)
      send(reason !== undefined ? { type: 'cancel', id, reason } : { type: 'cancel', id })
    }
    signal?.addEventListener('abort', cancel, { once: true })
    try {
      return await new Promise((resolve, reject) => {
        pending.set(id, {
          resolve,
          reject,
          callbacks: callbackNames.length ? callbacks : undefined,
          failed: false,
          failureError: undefined,
          pendingEvents: 0,
          eventQueue: Promise.resolve(),
        })
        send(callbackNames.length ? { id, type: 'call', value, callbacks: callbackNames } : { id, type: 'call', value })
      })
    } finally { pending.delete(id); signal?.removeEventListener('abort', cancel) }
  }
}
