// SPDX-License-Identifier: GPL-3.0-only
import { connect } from './ipc.mjs'
import { createRuntime } from './runtime.mjs'

const DEFAULT_DISPOSE_TIMEOUT_MS = 60_000

function resolveDisposeTimeoutMs(options) {
  const configured = options?.disconnectGraceMs ?? options?.config?.disconnectGraceMs ?? options?.config?.workerDisconnectTimeoutMs
  if (configured !== undefined && configured !== null) {
    const n = Number(configured)
    if (Number.isFinite(n) && n > 0) return n
  }
  const envRaw = process.env.UNITFLOW_WORKER_DISCONNECT_TIMEOUT_MS
  if (envRaw !== undefined && envRaw !== '') {
    const n = Number(envRaw)
    if (Number.isFinite(n) && n > 0) return n
  }
  return DEFAULT_DISPOSE_TIMEOUT_MS
}

let dispatch
let shuttingDown = false
let disposeTimeoutMs = resolveDisposeTimeoutMs()
const invoke = connect(process, (request, signal) => {
  if (request.op === 'init') {
    disposeTimeoutMs = resolveDisposeTimeoutMs(request.options)
    dispatch = createRuntime(request.input, request.options, (kind, data, bridgeSignal) => {
      if (data && typeof data === 'object' && data.callbacks) {
        const { callbacks, ...cleanData } = data
        return invoke({ kind, data: cleanData }, bridgeSignal, callbacks)
      }
      return invoke({ kind, data }, bridgeSignal)
    })
    return
  }
  return dispatch(request, signal)
})

async function shutdown(exitCode = 0) {
  if (shuttingDown) return
  shuttingDown = true
  let code = exitCode
  if (dispatch) {
    let timer
    try {
      await Promise.race([
        dispatch({ op: 'dispose' }),
        new Promise((_, reject) => {
          timer = setTimeout(() => reject(new Error('WORKER_DISPOSE_TIMEOUT')), disposeTimeoutMs)
        }),
      ])
    } catch {
      code = 1
    } finally {
      clearTimeout(timer)
    }
  }
  process.exit(code)
}

process.on('disconnect', () => { void shutdown(0) })
