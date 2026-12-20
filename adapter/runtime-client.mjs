// SPDX-License-Identifier: GPL-3.0-only
import { spawn, spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { connect } from './ipc.mjs'

const DEFAULT_NODE_PROBE_TIMEOUT_MS = 20000
const DEFAULT_NODE_PROBE_ATTEMPTS = 2

export function probeNodeBinary(candidates, { timeoutMs = DEFAULT_NODE_PROBE_TIMEOUT_MS, attempts = DEFAULT_NODE_PROBE_ATTEMPTS } = {}) {
  const list = (Array.isArray(candidates) ? candidates : [candidates]).filter(c => typeof c === 'string' && c.length > 0)
  const notes = []
  for (const bin of list) {
    for (let attempt = 1; attempt <= attempts; attempt++) {
      const probe = spawnSync(bin, ['-v'], { encoding: 'utf8', timeout: timeoutMs, windowsHide: true })
      const ver = (probe.stdout || '').trim()
      if (probe.status === 0 && /^v(?:2[2-9]|[3-9]\d)\./.test(ver)) {
        return { bin, version: ver, attempts: attempt }
      }
      notes.push(`${bin}#${attempt}:status=${probe.status},err=${probe.error?.code || ''}`)
      if (probe.error?.code !== 'ETIMEDOUT') break
    }
  }
  return { bin: null, version: null, notes }
}

export async function runtimeClient(input, options, bridge) {
  if (!process.versions.bun && !options.nodeWorker) {
    const { createRuntime } = await import('./runtime.mjs')
    return createRuntime(input, options, bridge)
  }
  let nodeBin = options.nodePath ?? 'node'
  if (Array.isArray(options.nodeCandidates) && options.nodeCandidates.length) {
    const probed = probeNodeBinary([options.nodePath, ...options.nodeCandidates], {
      timeoutMs: options.nodeProbeTimeoutMs ?? DEFAULT_NODE_PROBE_TIMEOUT_MS,
      attempts: options.nodeProbeAttempts ?? DEFAULT_NODE_PROBE_ATTEMPTS,
    })
    if (!probed.bin) {
      throw Object.assign(new Error(`NODE_BINARY_PROBE_FAILED (${probed.notes.join('; ')})`), {
        code: 'NODE_BINARY_PROBE_FAILED',
      })
    }
    nodeBin = probed.bin
  }
  const child = spawn(nodeBin, [fileURLToPath(new URL('./worker.mjs', import.meta.url))],
    { stdio: ['ignore', 'ignore', 'inherit', 'ipc'], windowsHide: true })
  const invoke = connect(child, ({ kind, data }, signal) => bridge(kind, data, signal))
  try { await invoke({ op: 'init', options: { config: options.config, rawDirect: options.rawDirect, exactMeter: options.exactMeter, sweUnitFlow: Boolean(options.sweUnitFlow) }, input: {
    directory: input.directory, worktree: input.worktree, project: { id: input.project?.id } } }) }
  catch (e) { child.kill(); throw e }
  return async (msg, signal) => {
    try { return await invoke(msg, signal) }
    finally { if (msg.op === 'dispose' && child.connected) child.disconnect() }
  }
}
