// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import lines from './lines.json' with { type: 'json' }
import manifest from '../package.json' with { type: 'json' }

export function peerPackageForLine(line) {
  return line?.peerPackage ?? (line?.pluginApi === 'v2' || line?.era === 0 ? '@opencode/plugin' : '@opencode-ai/plugin')
}

export function isV2Compatibility(compat) {
  return Boolean(compat && (compat.pluginApi === 'v2' || compat.era === 0))
}

export function compatibility(version) {
  const match = /^([12]\.\d+)\.(0|[1-9]\d*)(?:-([\da-zA-Z-]+(?:\.[\da-zA-Z-]+)*))?(?:\+[\da-zA-Z-]+(?:\.[\da-zA-Z-]+)*)?$/.exec(version)
  const line = lines.find(row => row.minor === match?.[1])
  const patch = Number(match?.[2])
  if (!line || !Number.isSafeInteger(patch) || match[3]?.split('.').some(part => /^0\d+$/.test(part)) ||
      (patch <= line.patches.at(-1) && !line.patches.includes(patch)) ||
      (manifest.opencodeSlot !== undefined && manifest.opencodeSlot !== line.slot)) {
    throw new Error('Unsupported OpenCode version: ' + version)
  }
  const features = Object.fromEntries(Object.entries(line.features).map(([name, transitions]) =>
    [name, transitions.filter(first => patch >= first).length % 2 === 1]))
  return { ...line, version, features }
}

export async function detectCompatibility(input, options = {}) {
  let version = options?.version
  if (!version && input?.client?.global?.health) {
    try { version = (await input.client.global.health()).data?.version } catch {}
  }
  if (!version) {
    try {
      const file = import.meta.resolve('@opencode/plugin/package.json')
      version = JSON.parse(fs.readFileSync(new URL(file), 'utf8')).version
    } catch {}
  }
  if (!version) {
    try {
      const file = import.meta.resolve('@opencode-ai/plugin/tool')
      version = JSON.parse(fs.readFileSync(new URL('../package.json', file), 'utf8')).version
    } catch {}
  }
  // Without an observed version, expose only the minimum known surface for the active slot.
  const base = compatibility(version ?? lines[manifest.opencodeSlot ?? 9].minimum)
  if (manifest.opencodeSlot === undefined && options?.compatOverrides && typeof options.compatOverrides === 'object') {
    return {
      ...base,
      ...options.compatOverrides,
      features: { ...base.features, ...(options.compatOverrides.features ?? {}) },
    }
  }
  return base
}

export function normalizeHooks(hooks, { features }) {
  const optional = { dispose: 'dispose', 'command.execute.before': 'command', 'shell.env': 'shell',
    'chat.headers': 'headers', 'tool.definition': 'toolDefinition', provider: 'provider',
    'experimental.provider.small_model': 'smallModel' }
  return Object.fromEntries(Object.entries(hooks).filter(([key, fn]) => fn && (!optional[key] || features[optional[key]])))
}

export function shellContext(input, compat) {
  return compat.features.shellIds ? input : { cwd: input.cwd }
}

export function modelObservation(input, output, compat) {
  const { model, provider } = input
  const options = provider?.options ?? {}
  return { provider: model.providerID ?? provider?.info?.id, model: model.api?.id ?? model.id,
    baseURL: options.baseURL ?? model.api?.url, npm: model.api?.npm, contextWindow: model.limit?.context,
    maxOutputTokens: (compat.features.maxOutputTokens ? output.maxOutputTokens : undefined) ?? model.limit?.output,
    apiKey: options.apiKey, env: provider?.info?.env, headers: { ...model.headers, ...options.headers } }
}

export function moduleFor(server, setup = undefined) {
  return { id: 'opencode-unitflow', server, ...(typeof setup === 'function' ? { setup } : {}) }
}

export function v2ModuleFor(setup, server = undefined) {
  return { id: 'opencode-unitflow', setup, ...(typeof server === 'function' ? { server } : {}) }
}
