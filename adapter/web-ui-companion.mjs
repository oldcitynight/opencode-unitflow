// SPDX-License-Identifier: GPL-3.0-only
// Opt-in HTTP/HTTPS Companion Web UI Backend for `opencode-unitflow` (pure CLI/TUI host).
// Disabled by default (ZERO ports opened unless explicitly started or enabled via
// `UNITFLOW_OPENCODE_WEB_UI=1` / `webUi: { enabled: true }`).
//
// Security contract (reusing `unitflow-ui/companion-server`):
//   - Secret-key verification (`POST /v1/auth/login`) -> `uf_ck` HttpOnly; SameSite=Strict (+ Secure on HTTPS) cookie
//   - Settings page & controller actions (`pause` / `resume`) strictly limited to direct 127.0.0.1 / ::1 loopback
//   - Non-loopback / reverse-proxied connections operate strictly as read-only viewers (`403 SETTINGS_LOOPBACK_ONLY`)

import fs from 'node:fs'
import { randomBytes } from 'node:crypto'
import { formatGraphView } from 'unitflow-core'

async function loadCompanionModule() {
  const loaders = [
    () => import('../vendor/unitflow-ui/server/companion-web-server.mjs'),
    () => import('../../unitflow-ui/server/companion-web-server.mjs'),
    () => import('unitflow-ui/companion-server'),
  ]
  let lastErr = null
  for (const load of loaders) {
    try {
      return await load()
    } catch (err) {
      lastErr = err
    }
  }
  throw Object.assign(
    new Error(`UNITFLOW_UI_COMPANION_UNAVAILABLE: bundle or check out "unitflow-ui" to enable the opt-in Web UI (${lastErr?.message || lastErr})`),
    { code: lastErr?.code || 'ERR_MODULE_NOT_FOUND', cause: lastErr },
  )
}

function flattenCoreConfig(cfg = {}) {
  const wl = cfg.workflowLimits ?? {}
  return {
    supervision: cfg.supervision !== false,
    maxRequestsPerTask: Number(cfg.maxRequestsPerTask ?? 32),
    timeoutMs: Number(cfg.timeoutMs ?? 300000),
    maxOutputTokens: Number(cfg.maxOutputTokens ?? 8192),
    'workflowLimits.maxUnits': Number(wl.maxUnits ?? 64),
    'workflowLimits.maxDepth': Number(wl.maxDepth ?? 3),
    'workflowLimits.preloadBytes': Number(wl.preloadBytes ?? 262144),
    'workflowLimits.dynamicMaterialBytes': Number(wl.dynamicMaterialBytes ?? 131072),
  }
}

function applyFlatPatchToCoreConfig(target, patch = {}) {
  if (!target.workflowLimits) target.workflowLimits = {}
  for (const [k, v] of Object.entries(patch)) {
    if (k.startsWith('workflowLimits.')) {
      target.workflowLimits[k.slice('workflowLimits.'.length)] = v
    } else {
      target[k] = v
    }
  }
}

export async function createOpenCodeWebUiCompanion({
  config = {},
  host = process.env.UNITFLOW_OPENCODE_WEB_HOST || '127.0.0.1',
  port = process.env.UNITFLOW_OPENCODE_WEB_PORT ? Number(process.env.UNITFLOW_OPENCODE_WEB_PORT) : 0,
  uiSecretKey = process.env.UNITFLOW_OPENCODE_WEB_SECRET || null,
  tlsOptions = null,
  trustedReverseProxy = process.env.UNITFLOW_OPENCODE_TRUSTED_PROXY === '1',
  defaultTheme = process.env.UNITFLOW_OPENCODE_WEB_THEME || 'opencode',
  allowedHosts = null,
  allowedOrigins = null,
  remoteAddressResolver = null,
  onConfigPatch = null,
} = {}) {
  const {
    CompanionEventRing,
    UnitFlowCompanionWebServer,
    projectUnitFlowCoreSnapshot,
    resolveCompanionWorkflowPhase,
  } = await loadCompanionModule()

  let effectiveTls = tlsOptions
  if (!effectiveTls && process.env.UNITFLOW_OPENCODE_TLS_CERT && process.env.UNITFLOW_OPENCODE_TLS_KEY) {
    effectiveTls = {
      cert: fs.readFileSync(process.env.UNITFLOW_OPENCODE_TLS_CERT),
      key: fs.readFileSync(process.env.UNITFLOW_OPENCODE_TLS_KEY),
      ...(process.env.UNITFLOW_OPENCODE_TLS_CA ? { ca: fs.readFileSync(process.env.UNITFLOW_OPENCODE_TLS_CA) } : {}),
    }
  }

  let generatedSecret = false
  let effectiveSecret = uiSecretKey
  if (!effectiveSecret) {
    effectiveSecret = randomBytes(24).toString('base64url')
    generatedSecret = true
  }

  let runtimeConfig = structuredClone(config)
  let configVersion = 1
  const workflows = new Map()
  const eventRing = new CompanionEventRing()

  const server = new UnitFlowCompanionWebServer({
    hostName: 'opencode-unitflow',
    defaultTheme,
    uiSecretKey: effectiveSecret,
    host,
    port,
    tlsOptions: effectiveTls,
    trustedReverseProxy,
    allowedHosts,
    allowedOrigins,
    remoteAddressResolver,
    eventRing,
    provider: {
      listWorkflows() {
        const list = []
        for (const [wfId, entry] of workflows.entries()) {
          let phase = 'ACTIVE'
          try {
            const resolved = resolveCompanionWorkflowPhase(entry.engine, entry.orchestrator, entry.sessionId)
            phase = resolved.phase || phase
          } catch {}
          list.push({
            workflowId: wfId,
            objective: entry.objective || wfId,
            phase,
            isolationMode: entry.isolationMode || 'opencode-confined',
          })
        }
        return list
      },
      getWorkflowSnapshot(wfId) {
        const entry = workflows.get(wfId)
        if (!entry) return null
        return projectUnitFlowCoreSnapshot({
          workflowId: wfId,
          objective: entry.objective,
          engine: entry.engine,
          orchestrator: entry.orchestrator,
          sessionId: entry.sessionId,
          formatGraphView,
          hostName: 'opencode-unitflow',
          isolationMode: entry.isolationMode || 'opencode-confined',
          recentEvents: eventRing.listRecent(30, { workflowId: wfId }).events,
        })
      },
      getSettings() {
        return {
          version: configVersion,
          values: flattenCoreConfig(runtimeConfig),
          commitScope: typeof onConfigPatch === 'function' ? 'host' : 'companion-defaults',
          immutableInvariants: {
            host: 'opencode-unitflow',
            loopbackOnlySettings: true,
            httpOnlyCookieSession: true,
            privacyGuardsActive: true,
          },
        }
      },
      async patchSettings(patch) {
        // P1-04: Validate & await authoritative host acceptance BEFORE mutating local state or version.
        const candidate = structuredClone(runtimeConfig)
        applyFlatPatchToCoreConfig(candidate, patch)
        if (typeof onConfigPatch === 'function') {
          let hostRes
          try {
            hostRes = await onConfigPatch(patch, structuredClone(candidate))
          } catch (err) {
            return {
              updated: false,
              errorCode: err?.code || 'HOST_CONFIG_REJECTED',
              reason: String(err?.message ?? err),
              version: configVersion,
              values: flattenCoreConfig(runtimeConfig),
            }
          }
          if (hostRes && hostRes.updated === false) {
            return {
              updated: false,
              errorCode: hostRes.errorCode || 'HOST_CONFIG_REJECTED',
              reason: hostRes.reason || null,
              version: configVersion,
              values: flattenCoreConfig(runtimeConfig),
            }
          }
        }
        runtimeConfig = candidate
        configVersion += 1
        return {
          updated: true,
          commitScope: typeof onConfigPatch === 'function' ? 'host' : 'companion-defaults',
          version: configVersion,
          values: flattenCoreConfig(runtimeConfig),
        }
      },
      async runAction(wfId, action) {
        const entry = workflows.get(wfId)
        if (!entry) return { ok: false, errorCode: 'WORKFLOW_NOT_FOUND' }
        if (!entry.orchestrator || !entry.sessionId) {
          return { ok: false, errorCode: 'ORCHESTRATOR_UNAVAILABLE' }
        }
        if (action === 'pause' || action === 'resume') {
          // P1-02: Propagate the orchestrator's actual returned status; never fabricate PAUSED/RESUMED.
          const op = action === 'pause' ? 'pause' : 'continue'
          const ctrlRes = await entry.orchestrator.control(entry.sessionId, op)
          let afterStatus = null
          try { afterStatus = entry.orchestrator.status?.(entry.sessionId) ?? null } catch {}
          const actualStatus = ctrlRes?.status ?? ctrlRes?.phase ?? afterStatus?.phase ?? 'UNKNOWN'
          const actualPhase = ctrlRes?.phase ?? afterStatus?.phase ?? null
          const actualReason = ctrlRes?.reason ?? afterStatus?.reason ?? null
          const confirmed = action === 'pause'
            ? actualStatus === 'PAUSED'
            : ['ACTIVE', 'EXECUTING', 'RUNNING', 'RESUMED', 'PREPLANNING', 'CONTINUED'].includes(actualStatus)
          const pendingTransition = action === 'pause' && ['PAUSE_REQUESTED', 'PAUSING'].includes(actualStatus)
          const eventType = confirmed
            ? (action === 'pause' ? 'workflow.paused' : 'workflow.resumed')
            : (pendingTransition ? 'workflow.pause_requested' : 'workflow.control_unresolved')
          eventRing.emit(eventType, {
            workflowId: wfId,
            payload: { host: 'opencode-unitflow', requestedAction: action, status: actualStatus, phase: actualPhase, reason: actualReason },
          })
          return {
            ok: confirmed || pendingTransition,
            confirmed,
            requestedAction: action,
            status: actualStatus,
            phase: actualPhase,
            reason: actualReason,
          }
        }
        return { ok: false, errorCode: 'UNKNOWN_UI_ACTION', action }
      },
    },
  })

  return {
    server,
    eventRing,
    getEffectiveConfig: () => structuredClone(runtimeConfig),
    registerWorkflow(entry) {
      if (!entry?.workflowId) throw new Error('workflowId is required')
      workflows.set(entry.workflowId, entry)
      eventRing.emit('workflow.started', {
        workflowId: entry.workflowId,
        payload: { objective: entry.objective || entry.workflowId, host: 'opencode-unitflow' },
      })
    },
    unregisterWorkflow(workflowId) {
      if (workflows.delete(workflowId)) {
        eventRing.emit('workflow.finalized', { workflowId, payload: { host: 'opencode-unitflow' } })
      }
    },
    emitEvent(type, { workflowId = null, payload = {} } = {}) {
      return eventRing.emit(type, { workflowId, payload })
    },
    async start() {
      const bound = await server.start()
      if (generatedSecret) {
        process.stderr.write(`[opencode-unitflow] Companion Web UI at ${bound.webUiUrl} (ephemeral secret: ${effectiveSecret})\n`)
      }
      return { ...bound, generatedSecret }
    },
    async stop() {
      await server.stop()
      workflows.clear()
    },
  }
}
