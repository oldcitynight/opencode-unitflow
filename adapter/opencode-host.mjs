// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import { pathContains, resolveExistingAncestor } from '../platform/fs.mjs'
import { bindHost, HOST_PROTOCOL } from 'unitflow-core/protocol'
import { createOpencodeStorageAdapter } from './storage-adapter.mjs'
import { createWorkspace } from './workspace.mjs'
import { attachSweWorkspaceAuditSnapshot } from './swe-unitflow.mjs'
import { createLlm } from './llm-adapter.mjs'
import { createTools } from './tools-adapter.mjs'
import { createSessionPorts } from './session-adapter.mjs'

function isRetryableCloseError(error) {
  if (!error || typeof error !== 'object') return false
  if (
    error.code === 'FLOW_TRANSACTION_LIFECYCLE_FORBIDDEN'
    || error.code === 'WORKFLOW_STORAGE_TRANSACTION_ACTIVE'
  ) {
    return true
  }
  if (Array.isArray(error.errors)) {
    return error.errors.some(isRetryableCloseError)
  }
  return false
}

export function createOpencodeHost(config, services = {}) {
  config = { ...config, projectRoot: fs.realpathSync(config.projectRoot),
    storageRoot: resolveExistingAncestor(config.storageRoot ?? config.projectRoot), directory: resolveExistingAncestor(config.directory) }
  const sessionId = services.sessionId ?? 'controller'
  services = { sessionId, authority: () => ({ sessionId, planMode: false }), ...services }
  const platform = config.platform ?? process.platform
  const readOnly = Boolean(config.readOnly)
  if (pathContains(config.directory, config.projectRoot, platform) ||
      (config.storageRoot !== config.projectRoot && pathContains(config.storageRoot, config.projectRoot, platform))) throw new Error('PRIVATE_STORE_CONTAINS_WORKSPACE')
  if (!readOnly) {
    fs.mkdirSync(config.storageRoot, { recursive: true, mode: 0o700 })
  }
  const workspace = createWorkspace(config)
  if (services.sweUnitFlow === true) {
    attachSweWorkspaceAuditSnapshot(workspace, config)
  }
  const tools = createTools(config, workspace, services)
  const llm = createLlm(config, services)
  const storage = createOpencodeStorageAdapter(config, { workspace, readOnly, ...(services.template && { storage: null }) })
  const close = storage.close.bind(storage)
  let ports = null
  try {
    ports = createSessionPorts({ ...config, readOnly }, services)
    let hostClosePromise = null
    let portsClosed = false
    storage.close = () => {
      if (hostClosePromise) return hostClosePromise
      let rejected = false
      let promise
      promise = (async () => {
        const errors = []
        try {
          try {
            await close()
          } catch (error) {
            errors.push(error)
          }
          const hasPendingStorageResources = (
            typeof storage._hasUnclosedResources === 'function'
            && storage._hasUnclosedResources()
          ) || errors.some(isRetryableCloseError)
          if (!portsClosed && !hasPendingStorageResources) {
            try {
              const portClose = ports.close()
              if (portClose && typeof portClose.then === 'function') await portClose
              portsClosed = true
            } catch (error) {
              errors.push(error)
            }
          }
          if (errors.length === 1) throw errors[0]
          if (errors.length > 1) {
            throw new AggregateError(errors, errors.map(error => error?.message ?? String(error)).join('; '))
          }
        } catch (error) {
          // OC R8 #8: Never permanently cache a rejected close promise! Clear
          // `hostClosePromise` on rejection so retries invoke close() cleanly
          // (e.g. after journal.tx() finishes), while sharing in-flight & resolved promises.
          rejected = true
          if (hostClosePromise === promise) hostClosePromise = null
          throw error
        }
      })()
      if (!rejected) hostClosePromise = promise
      return promise
    }
    return bindHost({ id: 'opencode-unitflow', protocol: HOST_PROTOCOL, platform: process.platform,
      storage, workspace, tools, llm,
      session: ports.session, env: ports.env, ui: ports.ui,
      ...(services.assurance ? { assurance: services.assurance } : {}),
      capabilities: { durableLease: true, backupAtBoundary: Boolean(storage._storage), processIsolation: 'partial',
        nativeCompaction: false, visualEvidence: false, nativePreplanner: false, childSessionRecovery: false } })
  } catch (error) {
    try {
      const portClose = ports?.close?.()
      if (portClose && typeof portClose.then === 'function') void portClose.catch(() => {})
    } catch {}
    try {
      if (storage._storage && typeof storage._storage.close === 'function') storage._storage.close()
      else void Promise.resolve(close()).catch(() => {})
    } catch {}
    throw error
  }
}
