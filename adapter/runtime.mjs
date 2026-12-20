// SPDX-License-Identifier: GPL-3.0-only
import { AsyncLocalStorage } from 'node:async_hooks'
import { createHash, randomUUID } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  UnitFlowEngine,
  UnitFlowOrchestrator,
  createControlToolSpecs,
  digest,
  CandidateSnapshotStore,
  FalsificationLedger,
  AdaptiveFissionController,
  TaskBudgetEscalationGuard,
  PrecomputeSummaryCache,
} from 'unitflow-core'
import { resolveExistingAncestor } from '../platform/fs.mjs'
import { createOpencodeHost } from './opencode-host.mjs'
import { registerSweUnitFlowTools } from './swe-unitflow.mjs'
import { discoverTemplateActivationCommand, resolveCommandMessageIdFromContext } from './session-adapter.mjs'

const OPENCODE_COMPACTION_PROMPT = fs.readFileSync(
  fileURLToPath(new URL('../policies/opencode-compaction-prompt.txt', import.meta.url)),
  'utf8',
).trim()

const answerCommand = /^(?:\/task-graph\s+)?answer ([a-f0-9]{12}) ([1-9]\d*)$/
const disposedError = () => Object.assign(new Error('OPENCODE_RUNTIME_DISPOSED'), { code: 'OPENCODE_RUNTIME_DISPOSED' })
const questionFingerprint = question => createHash('sha256').update(JSON.stringify(question)).digest('hex').slice(0, 12)
function formatQuestionInstruction(question, fingerprint) {
  const choices = question.options.map((o, i) => (i + 1) + '. ' + (o.label ?? o.mode ?? o)).join('\n')
  return question.question + '\n' + choices + '\nReply with /task-graph answer ' + fingerprint + ' <number>.'
}

function normalizeUserMessageBody(msg) {
  if (!msg) return null
  const blocks = []
  if (Array.isArray(msg.content)) blocks.push(...msg.content)
  else if (Array.isArray(msg.raw?.content)) blocks.push(...msg.raw.content)
  else if (typeof msg.text === 'string' && msg.text) blocks.push({ type: 'text', text: msg.text })
  else if (typeof msg.content === 'string' && msg.content) blocks.push({ type: 'text', text: msg.content })
  if (Array.isArray(msg.attachments) && msg.attachments.length && !blocks.some(block => block && typeof block === 'object' && block.type !== 'text')) {
    blocks.push(...msg.attachments)
  }
  return blocks.length ? JSON.stringify(blocks) : null
}

function sanitizeRequestDescriptor(request) {
  if (!request || typeof request !== 'object') return undefined
  const slim = {}
  for (const [key, value] of Object.entries(request)) {
    if (key === 'payload' || value === undefined || typeof value === 'function' || typeof value === 'symbol') continue
    try { slim[key] = JSON.parse(JSON.stringify(value)) } catch {}
  }
  return slim
}

export function createRuntime(input, options, bridge) {
  const projectRoot = fs.realpathSync(input.directory || input.worktree)
  const data = process.env.XDG_DATA_HOME || process.env.LOCALAPPDATA || (process.platform === 'darwin'
    ? path.join(os.homedir(), 'Library', 'Application Support') : path.join(os.homedir(), '.local', 'share'))
  const storageRoot = resolveExistingAncestor(options.config?.storageRoot ?? path.join(data, 'opencode', 'unitflow'))
  const invocations = new AsyncLocalStorage()
  const sessions = new Map()
  const closingSessions = new Set()
  const failedClosers = new Set()
  const activeControllers = new Set()
  let disposing = false, disposed = false, disposePromise = null
  const assertNotDisposed = () => { if (disposing || disposed) throw disposedError() }
  function trackClose(promise, retryCloser = null) {
    let tracked
    tracked = Promise.resolve(promise).then(
      value => {
        closingSessions.delete(tracked)
        if (retryCloser) failedClosers.delete(retryCloser)
        return value
      },
      error => {
        closingSessions.delete(tracked)
        if (retryCloser) failedClosers.add(retryCloser)
        throw error
      },
    )
    closingSessions.add(tracked)
    return tracked
  }
  const project = digest([projectRoot, input.project?.id ?? null])
  const directoryFor = sid => path.join(storageRoot, project, digest(sid))
  function reverse(kind, data, signal) {
    const invocation = invocations.getStore()
    const signals = [signal, invocation?.signal].filter(Boolean)
    const effective = signals.length > 1 ? AbortSignal.any(signals) : signals[0]
    return bridge(kind, { ...data, invocation: invocation?.id }, effective)
  }
  function open(sid, state = {}, freezeRoute = false, template = false) {
    assertNotDisposed()
    if (!sid || typeof sid !== 'string') throw new Error('OPENCODE_SESSION_REQUIRED')
    let entry = !template && sessions.get(sid)
    if (entry) { Object.assign(entry.state, state); return entry }
    const directory = resolveExistingAncestor(directoryFor(sid))
    const rawCompaction = options.config?.direct?.compaction
    const compaction = rawCompaction?.strategy === 'dsh-native' && !rawCompaction.instruction
      ? { ...rawCompaction, instruction: OPENCODE_COMPACTION_PROMPT }
      : rawCompaction
    const config = { model: state.route?.model ?? 'default', provider: state.route?.provider ?? 'default',
      allowedTools: ['read', 'edit', 'write', 'bash'], maxRequestsPerTask: 32, timeoutMs: 300000,
      maxOutputTokens: Math.min(state.route?.maxOutputTokens || 8192, 8192), supervision: true,
      revision: { policy: { objective: 'Complete the task requested in this OpenCode session.',
        requirements: [{ id: 'user_task', text: 'Satisfy the recorded user request and verify its deliverables.' }] } },
      ...options.config,
      direct: {
        durable: true,
        runtime: { modules: ['filesystem', 'shell', 'state'] },
        ...options.config?.direct,
        ...(compaction ? { compaction } : {}),
      },
      storageRoot, projectRoot, directory }
    let pinned
    function observation() {
      if (!pinned) return state.route
      const live = state.route
      if (live && (live.provider !== pinned.provider || live.baseURL !== pinned.baseURL)) {
        throw new Error('OPENCODE_PROVIDER_ROUTE_CHANGED')
      }
      return { ...live, ...pinned }
    }
    let host, orchestrator
    function taskContractDigest() {
      const messages = host.session.userMessages(sid)
      const bodies = messages.map(normalizeUserMessageBody).filter(Boolean)
      const contractChecksum = orchestrator ? orchestrator.contractChecksum(sid) : digest([...new Set(bodies)])
      return digest({ contractChecksum, bodies })
    }
    host = createOpencodeHost(config, { sessionId: sid, observation, template, sweUnitFlow: Boolean(options.sweUnitFlow),
      ...(options.assurance ? { assurance: options.assurance } : {}),
      authority: () => ({ sessionId: sid, projectRoot, parentID: state.parentID ?? null, planMode: state.agent === 'plan',
        permissions: state.permissions ?? null }),
      history: () => state.history ?? [],
      commandContext: () => state.commandContext ?? null,
      directClient: options.rawDirect && {
        capabilities: { rawReasoning: true, exactUsage: true },
        complete: (payload, { route, role, purpose, request, signal, onDelta, onProgress, onTransportEvent } = {}) => {
          const callbacks = {}
          if (typeof onDelta === 'function') callbacks.onDelta = onDelta
          if (typeof onProgress === 'function') callbacks.onProgress = onProgress
          if (typeof onTransportEvent === 'function') callbacks.onTransportEvent = onTransportEvent
          const hasCallbacks = Object.keys(callbacks).length > 0
          const sanitizedRequest = sanitizeRequestDescriptor(request)
          return reverse('rawComplete', {
            sid,
            payload,
            options: { route, role, purpose, ...(sanitizedRequest !== undefined ? { request: sanitizedRequest } : {}) },
            ...(hasCallbacks ? { callbacks } : {}),
          }, signal)
        },
        metering: options.exactMeter && { measureInput: (payload, { signal } = {}) => reverse('measureInput', { sid, payload }, signal) },
      },
      authorize: (_, name, args, signal) => reverse('permission', { sid, name, args }, signal),
      askUser: async (_, question, signal) => {
        const validQuestion = Boolean(question && typeof question === 'object' && Array.isArray(question.options))
        const contractDigest = validQuestion && !template ? taskContractDigest() : null
        const fingerprint = validQuestion
          ? (question.id === 'dynamic-context-plan-approval' && contractDigest
            ? questionFingerprint({ question, contractDigest })
            : questionFingerprint(question))
          : null
        const promptId = validQuestion && !template ? randomUUID() : null
        let sinceSeq
        let instruction
        let publishedPending = false
        let publishedPromptId = null
        if (validQuestion && !template) {
          const consumed = await host.session.consumeQuestionAnswer(sid, { fingerprint, contractDigest })
          if (consumed.status === 'consumed') return consumed.answer
          sinceSeq = consumed.lastSeq
          instruction = formatQuestionInstruction(question, fingerprint)
          // Commit the durable pending question BEFORE invoking the UI prompt so
          // an answer submitted while the toast/prompt is open is immediately accepted.
          let published = await host.session.publishPendingQuestion(sid, {
            fingerprint,
            contractDigest,
            question,
            instruction,
            sinceSeq,
            promptId,
          })
          if (published?.status === 'already_answered') {
            const retry = await host.session.consumeQuestionAnswer(sid, { fingerprint, contractDigest })
            if (retry.status === 'consumed') return retry.answer
            sinceSeq = retry.lastSeq
            published = await host.session.publishPendingQuestion(sid, {
              fingerprint,
              contractDigest,
              question,
              instruction,
              sinceSeq,
              promptId,
            })
          }
          if (published?.status === 'stale') return null
          publishedPending = published?.status === 'published' || published?.status === 'already_pending'
          publishedPromptId = published?.status === 'published' ? promptId : null
        }
        const reply = await reverse('question', {
          sid,
          question,
          ...(fingerprint ? { fingerprint } : {}),
          ...(instruction ? { instruction } : {}),
        }, signal)
        if (validQuestion && !template && reply && typeof reply === 'object' && reply.__unitflowPendingQuestion === true) {
          const replyFingerprint = reply.fingerprint ?? fingerprint
          const replyInstruction = reply.instruction ?? instruction
          if (!publishedPending || replyFingerprint !== fingerprint) {
            await host.session.publishPendingQuestion(sid, {
              fingerprint: replyFingerprint,
              contractDigest,
              question,
              instruction: replyInstruction,
              sinceSeq,
              promptId,
            })
          }
          return null
        }
        if (validQuestion && !template && publishedPromptId && reply !== null && reply !== undefined) {
          try {
            host.session.appendRecord(sid, 'question', {
              status: 'cleared',
              fingerprint,
              promptId: publishedPromptId,
            })
          } catch {}
        }
        return reply
      },
      publish: (_, text, meta, signal) => reverse('publish', { sid, text }, signal ?? meta?.signal),
    })
    const unitWorkflowVersion = config.supervision ? 2 : undefined
    let engine
    try {
      if (!template && !config.direct.endpoint && !config.direct.baseUrl) {
        // Freeze the public route separately from live credentials. Across a
        // reload even the first status read can reconstruct the original model.
        const blobs = host.storage.blobs, key = 'opencode-route.json'
        if (freezeRoute && !blobs.exists(key) && state.route?.model && state.route?.provider && state.route.baseURL) {
          const { model, provider, baseURL, npm, contextWindow, maxOutputTokens } = state.route
          const url = new URL(baseURL)
          if (url.username || url.password || url.search || url.hash) throw new Error('DIRECT_ENDPOINT_INVALID')
          try { blobs.writeJson(key, { model, provider, baseURL, npm, contextWindow, maxOutputTokens }, { exclusive: true }) }
          catch (e) { if (e.code !== 'EEXIST') throw e }
        }
        if (blobs.exists(key)) {
          pinned = blobs.readJson(key)
          config.model = options.config?.model ?? pinned.model
          config.provider = options.config?.provider ?? pinned.provider
          config.maxOutputTokens = options.config?.maxOutputTokens ?? Math.min(pinned.maxOutputTokens || 8192, 8192)
        }
      }
      engine = new UnitFlowEngine({ host, config, template, unitWorkflowVersion })
      if (options.sweUnitFlow === true && !template) {
        registerSweUnitFlowTools(engine, { workspace: host.workspace, config })
      }
      if (config.v3Dynamics && !template) {
        engine.v3Telemetry = {
          enabled: true,
          assurancePackId: engine.assuranceKernel?.pack?.id ?? null,
          profile: config.v3Dynamics.visibilityProfile ?? 'legacy',
          reworkStrategy: config.v3Dynamics.reworkStrategy ?? 'in-place',
          autoCompileReport: Boolean(config.v3Dynamics.autoCompileReport),
          exclusiveSemanticClaim: Boolean(config.v3Dynamics.exclusiveSemanticClaim),
          parallelReadTools: Boolean(config.v3Dynamics.parallelReadTools),
          enablePreAuditPartition: Boolean(config.v3Dynamics.enablePreAuditPartition),
          candidatesAdmitted: 0,
          fissionCrossBoundaryDetections: 0,
          o7Evaluations: 0,
          reworkDecisions: [],
        }
        engine.v3PrecomputeCache = new PrecomputeSummaryCache()
        if (config.v3Dynamics.candidateSnapshots || config.v3Dynamics.reworkStrategy === 'clean-slate-select') {
          const storeBlobKey = 'v3-candidate-store.json'
          const blobs = host.storage?.blobs
          engine.v3CandidateStore = new CandidateSnapshotStore({
            onPersist: blobs?.writeJson
              ? serialized => { blobs.writeJson(storeBlobKey, serialized) }
              : null,
          })
          let hydrated = false
          const storeExisted = Boolean(blobs?.exists?.(storeBlobKey))
          if (storeExisted) {
            try {
              hydrated = engine.v3CandidateStore.hydrateState(blobs.readJson(storeBlobKey))
            } catch {
              hydrated = false
              engine.v3CandidateStore.storeCorrupted = true
            }
            if (!hydrated) {
              // Astra Stage-0 Pass-8 P7-NEW-P0-06: NEVER swallow persisted store corruption by
              // recapturing a fresh baseline over an unreadable or malformed candidate store!
              engine.v3CandidateStore.storeCorrupted = true
              engine.v3Telemetry.baselineCaptured = false
            }
          }
          if (hydrated && engine.v3CandidateStore.baseline?.ok && !engine.v3CandidateStore.storeCorrupted) {
            engine.v3Telemetry.baselineCaptured = true
          } else if (!storeExisted && !engine.v3CandidateStore.storeCorrupted && host.workspace?.incrementalSnapshotter) {
            const baseSnap = engine.v3CandidateStore.captureBaseline(host.workspace.incrementalSnapshotter, { sessionId: sid })
            engine.v3Telemetry.baselineCaptured = Boolean(baseSnap?.ok)
          }
        }
        if (config.v3Dynamics.falsificationLedger) {
          engine.v3FalsificationLedger = new FalsificationLedger({ snapshotGeneration: 0 })
        }
        if (config.v3Dynamics.adaptiveFission || (config.v3Dynamics.maxWorkflowSplits ?? 0) > 0) {
          engine.v3FissionController = new AdaptiveFissionController({
            maxWorkflowSplits: config.v3Dynamics.maxWorkflowSplits ?? 2,
          })
        }
        if (config.v3Dynamics.taskBudgetUsd) {
          engine.v3BudgetGuard = new TaskBudgetEscalationGuard({
            taskBudgetUsd: config.v3Dynamics.taskBudgetUsd,
            finalRevalidationReserveUsd: config.v3Dynamics.finalRevalidationReserveUsd ?? 0.05,
          })
        }
      }
    }
    catch (e) { void trackClose(host.storage.close(), () => host.storage.close()).catch(() => {}); throw e }
    engine.controller = sid
    // OC R13 #6: Wire Core `interaction` onto both `engine` and `orchestrator`
    // so Core's `preparePlanningHistory()`, `runRootEntry()`, `runPreplanning()`,
    // and `contractChecksum()` receive `evidence: { commandId }` for the active
    // command and slice pre-activation discussion strictly BEFORE the command!
    const resolveSessionId = target => (typeof target === 'string' ? target : (target?.session?.id ?? target?.id ?? null))
    const sessionDbPath = path.join(config.directory, 'opencode-session.sqlite')
    const resolveCommandId = target => {
      const targetSid = resolveSessionId(target)
      if (!targetSid || targetSid !== sid) return undefined
      if (typeof state.command?.id === 'string' && state.command.id) return state.command.id
      if (template || !fs.existsSync(sessionDbPath)) return undefined
      const lifecycleCmdId = orchestrator?.record?.(targetSid)?.commandId
      if (typeof lifecycleCmdId === 'string' && lifecycleCmdId) return lifecycleCmdId
      const cmdRow = host.session.listRecords(targetSid, 'command')
        .findLast(row => typeof row?.data?.id === 'string' && row.data.id.length > 0)
      return cmdRow?.data?.id
    }
    const interaction = {
      mode: target => (resolveSessionId(target) === sid ? 'full' : undefined),
      record: target => {
        const targetSid = resolveSessionId(target)
        if (!targetSid || targetSid !== sid) return undefined
        const commandId = resolveCommandId(targetSid)
        return {
          sessionId: targetSid,
          mode: 'full',
          ...(unitWorkflowVersion !== undefined ? { unitWorkflowVersion } : {}),
          ...(commandId ? { evidence: { commandId } } : {}),
        }
      },
    }
    engine.interaction = interaction
    orchestrator = new UnitFlowOrchestrator({ engine, interaction })
    interaction.orchestrator = orchestrator
    const specs = createControlToolSpecs(engine, orchestrator)
    entry = { state, engine, orchestrator, specs, taskContractDigest, preview: !freezeRoute && !pinned }
    if (!template) sessions.set(sid, entry)
    return entry
  }
  async function dispatch({ op, sid, state, name, args }, signal) {
    if (op === 'dispose') {
      if (disposed) return undefined
      if (disposePromise) return disposePromise
      disposing = true
      const err = disposedError()
      for (const ctl of activeControllers) ctl.abort(err)
      let rejected = false
      let currentPromise
      currentPromise = (async () => {
        const errors = []
        const awaited = new Set()
        // OC R14 #6: Snapshot previously failed closers once per dispose attempt
        // so retries re-invoke `host.storage.close()` cleanly without looping forever
        // inside a single dispose() call.
        const retriesToRun = [...failedClosers]
        failedClosers.clear()
        while (sessions.size || retriesToRun.length || [...closingSessions].some(p => !awaited.has(p))) {
          const batch = []
          if (sessions.size) {
            const entries = [...sessions.entries()]
            sessions.clear()
            for (const [key, item] of entries) {
              const retryCloser = () => item.engine.host.storage.close()
              const p = trackClose((async () => {
                item.orchestrator.cancel(key)
                await item.engine.close()
              })(), retryCloser)
              awaited.add(p)
              batch.push(p)
            }
          }
          if (retriesToRun.length) {
            const retries = retriesToRun.splice(0, retriesToRun.length)
            for (const retryCloser of retries) {
              const p = trackClose(Promise.resolve().then(retryCloser), retryCloser)
              awaited.add(p)
              batch.push(p)
            }
          }
          for (const p of closingSessions) {
            if (!awaited.has(p)) {
              awaited.add(p)
              batch.push(p)
            }
          }
          if (!batch.length) break
          const results = await Promise.allSettled(batch)
          for (const res of results) {
            if (res.status === 'rejected') errors.push(res.reason)
          }
        }
        if (errors.length > 0) {
          rejected = true
          if (disposePromise === currentPromise) disposePromise = null
          if (errors.length === 1) throw errors[0]
          throw new AggregateError(errors, 'OPENCODE_RUNTIME_DISPOSE_FAILED')
        }
        disposed = true
      })()
      if (!rejected) disposePromise = currentPromise
      return currentPromise
    }
    if (op === 'remove') {
      if (disposing || disposed) return
      const item = sessions.get(sid)
      if (item) {
        sessions.delete(sid)
        try { item.engine.host.session.appendRecord(sid, 'question', { status: 'cleared' }) } catch {}
        item.orchestrator.cancel(sid)
        await trackClose(item.engine.close(), () => item.engine.host.storage.close())
      } else if (sid && fs.existsSync(directoryFor(sid))) {
        const reopened = open(sid)
        sessions.delete(sid)
        try { reopened.engine.host.session.appendRecord(sid, 'question', { status: 'cleared' }) } catch {}
        await trackClose(reopened.engine.close(), () => reopened.engine.host.storage.close())
      }
      return
    }
    if (disposing || disposed) {
      if (op === 'execute' || op === 'describe') throw disposedError()
      if (op === 'managed' || op === 'answer') return false
      return null
    }
    if (op === 'describe') {
      const { specs, engine } = open('tool-definitions', {}, false, true)
      try { return specs.map(({ name, parameters, description }) => ({ name, parameters, description })) }
      finally { await trackClose(engine.close(), () => engine.host.storage.close()) }
    }
    if (op === 'managed') {
      if (!sid || !fs.existsSync(directoryFor(sid))) return false
      const { orchestrator, engine } = open(sid)
      const record = orchestrator.record(sid)
      if (record?.phase === 'COMPLETE') return false
      return Boolean(record?.afterPlanning || engine.graphPresence().state !== 'NEVER_CREATED')
    }
    if (op === 'answer') {
      if (!sid) return false
      const match = answerCommand.exec(String(args ?? '').trim())
      if (!match) return false
      if (!sessions.has(sid) && !fs.existsSync(directoryFor(sid))) return false
      const entry = open(sid, state)
      const expectedContractDigest = Array.isArray(entry.state.history) ? entry.taskContractDigest() : undefined
      return await entry.engine.host.session.answerQuestion(sid, {
        fingerprint: match[1],
        optionIndex: Number(match[2]),
        expectedContractDigest,
      })
    }
    const persisted = Boolean(sid && fs.existsSync(directoryFor(sid)))
    if (op !== 'execute' && !sessions.has(sid)) {
      if (!persisted || !['observe', 'message', 'before', 'after', 'status'].includes(op)) return null
    }
    const freezeRoute = op === 'execute' && name !== 'dynamic_context_status' &&
      !(name === 'dynamic_context_workflow' && args?.action === 'status')
    const prior = sessions.get(sid)
    if (freezeRoute && prior?.preview) {
      // The status engine used the then-current model and limits. Construct
      // the adopted engine from the latest observation before its first write.
      sessions.delete(sid)
      await trackClose(prior.engine.close(), () => prior.engine.host.storage.close())
    }
    assertNotDisposed()
    signal?.throwIfAborted()
    const entry = open(sid, state, freezeRoute)
    const { engine, orchestrator, specs } = entry
    const currentState = entry.state
    // OC R13 #8 + OC R14 #1 + OC R14 #4:
    // - Persist command records WITH `messageId` when known.
    // - NEVER return early before inspecting SQLite when in-memory commands are empty:
    //   reopen/restart may have durable SQLite `command` rows with `messageId == null`
    //   that must be resolved from SDK history / `toolContext` and backfilled in-place!
    // - On template-only OpenCode versions (`!compat.features.command`, 1.1.1..1.1.25),
    //   discover and persist the expanded `/task-graph` template activation message even
    //   if `command.execute.before` (and/or `chat.message`) never ran!
    const syncCommandRecords = ({ createMissing = false } = {}) => {
      const hasCommand = Boolean(currentState?.command && typeof currentState.command.id === 'string' && currentState.command.id)
      const commandsList = Array.isArray(currentState?.commands) ? currentState.commands : []
      const commandContext = currentState?.commandContext && typeof currentState.commandContext === 'object'
        ? currentState.commandContext
        : null
      const templateCommandMode = currentState?.templateCommandMode === true
      const sessionDbPath = path.join(engine.config.directory, 'opencode-session.sqlite')
      const dbExists = fs.existsSync(sessionDbPath)
      if (!dbExists && !createMissing) return
      const hasTemplateCandidate = templateCommandMode
        && Array.isArray(commandContext?.entries)
        && commandContext.entries.some(e => e?.role === 'user' && e.explicitMarker && !e.isAnswer)
      if (!dbExists && !hasCommand && !commandsList.length && !hasTemplateCandidate) return

      const existingRows = dbExists
        ? engine.host.session.listRecords(sid, 'command')
        : []
      const existingById = new Map()
      for (const row of existingRows) {
        if (typeof row?.data?.id === 'string' && row.data.id) {
          const prev = existingById.get(row.data.id)
          const msgId = typeof row.data.messageId === 'string' && row.data.messageId
            ? row.data.messageId
            : (prev?.messageId ?? undefined)
          existingById.set(row.data.id, {
            ...prev,
            ...row.data,
            ...(msgId ? { messageId: msgId } : {}),
          })
        }
      }

      // 1. OC R14 #4: Resolve and backfill any durable SQLite command row lacking `messageId`
      const unlinkedDurable = [...existingById.values()].filter(rec => !rec.messageId)
      if (unlinkedDurable.length && (commandContext || Array.isArray(currentState?.history))) {
        const claimedIds = new Set()
        for (const rec of existingById.values()) {
          if (typeof rec.messageId === 'string' && rec.messageId) claimedIds.add(rec.messageId)
        }
        const latestDurableId = unlinkedDurable.at(-1)?.id
        for (let i = unlinkedDurable.length - 1; i >= 0; i--) {
          const rec = unlinkedDurable[i]
          const inMem = commandsList.find(c => c?.id === rec.id)
            ?? (currentState?.command?.id === rec.id ? currentState.command : null)
          let resolvedMsgId = typeof inMem?.messageId === 'string' && inMem.messageId ? inMem.messageId : null
          if (!resolvedMsgId) {
            resolvedMsgId = resolveCommandMessageIdFromContext(
              rec,
              commandContext,
              currentState?.history,
              claimedIds,
              { isLatestCommand: rec.id === latestDurableId && !hasCommand },
            )
          }
          if (resolvedMsgId) {
            engine.host.session.appendRecord(sid, 'command', {
              id: rec.id,
              args: rec.args ?? '',
              messageId: resolvedMsgId,
            })
            existingById.set(rec.id, { ...rec, messageId: resolvedMsgId })
            claimedIds.add(resolvedMsgId)
            if (inMem && !inMem.messageId) inMem.messageId = resolvedMsgId
          }
        }
      }

      // 2. Backfill / update in-memory `commandsList`
      for (const cmd of commandsList) {
        if (!cmd || typeof cmd.id !== 'string' || !cmd.id) continue
        const existing = existingById.get(cmd.id)
        if (!existing || existing.messageId) continue
        if (cmd.messageId || Array.isArray(currentState?.history)) {
          engine.host.session.appendRecord(sid, 'command', {
            id: cmd.id,
            args: cmd.args,
            ...(typeof cmd.messageId === 'string' && cmd.messageId ? { messageId: cmd.messageId } : {}),
          })
          if (typeof cmd.messageId === 'string' && cmd.messageId) {
            existingById.set(cmd.id, { ...existing, messageId: cmd.messageId })
          }
        }
      }

      // 3. Persist or update active `currentState.command`
      if (hasCommand) {
        const { id, args, messageId } = currentState.command
        const existing = existingById.get(id)
        if ((!existing && createMissing) || (existing && !existing.messageId && (messageId || Array.isArray(currentState?.history)))) {
          engine.host.session.appendRecord(sid, 'command', {
            id,
            args,
            ...(typeof messageId === 'string' && messageId ? { messageId } : {}),
          })
          existingById.set(id, {
            ...(existing ?? { id, args }),
            ...(typeof messageId === 'string' && messageId ? { messageId } : {}),
          })
        }
      }

      // 4. OC R14 #1: On template-only OpenCode versions (1.1.1..1.1.25), discover an
      //    unclaimed expanded `/task-graph` template message and persist its command record!
      if (createMissing && templateCommandMode && !hasCommand && commandContext) {
        const persistedClaimedIds = new Set()
        for (const rec of existingById.values()) {
          if (typeof rec.messageId === 'string' && rec.messageId) persistedClaimedIds.add(rec.messageId)
        }
        const discovered = discoverTemplateActivationCommand(commandContext, persistedClaimedIds)
        if (discovered) {
          const reuse = commandsList.find(c => c?.messageId === discovered.messageId && typeof c.id === 'string' && c.id)
          const cmd = reuse
            ? { id: reuse.id, args: reuse.args ?? discovered.args, messageId: discovered.messageId }
            : { id: randomUUID(), args: discovered.args, messageId: discovered.messageId }
          engine.host.session.appendRecord(sid, 'command', cmd)
          existingById.set(cmd.id, cmd)
          currentState.command = cmd
          if (state && state !== currentState) state.command = cmd
          if (!reuse) {
            currentState.commands = [...commandsList, cmd]
            if (state && state !== currentState) state.commands = currentState.commands
          }
        }
      }
    }
    if (op === 'observe') {
      syncCommandRecords({ createMissing: false })
      return
    }
    if (op === 'message') return orchestrator.onUserMessage(sid, args)
    if (op === 'before') return orchestrator.onControllerPreStep(sid)
    if (op === 'after') return orchestrator.onControllerToolResult(sid, args)
    if (op === 'status') return orchestrator.status(sid)
    if (op !== 'execute') throw new Error('UNKNOWN_HOST_OPERATION')
    if (!engine.host.session.isController(sid)) throw new Error('OPENCODE_CONTROLLER_REQUIRED')
    const spec = specs.find(spec => spec.name === name)
    if (!spec) throw new Error('UNKNOWN_CONTROL_TOOL')
    syncCommandRecords({ createMissing: true })
    let result = await spec.execute(args, { sessionId: sid, sourceAgent: sid, signal })
    if (name === 'dynamic_context_workflow' && ['start','continue','approve'].includes(args.action) && orchestrator.queued.has(sid)) {
      await orchestrator.drive(sid, signal)
      const status = orchestrator.status(sid)
      const publication = engine.host.session.listRecords(sid, 'publication').at(-1)
      result = status.phase === 'COMPLETE' && publication ? { ...status, report: publication.data.text } : status
    }
    return result
  }
  return (msg, signal) => {
    if (msg?.op === 'dispose') return dispatch(msg, signal)
    const activeController = new AbortController()
    activeControllers.add(activeController)
    const effectiveSignal = signal ? AbortSignal.any([signal, activeController.signal]) : activeController.signal
    const run = invocations.run({ id: msg.invocation, signal: effectiveSignal }, () => dispatch(msg, effectiveSignal))
    return Promise.resolve(run).finally(() => activeControllers.delete(activeController))
  }
}
