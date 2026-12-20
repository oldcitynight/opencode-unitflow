// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { createHash } from 'node:crypto'
import { EventEmitter, once } from 'node:events'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { MockAgent, getGlobalDispatcher, setGlobalDispatcher } from 'undici'
import { UnitFlowEngine, UnitFlowOrchestrator, createControlToolSpecs, digest } from 'unitflow-core'
import { planningHistoryRecords } from 'unitflow-core/engine/runtime/planning-history.mjs'
import plugin from '../index.mjs'
import { connect, deserializeError, serializeError } from '../adapter/ipc.mjs'
import { createLlm } from '../adapter/llm-adapter.mjs'
import { createOpencodeHost } from '../adapter/opencode-host.mjs'
import { createRuntime } from '../adapter/runtime.mjs'
import { resolveBashCommand, resolveWindowsShellExecutable } from '../adapter/tools-adapter.mjs'
import { acquireFileLease } from '../platform/lease.mjs'
import { resolveWindowsPowerShell } from '../platform/native/windows.mjs'
import { createTempWorkspace } from './fixtures.mjs'

function __ufWinSafeRm(target) {
  if (process.platform !== 'win32') {
    fs.rmSync(target, { recursive: true, force: true })
    return
  }
  const removeNow = () => {
    const walk = dir => {
      try { fs.chmodSync(dir, 0o700) } catch {}
      let entries = []
      try { entries = fs.readdirSync(dir, { withFileTypes: true }) } catch { return }
      for (const e of entries) {
        if (e.isSymbolicLink()) continue
        const p = path.join(dir, e.name)
        if (e.isDirectory()) walk(p)
        else { try { fs.chmodSync(p, 0o600) } catch {} }
      }
    }
    const st = fs.lstatSync(target, { throwIfNoEntry: false })
    if (st && !st.isSymbolicLink()) {
      if (st.isDirectory()) walk(target)
      else { try { fs.chmodSync(target, 0o600) } catch {} }
    }
    fs.rmSync(target, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 })
  }
  try {
    removeNow()
  } catch (err) {
    if (err && (err.code === 'EPERM' || err.code === 'EBUSY')) {
      setTimeout(() => { try { removeNow() } catch {} }, 25).unref()
      process.once('exit', () => { try { removeNow() } catch {} })
      return
    }
    throw err
  }
}


const rootDir = fileURLToPath(new URL('../', import.meta.url))
const LIFECYCLE_RECORD = 'plugin:dsh-dynamic-context/lifecycle-v1'
const COMMAND_PROMPT = 'Use the UnitFlow control tools for this task. Read dynamic_context_status and use dynamic_context_workflow for the managed lifecycle.'

function workspace(t) {
  const ws = createTempWorkspace('opencode-astra-r3-')
  const cleanups = []
  t.after(async () => {
    try { for (const close of cleanups.reverse()) await close() }
    finally { ws.cleanup() }
  })
  return { ...ws, defer: close => cleanups.push(close) }
}

const context = (sessionID = 'controller', abort = new AbortController().signal) => ({ sessionID, abort })

function pairChannels() {
  const left = Object.assign(new EventEmitter(), { connected: true })
  const right = Object.assign(new EventEmitter(), { connected: true })
  left.send = msg => queueMicrotask(() => {
    if (right.connected) right.emit('message', JSON.parse(JSON.stringify(msg)))
  })
  right.send = msg => queueMicrotask(() => {
    if (left.connected) left.emit('message', JSON.parse(JSON.stringify(msg)))
  })
  return { left, right }
}

async function seedCommittedPlanAwaitingApproval(ws, sid, { projectId = null } = {}) {
  const projectKey = digest([fs.realpathSync(ws.projectRoot), projectId])
  const directory = path.join(ws.storageRoot, projectKey, digest(sid))
  fs.mkdirSync(directory, { recursive: true })
  const config = {
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory,
    provider: 'default',
    model: 'default',
    allowedTools: ['read', 'write', 'bash'],
    supervision: false,
    direct: { durable: true, runtime: { modules: ['filesystem', 'shell', 'state'] } },
  }
  const host = createOpencodeHost(config, { sessionId: sid })
  const engine = new UnitFlowEngine({ host, config })
  engine.controller = sid
  const orchestrator = new UnitFlowOrchestrator(engine)
  const submit = createControlToolSpecs(engine, orchestrator).find(s => s.name === 'dynamic_context_submit')
  await submit.execute({
    proposal: {
      taskGraph: {
        title: 'R3 Attachment Approval Workflow',
        nodes: [
          { key: 'root', kind: 'container', label: 'Root' },
          { key: 'work', kind: 'leaf', label: 'Work', parent: 'root' },
        ],
        edges: [],
      },
      contextGraph: {
        nodes: [{ key: 'spec', content: 'Satisfy attached requirements.', parents: [] }],
        bindings: [{ task: 'work', instruction: 'Implement attached spec.', contexts: ['spec'], inheritReports: [], tools: ['read'] }],
      },
    },
  }, { sessionId: sid, sourceAgent: sid })
  const committed = engine.graph.read()
  host.session.appendRecord(sid, LIFECYCLE_RECORD, {
    sessionId: sid,
    phase: 'WAITING_PLAN_APPROVAL',
    afterPlanning: 'await_approval',
    committed: { revision: committed.revision, checksum: committed.checksum },
  })
  return { directory, engine, committed }
}

function validSseBody(text = 'ok') {
  return [
    `data: ${JSON.stringify({ id: 'chatcmpl_r3', model: 'demo', choices: [{ index: 0, delta: { role: 'assistant', content: text }, finish_reason: null }] })}\n\n`,
    `data: ${JSON.stringify({ id: 'chatcmpl_r3', model: 'demo', choices: [{ index: 0, delta: {}, finish_reason: 'stop' }], usage: { prompt_tokens: 5, completion_tokens: 2, total_tokens: 7 } })}\n\n`,
    'data: [DONE]\n\n',
  ].join('')
}

// 1. [R3 P1 #1] Attachment-only user messages are preserved, dispatched, and change approval digest
for (const nodeWorker of [false, true]) {
  test(`[#1] attachment-only chat.message changes approval digest and invalidates stale approval (nodeWorker=${nodeWorker})`, async t => {
    const ws = workspace(t)
    const sid = 'attachment-approval-session'
    const seeded = await seedCommittedPlanAwaitingApproval(ws, sid)
    await seeded.engine.close()

    const hooks = await plugin({ directory: ws.projectRoot }, {
      version: '1.19.6',
      nodeWorker,
      config: { storageRoot: ws.storageRoot, supervision: false },
    })
    ws.defer(() => hooks.dispose())

    const dispatched = []
    if (!nodeWorker) {
      t.mock.method(UnitFlowOrchestrator.prototype, 'onUserMessage', (_target, msg) => {
        dispatched.push(msg)
        return true
      })
    }

    const planCtx = () => ({ ...context(sid), agent: 'plan' })

    // Turn 1: user submits ONLY a file attachment (zero text parts!)
    await hooks['chat.message'](planCtx(), {
      message: { id: 'u1', role: 'user' },
      parts: [{
        type: 'file',
        filename: 'requirements.txt',
        mime: 'text/plain',
        url: 'file:///workspace/requirements.txt',
        sha256: 'aaaa1111',
      }],
    })

    if (!nodeWorker) {
      assert.equal(dispatched.length, 1, 'attachment-only chat.message must dispatch onUserMessage')
      assert.equal(dispatched[0].content.length, 1, 'observed attachment-only message must have non-empty content')
      assert.equal(dispatched[0].content[0].type, 'file')
      assert.equal(dispatched[0].content[0].name, 'requirements.txt')
      const normalized = planningHistoryRecords([dispatched[0]])
      assert.deepEqual(normalized[0].attachments, [{ type: 'file', name: 'requirements.txt' }])
    }

    const first = JSON.parse(await hooks.tool.dynamic_context_workflow.execute({ action: 'approve' }, planCtx()))
    assert.equal(first.result.phase, 'WAITING_PLAN_APPROVAL')
    const fp1 = /answer ([a-f0-9]{12})/.exec(first.question)?.[1]
    assert.ok(fp1)

    // User approves under attachment v1
    const ans1 = { parts: [] }
    await hooks['command.execute.before']({ sessionID: sid, command: 'task-graph', arguments: `answer ${fp1} 1` }, ans1)
    assert.match(ans1.parts[0].text, /user answered/)

    // Replace attachment (same message ID u1, same filename, different content/hash) BEFORE approve repeats
    await hooks['chat.message'](planCtx(), {
      message: { id: 'u1', role: 'user' },
      parts: [{
        type: 'file',
        filename: 'requirements.txt',
        mime: 'text/plain',
        url: 'file:///workspace/requirements.txt',
        sha256: 'bbbb2222',
      }],
    })

    // Stale approval MUST be rejected and re-asked with a different fingerprint
    const second = JSON.parse(await hooks.tool.dynamic_context_workflow.execute({ action: 'approve' }, planCtx()))
    assert.equal(second.result.phase, 'WAITING_PLAN_APPROVAL', 'replaced attachment must invalidate stale approval')
    assert.equal(second.result.approved, undefined)
    const fp2 = /answer ([a-f0-9]{12})/.exec(second.question)?.[1]
    assert.ok(fp2)
    assert.notEqual(fp2, fp1, 'replacing attachment must change approval fingerprint')

    // Adding a second attachment-only message BEFORE answering fp2 must reject fp2 immediately
    await hooks['chat.message'](planCtx(), {
      message: { id: 'u2', role: 'user' },
      parts: [{
        type: 'file',
        filename: 'constraints.md',
        mime: 'text/markdown',
        url: 'file:///workspace/constraints.md',
      }],
    })
    const staleAns2 = { parts: [] }
    await hooks['command.execute.before']({ sessionID: sid, command: 'task-graph', arguments: `answer ${fp2} 1` }, staleAns2)
    assert.doesNotMatch(staleAns2.parts[0].text, /user answered/, 'command.execute.before must reject stale answer after attachment addition')

    // Re-request approval under updated attachment set -> new fp3
    const third = JSON.parse(await hooks.tool.dynamic_context_workflow.execute({ action: 'approve' }, planCtx()))
    const fp3 = /answer ([a-f0-9]{12})/.exec(third.question)?.[1]
    assert.ok(fp3)
    assert.notEqual(fp3, fp2)
    assert.notEqual(fp3, fp1)

    // Approving with current fp3 succeeds cleanly
    const ans3 = { parts: [] }
    await hooks['command.execute.before']({ sessionID: sid, command: 'task-graph', arguments: `answer ${fp3} 1` }, ans3)
    assert.match(ans3.parts[0].text, /user answered/)

    const approved = JSON.parse(await hooks.tool.dynamic_context_workflow.execute({ action: 'approve' }, planCtx()))
    if (!nodeWorker) {
      assert.equal(approved.phase, 'WAITING_NATIVE_PLAN')
    } else {
      assert.notEqual(approved.phase, 'WAITING_PLAN_APPROVAL', 'valid approval must leave WAITING_PLAN_APPROVAL')
      assert.ok(Array.isArray(approved.guidance) && approved.guidance.length >= 2,
        'attachment-only chat.message calls must dispatch real user guidance across worker IPC')
    }
    assert.equal(approved.approved?.revision, seeded.committed.revision)
    assert.equal(approved.approved?.checksum, seeded.committed.checksum)
    assert.ok(approved.approved?.taskContractChecksum)
  })
}

test('[#1] session.messages() attachment replacement/removal invalidates saved approval and keeps attachment rows in userMessages', async t => {
  const ws = workspace(t)
  const sid = 'attachment-session-messages'
  const seeded = await seedCommittedPlanAwaitingApproval(ws, sid)
  await seeded.engine.close()

  const sessionMessages = [
    {
      info: { id: 'u1', role: 'user' },
      parts: [{ type: 'file', filename: 'requirements.txt', mime: 'text/plain', url: 'file:///ws/req-v1.txt' }],
    },
  ]
  const input = {
    directory: ws.projectRoot,
    client: {
      session: {
        get: async () => ({ data: { parentID: null } }),
        messages: async () => ({ data: structuredClone(sessionMessages) }),
      },
    },
  }
  const hooks = await plugin(input, {
    version: '1.19.6',
    config: { storageRoot: ws.storageRoot, supervision: false },
  })
  ws.defer(() => hooks.dispose())
  const planCtx = () => ({ ...context(sid), agent: 'plan' })

  const first = JSON.parse(await hooks.tool.dynamic_context_workflow.execute({ action: 'approve' }, planCtx()))
  const fp1 = /answer ([a-f0-9]{12})/.exec(first.question)[1]
  await hooks['command.execute.before']({ sessionID: sid, command: 'task-graph', arguments: `answer ${fp1} 1` }, { parts: [] })

  // Remove the attachment (replace with a different attachment) before approve repeats
  sessionMessages[0] = {
    info: { id: 'u1', role: 'user' },
    parts: [{ type: 'file', filename: 'requirements.txt', mime: 'text/plain', url: 'file:///ws/req-v2.txt' }],
  }
  const second = JSON.parse(await hooks.tool.dynamic_context_workflow.execute({ action: 'approve' }, planCtx()))
  assert.equal(second.result.phase, 'WAITING_PLAN_APPROVAL')
  const fp2 = /answer ([a-f0-9]{12})/.exec(second.question)[1]
  assert.notEqual(fp2, fp1)

  // Answer with fp2 and record standalone answer command in sessionMessages (must remain ignored in contract)
  await hooks['command.execute.before']({ sessionID: sid, command: 'task-graph', arguments: `answer ${fp2} 1` }, { parts: [] })
  sessionMessages.push({
    info: { id: 'ans-fp2', role: 'user' },
    parts: [{ type: 'text', text: `${COMMAND_PROMPT}\nanswer ${fp2} 1` }],
  })
  const approved = JSON.parse(await hooks.tool.dynamic_context_workflow.execute({ action: 'approve' }, planCtx()))
  assert.equal(approved.phase, 'WAITING_NATIVE_PLAN')
})

// 2. [R3 P2 #5] Delayed question publisher cannot reopen an answered question
test('[#5] delayed question publisher cannot reopen an answered question or allow a conflicting second answer', async t => {
  const ws = workspace(t)
  const sid = 'delayed-question-publisher'

  const delayedEntered = Promise.withResolvers()
  const delayedRelease = Promise.withResolvers()

  const bridgeA = async (kind, data) => {
    if (kind === 'question') {
      return {
        __unitflowPendingQuestion: true,
        fingerprint: data.fingerprint,
        instruction: `Reply with /task-graph answer ${data.fingerprint} <number>.`,
      }
    }
    return null
  }
  const bridgeB = async (kind, data) => {
    if (kind === 'question') {
      delayedEntered.resolve(data.fingerprint)
      await delayedRelease.promise
      return {
        __unitflowPendingQuestion: true,
        fingerprint: data.fingerprint,
        instruction: `Reply with /task-graph answer ${data.fingerprint} <number>.`,
      }
    }
    return null
  }

  const runtimeA = createRuntime({ directory: ws.projectRoot }, { config: { storageRoot: ws.storageRoot } }, bridgeA)
  ws.defer(() => runtimeA({ op: 'dispose' }))
  const runtimeB = createRuntime({ directory: ws.projectRoot }, { config: { storageRoot: ws.storageRoot } }, bridgeB)
  ws.defer(() => runtimeB({ op: 'dispose' }))

  // Step 1: Both instances observe no answer and begin presenting the same question.
  // Instance B pauses inside reverse('question') BEFORE persisting its pending row.
  const pendingB = runtimeB({
    op: 'execute',
    sid,
    state: {},
    name: 'dynamic_context_workflow',
    args: { action: 'start' },
    invocation: 'inv-b',
  })
  const fp = await delayedEntered.promise

  // Step 2: Instance A publishes the pending question cleanly.
  const firstA = await runtimeA({
    op: 'execute',
    sid,
    state: {},
    name: 'dynamic_context_workflow',
    args: { action: 'start' },
    invocation: 'inv-a1',
  })
  assert.equal(firstA.phase, 'NEEDS_EXECUTION_CHOICE')

  // Step 3: User answers option 1 ('auto_start').
  const accepted1 = await runtimeA({ op: 'answer', sid, args: `answer ${fp} 1` })
  assert.equal(accepted1, true)

  // Step 4: Now delayed Instance B wakes up and attempts to publish its pending row!
  delayedRelease.resolve()
  const resultB = await pendingB
  assert.equal(resultB.phase, 'NEEDS_EXECUTION_CHOICE')

  // Step 5: A conflicting second answer (option 2: 'await_approval') MUST fail!
  const conflicting = await runtimeA({ op: 'answer', sid, args: `answer ${fp} 2` })
  assert.equal(conflicting, false, 'delayed publisher must not reopen an already-answered question')

  // Inspect SQLite directly: still only ONE pending row and ONE answered row ('auto_start')
  const projectKey = digest([fs.realpathSync(ws.projectRoot), null])
  const directory = path.join(ws.storageRoot, projectKey, digest(sid))
  const inspector = createOpencodeHost({ projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory }, { sessionId: sid })
  ws.defer(() => inspector.storage.close())
  const rows = inspector.session.listRecords(sid, 'question').map(r => r.data)
  assert.deepEqual(rows.map(r => r.status), ['pending', 'answered'])
  assert.equal(rows[1].answer, 'auto_start')

  // Step 6: Repeat start consumes the original answer ('auto_start') cleanly
  const consumed = await runtimeA({
    op: 'execute',
    sid,
    state: {},
    name: 'dynamic_context_workflow',
    args: { action: 'start' },
    invocation: 'inv-a2',
  })
  assert.equal(consumed.afterPlanning, 'auto_start')
})

test('[#5] session-adapter question log enforces idempotent publish, stale sinceSeq guard, and full-epoch answer check', async t => {
  const ws = workspace(t)
  const sid = 'epoch-question-session'
  const host = createOpencodeHost(ws, { sessionId: sid })
  ws.defer(() => host.storage.close())

  const question = { question: 'Choose mode?', options: [{ mode: 'first', label: 'First' }, { mode: 'second', label: 'Second' }] }
  const fp = '0123456789ab'

  // Duplicate publish before answer is idempotent
  assert.deepEqual(await host.session.publishPendingQuestion(sid, { fingerprint: fp, contractDigest: 'd1', question, instruction: 'pick', sinceSeq: 0 }), { status: 'published' })
  assert.deepEqual(await host.session.publishPendingQuestion(sid, { fingerprint: fp, contractDigest: 'd1', question, instruction: 'pick', sinceSeq: 0 }), { status: 'already_pending' })
  assert.equal(host.session.listRecords(sid, 'question').length, 1)

  // Answer once
  assert.equal(await host.session.answerQuestion(sid, { fingerprint: fp, optionIndex: 1 }), true)

  // Delayed publish after answer returns existing answer and appends NO pending row
  assert.deepEqual(
    await host.session.publishPendingQuestion(sid, { fingerprint: fp, contractDigest: 'd1', question, instruction: 'pick' }),
    { status: 'already_answered', answer: 'first' },
  )
  assert.deepEqual(host.session.listRecords(sid, 'question').map(r => r.data.status), ['pending', 'answered'])

  // Defense-in-depth: even if a raw pending row were manually appended after answered, full-epoch answerQuestion rejects a conflicting second answer
  host.session.appendRecord(sid, 'question', { status: 'pending', fingerprint: fp, contractDigest: 'd1', question, instruction: 'rogue' })
  assert.equal(await host.session.answerQuestion(sid, { fingerprint: fp, optionIndex: 2 }), false)

  // Consume still returns the original answer ('first')
  const consumed = await host.session.consumeQuestionAnswer(sid, { fingerprint: fp, contractDigest: 'd1' })
  assert.equal(consumed.status, 'consumed')
  assert.equal(consumed.answer, 'first')

  // Delayed publisher from before consumption (sinceSeq=0) cannot resurrect consumed question
  assert.deepEqual(
    await host.session.publishPendingQuestion(sid, { fingerprint: fp, contractDigest: 'd1', question, instruction: 'stale', sinceSeq: 0 }),
    { status: 'stale' },
  )

  // A genuinely new epoch after consumption (sinceSeq = consumed.lastSeq) publishes cleanly
  assert.deepEqual(
    await host.session.publishPendingQuestion(sid, { fingerprint: fp, contractDigest: 'd1', question, instruction: 'new-turn', sinceSeq: consumed.lastSeq }),
    { status: 'published' },
  )
  assert.equal(await host.session.answerQuestion(sid, { fingerprint: fp, optionIndex: 2 }), true)
})

// 3. [R3 P2 #8 Host side] Windows probe and bash tool select the exact same PowerShell executable
test('[#8] resolveBashCommand and resolveWindowsShellExecutable delegate to resolveWindowsPowerShell identically', () => {
  const cases = [
    {
      name: 'custom D:\\Tools\\powershell.exe on absolute PATH when inbox is absent',
      env: { SystemRoot: 'C:\\Windows', PATH: 'C:\\Windows\\System32;D:\\Tools' },
      exists: file => file === 'D:\\Tools\\powershell.exe',
      expected: 'D:\\Tools\\powershell.exe',
    },
    {
      name: 'pwsh.exe on absolute PATH beats powershell.exe',
      env: { SystemRoot: 'C:\\Windows', PATH: 'D:\\Tools;C:\\Program Files\\PowerShell\\7' },
      exists: file => file === 'D:\\Tools\\powershell.exe' || file === 'C:\\Program Files\\PowerShell\\7\\pwsh.exe',
      expected: 'C:\\Program Files\\PowerShell\\7\\pwsh.exe',
    },
    {
      name: 'inbox powershell.exe beats PATH powershell.exe when pwsh is absent',
      env: { SystemRoot: 'C:\\Windows', PATH: 'D:\\Tools' },
      exists: file => file === 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe' || file === 'D:\\Tools\\powershell.exe',
      expected: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
    },
    {
      name: 'lowercase env keys with custom powershell on PATH',
      env: { systemroot: 'E:\\Win', path: 'D:\\Tools' },
      exists: file => file === 'D:\\Tools\\powershell.exe',
      expected: 'D:\\Tools\\powershell.exe',
    },
    {
      name: 'relative PATH entry cannot hijack powershell.exe',
      env: { SystemRoot: 'C:\\Windows', PATH: '.;tools\\bin;D:\\Tools' },
      exists: file => file === 'tools\\bin\\powershell.exe' || file === 'D:\\Tools\\powershell.exe',
      expected: 'D:\\Tools\\powershell.exe',
    },
    {
      name: 'fallback to inbox path when nothing exists',
      env: { SystemRoot: 'C:\\Windows', PATH: 'D:\\Tools' },
      exists: () => false,
      expected: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
    },
  ]

  for (const tc of cases) {
    const probeExe = resolveWindowsPowerShell(tc.env, tc.exists)
    const toolExe = resolveWindowsShellExecutable({ env: tc.env, exists: tc.exists })
    const bashArgv = resolveBashCommand('Write-Output ok', { platform: 'win32', env: tc.env, exists: tc.exists })
    assert.equal(probeExe, tc.expected, tc.name)
    assert.equal(toolExe, probeExe, `${tc.name}: tool resolver must equal probe resolver`)
    assert.deepEqual(bashArgv, [probeExe, '-NoProfile', '-NonInteractive', '-Command', 'Write-Output ok'], tc.name)
  }
})

// 4. [R3 P2 #9] Worker IPC awaits per-event event-ack before provider continues past await onTransportEvent(...)
test('[#9] paired IPC blocks provider on await onTransportEvent until per-event event-ack arrives and throws ENOSPC before next retry', async () => {
  // Case A: Persistence fails with ENOSPC -> provider stops at await onTransportEvent and NEVER starts retry attempt 2
  {
    const { left, right } = pairChannels()
    const persistGate = Promise.withResolvers()
    const eventObserved = Promise.withResolvers()
    let attempts = 0
    let providerSawError = null

    connect(left, async (_value, _signal, callbacks) => {
      attempts = 1
      try {
        await callbacks.onTransportEvent({ retryEvent: { attempt: 1, reason: 'upstream_502' } })
      } catch (err) {
        providerSawError = err
        throw err
      }
      attempts = 2
      return { ok: true }
    })
    const call = connect(right, assert.fail)

    const outer = call('complete', undefined, {
      async onTransportEvent(ev) {
        eventObserved.resolve(ev)
        await persistGate.promise
      },
    })

    await eventObserved.promise
    await new Promise(resolve => setTimeout(resolve, 35))
    assert.equal(attempts, 1, 'provider must remain blocked at await onTransportEvent while persistence is pending')

    persistGate.reject(Object.assign(new Error('no space left on device'), { code: 'ENOSPC', errno: -28, syscall: 'write' }))
    await assert.rejects(outer, err => err?.code === 'ENOSPC' && err?.errno === -28 && err?.syscall === 'write')
    await new Promise(resolve => setImmediate(resolve))
    assert.equal(attempts, 1, 'provider must NOT start retry attempt 2 after ENOSPC event-ack')
    assert.equal(providerSawError?.code, 'ENOSPC')
    assert.equal(providerSawError?.errno, -28)
    assert.equal(providerSawError?.syscall, 'write')
  }

  // Case B: Persistence succeeds -> provider remains blocked until persist completes, then advances cleanly
  {
    const { left, right } = pairChannels()
    const persistGate = Promise.withResolvers()
    const eventObserved = Promise.withResolvers()
    let persisted = false
    let sawPersistedAfterAwait = false

    connect(left, async (_value, _signal, callbacks) => {
      await callbacks.onTransportEvent({ retryEvent: { attempt: 1 } })
      sawPersistedAfterAwait = persisted
      return { ok: true }
    })
    const call = connect(right, assert.fail)

    const outer = call('complete', undefined, {
      async onTransportEvent() {
        eventObserved.resolve()
        await persistGate.promise
        persisted = true
      },
    })

    await eventObserved.promise
    await new Promise(resolve => setTimeout(resolve, 25))
    assert.equal(sawPersistedAfterAwait, false)
    persistGate.resolve()
    assert.deepEqual(await outer, { ok: true })
    assert.equal(sawPersistedAfterAwait, true, 'provider must only resume after durable persistence completed')
  }

  // Case C: Disconnect rejects an in-flight awaited event immediately without hanging
  {
    const { left, right } = pairChannels()
    const eventObserved = Promise.withResolvers()
    const providerOutcome = Promise.withResolvers()

    connect(left, async (_value, _signal, callbacks) => {
      try {
        await callbacks.onTransportEvent({ retryEvent: { attempt: 1 } })
        providerOutcome.resolve({ ok: true })
      } catch (err) {
        providerOutcome.resolve({ error: err })
      }
    })
    const call = connect(right, assert.fail)
    const outer = call('complete', undefined, {
      onTransportEvent() {
        eventObserved.resolve()
        return new Promise(() => {})
      },
    })

    await eventObserved.promise
    left.connected = false
    right.connected = false
    left.emit('disconnect')
    right.emit('disconnect')

    await assert.rejects(outer, { code: 'WORKER_DISCONNECTED' })
    const outcome = await providerOutcome.promise
    assert.equal(outcome.error?.code, 'WORKER_DISCONNECTED')
  }
})

test('[#9] real worker child process rejects awaited onTransportEvent with ENOSPC before host directClient starts retry attempt 2', async t => {
  const ws = workspace(t)
  const workerUrl = pathToFileURL(path.join(rootDir, 'adapter/worker.mjs')).href
  const script = `
    import { UnitFlowOrchestrator } from 'unitflow-core'
    UnitFlowOrchestrator.prototype.control = async function (sid) {
      const host = this.runnerFor(sid).host
      await host.llm.complete({ model: 'demo', messages: [] }, {
        role: 'executor',
        purpose: 'task',
        signal: new AbortController().signal,
        async onTransportEvent() {
          await new Promise(resolve => setTimeout(resolve, 25))
          throw Object.assign(new Error('no space left on device'), { code: 'ENOSPC', errno: -28, syscall: 'write' })
        },
      })
      return { phase: 'UNEXPECTED_SUCCESS' }
    }
    await import(${JSON.stringify(workerUrl)})
  `
  const child = spawn(process.execPath, ['--input-type=module', '-e', script], {
    cwd: rootDir,
    stdio: ['ignore', 'ignore', 'pipe', 'ipc'],
  })
  t.after(() => { if (child.exitCode === null) child.kill('SIGKILL') })

  let attempts = 0
  let caughtInProvider = null
  const invoke = connect(child, async ({ kind, data }, signal) => {
    if (kind === 'rawComplete') {
      const cb = data.callbacks ?? {}
      attempts = 1
      try {
        await cb.onTransportEvent({ retryEvent: { attempt: 1, reason: 'upstream_502' } })
      } catch (err) {
        caughtInProvider = err
        throw err
      }
      attempts = 2
      return {
        responseId: 'resp_never',
        finish: 'stop',
        text: 'never',
        reasoning: '',
        usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 },
        message: { role: 'assistant', content: 'never' },
      }
    }
    return null
  })

  await invoke({
    op: 'init',
    input: { directory: ws.projectRoot, worktree: ws.projectRoot, project: { id: 'p-ipc-ack' } },
    options: { config: { storageRoot: ws.storageRoot }, rawDirect: true, exactMeter: false },
  })

  await assert.rejects(
    invoke({
      op: 'execute',
      sid: 'controller',
      state: {},
      name: 'dynamic_context_workflow',
      args: { action: 'status' },
      invocation: 'inv-ack',
    }),
    err => err?.code === 'ENOSPC' && err?.errno === -28 && err?.syscall === 'write',
  )
  assert.equal(attempts, 1, 'host provider must not advance to retry attempt 2 after ENOSPC event-ack')
  assert.equal(caughtInProvider?.code, 'ENOSPC')

  await invoke({ op: 'dispose' })
  child.disconnect()
  await once(child, 'exit')
})

// 5. [R3 P2 #10] Default HTTP transport awaits async onTransportEvent / onProgress / onDelta failures with zero unhandledRejection
test('[#10] default HTTP llm.complete() rejects on async onTransportEvent, onProgress, and onDelta ENOSPC with zero unhandledRejection', async t => {
  const unhandled = []
  const onUnhandled = reason => unhandled.push(reason)
  process.on('unhandledRejection', onUnhandled)
  t.after(() => process.off('unhandledRejection', onUnhandled))

  const previousDispatcher = getGlobalDispatcher()
  const mockAgent = new MockAgent()
  mockAgent.disableNetConnect()
  setGlobalDispatcher(mockAgent)
  t.after(async () => {
    setGlobalDispatcher(previousDispatcher)
    await mockAgent.close()
  })

  const origin = 'http://127.0.0.1:41999'
  const endpoint = `${origin}/v1/chat/completions`
  const pool = mockAgent.get(origin)

  const mountSse = () => {
    pool.intercept({ path: '/v1/chat/completions', method: 'POST' }).reply(200, validSseBody('ok'), {
      headers: { 'content-type': 'text/event-stream', 'x-request-id': 'req_r3_http' },
    })
  }

  const llm = createLlm({
    provider: 'demo',
    model: 'demo',
    direct: { endpoint },
  })
  const payload = { model: 'demo', messages: [{ role: 'user', content: 'hi' }] }

  // Case A: async onTransportEvent rejects with ENOSPC
  mountSse()
  await assert.rejects(
    llm.complete(payload, {
      async onTransportEvent() {
        await new Promise(resolve => setTimeout(resolve, 15))
        throw Object.assign(new Error('no space left on device'), { code: 'ENOSPC', syscall: 'write' })
      },
    }),
    err => err?.code === 'ENOSPC' && err?.httpStatus === 200 && err?.serverRequestId === 'req_r3_http',
  )

  // Case B: async onProgress rejects with ENOSPC
  mountSse()
  await assert.rejects(
    llm.complete(payload, {
      async onProgress() {
        await new Promise(resolve => setTimeout(resolve, 15))
        throw Object.assign(new Error('progress ENOSPC'), { code: 'ENOSPC', syscall: 'write' })
      },
    }),
    err => err?.code === 'ENOSPC' && err?.httpStatus === 200,
  )

  // Case C: async onDelta rejects with ENOSPC
  mountSse()
  await assert.rejects(
    llm.complete(payload, {
      async onDelta() {
        await new Promise(resolve => setTimeout(resolve, 15))
        throw Object.assign(new Error('delta ENOSPC'), { code: 'ENOSPC', syscall: 'write' })
      },
    }),
    err => err?.code === 'ENOSPC' && err?.httpStatus === 200,
  )

  // Allow any pending microtasks/timers to flush and verify zero unhandledRejections occurred
  await new Promise(resolve => setTimeout(resolve, 30))
  assert.equal(unhandled.length, 0, `expected 0 unhandledRejection events, got ${unhandled.length}`)
})

// 6. [R3 P2 #11] Busy session transaction during close() never reopens SQLite after teardown
test('[#11] SQLITE_BUSY session transaction aborted by host.storage.close() never reopens SQLite after teardown', async t => {
  const ws = workspace(t)
  const sid = 'busy-close-session'
  const host = createOpencodeHost(ws, { sessionId: sid })
  ws.defer(() => host.storage.close().catch(() => {}))

  // Seed one pending question (opens session DB #1)
  host.session.appendRecord(sid, 'question', {
    status: 'pending',
    fingerprint: 'fedcba987654',
    contractDigest: 'd1',
    question: { question: 'Proceed?', options: [{ mode: 'yes', label: 'Yes' }] },
    instruction: 'proceed',
  })

  const openedSessionDbs = new Set()
  const closedSessionDbs = new Set()
  const busyEntered = Promise.withResolvers()
  let forcedBusy = false

  const originalExec = DatabaseSync.prototype.exec
  const originalClose = DatabaseSync.prototype.close
  t.mock.method(DatabaseSync.prototype, 'exec', function (sql, ...rest) {
    if (typeof sql === 'string' && (sql.includes('opencode-session') || sql.includes('CREATE TABLE IF NOT EXISTS records') || sql === 'BEGIN IMMEDIATE')) {
      openedSessionDbs.add(this)
    }
    if (!forcedBusy && sql === 'BEGIN IMMEDIATE') {
      forcedBusy = true
      queueMicrotask(() => busyEntered.resolve())
      throw Object.assign(new Error('database is locked'), { errcode: 5 })
    }
    return originalExec.call(this, sql, ...rest)
  })
  t.mock.method(DatabaseSync.prototype, 'close', function (...rest) {
    if (openedSessionDbs.has(this)) closedSessionDbs.add(this)
    return originalClose.call(this, ...rest)
  })

  // Start answerQuestion -> hits SQLITE_BUSY on BEGIN IMMEDIATE and enters retry backoff
  const tx = host.session.answerQuestion(sid, { fingerprint: 'fedcba987654', optionIndex: 1 })
  await busyEntered.promise
  assert.equal(openedSessionDbs.size, 1, 'exactly one session DB handle opened before close')

  // Close the host during retry backoff
  await host.storage.close()

  // Wait past the retry backoff window to verify no timer wakes up and reopens SQLite
  await assert.rejects(tx, { code: 'SESSION_CLOSED' })
  await new Promise(resolve => setTimeout(resolve, 100))

  assert.equal(openedSessionDbs.size, 1, 'retry after close must NEVER open a second session SQLite connection')
  assert.equal(closedSessionDbs.size, 1, 'the single opened session SQLite connection must be closed')

  // Post-close session calls must also reject cleanly without reopening SQLite
  assert.throws(() => host.session.listRecords(sid, 'question'), { code: 'SESSION_CLOSED' })
  assert.throws(() => host.session.appendRecord(sid, 'question', { status: 'cleared' }), { code: 'SESSION_CLOSED' })
  await assert.rejects(host.session.consumeQuestionAnswer(sid, { fingerprint: 'fedcba987654', contractDigest: 'd1' }), { code: 'SESSION_CLOSED' })
  assert.equal(openedSessionDbs.size, 1)
})

// 7. [R3 P2 #12] Worker disposal preserves AggregateError (with EIO, ENOSPC, .errors, .cause) across IPC
test('[#12] IPC codec preserves AggregateError, individual errors (EIO/ENOSPC), and nested causes', async () => {
  const rootCause = Object.assign(new Error('underlying kernel error'), { code: 'EIO', errno: -5, syscall: 'fsync' })
  const eio = Object.assign(new Error('close failed with EIO'), { code: 'EIO', errno: -5, syscall: 'close', cause: rootCause })
  const enospc = Object.assign(new Error('flush failed with ENOSPC'), { code: 'ENOSPC', errno: -28, syscall: 'write' })
  const agg = Object.assign(new AggregateError([eio, enospc], 'OPENCODE_RUNTIME_DISPOSE_FAILED'), {
    code: 'DISPOSE_AGGREGATE',
    status: 500,
    cause: rootCause,
  })

  // Direct codec round-trip through JSON wire encoding
  const wire = JSON.parse(JSON.stringify(serializeError(agg)))
  const decoded = deserializeError(wire)
  assert.ok(decoded instanceof AggregateError, 'deserialized error must be an AggregateError instance')
  assert.equal(decoded.message, 'OPENCODE_RUNTIME_DISPOSE_FAILED')
  assert.equal(decoded.code, 'DISPOSE_AGGREGATE')
  assert.equal(decoded.status, 500)
  assert.equal(decoded.cause?.code, 'EIO')
  assert.equal(decoded.cause?.syscall, 'fsync')
  assert.equal(Array.isArray(decoded.errors), true)
  assert.equal(decoded.errors.length, 2)
  assert.equal(decoded.errors[0].code, 'EIO')
  assert.equal(decoded.errors[0].errno, -5)
  assert.equal(decoded.errors[0].syscall, 'close')
  assert.equal(decoded.errors[0].cause?.code, 'EIO')
  assert.equal(decoded.errors[1].code, 'ENOSPC')
  assert.equal(decoded.errors[1].errno, -28)
  assert.equal(decoded.errors[1].syscall, 'write')

  // Paired IPC channel round-trip
  const { left, right } = pairChannels()
  connect(left, () => { throw agg })
  const call = connect(right, assert.fail)
  await assert.rejects(call('dispose'), err => {
    assert.ok(err instanceof AggregateError)
    assert.deepEqual(err.errors.map(e => e.code), ['EIO', 'ENOSPC'])
    assert.equal(err.errors[0].cause?.syscall, 'fsync')
    return true
  })

  // Circular error references do not stack overflow
  const cyclic = Object.assign(new Error('cyclic'), { code: 'ECYCLE' })
  cyclic.cause = cyclic
  const cyclicDecoded = deserializeError(JSON.parse(JSON.stringify(serializeError(cyclic))))
  assert.equal(cyclicDecoded.code, 'ECYCLE')
  assert.equal(cyclicDecoded.cause, '[Circular]')
})

test('[#12] real worker child process disposal preserves AggregateError([EIO, ENOSPC]) across Node IPC', async t => {
  const ws = workspace(t)
  const workerUrl = pathToFileURL(path.join(rootDir, 'adapter/worker.mjs')).href
  const script = `
    import { UnitFlowEngine } from 'unitflow-core'
    const originalClose = UnitFlowEngine.prototype.close
    UnitFlowEngine.prototype.close = async function (...args) {
      const sid = this.controller
      await originalClose.apply(this, args)
      if (sid === 's-eio') throw Object.assign(new Error('session close EIO'), { code: 'EIO', errno: -5, syscall: 'close' })
      if (sid === 's-enospc') throw Object.assign(new Error('session close ENOSPC'), { code: 'ENOSPC', errno: -28, syscall: 'write' })
    }
    await import(${JSON.stringify(workerUrl)})
  `
  const child = spawn(process.execPath, ['--input-type=module', '-e', script], {
    cwd: rootDir,
    stdio: ['ignore', 'ignore', 'pipe', 'ipc'],
  })
  t.after(() => { if (child.exitCode === null) child.kill('SIGKILL') })

  const invoke = connect(child, async () => null)
  await invoke({
    op: 'init',
    input: { directory: ws.projectRoot, worktree: ws.projectRoot, project: { id: 'p-agg' } },
    options: { config: { storageRoot: ws.storageRoot }, rawDirect: false, exactMeter: false },
  })
  await invoke({ op: 'execute', sid: 's-eio', state: {}, name: 'dynamic_context_status', args: {}, invocation: 'i1' })
  await invoke({ op: 'execute', sid: 's-enospc', state: {}, name: 'dynamic_context_status', args: {}, invocation: 'i2' })

  await assert.rejects(invoke({ op: 'dispose' }), err => {
    assert.ok(err instanceof AggregateError, 'worker dispose must reject with AggregateError across IPC')
    assert.equal(err.message, 'OPENCODE_RUNTIME_DISPOSE_FAILED')
    assert.equal(Array.isArray(err.errors), true)
    assert.deepEqual(err.errors.map(e => e.code).sort(), ['EIO', 'ENOSPC'])
    const byCode = Object.fromEntries(err.errors.map(e => [e.code, e]))
    assert.equal(byCode.EIO.errno, -5)
    assert.equal(byCode.EIO.syscall, 'close')
    assert.equal(byCode.ENOSPC.errno, -28)
    assert.equal(byCode.ENOSPC.syscall, 'write')
    return true
  })

  child.disconnect()
  await once(child, 'exit')
})

// 8. [Proactive Pack Lock — Pi R2 #26] Concurrent partial pack-line.mjs merges preserve all slots
test('[#26] concurrent partial pack-line.mjs --slots runs serialize manifest merges and preserve all slots', async t => {
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-pack-lock-'))
  t.after(() => __ufWinSafeRm(out))
  const scriptPath = path.join(rootDir, 'scripts/pack-line.mjs')

  const runPack = slot => new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [scriptPath, '--slots', String(slot), '--out', out], {
      cwd: rootDir,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stderr = ''
    child.stderr.on('data', chunk => { stderr += chunk })
    child.once('error', reject)
    child.once('exit', code => {
      if (code === 0) resolve()
      else reject(new Error(`pack slot ${slot} exited with ${code}: ${stderr}`))
    })
  })

  // Launch three partial packs concurrently against the same output directory
  await Promise.all([runPack(0), runPack(4), runPack(9)])

  const compat = JSON.parse(fs.readFileSync(path.join(out, 'OPENCODE-COMPATIBILITY.json'), 'utf8'))
  const sums = JSON.parse(fs.readFileSync(path.join(out, 'SHA256SUMS.json'), 'utf8'))
  assert.deepEqual(compat.map(row => row.slot), [0, 4, 9], 'all concurrently packed slots must survive manifest merge')
  assert.equal(Object.keys(sums).length, 3, 'SHA256SUMS.json must contain all 3 tarballs')
  for (const row of compat) {
    const file = `opencode-unitflow-${row.packageVersion}.tgz`
    assert.ok(sums[file], `missing checksum for ${file}`)
    const actual = createHash('sha256').update(fs.readFileSync(path.join(out, file))).digest('hex')
    assert.equal(sums[file], actual)
  }

  // Also verify holding .pack-manifest.lock explicitly blocks another partial pack until released
  const lockFile = path.join(out, '.pack-manifest.lock')
  const lease = acquireFileLease(lockFile, { busy: 'PACK_MANIFEST_LOCK_HELD' })
  let heldReleased = false
  let childExitedBeforeRelease = false
  try {
    const waiting = runPack(2).then(() => {
      if (!heldReleased) childExitedBeforeRelease = true
    })
    await new Promise(resolve => setTimeout(resolve, 600))
    assert.equal(childExitedBeforeRelease, false, 'pack-line must wait while .pack-manifest.lock is held')
    heldReleased = true
    lease.release()
    await waiting
  } catch (error) {
    try { lease.release() } catch {}
    throw error
  }

  const finalCompat = JSON.parse(fs.readFileSync(path.join(out, 'OPENCODE-COMPATIBILITY.json'), 'utf8'))
  assert.deepEqual(finalCompat.map(row => row.slot), [0, 2, 4, 9])
})
