// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { EventEmitter, once } from 'node:events'
import fs from 'node:fs'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { UnitFlowEngine, UnitFlowOrchestrator } from 'unitflow-core'
import plugin from '../index.mjs'
import tui from '../tui.mjs'
import { artifactCurrentIdentity, artifactProof, readArtifactIdentity } from '../adapter/artifacts.mjs'
import { connect } from '../adapter/ipc.mjs'
import { createLlm } from '../adapter/llm-adapter.mjs'
import { createOpencodeHost } from '../adapter/opencode-host.mjs'
import { workspacePrivacy } from '../adapter/privacy.mjs'
import { createRuntime } from '../adapter/runtime.mjs'
import { isEventStreamContentType, readCompletion } from '../adapter/sse.mjs'
import { buildSubprocessPolicy } from '../adapter/tools-adapter.mjs'
import { createWorkspace } from '../adapter/workspace.mjs'
import { createTempWorkspace } from './fixtures.mjs'

const rootDir = fileURLToPath(new URL('../', import.meta.url))

function workspace(t) {
  const ws = createTempWorkspace('opencode-astra-r1-')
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
  left.send = msg => queueMicrotask(() => right.emit('message', JSON.parse(JSON.stringify(msg))))
  right.send = msg => queueMicrotask(() => left.emit('message', JSON.parse(JSON.stringify(msg))))
  return { left, right }
}

function chunkedResponse(chunks, headers = { 'content-type': 'text/event-stream' }, status = 200) {
  const encoder = new TextEncoder()
  return new Response(new ReadableStream({
    start(controller) {
      for (const chunk of chunks) controller.enqueue(encoder.encode(chunk))
      controller.close()
    },
  }), { status, headers })
}

// 1. [P1 #9] Declared absent private directory retained in privacy + subprocess policy
test('[#9] declared absent private directories stay in declaredDirectories/absentDirectories and subprocess policy', async t => {
  const ws = workspace(t)
  const existingVault = path.join(ws.projectRoot, 'existing-vault')
  const coveredAbsent = path.join(existingVault, 'nested-absent')
  const absentVault = path.join(ws.projectRoot, 'absent-vault')
  fs.mkdirSync(existingVault, { recursive: true })

  const runtime = { privateReadRoots: [existingVault, coveredAbsent, absentVault] }
  const privacy = workspacePrivacy(ws, { runtime, subprocess: true })

  assert.equal(privacy.isPrivate(path.join(absentVault, 'secret.txt')), true)
  assert.ok(privacy.directories.includes(existingVault))
  assert.ok(!privacy.directories.includes(absentVault))
  assert.ok(privacy.declaredDirectories.includes(existingVault))
  assert.ok(privacy.declaredDirectories.includes(absentVault))
  assert.ok(privacy.absentDirectories.includes(absentVault))
  assert.ok(!privacy.absentDirectories.includes(existingVault))
  assert.ok(!privacy.absentDirectories.includes(coveredAbsent), 'absent child under existing private ancestor must be filtered out')

  const policy = buildSubprocessPolicy(ws, {
    runtime,
    root: ws.projectRoot,
    mode: 'workspace-write',
    ensureMask: false,
  })
  assert.ok(policy.declaredDirectories.includes(absentVault))
  assert.ok(policy.absentDirectories.includes(absentVault))
  assert.ok(!policy.absentDirectories.includes(coveredAbsent))

  // End-to-end via host.tools.createExecutionScope -> resolveSandbox -> host.confine
  let submitted = null
  const host = createOpencodeHost(
    { ...ws, direct: { runtime: { privateReadRoots: [absentVault] } } },
    { sandbox: { confine(_argv, req) { submitted = req } } },
  )
  ws.defer(() => host.storage.close())
  const scope = await host.tools.createExecutionScope({ allowedTools: ['bash'] })
  ws.defer(() => scope.dispose())
  try {
    await scope.executeTool({ name: 'bash', args: { command: 'true' } })
  } catch (err) {
    assert.equal(err.code, 'DIRECT_SANDBOX_UNAVAILABLE')
  }
  assert.ok(submitted?.privateRoots?.includes(absentVault), 'host sandbox must receive declared absent private directory')
})

// 2. [P1 #10] Native read/write and bash share identical execution scope (cwd + merged privacy)
test('[#10] native read/write and bash share scope cwd and merged privateReadRoots', async t => {
  const ws = workspace(t)
  const adapterDir = path.join(ws.projectRoot, 'adapter')
  const baseSecret = path.join(ws.projectRoot, 'base-secret')
  const scopeSecret = path.join(adapterDir, 'scope-secret')
  fs.mkdirSync(scopeSecret, { recursive: true })
  fs.mkdirSync(baseSecret, { recursive: true })
  fs.writeFileSync(path.join(ws.projectRoot, 'top.txt'), 'TOP_LEVEL')
  fs.writeFileSync(path.join(ws.projectRoot, 'sse.mjs'), 'ROOT_SSE')
  fs.writeFileSync(path.join(adapterDir, 'sse.mjs'), 'ADAPTER_SSE')
  fs.writeFileSync(path.join(baseSecret, 'key.txt'), 'BASE_SECRET')
  fs.writeFileSync(path.join(scopeSecret, 'token.txt'), 'SCOPE_SECRET')

  let submittedPolicy = null
  const host = createOpencodeHost(
    { ...ws, direct: { runtime: { privateReadRoots: [baseSecret] } } },
    { sandbox: { confine(_argv, policy) { submittedPolicy = policy } } },
  )
  ws.defer(() => host.storage.close())

  const scope = await host.tools.createExecutionScope({
    allowedTools: ['read', 'write', 'bash'],
    config: {
      direct: {
        runtime: {
          cwd: 'adapter',
          privateReadRoots: [scopeSecret],
        },
      },
    },
  })
  ws.defer(() => scope.dispose())

  // Relative path resolves against scope cwd (adapter/), NOT projectRoot
  const relRead = await scope.executeTool({ name: 'read', args: { filePath: 'sse.mjs' } })
  assert.equal(relRead.content, 'ADAPTER_SSE')

  // Project-relative path inside scope cwd still resolves cleanly
  const projRelRead = await scope.executeTool({ name: 'read', args: { filePath: 'adapter/sse.mjs' } })
  assert.equal(projRelRead.content, 'ADAPTER_SSE')

  // Escapes outside scope cwd are rejected
  await assert.rejects(scope.executeTool({ name: 'read', args: { filePath: '../top.txt' } }), { code: 'WORKSPACE_PATH_OUTSIDE_PROJECT' })
  await assert.rejects(scope.executeTool({ name: 'read', args: { filePath: path.join(ws.projectRoot, 'top.txt') } }), { code: 'WORKSPACE_PATH_OUTSIDE_PROJECT' })
  await assert.rejects(scope.executeTool({ name: 'write', args: { filePath: '../escape.txt', content: 'nope' } }), { code: 'WORKSPACE_PATH_OUTSIDE_PROJECT' })

  // Scope-only privateReadRoots block BOTH read and write (matching bash)
  await assert.rejects(scope.executeTool({ name: 'read', args: { filePath: 'scope-secret/token.txt' } }), { code: 'WORKSPACE_PRIVATE_PATH_DENIED' })
  await assert.rejects(scope.executeTool({ name: 'read', args: { filePath: 'adapter/scope-secret/token.txt' } }), { code: 'WORKSPACE_PRIVATE_PATH_DENIED' })
  await assert.rejects(scope.executeTool({ name: 'write', args: { filePath: 'scope-secret/new.txt', content: 'nope' } }), { code: 'WORKSPACE_PRIVATE_PATH_DENIED' })

  // Relative write targets scope cwd (adapter/out.txt), not projectRoot/out.txt
  const writeResult = await scope.executeTool({ name: 'write', args: { filePath: 'out.txt', content: 'SCOPE_WRITE_OK' } })
  assert.equal(writeResult.isError, false)
  assert.equal(fs.readFileSync(path.join(adapterDir, 'out.txt'), 'utf8'), 'SCOPE_WRITE_OK')
  assert.equal(fs.existsSync(path.join(ws.projectRoot, 'out.txt')), false)

  // Bash receives matching scope cwd and merged private roots (base + scope)
  try { await scope.executeTool({ name: 'bash', args: { command: 'pwd' } }) }
  catch (e) { assert.equal(e.code, 'DIRECT_SANDBOX_UNAVAILABLE') }
  assert.ok(submittedPolicy)
  assert.equal(submittedPolicy.workspaceRoot, adapterDir)
  assert.ok(submittedPolicy.privateRoots.includes(baseSecret))
  assert.ok(submittedPolicy.privateRoots.includes(scopeSecret))
})

// 3. [P1 #11] Template-only hosts (command feature absent) do not record quoted prose as a human choice
test('[#11] legacy template-only hosts ignore multiline quoted prose and accept only standalone answer commands without emitting guidance', async t => {
  const ws = workspace(t)
  const ctx = context('legacy-session')
  const hooks = await plugin({ directory: ws.projectRoot }, {
    version: '1.16.2',
    compatOverrides: { features: { command: false } },
    config: { storageRoot: ws.storageRoot },
  })
  ws.defer(() => hooks.event({ event: { type: 'server.instance.disposed' } }))

  const onMessage = t.mock.method(UnitFlowOrchestrator.prototype, 'onUserMessage', () => true)
  const first = JSON.parse(await hooks.tool.dynamic_context_workflow.execute({ action: 'start' }, ctx))
  assert.equal(first.result.phase, 'NEEDS_EXECUTION_CHOICE')
  const ticket = /answer ([a-f0-9]{12})/.exec(first.question)[1]

  // Multiline prose quoting `answer <id> 2` on its last line MUST NOT supply an answer
  await hooks['chat.message'](ctx, {
    message: { id: 'prose-quote', role: 'user' },
    parts: [{ type: 'text', text: 'Do not run this yet; I am quoting the prompt:\nanswer ' + ticket + ' 2' }],
  })
  assert.equal(onMessage.mock.callCount(), 1)
  const stillPending = JSON.parse(await hooks.tool.dynamic_context_workflow.execute({ action: 'start' }, ctx))
  assert.equal(stillPending.result.phase, 'NEEDS_EXECUTION_CHOICE')

  // Assistant messages containing an answer line MUST NOT supply an answer
  await hooks['chat.message'](ctx, {
    message: { id: 'assistant-echo', role: 'assistant' },
    parts: [{ type: 'text', text: 'answer ' + ticket + ' 2' }],
  })
  assert.equal(JSON.parse(await hooks.tool.dynamic_context_workflow.execute({ action: 'start' }, ctx)).result.phase, 'NEEDS_EXECUTION_CHOICE')

  // Standalone user answer command IS accepted and does NOT emit a guidance event
  await hooks['chat.message'](ctx, {
    message: { id: 'real-answer', role: 'user' },
    parts: [{ type: 'text', text: '/task-graph answer ' + ticket + ' 2' }],
  })
  assert.equal(onMessage.mock.callCount(), 1, 'standalone answer command must not emit a guidance event')
  const accepted = JSON.parse(await hooks.tool.dynamic_context_workflow.execute({ action: 'start' }, ctx))
  assert.equal(accepted.afterPlanning, 'await_approval')
})

// 4. [P1 #12] First guidance message after reattachment is delivered (not dropped)
test('[#12] first user guidance message after reattachment to a persisted adopted workflow reaches onUserMessage', async t => {
  const ws = workspace(t)
  const sid = 'reattach-session'
  const ctx = context(sid)

  // Adopt workflow in first plugin instance
  const hooks1 = await plugin(
    { directory: ws.projectRoot },
    {
      version: '1.19.6',
      config: { storageRoot: ws.storageRoot },
      askUser: async () => ({ selected: ['await_approval'] }),
    },
  )
  const started = JSON.parse(await hooks1.tool.dynamic_context_workflow.execute({ action: 'start' }, ctx))
  assert.equal(started.afterPlanning, 'await_approval')
  await hooks1.dispose()

  // Fresh runtime: cold unadopted session still returns null without creating storage
  const freshRuntime = createRuntime({ directory: ws.projectRoot }, { config: { storageRoot: ws.storageRoot } }, async () => null)
  ws.defer(() => freshRuntime({ op: 'dispose' }))
  const unadoptedMsg = { id: 'm0', messageId: 'm0', seq: 1, kind: 'user', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'hello' }] }
  assert.equal(await freshRuntime({ op: 'message', sid: 'never-adopted', args: unadoptedMsg }), null)

  // Fresh runtime: FIRST message to adopted persisted session MUST reattach and invoke onUserMessage
  const calls = []
  const spy = t.mock.method(UnitFlowOrchestrator.prototype, 'onUserMessage', function (targetSid, msg) {
    calls.push({ targetSid, id: msg.id })
    return true
  })
  const firstMsg = { id: 'm-first', messageId: 'm-first', seq: 2, kind: 'user', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'adjust scope' }] }
  const res = await freshRuntime({ op: 'message', sid, args: firstMsg })
  assert.equal(res, true)
  assert.deepEqual(calls, [{ targetSid: sid, id: 'm-first' }])
  spy.mock.restore()

  // Also verify via fresh plugin instance chat.message hook directly after reload
  const hooks2 = await plugin({ directory: ws.projectRoot }, { version: '1.19.6', config: { storageRoot: ws.storageRoot } })
  ws.defer(() => hooks2.dispose())
  const hookCalls = []
  t.mock.method(UnitFlowOrchestrator.prototype, 'onUserMessage', function (targetSid, msg) {
    hookCalls.push({ targetSid, id: msg.id })
    return true
  })
  await hooks2['chat.message'](ctx, {
    message: { id: 'm-hook-first', role: 'user' },
    parts: [{ type: 'text', text: 'first guidance after reload' }],
  })
  assert.deepEqual(hookCalls, [{ targetSid: sid, id: 'm-hook-first' }])
})

// 5. [P1 #13] In-flight call held in session.get() cannot create a new engine after plugin dispose()
test('[#13] in-flight execute held at session.get() cannot open a new engine after dispose()', async t => {
  const ws = workspace(t)
  const gate = Promise.withResolvers()
  const entered = Promise.withResolvers()
  const input = {
    directory: ws.projectRoot,
    client: {
      session: {
        get: () => { entered.resolve(); return gate.promise },
        messages: async () => ({ data: [] }),
      },
    },
  }
  const hooks = await plugin(input, { version: '1.19.6', config: { storageRoot: ws.storageRoot } })

  const inFlight = hooks.tool.dynamic_context_status.execute({}, context('leak-check'))
  await entered.promise

  // Dispose while session.get() is still unresolved; dispose() must finish immediately
  await hooks.dispose()
  await assert.rejects(inFlight, { code: 'OPENCODE_RUNTIME_DISPOSED' })

  // Release session.get() AFTER dispose() returned
  gate.resolve({ data: { parentID: null } })
  await new Promise(resolve => setImmediate(resolve))

  // No session directory or SQLite DB was created for 'leak-check'
  const files = fs.readdirSync(ws.storageRoot, { recursive: true })
  assert.equal(files.some(name => String(name).endsWith('.sqlite')), false)

  // Subsequent tool execute after dispose() also rejects without opening an engine
  await assert.rejects(hooks.tool.dynamic_context_status.execute({}, context('leak-check-2')), { code: 'OPENCODE_RUNTIME_DISPOSED' })
  // Second dispose is cleanly idempotent
  await hooks.dispose()
})

// 6. [P2 #23] Empty options {} on SQLite-backed evidence helpers
test('[#23] SQLite-backed readArtifactIdentity/artifactProof/artifactCurrentIdentity accept {} and reject invalid maxBytes', async t => {
  const ws = workspace(t)
  const host = createOpencodeHost({ ...ws, storageFormat: 'sqlite' })
  ws.defer(() => host.storage.close())

  const ref = host.storage.blobs.writeBytes('records/proof.txt', Buffer.from('verified payload'))
  const rel = { ...ref, ref: 'records/proof.txt' }

  for (const opts of [{}, { maxBytes: undefined }, undefined, null]) {
    const id = readArtifactIdentity(ws.directory, rel, undefined, opts)
    assert.equal(id.sha256, ref.sha256)
    const proof = artifactProof(ws.directory, rel, undefined, opts)
    assert.equal(proof.sha256, ref.sha256)
    const current = artifactCurrentIdentity(ws.directory, rel, undefined, opts)
    assert.equal(current.status, 'UNCHANGED')
    assert.equal(current.currentSha256, ref.sha256)
  }

  for (const bad of [{ maxBytes: 0 }, { maxBytes: -1 }, { maxBytes: 1.5 }, { maxBytes: '10' }]) {
    assert.throws(() => readArtifactIdentity(ws.directory, rel, undefined, bad), { code: 'ARTIFACT_BYTE_POLICY_INVALID' })
    assert.throws(() => artifactProof(ws.directory, rel, undefined, bad), { code: 'ARTIFACT_BYTE_POLICY_INVALID' })
    assert.throws(() => artifactCurrentIdentity(ws.directory, rel, undefined, bad), { code: 'ARTIFACT_BYTE_POLICY_INVALID' })
  }
  assert.throws(() => artifactProof(ws.directory, rel, undefined, { maxBytes: 4 }), { code: 'ARTIFACT_BYTE_LIMIT' })
})

// 7. [P2 #26] UTF-16 surrogate pair pagination with limit: 1 makes strict forward progress
test('[#26] readTextPage with limit: 1 advances through UTF-16 surrogate pairs without stalling', t => {
  const ws = workspace(t)
  const w = createWorkspace(ws)
  fs.writeFileSync(path.join(ws.projectRoot, 'emoji.txt'), '😀')
  fs.writeFileSync(path.join(ws.projectRoot, 'mixed.txt'), 'a😀b😀')

  const single = w.readTextPage('emoji.txt', { offset: 0, limit: 1 })
  assert.equal(single.start, 0)
  assert.equal(single.end, 2)
  assert.equal(single.next, null)
  assert.equal(single.text, '😀')
  assert.equal(single.count, 2)

  const pieces = []
  let offset = 0
  for (let steps = 0; steps < 10; steps++) {
    const page = w.readTextPage('mixed.txt', { offset, limit: 1 })
    assert.ok(page.end > page.start, 'pagination must strictly advance')
    pieces.push(page.text)
    if (page.next === null) break
    assert.ok(page.next > offset)
    offset = page.next
  }
  assert.deepEqual(pieces, ['a', '😀', 'b', '😀'])
})

// 8. [P2 #27] Tools adapter honors danger-full-access while enforcing read-only in plan/readOnly scopes
test('[#27] tools adapter preserves danger-full-access and enforces read-only when planMode or spec.readOnly is set', async t => {
  const ws = workspace(t)
  let observedMode = null
  let planMode = false
  const host = createOpencodeHost(
    { ...ws, direct: { runtime: { sandboxMode: 'danger-full-access' } } },
    {
      authority: () => ({ sessionId: 'controller', planMode }),
      sandbox: { confine(_argv, policy) { observedMode = policy.mode } },
    },
  )
  ws.defer(() => host.storage.close())

  // 1) Explicit config danger-full-access in non-plan scope
  const fullScope = await host.tools.createExecutionScope({ allowedTools: ['bash'] })
  ws.defer(() => fullScope.dispose())
  try { await fullScope.executeTool({ name: 'bash', args: { command: 'true' } }) }
  catch (e) { assert.equal(e.code, 'DIRECT_SANDBOX_UNAVAILABLE') }
  assert.equal(observedMode, 'danger-full-access')

  // 2) Explicit spec.config danger-full-access on default host
  observedMode = null
  const defaultHost = createOpencodeHost(ws, { sandbox: { confine(_argv, policy) { observedMode = policy.mode } } })
  ws.defer(() => defaultHost.storage.close())
  const specFull = await defaultHost.tools.createExecutionScope({
    allowedTools: ['bash'],
    config: { direct: { runtime: { sandboxMode: 'danger-full-access' } } },
  })
  ws.defer(() => specFull.dispose())
  try { await specFull.executeTool({ name: 'bash', args: { command: 'true' } }) }
  catch (e) { assert.equal(e.code, 'DIRECT_SANDBOX_UNAVAILABLE') }
  assert.equal(observedMode, 'danger-full-access')

  // 3) spec.readOnly overrides danger-full-access to read-only
  observedMode = null
  const roScope = await host.tools.createExecutionScope({ allowedTools: ['bash', 'write'], readOnly: true })
  ws.defer(() => roScope.dispose())
  await assert.rejects(roScope.executeTool({ name: 'write', args: { filePath: 'a.txt', content: 'x' } }), { code: 'WORKSPACE_READ_ONLY' })
  try { await roScope.executeTool({ name: 'bash', args: { command: 'true' } }) }
  catch (e) { assert.equal(e.code, 'DIRECT_SANDBOX_UNAVAILABLE') }
  assert.equal(observedMode, 'read-only')

  // 4) planMode overrides danger-full-access to read-only
  planMode = true
  observedMode = null
  const planScope = await host.tools.createExecutionScope({ allowedTools: ['bash', 'write'] })
  ws.defer(() => planScope.dispose())
  await assert.rejects(planScope.executeTool({ name: 'write', args: { filePath: 'a.txt', content: 'x' } }), { code: 'WORKSPACE_READ_ONLY' })
  try { await planScope.executeTool({ name: 'bash', args: { command: 'true' } }) }
  catch (e) { assert.equal(e.code, 'DIRECT_SANDBOX_UNAVAILABLE') }
  assert.equal(observedMode, 'read-only')
})

// 9. [P2 #33] scope.dispose() cancels in-flight Core tool via combined AbortSignal
test('[#33] scope.dispose() aborts an in-flight Core tool with SCOPE_CLOSED', async t => {
  const ws = workspace(t)
  const host = createOpencodeHost(ws)
  ws.defer(() => host.storage.close())

  const started = Promise.withResolvers()
  let observedSignal = null
  const scope = await host.tools.createExecutionScope({
    allowedTools: ['slow_core'],
    coreTools: [{
      name: 'slow_core',
      description: 'Slow core tool',
      parameters: { type: 'object', properties: {} },
      execute(_args, ctx) {
        observedSignal = ctx.signal
        started.resolve()
        return new Promise((_resolve, reject) => {
          ctx.signal.addEventListener('abort', () => reject(ctx.signal.reason), { once: true })
        })
      },
    }],
  })

  const callerController = new AbortController()
  const running = scope.executeTool({ name: 'slow_core', args: {} }, { signal: callerController.signal })
  await started.promise
  scope.dispose()

  await assert.rejects(running, err => err?.code === 'SCOPE_CLOSED')
  assert.equal(observedSignal.aborted, true)
  assert.equal(observedSignal.reason?.code, 'SCOPE_CLOSED')
  assert.equal(callerController.signal.aborted, false)
})

// 10. [P2 #34] SSE handles standalone \r, split \r\n across chunks, and discards unterminated trailing event at EOF
test('[#34] SSE parses standalone CR, split CRLF across chunks, and rejects unterminated EOF events', async () => {
  const frame = JSON.stringify({ choices: [{ index: 0, delta: { content: 'hello' }, finish_reason: 'stop' }] })

  // Standalone \r delimiters
  const crRes = chunkedResponse(['data: ' + frame + '\r\rdata: [DONE]\r\r'])
  const crResult = await readCompletion(crRes, { signal: new AbortController().signal, direct: {}, maxResponseBytes: null })
  assert.equal(crResult.text, 'hello')

  // Split \r\n across 1-byte chunks
  const crlfStream = 'data: ' + frame + '\r\n\r\ndata: [DONE]\r\n\r\n'
  const splitRes = chunkedResponse([...crlfStream])
  const splitResult = await readCompletion(splitRes, { signal: new AbortController().signal, direct: {}, maxResponseBytes: null })
  assert.equal(splitResult.text, 'hello')

  // Unterminated final [DONE] without blank line at EOF MUST be discarded -> DIRECT_INCOMPLETE_SSE
  for (const unterminated of [
    'data: ' + frame + '\n\ndata: [DONE]',
    'data: ' + frame + '\n\ndata: [DONE]\n',
    'data: ' + frame + '\r\n\r\ndata: [DONE]\r\n',
  ]) {
    await assert.rejects(
      readCompletion(chunkedResponse([unterminated]), { signal: new AbortController().signal, direct: {}, maxResponseBytes: null }),
      { code: 'DIRECT_INCOMPLETE_SSE' },
    )
  }
})

// 11. [P2 #35] SSE media-type check is case-insensitive and rejects substring spoofs
test('[#35] SSE media-type check accepts mixed-case text/event-stream and rejects text/event-streaming', async () => {
  assert.equal(isEventStreamContentType('Text/Event-Stream; charset=utf-8'), true)
  assert.equal(isEventStreamContentType('TEXT/EVENT-STREAM'), true)
  assert.equal(isEventStreamContentType('text/event-streaming'), false)
  assert.equal(isEventStreamContentType('application/json; note=text/event-stream'), false)

  const frame = JSON.stringify({ choices: [{ index: 0, delta: { content: 'ok' }, finish_reason: 'stop' }] })
  const mixed = chunkedResponse(['data: ' + frame + '\n\ndata: [DONE]\n\n'], { 'content-type': 'Text/Event-Stream; charset=utf-8' })
  assert.equal((await readCompletion(mixed, { signal: new AbortController().signal, direct: {}, maxResponseBytes: null })).text, 'ok')

  const spoof = chunkedResponse(['data: ' + frame + '\n\ndata: [DONE]\n\n'], { 'content-type': 'text/event-streaming' })
  await assert.rejects(
    readCompletion(spoof, { signal: new AbortController().signal, direct: {}, maxResponseBytes: null }),
    { code: 'DIRECT_EXPECTED_SSE' },
  )
})

// 12. [P2 #36] Non-object abort reason (primitive string) does not throw TypeError in SSE or LLM adapter
test('[#36] primitive string abort reason preserves cancellation identity without TypeError', async () => {
  const ctl = new AbortController()
  const started = Promise.withResolvers()
  const response = new Response(new ReadableStream({
    pull() { started.resolve() },
    cancel() {},
  }), { status: 200, headers: { 'content-type': 'text/event-stream' } })

  const pending = readCompletion(response, { signal: ctl.signal, direct: {}, maxResponseBytes: null })
  await started.promise
  ctl.abort('user stopped')

  const caught = await pending.catch(err => err)
  assert.strictEqual(caught, 'user stopped')

  // Also test createLlm().complete() catch path with primitive string abort reason
  const llmCtl = new AbortController()
  const llm = createLlm({ direct: { endpoint: 'http://127.0.0.1:1/v1/chat/completions' } })
  llmCtl.abort('user stopped')
  const llmCaught = await llm.complete({ model: 'demo', messages: [] }, { signal: llmCtl.signal }).catch(err => err)
  assert.strictEqual(llmCaught, 'user stopped')
})

// 13. [P2 #37] Cancellation interrupts stalled SDK session.get() before tool execution
test('[#37] aborting ctx.abort immediately cancels stalled SDK session.get() history lookup', async t => {
  const ws = workspace(t)
  let capturedSignal = null
  const entered = Promise.withResolvers()
  const input = {
    directory: ws.projectRoot,
    client: {
      session: {
        get(params, opts) {
          capturedSignal = params?.signal ?? opts?.signal ?? null
          entered.resolve()
          return new Promise(() => {})
        },
        messages: () => new Promise(() => {}),
      },
    },
  }
  const hooks = await plugin(input, { version: '1.19.6', config: { storageRoot: ws.storageRoot } })
  ws.defer(() => hooks.dispose())

  const ctl = new AbortController()
  const running = hooks.tool.dynamic_context_status.execute({}, context('stalled-session', ctl.signal))
  await entered.promise
  assert.ok(capturedSignal, 'session.get must receive an AbortSignal')

  const cancelError = Object.assign(new Error('USER_CANCELLED'), { code: 'USER_CANCELLED' })
  ctl.abort(cancelError)

  const settled = await Promise.race([
    running.catch(err => err),
    new Promise(resolve => setImmediate(() => resolve('HUNG'))),
  ])
  assert.equal(settled, cancelError)
  assert.equal(capturedSignal.aborted, true)
})

// 14. [P2 #38] IPC preserves cancellation reason (Error code/message/name and primitive strings)
test('[#38] IPC serializes and reconstructs cancellation reasons including SCOPE_CLOSED and primitive strings', async () => {
  const { left, right } = pairChannels()
  const observedReasons = []
  connect(left, (_value, signal) => new Promise((_resolve, reject) => {
    signal.addEventListener('abort', () => {
      observedReasons.push(signal.reason)
      reject(signal.reason)
    }, { once: true })
  }))
  const call = connect(right, assert.fail)

  // Error reason with code
  const ctl1 = new AbortController()
  const p1 = call('op1', ctl1.signal)
  await new Promise(resolve => setImmediate(resolve))
  const scopeErr = Object.assign(new Error('SCOPE_CLOSED'), { code: 'SCOPE_CLOSED' })
  ctl1.abort(scopeErr)
  await assert.rejects(p1, err => err === scopeErr)
  await new Promise(resolve => setImmediate(resolve))
  assert.equal(observedReasons.length, 1)
  assert.equal(observedReasons[0].code, 'SCOPE_CLOSED')
  assert.equal(observedReasons[0].message, 'SCOPE_CLOSED')

  // Primitive string reason
  const ctl2 = new AbortController()
  const p2 = call('op2', ctl2.signal)
  await new Promise(resolve => setImmediate(resolve))
  ctl2.abort('user stopped')
  assert.strictEqual(await p2.catch(e => e), 'user stopped')
  await new Promise(resolve => setImmediate(resolve))
  assert.strictEqual(observedReasons[1], 'user stopped')
})

// 15. [P2 #39] IPC preserves provider correlation metadata (endpoint, serverRequestId, requestId, statusCode, cause)
test('[#39] IPC error serialization preserves endpoint, serverRequestId, requestId, statusCode, and safe cause', async () => {
  const { left, right } = pairChannels()
  connect(left, () => {
    const cause = Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' })
    throw Object.assign(new Error('provider failed'), {
      code: 'DIRECT_HTTP_STATUS_502',
      httpStatus: 502,
      statusCode: 502,
      endpoint: 'https://api.example.test/v1/chat/completions',
      serverRequestId: 'srv_req_99',
      requestId: 'client_req_42',
      cause,
    })
  })
  const call = connect(right, assert.fail)
  await assert.rejects(call('complete'), err => {
    assert.equal(err.code, 'DIRECT_HTTP_STATUS_502')
    assert.equal(err.httpStatus, 502)
    assert.equal(err.statusCode, 502)
    assert.equal(err.endpoint, 'https://api.example.test/v1/chat/completions')
    assert.equal(err.serverRequestId, 'srv_req_99')
    assert.equal(err.requestId, 'client_req_42')
    assert.equal(err.cause?.message, 'socket hang up')
    assert.equal(err.cause?.code, 'ECONNRESET')
    return true
  })
})

// 16. [P2 #40] Worker disconnect awaits runtime.dispose() before exiting
test('[#40] worker disconnect awaits runtime.dispose() and engine.close() before process exit', async t => {
  const ws = workspace(t)
  const marker = path.join(ws.base, 'dispose-completed.txt')
  const workerUrl = pathToFileURL(path.join(rootDir, 'adapter/worker.mjs')).href
  const script = `
    import fs from 'node:fs'
    import { UnitFlowEngine } from 'unitflow-core'
    const originalClose = UnitFlowEngine.prototype.close
    UnitFlowEngine.prototype.close = async function (...args) {
      await new Promise(resolve => setTimeout(resolve, 60))
      const res = await originalClose.apply(this, args)
      fs.writeFileSync(${JSON.stringify(marker)}, 'closed')
      return res
    }
    await import(${JSON.stringify(workerUrl)})
  `
  const child = spawn(process.execPath, ['--input-type=module', '-e', script], {
    cwd: rootDir,
    stdio: ['ignore', 'ignore', 'pipe', 'ipc'],
  })
  let stderr = ''
  child.stderr.on('data', chunk => { stderr += chunk })
  t.after(() => { if (child.exitCode === null) child.kill('SIGKILL') })

  const invoke = connect(child, async () => null)
  await invoke({
    op: 'init',
    input: { directory: ws.projectRoot, worktree: ws.projectRoot, project: { id: 'p' } },
    options: { config: { storageRoot: ws.storageRoot }, rawDirect: false, exactMeter: false },
  })
  // Open a live engine inside the worker
  const status = await invoke({ op: 'execute', sid: 'worker-sid', state: {}, name: 'dynamic_context_status', args: {}, invocation: 'inv-1' })
  assert.equal(status.revision, 0)
  assert.equal(fs.existsSync(marker), false)

  // Disconnect WITHOUT sending op: 'dispose'
  const exitPromise = once(child, 'exit')
  child.disconnect()
  const [exitCode] = await exitPromise
  assert.equal(exitCode, 0, stderr)
  assert.equal(fs.existsSync(marker), true, 'worker must await runtime.dispose() / engine.close() before exiting on disconnect')
  assert.equal(fs.readFileSync(marker, 'utf8'), 'closed')
})

// 17. [P2 #41] Pending displayed question can be answered across plugin reload (in-process and worker mode)
for (const nodeWorker of [false, true]) {
  test(`[#41] pending displayed question can be answered across plugin reload (nodeWorker=${nodeWorker})`, async t => {
    const ws = workspace(t)
    const ctx = context('reload-human')
    const options = { version: '1.19.6', nodeWorker, config: { storageRoot: ws.storageRoot } }

    const hooks1 = await plugin({ directory: ws.projectRoot }, options)
    const first = JSON.parse(await hooks1.tool.dynamic_context_workflow.execute({ action: 'start' }, ctx))
    assert.equal(first.result.phase, 'NEEDS_EXECUTION_CHOICE')
    const ticket = /answer ([a-f0-9]{12})/.exec(first.question)[1]
    await hooks1.dispose()

    // Reload brand-new plugin instance
    const hooks2 = await plugin({ directory: ws.projectRoot }, options)
    ws.defer(() => hooks2.dispose())

    // Wrong session, wrong fingerprint, invalid option index all rejected
    const badOut1 = { parts: [] }
    await hooks2['command.execute.before']({ sessionID: 'wrong-session', command: 'task-graph', arguments: 'answer ' + ticket + ' 2' }, badOut1)
    assert.doesNotMatch(badOut1.parts[0].text, /user answered/)

    const badOut2 = { parts: [] }
    await hooks2['command.execute.before']({ ...ctx, command: 'task-graph', arguments: 'answer deadbeef0000 2' }, badOut2)
    assert.doesNotMatch(badOut2.parts[0].text, /user answered/)

    const badOut3 = { parts: [] }
    await hooks2['command.execute.before']({ ...ctx, command: 'task-graph', arguments: 'answer ' + ticket + ' 99' }, badOut3)
    assert.doesNotMatch(badOut3.parts[0].text, /user answered/)

    // Valid answer for exact session + fingerprint + choice succeeds across reload
    const okOut = { parts: [] }
    await hooks2['command.execute.before']({ ...ctx, command: 'task-graph', arguments: 'answer ' + ticket + ' 2' }, okOut)
    assert.match(okOut.parts[0].text, /user answered/)

    const resumed = JSON.parse(await hooks2.tool.dynamic_context_workflow.execute({ action: 'start' }, ctx))
    assert.equal(resumed.afterPlanning, 'await_approval')
  })
}

// 18. [P2 #42] Raw LLM bridge forwards onDelta, onProgress, and onTransportEvent (in-process and worker IPC)
for (const nodeWorker of [false, true]) {
  test(`[#42] raw LLM bridge forwards onDelta, onProgress, and onTransportEvent (nodeWorker=${nodeWorker})`, async t => {
    const ws = workspace(t)
    const directClient = {
      capabilities: { rawReasoning: true, exactUsage: true },
      async complete(_payload, options) {
        options.onTransportEvent?.({ httpStatus: 200, serverRequestId: 'srv_cb_1', endpoint: 'https://raw.example.test/v1' })
        options.onDelta?.({ text: 'hel', reasoning: 'plan', tools: [] })
        options.onDelta?.({ text: 'lo', reasoning: '', tools: [] })
        options.onProgress?.({ responseId: 'resp_cb_1', usage: { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 }, finish: 'stop', outputBytes: 9 })
        return {
          responseId: 'resp_cb_1',
          finish: 'stop',
          text: 'hello',
          reasoning: 'plan',
          usage: { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 },
          message: { role: 'assistant', content: 'hello', reasoning_content: 'plan' },
        }
      },
    }

    if (!nodeWorker) {
      const received = { transport: [], deltas: [], progress: [] }
      const hooks = await plugin(
        { directory: ws.projectRoot },
        { version: '1.19.6', nodeWorker: false, config: { storageRoot: ws.storageRoot }, directClient },
      )
      ws.defer(() => hooks.dispose())
      t.mock.method(UnitFlowOrchestrator.prototype, 'control', async function (sid) {
        const host = this.runnerFor(sid).host
        const res = await host.llm.complete({ model: 'demo', messages: [] }, {
          role: 'executor',
          purpose: 'task',
          signal: new AbortController().signal,
          onTransportEvent: ev => received.transport.push(ev),
          onDelta: d => received.deltas.push(d),
          onProgress: p => received.progress.push(p),
        })
        return { phase: 'CALLBACKS_OK', res }
      })
      const out = JSON.parse(await hooks.tool.dynamic_context_workflow.execute({ action: 'status' }, context()))
      assert.equal(out.phase, 'CALLBACKS_OK')
      assert.deepEqual(received.transport, [{ httpStatus: 200, serverRequestId: 'srv_cb_1', endpoint: 'https://raw.example.test/v1' }])
      assert.deepEqual(received.deltas, [
        { text: 'hel', reasoning: 'plan', tools: [] },
        { text: 'lo', reasoning: '', tools: [] },
      ])
      assert.equal(received.progress.length, 1)
      assert.equal(received.progress[0].responseId, 'resp_cb_1')
    } else {
      // Exercise worker IPC end-to-end with real child process running worker.mjs
      const workerUrl = pathToFileURL(path.join(rootDir, 'adapter/worker.mjs')).href
      const script = `
        import { UnitFlowOrchestrator } from 'unitflow-core'
        UnitFlowOrchestrator.prototype.control = async function (sid) {
          const host = this.runnerFor(sid).host
          const received = { transport: [], deltas: [], progress: [] }
          const res = await host.llm.complete({ model: 'demo', messages: [] }, {
            role: 'executor',
            purpose: 'task',
            signal: new AbortController().signal,
            onTransportEvent: ev => received.transport.push(ev),
            onDelta: d => received.deltas.push(d),
            onProgress: p => received.progress.push(p),
          })
          return { phase: 'WORKER_CALLBACKS_OK', received, text: res.text }
        }
        await import(${JSON.stringify(workerUrl)})
      `
      const child = spawn(process.execPath, ['--input-type=module', '-e', script], {
        cwd: rootDir,
        stdio: ['ignore', 'ignore', 'pipe', 'ipc'],
      })
      t.after(() => { if (child.exitCode === null) child.kill('SIGKILL') })
      const invoke = connect(child, ({ kind, data }, signal) => {
        if (kind === 'rawComplete') {
          const cb = data.callbacks ?? {}
          return directClient.complete(data.payload, {
            ...data.options,
            onDelta: cb.onDelta,
            onProgress: cb.onProgress,
            onTransportEvent: cb.onTransportEvent,
            signal,
          })
        }
        return null
      })
      await invoke({
        op: 'init',
        input: { directory: ws.projectRoot, worktree: ws.projectRoot, project: { id: 'p' } },
        options: { config: { storageRoot: ws.storageRoot }, rawDirect: true, exactMeter: false },
      })
      const out = await invoke({
        op: 'execute',
        sid: 'controller',
        state: {},
        name: 'dynamic_context_workflow',
        args: { action: 'status' },
        invocation: 'inv-cb',
      })
      await invoke({ op: 'dispose' })
      child.disconnect()
      assert.equal(out.phase, 'WORKER_CALLBACKS_OK')
      assert.equal(out.text, 'hello')
      assert.deepEqual(out.received.transport, [{ httpStatus: 200, serverRequestId: 'srv_cb_1', endpoint: 'https://raw.example.test/v1' }])
      assert.deepEqual(out.received.deltas, [
        { text: 'hel', reasoning: 'plan', tools: [] },
        { text: 'lo', reasoning: '', tools: [] },
      ])
      assert.equal(out.received.progress.length, 1)
      assert.equal(out.received.progress[0].responseId, 'resp_cb_1')
    }
  })
}

// 19. [P2 #43] tui.mjs displays GRAPH_RECOVERY_REQUIRED / BOTH_GRAPHS_LOST instead of stale success
test('[#43] tui.mjs surfaces GRAPH_RECOVERY_REQUIRED / BOTH_GRAPHS_LOST and never falls back to stale completed graph', async () => {
  const completedGraph = {
    nodes: [{ id: 'n1', key: 'work', kind: 'leaf', status: 'COMPLETE' }],
    legalNext: [],
    edges: [],
  }
  const runTui = async newestPart => {
    let dialog
    await tui.tui({
      route: { current: { params: { sessionID: 's1' } } },
      state: {
        session: { messages: () => [{ id: 'm-old' }, { id: 'm-new' }] },
        part: id => id === 'm-old'
          ? [{ type: 'tool', tool: 'dynamic_context_status', state: { status: 'completed', output: JSON.stringify({ taskGraph: completedGraph }) } }]
          : [newestPart],
      },
      command: { register: fn => { fn()[0].onSelect(); return () => {} } },
      ui: { dialog: { replace: fn => fn() }, DialogAlert: input => { dialog = input } },
    })
    return dialog.message
  }

  // Case 1: Core status receipt with GRAPH_RECOVERY_REQUIRED + BOTH_GRAPHS_LOST
  const msg1 = await runTui({
    type: 'tool',
    tool: 'dynamic_context_status',
    state: {
      status: 'completed',
      output: JSON.stringify({
        transport: 'direct',
        busy: false,
        closed: false,
        graphPresence: { state: 'BOTH_GRAPHS_LOST', previouslyCommitted: true, recoveryRequired: true },
        legalNext: [],
        recoveryRequired: true,
        code: 'GRAPH_RECOVERY_REQUIRED',
      }),
    },
  })
  assert.match(msg1, /GRAPH_RECOVERY_REQUIRED/)
  assert.match(msg1, /BOTH_GRAPHS_LOST/)
  assert.doesNotMatch(msg1, /1 \/ 1 units complete/)

  // Case 2: Unhealthy presence state without explicit code field
  const msg2 = await runTui({
    type: 'tool',
    tool: 'dynamic_context_status',
    state: {
      status: 'completed',
      output: JSON.stringify({ graphPresence: { state: 'TASK_GRAPH_LOST', recoveryRequired: true } }),
    },
  })
  assert.match(msg2, /GRAPH_RECOVERY_REQUIRED/)
  assert.match(msg2, /TASK_GRAPH_LOST/)
  assert.doesNotMatch(msg2, /1 \/ 1 units complete/)

  // Case 3: Tool error reporting GRAPH_RECOVERY_REQUIRED
  const msg3 = await runTui({
    type: 'tool',
    tool: 'dynamic_context_status',
    state: { status: 'error', error: 'GRAPH_RECOVERY_REQUIRED: BOTH_GRAPHS_LOST' },
  })
  assert.match(msg3, /GRAPH_RECOVERY_REQUIRED/)
  assert.doesNotMatch(msg3, /1 \/ 1 units complete/)
})
