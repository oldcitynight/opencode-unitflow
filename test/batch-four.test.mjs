// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import fs from 'node:fs'
import path from 'node:path'
import test from 'node:test'
import { UnitFlowOrchestrator, digest } from 'unitflow-core'
import plugin from '../index.mjs'
import { connect } from '../adapter/ipc.mjs'
import { createLlm } from '../adapter/llm-adapter.mjs'
import { createOpencodeHost } from '../adapter/opencode-host.mjs'
import { createRuntime } from '../adapter/runtime.mjs'
import { readCompletion } from '../adapter/sse.mjs'
import { compatibility } from '../compat/opencode-shims.mjs'
import { createTempWorkspace, startMockSseServer } from './fixtures.mjs'

function workspace(t) {
  const ws = createTempWorkspace()
  const cleanups = []
  t.after(async () => {
    try { for (const close of cleanups.reverse()) await close() }
    finally { ws.cleanup() }
  })
  return { ...ws, defer: close => cleanups.push(close) }
}

const context = (sessionID = 'controller') => ({ sessionID, abort: new AbortController().signal })
async function command(hooks, ctx, args) {
  const out = { parts: [] }
  await hooks['command.execute.before']({ ...ctx, command: 'task-graph', arguments: args }, out)
  return out.parts
}
function channel() {
  return Object.assign(new EventEmitter(), { connected: true })
}

test('read and the submitted bash policy exclude private entries throughout the project', async t => {
  const ws = workspace(t)
  const file = name => path.join(ws.projectRoot, name)
  const hidden = ['.git/config', '.opencode/data', 'nested/.GiT/config', 'nested/.agents/data', 'secrets/key',
    'nested/credentials/data', '.env.local', 'sub/.env', 'sub/auth.json', 'credentials.json', 'sub/Token.json',
    'key.pem', 'sub/key.P12', 'opencode.json', 'sub/OpenCode.jsonc', 'visible.txt']
  for (const name of hidden) {
    fs.mkdirSync(path.dirname(file(name)), { recursive: true })
    fs.writeFileSync(file(name), 'fixture')
  }
  let submitted
  const host = createOpencodeHost(ws, { sandbox: { confine(_argv, policy) { submitted = policy } } })
  ws.defer(() => host.storage.close())
  const scope = await host.tools.createExecutionScope({ allowedTools: ['read', 'write', 'bash'] })
  ws.defer(() => scope.dispose())
  for (const name of hidden.slice(0, -1)) {
    await assert.rejects(scope.executeTool({ name: 'read', args: { filePath: name } }), { code: 'WORKSPACE_PRIVATE_PATH_DENIED' })
  }
  await assert.rejects(scope.executeTool({ name: 'write', args: { filePath: 'sub/.env.new', content: '' } }),
    { code: 'WORKSPACE_PRIVATE_PATH_DENIED' })
  assert.equal((await scope.executeTool({ name: 'read', args: { filePath: 'visible.txt' } })).content, 'fixture')
  try {
    assert.equal((await scope.executeTool({ name: 'bash', args: { command: 'echo public' } })).isError, false)
  } catch (e) {
    // Landlock explicitly refuses a nested exclusion when Bubblewrap is unavailable.
    assert.equal(e.code, 'DIRECT_SANDBOX_UNAVAILABLE')
  }
  assert.ok(submitted)
  const excluded = name => submitted.privateRoots.some(dir => file(name) === dir || file(name).startsWith(dir + path.sep))
    || submitted.credentialFiles.includes(file(name))
  for (const name of hidden.slice(0, -1)) assert.ok(excluded(name), name)
  assert.equal(excluded('visible.txt'), false)
})

test('private root aliases and symlinked credentials preserve unrelated public reads and policy generation', async t => {
  const ws = workspace(t)
  const file = name => path.join(ws.projectRoot, name)
  fs.mkdirSync(file('vault'))
  fs.writeFileSync(file('vault/data'), 'fixture')
  fs.symlinkSync(file('vault'), file('via'), 'junction')
  fs.writeFileSync(file('public.txt'), 'ok')
  fs.writeFileSync(file('backing.txt'), 'fixture')
  fs.symlinkSync(file('backing.txt'), file('.env'))
  fs.symlinkSync(file('missing'), file('.env.dangling'))
  fs.symlinkSync(file('.env.loop'), file('.env.loop'))
  fs.symlinkSync(ws.projectRoot, file('.env.back-link'), 'junction')
  let policy
  const host = createOpencodeHost({ ...ws, direct: { runtime: { privateReadRoots: [file('via')] } } },
    { sandbox: { confine(_argv, p) { policy = p } } })
  ws.defer(() => host.storage.close())
  for (const name of ['vault/data', 'via/data', '.env', 'backing.txt']) {
    assert.throws(() => host.workspace.readTextPage(name), { code: 'WORKSPACE_PRIVATE_PATH_DENIED' })
  }
  if (fs.existsSync(file('VAULT'))) assert.throws(() => host.workspace.readTextPage('VAULT/data'), { code: 'WORKSPACE_PRIVATE_PATH_DENIED' })
  assert.equal(host.workspace.readTextPage('public.txt').text, 'ok')
  const scope = await host.tools.createExecutionScope({ allowedTools: ['bash'] })
  ws.defer(() => scope.dispose())
  try { await scope.executeTool({ name: 'bash', args: { command: 'echo public' } }) }
  catch (e) { assert.equal(e.code, 'DIRECT_SANDBOX_UNAVAILABLE') }
  assert.ok(policy.privateRoots.includes(file('vault')))
  assert.ok(policy.credentialFiles.includes(file('backing.txt')))
  assert.ok(!policy.credentialFiles.includes(file('.env')))
})

test('runtime boots through a linked ancestor of a missing store and rejects canonical workspace overlap', async t => {
  const ws = workspace(t)
  const alias = path.join(ws.base, 'mount')
  fs.symlinkSync(ws.storageRoot, alias, 'junction')
  const config = { storageRoot: path.join(alias, 'new-root') }
  const hooks = await plugin({ directory: ws.projectRoot }, { version: '1.19.7', config })
  ws.defer(() => hooks.dispose())
  assert.equal(JSON.parse(await hooks.tool.dynamic_context_status.execute({}, context())).revision, 0)
  const store = path.join(ws.storageRoot, 'new-root')
  assert.ok(fs.existsSync(store))
  const parentLink = path.join(ws.base, 'parent-link')
  fs.symlinkSync(ws.base, parentLink, 'junction')
  assert.throws(() => createOpencodeHost({ ...ws, storageRoot: parentLink, directory: path.join(parentLink, 'storage') }),
    /PRIVATE_STORE_CONTAINS_WORKSPACE/)
  const directoryLink = path.join(ws.storageRoot, 'workflow-alias')
  fs.symlinkSync(ws.projectRoot, directoryLink, 'junction')
  assert.throws(() => createOpencodeHost({ ...ws, directory: directoryLink }), /PRIVATE_STORE_CONTAINS_WORKSPACE/)
})

test('observed credentials stay on their exact origin and mixed-case Authorization is sent once', async t => {
  const local = await startMockSseServer(() => ({ text: 'ok' }))
  const other = await startMockSseServer(() => ({ text: 'ok' }))
  t.after(() => Promise.all([local.close(), other.close()]))
  const host = { provider: 'bound', model: 'demo', baseURL: new URL('/v1', local.endpoint).href,
    apiKey: 'generated-fixture', headers: { Authorization: 'old', authorization: 'replacement', 'X-Provider-Key': 'fixture' } }
  const llm = createLlm({}, { observation: () => host })
  const complete = endpoint => llm.complete({ model: 'demo' }, { route: { endpoint, provider: host.provider } })
  await complete(other.endpoint)
  assert.equal(other.requests[0].headers.authorization, undefined)
  assert.equal(other.requests[0].headers['x-provider-key'], undefined)
  await complete(local.endpoint)
  assert.equal(local.requests[0].headers.authorization, 'Bearer generated-fixture')
  assert.equal(local.requests[0].headers['x-provider-key'], 'fixture')
  host.apiKey = ''
  await complete(local.endpoint)
  assert.equal(local.requests[1].headers.authorization, 'replacement')
  const configured = createLlm({ direct: { endpoint: local.endpoint, apiKeyEnv: 'UNITFLOW_TEST_KEY' } })
  await assert.rejects(configured.complete({ model: 'demo' }, { route: { endpoint: other.endpoint } }),
    /DIRECT_CREDENTIAL_ORIGIN_MISMATCH/)
  assert.equal(other.requests.length, 1)
})

test('IPC abort rejects immediately, sends cancel for the call, and ignores a late response', async () => {
  const peer = channel(), sent = []
  peer.send = msg => sent.push(msg)
  const invoke = connect(peer, assert.fail)
  const ctl = new AbortController()
  const first = invoke('stalled', ctl.signal)
  const reason = new Error('stop')
  ctl.abort(reason)
  assert.deepEqual(sent[1], { type: 'cancel', id: sent[0].id, reason: { message: 'stop', name: 'Error' } })
  // Give a local rejection one event-loop turn, without requiring a peer reply.
  const result = await Promise.race([first.catch(e => e), new Promise(resolve => setImmediate(resolve))])
  assert.equal(result, reason)
  peer.emit('message', { id: sent[0].id, type: 'result', value: 'late' })
  const next = invoke('next')
  peer.emit('message', { id: sent.at(-1).id, type: 'result', value: 'ok' })
  assert.equal(await next, 'ok')
})

test('reverse IPC errors retain HTTP 413, provider and receipt metadata', async () => {
  const left = channel(), right = channel()
  left.send = msg => queueMicrotask(() => right.emit('message', JSON.parse(JSON.stringify(msg))))
  right.send = msg => queueMicrotask(() => left.emit('message', JSON.parse(JSON.stringify(msg))))
  const fields = { name: 'ProviderError', code: 'DIRECT_CONTEXT_LENGTH_EXCEEDED', httpStatus: 413, status: 413,
    retryAfter: 4, probes: [{ tier: 'test' }], details: { limit: 1024 },
    directReceipt: { terminated: false, responseRejected: true }, providerError: { code: 'context_length_exceeded' } }
  connect(left, () => { throw Object.assign(Error('context limit'), fields) })
  const call = connect(right, assert.fail)
  await assert.rejects(call('complete'), error => {
    assert.equal(error.message, 'context limit')
    for (const [key, value] of Object.entries(fields)) assert.deepEqual(error[key], value, key)
    return true
  })
})

test('Core signals reach all five reverse RPCs independently of the outer tool signal', async t => {
  const ws = workspace(t), core = new AbortController(), outer = new AbortController()
  const observed = new Map()
  const dispatch = createRuntime({ directory: ws.projectRoot }, {
    config: { storageRoot: ws.storageRoot }, rawDirect: true, exactMeter: true,
  }, (kind, data, signal) => {
    assert.equal(data.invocation, 'active-call')
    observed.set(kind, signal)
  })
  ws.defer(() => dispatch({ op: 'dispose' }))
  t.mock.method(UnitFlowOrchestrator.prototype, 'control', async function (sid) {
    const host = this.runnerFor(sid).host
    await host.llm.complete({}, { signal: core.signal })
    await host.llm.metering.measureInput({}, { signal: core.signal })
    await host.session.askUser(sid, {}, core.signal)
    await host.ui.publishText(sid, 'test', {}, core.signal)
    fs.writeFileSync(path.join(ws.projectRoot, 'readme'), 'ok')
    const scope = await host.tools.createExecutionScope({ allowedTools: ['read'], signal: core.signal })
    try { await scope.executeTool({ name: 'read', args: { filePath: 'readme' } }) }
    finally {
      core.abort()
      for (const signal of observed.values()) assert.ok(signal.aborted)
      assert.equal(outer.signal.aborted, false)
      scope.dispose()
    }
  })
  await dispatch({ op: 'execute', sid: 'controller', name: 'dynamic_context_workflow', args: { action: 'start' },
    invocation: 'active-call' }, outer.signal)
  assert.deepEqual([...observed.keys()], ['rawComplete', 'measureInput', 'question', 'publish', 'permission'])
})

test('SSE abort interrupts a pending HTTP error read even if cancellation cleanup stalls', async () => {
  const ctl = new AbortController()
  const started = Promise.withResolvers()
  let cancelled
  const response = new Response(new ReadableStream({
    pull() { started.resolve() },
    cancel(reason) { cancelled = reason; return new Promise(() => {}) },
  }), { status: 413 })
  const pending = readCompletion(response, { signal: ctl.signal, direct: {} })
  await started.promise
  ctl.abort(new Error('cancel body'))
  assert.equal(await Promise.race([pending.catch(e => e), new Promise(resolve => setImmediate(resolve))]), ctl.signal.reason)
  assert.equal(cancelled, ctl.signal.reason)
})

test('empty reasoning_content falls back to reasoning for both replay and live deltas', async () => {
  const event = { choices: [{ index: 0, delta: { reasoning_content: '', reasoning: 'retained' }, finish_reason: 'stop' }] }
  const response = new Response('data: ' + JSON.stringify(event) + '\n\ndata: [DONE]\n\n', {
    headers: { 'content-type': 'text/event-stream' },
  })
  const deltas = []
  const result = await readCompletion(response, { signal: new AbortController().signal, direct: {},
    maxResponseBytes: null, onDelta: delta => deltas.push(delta) })
  assert.equal(result.message.reasoning_content, 'retained')
  assert.equal(deltas[0].reasoning, 'retained')
})

test('status leaves the observed route unfrozen and the first mutating call pins the latest model', async t => {
  const ws = workspace(t), ctx = context(), project = digest([ws.projectRoot, null])
  const hooks = await plugin({ directory: ws.projectRoot }, { version: '1.19.7', config: { storageRoot: ws.storageRoot, storageFormat: 'files' } })
  ws.defer(() => hooks.dispose())
  const folder = sid => path.join(ws.storageRoot, project, digest(sid))
  assert.ok(!fs.existsSync(path.join(folder('tool-definitions'), 'workflow.sqlite')))
  const observe = id => hooks['chat.params']({ ...ctx, model: { id, providerID: 'provider', api: { url: 'https://example.test/v1' } } }, {})
  await observe('preview')
  await command(hooks, ctx, 'status')
  await hooks.tool.dynamic_context_status.execute({}, ctx)
  await hooks.tool.dynamic_context_workflow.execute({ action: 'status' }, ctx)
  const file = path.join(folder(ctx.sessionID), 'opencode-route.json')
  assert.equal(fs.existsSync(file), false)
  await observe('selected')
  await hooks.tool.dynamic_context_workflow.execute({ action: 'start' }, ctx)
  assert.equal(JSON.parse(fs.readFileSync(file)).model, 'selected')
})

test('an abandoned command, failed setup, or cancelled worker question leaves native tools available', async t => {
  const ws = workspace(t), ctx = context()
  const entered = Promise.withResolvers()
  let callbackSignal, fail = true
  const options = { version: '1.19.7', nodeWorker: true, config: { storageRoot: ws.storageRoot },
    askUser(_sid, _question, signal) {
      if (fail) throw Error('setup failed')
      callbackSignal = signal
      entered.resolve()
      return new Promise(() => {})
    } }
  const input = { directory: ws.projectRoot }
  const hooks = await plugin(input, options)
  ws.defer(() => hooks.dispose())
  assert.ok(!fs.readdirSync(ws.storageRoot, { recursive: true }).some(name => name.endsWith('.sqlite')))
  const before = tool => hooks['tool.execute.before']({ ...ctx, tool, callID: 'setup' })
  await command(hooks, ctx, 'abandoned')
  await before('bash')
  await before('dynamic_context_workflow')
  await assert.rejects(hooks.tool.dynamic_context_workflow.execute({ action: 'start' }, { ...ctx, callID: 'setup' }), /setup failed/)
  await before('bash')
  fail = false
  const ctl = new AbortController()
  const start = hooks.tool.dynamic_context_workflow.execute({ action: 'start' }, { ...ctx, abort: ctl.signal })
  await entered.promise
  ctl.abort(new Error('cancel setup'))
  await assert.rejects(start, /cancel setup/)
  assert.ok(callbackSignal.aborted)
  await before('bash')
  const reopened = await plugin({ ...input }, options)
  try { await reopened['tool.execute.before']({ ...ctx, tool: 'bash' }) }
  finally { await reopened.dispose() }
})

test('answer command injects synthetic instructions without sending a user guidance event', async t => {
  const ws = workspace(t), ctx = context()
  const hooks = await plugin({ directory: ws.projectRoot }, { version: '1.19.7', config: { storageRoot: ws.storageRoot } })
  ws.defer(() => hooks.dispose())
  const messages = t.mock.method(UnitFlowOrchestrator.prototype, 'onUserMessage', () => {})
  const first = JSON.parse(await hooks.tool.dynamic_context_workflow.execute({ action: 'start' }, ctx))
  const args = /answer [a-f0-9]{12}/.exec(first.question)[0] + ' 2'
  const parts = await command(hooks, ctx, args)
  assert.equal(parts[0].synthetic, true)
  assert.match(parts[0].text, /user answered/)
  const config = {}
  await hooks.config(config)
  parts.unshift({ type: 'text', text: config.command['task-graph'].template.replace('$ARGUMENTS', args) })
  await hooks['chat.message'](ctx, { message: { id: 'answer', role: 'user' }, parts })
  assert.equal(messages.mock.callCount(), 0)
  await hooks['chat.message'](ctx, { message: { id: 'user', role: 'user' }, parts: [{ type: 'text', text: 'new guidance' }] })
  assert.equal(messages.mock.callCount(), 1)
})

test('forward patch and dev versions keep the supported line features and known boundaries', () => {
  for (const version of ['1.19.7', '1.19.7-dev.1+build.20', '1.19.6-rc.1']) {
    assert.deepEqual(compatibility(version).features, compatibility('1.19.6').features)
  }
  for (const version of ['1.20.0', '1.14.16', '1.4.4', '1.19.07', '1.19.7-dev.01', '1.19.7-']) {
    assert.throws(() => compatibility(version), /Unsupported OpenCode/)
  }
})
