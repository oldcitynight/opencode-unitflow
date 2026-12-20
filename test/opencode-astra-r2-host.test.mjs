// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { EventEmitter, once } from 'node:events'
import fs from 'node:fs'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { UnitFlowEngine, UnitFlowOrchestrator, createControlToolSpecs, digest } from 'unitflow-core'
import plugin from '../index.mjs'
import { connect } from '../adapter/ipc.mjs'
import { createOpencodeHost } from '../adapter/opencode-host.mjs'
import { createRuntime } from '../adapter/runtime.mjs'
import { resolveBashCommand, resolveScopedPath, resolveWindowsShellExecutable } from '../adapter/tools-adapter.mjs'
import { createTempWorkspace } from './fixtures.mjs'

const rootDir = fileURLToPath(new URL('../', import.meta.url))
const LIFECYCLE_RECORD = 'plugin:dsh-dynamic-context/lifecycle-v1'
const COMMAND_PROMPT = 'Use the UnitFlow control tools for this task. Read dynamic_context_status and use dynamic_context_workflow for the managed lifecycle.'

function workspace(t) {
  const ws = createTempWorkspace('opencode-astra-r2-')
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
        title: 'Plan Approval Test Workflow',
        nodes: [
          { key: 'root', kind: 'container', label: 'Root' },
          { key: 'work', kind: 'leaf', label: 'Work', parent: 'root' },
        ],
        edges: [],
      },
      contextGraph: {
        nodes: [{ key: 'spec', content: 'Build feature X cleanly.', parents: [] }],
        bindings: [{ task: 'work', instruction: 'Build feature X.', contexts: ['spec'], inheritReports: [], tools: ['read'] }],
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

// 1. [OC R2 P1 #1] Saved plan approval cannot authorize changed task constraints
for (const nodeWorker of [false, true]) {
  test(`[#1] saved plan approval is invalidated when task constraints change before approve repeats (nodeWorker=${nodeWorker})`, async t => {
    const ws = workspace(t)
    const sid = 'plan-approval-session'
    const seeded = await seedCommittedPlanAwaitingApproval(ws, sid)
    await seeded.engine.close()

    const sessionMessages = [
      { info: { id: 'u1', role: 'user' }, parts: [{ type: 'text', text: 'Build feature X cleanly.' }] },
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
      nodeWorker,
      config: { storageRoot: ws.storageRoot, supervision: false },
    })
    ws.defer(() => hooks.dispose())

    // Use plan mode so once real approval succeeds, orchestrator.drive stops cleanly at WAITING_NATIVE_PLAN without needing an LLM
    const planCtx = () => ({ ...context(sid), agent: 'plan' })

    // Turn 1: request approval under contract D1 (u1 only)
    const first = JSON.parse(await hooks.tool.dynamic_context_workflow.execute({ action: 'approve' }, planCtx()))
    assert.equal(first.result.phase, 'WAITING_PLAN_APPROVAL')
    assert.ok(first.question, 'must ask user for plan approval')
    const fp1 = /answer ([a-f0-9]{12})/.exec(first.question)?.[1]
    assert.ok(fp1)

    // User approves fp1 under contract D1
    const answerOut1 = { parts: [] }
    await hooks['command.execute.before']({ sessionID: sid, command: 'task-graph', arguments: `answer ${fp1} 1` }, answerOut1)
    assert.match(answerOut1.parts[0].text, /user answered/)

    // User adds a NEW requirement message BEFORE the approve lifecycle action repeats!
    // Graph revision and checksum have NOT changed.
    sessionMessages.push({
      info: { id: 'u2', role: 'user' },
      parts: [{ type: 'text', text: 'Constraint update: do NOT modify auth.mjs and require audit logging.' }],
    })

    // Turn 2: repeat approve — stale saved approval for D1 MUST NOT authorize D2!
    const second = JSON.parse(await hooks.tool.dynamic_context_workflow.execute({ action: 'approve' }, planCtx()))
    assert.equal(second.result.phase, 'WAITING_PLAN_APPROVAL', 'stale approval must not transition out of WAITING_PLAN_APPROVAL')
    assert.equal(second.result.approved, undefined, 'approved record must not be written for changed constraints')
    assert.ok(second.question, 'must re-ask user for approval under updated constraints')
    const fp2 = /answer ([a-f0-9]{12})/.exec(second.question)?.[1]
    assert.ok(fp2)
    assert.notEqual(fp2, fp1, 'plan approval fingerprint must change when task constraints change')

    // Replaying the old fingerprint fp1 must be rejected
    const replayOld = { parts: [] }
    await hooks['command.execute.before']({ sessionID: sid, command: 'task-graph', arguments: `answer ${fp1} 1` }, replayOld)
    assert.doesNotMatch(replayOld.parts[0].text, /user answered/)

    // Answering with the NEW fingerprint fp2 (and recording the answer command in sessionMessages!) succeeds
    const answerOut2 = { parts: [] }
    await hooks['command.execute.before']({ sessionID: sid, command: 'task-graph', arguments: `answer ${fp2} 1` }, answerOut2)
    assert.match(answerOut2.parts[0].text, /user answered/)
    sessionMessages.push({
      info: { id: 'm-answer-fp2', role: 'user' },
      parts: [{ type: 'text', text: `${COMMAND_PROMPT}\nanswer ${fp2} 1` }],
    })

    const approved = JSON.parse(await hooks.tool.dynamic_context_workflow.execute({ action: 'approve' }, planCtx()))
    assert.equal(approved.phase, 'WAITING_NATIVE_PLAN')
    assert.equal(approved.approved?.revision, seeded.committed.revision)
    assert.equal(approved.approved?.checksum, seeded.committed.checksum)
    assert.ok(approved.approved?.taskContractChecksum)
  })
}

test('[#1] command.execute.before immediately rejects stale answer when chat.message changed user requirements', async t => {
  const ws = workspace(t)
  const sid = 'plan-approval-chat-change'
  const seeded = await seedCommittedPlanAwaitingApproval(ws, sid)
  await seeded.engine.close()

  const hooks = await plugin({ directory: ws.projectRoot }, {
    version: '1.19.6',
    config: { storageRoot: ws.storageRoot, supervision: false },
  })
  ws.defer(() => hooks.dispose())
  t.mock.method(UnitFlowOrchestrator.prototype, 'onUserMessage', () => true)

  await hooks['chat.message'](context(sid), {
    message: { id: 'u1', role: 'user' },
    parts: [{ type: 'text', text: 'Initial constraint: implement module A.' }],
  })
  const first = JSON.parse(await hooks.tool.dynamic_context_workflow.execute({ action: 'approve' }, context(sid)))
  assert.equal(first.result.phase, 'WAITING_PLAN_APPROVAL')
  const fp1 = /answer ([a-f0-9]{12})/.exec(first.question)[1]

  // User adds a new requirement message BEFORE answering
  await hooks['chat.message'](context(sid), {
    message: { id: 'u2', role: 'user' },
    parts: [{ type: 'text', text: 'New constraint: never edit database schema.' }],
  })

  // Trying to submit the old answer command must immediately be rejected
  const staleOut = { parts: [] }
  await hooks['command.execute.before']({ sessionID: sid, command: 'task-graph', arguments: `answer ${fp1} 1` }, staleOut)
  assert.doesNotMatch(staleOut.parts[0].text, /user answered/)
})

// 2. [OC R2 P2 #11] Scoped read and write resolve identical filenames identically
test('[#11] scoped read and write resolve the exact same canonical path inside scopeRoot', async t => {
  const ws = workspace(t)
  const adapterDir = path.join(ws.projectRoot, 'adapter')
  const scopeSecret = path.join(adapterDir, 'scope-secret')
  fs.mkdirSync(scopeSecret, { recursive: true })
  fs.writeFileSync(path.join(ws.projectRoot, 'top.txt'), 'TOP')
  fs.writeFileSync(path.join(adapterDir, 'sse.mjs'), 'ORIGINAL_SSE')
  fs.writeFileSync(path.join(scopeSecret, 'token.txt'), 'SECRET')

  // Unit-level invariants on resolveScopedPath
  assert.equal(resolveScopedPath(ws.projectRoot, adapterDir, 'sse.mjs'), path.join(adapterDir, 'sse.mjs'))
  assert.equal(resolveScopedPath(ws.projectRoot, adapterDir, 'adapter/sse.mjs'), path.join(adapterDir, 'sse.mjs'))
  assert.equal(resolveScopedPath(ws.projectRoot, adapterDir, './adapter/sse.mjs'), path.join(adapterDir, 'sse.mjs'))
  assert.equal(resolveScopedPath(ws.projectRoot, adapterDir, 'adapter/new-file.mjs'), path.join(adapterDir, 'new-file.mjs'))
  assert.equal(resolveScopedPath(ws.projectRoot, adapterDir, '../top.txt'), path.join(ws.projectRoot, 'top.txt'))

  const host = createOpencodeHost(ws)
  ws.defer(() => host.storage.close())
  const scope = await host.tools.createExecutionScope({
    allowedTools: ['read', 'write'],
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

  // Existing file via project-relative path: read -> write -> read target the SAME file (adapter/sse.mjs)
  const before = await scope.executeTool({ name: 'read', args: { filePath: 'adapter/sse.mjs' } })
  assert.equal(before.content, 'ORIGINAL_SSE')

  const updated = await scope.executeTool({ name: 'write', args: { filePath: 'adapter/sse.mjs', content: 'UPDATED_SSE' } })
  assert.equal(updated.isError, false)
  assert.equal(fs.readFileSync(path.join(adapterDir, 'sse.mjs'), 'utf8'), 'UPDATED_SSE')
  assert.equal(fs.existsSync(path.join(adapterDir, 'adapter', 'sse.mjs')), false, 'write must NOT double-prefix adapter/adapter/sse.mjs')

  const afterProjRel = await scope.executeTool({ name: 'read', args: { filePath: 'adapter/sse.mjs' } })
  const afterScopeRel = await scope.executeTool({ name: 'read', args: { filePath: 'sse.mjs' } })
  assert.equal(afterProjRel.content, 'UPDATED_SSE')
  assert.equal(afterScopeRel.content, 'UPDATED_SSE')

  // Brand-new file via project-relative path: write -> read target the SAME file (adapter/created.mjs)
  const created = await scope.executeTool({ name: 'write', args: { filePath: 'adapter/created.mjs', content: 'CREATED_OK' } })
  assert.equal(created.isError, false)
  assert.equal(fs.readFileSync(path.join(adapterDir, 'created.mjs'), 'utf8'), 'CREATED_OK')
  assert.equal(fs.existsSync(path.join(adapterDir, 'adapter', 'created.mjs')), false)
  assert.equal((await scope.executeTool({ name: 'read', args: { filePath: 'adapter/created.mjs' } })).content, 'CREATED_OK')

  // Private paths and escapes remain rejected for BOTH read and write
  await assert.rejects(scope.executeTool({ name: 'read', args: { filePath: 'adapter/scope-secret/token.txt' } }), { code: 'WORKSPACE_PRIVATE_PATH_DENIED' })
  await assert.rejects(scope.executeTool({ name: 'write', args: { filePath: 'adapter/scope-secret/new.txt', content: 'x' } }), { code: 'WORKSPACE_PRIVATE_PATH_DENIED' })
  await assert.rejects(scope.executeTool({ name: 'read', args: { filePath: '../top.txt' } }), { code: 'WORKSPACE_PATH_OUTSIDE_PROJECT' })
  await assert.rejects(scope.executeTool({ name: 'write', args: { filePath: '../escape.txt', content: 'x' } }), { code: 'WORKSPACE_PATH_OUTSIDE_PROJECT' })
})

// 3. [OC R2 P2 #12] Two concurrent plugin instances racing to answer one question produce exactly one winner
test('[#12] two concurrent worker plugin instances racing to answer one question have exactly one winner and one persisted answer', async t => {
  const ws = workspace(t)
  const sid = 'race-answer-session'
  const options = { version: '1.19.6', nodeWorker: true, config: { storageRoot: ws.storageRoot } }

  const hooksA = await plugin({ directory: ws.projectRoot }, options)
  ws.defer(() => hooksA.dispose())
  const hooksB = await plugin({ directory: ws.projectRoot }, options)
  ws.defer(() => hooksB.dispose())

  // Create one pending question in shared SQLite store
  const first = JSON.parse(await hooksA.tool.dynamic_context_workflow.execute({ action: 'start' }, context(sid)))
  assert.equal(first.result.phase, 'NEEDS_EXECUTION_CHOICE')
  const fp = /answer ([a-f0-9]{12})/.exec(first.question)[1]

  // Race two distinct worker processes with conflicting answers (option 1 vs option 2)
  const outA = { parts: [] }
  const outB = { parts: [] }
  await Promise.all([
    hooksA['command.execute.before']({ sessionID: sid, command: 'task-graph', arguments: `answer ${fp} 1` }, outA),
    hooksB['command.execute.before']({ sessionID: sid, command: 'task-graph', arguments: `answer ${fp} 2` }, outB),
  ])

  const wonA = /user answered/.test(outA.parts[0]?.text ?? '')
  const wonB = /user answered/.test(outB.parts[0]?.text ?? '')
  assert.equal(Number(wonA) + Number(wonB), 1, `exactly one plugin instance must win the answer race (wonA=${wonA}, wonB=${wonB})`)

  // Inspect SQLite directly: exactly one 'answered' row must exist, matching the single winner
  const projectKey = digest([fs.realpathSync(ws.projectRoot), null])
  const directory = path.join(ws.storageRoot, projectKey, digest(sid))
  const inspector = createOpencodeHost(
    { projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory },
    { sessionId: sid },
  )
  ws.defer(() => inspector.storage.close())
  const answered = inspector.session.listRecords(sid, 'question').filter(r => r.data.status === 'answered')
  assert.equal(answered.length, 1, 'SQLite must contain exactly one answered record')
  assert.equal(answered[0].data.answer, wonA ? 'auto_start' : 'await_approval')
})

test('[#12] answerQuestion atomically retries SQLITE_BUSY under an external IMMEDIATE write lock', async t => {
  const ws = workspace(t)
  const sid = 'busy-retry-session'
  const host = createOpencodeHost(ws, { sessionId: sid })
  ws.defer(() => host.storage.close())

  host.session.appendRecord(sid, 'question', {
    status: 'pending',
    fingerprint: 'abcdef012345',
    contractDigest: 'd1',
    question: { question: 'Pick color?', options: [{ mode: 'green', label: 'Green' }, { mode: 'blue', label: 'Blue' }] },
    instruction: 'pick',
  })

  const dbFile = path.join(ws.directory, 'opencode-session.sqlite')
  // Spawn a separate process holding BEGIN IMMEDIATE for 150ms, then inserting 'green' and committing
  const lockerScript = `
    import { DatabaseSync } from 'node:sqlite'
    const db = new DatabaseSync(${JSON.stringify(dbFile)})
    db.exec('PRAGMA busy_timeout=5000')
    db.exec('BEGIN IMMEDIATE')
    process.send('locked')
    await new Promise(r => setTimeout(r, 150))
    const row = db.prepare('SELECT data FROM records WHERE sid=? AND kind=? ORDER BY seq DESC LIMIT 1').get(${JSON.stringify(sid)}, 'question')
    const item = JSON.parse(row.data)
    db.prepare('INSERT INTO records(sid,kind,data) VALUES (?,?,?)').run(
      ${JSON.stringify(sid)},
      'question',
      JSON.stringify({ ...item, status: 'answered', answer: 'green' }),
    )
    db.exec('COMMIT')
    db.close()
  `
  const locker = spawn(process.execPath, ['--input-type=module', '-e', lockerScript], {
    stdio: ['ignore', 'ignore', 'pipe', 'ipc'],
  })
  let lockerStderr = ''
  locker.stderr.on('data', chunk => { lockerStderr += chunk.toString('utf8') })
  t.after(() => { if (locker.exitCode === null) locker.kill('SIGKILL') })
  await once(locker, 'message')

  // While locker holds BEGIN IMMEDIATE, local answerQuestion('blue') must wait cleanly, then see 'answered' and return false!
  const localAccepted = await host.session.answerQuestion(sid, { fingerprint: 'abcdef012345', optionIndex: 2 })
  const [lockerExit] = await once(locker, 'exit')
  assert.equal(lockerExit, 0, lockerStderr)
  assert.equal(localAccepted, false, 'second caller after external winner commits must return false')

  const answered = host.session.listRecords(sid, 'question').filter(r => r.data.status === 'answered')
  assert.equal(answered.length, 1)
  assert.equal(answered[0].data.answer, 'green')
})

// 4. [OC R2 P2 #13] Worker disconnect allows healthy >5s disposal and only exits nonzero on hang/error
test('[#13] worker disconnect completes a healthy >5s disposal cleanly without premature 5s termination', async t => {
  const ws = workspace(t)
  const marker = path.join(ws.base, 'healthy-slow-dispose.txt')
  const workerUrl = pathToFileURL(path.join(rootDir, 'adapter/worker.mjs')).href
  const script = `
    import fs from 'node:fs'
    import { UnitFlowEngine } from 'unitflow-core'
    const originalClose = UnitFlowEngine.prototype.close
    UnitFlowEngine.prototype.close = async function (...args) {
      await new Promise(resolve => setTimeout(resolve, 5200))
      const res = await originalClose.apply(this, args)
      fs.writeFileSync(${JSON.stringify(marker)}, 'healthy-5.2s-done')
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
  await invoke({ op: 'execute', sid: 'slow-dispose-sid', state: {}, name: 'dynamic_context_status', args: {}, invocation: 'inv-slow' })

  const exitPromise = once(child, 'exit')
  child.disconnect()
  const [exitCode] = await exitPromise
  assert.equal(exitCode, 0, stderr)
  assert.equal(fs.existsSync(marker), true, 'healthy 5.2s disposal must complete before worker exits')
  assert.equal(fs.readFileSync(marker, 'utf8'), 'healthy-5.2s-done')
})

test('[#13] worker disconnect exits nonzero when dispose rejects or hangs past configured grace timeout', async t => {
  const ws = workspace(t)
  const workerUrl = pathToFileURL(path.join(rootDir, 'adapter/worker.mjs')).href

  // Case 1: truly hung dispose times out after configured UNITFLOW_WORKER_DISCONNECT_TIMEOUT_MS
  const hangScript = `
    import { UnitFlowEngine } from 'unitflow-core'
    UnitFlowEngine.prototype.close = () => new Promise(() => {})
    await import(${JSON.stringify(workerUrl)})
  `
  const hangChild = spawn(process.execPath, ['--input-type=module', '-e', hangScript], {
    cwd: rootDir,
    env: { ...process.env, UNITFLOW_WORKER_DISCONNECT_TIMEOUT_MS: '200' },
    stdio: ['ignore', 'ignore', 'pipe', 'ipc'],
  })
  t.after(() => { if (hangChild.exitCode === null) hangChild.kill('SIGKILL') })
  const hangInvoke = connect(hangChild, async () => null)
  await hangInvoke({
    op: 'init',
    input: { directory: ws.projectRoot, worktree: ws.projectRoot, project: { id: 'p' } },
    options: { config: { storageRoot: ws.storageRoot }, rawDirect: false, exactMeter: false },
  })
  await hangInvoke({ op: 'execute', sid: 'hang-sid', state: {}, name: 'dynamic_context_status', args: {}, invocation: 'inv-hang' })
  const hangExit = once(hangChild, 'exit')
  hangChild.disconnect()
  const [hangCode] = await hangExit
  assert.equal(hangCode, 1)

  // Case 2: dispose throws an error -> exits 1 promptly
  const errScript = `
    import { UnitFlowEngine } from 'unitflow-core'
    const originalClose = UnitFlowEngine.prototype.close
    UnitFlowEngine.prototype.close = async function (...args) {
      await originalClose.apply(this, args)
      throw new Error('CLOSE_FAILURE')
    }
    await import(${JSON.stringify(workerUrl)})
  `
  const errChild = spawn(process.execPath, ['--input-type=module', '-e', errScript], {
    cwd: rootDir,
    stdio: ['ignore', 'ignore', 'pipe', 'ipc'],
  })
  t.after(() => { if (errChild.exitCode === null) errChild.kill('SIGKILL') })
  const errInvoke = connect(errChild, async () => null)
  await errInvoke({
    op: 'init',
    input: { directory: ws.projectRoot, worktree: ws.projectRoot, project: { id: 'p' } },
    options: { config: { storageRoot: ws.storageRoot }, rawDirect: false, exactMeter: false },
  })
  await errInvoke({ op: 'execute', sid: 'err-sid', state: {}, name: 'dynamic_context_status', args: {}, invocation: 'inv-err' })
  const errExit = once(errChild, 'exit')
  errChild.disconnect()
  const [errCode] = await errExit
  assert.equal(errCode, 1)
})

// 5. [OC R2 P2 #14] runtime.dispose() awaits ALL active closes (even on early rejection) and concurrent removes
test('[#14] runtime.dispose() waits for remaining session closes after an earlier session close rejects', async t => {
  const ws = workspace(t)
  const runtime = createRuntime({ directory: ws.projectRoot }, { config: { storageRoot: ws.storageRoot } }, async () => null)

  await runtime({ op: 'execute', sid: 's1', state: {}, name: 'dynamic_context_status', args: {}, invocation: 'i1' })
  await runtime({ op: 'execute', sid: 's2', state: {}, name: 'dynamic_context_status', args: {}, invocation: 'i2' })

  const originalClose = UnitFlowEngine.prototype.close
  let s2Closed = false
  const s2Gate = Promise.withResolvers()
  const s2Entered = Promise.withResolvers()
  t.mock.method(UnitFlowEngine.prototype, 'close', async function (...args) {
    const sid = this.controller
    if (sid === 's1') {
      await originalClose.apply(this, args)
      throw Object.assign(new Error('S1_CLOSE_FAILED'), { code: 'S1_CLOSE_FAILED' })
    }
    if (sid === 's2') {
      s2Entered.resolve()
      await s2Gate.promise
      const res = await originalClose.apply(this, args)
      s2Closed = true
      return res
    }
    return originalClose.apply(this, args)
  })

  const disposing = runtime({ op: 'dispose' })
  let settledEarly = false
  disposing.then(() => { settledEarly = true }, () => { settledEarly = true })

  await s2Entered.promise
  await new Promise(resolve => setTimeout(resolve, 40))
  assert.equal(settledEarly, false, 'dispose() must NOT reject while s2 close is still pending')
  assert.equal(s2Closed, false)

  s2Gate.resolve()
  await assert.rejects(disposing, { code: 'S1_CLOSE_FAILED' })
  assert.equal(s2Closed, true, 's2 must be completely closed before dispose() settles')
})

test('[#14] runtime.dispose() throws AggregateError when multiple sessions fail to close', async t => {
  const ws = workspace(t)
  const runtime = createRuntime({ directory: ws.projectRoot }, { config: { storageRoot: ws.storageRoot } }, async () => null)

  await runtime({ op: 'execute', sid: 'm1', state: {}, name: 'dynamic_context_status', args: {}, invocation: 'i1' })
  await runtime({ op: 'execute', sid: 'm2', state: {}, name: 'dynamic_context_status', args: {}, invocation: 'i2' })

  const originalClose = UnitFlowEngine.prototype.close
  t.mock.method(UnitFlowEngine.prototype, 'close', async function (...args) {
    const sid = this.controller
    if (sid === 'm2') await new Promise(resolve => setTimeout(resolve, 30))
    await originalClose.apply(this, args)
    if (sid === 'm1' || sid === 'm2') throw Object.assign(new Error('FAIL_' + sid), { code: 'FAIL_' + sid })
  })

  await assert.rejects(runtime({ op: 'dispose' }), err => {
    assert.ok(err instanceof AggregateError)
    assert.deepEqual(err.errors.map(e => e.code).sort(), ['FAIL_m1', 'FAIL_m2'])
    return true
  })
})

test('[#14] runtime.dispose() awaits an in-flight concurrent remove session close', async t => {
  const ws = workspace(t)
  const runtime = createRuntime({ directory: ws.projectRoot }, { config: { storageRoot: ws.storageRoot } }, async () => null)

  await runtime({ op: 'execute', sid: 'removing-sid', state: {}, name: 'dynamic_context_status', args: {}, invocation: 'i1' })

  const originalClose = UnitFlowEngine.prototype.close
  let removeFinished = false
  const removeEntered = Promise.withResolvers()
  const removeGate = Promise.withResolvers()
  t.mock.method(UnitFlowEngine.prototype, 'close', async function (...args) {
    if (this.controller === 'removing-sid') {
      removeEntered.resolve()
      await removeGate.promise
      const res = await originalClose.apply(this, args)
      removeFinished = true
      return res
    }
    return originalClose.apply(this, args)
  })

  const removing = runtime({ op: 'remove', sid: 'removing-sid' })
  await removeEntered.promise

  // At this point `sessions.delete('removing-sid')` has already happened, while engine.close() is still in flight.
  const disposing = runtime({ op: 'dispose' })
  let disposeSettled = false
  disposing.then(() => { disposeSettled = true })

  await new Promise(resolve => setTimeout(resolve, 40))
  assert.equal(disposeSettled, false, 'dispose() must wait for in-flight remove close to finish')
  assert.equal(removeFinished, false)

  removeGate.resolve()
  await Promise.all([removing, disposing])
  assert.equal(removeFinished, true)
  assert.equal(disposeSettled, true)
})

// 6. [OC R2 P2 #15] Raw completion bridge forwards Core's options.request descriptor
for (const nodeWorker of [false, true]) {
  test(`[#15] raw completion bridge forwards options.request descriptor (nodeWorker=${nodeWorker})`, async t => {
    const ws = workspace(t)
    const expectedRequest = Object.freeze({
      ordinal: 3,
      taskOrdinal: 2,
      retryOf: 2,
      purpose: 'task',
      bodySha256: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      contractHash: 'fedcba9876543210',
      endpoint: 'https://raw.example.test/v1/chat/completions',
      status: 'SENT',
      inputBytes: 420,
      inputMeasurement: Object.freeze({ tokens: 105, method: 'exact' }),
    })

    let receivedOptions = null
    const directClient = {
      capabilities: { rawReasoning: true, exactUsage: true },
      async complete(_payload, options) {
        receivedOptions = options
        return {
          responseId: 'resp_req_1',
          finish: 'stop',
          text: 'done',
          reasoning: 'thought',
          usage: { prompt_tokens: 105, completion_tokens: 12, total_tokens: 117 },
          message: { role: 'assistant', content: 'done', reasoning_content: 'thought' },
        }
      },
    }

    if (!nodeWorker) {
      const hooks = await plugin(
        { directory: ws.projectRoot },
        { version: '1.19.6', nodeWorker: false, config: { storageRoot: ws.storageRoot }, directClient },
      )
      ws.defer(() => hooks.dispose())
      t.mock.method(UnitFlowOrchestrator.prototype, 'control', async function (sid) {
        const host = this.runnerFor(sid).host
        await host.llm.complete({ model: 'demo', messages: [] }, {
          route: { provider: 'raw', model: 'demo' },
          role: 'executor',
          purpose: 'task',
          request: expectedRequest,
          signal: new AbortController().signal,
        })
        return { phase: 'REQ_FORWARDED' }
      })
      const out = JSON.parse(await hooks.tool.dynamic_context_workflow.execute({ action: 'status' }, context()))
      assert.equal(out.phase, 'REQ_FORWARDED')
      assert.deepEqual(receivedOptions?.request, expectedRequest)
      assert.equal(receivedOptions?.role, 'executor')
      assert.equal(receivedOptions?.purpose, 'task')
    } else {
      const workerUrl = pathToFileURL(path.join(rootDir, 'adapter/worker.mjs')).href
      const script = `
        import { UnitFlowOrchestrator } from 'unitflow-core'
        UnitFlowOrchestrator.prototype.control = async function (sid) {
          const host = this.runnerFor(sid).host
          await host.llm.complete({ model: 'demo', messages: [] }, {
            route: { provider: 'raw', model: 'demo' },
            role: 'executor',
            purpose: 'task',
            request: ${JSON.stringify(expectedRequest)},
            signal: new AbortController().signal,
          })
          return { phase: 'WORKER_REQ_FORWARDED' }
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
          return directClient.complete(data.payload, { ...data.options, ...cb, signal })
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
        invocation: 'inv-req',
      })
      await invoke({ op: 'dispose' })
      child.disconnect()
      assert.equal(out.phase, 'WORKER_REQ_FORWARDED')
      assert.deepEqual(receivedOptions?.request, expectedRequest)
    }
  })
}

// 7. [OC R2 P2 #16] Worker IPC propagates ENOSPC thrown in onTransportEvent (identically to in-process)
for (const nodeWorker of [false, true]) {
  test(`[#16] onTransportEvent ENOSPC persistence failure fails completion identically (nodeWorker=${nodeWorker})`, async t => {
    const ws = workspace(t)
    const directClient = {
      capabilities: { rawReasoning: true, exactUsage: true },
      async complete(_payload, options) {
        // Real host clients invoke onTransportEvent synchronously without awaiting its return value
        options.onTransportEvent?.({
          httpStatus: 502,
          retryEvent: { attempt: 1, reason: 'upstream_502', at: '2026-12-02T00:00:00Z' },
        })
        return {
          responseId: 'resp_should_fail',
          finish: 'stop',
          text: 'must-not-succeed',
          reasoning: '',
          usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 },
          message: { role: 'assistant', content: 'must-not-succeed' },
        }
      },
    }

    if (!nodeWorker) {
      const hooks = await plugin(
        { directory: ws.projectRoot },
        { version: '1.19.6', nodeWorker: false, config: { storageRoot: ws.storageRoot }, directClient },
      )
      ws.defer(() => hooks.dispose())
      t.mock.method(UnitFlowOrchestrator.prototype, 'control', async function (sid) {
        const host = this.runnerFor(sid).host
        await host.llm.complete({ model: 'demo', messages: [] }, {
          role: 'executor',
          purpose: 'task',
          signal: new AbortController().signal,
          onTransportEvent() {
            throw Object.assign(new Error('no space left on device'), { code: 'ENOSPC', errno: -28, syscall: 'write' })
          },
        })
        return { phase: 'UNEXPECTED_SUCCESS' }
      })
      await assert.rejects(
        hooks.tool.dynamic_context_workflow.execute({ action: 'status' }, context()),
        err => err?.code === 'ENOSPC' && err?.syscall === 'write',
      )
    } else {
      const workerUrl = pathToFileURL(path.join(rootDir, 'adapter/worker.mjs')).href
      const script = `
        import { UnitFlowOrchestrator } from 'unitflow-core'
        UnitFlowOrchestrator.prototype.control = async function (sid) {
          const host = this.runnerFor(sid).host
          await host.llm.complete({ model: 'demo', messages: [] }, {
            role: 'executor',
            purpose: 'task',
            signal: new AbortController().signal,
            onTransportEvent() {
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
      const invoke = connect(child, ({ kind, data }, signal) => {
        if (kind === 'rawComplete') {
          const cb = data.callbacks ?? {}
          return directClient.complete(data.payload, { ...data.options, ...cb, signal })
        }
        return null
      })
      await invoke({
        op: 'init',
        input: { directory: ws.projectRoot, worktree: ws.projectRoot, project: { id: 'p' } },
        options: { config: { storageRoot: ws.storageRoot }, rawDirect: true, exactMeter: false },
      })
      await assert.rejects(
        invoke({
          op: 'execute',
          sid: 'controller',
          state: {},
          name: 'dynamic_context_workflow',
          args: { action: 'status' },
          invocation: 'inv-enospc',
        }),
        err => err?.code === 'ENOSPC' && err?.syscall === 'write' && err?.errno === -28,
      )
      await invoke({ op: 'dispose' })
      child.disconnect()
    }
  })
}

test('[#16] IPC cancels peer signal on callback error and awaits async callback rejection before settling result', async () => {
  // Sync throw cancels in-flight remote handler signal with ENOSPC
  {
    const { left, right } = pairChannels()
    const aborted = Promise.withResolvers()
    connect(left, (_value, signal, callbacks) => {
      callbacks.onTransportEvent({ retryEvent: { attempt: 1 } })
      return new Promise((_resolve, reject) => {
        signal.addEventListener('abort', () => {
          aborted.resolve(signal.reason)
          reject(signal.reason)
        }, { once: true })
      })
    })
    const call = connect(right, assert.fail)
    await assert.rejects(
      call('complete', undefined, {
        onTransportEvent() {
          throw Object.assign(new Error('disk full'), { code: 'ENOSPC' })
        },
      }),
      { code: 'ENOSPC' },
    )
    const peerReason = await aborted.promise
    assert.equal(peerReason?.code, 'ENOSPC')
  }

  // Async rejection in callback beats immediate result message
  {
    const { left, right } = pairChannels()
    connect(left, (_value, _signal, callbacks) => {
      callbacks.onTransportEvent({ retryEvent: { attempt: 1 } })
      return { ok: true }
    })
    const call = connect(right, assert.fail)
    await assert.rejects(
      call('complete', undefined, {
        async onTransportEvent() {
          await new Promise(resolve => setTimeout(resolve, 25))
          throw Object.assign(new Error('async disk full'), { code: 'ENOSPC' })
        },
      }),
      { code: 'ENOSPC' },
    )
  }
})

// 8. [OC R2 P2 #18 tools-adapter side] Windows bash falls back to inbox powershell.exe when pwsh is absent
test('[#18] Windows bash resolves pwsh only when present on absolute PATH and falls back to inbox powershell.exe', () => {
  const defaultEnv = {
    SystemRoot: 'C:\\Windows',
    PATH: 'C:\\Windows\\System32;C:\\Program Files\\nodejs',
  }

  // Host without PowerShell 7 -> falls back to inbox WindowsPowerShell\v1.0\powershell.exe
  assert.equal(
    resolveWindowsShellExecutable({ env: defaultEnv, exists: () => false }),
    'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
  )
  assert.deepEqual(
    resolveBashCommand('Write-Output ok', { platform: 'win32', env: defaultEnv, exists: () => false }),
    ['C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', '-NoProfile', '-NonInteractive', '-Command', 'Write-Output ok'],
  )

  // Custom SystemRoot (case-insensitive env key)
  assert.equal(
    resolveWindowsShellExecutable({ env: { systemroot: 'D:\\Win', Path: 'D:\\Tools' }, exists: () => false }),
    'D:\\Win\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
  )

  // Relative PATH entries must never hijack pwsh.exe
  assert.equal(
    resolveWindowsShellExecutable({
      env: { SystemRoot: 'C:\\Windows', PATH: '.;relative\\bin;C:\\Windows\\System32' },
      exists: file => file === 'pwsh.exe' || file === 'relative\\bin\\pwsh.exe',
    }),
    'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
  )

  // Host WITH PowerShell 7 on absolute PATH -> uses absolute pwsh.exe
  const pwshPath = 'C:\\Program Files\\PowerShell\\7\\pwsh.exe'
  assert.equal(
    resolveWindowsShellExecutable({
      env: { SystemRoot: 'C:\\Windows', Path: 'C:\\Windows\\System32;C:\\Program Files\\PowerShell\\7' },
      exists: file => file === pwshPath,
    }),
    pwshPath,
  )
  assert.deepEqual(
    resolveBashCommand('Get-Location', {
      platform: 'win32',
      env: { SystemRoot: 'C:\\Windows', Path: 'C:\\Windows\\System32;C:\\Program Files\\PowerShell\\7' },
      exists: file => file === pwshPath,
    }),
    [pwshPath, '-NoProfile', '-NonInteractive', '-Command', 'Get-Location'],
  )

  // POSIX hosts keep /bin/bash
  assert.deepEqual(
    resolveBashCommand('echo hi', { platform: 'linux', env: {} }),
    ['/bin/bash', '--noprofile', '--norc', '-c', 'echo hi'],
  )
})
