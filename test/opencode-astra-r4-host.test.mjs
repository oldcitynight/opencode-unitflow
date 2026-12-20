// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { gzipSync } from 'node:zlib'
import { MockAgent, getGlobalDispatcher, setGlobalDispatcher } from 'undici'
import { UnitFlowEngine, UnitFlowOrchestrator, createControlToolSpecs, digest } from 'unitflow-core'
import plugin from '../index.mjs'
import { createLlm } from '../adapter/llm-adapter.mjs'
import { createOpencodeHost } from '../adapter/opencode-host.mjs'
import { runConfined } from '../adapter/tools-adapter.mjs'
import { resolveSandbox } from '../platform/sandbox.mjs'
import { acquireFileLease } from '../platform/lease.mjs'
import { packLines } from '../scripts/pack-line.mjs'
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


const LIFECYCLE_RECORD = 'plugin:dsh-dynamic-context/lifecycle-v1'

function workspace(t) {
  const ws = createTempWorkspace('opencode-astra-r4-')
  const cleanups = []
  t.after(async () => {
    try { for (const close of cleanups.reverse()) await close() }
    finally { ws.cleanup() }
  })
  return { ...ws, defer: close => cleanups.push(close) }
}

const context = (sessionID = 'controller', abort = new AbortController().signal) => ({ sessionID, abort })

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
        title: 'R4 Host Audit Workflow',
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
    `data: ${JSON.stringify({ id: 'chatcmpl_r4', model: 'demo', choices: [{ index: 0, delta: { role: 'assistant', content: text }, finish_reason: null }] })}\n\n`,
    `data: ${JSON.stringify({ id: 'chatcmpl_r4', model: 'demo', choices: [{ index: 0, delta: {}, finish_reason: 'stop' }], usage: { prompt_tokens: 5, completion_tokens: 2, total_tokens: 7 } })}\n\n`,
    'data: [DONE]\n\n',
  ].join('')
}

// =============================================================================
// 1. [R4 P1 #1] Replacing a local attachment at the same file: URL changes
//    the approval digest and rejects stale saved approvals
// =============================================================================
for (const nodeWorker of [false, true]) {
  test(`[#1] overwriting local file: attachment in-place at identical URL invalidates saved approval (nodeWorker=${nodeWorker})`, async t => {
    const ws = workspace(t)
    const sid = 'r4-inplace-file-url'
    const seeded = await seedCommittedPlanAwaitingApproval(ws, sid)
    await seeded.engine.close()

    const reqFile = path.join(ws.projectRoot, 'requirements.txt')
    fs.writeFileSync(reqFile, 'v1', 'utf8')
    const reqUrl = pathToFileURL(reqFile).href

    // Identical message/part metadata throughout — NO explicit sha256!
    const sessionMessages = [
      {
        info: { id: 'u1', role: 'user' },
        parts: [{
          id: 'prt_req_1',
          type: 'file',
          filename: 'requirements.txt',
          mime: 'text/plain',
          url: reqUrl,
        }],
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
      nodeWorker,
      config: { storageRoot: ws.storageRoot, supervision: false },
    })
    ws.defer(() => hooks.dispose())
    const planCtx = () => ({ ...context(sid), agent: 'plan' })

    // Step 1: Request approval under requirements.txt = 'v1'
    const first = JSON.parse(await hooks.tool.dynamic_context_workflow.execute({ action: 'approve' }, planCtx()))
    assert.equal(first.result.phase, 'WAITING_PLAN_APPROVAL')
    const fp1 = /answer ([a-f0-9]{12})/.exec(first.question)?.[1]
    assert.ok(fp1, 'expected initial approval fingerprint')

    // Step 2: Approve under 'v1'
    const ans1 = { parts: [] }
    await hooks['command.execute.before']({ sessionID: sid, command: 'task-graph', arguments: `answer ${fp1} 1` }, ans1)
    assert.match(ans1.parts[0].text, /user answered/)

    // Step 3: Overwrite requirements.txt IN-PLACE at the EXACT same file: URL with 'v2'
    fs.writeFileSync(reqFile, 'v2', 'utf8')

    // Step 4: Re-running approve MUST detect the byte change, reject the stale v1 approval, and issue a NEW fingerprint
    const second = JSON.parse(await hooks.tool.dynamic_context_workflow.execute({ action: 'approve' }, planCtx()))
    assert.equal(second.result.phase, 'WAITING_PLAN_APPROVAL', 'in-place file: attachment rewrite must reject stale approval')
    assert.equal(second.result.approved, undefined)
    const fp2 = /answer ([a-f0-9]{12})/.exec(second.question)?.[1]
    assert.ok(fp2)
    assert.notEqual(fp2, fp1, 'overwriting file: attachment bytes must change approval fingerprint')

    // Step 5: Overwrite requirements.txt IN-PLACE to 'v3' BEFORE answering fp2 -> answer MUST be rejected immediately
    fs.writeFileSync(reqFile, 'v3', 'utf8')
    const staleAns2 = { parts: [] }
    await hooks['command.execute.before']({ sessionID: sid, command: 'task-graph', arguments: `answer ${fp2} 1` }, staleAns2)
    assert.doesNotMatch(staleAns2.parts[0].text, /user answered/, 'command.execute.before must reject answer after live on-disk file mutation')

    // Step 6: Re-request approval under 'v3' -> gets fp3 distinct from fp1 and fp2
    const third = JSON.parse(await hooks.tool.dynamic_context_workflow.execute({ action: 'approve' }, planCtx()))
    assert.equal(third.result.phase, 'WAITING_PLAN_APPROVAL')
    const fp3 = /answer ([a-f0-9]{12})/.exec(third.question)?.[1]
    assert.ok(fp3)
    assert.notEqual(fp3, fp2)
    assert.notEqual(fp3, fp1)

    // Step 7: Answer fp3 while 'v3' is unchanged -> succeeds cleanly
    const ans3 = { parts: [] }
    await hooks['command.execute.before']({ sessionID: sid, command: 'task-graph', arguments: `answer ${fp3} 1` }, ans3)
    assert.match(ans3.parts[0].text, /user answered/)

    const approved = JSON.parse(await hooks.tool.dynamic_context_workflow.execute({ action: 'approve' }, planCtx()))
    assert.equal(approved.phase, 'WAITING_NATIVE_PLAN')
    assert.equal(approved.approved?.revision, seeded.committed.revision)
    assert.ok(approved.approved?.taskContractChecksum)
  })
}

test('[#1] part.id preservation and missing/symlink/unreadable local attachment sentinels alter approval digest safely', async t => {
  const ws = workspace(t)
  const sid = 'r4-part-id-and-sentinels'
  const seeded = await seedCommittedPlanAwaitingApproval(ws, sid)
  await seeded.engine.close()

  const reqFile = path.join(ws.projectRoot, 'spec.txt')
  const altFile = path.join(ws.projectRoot, 'alt.txt')
  fs.writeFileSync(reqFile, 'alpha', 'utf8')
  fs.writeFileSync(altFile, 'beta', 'utf8')
  const reqUrl = pathToFileURL(reqFile).href

  const sessionMessages = [
    {
      info: { id: 'u1', role: 'user' },
      parts: [{
        id: 'part_A',
        type: 'file',
        filename: 'spec.txt',
        mime: 'text/plain',
        url: reqUrl,
      }],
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

  const askFp = async () => {
    const res = JSON.parse(await hooks.tool.dynamic_context_workflow.execute({ action: 'approve' }, planCtx()))
    assert.equal(res.result.phase, 'WAITING_PLAN_APPROVAL')
    return /answer ([a-f0-9]{12})/.exec(res.question)[1]
  }

  // Regular file 'alpha' with part_A
  const fpRegular = await askFp()

  // Changing ONLY part.id (same URL, same bytes) MUST change the approval digest
  sessionMessages[0].parts[0].id = 'part_B'
  const fpNewPartId = await askFp()
  assert.notEqual(fpNewPartId, fpRegular, 'changing part.id must change approval fingerprint')

  // Deleting the file transitions digest to { missing: true } sentinel -> distinct fingerprint
  fs.unlinkSync(reqFile)
  const fpMissing = await askFp()
  assert.notEqual(fpMissing, fpNewPartId, 'deleting attached file must change approval fingerprint')

  // Replacing with a symlink produces { unreadable: "ELOOP" } sentinel without following symlink -> distinct fingerprint
  fs.symlinkSync(altFile, reqFile)
  const fpSymlink = await askFp()
  assert.notEqual(fpSymlink, fpMissing, 'replacing missing file with symlink must change approval fingerprint')
  assert.notEqual(fpSymlink, fpNewPartId)

  // Replacing with a directory produces { unreadable: "EISDIR" } sentinel -> distinct fingerprint
  fs.unlinkSync(reqFile)
  fs.mkdirSync(reqFile)
  const fpDir = await askFp()
  assert.notEqual(fpDir, fpSymlink, 'replacing symlink with directory must change approval fingerprint')
  assert.notEqual(fpDir, fpMissing)
})

// =============================================================================
// 2. [R4 P2 #11] Returning to an earlier pending question (A -> B -> A)
//    makes A answerable again while still rejecting delayed stale publishers
// =============================================================================
test('[#11] publishing A -> B -> A with current sinceSeq republishes A as answerable while blocking stale publishers', async t => {
  const ws = workspace(t)
  const sid = 'r4-return-to-earlier-question'
  const host = createOpencodeHost(ws, { sessionId: sid })
  ws.defer(() => host.storage.close())

  const qA = { question: 'Choose A?', options: [{ mode: 'a1', label: 'A1' }, { mode: 'a2', label: 'A2' }] }
  const qB = { question: 'Choose B?', options: [{ mode: 'b1', label: 'B1' }, { mode: 'b2', label: 'B2' }] }
  const fpA = 'aaaaaaaaaaaa'
  const fpB = 'bbbbbbbbbbbb'

  // 1. Publish A (seq 1)
  const c0 = await host.session.consumeQuestionAnswer(sid, { fingerprint: fpA, contractDigest: 'd1' })
  assert.equal(c0.status, 'none')
  assert.deepEqual(
    await host.session.publishPendingQuestion(sid, { fingerprint: fpA, contractDigest: 'd1', question: qA, instruction: 'pick A', sinceSeq: c0.lastSeq }),
    { status: 'published' },
  )

  // 2. Publish B (seq 2)
  const c1 = await host.session.consumeQuestionAnswer(sid, { fingerprint: fpB, contractDigest: 'd1' })
  assert.equal(c1.status, 'none')
  assert.deepEqual(
    await host.session.publishPendingQuestion(sid, { fingerprint: fpB, contractDigest: 'd1', question: qB, instruction: 'pick B', sinceSeq: c1.lastSeq }),
    { status: 'published' },
  )

  // 3. Delayed stale publisher for A from before B (sinceSeq = c0.lastSeq) MUST still be rejected as 'stale'
  assert.deepEqual(
    await host.session.publishPendingQuestion(sid, { fingerprint: fpA, contractDigest: 'd1', question: qA, instruction: 'stale A', sinceSeq: c0.lastSeq }),
    { status: 'stale' },
  )

  // 4. Legitimately return to A with current sinceSeq = c2.lastSeq -> MUST publish fresh active pending row (NOT already_pending!)
  const c2 = await host.session.consumeQuestionAnswer(sid, { fingerprint: fpA, contractDigest: 'd1' })
  assert.equal(c2.status, 'none')
  assert.deepEqual(
    await host.session.publishPendingQuestion(sid, { fingerprint: fpA, contractDigest: 'd1', question: qA, instruction: 'pick A again', sinceSeq: c2.lastSeq }),
    { status: 'published' },
  )

  // 5. Repeating A while A IS already the latest active pending row still deduplicates as 'already_pending'
  const c3 = await host.session.consumeQuestionAnswer(sid, { fingerprint: fpA, contractDigest: 'd1' })
  assert.deepEqual(
    await host.session.publishPendingQuestion(sid, { fingerprint: fpA, contractDigest: 'd1', question: qA, instruction: 'pick A again', sinceSeq: c3.lastSeq }),
    { status: 'already_pending' },
  )

  // 6. Delayed stale publisher for B from before return-to-A (sinceSeq = c1.lastSeq) MUST be rejected as 'stale'
  assert.deepEqual(
    await host.session.publishPendingQuestion(sid, { fingerprint: fpB, contractDigest: 'd1', question: qB, instruction: 'stale B', sinceSeq: c1.lastSeq }),
    { status: 'stale' },
  )

  // 7. Answering B now fails; answering A now SUCCEEDS!
  assert.equal(await host.session.answerQuestion(sid, { fingerprint: fpB, optionIndex: 1 }), false)
  assert.equal(await host.session.answerQuestion(sid, { fingerprint: fpA, optionIndex: 2 }), true)

  // 8. Second conflicting answer to A fails, and consumeQuestionAnswer returns 'a2'
  assert.equal(await host.session.answerQuestion(sid, { fingerprint: fpA, optionIndex: 1 }), false)
  const consumed = await host.session.consumeQuestionAnswer(sid, { fingerprint: fpA, contractDigest: 'd1' })
  assert.equal(consumed.status, 'consumed')
  assert.equal(consumed.answer, 'a2')
})

// =============================================================================
// 3. [R4 P2 #12] UI displays a question only AFTER the durable pending row is
//    committed so answering while the toast promise is open succeeds immediately
// =============================================================================
for (const nodeWorker of [false, true]) {
  test(`[#12] answer command succeeds immediately while showToast UI promise is still open (nodeWorker=${nodeWorker})`, async t => {
    const ws = workspace(t)
    const sid = 'r4-toast-open-answer'
    const toastOpened = Promise.withResolvers()
    const toastRelease = Promise.withResolvers()
    let toastCount = 0

    const input = {
      directory: ws.projectRoot,
      client: {
        tui: {
          async showToast(payload) {
            toastCount++
            if (toastCount === 1) {
              toastOpened.resolve(payload.body.message)
              await toastRelease.promise
            }
          },
        },
      },
    }
    const hooks = await plugin(input, {
      version: '1.19.6',
      nodeWorker,
      config: { storageRoot: ws.storageRoot, supervision: false },
    })
    ws.defer(() => hooks.dispose())
    const ctx = context(sid)

    // Start workflow -> exposes question in toast and HOLDS toast open
    const pendingExecute = hooks.tool.dynamic_context_workflow.execute({ action: 'start' }, ctx)
    const toastMessage = await toastOpened.promise
    const fp = /answer ([a-f0-9]{12})/.exec(toastMessage)?.[1]
    assert.ok(fp, 'toast UI must expose the answer fingerprint')

    // WHILE toast promise is still unresolved, submit the displayed answer command!
    const ansOut = { parts: [] }
    await hooks['command.execute.before'](
      { sessionID: sid, command: 'task-graph', arguments: `answer ${fp} 2` },
      ansOut,
    )
    assert.match(ansOut.parts[0].text, /user answered/, 'answer command must be accepted while toast is still open')

    // Now resolve the toast and allow the first tool execute to finish
    toastRelease.resolve()
    await pendingExecute

    // Inspect SQLite directly: exactly one pending row and one answered row ('await_approval')
    const projectKey = digest([fs.realpathSync(ws.projectRoot), null])
    const directory = path.join(ws.storageRoot, projectKey, digest(sid))
    const inspector = createOpencodeHost({ projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory }, { sessionId: sid })
    ws.defer(() => inspector.storage.close())
    const rows = inspector.session.listRecords(sid, 'question').map(r => r.data)
    assert.deepEqual(rows.map(r => r.status), ['pending', 'answered'])
    assert.equal(rows[1].answer, 'await_approval')

    // Repeat start consumes the answer submitted while toast was open
    const next = JSON.parse(await hooks.tool.dynamic_context_workflow.execute({ action: 'start' }, ctx))
    assert.equal(next.afterPlanning, 'await_approval')
  })
}

test('[#12] custom interactive options.askUser clears unused pending row so stale /task-graph answer cannot fire later', async t => {
  const ws = workspace(t)
  const sid = 'r4-custom-askuser-clear'
  const hooks = await plugin({ directory: ws.projectRoot }, {
    version: '1.19.6',
    config: { storageRoot: ws.storageRoot, supervision: false },
    askUser: async () => ({ selected: ['await_approval'] }),
  })
  ws.defer(() => hooks.dispose())
  const ctx = context(sid)

  const res = JSON.parse(await hooks.tool.dynamic_context_workflow.execute({ action: 'start' }, ctx))
  assert.equal(res.afterPlanning, 'await_approval')

  const projectKey = digest([fs.realpathSync(ws.projectRoot), null])
  const directory = path.join(ws.storageRoot, projectKey, digest(sid))
  const inspector = createOpencodeHost({ projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory }, { sessionId: sid })
  ws.defer(() => inspector.storage.close())
  const rows = inspector.session.listRecords(sid, 'question').map(r => r.data)
  assert.equal(rows.at(-1)?.status, 'cleared', 'direct custom askUser reply must clear unused pending row')
})

// =============================================================================
// 4. [R4 P2 #15] Default HTTP llm.complete() rejects immediately on cancellation
//    while async onDelta / onTransportEvent is stalled after SSE completion
// =============================================================================
test('[#15] default HTTP llm.complete() immediately rejects on abort during stalled async onDelta after SSE [DONE]', async t => {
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

  const origin = 'http://127.0.0.1:42015'
  const endpoint = `${origin}/v1/chat/completions`
  const pool = mockAgent.get(origin)
  const mountSse = () => {
    pool.intercept({ path: '/v1/chat/completions', method: 'POST' }).reply(200, validSseBody('hello'), {
      headers: { 'content-type': 'text/event-stream', 'x-request-id': 'req_r4_abort' },
    })
  }

  const llm = createLlm({ provider: 'demo', model: 'demo', direct: { endpoint } })
  const payload = { model: 'demo', messages: [{ role: 'user', content: 'hi' }] }

  // Case A: Hold async onDelta open AFTER SSE completes, then abort -> MUST reject immediately without waiting for onDelta!
  {
    mountSse()
    const ctl = new AbortController()
    const deltaStarted = Promise.withResolvers()
    const deltaHold = Promise.withResolvers()
    let deltaCalls = 0

    const pending = llm.complete(payload, {
      signal: ctl.signal,
      async onDelta() {
        deltaCalls++
        if (deltaCalls === 1) {
          deltaStarted.resolve()
          await deltaHold.promise
        }
      },
    })

    await deltaStarted.promise
    // Wait long enough for SSE stream to finish [DONE] and reach callback drain
    await new Promise(resolve => setTimeout(resolve, 40))

    const abortReason = Object.assign(new Error('CANCELLED_DURING_DELTA_DRAIN'), { code: 'ABORT_AFTER_SSE' })
    ctl.abort(abortReason)

    // Must settle immediately while deltaHold is STILL pending!
    const outcome = await Promise.race([
      pending.then(
        value => ({ kind: 'fulfilled', value }),
        error => ({ kind: 'rejected', error }),
      ),
      new Promise(resolve => setTimeout(() => resolve({ kind: 'timed_out' }), 200)),
    ])
    assert.equal(outcome.kind, 'rejected', 'complete() must reject immediately on abort instead of hanging or fulfilling')
    assert.equal(outcome.error, abortReason)
    assert.equal(outcome.error.httpStatus, 200)
    assert.equal(outcome.error.serverRequestId, 'req_r4_abort')

    // Resolving or rejecting the stalled callback later must produce ZERO unhandledRejection
    deltaHold.reject(new Error('late-delta-error'))
    await new Promise(resolve => setTimeout(resolve, 30))
    assert.equal(unhandled.length, 0)
  }

  // Case B: Abort triggered right as the final onDelta resolves -> still rejects (never returns success after abort)
  {
    mountSse()
    const ctl = new AbortController()
    const abortReason = Object.assign(new Error('ABORTED_AT_FINISH'), { code: 'ABORT_AT_FINISH' })
    let aborted = false
    await assert.rejects(
      llm.complete(payload, {
        signal: ctl.signal,
        async onDelta() {
          await new Promise(resolve => setTimeout(resolve, 25))
          if (!aborted) {
            aborted = true
            ctl.abort(abortReason)
          }
        },
      }),
      err => err === abortReason,
    )
  }

  // Case C: Abort during stalled async onTransportEvent rejects immediately with zero unhandledRejection
  {
    mountSse()
    const ctl = new AbortController()
    const transportStarted = Promise.withResolvers()
    const transportHold = Promise.withResolvers()

    const pending = llm.complete(payload, {
      signal: ctl.signal,
      async onTransportEvent() {
        transportStarted.resolve()
        await transportHold.promise
      },
    })

    await transportStarted.promise
    const abortReason = Object.assign(new Error('CANCELLED_IN_TRANSPORT_EVENT'), { code: 'ABORT_TRANSPORT' })
    ctl.abort(abortReason)

    const outcome = await Promise.race([
      pending.then(
        value => ({ kind: 'fulfilled', value }),
        error => ({ kind: 'rejected', error }),
      ),
      new Promise(resolve => setTimeout(() => resolve({ kind: 'timed_out' }), 200)),
    ])
    assert.equal(outcome.kind, 'rejected')
    assert.equal(outcome.error, abortReason)

    transportHold.reject(new Error('late-transport-error'))
    await new Promise(resolve => setTimeout(resolve, 30))
    assert.equal(unhandled.length, 0)
  }
})

// =============================================================================
// 5. [R4 P2 #18 — Host side] Tool launch cleans up staged MXC outer payload
//    when spawn fails with ENOENT after backend.wrap()
// =============================================================================
test('[#18] spawn ENOENT after MXC backend.wrap() leaves zero orphaned outer-payload-*.json files', async t => {
  const ws = workspace(t)
  const stateDir = path.join(ws.storageRoot, 'mxc-state')
  fs.mkdirSync(stateDir, { recursive: true })
  const cacheDir = path.join(stateDir, '.unitflow-launcher-cache')

  const winPolicy = {
    platform: 'win32',
    workspace: ws.projectRoot,
    mode: 'workspace-write',
    protect: true,
    directories: [],
    declaredDirectories: [],
    absentDirectories: [],
    locations: [],
    privateFiles: [],
    excluded: [],
    probeRoot: stateDir,
  }

  const listOuterPayloads = () =>
    fs.existsSync(cacheDir)
      ? fs.readdirSync(cacheDir).filter(name => /^outer-payload-.*\.json$/.test(name))
      : []

  // Case A: Real resolveSandbox mxc-processcontainer backend + async spawn ENOENT
  {
    const mxcBackend = await resolveSandbox(winPolicy, { probe: async () => ({}) })
    assert.equal(mxcBackend.tier, 'mxc-processcontainer')

    let stagedPath = null
    let closeCalls = 0
    const enoentBackend = {
      tier: mxcBackend.tier,
      wrap(argv, active) {
        const vector = mxcBackend.wrap(argv, active)
        assert.equal(vector[2], '--payload-file')
        stagedPath = vector[3]
        assert.ok(fs.existsSync(stagedPath), 'backend.wrap() must stage a real outer-payload-*.json file')
        return ['/nonexistent-unitflow-spawn-enoent-binary', ...vector.slice(1)]
      },
      close() {
        closeCalls++
        mxcBackend.close?.()
      },
    }

    try {
      await assert.rejects(
        runConfined(
          enoentBackend,
          ['C:\\Windows\\System32\\cmd.exe', '/c', 'echo ok'],
          undefined,
          winPolicy,
          new AbortController().signal,
          5000,
        ),
        err => err?.code === 'ENOENT',
      )
      // Even BEFORE backend.close() is called, runConfined's own finally has already cleaned up the staged payload!
      assert.ok(stagedPath && !fs.existsSync(stagedPath), 'runConfined must remove staged outer payload on spawn ENOENT')
      assert.deepEqual(listOuterPayloads(), [], 'zero outer-payload-*.json files may remain after spawn ENOENT')
    } finally {
      enoentBackend.close()
    }
    assert.equal(closeCalls, 1)
    assert.deepEqual(listOuterPayloads(), [])
  }

  // Case B: Synchronous spawn failure (missing workspace cwd / empty vector error) + backend.close() coordination
  {
    const mxcBackend = await resolveSandbox(winPolicy, { probe: async () => ({}) })
    let stagedPath = null
    const syncFailBackend = {
      tier: mxcBackend.tier,
      wrap(argv, active) {
        const vector = mxcBackend.wrap(argv, active)
        stagedPath = vector[3]
        assert.ok(fs.existsSync(stagedPath))
        // Returning an invalid cwd / throwing inside spawnProcess leaves cleanup to runConfined + backend.close()
        return vector
      },
      close() { mxcBackend.close?.() },
    }
    const missingCwdPolicy = { ...winPolicy, workspace: path.join(ws.projectRoot, 'does-not-exist-cwd') }
    try {
      await assert.rejects(
        runConfined(
          syncFailBackend,
          ['C:\\Windows\\System32\\cmd.exe', '/c', 'echo ok'],
          undefined,
          missingCwdPolicy,
          new AbortController().signal,
          5000,
        ),
        err => err?.code === 'ENOENT',
      )
    } finally {
      syncFailBackend.close()
    }
    assert.ok(stagedPath && !fs.existsSync(stagedPath))
    assert.deepEqual(listOuterPayloads(), [], 'zero outer-payload-*.json files may remain after missing-cwd spawn ENOENT')
  }
})

// =============================================================================
// 6. [R4 P2 #19] Interrupted repack rolls back tarball & manifests atomically,
//    and partial --slots packs recompute actual on-disk archive hashes
// =============================================================================
test('[#19] EIO on SHA256SUMS.json rename rolls back existing tarball & manifests atomically and partial pack recomputes on-disk hashes', t => {
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r4-pack-rollback-'))
  t.after(() => __ufWinSafeRm(out))

  // Step 1: Publish initial slot 0 cleanly
  const initial = packLines([0], { out })
  const archiveFile = Object.keys(initial.sums)[0]
  assert.ok(archiveFile)

  const archivePath = path.join(out, archiveFile)
  const compatPath = path.join(out, 'OPENCODE-COMPATIBILITY.json')
  const sumsPath = path.join(out, 'SHA256SUMS.json')

  // Replace slot 0 archive with a distinct valid gzip+tar v1 sentinel archive + matching v1 manifest/checksum
  // so any unrolled-back overwrite during repack is unmistakably distinguishable!
  const v1Compat = JSON.parse(fs.readFileSync(compatPath, 'utf8'))
  const tarHeader = (name, size) => {
    const hdr = Buffer.alloc(512, 0)
    hdr.write(name, 0, 100, 'utf8')
    hdr.write('0000644\0', 100, 8, 'ascii')
    hdr.write('0000000\0', 108, 8, 'ascii')
    hdr.write('0000000\0', 116, 8, 'ascii')
    hdr.write(size.toString(8).padStart(11, '0') + '\0', 124, 12, 'ascii')
    hdr.write('00000000000\0', 136, 12, 'ascii')
    hdr.fill(0x20, 148, 156)
    hdr[156] = 0x30
    hdr.write('ustar\0', 257, 6, 'ascii')
    hdr.write('00', 263, 2, 'ascii')
    let sum = 0
    for (let i = 0; i < 512; i++) sum += hdr[i]
    hdr.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii')
    return hdr
  }
  const v1Files = {
    'package/package.json': JSON.stringify({
      name: 'opencode-unitflow',
      version: v1Compat[0].packageVersion,
      opencodeSlot: 0,
      main: './server.mjs',
      exports: {
        '.': './server.mjs',
        './tui': './tui.mjs',
        './host': './adapter/opencode-host.mjs',
        './package.json': './package.json',
      },
      peerDependencies: { [v1Compat[0].peerPackage ?? '@opencode/plugin']: v1Compat[0].peer },
    }, null, 2) + '\n',
    'package/OPENCODE-COMPATIBILITY.json': JSON.stringify(v1Compat[0], null, 2) + '\n',
    'package/server.mjs': 'export default {}\n',
    'package/index.mjs': 'export default {}\n',
    'package/tui.mjs': 'export default {}\n',
    'package/adapter/opencode-host.mjs': 'export default {}\n',
    'package/v1-sentinel.txt': 'PREEXISTING-V1-ARCHIVE-BYTES-SENTINEL\n',
  }
  const v1Chunks = []
  for (const [name, content] of Object.entries(v1Files)) {
    const body = Buffer.from(content, 'utf8')
    v1Chunks.push(tarHeader(name, body.length), body)
    const pad = (512 - (body.length % 512)) % 512
    if (pad > 0) v1Chunks.push(Buffer.alloc(pad, 0))
  }
  v1Chunks.push(Buffer.alloc(1024, 0))
  const v1TarballBytes = gzipSync(Buffer.concat(v1Chunks))
  const v1TarballHash = createHash('sha256').update(v1TarballBytes).digest('hex')
  fs.writeFileSync(archivePath, v1TarballBytes)
  const v1CompatBytes = Buffer.from(JSON.stringify(v1Compat, null, 2) + '\n', 'utf8')
  fs.writeFileSync(compatPath, v1CompatBytes)
  const v1SumsBytes = Buffer.from(JSON.stringify({ [archiveFile]: v1TarballHash }, null, 2) + '\n', 'utf8')
  fs.writeFileSync(sumsPath, v1SumsBytes)

  // Step 2: Inject EIO on the final SHA256SUMS.json rename during repack of slot 0
  const realRenameSync = fs.renameSync
  let injectedEio = false
  t.mock.method(fs, 'renameSync', (from, to) => {
    if (!injectedEio && to === sumsPath) {
      injectedEio = true
      throw Object.assign(new Error('injected EIO on SHA256SUMS.json rename'), { code: 'EIO', syscall: 'rename' })
    }
    return realRenameSync(from, to)
  })

  assert.throws(
    () => packLines([0], { out }),
    err => err?.code === 'EIO',
  )
  assert.equal(injectedEio, true)

  // Step 3: Verify tarball, OPENCODE-COMPATIBILITY.json, and SHA256SUMS.json were ALL rolled back to exact v1 bytes!
  assert.deepEqual(fs.readFileSync(archivePath), v1TarballBytes, 'failed repack must restore pre-existing tarball bytes')
  assert.deepEqual(fs.readFileSync(compatPath), v1CompatBytes, 'failed repack must restore pre-existing OPENCODE-COMPATIBILITY.json')
  assert.deepEqual(fs.readFileSync(sumsPath), v1SumsBytes, 'failed repack must restore pre-existing SHA256SUMS.json')
  const rolledBackSums = JSON.parse(fs.readFileSync(sumsPath, 'utf8'))
  assert.equal(
    createHash('sha256').update(fs.readFileSync(archivePath)).digest('hex'),
    rolledBackSums[archiveFile],
    'archive hash and SHA256SUMS.json must remain consistent after rollback',
  )
  assert.deepEqual(
    fs.readdirSync(out).filter(name => name.endsWith('.tmp')),
    [],
    'no temp files may remain after rollback',
  )
  const verifyUnlocked = acquireFileLease(path.join(out, '.pack-manifest.lock'), { busy: 'PACK_MANIFEST_LOCK_HELD' })
  verifyUnlocked.release()

  // Step 4: Verify partial --slots pack fails closed (PACK_INTEGRITY_MISMATCH) when untouched slot 0's SHA256SUMS.json mismatches on-disk bytes (OC R7 P1 #5),
  // and succeeds once SHA256SUMS.json matches slot 0's actual bytes while adding slot 4 with freshly measured digest.
  const staleHash = '0'.repeat(64)
  fs.writeFileSync(sumsPath, JSON.stringify({ [archiveFile]: staleHash }, null, 2) + '\n', 'utf8')
  assert.throws(
    () => packLines([4], { out }),
    err => err?.code === 'PACK_INTEGRITY_MISMATCH',
    'partial pack must fail closed instead of silently certifying mismatched retained slot 0',
  )
  fs.writeFileSync(sumsPath, JSON.stringify({ [archiveFile]: v1TarballHash }, null, 2) + '\n', 'utf8')
  const partial = packLines([4], { out })
  const slot4Archive = Object.keys(partial.sums)[0]
  assert.ok(slot4Archive && slot4Archive !== archiveFile)

  const mergedSums = JSON.parse(fs.readFileSync(sumsPath, 'utf8'))
  assert.equal(mergedSums[archiveFile], v1TarballHash, 'partial pack must verify and retain untouched slot 0 digest')
  assert.notEqual(mergedSums[archiveFile], staleHash)
  assert.equal(
    mergedSums[slot4Archive],
    createHash('sha256').update(fs.readFileSync(path.join(out, slot4Archive))).digest('hex'),
  )
})

test('[#19] EIO on SHA256SUMS.json rename into an empty directory unlinks newly created tarball and compatibility manifest', t => {
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r4-pack-fresh-rollback-'))
  t.after(() => __ufWinSafeRm(out))
  const sumsPath = path.join(out, 'SHA256SUMS.json')

  const realRenameSync = fs.renameSync
  let injectedEio = false
  t.mock.method(fs, 'renameSync', (from, to) => {
    if (!injectedEio && to === sumsPath) {
      injectedEio = true
      throw Object.assign(new Error('injected EIO on fresh SHA256SUMS.json rename'), { code: 'EIO', syscall: 'rename' })
    }
    return realRenameSync(from, to)
  })

  assert.throws(
    () => packLines([0], { out }),
    err => err?.code === 'EIO',
  )
  assert.equal(injectedEio, true)
  assert.deepEqual(
    fs.readdirSync(out).filter(name => name !== '.pack-manifest.lock' && name !== '.pack-manifest.lock.gate' && name !== '.pack-tx.epoch'),
    [],
    'failed fresh pack must leave zero tarballs, manifests, or temp files',
  )
  const epochPath = path.join(out, '.pack-tx.epoch')
  if (fs.existsSync(epochPath)) {
    const epoch = JSON.parse(fs.readFileSync(epochPath, 'utf8'))
    assert.equal(epoch.seq % 2, 0, 'seqlock epoch must be finalized to EVEN after clean rollback')
  }
  const verifyUnlocked = acquireFileLease(path.join(out, '.pack-manifest.lock'), { busy: 'PACK_MANIFEST_LOCK_HELD' })
  verifyUnlocked.release()
})
