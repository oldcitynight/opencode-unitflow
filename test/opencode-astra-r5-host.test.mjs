// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { gzipSync } from 'node:zlib'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { MockAgent, getGlobalDispatcher, setGlobalDispatcher } from 'undici'
import { UnitFlowEngine, UnitFlowOrchestrator, createControlToolSpecs, digest } from 'unitflow-core'
import plugin from '../index.mjs'
import { createLlm } from '../adapter/llm-adapter.mjs'
import { createOpencodeHost } from '../adapter/opencode-host.mjs'
import { createRuntime } from '../adapter/runtime.mjs'
import { digestLocalAttachment } from '../adapter/session-adapter.mjs'
import { runConfined } from '../adapter/tools-adapter.mjs'
import { acquireFileLease } from '../platform/lease.mjs'
import { resolveSandbox } from '../platform/sandbox.mjs'
import lines from '../compat/lines.json' with { type: 'json' }
import manifest from '../package.json' with { type: 'json' }
import {
  packLines,
  publishPackArtifacts,
  readPublishedPack,
  recoverPackPublication,
} from '../scripts/pack-line.mjs'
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
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex')
const sha512 = bytes => createHash('sha512').update(bytes).digest('hex')

function workspace(t) {
  const ws = createTempWorkspace('opencode-astra-r5-')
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
        title: 'R5 Host Audit Workflow',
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
    `data: ${JSON.stringify({ id: 'chatcmpl_r5', model: 'demo', choices: [{ index: 0, delta: { role: 'assistant', content: text }, finish_reason: null }] })}\n\n`,
    `data: ${JSON.stringify({ id: 'chatcmpl_r5', model: 'demo', choices: [{ index: 0, delta: {}, finish_reason: 'stop' }], usage: { prompt_tokens: 5, completion_tokens: 2, total_tokens: 7 } })}\n\n`,
    'data: [DONE]\n\n',
  ].join('')
}

function sampleReceipt(slot) {
  const line = lines[slot]
  const packageVersion = `${manifest.version}${slot}`
  return {
    ...line,
    packageVersion,
    peer: '~' + line.minimum,
    protocol: { major: 1, minor: 0 },
    platforms: manifest.os,
  }
}

function slotArchiveName(slot) {
  return `${manifest.name}-${manifest.version}${slot}.tgz`
}

function buildTarHeader(name, size) {
  const header = Buffer.alloc(512, 0)
  header.write(name, 0, 100, 'utf8')
  header.write('0000644\0', 100, 8, 'ascii')
  header.write('0000000\0', 108, 8, 'ascii')
  header.write('0000000\0', 116, 8, 'ascii')
  header.write(size.toString(8).padStart(11, '0') + '\0', 124, 12, 'ascii')
  header.write('00000000000\0', 136, 12, 'ascii')
  header.fill(0x20, 148, 156)
  header[156] = 0x30
  header.write('ustar\0', 257, 6, 'ascii')
  header.write('00', 263, 2, 'ascii')
  let sum = 0
  for (let i = 0; i < 512; i++) sum += header[i]
  header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii')
  return header
}

function makeSlotTgz(slot, { marker = 'v1', receipt = sampleReceipt(slot) } = {}) {
  const era = receipt.era ?? lines[slot]?.era
  const entry = era <= 1 ? './server.mjs' : './index.mjs'
  const peerPkg = receipt.peerPackage ?? (era === 0 ? '@opencode/plugin' : '@opencode-ai/plugin')
  const pkg = {
    name: manifest.name,
    version: receipt.packageVersion,
    opencodeSlot: receipt.slot,
    main: entry,
    exports: {
      '.': entry,
      ...(era !== 4 ? { './tui': './tui.mjs' } : {}),
      './host': './adapter/opencode-host.mjs',
      './package.json': './package.json',
    },
    peerDependencies: { [peerPkg]: receipt.peer },
  }
  const chunks = []
  for (const [name, text] of [
    ['package/package.json', JSON.stringify(pkg, null, 2) + '\n'],
    ['package/OPENCODE-COMPATIBILITY.json', JSON.stringify(receipt, null, 2) + '\n'],
    ['package/index.mjs', 'export default {}\n'],
    ['package/adapter/opencode-host.mjs', 'export default {}\n'],
    ...(era <= 1 ? [['package/server.mjs', 'export default {}\n']] : []),
    ...(era !== 4 ? [['package/tui.mjs', 'export default {}\n']] : []),
    ['package/marker.txt', String(marker) + '\n'],
  ]) {
    const body = Buffer.from(text, 'utf8')
    chunks.push(buildTarHeader(name, body.byteLength))
    chunks.push(body)
    const rem = body.byteLength % 512
    if (rem !== 0) chunks.push(Buffer.alloc(512 - rem, 0))
  }
  chunks.push(Buffer.alloc(1024, 0))
  return gzipSync(Buffer.concat(chunks))
}

// =============================================================================
// 1. [R5 P2 #16] Approval hashing preserves literal attachment paths with edge
//    whitespace instead of trimming them before resolution
// =============================================================================
test('[#16] digestLocalAttachment hashes literal attachment paths with leading, trailing, and interior whitespace', t => {
  const ws = workspace(t)
  const leadingPath = path.join(ws.projectRoot, ' brief.txt')
  const trimmedDecoy = path.join(ws.projectRoot, 'brief.txt')
  const trailingPath = path.join(ws.projectRoot, 'notes.txt ')
  const interiorPath = path.join(ws.projectRoot, 'notes .txt')
  const literalFileSchemePath = path.join(ws.projectRoot, ' file:literal.txt')

  fs.writeFileSync(leadingPath, 'LEADING-SPACE-BYTES-V1', 'utf8')
  fs.writeFileSync(trimmedDecoy, 'TRIMMED-DECOY-BYTES', 'utf8')
  fs.writeFileSync(trailingPath, 'TRAILING-SPACE-BYTES', 'utf8')
  fs.writeFileSync(interiorPath, 'INTERIOR-SPACE-BYTES', 'utf8')
  fs.writeFileSync(literalFileSchemePath, 'LITERAL-SPACE-FILE-COLON', 'utf8')

  // Leading-space relative path must hash " brief.txt", NOT return { missing: true } or hash "brief.txt"
  const leadingHash = digestLocalAttachment({ type: 'file', path: ' brief.txt' }, ws.projectRoot)
  assert.equal(leadingHash, sha256(Buffer.from('LEADING-SPACE-BYTES-V1', 'utf8')))
  assert.notEqual(leadingHash, sha256(Buffer.from('TRIMMED-DECOY-BYTES', 'utf8')))

  // Trailing-space relative path via filePath
  assert.equal(
    digestLocalAttachment({ type: 'file', filePath: 'notes.txt ' }, ws.projectRoot),
    sha256(Buffer.from('TRAILING-SPACE-BYTES', 'utf8')),
  )

  // Interior-space relative path via source.path
  assert.equal(
    digestLocalAttachment({ type: 'file', source: { path: 'notes .txt' } }, ws.projectRoot),
    sha256(Buffer.from('INTERIOR-SPACE-BYTES', 'utf8')),
  )

  // Absolute path with trailing space must remain untrimmed
  assert.equal(
    digestLocalAttachment({ type: 'file', path: trailingPath }, ws.projectRoot),
    sha256(Buffer.from('TRAILING-SPACE-BYTES', 'utf8')),
  )

  // Leading space before "file:" is a literal filename, not a file: URL
  assert.equal(
    digestLocalAttachment({ type: 'file', path: ' file:literal.txt' }, ws.projectRoot),
    sha256(Buffer.from('LITERAL-SPACE-FILE-COLON', 'utf8')),
  )

  // Pure-whitespace empty path field is skipped so the next valid field is used
  assert.equal(
    digestLocalAttachment({ type: 'file', path: '   \t ', filePath: ' brief.txt' }, ws.projectRoot),
    sha256(Buffer.from('LEADING-SPACE-BYTES-V1', 'utf8')),
  )
})

for (const nodeWorker of [false, true]) {
  test(`[#16] mutating leading-space relative attachment " brief.txt" invalidates saved approval (nodeWorker=${nodeWorker})`, async t => {
    const ws = workspace(t)
    const sid = 'r5-edge-whitespace-attachment'
    const seeded = await seedCommittedPlanAwaitingApproval(ws, sid)
    await seeded.engine.close()

    const leadingFile = path.join(ws.projectRoot, ' brief.txt')
    const decoyFile = path.join(ws.projectRoot, 'brief.txt')
    fs.writeFileSync(leadingFile, 'leading-v1', 'utf8')
    fs.writeFileSync(decoyFile, 'decoy-constant', 'utf8')

    const sessionMessages = [
      {
        info: { id: 'u1', role: 'user' },
        parts: [{
          id: 'prt_ws_1',
          type: 'file',
          filename: ' brief.txt',
          mime: 'text/plain',
          path: ' brief.txt',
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

    // Step 1: Request and save approval under " brief.txt" = 'leading-v1'
    const first = JSON.parse(await hooks.tool.dynamic_context_workflow.execute({ action: 'approve' }, planCtx()))
    assert.equal(first.result.phase, 'WAITING_PLAN_APPROVAL')
    const fp1 = /answer ([a-f0-9]{12})/.exec(first.question)?.[1]
    assert.ok(fp1)

    const ans1 = { parts: [] }
    await hooks['command.execute.before']({ sessionID: sid, command: 'task-graph', arguments: `answer ${fp1} 1` }, ans1)
    assert.match(ans1.parts[0].text, /user answered/)

    // Step 2: Mutate ONLY " brief.txt" in-place (leaving trimmed decoy "brief.txt" untouched)
    fs.writeFileSync(leadingFile, 'leading-v2', 'utf8')

    // Step 3: Approve MUST detect the byte change in " brief.txt" and reject stale fp1
    const second = JSON.parse(await hooks.tool.dynamic_context_workflow.execute({ action: 'approve' }, planCtx()))
    assert.equal(second.result.phase, 'WAITING_PLAN_APPROVAL', 'mutating " brief.txt" must invalidate saved approval')
    const fp2 = /answer ([a-f0-9]{12})/.exec(second.question)?.[1]
    assert.ok(fp2)
    assert.notEqual(fp2, fp1, 'changing bytes of " brief.txt" must change approval fingerprint')

    // Step 4: Mutate " brief.txt" again BEFORE answering fp2 -> command.execute.before must reject immediately
    fs.writeFileSync(leadingFile, 'leading-v3', 'utf8')
    const staleAns2 = { parts: [] }
    await hooks['command.execute.before']({ sessionID: sid, command: 'task-graph', arguments: `answer ${fp2} 1` }, staleAns2)
    assert.doesNotMatch(staleAns2.parts[0].text, /user answered/)

    // Step 5: Re-request under 'leading-v3', answer while unchanged -> succeeds
    const third = JSON.parse(await hooks.tool.dynamic_context_workflow.execute({ action: 'approve' }, planCtx()))
    const fp3 = /answer ([a-f0-9]{12})/.exec(third.question)?.[1]
    assert.ok(fp3 && fp3 !== fp2 && fp3 !== fp1)

    const ans3 = { parts: [] }
    await hooks['command.execute.before']({ sessionID: sid, command: 'task-graph', arguments: `answer ${fp3} 1` }, ans3)
    assert.match(ans3.parts[0].text, /user answered/)

    const approved = JSON.parse(await hooks.tool.dynamic_context_workflow.execute({ action: 'approve' }, planCtx()))
    assert.equal(approved.phase, 'WAITING_NATIVE_PLAN')
  })
}

// =============================================================================
// 2. [R5 P2 #17] Late custom UI reply clearing A must NOT clear newer pending B
// =============================================================================
test('[#17] pending A -> pending B -> cleared A leaves pending B answerable and preserves session-wide clear', async t => {
  const ws = workspace(t)
  const sid = 'r5-question-targeted-clear'
  const host = createOpencodeHost(ws, { sessionId: sid })
  ws.defer(() => host.storage.close())

  const qA = { question: 'Question A?', options: [{ mode: 'a1', label: 'A1' }, { mode: 'a2', label: 'A2' }] }
  const qB = { question: 'Question B?', options: [{ mode: 'b1', label: 'B1' }, { mode: 'b2', label: 'B2' }] }
  const fpA = '111111111111'
  const fpB = '222222222222'

  // Case 1: pending A -> pending B -> cleared A -> B remains 100% answerable
  assert.deepEqual(
    await host.session.publishPendingQuestion(sid, { fingerprint: fpA, contractDigest: 'd1', question: qA, instruction: 'pick A', sinceSeq: 0 }),
    { status: 'published' },
  )
  assert.deepEqual(
    await host.session.publishPendingQuestion(sid, { fingerprint: fpB, contractDigest: 'd1', question: qB, instruction: 'pick B', sinceSeq: 1 }),
    { status: 'published' },
  )
  // Late custom UI reply clears A specifically
  host.session.appendRecord(sid, 'question', { status: 'cleared', fingerprint: fpA })

  assert.equal(await host.session.answerQuestion(sid, { fingerprint: fpA, optionIndex: 1 }), false, 'cleared A must not be answerable')
  assert.equal(await host.session.answerQuestion(sid, { fingerprint: fpB, optionIndex: 2 }), true, 'newer pending B must stay answerable after cleared A')

  // Even a second late cleared A after B is answered must NOT wipe B's unconsumed answer
  host.session.appendRecord(sid, 'question', { status: 'cleared', fingerprint: fpA })
  const consumedB = await host.session.consumeQuestionAnswer(sid, { fingerprint: fpB, contractDigest: 'd1' })
  assert.equal(consumedB.status, 'consumed')
  assert.equal(consumedB.answer, 'b2')

  // Case 2: ABA promptId protection: pending A (P1) -> pending B (P2) -> pending A (P3) -> cleared A (P1) leaves A(P3) answerable
  assert.deepEqual(
    await host.session.publishPendingQuestion(sid, { fingerprint: fpA, contractDigest: 'd1', question: qA, instruction: 'pick A #1', sinceSeq: consumedB.lastSeq, promptId: 'prompt-1' }),
    { status: 'published' },
  )
  const seqA1 = host.session.listRecords(sid, 'question').at(-1).seq
  assert.deepEqual(
    await host.session.publishPendingQuestion(sid, { fingerprint: fpB, contractDigest: 'd1', question: qB, instruction: 'pick B #2', sinceSeq: seqA1, promptId: 'prompt-2' }),
    { status: 'published' },
  )
  const seqB2 = host.session.listRecords(sid, 'question').at(-1).seq
  assert.deepEqual(
    await host.session.publishPendingQuestion(sid, { fingerprint: fpA, contractDigest: 'd1', question: qA, instruction: 'pick A #3', sinceSeq: seqB2, promptId: 'prompt-3' }),
    { status: 'published' },
  )
  host.session.appendRecord(sid, 'question', { status: 'cleared', fingerprint: fpA, promptId: 'prompt-1' })
  assert.equal(await host.session.answerQuestion(sid, { fingerprint: fpA, optionIndex: 1 }), true, 'stale prompt-1 clear must not clear newer prompt-3')
  const consumedA3 = await host.session.consumeQuestionAnswer(sid, { fingerprint: fpA, contractDigest: 'd1' })
  assert.equal(consumedA3.status, 'consumed')
  assert.equal(consumedA3.answer, 'a1')

  // Case 3: Session-wide clear (no fingerprint, e.g. session.deleted) STILL clears active pending question
  assert.deepEqual(
    await host.session.publishPendingQuestion(sid, { fingerprint: fpB, contractDigest: 'd1', question: qB, instruction: 'pick B #4', sinceSeq: consumedA3.lastSeq }),
    { status: 'published' },
  )
  host.session.appendRecord(sid, 'question', { status: 'cleared' })
  assert.equal(await host.session.answerQuestion(sid, { fingerprint: fpB, optionIndex: 1 }), false, 'session-wide clear without fingerprint must clear pending B')
})

test('[#17] runtime overlapping custom askUser reply for A clears only A while newer pending B stays answerable', async t => {
  const ws = workspace(t)
  const sid = 'r5-runtime-overlapping-askuser'
  const seeded = await seedCommittedPlanAwaitingApproval(ws, sid)
  await seeded.engine.close()

  const promptAEntered = Promise.withResolvers()
  const releasePromptA = Promise.withResolvers()
  let promptBFp = null
  let questionCalls = 0

  const bridge = async (kind, data) => {
    if (kind !== 'question') return null
    questionCalls++
    if (questionCalls === 1) {
      // First prompt (A): simulate a slow custom UI dialog that later replies directly
      promptAEntered.resolve(data.fingerprint)
      await releasePromptA.promise
      return { selected: ['approve'] }
    }
    // Second prompt (B): returns pending toast so user answers via /task-graph answer B
    promptBFp = data.fingerprint
    return {
      __unitflowPendingQuestion: true,
      fingerprint: data.fingerprint,
      instruction: data.instruction,
    }
  }

  const runtime = createRuntime({ directory: ws.projectRoot }, { config: { storageRoot: ws.storageRoot, supervision: false } }, bridge)
  ws.defer(() => runtime({ op: 'dispose' }))

  // Prompt A: approve under user message v1 -> publishes pending A, waits in custom UI
  const stateV1 = {
    agent: 'plan',
    history: [{ id: 'u1', role: 'user', kind: 'user', content: [{ type: 'text', text: 'v1 spec' }] }],
  }
  const runA = runtime({
    op: 'execute',
    sid,
    state: stateV1,
    name: 'dynamic_context_workflow',
    args: { action: 'approve' },
    invocation: 'inv-a',
  })
  const fpA = await promptAEntered.promise

  // Prompt B: user updates request to v2 -> approve produces distinct fingerprint B and publishes pending B
  const stateV2 = {
    agent: 'plan',
    history: [{ id: 'u1', role: 'user', kind: 'user', content: [{ type: 'text', text: 'v2 spec' }] }],
  }
  const resB = await runtime({
    op: 'execute',
    sid,
    state: stateV2,
    name: 'dynamic_context_workflow',
    args: { action: 'approve' },
    invocation: 'inv-b',
  })
  assert.equal(resB.phase, 'WAITING_PLAN_APPROVAL')
  assert.ok(promptBFp && promptBFp !== fpA, 'second prompt must have distinct fingerprint B')

  // Now late custom UI reply for A arrives and appends { status: 'cleared', fingerprint: fpA, promptId }.
  // Core rejects A's stale approval because the contract changed to v2 while A was waiting.
  releasePromptA.resolve()
  await assert.rejects(runA, { code: 'DYNAMIC_CONTEXT_PLAN_CHANGED_DURING_APPROVAL' })

  // Verify the log literally has pending A -> pending B -> cleared A
  const projectKey = digest([fs.realpathSync(ws.projectRoot), null])
  const directory = path.join(ws.storageRoot, projectKey, digest(sid))
  const inspector = createOpencodeHost({ projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory }, { sessionId: sid })
  ws.defer(() => inspector.storage.close())
  const seqRows = inspector.session.listRecords(sid, 'question').map(r => ({ status: r.data.status, fp: r.data.fingerprint }))
  assert.deepEqual(seqRows, [
    { status: 'pending', fp: fpA },
    { status: 'pending', fp: promptBFp },
    { status: 'cleared', fp: fpA },
  ])

  // Answering B MUST still return true despite cleared A being the last row!
  const acceptedB = await runtime({ op: 'answer', sid, state: stateV2, args: `answer ${promptBFp} 1` })
  assert.equal(acceptedB, true, 'answering newer pending B must succeed after late cleared A')

  // Repeating approve under stateV2 consumes B's answer cleanly!
  const approvedB = await runtime({
    op: 'execute',
    sid,
    state: stateV2,
    name: 'dynamic_context_workflow',
    args: { action: 'approve' },
    invocation: 'inv-b2',
  })
  assert.equal(approvedB.phase, 'WAITING_NATIVE_PLAN')
})

// =============================================================================
// 3. [R5 P2 #18] Synchronous cancellation inside onTransportEvent emits zero
//    unhandledRejection even when callback returns a rejected Promise
// =============================================================================
test('[#18] synchronous abort + rejected Promise inside onTransportEvent emits zero unhandledRejection', async t => {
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

  const origin = 'http://127.0.0.1:42018'
  const endpoint = `${origin}/v1/chat/completions`
  const pool = mockAgent.get(origin)
  const mountSse = () => {
    pool.intercept({ path: '/v1/chat/completions', method: 'POST' }).reply(200, validSseBody('ok'), {
      headers: { 'content-type': 'text/event-stream', 'x-request-id': 'req_r5_sync_abort' },
    })
  }

  const llm = createLlm({ provider: 'demo', model: 'demo', direct: { endpoint } })
  const payload = { model: 'demo', messages: [{ role: 'user', content: 'hi' }] }

  // Case A: Synchronous abort + returns already-rejected Promise.reject(...)
  {
    mountSse()
    const ctl = new AbortController()
    const abortReason = Object.assign(new Error('SYNC_ABORT_IN_TRANSPORT'), { code: 'SYNC_ABORT_A' })
    await assert.rejects(
      llm.complete(payload, {
        signal: ctl.signal,
        onTransportEvent() {
          ctl.abort(abortReason)
          return Promise.reject(new Error('callback-rejected-after-sync-abort'))
        },
      }),
      err => err === abortReason && err.httpStatus === 200 && err.serverRequestId === 'req_r5_sync_abort',
    )
  }

  // Case B: async onTransportEvent synchronously aborts before first await and throws
  {
    mountSse()
    const ctl = new AbortController()
    const abortReason = Object.assign(new Error('ASYNC_SYNC_THROW_ABORT'), { code: 'SYNC_ABORT_B' })
    await assert.rejects(
      llm.complete(payload, {
        signal: ctl.signal,
        async onTransportEvent() {
          ctl.abort(abortReason)
          throw new Error('async-sync-throw-after-abort')
        },
      }),
      err => err === abortReason && err.httpStatus === 200,
    )
  }

  // Case C: Synchronous abort + returns Promise that rejects asynchronously later
  {
    mountSse()
    const ctl = new AbortController()
    const abortReason = Object.assign(new Error('SYNC_ABORT_LATE_REJECT'), { code: 'SYNC_ABORT_C' })
    await assert.rejects(
      llm.complete(payload, {
        signal: ctl.signal,
        onTransportEvent() {
          ctl.abort(abortReason)
          return new Promise((_, reject) => setTimeout(() => reject(new Error('late-reject-after-sync-abort')), 15))
        },
      }),
      err => err === abortReason,
    )
  }

  // Allow all timers and rejection tracking turns to flush completely
  await new Promise(resolve => setTimeout(resolve, 60))
  assert.equal(unhandled.length, 0, `expected 0 unhandledRejection events, got ${unhandled.length}`)
})

// =============================================================================
// 4. [R5 P2 #19-host] Staged-payload cleanup in tools-adapter.mjs NEVER removes
//    a file whose identity was never established or whose content/identity changed
// =============================================================================
test('[#19-host] runConfined preserves staged payload on failed initial lstat, inode-reuse replacement, hardlink, and symlink swap', async t => {
  const ws = workspace(t)
  const stateDir = path.join(ws.storageRoot, 'mxc-r5-state')
  fs.mkdirSync(stateDir, { recursive: true })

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

  // Case A: Initial lstat fails with EIO -> snapshot is null -> cleanup MUST NOT delete payloadFile!
  {
    const mxcBackend = await resolveSandbox(winPolicy, { probe: async () => ({}) })
    let stagedPath = null
    let originalBytes = null
    let injectedInitialLstatFailure = false
    const realLstatSync = fs.lstatSync

    const backend = {
      tier: mxcBackend.tier,
      wrap(argv, active) {
        const vector = mxcBackend.wrap(argv, active)
        stagedPath = vector[3]
        originalBytes = fs.readFileSync(stagedPath)
        return ['/nonexistent-unitflow-r5-binary', ...vector.slice(1)]
      },
      close() { mxcBackend.close?.() },
    }

    const mockLstat = t.mock.method(fs, 'lstatSync', (p, opts) => {
      if (stagedPath && p === stagedPath && !injectedInitialLstatFailure) {
        injectedInitialLstatFailure = true
        throw Object.assign(new Error('injected EIO on initial payload lstat'), { code: 'EIO' })
      }
      return realLstatSync(p, opts)
    })

    try {
      await assert.rejects(
        runConfined(
          backend,
          ['C:\\Windows\\System32\\cmd.exe', '/c', 'echo ok'],
          undefined,
          winPolicy,
          new AbortController().signal,
          5000,
        ),
        err => err?.code === 'ENOENT',
      )
      assert.equal(injectedInitialLstatFailure, true)
      assert.equal(fs.existsSync(stagedPath), true, 'cleanup must NEVER delete a file whose initial identity was never established')
      assert.deepEqual(fs.readFileSync(stagedPath), originalBytes)
    } finally {
      mockLstat.mock.restore()
      if (stagedPath) fs.rmSync(stagedPath, { force: true })
      backend.close()
    }
  }

  // Case B: Inode-reuse replacement (identical dev, ino, AND identical byte length, different sha256) MUST be preserved!
  {
    const mxcBackend = await resolveSandbox(winPolicy, { probe: async () => ({}) })
    let stagedPath = null
    let origStat = null
    let replacementBytes = null
    const realLstatSync = fs.lstatSync
    const realFstatSync = fs.fstatSync
    let replacePhase = false
    const replacementFds = new Set()
    const realOpenSync = fs.openSync

    // Run a tiny real Node child that replaces stagedPath with same-size different bytes
    const backend = {
      tier: mxcBackend.tier,
      wrap(argv, active) {
        const vector = mxcBackend.wrap(argv, active)
        stagedPath = vector[3]
        const origBytes = fs.readFileSync(stagedPath)
        origStat = realLstatSync(stagedPath, { bigint: true })
        // Create replacement content of the EXACT same byte length, flipped first byte
        replacementBytes = Buffer.from(origBytes)
        replacementBytes[0] = replacementBytes[0] === 0x7b ? 0x20 : 0x7b
        const replaceScript = `
          const fs = require('node:fs');
          const p = process.argv[1];
          const b = Buffer.from(process.argv[2], 'base64');
          fs.unlinkSync(p);
          fs.writeFileSync(p, b, { mode: 0o600 });
        `
        // Keep --payload-file <stagedPath> in vector so runConfined tracks & cleans it
        return [
          process.execPath,
          '-e',
          replaceScript,
          stagedPath,
          replacementBytes.toString('base64'),
          '--payload-file',
          stagedPath,
        ]
      },
      close() { mxcBackend.close?.() },
    }

    // After initial snapshot completes, simulate kernel recycling the exact same (dev, ino)
    let snapshotLstats = 0
    const mockOpen = t.mock.method(fs, 'openSync', (p, ...rest) => {
      const fd = realOpenSync(p, ...rest)
      if (replacePhase && stagedPath && p === stagedPath) replacementFds.add(fd)
      return fd
    })
    const mockLstat = t.mock.method(fs, 'lstatSync', (p, opts) => {
      const st = realLstatSync(p, opts)
      if (stagedPath && p === stagedPath) {
        snapshotLstats++
        if (snapshotLstats >= 2) {
          replacePhase = true
          // Force identical (dev, ino) to simulate POSIX inode reuse!
          return new Proxy(st, {
            get(target, prop) {
              if (prop === 'dev') return origStat.dev
              if (prop === 'ino') return origStat.ino
              const v = Reflect.get(target, prop, target)
              return typeof v === 'function' ? v.bind(target) : v
            },
          })
        }
      }
      return st
    })
    const mockFstat = t.mock.method(fs, 'fstatSync', (fd, opts) => {
      const st = realFstatSync(fd, opts)
      if (replacementFds.has(fd)) {
        return new Proxy(st, {
          get(target, prop) {
            if (prop === 'dev') return origStat.dev
            if (prop === 'ino') return origStat.ino
            const v = Reflect.get(target, prop, target)
            return typeof v === 'function' ? v.bind(target) : v
          },
        })
      }
      return st
    })

    try {
      const res = await runConfined(
        backend,
        ['C:\\Windows\\System32\\cmd.exe', '/c', 'echo ok'],
        undefined,
        winPolicy,
        new AbortController().signal,
        5000,
      )
      assert.equal(res.isError, false)
      assert.equal(fs.existsSync(stagedPath), true, 'inode-reused replacement with different sha256 must NOT be unlinked')
      assert.deepEqual(fs.readFileSync(stagedPath), replacementBytes)
    } finally {
      mockOpen.mock.restore()
      mockLstat.mock.restore()
      mockFstat.mock.restore()
      if (stagedPath) fs.rmSync(stagedPath, { force: true })
      backend.close()
    }
  }

  // Case C: Hard-link alias (nlink > 1) added before cleanup MUST prevent unlinking
  {
    const mxcBackend = await resolveSandbox(winPolicy, { probe: async () => ({}) })
    let stagedPath = null
    let hardlinkAlias = null
    const backend = {
      tier: mxcBackend.tier,
      wrap(argv, active) {
        const vector = mxcBackend.wrap(argv, active)
        stagedPath = vector[3]
        hardlinkAlias = stagedPath + '.alias'
        const linkScript = `require('node:fs').linkSync(process.argv[1], process.argv[2])`
        return [process.execPath, '-e', linkScript, stagedPath, hardlinkAlias, '--payload-file', stagedPath]
      },
      close() { mxcBackend.close?.() },
    }
    try {
      const res = await runConfined(
        backend,
        ['C:\\Windows\\System32\\cmd.exe', '/c', 'echo ok'],
        undefined,
        winPolicy,
        new AbortController().signal,
        5000,
      )
      assert.equal(res.isError, false)
      assert.equal(fs.existsSync(stagedPath), true, 'staged payload with nlink > 1 must NOT be unlinked')
      assert.equal(fs.lstatSync(stagedPath, { bigint: true }).nlink, 2n)
    } finally {
      if (stagedPath) fs.rmSync(stagedPath, { force: true })
      if (hardlinkAlias) fs.rmSync(hardlinkAlias, { force: true })
      backend.close()
    }
  }
})

// =============================================================================
// 5. [Pi R4 #20] Non-ENOENT stat errors (EIO / EACCES) fail closed so healthy
//    unselected slots are NEVER silently dropped during partial pack
// =============================================================================
test('[Pi R4 #20] EIO or EACCES on unselected slot stat fails closed and preserves slot 0 in both manifests', t => {
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r5-pack-eio-stat-'))
  t.after(() => __ufWinSafeRm(out))

  const slot0File = slotArchiveName(0)
  const slot0Bytes = makeSlotTgz(0, { marker: 'SLOT-0-HEALTHY-ARCHIVE-BYTES' })
  const slot4File = slotArchiveName(4)
  const slot4Bytes = makeSlotTgz(4, { marker: 'SLOT-4-INCOMING-ARCHIVE-BYTES' })

  publishPackArtifacts(out, {
    archives: [{ file: slot0File, bytes: slot0Bytes }],
    admitted: [sampleReceipt(0)],
  })
  const slot0Path = path.join(out, slot0File)
  const compatBefore = fs.readFileSync(path.join(out, 'OPENCODE-COMPATIBILITY.json'), 'utf8')
  const sumsBefore = fs.readFileSync(path.join(out, 'SHA256SUMS.json'), 'utf8')

  // Subcase A: EIO on fs.statSync for slot 0 during partial publish of slot 4
  {
    const realStatSync = fs.statSync
    let injected = false
    const mock = t.mock.method(fs, 'statSync', (p, opts) => {
      if (!injected && p === slot0Path) {
        injected = true
        throw Object.assign(new Error('injected EIO on slot 0 stat'), { code: 'EIO', syscall: 'stat' })
      }
      return realStatSync(p, opts)
    })
    try {
      assert.throws(
        () => publishPackArtifacts(out, {
          archives: [{ file: slot4File, bytes: slot4Bytes }],
          admitted: [sampleReceipt(4)],
        }),
        err => err?.code === 'EIO',
      )
      assert.equal(injected, true)
    } finally {
      mock.mock.restore()
    }
    assert.equal(fs.readFileSync(path.join(out, 'OPENCODE-COMPATIBILITY.json'), 'utf8'), compatBefore)
    assert.equal(fs.readFileSync(path.join(out, 'SHA256SUMS.json'), 'utf8'), sumsBefore)
    assert.deepEqual(fs.readFileSync(slot0Path), slot0Bytes)
    assert.equal(fs.existsSync(path.join(out, slot4File)), false)
  }

  // Subcase B: EACCES on fs.lstatSync for slot 0 during partial publish of slot 4
  {
    const realLstatSync = fs.lstatSync
    let injected = false
    const mock = t.mock.method(fs, 'lstatSync', (p, opts) => {
      if (!injected && p === slot0Path) {
        injected = true
        throw Object.assign(new Error('injected EACCES on slot 0 lstat'), { code: 'EACCES', syscall: 'lstat' })
      }
      return realLstatSync(p, opts)
    })
    try {
      assert.throws(
        () => publishPackArtifacts(out, {
          archives: [{ file: slot4File, bytes: slot4Bytes }],
          admitted: [sampleReceipt(4)],
        }),
        err => err?.code === 'EACCES',
      )
      assert.equal(injected, true)
    } finally {
      mock.mock.restore()
    }
    assert.equal(fs.readFileSync(path.join(out, 'OPENCODE-COMPATIBILITY.json'), 'utf8'), compatBefore)
    assert.equal(fs.readFileSync(path.join(out, 'SHA256SUMS.json'), 'utf8'), sumsBefore)
  }
})

// =============================================================================
// 6. [R5 P2 #23] Pack rollback preserves pre-existing symlink target entries
// =============================================================================
test('[#23] EIO on SHA256SUMS.json rename restores pre-existing symlink archive target cleanly', t => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r5-pack-symlink-'))
  t.after(() => __ufWinSafeRm(base))
  const out = path.join(base, 'dist')
  fs.mkdirSync(out)

  const slot0File = slotArchiveName(0)
  const slot0Path = path.join(out, slot0File)
  const sumsPath = path.join(out, 'SHA256SUMS.json')
  const compatPath = path.join(out, 'OPENCODE-COMPATIBILITY.json')

  const v1Bytes = makeSlotTgz(0, { marker: 'V1-SYMLINK-TARGET-BYTES' })
  const receiptV2 = { ...sampleReceipt(0), verified: '2.5.1-v2' }
  const v2ReplacementBytes = makeSlotTgz(0, { marker: 'V2-REPLACEMENT-BYTES', receipt: receiptV2 })
  const externalArchive = path.join(base, 'external-v1.tgz')
  fs.writeFileSync(externalArchive, v1Bytes)

  // Publish v1 first, then replace out/<slot0File> with a symlink to externalArchive
  publishPackArtifacts(out, {
    archives: [{ file: slot0File, bytes: v1Bytes }],
    admitted: [sampleReceipt(0)],
  })
  fs.unlinkSync(slot0Path)
  fs.symlinkSync(externalArchive, slot0Path)
  assert.equal(fs.lstatSync(slot0Path).isSymbolicLink(), true)
  const compatBefore = fs.readFileSync(compatPath)
  const sumsBefore = fs.readFileSync(sumsPath)

  // Inject EIO on final SHA256SUMS.json rename while publishing v2 bytes for slot 0
  const realRenameSync = fs.renameSync
  let injected = false
  const mock = t.mock.method(fs, 'renameSync', (from, to) => {
    if (!injected && to === sumsPath) {
      injected = true
      throw Object.assign(new Error('injected EIO on SHA256SUMS.json rename'), { code: 'EIO', syscall: 'rename' })
    }
    return realRenameSync(from, to)
  })

  try {
    assert.throws(
      () => publishPackArtifacts(out, {
        archives: [{ file: slot0File, bytes: v2ReplacementBytes }],
        admitted: [receiptV2],
      }),
      err => err?.code === 'EIO',
    )
    assert.equal(injected, true)
  } finally {
    mock.mock.restore()
  }

  // Verify the pre-existing symlink entry was restored identically!
  const restoredStat = fs.lstatSync(slot0Path)
  assert.equal(restoredStat.isSymbolicLink(), true, 'rollback must restore pre-existing symlink instead of unlinking it')
  assert.equal(fs.readlinkSync(slot0Path), externalArchive)
  assert.deepEqual(fs.readFileSync(compatPath), compatBefore)
  assert.deepEqual(fs.readFileSync(sumsPath), sumsBefore)

  // Cooperating reader confirms consistent v1 snapshot
  const snapshot = readPublishedPack(out)
  assert.equal(snapshot.recovery.status, 'clean')
  assert.equal(snapshot.sums[slot0File], sha256(v1Bytes))
  assert.deepEqual(snapshot.archives[slot0File].bytes, v1Bytes)
})

// =============================================================================
// 7. [R5 P2 #22] Durable WAL commit journal recovers deterministically from
//    hard SIGKILL crashes (roll-forward & rollback) and serializes readers
// =============================================================================
test('[#22] SIGKILL mid-publication leaves durable .pack-tx.json WAL that recovers cleanly via readPublishedPack, recoverPackPublication, and --check', async t => {
  const packLineUrl = pathToFileURL(path.join(rootDir, 'scripts/pack-line.mjs')).href
  const slot0File = slotArchiveName(0)
  const receiptV1 = sampleReceipt(0)
  const receiptV2 = { ...sampleReceipt(0), verified: '2.5.1-v2-crash' }
  const v1Bytes = makeSlotTgz(0, { marker: 'V1-ARCHIVE-CONTENT-CRASH-TEST', receipt: receiptV1 })
  const v2Bytes = makeSlotTgz(0, { marker: 'V2-ARCHIVE-CONTENT-CRASH-TEST-LONGER-PAYLOAD', receipt: receiptV2 })

  // Helper: spawn a real child process that SIGKILLs itself RIGHT AFTER renaming
  // the archive into out/ (before SHA256SUMS.json is renamed) -> real mixed state!
  const simulateSigkillMidCommit = out => {
    const script = `
      import fs from 'node:fs'
      import path from 'node:path'
      import { publishPackArtifacts } from ${JSON.stringify(packLineUrl)}
      const out = ${JSON.stringify(out)}
      const sumsPath = path.join(out, 'SHA256SUMS.json')
      const realRename = fs.renameSync
      fs.renameSync = (from, to) => {
        if (to === sumsPath) {
          process.kill(process.pid, 'SIGKILL')
        }
        return realRename(from, to)
      }
      publishPackArtifacts(out, {
        archives: [{ file: ${JSON.stringify(slot0File)}, bytes: Buffer.from(${JSON.stringify(v2Bytes.toString('base64'))}, 'base64') }],
        admitted: [${JSON.stringify(receiptV2)}],
      })
    `
    const child = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
      cwd: rootDir,
      encoding: 'utf8',
    })
    assert.ok(process.platform === 'win32' ? (child.signal === 'SIGKILL' || child.status === 1) : child.signal === 'SIGKILL', `expected child SIGKILL, got status=${child.status} stderr=${child.stderr}`)
  }

  // Subcase A: SIGKILL during COMMITTING (all staged files intact) -> readPublishedPack rolls FORWARD to consistent v2
  {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r5-wal-rollforward-'))
    t.after(() => __ufWinSafeRm(out))

    publishPackArtifacts(out, {
      archives: [{ file: slot0File, bytes: v1Bytes }],
      admitted: [receiptV1],
    })
    simulateSigkillMidCommit(out)

    // Raw pre-recovery disk state proves we crashed right in the mixed-generation window:
    // archive is v2, SHA256SUMS.json is still v1, and durable .pack-tx.json is COMMITTING!
    assert.deepEqual(fs.readFileSync(path.join(out, slot0File)), v2Bytes)
    assert.equal(JSON.parse(fs.readFileSync(path.join(out, 'SHA256SUMS.json'), 'utf8'))[slot0File], sha256(v1Bytes))
    const tx = JSON.parse(fs.readFileSync(path.join(out, '.pack-tx.json'), 'utf8'))
    assert.equal(tx.phase, 'COMMITTING')

    // Cooperating reader automatically acquires lock, rolls forward, and returns consistent v2!
    const snap = readPublishedPack(out)
    assert.equal(snap.recovery.status, 'recovered')
    assert.equal(snap.recovery.action, 'rolled_forward')
    assert.equal(snap.sums[slot0File], sha256(v2Bytes))
    assert.equal(snap.archives[slot0File].sha256, sha256(v2Bytes))
    assert.equal(snap.archives[slot0File].sha512, sha512(v2Bytes))
    assert.equal(snap.archives[slot0File].size, v2Bytes.byteLength)
    assert.equal(snap.compatibility[0].verified, '2.5.1-v2-crash')
    assert.equal(fs.existsSync(path.join(out, '.pack-tx.json')), false)
    assert.deepEqual(
      fs.readdirSync(out).filter(n => n.startsWith('.pack-stage-') || n.startsWith('.pack-backup-')),
      [],
    )
  }

  // Subcase B: SIGKILL during COMMITTING with corrupted/missing staged manifest -> recoverPackPublication rolls BACK to consistent v1
  {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r5-wal-rollback-'))
    t.after(() => __ufWinSafeRm(out))

    publishPackArtifacts(out, {
      archives: [{ file: slot0File, bytes: v1Bytes }],
      admitted: [receiptV1],
    })
    simulateSigkillMidCommit(out)

    const tx = JSON.parse(fs.readFileSync(path.join(out, '.pack-tx.json'), 'utf8'))
    fs.unlinkSync(path.join(out, tx.stageDir, 'SHA256SUMS.json'))

    const rec = recoverPackPublication(out)
    assert.equal(rec.status, 'recovered')
    assert.equal(rec.action, 'rolled_back')

    const snap = readPublishedPack(out)
    assert.equal(snap.recovery.status, 'clean')
    assert.equal(snap.sums[slot0File], sha256(v1Bytes))
    assert.deepEqual(snap.archives[slot0File].bytes, v1Bytes)
    assert.equal(snap.compatibility[0].verified, receiptV1.verified)
    assert.equal(fs.existsSync(path.join(out, '.pack-tx.json')), false)
  }

  // Subcase C: packLines(..., { out, check: true }) automatically recovers a crashed PREPARING transaction
  {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r5-wal-check-'))
    t.after(() => __ufWinSafeRm(out))

    packLines([0], { out })
    const realV1Bytes = fs.readFileSync(path.join(out, slot0File))
    simulateSigkillMidCommit(out)

    // Downgrade tx phase to PREPARING to verify --check rolls back cleanly
    const txPath = path.join(out, '.pack-tx.json')
    const tx = JSON.parse(fs.readFileSync(txPath, 'utf8'))
    fs.writeFileSync(txPath, JSON.stringify({ ...tx, phase: 'PREPARING' }, null, 2) + '\n')

    packLines([0], { out, check: true })
    assert.equal(fs.existsSync(txPath), false, '--check must automatically run recoverPackPublication(out)')
    const snap = readPublishedPack(out)
    assert.equal(snap.sums[slot0File], sha256(realV1Bytes))
    assert.deepEqual(snap.archives[slot0File].bytes, realV1Bytes)
  }

  // Subcase D: readPublishedPack acquires .pack-manifest.lock so readers wait instead of observing mixed state
  {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r5-reader-lock-'))
    t.after(() => __ufWinSafeRm(out))

    publishPackArtifacts(out, {
      archives: [{ file: slot0File, bytes: v1Bytes }],
      admitted: [receiptV1],
    })
    const lease = acquireFileLease(path.join(out, '.pack-manifest.lock'), { busy: 'PACK_MANIFEST_LOCK_HELD' })
    const readerScript = `
      import { readPublishedPack } from ${JSON.stringify(packLineUrl)}
      const snap = readPublishedPack(${JSON.stringify(out)})
      process.stdout.write(JSON.stringify({ sum: snap.sums[${JSON.stringify(slot0File)}], actual: snap.archives[${JSON.stringify(slot0File)}].sha256 }))
    `
    let released = false
    let childExitedBeforeRelease = false
    const timer = setTimeout(() => {
      released = true
      lease.release()
    }, 250)
    try {
      const started = Date.now()
      const res = await new Promise((resolve, reject) => {
        const child = spawn(process.execPath, ['--input-type=module', '-e', readerScript], {
          cwd: rootDir,
          stdio: ['ignore', 'pipe', 'pipe'],
        })
        let stdout = ''
        let stderr = ''
        child.stdout.on('data', chunk => { stdout += chunk })
        child.stderr.on('data', chunk => { stderr += chunk })
        child.once('error', reject)
        child.once('exit', status => {
          if (!released) childExitedBeforeRelease = true
          resolve({ status, stdout, stderr })
        })
      })
      clearTimeout(timer)
      assert.equal(res.status, 0, res.stderr)
      assert.equal(released, true, 'readPublishedPack must wait until .pack-manifest.lock is released')
      assert.equal(childExitedBeforeRelease, false, 'readPublishedPack must not exit before .pack-manifest.lock is released')
      assert.ok(Date.now() - started >= 200)
      const parsed = JSON.parse(res.stdout)
      assert.equal(parsed.sum, sha256(v1Bytes))
      assert.equal(parsed.actual, sha256(v1Bytes))
    } finally {
      clearTimeout(timer)
      if (!released) try { lease.release() } catch {}
    }
  }
})

// =============================================================================
// 8. [DSH R7 #7] Persistent ENOSPC during rollback NEVER truncates an existing
//    published archive with 'w' and preserves durable WAL for later recovery
// =============================================================================
test('[DSH R7 #7] persistent ENOSPC during rollback never truncates published files and preserves durable WAL for recovery', t => {
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r5-pack-enospc-rb-'))
  t.after(() => __ufWinSafeRm(out))

  const slot0File = slotArchiveName(0)
  const slot0Path = path.join(out, slot0File)
  const compatPath = path.join(out, 'OPENCODE-COMPATIBILITY.json')
  const sumsPath = path.join(out, 'SHA256SUMS.json')
  const txPath = path.join(out, '.pack-tx.json')

  const v1Bytes = makeSlotTgz(0, { marker: 'V1-NEVER-TRUNCATE-ARCHIVE-BYTES' })
  const receiptV2 = { ...sampleReceipt(0), verified: '2.5.1-v2' }
  const v2Bytes = makeSlotTgz(0, { marker: 'V2-INCOMING-ARCHIVE-BYTES', receipt: receiptV2 })

  publishPackArtifacts(out, {
    archives: [{ file: slot0File, bytes: v1Bytes }],
    admitted: [sampleReceipt(0)],
  })

  const realRenameSync = fs.renameSync
  const realWriteFileSync = fs.writeFileSync
  const realOpenSync = fs.openSync
  let triggeredCommitFail = false
  let rollbackWriteEnospcCount = 0
  let openedTargetTruncating = false

  const mockOpen = t.mock.method(fs, 'openSync', (p, flags, mode) => {
    if (
      triggeredCommitFail
      && (p === slot0Path || p === compatPath || p === sumsPath)
      && (flags === 'w' || (typeof flags === 'number' && Boolean(flags & fs.constants.O_TRUNC)))
    ) {
      openedTargetTruncating = true
    }
    return realOpenSync(p, flags, mode)
  })
  const mockRename = t.mock.method(fs, 'renameSync', (from, to) => {
    if (!triggeredCommitFail && to === sumsPath) {
      triggeredCommitFail = true
      throw Object.assign(new Error('injected EIO on sums rename'), { code: 'EIO', syscall: 'rename' })
    }
    return realRenameSync(from, to)
  })
  const mockWrite = t.mock.method(fs, 'writeFileSync', (target, data, opts) => {
    // Allow small .pack-tx.json ABORTING transition, fail archive/manifest rollback writes with persistent ENOSPC
    if (triggeredCommitFail && typeof target === 'number') {
      const len = Buffer.isBuffer(data) ? data.byteLength : Buffer.byteLength(String(data))
      if (len === v1Bytes.byteLength) {
        rollbackWriteEnospcCount++
        throw Object.assign(new Error('no space left on device during rollback'), { code: 'ENOSPC', syscall: 'write' })
      }
    }
    return realWriteFileSync(target, data, opts)
  })

  let caught
  try {
    publishPackArtifacts(out, {
      archives: [{ file: slot0File, bytes: v2Bytes }],
      admitted: [receiptV2],
    })
  } catch (err) {
    caught = err
  } finally {
    mockOpen.mock.restore()
    mockRename.mock.restore()
    mockWrite.mock.restore()
  }

  assert.equal(caught?.code, 'EIO')
  assert.ok(rollbackWriteEnospcCount >= 1, 'expected ENOSPC during archive rollback write')
  assert.equal(openedTargetTruncating, false, 'rollback must NEVER open a published file with truncating "w"/O_TRUNC')
  assert.ok(Array.isArray(caught?.rollbackErrors) && caught.rollbackErrors.some(e => e?.code === 'ENOSPC'))

  // No published file may be truncated to 0 bytes!
  assert.ok(fs.statSync(slot0Path).size > 0, 'published archive must never be truncated to 0 bytes')
  assert.ok(fs.statSync(compatPath).size > 0)
  assert.ok(fs.statSync(sumsPath).size > 0)

  // Durable WAL (.pack-tx.json in ABORTING + .pack-backup-*) MUST remain intact on disk!
  assert.equal(fs.existsSync(txPath), true, 'failed rollback must preserve .pack-tx.json WAL for recovery')
  const tx = JSON.parse(fs.readFileSync(txPath, 'utf8'))
  assert.equal(tx.phase, 'ABORTING')
  assert.equal(fs.existsSync(path.join(out, tx.backupDir, slot0File)), true)

  // Once ENOSPC clears, recoverPackPublication restores exact v1 bytes and cleans up WAL
  const recovered = recoverPackPublication(out)
  assert.equal(recovered.status, 'recovered')
  assert.equal(recovered.action, 'rolled_back')
  assert.equal(fs.existsSync(txPath), false)
  const snap = readPublishedPack(out)
  assert.deepEqual(snap.archives[slot0File].bytes, v1Bytes)
  assert.equal(snap.sums[slot0File], sha256(v1Bytes))
})

// =============================================================================
// 9. [DSH R7 #17] Never trust caller-supplied staging digests for incoming OR
//    preserved slots — always compute fresh size, sha256, and sha512 from disk
// =============================================================================
test('[DSH R7 #17] publishPackArtifacts ignores forged caller-supplied digests and computes fresh size/sha256/sha512 for incoming and preserved slots', t => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r5-pack-fresh-digests-'))
  t.after(() => __ufWinSafeRm(base))
  const out = path.join(base, 'dist')
  const staging = path.join(base, 'caller-stage')
  fs.mkdirSync(out)
  fs.mkdirSync(staging)

  const slot0File = slotArchiveName(0)
  const slot4File = slotArchiveName(4)
  const slot0Bytes = makeSlotTgz(0, { marker: 'PRESERVED-SLOT-0-REAL-BYTES' })
  const slot4Bytes = makeSlotTgz(4, { marker: 'INCOMING-SLOT-4-REAL-BYTES-WITH-DISTINCT-LENGTH-PAYLOAD' })

  // Seed slot 0, then verify poisoning SHA256SUMS.json for preserved slot 0 fails closed with PACK_INTEGRITY_MISMATCH (OC R7 P1 #5)
  publishPackArtifacts(out, {
    archives: [{ file: slot0File, bytes: slot0Bytes }],
    admitted: [sampleReceipt(0)],
  })
  const sumsPath = path.join(out, 'SHA256SUMS.json')
  const validSlot0Sums = fs.readFileSync(sumsPath, 'utf8')
  fs.writeFileSync(
    sumsPath,
    JSON.stringify({ [slot0File]: 'f'.repeat(64) }, null, 2) + '\n',
  )

  // Caller stages slot 4 and supplies forged sha256 / sha512 / size / sums
  const slot4Source = path.join(staging, slot4File)
  fs.writeFileSync(slot4Source, slot4Bytes)

  assert.throws(
    () => publishPackArtifacts(out, {
      archives: [{
        file: slot4File,
        sourcePath: slot4Source,
        size: 1,
        sha256: 'a'.repeat(64),
        sha512: 'b'.repeat(128),
      }],
      sums: { [slot4File]: 'c'.repeat(64) },
      admitted: [sampleReceipt(4)],
    }),
    err => err?.code === 'PACK_INTEGRITY_MISMATCH',
    'partial publish must fail closed instead of silently overwriting a mismatched retained slot digest',
  )

  // Once preserved slot 0 matches its published digest, forged caller-supplied digests for incoming slot 4 are ignored
  fs.writeFileSync(sumsPath, validSlot0Sums)
  const published = publishPackArtifacts(out, {
    archives: [{
      file: slot4File,
      sourcePath: slot4Source,
      size: 1,
      sha256: 'a'.repeat(64),
      sha512: 'b'.repeat(128),
    }],
    sums: { [slot4File]: 'c'.repeat(64) },
    admitted: [sampleReceipt(4)],
  })

  // Freshly computed digests for BOTH incoming slot 4 AND preserved slot 0 must match actual bytes!
  const expected0 = { size: slot0Bytes.byteLength, sha256: sha256(slot0Bytes), sha512: sha512(slot0Bytes) }
  const expected4 = { size: slot4Bytes.byteLength, sha256: sha256(slot4Bytes), sha512: sha512(slot4Bytes) }

  assert.deepEqual(published.digests[slot0File], expected0)
  assert.deepEqual(published.digests[slot4File], expected4)
  assert.deepEqual(published.incomingDigests[slot4File], expected4)
  assert.equal(published.sums[slot0File], expected0.sha256)
  assert.equal(published.sums[slot4File], expected4.sha256)

  const onDiskSums = JSON.parse(fs.readFileSync(path.join(out, 'SHA256SUMS.json'), 'utf8'))
  assert.equal(onDiskSums[slot0File], expected0.sha256)
  assert.equal(onDiskSums[slot4File], expected4.sha256)

  const snap = readPublishedPack(out)
  assert.equal(snap.archives[slot0File].size, expected0.size)
  assert.equal(snap.archives[slot0File].sha256, expected0.sha256)
  assert.equal(snap.archives[slot0File].sha512, expected0.sha512)
  assert.equal(snap.archives[slot4File].size, expected4.size)
  assert.equal(snap.archives[slot4File].sha256, expected4.sha256)
  assert.equal(snap.archives[slot4File].sha512, expected4.sha512)
})
