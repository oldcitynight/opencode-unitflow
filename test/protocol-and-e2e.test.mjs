// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { REPORT_GENERATE } from 'unitflow-core/engine/evidence/report-draft.mjs'
import { bindHost } from 'unitflow-core/protocol'
import { digest, DirectJournal, UnitFlowEngine, UnitFlowOrchestrator, createControlToolSpecs } from 'unitflow-core'
import { createOpencodeHost } from '../adapter/opencode-host.mjs'
import { createTempWorkspace, startMockSseServer } from './fixtures.mjs'

const sha256 = value => createHash('sha256').update(value).digest('hex')

function openRunner(config) {
  const host = createOpencodeHost(config)
  const runner = new UnitFlowEngine({ host, config })
  runner.controller = 'controller'
  const orchestrator = new UnitFlowOrchestrator(runner)
  return { host, runner, orchestrator, close: () => runner.close() }
}

function makeSimpleProposal() {
  return {
    taskGraph: {
      title: 'Crash Recovery Workflow',
      nodes: [
        { key: 'root', kind: 'container', label: 'Root' },
        { key: 'work', kind: 'leaf', label: 'Durable Work Leaf', parent: 'root' },
      ],
      edges: [],
    },
    contextGraph: {
      nodes: [
        { key: 'spec', content: 'Write step1.txt and finish reliably across crashes.', parents: [] },
      ],
      bindings: [
        {
          task: 'work',
          instruction: 'Write step1.txt, inspect state, and finish with a clear final report.',
          contexts: ['spec'],
          inheritReports: [],
          tools: ['write', 'read'],
        },
      ],
    },
  }
}

function makeHostConfig(ws, endpoint, storageFormat) {
  return {
    storageFormat,
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: ws.directory,
    provider: 'mock-openai',
    model: 'mock-recovery-model',
    transport: 'direct',
    systemPrompt: 'Deterministic crash recovery worker.',
    allowedTools: ['write', 'read'],
    supervision: false,
    direct: {
      endpoint,
      api: 'openai-compatible',
      protocol: 'chat-completions',
      durable: true,
      runtime: {
        modules: ['filesystem', 'state'],
        sandboxMode: 'workspace-write',
        approvalPolicy: 'never',
        instructions: false,
      },
    },
    maxOutputTokens: 1024,
    maxRequestsPerTask: 8,
    timeoutMs: 30000,
  }
}

for (const storageFormat of ['files', 'sqlite']) {
  test(`Crash recovery (${storageFormat} mode): MODEL_PENDING crash recovers cleanly without replaying completed effects`, async () => {
    const ws = createTempWorkspace(`opencode-crash-model-${storageFormat}-`)
    let modelCalls = 0
    const server = await startMockSseServer(body => {
      modelCalls++
      const messages = body.messages ?? []
      if (modelCalls === 1) {
        return {
          id: 'resp_m_turn1',
          toolCalls: [
            {
              id: 'call_write_step1',
              name: 'write',
              arguments: { filePath: 'step1.txt', content: 'STEP1_COMMITTED\n' },
            },
          ],
        }
      }
      // After MODEL_PENDING crash recovery, step 1's tool receipt must still be intact
      // and step 2 is retried cleanly (no duplicated step 1 write).
      assert.ok(messages.some(m => m.role === 'tool' && m.tool_call_id === 'call_write_step1'))
      return {
        id: 'resp_m_turn2_recovered',
        text: 'Completed cleanly after MODEL_PENDING crash recovery.',
      }
    })

    let host = null
    let reopened = null
    try {
      const config = makeHostConfig(ws, server.endpoint, storageFormat)
      host = await openRunner(config)
      const runner = host.runner
      runner.submit(makeSimpleProposal())

      // Step 1: execute turn 1 (native write of step1.txt) and pause cleanly -> establishes PAUSED checkpoint
      const paused = await runner.runNext({ expectedRevision: 1, choice: 0, pauseAfterRequests: 1 })
      assert.equal(paused.paused, true)
      assert.equal(modelCalls, 1)

      const step1Path = path.join(ws.projectRoot, 'step1.txt')
      assert.equal(fs.readFileSync(step1Path, 'utf8'), 'STEP1_COMMITTED\n')
      const statBeforeCrash = fs.statSync(step1Path)

      // Simulate SIGKILL right after request #2 was written as SENT and MODEL_PENDING was appended to DirectJournal!
      const stateDoc = runner.graph.read()
      const active = stateDoc.graph.state.active
      const journal = DirectJournal.open(runner.host.storage.blobs, paused.runPrefix, {
        attemptId: active.attemptId,
        taskId: active.nodeId,
      })
      const pausedHead = journal.latest()
      const checkpointState = await journal.loadResumeCheckpoint(pausedHead, { hydratePayloads: true })
      const trace = journal.readTrace()

      const pendingPayload = {
        model: config.model,
        messages: checkpointState.history,
        tools: trace.requests[0].payload.tools,
        max_tokens: config.maxOutputTokens,
        stream: true,
        stream_options: { include_usage: true },
      }
      const pendingBody = JSON.stringify(pendingPayload)
      const pendingSha = sha256(pendingBody)
      trace.requests.push({
        ordinal: trace.requests.length + 1,
        taskOrdinal: checkpointState.nextStep + 1,
        purpose: 'task',
        payload: pendingPayload,
        bodySha256: pendingSha,
        endpoint: server.endpoint,
        inputCharacters: pendingBody.length,
        inputBytes: Buffer.byteLength(pendingBody),
        contractHash: checkpointState.contractHash,
        validation: 'PASS',
        status: 'SENT',
        finish: null,
        usage: null,
      })
      journal.writeTrace(trace)
      const crashHead = journal.append('MODEL_PENDING', {
        ordinal: trace.requests.length,
        taskOrdinal: checkpointState.nextStep + 1,
        bodySha256: pendingSha,
      })

      await host.close()
      host = null

      // Reopen fresh openRunner and recover via resumeActive({ recover: true })
      reopened = await openRunner(config)
      const st = reopened.runner.status()
      assert.equal(st.continuation.phase, 'MODEL_PENDING')
      assert.equal(st.continuation.checksum, crashHead.checksum)
      assert.equal(st.continuation.resumablePhase, false)
      assert.equal(st.continuation.recoverable, true)

      const finished = await reopened.runner.resumeActive({
        expectedRevision: paused.revision,
        checkpointChecksum: crashHead.checksum,
        recover: true,
      })

      assert.equal(finished.report.text, 'Completed cleanly after MODEL_PENDING crash recovery.')
      assert.equal(modelCalls, 2, 'only the lost step 2 model request should be retried')
      assert.ok(finished.trace.events.some(e => e.type === 'task/interruption-recovered' && e.data.kind === 'model' && e.data.repeatedTools === false))

      // Prior step 1 file effect was NEVER replayed
      const statAfterRecovery = fs.statSync(step1Path)
      assert.equal(statAfterRecovery.ino, statBeforeCrash.ino)
      assert.equal(statAfterRecovery.mtimeMs, statBeforeCrash.mtimeMs)
      const finalStatus = reopened.runner.status()
      assert.equal(finalStatus.taskGraph.active, null)
      assert.deepEqual(finalStatus.taskGraph.legalNext, [])
      assert.equal(finalStatus.taskGraph.nodes.find(n => n.key === 'work')?.status, 'COMPLETE')
      assert.equal(finalStatus.reportStates.length, 1)
    } finally {
      if (reopened) await reopened.close()
      if (host) await host.close()
      await server.close()
      ws.cleanup()
    }
  })

  test(`Crash recovery (${storageFormat} mode): TOOL_PENDING crash marks interrupted call UNKNOWN and unstarted batch calls NOT_EXECUTED without replaying effects`, async () => {
    const ws = createTempWorkspace(`opencode-crash-tool-${storageFormat}-`)
    let modelCalls = 0
    let resumedToolMessages = null

    const server = await startMockSseServer(body => {
      modelCalls++
      const messages = body.messages ?? []
      if (modelCalls === 1) {
        return {
          id: 'resp_t_turn1',
          toolCalls: [
            {
              id: 'call_init_write',
              name: 'write',
              arguments: { filePath: 'base.txt', content: 'BASE_OK\n' },
            },
          ],
        }
      }
      // On recovered turn 3, capture the reconstructed tool messages from the crashed batch!
      resumedToolMessages = messages.filter(m => m.role === 'tool')
      return {
        id: 'resp_t_turn3_final',
        text: 'Completed cleanly after TOOL_PENDING crash recovery.',
      }
    })

    let host = null
    let reopened = null
    try {
      const config = makeHostConfig(ws, server.endpoint, storageFormat)
      host = await openRunner(config)
      const runner = host.runner
      runner.submit(makeSimpleProposal())

      const paused = await runner.runNext({ expectedRevision: 1, choice: 0, pauseAfterRequests: 1 })
      assert.equal(paused.paused, true)

      const baseFile = path.join(ws.projectRoot, 'base.txt')
      const baseStatBefore = fs.statSync(baseFile)

      // Simulate SIGKILL mid-batch during turn 2:
      // - c_done (read base.txt): completed (tool/call + tool/result)
      // - c_mid (write mid.txt): started (tool/call + TOOL_PENDING), NO tool/result (SIGKILL!)
      // - c_unstarted (read mid.txt): never started (no tool/call, no tool/result)
      const stateDoc = runner.graph.read()
      const active = stateDoc.graph.state.active
      const journal = DirectJournal.open(runner.host.storage.blobs, paused.runPrefix, {
        attemptId: active.attemptId,
        taskId: active.nodeId,
      })
      const pausedHead = journal.latest()
      const checkpointState = await journal.loadResumeCheckpoint(pausedHead, { hydratePayloads: true })
      const trace = journal.readTrace()

      const batchAssistantMsg = {
        role: 'assistant',
        content: null,
        tool_calls: [
          { id: 'c_done', type: 'function', function: { name: 'read', arguments: JSON.stringify({ filePath: 'base.txt' }) } },
          { id: 'c_mid', type: 'function', function: { name: 'write', arguments: JSON.stringify({ filePath: 'mid.txt', content: 'PARTIAL' }) } },
          { id: 'c_unstarted', type: 'function', function: { name: 'read', arguments: JSON.stringify({ filePath: 'mid.txt' }) } },
        ],
      }
      const reqPayload = {
        model: config.model,
        messages: checkpointState.history,
        tools: trace.requests[0].payload.tools,
        max_tokens: config.maxOutputTokens,
        stream: true,
        stream_options: { include_usage: true },
      }
      const reqBody = JSON.stringify(reqPayload)
      const reqSha = sha256(reqBody)
      const reqOrdinal = trace.requests.length + 1
      trace.requests.push({
        ordinal: reqOrdinal,
        taskOrdinal: checkpointState.nextStep + 1,
        purpose: 'task',
        payload: reqPayload,
        bodySha256: reqSha,
        endpoint: server.endpoint,
        responseId: 'resp_crashed_batch',
        responseMessageSha256: digest(batchAssistantMsg),
        contractHash: checkpointState.contractHash,
        validation: 'PASS',
        status: 'COMPLETE',
        finish: 'tool_calls',
        usage: { prompt_tokens: 100, completion_tokens: 30, total_tokens: 130 },
      })
      const pushEvent = (type, data) => trace.events.push({ seq: trace.events.length, time: Date.now(), type, data })
      pushEvent('assistant/response', {
        message: batchAssistantMsg,
        text: '',
        reasoning: '',
        finish: 'tool_calls',
        responseId: 'resp_crashed_batch',
      })
      pushEvent('tool/call', { callId: 'c_done', name: 'read', arguments: { filePath: 'base.txt' } })
      pushEvent('tool/result', { callId: 'c_done', name: 'read', isError: false, content: [{ type: 'text', text: 'BASE_OK\n' }] })
      pushEvent('tool/call', { callId: 'c_mid', name: 'write', arguments: { filePath: 'mid.txt', content: 'PARTIAL' } })
      // Crash happens right here: c_mid never finished, c_unstarted never started!

      journal.writeTrace(trace)
      journal.append('MODEL_PENDING', { ordinal: reqOrdinal, taskOrdinal: checkpointState.nextStep + 1, bodySha256: reqSha })
      journal.append('TOOL_PENDING', { callId: 'c_done', tool: 'read', deferred: false })
      const crashHead = journal.append('TOOL_PENDING', { callId: 'c_mid', tool: 'write', deferred: false })

      await host.close()
      host = null

      // Reopen fresh openRunner and recover!
      reopened = await openRunner(config)
      const st = reopened.runner.status()
      assert.equal(st.continuation.phase, 'TOOL_PENDING')
      assert.equal(st.continuation.checksum, crashHead.checksum)
      assert.equal(st.continuation.recoverable, true)

      const finished = await reopened.runner.resumeActive({
        expectedRevision: paused.revision,
        checkpointChecksum: crashHead.checksum,
        recover: true,
      })

      assert.equal(finished.report.text, 'Completed cleanly after TOOL_PENDING crash recovery.')
      assert.equal(modelCalls, 2, 'only one post-recovery model request should be issued')
      assert.ok(resumedToolMessages, 'resumed model request must carry recovered tool messages')

      const doneMsg = resumedToolMessages.find(m => m.tool_call_id === 'c_done')
      const midMsg = resumedToolMessages.find(m => m.tool_call_id === 'c_mid')
      const unstartedMsg = resumedToolMessages.find(m => m.tool_call_id === 'c_unstarted')
      assert.ok(doneMsg && doneMsg.content.includes('"outcome":"RETURNED"') && doneMsg.content.includes('BASE_OK'))
      assert.ok(midMsg && midMsg.content.includes('"outcome":"UNKNOWN"'), 'interrupted tool call must be marked UNKNOWN')
      assert.ok(unstartedMsg && unstartedMsg.content.includes('"outcome":"NOT_EXECUTED"'), 'unstarted batch call must be marked NOT_EXECUTED')

      // Check trace recovery event metadata
      const recEvent = finished.trace.events.find(e => e.type === 'task/interruption-recovered')
      assert.ok(recEvent, 'task/interruption-recovered must be recorded in trace')
      assert.equal(recEvent.data.kind, 'tools')
      assert.equal(recEvent.data.repeatedTools, false)
      assert.deepEqual(recEvent.data.calls, [
        { callId: 'c_done', outcome: 'RETURNED' },
        { callId: 'c_mid', outcome: 'UNKNOWN' },
        { callId: 'c_unstarted', outcome: 'NOT_EXECUTED' },
      ])

      // Neither c_mid nor initial base.txt write was replayed!
      assert.equal(fs.existsSync(path.join(ws.projectRoot, 'mid.txt')), false, 'interrupted write must NOT be replayed on recovery')
      const baseStatAfter = fs.statSync(baseFile)
      assert.equal(baseStatAfter.ino, baseStatBefore.ino)
      assert.equal(baseStatAfter.mtimeMs, baseStatBefore.mtimeMs)
      const finalStatus = reopened.runner.status()
      assert.equal(finalStatus.taskGraph.active, null)
      assert.deepEqual(finalStatus.taskGraph.legalNext, [])
      assert.equal(finalStatus.taskGraph.nodes.find(n => n.key === 'work')?.status, 'COMPLETE')
      assert.equal(finalStatus.reportStates.length, 1)
    } finally {
      if (reopened) await reopened.close()
      if (host) await host.close()
      await server.close()
      ws.cleanup()
    }
  })
}

for (const format of ['files', 'sqlite']) {
  test(format + ' binds v1 control specs, pauses after a real exchange and resumes after reopening', async t => {
    const ws = createTempWorkspace()
    const server = await startMockSseServer((_body, _req, n) => n === 1
      ? { toolCalls: [{ id: 'read1', name: 'read', arguments: { filePath: 'input' } }] }
      : { text: 'Finished reading the input.' })
    t.after(() => server.close())
    fs.writeFileSync(path.join(ws.projectRoot, 'input'), 'retained receipt')
    const config = makeHostConfig(ws, server.endpoint, format)
    let h = openRunner(config)
    t.after(() => h.close())
    t.after(ws.cleanup)
    assert.deepEqual(bindHost(h.host).protocol, { major: 1, minor: 0 })
    assert.throws(() => bindHost({ ...h.host, llm: {} }), /CAPABILITY_REQUIRED/)
    const controls = () => Object.fromEntries(createControlToolSpecs(h.runner, h.orchestrator).map(s => [s.name, s]))
    assert.ok(!Object.keys(controls()).some(n => n.startsWith('transaction_graph_')))
    const ctx = { sessionId: 'controller' }
    await controls().dynamic_context_submit.execute({ proposal: makeSimpleProposal() }, ctx)
    assert.equal((await controls().dynamic_context_workflow.execute({ action: 'status' }, ctx)).phase, 'NOT_ADOPTED')
    const paused = await controls().dynamic_context_run_next.execute({ expectedRevision: 1, pauseAfterRequests: 1 }, ctx)
    assert.equal(paused.paused, true)
    await h.close()
    h = openRunner(config)
    const continuation = h.runner.status().continuation
    const result = await controls().dynamic_context_resume.execute({ expectedRevision: paused.revision, checkpointChecksum: continuation.checksum }, ctx)
    assert.equal(result.report.text, 'Finished reading the input.')
    assert.ok(server.requests[1].body.messages.find(m => m.tool_call_id === 'read1')?.content.includes('retained receipt'), JSON.stringify(server.requests[1].body.messages.slice(-2)))
    assert.equal(server.requests.length, 2)
  })
}

function makeRootV2Proposal(extraTools = []) {
  return {
    planningReport: {
      understanding: 'Verify specification in workspace and deliver a verified report.',
      assumptions: ['Workspace input/spec.txt is readable'],
      design: 'Seed root unit; router decides whether to expand or execute directly.',
      acceptanceStrategy: 'Verify output with read tool and audit report.',
      verification: {
        version: 1,
        requirements: [
          {
            id: 'req_verify',
            origin: 'USER',
            statement: 'Run read and confirm VERIFIED_OK',
            source: 'Original user task message',
            verification: 'Check tool receipt from read contains VERIFIED_OK',
            required: true,
          },
        ],
        deliveryRequired: false,
      },
    },
    taskGraph: {
      title: 'OpenCode End-to-End Unit Workflow',
      ruleVersion: 1,
      hierarchy: { version: 2, maxGroupDepth: 3 },
      nodes: [{ key: 'root', kind: 'leaf', label: 'Root Delivery Unit' }],
      edges: [],
    },
    contextGraph: {
      nodes: [
        { key: 'spec_fact', content: 'Target specification v1', parents: [] },
      ],
      bindings: [
        {
          task: 'root',
          instruction: 'Deliver verified result according to spec_fact.',
          baseline: {
            conditions: ['OpenCode host active'],
            objective: 'Deliver a verified result',
            executionCriteria: ['Run read tool'],
            acceptanceCriteria: ['Verified PASS output observed'],
            facts: ['spec_fact bound'],
          },
          contexts: ['spec_fact'],
          inheritReports: [],
          tools: [...extraTools],
          completion: { kind: 'report' },
        },
      ],
    },
  }
}

function makeEngineConfig(overrides = {}) {
  return {
    projectRoot: '/workspace',
    provider: 'reference',
    model: 'reference-model',
    transport: 'direct',
    allowedTools: ['read'],
    direct: {
      durable: true,
      runtime: { modules: ['state'] },
    },
    supervision: true,
    supervisionContext: 'reports',
    revision: {
      policy: {
        objective: 'Verify the workspace input and deliver a complete audited report.',
        requirements: [
          { id: 'req_verify', text: 'Run read and confirm VERIFIED_OK' },
        ],
      },
    },
    ...overrides,
  }
}

test('End-to-End OpenCode Host: enterRoot -> UNIT_ROUTE(PLAN) -> child EXECUTE -> CHECK_RESULT -> GROUP_REVIEW -> task_reporter -> COMPLETE', async t => {
  const sessionId = 'session_e2e_plan'
  const rolesVisited = []
  const verifyCalls = []
  let executorStep = 0

  const ws = createTempWorkspace()
  fs.mkdirSync(path.join(ws.projectRoot, 'input'))
  fs.writeFileSync(path.join(ws.projectRoot, 'input/spec.txt'), 'VERIFIED_OK: input/spec.txt passed all checks')
  const config = makeEngineConfig({ projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory: ws.directory })
  const publishedTexts = []
  const host = createOpencodeHost(config, {
    sessionId, askUser: async () => ({ selected: ['auto_start'] }),
    history: () => [{ seq: 1, kind: 'user', id: 'u1', role: 'user', source: { kind: 'user' },
      content: [{ type: 'text', text: 'Verify input/spec.txt and deliver an audited report.' }] }],
    publish: (_sid,text,meta) => publishedTexts.push({ text, meta }),
    authorize: (_sid, name, args) => { if (name === 'read') verifyCalls.push(args) },
    directClient: { capabilities: { rawReasoning: true, exactUsage: true },
      complete: async (payload, options) => {
      const role = options?.role ?? 'unknown'
      rolesVisited.push(role)

      // 1. Core fallback preplanner submits v2 root unit proposal
      if (role === 'preplanning') {
        return {
          responseId: 'resp_preplan_1',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{
              id: 'call_preplan_submit',
              type: 'function',
              function: {
                name: 'dynamic_context_submit',
                arguments: JSON.stringify({ proposal: makeRootV2Proposal(['read']) }),
              },
            }],
          },
        }
      }

      // 2. Independent blueprint reviewer approves root seed
      if (role === 'reviewer') {
        return {
          responseId: 'resp_reviewer_1',
          finish: 'stop',
          text: JSON.stringify({ verdict: 'APPROVE', reason: 'Root v2 baseline preserves original user contract.' }),
        }
      }

      // 3. unit_router: PLAN on root, EXECUTE on child_verify
      if (role === 'unit_router') {
        const input = JSON.parse(payload.messages[1].content)
        if (input.unit.key === 'root') {
          return {
            responseId: 'resp_route_root',
            finish: 'stop',
            text: JSON.stringify({ action: 'PLAN', reason: 'Expand root into a dedicated verification child unit.' }),
          }
        }
        return {
          responseId: 'resp_route_child',
          finish: 'stop',
          text: JSON.stringify({ action: 'EXECUTE', reason: 'Execute leaf verification unit directly.' }),
        }
      }

      // 4. unit_planner expands root into child_verify
      if (role === 'unit_planner') {
        const input = JSON.parse(payload.messages[1].content)
        const parentKey = input.blueprint.value.scope.key
        const evidence = [{
          source: input.blueprint.source,
          sha256: input.blueprint.sha256,
          path: '/scope/key',
          quote: parentKey,
        }]
        const proposal = {
          action: 'REVISE',
          terminal: 'child_verify',
          nodes: [
            { key: 'child_verify', parent: parentKey, kind: 'unit', label: 'Verify Input Spec' },
          ],
          edges: [],
          contextGraph: {
            nodes: [],
            bindings: [
              {
                unit: 'child_verify',
                instruction: 'Run read on input/spec.txt and submit execution report.',
                contexts: ['spec_fact'],
                inheritReports: [],
                tools: ['read'],
                completion: { kind: 'report' },
                baseline: {
                  conditions: ['input/spec.txt available'],
                  objective: 'Verify input/spec.txt',
                  executionCriteria: ['Invoke read'],
                  acceptanceCriteria: ['VERIFIED_OK observed in tool receipt'],
                  facts: ['spec_fact'],
                },
              },
            ],
          },
          modifications: [
            { path: '/taskGraph/terminal', reason: 'Select child_verify as direct terminal of root.', evidence },
            { path: '/taskGraph/nodes/child_verify', reason: 'Add direct child unit for verification.', evidence },
            { path: '/contextGraph/bindings/child_verify', reason: 'Bind spec_fact and read to child_verify.', evidence },
          ],
        }
        return {
          responseId: 'resp_planner_1',
          finish: 'stop',
          text: JSON.stringify(proposal),
        }
      }

      // 5. unit_plan_audit approves child plan
      if (role === 'unit_plan_audit') {
        return {
          responseId: 'resp_plan_audit_1',
          finish: 'stop',
          text: JSON.stringify({ verdict: 'APPROVE', reason: 'Child unit plan is minimal, bounded, and verifiable.', issues: [] }),
        }
      }

      // 6. executor runs read then submits structured PASS execution report via REPORT_GENERATE
      if (role === 'executor') {
        executorStep++
        if (executorStep === 1) {
          return {
            responseId: 'resp_exec_1',
            finish: 'tool_calls',
            message: {
              role: 'assistant',
              content: null,
              tool_calls: [{
                id: 'call_verify_1',
                type: 'function',
                function: { name: 'read', arguments: JSON.stringify({ filePath: 'input/spec.txt' }) },
              }],
            },
          }
        }
        const reportObj = {
          outcome: 'PASS',
          summary: 'Verified input/spec.txt with read; VERIFIED_OK observed.',
          artifacts: [],
          executionReport: {
            workHistory: ['Ran read on input/spec.txt'],
            results: [{
              criterion: 'VERIFIED_OK observed in tool receipt',
              result: 'VERIFIED_OK: input/spec.txt passed all checks',
              artifactRefs: [],
              testIds: ['test_verify'],
            }],
            directories: [],
            tests: [{
              id: 'test_verify',
              criterion: 'VERIFIED_OK observed in tool receipt',
              status: 'PASS',
              expected: 'VERIFIED_OK',
              observed: 'VERIFIED_OK: input/spec.txt passed all checks',
              callId: 'call_verify_1',
              quote: 'VERIFIED_OK: input/spec.txt passed all checks',
            }],
            limitations: [],
            verification: [{
              requirementId: 'req_verify',
              status: 'VERIFIED',
              method: 'REAL_INTERFACE',
              target: 'input/spec.txt',
              environment: 'OpenCode workspace',
              testIds: ['test_verify'],
              limits: [],
              conclusion: 'read returned VERIFIED_OK',
            }],
          },
        }
        return {
          responseId: 'resp_exec_2',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{
              id: 'call_report_gen_1',
              type: 'function',
              function: { name: REPORT_GENERATE, arguments: JSON.stringify({ report: reportObj }) },
            }],
          },
        }
      }

      // 7. result_check accepts leaf execution report
      if (role === 'result_check') {
        return {
          responseId: 'resp_result_check_1',
          finish: 'stop',
          text: JSON.stringify({ verdict: 'ACCEPT', reason: 'Verified read receipt matches criterion.', issues: [] }),
        }
      }

      // 8. unit_audit (GROUP_REVIEW on expanded root) cites child report and returns PASS
      if (role === 'unit_audit') {
        const input = JSON.parse(payload.messages[1].content)
        const childReport = input.reports[0]
        const childId = childReport.value.taskId
        const summaryQuote = childReport.value.result.summary
        return {
          responseId: 'resp_unit_audit_1',
          finish: 'stop',
          text: JSON.stringify({
            action: 'PASS',
            summary: 'Root unit satisfied via child_verify PASS.',
            goalCoverage: [{
              requirementId: 'req_verify',
              conclusion: 'SUPPORTED',
              reason: 'child_verify verified read returned VERIFIED_OK.',
              evidence: [{
                source: childReport.source,
                sha256: childReport.sha256,
                path: '/result/summary',
                quote: summaryQuote,
              }],
            }],
            children: [{
              nodeId: childId,
              conclusion: 'SATISFIED',
              reason: 'child_verify passed with verified tool receipt.',
              evidence: [{
                source: childReport.source,
                sha256: childReport.sha256,
                path: '/result/summary',
                quote: summaryQuote,
              }],
            }],
            limitations: [],
          }),
        }
      }

      // 9. task_reporter produces final report citing audited evidence
      if (role === 'task_reporter') {
        const input = JSON.parse(payload.messages[1].content)
        const childReport = input.reports[0]
        const summaryQuote = childReport.value.result.summary
        return {
          responseId: 'resp_task_reporter_1',
          finish: 'stop',
          text: JSON.stringify({
            title: 'OpenCode End-to-End Verification Report',
            summary: 'All requirements verified and audited cleanly on OpenCode host.',
            achievements: ['Completed root planning, child execution, result check, and root audit'],
            limitations: [],
            verification: ['read returned VERIFIED_OK'],
            nextSteps: [],
            evidence: [{
              source: childReport.source,
              sha256: childReport.sha256,
              path: '/result/summary',
              quote: summaryQuote,
            }],
          }),
        }
      }

      throw new Error('Unhandled LLM role in E2E test 1: ' + role)
    } },
  })

  const engine = new UnitFlowEngine({
    host, config,
    unitWorkflowVersion: 2,
  })
  t.after(() => engine.close())
  t.after(ws.cleanup)
  engine.controller = sessionId
  const orchestrator = new UnitFlowOrchestrator(engine)
  const specs = createControlToolSpecs(engine, orchestrator)
  const toolByName = Object.fromEntries(specs.map(s => [s.name, s]))

  // Verify declarative control tools exist and work before start
  assert.ok(toolByName.dynamic_context_status)
  assert.ok(toolByName.dynamic_context_workflow)
  const initialStatus = await toolByName.dynamic_context_status.execute({}, { sessionId })
  assert.equal(initialStatus.revision, 0)

  // Start workflow via dynamic_context_workflow control tool -> configures 'auto_start' and queues drive
  const startRes = await toolByName.dynamic_context_workflow.execute({ action: 'start' }, { sessionId })
  assert.equal(startRes.phase, 'PREPLANNING_QUEUED')
  assert.equal(startRes.afterPlanning, 'auto_start')

  // Drive the entire workflow autonomously to COMPLETE!
  await orchestrator.drive(sessionId)

  // Verify final lifecycle & graph status via control tools
  const wfStatus = await toolByName.dynamic_context_workflow.execute({ action: 'status' }, { sessionId })
  assert.equal(wfStatus.phase, 'COMPLETE')
  assert.equal(wfStatus.rootOutcome, 'PASS')

  const engineStatus = await toolByName.dynamic_context_status.execute({}, { sessionId })
  assert.equal(engineStatus.taskGraph.goalReached, true)
  assert.equal(engineStatus.taskGraph.rootOutcome, 'PASS')
  assert.ok(engineStatus.supervision.finalReport)
  assert.equal(engineStatus.supervision.finalReport.title, 'OpenCode End-to-End Verification Report')

  // Verify every stage ran in exact order and read executed once
  assert.deepEqual(verifyCalls, [{ filePath: 'input/spec.txt' }])
  assert.deepEqual(rolesVisited, [
    'preplanning',
    'reviewer',
    'unit_router',     // root -> PLAN
    'unit_planner',    // expand root -> child_verify
    'unit_plan_audit', // approve child plan
    'unit_router',     // child_verify -> EXECUTE
    'executor',        // turn 1: read
    'executor',        // turn 2: REPORT_GENERATE
    'result_check',    // accept child_verify report
    'unit_audit',      // GROUP_REVIEW on root -> PASS
    'task_reporter',   // FINAL_REPORT -> published
  ])

  // Verify final report was published to host.ui.publishText
  assert.ok(publishedTexts.some(p => p.meta.stage === 'task_reporter' && p.text.includes('OpenCode End-to-End Verification Report')))

  // Verify engine.close() drains cleanly
  await engine.close()
  assert.equal(engine.closed, true)
})


test('delivery ZIP SHA and entry SHA come from the same pinned read', async t => {
  const ws = createTempWorkspace()
  const host = createOpencodeHost({ ...ws, storageFormat: 'sqlite' })
  t.after(() => host.storage.close())
  t.after(ws.cleanup)
  const bytes = Buffer.from('UEsDBBQAAAAAAF0Pgl0qSg49EgAAABIAAAAKAAAAcmVwb3J0LnR4dFZlcmlmaWVkIGRlbGl2ZXJ5ClBLAQIUAxQAAAAAAF0Pgl0qSg49EgAAABIAAAAKAAAAAAAAAAAAAACAAQAAAAByZXBvcnQudHh0UEsFBgAAAAABAAEAOAAAADoAAAAAAA==', 'base64')
  const file = path.join(ws.projectRoot, 'delivery.zip')
  fs.writeFileSync(file, bytes)
  const open = fs.openSync.bind(fs)
  let opens = 0
  const spy = t.mock.method(fs, 'openSync', (name, ...rest) => {
    if (name === file) opens++
    return open(name, ...rest)
  })
  const result = await host.workspace.inspectZip('delivery.zip')
  assert.equal(opens, 1)
  spy.mock.restore()
  assert.equal(result.isZip, true)
  assert.equal(result.sha256, sha256(bytes))
  assert.equal(result.size, bytes.length)
  assert.deepEqual(result.entries, [{ path: 'report.txt', kind: 'file', sha256: sha256('Verified delivery\n') }])
  if (process.platform !== 'win32') {
    fs.symlinkSync(file, file + '.link')
    await assert.rejects(host.workspace.inspectZip('delivery.zip.link'), /SYMLINK/)
  }
  const read = fs.readSync.bind(fs)
  let replaced = false
  t.mock.method(fs, 'readSync', (...args) => {
    const n = read(...args)
    if (!replaced && n) {
      replaced = true
      fs.writeFileSync(file, Buffer.concat([bytes, Buffer.from('changed')]))
    }
    return n
  })
  await assert.rejects(host.workspace.inspectZip('delivery.zip'), /CHANGED/)
})
test('Direct SSE preserves reasoning, usage, 413 and redirect refusal', async t => {
  const ws = createTempWorkspace()
  const server = await startMockSseServer((_body, _req, n) => {
    if (n === 1) return { text: 'answer', reasoning: 'raw reasoning', usage: {
      prompt_tokens: 87, completion_tokens: 14, total_tokens: 101, completion_tokens_details: { reasoning_tokens: 9 } } }
    return { raw: true, write(res) {
      res.writeHead(n === 2 ? 413 : 307, n === 2 ? { 'content-type': 'application/json' } : { location: '/redirect-target' })
      res.end(n === 2 ? '{"error":{"code":"context_length_exceeded"}}' : '')
    } }
  })
  t.after(() => server.close())
  const host = createOpencodeHost(makeHostConfig(ws, server.endpoint, 'files'))
  t.after(() => host.storage.close())
  t.after(ws.cleanup)
  const payload = { model: 'mock-recovery-model', messages: [], stream: true }
  const route = await host.llm.resolveRoute()
  const deltas = []
  const value = await host.llm.complete(payload, { route, onDelta: d => deltas.push(d) })
  assert.equal(value.message.reasoning_content, 'raw reasoning')
  assert.ok(deltas.some(d => d.reasoning === 'raw reasoning'))
  assert.equal(value.usage.completion_tokens_details.reasoning_tokens, 9)
  assert.equal(value.usage.prompt_tokens, 87)
  assert.equal(value.requestBytes, Buffer.byteLength(JSON.stringify(payload)))
  await assert.rejects(host.llm.complete(payload, { route }), e => e.httpStatus === 413 && e.code === 'DIRECT_CONTEXT_LENGTH_EXCEEDED')
  await assert.rejects(host.llm.complete(payload, { route }))
  assert.equal(server.requests.length, 3)
})

test('process death after sending a model request releases the lease and preserves the prior tool receipt', async t => {
  const { spawn } = await import('node:child_process')
  const { once } = await import('node:events')
  const ws = createTempWorkspace()
  let child, prior
  const server = await startMockSseServer((_body, _req, n) => {
    if (n === 1) return { toolCalls: [{ id: 'write1', name: 'write', arguments: { filePath: 'effect', content: 'once' } }] }
    if (n === 2) {
      prior = fs.statSync(path.join(ws.projectRoot, 'effect'), { bigint: true })
      child.kill('SIGKILL')
    }
    return { text: 'Recovered from the lost exchange.' }
  })
  t.after(() => server.close())
  const config = makeHostConfig(ws, server.endpoint, 'sqlite')
  const script = `
    import { createOpencodeHost } from './adapter/opencode-host.mjs'
    import { UnitFlowEngine } from 'unitflow-core'
    const [config, plan] = JSON.parse(process.argv[1])
    const host = createOpencodeHost(config)
    const engine = new UnitFlowEngine({ host, config })
    engine.submit(plan)
    await engine.runNext({ expectedRevision: 1, choice: 0 })
  `
  child = spawn(process.execPath, ['--input-type=module', '-e', script, JSON.stringify([config, makeSimpleProposal()])],
    { stdio: ['ignore', 'ignore', 'pipe'] })
  let errors = ''
  child.stderr.on('data', chunk => { errors += chunk })
  const [code, signal] = await once(child, 'close')
  assert.ok(signal === 'SIGKILL' || process.platform === 'win32' && code !== 0, errors)
  const reopened = openRunner(config)
  t.after(() => reopened.close())
  t.after(ws.cleanup)
  const { continuation, revision } = reopened.runner.status()
  assert.equal(continuation.phase, 'MODEL_PENDING')
  const finished = await reopened.runner.resumeActive({ expectedRevision: revision, checkpointChecksum: continuation.checksum, recover: true })
  assert.equal(finished.report.text, 'Recovered from the lost exchange.')
  const after = fs.statSync(path.join(ws.projectRoot, 'effect'), { bigint: true })
  assert.equal(after.ino, prior.ino); assert.equal(after.mtimeNs, prior.mtimeNs)
  assert.equal(server.requests.length, 3)
})

test('input cap uses exact wire payload, tokenizer identity and positive token count', async t => {
  const { measureInput } = await import('unitflow-core/engine/execution/api-protocol.mjs')
  const ws = createTempWorkspace()
  const server = await startMockSseServer((_body, _req, n) => ({ raw: true, write(res) {
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ tokens: 25, method: n === 3 ? 'estimate' : 'exact', meterVersion: 'fixture-v1' }))
  } }))
  const config = makeHostConfig(ws, server.endpoint, 'files')
  Object.assign(config.direct, { tokenCountEndpoint: server.endpoint, meterVersion: 'fixture-v1' })
  const host = createOpencodeHost(config)
  t.after(async () => { await host.storage.close(); await server.close(); ws.cleanup() })
  const payload = { model: config.model, messages: [{ role: 'assistant', reasoning_content: 'retained', content: 'answer' }], tools: [] }
  assert.deepEqual(await measureInput(host, payload, undefined, 25), { tokens: 25, method: 'exact', meterVersion: 'fixture-v1' })
  assert.deepEqual(server.requests[0].body, payload)
  await assert.rejects(measureInput(host, payload, undefined, 24), /INPUT_TOKEN_LIMIT/)
  await assert.rejects(measureInput(host, payload, undefined, 26), /EXACT_TOKEN_COUNT_REQUIRED/)
})
