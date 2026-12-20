// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import { UnitFlowEngine, UnitFlowOrchestrator } from 'unitflow-core'
import { createOpencodeHost } from '../adapter/opencode-host.mjs'
import { createOpenCodeWebUiCompanion } from '../adapter/web-ui-companion.mjs'
import { createTempWorkspace } from './fixtures.mjs'

test('opencode-unitflow optional Web UI companion projects live Core graph, enforces uf_ck auth, and restricts Settings/actions to 127.0.0.1 loopback', async t => {
  const ws = createTempWorkspace('oc-webui-')
  t.after(ws.cleanup)

  const host = createOpencodeHost(
    { projectRoot: ws.projectRoot, directory: ws.directory, storageRoot: ws.storageRoot, storageFormat: 'files' },
    { model: () => ({ provider: 'mock', model: 'mock-model', baseURL: 'http://127.0.0.1:1', apiKey: 'test' }), notify: () => {} },
  )
  const engine = new UnitFlowEngine({
    host,
    workflowId: 'wf_oc_ui',
    controller: 'ctrl_oc',
    unitWorkflowVersion: 2,
    config: {
      projectRoot: ws.projectRoot,
      transport: 'direct',
      direct: { durable: true, runtime: { modules: ['filesystem', 'shell', 'state'] } },
      supervision: true,
      maxRequestsPerTask: 32,
      revision: { policy: { objective: 'OpenCode CLI Companion Graph Demo', requirements: [{ id: 'req_1', text: 'Verify OpenCode Web UI' }] } },
    },
  })
  const orchestrator = new UnitFlowOrchestrator(engine)
  t.after(async () => { await engine.close() })

  let simulatedIp = '127.0.0.1'
  const companion = await createOpenCodeWebUiCompanion({
    config: { supervision: true, maxRequestsPerTask: 32, timeoutMs: 300000, maxOutputTokens: 8192 },
    uiSecretKey: 'opencode-companion-secret',
    remoteAddressResolver: () => simulatedIp,
  })
  companion.registerWorkflow({
    workflowId: 'wf_oc_ui',
    objective: 'OpenCode CLI Companion Graph Demo',
    engine,
    orchestrator,
    sessionId: 'ctrl_oc',
  })
  const bound = await companion.start()
  t.after(async () => { await companion.stop() })

  // 1. Default theme is opencode & unauthenticated /v1/workflows is 401
  const sess = await fetch(`${bound.baseUrl}/v1/auth/session`).then(r => r.json())
  assert.equal(sess.defaultTheme, 'opencode')
  assert.equal(sess.authenticated, false)
  assert.equal((await fetch(`${bound.baseUrl}/v1/workflows`)).status, 401)

  // 2. Login -> uf_ck HttpOnly SameSite=Strict cookie
  const login = await fetch(`${bound.baseUrl}/v1/auth/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ secretKey: 'opencode-companion-secret' }),
  })
  assert.equal(login.status, 200)
  const rawCk = login.headers.get('set-cookie') || ''
  assert.match(rawCk, /^uf_ck=.*HttpOnly.*SameSite=Strict/)
  const ck = rawCk.split(';')[0]

  // 3. View workflow snapshot & loopback Settings PATCH
  const snap = await fetch(`${bound.baseUrl}/v1/workflows/wf_oc_ui/ui`, { headers: { cookie: ck } }).then(r => r.json())
  assert.equal(snap.workflowId, 'wf_oc_ui')
  assert.equal(snap.objective, 'OpenCode CLI Companion Graph Demo')

  const patchRes = await fetch(`${bound.baseUrl}/v1/settings`, {
    method: 'PATCH',
    headers: { cookie: ck, 'content-type': 'application/json', 'x-unitflow-ui': '1' },
    body: JSON.stringify({ patch: { maxRequestsPerTask: 48, 'workflowLimits.maxUnits': 96 } }),
  })
  assert.equal(patchRes.status, 200)
  assert.equal(companion.getEffectiveConfig().maxRequestsPerTask, 48)
  assert.equal(companion.getEffectiveConfig().workflowLimits.maxUnits, 96)

  // 4. Non-loopback client -> read-only viewer only (`403 SETTINGS_LOOPBACK_ONLY`)
  simulatedIp = '203.0.113.55'
  assert.equal((await fetch(`${bound.baseUrl}/v1/workflows/wf_oc_ui/ui`, { headers: { cookie: ck } })).status, 200)
  const denied = await fetch(`${bound.baseUrl}/v1/settings`, { headers: { cookie: ck } })
  assert.equal(denied.status, 403)
  assert.equal((await denied.json()).errorCode, 'SETTINGS_LOOPBACK_ONLY')
})

test('opencode-unitflow companion propagates unresolved controller transitions (A-P1-02) and rolls back rejected host config patches (A-P1-04)', async t => {
  let controlReply = { status: 'PAUSE_REQUESTED', phase: 'EXECUTING', reason: 'awaiting step boundary' }
  const companion = await createOpenCodeWebUiCompanion({
    config: { supervision: true, maxRequestsPerTask: 32, timeoutMs: 300000, maxOutputTokens: 8192 },
    uiSecretKey: 'opencode-p1-regression-secret',
    onConfigPatch: async () => { throw Object.assign(new Error('Host denied write'), { code: 'HOST_WRITE_DENIED' }) },
  })
  companion.registerWorkflow({
    workflowId: 'wf_ctrl',
    objective: 'Controller fidelity check',
    sessionId: 'sess_ctrl',
    orchestrator: {
      status: () => ({ phase: controlReply.phase, reason: controlReply.reason }),
      control: async () => controlReply,
    },
  })
  const bound = await companion.start()
  t.after(async () => { await companion.stop() })

  const login = await fetch(`${bound.baseUrl}/v1/auth/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ secretKey: 'opencode-p1-regression-secret' }),
  })
  const ck = (login.headers.get('set-cookie') || '').split(';')[0]

  // A-P1-04: rejected onConfigPatch MUST NOT mutate config or bump version
  const beforeVer = (await fetch(`${bound.baseUrl}/v1/settings`, { headers: { cookie: ck } }).then(r => r.json())).version
  const badPatch = await fetch(`${bound.baseUrl}/v1/settings`, {
    method: 'PATCH',
    headers: { cookie: ck, 'content-type': 'application/json', 'x-unitflow-ui': '1' },
    body: JSON.stringify({ patch: { maxRequestsPerTask: 99 } }),
  })
  assert.equal(badPatch.status, 400)
  assert.equal((await badPatch.json()).updated, false)
  assert.equal(companion.getEffectiveConfig().maxRequestsPerTask, 32)
  assert.equal((await fetch(`${bound.baseUrl}/v1/settings`, { headers: { cookie: ck } }).then(r => r.json())).version, beforeVer)

  // A-P1-02: PAUSE_REQUESTED and BLOCKED_TOOL_ERROR must NOT be rewritten into PAUSED / RESUMED
  const pauseRes = await fetch(`${bound.baseUrl}/v1/workflows/wf_ctrl/actions`, {
    method: 'POST',
    headers: { cookie: ck, 'content-type': 'application/json', 'x-unitflow-ui': '1' },
    body: JSON.stringify({ action: 'pause' }),
  }).then(r => r.json())
  assert.equal(pauseRes.status, 'PAUSE_REQUESTED')
  assert.equal(pauseRes.confirmed, false)

  controlReply = { status: 'BLOCKED_TOOL_ERROR', phase: 'NEEDS_ATTENTION', reason: 'tool failed' }
  const resumeRes = await fetch(`${bound.baseUrl}/v1/workflows/wf_ctrl/actions`, {
    method: 'POST',
    headers: { cookie: ck, 'content-type': 'application/json', 'x-unitflow-ui': '1' },
    body: JSON.stringify({ action: 'resume' }),
  }).then(r => r.json())
  assert.equal(resumeRes.status, 'BLOCKED_TOOL_ERROR')
  assert.equal(resumeRes.ok, false)
  assert.equal(resumeRes.confirmed, false)
})
