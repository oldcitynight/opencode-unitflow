// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { setupV2Plugin, unitFlowPlugin } from '../index.mjs'
import { shellTool, terminalEnvironment } from '../platform/terminal.mjs'
import { workspacePrivacy } from '../adapter/privacy.mjs'
import { createWorkspace } from '../adapter/workspace.mjs'
import { createTools } from '../adapter/tools-adapter.mjs'
import {
  extractProviderRetryAfterMs,
  isRetryableDirectTransportError,
  parseRetryAfterMs,
  readCompletion,
} from '../adapter/sse.mjs'
import { createLlm } from '../adapter/llm-adapter.mjs'
import { probeNodeBinary } from '../adapter/runtime-client.mjs'
import {
  SWE_UNITFLOW_PROFILE,
  attachSweWorkspaceAuditSnapshot,
  registerSweUnitFlowTools,
} from '../adapter/swe-unitflow.mjs'
import { createTempWorkspace, startMockSseServer } from './fixtures.mjs'

function initTempGitRepo(ws) {
  const git = args => execFileSync('git', ['-C', ws.projectRoot, ...args], { encoding: 'utf8' })
  git(['init', '-q'])
  git(['config', 'user.email', 'test@unitflow.local'])
  git(['config', 'user.name', 'UnitFlow Test'])
  fs.mkdirSync(path.join(ws.projectRoot, 'src'), { recursive: true })
  fs.writeFileSync(path.join(ws.projectRoot, 'src', 'app.js'), 'export const value = 1\n', 'utf8')
  git(['add', '.'])
  git(['commit', '-q', '-m', 'init'])
}

test('Tier 2: terminalEnvironment preserves developer toolchain vars while scrubbing secrets and shellTool uses non-login shell', () => {
  const env = terminalEnvironment({
    PATH: '/usr/bin',
    HOME: '/home/dev',
    GOPATH: '/opt/go',
    GOMODCACHE: '/opt/go/pkg/mod',
    GOCACHE: '/opt/go-cache',
    PYTHONPATH: '/opt/py',
    CARGO_HOME: '/opt/cargo',
    NODE_PATH: '/opt/node_modules',
    XDG_CACHE_HOME: '/opt/xdg-cache',
    OPENAI_API_KEY: 'sk-secret-1',
    API_TOKEN: 'tok-secret-2',
    AWS_SECRET_ACCESS_KEY: 'aws-secret-3',
  }, [], 'linux')
  assert.equal(env.GOPATH, '/opt/go')
  assert.equal(env.GOMODCACHE, '/opt/go/pkg/mod')
  assert.equal(env.GOCACHE, '/opt/go-cache')
  assert.equal(env.PYTHONPATH, '/opt/py')
  assert.equal(env.CARGO_HOME, '/opt/cargo')
  assert.equal(env.NODE_PATH, '/opt/node_modules')
  assert.equal(env.XDG_CACHE_HOME, '/opt/xdg-cache')
  assert.equal(env.OPENAI_API_KEY, undefined)
  assert.equal(env.API_TOKEN, undefined)
  assert.equal(env.AWS_SECRET_ACCESS_KEY, undefined)

  assert.equal(shellTool('bash', 'linux'), 'bash')
  assert.equal(shellTool('bash', 'win32'), 'pwsh')
})

test('Tier 2: privacyMode repository allows source files named credentials/cert.pem while protecting .env, .git, and credentials.json', t => {
  const ws = createTempWorkspace('oc-mainline-privacy-')
  t.after(ws.cleanup)
  fs.mkdirSync(path.join(ws.projectRoot, 'src', 'credentials'), { recursive: true })
  fs.mkdirSync(path.join(ws.projectRoot, 'fixtures'), { recursive: true })
  fs.mkdirSync(path.join(ws.projectRoot, '.git'), { recursive: true })
  const credSrc = path.join(ws.projectRoot, 'src', 'credentials', 'provider.js')
  const certFixture = path.join(ws.projectRoot, 'fixtures', 'sample.pem')
  const envFile = path.join(ws.projectRoot, '.env')
  const credJson = path.join(ws.projectRoot, 'credentials.json')
  const gitConfig = path.join(ws.projectRoot, '.git', 'config')
  for (const f of [credSrc, certFixture, envFile, credJson, gitConfig]) fs.writeFileSync(f, 'data\n', 'utf8')

  const strict = workspacePrivacy({ projectRoot: ws.projectRoot, storageRoot: ws.storageRoot })
  assert.equal(strict.isPrivate(credSrc), true)
  assert.equal(strict.isPrivate(certFixture), true)
  assert.equal(strict.isPrivate(envFile), true)
  assert.equal(strict.isPrivate(credJson), true)
  assert.equal(strict.isPrivate(gitConfig), true)

  const repo = workspacePrivacy({
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    direct: { runtime: { privacyMode: 'repository' } },
  })
  assert.equal(repo.isPrivate(credSrc), false)
  assert.equal(repo.isPrivate(certFixture), false)
  assert.equal(repo.isPrivate(envFile), true)
  assert.equal(repo.isPrivate(credJson), true)
  assert.equal(repo.isPrivate(gitConfig), true)
})

test('Tier 2: maxToolOutputBytes applies head+tail truncation preserving start and end markers', async t => {
  const ws = createTempWorkspace('oc-mainline-trunc-')
  t.after(ws.cleanup)
  const bigLines = ['HEAD_SENTINEL_LINE']
  for (let i = 0; i < 400; i++) bigLines.push(`middle_payload_${i}_${'x'.repeat(40)}`)
  bigLines.push('TAIL_SENTINEL_LINE')
  fs.writeFileSync(path.join(ws.projectRoot, 'big.txt'), bigLines.join('\n') + '\n', 'utf8')

  const cfg = {
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: ws.directory,
    direct: { runtime: { maxToolOutputBytes: 4096 } },
  }
  const tools = createTools(cfg, createWorkspace(cfg), {
    authority: () => ({ allowed: true, tools: ['read'], revision: 1 }),
  })
  const scope = await tools.createExecutionScope({
    unitId: 'u1',
    role: 'executor',
    allowedTools: ['read', 'bash'],
    runtime: { cwd: ws.projectRoot, maxToolOutputBytes: 4096 },
  })
  t.after(() => scope.dispose())
  const readRes = await scope.executeTool({ name: 'read', args: { filePath: 'big.txt', limit: 2000 } })
  assert.equal(readRes.isError, false)
  assert.ok(readRes.content.includes('HEAD_SENTINEL_LINE'), 'read must preserve head marker')
  assert.match(readRes.content, /truncated/i)

  const psBigPath = path.join(ws.projectRoot, 'big.txt').replaceAll("'", "''")
  const bashCommand = process.platform === 'win32'
    ? `[Console]::Out.Write([IO.File]::ReadAllText('${psBigPath}'))`
    : 'cat big.txt'
  const bashRes = await scope.executeTool({ name: 'bash', args: { command: bashCommand } })
  assert.equal(bashRes.isError, false, bashRes.content)
  assert.ok(bashRes.content.includes('HEAD_SENTINEL_LINE'), 'bash head+tail must preserve head marker')
  assert.ok(bashRes.content.includes('TAIL_SENTINEL_LINE'), 'bash head+tail must preserve tail marker')
  assert.match(bashRes.content, /truncated/i)
})

test('Tier 2: opt-in SWE UnitFlow equips digest/diff/read/search/blackbox-probe with credential scrub & repo immutability', async t => {
  const ws = createTempWorkspace('oc-mainline-swe-')
  t.after(ws.cleanup)
  initTempGitRepo(ws)
  const appPath = path.join(ws.projectRoot, 'src', 'app.js')
  fs.writeFileSync(appPath, 'export const value = 42\n// SWE_MARKER_OK\n', 'utf8')
  const expectedSha = createHash('sha256').update(fs.readFileSync(appPath)).digest('hex')

  const config = {
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    sweUnitFlow: true,
    model: 'demo',
    provider: 'demo',
  }

  // Opt-in registration
  const workspace = createWorkspace(config)
  attachSweWorkspaceAuditSnapshot(workspace, config)
  const snap = await workspace.auditDiffSnapshot()
  assert.equal(snap.profile, SWE_UNITFLOW_PROFILE)
  assert.equal(snap.available, true)
  assert.equal(snap.changedFileCount, 1)
  assert.equal(snap.changedFiles[0].path, 'src/app.js')
  assert.equal(snap.changedFiles[0].sha256, expectedSha)

  const registered = new Map()
  const fakeEngine = {
    roleTools: {
      registerTool(spec) {
        for (const role of spec.roles) {
          if (!registered.has(role)) registered.set(role, new Map())
          registered.get(role).set(spec.toolId, spec)
        }
        return () => {}
      },
    },
  }
  registerSweUnitFlowTools(fakeEngine, { workspace, config })
  assert.ok(registered.get('executor')?.has('swe_changed_files_digest'))
  assert.ok(registered.get('result_check')?.has('swe_workspace_diff'))
  assert.ok(registered.get('result_check')?.has('swe_workspace_read'))
  assert.ok(registered.get('result_check')?.has('swe_workspace_search'))
  assert.ok(registered.get('result_check')?.has('swe_blackbox_probe'))

  const ctx = { unitId: 'u-swe', runtime: { cwd: ws.projectRoot } }
  const digRes = await registered.get('executor').get('swe_changed_files_digest').execute({}, ctx)
  assert.equal(digRes.changedFiles[0].sha256, expectedSha)

  const diffRes = await registered.get('result_check').get('swe_workspace_diff').execute({ path: 'src/app.js' }, ctx)
  assert.ok(JSON.stringify(diffRes).includes('value = 42'))

  const readRes = await registered.get('result_check').get('swe_workspace_read').execute({ filePath: 'src/app.js' }, ctx)
  assert.ok(JSON.stringify(readRes).includes('SWE_MARKER_OK'))

  const searchRes = await registered.get('result_check').get('swe_workspace_search').execute({ pattern: 'SWE_MARKER_OK' }, ctx)
  assert.ok(JSON.stringify(searchRes).includes('src/app.js'))

  // Clean blackbox probe: verifies secret scrubbing + immutability pass
  const origKey = process.env.OPENAI_API_KEY
  process.env.OPENAI_API_KEY = 'sk-must-not-leak'
  try {
    const probeOk = await registered.get('result_check').get('swe_blackbox_probe').execute({
      command: 'echo "KEY=${OPENAI_API_KEY:-SCRUBBED}"',
    }, ctx)
    assert.equal(probeOk.exitCode, 0)
    assert.equal(probeOk.treeUnchanged, true)
    assert.ok(probeOk.stdout.includes('KEY=SCRUBBED'))
    assert.ok(!probeOk.stdout.includes('sk-must-not-leak'))
  } finally {
    if (origKey === undefined) delete process.env.OPENAI_API_KEY
    else process.env.OPENAI_API_KEY = origKey
  }

  // Dirty blackbox probe: mutating repo MUST fail immutability check
  const probeDirty = await registered.get('result_check').get('swe_blackbox_probe').execute({
    command: 'echo mutated > src/mutated-by-probe.txt',
  }, ctx)
  assert.equal(probeDirty.treeUnchanged, false)
  assert.equal(probeDirty.warning, 'WORKSPACE_MUTATED_DURING_PROBE')
})

test('Tier 3: SSE backend error parsing & LLM transport retry cover 429/5xx/SSE overload while never retrying quota/413/context-length', async t => {
  assert.equal(parseRetryAfterMs('2'), 2000)
  assert.equal(extractProviderRetryAfterMs({ retry_after_ms: 1500 }), 1500)

  // HTTP 200 SSE carrying overloaded error payload
  const sseBody = new ReadableStream({
    start(ctrl) {
      ctrl.enqueue(new TextEncoder().encode(
        'data: ' + JSON.stringify({ error: { type: 'overloaded_error', code: 'server_is_overloaded', message: 'busy', retry_after_ms: 50 } }) + '\n\n',
      ))
      ctrl.close()
    },
  })
  const resp = new Response(sseBody, { status: 200, headers: { 'content-type': 'text/event-stream' } })
  let sseErr = null
  try {
    await readCompletion(resp, { signal: new AbortController().signal, model: 'demo', direct: {} })
  } catch (err) {
    sseErr = err
  }
  assert.ok(sseErr)
  assert.equal(sseErr.code, 'DIRECT_BACKEND_ERROR')
  assert.equal(sseErr.retryAfterMs, 50)
  assert.equal(isRetryableDirectTransportError(sseErr), true)

  // Non-retryable errors must NEVER retry
  assert.equal(isRetryableDirectTransportError(Object.assign(new Error('quota'), { httpStatus: 429, providerError: { code: 'insufficient_quota' } })), false)
  assert.equal(isRetryableDirectTransportError(Object.assign(new Error('limit'), { httpStatus: 429, providerError: { type: 'usage_limit_reached' } })), false)
  assert.equal(isRetryableDirectTransportError(Object.assign(new Error('too big'), { httpStatus: 413 })), false)
  assert.equal(isRetryableDirectTransportError(Object.assign(new Error('ctx'), { code: 'DIRECT_CONTEXT_LENGTH_EXCEEDED' })), false)

  // End-to-end shouldRetryTransport with tiny backoff
  const server = await startMockSseServer(() => ({ text: 'ok' }))
  t.after(() => server.close())
  const llm = createLlm({
    model: 'demo',
    provider: 'demo',
    direct: {
      endpoint: server.endpoint,
      transportRetry: { maxRetries: 2, baseDelayMs: 5, maxDelayMs: 20 },
    },
  })
  const req = { logicalStep: 1, purpose: 'task' }
  const retryable429 = Object.assign(new Error('rate limited'), { httpStatus: 429, retryAfterMs: 5 })
  assert.equal(await llm.shouldRetryTransport(req, retryable429), true)
  assert.equal(await llm.shouldRetryTransport(req, retryable429), true)
  assert.equal(await llm.shouldRetryTransport(req, retryable429), false, 'exhausted retry budget must stop')

  const quotaErr = Object.assign(new Error('quota'), { httpStatus: 429, providerError: { code: 'insufficient_quota' } })
  assert.equal(await llm.shouldRetryTransport({ logicalStep: 2 }, quotaErr), false)
})

test('Tier 3: probeNodeBinary validates Node >= 22 and retries ETIMEDOUT up to configured attempts', () => {
  const ok = probeNodeBinary(['/nonexistent-node-bin-xyz', process.execPath], { timeoutMs: 10000, attempts: 2 })
  assert.equal(ok.bin, process.execPath)
  assert.match(ok.version, /^v\d+\./)
  assert.equal(ok.attempts, 1)

  const fail = probeNodeBinary(['/nonexistent-node-bin-xyz'], { timeoutMs: 1000, attempts: 2 })
  assert.equal(fail.bin, null)
  assert.equal(fail.notes.length, 1, 'ENOENT should not retry')
})

test('Upstream OpenCode V2 (2.5.1): setupV2Plugin wires tool.transform, command.transform, session hooks, shell secret scrub, and idempotent dispose', async t => {
  const ws = createTempWorkspace('oc-mainline-v2-')
  t.after(ws.cleanup)
  assert.equal(unitFlowPlugin.setup, setupV2Plugin)

  const registeredTools = []
  const registeredCommands = []
  const sessionHooks = new Map()
  const shellHooks = new Map()
  const toolHooks = new Map()
  const prompted = []

  const ctx = {
    directory: ws.projectRoot,
    worktree: ws.projectRoot,
    project: { id: 'proj-v2' },
    tool: {
      async transform(fn) {
        fn({ add: def => registeredTools.push(def) })
        return () => {}
      },
      async hook(name, fn) {
        toolHooks.set(name, fn)
        return () => toolHooks.delete(name)
      },
    },
    command: {
      async transform(fn) {
        fn({ add: def => registeredCommands.push(def) })
        return () => {}
      },
    },
    session: {
      async hook(name, fn) {
        sessionHooks.set(name, fn)
        return () => sessionHooks.delete(name)
      },
      async prompt(payload) {
        prompted.push(payload)
      },
    },
    shell: {
      async hook(name, fn) {
        shellHooks.set(name, fn)
        return () => shellHooks.delete(name)
      },
    },
  }

  const dispose = await setupV2Plugin(ctx, { version: '2.5.1', config: { storageRoot: ws.storageRoot } })
  t.after(() => dispose())
  assert.equal(dispose.compat.pluginApi, 'v2')
  assert.equal(dispose.compat.peerPackage, '@opencode/plugin')
  assert.ok(registeredTools.some(tool => tool.name === 'dynamic_context_workflow'))
  assert.ok(registeredCommands.some(cmd => cmd.name === 'task-graph'))
  assert.ok(sessionHooks.has('prompt') && sessionHooks.has('context') && sessionHooks.has('compaction'))
  assert.ok(shellHooks.has('create.before'))
  assert.ok(toolHooks.has('execute.before'))

  // Shell secret scrubbing via V2 shell.hook('create.before')
  const shellEvent = { env: { PUBLIC_FLAG: 'yes', API_TOKEN: 'secret-token', OPENAI_API_KEY: 'sk-123' } }
  await shellHooks.get('create.before')(shellEvent)
  assert.deepEqual(shellEvent.env, { PUBLIC_FLAG: 'yes' })

  // Command invocation + session hooks
  const cmd = registeredCommands.find(c => c.name === 'task-graph')
  await cmd.execute({ sessionID: 'v2-sess', arguments: 'inspect repo' })
  assert.equal(prompted.length, 1)
  assert.match(prompted[0].prompt.text, /inspect repo/)

  const contextEvent = { sessionID: 'v2-sess', system: [] }
  await sessionHooks.get('context')(contextEvent)
  assert.equal(contextEvent.system.length, 1)

  // Tool execution + compaction hook via V2 API
  const statusTool = registeredTools.find(tool => tool.name === 'dynamic_context_status')
  const statusRes = await statusTool.execute({}, { sessionID: 'v2-sess', abort: new AbortController().signal })
  const statusOut = JSON.parse(typeof statusRes === 'string' ? statusRes : statusRes.content)
  assert.equal(statusOut.revision, 0)

  const compactEvent = { sessionID: 'v2-sess', system: [] }
  await sessionHooks.get('compaction')(compactEvent)
  assert.equal(compactEvent.system.length, 1)
  assert.match(compactEvent.system[0].text, /UnitFlow lifecycle/)

  // Idempotent cleanup
  await dispose()
  await dispose()
  assert.equal(shellHooks.size, 0)
  assert.equal(toolHooks.size, 0)
})
