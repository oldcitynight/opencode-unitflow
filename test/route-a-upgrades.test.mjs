// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import test from 'node:test'
import { UnitFlowEngine } from 'unitflow-core'
import { createOpencodeHost } from '../adapter/opencode-host.mjs'
import { registerSweUnitFlowTools } from '../adapter/swe-unitflow.mjs'
import { terminalEnvironment } from '../platform/terminal.mjs'
import { createTempWorkspace } from './fixtures.mjs'

function bwrapAvailable() {
  if (process.platform !== 'linux') return false
  const probe = spawnSync('/usr/bin/bwrap', ['--ro-bind', '/', '/', '--', '/bin/true'], { encoding: 'utf8' })
  return probe.status === 0
}

function initGitRepo(dir) {
  const run = args => {
    const p = spawnSync('git', ['-C', dir, ...args], { encoding: 'utf8' })
    assert.equal(p.status, 0, p.stderr)
  }
  run(['init', '-q'])
  run(['config', 'user.email', 'test@example.com'])
  run(['config', 'user.name', 'Test'])
}

test('privacyMode="repository" unmasks source/vendor credentials and test fixtures while keeping .git/.env/auth private', async t => {
  const ws = createTempWorkspace()
  t.after(() => ws.cleanup())
  const put = (rel, body = 'data') => {
    const full = path.join(ws.projectRoot, rel)
    fs.mkdirSync(path.dirname(full), { recursive: true })
    fs.writeFileSync(full, body)
  }
  put('vendor/aws/credentials/provider.go', 'package credentials\n')
  put('src/misc/credentials/Credentials.ts', 'export class Credentials {}\n')
  put('internal/secrets/store.go', 'package secrets\n')
  put('testdata/cert.pem', '-----BEGIN CERTIFICATE-----\n')
  put('testdata/test.key', 'test-fixture-key\n')
  put('.git/config', '[core]\n')
  put('.env', 'SECRET=1\n')
  put('sub/.env.local', 'SECRET=2\n')
  put('credentials.json', '{"token":"x"}\n')
  put('sub/auth.json', '{"auth":"y"}\n')
  put('opencode.json', '{}')

  const host = createOpencodeHost({ ...ws, direct: { runtime: { privacyMode: 'repository' } } })
  t.after(() => host.storage.close())
  const scope = await host.tools.createExecutionScope({
    allowedTools: ['read', 'grep', 'glob'],
    config: { direct: { runtime: { privacyMode: 'repository' } } },
  })
  t.after(() => scope.dispose())

  // Allowed source/vendor/test paths
  assert.match((await scope.executeTool({ name: 'read', args: { filePath: 'vendor/aws/credentials/provider.go' } })).content, /package credentials/)
  assert.match((await scope.executeTool({ name: 'read', args: { filePath: 'src/misc/credentials/Credentials.ts' } })).content, /class Credentials/)
  assert.match((await scope.executeTool({ name: 'read', args: { filePath: 'internal/secrets/store.go' } })).content, /package secrets/)
  assert.match((await scope.executeTool({ name: 'read', args: { filePath: 'testdata/cert.pem' } })).content, /BEGIN CERTIFICATE/)
  assert.match((await scope.executeTool({ name: 'read', args: { filePath: 'testdata/test.key' } })).content, /test-fixture-key/)

  // Strictly denied secrets & VCS metadata
  for (const hidden of ['.git/config', '.env', 'sub/.env.local', 'credentials.json', 'sub/auth.json', 'opencode.json']) {
    await assert.rejects(scope.executeTool({ name: 'read', args: { filePath: hidden } }), { code: 'WORKSPACE_PRIVATE_PATH_DENIED' })
  }

  // grep and glob see vendor/credentials & testdata but NEVER leak .env / .git / auth.json
  const gRes = await scope.executeTool({ name: 'grep', args: { pattern: 'SECRET|Credentials|package credentials' } })
  assert.equal(gRes.isError, false)
  assert.match(gRes.content, /vendor\/aws\/credentials\/provider\.go/)
  assert.match(gRes.content, /src\/misc\/credentials\/Credentials\.ts/)
  assert.doesNotMatch(gRes.content, /\.env/)

  const fRes = await scope.executeTool({ name: 'glob', args: { pattern: '**/*' } })
  assert.match(fRes.content, /vendor\/aws\/credentials\/provider\.go/)
  assert.doesNotMatch(fRes.content, /\.git|\.env|credentials\.json|auth\.json|opencode\.json/)
})

test('apply_patch applies multi-file/multi-hunk updates atomically under bwrap-seccomp, preserves mode, and rolls back on mismatch', { skip: !bwrapAvailable() }, async t => {
  const ws = createTempWorkspace()
  t.after(() => ws.cleanup())
  initGitRepo(ws.projectRoot)
  const fileA = path.join(ws.projectRoot, 'src/a.sh')
  const fileB = path.join(ws.projectRoot, 'src/b.txt')
  fs.mkdirSync(path.dirname(fileA), { recursive: true })
  fs.writeFileSync(fileA, '#!/bin/sh\necho one\necho two\necho three\necho four\n', { mode: 0o755 })
  fs.chmodSync(fileA, 0o755)
  fs.writeFileSync(fileB, 'alpha\nbeta\ngamma\n')
  fs.writeFileSync(path.join(ws.projectRoot, '.env'), 'SECRET=1\n')
  spawnSync('git', ['-C', ws.projectRoot, 'add', 'src/a.sh', 'src/b.txt'])
  spawnSync('git', ['-C', ws.projectRoot, 'commit', '-q', '-m', 'init'])

  const scratchDir = path.join(ws.base, 'scratch')
  const host = createOpencodeHost({ ...ws, direct: { runtime: { privacyMode: 'repository', scratchDir } } })
  t.after(() => host.storage.close())
  const scope = await host.tools.createExecutionScope({
    allowedTools: ['apply_patch', 'workspace_status', 'workspace_diff', 'bash'],
    config: { direct: { runtime: { privacyMode: 'repository', scratchDir } } },
  })
  t.after(() => scope.dispose())

  // 1. Atomic rollback test: valid hunk on a.sh + bad hunk on b.txt must NOT modify a.sh
  const badPatch = [
    '*** Begin Patch',
    '*** Update File: src/a.sh',
    '@@',
    ' echo one',
    '-echo two',
    '+echo TWO',
    '*** Update File: src/b.txt',
    '@@',
    '-does-not-exist',
    '+nope',
    '*** End Patch',
  ].join('\n')
  const badRes = await scope.executeTool({ name: 'apply_patch', args: { patchText: badPatch } })
  assert.equal(badRes.isError, true)
  assert.match(badRes.content, /PATCH_HUNK_NOT_FOUND/)
  assert.equal(fs.readFileSync(fileA, 'utf8'), '#!/bin/sh\necho one\necho two\necho three\necho four\n')

  // 2. Private path rejection (.env and .git/config)
  await assert.rejects(
    scope.executeTool({ name: 'apply_patch', args: { patchText: '*** Begin Patch\n*** Update File: .env\n@@\n-SECRET=1\n+SECRET=2\n*** End Patch' } }),
    { code: 'WORKSPACE_PRIVATE_PATH_DENIED' },
  )

  // 3. Multi-file, multi-hunk update + add + delete + mode preservation
  const goodPatch = [
    '*** Begin Patch',
    '*** Update File: src/a.sh',
    '@@',
    ' echo one',
    '-echo two',
    '+echo TWO',
    '@@',
    ' echo three',
    '-echo four',
    '+echo FOUR',
    '*** Add File: src/new.txt',
    '+hello world',
    '*** Delete File: src/b.txt',
    '*** End Patch',
  ].join('\n')
  const okRes = await scope.executeTool({ name: 'apply_patch', args: { patchText: goodPatch } })
  assert.equal(okRes.isError, false, okRes.content)
  assert.equal(fs.readFileSync(fileA, 'utf8'), '#!/bin/sh\necho one\necho TWO\necho three\necho FOUR\n')
  assert.equal(fs.statSync(fileA).mode & 0o111, 0o111, 'executable bit preserved')
  assert.equal(fs.readFileSync(path.join(ws.projectRoot, 'src/new.txt'), 'utf8'), 'hello world\n')
  assert.equal(fs.existsSync(fileB), false)

  // 4. workspace_status & workspace_diff work cleanly without exposing .git or .env
  const stRes = await scope.executeTool({ name: 'workspace_status', args: {} })
  assert.equal(stRes.isError, false)
  assert.match(stRes.content, /src\/a\.sh/)
  assert.match(stRes.content, /src\/new\.txt/)
  assert.doesNotMatch(stRes.content, /\.env/)

  const diffRes = await scope.executeTool({ name: 'workspace_diff', args: {} })
  assert.equal(diffRes.isError, false)
  assert.match(diffRes.content, /\+echo TWO/)
  assert.doesNotMatch(diffRes.content, /SECRET=1/)

  // 5. Persistent scratchDir binds to /tmp across consecutive bash calls without touching workspace
  const b1 = await scope.executeTool({ name: 'bash', args: { command: 'echo persisted-ok > /tmp/cache-marker.txt' } })
  assert.equal(b1.isError, false)
  const b2 = await scope.executeTool({ name: 'bash', args: { command: 'cat /tmp/cache-marker.txt' } })
  assert.equal(b2.isError, false)
  assert.equal(b2.content.trim(), 'persisted-ok')
  assert.ok(fs.existsSync(path.join(scratchDir, 'cache-marker.txt')))
})

test('terminalEnvironment preserves non-secret toolchain vars while scrubbing secrets', () => {
  const clean = terminalEnvironment({
    PATH: '/usr/local/go/bin:/usr/bin',
    HOME: '/root',
    GOPATH: '/go',
    GOMODCACHE: '/go/pkg/mod',
    GOCACHE: '/tmp/gocache',
    PYTHONPATH: '/app/lib',
    OPENAI_API_KEY: 'sk-secret',
    AWS_SECRET_ACCESS_KEY: 'aws-secret',
  }, [], 'linux')
  assert.equal(clean.GOPATH, '/go')
  assert.equal(clean.GOMODCACHE, '/go/pkg/mod')
  assert.equal(clean.GOCACHE, '/tmp/gocache')
  assert.equal(clean.PYTHONPATH, '/app/lib')
  assert.equal(clean.OPENAI_API_KEY, undefined)
  assert.equal(clean.AWS_SECRET_ACCESS_KEY, undefined)
})

test('UnitFlowEngine rejects directory and prose completion.kind="artifact" at submission time', async t => {
  const ws = createTempWorkspace()
  t.after(() => ws.cleanup())
  fs.mkdirSync(path.join(ws.projectRoot, 'src'), { recursive: true })
  const cfg = {
    model: 'gpt-6-luna',
    provider: 'openai',
    supervision: true,
    supervisionContext: 'reports',
    allowedTools: ['read', 'apply_patch', 'write', 'bash'],
    revision: { policy: { objective: 'test', requirements: [{ id: 'req_1', text: 'do work' }] } },
    direct: { durable: true, runtime: { modules: ['filesystem', 'shell', 'state'] } },
  }
  const host = createOpencodeHost({ ...ws, ...cfg })
  t.after(() => host.storage.close())
  const engine = new UnitFlowEngine({ host, config: cfg })
  const makeProposal = completionPath => ({
    taskGraph: {
      hierarchy: { version: 2 },
      ruleVersion: 1,
      edges: [],
      nodes: [{ key: 'root', kind: 'leaf', title: 'Fix', objective: 'Fix' }],
    },
    planningReport: {
      understanding: 'u', assumptions: ['a'], design: 'd', acceptanceStrategy: 's',
    },
    contextGraph: {
      bindings: [{ task: 'root', tools: ['read', 'apply_patch'], completion: { kind: 'artifact', path: completionPath } }],
    },
  })
  for (const bad of ['.', './', 'src', 'src/', 'Go source changes in model/ and persistence/']) {
    assert.throws(() => engine.checkSubmissionPolicy(makeProposal(bad)), { code: 'COMPLETION_ARTIFACT_MUST_BE_FILE' }, `expected reject for "${bad}"`)
  }
  // Valid single file and kind="report" must pass
  assert.doesNotThrow(() => engine.checkSubmissionPolicy(makeProposal('src/app.ts')))
  assert.doesNotThrow(() => engine.checkSubmissionPolicy({
    ...makeProposal('src/app.ts'),
    contextGraph: { bindings: [{ task: 'root', tools: ['read', 'apply_patch'], completion: { kind: 'report' } }] },
  }))
})

test('swe_blackbox_probe uses non-login shell and preserves custom toolchain PATH entries (no /etc/profile PATH wipe)', async t => {
  const ws = createTempWorkspace()
  t.after(() => ws.cleanup())
  const fakeBinDir = path.join(path.dirname(ws.projectRoot), 'fake-go-bin')
  fs.mkdirSync(fakeBinDir, { recursive: true })
  const fakeGo = path.join(fakeBinDir, 'fake_swe_go_tool')
  fs.writeFileSync(fakeGo, '#!/bin/sh\necho "fake-go-v1.22.9-ok"\n', { mode: 0o755 })

  const prevPath = process.env.PATH
  process.env.PATH = `${fakeBinDir}${path.delimiter}${prevPath || ''}`
  t.after(() => { process.env.PATH = prevPath })

  const registered = new Map()
  const fakeEngine = {
    roleTools: {
      registerTool(spec) {
        registered.set(spec.toolId, spec)
        return () => registered.delete(spec.toolId)
      },
    },
  }
  const dispose = registerSweUnitFlowTools(fakeEngine, {
    workspace: {},
    config: { projectRoot: ws.projectRoot, directory: ws.storageRoot, direct: { runtime: {} } },
  })
  t.after(dispose)

  const probe = registered.get('swe_blackbox_probe')
  assert.ok(probe, 'swe_blackbox_probe must be registered')
  const res = await probe.execute(
    { command: 'fake_swe_go_tool && echo "PROBE_DIR=$SWE_PROBE_DIR"' },
    { directory: 'audit-path-check', signal: new AbortController().signal },
  )
  assert.equal(res.exitCode, 0, `Expected exitCode 0, got ${JSON.stringify(res)}`)
  assert.ok(res.stdout.includes('fake-go-v1.22.9-ok'), `Expected custom PATH tool to execute, got: ${res.stdout} / ${res.stderr}`)
  assert.equal(res.treeUnchanged, true, 'Workspace tree must remain unchanged')
})
