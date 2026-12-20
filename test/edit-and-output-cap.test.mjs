// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createWorkspace } from '../adapter/workspace.mjs'
import { createTools } from '../adapter/tools-adapter.mjs'
import { compactNativeHistory, rolePressureTokens } from 'unitflow-core/engine/execution/native-compaction.mjs'
import { DirectJournal, createReferenceHost } from 'unitflow-core'

function makeEnv(extraRuntime = {}) {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'uf-edit-cap-'))
  const repo = path.join(base, 'repo')
  const state = path.join(base, 'state')
  fs.mkdirSync(path.join(repo, '.git'), { recursive: true })
  fs.mkdirSync(state, { recursive: true })
  fs.writeFileSync(path.join(repo, '.git', 'HEAD'), 'ref: refs/heads/main\n')
  const config = {
    projectRoot: repo,
    directory: state,
    storageRoot: state,
    direct: { runtime: { cwd: repo, sandboxMode: 'workspace-write', ...extraRuntime } },
  }
  const ws = createWorkspace(config)
  const tools = createTools(config, ws, { sessionId: 'test', authority: () => ({ planMode: false }) })
  return { base, repo, state, config, ws, tools }
}

test('confined edit tool: exact replacement, $& literal safety, mode preservation, replaceAll, error codes, and confinement', async () => {
  const { base, repo, config, tools } = makeEnv()
  try {
    const file = path.join(repo, 'script.sh')
    fs.writeFileSync(file, '#!/bin/sh\necho "alpha"\necho "beta"\necho "alpha"\n', { mode: 0o755 })
    fs.chmodSync(file, 0o755)
    fs.symlinkSync(file, path.join(repo, 'link.sh'))

    const scope = await tools.createExecutionScope({ allowedTools: ['read', 'edit', 'write', 'bash'], config })
    assert.ok(scope.toolSchemas.some(t => t.name === 'edit'))

    // Non-unique match rejected cleanly
    const dup = await scope.executeTool({ name: 'edit', args: { filePath: 'script.sh', oldString: 'alpha', newString: 'gamma' } })
    assert.equal(dup.isError, true)
    assert.match(dup.content, /EDIT_OLD_STRING_NOT_UNIQUE/)

    // Unique match with $& and $1 replacement stays literal and preserves 0o755 mode
    const ok = await scope.executeTool({
      name: 'edit',
      args: { filePath: 'script.sh', oldString: 'echo "beta"', newString: 'echo "$& $1"' },
    })
    assert.equal(ok.isError, false, ok.content)
    assert.equal(fs.readFileSync(file, 'utf8'), '#!/bin/sh\necho "alpha"\necho "$& $1"\necho "alpha"\n')
    if (process.platform !== 'win32') assert.equal(fs.statSync(file).mode & 0o777, 0o755)

    // replaceAll replaces both occurrences
    const all = await scope.executeTool({
      name: 'edit',
      args: { filePath: 'script.sh', oldString: 'alpha', newString: 'omega', replaceAll: true },
    })
    assert.equal(all.isError, false, all.content)
    assert.equal(fs.readFileSync(file, 'utf8'), '#!/bin/sh\necho "omega"\necho "$& $1"\necho "omega"\n')

    // Missing oldString rejected cleanly
    const miss = await scope.executeTool({ name: 'edit', args: { filePath: 'script.sh', oldString: 'missing', newString: 'x' } })
    assert.equal(miss.isError, true)
    assert.match(miss.content, /EDIT_OLD_STRING_NOT_FOUND/)

    // Symlink target rejected
    await assert.rejects(
      () => scope.executeTool({ name: 'edit', args: { filePath: 'link.sh', oldString: 'omega', newString: 'bad' } }),
    )

    // Private .git target rejected
    await assert.rejects(
      () => scope.executeTool({ name: 'edit', args: { filePath: '.git/HEAD', oldString: 'main', newString: 'evil' } }),
    )

    // Read-only scope rejects edit with WORKSPACE_READ_ONLY
    const roScope = await tools.createExecutionScope({
      role: 'preplanning',
      readOnly: true,
      allowedTools: ['read', 'edit', 'bash'],
      config,
    })
    await assert.rejects(
      () => roScope.executeTool({ name: 'edit', args: { filePath: 'script.sh', oldString: 'omega', newString: 'nope' } }),
      err => err.code === 'WORKSPACE_READ_ONLY',
    )
  } finally {
    fs.rmSync(base, { recursive: true, force: true })
  }
})

test('maxToolOutputBytes caps large bash and read outputs cleanly with head+tail preservation', async () => {
  const { base, repo, config, tools } = makeEnv({ maxToolOutputBytes: 4096 })
  try {
    const bigLines = Array.from({ length: 400 }, (_, i) => `LINE_${String(i + 1).padStart(4, '0')}_${'x'.repeat(60)}`).join('\n')
    fs.writeFileSync(path.join(repo, 'big.txt'), bigLines)

    const scope = await tools.createExecutionScope({ allowedTools: ['read', 'edit', 'write', 'bash'], config })

    const rd = await scope.executeTool({ name: 'read', args: { filePath: 'big.txt', offset: 1, limit: 400 } })
    assert.equal(rd.isError, false)
    assert.match(rd.content, /LINE_0001_/)
    assert.match(rd.content, /read output truncated.*offset=/)
    assert.ok(Buffer.byteLength(rd.content, 'utf8') <= 4500)

    const bashCommand = process.platform === 'win32'
      ? "[Console]::WriteLine('HEAD_MARKER'); for ($i = 0; $i -lt 5000; $i++) { [Console]::WriteLine(\"mid_${i}_abcdefghij\") }; [Console]::WriteLine('TAIL_MARKER')"
      : 'node -e "console.log(\'HEAD_MARKER\'); for(let i=0;i<5000;i++) console.log(\'mid_\'+i+\'_abcdefghij\'); console.log(\'TAIL_MARKER\')"'
    const sh = await scope.executeTool({
      name: 'bash',
      args: { command: bashCommand },
    })
    assert.equal(sh.isError, false, sh.content)
    assert.match(sh.content, /HEAD_MARKER/)
    assert.match(sh.content, /TAIL_MARKER/)
    assert.match(sh.content, /output truncated: omitted/)
    assert.ok(Buffer.byteLength(sh.content, 'utf8') <= 4600)
  } finally {
    fs.rmSync(base, { recursive: true, force: true })
  }
})

test('compactNativeHistory succeeds cleanly without exact metering when conservative byte estimate exceeds heuristic', async () => {
  const ref = createReferenceHost()
  const journal = new DirectJournal(ref.blobs, 'runs/compact_nometer', { attemptId: 'a1', sessionId: 's1' })
  const contract = {
    config: { model: 'gpt-6-luna', maxOutputTokens: 16384, direct: { compaction: { strategy: 'dsh-native', contextWindow: 272000 } } },
    schemas: [],
    checkpoints: [],
    assembly: { task: { id: 't1', attemptId: 'a1', label: 't1', goal: 'Fix bug' }, contextVersion: 1, compactionPrompt: { content: 'Summarize.' } },
    approveCheckpoint(msg) { this.checkpoints.push(msg) },
    checkDirectCompaction() {},
  }
  const history = [
    { role: 'system', content: 'System prompt.' },
    { role: 'user', content: 'Solve task in /app.' },
  ]
  for (let i = 0; i < 16; i++) {
    history.push({ role: 'assistant', content: `Detailed analysis step ${i}: ` + 'b'.repeat(16000), tool_calls: [{ id: `c_${i}`, type: 'function', function: { name: 'read', arguments: '{}' } }] })
    history.push({ role: 'tool', tool_call_id: `c_${i}`, content: `short_result_${i}` })
  }
  const res = await compactNativeHistory({
    history,
    contract,
    journal,
    count: 0,
    requests: [],
    metering: null,
    contextWindow: 272000,
    measureTokens: async (payload, pressure) => rolePressureTokens(payload, null, pressure?.anchoredUpperTokens),
    summarize: async () => ({ finish: 'stop', text: '## Primary Request and Intent\n- Solve task in /app.\n## Current Work\n- Inspected files.', responseId: 'resp_sum_1', message: { role: 'assistant', content: 'summary' } }),
  })
  assert.ok(res.actions.some(a => a.kind === 'llm-summary'))
  assert.equal(res.count, 1)
  assert.ok(res.measurement.tokens < res.spec.thresholdTokens, `expected ${res.measurement.tokens} < ${res.spec.thresholdTokens}`)
})

test('platform-native compaction prompt: opencode-unitflow defaults to OpenCode prompt while UnitFlowCore keeps DSH default', async () => {
  const { COMPACTION_INSTRUCTION } = await import('unitflow-core/engine/execution/compaction-policy.mjs')
  const { validateCoreConfig } = await import('unitflow-core/engine/runtime/engine.mjs')
  const opencodePrompt = fs.readFileSync(new URL('../policies/opencode-compaction-prompt.txt', import.meta.url), 'utf8').trim()
  assert.match(COMPACTION_INSTRUCTION, /## Primary Request and Intent/)
  assert.match(opencodePrompt, /## Objective/)
  assert.match(opencodePrompt, /## Work State/)
  assert.match(opencodePrompt, /## Next Move/)
  const parsed = validateCoreConfig({
    direct: { durable: true, compaction: { strategy: 'dsh-native', contextWindow: 272000, instruction: opencodePrompt } },
  })
  assert.equal(parsed.direct.compaction.instruction, opencodePrompt)
})
