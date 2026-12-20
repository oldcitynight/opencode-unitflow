// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { fileURLToPath, pathToFileURL } from 'node:url'
import plugin, { unitFlowPlugin } from '../index.mjs'
import tui from '../tui.mjs'
import { compatibility, modelObservation, shellContext } from '../compat/opencode-shims.mjs'
import lines from '../compat/lines.json' with { type: 'json' }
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


const root = fileURLToPath(new URL('../', import.meta.url))
for (const version of ['2.5.1', '2.0.32', '1.19.6', '1.16.2']) {
  test('OpenCode ' + version + ' boot, control, permission, events, TUI and teardown', async t => {
    const ws = createTempWorkspace()
    t.after(ws.cleanup)
    const entry = compatibility(version)
    let registered
    const input = { directory: ws.projectRoot, worktree: ws.projectRoot, project: { id: 'project' },
      client: { global: { health: async () => ({ data: { version } }) } },
      experimental_workspace: { register: (...pair) => { registered = pair } } }
    const options = { nodeWorker: entry.era <= 1, config: { storageRoot: ws.storageRoot },
      workspaceAdapter: { type: 'test', adapter: { name: 'test' } } }
    const hooks = await plugin(input, options)
    assert.equal(plugin, unitFlowPlugin)
    assert.equal(plugin.server, unitFlowPlugin)
    assert.equal(plugin.id, 'opencode-unitflow')
    assert.equal(await plugin(input), hooks)
    assert.equal(Boolean(registered), entry.era < 3)
    assert.equal(typeof hooks.dispose === 'function', Boolean(entry.features.dispose))
    assert.equal(typeof hooks.tool.dynamic_context_run_next.execute, 'function')
    assert.equal(Object.keys(hooks.tool).some(name => name.startsWith('transaction_graph_')), false)
    assert.doesNotThrow(() => hooks.tool.dynamic_context_run_next.args.expectedRevision.parse(1))
    assert.throws(() => hooks.tool.dynamic_context_run_next.args.expectedRevision.parse('bad'))
    const config = { command: { other: {} } }
    await hooks.config(config)
    assert.ok(config.command.other && config.command['task-graph'].template.includes('$ARGUMENTS'))
    const sessionID = 'controller', ctx = { sessionID, abort: new AbortController().signal, agent: 'build' }
    const out = { parts: [] }
    await hooks['command.execute.before']({ sessionID, command: 'task-graph', arguments: 'inspect the workspace' }, out)
    assert.ok(out.parts[0].text.includes('dynamic_context_status'))
    const model = { id: 'demo', providerID: 'demo', limit: { context: 32000, output: 4000 } }
    const info = { model, provider: {}, sessionID, agent: 'build' }
    await hooks['chat.params'](info, { maxOutputTokens: 1600 })
    assert.equal(modelObservation(info, { maxOutputTokens: 1600 }, entry).maxOutputTokens, entry.era < 3 ? 1600 : 4000)
    const sh = { cwd: ws.projectRoot, sessionID, callID: 'id' }, env = { PUBLIC: 'yes', API_TOKEN: 'sample' }
    assert.deepEqual(shellContext(sh, entry), entry.era === 4 ? { cwd: ws.projectRoot } : sh)
    await hooks['shell.env'](sh, { env }); assert.deepEqual(env, { PUBLIC: 'yes' })
    const sys = { system: [] }
    await hooks['experimental.chat.system.transform']({ sessionID }, sys)
    assert.equal(sys.system.length, 1)
    await hooks['chat.message'](ctx, { message: { id: 'user1', role: 'user' }, parts: [{ type: 'text', text: 'status' }] })
    const value = JSON.parse(await hooks.tool.dynamic_context_status.execute({}, ctx))
    assert.equal(value.revision, 0)
    const compact = { context: [] }
    await hooks['experimental.session.compacting'](ctx, compact)
    assert.match(compact.context[0], /NOT_ADOPTED/)
    await hooks['tool.execute.before']({ ...ctx, tool: 'dynamic_context_status' }, { args: {} })
    await assert.rejects(hooks['tool.execute.before']({ ...ctx, tool: 'bash' }, {}), /bound UnitFlow/)
    const permission = { status: 'ask' }
    await hooks['permission.ask']({ sessionID, type: 'bash' }, permission)
    assert.equal(permission.status, 'deny')
    const reopened = await plugin({ ...input }, options)
    try {
      await assert.rejects(reopened['tool.execute.before']({ ...ctx, tool: 'bash' }, {}), /bound UnitFlow/)
    } finally { await reopened.event({ event: { type: 'server.instance.disposed' } }) }
    await hooks['tool.execute.after']({ ...ctx, tool: 'dynamic_context_status', callID: '1' }, { metadata: {}, output: '{}' })
    if (entry.features.tui) {
      const graph = { nodes: [{ id: 'n', key: 'work', kind: 'leaf', status: 'COMPLETE' }], legalNext: [], edges: [] }
      let dialog
      await tui.tui({ route: { current: { params: { sessionID } } }, state: {
        session: { messages: () => [{ id: 'm' }] }, part: () => [{ type: 'tool', tool: 'dynamic_context_status',
          state: { status: 'completed', output: JSON.stringify({ taskGraph: graph }) } }] },
        command: { register: fn => { fn()[0].onSelect(); return () => {} } },
        ui: { dialog: { replace: fn => fn() }, DialogAlert: input => { dialog = input } } })
      assert.match(dialog.message, /1 \/ 1 units complete/)
    }
    await hooks.event({ event: { type: 'session.deleted', properties: { info: { id: sessionID } } } })
    if (hooks.dispose) await hooks.dispose()
    else await hooks.event({ event: { type: 'server.instance.disposed', properties: { directory: ws.projectRoot } } })
  })
}
test('published patch boundaries select the real hooks and subpaths', () => {
  assert.equal(compatibility('2.5.1').pluginApi, 'v2')
  assert.equal(compatibility('2.5.1').peerPackage, '@opencode/plugin')
  assert.equal(compatibility('2.4.5').features.push, false)
  assert.equal(compatibility('2.4.6').features.push, true)
  assert.equal(compatibility('2.2.6').features.artifact, false)
  assert.equal(compatibility('2.2.7').features.artifact, true)
  assert.equal(compatibility('2.2.7').features.gui, true)
  assert.equal(compatibility('2.0.31').features.catalog, true)
  assert.equal(compatibility('2.0.31').features.model, false)
  assert.equal(compatibility('2.0.32').features.catalog, false)
  assert.equal(compatibility('2.0.32').features.model, true)
  assert.equal(compatibility('2.0.32').features.provider, true)
  assert.equal(compatibility('1.19.6').pluginApi, 'v1')
  assert.equal(compatibility('1.19.6').peerPackage, '@opencode-ai/plugin')
  assert.ok(!compatibility('1.17.0').features.v2)
  assert.equal(compatibility('1.17.10').features.v2, true)
  assert.throws(() => compatibility('1.15.13'))
  assert.throws(() => compatibility('1.1.1'))
})
test('pack checks all ten archives and boots unpacked slots 0 and 9', async t => {
  const args = [path.join(root, 'scripts/pack-line.mjs')]
  const check = execFileSync(process.execPath, [...args, '--all', '--check'], { encoding: 'utf8' })
  assert.equal(check.match(/Validated slot /g).length, 10)
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-lines-'))
  t.after(() => __ufWinSafeRm(out))
  execFileSync(process.execPath, [...args, '--slots', '0,9', '--out', out])
  const json = name => JSON.parse(fs.readFileSync(path.join(out, name)))
  const sums = json('SHA256SUMS.json'), receipts = json('OPENCODE-COMPATIBILITY.json')
  assert.deepEqual(receipts.map(row => row.slot), [0,9])
  for (const row of receipts) {
    const file = 'opencode-unitflow-' + row.packageVersion + '.tgz'
    assert.equal(sums[file], createHash('sha256').update(fs.readFileSync(path.join(out,file))).digest('hex'))
    const dir = path.join(out, String(row.slot))
    fs.mkdirSync(dir)
    execFileSync('tar', ['-xzf', path.join(out,file), '-C', dir])
    const pkg = path.join(dir, 'package'), manifest = JSON.parse(fs.readFileSync(path.join(pkg, 'package.json')))
    fs.symlinkSync(path.join(root,'node_modules'), path.join(pkg,'node_modules'), 'junction')
    const module = await import(pathToFileURL(path.join(pkg,manifest.main)))
    assert.equal(typeof module.default, row.era <= 1 ? 'object' : 'function')
    if (row.era === 0) {
      assert.equal(typeof module.default.setup, 'function')
      assert.equal(typeof module.default.server, 'function')
    }
    assert.equal(Boolean(manifest.exports['./tui']), row.era < 4)
    assert.equal(fs.existsSync(path.join(pkg,'tui.mjs')), row.era < 4)
    assert.ok(manifest.peerDependencies[row.peerPackage], `expected peerDependency ${row.peerPackage}`)
    const local = createTempWorkspace()
    try {
      const input = { directory: local.projectRoot, client: { global: { health: async () => ({ data: {version: lines[row.slot].verified} }) } } }
      const hooks = await (module.default.server ?? module.default)(input, { config: {storageRoot: local.storageRoot} })
      assert.ok(hooks.tool.dynamic_context_workflow)
      await hooks.event({ event: { type:'server.instance.disposed' } })
    } finally { local.cleanup() }
  }
})

test('the command answer is bound to its session and pending Core question', async t => {
  const ws = createTempWorkspace(), notices = []
  const input = { directory: ws.projectRoot, client: { tui: { showToast: async x => notices.push(x.body.message) } } }
  const hooks = await plugin(input, { version: '1.19.6', config: { storageRoot: ws.storageRoot } })
  t.after(async () => { await hooks.dispose(); ws.cleanup() })
  const ctx = { sessionID: 'human', abort: new AbortController().signal }
  const start = () => hooks.tool.dynamic_context_workflow.execute({ action: 'start' }, ctx).then(JSON.parse)
  const first = await start()
  assert.equal(first.result.phase, 'NEEDS_EXECUTION_CHOICE')
  const ticket = /answer ([a-f0-9]{12})/.exec(first.question)[1]
  await hooks['command.execute.before']({ sessionID: 'other', command: 'task-graph', arguments: 'answer ' + ticket + ' 2' }, { parts: [] })
  assert.equal((await start()).result.phase, 'NEEDS_EXECUTION_CHOICE')
  const out = { parts: [] }
  await hooks['command.execute.before']({ ...ctx, command: 'task-graph', arguments: 'answer ' + ticket + ' 2' }, out)
  assert.match(out.parts[0].text, /user answered/)
  const result = await start()
  assert.equal(result.afterPlanning, 'await_approval')
  assert.ok(notices.length)
})
