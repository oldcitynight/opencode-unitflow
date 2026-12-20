// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { ChildProcess, spawnSync } from 'node:child_process'
import { digest } from 'unitflow-core/graph'
import { probeConfinement } from '../platform/probe.mjs'
import { sandboxLaunch } from '../platform/sandbox.mjs'
import { createTempWorkspace } from './fixtures.mjs'
import { createOpencodeHost } from '../adapter/opencode-host.mjs'

test('evidence preserves identity for relative, absolute, wrapped and missing refs in both scopes', async t => {
  const ws = createTempWorkspace()
  const vault = path.join(ws.projectRoot, 'private')
  fs.mkdirSync(vault)
  const config = { ...ws, storageFormat: 'files', direct: { runtime: { privateReadRoots: [vault] } } }
  const host = createOpencodeHost(config)
  t.after(async () => { try { await host.storage.close() } finally { ws.cleanup() } })
  const evidence = host.storage.evidence
  for (const [scope, root] of [['workspace', ws.projectRoot], ['ledger', ws.directory]]) {
    const text = scope + ' content'
    const hash = createHash('sha256').update(text).digest('hex')
    fs.writeFileSync(path.join(root, 'a.txt'), text)
    for (const [name, exists] of [['a.txt', true], ['missing/sub/a.txt', false]]) {
      const absolute = path.join(root, name)
      for (const a of [name, absolute, { ref: name }]) {
        for (const b of [name, absolute, { ref: absolute }]) assert.equal(evidence.same(scope, a, b), true)
        const ref = { kind: 'artifact', ref: a.ref ?? a, sha256: hash }
        assert.equal(evidence.current(scope, ref).status, exists ? 'UNCHANGED' : 'MISSING')
        if (exists) {
          assert.equal(evidence.verify(scope, ref).refDigest, digest(ref))
          assert.equal(evidence.readText(scope, a), text)
        }
      }
    }
    const denied = ['../outside', path.join(ws.base, 'outside'), '', null, {}, '.', 'a.txt/child', 'bad\0name']
    if (scope === 'workspace') {
      for (const name of ['private/file', '.env']) {
        fs.writeFileSync(path.join(root, name), text)
        denied.push(name)
      }
    }
    if (process.platform !== 'win32') {
      fs.symlinkSync(ws.base, path.join(root, 'alias'))
      denied.push('alias/outside', 'alias/missing/deep')
    }
    for (const name of denied) {
      assert.equal(evidence.same(scope, name, name), false)
      assert.equal(evidence.same(scope, 'a.txt', name), false)
      assert.throws(() => evidence.readText(scope, name))
      const ref = { kind: 'artifact', ref: name, sha256: hash }
      assert.throws(() => evidence.verify(scope, ref))
      assert.throws(() => evidence.current(scope, ref))
    }
    assert.equal(evidence.same(scope, 'a.txt', 'b.txt'), false)
  }
  assert.equal(evidence.same('unknown', 'a.txt', 'a.txt'), false)
})

test('ledger evidence resolves a SQLite-backed blob without a physical leaf file', async t => {
  const ws = createTempWorkspace()
  const config = { ...ws, storageFormat: 'sqlite' }
  const host = createOpencodeHost(config)
  t.after(async () => { try { await host.storage.close() } finally { ws.cleanup() } })
  const key = 'records/note.txt'
  const ref = host.storage.blobs.writeBytes(key, Buffer.from('ledger note'))
  const relative = { ...ref, ref: key }
  assert.equal(fs.existsSync(ref.ref), false)
  const evidence = host.storage.evidence
  assert.equal(evidence.same('ledger', relative, ref), true)
  assert.equal(evidence.readText('ledger', relative), 'ledger note')
  assert.equal(evidence.verify('ledger', relative).refDigest, digest(relative))
})

test('confinement probe accepts delivered stdin and rejects an EOF-only launcher', async t => {
  const ws = createTempWorkspace()
  t.after(ws.cleanup)
  const policy = { platform: process.platform, workspace: ws.projectRoot, probeRoot: ws.directory,
    mode: 'danger-full-access', directories: [], excluded: [], protect: false }
  await probeConfinement(policy, (challenge, argv) => {
    assert.equal(challenge.requireStdin, true)
    return argv
  })
  await assert.rejects(probeConfinement(policy, (_challenge, argv) => [process.execPath, '-e',
    "process.exit(require('node:child_process').spawnSync(process.argv[1], process.argv.slice(2), {stdio:['ignore','inherit','inherit']}).status)", ...argv]),
    /stdin mismatch/)
})

function launchMxc(ws, sdk, mode, requireStdin, input) {
  const url = 'data:text/javascript,' + encodeURIComponent(sdk)
  const hook = "import {registerHooks} from 'node:module'; registerHooks({resolve(s,c,next){return s==='@microsoft/mxc-sdk/v1'?{url:" +
    JSON.stringify(url) + ",shortCircuit:true}:next(s,c)}})"
  const policy = { platform: 'win32', workspace: ws.projectRoot, directories: [], locations: [],
    readPaths: [process.execPath], excluded: [], mode, requireStdin }
  const [node, ...args] = sandboxLaunch('mxc-processcontainer', policy, ['tool'])
  return spawnSync(node, ['--import', 'data:text/javascript,' + encodeURIComponent(hook), ...args], { input, encoding: 'utf8' })
}

test('MXC streaming API forwards exact bytes and reports a missing child stdin', t => {
  const ws = createTempWorkspace()
  t.after(ws.cleanup)
  const sdk = `import { PassThrough } from 'node:stream'
    import { finished } from 'node:stream/promises'
    export const getPlatformSupport = () => ({ isSupported: true, availableMethods: ['processcontainer'] })
    export const spawn = async () => {
      const pipe = new PassThrough()
      return { standardInput: pipe, standardOutput: pipe,
        wait: async () => { await finished(pipe); return { exitCode: 11 } }, dispose() {} }
    }`
  const result = launchMxc(ws, sdk, 'workspace-write', true, 'UTF-8 世界\n')
  assert.equal(result.status, 11, result.stderr)
  assert.equal(result.stdout, 'UTF-8 世界\n')
  const unavailable = sdk.replace('standardInput: pipe', 'standardInput: null')
  for (const [required, input] of [[true, ''], [false, 'payload']]) {
    const rejected = launchMxc(ws, unavailable, 'workspace-write', required, input)
    assert.equal(rejected.status, 125)
    assert.match(rejected.stderr, /cannot forward stdin/)
  }
})

test('MXC captured API rejects stdin before run and scopes its read and scratch grants', t => {
  const ws = createTempWorkspace()
  t.after(ws.cleanup)
  // Exercise the actual launcher with an SDK exposing only the captured API.
  const sdk = `export const getPlatformSupport = () => ({ isSupported: true, availableMethods: ['processcontainer'] })
    export const run = async request => {
      const fs = await import('node:fs')
      fs.writeFileSync(request.environment.TMP + '/canary', 'ok')
      return { stdout: JSON.stringify(request), stderr: '', exitCode: 0 }
    }`
  const launch = (mode, requireStdin, input) => launchMxc(ws, sdk, mode, requireStdin, input)
  for (const [required, input] of [[true, ''], [false, 'payload']]) {
    const result = launch('workspace-write', required, input)
    assert.equal(result.status, 125)
    assert.match(result.stderr, /cannot forward stdin/)
    assert.equal(result.stdout, '')
  }
  for (const mode of ['read-only', 'workspace-write']) {
    const result = launch(mode, false, '')
    assert.equal(result.status, 0, result.stderr)
    const { filesystem, environment } = JSON.parse(result.stdout)
    assert.ok(filesystem.readonlyPaths.includes(process.execPath))
    const scratch = environment.TMP
    assert.ok(scratch !== ws.projectRoot && !fs.existsSync(scratch))
    assert.equal(environment.LOCALAPPDATA, scratch)
    assert.equal(environment.TEMP, scratch)
    assert.deepEqual(filesystem.readwritePaths, mode === 'read-only' ? [scratch] : [ws.projectRoot, scratch])
    assert.equal(filesystem.readonlyPaths.includes(ws.projectRoot), mode === 'read-only')
  }
  const danger = launch('danger-full-access', false, '')
  assert.equal(danger.status, 125)
  assert.match(danger.stderr, /cannot provide danger-full-access/)
})

test('atomic write preserves existing bytes on EOF, truncation and same-size corruption', async t => {
  const ws = createTempWorkspace()
  const host = createOpencodeHost({ ...ws, storageFormat: 'files' })
  const scope = await host.tools.createExecutionScope({ allowedTools: ['write'] })
  t.after(async () => { scope.dispose(); try { await host.storage.close() } finally { ws.cleanup() } })
  const target = path.join(ws.projectRoot, 'output.txt')
  const original = Buffer.from([0, 255, 5])
  fs.writeFileSync(target, original)
  const expected = 'hello 世界\n'
  const write = content => scope.executeTool({ name: 'write', args: { filePath: target, content } })
  // Replace only the bytes reaching the launched writer. Keep sandbox selection,
  // the normal tool argv, child exit status and result mapping intact.
  const originalSpawn = ChildProcess.prototype.spawn
  let delivered
  let intercepted = 0
  t.mock.method(ChildProcess.prototype, 'spawn', function (options) {
    const args = Array.isArray(options?.args) ? options.args : []
    const payloadFlag = args.indexOf('--payload-file')
    const payloadMatchesTarget = delivered !== undefined && payloadFlag !== -1 && typeof args[payloadFlag + 1] === 'string' && (() => {
      try {
        const staged = JSON.parse(fs.readFileSync(args[payloadFlag + 1], 'utf8'))
        return Array.isArray(staged?.argv) && staged.argv.includes(target)
      } catch {
        return false
      }
    })()
    const shouldIntercept = delivered !== undefined && (args.includes(target) || payloadMatchesTarget)
    const result = originalSpawn.call(this, options)
    if (shouldIntercept) {
      intercepted++
      const stdin = this.stdin
      const end = stdin.end.bind(stdin)
      stdin.end = () => end(delivered)
    }
    return result
  })
  for (delivered of ['', expected.slice(1), expected.replace('h', 'H')]) {
    intercepted = 0
    const result = await write(expected)
    assert.equal(intercepted, 1, 'writer subprocess stdin must be intercepted exactly once per corruption case')
    assert.equal(result.isError, true)
    assert.notEqual(result.value.exitCode, 0)
    assert.match(result.content, /WRITE_STDIN_MISMATCH/)
    assert.deepEqual(fs.readFileSync(target), original)
    assert.deepEqual(fs.readdirSync(ws.projectRoot), ['output.txt'])
  }
  delivered = undefined
  for (const content of [expected, '']) {
    assert.equal((await write(content)).isError, false)
    assert.equal(fs.readFileSync(target, 'utf8'), content)
  }
})
