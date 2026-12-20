// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { gzipSync } from 'node:zlib'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { UnitFlowEngine, UnitFlowOrchestrator, createControlToolSpecs, digest } from 'unitflow-core'
import { createOpencodeHost } from '../adapter/opencode-host.mjs'
import { createRuntime } from '../adapter/runtime.mjs'
import { drainRetainedStagedPayloads, runConfined } from '../adapter/tools-adapter.mjs'
import { resolveSandbox } from '../platform/sandbox.mjs'
import lines from '../compat/lines.json' with { type: 'json' }
import manifest from '../package.json' with { type: 'json' }
import {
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
  const ws = createTempWorkspace('opencode-astra-r6-')
  const cleanups = []
  t.after(async () => {
    try { for (const close of cleanups.reverse()) await close() }
    finally { ws.cleanup() }
  })
  return { ...ws, defer: close => cleanups.push(close) }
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
        title: 'R6 Host Audit Workflow',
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

function simulateSigkillMidCommit(out, slotFile, v2Bytes, receiptV2) {
  const packLineUrl = pathToFileURL(path.join(rootDir, 'scripts/pack-line.mjs')).href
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
      archives: [{ file: ${JSON.stringify(slotFile)}, bytes: Buffer.from(${JSON.stringify(v2Bytes.toString('base64'))}, 'base64') }],
      admitted: [${JSON.stringify(receiptV2)}],
    })
  `
  const child = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
    cwd: rootDir,
    encoding: 'utf8',
  })
  assert.ok(process.platform === 'win32' ? (child.signal === 'SIGKILL' || child.status === 1) : child.signal === 'SIGKILL', `expected child SIGKILL, got status=${child.status} stderr=${child.stderr}`)
}

// =============================================================================
// 1. [OC R6 P2 #14] Late clear cannot cancel a newer prompt with the same
//    fingerprint: already_pending returns active promptId, non-owner never emits
//    cleared, and fingerprint-only cleared never clears a promptId-tagged prompt
// =============================================================================
test('[OC R6 #14] session-adapter returns active promptId on already_pending and blocks fingerprint-only cleared from cancelling promptId-tagged prompts', async t => {
  const ws = workspace(t)
  const sid = 'r6-question-promptid-isolation'
  const host = createOpencodeHost(ws, { sessionId: sid })
  ws.defer(() => host.storage.close())

  const qA = { question: 'Approve plan?', options: [{ mode: 'approve', label: 'Approve' }, { mode: 'revise', label: 'Revise' }] }
  const fpA = 'aaaaaaaa1111'

  // 1. First prompt instance publishes with promptId P1
  assert.deepEqual(
    await host.session.publishPendingQuestion(sid, { fingerprint: fpA, contractDigest: 'd1', question: qA, instruction: 'pick #1', sinceSeq: 0, promptId: 'p1' }),
    { status: 'published' },
  )

  // 2. Overlapping publication sees already_pending AND returns the active promptId ('p1')
  assert.deepEqual(
    await host.session.publishPendingQuestion(sid, { fingerprint: fpA, contractDigest: 'd1', question: qA, instruction: 'pick #2', sinceSeq: 0, promptId: 'p2' }),
    { status: 'already_pending', promptId: 'p1' },
  )

  // 3. First prompt clears itself with exact promptId 'p1'
  host.session.appendRecord(sid, 'question', { status: 'cleared', fingerprint: fpA, promptId: 'p1' })
  assert.equal(await host.session.answerQuestion(sid, { fingerprint: fpA, optionIndex: 1 }), false)

  // 4. New prompt instance with SAME fingerprint publishes with promptId 'p3'
  const seqAfterClear = host.session.listRecords(sid, 'question').at(-1).seq
  assert.deepEqual(
    await host.session.publishPendingQuestion(sid, { fingerprint: fpA, contractDigest: 'd1', question: qA, instruction: 'pick #3', sinceSeq: seqAfterClear, promptId: 'p3' }),
    { status: 'published' },
  )

  // 5. Fingerprint-only cleared row (NO promptId) MUST NEVER clear promptId-tagged 'p3'!
  host.session.appendRecord(sid, 'question', { status: 'cleared', fingerprint: fpA })
  // Overlapping publisher after ignored fingerprint-only clear still sees already_pending with 'p3'
  const seqOfP3 = host.session.listRecords(sid, 'question').find(r => r.data.promptId === 'p3').seq
  assert.deepEqual(
    await host.session.publishPendingQuestion(sid, { fingerprint: fpA, contractDigest: 'd1', question: qA, instruction: 'pick #4', sinceSeq: seqOfP3, promptId: 'p4' }),
    { status: 'already_pending', promptId: 'p3' },
  )
  assert.equal(await host.session.answerQuestion(sid, { fingerprint: fpA, optionIndex: 1 }), true, 'fingerprint-only cleared must NOT cancel newer promptId-tagged pending prompt')

  // 6. Fingerprint-only cleared AFTER answer MUST NOT wipe promptId-tagged unconsumed answer either
  host.session.appendRecord(sid, 'question', { status: 'cleared', fingerprint: fpA })
  const consumed = await host.session.consumeQuestionAnswer(sid, { fingerprint: fpA, contractDigest: 'd1' })
  assert.equal(consumed.status, 'consumed')
  assert.equal(consumed.answer, 'approve')

  // 7. Session-wide clear (no fingerprint, e.g. session removed) STILL clears promptId-tagged pending prompt
  assert.deepEqual(
    await host.session.publishPendingQuestion(sid, { fingerprint: fpA, contractDigest: 'd1', question: qA, instruction: 'pick #5', sinceSeq: consumed.lastSeq, promptId: 'p5' }),
    { status: 'published' },
  )
  host.session.appendRecord(sid, 'question', { status: 'cleared' })
  assert.equal(await host.session.answerQuestion(sid, { fingerprint: fpA, optionIndex: 1 }), false, 'session-wide clear without fingerprint must clear active prompt')

  // 8. Exact matching promptId clear clears its own prompt; mismatched promptId does not clear untagged prompt
  const seqAfterSessionClear = host.session.listRecords(sid, 'question').at(-1).seq
  assert.deepEqual(
    await host.session.publishPendingQuestion(sid, { fingerprint: fpA, contractDigest: 'd1', question: qA, instruction: 'pick #6', sinceSeq: seqAfterSessionClear }),
    { status: 'published' },
  )
  host.session.appendRecord(sid, 'question', { status: 'cleared', fingerprint: fpA, promptId: 'p1' })
  assert.equal(await host.session.answerQuestion(sid, { fingerprint: fpA, optionIndex: 2 }), true, 'tagged cleared for p1 must not clear untagged pending prompt')
})

test('[OC R6 #14] runtime overlapping same-fingerprint askUser receiving already_pending never emits cleared or cancels newer prompt', async t => {
  const ws = workspace(t)
  const sid = 'r6-runtime-already-pending-repro'
  const seeded = await seedCommittedPlanAwaitingApproval(ws, sid)
  await seeded.engine.close()

  const call1Entered = Promise.withResolvers()
  const call1Release = Promise.withResolvers()
  const call2Entered = Promise.withResolvers()
  const call2Release = Promise.withResolvers()
  let questionCalls = 0
  let capturedFp = null

  const bridge = async (kind, data) => {
    if (kind !== 'question') return null
    questionCalls++
    capturedFp = data.fingerprint
    if (questionCalls === 1) {
      call1Entered.resolve(data.fingerprint)
      await call1Release.promise
      // Non-null reply that does NOT approve the plan so plan stays WAITING_PLAN_APPROVAL
      return { selected: ['reject'] }
    }
    if (questionCalls === 2) {
      // Overlapping call that saw already_pending
      call2Entered.resolve(data.fingerprint)
      await call2Release.promise
      return { selected: ['reject'] }
    }
    // Call 3: new prompt instance (P3, SAME fingerprint) leaves toast pending for /task-graph answer
    return {
      __unitflowPendingQuestion: true,
      fingerprint: data.fingerprint,
      instruction: data.instruction,
    }
  }

  const runtime = createRuntime({ directory: ws.projectRoot }, { config: { storageRoot: ws.storageRoot, supervision: false } }, bridge)
  ws.defer(() => runtime({ op: 'dispose' }))

  const sameState = {
    agent: 'plan',
    history: [{ id: 'u1', role: 'user', kind: 'user', content: [{ type: 'text', text: 'identical task spec' }] }],
  }

  // Call 1 publishes P1
  const run1 = runtime({ op: 'execute', sid, state: sameState, name: 'dynamic_context_workflow', args: { action: 'approve' }, invocation: 'inv-1' })
  const fp1 = await call1Entered.promise

  // Call 2 overlaps with IDENTICAL fingerprint -> gets already_pending
  const run2 = runtime({ op: 'execute', sid, state: sameState, name: 'dynamic_context_workflow', args: { action: 'approve' }, invocation: 'inv-2' })
  const fp2 = await call2Entered.promise
  assert.equal(fp2, fp1, 'overlapping call must share the exact same fingerprint')

  // Call 1 finishes -> clears its own promptId P1
  call1Release.resolve()
  await run1

  // Call 3 starts with the SAME fingerprint -> publishes fresh promptId P3!
  const res3 = await runtime({ op: 'execute', sid, state: sameState, name: 'dynamic_context_workflow', args: { action: 'approve' }, invocation: 'inv-3' })
  assert.equal(res3.phase, 'WAITING_PLAN_APPROVAL')
  assert.equal(capturedFp, fp1)

  // Now overlapping Call 2 finishes late! It MUST NOT emit a cleared record and MUST NOT cancel P3!
  call2Release.resolve()
  await run2

  // Inspect SQLite question log: zero fingerprint-only cleared rows, and exactly one cleared row (from P1 only)
  const projectKey = digest([fs.realpathSync(ws.projectRoot), null])
  const directory = path.join(ws.storageRoot, projectKey, digest(sid))
  const inspector = createOpencodeHost({ projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory }, { sessionId: sid })
  ws.defer(() => inspector.storage.close())
  const rows = inspector.session.listRecords(sid, 'question').map(r => r.data)
  const clearedRows = rows.filter(r => r.status === 'cleared')
  assert.equal(clearedRows.length, 1, 'overlapping already_pending caller must never emit a cleared row')
  assert.ok(typeof clearedRows[0].promptId === 'string' && clearedRows[0].promptId.length > 0)
  const pendingRows = rows.filter(r => r.status === 'pending')
  assert.equal(pendingRows.length, 2)
  assert.notEqual(pendingRows[1].promptId, clearedRows[0].promptId)

  // Answering the newer prompt instance P3 MUST succeed!
  const answered = await runtime({ op: 'answer', sid, state: sameState, args: `answer ${fp1} 1` })
  assert.equal(answered, true, 'newer prompt P3 with same fingerprint must stay answerable after overlapping call finishes')

  const approved = await runtime({ op: 'execute', sid, state: sameState, name: 'dynamic_context_workflow', args: { action: 'approve' }, invocation: 'inv-4' })
  assert.equal(approved.phase, 'WAITING_NATIVE_PLAN')
})

// =============================================================================
// 2. [OC R6 P2 #15] runConfined() records staged payload ownership ONLY via
//    explicit onStaged callback (NEVER scanning argv or post-hoc snapshotting)
//    and retains EBUSY/retry staged files until cleanup succeeds
// =============================================================================
test('[OC R6 #15] runConfined never claims or deletes unowned --payload-file argv references and retains EBUSY staged files for retry', async t => {
  const ws = workspace(t)
  const stateDir = path.join(ws.storageRoot, 'r6-mxc-state')
  const cacheDir = path.join(stateDir, '.unitflow-launcher-cache')
  fs.mkdirSync(cacheDir, { recursive: true })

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

  // Case A: Pre-existing outer-payload-*.json file referenced via --payload-file in wrapped argv
  // WITHOUT backend invoking onStaged -> MUST NEVER be deleted (on both success and ENOENT)!
  const decoyFile = path.join(cacheDir, `outer-payload-${randomUUID()}.json`)
  const decoyBytes = Buffer.from(JSON.stringify({ __unitflowStagedPayload: 'v1', version: 1, decoy: true }), 'utf8')
  fs.writeFileSync(decoyFile, decoyBytes, { mode: 0o600 })

  {
    let receivedWrapOpts = null
    const nonStagingBackend = {
      tier: 'host',
      wrap(argv, _active, wrapOpts) {
        receivedWrapOpts = wrapOpts
        // Does NOT call onStaged — returns vector pointing at pre-existing decoyFile
        return [process.execPath, '-e', 'process.exit(0)', '--', '--payload-file', decoyFile]
      },
    }
    const res = await runConfined(nonStagingBackend, ['ignored'], undefined, winPolicy, new AbortController().signal, 5000)
    assert.equal(res.isError, false)
    assert.equal(typeof receivedWrapOpts?.onStaged, 'function', 'runConfined must pass explicit onStaged callback into backend.wrap')
    assert.equal(fs.existsSync(decoyFile), true, 'runConfined must NEVER delete a --payload-file it did not stage')
    assert.deepEqual(fs.readFileSync(decoyFile), decoyBytes)
  }

  // Case B: Spawn fails with ENOENT on non-staging backend referencing decoyFile -> STILL preserved!
  {
    const nonStagingEnoentBackend = {
      tier: 'host',
      wrap() {
        return ['/nonexistent-unitflow-r6-binary', '--payload-file', decoyFile]
      },
    }
    await assert.rejects(
      runConfined(nonStagingEnoentBackend, ['ignored'], undefined, winPolicy, new AbortController().signal, 5000),
      err => err?.code === 'ENOENT',
    )
    assert.equal(fs.existsSync(decoyFile), true, 'spawn ENOENT must NEVER delete unowned --payload-file')
    assert.deepEqual(fs.readFileSync(decoyFile), decoyBytes)
  }

  // Case C: Backend invokes onStaged(decoyFile, null) (missing creation-time snapshot) -> NO post-hoc snapshot, NEVER deleted!
  {
    const nullSnapBackend = {
      tier: 'mxc-processcontainer',
      wrap(_argv, _active, opts) {
        opts?.onStaged?.(decoyFile, null)
        return ['/nonexistent-unitflow-r6-binary', '--payload-file', decoyFile]
      },
    }
    await assert.rejects(
      runConfined(nullSnapBackend, ['ignored'], undefined, winPolicy, new AbortController().signal, 5000),
      err => err?.code === 'ENOENT',
    )
    assert.equal(fs.existsSync(decoyFile), true, 'null snapshot passed to onStaged must never trigger post-hoc snapshot or unlink')
  }

  // Case D: Real resolveSandbox backend explicitly notifies onStaged(file, snapshot) via backend.wrap(..., { onStaged })
  // AND transient EBUSY during runConfined cleanup retains the staged file for subsequent retry instead of forgetting it!
  {
    const mxcBackend = await resolveSandbox(winPolicy, { probe: async () => ({}) })
    const directEvents = []
    const directVec = mxcBackend.wrap(['C:\\Windows\\System32\\cmd.exe', '/c', 'echo direct'], winPolicy, {
      onStaged(file, snapshot) { directEvents.push({ file, snapshot }) },
    })
    assert.equal(directEvents.length, 1)
    assert.equal(directEvents[0].file, directVec[3])
    assert.equal(typeof directEvents[0].snapshot?.sha256, 'string')
    mxcBackend.close()
    assert.equal(fs.existsSync(directVec[3]), false, 'backend.close() must clean up directly wrapped staged file')

    // Now test EBUSY retention inside runConfined!
    const mxcBackend2 = await resolveSandbox(winPolicy, { probe: async () => ({}) })
    let stagedFile = null
    let ebusyInjected = false
    const realUnlinkSync = fs.unlinkSync
    const mockUnlink = t.mock.method(fs, 'unlinkSync', p => {
      if (stagedFile && p === stagedFile && !ebusyInjected) {
        ebusyInjected = true
        throw Object.assign(new Error('resource busy or locked'), { code: 'EBUSY', syscall: 'unlink' })
      }
      return realUnlinkSync(p)
    })

    const ebusyBackend = {
      tier: mxcBackend2.tier,
      wrap(argv, active, wrapOpts) {
        const vector = mxcBackend2.wrap(argv, active, wrapOpts)
        stagedFile = vector[3]
        return ['/nonexistent-unitflow-r6-ebusy', ...vector.slice(1)]
      },
      // Intentionally omit close() here to verify runConfined's own retry retention handles recovery!
    }

    try {
      await assert.rejects(
        runConfined(ebusyBackend, ['C:\\Windows\\System32\\cmd.exe', '/c', 'echo ebusy'], undefined, winPolicy, new AbortController().signal, 5000),
        err => err?.code === 'ENOENT',
      )
      assert.equal(ebusyInjected, true)
      assert.equal(fs.existsSync(stagedFile), true, 'EBUSY prevented unlink during initial finally')

      // Once EBUSY clears, retained staged entry MUST be retried and removed (NOT forgotten!)
      mockUnlink.mock.restore()
      assert.equal(drainRetainedStagedPayloads(), 0)
      assert.equal(fs.existsSync(stagedFile), false, 'retained EBUSY staged file must be removed on retry')
    } finally {
      mockUnlink.mock.restore()
      mxcBackend2.close()
      if (stagedFile) fs.rmSync(stagedFile, { force: true })
    }

    // Subcase E: Retained EBUSY staged file is ALSO retried automatically on a subsequent runConfined() call!
    const mxcBackend3 = await resolveSandbox(winPolicy, { probe: async () => ({}) })
    let stagedFile2 = null
    let ebusyInjected2 = false
    const mockUnlink2 = t.mock.method(fs, 'unlinkSync', p => {
      if (stagedFile2 && p === stagedFile2 && !ebusyInjected2) {
        ebusyInjected2 = true
        throw Object.assign(new Error('resource busy or locked 2'), { code: 'EBUSY', syscall: 'unlink' })
      }
      return realUnlinkSync(p)
    })
    const ebusyBackend2 = {
      tier: mxcBackend3.tier,
      wrap(argv, active, wrapOpts) {
        const vector = mxcBackend3.wrap(argv, active, wrapOpts)
        stagedFile2 = vector[3]
        return ['/nonexistent-unitflow-r6-ebusy-2', ...vector.slice(1)]
      },
    }
    try {
      await assert.rejects(
        runConfined(ebusyBackend2, ['C:\\Windows\\System32\\cmd.exe', '/c', 'echo ebusy2'], undefined, winPolicy, new AbortController().signal, 5000),
        err => err?.code === 'ENOENT',
      )
      assert.equal(ebusyInjected2, true)
      assert.equal(fs.existsSync(stagedFile2), true)

      mockUnlink2.mock.restore()
      const noopBackend = { tier: 'host', wrap: () => [process.execPath, '-e', 'process.exit(0)'] }
      const nextRes = await runConfined(noopBackend, ['ignored'], undefined, winPolicy, new AbortController().signal, 5000)
      assert.equal(nextRes.isError, false)
      assert.equal(fs.existsSync(stagedFile2), false, 'subsequent runConfined must drain retained EBUSY staged file')
    } finally {
      mockUnlink2.mock.restore()
      mxcBackend3.close()
      if (stagedFile2) fs.rmSync(stagedFile2, { force: true })
    }
  }

  // Decoy file must STILL be untouched at the very end!
  assert.equal(fs.existsSync(decoyFile), true)
  assert.deepEqual(fs.readFileSync(decoyFile), decoyBytes)
})

// =============================================================================
// 3. [OC R6 P2 #18 / DSH R8 #17] readPublishedPack(outDir, { verify = true })
//    fails closed on missing/invalid manifests or 0 verified archives
// =============================================================================
test('[OC R6 #18 / DSH R8 #17] readPublishedPack fails closed on missing manifests, invalid schemas, and zero verified archives', t => {
  const slot0File = slotArchiveName(0)
  const slot0Bytes = makeSlotTgz(0, { marker: 'VALID-SLOT-0-ARCHIVE' })

  // Case A: Completely empty directory -> PACK_MANIFEST_MISSING (never clean/verified!)
  {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r6-empty-'))
    t.after(() => __ufWinSafeRm(out))
    assert.throws(() => readPublishedPack(out), err => err?.code === 'PACK_MANIFEST_MISSING')
    // Explicit verify: false opts out of completeness requirement
    const unverified = readPublishedPack(out, { verify: false })
    assert.equal(unverified.verified, false)
    assert.deepEqual(unverified.compatibility, [])
    assert.deepEqual(unverified.sums, {})
  }

  // Case B: Missing SHA256SUMS.json -> PACK_MANIFEST_MISSING
  {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r6-nosums-'))
    t.after(() => __ufWinSafeRm(out))
    publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: slot0Bytes }], admitted: [sampleReceipt(0)] })
    fs.unlinkSync(path.join(out, 'SHA256SUMS.json'))
    assert.throws(() => readPublishedPack(out), err => err?.code === 'PACK_MANIFEST_MISSING')
  }

  // Case C: Missing OPENCODE-COMPATIBILITY.json -> PACK_MANIFEST_MISSING
  {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r6-nocompat-'))
    t.after(() => __ufWinSafeRm(out))
    publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: slot0Bytes }], admitted: [sampleReceipt(0)] })
    fs.unlinkSync(path.join(out, 'OPENCODE-COMPATIBILITY.json'))
    assert.throws(() => readPublishedPack(out), err => err?.code === 'PACK_MANIFEST_MISSING')
  }

  // Case D: Both manifests exist but contain 0 archives ([] and {}) -> PACK_INTEGRITY_MISMATCH
  {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r6-zero-'))
    t.after(() => __ufWinSafeRm(out))
    fs.writeFileSync(path.join(out, 'OPENCODE-COMPATIBILITY.json'), '[]\n')
    fs.writeFileSync(path.join(out, 'SHA256SUMS.json'), '{}\n')
    assert.throws(() => readPublishedPack(out), err => err?.code === 'PACK_INTEGRITY_MISMATCH')
  }

  // Case E: OPENCODE-COMPATIBILITY.json is [] while SHA256SUMS.json has an archive -> PACK_INTEGRITY_MISMATCH
  {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r6-emptycompat-'))
    t.after(() => __ufWinSafeRm(out))
    publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: slot0Bytes }], admitted: [sampleReceipt(0)] })
    fs.writeFileSync(path.join(out, 'OPENCODE-COMPATIBILITY.json'), '[]\n')
    assert.throws(() => readPublishedPack(out), err => err?.code === 'PACK_INTEGRITY_MISMATCH')
  }

  // Case F: Invalid JSON / null / wrong type manifests -> PACK_INTEGRITY_MISMATCH
  for (const [compatRaw, sumsRaw] of [
    ['null\n', '{}\n'],
    ['[]\n', 'null\n'],
    ['{broken\n', '{}\n'],
    ['[]\n', '{broken\n'],
    ['{}\n', '{}\n'],
    ['[]\n', '[]\n'],
  ]) {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r6-badmanifest-'))
    t.after(() => __ufWinSafeRm(out))
    fs.writeFileSync(path.join(out, 'OPENCODE-COMPATIBILITY.json'), compatRaw)
    fs.writeFileSync(path.join(out, 'SHA256SUMS.json'), sumsRaw)
    assert.throws(() => readPublishedPack(out), err => err?.code === 'PACK_INTEGRITY_MISMATCH')
  }

  // Case G: Valid complete publication returns verified: true
  {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r6-valid-'))
    t.after(() => __ufWinSafeRm(out))
    publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: slot0Bytes }], admitted: [sampleReceipt(0)] })
    const snap = readPublishedPack(out)
    assert.equal(snap.verified, true)
    assert.equal(snap.sums[slot0File], sha256(slot0Bytes))
  }
})

// =============================================================================
// 4. [OC R6 P2 #19] Publishing an incoming target must never invalidate a
//    retained slot's checksum via symlinks
// =============================================================================
test('[OC R6 #19] symlinked retained slot fails closed instead of publishing stale checksum when incoming slot is updated', t => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r6-symlink-retained-'))
  t.after(() => __ufWinSafeRm(base))
  const out = path.join(base, 'dist')
  fs.mkdirSync(out)

  const slot0File = slotArchiveName(0)
  const slot4File = slotArchiveName(4)
  const slot0Path = path.join(out, slot0File)
  const slot4Path = path.join(out, slot4File)
  const v1Slot0Bytes = makeSlotTgz(0, { marker: 'SLOT-0-V1-BYTES' })
  const v1Slot4Bytes = makeSlotTgz(4, { marker: 'SLOT-4-V1-BYTES' })
  const receipt4V2 = { ...sampleReceipt(4), verified: '2.1.4-v2' }
  const v2Slot4Bytes = makeSlotTgz(4, { marker: 'SLOT-4-V2-UPDATED-BYTES', receipt: receipt4V2 })

  // Seed slots 0 and 4
  publishPackArtifacts(out, {
    archives: [
      { file: slot0File, bytes: v1Slot0Bytes },
      { file: slot4File, bytes: v1Slot4Bytes },
    ],
    admitted: [sampleReceipt(0), sampleReceipt(4)],
  })

  // Subcase A: Retained slot 0 is a symlink aliasing incoming target slot 4!
  fs.unlinkSync(slot0Path)
  fs.symlinkSync(slot4File, slot0Path)
  const compatBefore = fs.readFileSync(path.join(out, 'OPENCODE-COMPATIBILITY.json'), 'utf8')
  const sumsBefore = fs.readFileSync(path.join(out, 'SHA256SUMS.json'), 'utf8')

  assert.throws(
    () => publishPackArtifacts(out, {
      archives: [{ file: slot4File, bytes: v2Slot4Bytes }],
      admitted: [receipt4V2],
    }),
    err => err?.code === 'PACK_SYMLINK_ARCHIVE_UNSUPPORTED',
  )
  // Out directory must remain completely unmutated and clean of stage/backup dirs
  assert.deepEqual(fs.readFileSync(slot4Path), v1Slot4Bytes)
  assert.equal(fs.readFileSync(path.join(out, 'OPENCODE-COMPATIBILITY.json'), 'utf8'), compatBefore)
  assert.equal(fs.readFileSync(path.join(out, 'SHA256SUMS.json'), 'utf8'), sumsBefore)
  assert.deepEqual(fs.readdirSync(out).filter(n => n.startsWith('.pack-stage-') || n.startsWith('.pack-backup-') || n === '.pack-tx.json'), [])

  // Subcase B: Retained slot 0 is a symlink to an external file -> also rejected fail-closed
  const externalFile = path.join(base, 'external-slot0.tgz')
  fs.writeFileSync(externalFile, v1Slot0Bytes)
  fs.unlinkSync(slot0Path)
  fs.symlinkSync(externalFile, slot0Path)
  assert.throws(
    () => publishPackArtifacts(out, {
      archives: [{ file: slot4File, bytes: v2Slot4Bytes }],
      admitted: [receipt4V2],
    }),
    err => err?.code === 'PACK_SYMLINK_ARCHIVE_UNSUPPORTED',
  )
  assert.deepEqual(fs.readFileSync(slot4Path), v1Slot4Bytes)

  // Subcase C: Retained slot 0 is a dangling symlink -> also rejected fail-closed
  fs.unlinkSync(slot0Path)
  fs.symlinkSync(path.join(base, 'does-not-exist.tgz'), slot0Path)
  assert.throws(
    () => publishPackArtifacts(out, {
      archives: [{ file: slot4File, bytes: v2Slot4Bytes }],
      admitted: [receipt4V2],
    }),
    err => err?.code === 'PACK_SYMLINK_ARCHIVE_UNSUPPORTED',
  )
})

// =============================================================================
// 5. [OC R6 P2 #20] Malformed WAL (.pack-tx.json) NEVER treated as absent and
//    NEVER deletes backups or staging directories
// =============================================================================
test('[OC R6 #20] malformed WAL payloads (null, false, 0, "", [], corrupt JSON, bad schema, symlink) throw PACK_WAL_CORRUPT without deleting backups or stage dirs', t => {
  const slot0File = slotArchiveName(0)
  const slot0Bytes = makeSlotTgz(0, { marker: 'PACK-WAL-CORRUPT-SLOT-0' })
  const newSlot0Bytes = makeSlotTgz(0, { marker: 'NEW-SLOT-0' })
  const malformedPayloads = [
    'null',
    'false',
    '0',
    '""',
    '[]',
    '{not-valid-json',
    '',
    JSON.stringify({ version: 2, txId: 'abc', phase: 'COMMITTING', stageDir: '.pack-stage-1', backupDir: '.pack-backup-1', entries: [] }),
  ]

  for (const payload of malformedPayloads) {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r6-corrupt-wal-'))
    t.after(() => __ufWinSafeRm(out))
    publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: slot0Bytes }], admitted: [sampleReceipt(0)] })

    const backupDir = path.join(out, '.pack-backup-preserve')
    const stageDir = path.join(out, '.pack-stage-preserve')
    fs.mkdirSync(backupDir)
    fs.mkdirSync(stageDir)
    fs.writeFileSync(path.join(backupDir, 'keep.txt'), 'backup-keep')
    fs.writeFileSync(path.join(stageDir, 'keep.txt'), 'stage-keep')
    const txPath = path.join(out, '.pack-tx.json')
    fs.writeFileSync(txPath, payload)

    assert.throws(() => recoverPackPublication(out), err => err?.code === 'PACK_WAL_CORRUPT', `recoverPackPublication must fail closed on WAL=${payload}`)
    assert.throws(() => readPublishedPack(out), err => err?.code === 'PACK_WAL_CORRUPT', `readPublishedPack must fail closed on WAL=${payload}`)
    assert.throws(
      () => publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: newSlot0Bytes }], admitted: [sampleReceipt(0)] }),
      err => err?.code === 'PACK_WAL_CORRUPT',
      `publishPackArtifacts must fail closed on WAL=${payload}`,
    )

    // WAL, backupDir, stageDir, and published archive MUST ALL remain untouched!
    assert.equal(fs.existsSync(txPath), true)
    assert.equal(fs.readFileSync(path.join(backupDir, 'keep.txt'), 'utf8'), 'backup-keep')
    assert.equal(fs.readFileSync(path.join(stageDir, 'keep.txt'), 'utf8'), 'stage-keep')
    assert.deepEqual(fs.readFileSync(path.join(out, slot0File)), slot0Bytes)
  }

  // Symlinked .pack-tx.json must also throw PACK_WAL_CORRUPT without touching backups
  {
    const base = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r6-symlink-wal-'))
    t.after(() => __ufWinSafeRm(base))
    const out = path.join(base, 'dist')
    fs.mkdirSync(out)
    publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: slot0Bytes }], admitted: [sampleReceipt(0)] })
    const backupDir = path.join(out, '.pack-backup-symlinkwal')
    fs.mkdirSync(backupDir)
    fs.writeFileSync(path.join(backupDir, 'keep.txt'), 'keep')
    const externalWal = path.join(base, 'ext-wal.json')
    fs.writeFileSync(externalWal, 'null')
    fs.symlinkSync(externalWal, path.join(out, '.pack-tx.json'))

    assert.throws(() => recoverPackPublication(out), err => err?.code === 'PACK_WAL_CORRUPT')
    assert.equal(fs.lstatSync(path.join(out, '.pack-tx.json')).isSymbolicLink(), true)
    assert.equal(fs.readFileSync(path.join(backupDir, 'keep.txt'), 'utf8'), 'keep')
  }
})

// =============================================================================
// 6. [DSH R8 #5] WAL rollback verifies EVERY backup file's regular-file status,
//    byte length, SHA-256, and SHA-512 BEFORE overwriting targets or deleting WAL
// =============================================================================
test('[DSH R8 #5] WAL rollback rejects missing, symlinked, truncated, sha256-mismatched, or sha512-mismatched backup with PACK_WAL_CORRUPT without mutating targets or deleting WAL', t => {
  const slot0File = slotArchiveName(0)
  const receiptV2 = { ...sampleReceipt(0), verified: '2.5.1-v2' }
  const v1Bytes = makeSlotTgz(0, { marker: 'V1-BACKUP-INTEGRITY-CONTENT' })
  const v2Bytes = makeSlotTgz(0, { marker: 'V2-PUBLISHED-MIDCRASH-CONTENT', receipt: receiptV2 })

  const tamperCases = [
    {
      name: 'missing backup file',
      tamper(out, tx) { fs.unlinkSync(path.join(out, tx.backupDir, slot0File)) },
    },
    {
      name: 'truncated backup file (wrong size)',
      tamper(out, tx) { fs.writeFileSync(path.join(out, tx.backupDir, slot0File), v1Bytes.subarray(0, 5)) },
    },
    {
      name: 'same-size flipped byte backup file (wrong sha256)',
      tamper(out, tx) {
        const corrupted = Buffer.from(v1Bytes)
        corrupted[0] = corrupted[0] ^ 0xff
        fs.writeFileSync(path.join(out, tx.backupDir, slot0File), corrupted)
      },
    },
    {
      name: 'symlinked backup file (even pointing to valid v1 bytes)',
      tamper(out, tx, base) {
        const externalValid = path.join(base, 'valid-v1-copy.tgz')
        fs.writeFileSync(externalValid, v1Bytes)
        const bp = path.join(out, tx.backupDir, slot0File)
        fs.unlinkSync(bp)
        fs.symlinkSync(externalValid, bp)
      },
    },
    {
      name: 'WAL sha512 mismatch while size and sha256 match',
      tamper(out, tx) {
        const txPath = path.join(out, '.pack-tx.json')
        const mutated = structuredClone(tx)
        const slotEntry = mutated.entries.find(e => e.name === slot0File)
        slotEntry.preImage.sha512 = '0'.repeat(128)
        fs.writeFileSync(txPath, JSON.stringify(mutated, null, 2) + '\n')
      },
    },
  ]

  for (const tc of tamperCases) {
    const base = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r6-dshr8-5-'))
    t.after(() => __ufWinSafeRm(base))
    const out = path.join(base, 'dist')
    fs.mkdirSync(out)

    publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: v1Bytes }], admitted: [sampleReceipt(0)] })
    simulateSigkillMidCommit(out, slot0File, v2Bytes, { ...sampleReceipt(0), verified: '2.5.1-v2' })

    // Force rollback path by transitioning WAL to ABORTING
    const txPath = path.join(out, '.pack-tx.json')
    const tx = JSON.parse(fs.readFileSync(txPath, 'utf8'))
    tx.phase = 'ABORTING'
    fs.writeFileSync(txPath, JSON.stringify(tx, null, 2) + '\n')

    // Snapshot target state BEFORE attempted rollback
    const slot0Before = fs.readFileSync(path.join(out, slot0File))
    const compatBefore = fs.readFileSync(path.join(out, 'OPENCODE-COMPATIBILITY.json'))
    const sumsBefore = fs.readFileSync(path.join(out, 'SHA256SUMS.json'))
    assert.deepEqual(slot0Before, v2Bytes)

    tc.tamper(out, tx, base)

    assert.throws(
      () => recoverPackPublication(out),
      err => err?.code === 'PACK_WAL_CORRUPT',
      `expected PACK_WAL_CORRUPT for ${tc.name}`,
    )

    // Published targets MUST NOT be overwritten and .pack-tx.json MUST NOT be deleted!
    assert.deepEqual(fs.readFileSync(path.join(out, slot0File)), slot0Before, `${tc.name}: slot0 must not be overwritten`)
    assert.deepEqual(fs.readFileSync(path.join(out, 'OPENCODE-COMPATIBILITY.json')), compatBefore, `${tc.name}: compat must not be overwritten`)
    assert.deepEqual(fs.readFileSync(path.join(out, 'SHA256SUMS.json')), sumsBefore, `${tc.name}: sums must not be overwritten`)
    assert.equal(fs.existsSync(txPath), true, `${tc.name}: .pack-tx.json must NOT be deleted`)
  }
})

// =============================================================================
// 7. [Pi R5 #1] Separate commit point from post-commit cleanup: final syncDir
//    EIO after commitFinalized NEVER rolls back or enters ABORTING, and
//    COMMITTED WAL performs idempotent cleanup only
// =============================================================================
test('[Pi R5 #1] final post-commit syncDir EIO never rolls back committed publication and COMMITTED WAL recovers via cleanup only', { skip: process.platform === 'win32' ? 'POSIX directory fsync (syncDirectory) is a documented no-op on Win32 (MoveFileExW WRITE_THROUGH)' : false }, t => {
  const slot0File = slotArchiveName(0)
  const v1Bytes = makeSlotTgz(0, { marker: 'V1-COMMIT-POINT-BYTES' })
  const receiptV2Committed = { ...sampleReceipt(0), verified: '2.5.1-v2-committed' }
  const v2BytesCommitted = makeSlotTgz(0, { marker: 'V2-COMMIT-POINT-BYTES-NEW', receipt: receiptV2Committed })
  const receiptV2Final = { ...sampleReceipt(0), verified: '2.5.1-v2-final' }
  const v2BytesFinal = makeSlotTgz(0, { marker: 'V2-COMMIT-POINT-BYTES-FINAL', receipt: receiptV2Final })

  // Subcase A: EIO on final fsyncSync(dirFd) AFTER commitFinalized = true (during COMMITTED cleanup)
  {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r6-commitpoint-'))
    t.after(() => __ufWinSafeRm(out))
    publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: v1Bytes }], admitted: [sampleReceipt(0)] })

    const realFsyncSync = fs.fsyncSync
    const sumsPath = path.join(out, 'SHA256SUMS.json')
    const realRenameSync = fs.renameSync
    let sumsRenamed = false
    let postCommitDirFsyncCount = 0
    let injectedPostCommitEio = false

    const mockRename = t.mock.method(fs, 'renameSync', (from, to) => {
      const res = realRenameSync(from, to)
      if (to === sumsPath) sumsRenamed = true
      return res
    })
    const mockFsync = t.mock.method(fs, 'fsyncSync', fd => {
      // After sumsRenamed:
      // 1st dir fsync = commit point syncDirectory(out) (let succeed -> commitFinalized = true!)
      // Next fsync on COMMITTED WAL file -> let succeed
      // Next dir fsync = syncDirectory(out) after COMMITTED -> INJECT EIO!
      if (sumsRenamed && !injectedPostCommitEio) {
        const st = fs.fstatSync(fd)
        if (st.isDirectory()) {
          postCommitDirFsyncCount++
          if (postCommitDirFsyncCount === 2) {
            injectedPostCommitEio = true
            throw Object.assign(new Error('injected post-commit EIO on syncDirectory'), { code: 'EIO', syscall: 'fsync' })
          }
        }
      }
      return realFsyncSync(fd)
    })

    try {
      assert.throws(
        () => publishPackArtifacts(out, {
          archives: [{ file: slot0File, bytes: v2BytesCommitted }],
          admitted: [receiptV2Committed],
        }),
        err => err?.code === 'EIO',
      )
      assert.equal(injectedPostCommitEio, true)
    } finally {
      mockRename.mock.restore()
      mockFsync.mock.restore()
    }

    // Publication MUST NOT have rolled back to v1 and WAL MUST be COMMITTED (NEVER ABORTING)!
    assert.deepEqual(fs.readFileSync(path.join(out, slot0File)), v2BytesCommitted, 'committed v2 archive must NOT be rolled back on post-commit EIO')
    const txPath = path.join(out, '.pack-tx.json')
    assert.equal(fs.existsSync(txPath), true)
    const tx = JSON.parse(fs.readFileSync(txPath, 'utf8'))
    assert.equal(tx.phase, 'COMMITTED', 'WAL phase must stay COMMITTED, never ABORTING')

    // recoverPackPublication on COMMITTED performs idempotent cleanup ONLY and keeps v2 intact!
    const rec = recoverPackPublication(out)
    assert.equal(rec.status, 'recovered')
    assert.equal(rec.action, 'cleaned_committed')
    assert.equal(fs.existsSync(txPath), false)
    assert.equal(fs.existsSync(path.join(out, tx.stageDir)), false)
    assert.equal(fs.existsSync(path.join(out, tx.backupDir)), false)

    const snap = readPublishedPack(out)
    assert.equal(snap.verified, true)
    assert.deepEqual(snap.archives[slot0File].bytes, v2BytesCommitted)
    assert.equal(snap.compatibility[0].verified, '2.5.1-v2-committed')
  }

  // Subcase B: EIO on very last syncDirectory(out) after unlinking WAL -> v2 stays committed, zero rollback!
  {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r6-finalsync-'))
    t.after(() => __ufWinSafeRm(out))
    publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: v1Bytes }], admitted: [sampleReceipt(0)] })

    const realFsyncSync = fs.fsyncSync
    const sumsPath = path.join(out, 'SHA256SUMS.json')
    const realRenameSync = fs.renameSync
    let sumsRenamed = false
    let postCommitDirFsyncCount = 0
    let injectedFinalEio = false

    const mockRename = t.mock.method(fs, 'renameSync', (from, to) => {
      const res = realRenameSync(from, to)
      if (to === sumsPath) sumsRenamed = true
      return res
    })
    const mockFsync = t.mock.method(fs, 'fsyncSync', fd => {
      if (sumsRenamed && !injectedFinalEio) {
        const st = fs.fstatSync(fd)
        if (st.isDirectory()) {
          postCommitDirFsyncCount++
          if (postCommitDirFsyncCount === 3) {
            injectedFinalEio = true
            throw Object.assign(new Error('injected final cleanup EIO'), { code: 'EIO', syscall: 'fsync' })
          }
        }
      }
      return realFsyncSync(fd)
    })

    try {
      assert.throws(
        () => publishPackArtifacts(out, {
          archives: [{ file: slot0File, bytes: v2BytesFinal }],
          admitted: [receiptV2Final],
        }),
        err => err?.code === 'EIO',
      )
      assert.equal(injectedFinalEio, true)
    } finally {
      mockRename.mock.restore()
      mockFsync.mock.restore()
    }

    const snap = readPublishedPack(out)
    assert.equal(snap.verified, true)
    assert.deepEqual(snap.archives[slot0File].bytes, v2BytesFinal)
    assert.equal(snap.compatibility[0].verified, '2.5.1-v2-final')
  }
})

// =============================================================================
// 8. [Pi R5 #2] When NO .pack-tx.json exists, readPublishedPack() and
//    recoverPackPublication() are 100% read-only and NEVER delete unrelated
//    files/dirs by loose name patterns; WAL cleanup touches ONLY WAL-listed dirs
// =============================================================================
test('[Pi R5 #2] no-WAL recovery and reader never sweep unrelated .pack-backup-* / .pack-stage-* / .tmp files, and WAL cleanup touches only WAL-listed paths', t => {
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r6-readonly-nowal-'))
  t.after(() => __ufWinSafeRm(out))

  const slot0File = slotArchiveName(0)
  const v1Bytes = makeSlotTgz(0, { marker: 'V1-NO-SWEEP-BYTES' })
  const receiptV2 = { ...sampleReceipt(0), verified: '2.5.1-v2' }
  const v2Bytes = makeSlotTgz(0, { marker: 'V2-NO-SWEEP-BYTES', receipt: receiptV2 })

  publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: v1Bytes }], admitted: [sampleReceipt(0)] })

  // Place unrelated entries matching historical loose patterns inside out/
  const unrelatedBackupDir = path.join(out, '.pack-backup-unrelated-keep')
  const unrelatedStageDir = path.join(out, '.pack-stage-unrelated-keep')
  const unrelatedRestoreTmp = path.join(out, '.pack-restore-unrelated.tmp')
  const unrelatedTxTmp = path.join(out, `..pack-tx.json.12345.${randomUUID()}.tmp`)
  fs.mkdirSync(unrelatedBackupDir)
  fs.mkdirSync(unrelatedStageDir)
  fs.writeFileSync(path.join(unrelatedBackupDir, 'sentinel.txt'), 'keep-backup')
  fs.writeFileSync(path.join(unrelatedStageDir, 'sentinel.txt'), 'keep-stage')
  fs.writeFileSync(unrelatedRestoreTmp, 'keep-restore-tmp')
  fs.writeFileSync(unrelatedTxTmp, 'keep-tx-tmp')

  const assertSentinelsIntact = label => {
    assert.equal(fs.readFileSync(path.join(unrelatedBackupDir, 'sentinel.txt'), 'utf8'), 'keep-backup', `${label}: unrelated backup dir must survive`)
    assert.equal(fs.readFileSync(path.join(unrelatedStageDir, 'sentinel.txt'), 'utf8'), 'keep-stage', `${label}: unrelated stage dir must survive`)
    assert.equal(fs.readFileSync(unrelatedRestoreTmp, 'utf8'), 'keep-restore-tmp', `${label}: unrelated restore tmp must survive`)
    assert.equal(fs.readFileSync(unrelatedTxTmp, 'utf8'), 'keep-tx-tmp', `${label}: unrelated tx tmp must survive`)
  }

  // 1. recoverPackPublication with no WAL is strictly read-only
  assert.deepEqual(recoverPackPublication(out), { status: 'clean', action: 'none' })
  assertSentinelsIntact('recoverPackPublication(no WAL)')

  // 2. readPublishedPack with no WAL is strictly read-only
  const snap1 = readPublishedPack(out)
  assert.equal(snap1.verified, true)
  assertSentinelsIntact('readPublishedPack(no WAL)')

  // 3. Even after a real publish + crash + WAL recovery, ONLY WAL-listed dirs are removed!
  simulateSigkillMidCommit(out, slot0File, v2Bytes, { ...sampleReceipt(0), verified: '2.5.1-v2' })
  const tx = JSON.parse(fs.readFileSync(path.join(out, '.pack-tx.json'), 'utf8'))
  const rec = recoverPackPublication(out)
  assert.equal(rec.status, 'recovered')
  assert.equal(rec.action, 'rolled_forward')
  assert.equal(fs.existsSync(path.join(out, tx.stageDir)), false, 'WAL-listed stageDir must be cleaned up')
  assert.equal(fs.existsSync(path.join(out, tx.backupDir)), false, 'WAL-listed backupDir must be cleaned up')
  assertSentinelsIntact('post-WAL-recovery')
})

// =============================================================================
// 9. [Pi R5 #12-pack] Preserve full POSIX special mode bits (0o2755, 0o1755)
//    across snapshot, WAL validation (0..0o7777), and rollback without umask mutation
// =============================================================================
test('[Pi R5 #12-pack] rollback preserves full POSIX special mode bits (0o2755, 0o1755) without mutating process.umask and WAL validates mode range 0..0o7777', { skip: process.platform === 'win32' }, t => {
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r6-posix-modes-'))
  t.after(() => __ufWinSafeRm(out))

  const slot0File = slotArchiveName(0)
  const slot0Path = path.join(out, slot0File)
  const compatPath = path.join(out, 'OPENCODE-COMPATIBILITY.json')
  const sumsPath = path.join(out, 'SHA256SUMS.json')
  const v1Bytes = makeSlotTgz(0, { marker: 'V1-SPECIAL-MODE-BYTES' })
  const receiptV2 = { ...sampleReceipt(0), verified: '2.5.1-v2' }
  const v2Bytes = makeSlotTgz(0, { marker: 'V2-SPECIAL-MODE-BYTES', receipt: receiptV2 })

  publishPackArtifacts(out, { archives: [{ file: slot0File, bytes: v1Bytes }], admitted: [sampleReceipt(0)] })

  // Set full special mode bits on pre-existing archive and compatibility manifest
  fs.chmodSync(slot0Path, 0o2755)
  fs.chmodSync(compatPath, 0o1755)
  assert.equal(fs.lstatSync(slot0Path).mode & 0o7777, 0o2755)
  assert.equal(fs.lstatSync(compatPath).mode & 0o7777, 0o1755)

  // Spy on process.umask to prove rollback NEVER mutates process.umask
  let umaskCalls = 0
  const mockUmask = t.mock.method(process, 'umask', (...args) => {
    umaskCalls++
    throw new Error(`process.umask must never be called during pack rollback (args=${JSON.stringify(args)})`)
  })

  // Inject EIO on SHA256SUMS.json rename to force rollback of both slot0Path and compatPath
  const realRenameSync = fs.renameSync
  let injected = false
  const mockRename = t.mock.method(fs, 'renameSync', (from, to) => {
    if (!injected && to === sumsPath) {
      injected = true
      throw Object.assign(new Error('injected EIO for mode rollback'), { code: 'EIO', syscall: 'rename' })
    }
    return realRenameSync(from, to)
  })

  try {
    assert.throws(
      () => publishPackArtifacts(out, {
        archives: [{ file: slot0File, bytes: v2Bytes }],
        admitted: [{ ...sampleReceipt(0), verified: '2.5.1-v2' }],
      }),
      err => err?.code === 'EIO',
    )
    assert.equal(injected, true)
  } finally {
    mockRename.mock.restore()
    mockUmask.mock.restore()
  }

  assert.equal(umaskCalls, 0, 'rollback must never call/mutate process.umask')
  assert.deepEqual(fs.readFileSync(slot0Path), v1Bytes)
  assert.equal(fs.lstatSync(slot0Path).mode & 0o7777, 0o2755, 'setgid special mode 0o2755 must be preserved across rollback')
  assert.equal(fs.lstatSync(compatPath).mode & 0o7777, 0o1755, 'sticky special mode 0o1755 must be preserved across rollback')

  // Verify WAL validator rejects out-of-range mode values with PACK_WAL_CORRUPT
  for (const badMode of [-1, 0o10000, 0o100644, '0755', null, 1.5]) {
    const outBad = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r6-badmode-'))
    t.after(() => __ufWinSafeRm(outBad))
    const badTx = {
      version: 1,
      txId: 'badmode1',
      phase: 'ABORTING',
      stageDir: '.pack-stage-badmode1',
      backupDir: '.pack-backup-badmode1',
      entries: [{
        name: slot0File,
        stagedSize: v2Bytes.byteLength,
        stagedSha256: sha256(v2Bytes),
        preImage: {
          kind: 'file',
          backupName: slot0File,
          size: v1Bytes.byteLength,
          sha256: sha256(v1Bytes),
          mode: badMode,
        },
      }],
    }
    fs.writeFileSync(path.join(outBad, '.pack-tx.json'), JSON.stringify(badTx, null, 2) + '\n')
    assert.throws(() => recoverPackPublication(outBad), err => err?.code === 'PACK_WAL_CORRUPT', `WAL must reject invalid mode=${JSON.stringify(badMode)}`)
  }
})

// =============================================================================
// 10. [Pi R5 #17] readPublishedPack() validates every OPENCODE-COMPATIBILITY.json
//     slot row's optional size, sha256, and sha512 against measured bytes & sums
// =============================================================================
test('[Pi R5 #17] readPublishedPack validates optional size, sha256, and sha512 fields on compatibility rows and throws PACK_INTEGRITY_MISMATCH on contradiction', t => {
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'opencode-r6-compat-digests-'))
  t.after(() => __ufWinSafeRm(out))

  const slot0File = slotArchiveName(0)
  const slot0Bytes = makeSlotTgz(0, { marker: 'COMPAT-ROW-DIGEST-VALIDATION-BYTES' })
  const expectedSize = slot0Bytes.byteLength
  const expectedSha256 = sha256(slot0Bytes)
  const expectedSha512 = sha512(slot0Bytes)

  publishPackArtifacts(out, {
    archives: [{ file: slot0File, bytes: slot0Bytes }],
    admitted: [{
      ...sampleReceipt(0),
      size: expectedSize,
      sha256: expectedSha256,
      sha512: expectedSha512,
    }],
  })

  // Matching optional size/sha256/sha512 passes verification
  const okSnap = readPublishedPack(out)
  assert.equal(okSnap.verified, true)
  assert.equal(okSnap.compatibility[0].size, expectedSize)
  assert.equal(okSnap.compatibility[0].sha256, expectedSha256)
  assert.equal(okSnap.compatibility[0].sha512, expectedSha512)

  const compatPath = path.join(out, 'OPENCODE-COMPATIBILITY.json')
  const baseRow = okSnap.compatibility[0]

  const contradictions = [
    { label: 'mismatched size', row: { ...baseRow, size: expectedSize + 1 } },
    { label: 'non-integer size', row: { ...baseRow, size: String(expectedSize) } },
    { label: 'mismatched sha256', row: { ...baseRow, sha256: 'a'.repeat(64) } },
    { label: 'malformed sha256', row: { ...baseRow, sha256: 'not-a-hex-digest' } },
    { label: 'mismatched sha512', row: { ...baseRow, sha512: 'b'.repeat(128) } },
    { label: 'malformed sha512', row: { ...baseRow, sha512: null } },
  ]

  for (const c of contradictions) {
    fs.writeFileSync(compatPath, JSON.stringify([c.row], null, 2) + '\n')
    assert.throws(
      () => readPublishedPack(out),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH',
      `expected PACK_INTEGRITY_MISMATCH for ${c.label}`,
    )
  }

  // Restore valid compatibility row and confirm clean read again
  fs.writeFileSync(compatPath, JSON.stringify([baseRow], null, 2) + '\n')
  assert.equal(readPublishedPack(out).verified, true)
})
