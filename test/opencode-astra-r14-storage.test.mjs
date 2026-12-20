// SPDX-License-Identifier: GPL-3.0-only
/**
 * Adversarial Audit Round 14 (OpenCode Codex Astra Max #1, #3, #4, #5, #6)
 *
 * Covers:
 *   1. [OC R14 #1 (P1)] Template-only OpenCode versions (`1.1.1`..`1.1.25`) recognize
 *      expanded `/task-graph` template messages in `chat.message` AND `tool.execute`,
 *      persisting the durable `command` record with `messageId` so Core archives ONLY
 *      `['Before']` (matching `1.1.26` and `1.19.6`), while never misclassifying ordinary
 *      user messages or `/task-graph answer` replies.
 *   2. [OC R14 #3 (P2)] Reattaching to a session with an older marked `Start` binds the
 *      current `Start` via `toolContext.messageID` / assistant `parentID` FIRST (and
 *      latest chronological matching marker otherwise), preserving `Before`.
 *   3. [OC R14 #4 (P2)] Restarting after persisting a durable command with `messageId: null`
 *      reloads unlinked SQLite command rows, resolves `messageId` from SDK history /
 *      `toolContext`, backfills SQLite in-place, and archives strictly `['Before']`.
 *   4. [OC R14 #5 (P2)] Open `win32` read-only `WorkflowDatabase` / `OpencodeBlobStore`
 *      readers dynamically refresh `temp.key_map`, `temp.*` views, and collision checks
 *      via `PRAGMA data_version` so new POSIX backslash writes map immediately and new
 *      normalized-key collisions immediately throw `WORKFLOW_STORAGE_KEY_COLLISION`.
 *   5. [OC R14 #6 (P2)] Public `hooks.dispose()` and `runtime({ op: 'dispose' })` do not
 *      permanently cache rejected disposal promises or drop failed session closers, so
 *      retrying `hooks.dispose()` after clearing transient `EIO` unlinks `.blobs-tx.lock.owner`.
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { preActivationHistory } from 'unitflow-core/engine/runtime/planning-history.mjs'
import { digest } from 'unitflow-core/graph'
import { unitFlowPlugin } from '../index.mjs'
import { createSessionPorts } from '../adapter/session-adapter.mjs'
import { createOpencodeStorageAdapter } from '../adapter/storage-adapter.mjs'
import { WorkflowDatabase } from '../adapter/workflow-database.mjs'

function mkTempDir(t, prefix) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  t.after(() => {
    try { fs.chmodSync(dir, 0o700) } catch {}
    try { fs.rmSync(dir, { recursive: true, force: true }) } catch {}
  })
  return dir
}

function createTempWorkspace(t, prefix) {
  const base = mkTempDir(t, prefix)
  const projectRoot = path.join(base, 'project')
  const storageRoot = path.join(base, 'storage')
  const directory = path.join(storageRoot, 'session-1')
  fs.mkdirSync(projectRoot, { recursive: true, mode: 0o700 })
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 })
  return { base, projectRoot, storageRoot, directory }
}

function sessionDirFor(storageRoot, projectRoot, projectId, sid) {
  return path.join(storageRoot, digest([projectRoot, projectId]), digest(sid))
}

function readPlanningSnapshotTexts(sessionDir, sid) {
  const rawDb = new DatabaseSync(path.join(sessionDir, 'opencode-session.sqlite'), { readOnly: true })
  let planningDescriptor
  try {
    const row = rawDb
      .prepare("SELECT data FROM records WHERE sid=? AND kind='plugin:dsh-dynamic-context/planning-history-v1' ORDER BY seq DESC LIMIT 1")
      .get(sid)
    assert.ok(row, 'Core preparePlanningHistory() MUST persist planning-history descriptor')
    planningDescriptor = JSON.parse(row.data)
  } finally {
    rawDb.close()
  }
  const snapshotPath = path.join(sessionDir, 'planning-history', `${planningDescriptor.sha256}.json`)
  assert.equal(fs.existsSync(snapshotPath), true, 'planning-history snapshot blob MUST exist')
  const snapshot = JSON.parse(fs.readFileSync(snapshotPath, 'utf8'))
  return snapshot.records.map(r => r.text)
}

function readCommandRows(sessionDir, sid) {
  const dbPath = path.join(sessionDir, 'opencode-session.sqlite')
  if (!fs.existsSync(dbPath)) return []
  const rawDb = new DatabaseSync(dbPath, { readOnly: true })
  try {
    return rawDb
      .prepare("SELECT seq, data FROM records WHERE sid=? AND kind='command' ORDER BY seq")
      .all(sid)
      .map(row => ({ seq: row.seq, data: JSON.parse(row.data) }))
  } finally {
    rawDb.close()
  }
}

function makeStopAfterPlanningDirectClient(onComplete) {
  return {
    capabilities: { rawReasoning: true, exactUsage: true },
    async complete() {
      onComplete?.()
      throw Object.assign(new Error('STOP_AFTER_PLANNING_HISTORY'), { code: 'STOP_AFTER_PLANNING_HISTORY' })
    },
  }
}

// =============================================================================
// 1. [OC R14 #1 (P1)]
//    Template-only OpenCode versions (1.1.1, 1.1.25) archive ONLY [Before],
//    matching 1.1.26 and 1.19.6 identically, in both chat.message and SDK-only
//    tool.execute flows, without misclassifying ordinary user messages or answers.
// =============================================================================

test('[OC R14 #1 (P1)] template-only mode records expanded /task-graph template command and archives strictly [Before] like 1.16.2, 1.19.6, and 2.5.1', async t => {
  // (a) Full flow with config template expansion + chat.message + dynamic_context_workflow(start)
  for (const mode of [
    { label: '1.16.2-template-only', version: '1.16.2', templateOnly: true },
    { label: '1.16.2', version: '1.16.2', templateOnly: false },
    { label: '1.19.6', version: '1.19.6', templateOnly: false },
    { label: '2.5.1', version: '2.5.1', templateOnly: false },
  ]) {
    const version = mode.label
    const ws = createTempWorkspace(t, `opencode-r14-1a-${version}-`)
    const sid = `sess-r14-1a-${version}`
    const projectId = `proj-r14-1a-${version}`
    let sdkMessages = []
    let sawComplete = false

    const hooks = await unitFlowPlugin(
      {
        directory: ws.projectRoot,
        worktree: ws.projectRoot,
        project: { id: projectId },
        client: {
          session: {
            async get() { return { data: { id: sid, parentID: null, permission: null } } },
            async messages() { return { data: sdkMessages } },
          },
          tui: { async showToast() {} },
        },
      },
      {
        version: mode.version,
        ...(mode.templateOnly ? { compatOverrides: { features: { command: false } } } : {}),
        config: { storageRoot: ws.storageRoot, storageFormat: 'files', supervision: false },
        askUser: async () => 'execute',
        directClient: makeStopAfterPlanningDirectClient(() => { sawComplete = true }),
      },
    )
    t.after(async () => {
      try { await hooks.dispose?.() } catch {}
      try {
        await hooks.event?.({ event: { type: 'server.instance.disposed', properties: { directory: ws.projectRoot } } })
      } catch {}
    })

    const isTemplateOnly = mode.templateOnly
    assert.equal(Boolean(hooks['command.execute.before']), !isTemplateOnly)

    const cfg = {}
    await hooks.config(cfg)
    assert.ok(cfg.command?.['task-graph']?.template)
    const expanded = cfg.command['task-graph'].template.replace('$ARGUMENTS', 'Start')

    const msgBefore = {
      info: { id: 'msg-before', role: 'user', sessionID: sid },
      parts: [{ type: 'text', text: 'Before' }],
    }
    const startParts = [{ type: 'text', text: expanded }]
    if (!isTemplateOnly) {
      const cmdOut = { parts: [] }
      await hooks['command.execute.before']({ command: 'task-graph', sessionID: sid, arguments: 'Start' }, cmdOut)
      startParts.push(...cmdOut.parts)
    }
    const msgStart = {
      info: { id: 'msg-start', role: 'user', sessionID: sid },
      parts: startParts,
    }
    const msgAfter = {
      info: { id: 'msg-after', role: 'user', sessionID: sid },
      parts: [{ type: 'text', text: 'After' }],
    }
    const msgAsst = {
      info: { id: 'msg-asst', role: 'assistant', parentID: 'msg-start', sessionID: sid },
      parts: [{ type: 'text', text: 'Starting workflow' }],
    }
    sdkMessages = [msgBefore, msgStart, msgAfter, msgAsst]

    await hooks['chat.message']({ sessionID: sid, agent: 'build', messageID: 'msg-before' }, { message: msgBefore.info, parts: msgBefore.parts })
    await hooks['chat.message']({ sessionID: sid, agent: 'build', messageID: 'msg-start' }, { message: msgStart.info, parts: msgStart.parts })
    await hooks['chat.message']({ sessionID: sid, agent: 'build', messageID: 'msg-after' }, { message: msgAfter.info, parts: msgAfter.parts })

    await hooks.tool.dynamic_context_workflow.execute(
      { action: 'start' },
      { sessionID: sid, messageID: 'msg-asst', agent: 'build', callID: 'call-r14-1a', abort: new AbortController().signal },
    )

    assert.equal(sawComplete, true, `${version}: reached preplanning after preparePlanningHistory()`)
    const sessionDir = sessionDirFor(ws.storageRoot, ws.projectRoot, projectId, sid)
    const cmdRows = readCommandRows(sessionDir, sid)
    assert.equal(cmdRows.length, 1, `${version}: MUST persist exactly 1 command record`)
    assert.equal(cmdRows[0].data.args, 'Start')
    assert.equal(cmdRows[0].data.messageId, 'msg-start')
    assert.deepEqual(
      readPlanningSnapshotTexts(sessionDir, sid),
      ['Before'],
      `${version}: planning snapshot MUST archive strictly ['Before']`,
    )
  }

  // (b) Template-only mode WITHOUT chat.message firing before tool.execute (SDK-only messages)
  for (const version of ['1.16.2', '1.19.6']) {
    const ws = createTempWorkspace(t, `opencode-r14-1b-${version}-`)
    const sid = `sess-r14-1b-${version}`
    const projectId = `proj-r14-1b-${version}`
    let sdkMessages = []
    let sawComplete = false

    const hooks = await unitFlowPlugin(
      {
        directory: ws.projectRoot,
        worktree: ws.projectRoot,
        project: { id: projectId },
        client: {
          session: {
            async get() { return { data: { id: sid, parentID: null, permission: null } } },
            async messages() { return { data: sdkMessages } },
          },
          tui: { async showToast() {} },
        },
      },
      {
        version,
        compatOverrides: { features: { command: false } },
        config: { storageRoot: ws.storageRoot, storageFormat: 'files', supervision: false },
        askUser: async () => 'execute',
        directClient: makeStopAfterPlanningDirectClient(() => { sawComplete = true }),
      },
    )
    t.after(async () => {
      try {
        await hooks.event?.({ event: { type: 'server.instance.disposed', properties: { directory: ws.projectRoot } } })
      } catch {}
    })

    const cfg = {}
    await hooks.config(cfg)
    const expanded = cfg.command['task-graph'].template.replace('$ARGUMENTS', 'Start')

    sdkMessages = [
      { info: { id: 'msg-before', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: 'Before' }] },
      { info: { id: 'msg-start', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: expanded }] },
      { info: { id: 'msg-after', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: 'After' }] },
      { info: { id: 'msg-asst', role: 'assistant', parentID: 'msg-start', sessionID: sid }, parts: [{ type: 'text', text: 'Calling start' }] },
    ]

    await hooks.tool.dynamic_context_workflow.execute(
      { action: 'start' },
      { sessionID: sid, messageID: 'msg-asst', agent: 'build', callID: 'call-r14-1b', abort: new AbortController().signal },
    )

    assert.equal(sawComplete, true, `${version} SDK-only: reached preplanning`)
    const sessionDir = sessionDirFor(ws.storageRoot, ws.projectRoot, projectId, sid)
    const cmdRows = readCommandRows(sessionDir, sid)
    assert.equal(cmdRows.length, 1, `${version} SDK-only: MUST persist exactly 1 command record`)
    assert.equal(cmdRows[0].data.args, 'Start')
    assert.equal(cmdRows[0].data.messageId, 'msg-start')
    assert.deepEqual(
      readPlanningSnapshotTexts(sessionDir, sid),
      ['Before'],
      `${version} SDK-only: planning snapshot MUST archive strictly ['Before']`,
    )
  }

  // (c) Guard: ordinary non-command user messages and template-expanded answers on 1.1.1
  //     MUST NOT be misclassified as activation commands!
  {
    const ws = createTempWorkspace(t, 'opencode-r14-1c-guard-')
    const sid = 'sess-r14-1c-guard'
    const projectId = 'proj-r14-1c-guard'
    let sdkMessages = []

    const hooks = await unitFlowPlugin(
      {
        directory: ws.projectRoot,
        worktree: ws.projectRoot,
        project: { id: projectId },
        client: {
          session: {
            async get() { return { data: { id: sid, parentID: null, permission: null } } },
            async messages() { return { data: sdkMessages } },
          },
          tui: { async showToast() {} },
        },
      },
      {
        version: '1.16.2',
        compatOverrides: { features: { command: false } },
        config: { storageRoot: ws.storageRoot, storageFormat: 'files' },
      },
    )
    t.after(async () => {
      try {
        await hooks.event?.({ event: { type: 'server.instance.disposed', properties: { directory: ws.projectRoot } } })
      } catch {}
    })

    const cfg = {}
    await hooks.config(cfg)
    const answerExpanded = cfg.command['task-graph'].template.replace('$ARGUMENTS', 'answer 0123456789ab 1')

    const m1 = { info: { id: 'u1', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: 'Before' }] }
    const m2 = { info: { id: 'u2', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: answerExpanded }] }
    const m3 = { info: { id: 'u3', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: 'After' }] }
    sdkMessages = [m1, m2, m3]

    await hooks['chat.message']({ sessionID: sid, agent: 'build', messageID: 'u1' }, { message: m1.info, parts: m1.parts })
    await hooks['chat.message']({ sessionID: sid, agent: 'build', messageID: 'u2' }, { message: m2.info, parts: m2.parts })
    await hooks['chat.message']({ sessionID: sid, agent: 'build', messageID: 'u3' }, { message: m3.info, parts: m3.parts })

    await hooks.tool.dynamic_context_status.execute(
      {},
      { sessionID: sid, messageID: 'u3', agent: 'build', callID: 'call-r14-1c', abort: new AbortController().signal },
    )

    const sessionDir = sessionDirFor(ws.storageRoot, ws.projectRoot, projectId, sid)
    assert.deepEqual(
      readCommandRows(sessionDir, sid),
      [],
      'ordinary user messages and /task-graph answer replies MUST NOT create activation command records',
    )
  }
})

// =============================================================================
// 2. [OC R14 #3 (P2)]
//    Reattaching to a session with an older marked `Start` binds current `Start`
//    via `toolContext.messageID` / `parentID` FIRST (and latest marker otherwise)
//    so `Before` survives in Core's planning snapshot.
// =============================================================================

test('[OC R14 #3 (P2)] reattaching binds current Start via parentID and latest marker instead of older Start so Before survives', async t => {
  // (a) Exact Codex repro: [m-old (marked Start), Before, m-cur (marked Start), After, m-asst (parentID: m-cur)]
  {
    const ws = createTempWorkspace(t, 'opencode-r14-3a-parent-')
    const sid = 'sess-r14-3a'
    const projectId = 'proj-r14-3a'
    let sdkMessages = []
    let sawComplete = false

    const hooks = await unitFlowPlugin(
      {
        directory: ws.projectRoot,
        worktree: ws.projectRoot,
        project: { id: projectId },
        client: {
          session: {
            async get() { return { data: { id: sid, parentID: null, permission: null } } },
            async messages() { return { data: sdkMessages } },
          },
          tui: { async showToast() {} },
        },
      },
      {
        version: '1.19.6',
        config: { storageRoot: ws.storageRoot, storageFormat: 'files', supervision: false },
        askUser: async () => 'execute',
        directClient: makeStopAfterPlanningDirectClient(() => { sawComplete = true }),
      },
    )
    t.after(async () => { try { await hooks.dispose() } catch {} })

    const cmdOut = { parts: [] }
    await hooks['command.execute.before']({ command: 'task-graph', sessionID: sid, arguments: 'Start' }, cmdOut)

    sdkMessages = [
      { info: { id: 'm-old', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: 'Start' }, ...cmdOut.parts] },
      { info: { id: 'm-before', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: 'Before' }] },
      { info: { id: 'm-cur', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: 'Start' }, ...cmdOut.parts] },
      { info: { id: 'm-after', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: 'After' }] },
      { info: { id: 'm-asst', role: 'assistant', parentID: 'm-cur', sessionID: sid }, parts: [{ type: 'text', text: 'Starting' }] },
    ]

    await hooks.tool.dynamic_context_workflow.execute(
      { action: 'start' },
      { sessionID: sid, messageID: 'm-asst', agent: 'build', callID: 'call-r14-3a', abort: new AbortController().signal },
    )

    assert.equal(sawComplete, true)
    const sessionDir = sessionDirFor(ws.storageRoot, ws.projectRoot, projectId, sid)
    const cmdRows = readCommandRows(sessionDir, sid)
    assert.equal(cmdRows.length, 1)
    assert.equal(cmdRows[0].data.messageId, 'm-cur', 'MUST persist m-cur, NOT m-old')
    const archivedTexts = readPlanningSnapshotTexts(sessionDir, sid)
    assert.ok(archivedTexts.includes('Before'), 'Before MUST survive in planning snapshot')
    assert.ok(!archivedTexts.includes('After'), 'After MUST NOT appear in planning snapshot')
    assert.deepEqual(archivedTexts, ['Start', 'Before'])
  }

  // (b) Even without direct parentID match (e.g. tool runs on follow-up After turn or no ctx.messageID),
  //     latest chronological matching marker m-cur still wins over historical m-old!
  {
    const ws = createTempWorkspace(t, 'opencode-r14-3b-latest-')
    const sid = 'sess-r14-3b'
    const projectId = 'proj-r14-3b'
    let sdkMessages = []

    const hooks = await unitFlowPlugin(
      {
        directory: ws.projectRoot,
        worktree: ws.projectRoot,
        project: { id: projectId },
        client: {
          session: {
            async get() { return { data: { id: sid, parentID: null, permission: null } } },
            async messages() { return { data: sdkMessages } },
          },
          tui: { async showToast() {} },
        },
      },
      {
        version: '1.19.6',
        config: { storageRoot: ws.storageRoot, storageFormat: 'files' },
      },
    )
    t.after(async () => { try { await hooks.dispose() } catch {} })

    const cmdOut = { parts: [] }
    await hooks['command.execute.before']({ command: 'task-graph', sessionID: sid, arguments: 'Start' }, cmdOut)

    sdkMessages = [
      { info: { id: 'm-old', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: 'Start' }, ...cmdOut.parts] },
      { info: { id: 'm-before', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: 'Before' }] },
      { info: { id: 'm-cur', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: 'Start' }, ...cmdOut.parts] },
      { info: { id: 'm-after', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: 'After' }] },
      { info: { id: 'm-asst-after', role: 'assistant', parentID: 'm-after', sessionID: sid }, parts: [{ type: 'text', text: 'Later turn' }] },
    ]

    await hooks.tool.dynamic_context_status.execute(
      {},
      { sessionID: sid, messageID: 'm-asst-after', agent: 'build', callID: 'call-r14-3b', abort: new AbortController().signal },
    )

    const sessionDir = sessionDirFor(ws.storageRoot, ws.projectRoot, projectId, sid)
    const cmdRows = readCommandRows(sessionDir, sid)
    assert.equal(cmdRows.length, 1)
    assert.equal(cmdRows[0].data.messageId, 'm-cur', 'latest matching marker m-cur MUST win over historical m-old')
  }

  // (c) Direct parentID pointing to m-cur beats BOTH older m-old AND any newer turn m-future!
  {
    const ws = createTempWorkspace(t, 'opencode-r14-3c-parent-over-future-')
    const sid = 'sess-r14-3c'
    const projectId = 'proj-r14-3c'
    let sdkMessages = []

    const hooks = await unitFlowPlugin(
      {
        directory: ws.projectRoot,
        worktree: ws.projectRoot,
        project: { id: projectId },
        client: {
          session: {
            async get() { return { data: { id: sid, parentID: null, permission: null } } },
            async messages() { return { data: sdkMessages } },
          },
          tui: { async showToast() {} },
        },
      },
      {
        version: '1.19.6',
        config: { storageRoot: ws.storageRoot, storageFormat: 'files' },
      },
    )
    t.after(async () => { try { await hooks.dispose() } catch {} })

    const cmdOut = { parts: [] }
    await hooks['command.execute.before']({ command: 'task-graph', sessionID: sid, arguments: 'Start' }, cmdOut)

    sdkMessages = [
      { info: { id: 'm-old', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: 'Start' }, ...cmdOut.parts] },
      { info: { id: 'm-before', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: 'Before' }] },
      { info: { id: 'm-cur', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: 'Start' }, ...cmdOut.parts] },
      { info: { id: 'm-asst', role: 'assistant', parentID: 'm-cur', sessionID: sid }, parts: [{ type: 'text', text: 'Tool turn' }] },
      { info: { id: 'm-future', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: 'Start' }, ...cmdOut.parts] },
    ]

    await hooks.tool.dynamic_context_status.execute(
      {},
      { sessionID: sid, messageID: 'm-asst', agent: 'build', callID: 'call-r14-3c', abort: new AbortController().signal },
    )

    const sessionDir = sessionDirFor(ws.storageRoot, ws.projectRoot, projectId, sid)
    const cmdRows = readCommandRows(sessionDir, sid)
    assert.equal(cmdRows.length, 1)
    assert.equal(cmdRows[0].data.messageId, 'm-cur', 'parentID direct match m-cur MUST beat both m-old and m-future')
  }
})

// =============================================================================
// 3. [OC R14 #4 (P2)]
//    Restarting after persisting a durable command without `messageId` backfills
//    `messageId` in-place in SQLite and archives strictly `['Before']`.
// =============================================================================

test('[OC R14 #4 (P2)] restart resolves and backfills stranded durable command without messageId so Core archives strictly [Before]', async t => {
  for (const ctxMode of ['user-id', 'assistant-parent']) {
    const ws = createTempWorkspace(t, `opencode-r14-4-${ctxMode}-`)
    const sid = `sess-r14-4-${ctxMode}`
    const projectId = `proj-r14-4-${ctxMode}`
    const cmdOut = { parts: [] }

    // Plugin instance #1: persist Start while SDK history is empty -> messageId is absent in SQLite
    let sdkMessages1 = []
    const hooks1 = await unitFlowPlugin(
      {
        directory: ws.projectRoot,
        worktree: ws.projectRoot,
        project: { id: projectId },
        client: {
          session: {
            async get() { return { data: { id: sid, parentID: null, permission: null } } },
            async messages() { return { data: sdkMessages1 } },
          },
          tui: { async showToast() {} },
        },
      },
      {
        version: '1.19.6',
        config: { storageRoot: ws.storageRoot, storageFormat: 'files', supervision: false },
      },
    )

    await hooks1['command.execute.before']({ command: 'task-graph', sessionID: sid, arguments: 'Start' }, cmdOut)
    await hooks1.tool.dynamic_context_status.execute(
      {},
      { sessionID: sid, agent: 'build', callID: 'call-before-restart', abort: new AbortController().signal },
    )
    await hooks1.dispose()

    const sessionDir = sessionDirFor(ws.storageRoot, ws.projectRoot, projectId, sid)
    const beforeRows = readCommandRows(sessionDir, sid)
    assert.equal(beforeRows.length, 1)
    assert.equal(beforeRows[0].data.args, 'Start')
    assert.equal(beforeRows[0].data.messageId, undefined, 'pre-restart SQLite row has no messageId')

    // Standalone read-only session-adapter reload MUST also index unlinked durable rows
    // and slice strictly BEFORE Start without mutating SQLite!
    const roPorts = createSessionPorts(
      { projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory: sessionDir, readOnly: true },
      {
        sessionId: sid,
        history: () => [
          { id: 'm-before', messageId: 'm-before', seq: 1, kind: 'user', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Before' }] },
          { id: 'm-start', messageId: 'm-start', seq: 2, kind: 'user', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: '/task-graph Start' }] },
          { id: 'm-after', messageId: 'm-after', seq: 3, kind: 'user', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'After' }] },
        ],
      },
    )
    try {
      const sliced = roPorts.session.history(sid, beforeRows[0].data.id)
      assert.deepEqual(sliced.map(r => r.id), ['m-before'])
      assert.deepEqual(preActivationHistory(roPorts.session.history(sid), beforeRows[0].data.id).records.map(r => r.text), ['Before'])
    } finally {
      await roPorts.close()
    }
    // Verify read-only reload did NOT mutate SQLite
    assert.equal(readCommandRows(sessionDir, sid)[0].data.messageId, undefined)

    // Plugin instance #2: fresh plugin with empty in-memory commands reopens same session!
    // SDK now supplies [Before, uniquely marked Start, After] + toolContext messageID.
    let sawComplete = false
    const sdkMessages2 = [
      { info: { id: 'm-before', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: 'Before' }] },
      { info: { id: 'm-start', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: 'Start' }, ...cmdOut.parts] },
      { info: { id: 'm-after', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: 'After' }] },
      ...(ctxMode === 'assistant-parent'
        ? [{ info: { id: 'm-asst', role: 'assistant', parentID: 'm-start', sessionID: sid }, parts: [{ type: 'text', text: 'Starting' }] }]
        : []),
    ]
    const hooks2 = await unitFlowPlugin(
      {
        directory: ws.projectRoot,
        worktree: ws.projectRoot,
        project: { id: projectId },
        client: {
          session: {
            async get() { return { data: { id: sid, parentID: null, permission: null } } },
            async messages() { return { data: sdkMessages2 } },
          },
          tui: { async showToast() {} },
        },
      },
      {
        version: '1.19.6',
        config: { storageRoot: ws.storageRoot, storageFormat: 'files', supervision: false },
        askUser: async () => 'execute',
        directClient: makeStopAfterPlanningDirectClient(() => { sawComplete = true }),
      },
    )
    t.after(async () => { try { await hooks2.dispose() } catch {} })

    await hooks2.tool.dynamic_context_workflow.execute(
      { action: 'start' },
      {
        sessionID: sid,
        messageID: ctxMode === 'assistant-parent' ? 'm-asst' : 'm-start',
        agent: 'build',
        callID: 'call-after-restart',
        abort: new AbortController().signal,
      },
    )

    assert.equal(sawComplete, true)
    const afterRows = readCommandRows(sessionDir, sid)
    assert.equal(afterRows.length, 1, 'MUST update existing durable command row in-place')
    assert.equal(afterRows[0].seq, beforeRows[0].seq)
    assert.equal(afterRows[0].data.id, beforeRows[0].data.id)
    assert.equal(afterRows[0].data.messageId, 'm-start', 'stranded durable command MUST be backfilled with m-start')
    assert.deepEqual(
      readPlanningSnapshotTexts(sessionDir, sid),
      ['Before'],
      `${ctxMode}: Core MUST archive strictly ['Before'] after restart`,
    )
  }
})

// =============================================================================
// 4. [OC R14 #5 (P2)]
//    Open Windows-mode SQLite reader dynamically refreshes key_map and collision
//    checks via PRAGMA data_version on external POSIX mutations.
// =============================================================================

test('[OC R14 #5 (P2)] open win32 read-only SQLite reader detects new POSIX backslash rows and later key collisions dynamically via PRAGMA data_version', async t => {
  const ws = createTempWorkspace(t, 'opencode-r14-5-win32-live-')
  const binding = 'bind-r14-5'

  // Seed DB as POSIX writer (no backslash rows yet)
  const seed = new WorkflowDatabase(ws.directory, binding, { create: true, platform: 'linux' })
  seed.put('seed.txt', 'SEED', { publicBlob: true })
  seed.close()

  // Open a win32 read-only WorkflowDatabase reader BEFORE any backslash row exists
  const ro1 = new WorkflowDatabase(ws.directory, binding, { readOnly: true, platform: 'win32' })
  t.after(() => { try { ro1.close() } catch {} })
  const savedStmt1 = ro1.q('SELECT name FROM files ORDER BY name')

  assert.equal(ro1.read('seed.txt').toString('utf8'), 'SEED')
  assert.deepEqual(ro1.list('.'), ['seed.txt'])
  assert.equal(ro1.generation, 0)

  // While ro1 stays open, a POSIX writer inserts `reports\invoice.txt` (7 bytes)
  const posixWriter = new WorkflowDatabase(ws.directory, binding, { platform: 'linux' })
  t.after(() => { try { posixWriter.close() } catch {} })
  posixWriter.put('reports\\invoice.txt', 'INVOICE', { publicBlob: true })

  // The ALREADY-OPEN win32 reader MUST map `reports\invoice.txt` -> `reports/invoice.txt`!
  assert.equal(ro1.info('reports/invoice.txt')?.size, 7)
  assert.equal(ro1.read('reports/invoice.txt').toString('utf8'), 'INVOICE')
  assert.equal(ro1.readFileRange('reports/invoice.txt', 0, 7)?.toString('utf8'), 'INVOICE')
  assert.deepEqual(ro1.list('.'), ['reports', 'seed.txt'], 'MUST NOT list raw backslash name reports\\invoice.txt')
  assert.deepEqual(ro1.list('reports'), ['invoice.txt'])
  assert.equal(ro1.hasPublicDirectory('reports'), true)
  assert.deepEqual(
    ro1.publicFileSizes('reports').map(r => ({ name: r.name, size: r.size })),
    [{ name: 'reports/invoice.txt', size: 7 }],
  )
  assert.deepEqual(
    savedStmt1.all().map(r => r.name),
    ['reports/invoice.txt', 'seed.txt'],
    'previously prepared SQLite statement MUST also reflect refreshed temp.files view',
  )
  assert.equal(ro1.generation, 0, 'read-only refresh MUST NOT bump generation')

  // Open a second win32 read-only reader while `reports\invoice.txt` exists
  const ro2 = new WorkflowDatabase(ws.directory, binding, { readOnly: true, platform: 'win32' })
  t.after(() => { try { ro2.close() } catch {} })
  const savedStmt2 = ro2.q('SELECT name FROM files ORDER BY name')
  assert.equal(ro2.read('reports/invoice.txt').toString('utf8'), 'INVOICE')

  // Also test through full OpencodeStorageAdapter (blobs.* API) in win32 read-only mode
  const wsAdapter = createTempWorkspace(t, 'opencode-r14-5-adapter-')
  const rwPosixAdapter = createOpencodeStorageAdapter({
    projectRoot: wsAdapter.projectRoot,
    storageRoot: wsAdapter.storageRoot,
    directory: wsAdapter.directory,
    storageFormat: 'sqlite',
    platform: process.platform,
  })
  t.after(async () => { try { await rwPosixAdapter.close() } catch {} })
  rwPosixAdapter.blobs.writeBytes('init.txt', Buffer.from('INIT'))

  const roWinAdapter = createOpencodeStorageAdapter({
    projectRoot: wsAdapter.projectRoot,
    storageRoot: wsAdapter.storageRoot,
    directory: wsAdapter.directory,
    storageFormat: 'sqlite',
    platform: 'win32',
    readOnly: true,
  })
  t.after(async () => { try { await roWinAdapter.close() } catch {} })
  assert.equal(roWinAdapter.blobs.readText('init.txt'), 'INIT')

  // On win32 hosts, rwPosixAdapter normalizes `\` -> `/`; open a platform:'linux'
  // handle on the same SQLite DB to seed genuine POSIX backslash keys.
  let rwPosixAdapterDb = null
  if (process.platform === 'win32') {
    const adapterBinding = rwPosixAdapter._storage.db.q('SELECT binding FROM instance WHERE id = 1').get().binding
    rwPosixAdapterDb = new WorkflowDatabase(wsAdapter.directory, adapterBinding, { platform: 'linux' })
    t.after(() => { try { rwPosixAdapterDb.close() } catch {} })
  }

  if (rwPosixAdapterDb) {
    rwPosixAdapterDb.put('reports\\invoice.txt', 'INVOICE', { publicBlob: true })
  } else {
    rwPosixAdapter.blobs.writeBytes('reports\\invoice.txt', Buffer.from('INVOICE'))
  }
  assert.equal(roWinAdapter.blobs.exists('reports/invoice.txt'), true)
  assert.equal(roWinAdapter.blobs.stat('reports/invoice.txt')?.size, 7)
  assert.equal(roWinAdapter.blobs.readText('reports/invoice.txt'), 'INVOICE')
  assert.deepEqual(roWinAdapter.blobs.list(''), ['init.txt', 'reports'])
  assert.deepEqual(roWinAdapter.blobs.list('reports'), ['invoice.txt'])

  // Now, while ro1, ro2, AND roWinAdapter stay open, POSIX writers add a distinct `reports/invoice.txt`!
  posixWriter.put('reports/invoice.txt', 'SECOND!', { publicBlob: true })
  if (rwPosixAdapterDb) {
    rwPosixAdapterDb.put('reports/invoice.txt', 'SECOND!', { publicBlob: true })
  } else {
    rwPosixAdapter.blobs.writeBytes('reports/invoice.txt', Buffer.from('SECOND!'))
  }

  // EVERY already-open win32 reader MUST immediately raise WORKFLOW_STORAGE_KEY_COLLISION!
  for (const reader of [ro1, ro2]) {
    assert.throws(() => reader.read('reports/invoice.txt'), { code: 'WORKFLOW_STORAGE_KEY_COLLISION' })
    assert.throws(() => reader.info('reports/invoice.txt'), { code: 'WORKFLOW_STORAGE_KEY_COLLISION' })
    assert.throws(() => reader.list('.'), { code: 'WORKFLOW_STORAGE_KEY_COLLISION' })
    assert.throws(() => reader.hasPublicDirectory('reports'), { code: 'WORKFLOW_STORAGE_KEY_COLLISION' })
    assert.throws(() => reader.publicFileSizes(), { code: 'WORKFLOW_STORAGE_KEY_COLLISION' })
    assert.throws(() => reader.q('SELECT name FROM files').all(), { code: 'WORKFLOW_STORAGE_KEY_COLLISION' })
  }
  assert.throws(() => savedStmt1.all(), { code: 'WORKFLOW_STORAGE_KEY_COLLISION' })
  assert.throws(() => savedStmt2.all(), { code: 'WORKFLOW_STORAGE_KEY_COLLISION' })

  assert.throws(() => roWinAdapter.blobs.readText('reports/invoice.txt'), { code: 'WORKFLOW_STORAGE_KEY_COLLISION' })
  assert.throws(() => roWinAdapter.blobs.exists('reports/invoice.txt'), { code: 'WORKFLOW_STORAGE_KEY_COLLISION' })
  assert.throws(() => roWinAdapter.blobs.stat('reports/invoice.txt'), { code: 'WORKFLOW_STORAGE_KEY_COLLISION' })
  assert.throws(() => roWinAdapter.blobs.list(''), { code: 'WORKFLOW_STORAGE_KEY_COLLISION' })

  // Once the POSIX writer removes the colliding backslash row, the open win32 readers recover cleanly!
  posixWriter.remove('reports\\invoice.txt', { tombstone: false })
  assert.equal(ro1.read('reports/invoice.txt').toString('utf8'), 'SECOND!')
  assert.equal(ro2.read('reports/invoice.txt').toString('utf8'), 'SECOND!')
  assert.deepEqual(ro1.list('reports'), ['invoice.txt'])
  assert.equal(ro1.generation, 0)

  // Also verify live POSIX backslash stream + tombstone mapping & stream collision on open win32 reader
  posixWriter.appendStream('logs\\run.log', 0, Buffer.from('STREAM-1'))
  assert.equal(ro1.readStream('logs/run.log').toString('utf8'), 'STREAM-1')
  posixWriter.setTombstone('archive\\old.txt')
  assert.equal(ro1.hasTombstone('archive/old.txt'), true)
  posixWriter.appendStream('logs/run.log', 0, Buffer.from('STREAM-2'))
  assert.throws(() => ro1.readStream('logs/run.log'), { code: 'WORKFLOW_STORAGE_KEY_COLLISION' })
})

// =============================================================================
// 5. [OC R14 #6 (P2)]
//    Public `hooks.dispose()` retries recoverable blob lease release after
//    transient `EIO` on `.blobs-tx.lock.owner` removal instead of returning a
//    permanently cached rejection with stranded session storage.
// =============================================================================

test('[OC R14 #6 (P2)] public hooks.dispose() retries recoverable blob lease release after transient EIO and removes .blobs-tx.lock.owner', async t => {
  if (process.platform === 'win32') return

  const ws = createTempWorkspace(t, 'opencode-r14-6-dispose-retry-')
  const sid = 'sess-r14-6'
  const projectId = 'proj-r14-6'
  const sessionDir = sessionDirFor(ws.storageRoot, ws.projectRoot, projectId, sid)
  const ownerPath = path.join(sessionDir, '.blobs-tx.lock.owner')

  const hooks = await unitFlowPlugin(
    {
      directory: ws.projectRoot,
      worktree: ws.projectRoot,
      project: { id: projectId },
      client: {
        session: {
          async get() { return { data: { id: sid, parentID: null, permission: null } } },
          async messages() {
            return {
              data: [
                { info: { id: 'm1', role: 'user', sessionID: sid }, parts: [{ type: 'text', text: 'Build feature' }] },
              ],
            }
          },
        },
        tui: { async showToast() {} },
      },
    },
    {
      version: '1.19.6',
      config: { storageRoot: ws.storageRoot, storageFormat: 'files', supervision: false },
      askUser: async () => 'execute',
      directClient: makeStopAfterPlanningDirectClient(),
    },
  )

  const origExists = fs.existsSync
  const origUnlink = fs.unlinkSync
  let failOwnerUnlink = true
  let ownerUnlinkAttempts = 0

  // Force wx lease backend (same deterministic path as flock-less filesystems) and
  // inject transient EIO on `.blobs-tx.lock.owner` removal.
  fs.existsSync = function patchedExists(target, ...rest) {
    if (String(target).endsWith('/flock')) return false
    return origExists.call(this, target, ...rest)
  }
  fs.unlinkSync = function patchedUnlink(target, ...rest) {
    if (path.resolve(String(target)) === ownerPath) {
      ownerUnlinkAttempts++
      if (failOwnerUnlink) {
        throw Object.assign(new Error('EIO: simulated .blobs-tx.lock.owner unlink failure'), { code: 'EIO' })
      }
    }
    return origUnlink.call(this, target, ...rest)
  }

  try {
    // Trigger files-mode blob write (planning-history snapshot) which hits EIO releasing `.blobs-tx.lock.owner`.
    // Orchestrator may surface the error inside the returned status payload or reject directly;
    // either way, `.blobs-tx.lock.owner` MUST now be retained on disk by the session's storage port!
    try {
      await hooks.tool.dynamic_context_workflow.execute(
        { action: 'start' },
        { sessionID: sid, messageID: 'm1', agent: 'build', callID: 'call-r14-6', abort: new AbortController().signal },
      )
    } catch (err) {
      assert.equal(err?.code, 'EIO')
    }
    assert.equal(origExists(ownerPath), true, '.blobs-tx.lock.owner MUST remain on disk after write EIO')
    const attemptsBeforeDispose = ownerUnlinkAttempts
    assert.ok(attemptsBeforeDispose >= 1)

    const isEioError = err => err?.code === 'EIO'
      || (err instanceof AggregateError && err.errors.length > 0 && err.errors.every(e => e?.code === 'EIO'))

    // First public `hooks.dispose()` while EIO is still active -> MUST reject with EIO
    await assert.rejects(() => hooks.dispose(), isEioError)
    const attemptsAfterFirstDispose = ownerUnlinkAttempts
    assert.ok(attemptsAfterFirstDispose > attemptsBeforeDispose, 'first dispose() MUST attempt to unlink owner file')
    assert.equal(origExists(ownerPath), true, '.blobs-tx.lock.owner still present while EIO persists')

    // Second public `hooks.dispose()` while EIO is STILL active -> MUST retry again (not return cached rejection!)
    await assert.rejects(() => hooks.dispose(), isEioError)
    const attemptsAfterSecondDispose = ownerUnlinkAttempts
    assert.ok(attemptsAfterSecondDispose > attemptsAfterFirstDispose, 'second dispose() under EIO MUST actually retry unlink')
    assert.equal(origExists(ownerPath), true)

    // Tool execution remains fail-closed after disposal began
    await assert.rejects(
      () => hooks.tool.dynamic_context_status.execute(
        {},
        { sessionID: sid, messageID: 'm1', agent: 'build', callID: 'call-after-dispose', abort: new AbortController().signal },
      ),
      { code: 'OPENCODE_RUNTIME_DISPOSED' },
    )

    // Clear the EIO fault and retry public `hooks.dispose()` -> MUST succeed and remove `.blobs-tx.lock.owner`!
    failOwnerUnlink = false
    await hooks.dispose()
    const attemptsAfterSuccessfulDispose = ownerUnlinkAttempts
    assert.ok(
      attemptsAfterSuccessfulDispose > attemptsAfterSecondDispose,
      'retry dispose() after fault clears MUST execute unlink attempt',
    )
    assert.equal(origExists(ownerPath), false, '.blobs-tx.lock.owner MUST be removed after retry dispose() succeeds')

    // Subsequent `hooks.dispose()` after success is an idempotent no-op
    await hooks.dispose()
    assert.equal(ownerUnlinkAttempts, attemptsAfterSuccessfulDispose, 'post-success dispose() MUST be idempotent')
  } finally {
    fs.existsSync = origExists
    fs.unlinkSync = origUnlink
  }

  // Confirm another handle can immediately write to the session directory with zero EBUSY!
  const verifyAdapter = createOpencodeStorageAdapter({
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: sessionDir,
    storageFormat: 'files',
  })
  t.after(async () => { await verifyAdapter.close() })
  verifyAdapter.blobs.writeBytes('post-dispose.txt', Buffer.from('CLEAN'))
  assert.equal(verifyAdapter.blobs.readText('post-dispose.txt'), 'CLEAN')
})

// =============================================================================
// 6. [DSH R17 #3 (P1)]
//    Markerless POSIX DB with ONLY valid POSIX backslash `files` rows
//    (`Q1\actual.txt`, `parent='.'`) — alone or alongside `Q1/actual.txt`
//    (`parent='Q1'`) — MUST NOT rename or collide on read-only or writable POSIX opens.
// =============================================================================

test('[DSH R17 #3 (P1)] markerless POSIX DB with only valid POSIX backslash files preserves Q1\\actual.txt without remapping or colliding with Q1/actual.txt', t => {
  for (const dropMeta of [true, false]) {
    // (a) Only `Q1\actual.txt` (`parent='.'`), zero legacy rows, zero backslash streams
    {
      const dir = mkTempDir(t, `opencode-dsh17-3a-${dropMeta ? 'nometa' : 'empty'}-`)
      const binding = 'bind-dsh17-3a'
      const db0 = new WorkflowDatabase(dir, binding, { create: true, platform: 'linux' })
      db0.put('Q1\\actual.txt', 'POSIX-LITERAL-ONLY', { publicBlob: true })
      db0.close()

      const seed = new DatabaseSync(path.join(dir, 'workflow.sqlite'))
      if (dropMeta) seed.exec('DROP TABLE IF EXISTS meta')
      else seed.exec('DELETE FROM meta')
      assert.equal(seed.prepare("SELECT parent FROM files WHERE name='Q1\\actual.txt'").get()?.parent, '.')
      seed.close()

      const ro = new WorkflowDatabase(dir, binding, { readOnly: true, platform: 'linux' })
      try {
        assert.equal(ro.read('Q1\\actual.txt').toString('utf8'), 'POSIX-LITERAL-ONLY')
        assert.equal(ro.info('Q1/actual.txt'), undefined, 'read-only POSIX open MUST NOT remap Q1\\actual.txt to Q1/actual.txt')
        assert.deepEqual(ro.list('.'), ['Q1\\actual.txt'])
      } finally {
        ro.close()
      }

      const rw = new WorkflowDatabase(dir, binding, { platform: 'linux' })
      try {
        assert.equal(rw.read('Q1\\actual.txt').toString('utf8'), 'POSIX-LITERAL-ONLY')
        assert.equal(rw.info('Q1/actual.txt'), undefined, 'writable POSIX open MUST NOT rename Q1\\actual.txt to Q1/actual.txt')
        assert.equal(rw.q("SELECT name FROM main.files WHERE name='Q1\\actual.txt'").get()?.name, 'Q1\\actual.txt')
        assert.equal(rw.q("SELECT value FROM main.meta WHERE key='posix_literal_keys'").get()?.value, '1')
      } finally {
        rw.close()
      }
    }

    // (b) Both legitimate `Q1\actual.txt` (`parent='.'`) AND `Q1/actual.txt` (`parent='Q1'`)
    {
      const dir = mkTempDir(t, `opencode-dsh17-3b-${dropMeta ? 'nometa' : 'empty'}-`)
      const binding = 'bind-dsh17-3b'
      const db0 = new WorkflowDatabase(dir, binding, { create: true, platform: 'linux' })
      db0.put('Q1\\actual.txt', 'POSIX-BACKSLASH', { publicBlob: true })
      db0.put('Q1/actual.txt', 'POSIX-SLASH', { publicBlob: true })
      db0.close()

      const seed = new DatabaseSync(path.join(dir, 'workflow.sqlite'))
      if (dropMeta) seed.exec('DROP TABLE IF EXISTS meta')
      else seed.exec('DELETE FROM meta')
      seed.close()

      const ro = new WorkflowDatabase(dir, binding, { readOnly: true, platform: 'linux' })
      try {
        assert.equal(ro.read('Q1\\actual.txt').toString('utf8'), 'POSIX-BACKSLASH')
        assert.equal(ro.read('Q1/actual.txt').toString('utf8'), 'POSIX-SLASH')
        assert.deepEqual(ro.list('.').sort(), ['Q1', 'Q1\\actual.txt'])
      } finally {
        ro.close()
      }

      const rw = new WorkflowDatabase(dir, binding, { platform: 'linux' })
      try {
        assert.equal(rw.read('Q1\\actual.txt').toString('utf8'), 'POSIX-BACKSLASH')
        assert.equal(rw.read('Q1/actual.txt').toString('utf8'), 'POSIX-SLASH')
        assert.equal(rw.q("SELECT value FROM main.meta WHERE key='posix_literal_keys'").get()?.value, '1')
      } finally {
        rw.close()
      }
    }
  }
})

// =============================================================================
// 7. [DSH R17 #4 (P1)]
//    Mixed markerless POSIX DB (`legacy\draft` + `Q1\actual.txt` + tombstone `Q1\gone`)
//    MUST NOT remap/migrate uncorroborated tombstone `Q1\gone -> Q1/gone`, which would
//    resurrect deleted physical shadow `Q1\gone` and hide live physical `Q1/gone`!
// =============================================================================

test('[DSH R17 #4 (P1)] mixed markerless POSIX DB preserves uncorroborated backslash tombstone Q1\\gone without resurrecting Q1\\gone or hiding Q1/gone', async t => {
  if (process.platform === 'win32') return

  for (const dropMeta of [true, false]) {
    const ws = createTempWorkspace(t, `opencode-dsh17-4-${dropMeta ? 'nometa' : 'empty'}-`)

    // Create DB on POSIX with `legacy/draft`, `Q1\actual.txt`, and deleted `Q1\gone` (tombstoned).
    const seedAdapter = createOpencodeStorageAdapter({
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
      storageFormat: 'sqlite',
      platform: 'linux',
    })
    seedAdapter.blobs.writeBytes('legacy/draft', Buffer.from('LEGACY-WIN-DRAFT'))
    seedAdapter.blobs.writeBytes('Q1\\actual.txt', Buffer.from('POSIX-LITERAL'))
    seedAdapter._storage.db.setTombstone('Q1\\gone')
    await seedAdapter.close()

    // Convert into a mixed markerless DB: legacy Windows `legacy\draft` (`parent='legacy'`),
    // valid POSIX `Q1\actual.txt` (`parent='.'`), tombstone `Q1\gone` (not in `files`),
    // and remove `meta` marker!
    const raw = new DatabaseSync(path.join(ws.directory, 'workflow.sqlite'))
    raw.exec('PRAGMA foreign_keys=OFF')
    raw.prepare("UPDATE files SET name='legacy\\draft', parent='legacy' WHERE name='legacy/draft'").run()
    if (dropMeta) raw.exec('DROP TABLE IF EXISTS meta')
    else raw.exec('DELETE FROM meta')
    raw.close()

    // Place physical files at BOTH `Q1\gone` (deleted physical shadow that MUST stay hidden!)
    // AND `Q1/gone` (live physical file that MUST remain readable!).
    fs.writeFileSync(path.join(ws.directory, 'Q1\\gone'), 'DELETED-PHYSICAL-SHADOW')
    fs.mkdirSync(path.join(ws.directory, 'Q1'), { recursive: true, mode: 0o700 })
    fs.writeFileSync(path.join(ws.directory, 'Q1', 'gone'), 'LIVE-SLASH-GONE')

    // (a) Read-only POSIX open MUST keep `Q1\gone` tombstoned (hidden) and `Q1/gone` visible!
    const roAdapter = createOpencodeStorageAdapter({
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
      storageFormat: 'sqlite',
      platform: 'linux',
      readOnly: true,
    })
    try {
      assert.equal(roAdapter.blobs.readText('legacy/draft'), 'LEGACY-WIN-DRAFT')
      assert.equal(roAdapter.blobs.readText('Q1\\actual.txt'), 'POSIX-LITERAL')
      assert.equal(roAdapter._storage.db.hasTombstone('Q1\\gone'), true, 'read-only MUST keep Q1\\gone tombstoned')
      assert.equal(roAdapter._storage.db.hasTombstone('Q1/gone'), false, 'read-only MUST NOT fabricate tombstone for Q1/gone')
      assert.equal(roAdapter.blobs.exists('Q1\\gone'), false, 'deleted Q1\\gone physical shadow MUST stay hidden')
      assert.throws(() => roAdapter.blobs.readText('Q1\\gone'), { code: 'ENOENT' })
      assert.equal(roAdapter.blobs.exists('Q1/gone'), true, 'unrelated live Q1/gone MUST stay visible')
      assert.equal(roAdapter.blobs.readText('Q1/gone'), 'LIVE-SLASH-GONE')
    } finally {
      await roAdapter.close()
    }

    // (b) Writable POSIX open migrates ONLY `legacy\draft -> legacy/draft` and MUST NOT
    //     rewrite `blob_tombstones` row `Q1\gone -> Q1/gone`!
    const rwAdapter = createOpencodeStorageAdapter({
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
      storageFormat: 'sqlite',
      platform: 'linux',
    })
    try {
      assert.equal(rwAdapter.blobs.readText('legacy/draft'), 'LEGACY-WIN-DRAFT')
      assert.equal(rwAdapter.blobs.readText('Q1\\actual.txt'), 'POSIX-LITERAL')
      assert.equal(rwAdapter._storage.db.hasTombstone('Q1\\gone'), true, 'writable MUST preserve Q1\\gone tombstone')
      assert.equal(rwAdapter._storage.db.hasTombstone('Q1/gone'), false, 'writable MUST NOT create Q1/gone tombstone')
      assert.equal(rwAdapter.blobs.exists('Q1\\gone'), false, 'deleted Q1\\gone physical shadow MUST stay hidden after writable open')
      assert.throws(() => rwAdapter.blobs.readText('Q1\\gone'), { code: 'ENOENT' })
      assert.equal(rwAdapter.blobs.exists('Q1/gone'), true, 'unrelated live Q1/gone MUST stay visible after writable open')
      assert.equal(rwAdapter.blobs.readText('Q1/gone'), 'LIVE-SLASH-GONE')
      assert.deepEqual(
        rwAdapter._storage.db.q('SELECT name FROM main.blob_tombstones ORDER BY name').all().map(r => r.name),
        ['Q1\\gone'],
      )
      assert.equal(
        rwAdapter._storage.db.q("SELECT value FROM main.meta WHERE key='posix_literal_keys'").get()?.value,
        '1',
      )
    } finally {
      await rwAdapter.close()
    }
  }
})

