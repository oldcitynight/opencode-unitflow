// SPDX-License-Identifier: GPL-3.0-only
import { graphPresentation } from 'unitflow-core/view-model-browser'

function formatRecoveryOrBlock(value) {
  const statusDoc = value?.status && typeof value.status === 'object' ? value.status : null
  const presence = value?.graphPresence ?? statusDoc?.graphPresence
  const presenceState = typeof presence?.state === 'string' ? presence.state : null
  const unhealthyPresence = Boolean(presenceState && !['READY', 'NEVER_CREATED'].includes(presenceState))
  const code = value?.code ?? statusDoc?.code
  const recoveryRequired = Boolean(
    value?.recoveryRequired || statusDoc?.recoveryRequired || presence?.recoveryRequired
    || code === 'GRAPH_RECOVERY_REQUIRED' || unhealthyPresence,
  )
  if (recoveryRequired) {
    const label = code ?? 'GRAPH_RECOVERY_REQUIRED'
    return presenceState && presenceState !== label ? label + ': ' + presenceState : label
  }
  const releaseBlock = value?.workflowReleaseBlock ?? statusDoc?.workflowReleaseBlock
  if (releaseBlock) {
    return releaseBlock.code ?? code ?? 'WORKFLOW_RELEASE_BLOCKED'
  }
  if (value?.phase === 'RECOVERY_REQUIRED' || value?.reason === 'GRAPH_RECOVERY_REQUIRED') {
    const detail = value?.reason && value.reason !== value.phase ? value.phase + ': ' + value.reason : (value?.phase ?? value?.reason)
    return presenceState && !String(detail).includes(presenceState) ? detail + ' (' + presenceState + ')' : String(detail)
  }
  if (typeof code === 'string' && code && !value?.taskGraph && !statusDoc?.taskGraph && !value?.phase) {
    return code
  }
  return null
}

function status(api) {
  const sid = api.route.current.params?.sessionID
  if (!sid) return 'Open a session to view its workflow.'
  for (const msg of [...api.state.session.messages(sid)].reverse()) {
    for (const part of [...api.state.part(msg.id)].reverse()) {
      if (part.type !== 'tool' || !part.tool.startsWith('dynamic_context_')) continue
      if (part.state.status === 'error') {
        const text = String(part.state.error ?? '').trim()
        if (/GRAPH_RECOVERY_REQUIRED|BOTH_GRAPHS_LOST|TASK_GRAPH_LOST|CONTEXT_GRAPH_LOST|GRAPH_WITNESS|WITNESS_INVALID/.test(text)
            || part.tool === 'dynamic_context_status' || part.tool === 'dynamic_context_workflow') {
          return text || 'Workflow status error.'
        }
        continue
      }
      if (part.state.status !== 'completed') continue
      let value
      try { value = JSON.parse(part.state.output) } catch { continue }
      value = value?.result ?? value
      const recovery = formatRecoveryOrBlock(value)
      if (recovery) return recovery
      const graph = value?.taskGraph ?? value?.status?.taskGraph
      if (Array.isArray(graph?.nodes) && Array.isArray(graph.legalNext) && Array.isArray(graph.edges)) {
        const { progress, active } = graphPresentation(graph)
        return progress.complete + ' / ' + progress.total + ' units complete' + (active ? '\nActive: ' + active.label : '')
      }
      if (value?.phase) return value.phase
      if (value?.revision === 0) return 'No committed graph.'
    }
  }
  return 'Run /task-graph status to obtain a workflow receipt.'
}

export async function tui(api) {
  const show = () => api.ui.dialog.replace(() => api.ui.DialogAlert({ title: 'UnitFlow status', message: status(api) }))
  const cleanup = api.command?.register(() => [{ title: 'UnitFlow status', value: 'unitflow.status',
    category: 'UnitFlow', onSelect: show }]) ?? api.keymap?.registerLayer({ commands: [
      { name: 'unitflow.status', title: 'UnitFlow status', run: show },
    ] })
  if (typeof cleanup === 'function') api.lifecycle?.onDispose(cleanup)
}
export default { id: 'opencode-unitflow', tui }
