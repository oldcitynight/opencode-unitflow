// SPDX-License-Identifier: GPL-3.0-only
import { spawn, spawnSync } from 'node:child_process'
import path from 'node:path'
import os from 'node:os'

export function normalizeSignal(value) {
  const name = typeof value === 'number' ? Object.keys(os.constants.signals).find(key => os.constants.signals[key] === value) :
    String(value).toUpperCase().replace(/^(?!SIG)/, 'SIG')
  if (!Object.hasOwn(os.constants.signals, name)) throw new TypeError('Unknown process signal')
  return name
}

export function spawnProcess(argv, options = {}) {
  if (!Array.isArray(argv) || !argv.length) throw new TypeError('Expected an argument vector')
  const ownGroup = process.platform !== 'win32'
  const child = spawn(argv[0], argv.slice(1), { ...options, shell: false, windowsHide: true, detached: ownGroup })
  // A shell can exit before its background jobs release inherited output pipes.
  if (ownGroup) child.once('exit', () => signalGroup(child.pid, 'SIGKILL'))
  return child
}

function signalGroup(pid, signal) {
  const sig = normalizeSignal(signal)
  try { process.kill(-pid, sig); return true }
  catch (error) {
    if (error.code === 'ESRCH') return false
    if (error.code === 'EPERM' && process.platform === 'darwin') {
      try { process.kill(pid, sig); return true }
      catch (inner) { if (inner.code === 'ESRCH' || inner.code === 'EPERM') return false; throw inner }
    }
    throw error
  }
}

export function terminateTree(child, signal = 'SIGTERM') {
  if (!Number.isSafeInteger(child.pid) || child.pid <= 0 || child.exitCode != null || child.signalCode != null) return false
  if (process.platform === 'win32') {
    const tool = path.join(process.env.SystemRoot, 'System32', 'taskkill.exe')
    return spawnSync(tool, ['/PID', String(child.pid), '/T', '/F'], { timeout: 5000, windowsHide: true }).status === 0
  }
  return signalGroup(child.pid, signal)
}
