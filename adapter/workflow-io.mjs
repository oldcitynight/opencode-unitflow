// SPDX-License-Identifier: GPL-3.0-only
import { needsReleaseUpdate } from 'unitflow-core/compatibility'
import { Worker } from 'node:worker_threads'
import { setTimeout as delay } from 'node:timers/promises'
import {
  isDirectoryCaseInsensitive,
  isRealPath,
  openNoFollow,
  relativeWithin,
  syncDirectory as syncDir,
  atomicRename,
  logicalKey,
  ordinaryPath,
  storePathKey,
  windowsLegacyPathVariants,
  withinWorkspace,
} from '../platform/fs.mjs'
import { isReadOnlyLockError, isReservedLedgerFileName } from '../platform/store.mjs'
import { randomUUID } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { WorkflowDatabase, privateFile, sha256, storageError, withStorageLock } from './workflow-database.mjs'
import { backupWorkflow } from './workflow-backup.mjs'
import { isManagedRecord } from './workflow-record-paths.mjs'

export { storePathKey }

const instances = new Map()
const instancesByInode = new Map()
const markerName = '.workflow-storage-v1'
const formatMarkerName = '.workflow-format-v1'

export function storageBinding(root, directory, platform = process.platform, { readOnly = false } = {}) {
  const normalizedRoot = (platform === 'win32' || platform === 'darwin')
    ? storePathKey(root, platform, { readOnly })
    : root
  const normalizedDirectory = (platform === 'win32' || platform === 'darwin')
    ? storePathKey(directory, platform, { readOnly })
    : directory
  return sha256(JSON.stringify([normalizedRoot, normalizedDirectory]))
}
export function legacyStorageBindings(root, directory, platform = process.platform, { readOnly = false } = {}) {
  const bindings = new Set([storageBinding(root, directory, platform, { readOnly })])
  for (const [r, d] of windowsLegacyPathVariants(root, directory, platform, { readOnly })) {
    bindings.add(sha256(JSON.stringify([r, d])))
  }
  return bindings
}
export function witnessDirectoryBinding(directory, platform = process.platform, { readOnly = false } = {}) {
  return sha256(storePathKey(directory, platform, { readOnly }))
}
export function witnessDirectoryLegacyBindings(storageRoot, directory, platform = process.platform, extraDirectories = [], { readOnly = false } = {}) {
  const canonical = witnessDirectoryBinding(directory, platform, { readOnly })
  const legacy = new Set()
  const addDir = d => {
    if (typeof d !== 'string' || !d) return
    const rawHash = sha256(d)
    if (rawHash !== canonical) legacy.add(rawHash)
    const keyHash = sha256(storePathKey(d, platform, { readOnly }))
    if (keyHash !== canonical) legacy.add(keyHash)
  }
  addDir(directory)
  for (const extra of extraDirectories) addDir(extra)
  for (const [, d] of windowsLegacyPathVariants(storageRoot, directory, platform, { readOnly })) {
    addDir(d)
  }
  return [...legacy].sort()
}
function defaultLedgerBindingSet(storageRoot, directory, platform = process.platform, { readOnly = false } = {}) {
  const bindings = new Set()
  const pairs = windowsLegacyPathVariants(storageRoot, directory, platform, { readOnly })
  const normRoot = (platform === 'win32' || platform === 'darwin')
    ? storePathKey(storageRoot, platform, { readOnly })
    : storageRoot
  const normDir = (platform === 'win32' || platform === 'darwin')
    ? storePathKey(directory, platform, { readOnly })
    : directory
  for (const fileName of ['dynamic-context.json', 'task-graph.json']) {
    bindings.add(sha256(JSON.stringify({ directory: normDir, file: fileName, projectRoot: normRoot })))
    for (const [r, d] of pairs) {
      bindings.add(sha256(JSON.stringify({ directory: d, file: fileName, projectRoot: r })))
    }
  }
  return bindings
}
function lstatOrNull(file) {
  try {
    return fs.lstatSync(file)
  } catch (error) {
    if (error?.code === 'ENOENT') return null
    throw error
  }
}
function readWitnessScopeFile(subDir) {
  const scopePath = path.join(subDir, 'scope.json')
  let fd
  try {
    fd = openNoFollow(scopePath, fs.constants.O_RDONLY)
  } catch (error) {
    if (error?.code === 'ENOENT') return null
    throw error
  }
  try {
    const stat = fs.fstatSync(fd)
    if (!stat.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    const parsed = JSON.parse(fs.readFileSync(fd, 'utf8'))
    if (
      !parsed
      || typeof parsed !== 'object'
      || parsed.version !== 1
      || typeof parsed.directoryBinding !== 'string'
      || !parsed.directoryBinding
    ) {
      storageError('WORKFLOW_STORAGE_INVALID_WITNESS_SCOPE')
    }
    return parsed
  } finally {
    fs.closeSync(fd)
  }
}
function checkDir(root, directory, { readOnly = false, platform = process.platform } = {}) {
  const isPosixShaped = typeof root === 'string' && root.startsWith('/') && typeof directory === 'string' && directory.startsWith('/')
  const pathApi = platform === 'win32' && !isPosixShaped ? path.win32 : path
  const normRoot = typeof root === 'string' && platform === 'win32' && !isPosixShaped ? ordinaryPath(root, 'win32') : root
  const normDir = typeof directory === 'string' && platform === 'win32' && !isPosixShaped ? ordinaryPath(directory, 'win32') : directory
  if (typeof normRoot !== 'string' || typeof normDir !== 'string' || !pathApi.isAbsolute(normRoot) || !pathApi.isAbsolute(normDir)) {
    storageError('EXPLICIT_ABSOLUTE_STORE_ROOT_REQUIRED')
  }
  const resolvedRoot = pathApi.resolve(normRoot)
  const resolvedDir = pathApi.resolve(normDir)
  const rootStat = fs.lstatSync(resolvedRoot, { throwIfNoEntry: false, bigint: true })
  if (!rootStat) {
    if (!readOnly) storageError('EXPLICIT_ABSOLUTE_STORE_ROOT_REQUIRED')
    // OC R10 #10: Read-only open on an absent storageRoot MUST NOT mkdirSync
    // or fail — verify existing ancestors contain no symlinks and check containment.
    let ancestor = pathApi.dirname(resolvedRoot)
    while (true) {
      const aStat = fs.lstatSync(ancestor, { throwIfNoEntry: false })
      if (aStat) {
        if (aStat.isSymbolicLink() || !aStat.isDirectory() || !isRealPath(ancestor, platform)) {
          storageError('EXPLICIT_ABSOLUTE_STORE_ROOT_REQUIRED')
        }
        break
      }
      const parent = pathApi.dirname(ancestor)
      if (parent === ancestor) break
      ancestor = parent
    }
    const rel = relativeWithin(resolvedRoot, resolvedDir, platform)
    if (!rel) storageError('STORE_OUTSIDE_PROJECT')
    return { exists: false }
  }
  if (!isRealPath(resolvedRoot, platform) || !rootStat.isDirectory()) {
    storageError('EXPLICIT_ABSOLUTE_STORE_ROOT_REQUIRED')
  }
  // OC R10 #3: NEVER derive checked path via raw path.win32.relative(root, directory),
  // which blindly folds case and walks `Jobs\store` instead of rejecting or checking
  // `jobs\store`! Use hardened relativeWithin (per-segment sensitivity + (dev, ino)).
  const rel = relativeWithin(resolvedRoot, resolvedDir, platform)
  if (!rel) storageError('STORE_OUTSIDE_PROJECT')
  const pr = pathApi.parse(resolvedRoot)
  const pd = pathApi.parse(resolvedDir)
  const sepRe = platform === 'win32' ? /[\\/]+/ : /\/+/
  const rSegs = pr.root ? resolvedRoot.slice(pr.root.length).split(sepRe).filter(Boolean) : []
  const dSegs = pd.root ? resolvedDir.slice(pd.root.length).split(sepRe).filter(Boolean) : []
  const dirRootPrefix = pd.root
    ? (rSegs.length ? pathApi.join(pd.root, ...dSegs.slice(0, rSegs.length)) : pd.root)
    : resolvedRoot
  if (dirRootPrefix !== resolvedRoot) {
    const prefixStat = fs.lstatSync(dirRootPrefix, { throwIfNoEntry: false, bigint: true })
    if (
      !prefixStat
      || prefixStat.isSymbolicLink()
      || !prefixStat.isDirectory()
      || !isRealPath(dirRootPrefix, platform)
      || prefixStat.dev !== rootStat.dev
      || prefixStat.ino !== rootStat.ino
    ) {
      storageError('STORE_OUTSIDE_PROJECT')
    }
  }
  // Always walk and verify the EXACT physical path of `directory`!
  let current = dirRootPrefix
  for (const part of rel.split(pathApi.sep).filter(Boolean)) {
    current = pathApi.join(current, part)
    if (readOnly) {
      // Pi R8 #3: readOnly open MUST NEVER mkdirSync absent directories!
      const st = fs.lstatSync(current, { throwIfNoEntry: false })
      if (!st) return { exists: false }
      if (st.isSymbolicLink() || !st.isDirectory()) storageError('INVALID_STORE_DIRECTORY')
      continue
    }
    try {
      fs.mkdirSync(current, { mode: 0o700 })
      syncDir(pathApi.dirname(current))
    } catch (error) {
      if (error.code !== 'EEXIST') throw error
    }
    const st = fs.lstatSync(current)
    if (st.isSymbolicLink() || !st.isDirectory()) storageError('INVALID_STORE_DIRECTORY')
  }
  const finalStat = fs.lstatSync(resolvedDir, { throwIfNoEntry: false, bigint: true })
  const checkedStat = fs.lstatSync(current, { throwIfNoEntry: false, bigint: true })
  if (
    !finalStat
    || !checkedStat
    || finalStat.isSymbolicLink()
    || !finalStat.isDirectory()
    || finalStat.dev !== checkedStat.dev
    || finalStat.ino !== checkedStat.ino
  ) {
    storageError('INVALID_STORE_DIRECTORY')
  }
  return { exists: true }
}
const exists = (file) => Boolean(fs.lstatSync(file, { throwIfNoEntry: false }))

// Prior file-store readers expect a bare SQLite binding in this marker and reject the
// tagged form. A pre-epoch reader therefore cannot silently resume a frozen file graph.
const fileReleaseTag = 'files-compatibility-v1\n'
function fileRelease(marker, binding, acceptedBindings = null) {
  privateFile(marker)
  const body = fs.readFileSync(marker, 'utf8')
  const allowed = acceptedBindings instanceof Set
    ? acceptedBindings
    : new Set([binding])
  for (const candidate of allowed) {
    if (body === candidate + '\n') {
      return { matchedBinding: candidate, release: null }
    }
  }
  if (!body.startsWith(fileReleaseTag)) storageError('WORKFLOW_STORAGE_IDENTITY_MISMATCH')
  const value = JSON.parse(body.slice(fileReleaseTag.length))
  if (!value || !allowed.has(value.binding) || !value.release) storageError('WORKFLOW_STORAGE_IDENTITY_MISMATCH')
  return { matchedBinding: value.binding, release: value.release }
}
function writeMarkerAtomically(directory, marker, contents) {
  const pending = path.join(directory, '.workflow-file-release-pending')
  if (exists(pending)) { privateFile(pending); fs.unlinkSync(pending) }
  const fd = fs.openSync(pending, 'wx', 0o600)
  let renamed = false
  try {
    try {
      fs.writeFileSync(fd, contents)
      fs.fsyncSync(fd)
    } finally { fs.closeSync(fd) }
    atomicRename(pending, marker)
    renamed = true
    syncDir(directory)
  } finally {
    if (!renamed) {
      try { fs.unlinkSync(pending) } catch {}
    }
  }
}

export function hasFrozenWorkflow({ directory }, storage) {
  return storage ? storage.db.q('PRAGMA user_version').get().user_version === 2 : exists(path.join(directory, markerName))
}

export function admitWorkflowRelease({ projectRoot, storageRoot = projectRoot, directory, platform = process.platform }, storage, installed, { checkOnly = false, readOnly = false, beforeFirstFreeze } = {}) {
  const effectiveReadOnly = Boolean(readOnly || storage?.readOnly || storage?.db?.readOnly)
  if (effectiveReadOnly && !checkOnly) {
    storageError('WORKFLOW_STORAGE_READ_ONLY')
  }
  if (storage) {
    const db = storage.db
    db.check()
    const read = () => {
      const load = () => {
        if (db.q('PRAGMA user_version').get().user_version === 1) return undefined
        const value = db.q('SELECT workflow_release AS release FROM instance WHERE id=1').get()?.release
        if (!value) storageError('WORKFLOW_FROZEN_RELEASE_MISSING')
        return JSON.parse(value)
      }
      return typeof db.withReadSnapshot === 'function' ? db.withReadSnapshot(load) : load()
    }
    if (!needsReleaseUpdate(read(), installed) || checkOnly) return
    // Recheck under the writer lock. The schema flag also fences pre-epoch readers.
    return db.transaction(() => {
      const saved = read()
      if (!needsReleaseUpdate(saved, installed)) return
      if (!saved) {
        beforeFirstFreeze?.()
        db.db.exec('ALTER TABLE instance ADD COLUMN workflow_release TEXT; PRAGMA user_version=2')
      }
      db.q('UPDATE instance SET workflow_release=? WHERE id=1').run(JSON.stringify(installed))
    })
  }
  const probeReadOnly = Boolean(checkOnly || effectiveReadOnly)
  const marker = path.join(directory, markerName)
  const binding = storageBinding(storageRoot, directory, platform, { readOnly: probeReadOnly })
  const acceptedBindings = legacyStorageBindings(storageRoot, directory, platform, { readOnly: probeReadOnly })
  if (probeReadOnly) {
    // OC R9 #6: checkOnly / readOnly MUST NEVER create or lock `.workflow-open.lock`!
    const savedInfo = exists(marker) ? fileRelease(marker, binding, acceptedBindings) : null
    const saved = savedInfo ? savedInfo.release : undefined
    if (saved === null || exists(path.join(directory, 'workflow.sqlite')) || exists(path.join(directory, '.workflow-init-v1')))
      storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
    needsReleaseUpdate(saved, installed)
    return
  }
  return withStorageLock(path.join(directory, '.workflow-open.lock'), false, 3000, 'WORKFLOW_STORAGE_INITIALIZATION_BUSY', () => {
    const savedInfo = exists(marker) ? fileRelease(marker, binding, acceptedBindings) : null
    const saved = savedInfo ? savedInfo.release : undefined
    if (saved === null || exists(path.join(directory, 'workflow.sqlite')) || exists(path.join(directory, '.workflow-init-v1')))
      storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
    const needsUpgradeBinding = Boolean(savedInfo && savedInfo.matchedBinding !== binding)
    const needsUpdate = needsReleaseUpdate(saved, installed)
    if ((!needsUpdate && !needsUpgradeBinding) || checkOnly) return
    if (!saved) beforeFirstFreeze?.()
    const nextRelease = needsUpdate ? installed : saved
    writeMarkerAtomically(directory, marker, fileReleaseTag + JSON.stringify({ binding, release: nextRelease }) + '\n')
  })
}

function writeFormatMarkerAtomically(directory, formatMarker) {
  const pending = path.join(directory, `.workflow-format-${process.pid}-${randomUUID()}.tmp`)
  let fd = openNoFollow(pending, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600)
  let renamed = false
  try {
    try {
      fs.writeFileSync(fd, 'files-format-v1\n')
      fs.fsyncSync(fd)
    } finally {
      const cur = fd
      fd = null
      fs.closeSync(cur)
    }
    atomicRename(pending, formatMarker)
    renamed = true
    syncDir(directory)
  } finally {
    if (!renamed) {
      try { fs.unlinkSync(pending) } catch {}
    }
  }
}

const LEGACY_WORKFLOW_FILES = new Set([
  'dynamic-context.json',
  'transaction-graph.json',
  'graph.json',
  'lifecycle.json',
  'ledger.json',
  'planning-rules.json',
  'blockage-control.json',
  '.workflow-file-release-pending',
  formatMarkerName,
])

const LEGACY_WORKFLOW_DIRS = new Set([
  'revisions',
  'execution-view-v1',
  'planning-history',
  'context-material',
  'flow-proposals',
  'suspensions',
  'directory-snapshots',
  'blockage',
  'attempts',
  'plans',
  'runs',
])

function isLegacyDirName(name) {
  // OC R8 #2: Ephemeral `.unitflow-probe-*` directories MUST NOT count as
  // pre-existing user files-mode state (they are transient confinement probes).
  return LEGACY_WORKFLOW_DIRS.has(name) || name.startsWith('attempt_') || name.startsWith('.blobs-tx-pins-')
}

function isLegacyFileName(name) {
  if (LEGACY_WORKFLOW_FILES.has(name)) return true
  if (name === '.workflow-ledgers.json') return true
  if (/^unit-rules-[a-f0-9]{48}\.json$/.test(name)) return true
  if (/^damaged-graph-[a-f0-9-]{36}\.json$/.test(name)) return true
  if (name === 'flow-journal.sqlite' || name.startsWith('flow-journal.sqlite-')) return true
  if (
    name.startsWith('.direct-execution.lock')
    || name.startsWith('.transaction-graph.lock')
    || /^\.transaction-graph-.*\.tmp$/.test(name)
    || /^\.workflow(?:-.*)?\.lease(?:\.|$)/.test(name)
    || name.startsWith('.private-empty')
    || name.startsWith('.empty-mask')
    || name.startsWith('.exclusive-publish')
    || name.startsWith('.blobs-tx.lock')
    || name.startsWith('.blobs-tx.epoch')
  ) {
    return true
  }
  return false
}

function isLegacyArtifactEntry(directory, entry) {
  const { name } = entry
  if (name === 'native-sessions') {
    const fullPath = path.join(directory, name)
    const st = lstatOrNull(fullPath)
    if (!st || !st.isDirectory() || st.isSymbolicLink()) return false
    return fs.readdirSync(fullPath).length > 0
  }
  if (isLegacyDirName(name)) {
    if (entry.isDirectory()) return true
    if (entry.isFile() || entry.isSymbolicLink()) return false
    return Boolean(lstatOrNull(path.join(directory, name))?.isDirectory())
  }
  if (isLegacyFileName(name)) {
    if (entry.isFile()) return true
    if (entry.isDirectory() || entry.isSymbolicLink()) return false
    return Boolean(lstatOrNull(path.join(directory, name))?.isFile())
  }
  return false
}

function selectDatabase(directory, storageRoot, storageFormat, binding, platform = process.platform, { readOnly = false } = {}) {
  const marker = path.join(directory, markerName)
  const formatMarker = path.join(directory, formatMarkerName)
  const file = path.join(directory, 'workflow.sqlite')
  const staging = path.join(directory, '.workflow-init-v1')
  const acceptedBindings = legacyStorageBindings(storageRoot, directory, platform, { readOnly })
  const defaultLedgerBindings = defaultLedgerBindingSet(storageRoot, directory, platform, { readOnly })
  const options = { acceptedBindings, defaultLedgerBindings, readOnly, platform }
  const openLockPath = path.join(directory, '.workflow-open.lock')
  function openMarked(holdsOpenLock = false) {
    const markerInfo = fileRelease(marker, binding, acceptedBindings)
    if (markerInfo.release !== null) {
      if (storageFormat === 'sqlite' || exists(file) || exists(staging)) storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
      if (!readOnly && markerInfo.matchedBinding !== binding) {
        const upgradeFilesMarker = () => {
          const latest = fileRelease(marker, binding, acceptedBindings)
          if (latest.release === null || exists(file) || exists(staging)) storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
          if (latest.matchedBinding !== binding) {
            writeMarkerAtomically(
              directory,
              marker,
              fileReleaseTag + JSON.stringify({ binding, release: latest.release }) + '\n',
            )
          }
        }
        if (holdsOpenLock) upgradeFilesMarker()
        else withStorageLock(openLockPath, false, 3000, 'WORKFLOW_STORAGE_INITIALIZATION_BUSY', upgradeFilesMarker)
      }
      return null
    }
    if (!exists(file)) storageError('WORKFLOW_STORAGE_DATABASE_MISSING')
    if (exists(formatMarker)) storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
    if (storageFormat === 'files') storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
    if (!readOnly && markerInfo.matchedBinding !== binding) {
      const upgradeSqliteMarker = () => {
        const latest = fileRelease(marker, binding, acceptedBindings)
        if (latest.release !== null) storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
        if (!exists(file)) storageError('WORKFLOW_STORAGE_DATABASE_MISSING')
        const db = new WorkflowDatabase(directory, binding, options)
        try {
          if (latest.matchedBinding !== binding) {
            writeMarkerAtomically(directory, marker, binding + '\n')
          }
          return db
        } catch (error) {
          try { db.close() } catch {}
          throw error
        }
      }
      return holdsOpenLock
        ? upgradeSqliteMarker()
        : withStorageLock(openLockPath, false, 3000, 'WORKFLOW_STORAGE_INITIALIZATION_BUSY', upgradeSqliteMarker)
    }
    return new WorkflowDatabase(directory, binding, options)
  }
  if (exists(marker) && !exists(staging)) return openMarked(false)
  const normDir = (platform === 'win32' || platform === 'darwin')
    ? storePathKey(directory, platform, { readOnly })
    : directory
  const normRoot = (platform === 'win32' || platform === 'darwin')
    ? storePathKey(storageRoot, platform, { readOnly })
    : storageRoot
  const winPairs = windowsLegacyPathVariants(storageRoot, directory, platform, { readOnly })
  const witnessFiles = [...defaultLedgerBindings].map(hash =>
    path.join(storageRoot, '.opencode', 'workflow-witnesses-v1', hash, 'witness.json'),
  )
  const myScopeBindings = new Set([
    witnessDirectoryBinding(directory, platform, { readOnly }),
    ...witnessDirectoryLegacyBindings(storageRoot, directory, platform, [], { readOnly }),
  ])
  const witnessBaseDir = path.join(storageRoot, '.opencode', 'workflow-witnesses-v1')
  function hasLegacy() {
    for (const candidateWitness of witnessFiles) {
      const st = lstatOrNull(candidateWitness)
      if (st && st.isFile() && !st.isSymbolicLink()) return true
    }
    // OC R6 P1 #3 + OC R7 P2 #7 + Pi R6 #5, #8 + DSH R9 #10:
    // Scan `<storageRoot>/.opencode/workflow-witnesses-v1/` propagating ALL
    // non-ENOENT I/O errors (like EIO) and matching `<hash>/witness.json` ONLY
    // when it belongs to THIS `directory` (default witness binding for THIS
    // directory, OR `<hash>/scope.json` matches THIS directory's scope bindings,
    // OR `scope.json` is absent AND `<hash>` matches a known filename in THIS
    // directory). Session A's named witness NEVER hijacks empty sibling Session B!
    const witnessBaseStat = lstatOrNull(witnessBaseDir)
    if (witnessBaseStat && witnessBaseStat.isDirectory() && !witnessBaseStat.isSymbolicLink()) {
      let baseEntries
      try {
        baseEntries = fs.readdirSync(witnessBaseDir, { withFileTypes: true })
      } catch (error) {
        if (error?.code !== 'ENOENT') throw error
        baseEntries = []
      }
      let knownDirBindings = null
      const getKnownDirBindings = () => {
        if (knownDirBindings) return knownDirBindings
        knownDirBindings = new Set()
        let dirNames
        try {
          dirNames = fs.readdirSync(directory)
        } catch (error) {
          if (error?.code !== 'ENOENT') throw error
          return knownDirBindings
        }
        const dirCi = isDirectoryCaseInsensitive(directory, { platform, readOnly })
        for (const name of dirNames) {
          const candidates = dirCi ? new Set([name, name.toLowerCase()]) : new Set([name])
          for (const candidateName of candidates) {
            if (!/^[a-z][a-z0-9.-]{0,63}$/.test(candidateName)) continue
            knownDirBindings.add(
              sha256(JSON.stringify({ directory: normDir, file: candidateName, projectRoot: normRoot })),
            )
            for (const [r, d] of winPairs) {
              knownDirBindings.add(
                sha256(JSON.stringify({ directory: d, file: candidateName, projectRoot: r })),
              )
            }
          }
        }
        return knownDirBindings
      }
      for (const entry of baseEntries) {
        if (entry.isSymbolicLink()) continue
        const subDir = path.join(witnessBaseDir, entry.name)
        let isDir = entry.isDirectory()
        if (!isDir && !entry.isFile()) {
          const subStat = lstatOrNull(subDir)
          if (!subStat || subStat.isSymbolicLink() || !subStat.isDirectory()) continue
          isDir = true
        }
        if (!isDir) continue
        const witnessFile = path.join(subDir, 'witness.json')
        const witnessStat = lstatOrNull(witnessFile)
        if (!witnessStat || !witnessStat.isFile() || witnessStat.isSymbolicLink()) continue
        // 1. Default witness binding for THIS directory (dynamic-context.json / task-graph.json).
        if (defaultLedgerBindings.has(entry.name)) return true
        // 2. Scoped witness metadata (`scope.json`) belonging to THIS directory.
        const scope = readWitnessScopeFile(subDir)
        if (scope) {
          const matchesSelf = myScopeBindings.has(scope.directoryBinding)
            || (Array.isArray(scope.legacyDirectoryBindings)
              && scope.legacyDirectoryBindings.some(b => myScopeBindings.has(b)))
          if (matchesSelf) return true
          continue
        }
        // 3. Pre-upgrade witness without `scope.json`: match ONLY if `<hash>`
        //    matches a known filename present in THIS directory.
        if (getKnownDirBindings().has(entry.name)) return true
      }
    }
    // Recognize only genuine legacy workflow records, directories, leases, and
    // privacy probes with matching file/directory entry types — never arbitrary
    // unrelated files (such as README.txt or a plain regular file named `runs`).
    return fs.readdirSync(directory, { withFileTypes: true }).some(entry => isLegacyArtifactEntry(directory, entry))
  }
  if (readOnly) {
    // Pi R8 #3: readOnly open NEVER acquires `.workflow-open.lock`, NEVER creates
    // `workflow.sqlite` / `.workflow-storage-v1` / `.workflow-format-v1` / `.workflow-init-v1`!
    const staged = exists(staging)
    if (staged) {
      if (!fs.lstatSync(staging).isDirectory()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      if (storageFormat === 'files') storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
      storageError('WORKFLOW_STORAGE_INITIALIZATION_INCOMPLETE')
    }
    if (exists(file)) {
      if (storageFormat === 'files') storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
      storageError('WORKFLOW_STORAGE_INITIALIZATION_INCOMPLETE')
    }
    if (exists(formatMarker)) {
      privateFile(formatMarker)
      if (storageFormat === 'sqlite') storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
      return null
    }
    if (storageFormat === 'files') return null
    if (storageFormat === 'sqlite') {
      if (hasLegacy()) storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
      storageError('WORKFLOW_STORAGE_DATABASE_MISSING')
    }
    return null
  }
  if (!exists(file) && !exists(staging) && !exists(marker)) {
    if (exists(formatMarker)) {
      privateFile(formatMarker)
      if (storageFormat === 'sqlite') storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
      return null
    }
    if (storageFormat === 'sqlite' && hasLegacy()) {
      storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
    }
  }
  // Two processes may mount a conversation at once. The lock releases on process exit.
  // OC R8 #2 + Pi R7 P1 #1 + OC R9 #2: Both writable `files` AND writable `auto` opens
  // committing to files mode MUST acquire `.workflow-open.lock` and durably stamp
  // `.workflow-format-v1` (without touching `.workflow-storage-v1`) so a subsequent
  // `auto` open can NEVER flip to SQLite even if temporary entries disappear!
  // Distinguish lock-acquisition errors from errors thrown inside the locked critical
  // section (e.g. EACCES/EIO/ENOSPC stamping `.workflow-format-v1`), and NEVER admit
  // an unstamped writable files handle when `.workflow-format-v1` is absent!
  let enteredLock = false
  try {
    return withStorageLock(
      openLockPath,
      false,
      3000,
      'WORKFLOW_STORAGE_INITIALIZATION_BUSY',
      () => {
        enteredLock = true
        const staged = exists(staging)
        if (staged && !fs.lstatSync(staging).isDirectory()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
        if (storageFormat === 'files' && (staged || exists(file))) {
          storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
        }
        if (!exists(marker) && exists(file) && !staged)
          storageError('WORKFLOW_STORAGE_INITIALIZATION_INCOMPLETE')
        if (!exists(marker) && !staged) {
          if (exists(formatMarker)) {
            privateFile(formatMarker)
            if (storageFormat === 'sqlite') storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
            return null
          }
          if (storageFormat === 'files') {
            writeFormatMarkerAtomically(directory, formatMarker)
            return null
          }
          if (hasLegacy()) {
            if (storageFormat === 'sqlite') storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
            writeFormatMarkerAtomically(directory, formatMarker)
            return null
          }
        }
        if (exists(marker) && !staged) return openMarked(true)
        if (storageFormat === 'files') storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
        if (!staged) {
          fs.mkdirSync(staging, { mode: 0o700 })
          syncDir(directory)
        }
        // Only the unpublished files produced by this exact initialization protocol can be discarded.
        const pending = path.join(staging, 'binding')
        for (const name of fs.readdirSync(staging)) {
          if (
            ![
              'binding',
              'workflow.sqlite',
              'workflow.sqlite-wal',
              'workflow.sqlite-shm',
              'workflow.sqlite-journal'
            ].includes(name)
          )
            storageError('WORKFLOW_STORAGE_INITIALIZATION_INCOMPLETE')
          privateFile(path.join(staging, name))
        }
        if (!exists(marker)) {
          if (exists(file)) {
            // The main DB is already visible. Verify its identity before repairing the unpublished marker.
            const pendingBody = exists(pending) ? fs.readFileSync(pending, 'utf8') : null
            const pendingMatches = pendingBody !== null && [...acceptedBindings].some(b => pendingBody === b + '\n')
            if (!pendingMatches)
              storageError('WORKFLOW_STORAGE_INITIALIZATION_INCOMPLETE')
            const check = new WorkflowDatabase(directory, binding, options)
            check.close()
          } else {
            if (hasLegacy()) storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
            for (const name of fs.readdirSync(staging)) fs.unlinkSync(path.join(staging, name))
            const pf = fs.openSync(pending, 'wx', 0o600)
            try {
              fs.writeFileSync(pf, binding + '\n')
              fs.fsyncSync(pf)
            } finally {
              fs.closeSync(pf)
            }
            const prepared = new WorkflowDatabase(staging, binding, { create: true, platform })
            prepared.close()
            syncDir(staging)
            atomicRename(path.join(staging, 'workflow.sqlite'), file)
            syncDir(directory)
          }
          atomicRename(pending, marker)
          syncDir(directory)
        }
        const db = openMarked(true)
        try {
          fs.rmdirSync(staging)
          syncDir(directory)
          return db
        } catch (error) {
          try { db?.close() } catch {}
          throw error
        }
      }
    )
  } catch (error) {
    if (!enteredLock && isReadOnlyLockError(error)) {
      if (exists(file) || exists(staging)) {
        if (storageFormat === 'files') storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
        throw error
      }
      if (exists(marker)) return openMarked(false)
      if (exists(formatMarker)) {
        privateFile(formatMarker)
        if (storageFormat === 'sqlite') storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
        return null
      }
    }
    throw error
  }
}

function externalIdentity(storageRoot, binding) {
  return path.join(storageRoot, '.opencode', 'workflow-sqlite-v1', binding)
}
function verifyIdentityFile(file, binding, platform = process.platform) {
  if (!isRealPath(file, platform)) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
  privateFile(file)
  if (fs.readFileSync(file, 'utf8') !== binding + '\n') storageError('WORKFLOW_STORAGE_IDENTITY_MISMATCH')
}
function ensureExternalIdentity(storageRoot, directory, file, binding, platform = process.platform) {
  if (exists(file)) {
    verifyIdentityFile(file, binding, platform)
    return
  }
  const parent = path.dirname(file)
  checkDir(storageRoot, parent, { platform })
  withStorageLock(
    path.join(directory, '.workflow-open.lock'),
    false,
    3000,
    'WORKFLOW_STORAGE_INITIALIZATION_BUSY',
    () => {
      if (exists(file)) {
        verifyIdentityFile(file, binding, platform)
        return
      }
      const pending = path.join(parent, '.pending-' + binding)
      if (exists(pending)) {
        privateFile(pending)
        fs.unlinkSync(pending)
      }
      const fd = fs.openSync(pending, 'wx', 0o600)
      try {
        fs.writeFileSync(fd, binding + '\n')
        fs.fsyncSync(fd)
      } finally {
        fs.closeSync(fd)
      }
      atomicRename(pending, file)
      syncDir(parent)
    }
  )
}
export function openWorkflowStorage({
  projectRoot,
  storageRoot = projectRoot,
  directory,
  storageFormat = 'auto',
  platform = process.platform,
  readOnly = false,
}) {
  const dirCheck = checkDir(storageRoot, directory, { readOnly, platform })
  const binding = storageBinding(storageRoot, directory, platform, { readOnly })
  const acceptedBindings = legacyStorageBindings(storageRoot, directory, platform, { readOnly })
  const identity = externalIdentity(storageRoot, binding)
  const knownIdentity = exists(identity)
  const legacyIdentities = []
  if (!dirCheck.exists) {
    // Pi R8 #3: Absent store directory opened readOnly — verify no orphaned
    // SQLite external identity exists, fail closed if sqlite requested, else null!
    if (knownIdentity) {
      verifyIdentityFile(identity, binding, platform)
      storageError('WORKFLOW_STORAGE_DATABASE_MISSING')
    }
    for (const candidateBinding of acceptedBindings) {
      if (candidateBinding === binding) continue
      const candidateIdentity = externalIdentity(storageRoot, candidateBinding)
      if (exists(candidateIdentity)) {
        verifyIdentityFile(candidateIdentity, candidateBinding, platform)
        storageError('WORKFLOW_STORAGE_DATABASE_MISSING')
      }
    }
    if (storageFormat === 'sqlite') storageError('WORKFLOW_STORAGE_DATABASE_MISSING')
    return null
  }
  const dirStat = fs.lstatSync(directory, { bigint: true })
  const dirDev = dirStat.dev
  const dirIno = dirStat.ino
  const inodeKey = `${dirDev}:${dirIno}`
  const registryKey = storePathKey(directory, platform, { readOnly })
  // Pi R7 P1 #2 + Pi R8 #3: Key & validate writable `instances` by BOTH canonical
  // key AND directory `(dev, ino)` so distinct case-sensitive directories (`Jobs`
  // vs `jobs`) NEVER alias, AND NEVER return a cached writable handle to a
  // `readOnly: true` caller (or register a read-only handle in the writer cache)!
  if (!readOnly) {
    const bucket = instances.get(registryKey)
    const existing = instancesByInode.get(inodeKey)
      ?? (Array.isArray(bucket) ? bucket.find(h => h.dirDev === dirDev && h.dirIno === dirIno) : null)
    if (existing) {
      if (storageFormat === 'files') storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
      if (existing.binding !== binding) storageError('WORKFLOW_STORAGE_IDENTITY_MISMATCH')
      existing.db.check()
      existing.users++
      return existing
    }
  }
  if (knownIdentity) {
    verifyIdentityFile(identity, binding, platform)
    if (!exists(path.join(directory, 'workflow.sqlite'))) storageError('WORKFLOW_STORAGE_DATABASE_MISSING')
    if (!exists(path.join(directory, markerName))) storageError('WORKFLOW_STORAGE_IDENTITY_MARKER_MISSING')
  }
  // OC R6 P2 #9: ALWAYS scan acceptedBindings for leftover legacy external
  // identity files — even when canonical `identity` ALREADY exists — so an
  // interrupted Windows upgrade finishes retiring legacy identities idempotently!
  for (const candidateBinding of acceptedBindings) {
    if (candidateBinding === binding) continue
    const candidateIdentity = externalIdentity(storageRoot, candidateBinding)
    if (exists(candidateIdentity)) {
      verifyIdentityFile(candidateIdentity, candidateBinding, platform)
      if (!exists(path.join(directory, 'workflow.sqlite'))) storageError('WORKFLOW_STORAGE_DATABASE_MISSING')
      if (!exists(path.join(directory, markerName))) storageError('WORKFLOW_STORAGE_IDENTITY_MARKER_MISSING')
      legacyIdentities.push(candidateIdentity)
    }
  }
  const db = selectDatabase(directory, storageRoot, storageFormat, binding, platform, { readOnly })
  if (!db) return null
  if (readOnly) {
    // Pi R8 #3: Return an isolated read-only handle without writing external
    // identities, retiring legacy files, or polluting the writable instance cache!
    let closed = false
    return {
      db,
      binding,
      directory: path.resolve(directory),
      dirDev,
      dirIno,
      canonicalKey: registryKey,
      readOnly: true,
      users: 1,
      backup() {
        storageError('WORKFLOW_STORAGE_READ_ONLY')
      },
      async backupAtBoundary() {
        return undefined
      },
      async flushBackup() {
        return undefined
      },
      close() {
        if (!closed) {
          closed = true
          db.close()
        }
      },
    }
  }
  try {
    ensureExternalIdentity(storageRoot, directory, identity, binding, platform)
    for (const legacyIdentityFile of legacyIdentities) {
      try {
        fs.unlinkSync(legacyIdentityFile)
        syncDir(path.dirname(legacyIdentityFile))
      } catch (error) {
        if (error?.code !== 'ENOENT') throw error
      }
    }
    function hasDurableRecords() {
      if (
        db.q('SELECT 1 FROM files LIMIT 1').get()
        || (db.hasTombstonesTable && db.q('SELECT 1 FROM blob_tombstones LIMIT 1').get())
        || db.q('SELECT 1 FROM streams LIMIT 1').get()
        || db.q('SELECT 1 FROM state_history LIMIT 1').get()
        || db.q('PRAGMA user_version').get().user_version === 2
      ) {
        return true
      }
      const flowTables = db.q("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'flow_%'").all()
      for (const { name } of flowTables) {
        if (/^flow_[a-z_]+$/.test(name) && db.q(`SELECT 1 FROM "${name}" LIMIT 1`).get()) return true
      }
      return false
    }
    function sampleInitialBackupWatermark() {
      db.db.exec('BEGIN')
      try {
        // Acquire a single consistent WAL read snapshot so changeWatermark() and
        // hasDurableRecords() observe the exact same commit boundary.
        db.q('SELECT 1 FROM instance LIMIT 1').get()
        const wm = db.changeWatermark()
        return hasDurableRecords() ? null : wm
      } finally {
        if (db.db.isTransaction) db.db.exec('ROLLBACK')
      }
    }
    let current,
      backedUp = sampleInitialBackupWatermark()
    const retryable = error => ['WORKFLOW_BACKUP_CHECKPOINT_BUSY', 'WORKFLOW_BACKUP_SNAPSHOT_CHANGED'].includes(error.code)
    function capture(closing) {
      return new Promise((resolve, reject) => {
        const worker = new Worker(new URL('./workflow-backup-worker.mjs', import.meta.url), {
          workerData: { directory, binding, closing }, execArgv: []
        })
        let result
        worker.once('message', value => { result = value })
        worker.once('error', reject)
        worker.once('exit', code => {
          if (code || !result || result.error)
            reject(Object.assign(Error(result?.message ?? 'Backup worker exited'), { code: result?.error ?? 'WORKFLOW_BACKUP_FAILED' }))
          else resolve(result.result)
        })
      })
    }
    async function drain(closing) {
      let result, retries = 0
      while (backedUp !== db.changeWatermark()) {
        const target = db.changeWatermark()
        try {
          result = await capture(closing)
          backedUp = target
          retries = 0
        } catch (error) {
          if (!retryable(error) || ++retries >= 4) throw error
          await delay(20 * retries)
        }
      }
      return result
    }
    const unregisterHandle = target => {
      if (instancesByInode.get(inodeKey) === target) instancesByInode.delete(inodeKey)
      const list = instances.get(registryKey)
      if (Array.isArray(list)) {
        const idx = list.indexOf(target)
        if (idx !== -1) list.splice(idx, 1)
        if (list.length === 0) instances.delete(registryKey)
      }
    }
    const handle = {
      db,
      binding,
      directory: path.resolve(directory),
      dirDev,
      dirIno,
      canonicalKey: registryKey,
      users: 1,
      backup: () => {
        const target = db.changeWatermark()
        const result = backupWorkflow(db)
        backedUp = target
        return result
      },
      async backupAtBoundary() {
        let result
        while (current || backedUp !== db.changeWatermark()) {
          current ??= drain().finally(() => { current = null })
          result = await current
        }
        return result
      },
      async flushBackup() {
        // A background pass may have used its retries during active graph writes.
        // Retry under the longer SQLite wait once the caller has drained its work.
        try { await current } catch (error) { if (!retryable(error)) throw error }
        while (current || backedUp !== db.changeWatermark()) {
          current ??= drain(true).finally(() => { current = null })
          await current
        }
      },
      close() {
        if (--this.users === 0) {
          unregisterHandle(this)
          db.close()
        }
      }
    }
    let list = instances.get(registryKey)
    if (!Array.isArray(list)) instances.set(registryKey, (list = []))
    list.push(handle)
    instancesByInode.set(inodeKey, handle)
    return handle
  } catch (error) {
    const curByInode = instancesByInode.get(inodeKey)
    if (curByInode?.db === db) instancesByInode.delete(inodeKey)
    const list = instances.get(registryKey)
    if (Array.isArray(list)) {
      const idx = list.findIndex(item => item.db === db)
      if (idx !== -1) list.splice(idx, 1)
      if (list.length === 0) instances.delete(registryKey)
    }
    try { db.close() } catch {}
    throw error
  }
}
const RESERVED_STORAGE_ROOTS = new Set([
  'media-pins',
  'recovery',
  'backups',
  '.workflow-init-v1',
  '.workflow-ledger',
  '.workflow-ledgers.json',
  '.blobs-tx.lock',
  '.blobs-tx.epoch',
  '.unitflow-bookmarks',
  '.unitflow-windows-grants',
  '.unitflow-launcher-cache',
])

const RESERVED_STORAGE_FILES = new Set([
  '.workflow-storage-v1',
  formatMarkerName,
  '.workflow-file-release-pending',
  '.private-empty',
  '.empty-mask',
])

export function isReservedPhysicalStorageKey(rawKey, options = {}) {
  if (typeof rawKey !== 'string') return false
  const platform = typeof options === 'string' ? options : (options?.platform ?? process.platform)
  // Pi R11 #11: Normalize `\` to `/` ONLY on Windows; on POSIX a literal `\`
  // inside a basename (e.g. `backups\weekly.txt`, `dynamic-context.json\notes.txt`)
  // is a filename character, NOT a directory separator!
  const norm = (platform === 'win32' ? rawKey.replaceAll('\\', '/') : rawKey).replace(/^\/+|\/+$/g, '')
  if (!norm) return false
  const parts = norm.split('/')
  const first = parts[0].toLowerCase()
  if (
    RESERVED_STORAGE_ROOTS.has(first)
    || first.startsWith('.blobs-tx.lock')
    || first.startsWith('.blobs-tx.epoch')
    || first.startsWith('.blobs-tx-pins-')
    || first.startsWith('.unitflow-probe-')
    || first.startsWith('.unitflow-launcher-cache-')
    || first.startsWith('.unitflow-windows-launcher')
    || first.startsWith('.unitflow-windows-grants')
  ) {
    return true
  }
  if (
    RESERVED_STORAGE_FILES.has(first)
    || first.startsWith('.private-empty')
    || first.startsWith('.empty-mask')
    || first.startsWith('.workflow-')
    || first.startsWith('.direct-execution.lock')
    || first.startsWith('.transaction-graph')
    || /^\.workflow(?:-.*)?\.lease(?:\.|$)/.test(first)
    || first.startsWith('.restore-')
    || first.startsWith('.backup.lock')
    || first.startsWith('damaged-graph-')
    || first.startsWith('.damaged-graph-')
  ) {
    return true
  }
  for (const rawPart of parts) {
    const part = rawPart.toLowerCase()
    if (part.includes('.sqlite')) return true
    if (part.startsWith('damaged-graph-') || part.startsWith('.damaged-graph-')) return true
    if (/^\.(?:tmp-|convert-.*\.tmp$|manifest-|snapshot-|pending-|backup\.lock|exclusive-publish|restore-)/.test(part)) return true
  }
  return false
}

export function assertLogicalStorageKey(rawKey, options = {}) {
  if (isReservedPhysicalStorageKey(rawKey, options)) storageError('WORKFLOW_STORAGE_RESERVED_PATH')
  return rawKey
}

function assertNoSymlinkPathComponents(rootDir, rawFile, resolvedFile, pathApi = path, platform = process.platform) {
  const rel = relativeWithin(rootDir, resolvedFile, platform)
  if (rel) {
    const pr = pathApi.parse(rootDir)
    const pf = pathApi.parse(resolvedFile)
    const sepRe = platform === 'win32' ? /[\\/]+/ : /\/+/
    const rSegs = pr.root ? rootDir.slice(pr.root.length).split(sepRe).filter(Boolean) : []
    const fSegs = pf.root ? resolvedFile.slice(pf.root.length).split(sepRe).filter(Boolean) : []
    const resolvedPrefix = pf.root
      ? (rSegs.length ? pathApi.join(pf.root, ...fSegs.slice(0, rSegs.length)) : pf.root)
      : rootDir
    if (resolvedPrefix !== rootDir && pf.root) {
      let prefixCursor = pf.root
      for (const seg of fSegs.slice(0, rSegs.length)) {
        prefixCursor = pathApi.join(prefixCursor, seg)
        const st = fs.lstatSync(prefixCursor, { throwIfNoEntry: false })
        if (!st) break
        if (st.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
        if (!st.isDirectory()) break
      }
    }
    let cursor = resolvedPrefix
    for (const part of rel.split(pathApi.sep).filter(Boolean)) {
      cursor = pathApi.join(cursor, part)
      const st = fs.lstatSync(cursor, { throwIfNoEntry: false })
      if (!st) break
      if (st.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      if (!st.isDirectory()) break
    }
  }
  const sameResolved = platform === 'win32'
    ? rawFile.toLowerCase() === resolvedFile.toLowerCase()
    : rawFile === resolvedFile
  if (!sameResolved) {
    const prefix = rootDir.endsWith(pathApi.sep) ? rootDir : rootDir + pathApi.sep
    const matchesPrefix = platform === 'win32'
      ? rawFile.toLowerCase().startsWith(prefix.toLowerCase())
      : rawFile.startsWith(prefix)
    let cursor
    let rest
    if (matchesPrefix) {
      cursor = rootDir
      rest = rawFile.slice(prefix.length)
    } else {
      const parsedRoot = pathApi.parse(rawFile).root
      cursor = parsedRoot
      rest = rawFile.slice(parsedRoot.length)
    }
    for (const seg of rest.split(platform === 'win32' ? /[\\/]+/ : /\/+/)) {
      if (!seg || seg === '.') continue
      if (seg === '..') {
        cursor = pathApi.dirname(cursor)
        continue
      }
      cursor = pathApi.join(cursor, seg)
      let st = null
      try {
        st = fs.lstatSync(cursor, { throwIfNoEntry: false })
      } catch (error) {
        if (error?.code !== 'ENOTDIR') throw error
      }
      if (st?.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    }
  }
}

function locationOptionsFrom(opts) {
  if (!opts || typeof opts !== 'object') return undefined
  if (!opts.db && !opts.filesMode && !opts.platform && !opts.directory) return undefined
  return {
    ...(opts.db ? { db: opts.db } : {}),
    ...(opts.directory ? { directory: opts.directory } : {}),
    ...(opts.platform ? { platform: opts.platform } : {}),
    ...(opts.filesMode ? { filesMode: true } : {}),
  }
}

export function workflowLocation(file, { platform, registry = instances, db = null, directory = null, filesMode = false } = {}) {
  if (typeof file !== 'string' || file.includes('\0'))
    return
  // OC R10 #1: Explicit files-mode callers without a bound SQLite db MUST NEVER
  // consult the global SQLite writer registry!
  if (filesMode && !db) return
  const effectivePlatform = platform ?? db?.platform ?? process.platform
  const isPosixShaped = file.startsWith('/')
  const pathApi = effectivePlatform === 'win32' && !isPosixShaped ? path.win32 : path
  const normalizedInput = effectivePlatform === 'win32' && !isPosixShaped ? ordinaryPath(file, 'win32') : file
  if (!pathApi.isAbsolute(normalizedInput)) return
  const resolved = effectivePlatform === 'win32' && !isPosixShaped
    ? ordinaryPath(pathApi.resolve(normalizedInput), 'win32')
    : pathApi.resolve(normalizedInput)
  const checkSymlinks = effectivePlatform === process.platform
  // OC R9 #1: When caller binds an explicit `db` handle (e.g. a standalone
  // read-only SQLite adapter's own `query_only=1` handle), resolve strictly
  // against THAT handle and NEVER fall back to the global writer registry!
  if (db) {
    const rawRoot = directory ?? db.directory
    if (typeof rawRoot !== 'string' || !rawRoot) return
    const normRoot = effectivePlatform === 'win32' && !rawRoot.startsWith('/')
      ? ordinaryPath(pathApi.resolve(ordinaryPath(rawRoot, 'win32')), 'win32')
      : pathApi.resolve(rawRoot)
    const rootCandidates = [normRoot]
    if (checkSymlinks) {
      try {
        const real = fs.realpathSync(normRoot)
        const normReal = effectivePlatform === 'win32' && !real.startsWith('/') ? ordinaryPath(real, 'win32') : real
        if (!rootCandidates.includes(normReal)) rootCandidates.push(normReal)
      } catch (error) {
        if (error?.code !== 'ENOENT' && error?.code !== 'ENOTDIR') throw error
      }
    }
    for (const rootDir of rootCandidates) {
      const rel = relativeWithin(rootDir, resolved, effectivePlatform)
      if (!rel) continue
      if (checkSymlinks) {
        assertNoSymlinkPathComponents(rootDir, normalizedInput, resolved, pathApi, effectivePlatform)
      }
      const canonicalFile = effectivePlatform === 'win32' || effectivePlatform === 'darwin'
        ? pathApi.join(rootDir, rel)
        : resolved
      return { db, name: logicalKey(rel, effectivePlatform), file: canonicalFile }
    }
    return
  }
  if (!registry.size) return
  let parent = pathApi.dirname(resolved)
  while (parent !== pathApi.dirname(parent)) {
    const rawHit = registry.get(storePathKey(parent, effectivePlatform, { readOnly: true }))
    let hit = null
    if (Array.isArray(rawHit)) {
      if (checkSymlinks || (effectivePlatform === 'darwin' && isPosixShaped)) {
        let pStat = null
        try {
          pStat = fs.lstatSync(parent, { throwIfNoEntry: false, bigint: true })
        } catch (err) {
          if (err?.code !== 'ENOTDIR') throw err
        }
        if (pStat && pStat.isDirectory() && !pStat.isSymbolicLink()) {
          hit = rawHit.find(item => item.dirDev === pStat.dev && item.dirIno === pStat.ino) ?? null
        }
      } else {
        hit = rawHit.find(item => item.directory === parent) ?? rawHit[0] ?? null
      }
    } else if (rawHit) {
      hit = rawHit
    } else if (registry === instances && (checkSymlinks || (effectivePlatform === 'darwin' && isPosixShaped)) && instancesByInode.size > 0) {
      let pStat = null
      try {
        pStat = fs.lstatSync(parent, { throwIfNoEntry: false, bigint: true })
      } catch (err) {
        if (err?.code !== 'ENOTDIR') throw err
      }
      if (pStat && pStat.isDirectory() && !pStat.isSymbolicLink()) {
        hit = instancesByInode.get(`${pStat.dev}:${pStat.ino}`) ?? null
      }
    }
    if (hit) {
      const keyPlatform = platform ?? hit.db?.platform ?? process.platform
      const rootDir = hit.directory ?? parent
      const rel = relativeWithin(rootDir, resolved, keyPlatform)
      if (!rel) return
      if (checkSymlinks) {
        assertNoSymlinkPathComponents(rootDir, normalizedInput, resolved, pathApi, keyPlatform)
      }
      const canonicalFile = (keyPlatform === 'win32' || keyPlatform === 'darwin') && hit.directory
        ? pathApi.join(rootDir, rel)
        : resolved
      return { db: hit.db, name: logicalKey(rel, keyPlatform), file: canonicalFile }
    }
    parent = pathApi.dirname(parent)
  }
}
function record(file, locationOptions) {
  const entry = workflowLocation(file, locationOptions)
  if (!entry) return
  assertLogicalStorageKey(entry.name, { platform: entry.db?.platform ?? locationOptions?.platform ?? process.platform })
  const info = entry.db.info(entry.name, { publicOnly: true })
  if (!info) {
    if (entry.db.hasTombstone?.(entry.name)) return undefined
    if (isManagedRecord(entry.name) && exists(entry.file)) storageError('WORKFLOW_STORAGE_UNTRACKED_FILE')
    return undefined
  }
  return { ...entry, info }
}
export function statFromInfo(info, opts) {
  const convert = opts?.bigint ? BigInt : Number
  const ino = convert(info.doc)
  const stamp = convert(info.updated)
  const ns = BigInt(info.updated) * 1000000n + BigInt(info.generation)
  return {
    dev: convert(0),
    ino,
    size: convert(info.size),
    nlink: convert(1),
    mtimeMs: stamp,
    ctimeMs: stamp,
    mtimeNs: ns,
    ctimeNs: ns,
    isFile: () => true,
    isSymbolicLink: () => false,
    isDirectory: () => false,
  }
}
function unlinkShadowedPhysicalFile(file, name, platform = process.platform) {
  assertLogicalStorageKey(name, { platform })
  const st = fs.lstatSync(file, { throwIfNoEntry: false })
  if (!st) return
  if (st.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
  if (!st.isFile()) return
  try {
    fs.unlinkSync(file)
    syncDir(path.dirname(file))
  } catch (error) {
    if (error.code !== 'ENOENT') throw error
  }
}
function hasTombstonedPhysicalAncestor(db, name) {
  if (!db?.hasTombstone || !db?.directory) return false
  const parts = name.split('/')
  let cursor = db.directory
  for (let i = 0; i < parts.length - 1; i++) {
    cursor = path.join(cursor, parts[i])
    const st = fs.lstatSync(cursor, { throwIfNoEntry: false })
    if (!st) return false
    if (st.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    if (!st.isDirectory()) {
      const ancestorKey = parts.slice(0, i + 1).join('/')
      if (st.isFile() && db.hasTombstone(ancestorKey)) return { path: cursor, key: ancestorKey }
      return false
    }
  }
  return false
}
export function writeStored(file, bytes, options) {
  const entry = workflowLocation(file, locationOptionsFrom(options))
  if (!entry) return null
  const entryPlatform = entry.db?.platform ?? options?.platform ?? process.platform
  assertLogicalStorageKey(entry.name, { platform: entryPlatform })
  entry.db.check?.()
  const parts = entry.name.split('/')
  for (let i = 1; i < parts.length; i++) {
    const ancestor = parts.slice(0, i).join('/')
    if (entry.db.info(ancestor, { publicOnly: true })) storageError('ENOTDIR')
  }
  const tombstonedAncestor = hasTombstonedPhysicalAncestor(entry.db, entry.name)
  if (!tombstonedAncestor) {
    const parentDir = path.dirname(entry.file)
    const parentStat = fs.lstatSync(parentDir, { throwIfNoEntry: false })
    if (parentStat && !parentStat.isSymbolicLink() && !parentStat.isDirectory()) {
      storageError('ENOTDIR')
    }
    if (parentStat && parentStat.isDirectory() && !isRealPath(parentDir, entryPlatform))
      storageError('WORKFLOW_STORAGE_DIRECTORY_CHANGED')
  }
  const exclusive = Boolean(options?.exclusive)
  const result = entry.db.transaction(() => {
    const tombstoned = Boolean(entry.db.hasTombstone?.(entry.name))
    const written = entry.db.put(entry.name, bytes, { ...options, publicBlob: true })
    if (tombstonedAncestor) {
      entry.db.onCommit(() => unlinkShadowedPhysicalFile(tombstonedAncestor.path, tombstonedAncestor.key, entryPlatform))
    } else if (!exclusive || tombstoned) {
      entry.db.onCommit(() => unlinkShadowedPhysicalFile(entry.file, entry.name, entryPlatform))
    }
    return written
  })
  return { ref: entry.file, sha256: result.sha }
}
export function readStored(file, encodingOrOptions, options = undefined) {
  const encoding = typeof encodingOrOptions === 'object' && encodingOrOptions !== null
    ? encodingOrOptions.encoding
    : encodingOrOptions
  const opts = typeof encodingOrOptions === 'object' && encodingOrOptions !== null
    ? encodingOrOptions
    : options
  const entry = workflowLocation(file, locationOptionsFrom(opts))
  if (entry) {
    assertLogicalStorageKey(entry.name, { platform: entry.db?.platform ?? opts?.platform ?? process.platform })
    const readSnapshot = () => {
      const info = entry.db.info(entry.name, { publicOnly: true })
      if (info) return { found: true, bytes: entry.db.range(info), tombstoned: false }
      return {
        found: false,
        bytes: null,
        tombstoned: Boolean(entry.db.hasTombstone?.(entry.name) || hasTombstonedPhysicalAncestor(entry.db, entry.name)),
      }
    }
    const { found, bytes, tombstoned } = typeof entry.db.withReadSnapshot === 'function'
      ? entry.db.withReadSnapshot(readSnapshot)
      : readSnapshot()
    if (found) return encoding ? bytes.toString(encoding) : bytes
    if (tombstoned) {
      throw Object.assign(new Error(`ENOENT: no such file or directory, open '${entry.file}'`), { code: 'ENOENT' })
    }
    if (isManagedRecord(entry.name) && exists(entry.file)) storageError('WORKFLOW_STORAGE_UNTRACKED_FILE')
  }
  return fs.readFileSync(file, encoding)
}
export function hasStored(file, options = undefined) {
  const entry = workflowLocation(file, locationOptionsFrom(options))
  if (entry) {
    assertLogicalStorageKey(entry.name, { platform: entry.db?.platform ?? options?.platform ?? process.platform })
    if (entry.db.info(entry.name, { publicOnly: true })) return true
    if (entry.db.hasTombstone?.(entry.name) || hasTombstonedPhysicalAncestor(entry.db, entry.name)) return false
    if (isManagedRecord(entry.name) && exists(entry.file)) storageError('WORKFLOW_STORAGE_UNTRACKED_FILE')
    return fs.existsSync(entry.file)
  }
  return fs.existsSync(file)
}
export function statStored(file, opts) {
  const entry = workflowLocation(file, locationOptionsFrom(opts))
  if (entry) {
    assertLogicalStorageKey(entry.name, { platform: entry.db?.platform ?? opts?.platform ?? process.platform })
    const info = entry.db.info(entry.name, { publicOnly: true })
    if (info) return statFromInfo(info, opts)
    if (entry.db.hasTombstone?.(entry.name) || hasTombstonedPhysicalAncestor(entry.db, entry.name)) {
      throw Object.assign(new Error(`ENOENT: no such file or directory, lstat '${entry.file}'`), { code: 'ENOENT' })
    }
    if (isManagedRecord(entry.name) && exists(entry.file)) storageError('WORKFLOW_STORAGE_UNTRACKED_FILE')
    return fs.lstatSync(entry.file, opts)
  }
  return fs.lstatSync(file, opts)
}
export function namesStored(dir, options = undefined) {
  const probe = typeof dir === 'string' && dir
    ? (dir.endsWith(path.sep) || dir.endsWith('/') ? dir + 'lookup' : dir + path.sep + 'lookup')
    : ''
  const entry = workflowLocation(probe, locationOptionsFrom(options))
  if (entry) {
    const entryPlatform = entry.db?.platform ?? options?.platform ?? process.platform
    const parent = path.posix.dirname(entry.name)
    if (parent !== '.' && isReservedPhysicalStorageKey(parent, { platform: entryPlatform })) {
      storageError('WORKFLOW_STORAGE_RESERVED_PATH')
    }
    const prefix = parent === '.' ? '' : parent + '/'
    const targetDir = path.dirname(entry.file)
    const native = fs.existsSync(targetDir) && fs.lstatSync(targetDir).isDirectory()
      ? fs.readdirSync(targetDir).filter(name => {
        const childKey = prefix + name
        if (isReservedPhysicalStorageKey(childKey, { platform: entryPlatform })) return false
        if (!entry.db.info(childKey, { publicOnly: true }) && entry.db.hasTombstone?.(childKey)) {
          const hasVirtualChild = typeof entry.db.hasPublicDirectory === 'function'
            ? entry.db.hasPublicDirectory(childKey)
            : Boolean(entry.db.q('SELECT 1 FROM files WHERE name >= ? AND name < ? LIMIT 1').get(childKey + '/', childKey + '0'))
          if (!hasVirtualChild) return false
        }
        return true
      })
      : []
    const logical = entry.db.list(parent, { publicOnly: true }).filter(name => !isReservedPhysicalStorageKey(prefix + name, { platform: entryPlatform }))
    return [...new Set([...native, ...logical])]
  }
  return fs.readdirSync(dir)
}
export function unlinkStored(file, options = undefined) {
  const entry = workflowLocation(file, locationOptionsFrom(options))
  if (entry) {
    const entryPlatform = entry.db?.platform ?? options?.platform ?? process.platform
    assertLogicalStorageKey(entry.name, { platform: entryPlatform })
    const tombstonedAncestor = Boolean(hasTombstonedPhysicalAncestor(entry.db, entry.name))
    const st = tombstonedAncestor ? null : fs.lstatSync(entry.file, { throwIfNoEntry: false })
    if (st?.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    if (st?.isDirectory()) storageError('EISDIR')
    entry.db.transaction(() => {
      const hasRow = Boolean(entry.db.info(entry.name, { publicOnly: true }))
      const tombstoned = Boolean(entry.db.hasTombstone?.(entry.name))
      if (!hasRow && tombstoned) {
        throw Object.assign(new Error(`ENOENT: no such file or directory, unlink '${entry.file}'`), { code: 'ENOENT' })
      }
      if (!hasRow && isManagedRecord(entry.name) && st) {
        storageError('WORKFLOW_STORAGE_UNTRACKED_FILE')
      }
      if (!hasRow && !st) {
        throw Object.assign(new Error(`ENOENT: no such file or directory, unlink '${entry.file}'`), { code: 'ENOENT' })
      }
      entry.db.remove(entry.name, { publicOnly: true })
      if (!tombstonedAncestor) {
        entry.db.onCommit(() => unlinkShadowedPhysicalFile(entry.file, entry.name, entryPlatform))
      }
    })
    return
  }
  return fs.unlinkSync(file)
}
export function storedEntry(file, options = undefined) {
  return record(file, locationOptionsFrom(options))
}

function expectedLegacyLedgerBinding(projectRoot, directory, fileName, platform = process.platform, { readOnly = false } = {}) {
  const normRoot = (platform === 'win32' || platform === 'darwin')
    ? storePathKey(projectRoot, platform, { readOnly })
    : projectRoot
  const normDir = (platform === 'win32' || platform === 'darwin')
    ? storePathKey(directory, platform, { readOnly })
    : directory
  return sha256(JSON.stringify({ directory: normDir, file: fileName, projectRoot: normRoot }))
}

function expectedUnnormalizedLedgerBinding(projectRoot, directory, fileName) {
  return sha256(JSON.stringify({ directory, file: fileName, projectRoot }))
}

/**
 * DSH R10 P1 #2: Check whether a surviving external files-mode witness exists on
 * disk at `<storageRoot>/.opencode/workflow-witnesses-v1/<binding>/witness.json`
 * for the exact `(storageRoot, directory, fileName)` (including legacy Windows
 * witness bindings). Propagates non-ENOENT I/O errors.
 */
export function hasSurvivingFilesWitness({
  storageRoot,
  directory,
  fileName,
  platform = process.platform,
  rawStorageRoot = null,
  rawDirectory = null,
  readOnly = false,
}) {
  if (
    typeof storageRoot !== 'string' || !storageRoot
    || typeof directory !== 'string' || !directory
    || typeof fileName !== 'string' || !fileName
  ) {
    return false
  }
  const useWinPathJoin = platform === 'win32' && !storageRoot.startsWith('/')
  const pathApi = useWinPathJoin ? path.win32 : path
  const witnessBaseDir = pathApi.join(storageRoot, '.opencode', 'workflow-witnesses-v1')
  const baseStat = lstatOrNull(witnessBaseDir)
  if (!baseStat) return false
  if (baseStat.isSymbolicLink() || !baseStat.isDirectory()) {
    storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
  }
  const bindings = new Set()
  const addPairBindings = (r, d) => {
    if (typeof r !== 'string' || !r || typeof d !== 'string' || !d) return
    bindings.add(expectedLegacyLedgerBinding(r, d, fileName, platform, { readOnly }))
    bindings.add(expectedUnnormalizedLedgerBinding(r, d, fileName))
    for (const [vr, vd] of windowsLegacyPathVariants(r, d, platform, { readOnly })) {
      bindings.add(expectedUnnormalizedLedgerBinding(vr, vd, fileName))
    }
  }
  addPairBindings(storageRoot, directory)
  if (rawStorageRoot && rawDirectory && (rawStorageRoot !== storageRoot || rawDirectory !== directory)) {
    addPairBindings(rawStorageRoot, rawDirectory)
  }
  try {
    const realRoot = lstatOrNull(storageRoot) ? fs.realpathSync(storageRoot) : null
    const realDir = lstatOrNull(directory) ? fs.realpathSync(directory) : null
    if (realRoot && realDir && (realRoot !== storageRoot || realDir !== directory)) {
      addPairBindings(realRoot, realDir)
    }
  } catch (error) {
    if (error?.code !== 'ENOENT' && error?.code !== 'ENOTDIR') throw error
  }
  for (const hash of bindings) {
    const witnessFile = pathApi.join(witnessBaseDir, hash, 'witness.json')
    const st = lstatOrNull(witnessFile)
    if (!st) continue
    if (st.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    return true
  }
  return false
}

export function hasSqliteLedgerRow(db, {
  storageRoot,
  directory,
  fileName,
  platform = process.platform,
  readOnly = Boolean(db?.readOnly),
}) {
  if (!db || typeof fileName !== 'string' || !fileName) return false
  const isPrimaryDefault = fileName === 'dynamic-context.json'
  const isLegacyEligible = isPrimaryDefault || fileName === 'task-graph.json'
  const stateName = isPrimaryDefault ? '.workflow-ledger/state' : `.workflow-ledger/named/${fileName}/state`
  const witnessName = isPrimaryDefault ? '.workflow-ledger/witness' : `.workflow-ledger/named/${fileName}/witness`
  if (db.info(stateName)?.origin === 'ledger' || db.info(witnessName)?.origin === 'ledger') {
    return true
  }
  if (!isLegacyEligible) return false
  const findLegacy = (relocated, rawKey, expectedKind) => {
    for (const key of [relocated, rawKey]) {
      const row = db.info(key)
      if (!row || row.origin !== 'legacy_ledger') continue
      if (db.q('SELECT 1 FROM versions WHERE kind=? AND doc=? LIMIT 1').get(expectedKind, row.doc)) {
        return { name: key, row }
      }
    }
    return null
  }
  const legacyWitness = findLegacy('.workflow-ledger/legacy/witness', 'graph/witness', 'witness')
  const legacyState = findLegacy('.workflow-ledger/legacy/state', 'graph/state', 'graph')
  if (!legacyWitness && !legacyState) return false
  if (legacyWitness) {
    const accepted = new Set([
      expectedLegacyLedgerBinding(storageRoot, directory, fileName, platform, { readOnly }),
      expectedUnnormalizedLedgerBinding(storageRoot, directory, fileName),
    ])
    for (const [r, d] of windowsLegacyPathVariants(storageRoot, directory, platform, { readOnly })) {
      accepted.add(expectedUnnormalizedLedgerBinding(r, d, fileName))
    }
    const siblingFileName = isPrimaryDefault ? 'task-graph.json' : 'dynamic-context.json'
    const siblingBindings = new Set([
      expectedLegacyLedgerBinding(storageRoot, directory, siblingFileName, platform, { readOnly }),
      expectedUnnormalizedLedgerBinding(storageRoot, directory, siblingFileName),
    ])
    for (const [r, d] of windowsLegacyPathVariants(storageRoot, directory, platform, { readOnly })) {
      siblingBindings.add(expectedUnnormalizedLedgerBinding(r, d, siblingFileName))
    }
    try {
      const parsed = JSON.parse(db.range(legacyWitness.row))
      if (parsed && typeof parsed === 'object' && typeof parsed.binding === 'string') {
        if (accepted.has(parsed.binding)) return true
        if (siblingBindings.has(parsed.binding)) return false
      }
      return true
    } catch (error) {
      if (!(error instanceof SyntaxError)) throw error
      return true
    }
  }
  return isPrimaryDefault
    || (db.info('.workflow-ledger/state')?.origin !== 'ledger' && db.info('.workflow-ledger/witness')?.origin !== 'ledger')
}

export function assertNoSurvivingFilesWitnessForSqliteLedger(db, {
  storageRoot,
  directory,
  fileName,
  platform = process.platform,
  rawStorageRoot = null,
  rawDirectory = null,
  readOnly = Boolean(db?.readOnly),
}) {
  if (!db) return
  if (hasSqliteLedgerRow(db, { storageRoot, directory, fileName, platform, readOnly })) return
  if (hasSurvivingFilesWitness({ storageRoot, directory, fileName, platform, rawStorageRoot, rawDirectory, readOnly })) {
    storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
  }
}

// The base graph plugin supplies path and policy validation. This adapter retains
// its synchronous CAS contract and stores the witness and graph in one transaction.
export function graphView(raw, options, db) {
  const platform = options.platform ?? process.platform
  const readOnly = Boolean(options.readOnly || raw.readOnly || db.readOnly)
  const pathApi = platform === 'win32' ? path.win32 : path
  const witness = typeof options.isWitness === 'boolean' ? options.isWitness : (options.fileName === 'witness.json')
  const ledgerFileName = options.ledgerFileName ?? (witness ? 'dynamic-context.json' : (options.fileName ?? pathApi.basename(raw.file)))
  if (typeof ledgerFileName === 'string' && isReservedLedgerFileName(ledgerFileName, { platform })) {
    storageError('WORKFLOW_STORAGE_RESERVED_PATH')
  }
  if (typeof ledgerFileName !== 'string' || !/^[a-z][a-z0-9.-]{0,63}$/.test(ledgerFileName)) {
    storageError('INVALID_STORE_POLICY')
  }
  const bindingDirectory = options.ledgerDirectory ?? raw.directory
  if (!witness) {
    assertNoSurvivingFilesWitnessForSqliteLedger(db, {
      storageRoot: raw.projectRoot,
      directory: bindingDirectory,
      fileName: ledgerFileName,
      platform,
      readOnly,
    })
  }
  const isPrimaryDefault = ledgerFileName === 'dynamic-context.json'
  const isLegacyEligible = ledgerFileName === 'dynamic-context.json' || ledgerFileName === 'task-graph.json'
  const internalName = isPrimaryDefault
    ? (witness ? '.workflow-ledger/witness' : '.workflow-ledger/state')
    : (witness ? `.workflow-ledger/named/${ledgerFileName}/witness` : `.workflow-ledger/named/${ledgerFileName}/state`)
  const relocatedLegacyName = witness ? '.workflow-ledger/legacy/witness' : '.workflow-ledger/legacy/state'
  const legacyName = witness ? 'graph/witness' : 'graph/state'
  const kind = witness ? 'witness' : 'graph'
  const expectedBinding = options.ledgerBinding ?? expectedLegacyLedgerBinding(raw.projectRoot, bindingDirectory, ledgerFileName, platform, { readOnly })
  const acceptedBindings = new Set([expectedBinding])
  const legacyExpectedBinding = options.legacyLedgerBinding ?? expectedUnnormalizedLedgerBinding(raw.projectRoot, bindingDirectory, ledgerFileName)
  if (legacyExpectedBinding) acceptedBindings.add(legacyExpectedBinding)
  if (options.acceptedBindings) {
    for (const candidate of options.acceptedBindings) acceptedBindings.add(candidate)
  }
  for (const [r, d] of windowsLegacyPathVariants(raw.projectRoot, bindingDirectory, platform, { readOnly })) {
    acceptedBindings.add(expectedUnnormalizedLedgerBinding(r, d, ledgerFileName))
  }
  const siblingLegacyBindings = new Set()
  if (isLegacyEligible) {
    const siblingFileName = isPrimaryDefault ? 'task-graph.json' : 'dynamic-context.json'
    siblingLegacyBindings.add(expectedLegacyLedgerBinding(raw.projectRoot, bindingDirectory, siblingFileName, platform, { readOnly }))
    siblingLegacyBindings.add(expectedUnnormalizedLedgerBinding(raw.projectRoot, bindingDirectory, siblingFileName))
    for (const [r, d] of windowsLegacyPathVariants(raw.projectRoot, bindingDirectory, platform, { readOnly })) {
      siblingLegacyBindings.add(expectedUnnormalizedLedgerBinding(r, d, siblingFileName))
    }
  }
  let cache

  function findLegacyRow(relocatedKey, rawKey, expectedKind) {
    for (const candidateKey of [relocatedKey, rawKey]) {
      const row = db.info(candidateKey)
      if (!row || row.origin !== 'legacy_ledger') continue
      if (db.q('SELECT 1 FROM versions WHERE kind=? AND doc=? LIMIT 1').get(expectedKind, row.doc)) {
        return { name: candidateKey, row }
      }
    }
    return null
  }

  function resolveLedgerRow() {
    const modern = db.info(internalName)
    if (modern && modern.origin === 'ledger') return { name: internalName, row: modern, legacy: false }
    if (isLegacyEligible) {
      const legacy = findLegacyRow(relocatedLegacyName, legacyName, kind)
      if (legacy) {
        const legacyWitness = findLegacyRow('.workflow-ledger/legacy/witness', 'graph/witness', 'witness')
        if (legacyWitness) {
          const rawLegacyWitness = db.range(legacyWitness.row)
          try {
            const parsed = JSON.parse(rawLegacyWitness)
            if (parsed && typeof parsed === 'object' && typeof parsed.binding === 'string') {
              if (acceptedBindings.has(parsed.binding)) {
                return { name: legacy.name, row: legacy.row, legacy: true }
              }
              if (siblingLegacyBindings.has(parsed.binding)) {
                return null
              }
            }
            // Present legacy witness row containing JSON null, primitives, arrays,
            // missing binding, or unrecognized/tampered binding MUST still resolve
            // so read() invokes options.validator(value) and inspect() reports
            // WITNESS_INVALID instead of NEVER_CREATED (OC R7 #1).
            return { name: legacy.name, row: legacy.row, legacy: true }
          } catch (error) {
            if (!(error instanceof SyntaxError)) throw error
            // Corrupted legacy witness JSON resolves so inspect reports WITNESS_INVALID.
            return { name: legacy.name, row: legacy.row, legacy: true }
          }
        }
        const modernWitnessKey = isPrimaryDefault
          ? '.workflow-ledger/witness'
          : `.workflow-ledger/named/${ledgerFileName}/witness`
        const modernWitness = db.info(modernWitnessKey)
        if (modernWitness && modernWitness.origin === 'ledger') {
          return { name: legacy.name, row: legacy.row, legacy: true }
        }
        if (
          isPrimaryDefault
          || (db.info('.workflow-ledger/state')?.origin !== 'ledger' && db.info('.workflow-ledger/witness')?.origin !== 'ledger')
        ) {
          return { name: legacy.name, row: legacy.row, legacy: true }
        }
      }
    }
    return null
  }

  const view = {
    file: raw.file,
    directory: raw.directory,

    projectRoot: raw.projectRoot,
    db,
    readOnly: Boolean(options.readOnly || raw.readOnly || db.readOnly),
    read() {
      db.check()
      const readCurrent = () => {
        const resolved = resolveLedgerRow()
        if (!resolved) return null
        const { row } = resolved

        const version = db.q('PRAGMA data_version').get().data_version
        if (!cache || cache.doc !== row.doc || cache.sha !== row.sha || cache.version !== version) {
          cache = null
          const stored = JSON.parse(db.range(row))
          const value = options.codec ? options.codec.decode(stored) : stored
          options.validator(value)
          cache = { doc: row.doc, sha: row.sha, version, value }
        }
        return structuredClone(cache.value)
      }
      return typeof db.withReadSnapshot === 'function' ? db.withReadSnapshot(readCurrent) : readCurrent()
    },
    compareAndSwap(expected, update) {
      return this.compareAndSwapPrepared(expected, update)
    },
    compareAndSwapPrepared(expected, update, prepare, finalize) {
      if (this.readOnly) storageError('READ_ONLY_TRANSACTION_STORE')
      if (prepare !== undefined && typeof prepare !== 'function') {
        storageError('INVALID_STORE_COMMIT_PREPARATION')
      }
      if (finalize !== undefined && typeof finalize !== 'function') {
        storageError('INVALID_STORE_COMMIT_FINALIZATION')
      }
      return db.transaction(() => {
        const priorResolved = resolveLedgerRow()
        const previous = this.read()
        if (!Number.isSafeInteger(expected) || expected < 0) storageError('INVALID_REVISION')
        if ((previous?.revision ?? 0) !== expected) storageError('CAS_CONFLICT')
        const next = update(previous ? structuredClone(previous) : null)
        if (next && typeof next.then === 'function') {
          try { next.then(() => {}, () => {}) } catch {}
          storageError('ASYNC_STORE_UPDATE_FORBIDDEN')
        }
        options.validator(next)
        options.updateValidator(previous, next)
        const bytes = Buffer.from(JSON.stringify(options.codec ? options.codec.encode(next) : next) + '\n')

        if (prepare) {
          const prepared = prepare(previous ? structuredClone(previous) : null, structuredClone(next))
          if (prepared && typeof prepared.then === 'function') {
            try { prepared.then(() => {}, () => {}) } catch {}
            storageError('ASYNC_STORE_COMMIT_PREPARATION')
          }
        }
        db.put(internalName, bytes, {
          internal: true,
          origin: 'ledger',
          kind,
          ...(!witness && Number.isSafeInteger(next?.revision) ? { revision: next.revision } : {}),
        })
        if (priorResolved?.legacy) {
          db.remove(priorResolved.name, { tombstone: false })
        }
        cache = null
        const committed = structuredClone(next)
        if (finalize) {
          const finalized = finalize(structuredClone(committed))
          if (finalized && typeof finalized.then === 'function') {
            try { finalized.then(() => {}, () => {}) } catch {}
            storageError('ASYNC_STORE_COMMIT_FINALIZATION')
          }
        }
        return committed
      })
    },
    restoreCommitted(state) {
      if (this.readOnly) storageError('READ_ONLY_TRANSACTION_STORE')
      options.validator(state)
      const bytes = Buffer.from(JSON.stringify(options.codec ? options.codec.encode(state) : state) + '\n')

      db.transaction(() => {
        const priorResolved = resolveLedgerRow()
        db.put(internalName, bytes, { internal: true, origin: 'ledger', kind })
        if (priorResolved?.legacy) {
          db.remove(priorResolved.name, { tombstone: false })
        }
      })
      cache = null
    }
  }
  return view
}
