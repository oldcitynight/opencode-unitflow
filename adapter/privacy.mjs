// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import path from 'node:path'
import { credentialFiles } from '../platform/credentials.mjs'
import { pathContains, resolveExistingAncestor } from '../platform/fs.mjs'

const strictPrivateName = name => /^(?:\.git|\.opencode|\.agents|credentials|secrets|\.env.*|opencode\.json.*|credentials\.json|auth\.json|tokens?\.json)$/i.test(name)
  || /\.(?:key|pem|p12)$/i.test(name)
// Repository mode protects VCS metadata, agent/opencode config, env secrets,
// and standard credential JSON files without masking legitimate source/vendor
// packages named `credentials`/`secrets` or repository `*.pem`/`*.key` test fixtures.
const repositoryPrivateName = name => /^(?:\.git|\.opencode|\.agents|\.env.*|opencode\.json.*|credentials\.json|auth\.json|tokens?\.json)$/i.test(name)
const comparisonKey = file => process.platform === 'linux' ? file : file.toLowerCase()
const unresolved = error => ['ENOENT', 'ENOTDIR', 'ELOOP'].includes(error.code)

function aliases(file) {
  const lexical = path.resolve(file)
  try { return [lexical, resolveExistingAncestor(lexical)] }
  catch (error) {
    if (unresolved(error)) return [lexical]
    throw error
  }
}

// Take a fresh inventory for each operation. A private symlink can point at
// a public-looking filename and configured roots can move between invocations.
export function workspacePrivacy(config, { runtime, workspaceRoot, credentialFiles: extraCredentials, subprocess = false } = {}) {
  const privacyMode = runtime?.privacyMode ?? config.direct?.runtime?.privacyMode ?? 'strict'
  const privateName = privacyMode === 'repository' ? repositoryPrivateName : strictPrivateName
  const root = fs.realpathSync(config.projectRoot)
  const effectiveWorkspace = workspaceRoot ? fs.realpathSync(workspaceRoot) : root
  const storage = config.storageRoot && resolveExistingAncestor(config.storageRoot)
  const configuredInputs = [config.directory, storage && storage !== root && storage,
    ...(config.direct?.runtime?.privateReadRoots ?? []), ...(runtime?.privateReadRoots ?? [])]
    .filter(Boolean)
    .map(entry => path.resolve(root, entry))
  const roots = [...new Set(configuredInputs.flatMap(aliases))]
  const configuredCreds = [
    ...(config.direct?.runtime?.credentialFiles ?? []),
    ...(runtime?.credentialFiles ?? []),
    ...(extraCredentials ?? []),
  ].filter(Boolean).map(entry => path.resolve(root, entry))
  const credentials = [...new Set([...credentialFiles(), ...configuredCreds])]
  const keys = [...new Set(credentials.flatMap(aliases).map(comparisonKey))]
  const locations = credentials.filter(file => !pathContains(root, file))
  const directories = new Set(), privateFiles = new Set(), linkedTargets = []
  const declaredDirs = new Set(), existingConfiguredDirs = new Set()
  for (const input of configuredInputs) {
    let real, stat
    try {
      real = fs.realpathSync(input)
      stat = fs.lstatSync(real)
    } catch (error) {
      if (!unresolved(error)) throw error
      let target = path.resolve(input)
      try { target = resolveExistingAncestor(target) }
      catch (e) { if (!unresolved(e)) throw e }
      declaredDirs.add(target)
      continue
    }
    if (stat.isDirectory()) {
      existingConfiguredDirs.add(real)
      declaredDirs.add(real)
    }
  }
  function configured(file) {
    const value = comparisonKey(file)
    return roots.some(dir => pathContains(dir, file)) || keys.some(key => value === key || value.startsWith(key + '.'))
  }
  function exclude(file, link = false) {
    let real, stat
    try {
      real = fs.realpathSync(file)
      stat = fs.lstatSync(real)
    } catch (error) {
      if (unresolved(error)) return
      throw error
    }
    // A back-link has no independent subtree. The walk already protects the
    // ancestor's real entries; following the cycle would mask the workspace.
    if (link && stat.isDirectory() && pathContains(real, file)) return
    if (link) linkedTargets.push(real)
    if (stat.isDirectory()) directories.add(real)
    else privateFiles.add(real)
  }
  if (subprocess) {
    for (const file of [...roots, ...locations.map(file => path.dirname(file)), ...credentials]) exclude(file)
  }
  const pending = [root]
  while (pending.length) {
    const dir = pending.pop()
    let entries
    try { entries = fs.readdirSync(dir, { withFileTypes: true }) }
    catch (error) {
      if (error.code === 'ENOENT') continue
      if (!['EACCES', 'EPERM'].includes(error.code)) throw error
      directories.add(dir)
      continue
    }
    for (const entry of entries) {
      if (!subprocess && !entry.isSymbolicLink() && !entry.isDirectory()) continue
      const file = path.join(dir, entry.name)
      if (privateName(entry.name) || configured(file)) {
        if (subprocess || entry.isSymbolicLink()) exclude(file, entry.isSymbolicLink())
      } else if (entry.isDirectory()) pending.push(file)
      else if (subprocess && entry.isFile() && fs.lstatSync(file, { throwIfNoEntry: false })?.nlink > 1) privateFiles.add(file)
    }
  }
  const existingDirs = [...new Set([...directories, ...existingConfiguredDirs])]
  const declaredDirectories = [...new Set([...directories, ...declaredDirs])]
  const coveredByExisting = target => existingDirs.some(parent =>
    pathContains(parent, target) && !(pathContains(parent, effectiveWorkspace) && pathContains(effectiveWorkspace, target)),
  )
  const absentDirectories = [...declaredDirs].filter(target =>
    !existingConfiguredDirs.has(target) && !directories.has(target) && !coveredByExisting(target),
  )
  return {
    isPrivate(file) {
      return path.relative(root, file).split(path.sep).some(privateName) || configured(file)
        || linkedTargets.some(real => pathContains(real, file))
    },
    directories: [...directories],
    declaredDirectories,
    absentDirectories,
    privateFiles: [...privateFiles],
    locations,
  }
}
