// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { createRequire } from 'node:module'

export function isWindowsDevice(part) {
  return /^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:[ .:]|$)/i.test(part)
}

export function logicalKey(raw, platform = process.platform) {
  const key = typeof raw === 'string' && (platform === 'win32' ? raw.replaceAll('\\', '/') : raw)
  if (!key || key.split('/').some(p => !p || p === '.' || p === '..' ||
    /[\0:]/.test(p) || isWindowsDevice(p))) {
    throw Object.assign(Error('WORKFLOW_STORAGE_INVALID_KEY'), { code: 'WORKFLOW_STORAGE_INVALID_KEY' })
  }
  return key
}

// Normalize only the DOS-drive and UNC forms of the extended namespace.
export function ordinaryPath(value, platform = process.platform) {
  if (platform !== 'win32') return value
  return value.replaceAll('/', '\\').replace(/^\\\\\?\\UNC\\/i, '\\\\').replace(/^\\\\\?\\(?=[A-Z]:\\)/i, '')
}

// Pi R8 #13: Treat ONLY ENOENT / ENOTDIR as absent; ALWAYS propagate EIO / EACCES / EPERM!
// On Win32, unreachable UNC shares throw UNKNOWN (ERROR_BAD_NETPATH/ERROR_BAD_NET_NAME).
function lstatNoEntry(filePath, opts = { throwIfNoEntry: false, bigint: true }) {
  try {
    return fs.lstatSync(filePath, opts)
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return undefined
    if (process.platform === 'win32' && error?.code === 'UNKNOWN' && typeof filePath === 'string' && /^\\\\/.test(filePath)) return undefined
    throw error
  }
}

export function storePathKey(dir, platform = process.platform, { readOnly = false } = {}) {
  if (platform === 'darwin') {
    const raw = typeof dir === 'string' ? dir : String(dir)
    const resolved = path.posix.resolve(raw)
    const parsed = path.posix.parse(resolved)
    if (!parsed.root) return resolved
    const segments = resolved.slice(parsed.root.length).split(/\/+/).filter(Boolean)
    const outSegments = []
    let fsCursor = parsed.root
    let parentExists = true
    let deepestExistingParent = null
    let deepestParentCi = false
    for (let i = 0; i < segments.length; i++) {
      const seg = segments[i]
      let outSeg = seg
      if (parentExists) {
        const parentStat = lstatNoEntry(fsCursor)
        if (parentStat && parentStat.isDirectory() && !parentStat.isSymbolicLink()) {
          deepestExistingParent = fsCursor
          // Pi R11 #10 + OC R11 #5: On darwin (APFS/HFS+), fold EACH segment
          // dynamically according to BOTH Unicode normalization AND case
          // sensitivity of its parent directory so NFC/NFD aliases (`Café` vs
          // `Cafe\u0301`) AND case aliases (`test` vs `TEST`) on case-insensitive
          // APFS share one durable canonical storePathKey, while case-sensitive
          // APFS directories remain distinct.
          const ci = isDirectoryCaseInsensitive(fsCursor, { platform: 'darwin', readOnly })
          deepestParentCi = ci
          if (
            seg.normalize('NFC') !== seg.normalize('NFD')
            && isDirectoryUnicodeNormalizing(fsCursor, seg, { platform: 'darwin', readOnly })
          ) {
            outSeg = outSeg.normalize('NFC')
          }
          if (ci) {
            outSeg = outSeg.toLowerCase()
          }
        } else {
          parentExists = false
        }
      }
      if (!parentExists && deepestExistingParent) {
        if (
          seg.normalize('NFC') !== seg.normalize('NFD')
          && isDirectoryUnicodeNormalizing(deepestExistingParent, seg, { platform: 'darwin', readOnly })
        ) {
          outSeg = outSeg.normalize('NFC')
        }
        if (deepestParentCi) {
          outSeg = outSeg.toLowerCase()
        }
      }
      outSegments.push(outSeg)
      if (parentExists) {
        fsCursor = path.posix.join(fsCursor, seg)
      }
    }
    return outSegments.length ? path.posix.join(parsed.root, ...outSegments) : parsed.root
  }
  if (platform !== 'win32') return path.resolve(dir)
  const raw = typeof dir === 'string' ? dir : String(dir)
  const isPosixShaped = raw.startsWith('/')
  const resolved = isPosixShaped
    ? ordinaryPath(path.posix.resolve(raw), 'win32')
    : ordinaryPath(path.win32.resolve(ordinaryPath(raw, 'win32')), 'win32')
  const parsed = path.win32.parse(resolved)
  if (!parsed.root) return resolved.toLowerCase()
  const rest = resolved.slice(parsed.root.length)
  const segments = rest.split('\\').filter(Boolean)
  const outSegments = []
  let fsCursor = isPosixShaped ? '/' : parsed.root
  let parentExists = true
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i]
    let preserveCase = false
    if (parentExists) {
      const parentStat = lstatNoEntry(fsCursor)
      if (parentStat && parentStat.isDirectory() && !parentStat.isSymbolicLink()) {
        // Pi R7 P1 #2: On Windows, preserve exact case for segments inside
        // existing case-sensitive directories (e.g. NTFS per-dir case sensitivity
        // with `Jobs` vs `jobs`), while lowercasing case-insensitive or abstract
        // Windows paths (DSH R10 #14).
        preserveCase = !isDirectoryCaseInsensitive(fsCursor, { platform: 'win32', readOnly })
      } else {
        parentExists = false
      }
    }
    outSegments.push(preserveCase ? seg : seg.toLowerCase())
    if (parentExists) {
      fsCursor = isPosixShaped
        ? path.posix.join(fsCursor, seg)
        : path.win32.join(fsCursor, seg)
    }
  }
  const rootPart = parsed.root.toLowerCase()
  return outSegments.length ? path.win32.join(rootPart, ...outSegments) : rootPart
}

/**
 * Component-by-component canonical path key for a directory: each segment is
 * case-folded ONLY when its own parent directory is dynamically proven
 * case-insensitive, and NFC-normalized ONLY when its own parent directory is
 * dynamically proven Unicode-normalizing. Never folds a directory's own name
 * using that directory's child sensitivity (OC R8 #6).
 */
export function canonicalDirectoryPathKey(dir, { platform = process.platform, readOnly = false } = {}) {
  const raw = typeof dir === 'string' ? dir : String(dir)
  const isPosixShaped = raw.startsWith('/')
  const isWinStyle = platform === 'win32' && !isPosixShaped
  const pathApi = isPosixShaped ? path.posix : (isWinStyle ? path.win32 : path)
  const resolved = isWinStyle
    ? ordinaryPath(path.win32.resolve(ordinaryPath(raw, 'win32')), 'win32')
    : pathApi.resolve(raw)
  let target = resolved
  if (lstatNoEntry(resolved)) {
    try {
      const real = fs.realpathSync(resolved)
      target = isWinStyle ? ordinaryPath(real, 'win32') : real
    } catch (error) {
      if (error?.code !== 'ENOENT' && error?.code !== 'ENOTDIR') throw error
    }
  }
  const parsed = pathApi.parse(target)
  if (!parsed.root) {
    return platform === 'win32' ? target.toLowerCase() : target
  }
  // OC R9 #12: Split on `\` ONLY on Windows; on POSIX a directory literally
  // named `finance\weekly` MUST stay a single segment distinct from `finance/weekly`!
  const sepRe = platform === 'win32' ? /[\\/]+/ : /\/+/
  const segs = target.slice(parsed.root.length).split(sepRe).filter(Boolean)
  const outSegs = []
  let fsCursor = parsed.root
  let parentExists = true
  let deepestExistingParent = null
  let deepestParentCi = false
  for (let i = 0; i < segs.length; i++) {
    const seg = segs[i]
    let keySeg = seg
    if (parentExists) {
      const parentStat = lstatNoEntry(fsCursor)
      if (parentStat && parentStat.isDirectory() && !parentStat.isSymbolicLink()) {
        deepestExistingParent = fsCursor
        const ci = isDirectoryCaseInsensitive(fsCursor, { platform, readOnly })
        deepestParentCi = ci
        const uniNorm = seg.normalize('NFC') !== seg.normalize('NFD')
          && isDirectoryUnicodeNormalizing(fsCursor, seg, { platform, readOnly })
        if (uniNorm) keySeg = keySeg.normalize('NFC')
        if (ci) keySeg = keySeg.toLowerCase()
      } else {
        parentExists = false
      }
    }
    if (!parentExists) {
      if (platform === 'win32') {
        keySeg = keySeg.toLowerCase()
      } else if (platform === 'darwin' && deepestExistingParent) {
        if (
          seg.normalize('NFC') !== seg.normalize('NFD')
          && isDirectoryUnicodeNormalizing(deepestExistingParent, seg, { platform: 'darwin', readOnly })
        ) {
          keySeg = keySeg.normalize('NFC')
        }
        if (deepestParentCi) keySeg = keySeg.toLowerCase()
      }
    }
    outSegs.push(keySeg)
    if (parentExists) {
      fsCursor = pathApi.join(fsCursor, seg)
    }
  }
  const rootPart = platform === 'win32' && /^[a-zA-Z]:/.test(parsed.root)
    ? parsed.root[0].toLowerCase() + parsed.root.slice(1)
    : parsed.root
  return outSegs.length ? pathApi.join(rootPart, ...outSegs) : rootPart
}

function inspectWindowsPathSegments(targetPath, { readOnly = false } = {}) {
  const raw = typeof targetPath === 'string' ? targetPath : String(targetPath)
  const isPosixShaped = raw.startsWith('/')
  const pathApi = isPosixShaped ? path.posix : path.win32
  const primary = isPosixShaped
    ? path.posix.resolve(raw)
    : ordinaryPath(path.win32.resolve(ordinaryPath(raw, 'win32')), 'win32')
  const parsed = pathApi.parse(primary)
  if (!parsed.root) {
    return { isPosixShaped, pathApi, primary, root: '', segs: [], locked: [] }
  }
  const segs = primary.slice(parsed.root.length).split(/[\\/]+/).filter(Boolean)
  const locked = new Array(segs.length).fill(false)
  let fsCursor = parsed.root
  let parentExists = true
  for (let i = 0; i < segs.length; i++) {
    const seg = segs[i]
    if (parentExists) {
      const parentStat = lstatNoEntry(fsCursor)
      if (parentStat && parentStat.isDirectory() && !parentStat.isSymbolicLink()) {
        // OC R8 #1: Lock any segment whose existing parent directory is
        // case-sensitive so case-folded legacy Windows variants NEVER cross
        // sibling case-sensitive stores (e.g. `Jobs` vs `jobs`).
        locked[i] = !isDirectoryCaseInsensitive(fsCursor, { platform: 'win32', readOnly })
      } else {
        parentExists = false
      }
    }
    if (parentExists) {
      fsCursor = pathApi.join(fsCursor, seg)
    }
  }
  return { isPosixShaped, pathApi, primary, root: parsed.root, segs, locked }
}

function applyLockedWindowsCase(info, mode) {
  if (!info.root) return info.primary
  let rootPart = info.root
  if (/^[a-zA-Z]:/.test(rootPart)) {
    rootPart = (mode === 'upper' ? rootPart[0].toUpperCase() : rootPart[0].toLowerCase()) + rootPart.slice(1)
  }
  const segs = info.segs.map((seg, idx) => {
    if (info.locked[idx]) return seg
    return mode === 'upper' ? seg.toUpperCase() : seg.toLowerCase()
  })
  return segs.length ? info.pathApi.join(rootPart, ...segs) : rootPart
}

function matchesLockedWindowsSegments(candidate, info) {
  if (!info.root || !info.locked.some(Boolean)) return true
  if (typeof candidate !== 'string' || !candidate) return false
  const candPosix = candidate.startsWith('/')
  const api = candPosix ? path.posix : path.win32
  const norm = candPosix ? candidate : ordinaryPath(candidate, 'win32')
  const parsed = api.parse(norm)
  if (!parsed.root) return false
  const segs = norm.slice(parsed.root.length).split(/[\\/]+/).filter(Boolean)
  if (segs.length !== info.segs.length) return false
  for (let i = 0; i < info.segs.length; i++) {
    if (info.locked[i] && segs[i] !== info.segs[i]) return false
  }
  return true
}

function resolveOnDiskCasing(targetPath, platform = process.platform, segInfo = null, { readOnly = false } = {}) {
  const results = new Set()
  const add = p => {
    if (typeof p === 'string' && p && (!segInfo || matchesLockedWindowsSegments(p, segInfo))) {
      results.add(p)
    }
  }
  add(targetPath)
  const isWinStyle = platform === 'win32' && !targetPath.startsWith('/')
  const pathApi = isWinStyle ? path.win32 : path
  if (platform === 'win32') {
    const ord = ordinaryPath(targetPath, 'win32')
    add(ord)
    if (isWinStyle) add(ordinaryPath(path.win32.resolve(ord), 'win32'))
  }
  try {
    const real = fs.realpathSync.native(targetPath)
    add(real)
    if (platform === 'win32') add(ordinaryPath(real, 'win32'))
  } catch (error) {
    if (error?.code !== 'ENOENT' && error?.code !== 'ENOTDIR') throw error
  }
  const parsed = pathApi.parse(targetPath)
  if (parsed.root) {
    const rest = targetPath.slice(parsed.root.length)
    const segs = rest.split(platform === 'win32' ? /[\\/]+/ : /\/+/).filter(Boolean)
    const rootCandidates = [parsed.root]
    if (platform === 'win32' && /^[a-zA-Z]:/.test(parsed.root)) {
      const upperRoot = parsed.root[0].toUpperCase() + parsed.root.slice(1)
      const lowerRoot = parsed.root[0].toLowerCase() + parsed.root.slice(1)
      if (!rootCandidates.includes(upperRoot)) rootCandidates.push(upperRoot)
      if (!rootCandidates.includes(lowerRoot)) rootCandidates.push(lowerRoot)
    }
    for (const startRoot of rootCandidates) {
      let cursor = startRoot
      let ok = true
      for (const seg of segs) {
        let entries
        try {
          entries = fs.readdirSync(cursor)
        } catch (error) {
          if (error?.code !== 'ENOENT' && error?.code !== 'ENOTDIR') throw error
          ok = false
          break
        }
        const segLower = seg.toLowerCase()
        const exactMatch = entries.find(e => e === seg)
        const matched = exactMatch
          ?? (isDirectoryCaseInsensitive(cursor, { platform, readOnly })
            ? entries.find(e => e.toLowerCase() === segLower)
            : null)
          ?? null
        if (!matched) {
          ok = false
          break
        }
        cursor = pathApi.join(cursor, matched)
      }
      if (ok) {
        add(cursor)
        if (platform === 'win32') add(ordinaryPath(cursor, 'win32'))
      }
    }
  }
  if (platform === 'win32') {
    for (const candidate of [...results]) {
      if (/^[a-zA-Z]:[\\/]/.test(candidate)) {
        add(candidate[0].toUpperCase() + candidate.slice(1))
        add(candidate[0].toLowerCase() + candidate.slice(1))
      }
    }
  }
  return [...results]
}

function winPrefixMatches(rootPath, dirPath, dirInfo = null) {
  const nr = ordinaryPath(path.win32.resolve(ordinaryPath(rootPath, 'win32')), 'win32').toLowerCase()
  const nd = ordinaryPath(path.win32.resolve(ordinaryPath(dirPath, 'win32')), 'win32').toLowerCase()
  if (nd !== nr) {
    const prefix = nr.endsWith('\\') ? nr : nr + '\\'
    if (!nd.startsWith(prefix)) return false
  }
  if (dirInfo && dirInfo.root && dirInfo.locked.some(Boolean)) {
    const normRoot = rootPath.startsWith('/') ? rootPath : ordinaryPath(rootPath, 'win32')
    const rApi = rootPath.startsWith('/') ? path.posix : path.win32
    const pr = rApi.parse(normRoot)
    const rSegs = pr.root ? normRoot.slice(pr.root.length).split(/[\\/]+/).filter(Boolean) : []
    const normDir = dirPath.startsWith('/') ? dirPath : ordinaryPath(dirPath, 'win32')
    const dApi = dirPath.startsWith('/') ? path.posix : path.win32
    const pd = dApi.parse(normDir)
    const dSegs = pd.root ? normDir.slice(pd.root.length).split(/[\\/]+/).filter(Boolean) : []
    if (dSegs.length !== dirInfo.segs.length) return false
    for (let i = 0; i < dirInfo.segs.length; i++) {
      if (dirInfo.locked[i]) {
        if (dSegs[i] !== dirInfo.segs[i]) return false
        if (i < rSegs.length && rSegs[i] !== dirInfo.segs[i]) return false
      }
    }
  }
  return true
}

function expandWindowsPathCaseVariants(targetPath, diskVariants = [], maxVariants = 64, segInfo = inspectWindowsPathSegments(targetPath)) {
  const out = new Set()
  const add = p => {
    if (typeof p === 'string' && p && out.size < maxVariants && matchesLockedWindowsSegments(p, segInfo)) {
      out.add(p)
    }
  }
  const { isPosixShaped, pathApi, primary, root: primaryRoot, segs: primarySegs, locked } = segInfo
  const lockedLower = applyLockedWindowsCase(segInfo, 'lower')
  const lockedUpper = applyLockedWindowsCase(segInfo, 'upper')
  add(targetPath)
  add(primary)
  add(lockedLower)
  add(lockedUpper)
  add(ordinaryPath(lockedLower, 'win32'))
  add(ordinaryPath(lockedUpper, 'win32'))
  for (const v of diskVariants) {
    if (!matchesLockedWindowsSegments(v, segInfo)) continue
    add(v)
  }
  if (!primaryRoot) return [...out]
  const comparableBases = [
    primary,
    ...diskVariants.filter(v => (isPosixShaped ? v.startsWith('/') : !v.startsWith('/')) && matchesLockedWindowsSegments(v, segInfo)),
  ]
  const parsedBases = []
  for (const base of comparableBases) {
    const normBase = isPosixShaped ? base : ordinaryPath(base, 'win32')
    const pr = pathApi.parse(normBase)
    if (!pr.root) continue
    const segs = normBase.slice(pr.root.length).split(/[\\/]+/).filter(Boolean)
    if (segs.length === primarySegs.length) {
      parsedBases.push({ root: pr.root, segs })
    }
  }
  const rootOpts = new Set([primaryRoot])
  for (const item of parsedBases) rootOpts.add(item.root)
  for (const r of [...rootOpts]) {
    if (/^[a-zA-Z]:/.test(r)) {
      rootOpts.add(r[0].toUpperCase() + r.slice(1))
      rootOpts.add(r[0].toLowerCase() + r.slice(1))
    }
  }
  const rootList = [...rootOpts]
  const segOptLists = primarySegs.map((seg, idx) => {
    if (locked[idx]) return [seg]
    const opts = new Set([seg, seg.toLowerCase(), seg.toUpperCase()])
    for (const item of parsedBases) {
      if (item.segs[idx]) opts.add(item.segs[idx])
    }
    return [...opts]
  })
  const joinWith = (rootPart, segs) => (segs.length ? pathApi.join(rootPart, ...segs) : rootPart)
  const lowerSegs = segs => segs.map((s, idx) => (locked[idx] ? primarySegs[idx] : s.toLowerCase()))
  const upperSegs = segs => segs.map((s, idx) => (locked[idx] ? primarySegs[idx] : s.toUpperCase()))
  let total = rootList.length
  for (const opts of segOptLists) {
    total *= opts.length
    if (total > maxVariants) break
  }
  if (total <= maxVariants) {
    const emit = (idx, accRoot, accSegs) => {
      if (out.size >= maxVariants) return
      if (idx === segOptLists.length) {
        add(joinWith(accRoot, accSegs))
        return
      }
      for (const opt of segOptLists[idx]) {
        accSegs.push(opt)
        emit(idx + 1, accRoot, accSegs)
        accSegs.pop()
      }
    }
    for (const r of rootList) emit(0, r, [])
  } else {
    for (const item of parsedBases) {
      for (const r of rootList) {
        add(joinWith(r, item.segs))
        add(joinWith(r, lowerSegs(item.segs)))
        add(joinWith(r, upperSegs(item.segs)))
      }
    }
    for (let i = 0; i < segOptLists.length; i++) {
      for (const opt of segOptLists[i]) {
        const copy = [...primarySegs]
        copy[i] = opt
        for (const r of rootList) add(joinWith(r, copy))
      }
    }
    const tailStart = Math.max(0, segOptLists.length - 3)
    const prefixes = [
      primarySegs.slice(0, tailStart),
      primarySegs.slice(0, tailStart).map((s, idx) => (locked[idx] ? s : s.toLowerCase())),
      primarySegs.slice(0, tailStart).map((s, idx) => (locked[idx] ? s : s.toUpperCase())),
    ]
    const emitTail = (idx, accRoot, accSegs) => {
      if (out.size >= maxVariants) return
      if (idx === segOptLists.length) {
        add(joinWith(accRoot, accSegs))
        return
      }
      for (const opt of segOptLists[idx]) {
        accSegs.push(opt)
        emitTail(idx + 1, accRoot, accSegs)
        accSegs.pop()
      }
    }
    for (const r of rootList) {
      for (const prefix of prefixes) emitTail(tailStart, r, [...prefix])
    }
  }
  return [...out]
}

export function windowsLegacyPathVariants(root, directory, platform = process.platform, { readOnly = false } = {}) {
  const seen = new Set()
  const pairs = []
  const MAX_PAIRS = 512
  const baseDirStat = (platform === 'win32' || platform === 'darwin')
    ? lstatNoEntry(directory)
    : null
  const isDistinctExistingDir = candidateDir => {
    if (!baseDirStat || !baseDirStat.isDirectory() || baseDirStat.isSymbolicLink()) return false
    if (candidateDir === directory) return false
    const st = lstatNoEntry(candidateDir)
    if (
      st
      && st.isDirectory()
      && !st.isSymbolicLink()
      && st.dev !== undefined && st.ino !== undefined && st.ino !== 0n
      && baseDirStat.dev !== undefined && baseDirStat.ino !== undefined && baseDirStat.ino !== 0n
    ) {
      return st.dev !== baseDirStat.dev || st.ino !== baseDirStat.ino
    }
    return false
  }
  const addPair = (r, d) => {
    if (pairs.length >= MAX_PAIRS) return
    if (typeof r !== 'string' || typeof d !== 'string' || !r || !d) return
    const key = r + '\0' + d
    if (seen.has(key)) return
    if (isDistinctExistingDir(d)) return
    seen.add(key)
    pairs.push([r, d])
  }
  addPair(root, directory)
  if (platform === 'darwin') {
    const collectDarwinAliasVariants = target => {
      if (typeof target !== 'string' || !target) return []
      const MAX_VARIANTS = 64
      const resolved = path.posix.resolve(target)
      const parsed = path.posix.parse(resolved)
      const out = new Set([target, resolved])
      if (!parsed.root) return [...out]
      const baseStat = lstatNoEntry(resolved)
      const hasBaseInode = Boolean(
        baseStat
        && baseStat.isDirectory()
        && !baseStat.isSymbolicLink()
        && baseStat.dev !== undefined && baseStat.ino !== undefined && baseStat.ino !== 0n,
      )
      const addVerified = cand => {
        if (out.size >= MAX_VARIANTS || typeof cand !== 'string' || !cand || out.has(cand)) return
        const candStat = lstatNoEntry(cand)
        if (hasBaseInode) {
          if (
            candStat
            && candStat.isDirectory()
            && !candStat.isSymbolicLink()
            && candStat.dev === baseStat.dev
            && candStat.ino === baseStat.ino
          ) {
            out.add(cand)
          }
        } else if (!baseStat && !candStat) {
          out.add(cand)
        }
      }
      // Include realpathSync / native on-disk canonical spelling when same (dev, ino).
      for (const realFn of [fs.realpathSync.native, fs.realpathSync]) {
        try {
          if (typeof realFn === 'function') addVerified(realFn(resolved))
        } catch (error) {
          if (error?.code !== 'ENOENT' && error?.code !== 'ENOTDIR') throw error
        }
      }
      const segs = resolved.slice(parsed.root.length).split(/\/+/).filter(Boolean)
      const segOptLists = []
      const diskSegs = []
      const canonSegs = []
      const lowerSegs = []
      const upperSegs = []
      const nfcSegs = []
      const nfdSegs = []
      let fsCursor = parsed.root
      let parentExists = true
      let deepestExistingParent = null
      let deepestParentCi = false
      let anyFlexible = false
      for (const seg of segs) {
        let ci = false
        let uniNorm = false
        let onDisk = null
        if (parentExists) {
          const parentStat = lstatNoEntry(fsCursor)
          if (parentStat && parentStat.isDirectory() && !parentStat.isSymbolicLink()) {
            deepestExistingParent = fsCursor
            ci = isDirectoryCaseInsensitive(fsCursor, { platform: 'darwin', readOnly })
            deepestParentCi = ci
            uniNorm = seg.normalize('NFC') !== seg.normalize('NFD')
              && isDirectoryUnicodeNormalizing(fsCursor, seg, { platform: 'darwin', readOnly })
            let entries = null
            try {
              entries = fs.readdirSync(fsCursor)
            } catch (error) {
              if (error?.code !== 'ENOENT' && error?.code !== 'ENOTDIR') throw error
            }
            if (entries) {
              onDisk = entries.find(e => e === seg) ?? null
              if (!onDisk && (ci || uniNorm)) {
                const foldKey = s => {
                  let v = uniNorm ? s.normalize('NFC') : s
                  if (ci) v = v.toLowerCase()
                  return v
                }
                const targetFold = foldKey(seg)
                onDisk = entries.find(e => foldKey(e) === targetFold) ?? null
              }
            }
          } else {
            parentExists = false
          }
        }
        if (!parentExists && deepestExistingParent) {
          ci = deepestParentCi
          uniNorm = seg.normalize('NFC') !== seg.normalize('NFD')
            && isDirectoryUnicodeNormalizing(deepestExistingParent, seg, { platform: 'darwin', readOnly })
        }
        const opts = new Set([seg])
        if (onDisk) opts.add(onDisk)
        if (uniNorm) {
          for (const v of [...opts]) {
            opts.add(v.normalize('NFC'))
            opts.add(v.normalize('NFD'))
          }
        }
        if (ci) {
          for (const v of [...opts]) {
            opts.add(v.toLowerCase())
            opts.add(v.toUpperCase())
          }
        }
        if (opts.size > 1) anyFlexible = true
        segOptLists.push([...opts])
        diskSegs.push(onDisk ?? seg)
        const nfc = uniNorm ? seg.normalize('NFC') : seg
        const nfd = uniNorm ? seg.normalize('NFD') : seg
        nfcSegs.push(nfc)
        nfdSegs.push(nfd)
        canonSegs.push(ci ? nfc.toLowerCase() : nfc)
        lowerSegs.push(ci ? seg.toLowerCase() : seg)
        upperSegs.push(ci ? seg.toUpperCase() : seg)
        if (parentExists) fsCursor = path.posix.join(fsCursor, seg)
      }
      if (anyFlexible) {
        const joinSegs = s => (s.length ? path.posix.join(parsed.root, ...s) : parsed.root)
        for (const candSegs of [
          diskSegs,
          canonSegs,
          lowerSegs,
          upperSegs,
          nfcSegs,
          nfdSegs,
          nfcSegs.map((s, idx) => (segOptLists[idx].includes(s.toLowerCase()) ? s.toLowerCase() : s)),
          nfdSegs.map((s, idx) => (segOptLists[idx].includes(s.toLowerCase()) ? s.toLowerCase() : s)),
          nfcSegs.map((s, idx) => (segOptLists[idx].includes(s.toUpperCase()) ? s.toUpperCase() : s)),
          nfdSegs.map((s, idx) => (segOptLists[idx].includes(s.toUpperCase()) ? s.toUpperCase() : s)),
        ]) {
          addVerified(joinSegs(candSegs))
        }
        let total = 1
        for (const opts of segOptLists) {
          total *= opts.length
          if (total > MAX_VARIANTS) break
        }
        if (total <= MAX_VARIANTS) {
          const emit = (idx, acc) => {
            if (out.size >= MAX_VARIANTS) return
            if (idx === segOptLists.length) {
              addVerified(joinSegs(acc))
              return
            }
            for (const opt of segOptLists[idx]) {
              acc.push(opt)
              emit(idx + 1, acc)
              acc.pop()
            }
          }
          emit(0, [])
        } else {
          for (let i = 0; i < segOptLists.length && out.size < MAX_VARIANTS; i++) {
            for (const opt of segOptLists[i]) {
              if (out.size >= MAX_VARIANTS) break
              const copy = [...segs]
              copy[i] = opt
              addVerified(joinSegs(copy))
            }
          }
        }
      }
      return [...out]
    }
    const rootVariants = collectDarwinAliasVariants(root)
    const dirVariants = collectDarwinAliasVariants(directory)
    for (const r of rootVariants) {
      for (const d of dirVariants) {
        addPair(r, d)
      }
    }
    return pairs
  }
  if (platform !== 'win32') return pairs
  const rootInfo = inspectWindowsPathSegments(root, { readOnly })
  const dirInfo = inspectWindowsPathSegments(directory, { readOnly })
  const ordRoot = ordinaryPath(root, 'win32')
  const ordDir = ordinaryPath(directory, 'win32')
  addPair(ordRoot, ordDir)
  if (!root.startsWith('/')) {
    addPair(ordinaryPath(path.win32.resolve(ordRoot), 'win32'), ordinaryPath(path.win32.resolve(ordDir), 'win32'))
  }
  const rootUpper = applyLockedWindowsCase(rootInfo, 'upper')
  const rootLower = applyLockedWindowsCase(rootInfo, 'lower')
  const dirUpper = applyLockedWindowsCase(dirInfo, 'upper')
  const dirLower = applyLockedWindowsCase(dirInfo, 'lower')
  const ordRootUpper = ordinaryPath(rootUpper, 'win32')
  const ordRootLower = ordinaryPath(rootLower, 'win32')
  const ordDirUpper = ordinaryPath(dirUpper, 'win32')
  const ordDirLower = ordinaryPath(dirLower, 'win32')
  addPair(rootUpper, dirUpper)
  addPair(rootLower, dirLower)
  addPair(ordRootUpper, ordDirUpper)
  addPair(ordRootLower, ordDirLower)

  const rootDisk = resolveOnDiskCasing(root, 'win32', rootInfo, { readOnly })
  const dirDisk = resolveOnDiskCasing(directory, 'win32', dirInfo, { readOnly })
  // Always include all on-disk & caller mixed-case pairs whose locked-aware
  // Windows prefix matches — NEVER discard mixed-case (C:\Data, c:\data\work),
  // and NEVER cross case-sensitive parent segments (Jobs vs jobs)!
  for (const r of rootDisk) {
    for (const d of dirDisk) {
      if (winPrefixMatches(r, d, dirInfo)) addPair(r, d)
    }
  }

  const rootVariants = expandWindowsPathCaseVariants(root, rootDisk, 48, rootInfo)
  const dirVariants = expandWindowsPathCaseVariants(directory, dirDisk, 96, dirInfo)
  const rootSegCount = rootInfo.segs.length

  // For every per-segment expanded directory variant, pair with its own prefix
  // at root depth AND with key root spellings.
  const keyRoots = [...new Set([root, ordRoot, rootLower, rootUpper, ordRootLower, ordRootUpper, ...rootDisk])]
  for (const d of dirVariants) {
    const dApi = d.startsWith('/') ? path.posix : path.win32
    const pd = dApi.parse(d)
    if (pd.root) {
      const dSegs = d.slice(pd.root.length).split(/[\\/]+/).filter(Boolean)
      if (dSegs.length >= rootSegCount) {
        const matchedRoot = rootSegCount ? dApi.join(pd.root, ...dSegs.slice(0, rootSegCount)) : pd.root
        if (winPrefixMatches(matchedRoot, d, dirInfo)) addPair(matchedRoot, d)
      }
    }
    for (const r of keyRoots) {
      if (winPrefixMatches(r, d, dirInfo)) addPair(r, d)
    }
  }
  const keyDirs = [...new Set([directory, ordDir, dirLower, dirUpper, ordDirLower, ordDirUpper, ...dirDisk])]
  for (const r of rootVariants) {
    for (const d of keyDirs) {
      if (winPrefixMatches(r, d, dirInfo)) addPair(r, d)
    }
  }
  return pairs
}

const NATIVE_LSTAT = fs.lstatSync
const NATIVE_READDIR = fs.readdirSync
const NATIVE_OPEN = fs.openSync
const NATIVE_FSTAT = fs.fstatSync
const NATIVE_UNLINK = fs.unlinkSync
const caseInsensitiveCache = new Map()
const unicodeNormalizingCache = new Map()

function isFsProbeMocked() {
  return fs.lstatSync !== NATIVE_LSTAT
    || fs.readdirSync !== NATIVE_READDIR
    || fs.openSync !== NATIVE_OPEN
    || fs.fstatSync !== NATIVE_FSTAT
    || fs.unlinkSync !== NATIVE_UNLINK
}

function resolveExistingProbeDir(directory, platform = process.platform) {
  const isWinStyle = platform === 'win32' && !directory.startsWith('/')
  const pathApi = isWinStyle ? path.win32 : path
  const resolved = isWinStyle
    ? ordinaryPath(path.win32.resolve(ordinaryPath(directory, 'win32')), 'win32')
    : path.resolve(directory)
  let dirStat = lstatNoEntry(resolved)
  let probeDir = resolved
  if (!dirStat || !dirStat.isDirectory() || dirStat.isSymbolicLink()) {
    let cur = pathApi.dirname(resolved)
    while (cur !== pathApi.dirname(cur)) {
      const st = lstatNoEntry(cur)
      if (st && st.isDirectory() && !st.isSymbolicLink()) {
        dirStat = st
        probeDir = cur
        break
      }
      cur = pathApi.dirname(cur)
    }
  }
  if (dirStat && dirStat.isDirectory() && !dirStat.isSymbolicLink()) {
    try {
      const real = fs.realpathSync(probeDir)
      if (real && real !== probeDir) {
        const realStat = lstatNoEntry(real)
        if (realStat && realStat.isDirectory() && !realStat.isSymbolicLink()
            && realStat.dev === dirStat.dev && realStat.ino === dirStat.ino) {
          probeDir = real
        }
      }
    } catch (error) {
      if (error?.code !== 'ENOENT' && error?.code !== 'ENOTDIR') throw error
    }
  }
  return { dirStat, probeDir, pathApi }
}

function swapAsciiCase(str) {
  // OC R9 #11: Swap ONLY pure ASCII letters (A-Z <-> a-z). NEVER call
  // `.toUpperCase()` / `.toLowerCase()` on non-ASCII chars like `ß` (which
  // expands 1 char to 2 chars "SS" and breaks NTFS simple case matching!).
  let out = ''
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i)
    if (code >= 65 && code <= 90) {
      out += String.fromCharCode(code + 32)
    } else if (code >= 97 && code <= 122) {
      out += String.fromCharCode(code - 32)
    } else {
      out += str[i]
    }
  }
  return out
}

/**
 * Dynamically probe whether `directory` resides on a case-insensitive filesystem.
 * NEVER assumes `darwin` or `win32` is case-insensitive (case-sensitive APFS/HFS+
 * and per-directory NTFS case-sensitive folders return false) and detects
 * case-insensitive Linux mounts (ext4 casefold, VFAT, SMB, NTFS-3g).
 * Propagates non-ENOENT directory read/stat errors (EACCES, EIO) instead of
 * silently assuming case-sensitivity (Pi R7 P1 #5).
 * When `readOnly: true`, NEVER creates or unlinks temporary probe files (OC R9 #7).
 */
export function isDirectoryCaseInsensitive(directory, { platform = process.platform, readOnly = false } = {}) {
  if (typeof directory !== 'string' || !directory) return false
  const { dirStat, probeDir, pathApi } = resolveExistingProbeDir(directory, platform)
  if (!dirStat || !dirStat.isDirectory() || dirStat.isSymbolicLink()) {
    return false
  }
  const fsMocked = isFsProbeMocked()
  const cacheKey = `${dirStat.dev}:${dirStat.ino}:${probeDir}`
  if (!fsMocked && caseInsensitiveCache.has(cacheKey)) {
    return caseInsensitiveCache.get(cacheKey)
  }
  const remember = value => {
    if (!fsMocked) {
      if (caseInsensitiveCache.size >= 256) {
        const oldest = caseInsensitiveCache.keys().next().value
        caseInsensitiveCache.delete(oldest)
      }
      caseInsensitiveCache.set(cacheKey, value)
    }
    return value
  }
  // Method 1: Zero-write probe using `readdirSync(probeDir)` FIRST.
  // If ANY two distinct entries fold to the same NFC lowercase string (e.g.
  // hard links `report` & `REPORT`, or `Jobs` & `jobs`, or `a` & `A`),
  // immediately return `false` (case-sensitive) with ZERO temp files.
  // Pi R7 P1 #5: NEVER swallow non-ENOENT errors (EACCES, EIO) from readdirSync/lstatSync!
  let entries = null
  try {
    entries = fs.readdirSync(probeDir)
  } catch (error) {
    if (error?.code !== 'ENOENT') throw error
  }
  if (entries !== null) {
    const foldedSeen = new Map()
    for (const name of entries) {
      // OC R8 #5: Fold ONLY case (NOT Unicode NFC) when testing case sensitivity,
      // because case-insensitive non-normalizing filesystems (e.g. NTFS) allow
      // distinct NFC and NFD spellings (`Café` vs `Cafe\u0301`) to coexist!
      const folded = name.toLowerCase()
      const prev = foldedSeen.get(folded)
      if (prev !== undefined && prev !== name) {
        return remember(false)
      }
      foldedSeen.set(folded, name)
    }
    const entrySet = new Set(entries)
    for (const name of entries) {
      if (!/[a-zA-Z]/.test(name)) continue
      const swapped = swapAsciiCase(name)
      if (swapped === name || entrySet.has(swapped)) continue
      const origPath = pathApi.join(probeDir, name)
      const swapPath = pathApi.join(probeDir, swapped)
      const origStat = lstatNoEntry(origPath)
      if (!origStat) continue
      // Pi R8 #13: Only ENOENT/ENOTDIR means alternate spelling is absent;
      // EIO/EACCES/EPERM MUST propagate instead of altering storePathKey()!
      const swapStat = lstatNoEntry(swapPath)
      if (swapStat && swapStat.dev === origStat.dev && swapStat.ino === origStat.ino) {
        return remember(true)
      }
      if (!swapStat) {
        return remember(false)
      }
    }
  }
  const probeParentBasename = ({ cacheResult = true } = {}) => {
    const base = pathApi.basename(probeDir)
    const parent = pathApi.dirname(probeDir)
    if (base && parent !== probeDir && /[a-zA-Z]/.test(base)) {
      const swappedBase = swapAsciiCase(base)
      if (swappedBase !== base) {
        let parentEntries = null
        try {
          parentEntries = fs.readdirSync(parent)
        } catch (parentErr) {
          if (parentErr?.code !== 'ENOENT') throw parentErr
        }
        if (parentEntries !== null) {
          const foldedParent = new Map()
          for (const name of parentEntries) {
            const folded = name.toLowerCase()
            const prev = foldedParent.get(folded)
            if (prev !== undefined && prev !== name) {
              return cacheResult ? remember(false) : false
            }
            foldedParent.set(folded, name)
          }
          const parentEntrySet = new Set(parentEntries)
          if (!parentEntrySet.has(swappedBase)) {
            const swapDirStat = lstatNoEntry(pathApi.join(parent, swappedBase))
            if (swapDirStat && swapDirStat.dev === dirStat.dev && swapDirStat.ino === dirStat.ino) {
              return cacheResult ? remember(true) : true
            }
            if (!swapDirStat) return cacheResult ? remember(false) : false
          }
        }
      }
    }
    return null
  }
  // OC R9 #7: Strictly read-only callers MUST NEVER create/unlink probe files!
  if (readOnly) {
    const parentInferred = probeParentBasename({ cacheResult: false })
    if (parentInferred !== null) return parentInferred
    return platform === 'win32' || platform === 'darwin'
  }
  // Method 2: Temporary O_CREAT | O_EXCL probe file in `probeDir` (empty dirs).
  // Track `created = true` STRICTLY AFTER openSync succeeds; NEVER unlink on EEXIST!
  const suffix = `${process.pid}-${Math.random().toString(16).slice(2, 10)}`
  const probeLower = `.unitflow-probe-case-aA-${suffix}`
  const probeSwapped = swapAsciiCase(probeLower)
  const probePath = pathApi.join(probeDir, probeLower)
  const swappedPath = pathApi.join(probeDir, probeSwapped)
  let fd = null
  let created = false
  try {
    let openError = null
    try {
      fd = fs.openSync(probePath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600)
      created = true
    } catch (err) {
      openError = err
    }
    if (!openError) {
      const origStat = fs.fstatSync(fd, { bigint: true })
      fs.closeSync(fd)
      fd = null
      // Pi R8 #13: Once probe file was created, ANY error on lstat(swappedPath)
      // (including EIO, EACCES, EPERM) MUST propagate — never fall back to false!
      const swapStat = lstatNoEntry(swappedPath)
      return remember(Boolean(swapStat && swapStat.dev === origStat.dev && swapStat.ino === origStat.ino))
    }
    if (!['EROFS', 'EACCES', 'EPERM', 'EEXIST'].includes(openError?.code)) {
      throw openError
    }
    // Empty read-only directory fallback: probe `probeDir`'s own basename in its parent.
    const parentInferred = probeParentBasename({ cacheResult: true })
    if (parentInferred !== null) return parentInferred
    return false
  } finally {
    if (fd !== null) {
      try { fs.closeSync(fd) } catch {}
    }
    if (created) {
      try { fs.unlinkSync(probePath) } catch {}
    }
  }
}

/**
 * Dynamically probe whether `parentDir` normalizes Unicode NFC/NFD spellings
 * onto the same inode (e.g., case-sensitive HFS+/APFS where `Café` NFC and
 * `Cafe\u0301` NFD refer to the exact same file). Propagates non-ENOENT I/O errors.
 * When `readOnly: true`, NEVER creates or unlinks temporary probe files (OC R9 #7).
 */
export function isDirectoryUnicodeNormalizing(parentDir, seg = null, { platform = process.platform, readOnly = false } = {}) {
  if (typeof parentDir !== 'string' || !parentDir) return false
  const hasDistinctNorm = typeof seg === 'string' && seg.length > 0 && seg.normalize('NFC') !== seg.normalize('NFD')
  if (typeof seg === 'string' && seg.length > 0 && !hasDistinctNorm) {
    return false
  }
  const { dirStat, probeDir, pathApi } = resolveExistingProbeDir(parentDir, platform)
  if (!dirStat || !dirStat.isDirectory() || dirStat.isSymbolicLink()) {
    return false
  }
  const fsMocked = isFsProbeMocked()
  const cacheKey = `${dirStat.dev}:${dirStat.ino}:${probeDir}`
  if (!fsMocked && unicodeNormalizingCache.has(cacheKey)) {
    return unicodeNormalizingCache.get(cacheKey)
  }
  const remember = value => {
    if (!fsMocked) {
      if (unicodeNormalizingCache.size >= 256) {
        const oldest = unicodeNormalizingCache.keys().next().value
        unicodeNormalizingCache.delete(oldest)
      }
      unicodeNormalizingCache.set(cacheKey, value)
    }
    return value
  }
  // Method 1: Inspect existing entries via readdirSync (propagating non-ENOENT errors).
  // If two distinct entries normalize to the same NFC string, the directory is
  // definitively NOT Unicode-normalizing.
  let entries = null
  try {
    entries = fs.readdirSync(probeDir)
  } catch (error) {
    if (error?.code !== 'ENOENT') throw error
  }
  if (entries !== null) {
    const nfcSeen = new Map()
    for (const name of entries) {
      const nfc = name.normalize('NFC')
      const prev = nfcSeen.get(nfc)
      if (prev !== undefined && prev !== name) {
        return remember(false)
      }
      nfcSeen.set(nfc, name)
    }
    const entrySet = new Set(entries)
    for (const name of entries) {
      const nfc = name.normalize('NFC')
      const nfd = name.normalize('NFD')
      if (nfc === nfd) continue
      const alt = name === nfc ? nfd : nfc
      if (entrySet.has(alt)) continue
      const origStat = lstatNoEntry(pathApi.join(probeDir, name))
      if (!origStat) continue
      const altStat = lstatNoEntry(pathApi.join(probeDir, alt))
      if (altStat && altStat.dev === origStat.dev && altStat.ino === origStat.ino) {
        return remember(true)
      }
      if (!altStat) {
        return remember(false)
      }
    }
  }
  // Method 2: Probe `seg` directly if supplied and NFC !== NFD.
  if (hasDistinctNorm) {
    const nfcStat = lstatNoEntry(pathApi.join(probeDir, seg.normalize('NFC')))
    const nfdStat = lstatNoEntry(pathApi.join(probeDir, seg.normalize('NFD')))
    if (nfcStat && nfdStat) {
      return remember(nfcStat.dev === nfdStat.dev && nfcStat.ino === nfdStat.ino)
    }
    if (nfcStat || nfdStat) {
      return remember(false)
    }
  }
  // OC R9 #7: Strictly read-only callers MUST NEVER create/unlink probe files!
  if (readOnly) {
    const base = pathApi.basename(probeDir)
    const parent = pathApi.dirname(probeDir)
    if (base && parent !== probeDir && base.normalize('NFC') !== base.normalize('NFD')) {
      const altBase = base === base.normalize('NFC') ? base.normalize('NFD') : base.normalize('NFC')
      const altStat = lstatNoEntry(pathApi.join(parent, altBase))
      if (altStat && altStat.dev === dirStat.dev && altStat.ino === dirStat.ino) {
        return true
      }
      if (!altStat) return false
    }
    return platform === 'darwin'
  }
  // Method 3: Temporary O_CREAT | O_EXCL NFC vs NFD probe file.
  const suffix = `${process.pid}-${Math.random().toString(16).slice(2, 10)}`
  const probeNfc = `.unitflow-probe-nfc-\u00e9-${suffix}`
  const probeNfd = `.unitflow-probe-nfc-e\u0301-${suffix}`
  const nfcPath = pathApi.join(probeDir, probeNfc)
  const nfdPath = pathApi.join(probeDir, probeNfd)
  let fd = null
  let created = false
  try {
    let openError = null
    try {
      fd = fs.openSync(nfcPath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600)
      created = true
    } catch (err) {
      openError = err
    }
    if (!openError) {
      const origStat = fs.fstatSync(fd, { bigint: true })
      fs.closeSync(fd)
      fd = null
      const altStat = lstatNoEntry(nfdPath)
      return remember(Boolean(altStat && altStat.dev === origStat.dev && altStat.ino === origStat.ino))
    }
    if (!['EROFS', 'EACCES', 'EPERM', 'EEXIST'].includes(openError?.code)) {
      throw openError
    }
    return false
  } finally {
    if (fd !== null) {
      try { fs.closeSync(fd) } catch {}
    }
    if (created) {
      try { fs.unlinkSync(nfcPath) } catch {}
    }
  }
}

export function isRealPath(file, platform = process.platform) {
  if (process.platform === 'win32') {
    // A native realpath may expand an 8.3 component or change case. Verify
    // the chain before accepting aliases, then compare full-width file IDs.
    assertDirectoryChain(file)
    const real = fs.realpathSync.native(file)
    const a = fs.lstatSync(file, { bigint: true }), b = fs.lstatSync(real, { bigint: true })
    return a.dev === b.dev && a.ino === b.ino
  }
  const real = fs.realpathSync(file)
  if (real === file) return true
  if (platform === 'darwin' || platform === 'win32') {
    // OC R10 #8: On darwin (APFS/HFS+) or simulated win32, realpathSync may
    // return canonical NFC/NFD or case spelling for the exact same inode.
    // Accept ONLY when NO component along `file` is a symbolic link AND
    // physical `(dev, ino)` matches `real`!
    const isPosixShaped = typeof file === 'string' && file.startsWith('/')
    const api = platform === 'win32' && !isPosixShaped ? path.win32 : path.posix
    const parsed = api.parse(file)
    if (parsed.root) {
      const sepRe = platform === 'win32' ? /[\\/]+/ : /\/+/
      let cursor = parsed.root
      for (const seg of file.slice(parsed.root.length).split(sepRe).filter(Boolean)) {
        cursor = api.join(cursor, seg)
        const st = fs.lstatSync(cursor, { throwIfNoEntry: false })
        if (!st || st.isSymbolicLink()) return false
      }
    }
    const a = fs.lstatSync(file, { bigint: true })
    const b = fs.lstatSync(real, { bigint: true })
    return !a.isSymbolicLink() && !b.isSymbolicLink()
      && a.dev !== undefined && a.ino !== undefined && a.ino !== 0n
      && a.dev === b.dev && a.ino === b.ino
  }
  return false
}

// Expand existing Windows components before applying workspace/private-root
// policy, including for a missing descendant beneath an 8.3 directory alias.
export function workspacePath(file) {
  if (process.platform !== 'win32') return file
  const missing = []
  let current = ordinaryPath(file)
  while (!fs.lstatSync(current, { throwIfNoEntry: false })) {
    const parent = path.dirname(current)
    if (parent === current) return ordinaryPath(file)
    missing.unshift(path.basename(current))
    current = parent
  }
  assertDirectoryChain(current)
  return path.join(ordinaryPath(fs.realpathSync.native(current)), ...missing)
}

// Canonicalize existing ancestors without requiring a new store to exist yet.
export function resolveExistingAncestor(file) {
  const absolute = path.resolve(file)
  try { return ordinaryPath(fs.realpathSync.native(absolute)) }
  catch (error) {
    const parent = path.dirname(absolute)
    if (error.code !== 'ENOENT' || parent === absolute) throw error
    return path.join(resolveExistingAncestor(parent), path.basename(absolute))
  }
}

export function pathContains(root, target, platform = process.platform) {
  const isPosixShaped = typeof root === 'string' && root.startsWith('/') && typeof target === 'string' && target.startsWith('/')
  const api = platform === 'win32' && !isPosixShaped ? path.win32 : path.posix
  const resolvedRoot = api.resolve(isPosixShaped ? root : ordinaryPath(root, platform))
  const resolvedTarget = api.resolve(isPosixShaped ? target : ordinaryPath(target, platform))
  if (platform === 'linux') {
    const prefix = resolvedRoot.endsWith(api.sep) ? resolvedRoot : resolvedRoot + api.sep
    return resolvedTarget === resolvedRoot || resolvedTarget.startsWith(prefix)
  }
  const pr = api.parse(resolvedRoot)
  const pt = api.parse(resolvedTarget)
  if (!pr.root || !pt.root) {
    const baseFold = platform === 'darwin' ? resolvedRoot.normalize('NFC').toLowerCase() : resolvedRoot.toLowerCase()
    const targetFold = platform === 'darwin' ? resolvedTarget.normalize('NFC').toLowerCase() : resolvedTarget.toLowerCase()
    const foldPrefix = baseFold.endsWith(api.sep) ? baseFold : baseFold + api.sep
    return targetFold === baseFold || targetFold.startsWith(foldPrefix)
  }
  const sameRoot = platform === 'win32'
    ? pr.root.toLowerCase() === pt.root.toLowerCase()
    : pr.root === pt.root
  if (!sameRoot) return false
  // OC R9 #12: Split on `\` ONLY on Windows; on POSIX/darwin `\` is a literal filename character.
  const sepRe = platform === 'win32' ? /[\\/]+/ : /\/+/
  const rSegs = resolvedRoot.slice(pr.root.length).split(sepRe).filter(Boolean)
  const tSegs = resolvedTarget.slice(pt.root.length).split(sepRe).filter(Boolean)
  if (tSegs.length < rSegs.length) return false
  let exactMatch = true
  for (let i = 0; i < rSegs.length; i++) {
    if (rSegs[i] === tSegs[i]) continue
    exactMatch = false
    // OC R9 #10: On darwin (APFS/HFS+), do NOT reject NFC vs NFD (e.g., `Café` vs
    // `Cafe\u0301`) before checking Unicode normalization and physical (dev, ino)!
    const rFold = platform === 'darwin' ? rSegs[i].normalize('NFC').toLowerCase() : rSegs[i].toLowerCase()
    const tFold = platform === 'darwin' ? tSegs[i].normalize('NFC').toLowerCase() : tSegs[i].toLowerCase()
    if (rFold !== tFold) return false
  }
  if (exactMatch) return true
  // Pi R8 #12 + OC R9 #10: Folded containment matched, but at least one segment
  // differs in case or (on darwin) Unicode normalization. Verify physical (dev, ino)
  // identity AND per-segment parent sensitivity on BOTH win32 and darwin!
  const targetPrefix = rSegs.length ? api.join(pt.root, ...tSegs.slice(0, rSegs.length)) : pt.root
  const rootStat = lstatNoEntry(resolvedRoot)
  const prefixStat = lstatNoEntry(targetPrefix)
  if (
    rootStat && prefixStat
    && !rootStat.isSymbolicLink() && !prefixStat.isSymbolicLink()
    && rootStat.dev !== undefined && rootStat.ino !== undefined && rootStat.ino !== 0n
    && prefixStat.dev !== undefined && prefixStat.ino !== undefined && prefixStat.ino !== 0n
  ) {
    return rootStat.dev === prefixStat.dev && rootStat.ino === prefixStat.ino
  }
  let fsCursor = pr.root
  let parentExists = true
  for (let i = 0; i < rSegs.length; i++) {
    if (parentExists) {
      const parentStat = lstatNoEntry(fsCursor)
      if (parentStat && parentStat.isDirectory() && !parentStat.isSymbolicLink()) {
        // Skip probing the host OS's filesystem root (e.g., Linux `/`) when evaluating
        // synthetic cross-platform paths for another OS (`platform !== process.platform`).
        const skipForeignRootProbe = fsCursor === pr.root && platform !== process.platform
        if (rSegs[i] !== tSegs[i] && !skipForeignRootProbe) {
          const differsInCase = platform === 'darwin'
            ? rSegs[i].normalize('NFC') !== tSegs[i].normalize('NFC')
            : true
          const differsInNorm = platform === 'darwin'
            && rSegs[i].toLowerCase() !== tSegs[i].toLowerCase()
          if (differsInCase && !isDirectoryCaseInsensitive(fsCursor, { platform, readOnly: true })) {
            return false
          }
          if (
            differsInNorm
            && process.platform === 'darwin'
            && !isDirectoryUnicodeNormalizing(fsCursor, rSegs[i], { platform, readOnly: true })
          ) {
            return false
          }
        }
        fsCursor = api.join(fsCursor, rSegs[i])
      } else {
        parentExists = false
      }
    }
  }
  if (rootStat || prefixStat) {
    // One exists on disk and the other doesn't — if parent existed and folded/normalized,
    // both stats would have resolved to the same inode; otherwise they disagree.
    return false
  }
  return true
}

// Grants on case-sensitive APFS or case-sensitive NTFS folders must not admit a
// case-variant sibling. Verify on-disk identity when folded and lexical containment disagree.
export function withinWorkspace(root, target, platform = process.platform) {
  if (!pathContains(root, target, platform)) return false
  if (platform === 'linux') return true
  const isPosixShaped = typeof root === 'string' && root.startsWith('/') && typeof target === 'string' && target.startsWith('/')
  const api = platform === 'win32' && !isPosixShaped ? path.win32 : path.posix
  const resolvedRoot = api.resolve(isPosixShaped ? root : ordinaryPath(root, platform))
  const resolvedTarget = api.resolve(isPosixShaped ? target : ordinaryPath(target, platform))
  const pr = api.parse(resolvedRoot)
  const pt = api.parse(resolvedTarget)
  if (!pr.root || !pt.root) return true
  const sepRe = platform === 'win32' ? /[\\/]+/ : /\/+/
  const rSegs = resolvedRoot.slice(pr.root.length).split(sepRe).filter(Boolean)
  const tSegs = resolvedTarget.slice(pt.root.length).split(sepRe).filter(Boolean)
  if (rSegs.every((seg, i) => seg === tSegs[i])) return true
  const prefix = rSegs.length ? api.join(pt.root, ...tSegs.slice(0, rSegs.length)) : pt.root
  let a, b
  try { a = fs.statSync(resolvedRoot, { throwIfNoEntry: false, bigint: true }) } catch (err) {
    if (err?.code !== 'ENOENT' && err?.code !== 'ENOTDIR') throw err
  }
  try { b = fs.statSync(prefix, { throwIfNoEntry: false, bigint: true }) } catch (err) {
    if (err?.code !== 'ENOENT' && err?.code !== 'ENOTDIR') throw err
  }
  if (
    a && b
    && a.dev !== undefined && a.ino !== undefined && a.ino !== 0n
    && b.dev !== undefined && b.ino !== undefined && b.ino !== 0n
  ) {
    return a.dev === b.dev && a.ino === b.ino
  }
  if (a || b) return false
  return true
}

/**
 * Compute the relative path of `target` beneath `root` using hardened
 * `withinWorkspace` (per-segment case sensitivity, darwin NFC/NFD, and
 * `(dev, ino)` identity checks). Returns `null` if `target` is outside `root`,
 * `''` if `target` is the same directory as `root`, or the relative path joined
 * with the target platform's separator. Never converts POSIX `\` into `/`.
 */
export function relativeWithin(root, target, platform = process.platform) {
  if (typeof root !== 'string' || typeof target !== 'string' || !root || !target) return null
  if (!withinWorkspace(root, target, platform)) return null
  const isPosixShaped = root.startsWith('/') && target.startsWith('/')
  const api = platform === 'win32' && !isPosixShaped ? path.win32 : path.posix
  const resolvedRoot = api.resolve(isPosixShaped ? root : ordinaryPath(root, platform))
  const resolvedTarget = api.resolve(isPosixShaped ? target : ordinaryPath(target, platform))
  const pr = api.parse(resolvedRoot)
  const pt = api.parse(resolvedTarget)
  if (!pr.root || !pt.root) {
    const rel = api.relative(resolvedRoot, resolvedTarget)
    if (rel === '..' || rel.startsWith('..' + api.sep) || api.isAbsolute(rel)) return null
    return rel
  }
  const sepRe = platform === 'win32' ? /[\\/]+/ : /\/+/
  const rSegs = resolvedRoot.slice(pr.root.length).split(sepRe).filter(Boolean)
  const tSegs = resolvedTarget.slice(pt.root.length).split(sepRe).filter(Boolean)
  if (tSegs.length < rSegs.length) return null
  return tSegs.slice(rSegs.length).join(api.sep)
}

let attributesWithError
const WIN32_ATTR_ERROR_CODES = {
  2: 'ENOENT',    // ERROR_FILE_NOT_FOUND
  3: 'ENOENT',    // ERROR_PATH_NOT_FOUND
  5: 'EACCES',    // ERROR_ACCESS_DENIED
  21: 'EIO',      // ERROR_NOT_READY
  32: 'EBUSY',    // ERROR_SHARING_VIOLATION
  33: 'EBUSY',    // ERROR_LOCK_VIOLATION
  53: 'ENOENT',   // ERROR_BAD_NETPATH
  67: 'ENOENT',   // ERROR_BAD_NET_NAME
  123: 'ENOENT',  // ERROR_INVALID_NAME
  161: 'ENOENT',  // ERROR_BAD_PATHNAME
  267: 'ENOTDIR', // ERROR_DIRECTORY
}

function loadWindowsGetFileAttributes() {
  const kernel = createRequire(import.meta.url)('koffi').load('kernel32.dll')
  const getAttrs = kernel.func('uint32_t __stdcall GetFileAttributesW(str16 path)')
  const lastError = kernel.func('uint32_t __stdcall GetLastError()')
  // Koffi saves the Win32 LastErrorValue on native return and restores it
  // on the next synchronous FFI call. Keep those calls adjacent.
  return target => {
    const bits = getAttrs(target)
    return bits === 0xffffffff ? { bits, win32: lastError() } : { bits, win32: null }
  }
}

export function assertNoReparse(file, { platform = process.platform, getFileAttributes } = {}) {
  if (platform !== 'win32') return 0
  if (typeof getFileAttributes !== 'function' && process.platform !== 'win32') return 0
  // Junctions and symlinks are visible to lstat. Other reparse tags require
  // FILE_ATTRIBUTE_REPARSE_POINT, which Node's Stats does not expose.
  let bits
  let win32 = null
  if (typeof getFileAttributes === 'function') {
    const res = getFileAttributes(file)
    if (typeof res === 'number') {
      bits = res
    } else {
      bits = res?.bits
      win32 = res?.win32 ?? null
    }
  } else {
    if (!attributesWithError) attributesWithError = loadWindowsGetFileAttributes()
    ;({ bits, win32 } = attributesWithError(path.toNamespacedPath(file)))
  }
  if (bits === 0xffffffff) {
    // Pi R12 #7: Never map INVALID_FILE_ATTRIBUTES for an absent directory or
    // path (`ERROR_FILE_NOT_FOUND` / `ERROR_PATH_NOT_FOUND` / `ERROR_DIRECTORY`)
    // to `ELOOP`; propagate `ENOENT` / `ENOTDIR` / OS errno cleanly!
    const mapped = win32 !== null ? WIN32_ATTR_ERROR_CODES[win32] : null
    if (mapped) {
      throw Object.assign(
        Error(`${mapped}: GetFileAttributesW failed (${win32}) for '${file}'`),
        { code: mapped, win32 },
      )
    }
    try {
      fs.lstatSync(file)
    } catch (lstatError) {
      if (lstatError?.code && lstatError.code !== 'ELOOP') {
        throw lstatError
      }
    }
    throw Object.assign(
      Error('Unverified Windows path'),
      { code: 'ELOOP', ...(win32 !== null ? { win32 } : {}) },
    )
  }
  if (bits & 0x400) throw Object.assign(Error('Unverified Windows path'), { code: 'ELOOP' })
  return bits
}

export function assertDirectoryChain(directory, { platform = process.platform, getFileAttributes } = {}) {
  if (platform !== 'win32') return
  if (typeof getFileAttributes !== 'function' && process.platform !== 'win32') return
  const isPosixShaped = typeof directory === 'string' && directory.startsWith('/')
  const pathApi = isPosixShaped ? path.posix : path.win32
  let ancestor = isPosixShaped
    ? path.posix.resolve(directory)
    : path.win32.resolve(ordinaryPath(directory, 'win32'))
  let missingError = null
  while (true) {
    try {
      const bits = assertNoReparse(ancestor, { platform, getFileAttributes })
      // If a descendant was absent and this existing ancestor is NOT a directory
      // (FILE_ATTRIBUTE_DIRECTORY = 0x10), record ENOTDIR instead of ENOENT while
      // continuing to verify all higher ancestors have no reparse points!
      if (missingError && typeof bits === 'number' && (bits & 0x10) === 0 && missingError.code !== 'ENOTDIR') {
        missingError = Object.assign(Error(`ENOTDIR: not a directory '${ancestor}'`), { code: 'ENOTDIR' })
      }
    } catch (error) {
      if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') {
        if (!missingError || (missingError.code === 'ENOENT' && error.code === 'ENOTDIR')) {
          missingError = error
        }
      } else {
        throw error
      }
    }
    const parent = pathApi.dirname(ancestor)
    if (parent === ancestor) break
    ancestor = parent
  }
  if (missingError) throw missingError
}

// On Windows use this only in an ACL-protected directory. Node does not expose
// FILE_FLAG_OPEN_REPARSE_POINT. Pin the opened regular file before using it.
export function openNoFollow(file, flags, mode = 0o600, { platform = process.platform, getFileAttributes } = {}) {
  const useWindowsPath = platform === 'win32' && (process.platform === 'win32' || typeof getFileAttributes === 'function')
  if (!useWindowsPath) {
    const isWrite = Boolean(flags & (fs.constants.O_WRONLY | fs.constants.O_RDWR | fs.constants.O_CREAT))
    if (!isWrite) {
      const prior = fs.lstatSync(file, { throwIfNoEntry: false })
      if (prior) {
        if (prior.isSymbolicLink()) {
          throw Object.assign(new Error(`ELOOP: too many symbolic links encountered, open '${file}'`), { code: 'ELOOP' })
        }
        if (!prior.isFile() && !prior.isDirectory()) {
          throw Object.assign(new Error('WORKFLOW_STORAGE_UNSAFE_FILE'), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
        }
      }
    }
    const openFlags = flags | fs.constants.O_NOFOLLOW | (fs.constants.O_NONBLOCK ?? 0)
    const fd = fs.openSync(file, openFlags, mode)
    if (!isWrite) {
      try {
        const stat = fs.fstatSync(fd)
        if (!stat.isFile()) {
          throw Object.assign(new Error('WORKFLOW_STORAGE_UNSAFE_FILE'), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
        }
      } catch (error) {
        try { fs.closeSync(fd) } catch {}
        throw error
      }
    }
    return fd
  }
  const reject = () => { throw Object.assign(Error('Unsafe file or reparse point'), { code: 'ELOOP' }) }
  const isPosixShaped = typeof file === 'string' && file.startsWith('/')
  const pathApi = isPosixShaped ? path.posix : path.win32
  const attrOpts = { platform, getFileAttributes }
  const prior = fs.lstatSync(file, { throwIfNoEntry: false, bigint: true })
  assertDirectoryChain(pathApi.dirname(file), attrOpts)
  if (prior) {
    assertNoReparse(file, attrOpts)
    if (prior.isSymbolicLink()) reject()
    if (!prior.isFile()) {
      throw Object.assign(new Error('WORKFLOW_STORAGE_UNSAFE_FILE'), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
    }
  }
  if (flags & fs.constants.O_TRUNC) throw new Error('Truncate only after pinning the file')
  const fd = fs.openSync(file, flags, mode)
  try {
    assertNoReparse(file, attrOpts)
    const opened = fs.fstatSync(fd, { bigint: true }), current = fs.lstatSync(file, { bigint: true })
    if (!current.isFile() || opened.ino !== current.ino || opened.dev !== current.dev ||
        (prior && (prior.ino !== opened.ino || prior.dev !== opened.dev)) ||
        !isRealPath(file, platform)) reject()
    return fd
  } catch (error) { fs.closeSync(fd); throw error }
}

const HOST_IS_WIN32 = process.platform === 'win32'

export function syncDirectory(dir) {
  // Win32 Node exposes FlushFileBuffers for files, but cannot open directory handles.
  if (HOST_IS_WIN32 || process.platform === 'win32') return
  const fd = fs.openSync(dir, fs.constants.O_RDONLY | fs.constants.O_DIRECTORY | fs.constants.O_NOFOLLOW)
  try { fs.fsyncSync(fd) } finally { fs.closeSync(fd) }
}

let moveWithError
let moveExclusiveWithError
const WIN32_MOVE_ERROR_CODES = {
  2: 'ENOENT',
  3: 'ENOENT',
  5: 'EACCES',
  17: 'EXDEV',
  32: 'EBUSY',
  33: 'EBUSY',
  80: 'EEXIST',
  183: 'EEXIST',
}

function loadWindowsMoveFile() {
  const kernel = createRequire(import.meta.url)('koffi').load('kernel32.dll')
  const moveFile = kernel.func('int __stdcall MoveFileExW(str16 source, str16 dest, uint32_t flags)')
  const lastError = kernel.func('uint32_t __stdcall GetLastError()')
  // Koffi saves the Win32 LastErrorValue on native return and restores it
  // on the next synchronous FFI call. Keep those calls adjacent.
  return (source, dest, flags) => moveFile(source, dest, flags) ? null : lastError()
}

function windowsRename(from, to) {
  if (!moveWithError) {
    const move = loadWindowsMoveFile()
    // MOVEFILE_REPLACE_EXISTING (0x1) | MOVEFILE_WRITE_THROUGH (0x8).
    // Write-through supplies the Windows durability boundary in lieu of POSIX directory fsync.
    moveWithError = (source, dest) => move(source, dest, 9)
  }
  const win32 = moveWithError(path.toNamespacedPath(from), path.toNamespacedPath(to))
  if (win32 !== null) {
    const code = WIN32_MOVE_ERROR_CODES[win32] ?? 'EIO'
    throw Object.assign(Error('MoveFileExW failed (' + win32 + ')'), { code, win32 })
  }
}

function windowsMoveExclusive(from, to) {
  if (!moveExclusiveWithError) {
    const move = loadWindowsMoveFile()
    // MOVEFILE_WRITE_THROUGH (0x8) WITHOUT MOVEFILE_REPLACE_EXISTING:
    // atomically fails with ERROR_ALREADY_EXISTS / ERROR_FILE_EXISTS if dest exists.
    moveExclusiveWithError = (source, dest) => move(source, dest, 8)
  }
  const win32 = moveExclusiveWithError(path.toNamespacedPath(from), path.toNamespacedPath(to))
  if (win32 !== null) {
    const code = WIN32_MOVE_ERROR_CODES[win32] ?? 'EIO'
    throw Object.assign(Error('MoveFileExW exclusive failed (' + win32 + ')'), { code, win32 })
  }
}

const ORIGINAL_RENAME_SYNC = fs.renameSync

function isTestMockedFsFn(current, original) {
  return current !== original && (
    typeof current?.mock === 'object'
    || Boolean(process.env.NODE_TEST_CONTEXT)
  )
}

export function atomicRename(from, to, { platform = process.platform,
  rename = (process.platform === 'win32' && !isTestMockedFsFn(fs.renameSync, ORIGINAL_RENAME_SYNC)) ? windowsRename : fs.renameSync } = {}) {
  for (let attempt = 0; ; attempt++) {
    try { return rename(from, to) } catch (error) {
      if (platform !== 'win32' || attempt >= 5 || !['EPERM', 'EBUSY', 'EACCES'].includes(error.code)) throw error
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5 * 2 ** attempt)
    }
  }
}

const LINUX_RENAMEAT2_SYSCALL = {
  x64: 316,
  arm64: 276,
  ia32: 353,
  arm: 382,
  riscv64: 276,
  ppc64: 357,
  s390x: 347,
}

const ERRNO_CODE_MAP = (() => {
  const map = new Map([
    [1, 'EPERM'],
    [2, 'ENOENT'],
    [5, 'EIO'],
    [13, 'EACCES'],
    [16, 'EBUSY'],
    [17, 'EEXIST'],
    [18, 'EXDEV'],
    [20, 'ENOTDIR'],
    [21, 'EISDIR'],
    [22, 'EINVAL'],
    [28, 'ENOSPC'],
    [30, 'EROFS'],
    [38, 'ENOSYS'],
    [45, 'ENOTSUP'],
    [95, 'ENOTSUP'],
  ])
  for (const [code, num] of Object.entries(os.constants.errno ?? {})) {
    if (typeof num === 'number' && !map.has(num)) map.set(num, code)
  }
  return map
})()

const LINUX_RENAMEAT2_PY = [
  'import ctypes, os, sys',
  'nr = int(sys.argv[1])',
  'src = os.fsencode(sys.argv[2])',
  'dst = os.fsencode(sys.argv[3])',
  'libc = ctypes.CDLL(None, use_errno=True)',
  'libc.syscall.restype = ctypes.c_long',
  'libc.syscall.argtypes = [ctypes.c_long, ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]',
  'rc = libc.syscall(nr, -100, src, -100, dst, 1)',
  'if rc != 0:',
  '    sys.stdout.write(str(ctypes.get_errno()))',
  '    sys.exit(2)',
].join('\n')

const DARWIN_RENAMEX_NP_PY = [
  'import ctypes, os, sys',
  'src = os.fsencode(sys.argv[1])',
  'dst = os.fsencode(sys.argv[2])',
  'libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)',
  'libc.renamex_np.restype = ctypes.c_int',
  'libc.renamex_np.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]',
  'rc = libc.renamex_np(src, dst, 4)',
  'if rc != 0:',
  '    sys.stdout.write(str(ctypes.get_errno()))',
  '    sys.exit(2)',
].join('\n')

function resolveSystemPython() {
  return ['/usr/bin/python3', '/bin/python3', '/usr/local/bin/python3'].find(candidate => fs.existsSync(candidate)) ?? null
}

/**
 * Kernel-atomic non-replacing rename on POSIX:
 * - Linux: `renameat2(AT_FDCWD, from, AT_FDCWD, to, RENAME_NOREPLACE)`
 * - macOS: `renamex_np(from, to, RENAME_EXCL)`
 * Maps kernel errno directly (errno 17 -> EEXIST). Fails closed with ENOTSUP
 * when unsupported or unavailable.
 */
export function renameNoReplacePosix(from, to, {
  platform = process.platform,
  arch = process.arch,
  pythonBin = resolveSystemPython(),
} = {}) {
  if (!pythonBin) {
    throw Object.assign(new Error(`ENOTSUP: python3 unavailable for atomic renameNoReplace('${to}')`), { code: 'ENOTSUP' })
  }
  let args
  if (platform === 'linux') {
    const nr = LINUX_RENAMEAT2_SYSCALL[arch]
    if (nr === undefined) {
      throw Object.assign(new Error(`ENOTSUP: unsupported Linux arch '${arch}' for renameat2`), { code: 'ENOTSUP' })
    }
    args = ['-IS', '-c', LINUX_RENAMEAT2_PY, String(nr), from, to]
  } else if (platform === 'darwin') {
    args = ['-IS', '-c', DARWIN_RENAMEX_NP_PY, from, to]
  } else {
    throw Object.assign(new Error(`ENOTSUP: atomic renameNoReplace unsupported on platform '${platform}'`), { code: 'ENOTSUP' })
  }
  const result = spawnSync(pythonBin, args, {
    encoding: 'utf8',
    timeout: 5000,
    windowsHide: true,
    env: { LC_ALL: 'C' },
  })
  if (result.error) {
    throw Object.assign(
      new Error(`ENOTSUP: atomic renameNoReplace helper failed: ${result.error.message}`),
      { code: 'ENOTSUP', cause: result.error },
    )
  }
  if (result.status === 0) return
  if (result.status === 2) {
    const errnoNum = Number.parseInt(String(result.stdout ?? '').trim(), 10)
    const code = ERRNO_CODE_MAP.get(errnoNum) ?? (errnoNum === 17 ? 'EEXIST' : 'EIO')
    throw Object.assign(
      new Error(`${code}: atomic renameNoReplace failed (errno ${Number.isFinite(errnoNum) ? errnoNum : 'unknown'}) for '${to}'`),
      { code, errno: Number.isFinite(errnoNum) ? -errnoNum : undefined },
    )
  }
  throw Object.assign(
    new Error(`ENOTSUP: atomic renameNoReplace helper exited with status ${result.status}`),
    { code: 'ENOTSUP' },
  )
}

/**
 * Atomically publish a staged file `from` to `to` ONLY if `to` does not already exist.
 * Never overwrites an independently created destination and never exposes partial bytes.
 *
 * - Win32: `MoveFileExW` with `MOVEFILE_WRITE_THROUGH` (without `MOVEFILE_REPLACE_EXISTING`)
 * - POSIX Tier 1: `linkSync(from, to)` -> `unlinkSync(from)` -> `syncDirectory`
 * - POSIX Tier 2: kernel `renameat2(RENAME_NOREPLACE)` (Linux) / `renamex_np(RENAME_EXCL)` (macOS) -> `syncDirectory`
 * - POSIX Tier 3: fail closed with `ENOTSUP` (unlinking `from`)
 */
const ORIGINAL_LINK_SYNC = fs.linkSync
const ORIGINAL_UNLINK_SYNC = fs.unlinkSync

export function publishExclusiveFile(from, to, {
  platform = process.platform,
  link: explicitLink,
  unlink: explicitUnlink,
  moveExclusive = windowsMoveExclusive,
  renameNoReplace = renameNoReplacePosix,
  syncDir = syncDirectory,
  onPublished,
} = {}) {
  const link = explicitLink ?? fs.linkSync
  const unlink = explicitUnlink ?? fs.unlinkSync
  const runWin32MoveExclusive = () => {
    for (let attempt = 0; ; attempt++) {
      try {
        moveExclusive(from, to)
        onPublished?.()
        return
      } catch (error) {
        if (attempt >= 5 || !['EPERM', 'EBUSY', 'EACCES'].includes(error.code)) throw error
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5 * 2 ** attempt)
      }
    }
  }
  if (
    platform === 'win32'
    && explicitLink === undefined
    && explicitUnlink === undefined
    && !isTestMockedFsFn(link, ORIGINAL_LINK_SYNC)
    && !isTestMockedFsFn(unlink, ORIGINAL_UNLINK_SYNC)
  ) {
    runWin32MoveExclusive()
    return
  }
  let linkFallback = false
  try {
    link(from, to)
  } catch (error) {
    if (error.code === 'EEXIST') throw error
    if (!['EXDEV', 'EPERM', 'ENOTSUP', 'EOPNOTSUPP', 'ENOSYS'].includes(error.code)) throw error
    linkFallback = true
  }
  if (!linkFallback) {
    // Destination is already atomically published and visible as soon as link()
    // succeeds — notify onPublished IMMEDIATELY BEFORE unlink(from) so any
    // subsequent unlink/sync error never enters an unpublished rollback path.
    onPublished?.()
    try {
      unlink(from)
    } catch (unlinkError) {
      if (unlinkError.code !== 'ENOENT') {
        try { syncDir(path.dirname(to)) } catch {}
        throw unlinkError
      }
    }
    syncDir(path.dirname(to))
    return
  }
  if (platform === 'win32') {
    runWin32MoveExclusive()
    return
  }
  try {
    renameNoReplace(from, to, { platform })
  } catch (error) {
    if (['ENOTSUP', 'EOPNOTSUPP', 'ENOSYS', 'EINVAL'].includes(error?.code)) {
      try {
        unlink(from)
      } catch (unlinkError) {
        if (unlinkError.code !== 'ENOENT') throw unlinkError
      }
      throw Object.assign(
        new Error(`ENOTSUP: atomic non-replacing exclusive publish unavailable for '${to}'`),
        { code: 'ENOTSUP' },
      )
    }
    throw error
  }
  onPublished?.()
  syncDir(path.dirname(to))
}
