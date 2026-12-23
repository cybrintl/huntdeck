import { programOf, tokenize } from '../engine/events.ts'

/**
 * What healthy Windows machines run. Built from process logs of clean
 * installations in daily use, so "normal" is a measurement and not a guess.
 * Each value is a bit mask with one bit per machine.
 */
export interface Usage { starts: number; dirs: Record<string, number>; parents: Record<string, number>; switches: Record<string, number> }
export interface Baseline { source: string; machines: string[]; starts: number;
  /** Machines on which a note in `parts.yml` applies, by `partId`. */
  parts: Record<string, number>; programs: Record<string, Usage>; commands: Record<string, number> }

export interface ProcessStart { command: string; image?: string; parent?: string }

/** Programs that run what they are given. For these a familiar switch says nothing about the content. */
export const INTERPRETER = /^(?:cmd|powershell|pwsh|powershell_ise|wscript|cscript|mshta|rundll32|regsvr32|msiexec|reg|regedit|schtasks|at|sc|net1?|netsh|wmic|certutil|bitsadmin|curl|ssh|scp|python\w*|node|java\w*|perl|ruby|php|bash|sh|wsl|msbuild|installutil|regasm|regsvcs|csc|cmstp|forfiles|pcalua|explorer|odbcconf|control|hh|ftp|tar|esentutl|vssadmin|wbadmin|bcdedit|wevtutil|fsutil|taskkill|nltest|dsquery|setspn|whoami|psexec\w*|rclone|procdump\w*|7z\w*|winrar|rar)$/

const bare = (name: string): string => name.toLowerCase().replace(/\.exe$/, '')

/** A folder without the parts that differ between two installations. */
export const folderOf = (image: string): string => image.toLowerCase().replace(/^["']|["']$/g, '').replace(/^\\(?:\\\?|\?\?)\\/, '')
  .replace(/^%(?:systemroot|windir)%/, 'c:\\windows').replace(/^\\systemroot/, 'c:\\windows').replace(/^%(?:programfiles)%/, 'c:\\program files')
  .replace(/[^\\]*$/, '').replace(/\\users\\[^\\]+\\/, '\\users\\*\\').replace(/\\windowsapps\\([a-z.]+)[^\\]*\\/, '\\windowsapps\\$1*\\')
  .replace(/\\winsxs\\[^\\]+\\/, '\\winsxs\\*\\').replace(/\{[0-9a-f-]{30,}\}/g, '*').replace(/\\temp\\.+/, '\\temp\\*\\').replace(/v?\d+(?:\.\d+)+[\w-]*/g, '#').replace(/\\+/g, '\\')

/** The command without numbers, users and identifiers. Encoded text of an interpreter stays, so it never matches. */
export function commandKey(command: string): string {
  const program = bare(programOf(command))
  const text = command.toLowerCase().replace(/["']/g, '').replace(/^\\(?:\\\?|\?\?)\\/, '').replace(/\\users\\[^\\\s]+\\/g, '\\users\\*\\').replace(/\\windowsapps\\([a-z.]+)[^\\\s]*\\/g, '\\windowsapps\\$1*\\')
    .replace(/\{?[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\}?/g, '*').replace(/\b0x[0-9a-f]+\b/g, '#')
  return (INTERPRETER.test(program) ? text : text.replace(/[a-z0-9+/_=-]{24,}/g, token => (/\d/.test(token) ? '*' : token)))
    .replace(/\d+/g, '#').replace(/#(?:[.,:#]+#)+/g, '#').replace(/\\+/g, '\\').replace(/\s+/g, ' ').trim()
}

/** Names of the options, without their values. */
export const switchesOf = (command: string): string[] => [...new Set(tokenize(command).slice(1).flatMap(token => {
  const [, name] = /^["']?((?:--?|\/)[a-z?][\w-]*)/i.exec(token) ?? []
  return name && name.length < 40 && !/^\/\w+\//.test(token) ? [name.toLowerCase().replace(/\d+/g, '#')] : []
}))]

export function buildBaseline(source: string, machines: { name: string; starts: ProcessStart[] }[]): Baseline {
  const out: Baseline = { source, parts: Object.create(null), machines: machines.map(machine => machine.name), starts: 0, programs: Object.create(null), commands: Object.create(null) }
  machines.forEach(({ starts }, i) => {
    const bit = 1 << i
    const add = (map: Record<string, number>, key: string): void => { if (key) map[key] = (map[key] ?? 0) | bit }
    for (const { command, image, parent } of starts) {
      const name = bare(programOf(image ? `"${image}"` : command))
      if (!name || name.length > 60) continue
      out.starts++
      const usage = (out.programs[name] ??= { starts: 0, dirs: Object.create(null), parents: Object.create(null), switches: Object.create(null) })
      usage.starts++
      if (image) add(usage.dirs, folderOf(image))
      if (parent) add(usage.parents, bare(programOf(`"${parent}"`)))
      for (const name of switchesOf(command)) add(usage.switches, name)
      const key = commandKey(command)
      if (key.length <= 400) add(out.commands, key)
    }
  })
  return out
}

export const bits = (mask = 0): number => { let n = 0; for (let m = mask; m; m &= m - 1) n++; return n }
const union = (map: Record<string, number>, mask: number): number => Object.values(map).reduce((all, value) => all | (value & mask), 0)

export interface Normality {
  /** Machines that ran this exact command, apart from numbers and user names. */
  same: number
  /** Machines that have the program. */
  machines: number
  of: number
  starts: number
  /** A known program in a known folder, with known options only. */
  usual: boolean
  /** Where the program normally is, when this one is somewhere else. */
  misplaced?: string
  /** Options that no normal machine used with this part of Windows. */
  strangeOptions?: string[]
  /** Programs that normally start it, when this parent is not one of them. */
  strangeParent?: string[]
}

const SYSTEM = /^c:\\windows\\(?:system32|syswow64|winsxs\\\*)?\\?/

/** `mask` leaves machines out, which is how the accuracy is measured. */
export function normality(baseline: Baseline, { command, image, parent }: ProcessStart, mask = 2 ** baseline.machines.length - 1): Normality {
  const path = image ?? (/^\s*["']?(?:\\\\\?\\|\\\?\?\\)?[a-z]:\\/i.test(command) ? (tokenize(command)[0] ?? '') : '')
  const name = bare(programOf(image ? `"${image}"` : command))
  const usage = Object.hasOwn(baseline.programs, name) ? baseline.programs[name] : undefined
  const has = usage ? union(usage.dirs, mask) : 0
  const out: Normality = { same: bits((Object.hasOwn(baseline.commands, commandKey(command)) ? baseline.commands[commandKey(command)]! : 0) & mask), machines: bits(has), of: bits(mask), starts: usage?.starts ?? 0, usual: false }
  if (!usage || !has) return out
  const folder = /[\\/]/.test(path) ? folderOf(path) : ''
  const dirs = Object.keys(usage.dirs).filter(dir => usage.dirs[dir]! & mask)
  const inPlace = !folder || dirs.includes(folder)
  // Only programs that Windows itself keeps in one place can be misplaced.
  if (!inPlace && out.machines >= 2 && dirs.every(dir => SYSTEM.test(dir)) && !SYSTEM.test(folder)) out.misplaced = dirs.sort((a, b) => bits(usage.dirs[b]! & mask) - bits(usage.dirs[a]! & mask))[0]!
  const started = parent ? bare(programOf(`"${parent.replace(/^["']|["']$/g, '')}"`)) : ''
  const parents = Object.keys(usage.parents).filter(other => usage.parents[other]! & mask)
  if (started && out.machines >= 3 && usage.starts >= 15 && parents.length <= 4 && !parents.includes(started) && !INTERPRETER.test(name) && (INTERPRETER.test(started) || !SYSTEM.test(folderOf(parent!))) && dirs.every(dir => SYSTEM.test(dir))) out.strangeParent = parents.sort((a, b) => bits(usage.parents[b]! & mask) - bits(usage.parents[a]! & mask))
  if (!INTERPRETER.test(name) && out.machines >= 3 && usage.starts >= 30 && dirs.every(dir => SYSTEM.test(dir))) {
    const strange = switchesOf(command).filter(option => !((Object.hasOwn(usage.switches, option) ? usage.switches[option]! : 0) & mask))
    if (strange.length) out.strangeOptions = strange
  }
  out.usual = Boolean(folder) && inPlace && !out.strangeParent && !INTERPRETER.test(name) && switchesOf(command).every(option => (Object.hasOwn(usage.switches, option) ? usage.switches[option]! : 0) & mask)
  return out
}
