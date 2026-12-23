import { eventsFor, programOf } from '../engine/events.ts'
import { shape } from '../engine/shape.ts'
import { isAlerting, type Engine } from '../engine/verdict.ts'
import type { Artifact, Platform, Rule, SyntheticEvent } from '../engine/types.ts'

/** Reads exported logs and tests every distinct command in them. Runs in the browser. */
type Row = Record<string, string>

/** One quoted value may hold line breaks and separators. */
export function parseCsv(text: string): Row[] {
  const head = text.slice(0, text.indexOf('\n') + 1 || undefined)
  const separator = [',', ';', '\t', '|'].reduce((a, b) => (head.split(b).length > head.split(a).length ? b : a))
  const rows: string[][] = []
  let row: string[] = []
  let cell = ''
  let quoted = false
  for (let i = 0; i < text.length; i++) {
    const char = text[i]!
    if (quoted) {
      if (char !== '"') cell += char
      else if (text[i + 1] === '"') { cell += '"'; i++ } else quoted = false
    } else if (char === '"' && !cell) quoted = true
    else if (char === separator) { row.push(cell); cell = '' } else if (char === '\n' || char === '\r') {
      if (char === '\r' && text[i + 1] === '\n') i++
      row.push(cell); cell = ''
      if (row.some(Boolean)) rows.push(row)
      row = []
    } else cell += char
  }
  row.push(cell)
  if (row.some(Boolean)) rows.push(row)
  const [names = [], ...body] = rows
  return body.map(values => Object.fromEntries(names.map((name, i) => [name.trim(), values[i] ?? ''])))
}

function flatten(value: unknown, prefix = '', out: Row = {}): Row {
  if (value !== null && typeof value === 'object') {
    // Windows event JSON writes fields as { "Name": "Image", "Value": "..." }.
    const pair = value as { Name?: unknown; '@Name'?: unknown; Value?: unknown; '#text'?: unknown }
    const name = pair.Name ?? pair['@Name']
    const text = pair.Value ?? pair['#text']
    if (typeof name === 'string' && (typeof text === 'string' || typeof text === 'number')) out[name] = String(text)
    else for (const [key, item] of Object.entries(value)) flatten(item, Array.isArray(value) ? prefix : prefix ? `${prefix}.${key}` : key, out)
  } else if (value !== null && value !== undefined && prefix) out[prefix] = String(value)
  return out
}

function parseJson(text: string): Row[] | null {
  const list = (value: any): unknown[] => (Array.isArray(value) ? value
    : [value?.value, value?.results, value?.Results, value?.hits?.hits, value?.Events, value?.data].find(Array.isArray) ?? [value])
  try { return list(JSON.parse(text)).map(item => flatten(item)) } catch { /* perhaps one object per line */ }
  const rows: Row[] = []
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue
    try { rows.push(flatten(JSON.parse(line))) } catch { if (!rows.length) return null }
  }
  return rows
}

/** Column names of Defender, Sysmon, Security 4688, Elastic, CrowdStrike and Splunk exports, without punctuation. */
const COLUMNS: Record<string, string[]> = {
  command: ['processcommandline', 'commandline', 'processcommandlinetext', 'eventdatacommandline', 'cmdline', 'command', 'cmd'],
  image: ['newprocessname', 'image', 'processexecutable', 'folderpath', 'imagefilename', 'processpath', 'exe', 'processname', 'filename'],
  parentImage: ['parentimage', 'parentprocessname', 'creatorprocessname', 'initiatingprocessfolderpath', 'processparentexecutable', 'parentbasefilename'],
  parentCommand: ['parentcommandline', 'initiatingprocesscommandline', 'processparentcommandline'],
  original: ['originalfilename', 'processversioninfooriginalfilename', 'processpeoriginalfilename'],
  script: ['scriptblocktext', 'powershellfilescriptblocktext'],
  registry: ['targetobject', 'registrypath'],
  details: ['details', 'registryvaluedata', 'registrydatastrings'],
  user: ['user', 'accountname', 'targetusername', 'subjectusername', 'username', 'initiatingprocessaccountname'],
  host: ['devicename', 'computer', 'computername', 'hostname', 'host', 'machinename'],
  pid: ['processguid', 'processentityid', 'processuniqueid', 'processid', 'newprocessid', 'processpid', 'targetprocessid', 'pid'],
  ppid: ['parentprocessguid', 'processparententityid', 'initiatingprocessuniqueid', 'parentprocessid', 'initiatingprocessid', 'processparentpid', 'creatorprocessid', 'ppid'],
  time: ['timestamp', 'utctime', 'timecreated', 'time', 'eventtime', 'timegenerated', 'date'],
}

const squash = (name: string): string => name.toLowerCase().replace(/[^a-z0-9]/g, '')

/** `Get-WinEvent` puts everything into one Message column. */
function unpackMessage(row: Row): Row {
  const message = Object.entries(row).find(([name]) => /^(?:message|description)$/i.test(name))?.[1]
  if (!message || !/\n|\r/.test(message)) return row
  const out = { ...row }
  for (const [, name, value] of message.matchAll(/^\s*([A-Z][\w ]{2,40}):[ \t]+(\S.*?)\s*$/gm)) out[name!.trim()] ??= value!
  const block = /Creating Scriptblock text \(\d+ of \d+\):\s*([\s\S]+?)\s*ScriptBlock ID:/i.exec(message)?.[1]
  if (block) out.ScriptBlockText = block
  return out
}

export interface LogEntry { artifact: Artifact; event: SyntheticEvent; host: string; user: string; time: string; image: string; parent: string; pid: string; ppid: string }

export interface ReadLog { entries: LogEntry[]; rows: number; columns: string[] }

const isWindows = (text: string): boolean => /^["']?(?:[a-z]:\\|\\\\|%)|\.(?:exe|dll|ps1|bat|cmd)\b/i.test(text)

export function readLog(source: string, platform: Platform | '' = ''): ReadLog {
  const text = source.replace(/^\ufeff/, '').replaceAll('\0', '')
  const start = text.trimStart()[0]
  let rows = start === '{' || start === '[' ? parseJson(text) : null
  let names: Record<string, string> = {}
  const map = (all: Row[]): Record<string, string> => {
    const seen = new Map<string, string>()
    for (const row of all.slice(0, 300)) for (const name of Object.keys(row)) {
      const key = squash(name)
      seen.set(key, name)
      // `EventData.CommandLine` and `_source.process.command_line`
      const parts = name.split('.')
      for (let i = 1; i < parts.length; i++) if (!seen.has(squash(parts.slice(i).join('')))) seen.set(squash(parts.slice(i).join('')), name)
    }
    return Object.fromEntries(Object.entries(COLUMNS).flatMap(([field, options]) => {
      const found = options.find(option => seen.has(option))
      return found ? [[field, seen.get(found)!]] : []
    }))
  }
  if (!rows) {
    rows = parseCsv(text).map(unpackMessage)
    names = map(rows)
    // No known column: a plain list of commands, one per line.
    if (!names.command && !names.script && !names.registry) {
      rows = text.split(/\r?\n/).filter(line => line.trim()).map(line => ({ CommandLine: line.trim() }))
      if (rows.length && rows.filter(row => /\s[-/\\"]|\.exe\b/i.test(row.CommandLine!)).length < rows.length * 0.2) return { entries: [], rows: rows.length, columns: [] }
    }
  } else rows = rows.map(unpackMessage)
  names = map(rows)

  const entries: LogEntry[] = []
  for (const row of rows) {
    const get = (field: string): string => (names[field] ? row[names[field]!]?.trim() ?? '' : '')
    const where = { host: get('host'), user: get('user'), time: get('time'), image: get('image'), parent: get('parentImage').replace(/^-$/, '') || programOf(get('parentCommand')), pid: get('pid'), ppid: get('ppid') }
    const command = get('command')
    const image = get('image')
    if (command) {
      const os: Platform = platform || (isWindows(command) || isWindows(image) ? 'windows' : /^\//.test(image || command) ? 'linux' : 'windows')
      const program = programOf(command)
      const artifact: Artifact = { kind: 'command', platform: os, raw: command, program: os === 'windows' && !/\.\w{2,4}$/.test(program) ? `${program}.exe` : program }
      const event = eventsFor({ ...artifact })[0]
      if (!event) continue
      // Recorded values replace the ones derived from the command line.
      const set = (field: string, value: string): void => { if (value && value !== '-') event.fields[field] = [{ text: value }] }
      event.fields.CommandLine = [{ text: command }]
      if (/[\\/]/.test(image)) set('Image', image)
      set('ParentImage', /[\\/]/.test(get('parentImage')) ? get('parentImage') : '')
      set('ParentCommandLine', get('parentCommand'))
      set('OriginalFileName', get('original'))
      set('User', get('user'))
      entries.push({ artifact, event, ...where })
    }
    const script = get('script')
    if (script) entries.push({ artifact: { kind: 'script', platform: 'windows', raw: script.length > 2000 ? `${script.slice(0, 2000)} ...` : script, program: 'powershell.exe' }, event: { category: 'ps_script', platform: 'windows', fields: { ScriptBlockText: [{ text: script }] } }, ...where })
    const registry = get('registry')
    if (registry) entries.push({ artifact: { kind: 'registry', platform: 'windows', raw: registry }, event: { category: 'registry', platform: 'windows', fields: { TargetObject: [{ text: registry }], ...(get('details') && { Details: [{ text: get('details') }] }), ...(image && { Image: [{ text: image }] }) } }, ...where })
  }
  return { entries, rows: rows.length, columns: [...new Set(Object.values(names))] }
}

/** Something seen in the log, however often it occurred. */
export interface Finding {
  artifact: Artifact
  count: number
  hosts: string[]
  users: string[]
  first: string
  rules: Rule[]
  /** The same command in a public report. */
  reported?: string
}

export interface LogReport { alert: Finding[]; reported: Finding[]; low: Finding[]; rare: Finding[]; distinct: number; /** Without a match, and part of normal Windows. */ normal: number }

/** `known` maps a command shape to the page of the reported command. */
export function checkLog(entries: LogEntry[], engine: Engine, known: ReadonlyMap<string, string>, isNormal: (entry: LogEntry) => boolean = () => false, progress?: (share: number) => void): LogReport {
  const groups = new Map<string, Finding & { hostSet: Set<string>; userSet: Set<string>; entry: LogEntry; events: Map<string, SyntheticEvent> }>()
  for (const entry of entries) {
    const { artifact, event, host, user, time } = entry
    const key = `${artifact.kind}:${shape(artifact.raw)}`
    let group = groups.get(key)
    if (!group) groups.set(key, group = { artifact, count: 0, hosts: [], users: [], first: time, rules: [], entry, hostSet: new Set(), userSet: new Set(), events: new Map() })
    group.count++
    if (host) group.hostSet.add(host)
    if (user) group.userSet.add(user)
    if (time && (!group.first || time < group.first)) group.first = time
    // The parent and the program folder can differ, and rules look at both. So can the rest of the text.
    const variant = JSON.stringify(event.fields)
    if (group.events.size < 40 && !group.events.has(variant)) group.events.set(variant, event)
  }
  const report: LogReport = { alert: [], reported: [], low: [], rare: [], distinct: groups.size, normal: 0 }
  let done = 0
  for (const [key, { hostSet, userSet, events, entry, ...finding }] of groups) {
    const rules = new Map<string, Rule>()
    for (const event of events.values()) for (const rule of engine.scan(event)) rules.set(rule.id, rule)
    const rank: Record<Rule['level'], number> = { critical: 4, high: 3, medium: 2, low: 1, informational: 0 }
    finding.rules = [...rules.values()].sort((a, b) => Number(isAlerting(b)) - Number(isAlerting(a)) || rank[b.level] - rank[a.level])
    finding.hosts = [...hostSet]
    finding.users = [...userSet]
    const page = known.get(key)
    if (page) finding.reported = page
    if (finding.rules.some(isAlerting)) report.alert.push(finding)
    else if (page) report.reported.push(finding)
    else if (finding.rules.length) report.low.push(finding)
    else if (isNormal(entry)) report.normal++
    else report.rare.push(finding)
    if (++done % 100 === 0) progress?.(done / groups.size)
  }
  const level = (finding: Finding): number => ['informational', 'low', 'medium', 'high', 'critical'].indexOf(finding.rules[0]?.level ?? 'informational')
  report.alert.sort((a, b) => level(b) - level(a) || a.count - b.count)
  for (const list of [report.reported, report.low, report.rare]) list.sort((a, b) => a.count - b.count || a.hosts.length - b.hosts.length)
  return report
}
