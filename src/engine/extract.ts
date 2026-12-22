import { tokenize } from './events.ts'
import { isNoise } from './noise.ts'
import { INTERPRETERS, MINIMUM_ARGUMENTS, SUBCOMMANDS, barePlatform, isShared } from './programs.ts'
import { shape } from './shape.ts'
import type { Artifact, ArtifactKind } from './types.ts'

/** A paragraph, list item, table cell or code element with its position. */
export interface Block {
  text: string
  /** `code`: marked up as code. `inline`: emphasised. `prose`: running text. */
  form: 'code' | 'inline' | 'prose'
  heading: string
}

/**
 * Sections that tell defenders what to run, or list disposable indicators.
 * A command in "Mitigations" is advice, not attacker behaviour.
 */
const NOT_TRADECRAFT = /mitigat|recommend|protect|guidance|defending|defend against|hunting|quer(?:y|ies)|detections?\b|detecting|learn more|reference|respond|response|harden|indicators? of|\biocs?\b|appendix|remediat|prevent|best practice|coverage|security copilot|take action|what (?:to do|customers)|workaround|patch(?:es|ing)?\b|yara|sigma|acknowledg|proof of concept|disclosure/i

export const isTradecraftSection = (heading: string): boolean => !NOT_TRADECRAFT.test(heading)

/** Undoes defanging and typographic substitutions made by publishing systems. */
export function normalizeText(value: string): string {
  return value
    // Some publishing systems escape code twice, or leave link markup inside it.
    .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#0?39;/g, "'").replace(/&amp;/g, '&')
    .replace(/<\/?(?:a|span|br|strong|em|b|i|code)(?:\s[^<>]*)?\/?>/gi, ' ')
    .replace(/[\u201c\u201d\u201e\u2033]/g, '"')
    .replace(/[\u2018\u2019\u201a\u2032]/g, "'")
    .replace(/(^|\s)\u2013(?=[A-Za-z])/g, '$1--')
    .replace(/[\u00a0\u2007\u202f]/g, ' ')
    .replace(/[\u200b-\u200d\u2060\ufeff\u00ad]/g, '')
    .replace(/\bhxxp/gi, 'http')
    .replace(/\[\.\]|\(\.\)|\[dot\]/gi, '.')
    .replace(/\[:\]/g, ':')
    .replace(/\[:\/\/\]/g, '://')
    // Paths copied out of JSON or source code: C:\\\\Users. A UNC prefix stays.
    .replace(/(?<=[\w:)}.-])\\\\(?=[\w{%.-])/g, '\\')
    .replace(/^[^"]*(?:\\"[^"]*)+$/, text => (/(?<!\\)"/.test(text) ? text : text.replace(/\\"/g, '"')))
    .replace(/\s+/g, ' ')
    .trim()
    // A console log line starts with the time, not with the command.
    .replace(/^(?:\d{4}-\d\d-\d\d[T ])?\d\d:\d\d:\d\d(?:\.\d+)?Z?\s+(?=\S)/, '')
}

const ELISION = /\u2026|\.{3,}|\[(?:redacted|snip(?:ped)?|truncated|encoded|removed)[^\]]*\]|<[^<>]*(?:redacted|snip|truncated|base64|payload|command|script|path|url|file|encoded)[^<>]*>|\bXXX+\b/i

/** An option, path, assignment, export or quoted value. A bare file name is not enough. */
const isStructural = (token: string): boolean => /^[-/+][\w?-]|[\\=,|<>@]\S|^["'|&<>]|:\/\/|^%\w+%/.test(token)

const looksLikeArgument = (token: string): boolean =>
  /^[-/+][\w?-]|^"|^'|[\\:=@%]|^\S+\.\w{2,4}$|^\d+$|,#?\w+$|^[|&<>]+$/.test(token) && !/^[\w'-]+[.,;:]$/.test(token)

export class Extractor {
  private readonly programs: Set<string>

  /** `programs` is the vocabulary of image names used by public Sigma rules. */
  constructor(programs: Iterable<string>) {
    this.programs = new Set(programs)
  }

  knows(program: string): boolean { return this.programs.has(program) }

  private command(text: string, marked: boolean): Artifact | null {
    const line = text.replace(/^[\u2190-\u27bf\s]+/, '').replace(/\s*[\u2190-\u21ff].*$/, '').replace(/^(?:PS\s)?[A-Z]:\\[^>]*>\s*/, '').replace(/^[$#>]\s+/, '').trim()
    const tokens = tokenize(line)
    const first = tokens[0]?.replace(/^["']|["']$/g, '')
    if (!first || tokens.length < 2 || line.length > 2000) return null
    // `processcmdline:("node.exe"` is search syntax. `%s,%s` is a format string.
    if (/[(:]/.test(first.replace(/^[a-z]:/i, '')) || /%s\b/.test(line)) return null
    const file = first.split(/[\\/]/).pop()!.toLowerCase()
    const bare = file.replace(/\.exe$/, '')
    if (!/^[\w.+-]{2,}$/.test(bare)) return null

    const explicit = file.endsWith('.exe')
    const platform = explicit ? (this.programs.has(file) ? 'windows' : null) : barePlatform(bare, line)
    if (!platform || (!marked && !explicit)) return null
    // Unix tools are lower case; "AWS secrets" is a phrase. A path without an
    // extension is a folder on Windows.
    if (platform !== 'windows' && first !== first.toLowerCase()) return null
    if (!explicit && first.includes('\\')) return null

    const args = tokens.slice(1)
    // Service host and COM server start-up lines are Windows itself at work.
    if (bare === 'svchost' && args.includes('-k')) return null
    if (/\s-embedding$/i.test(line)) return null
    // Container build history, not a shell command.
    if (line.includes('#(nop)')) return null
    if (/^(?:=|\+=|:|\()/.test(args[0]!)) return null
    const subcommand = SUBCOMMANDS[bare]
    const structured = args.some(isStructural)
    if (subcommand ? !subcommand.test(args[0]!) : !structured) return null
    // Needs one argument that means something: `curl -s` and `ps aux` do not.
    if (!args.some(token => token.replace(/^[-/]+/, '').length >= 5)) return null
    if (args.length < (MINIMUM_ARGUMENTS[bare] ?? 1) && !/[\\/]\w{2,}[\\/]/.test(args[0]!) && !args[0]!.startsWith('"')) return null
    // `cmd /c nslookup` names a program and nothing else.
    if (bare === 'cmd' && args.length === 2 && /^\/[a-z]*[ckr]$/i.test(args[0]!) && /^[\w.-]+$/.test(args[1]!)) return null
    if (INTERPRETERS.has(bare) && args.every(token => /^[\w./\\:$%\[\]-]*\.\w{2,4}$/.test(token))) return null

    const firstSegment = line.replace(/\\"/g, '').split(/\s\|\s/)[0]!
    const unbalanced = (firstSegment.match(/"/g)?.length ?? 0) % 2 === 1 || (line.replace(/\\"/g, '').match(/"/g)?.length ?? 0) % 2 === 1
    return {
      kind: 'command',
      platform,
      raw: line,
      program: platform === 'windows' ? `${bare}.exe` : bare,
      ...((ELISION.test(line) || unbalanced) && { truncated: true as const }),
    }
  }

  /** In running text a command ends at the first token that reads as a word. */
  private commandsInProse(text: string): Artifact[] {
    const found: Artifact[] = []
    const start = /(?:"[a-z]:\\[^"]+\.exe"|(?:[a-z]:\\(?:[\w.() -]+\\)*|%\w+%\\(?:[\w.-]+\\)*)?[\w.-]+\.exe)\b/gi
    for (const match of text.matchAll(start)) {
      const tokens = tokenize(text.slice(match.index, match.index + 600))
      let end = 1
      while (end < tokens.length && looksLikeArgument(tokens[end]!)) end++
      if (end < 2 || !tokens.slice(1, end).some(token => /^[-/]\w|,#?\w/.test(token))) continue
      const command = this.command(tokens.slice(0, end).join(' ').replace(/[.,;:)]+$/, ''), false)
      if (command) found.push(command)
    }
    return found
  }

  extract(blocks: readonly Block[]): Artifact[] {
    const found = new Map<string, Artifact>()
    let section = ''
    const add = (artifact: Artifact | null): void => {
      if (!artifact || isNoise(artifact)) return
      const key = artifactKey(artifact)
      if (key.endsWith(':*')) return
      const covered = [...found.values()].some(other => other.raw.includes(artifact.raw))
      if (!covered && !found.has(key)) found.set(key, { ...artifact, ...(section && { section }) })
    }

    for (const block of blocks) {
      section = block.heading
      if (!isTradecraftSection(block.heading)) continue
      if (block.form === 'code' && detectQuery(block.text)) continue
      const lines = block.text.split(block.form === 'code' ? /\r?\n|\u2028/ : /\u2028/)
      const isSource = block.form === 'code' && lines.length > 1 && looksLikeSourceCode(block.text)
      for (const line of lines) {
        const text = normalizeText(line)
        if (text.length < 4) continue
        const marked = block.form !== 'prose'
        if (marked && !isSource) {
          const command = this.command(text, true)
          if (command) { add(command); continue }
          const script = powershell(text)
          if (script) { add(script); continue }
        }
        if (!isSource) this.commandsInProse(text).forEach(add)
        paths(text, marked).forEach(add)
      }
    }
    // `ssh -R` in a Windows intrusion ran on Windows. The rest of the report decides.
    const clear = [...found.values()].filter(artifact => !isShared(artifact.program ?? ''))
    const windows = clear.filter(artifact => artifact.platform === 'windows').length
    if (windows > clear.length / 2) {
      for (const [key, artifact] of found) {
        if (artifact.kind === 'command' && artifact.platform === 'linux' && isShared(artifact.program ?? '') && !/(?:^|\s)\/\w+\//.test(artifact.raw)) {
          found.set(key, { ...artifact, platform: 'windows', program: `${artifact.program}.exe` })
        }
      }
    }
    // Prose repeats a command in part. Keep the longest quotation.
    const all = [...found.values()]
    const text = all.map(artifact => artifact.raw.toLowerCase())
    return all.filter((artifact, i) => artifact.kind === 'file' ||
      !text.some((other, j) => j !== i && other.length > text[i]!.length && other.includes(text[i]!)))
  }
}

/** Identity in the ledger. See `shape` for what is ignored. */
export function artifactKey({ kind, raw }: Pick<Artifact, 'kind' | 'raw'>): string {
  // `C:\Windows\System32\net.exe group` and `net group` are one behaviour.
  const text = kind === 'command'
    ? raw.replace(/^(?:"[^"]*[\\/]([^"\\/]+)"|"([^"\\/]+)"|\S*[\\/](\S+))(?=\s)/, '$1$2$3').replace(/^([\w.-]+?)\.exe(?=\s)/i, '$1')
    : raw
  return `${kind}:${shape(text)}`
}

const CMDLETS = /\b(?:Invoke|Set|Add|New|Get|Remove|Disable|Enable|Start|Stop|Import|Export|Expand|Compress|Register|Unregister|Clear|Uninstall|Install|Enter|Test|Out|Find|Search)-[A-Z][A-Za-z]{2,}\b/

function powershell(text: string): Artifact | null {
  if (text.length > 1500 || !CMDLETS.test(text)) return null
  // One line out of a longer script: assignments, object literals, loop heads
  // and output formatting do not identify the behaviour.
  if (/^(?:\$[\w:.]+\s*[-+|]?[=|]|"[^"]*"\s*=|(?:Add-Member|New-Object|Out-File|Export-Csv|Write-\w+)\b)|\{$/.test(text)) return null
  // A cmdlet name alone says nothing about how it was used.
  if (!/\s-[A-Za-z]{2,}\b|\|/.test(text)) return null
  return { kind: 'script', platform: 'windows', raw: text, ...(ELISION.test(text) && { truncated: true as const }) }
}

const REGISTRY = /\b(?:HKLM|HKCU|HKCR|HKU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS):?\\(?:(?:Windows NT|Internet Settings|Internet Explorer|Image File Execution Options|Windows Defender|Terminal Server(?: Client)?|User Shell Folders|Shell Folders|Command Processor|Windows Error Reporting|Windows Script Host|Active Setup|Installed Components|Session Manager|Browser Helper Objects|Real-Time Protection|Policy Manager|Advanced Threat Protection|Print\\Monitors|Control Panel|Winlogon\\Notify|[\w.{}*%-]+)\\?)+/gi
const PIPE = /\\\\(?:\.|[\w.-]+)\\pipe\\[\w.{}-]+/gi
const WINDOWS_FILE = /(?:\b[A-Z]:|%\w+(?:\(x86\))?%)\\(?:(?:Program Files(?: \(x86\))?|Common Files|Start Menu|Documents and Settings|Windows Defender|Microsoft Office|Internet Explorer|Windows NT|[^\\/:*?"<>|\s,;()]+)\\)+[^\\/:*?"<>|\s,;()]+\.(?:exe|dll|sys|ps1|bat|cmd|vbs|vbe|js|jse|hta|lnk|scr|cpl|ocx|msi|aspx|ashx|asp|jsp|php|dmp|dit|zip|rar|7z|iso|xll|wsf|job|xml|config|tmp|dat|bin|py|jar)\b/gi
/** Places where a dropped file means persistence, execution or web access. */
const NOTABLE_WINDOWS = /\\(?:Startup|Tasks|System32|SysWOW64|drivers|spool|inetpub|wwwroot|Public|PerfLogs|Fonts|Debug|ProgramData|Temp|Recycle\.Bin|LAYOUTS|aspnet_client|SYSVOL)(?:\\|$)|^%(?:appdata|localappdata|temp|programdata|public)%/i
const NOTABLE_UNIX = /^\/(?:etc\/(?:cron|systemd|ld\.so|rc|init|profile|pam|sudoers|ssh|udev|modules)|var\/(?:tmp|spool\/cron|www)|dev\/shm|tmp\/|Library\/Launch|lib\/systemd|usr\/lib\/systemd)|authorized_keys|\.(?:bash|zsh)(?:rc|_profile)/
const UNIX_FILE = /(?<![\w/.:-])\/(?:etc|tmp|var|dev\/shm|usr|opt|root|home|Library|Users|bin|sbin|lib)\/(?:[\w.@+-]+\/)*[\w.@+-]*\w/g

function paths(text: string, marked: boolean): Artifact[] {
  const out: Artifact[] = []
  const push = (kind: ArtifactKind, platform: Artifact['platform'], raw: string): void => {
    out.push({ kind, platform, raw: raw.replace(/[.,;:\\]+$/, ''), ...(ELISION.test(raw) && { truncated: true as const }) })
  }
  for (const [raw] of text.matchAll(REGISTRY)) if (raw.split('\\').filter(Boolean).length > 4) push('registry', 'windows', raw)
  for (const [raw] of text.matchAll(PIPE)) if (!/\\pipe\\(?:\*|.{0,2})$/i.test(shape(raw))) push('pipe', 'windows', raw)
  for (const [raw] of text.matchAll(WINDOWS_FILE)) if (NOTABLE_WINDOWS.test(raw)) push('file', 'windows', raw)
  if (marked) {
    for (const [raw] of text.matchAll(UNIX_FILE)) if (NOTABLE_UNIX.test(raw)) push('file', /^\/(?:Library|Users)\//.test(raw) ? 'macos' : 'linux', raw)
  }
  return out
}

function looksLikeSourceCode(text: string): boolean {
  return /\b(?:function|public|private|void|return|import|#include|const|var|class|def)\b[\s\S]*[{;:]/.test(text)
}

export type QueryLanguage = 'KQL' | 'SPL' | 'YARA' | 'Sigma' | 'EQL' | 'SQL'

/** Recognises detection content so that it is cited, never mined or rewritten. */
export function detectQuery(text: string): QueryLanguage | null {
  if (/^\s*(?:private\s+|global\s+)?rule\s+\w+[^{]*\{/m.test(text) && /\bcondition\s*:/.test(text)) return 'YARA'
  if (/^\s*logsource\s*:/m.test(text) && /^\s*detection\s*:/m.test(text)) return 'Sigma'
  if (/\|\s*(?:where|project|extend|summarize|join|union|take|distinct|mv-expand)\b/.test(text) ||
    /^\s*(?:Device\w+Events|DeviceInfo|SigninLogs|AuditLogs|OfficeActivity|CloudAppEvents|EmailEvents|SecurityEvent|IdentityLogonEvents)\b/m.test(text)) return 'KQL'
  if (/\bindex\s*=\s*\S+|\|\s*tstats\b/.test(text)) return 'SPL'
  if (/^\s*(?:process|file|registry|network|sequence)\s+(?:where|by)\b/m.test(text)) return 'EQL'
  if (/^\s*SELECT\b[\s\S]+\bFROM\b/i.test(text)) return 'SQL'
  return null
}
