import { barePlatform, EVERYDAY, ROUTINE } from './programs.ts'
import type { Artifact, FieldValue, SyntheticEvent } from './types.ts'

/** Typical expansions, so a rule on `\AppData\Roaming\` can see `%APPDATA%`. */
const ENVIRONMENT: Record<string, string> = {
  '%appdata%': 'C:\\Users\\user\\AppData\\Roaming',
  '%localappdata%': 'C:\\Users\\user\\AppData\\Local',
  '%temp%': 'C:\\Users\\user\\AppData\\Local\\Temp',
  '%tmp%': 'C:\\Users\\user\\AppData\\Local\\Temp',
  '%userprofile%': 'C:\\Users\\user',
  '%public%': 'C:\\Users\\Public',
  '%programdata%': 'C:\\ProgramData',
  '%allusersprofile%': 'C:\\ProgramData',
  '%programfiles%': 'C:\\Program Files',
  '%programfiles(x86)%': 'C:\\Program Files (x86)',
  '%windir%': 'C:\\Windows',
  '%systemroot%': 'C:\\Windows',
  '%systemdrive%': 'C:',
  '%comspec%': 'C:\\Windows\\System32\\cmd.exe',
}

/** Kaspersky writes `$system32\\` and `$temp\\` for the same folders. */
const PUBLISHER_VARIABLES: Record<string, string> = {
  $system32: 'C:\\Windows\\System32',
  $windir: 'C:\\Windows',
  $temp: 'C:\\Users\\user\\AppData\\Local\\Temp',
  $appdata: 'C:\\Users\\user\\AppData\\Roaming',
  $programdata: 'C:\\ProgramData',
  $programfiles: 'C:\\Program Files',
  $public: 'C:\\Users\\Public',
}

export const expandEnvironment = (value: string): string =>
  value.replace(/\$[a-z0-9]+(?=\\)/gi, name => PUBLISHER_VARIABLES[name.toLowerCase()] ?? name)
    .replace(/%[a-z()0-9]+%/gi, name => ENVIRONMENT[name.toLowerCase()] ?? name)

/** Splits a command line on whitespace, keeping quoted runs together. */
export function tokenize(command: string): string[] {
  return command.match(/(?:"[^"]*"|'[^']*'|[^\s"'])+/g) ?? []
}

const unquote = (value: string): string => value.replace(/^["']|["']$/g, '')

export function programOf(command: string): string {
  const first = unquote(tokenize(command)[0] ?? '')
  return (first.split(/[\\/]/).pop() ?? '').toLowerCase()
}

/** Splits on shell separators that sit outside quotes. */
function splitChain(command: string): string[] {
  const parts: string[] = []
  let quote = ''
  let current = ''
  for (const char of command) {
    if (quote) { if (char === quote) quote = '' }
    else if (char === '"' || char === "'") quote = char
    else if (char === '&' || char === '|' || char === ';') { parts.push(current); current = ''; continue }
    current += char
  }
  parts.push(current)
  return parts.map(part => part.trim()).filter(Boolean)
}

/** `/c ""program args""` and `/c "program args"` both run `program args`. */
function unwrapShell(inner: string): string {
  let text = inner.trim().replace(/^"(.*)"$/, '$1').trim()
  if (/^"[^"]*\s[^"]*"$/.test(text) && !/\.\w{2,4}"$/.test(text)) text = text.slice(1, -1)
  return text
}

/** `start "" /min program` and `call program` hand over to the program. */
const unwrapLauncher = (command: string): string =>
  command.replace(/^(?:start(?:\s+"[^"]*"(?=\s))?(?:\s+\/\w+)*|call)\s+(?=\S)/i, '')

const SHELL_BUILTINS = new Set([
  'echo', 'cd', 'chdir', 'dir', 'type', 'copy', 'move', 'del', 'erase', 'set', 'if', 'for', 'rd', 'rmdir',
  'md', 'mkdir', 'ren', 'exit', 'call', 'start', 'pushd', 'popd', 'timeout',
])

/** Version-resource names that differ from the file name. */
const ORIGINAL_NAME: Record<string, string> = {
  psexec: 'psexec.c', psexec64: 'psexec.c', procdump: 'procdump', procdump64: 'procdump', pwsh: 'pwsh.dll',
}

function processEvent(command: string, platform: Artifact['platform'], parent?: string): SyntheticEvent {
  const expanded = expandEnvironment(command)
  const first = unquote(tokenize(expanded)[0] ?? '')
  const fields: SyntheticEvent['fields'] = { CommandLine: [{ text: expanded }] }
  if (platform === 'windows') {
    const name = /\.[a-z0-9]{2,4}$/i.test(first) ? first : `${first}.exe`
    fields.Image = [/^[a-z]:\\|^\\\\/i.test(name)
      ? { text: name }
      : { text: `\\${name.split('\\').pop()}`, openStart: true }]
    // Reports say so when a tool was renamed; otherwise the names agree.
    const bare = name.split('\\').pop()!.toLowerCase().replace(/\.exe$/, '')
    fields.OriginalFileName = [{ text: ORIGINAL_NAME[bare] ?? `${bare}.exe` }]
  } else {
    fields.Image = [first.startsWith('/') ? { text: first } : { text: `/${first}`, openStart: true }]
  }
  if (parent) {
    fields.ParentCommandLine = [{ text: expandEnvironment(parent) }]
    fields.ParentImage = processEvent(parent, platform).fields.Image!
  }
  return { category: 'process_creation', platform, fields }
}

const scriptEvent = (script: string, fragment = false): SyntheticEvent => ({
  category: 'ps_script',
  platform: 'windows',
  fields: { ScriptBlockText: [{ text: script, ...(fragment && { openEnd: true as const }) }] },
})

function decodeUtf16(base64: string): string | null {
  try {
    const bytes = atob(base64)
    if (bytes.length < 8 || bytes.length % 2) return null
    let out = ''
    for (let i = 0; i < bytes.length; i += 2) {
      out += String.fromCharCode(bytes.charCodeAt(i) | (bytes.charCodeAt(i + 1) << 8))
    }
    return /^[\x09\x0a\x0d\x20-\x7e]+$/.test(out) ? out : null
  } catch { return null }
}

const ARGUMENT = String.raw`("[^"]*"|'[^']*'|[^\s;|)}]+)`
const WRITES_VALUE = /\b(?:Set|New)-ItemProperty\b([^;|}]*)/gi

/** Registry writes made by a script. Sigma often covers the write and not the cmdlet. */
function registryWrites(script: string): SyntheticEvent[] {
  return [...script.matchAll(WRITES_VALUE)].flatMap(([, rest = '']) => {
    const named = (names: string) => new RegExp(`\\s-(?:${names})\\s+${ARGUMENT}`, 'i').exec(rest)?.[1]
    // Without parameter names the order is path, name, value.
    const [first, second, third] = [...rest.replace(new RegExp(`\\s-(?:Path|LiteralPath|Name|Value|PropertyType|Type|ErrorAction)\\s+${ARGUMENT}`, 'gi'), '')
      .replace(/\s-\w+/g, '').matchAll(new RegExp(ARGUMENT, 'g'))].map(match => match[1])
    const path = named('Path|LiteralPath') ?? first
    const name = named('Name') ?? (named('Path|LiteralPath') ? first : second)
    const value = named('Value') ?? (named('Path|LiteralPath') ? second : third)
    if (!path || !name || !/^["']?(?:registry::|hk(?:lm|cu|cr|u)\b|hkey_)/i.test(path) || /\$/.test(path + name)) return []
    const event = registryEvent(`${unquote(path).replace(/\\+$/, '')}\\${unquote(name)}`, false, value && !value.includes('$') ? unquote(value) : undefined)
    event.fields.Image = [{ text: POWERSHELL }]
    return [event]
  })
}

const POWERSHELL = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'

/** Everything a PowerShell command line leaves behind besides its own process. */
function scriptEvents(script: string, command: string, depth: number): SyntheticEvent[] {
  // `powershell reg add ...` starts reg.exe. Cmdlets and aliases start nothing.
  const started = splitChain(script).filter(part => {
    const name = /^["']?(?:[^\s"']*\\)?([\w-]+)(?:\.exe)?["']?(?=\s|$)/.exec(part)?.[1]?.toLowerCase()
    return name && !SHELL_BUILTINS.has(name) && !ALIASES.has(name) && barePlatform(name, part) === 'windows'
  })
  return [scriptEvent(script), ...registryWrites(script), ...started.flatMap(part => commandEvents(part, 'windows', command, depth + 1))]
}

/** Names that PowerShell resolves to a cmdlet before it looks for a program. */
const ALIASES = new Set(['curl', 'wget', 'sc', 'where', 'sort', 'ls', 'cat', 'ps', 'kill', 'sleep', 'tee', 'diff', 'compare', 'start'])

function commandEvents(command: string, platform: Artifact['platform'], parent?: string, depth = 0): SyntheticEvent[] {
  const program = programOf(command).replace(/\.exe$/, '')
  if (depth > 3 || !program) return []

  if (program === 'cmd' && platform === 'windows') {
    const events = [processEvent(command, platform, parent)]
    const inner = /\s\/[a-z]*[ckr]\s*(.+)$/i.exec(command)?.[1]
    if (inner) {
      for (const part of splitChain(unwrapShell(inner)).map(unwrapLauncher)) {
        if (!SHELL_BUILTINS.has(programOf(part))) events.push(...commandEvents(part, platform, command, depth + 1))
      }
    }
    return events
  }

  if (platform !== 'windows') {
    const events = [processEvent(command, platform, parent)]
    const chain = splitChain(command)
    const inner = /^(?:sh|bash|zsh|dash)$/.test(program) ? /\s-[a-z]*c\s+(.+)$/.exec(command)?.[1]
      : /^(?:sudo|nohup)$/.test(program) ? /^\S+\s+(?:-\w+\s+)*(.+)$/.exec(command)?.[1] : undefined
    if (inner) events.push(...commandEvents(inner.replace(/^(["'])(.*)\1$/, '$2'), platform, command, depth + 1))
    else if (chain.length > 1) events.push(...chain.flatMap(part => commandEvents(part, platform, parent, depth + 1)))
    return events
  }

  // An unquoted separator means a shell started several processes.
  const chain = splitChain(command)
  if (chain.length > 1 && depth === 0 && program !== 'powershell' && program !== 'pwsh') {
    return [
      processEvent(command, platform, parent),
      ...chain.filter(part => !SHELL_BUILTINS.has(programOf(part)))
        .flatMap(part => commandEvents(part, platform, parent, depth + 1)),
    ]
  }

  const events = [processEvent(command, platform, parent)]
  if (program === 'powershell' || program === 'pwsh') {
    const encoded = /\s[-/]e[a-z]*\s+([A-Za-z0-9+/=]{16,})/i.exec(command)?.[1]
    const decoded = encoded && decodeUtf16(encoded)
    // Without -Command or -File, whatever follows the switches is the script.
    const inline = /\s[-/]c[a-z]*\s+(.+)$/i.exec(command)?.[1] ??
      /^\S+(?:\s+-(?:v\w*|w\w*|ep|ex\w*)\s+\S+|\s+-(?!f|e)\w+)*\s+([^-\s].*)$/i.exec(command.replace(/^"[^"]*"/, 'powershell'))?.[1]
    if (decoded) events.push(...scriptEvents(decoded, command, depth))
    else if (inline) events.push(...scriptEvents(inline.replace(/^["'](.*)["']$/, '$1'), command, depth))
  }
  if (program === 'reg') {
    const match = /^\S+\s+add\s+("[^"]+"|\S+)(.*)$/i.exec(command)
    if (match) {
      const value = /\/v\s+("[^"]+"|\S+)/i.exec(match[2]!)?.[1]
      const data = /\/d\s+("[^"]+"|\S+)/i.exec(match[2]!)?.[1]
      const key = unquote(match[1]!)
      const event = registryEvent(value ? `${key}\\${unquote(value)}` : key, !value, data && unquote(data))
      event.fields.Image = [{ text: 'C:\\Windows\\System32\\reg.exe' }]
      events.push(event)
    }
  }
  return events
}

function registryEvent(path: string, openEnd: boolean, details?: string): SyntheticEvent {
  const normal = path
    .replace(/^(?:registry::|computer\\)/i, '')
    .replace(/^HKEY_LOCAL_MACHINE|^HKLM:/i, 'HKLM')
    .replace(/^HKEY_CURRENT_USER|^HKCU:/i, 'HKCU')
    .replace(/^HKEY_USERS/i, 'HKU')
    .replace(/^HKEY_CLASSES_ROOT/i, 'HKCR')
  const forms = [normal]
  // Sysmon records per-user keys under the SID and the live control set by number.
  if (/^HKCU\\/i.test(normal)) forms.push(normal.replace(/^HKCU/i, 'HKU\\S-1-5-21-1-1-1-1001'))
  if (/^HKCR\\/i.test(normal)) forms.push(normal.replace(/^HKCR/i, 'HKLM\\SOFTWARE\\Classes'))
  if (/\\CurrentControlSet\\/i.test(normal)) forms.push(normal.replace(/\\CurrentControlSet\\/i, '\\ControlSet001\\'))
  const fields: Record<string, FieldValue[]> = {
    // Whatever is written under a key sits behind one more backslash.
    TargetObject: forms.flatMap(text => (openEnd ? [{ text }, { text: `${text}\\`, openEnd: true as const }] : [{ text }])),
  }
  if (details !== undefined) {
    // `reg add` and PowerShell read a number as decimal unless it starts with 0x.
    const number = /^(?:0x[0-9a-f]{1,8}|\d{1,10})$/i.test(details) ? Number(details) : null
    fields.Details = [{ text: details }]
    if (number !== null) fields.Details.push({ text: `DWORD (0x${number.toString(16).padStart(8, '0')})` })
  }
  return { category: 'registry', platform: 'windows', fields }
}

/** Reconstructs the telemetry a reported artifact would have produced. */
export function eventsFor(artifact: Artifact): SyntheticEvent[] {
  // `<user name>` is a placeholder, not a shell redirection.
  const raw = artifact.raw.replace(/<[^<>\s][^<>]*>/g, 'placeholder')
  switch (artifact.kind) {
    case 'command':
      return commandEvents(raw, artifact.platform)
    case 'script':
      return [scriptEvent(raw, artifact.truncated), ...(artifact.truncated ? [] : registryWrites(raw))]
    case 'registry':
      // A report rarely says whether the last element is a key or a value.
      return [registryEvent(artifact.raw.replace(/\\+$/, ''), true)]
    case 'pipe':
      return [{
        category: 'pipe_created',
        platform: 'windows',
        fields: { PipeName: [{ text: `\\${artifact.raw.replace(/^\\\\[^\\]+\\pipe\\/i, '')}` }] },
      }]
    case 'file': {
      const path = expandEnvironment(artifact.raw)
      const rooted = /^(?:[a-z]:\\|\/|\\\\)/i.test(path)
      return [{
        category: 'file_event',
        platform: artifact.platform,
        fields: { TargetFilename: [rooted ? { text: path } : { text: path, openStart: true }] },
      }]
    }
  }
}

/**
 * True when every process the command starts is an everyday one. Writing with
 * `echo`, or emptying a system folder, is a change and never counts.
 */
export function isRoutine(artifact: Artifact): boolean {
  if (artifact.kind !== 'command' && artifact.kind !== 'script') return false
  const bare = artifact.raw.trim().toLowerCase()
    .replace(/^"?(?:[^\s"]*\\)?(?:cmd|powershell|pwsh)(?:\.exe)?"?\s+(?:"?cmd(?:\.exe)?"?\s+)?(?:(?:\/[a-z]+|-c|-command)\s+)*"?/, '')
    .replace(/^"?(?:[^\s"]*\\)?([\w-]+)\.exe"?(?=\s)/, '$1').replace(/^\((.*)\)$/, '$1').replace(/"$/, '')
  if (EVERYDAY.some(pattern => pattern.test(bare)) && !/[^2]>\s*(?!\s*nul|&)/.test(bare)) return true
  if (artifact.kind !== 'command' || artifact.platform !== 'windows') return false
  if (/[^2]>\s*(?!\s*nul|&)|recycle|\brd\b|\brmdir\b/i.test(artifact.raw)) return false
  const programs = eventsFor(artifact).filter(event => event.category === 'process_creation')
    .map(event => programOf(event.fields.CommandLine?.[0]?.text ?? '').replace(/\.exe$/, ''))
  const started = programs.filter(program => program !== 'cmd')
  if (!started.length) return /\/[a-z]*[ckr]\s*"*\s*(?:echo|dir|cd|set|type|del|ren)\b/i.test(artifact.raw)
  return started.every(program => ROUTINE.has(program) || program === 'echo')
}
