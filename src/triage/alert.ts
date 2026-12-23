import { readLog, type LogEntry } from '../checks/logs.ts'
import type { Extractor } from '../engine/extract.ts'
import { programOf } from '../engine/events.ts'
import { findCommands } from '../engine/pasted.ts'
import type { Artifact } from '../engine/types.ts'

/** What an analyst has at hand: a bare command, an alert as JSON, or the text of an event. */
export interface Input { artifact: Artifact; parent: string; image?: string }

const LABELS: [field: string, name: RegExp][] = [
  ['ParentCommandLine', /^(?:parent ?command ?line|parent process command ?line|initiating ?process ?command ?line)$/i],
  ['ParentImage', /^(?:parent ?image|creator process name|parent process(?: name| path)?|initiating ?process(?: ?(?:folder ?path|file ?name))?)$/i],
  ['CommandLine', /^(?:process )?(?:command ?line|cmd ?line)$|^process ?command ?line$/i],
  ['Image', /^(?:image|new process name|process (?:path|name)|image file name)$/i],
  ['User', /^(?:user|account name|user ?name)$/i],
]

/** Reads `Command line: x`, and a label on one line with its value on the next. */
function labelled(text: string): Record<string, string> | null {
  const row: Record<string, string> = {}
  const lines = text.split(/\r?\n/).map(line => line.trim())
  lines.forEach((line, i) => {
    const [, name = '', inline = ''] = /^([A-Za-z][A-Za-z ]{2,40}?)\s*(?:[:=]\s*(.*))?$/.exec(line) ?? []
    const field = LABELS.find(([, pattern]) => pattern.test(name))?.[0]
    const value = inline || (field && !LABELS.some(([, pattern]) => pattern.test((lines[i + 1] ?? '').replace(/:$/, ''))) ? lines[i + 1] : '')
    if (field && value) row[field] ??= value
  })
  return row.CommandLine ? row : null
}

const parentOf = (event: { fields: Record<string, { text: string }[]> }): string => event.fields.ParentImage?.[0]?.text ?? ''

const COMMAND = /^["']?(?:[a-z]:\\|\\\\|\.?\/|%\w+%)|^\S+\.exe\b|^[a-z][\w.+-]*(?:\s|$)/i

export function readAlert(source: string, vocabulary: Extractor): Input[] {
  const text = source.trim()
  if (!text) return []
  const row = /^[[{]/.test(text) ? null : labelled(text)
  if (row || /^[[{]/.test(text)) {
    const { entries } = readLog(row ? JSON.stringify(row) : text)
    if (entries.length) return entries.slice(0, 20).map(({ artifact, event }) => ({ artifact, parent: parentOf(event) || programOf(row?.ParentImage ?? row?.ParentCommandLine ?? ''), image: event.fields.Image?.[0]?.openStart ? '' : event.fields.Image?.[0]?.text ?? '' }))
  }
  const found = findCommands(vocabulary, text)
  if (text.includes('\n')) return found.slice(0, 20).map(artifact => ({ artifact, parent: '' }))
  // One line is the command itself, also when only a part of it is known.
  const [first] = found
  if (first && (first.kind !== 'command' || first.raw.length >= text.length * 0.9)) return [{ artifact: first, parent: '' }]
  if (!COMMAND.test(text) || /^[A-Z][a-z]* [a-z]+ .*[a-z][.?!]$/.test(text) || /[a-z][.?!]$/.test(text) && text.split(' ').length > 5) return found.map(artifact => ({ artifact, parent: '' }))
  const program = programOf(text)
  const windows = /\.exe\b|[a-z]:\\|\\\\|\s\/[a-z?]{1,12}(?:[\s:]|$)/i.test(text) || first?.platform === 'windows'
  return [{ artifact: { kind: 'command', platform: windows ? 'windows' : first?.platform ?? 'linux', raw: text, program: windows && !/\.\w{2,4}$/.test(program) ? `${program}.exe` : program }, parent: '' }]
}

/** The first line of a CSV export that has a column with commands. */
const TABLE = /^\ufeff?[^\n]*\b(?:Process)?Command_?Line\b[^\n]*[,;\t|][^\n]*\n|^\ufeff?[^\n]*[,;\t|][^\n]*\b(?:Process)?Command_?Line\b[^\n]*\n/i

/** Every event of an export. Empty when the text is a single alert or plain commands. */
export function readEvents(text: string): LogEntry[] {
  const start = text.replace(/^\ufeff/, '').trimStart()
  return /^[[{]/.test(start) || TABLE.test(start) ? readLog(start).entries : []
}
