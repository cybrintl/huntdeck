import { programOf } from './events.ts'
import type { Extractor } from './extract.ts'
import { barePlatform } from './programs.ts'
import type { Artifact } from './types.ts'

/** In a report these are too common to extract. Typed on its own, one is a question. */
const TYPED_ALONE = /^(?:whoami|ipconfig|hostname|systeminfo|tasklist|netstat|arp|route|quser|ping|tracert|nslookup|getmac|uname|ifconfig|klist|gpresult|driverquery|nbtstat|qwinsta|id|ls)$/

function typed(line: string, vocabulary: Extractor): Artifact | null {
  const raw = line.trim().replace(/^(?:PS\s)?[A-Z]:\\[^>]*>\s*|^[$#>]\s+/, '')
  // A sentence can start with "find" or "net". It also ends like one.
  if (!raw || /[a-z][.:,;?]$/i.test(raw) && !/[\\/=]\S*$/.test(raw)) return null
  const program = programOf(raw)
  const bare = program.replace(/\.exe$/, '')
  const explicit = /\.exe$/.test(program) || (/^["']?(?:[a-z]:\\|\\\\|\.?\/)/i.test(raw) && /\s[-/]\S/.test(raw))
  const first = /^["']?([^\s"']+)/.exec(raw)?.[1] ?? ''
  const known = first === first.toLowerCase() && (TYPED_ALONE.test(bare) || (/\s[-/]\S/.test(raw) && (vocabulary.knows(`${bare}.exe`) || Boolean(barePlatform(bare, raw)))))
  if (!explicit && !known) return null
  const unix = !/\.exe$/.test(program) && (/^(?:\.?\/|sudo\b)|\s\/(?:tmp|etc|usr|var|bin|home|dev|root)\//.test(raw) || /^(?:id|uname|ifconfig|ls)$/.test(bare) || barePlatform(bare, raw) === 'linux')
  return { kind: 'command', platform: unix ? 'linux' : 'windows', raw, program: unix || /\.\w{2,4}$/.test(program) ? program : `${program}.exe` }
}

/** Commands in pasted text: what the extractor finds, then lines that are plainly commands. */
export function findCommands(extractor: Extractor, text: string): Artifact[] {
  const lines = text.split(/\r?\n/).filter(line => line.trim())
  const found = extractor.extract(lines.map(line => ({ text: line, form: 'inline' as const, heading: '' }))).filter(artifact => artifact.kind !== 'file')
  for (const line of lines) {
    const artifact = typed(line, extractor)
    if (artifact && !found.some(other => other.raw.includes(artifact.raw) || artifact.raw.includes(other.raw))) found.push(artifact)
  }
  return found
}
