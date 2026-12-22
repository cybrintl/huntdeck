import { anchors } from '../engine/shape.ts'
import type { Artifact } from '../engine/types.ts'
import type { Reference } from './corpus.ts'

export interface Related {
  source: Reference['source']
  type: Reference['type']
  title: string
  url: string
  /** Strings that the published query and the reported artifact share. */
  shared: string[]
}

const PER_SOURCE = 2

/** Shared strings must be rare across all published content to mean anything. */
const MIN_INFORMATION = 4.6

type Index = Map<string, ReadonlySet<Reference>>
const containing = new WeakMap<readonly Reference[], Index>()

/** References whose text satisfies a test, remembered per test. */
function matching(references: readonly Reference[], key: string, test: (terms: string) => boolean): ReadonlySet<Reference> {
  let index = containing.get(references)
  if (!index) containing.set(references, index = new Map())
  let hit = index.get(key)
  if (!hit) index.set(key, hit = new Set(references.filter(reference => test(reference.terms))))
  return hit
}

const mentioning = (references: readonly Reference[], anchor: string): ReadonlySet<Reference> =>
  matching(references, `text:${anchor}`, terms => terms.includes(anchor))

function information(anchor: string, references: readonly Reference[]): number {
  return Math.log(references.length / Math.max(mentioning(references, anchor).size, 1))
}

/** Arguments so common that sharing one says nothing. */
const COMMON = /^(?:hk\w+|hkey_\w+|system|services|currentcontrolset|controlset001|classes|policies|[-/]\w{1,2}|[-/](?:create|delete|run|query|add|f|tn|tr|sc|ru|all|quiet|force|file|command)|add|delete|query|create|install|system32|windows|software|microsoft|currentversion|users|value|admin|root|script|run|show|list|view|domain|filter|select|name|names|properties|server|center|security|description|process|network|group|enabled|path|type|count|object|status|default|output|string|local|remote|password|username|access|table|format|data|event|host|sort-object|select-object|where-object|foreach-object|out-file|out-string|format-list|format-table|export-csv|displayname|dnshostname|property|operatingsystem|task|hostname|value|config|start|stop|placeholder|exe|temp|tmp|user|appdata|local|roaming|reg_\w+|hidden|windowstyle|start-process|executionpolicy|echo|cmd\.exe|c:\\windows\\system32|hk\w+\\software)$/

/**
 * Finds Elastic, Splunk and HEARTH content that names the same program and
 * argument. This is a text lookup. HuntDeck does not evaluate EQL or SPL, so
 * the result is a pointer for the reader and never changes a verdict.
 */
export function related(artifact: Artifact, references: readonly Reference[]): Related[] {
  if (artifact.kind === 'registry') return samePath(artifact.raw, references)
  const program = artifact.program?.replace(/\.exe$/, '')
  const parts = anchors(artifact.raw)
    .map(anchor => anchor.replace(/^[-/]+/, ''))
    .filter(anchor => anchor.length >= 4 && !COMMON.test(anchor) && !/^c:\\(?:programdata|users)$|^\.\w{2,4}$/.test(anchor) && !(program && anchor.replace(/\.exe$/, '').endsWith(program)))
  const wanted = [...new Set(parts)]
  if (!wanted.length) return []

  const named = program ? matching(references, `program:${program}`, terms =>
    terms.includes(program) && new RegExp(`(?:^|[^\\w-])${program.replace(/[.+]/g, '\\$&')}(?:\\.exe)?(?:[^\\w-]|$)`).test(terms)) : null
  const scored = [...(named ?? references)].flatMap(reference => {
    const shared = wanted.filter(anchor => reference.terms.includes(anchor))
    if (!shared.length) return []
    // In a script the shared string has to be a cmdlet, not one of its parameters.
    if (artifact.kind === 'script' && !shared.some(anchor => /^[a-z]+-[a-z]{3,}/.test(anchor))) return []
    // Shells run everything, so one shared word under a shell is coincidence.
    if (shared.length < 2 && /^(?:cmd|sh|bash|zsh|powershell|pwsh|echo)$/.test(program ?? '')) return []
    const score = shared.reduce((total, anchor) => total + information(anchor, references), 0)
    return score < MIN_INFORMATION ? [] : [{ reference, shared, score }]
  }).sort((a, b) => b.score - a.score || a.reference.title.length - b.reference.title.length)

  return perSource(scored)
}

function perSource(scored: { reference: Reference; shared: string[] }[]): Related[] {
  const taken: Record<string, number> = {}
  return scored.filter(({ reference }) => (taken[reference.source] = (taken[reference.source] ?? 0) + 1) <= PER_SOURCE)
    .map(({ reference, shared }) => ({
      source: reference.source, type: reference.type, title: reference.title, url: reference.url, shared,
    }))
}

/** The last two keys have to appear together. Their words alone are too ordinary. */
function samePath(raw: string, references: readonly Reference[]): Related[] {
  const tail = raw.toLowerCase().split('\\').filter(Boolean).slice(-2)
  if (tail.length < 2 || tail.some(key => key.length < 3 || /[*<>[\]]/.test(key)) || /^(?:windows|group|software|microsoft)$/.test(tail[1]!)) return []
  const pattern = new RegExp(tail.map(key => key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('[\\\\/]+'))
  const shared = tail.join('\\')
  const found = [...matching(references, `path:${shared}`, terms => pattern.test(terms))]
  return perSource(found.sort((a, b) => a.title.length - b.title.length).map(reference => ({ reference, shared: [shared] })))
}
