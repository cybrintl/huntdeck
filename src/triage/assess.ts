import { eventsFor, programOf } from '../engine/events.ts'
import { publishedFor, type Published } from '../engine/published.ts'
import { isAlerting, type Engine } from '../engine/verdict.ts'
import type { Artifact, RuleHit, Verdict } from '../engine/types.ts'
import type { ProgramNote } from '../pipeline/knowledge.ts'
import { decode, defang, indicators, type Decoded, type Indicator } from '../toolbox.ts'
import type { Match, Precedents } from './precedent.ts'

/**
 * Answers the question of an analyst with an alert: is this command a problem,
 * how do I know, and what do I check next? It adds up evidence with fixed
 * rules. No model is involved, and it never calls a command safe.
 */
export interface Part { in?: string; match: string; text: string; odd?: boolean; ask?: string }
export interface Finding { piece: string; text: string; odd: boolean }
export type Level = 'serious' | 'check' | 'normal' | 'unknown'

export interface Triage {
  artifact: Artifact
  parent: string
  level: Level
  reasons: string[]
  matches: Match[]
  verdict: Verdict
  microsoft: Published[]
  decoded: Decoded[]
  parts: Finding[]
  questions: string[]
  indicators: Indicator[]
}

export interface Desk { engine: Engine; precedents: Precedents; parts: readonly Part[]; microsoft: readonly Published[]; programs?: Record<string, ProgramNote> }

const compiled = new WeakMap<Part, { where: RegExp | null; match: RegExp }>()
const patterns = (part: Part): { where: RegExp | null; match: RegExp } => {
  let hit = compiled.get(part)
  if (!hit) compiled.set(part, hit = { where: part.in ? new RegExp(`^(?:${part.in})(?:\\.exe)?$`, 'i') : null, match: new RegExp(part.match, 'i') })
  return hit
}

const SHELL = /^(?:cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|curl|bash|sh|zsh|whoami|net1?|reg|schtasks|msiexec)$/
/** Programs that seldom start a shell or a system tool in normal use. */
const PARENTS: [RegExp, string, string][] = [
  [/^(?:winword|excel|powerpnt|outlook|onenote|msaccess|mspub|visio|acrord32|acrobat)$/, 'A document or mail program started it. That is rare in normal use and common in phishing.', 'Which document or message did the person open just before?'],
  [/^(?:w3wp|httpd|nginx|tomcat\d*|java|php|php-cgi|node|sqlservr|umworkerprocess|ws_tomcatservice)$/, 'A server program started it. That is how a break-in through a website or database looks.', 'Is the server reachable from the internet, and is it up to date?'],
  [/^(?:chrome|msedge|firefox|iexplore|brave)$/, 'A web browser started it.', 'What did the person download or open just before?'],
  [/^(?:wmiprvse|wsmprovhost|psexesvc)$/, 'It was started from another computer.', 'Which computer opened the connection?'],
]

const plural = (n: number, word: string): string => `${n} ${word}${n === 1 ? '' : 's'}`

function explain(texts: readonly string[], programs: ReadonlySet<string>, list: readonly Part[]): { findings: Finding[]; asks: string[] } {
  const found: (Finding & { at: number; ask?: string })[] = []
  texts.forEach((text, layer) => {
    for (const part of list) {
      const { where, match } = patterns(part)
      if (where && ![...programs].some(name => where.test(name))) continue
      const hit = match.exec(text)
      if (!hit || found.some(other => other.text === part.text)) continue
      const piece = hit[0].trim()
      found.push({ piece: piece.length > 90 ? `${piece.slice(0, 86)} ...` : piece, text: part.text, odd: Boolean(part.odd), at: layer * 1e6 + hit.index, ...(part.ask && { ask: part.ask }) })
    }
  })
  found.sort((a, b) => a.at - b.at)
  const asks = [...found.filter(item => item.odd), ...found.filter(item => !item.odd)].flatMap(item => (item.ask ? [item.ask] : []))
  return { findings: found.map(({ piece, text, odd }) => ({ piece, text, odd })), asks }
}

export function triage(artifact: Artifact, desk: Desk, parent = ''): Triage {
  const verdict = desk.engine.judge(artifact)
  const started = parent && programOf(/\s/.test(parent) && !/^["']/.test(parent) && /\.exe$/i.test(parent) ? `"${parent}"` : parent).replace(/\.exe$/, '')
  if (started && artifact.kind === 'command') {
    // With the parent known, rules that look at it can be decided.
    const path = /[\\/]/.test(parent) ? parent.replace(/^["']|["']$/g, '') : `\\${started}${artifact.platform === 'windows' ? '.exe' : ''}`
    const [event] = eventsFor(artifact)
    if (event) {
      event.fields.ParentImage = [/[\\/]/.test(parent) ? { text: path } : { text: path, openStart: true }]
      const extra = desk.engine.scan(event).filter(rule => !verdict.hits.some(hit => hit.id === rule.id))
      verdict.hits.push(...extra.map(({ id, title, author, level, set, date, path: file, techniques }): RuleHit => ({ id, title, author, level, set, date, path: file, techniques })))
    }
  }
  const decoded = decode(artifact.raw)
  const texts = [artifact.raw, ...decoded.map(layer => layer.text)]
  const programs = new Set([artifact.program ?? '', ...texts.flatMap((raw, i) => eventsFor(i ? { ...artifact, raw, kind: artifact.program?.startsWith('powershell') ? 'script' : artifact.kind } : artifact))
    .filter(event => event.category === 'process_creation').map(event => programOf(event.fields.CommandLine?.[0]?.text ?? ''))].map(name => name.replace(/\.exe$/, '')).filter(Boolean))
  const { findings, asks } = explain(texts, programs, desk.parts)
  const matches = desk.precedents.find(artifact.raw, artifact.program)
  const microsoft = publishedFor(artifact, desk.microsoft)

  const rules = verdict.hits.filter(isAlerting)
  const strong = rules.filter(rule => rule.level === 'high' || rule.level === 'critical')
  const odd = findings.filter(item => item.odd)
  const same = matches.some(match => match.same)
  const near = matches.filter(match => !match.same)
  const [, about, question] = (SHELL.test((artifact.program ?? '').replace(/\.exe$/, '')) && PARENTS.find(([pattern]) => pattern.test(started))) || []
  const routine = verdict.outcome === 'routine'

  const reasons = [
    same ? 'Attackers ran this command in a reported break-in. Names and addresses may differ.' : near.length ? `It resembles ${plural(near.length, 'command')} from reported break-ins.` : '',
    rules.length ? `${plural(rules.length, 'public Sigma rule')} would alert on it${strong.length ? `, ${strong.length === rules.length ? 'with' : `${strong.length} of them with`} high severity` : ''}.` : '',
    !rules.length && microsoft.some(query => query.type === 'rule') ? 'An alert rule that Microsoft publishes matches it.' : '',
    about ?? '',
    odd.length ? `${plural(odd.length, 'part')} of it ${odd.length === 1 ? 'is' : 'are'} rare in normal use.` : '',
    decoded.length ? 'Its content is hidden or encoded.' : '',
  ].filter(Boolean)

  let level: Level = 'unknown'
  if (strong.length || (same && (rules.length || odd.length)) || (about && (rules.length || odd.length)) || odd.length > 2 || (near.length && odd.length > 1)) level = 'serious'
  else if (rules.length || same || near.length || about || odd.length || decoded.length || microsoft.some(query => query.type === 'rule')) level = 'check'
  else if (routine) level = 'normal'

  const questions = [...new Set([
    ...(question ? [question] : []),
    ...asks,
    ...(parent || level === 'normal' ? [] : ['Which program started it? Add it above for a better answer.']),
    ...(level === 'normal' ? [] : ['Did the same command run on other computers?', 'Is this account expected to do this, at this time?']),
  ])].slice(0, 6)

  return { artifact, parent, level, reasons, matches, verdict, microsoft, decoded, parts: findings.slice(0, 12), questions, indicators: indicators(texts.join('\n')).filter(item => !['Email', 'ATT&CK technique'].includes(item.type)).slice(0, 12) }
}

export const HEADLINE: Record<Level, string> = {
  serious: 'Treat this as serious until someone explains it',
  check: 'Check this before you close the alert',
  normal: 'This is normal on most networks',
  unknown: 'No evidence either way',
}
export const DETAIL: Record<Level, string> = {
  serious: '', check: '',
  normal: 'Administrators run it all the time. The account, the time and the program that started it can still make it odd.',
  unknown: 'No reported attack and no public rule matches. That does not make it safe. Look at what started it and what happened next.',
}

export interface Precedent { title: string; source: string; date: string; url: string }

/** Plain text for the ticket. Addresses are defanged. */
export function ticket(result: Triage, reportsOf: (id: string) => Precedent[], commit: string, today: string): string {
  const { artifact, parent, level, reasons, matches, verdict, microsoft, decoded, parts, questions } = result
  const lines = [`Command: ${defang(artifact.raw)}`, ...(parent ? [`Started by: ${parent}`] : []), '', `Assessment: ${HEADLINE[level]}.`, ...(reasons.length ? reasons : [DETAIL[level]]).map(text => `- ${text}`)]
  const seen = matches.flatMap(match => reportsOf(match.id).slice(0, 1).map(report => `- ${match.same ? 'Same command' : 'Similar command'}: ${report.title} (${report.source}, ${report.date}) ${report.url}`))
  if (seen.length) lines.push('', 'Seen in:', ...new Set(seen))
  if (decoded.length) lines.push('', `Decoded: ${defang(decoded.at(-1)!.text).slice(0, 1500)}`)
  if (parts.length) lines.push('', 'What it does:', ...parts.map(part => `- ${defang(part.piece)}: ${part.text}`))
  const rules = verdict.hits.slice(0, 4).map(rule => `- ${rule.title} (${rule.level}) https://github.com/SigmaHQ/sigma/blob/${commit}/${rule.path}`)
  if (rules.length || microsoft.length) lines.push('', 'Matching rules:', ...rules, ...microsoft.slice(0, 2).map(query => `- Microsoft: ${query.title} ${query.url}`))
  if (questions.length) lines.push('', 'To check:', ...questions.filter(text => !text.includes('Add it above')).map(text => `[ ] ${text}`))
  lines.push('', `Checked with HuntDeck on ${today}: https://cybrintl.github.io/huntdeck/`)
  return lines.join('\n')
}
