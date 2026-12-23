import type { Outcome, RuleHit, RuleRef } from '../engine/types.ts'
import { isAlerting } from '../engine/verdict.ts'
import { tokenize } from '../engine/events.ts'
import { SUBCOMMANDS } from '../engine/programs.ts'
import { anchors, shape } from '../engine/shape.ts'
import type { Knowledge } from '../pipeline/knowledge.ts'
import { isTracked, type Behaviour, type Stats } from '../pipeline/ledger.ts'
import { partId, type Part } from '../triage/assess.ts'
import { bits, INTERPRETER, type Baseline } from '../triage/baseline.ts'
import type { ReportRecord } from '../pipeline/store.ts'
import { plainTypography } from './style.ts'
import { Count, cell, code, count, linkText, list, longDate, pick, plural, verb } from './words.ts'

/**
 * Turns computed results into a brief. Every sentence is fixed here in code,
 * with slots for facts. The slots are filled from verdicts, never from a model,
 * apart from the optional `summary`, which has passed `checkGrounding`.
 */

export type Edition =
  | { type: 'report' | 'backlog'; report: ReportRecord; behaviours: Behaviour[]; summary?: string }
  | { type: 'program'; program: string; behaviours: Behaviour[] }
  | { type: 'normal'; program: string; behaviours: Behaviour[] }
  | { type: 'closure'; behaviours: Behaviour[] }
  | { type: 'review'; stats: Stats; open: Behaviour[]; busiest: [program: string, total: number][] }

export interface Context {
  date: string
  site: { url: string; repository: string }
  rules: number
  sigmaCommit: string
  knowledge: Knowledge
  /** IDs of the rules that have a tested KQL version. */
  kql?: ReadonlySet<string>
  baseline?: Baseline
  /** Notes on options, with the number of attack reports that show each. */
  parts?: readonly Part[]
}

export interface Brief {
  title: string
  description: string
  tags: string[]
  reports: string[]
  programs: string[]
  body: string
}

export const ruleUrl = (rule: Pick<RuleRef, 'path'>, commit = 'master'): string =>
  `https://github.com/SigmaHQ/sigma/blob/${commit}/${rule.path}`

const ruleLink = (rule: RuleRef, context: Context): string =>
  `[${linkText(plainTypography(rule.title))}](${ruleUrl(rule, context.sigmaCommit)})`

/** Opens the rule on the site with its KQL, author and license. */
const kqlUrl = (rule: RuleRef, context: Context): string => `${context.site.url}/rules/?q=${rule.id}`
const withKql = (rule: RuleRef, context: Context): string =>
  `${ruleLink(rule, context)}${context.kql?.has(rule.id) ? ` ([KQL](${kqlUrl(rule, context)}))` : ''}`

const isGap = (b: Behaviour): boolean => ['silent', 'depends', 'weak', 'inconclusive'].includes(b.verdict.outcome)
const isOpen = (b: Behaviour): boolean => b.verdict.outcome === 'silent' || b.verdict.outcome === 'depends'

const SHELLS = /^(?:cmd|powershell|pwsh)\.exe$|^(?:sh|bash|zsh|echo)$/

/** How much a hunter gets from reading about this behaviour. Orders sections and picks the headline. */
export function salience(b: Behaviour): number {
  const base: Record<Outcome, number> = { silent: 6, depends: 4, weak: 2, inconclusive: 0, routine: 0, fires: 0 }
  const rulesElsewhere = b.related.some(item => item.type === 'rule')
  return base[b.verdict.outcome] + Math.min(b.reports.length - 1, 2) + (b.verdict.near.length ? 1 : 0) +
    (rulesElsewhere ? 1 : 0) + (b.related.length ? 1 : 0) - (SHELLS.test(b.artifact.program ?? '') ? 4 : 0) -
    // A key without the value written to it is thin evidence.
    (b.artifact.kind === 'registry' ? 3 : 0)
}

export const byInterest = (a: Behaviour, b: Behaviour): number =>
  salience(b) - salience(a) || a.key.localeCompare(b.key)

/** Short name for a behaviour, used in headings and titles. */
export function label(behaviour: Behaviour): string {
  const { artifact } = behaviour
  if (artifact.kind === 'registry') return artifact.raw.split('\\').filter(Boolean).slice(-2).join('\\')
  if (artifact.kind === 'pipe') return artifact.raw.replace(/^\\\\\.\\/, '')
  if (artifact.kind === 'script') return /\b[A-Z][a-z]+-[A-Z]\w+/.exec(artifact.raw)?.[0] ?? 'PowerShell'
  if (artifact.kind === 'file') return artifact.raw.split(/[\\/]/).pop() ?? artifact.raw
  const program = (artifact.program ?? '').replace(/\.exe$/, '')
  const cmdlet = /^(?:powershell|pwsh|cmd)$/.test(program) && /\b[A-Z][a-z]+-[A-Z][A-Za-z]{2,}/.exec(artifact.raw)?.[0]
  if (cmdlet) return cmdlet
  const [, ...args] = tokenize(artifact.raw.replace(/\s+[|>].*$/, '')).map(token => token.replace(/^["']|["']$/g, ''))
  if (SUBCOMMANDS[program] && args[0] && /^[\w/-]+$/.test(args[0])) {
    const target = (args[1] ?? '').split('\\').pop()!.trim()
    const usable = /^[A-Za-z][\w -]{2,30}$/.test(target) && !shape(target).includes('*') && !/user(?:name)?\b/i.test(target)
    return usable ? `${program} ${args[0]} ${target}` : `${program} ${args[0]}`
  }
  if (/^[-/]\w{3,}$/.test(args[0] ?? '') && program !== 'cmd') return `${program} ${args[0]}`
  const words = anchors(artifact.raw).filter(anchor =>
    !anchor.includes(program) && !/[\\/:.$]\w|^\w+\.\w+$/.test(anchor.replace(/^[-/]+/, '')) && anchor.length < 24)
  // Prefer the argument that other publishers also key on.
  const known = new Set(behaviour.related.flatMap(item => item.shared))
  const file = args.map(arg => arg.replace(/,.*$/, '').split(/[\\/]/).pop()!).find(name => /^[\w-]{2,24}\.\w{2,4}$/.test(name) && !name.toLowerCase().startsWith(program))
  const detail = words.find(word => known.has(word.replace(/^[-/]+/, ''))) ?? file ?? words[0]
  return detail ? `${program} ${detail}` : program
}

/** Program plus the two most telling arguments, quoted the way a log would show them. */
function searchTerms(b: Behaviour): string[] {
  // A registry path is one string, spaces included.
  if (b.artifact.kind === 'registry' || b.artifact.kind === 'pipe') return []
  const [first = '', ...rest] = tokenize(b.artifact.raw)
  const clean = (token: string): string => token.replace(/^["'({]+|["'),;}]+$/g, '')
  const tail = (token: string): string => (token.split('\\').length > 3 ? token.split('\\').slice(-2).join('\\') : token)
  const args = rest.map(token => tail(clean(token)))
    .filter(token => token.length >= 4 && token.length <= 60 && !/^[|<>&%$]|redacted|placeholder|<|\[/i.test(token) && !shape(token).includes('*'))
  const telling = [...new Set(args)].sort((a, b) => b.length - a.length).slice(0, 2)
  return [tail(clean(first)).split('\\').pop()!, ...telling].filter(Boolean)
}

function shared(prefix: string, rule: RuleRef, context: Context): string {
  return `${prefix} ${withKql(rule, context)} by ${linkText(plainTypography(rule.author.split(',')[0]!.replace(/\s*[('"]*@\w+[)'"]*/g, '').trim() || rule.author))}`
}

const FIELD: Record<string, string> = {
  CommandLine: 'the command line',
  Image: 'the program path',
  ParentImage: 'the parent process',
  ParentCommandLine: 'the parent command line',
  OriginalFileName: 'the original file name',
  TargetObject: 'the full registry path',
  Details: 'the value written',
  ScriptBlockText: 'the rest of the script',
  User: 'the account',
  IntegrityLevel: 'the integrity level',
  CurrentDirectory: 'the working directory',
}
const field = (name: string): string => FIELD[name] ?? `the ${name} field`

const OPERATOR: Record<string, string> = {
  contains: 'to contain', endswith: 'to end with', startswith: 'to start with', eq: 'to equal', re: 'to match',
}

function explain(b: Behaviour, context: Context, several = false): string[] {
  const { outcome, hits, depends, near } = b.verdict
  const out: string[] = []
  if (outcome === 'depends' && depends[0]) {
    const rule = depends.find(isAlerting) ?? depends[0]
    out.push(`${shared('This one is conditional.', rule, context)} may fire, but the answer turns on ${list((rule.needs ?? []).slice(0, 2).map(field))}, which the report does not give.`)
  } else if (outcome === 'weak' && hits[0]) {
    const reason = hits[0].set === 'hunting' ? 'is published as a hunting rule' : `carries a level of ${hits[0].level}`
    out.push(`${shared('Only', hits[0], context)} fires, and it ${reason}. It will not page anyone in a normal deployment.`)
  } else if (outcome === 'inconclusive') {
    out.push('The report shortens this command, so a miss here proves nothing. Treat it as a lead and read the original.')
  } else {
    out.push(several ? 'No rule in the public set fires on any of these.' : pick(b.key, [
      `Tested against ${context.rules.toLocaleString('en-US')} rules, this triggers none of them.`,
      'No rule in the public set fires on this as reported.',
      'This passes through the public rule set without a match.',
    ]))
    const [parent] = b.verdict.underParent
    if (parent) {
      const total = b.verdict.underParent.length
      out.push(total === 1
        ? `${ruleLink(parent, context)} would, but only under a specific parent process that the report does not name.`
        : `${Count(total)} rules would, but only under specific parent processes that the report does not name. ${ruleLink(parent, context)} is one.`)
    }
  }
  const closest = near[0]
  const test = closest?.expected[0]
  if (closest && test?.values.length && outcome !== 'depends') {
    const wanted = test.values.slice(0, 3).map(value => code(value, 60))
    const extra = test.values.length > 3
    const values = test.every
      ? `${wanted.length > 1 ? 'all of ' : ''}${list(wanted)}${extra ? ' and more' : ''}`
      : `${wanted.join(', ')}${extra ? ' or another string from its list' : ''}`.replace(/, ([^,]*)$/, extra ? ', $1' : ' or $1')
    out.push(`${shared('The nearest rule is', closest, context)}. It wants ${field(test.field)} ${OPERATOR[test.op] ?? 'to match'} ${values}${test.every ? ', which the reported text lacks' : ', and the reported text does not'}.`)
  }
  return out
}

function pointers(b: Behaviour): string[] {
  const names = { elastic: 'Elastic', splunk: 'Splunk', hearth: 'HEARTH', microsoft: 'Microsoft KQL' } as const
  return b.related.slice(0, 5).map(item => {
    const title = plainTypography(item.title)
    const short = title.length > 120 ? `${title.slice(0, 117).replace(/\s\S*$/, '')}...` : title
    return `- ${names[item.source]} ${item.type}: [${linkText(short)}](${item.url}), which also names ${list(item.shared.slice(0, 2).map(term => code(term, 50)))}`
  })
}

/** Commands that miss for the same reason are one gap, shown once. */
const groupGaps = (gaps: Behaviour[]): Behaviour[][] =>
  [...Map.groupBy(gaps, b => `${b.artifact.program ?? b.artifact.kind}|${b.verdict.outcome}|${(b.verdict.hits[0] ?? b.verdict.depends[0] ?? b.verdict.near[0])?.id ?? label(b)}`).values()]

function measuredUse(program: string | undefined, { baseline }: Context): string {
  const name = (program ?? '').replace(/\.exe$/, '')
  if (!baseline || !name || !Object.hasOwn(baseline.programs, name)) return ''
  const machines = machinesWith(baseline, name)
  return ` It ran on ${count(machines)} of the ${count(baseline.machines.length)} clean Windows machines that HuntDeck compares with.`
}
export const machinesWith = (baseline: Baseline, name: string): number =>
  (Object.hasOwn(baseline.programs, name) ? bits(Object.values(baseline.programs[name]!.dirs).reduce((all, mask) => all | mask, 0)) : 0)

function gapSection(group: Behaviour[], context: Context, options: { source?: boolean; seen?: Set<string> } = {}): string {
  const b = group[0]!
  const lines = [`### ${label(b)}`, '', '```text', ...group.slice(0, 4).map(item => item.artifact.raw.slice(0, 600)), '```', '']
  if (options.source) {
    lines.push(`Reported in ${list(b.reports.slice(0, 3).map(report => `[${linkText(plainTypography(report.title))}](${report.url}) (${report.sourceName}, ${longDate(report.published)})`))}.`, '')
  }
  const repeat = !options.source && b.reports.length > 1
    ? ` HuntDeck has it from ${count(b.reports.length)} reports, the first from ${longDate(b.firstReported)}.` : ''
  lines.push(`${explain(b, context, group.length > 1).join(' ')}${repeat}`, '')

  const note = context.knowledge.program(b.artifact)
  if (note) lines.push(`**Baseline.** ${note.normal}${measuredUse(b.artifact.program, context)}`, '', `**Worth a look.** ${note.odd}`, '')

  const telemetry = context.knowledge.telemetry(b.artifact)
  const terms = searchTerms(b)
  const search = terms.length > 1 ? `Strings worth searching together: ${list(terms.map(term => code(term, 60)))}.` : ''
  // Say where a log lives once per brief, not once per command.
  if (telemetry && !options.seen?.has(telemetry.what)) {
    options.seen?.add(telemetry.what)
    lines.push(`**Where to look.** You need ${telemetry.what}: ${telemetry.sources.join('; ')}. ${telemetry.gap}${search && ` ${search}`}`, '')
  } else if (search) lines.push(`**Where to look.** Same telemetry as above. ${search}`, '')
  const links = pointers(b)
  if (links.length) lines.push('Published content on the same behavior, matched by text and not evaluated here:', '', ...links, '')
  return lines.join('\n')
}

function coveredTable(covered: Behaviour[], context: Context): string {
  const byRule = [...Map.groupBy(covered, b => b.coveredBy!.id).values()].slice(0, 10)
  const rows = byRule.map(group => {
    const [b] = group as [Behaviour]
    const rule = b.coveredBy as RuleHit
    const similar = group.length > 1 ? ` and ${count(group.length - 1)} similar` : ''
    return `| ${cell(code(b.artifact.raw, 80))}${similar} | ${cell(ruleLink(rule, context))} | ${context.kql?.has(rule.id) ? `[KQL](${kqlUrl(rule, context)})` : 'none'} | ${rule.level} | ${rule.date} |`
  })
  return ['| Reported | Earliest rule that fires | KQL | Level | Rule created |', '| --- | --- | --- | --- | --- |', ...rows].join('\n')
}

/** "Of those, five trigger an alerting rule, two trigger nothing and one ..." */
function tally(behaviours: Behaviour[]): string {
  const total = (outcome: Outcome): number => behaviours.filter(b => b.verdict.outcome === outcome).length
  const n = behaviours.length
  const phrases: [number, string, string][] = [
    [total('fires'), 'triggers an alerting rule', 'trigger an alerting rule'],
    [total('weak'), 'triggers only a low-level or hunting rule', 'trigger only low-level or hunting rules'],
    [total('silent'), 'triggers nothing', 'trigger nothing'],
    [total('routine'), 'is an everyday command that no rule should alert on', 'are everyday commands that no rule should alert on'],
    [total('depends'), 'depends on detail the report leaves out', 'depend on detail the report leaves out'],
    [total('inconclusive'), 'is cut too short in the report to test', 'are cut too short in the report to test'],
  ]
  const present = phrases.filter(([value]) => value > 0)
  if (present.length === 1) {
    const [, single, many] = present[0]!
    return n === 1 ? `It ${single}.` : `All ${count(n)} ${many}.`
  }
  return `Of those, ${list(present.map(([value, single, many]) => `${count(value)} ${verb(value, single, many)}`))}.`
}

const firstSentences = (text: string, max: number): string => {
  let out = ''
  for (const sentence of text.split(/(?<=[.?!])\s+(?=[A-Z])/)) {
    if (out && out.length + sentence.length > max) break
    out = out ? `${out} ${sentence}` : sentence
  }
  return /[.?!]$/.test(out) ? out : ''
}

function closing(context: Context, assisted: boolean): string {
  const note = pick(context.date, [
    'A match means the rule logic is true for the text in the report. It does not mean the rule is deployed, tuned or enabled where you work.',
    'A miss means no rule in the public Sigma set fires on the text as reported. Commercial content and private rules are outside the test.',
    'These results describe rule logic against reported text. Your field mappings, exclusions and log coverage decide what happens in production.',
  ])
  const parts = [
    '## Limits', '', note,
    '',
    `Compiled by [HuntDeck](${context.site.url}/), an open-source pipeline, from public reporting and [SigmaHQ commit ${context.sigmaCommit.slice(0, 7)}](https://github.com/SigmaHQ/sigma/tree/${context.sigmaCommit}). Sigma rules are credited to their authors under the Detection Rule License. The [method](${context.site.url}/method/) explains how each verdict is reached.${assisted ? ' The summary of the source report was drafted by a language model and checked against the original text.' : ''}`,
  ]
  return parts.join('\n')
}

const tagsFor = (behaviours: Behaviour[]): string[] => {
  const platforms = new Set<string>(behaviours.map(b => b.artifact.platform))
  return ['cybersecurity', 'threathunting', ...['windows', 'linux', 'macos'].filter(p => platforms.has(p))].slice(0, 4)
}

const techniquesOf = (behaviours: Behaviour[]): string[] => [...new Set(behaviours.flatMap(b =>
  [...b.verdict.hits, ...b.verdict.depends].slice(0, 3).flatMap(rule => rule.techniques)))].sort()

/** The name at the start of a title such as "NAME: a long explanation". */
export const subject = (title: string): string => { const [first = '', rest] = title.split(/: (.+)/); return rest && first.length >= 5 && first.length <= 60 ? first : title }

function reportBrief(edition: Extract<Edition, { report: ReportRecord }>, context: Context): Brief {
  const { report, summary } = edition
  const tracked = edition.behaviours.filter(b => isTracked(b.artifact)).sort(byInterest)
  const covered = tracked.filter(b => b.verdict.outcome === 'fires')
  const routine = tracked.filter(b => b.verdict.outcome === 'routine')
  const gaps = groupGaps(tracked.filter(b => isGap(b) && b.verdict.outcome !== 'inconclusive'))
  const title = plainTypography(report.title)
  const lead = gaps.map(group => group[0]!).find(b => isOpen(b) && salience(b) >= 5)
  const n = tracked.length

  const missed = lead?.verdict.outcome === 'depends' ? 'only partly covered by' : 'missed by'
  const heading = !gaps.length ? `Public Sigma rules already cover this ${report.sourceName} report`
    : lead?.artifact.program || lead?.artifact.kind === 'script' ? pick(`${context.date}t`, [
      `${label(lead)}: reported by ${report.sourceName}, ${missed} public Sigma rules`,
      `Hunting for ${label(lead)}, a behavior ${missed} public Sigma rules`,
      `${subject(title)}: what public rules catch and miss`,
    ]) : `${subject(title)}: what public rules catch and miss`

  const replayed = pick(`${context.date}r`, [
    `HuntDeck found ${count(n)} ${plural(n, 'behavior')} in it that can be tested, and replayed ${n === 1 ? 'it' : 'them'} against ${context.rules.toLocaleString('en-US')} public Sigma rules.`,
    `It quotes ${count(n)} ${plural(n, 'command, script or registry path', 'commands, scripts and registry paths')}. HuntDeck replayed ${n === 1 ? 'it' : 'each one'} against ${context.rules.toLocaleString('en-US')} public Sigma rules.`,
  ])
  const published = `${report.sourceName} published [${linkText(title)}](${report.url}) on ${longDate(report.published)}.`
  const intro = edition.type === 'report' ? published : `${published} ${pick(`${context.date}b`, [
    'The report is not new, but the gap it leaves in public rules is still open.',
    'Time has passed since then and part of it still has no public rule.',
    'It is worth returning to, because the rules have not caught up with all of it.',
  ])}`

  const body = [`${intro} ${replayed} ${tally(tracked)}`, '']
  const quote = firstSentences(plainTypography(report.summary).replace(/^(?:Key Takeaways|Executive Summary|Introduction|Intro|Overview|Summary)\b[:\s]*/i, ''), 320)
  if (summary) body.push('## What was reported', '', summary, '')
  else if (quote.length > 60) body.push('## What was reported', '', `In the publisher's words:`, '', `> ${quote}`, '')
  if (gaps.length) {
    const shown = gaps.slice(0, 4)
    const seen = new Set<string>()
    body.push('## What public rules miss', '')
    if (gaps.length > shown.length) {
      body.push(`${Count(shown.length)} of the ${count(gaps.length)} are below. The full list is on the [evidence page](${context.site.url}/reports/${report.id}/).`, '')
    }
    body.push(...shown.map(group => gapSection(group, context, { seen })))
  }
  if (covered.length) {
    body.push(`## What public rules catch`, '', gaps.length
      ? 'Check that these are deployed before spending time on the gaps.'
      : 'There is no gap to hunt here. The useful check is whether these rules are deployed and whether the log source behind each one is collected.', '', coveredTable(covered, context), '')
    if (covered.some(b => context.kql?.has(b.coveredBy!.id))) body.push('The KQL runs in Microsoft Defender XDR, and in Microsoft Sentinel when the Defender tables are connected. It is the Sigma rule in another language, translated by pySigma.', '')
  }
  if (routine.length) {
    body.push('## Everyday commands', '', `The report also shows ${list(routine.slice(0, 4).map(b => code(b.artifact.raw, 70)))}${routine.length > 4 ? ' among others' : ''}. ${pick(`${context.date}e`, [
      'Nothing fires on commands like these, and an alert would be noise. Their use is in the timeline: who ran them, from where, and what came next.',
      'Administrators run commands like these all day, so a rule on them would drown the queue. They help once a host is already suspect.',
    ])}`, '')
  }
  if (report.queries.length) {
    const total = report.queries.length
    body.push('## Queries from the publisher', '', `The report includes ${count(total)} ${plural(total, 'query', 'queries')} written by ${report.sourceName}. Take ${verb(total, 'it', 'them')} from [the source](${report.url}), where any later correction will appear.`, '')
    const byTitle = [...Map.groupBy(report.queries, query => `${query.language}: ${plainTypography(query.title)}`)]
    body.push(...byTitle.slice(0, 10).map(([name, group]) => {
      const tables = [...new Set(group.flatMap(query => query.tables))].slice(0, 4)
      return `- ${linkText(name).replace(/[*_]/g, '')}${group.length > 1 ? `, ${count(group.length)} queries` : ''}${tables.length ? ` (${tables.map(table => code(table)).join(', ')})` : ''}`
    }), '')
  }
  const techniques = report.techniques.length ? report.techniques : techniquesOf(tracked)
  if (techniques.length) {
    const origin = report.techniques.length ? 'cited by the report' : 'taken from the tags on the matching Sigma rules'
    body.push(`ATT&CK techniques ${origin}: ${techniques.slice(0, 12).map(id => `[${id}](https://attack.mitre.org/techniques/${id.replace('.', '/')}/)`).join(', ')}.`, '')
  }
  body.push(closing(context, Boolean(summary)))

  return {
    title: heading,
    description: `${Count(n)} ${plural(n, 'behavior')} from ${report.sourceName}, replayed against public Sigma rules. ${!gaps.length ? 'No gap found.' : `${Count(n - covered.length - routine.length)} without an alerting rule.`}`,
    tags: tagsFor(tracked),
    reports: [report.id],
    programs: [...new Set(tracked.flatMap(b => (b.artifact.program ? [b.artifact.program] : [])))],
    body: body.join('\n'),
  }
}

function programBrief(edition: Extract<Edition, { type: 'program' }>, context: Context): Brief {
  const items = [...edition.behaviours].sort(byInterest)
  const name = edition.program.replace(/\.exe$/, '')
  const covered = items.filter(b => b.verdict.outcome === 'fires')
  const gaps = groupGaps(items.filter(isGap))
  const reports = [...new Map(items.flatMap(b => b.reports).map(report => [report.id, report])).values()]
  const dates = reports.map(report => report.published).sort()
  const body = [
    `${Count(items.length)} different uses of ${code(name)} appear in ${count(reports.length)} public reports published between ${longDate(dates[0]!)} and ${longDate(dates.at(-1)!)}. Put side by side, they show which habits public Sigma rules were written for and which ones slip past. ${covered.length ? `${Count(covered.length)} of the ${count(items.length)} ${verb(covered.length, 'triggers', 'trigger')} an alerting rule.` : 'None of them triggers an alerting rule.'}`,
    '',
  ]
  const note = context.knowledge.program(items[0]!.artifact)
  if (note) body.push('## What normal looks like', '', `${note.normal} ${note.odd}`, '')
  if (gaps.length) {
    // The program note already opened the brief.
    const quiet: Context = { ...context, knowledge: { ...context.knowledge, program: () => undefined } }
    const seen = new Set<string>()
    body.push('## What public rules miss', '', ...gaps.slice(0, 4).map(group => gapSection(group, quiet, { source: true, seen })))
  }
  if (covered.length) body.push('## What public rules catch', '', coveredTable(covered, context), '')
  body.push('## Reports used', '', ...reports.slice(0, 12).map(report =>
    `- [${linkText(plainTypography(report.title))}](${report.url}), ${report.sourceName}, ${longDate(report.published)}`), '')
  body.push(closing(context, false))
  return {
    title: pick(`${context.date}p`, [
      `${name} across ${count(reports.length)} intrusion reports: what public rules catch and miss`,
      `How attackers used ${name} in ${count(reports.length)} public reports, and which rules notice`,
    ]),
    description: `${Count(items.length)} reported uses of ${name}, tested against public Sigma rules. ${Count(items.length - covered.length)} without an alerting rule.`,
    tags: tagsFor(items),
    reports: [],
    programs: [edition.program],
    body: body.join('\n'),
  }
}

/** One program on clean machines and in break-ins, side by side. All numbers are counted, none is estimated. */
function normalBrief(edition: Extract<Edition, { type: 'normal' }>, context: Context): Brief {
  const baseline = context.baseline!
  const name = edition.program.replace(/\.exe$/, '')
  const usage = baseline.programs[name]!
  const items = [...edition.behaviours].filter(b => b.verdict.outcome !== 'routine').sort(byInterest)
  const reports = new Set(items.flatMap(b => b.reports.map(report => report.id))).size
  const machines = machinesWith(baseline, name)
  const all = baseline.machines.length
  const body = [
    `${code(name)} ran ${count(usage.starts)} times on ${count(machines)} of ${count(all)} clean Windows machines whose process logs are public. It also turns up in ${count(reports)} published reports on break-ins. So the name says little by itself. Look at the options, the folder and the program that started it.`, '',
  ]
  const starters = Object.entries(usage.parents).sort((a, b) => bits(b[1]) - bits(a[1]) || a[0].localeCompare(b[0]))
  const usual = Object.entries(baseline.commands).filter(([command]) => {
    const [first = ''] = tokenize(command)
    return first.split('\\').pop()!.replace(/\.exe$/, '') === name && command.length > name.length + 6 && command.length <= 160
  }).sort((a, b) => bits(b[1]) - bits(a[1]) || a[0].length - b[0].length).slice(0, 6)
  body.push('## On clean machines', '')
  const note = context.knowledge.program(items[0]!.artifact)
  if (note) body.push(note.normal, '')
  body.push(`${starters.length === 1 ? 'Only one program started it' : `${Count(starters.length)} different programs started it`}${starters.length > 1 ? `, most often ${list(starters.slice(0, 3).map(([parent]) => code(parent)))}` : `, ${code(starters[0]?.[0] ?? 'unknown')}`}.${starters.length > 8 ? ' With so many, the parent alone rarely settles the question.' : ' A parent outside that short list is worth a second look.'}`, '')
  if (usual.length) body.push(`These commands were seen on the most machines. A ${code('#')} stands for a number and a ${code('*')} for a part that changes.`, '',
    '| Command | Machines |', '| --- | --- |', ...usual.map(([command, mask]) => `| ${cell(code(command, 110))} | ${bits(mask)} of ${all} |`), '')
  const parts = (context.parts ?? []).filter(part => part.in && part.attacks && new RegExp(`^(?:${part.in})$`, 'i').test(name)).sort((a, b) => b.attacks! - a.attacks!).slice(0, 7)
  if (parts.length > 1) {
    const never = parts.filter(part => !bits(baseline.parts[partId(part)])).length
    body.push('## What sets the attacks apart', '', `The table counts reports and machines for each thing the program was told to do. ${never ? `${Count(never)} of the ${count(parts.length)} never happened on a clean machine.` : 'All of them happened on clean machines too, so none is proof.'}`, '',
      '| What the command does | Break-in reports | Clean machines |', '| --- | --- | --- |', ...parts.map(part => `| ${cell(part.text)} | ${part.attacks} | ${bits(baseline.parts[partId(part)])} of ${all} |`), '')
  }
  const examples = [...new Map(items.filter(b => b.artifact.raw.length > 20 && b.verdict.outcome !== 'inconclusive').sort((a, b) => b.reports.length - a.reports.length || salience(b) - salience(a)).map(b => [b.verdict.hits[0]?.id ?? b.key, b])).values()].slice(0, 4)
  if (examples.length) body.push('## Commands from real break-ins', '', ...examples.flatMap(b => {
    const report = b.reports[0]!
    const rule = b.verdict.hits.find(isAlerting) ?? b.verdict.hits[0]
    return ['```text', b.artifact.raw.slice(0, 500), '```', '', `From [${linkText(plainTypography(report.title))}](${report.url}) (${report.sourceName}, ${longDate(report.published)}). ${rule ? `The public rule ${withKql(rule, context)} fires on it.` : 'No public Sigma rule fires on it.'}`, '']
  }))
  const asks = [...new Set(parts.flatMap(part => part.ask ?? []))].slice(0, 4)
  body.push('## How to decide', '', ...[
    INTERPRETER.test(name) ? 'Read the options first. This program does what it is told, so a familiar name says nothing.' : 'Compare the folder and the options with the list above.',
    'Find the program that started it, and the account it ran under.', ...asks, ...(note ? [`Worth a look: ${note.odd}`] : []),
    `Search for the same command on other computers. One that appears on a single machine deserves more time than one that appears on hundreds.`,
  ].map((text, i) => `${i + 1}. ${text}`), '', `You can paste a ${code(name)} command into [Check an alert](${context.site.url}/triage/) and get this comparison for it.`, '')
  const covered = items.filter(b => b.verdict.outcome === 'fires')
  if (covered.length) body.push('## Rules worth deploying', '', `${Count(covered.length)} of the ${count(items.length)} reported ${code(name)} commands trigger a public alerting rule.`, '', coveredTable(covered.sort((a, b) => b.reports.length - a.reports.length), context), '')
  body.push(`The clean machines come from [evtx-baseline](https://github.com/NextronSystems/evtx-baseline), logs that people donated to reduce false alarms. ${Count(all)} machines are few, and your own network will have commands that none of them ran. A command missing from this list is not suspicious for that reason alone.`, '', closing(context, false))
  return {
    title: pick(`${context.date}n`, [
      `Normal or suspicious? How to read a ${name} command`,
      `${name} on clean machines and in ${count(reports)} break-ins`,
      `What normal ${name} activity looks like, and what attackers do with it`,
    ]),
    description: `${Count(reports)} break-in reports and ${count(all)} clean Windows machines, side by side: what ${name} does on a normal day and what gives an attacker away.`,
    tags: tagsFor(items), reports: [], programs: [edition.program], body: body.join('\n'),
  }
}

function closureBrief(edition: Extract<Edition, { type: 'closure' }>, context: Context): Brief {
  const items = edition.behaviours
  const n = items.length
  const body = [
    `${Count(n)} ${plural(n, 'behavior')} that had no alerting rule at the last check now ${verb(n, 'has', 'have')} one. The change comes from the public Sigma repository, so the only work left is to deploy it and see what it says about the past.`,
    '', '## What changed', '',
    ...items.slice(0, 8).flatMap(b => {
      const rule = b.coveredBy as RuleHit
      const lag = b.lag ?? 0
      return [
        `### ${label(b)}`, '', '```text', b.artifact.raw.slice(0, 600), '```', '',
        `${shared('Now covered by', rule, context)}, level ${rule.level}, created ${longDate(rule.date)}. ${lag > 0 ? `The behavior was first reported on ${longDate(b.firstReported)}, ${count(lag)} ${plural(lag, 'day')} before the rule.` : 'The rule is older than the report, so an edit to its logic closed the gap.'}`, '',
      ]
    }),
    '## Look back', '',
    'A new rule only watches forward. Run its logic over stored telemetry from the date of the first report to today. That window is where a missed intrusion would sit.', '',
    closing(context, false),
  ]
  return {
    title: n === 1 ? `A public Sigma rule now covers ${label(items[0]!)}` : `Public Sigma rules closed ${count(n)} open gaps`,
    description: `${Count(n)} reported ${plural(n, 'behavior')} gained a public Sigma rule. Rules, dates and what to search in stored logs.`,
    tags: tagsFor(items), reports: [], programs: [], body: body.join('\n'),
  }
}

function reviewBrief(edition: Extract<Edition, { type: 'review' }>, context: Context): Brief {
  const { stats, open, busiest } = edition
  const seen = new Set<string>()
  const { fires, weak, depends, silent, routine, inconclusive } = stats.outcomes
  const share = Math.round((fires / Math.max(1, stats.behaviours)) * 100)
  const body = [
    `The ledger holds ${count(stats.behaviours)} distinct behaviors from ${count(stats.reports)} public reports by ${count(stats.sources)} ${plural(stats.sources, 'publisher')}. Public Sigma rules raise an alert on ${share} percent of them. This is the weekly count, with the longest-standing gaps listed below it.`,
    '', '## The count', '',
    '| Result | Behaviors | Meaning |', '| --- | --- | --- |',
    `| Caught | ${fires} | At least one rule of medium level or higher matches |`,
    `| Low signal | ${weak} | Only a hunting, low or informational rule matches |`,
    `| Maybe | ${depends} | A rule may match, subject to something the report leaves out |`,
    `| Missed | ${silent} | Nothing matches |`,
    `| Everyday | ${routine} | Nothing matches, and an alert would be noise |`,
    `| Unclear | ${inconclusive} | The report shortens the text too much to say |`, '',
    stats.coveredAfter > 0
      ? `For ${count(stats.coveredBefore)} of the covered behaviors the rule already existed when the report came out. For ${count(stats.coveredAfter)} it arrived later, by a median of ${count(stats.medianLagAfter!)} ${plural(stats.medianLagAfter!, 'day')}.`
      : `In every covered case the rule already existed when the report came out. The covered group is old tradecraft that old rules still catch. The missed group is where a hunt has something to add.`,
    '',
    ...(busiest.length ? ['## Programs that keep coming back', '', `${list(busiest.slice(0, 5).map(([program, total]) => `${code(program.replace(/\.exe$/, ''))} (${total})`))} account for the most distinct entries.`, ''] : []),
    ...(open.length ? ['## Longest open', '', ...groupGaps(open).slice(0, 3).map(group => gapSection(group, context, { source: true, seen }))] : []),
    closing(context, false),
  ]
  return {
    title: `Public rule coverage, week ending ${longDate(context.date)}: ${silent} reported behaviors still trigger nothing`,
    description: `${share} percent of ${stats.behaviours.toLocaleString('en-US')} reported behaviors trigger a public Sigma rule. ${silent} trigger nothing.`,
    tags: ['cybersecurity', 'threathunting', 'detection', 'sigma'], reports: [], programs: [], body: body.join('\n'),
  }
}

export function compose(edition: Edition, context: Context): Brief {
  switch (edition.type) {
    case 'report':
    case 'backlog': return reportBrief(edition, context)
    case 'normal': return normalBrief(edition, context)
    case 'program': return programBrief(edition, context)
    case 'closure': return closureBrief(edition, context)
    case 'review': return reviewBrief(edition, context)
  }
}
