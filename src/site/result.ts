import type { Artifact, Expectation, RuleRef, Verdict } from '../engine/types.ts'
import type { Published } from '../engine/published.ts'
import type { ProgramNote, TelemetryNote } from '../pipeline/knowledge.ts'
import { longDate } from '../editorial/words.ts'
import type { Outcome } from '../engine/types.ts'
import { escape, icon, pill, short } from './text.ts'

/**
 * One result card, as HTML. The build and the browser both use it, so a command
 * reads the same on a page and in the checker. Every value is escaped here.
 */
export interface Saved { raw: string; kind: Artifact['kind']; platform: Artifact['platform']; program?: string; id?: string }

export interface CardContext {
  commit: string
  note?: ProgramNote | undefined
  telemetry?: TelemetryNote | undefined
  /** Opens the hunting advice and drops the header link. */
  full?: boolean
  /** Shows the query of the first matching rule. */
  kql?: boolean
  href?: string | undefined
  /** Microsoft's own queries that find the command. */
  microsoft?: readonly Published[]
  id?: string | undefined
}

const FIELD: Record<string, string> = {
  CommandLine: 'the command line', Image: 'the program path', OriginalFileName: 'the original file name',
  ParentImage: 'the parent program', ParentCommandLine: 'the parent command line', TargetObject: 'the registry path',
  Details: 'the registry value', ScriptBlockText: 'the script', PipeName: 'the pipe name', TargetFilename: 'the file path',
  User: 'the user', CurrentDirectory: 'the working folder', IntegrityLevel: 'the integrity level', Hashes: 'the file hash',
}
export const fieldName = (name: string): string => FIELD[name] ?? escape(name)

const code = (value: string): string => `<code>${escape(value.length > 60 ? `${value.slice(0, 56)} ...` : value)}</code>`
const join = (items: string[], word: string): string =>
  (items.length < 2 ? items.join('') : `${items.slice(0, -1).join(', ')} ${word} ${items.at(-1)}`)

export function wants({ field, op, values, every }: Expectation): string {
  const verb = { contains: 'to contain', endswith: 'to end with', startswith: 'to start with', eq: 'to be', re: 'to match' }[op as string] ?? 'to match'
  const rest = values.length - 3
  const shown = values.slice(0, 3).map(code)
  if (rest > 0) shown.push(`${rest} other ${rest === 1 ? 'string' : 'strings'}`)
  return `${fieldName(field)} ${verb} ${join(shown, every ? 'and' : 'or')}`
}

export const ruleUrl = (rule: Pick<RuleRef, 'path'>, commit: string): string => `https://github.com/SigmaHQ/sigma/blob/${commit}/${rule.path}`

/** Rules without a KQL version. Filled once, by the build or by the page. */
export const sigmaOnly = new Set<string>()

export function ruleRow(rule: RuleRef, commit: string, extra = '', open = false): string {
  const sigma = `<a class="ghost format" href="${escape(ruleUrl(rule, commit))}" rel="noopener">Sigma</a>`
  return `<li class="rule"><span class="level l-${rule.level}">${rule.level}</span><div><a href="${escape(ruleUrl(rule, commit))}" rel="noopener">${escape(rule.title)}</a>${extra && `<p>${extra}</p>`}<p class="meta">By ${escape(rule.author)}, ${rule.date}</p><div class="formats">${sigmaOnly.has(rule.id) ? `${sigma}<span class="meta">No KQL version</span>` : `<details data-kql="${escape(rule.id)}"${open ? ' open' : ''}><summary class="ghost format">KQL</summary></details>${sigma}`}</div></div></li>`
}

export function summary({ outcome, hits, depends }: Verdict): string {
  const alerting = hits.filter(rule => rule.set !== 'hunting' && !['low', 'informational'].includes(rule.level)).length
  switch (outcome) {
    case 'fires': return alerting === 1 ? 'One public Sigma rule would alert on this.' : `${alerting} public Sigma rules would alert on this.`
    case 'weak': return 'Only a hunting or low-severity rule matches, so this would probably not raise an alert.'
    case 'depends': return `A rule matches part of this. The answer depends on ${join([...new Set(depends[0]?.needs ?? [])].slice(0, 2).map(fieldName), 'and')}, which the text does not show.`
    case 'silent': return 'No public Sigma rule matches this. If it happened on your network, those rules would not have told you.'
    case 'routine': return 'No rule matches, and that is expected. Administrators run this all the time.'
    case 'inconclusive': return 'Nothing matches, but the text is cut short, so this proves nothing.'
  }
}

export function hunting(note: ProgramNote | undefined, telemetry: TelemetryNote | undefined): string {
  if (!note && !telemetry) return ''
  return `<dl class="advice">${note ? `<dt>What is normal</dt><dd>${escape(note.normal)}</dd><dt>What is suspicious</dt><dd>${escape(note.odd)}</dd>` : ''}${telemetry
    ? `<dt>Where to look</dt><dd><ul>${telemetry.sources.map(source => `<li>${escape(source)}</li>`).join('')}</ul><p>${escape(telemetry.gap)}</p></dd>` : ''}</dl>`
}

/** Kept apart from the result, which is about Sigma. A hunt never counts as an alert. */
export const microsoftQueries = (queries: readonly Published[] = []): string => (queries.length
  ? `<div class="near"><h3>Microsoft's own KQL that finds this</h3><ul class="links">${queries.slice(0, 6).map(({ title, url, type, counts }) =>
    `<li><span class="tag">${type === 'rule' ? 'Alert rule' : 'Hunting query'}</span><a href="${escape(url)}" rel="noopener">${escape(title)}</a>${counts ? '<span class="meta">It also counts events. Only its filter was tested.</span>' : ''}</li>`).join('')}</ul></div>` : '')

export const addButton = (item: Saved): string =>
  `<button type="button" class="ghost" data-add="${escape(JSON.stringify(item))}">${icon('plus')}<span>Add to hunt list</span></button>`
export const copyButton = (text: string, label = 'Copy'): string =>
  `<button type="button" class="ghost" data-copy="${escape(text)}">${icon('copy')}<span>${label}</span></button>`

export interface Row extends Saved { id: string; outcome: Outcome; source: string; date: string; reason?: string }

/** One line in a list of commands. */
export function commandRow({ outcome, source, date, reason, ...item }: Row, root: string): string {
  return `<li>${pill(outcome)}<div><a href="${root}behaviors/${item.id}/"><code>${escape(short(item.raw, 170))}</code></a>${reason ? `<p>${escape(reason)}</p>` : ''}<p class="meta">${escape(source)}, ${longDate(date)}</p></div><button type="button" class="icon-button" data-add="${escape(JSON.stringify(item))}" aria-label="Add to hunt list" title="Add to hunt list">${icon('plus')}</button></li>`
}

export function resultCard(artifact: Artifact, verdict: Verdict, context: CardContext): string {
  const { commit, note, telemetry, full } = context
  const saved: Saved = { raw: artifact.raw, kind: artifact.kind, platform: artifact.platform, ...(artifact.program && { program: artifact.program }), ...(context.id && { id: context.id }) }
  const [first, ...more] = verdict.hits
  const near = verdict.hits.length || verdict.depends.length ? undefined : verdict.near.find(rule => rule.closeness >= 1)
  const parent = verdict.hits.length ? undefined : verdict.underParent[0]
  const advice = verdict.outcome === 'routine' ? '' : hunting(note, telemetry)
  const open = verdict.outcome === 'silent' || full
  return `<article class="card result v-${verdict.outcome}" data-outcome="${verdict.outcome}">
<div class="result-top">${pill(verdict.outcome)}<p>${summary(verdict)}</p></div>
<pre class="command"><code>${escape(artifact.raw)}</code></pre>
${first ? `<ul class="rules">${ruleRow(first, commit, '', context.kql)}</ul>${more.length ? `<details class="more"><summary>${more.length} more matching ${more.length === 1 ? 'rule' : 'rules'}</summary><ul class="rules">${more.slice(0, 14).map(rule => ruleRow(rule, commit)).join('')}</ul></details>` : ''}` : ''}
${!first && verdict.depends.length ? `<ul class="rules">${verdict.depends.slice(0, 2).map(rule => ruleRow(rule, commit, `Would match, depending on ${join((rule.needs ?? []).slice(0, 3).map(fieldName), 'and')}.`)).join('')}</ul>` : ''}
${near ? `<div class="near"><h3>The closest rule, and why it misses</h3><ul class="rules">${ruleRow(near, commit, `It needs ${near.expected.map(wants).join(', and ')}.`)}</ul></div>` : ''}
${microsoftQueries(context.microsoft)}
${parent ? `<p class="meta">${verdict.underParent.length === 1 ? 'One rule' : `${verdict.underParent.length} rules`} would match if a specific program had started it, for example <a href="${escape(ruleUrl(parent, commit))}">${escape(parent.title)}</a>.</p>` : ''}
${advice ? `<details class="how"${open ? ' open' : ''}><summary>How to hunt for it</summary>${advice}</details>` : ''}
<div class="actions">${addButton(saved)}${copyButton(artifact.raw, 'Copy command')}${context.href ? `<a class="ghost" href="${escape(context.href)}">Details${icon('arrow')}</a>` : ''}</div>
</article>`
}
