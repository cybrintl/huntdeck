import { DETAIL, HEADLINE, type Finding, type Precedent, type Triage } from '../triage/assess.ts'
import type { Decision } from '../triage/memory.ts'
import type { ProgramNote } from '../pipeline/knowledge.ts'
import { defang } from '../toolbox.ts'
import { programOf } from '../engine/events.ts'
import { isAlerting } from '../engine/verdict.ts'
import type { Step, Story } from '../triage/story.ts'
import { BLIND, RANK, STORY } from '../triage/story.ts'
import { copyButton, microsoftQueries, ruleRow } from './result.ts'
import { escape, icon, short } from './text.ts'
import { longDate } from '../editorial/words.ts'

export interface Seen extends Precedent { id: string; text: string; more: number }
export interface TriageContext { root: string; commit: string; seen(id: string): Seen | undefined; note?: ProgramNote | undefined; decision?: Decision | undefined; text: string; live?: boolean; id?: string }

const MARK = { serious: '!', check: '?', normal: '✓', unknown: '–' } as const

export function decisionLine({ answer, note, date, raw }: Decision, current = raw): string {
  return `<div class="decided ${answer}"><strong>${answer === 'normal' ? 'Marked as normal here' : 'Marked as an attack'} on ${longDate(date)}.</strong>${note ? ` ${escape(note)}` : ''}${raw === current ? '' : `<p class="meta">That time it was <code>${escape(short(raw, 220))}</code></p>`}</div>`
}

/** The two numbers behind a label. */
const measured = ({ normal, attacks }: Finding, of?: number): string => (attacks === undefined || normal === undefined || !of ? ''
  : `<span class="measured">In ${attacks} attack ${attacks === 1 ? 'report' : 'reports'}, on ${normal} of ${of} normal machines</span>`)

function branch(step: Step, cards: ReadonlyMap<Step, string>, depth = 0): string {
  const { entry, result, children, hidden } = step
  const own = RANK[result.level] < 2
  const command = `<code>${escape(short(entry.artifact.raw.replace(/\s+/g, ' '), 220))}</code>`
  const card = cards.get(step)
  return `<li class="t-${result.level}"><div class="step"><b class="dot" title="${HEADLINE[result.level]}">${MARK[result.level]}</b><div>${card ? `<a href="#${card}">${command}</a>` : command}<p class="meta">${escape([!depth && entry.parent ? `started by ${programOf(`"${entry.parent}"`)}` : '', entry.time, entry.user, entry.host].filter(Boolean).join(', '))}</p>${own && result.reasons[0] ? `<p>${escape(result.reasons.find(text => / started /.test(text)) ?? result.reasons[0])}</p>` : ''}</div></div>${children.length || hidden ? `<ul>${children.map(child => branch(child, cards, depth + 1)).join('')}${hidden ? `<li class="folded">${hidden} ordinary ${hidden === 1 ? 'process' : 'processes'} not shown</li>` : ''}</ul>` : ''}</li>`
}

/** What happened around an alert. `cards` holds the address of the answer for each step. */
export function storyCard(story: Story, cards: ReadonlyMap<Step, string>, text: string): string {
  const { level, total, flagged, hosts, users, from, to, roots, linked } = story
  const list = (names: string[], one: string, many: string): string => (names.length ? `${names.length === 1 ? one : many} ${names.slice(0, 5).map(name => `<strong>${escape(name)}</strong>`).join(', ')}${names.length > 5 ? ` and ${names.length - 5} more` : ''}` : '')
  return `<article class="card triage story t-${level}" data-level="${level}"><header><b class="mark" aria-hidden="true">${MARK[level]}</b><div><h2>${STORY[level]}</h2><p>${flagged.length ? `${flagged.length} of ${total} processes stand out` : `${total} processes, none of which stands out`}. ${[list(hosts, 'On', 'On'), list(users, 'as', 'as')].filter(Boolean).join(', ')}</p>${from ? `<p class="meta">The log covers ${escape(from)} to ${escape(to)}.</p>` : ''}${flagged.length ? '' : `<p>${BLIND}</p>`}</div></header>
${roots.length ? `<h3>What ran, and what started it</h3><ul class="tree">${roots.slice(0, 60).map(root => branch(root, cards)).join('')}</ul>${roots.length > 60 ? `<p class="meta">The first 60 of ${roots.length} branches are shown.</p>` : ''}` : ''}
${linked ? '' : '<p class="meta">The log has no process IDs, so steps are listed by time and not as a tree. Add the process ID and parent process ID columns to see who started what.</p>'}
<div class="actions"><button type="button" class="primary" data-copy="${escape(text)}">${icon('copy')}<span>Copy note for the ticket</span></button></div></article>`
}

/** One answer for one command. Every line can be traced to its source. */
export function triageCard(result: Triage, context: TriageContext): string {
  const { artifact, normal, parent, level, reasons, matches, verdict, microsoft, decoded, parts, questions, indicators } = result
  const { root, commit, note, decision, live } = context
  const seen = matches.flatMap(match => { const item = context.seen(match.id); return item ? [{ match, item }] : [] })
  const rules = [...verdict.hits].sort((a, b) => Number(isAlerting(b)) - Number(isAlerting(a)))
  const last = decoded.at(-1)
  return `<article class="card triage t-${level}" data-level="${level}"${context.id ? ` id="${context.id}"` : ''}>
<header><b class="mark" aria-hidden="true">${MARK[level]}</b><div><h2>${HEADLINE[level]}</h2><ul>${(reasons.length ? reasons : [DETAIL[level]]).map(text => `<li>${escape(text)}</li>`).join('')}</ul></div></header>
${decision ? decisionLine(decision, artifact.raw) : ''}
<pre class="command"><code>${escape(artifact.raw)}</code></pre>${parent ? `<p class="meta">Started by <code>${escape(parent)}</code></p>` : ''}
${last ? `<h3>Decoded</h3><pre class="command"><code>${escape(short(last.text, 3000))}</code></pre>` : ''}
<div class="triage-grid"><section><h3>What it does</h3>${parts.length
  ? `<dl class="parts">${parts.map(part => `<div${part.odd ? ' class="odd"' : ''}><dt><code>${escape(part.piece)}</code>${part.odd ? '<span class="tag rare">Unusual</span>' : ''}</dt><dd>${escape(part.text)}${measured(part, normal?.of)}</dd></div>`).join('')}</dl>`
  : `<p class="meta">${note ? 'No part of it stands out. The notes on the program are below.' : 'HuntDeck has no notes on this command.'}</p>`}${note ? `<details class="how"${parts.length ? '' : ' open'}><summary>What is normal for ${escape(artifact.program!)}</summary><dl class="advice"><dt>Normal</dt><dd>${escape(note.normal)}</dd><dt>Suspicious</dt><dd>${escape(note.odd)}</dd></dl></details>` : ''}</section>
<section>${questions.length ? `<h3>Check next</h3><ul class="todo">${questions.map(text => `<li><label><input type="checkbox"><span>${escape(text)}</span></label></li>`).join('')}</ul>` : ''}</section></div>
${seen.length ? `<h3>Seen in real attacks</h3><ul class="seen">${seen.map(({ match, item }) => `<li><span class="tag${match.same ? ' rare' : ''}">${match.same ? 'Same command' : 'Similar'}</span><div><a href="${escape(item.url)}" rel="noopener">${escape(item.title)}</a><p class="meta">${escape(item.source)}, ${longDate(item.date)}${item.more ? `, and ${item.more} more ${item.more === 1 ? 'report' : 'reports'}` : ''}. <a href="${root}behaviors/${escape(item.id)}/">Details</a></p><code>${escape(short(item.text, 200))}</code></div></li>`).join('')}</ul>` : ''}
${rules.length || microsoft.length ? `<details class="how"><summary>${rules.length ? `${rules.length} public Sigma ${rules.length === 1 ? 'rule matches' : 'rules match'}` : 'Microsoft has KQL for this'}. Get the KQL to look for it on other computers</summary>${rules.length ? `<ul class="rules">${rules.slice(0, 8).map(rule => ruleRow(rule, commit)).join('')}</ul>` : ''}${microsoftQueries(microsoft)}</details>` : ''}
${indicators.length ? `<details class="how"><summary>${indicators.length} ${indicators.length === 1 ? 'address, hash or CVE' : 'addresses, hashes or CVEs'}</summary><ul class="links">${indicators.map(({ type, value }) => `<li><span class="tag">${type}</span><code>${escape(defang(value))}</code></li>`).join('')}</ul></details>` : ''}
<div class="actions">${live ? `<button type="button" class="primary" data-ticket="${escape(context.text)}">${icon('copy')}<span>Copy note for the ticket</span></button><button type="button" class="ghost" data-decide="normal">Normal here</button><button type="button" class="ghost" data-decide="bad">This was an attack</button><button type="button" class="ghost" data-link>Copy link</button>` : copyButton(context.text, 'Copy note for the ticket')}</div>
${live ? '<form class="decide" hidden><label>Why? The next person will read this.<input name="note" maxlength="300" autocomplete="off" placeholder="Inventory script, change 4711"></label><button type="submit" class="primary">Save</button></form>' : ''}
</article>`
}
