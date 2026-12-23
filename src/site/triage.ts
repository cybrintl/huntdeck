import { DETAIL, HEADLINE, type Precedent, type Triage } from '../triage/assess.ts'
import type { Decision } from '../triage/memory.ts'
import type { ProgramNote } from '../pipeline/knowledge.ts'
import { defang } from '../toolbox.ts'
import { isAlerting } from '../engine/verdict.ts'
import { copyButton, microsoftQueries, ruleRow } from './result.ts'
import { escape, icon, short } from './text.ts'
import { longDate } from '../editorial/words.ts'

export interface Seen extends Precedent { id: string; text: string; more: number }
export interface TriageContext { root: string; commit: string; seen(id: string): Seen | undefined; note?: ProgramNote | undefined; decision?: Decision | undefined; text: string; live?: boolean }

const MARK = { serious: '!', check: '?', normal: '✓', unknown: '–' } as const

export function decisionLine({ answer, note, date, raw }: Decision, current = raw): string {
  return `<div class="decided ${answer}"><strong>${answer === 'normal' ? 'Marked as normal here' : 'Marked as an attack'} on ${longDate(date)}.</strong>${note ? ` ${escape(note)}` : ''}${raw === current ? '' : `<p class="meta">That time it was <code>${escape(short(raw, 220))}</code></p>`}</div>`
}

/** One answer for one command. Every line can be traced to its source. */
export function triageCard(result: Triage, context: TriageContext): string {
  const { artifact, parent, level, reasons, matches, verdict, microsoft, decoded, parts, questions, indicators } = result
  const { root, commit, note, decision, live } = context
  const seen = matches.flatMap(match => { const item = context.seen(match.id); return item ? [{ match, item }] : [] })
  const rules = [...verdict.hits].sort((a, b) => Number(isAlerting(b)) - Number(isAlerting(a)))
  const last = decoded.at(-1)
  return `<article class="card triage t-${level}" data-level="${level}">
<header><b class="mark" aria-hidden="true">${MARK[level]}</b><div><h2>${HEADLINE[level]}</h2><ul>${(reasons.length ? reasons : [DETAIL[level]]).map(text => `<li>${escape(text)}</li>`).join('')}</ul></div></header>
${decision ? decisionLine(decision, artifact.raw) : ''}
<pre class="command"><code>${escape(artifact.raw)}</code></pre>${parent ? `<p class="meta">Started by <code>${escape(parent)}</code></p>` : ''}
${last ? `<h3>Decoded</h3><pre class="command"><code>${escape(short(last.text, 3000))}</code></pre>` : ''}
<div class="triage-grid"><section><h3>What it does</h3>${parts.length
  ? `<dl class="parts">${parts.map(part => `<div${part.odd ? ' class="odd"' : ''}><dt><code>${escape(part.piece)}</code>${part.odd ? '<span class="tag rare">Rare</span>' : ''}</dt><dd>${escape(part.text)}</dd></div>`).join('')}</dl>`
  : `<p class="meta">${note ? 'No part of it stands out. The notes on the program are below.' : 'HuntDeck has no notes on this command.'}</p>`}${note ? `<details class="how"${parts.length ? '' : ' open'}><summary>What is normal for ${escape(artifact.program!)}</summary><dl class="advice"><dt>Normal</dt><dd>${escape(note.normal)}</dd><dt>Suspicious</dt><dd>${escape(note.odd)}</dd></dl></details>` : ''}</section>
<section>${questions.length ? `<h3>Check next</h3><ul class="todo">${questions.map(text => `<li><label><input type="checkbox"><span>${escape(text)}</span></label></li>`).join('')}</ul>` : ''}</section></div>
${seen.length ? `<h3>Seen in real attacks</h3><ul class="seen">${seen.map(({ match, item }) => `<li><span class="tag${match.same ? ' rare' : ''}">${match.same ? 'Same command' : 'Similar'}</span><div><a href="${escape(item.url)}" rel="noopener">${escape(item.title)}</a><p class="meta">${escape(item.source)}, ${longDate(item.date)}${item.more ? `, and ${item.more} more ${item.more === 1 ? 'report' : 'reports'}` : ''}. <a href="${root}behaviors/${escape(item.id)}/">Details</a></p><code>${escape(short(item.text, 200))}</code></div></li>`).join('')}</ul>` : ''}
${rules.length || microsoft.length ? `<details class="how"><summary>${rules.length ? `${rules.length} public Sigma ${rules.length === 1 ? 'rule matches' : 'rules match'}` : 'Microsoft has KQL for this'}. Get the KQL to look for it on other computers</summary>${rules.length ? `<ul class="rules">${rules.slice(0, 8).map(rule => ruleRow(rule, commit)).join('')}</ul>` : ''}${microsoftQueries(microsoft)}</details>` : ''}
${indicators.length ? `<details class="how"><summary>${indicators.length} ${indicators.length === 1 ? 'address, hash or CVE' : 'addresses, hashes or CVEs'}</summary><ul class="links">${indicators.map(({ type, value }) => `<li><span class="tag">${type}</span><code>${escape(defang(value))}</code></li>`).join('')}</ul></details>` : ''}
<div class="actions">${live ? `<button type="button" class="primary" data-ticket="${escape(context.text)}">${icon('copy')}<span>Copy note for the ticket</span></button><button type="button" class="ghost" data-decide="normal">Normal here</button><button type="button" class="ghost" data-decide="bad">This was an attack</button><button type="button" class="ghost" data-link>Copy link</button>` : copyButton(context.text, 'Copy note for the ticket')}</div>
${live ? '<form class="decide" hidden><label>Why? The next person will read this.<input name="note" maxlength="300" autocomplete="off" placeholder="Inventory script, change 4711"></label><button type="submit" class="primary">Save</button></form>' : ''}
</article>`
}
