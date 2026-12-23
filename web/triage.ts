import { Precedents } from '../src/triage/precedent.ts'
import { readAlert } from '../src/triage/alert.ts'
import { ticket, triage, type Part, type Triage } from '../src/triage/assess.ts'
import { merge, readDecisions, recall, keyOf, type Decision } from '../src/triage/memory.ts'
import { decisionLine, triageCard, type Seen } from '../src/site/triage.ts'
import { escape, short } from '../src/site/text.ts'
import { $, failed, load, root, save, toast, workbench, type Known } from './shared.ts'

/** Answers one alert. Everything runs here, and nothing that is pasted leaves the page. */
const input = $<HTMLTextAreaElement>('input')
const parent = $<HTMLInputElement>('parent')
const output = $('output')
const status = $('status')
const button = $<HTMLButtonElement>('run')
const memory = document.getElementById('memory')
const STORE = 'huntdeck-decisions'
const today = (): string => { const now = new Date(); return new Date(now.getTime() - now.getTimezoneOffset() * 60_000).toISOString().slice(0, 10) }

type Report = Known & { titles: string[] }
let shown: Triage[] = []
let again: (() => void) | undefined

function decisions(): Decision[] {
  try { return readDecisions(localStorage.getItem(STORE) ?? '[]') } catch { return [] }
}
function keep(all: Decision[]): boolean {
  try { localStorage.setItem(STORE, JSON.stringify(all)) } catch { toast('This browser does not allow storage, so nothing was saved.'); return false }
  drawMemory()
  return true
}

function drawMemory(): void {
  if (!memory) return
  const all = decisions()
  memory.innerHTML = `${all.length ? `<ul class="rows memory">${all.slice(0, 50).map(item => `<li><div>${decisionLine(item)}<code>${escape(short(item.raw, 200))}</code>${item.parent ? `<p class="meta">Started by ${escape(item.parent)}</p>` : ''}</div><button type="button" class="ghost" data-forget="${escape(keyOf(item))}" aria-label="Forget this decision">Forget</button></li>`).join('')}</ul>${all.length > 50 ? `<p class="meta">The newest 50 of ${all.length} are shown.</p>` : ''}` : '<p class="meta">Nothing saved yet. Check a command and choose "Normal here" or "This was an attack".</p>'}
<div class="actions">${all.length ? '<button type="button" class="ghost" data-memory="save">Save as a file for the team</button>' : ''}<label class="ghost file">Open a team file<input type="file" id="team" accept=".json"></label></div>`
}

const rank = { serious: 0, check: 1, unknown: 2, normal: 3 }

async function run(): Promise<void> {
  const text = input.value
  if (!text.trim()) { status.textContent = 'Paste a command or an alert first.'; input.focus(); return }
  button.disabled = true
  status.textContent = 'Loading rules and reports. The first time takes a moment.'
  try {
    const [bench, library, parts] = await Promise.all([workbench(), load<Report[]>('behaviors.json'), load<Part[]>('parts.json')])
    const known = new Map(library.map(item => [item.id, item]))
    const desk = { engine: bench.engine, precedents: new Precedents(library), parts, microsoft: bench.microsoft, programs: bench.notes.programs }
    // Lets the browser draw the message before the work starts.
    await new Promise(resolve => setTimeout(resolve, 20))
    const found = readAlert(text, bench.extractor)
    shown = found.map(item => triage(item.artifact, desk, parent.value.trim() || item.parent)).sort((a, b) => rank[a.level] - rank[b.level])
    const seen = (id: string): Seen | undefined => {
      const item = known.get(id)
      return item && { id, text: item.text, title: item.titles[0]!, url: item.reports[0]!, source: item.source, date: item.firstReported, more: item.reports.length - 1 }
    }
    again = () => {
      const past = decisions()
      output.innerHTML = shown.length
        ? shown.map(result => triageCard(result, {
          root, commit: bench.commit, seen, live: true, decision: recall(past, { raw: result.artifact.raw, parent: result.parent }),
          note: result.artifact.program ? bench.notes.programs[result.artifact.program] : undefined,
          text: ticket(result, id => { const item = seen(id); return item ? [item] : [] }, bench.commit, today()),
        })).join('')
        : '<div class="empty"><p>No command found in this text.</p><p>Paste the command line from the alert, the alert as JSON, or the text of the event.</p></div>'
    }
    again()
    status.textContent = shown.length > 1 ? `${shown.length} commands, the most serious first. Checked here in your browser.` : shown.length ? 'Checked here in your browser. Nothing was sent.' : ''
    if (output.getBoundingClientRect().top > innerHeight * 0.6) output.scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' })
  } catch (error) { status.textContent = failed(error) } finally { button.disabled = false }
}

const cardOf = (element: Element): { card: HTMLElement; result: Triage } | undefined => {
  const card = element.closest<HTMLElement>('.triage')
  const result = card && shown[[...output.querySelectorAll('.triage')].indexOf(card)]
  return card && result ? { card, result } : undefined
}

/** `#c=command&p=parent`. A bare `&` or `+` inside a command must survive. */
function address(result: Triage): string {
  const url = new URL(`${root}triage/`, location.href)
  url.hash = `c=${encodeURIComponent(result.artifact.raw)}${result.parent ? `&p=${encodeURIComponent(result.parent)}` : ''}`
  return url.href
}
/** A tool may leave a percent sign as it is, so each escape is decoded on its own. */
const plain = (text: string): string => text.replace(/(?:%[0-9a-f]{2})+/gi, run => { try { return decodeURIComponent(run) } catch { return run } })

output.addEventListener('click', event => {
  const target = (event.target as Element).closest<HTMLElement>('[data-ticket], [data-decide], [data-link]')
  const at = target && cardOf(target)
  if (!target || !at) return
  const copy = (text: string, done: string): void => void navigator.clipboard.writeText(text).then(() => toast(done), () => toast('The browser blocked copying.'))
  if (target.dataset.ticket !== undefined) {
    const decision = recall(decisions(), { raw: at.result.artifact.raw, parent: at.result.parent })
    copy(decision ? `${target.dataset.ticket}\nEarlier decision (${decision.date}): ${decision.answer === 'normal' ? 'normal here' : 'attack'}${decision.note ? `, ${decision.note}` : ''}` : target.dataset.ticket, 'Note copied. Paste it into the ticket.')
  } else if (target.dataset.decide) {
    const form = at.card.querySelector<HTMLFormElement>('.decide')!
    form.hidden = false
    form.dataset.answer = target.dataset.decide
    for (const other of at.card.querySelectorAll('[data-decide]')) other.setAttribute('aria-pressed', String(other === target))
    form.querySelector('input')!.focus()
  } else copy(address(at.result), 'Link copied. It contains the command.')
})
output.addEventListener('submit', event => {
  event.preventDefault()
  const form = event.target as HTMLFormElement
  const at = cardOf(form)
  if (!at) return
  const entry: Decision = { raw: at.result.artifact.raw, parent: at.result.parent, answer: form.dataset.answer as Decision['answer'], note: String(new FormData(form).get('note') ?? '').trim(), date: today() }
  if (keep([entry, ...decisions().filter(item => keyOf(item) !== keyOf(entry))])) { again?.(); toast('Saved in this browser') }
})

memory?.addEventListener('click', event => {
  const target = (event.target as Element).closest<HTMLElement>('[data-forget], [data-memory]')
  if (target?.dataset.forget) { keep(decisions().filter(item => keyOf(item) !== target.dataset.forget)); again?.() }
  if (target?.dataset.memory) save(`huntdeck-decisions-${today()}.json`, JSON.stringify(decisions(), null, 2), 'application/json')
})
memory?.addEventListener('change', async event => {
  const file = (event.target as HTMLInputElement).files?.[0]
  if (!file) return
  try {
    const team = readDecisions(await file.text())
    if (!team.length) { toast('This file holds no decisions'); return }
    if (keep(merge(decisions(), team))) { again?.(); toast(`Read ${team.length} ${team.length === 1 ? 'decision' : 'decisions'}. The newer one wins.`) }
  } catch { toast('This is not a decisions file') }
})

button.addEventListener('click', () => void run())
for (const field of [input, parent] as HTMLElement[]) {
  field.addEventListener('keydown', event => {
    if (event.key === 'Enter' && !event.shiftKey && (event.ctrlKey || event.metaKey || !input.value.includes('\n'))) { event.preventDefault(); void run() }
  })
}
input.addEventListener('focus', () => void Promise.all([workbench(), load('behaviors.json')]).catch(() => undefined), { once: true })
for (const chip of document.querySelectorAll<HTMLElement>('[data-example]')) {
  chip.addEventListener('click', () => { input.value = chip.dataset.example!; parent.value = chip.dataset.parent ?? ''; void run() })
}
function open(): void {
  const [, command = '', started = ''] = /^#c=(.*?)(?:&p=([^&]*))?$/s.exec(location.hash) ?? []
  if (command) { input.value = plain(command); parent.value = plain(started); void run() }
}
addEventListener('hashchange', open)
drawMemory()
open()
