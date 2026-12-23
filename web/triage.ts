import { readAlert, readEvents } from '../src/triage/alert.ts'
import { ticket, triage, type Triage } from '../src/triage/assess.ts'
import { DESK_FILES, openDesk, type DeskFiles, type OpenDesk } from '../src/triage/desk.ts'
import { merge, readDecisions, recall, keyOf, type Decision } from '../src/triage/memory.ts'
import { distinctSteps, RANK, storyNote, tell, type Step } from '../src/triage/story.ts'
import { decisionLine, storyCard, triageCard, type Seen } from '../src/site/triage.ts'
import { escape, short } from '../src/site/text.ts'
import { $, failed, load, loadNotes, root, save, toast } from './shared.ts'

/** Answers one alert, or everything around it. It all runs here, and nothing that is pasted leaves the page. */
const input = $<HTMLTextAreaElement>('input')
const parent = $<HTMLInputElement>('parent')
const output = $('output')
const status = $('status')
const button = $<HTMLButtonElement>('run')
const memory = document.getElementById('memory')
const STORE = 'huntdeck-decisions'
const MAX_FILE = 30_000_000
const today = (): string => { const now = new Date(); return new Date(now.getTime() - now.getTimezoneOffset() * 60_000).toISOString().slice(0, 10) }

let shown: { result: Triage; id?: string }[] = []
let draw: (() => void) | undefined
let desk: Promise<OpenDesk> | undefined
const open = (): Promise<OpenDesk> => (desk ??= Promise.all([loadNotes(), ...DESK_FILES.map(name => load(`${name}.json`))])
  .then(([, ...files]) => openDesk(Object.fromEntries(DESK_FILES.map((name, i) => [name, files[i]])) as unknown as DeskFiles)).catch(error => { desk = undefined; throw error }))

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

/** Lets the browser draw before more work starts. */
const breathe = (): Promise<void> => new Promise(resolve => setTimeout(resolve, 0))

async function run(text = input.value): Promise<void> {
  if (!text.trim()) { status.textContent = 'Paste a command or an alert first.'; input.focus(); return }
  button.disabled = true
  status.textContent = 'Loading rules and reports. The first time takes a moment.'
  try {
    const at = await open()
    await breathe()
    const seen = (id: string): Seen | undefined => {
      const item = at.item(id)
      return item && { id, text: item.text, title: item.titles[0]!, url: item.reports[0]!, source: item.source, date: item.firstReported, more: item.reports.length - 1 }
    }
    const card = ({ result, id }: (typeof shown)[number], past: Decision[]): string => triageCard(result, {
      root, commit: at.commit, seen, live: true, decision: recall(past, { raw: result.artifact.raw, parent: result.parent }), ...(id && { id }),
      note: result.artifact.program ? at.notes.programs[result.artifact.program] : undefined, text: ticket(result, at.reportsOf, at.commit, today()),
    })
    const events = readEvents(text)
    let head = ''
    if (events.length > 1) {
      const story = await tell(events, at, async share => { status.textContent = `Reading ${events.length.toLocaleString('en-US')} events, ${Math.round(share * 100)}%`; await breathe() })
      const steps = distinctSteps(story.flagged).slice(0, 25)
      const cards = new Map<Step, string>()
      // Repeats of a step lead to the same answer.
      const mark = (step: Step): void => {
        const i = steps.findIndex(other => other.result.artifact.raw === step.result.artifact.raw && other.result.parent === step.result.parent)
        if (i >= 0) cards.set(step, `step-${i + 1}`)
        step.children.forEach(mark)
      }
      story.roots.forEach(mark)
      shown = steps.map((step, i) => ({ result: step.result, id: `step-${i + 1}` }))
      head = storyCard(story, cards, storyNote(story, at.reportsOf, today()))
    } else shown = readAlert(text, at.vocabulary).map(item => ({ result: triage(item.artifact, at, parent.value.trim() || item.parent, item.image) })).sort((a, b) => RANK[a.result.level] - RANK[b.result.level])
    draw = () => {
      const past = decisions()
      output.innerHTML = head || shown.length ? `${head}${head && shown.length ? '<h2>Each step in detail</h2>' : ''}${shown.map(item => card(item, past)).join('')}`
        : '<div class="empty"><p>No command found in this text.</p><p>Paste the command line from the alert, the alert as JSON, or the text of the event.</p></div>'
    }
    draw()
    status.textContent = shown.length || head ? `${!head && shown.length > 1 ? `${shown.length} commands, the most serious first. ` : ''}Checked here in your browser. Nothing was sent.` : ''
    if (output.getBoundingClientRect().top > innerHeight * 0.6) output.scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' })
  } catch (error) { status.textContent = failed(error) } finally { button.disabled = false }
}

const cardOf = (element: Element): { card: HTMLElement; result: Triage } | undefined => {
  const card = element.closest<HTMLElement>('.triage:not(.story)')
  const item = card && shown[[...output.querySelectorAll('.triage:not(.story)')].indexOf(card)]
  return card && item ? { card, result: item.result } : undefined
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
  if (keep([entry, ...decisions().filter(item => keyOf(item) !== keyOf(entry))])) { draw?.(); toast('Saved in this browser') }
})

memory?.addEventListener('click', event => {
  const target = (event.target as Element).closest<HTMLElement>('[data-forget], [data-memory]')
  if (target?.dataset.forget) { keep(decisions().filter(item => keyOf(item) !== target.dataset.forget)); draw?.() }
  if (target?.dataset.memory) save(`huntdeck-decisions-${today()}.json`, JSON.stringify(decisions(), null, 2), 'application/json')
})
memory?.addEventListener('change', async event => {
  const file = (event.target as HTMLInputElement).files?.[0]
  if (!file) return
  try {
    const team = readDecisions(await file.text())
    if (!team.length) { toast('This file holds no decisions'); return }
    if (keep(merge(decisions(), team))) { draw?.(); toast(`Read ${team.length} ${team.length === 1 ? 'decision' : 'decisions'}. The newer one wins.`) }
  } catch { toast('This is not a decisions file') }
})

/** A file goes straight to the check. A large one would freeze the text box. */
async function read(file: File | undefined): Promise<void> {
  if (!file) return
  if (/\.evtx$/i.test(file.name)) { status.textContent = 'This is a raw Windows event file. Export it to CSV or JSON first.'; return }
  if (file.size > MAX_FILE) { status.textContent = 'This file is over 30 MB. Export the hour around the alert, or use "Check my logs" for large files.'; return }
  const bytes = new Uint8Array(await file.arrayBuffer())
  const text = new TextDecoder((bytes[0] === 0xff && bytes[1] === 0xfe) || (bytes.length > 3 && bytes[1] === 0 && bytes[3] === 0) ? 'utf-16le' : 'utf-8').decode(bytes)
  input.value = text.length < 20_000 ? text : ''
  input.placeholder = text.length < 20_000 ? '' : `Read from ${file.name}`
  parent.value = ''
  await run(text)
}
const file = $<HTMLInputElement>('file')
file.addEventListener('change', () => void read(file.files?.[0]).then(() => { file.value = '' }))
const zone = document.querySelector<HTMLElement>('.checker')!
for (const type of ['dragover', 'dragleave', 'drop']) zone.addEventListener(type, event => {
  event.preventDefault()
  zone.classList.toggle('over', type === 'dragover')
  if (type === 'drop') void read((event as DragEvent).dataTransfer?.files[0])
})

button.addEventListener('click', () => void run())
for (const field of [input, parent] as HTMLElement[]) {
  field.addEventListener('keydown', event => {
    if (event.key === 'Enter' && !event.shiftKey && (event.ctrlKey || event.metaKey || !input.value.includes('\n'))) { event.preventDefault(); void run() }
  })
}
input.addEventListener('focus', () => void open().catch(() => undefined), { once: true })
for (const chip of document.querySelectorAll<HTMLElement>('[data-example]')) {
  chip.addEventListener('click', () => { input.value = chip.dataset.example!; parent.value = chip.dataset.parent ?? ''; void run() })
}
$('sample').addEventListener('click', () => {
  parent.value = ''
  void fetch(`${root}sample/proxylogon.jsonl`).then(response => { if (!response.ok) throw new Error(`HTTP ${response.status}`); return response.text() })
    .then(text => { input.value = text; return run() }).catch(error => { status.textContent = failed(error) })
})
function follow(): void {
  const [, command = '', started = ''] = /^#c=(.*?)(?:&p=([^&]*))?$/s.exec(location.hash) ?? []
  if (command) { input.value = plain(command); parent.value = plain(started); void run() }
}
addEventListener('hashchange', follow)
drawMemory()
follow()
