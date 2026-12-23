import { articleText } from './article.ts'
import { resultCard, summary } from '../src/site/result.ts'
import { escape, icon, LABEL, ORDER } from '../src/site/text.ts'
import { publishedFor } from '../src/engine/published.ts'
import type { Outcome } from '../src/engine/types.ts'
import { $, csv, failed, fence, save, saveKql, test, toast, uncovered, workbench, type Tested, type Workbench } from './shared.ts'

/** Runs the pipeline's engine in the browser. Input never leaves the page. */
const input = $<HTMLTextAreaElement>('input')
const output = $('output')
const status = $('status')
const button = $<HTMLButtonElement>('run')
const PRIVACY = status.textContent!
let current: { bench: Workbench; results: Tested[] } | undefined

const note = ({ notes }: Workbench, { artifact }: Tested) => ({
  note: artifact.program ? notes.programs[artifact.program] : undefined,
  telemetry: notes.telemetry[`${artifact.kind}.${artifact.platform}`],
})

function render(bench: Workbench, results: Tested[], only: Outcome | '' = ''): void {
  const counts = ORDER.map(outcome => [outcome, results.filter(item => item.verdict.outcome === outcome).length] as const).filter(([, n]) => n)
  const shown = results.filter(item => !only || item.verdict.outcome === only)
  const missed = results.filter(({ verdict }) => verdict.outcome === 'silent' || verdict.outcome === 'depends').map(({ artifact: { raw, kind, platform, program } }) => ({ raw, kind, platform, ...(program && { program }) }))
  const bar = results.length < 2 ? '' : `<div class="result-bar"><div class="tabs">${[['', 'All', results.length] as const, ...counts.map(([o, n]) => [o, LABEL[o], n] as const)].map(([o, text, n]) => `<button type="button" data-only="${o}" aria-pressed="${o === only}">${text} <b>${n}</b></button>`).join('')}</div></div>`
  const tools = `<div class="actions">${missed.length > 1 ? `<button type="button" class="primary" data-add="${escape(JSON.stringify(missed))}">${icon('plus')}<span>Add ${missed.length} uncaught to hunt list</span></button>` : ''}<button type="button" class="ghost" data-export="md">Download report</button><button type="button" class="ghost" data-export="csv">Download CSV</button>${results.some(item => item.verdict.hits.length) ? '<button type="button" class="ghost" data-export="kql">Download KQL</button>' : ''}<button type="button" class="ghost" data-export="link">Copy link</button></div>`
  output.innerHTML = results.length
    ? `${bar}${tools}${shown.slice(0, 100).map(item => resultCard(item.artifact, item.verdict, { commit: bench.commit, kql: results.length === 1, microsoft: publishedFor(item.artifact, bench.microsoft), ...note(bench, item) })).join('')}`
    : `<div class="empty">${icon('check')}<p>No commands found in this text.</p><p>Try one command per line, for example <code>whoami /all</code>. Registry paths and pipe names work too.</p></div>`
}

async function run(): Promise<void> {
  const text = input.value
  if (!text.trim()) { status.textContent = 'Paste a command first.'; input.focus(); return }
  button.disabled = true
  status.textContent = 'Loading rules. The first time takes a moment.'
  try {
    const bench = await workbench()
    status.textContent = 'Checking'
    // Lets the browser draw the message before the work starts.
    await new Promise(resolve => setTimeout(resolve, 20))
    const results = test(bench, text)
    current = { bench, results }
    render(bench, results)
    status.textContent = results.length ? `${results.length} ${results.length === 1 ? 'command' : 'commands'} checked against ${bench.engine.rules.length.toLocaleString('en-US')} rules, here in your browser.` : PRIVACY
    if (output.getBoundingClientRect().top > innerHeight * 0.7) output.scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' })
  } catch (error) { status.textContent = failed(error) } finally { button.disabled = false }
}

function report({ bench, results }: NonNullable<typeof current>): string {
  const counts = ORDER.map(o => [LABEL[o], results.filter(item => item.verdict.outcome === o).length] as const).filter(([, n]) => n)
  return [`# Detection check, ${new Date().toISOString().slice(0, 10)}`, '',
    `${results.length} commands checked against ${bench.engine.rules.length} public Sigma rules (SigmaHQ commit ${bench.commit.slice(0, 7)}) with HuntDeck.`, '',
    ...counts.map(([name, n]) => `- ${name}: ${n}`), '',
    ...[...results].sort((a, b) => ORDER.indexOf(a.verdict.outcome) - ORDER.indexOf(b.verdict.outcome)).flatMap(item => [
      `## ${LABEL[item.verdict.outcome]}`, '', fence(item.artifact.raw), '', summary(item.verdict), '',
      ...item.verdict.hits.slice(0, 5).map(rule => `- ${rule.title} (${rule.level}) https://github.com/SigmaHQ/sigma/blob/${bench.commit}/${rule.path}`),
      ...publishedFor(item.artifact, bench.microsoft).map(query => `- Microsoft ${query.type === 'rule' ? 'alert rule' : 'hunting query'}: ${query.title} ${query.url}`), ''])].join('\n')
}

output.addEventListener('click', event => {
  const target = (event.target as Element).closest<HTMLElement>('[data-only], [data-export]')
  if (!target || !current) return
  if (target.dataset.only !== undefined) return render(current.bench, current.results, target.dataset.only as Outcome | '')
  if (target.dataset.export === 'md') save('huntdeck-check.md', report(current), 'text/markdown')
  if (target.dataset.export === 'kql') void saveKql('huntdeck-check.kql', 'Rules that match these commands', current.results.flatMap(item => item.verdict.hits.map(rule => rule.id)), uncovered(current.results))
  if (target.dataset.export === 'csv') {
    save('huntdeck-check.csv', csv([['Result', 'Command', 'Platform', 'Matching rules', 'ATT&CK'], ...current.results.map(({ artifact, verdict }) => [
      LABEL[verdict.outcome], artifact.raw, artifact.platform, verdict.hits.map(rule => rule.title).join('; '), [...new Set(verdict.hits.flatMap(rule => rule.techniques))].join(' ')])]), 'text/csv')
  }
  if (target.dataset.export === 'link') {
    const address = new URL(`${document.body.dataset.root}check/`, location.href)
    address.hash = encodeURIComponent(input.value)
    if (address.href.length > 8000) toast('Too long for a link. Download the report instead.')
    else void navigator.clipboard.writeText(address.href).then(() => toast('Link copied. It contains the text you checked.'), () => toast('The browser blocked copying.'))
  }
})

button.addEventListener('click', () => void run())
input.addEventListener('keydown', event => {
  if (event.key === 'Enter' && (event.ctrlKey || event.metaKey || (!event.shiftKey && !input.value.includes('\n') && input.rows < 5))) { event.preventDefault(); void run() }
})
input.addEventListener('focus', () => void workbench().catch(() => undefined), { once: true })
// A pasted web page keeps its paragraphs as line breaks. A file may be HTML.
$<HTMLInputElement>('file').addEventListener('change', async event => {
  const file = (event.target as HTMLInputElement).files?.[0]
  if (!file) return
  if (file.size > 5_000_000) { status.textContent = 'This file is over 5 MB. Paste the relevant part instead.'; return }
  input.value = articleText(await file.text())
  void run()
})
for (const chip of document.querySelectorAll<HTMLElement>('[data-example]')) {
  chip.addEventListener('click', () => { input.value = chip.dataset.example!; void run() })
}
const shared = location.hash.slice(1)
if (shared) { try { input.value = decodeURIComponent(shared); void run() } catch { /* not one of our links */ } }
