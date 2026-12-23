import type { Finding, LogReport } from '../src/checks/logs.ts'
import { SAMPLE_LOG } from '../src/checks/sample.ts'
import { addButton, hunting, ruleRow, ruleUrl } from '../src/site/result.ts'
import { escape, icon } from '../src/site/text.ts'
import type { Platform } from '../src/engine/types.ts'
import { $, csv, failed, fence, loadNotes, root, save, saveKql, type Notes } from './shared.ts'
import type { Job, Update } from './worker.ts'

const input = $<HTMLTextAreaElement>('input')
const status = $('status')
const output = $('output')
const button = $<HTMLButtonElement>('run')
const empty = output.innerHTML
const version = new URL(import.meta.url).search
let worker: Worker | undefined
let last: { report: LogReport; rows: number; commit: string; sample: boolean } | undefined
let sample = false

const SECTIONS: [key: 'alert' | 'reported' | 'low' | 'rare', title: string, text: string, max: number][] = [
  ['alert', 'Look at these first', 'A public detection rule matches. Administrators run some of these too, so check who ran it and what started it.', 100],
  ['reported', 'Seen in real attacks, with no alert', 'The same command appears in a public report on a break-in, and no public Sigma rule would alert on it.', 60],
  ['low', 'Low signal', 'Only hunting or low-severity rules match. Read these if something above looks bad.', 30],
  ['rare', 'Rarest commands', 'No rule matches. Commands that ran once, on one computer, are where hunters look next. Ordinary Windows activity is left out.', 40],
]

const times = (finding: Finding): string => [
  finding.count === 1 ? 'Ran once' : `Ran ${finding.count.toLocaleString('en-US')} times`,
  finding.hosts.length ? `on ${finding.hosts.length <= 3 ? finding.hosts.join(', ') : `${finding.hosts.length} computers`}` : '',
  finding.users.length ? `as ${finding.users.length <= 3 ? finding.users.join(', ') : `${finding.users.length} accounts`}` : '',
].filter(Boolean).join(' ') + (finding.first ? `. First at ${finding.first}` : '')

function card(finding: Finding, notes: Notes, commit: string): string {
  const { artifact, rules, reported } = finding
  const advice = hunting(artifact.program ? notes.programs[artifact.program] : undefined, undefined)
  return `<article class="card result"><pre class="command"><code>${escape(artifact.raw)}</code></pre><p class="meta">${escape(times(finding))}</p>
${rules.length ? `<ul class="rules">${rules.slice(0, 2).map(rule => ruleRow(rule, commit)).join('')}</ul>${rules.length > 2 ? `<p class="meta">And ${rules.length - 2} more ${rules.length === 3 ? 'rule' : 'rules'}: ${rules.slice(2, 8).map(rule => `<a href="${escape(ruleUrl(rule, commit))}">${escape(rule.title)}</a>`).join(', ')}</p>` : ''}` : ''}
${advice ? `<details class="how"><summary>Normal or suspicious?</summary>${advice}</details>` : ''}
<div class="actions">${addButton({ raw: artifact.raw, kind: artifact.kind, platform: artifact.platform, ...(artifact.program && { program: artifact.program }), ...(reported && { id: reported }) })}${reported ? `<a class="ghost" href="${root}behaviors/${reported}/">See the real attack${icon('arrow')}</a>` : ''}</div></article>`
}

const row = (finding: Finding): string => `<li><span class="times">${finding.count}x</span><div><code>${escape(finding.artifact.raw.slice(0, 300))}</code><p class="meta">${escape(times(finding))}</p></div></li>`

function draw(notes: Notes): void {
  const { report, rows, commit, sample: demo } = last!
  const totals = SECTIONS.map(([key, title]) => `<a class="stat" href="#${key}"><b>${report[key].length.toLocaleString('en-US')}</b><span>${title}</span></a>`).join('')
  output.innerHTML = `${demo ? '<p class="notice">This is an invented sample log. Open your own file to see your results.</p>' : ''}
<h2>${rows.toLocaleString('en-US')} ${rows === 1 ? 'event' : 'events'}, ${report.distinct.toLocaleString('en-US')} different ${report.distinct === 1 ? 'command' : 'commands'}</h2>${report.normal ? `<p>${report.normal.toLocaleString('en-US')} of them are part of normal Windows and are left out below.</p>` : ''}<div class="stats">${totals}</div>
<div class="actions"><button type="button" class="primary" data-export="md">Download report</button><button type="button" class="ghost" data-export="csv">Download CSV</button>${report.alert.length ? '<button type="button" class="ghost" data-export="kql">Download KQL</button>' : ''}</div>
${SECTIONS.filter(([key]) => report[key].length).map(([key, title, text, max]) => {
    const list = report[key]
    const body = key === 'rare' || key === 'low' ? `<ul class="commands counted">${list.slice(0, max).map(row).join('')}</ul>` : list.slice(0, max).map(item => card(item, notes, commit)).join('')
    return `<section id="${key}"><h2>${title}</h2><p>${text}</p>${body}${list.length > max ? `<p class="meta">Showing ${max} of ${list.length.toLocaleString('en-US')}. The CSV has all of them.</p>` : ''}</section>`
  }).join('')}`
  output.scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' })
}

function run(data: ArrayBuffer): void {
  button.disabled = true
  status.textContent = 'Starting'
  worker ??= new Worker(`${root}worker.js${version}`, { type: 'module' })
  const demo = sample
  worker.onmessage = ({ data: update }: MessageEvent<Update>) => {
    if ('progress' in update) { status.textContent = update.progress; return }
    button.disabled = false
    if ('error' in update) { status.textContent = update.error; output.innerHTML = empty; return }
    last = { ...update, sample: demo }
    status.textContent = 'Done. The log never left your browser.'
    void loadNotes().then(draw).catch(error => { status.textContent = failed(error) })
  }
  worker.onerror = () => { button.disabled = false; worker?.terminate(); worker = undefined; status.textContent = 'The check stopped. The file may be too large for this browser. Try a shorter time range.' }
  const job: Job = { api: new URL(`${root}api/`, location.href).href, version, data, platform: $<HTMLSelectElement>('platform').value as Platform | '' }
  worker.postMessage(job, [data])
}

const runText = (): void => {
  if (!input.value.trim()) { status.textContent = 'Open a file or paste some log lines first.'; return }
  run(new TextEncoder().encode(input.value).buffer as ArrayBuffer)
}
async function open(file: File | undefined): Promise<void> {
  if (!file) return
  if (/\.evtx$/i.test(file.name)) { status.textContent = 'This is a raw Windows event file. Export it to CSV or JSON first, as described below.'; return }
  if (file.size > 250_000_000) { status.textContent = 'This file is over 250 MB. Export a shorter time range.'; return }
  sample = false
  input.value = ''
  input.placeholder = `Checking ${file.name}`
  run(await file.arrayBuffer())
}

button.addEventListener('click', () => { sample = input.value === SAMPLE_LOG.replaceAll('\r\n', '\n'); runText() })
$<HTMLInputElement>('file').addEventListener('change', event => { const field = event.target as HTMLInputElement; void open(field.files?.[0]).then(() => { field.value = '' }) })
$('sample').addEventListener('click', () => { input.value = SAMPLE_LOG; sample = true; runText() })
const zone = document.querySelector<HTMLElement>('.checker')!
for (const type of ['dragover', 'dragleave', 'drop']) zone.addEventListener(type, event => {
  event.preventDefault()
  zone.classList.toggle('over', type === 'dragover')
  if (type === 'drop') void open((event as DragEvent).dataTransfer?.files[0])
})

output.addEventListener('click', event => {
  const kind = (event.target as Element).closest<HTMLElement>('[data-export]')?.dataset.export
  if (!kind || !last) return
  const { report, rows, commit } = last
  if (kind === 'kql') { void saveKql('huntdeck-log-check.kql', 'Rules that matched this log', [...report.alert, ...report.reported, ...report.low].flatMap(item => item.rules.map(rule => rule.id))); return }
  if (kind === 'csv') {
    save('huntdeck-log-check.csv', csv([['Group', 'Times', 'Computers', 'Accounts', 'First seen', 'Command', 'Matching rules', 'Seen in a real attack'],
      ...SECTIONS.flatMap(([key, title]) => report[key].map(item => [title, String(item.count), item.hosts.slice(0, 20).join(' '), item.users.slice(0, 20).join(' '), item.first, item.artifact.raw, item.rules.map(rule => rule.title).join('; '), item.reported ? `https://cybrintl.github.io/huntdeck/behaviors/${item.reported}/` : ''])),
    ]), 'text/csv')
    return
  }
  save('huntdeck-log-check.md', [`# Log check, ${new Date().toISOString().slice(0, 10)}`, '', `${rows} events, ${report.distinct} different commands, checked against public Sigma rules (SigmaHQ commit ${commit.slice(0, 7)}) with HuntDeck.`, '',
    ...SECTIONS.flatMap(([key, title, text]) => (report[key].length ? [`## ${title} (${report[key].length})`, '', text, '', ...report[key].slice(0, 25).flatMap(item => [
      fence(item.artifact.raw), '', times(item), ...item.rules.slice(0, 3).map(rule => `- ${rule.title} (${rule.level}) ${ruleUrl(rule, commit)}`), ''])] : []))].join('\n'), 'text/markdown')
})
