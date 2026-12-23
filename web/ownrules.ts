import { checkRules, readRules, type Attack, type OwnRule } from '../src/checks/rules.ts'
import { isAlerting } from '../src/engine/verdict.ts'
import { commandRow, ruleRow } from '../src/site/result.ts'
import { escape } from '../src/site/text.ts'
import type { Rule } from '../src/engine/types.ts'
import { $, csv, failed, load, loadNotes, root, save, saveKql, type Known, type RuleBundle } from './shared.ts'

const input = $<HTMLTextAreaElement>('input')
const status = $('status')
const output = $('output')
const button = $<HTMLButtonElement>('run')
let files: { name: string; text: string }[] = []
let table: string[][] = []
let next: string[] = []

const some = (n: number, one: string, many = `${one}s`): string => `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`

const problems = (items: OwnRule[]): string => `<ul class="links">${items.slice(0, 100).map(item => `<li><strong>${escape(item.title)}</strong><span class="meta">${escape(item.problem!)}</span></li>`).join('')}</ul>`

async function run(): Promise<void> {
  const sources = files.length ? files : [{ name: 'pasted text', text: input.value }]
  if (!sources.some(source => source.text.trim())) { status.textContent = 'Paste a rule or open some files first.'; return }
  button.disabled = true
  status.textContent = 'Loading real attacks'
  try {
    const [{ rules, commit }, known] = await Promise.all([load<RuleBundle>('rules.json'), load<Known[]>('behaviors.json'), loadNotes()])
    status.textContent = 'Checking'
    await new Promise(resolve => setTimeout(resolve, 20))
    const library = new Map(rules.map(rule => [rule.id, rule]))
    const own = [...new Map(sources.flatMap(source => readRules(source.text, library, source.name)).map((item): [string, OwnRule] => [item.rule?.id ?? `${item.title}${item.problem}`, item])).values()]
    const usable = own.flatMap(item => (item.rule ? [item.rule] : []))
    if (!own.length) { status.textContent = 'No rules found in this text. Paste a KQL query with a table and a filter, or a Sigma rule with a logsource and a detection section.'; return }
    if (!usable.length) {
      output.innerHTML = `<h2>None of these rules can be tested</h2>${problems(own)}`
      status.textContent = 'Nothing was tested.'
      return
    }
    const notes = new Map(own.flatMap(item => (item.rule && item.note ? [[item.rule.id, item.note] as const] : [])))
    const byId = new Map(known.map(b => [b.id, b]))
    const attacks: Attack[] = known.map(b => ({ id: b.id, outcome: b.outcome, rules: b.rules.map(rule => rule.id), artifact: { kind: b.kind, platform: b.platform, raw: b.text, ...(b.program && { program: b.program }) } }))
    const report = checkRules(usable, attacks, library)
    const hits = (rule: Rule): number => report.catches.get(rule.id)!.length
    const ranked = [...usable].sort((a, b) => hits(b) - hits(a) || a.title.localeCompare(b.title))
    const idle = ranked.filter(rule => !hits(rule))
    const broken = own.filter(item => !item.rule)
    const list = (ids: string[], max: number): string => `<ul class="commands">${ids.slice(0, max).map(id => byId.get(id)!).map(b => commandRow({ id: b.id, raw: b.text, kind: b.kind, platform: b.platform, ...(b.program && { program: b.program }), outcome: b.outcome, source: b.source, date: b.firstReported }, root)).join('')}</ul>`
    const row = (rule: Rule, text: string): string => (library.has(rule.id) ? ruleRow(library.get(rule.id)!, commit, text) : `<li class="rule"><span class="level l-${rule.level}">${rule.level}</span><div><strong>${escape(rule.title)}</strong><p>${text}</p></div></li>`)
    next = report.suggestions.map(item => item.id)
    table = [['Rule', 'Severity', 'Real attacks caught', 'Note'], ...ranked.map(rule => [rule.title, rule.level, String(hits(rule)), [isAlerting(rule) ? '' : 'Low severity or hunting rule', notes.get(rule.id) ?? ''].filter(Boolean).join('. ')]), ...broken.map(item => [item.title, '', '', item.problem!])]
    output.innerHTML = `<h2>${some(usable.length, 'rule')} tested against ${known.length.toLocaleString('en-US')} real attacker commands</h2>
<div class="stats"><div class="stat"><b>${report.caught.length.toLocaleString('en-US')}</b><span>attacker commands would raise an alert</span></div><div class="stat"><b>${report.unique.length}</b><span>of those have no alerting Sigma rule</span></div><div class="stat"><b>${idle.length}</b><span>of your rules matched nothing here</span></div>${broken.length ? `<div class="stat"><b>${broken.length}</b><span>could not be tested</span></div>` : ''}</div>
<div class="actions"><button type="button" class="ghost" data-export>Download CSV</button></div>
${report.suggestions.length ? `<section><h2>What to add next</h2><p>The public rules that would catch the most attacks yours miss, best first. Each count leaves out what the rules above it already catch.</p><div class="actions"><button type="button" class="primary" data-kql-next>Download these as KQL</button></div><ul class="rules boxed">${report.suggestions.map(({ id, adds }) => ruleRow(library.get(id)!, commit, `Would catch ${some(adds, 'more command')}.`)).join('')}</ul></section>` : ''}
${report.unique.length ? `<section><h2>Only your rules catch these</h2><p>No public Sigma rule raises an alert here. If you can share your rule, consider sharing it with SigmaHQ.</p>${list(report.unique, 15)}</section>` : ''}
<section><h2>Your rules</h2><ul class="rules boxed">${ranked.slice(0, 150).map(rule => {
      const ids = report.catches.get(rule.id)!
      const note = notes.has(rule.id) ? ` ${escape(notes.get(rule.id)!)}` : ''
      return row(rule, (ids.length ? `Matches ${some(ids.length, 'real attacker command')}, such as <a href="${root}behaviors/${ids[0]}/"><code>${escape(byId.get(ids[0]!)!.text.slice(0, 90))}</code></a>` : 'Matches none of them. That can be fine: the rule may cover something these reports do not mention.') + note)
    }).join('')}</ul></section>
${broken.length ? `<section><h2>Not tested</h2>${problems(broken)}</section>` : ''}`
    status.textContent = 'Done. Your rules never left your browser.'
    output.scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' })
  } catch (error) { status.textContent = failed(error) } finally { button.disabled = false }
}

const open = async (list: FileList | null | undefined): Promise<void> => {
  const picked = [...list ?? []].filter(file => /\.(?:ya?ml|kql|kusto|csl|md|txt|csv|json)$/i.test(file.name) && file.size < 5_000_000).slice(0, 10_000)
  if (!picked.length) { status.textContent = 'No rule files found there.'; return }
  files = await Promise.all(picked.map(async file => ({ name: file.name, text: await file.text() })))
  input.value = ''
  input.placeholder = `${some(files.length, 'file')} loaded`
  await run()
}
for (const id of ['file', 'folder']) $<HTMLInputElement>(id).addEventListener('change', event => { const field = event.target as HTMLInputElement; void open(field.files).then(() => { field.value = '' }) })
input.addEventListener('input', () => { files = [] })
button.addEventListener('click', () => void run())
for (const chip of document.querySelectorAll<HTMLElement>('[data-example]')) chip.addEventListener('click', () => { files = []; input.value = chip.dataset.example!; void run() })
output.addEventListener('click', event => {
  if ((event.target as Element).closest('[data-kql-next]')) void saveKql('add-next.kql', 'Public rules to add next', next)
  if ((event.target as Element).closest('[data-export]')) save('huntdeck-rule-check.csv', csv(table), 'text/csv') })
const zone = document.querySelector<HTMLElement>('.checker')!
for (const type of ['dragover', 'dragleave', 'drop']) zone.addEventListener(type, event => {
  event.preventDefault()
  zone.classList.toggle('over', type === 'dragover')
  if (type === 'drop') void open((event as DragEvent).dataTransfer?.files)
})
