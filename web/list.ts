import { hunting, summary } from '../src/site/result.ts'
import { escape, icon, LABEL, pill } from '../src/site/text.ts'
import { $, csv, failed, fence, readList, root, save, saveKql, toast, uncovered, workbench, writeList, type ListItem, type Workbench } from './shared.ts'

/** The hunt list: what to look for, whether it was found, and notes. */
const box = $('list')
const empty = box.innerHTML
const STATES: [ListItem['state'], string][] = [['todo', 'To do'], ['clean', 'Checked, nothing found'], ['found', 'Found something']]

const judge = (bench: Workbench, item: ListItem) => bench.engine.judge({ kind: item.kind, platform: item.platform, raw: item.raw, ...(item.program && { program: item.program }) })
const advice = ({ notes }: Workbench, item: ListItem) =>
  [item.program ? notes.programs[item.program] : undefined, notes.telemetry[`${item.kind}.${item.platform}`]] as const

function draw(bench: Workbench): void {
  const items = readList()
  if (!items.length) { box.innerHTML = empty; return }
  const done = items.filter(item => item.state !== 'todo').length
  box.innerHTML = `<div class="actions"><button type="button" class="primary" data-do="md">Download hunt plan</button><button type="button" class="ghost" data-do="kql">Download KQL</button><button type="button" class="ghost" data-do="csv">Download CSV</button><button type="button" class="ghost" data-do="clear">Clear list</button><span class="meta">${done} of ${items.length} checked</span></div>
${items.map((item, i) => {
    const verdict = judge(bench, item)
    const how = hunting(...advice(bench, item))
    return `<article class="card item s-${item.state}"><div class="result-top">${pill(verdict.outcome)}<p>${summary(verdict)}</p></div>
<pre class="command"><code>${escape(item.raw)}</code></pre>${how ? `<details><summary>How to hunt for it</summary>${how}</details>` : ''}
<div class="fields"><label>Status<select data-state="${i}">${STATES.map(([value, text]) => `<option value="${value}"${value === item.state ? ' selected' : ''}>${text}</option>`).join('')}</select></label>
<label>Notes<textarea data-note="${i}" rows="2" placeholder="Hosts, accounts, time range, ticket">${escape(item.note)}</textarea></label></div>
<div class="actions"><button type="button" class="ghost" data-copy="${escape(item.raw)}">${icon('copy')}<span>Copy command</span></button>${item.id ? `<a class="ghost" href="${root}behaviors/${encodeURIComponent(item.id)}/">Details${icon('arrow')}</a>` : ''}<button type="button" class="ghost" data-remove="${i}">Remove</button></div></article>`
  }).join('')}`
}

function plan(bench: Workbench, items: ListItem[]): string {
  return [`# Hunt plan, ${new Date().toISOString().slice(0, 10)}`, '', `${items.length} commands taken from public threat reports or added by hand. Prepared with HuntDeck.`, '',
    ...items.flatMap((item, i) => {
      const verdict = judge(bench, item)
      const [note, telemetry] = advice(bench, item)
      return [`## ${i + 1}. ${STATES.find(([state]) => state === item.state)![1]}`, '', fence(item.raw), '', `**Public rules: ${LABEL[verdict.outcome]}.** ${summary(verdict)}`, '',
        ...verdict.hits.slice(0, 3).map(rule => `- ${rule.title}: https://github.com/SigmaHQ/sigma/blob/${bench.commit}/${rule.path}`), ...(verdict.hits.length ? [''] : []),
        ...(note ? [`Normal: ${note.normal}`, '', `Suspicious: ${note.odd}`, ''] : []),
        ...(telemetry ? [`Where to look: ${telemetry.sources.join('; ')}. ${telemetry.gap}`, ''] : []),
        ...(item.note ? [`Notes: ${item.note}`, ''] : [])]
    })].join('\n')
}

if (readList().length) box.innerHTML = '<p class="meta">Loading your list</p>'
void workbench().then(bench => {
  draw(bench)
  addEventListener('storage', () => draw(bench))
  box.addEventListener('input', event => {
    const target = event.target as HTMLInputElement
    const items = readList()
    if (target.dataset.note) { const item = items[Number(target.dataset.note)]; if (item) { item.note = target.value; writeList(items) } }
    if (target.dataset.state) { const item = items[Number(target.dataset.state)]; if (item) { item.state = target.value as ListItem['state']; writeList(items); draw(bench) } }
  })
  let sure = false
  box.addEventListener('click', event => {
    const target = (event.target as Element).closest<HTMLElement>('[data-do], [data-remove]')
    if (!target) return
    const items = readList()
    if (target.dataset.remove) { items.splice(Number(target.dataset.remove), 1); writeList(items); draw(bench); return }
    if (target.dataset.do === 'md') save('hunt-plan.md', plan(bench, items), 'text/markdown')
    if (target.dataset.do === 'kql') {
      const tested = items.map(item => ({ artifact: item, verdict: judge(bench, item) }))
      void saveKql('hunt-plan.kql', 'Queries for my hunt list', tested.flatMap(item => item.verdict.hits.map(rule => rule.id)), uncovered(tested))
    }
    if (target.dataset.do === 'csv') save('hunt-plan.csv', csv([['Status', 'Command', 'Public rules', 'Notes'], ...items.map(item => [STATES.find(([state]) => state === item.state)![1], item.raw, LABEL[judge(bench, item).outcome], item.note])]), 'text/csv')
    if (target.dataset.do === 'clear') {
      if (!sure) { sure = true; target.textContent = 'Click again to clear'; setTimeout(() => { sure = false; target.textContent = 'Clear list' }, 3000); return }
      sure = false
      writeList([])
      draw(bench)
      toast('List cleared')
    }
  })
}).catch(error => { box.innerHTML = `<p class="meta">${escape(failed(error))}</p>` })
