import { commandRow } from '../src/site/result.ts'
import { escape } from '../src/site/text.ts'
import { $, failed, load, matches, root, syncForm, type Known } from './shared.ts'

const PAGE = 40
const form = $<HTMLFormElement>('filters')
const tabs = $('tabs')
const shown = $('shown')
const results = $('results')

void load<Known[]>('behaviors.json').then(all => {
  const text = new Map(all.map(b => [b, `${b.text} ${b.source} ${b.rules.map(rule => rule.title).join(' ')} ${b.techniques.join(' ')}`.toLowerCase()]))
  let limit = PAGE
  let list: Known[] = []
  const draw = (): void => {
    results.innerHTML = list.length
      ? `<ul class="commands">${list.slice(0, limit).map(b => commandRow({ id: b.id, raw: b.text, kind: b.kind, platform: b.platform, ...(b.program && { program: b.program }), outcome: b.outcome, source: b.source, date: b.firstReported }, root)).join('')}</ul>${list.length > limit ? '<button type="button" class="ghost wide-button" id="more">Show more</button>' : ''}`
      : '<div class="empty"><p>Nothing matches. Try a shorter word or remove a filter.</p></div>'
    document.getElementById('more')?.addEventListener('click', () => { limit += PAGE * 3; draw() })
  }
  const update = syncForm(form, ({ q = '', platform, outcome, sort, technique, rule }) => {
    const base = all.filter(b => (!platform || b.platform === platform) && (!q || matches(text.get(b)!, q)) &&
      (!technique || b.techniques.some(id => id.startsWith(technique))) && (!rule || b.rules.some(item => item.id === rule)))
    for (const tab of tabs.querySelectorAll<HTMLElement>('button')) {
      tab.setAttribute('aria-pressed', String(tab.dataset.outcome === (outcome ?? '')))
      const badge = tab.querySelector('b')
      if (badge) badge.textContent = String(base.filter(b => b.outcome === tab.dataset.outcome).length)
    }
    list = base.filter(b => !outcome || b.outcome === outcome)
    if (sort === 'new') list = [...list].sort((a, b) => b.firstReported.localeCompare(a.firstReported))
    if (sort === 'reports') list = [...list].sort((a, b) => b.reports.length - a.reports.length)
    limit = PAGE
    const extra = rule ? all.flatMap(b => b.rules).find(item => item.id === rule)?.title : technique
    shown.innerHTML = `${list.length.toLocaleString('en-US')} of ${all.length.toLocaleString('en-US')} commands${extra ? ` that match ${escape(extra)}. <a href="./">Show all</a>` : ''}`
    draw()
  })
  tabs.hidden = false
  tabs.addEventListener('click', event => {
    const tab = (event.target as Element).closest<HTMLElement>('button')
    if (!tab) return
    ;(form.elements.namedItem('outcome') as HTMLInputElement).value = tab.dataset.outcome!
    update()
  })
}).catch(error => { shown.textContent = failed(error) })
