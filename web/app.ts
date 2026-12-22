import type { Saved } from '../src/site/result.ts'
import { copyButton } from '../src/site/result.ts'
import { escape, LABEL, short } from '../src/site/text.ts'
import { $, debounce, failed, load, matches, readList, root, toast, writeList, type Known } from './shared.ts'

/** The frame around every page: theme, menu, search, hunt list and copy buttons. */
const theme = $<HTMLButtonElement>('theme')
theme.hidden = false
theme.addEventListener('click', () => {
  const dark = getComputedStyle(document.documentElement).colorScheme === 'dark' ||
    (!document.documentElement.dataset.theme && matchMedia('(prefers-color-scheme: dark)').matches)
  document.documentElement.dataset.theme = dark ? 'light' : 'dark'
  try { localStorage.setItem('huntdeck-theme', dark ? 'light' : 'dark') } catch { /* applies to this page only */ }
})

const menu = $<HTMLButtonElement>('menu')
const setMenu = (open: boolean): void => {
  document.body.classList.toggle('menu-open', open)
  menu.setAttribute('aria-expanded', String(open))
}
menu.addEventListener('click', () => setMenu(!document.body.classList.contains('menu-open')))
$('main').addEventListener('click', () => setMenu(false))

function count(): void {
  const n = readList().filter(item => item.state === 'todo').length
  for (const badge of document.querySelectorAll<HTMLElement>('[data-count]')) { badge.textContent = String(n); badge.hidden = !n }
}
document.addEventListener('huntdeck:list', count)
addEventListener('storage', () => document.dispatchEvent(new Event('huntdeck:list')))
count()

document.addEventListener('click', event => {
  const target = (event.target as Element).closest<HTMLElement>('[data-add], [data-copy]')
  if (!target) return
  if (target.dataset.copy !== undefined) {
    void navigator.clipboard.writeText(target.dataset.copy).then(() => toast('Copied'), () => toast('The browser blocked copying. Select the text instead.'))
    return
  }
  const added = [JSON.parse(target.dataset.add!) as Saved | Saved[]].flat()
  const list = readList()
  const fresh = added.filter(item => !list.some(other => other.raw === item.raw))
  if (fresh.length) writeList([...list, ...fresh.map(item => ({ ...item, state: 'todo' as const, note: '' }))])
  toast(!fresh.length ? 'Already on your hunt list' : fresh.length === 1 ? 'Added to your hunt list' : `${fresh.length} commands added to your hunt list`)
})

interface Translation { kql: string; returnedRecordedEvent?: boolean }
// The KQL is a large download, so it waits until someone opens one.
document.addEventListener('toggle', event => {
  const details = event.target as HTMLDetailsElement
  const id = details.dataset?.kql
  if (!id || !details.open || details.dataset.done) return
  details.dataset.done = '1'
  const body = document.createElement('div')
  body.innerHTML = '<p class="meta">Loading</p>'
  details.append(body)
  void load<{ rules: Record<string, Translation> }>('kql.json').then(({ rules }) => {
    const entry = rules[id]
    if (!entry) { body.innerHTML = '<p class="meta">This rule has no KQL version. The converter does not support it.</p>'; return }
    const missed = details.closest('.near') ? '<strong>This has the same gap as the rule, so it would miss the command above.</strong> ' : ''
    const tested = entry.returnedRecordedEvent === undefined ? '' : entry.returnedRecordedEvent
      ? 'Tested: it finds the attack that the rule authors recorded.' : 'Tested: it runs. The rule authors recorded no attack to check it against.'
    body.innerHTML = `<p class="meta">${missed}Converted from the Sigma rule by pySigma for Microsoft Defender XDR. ${tested}</p><pre><code>${escape(entry.kql)}</code></pre>${copyButton(entry.kql, 'Copy KQL')}`
  }).catch(error => { delete details.dataset.done; body.innerHTML = `<p class="meta">${escape(failed(error))}</p>` })
}, true)

interface Entry { group: string; title: string; hint: string; href: string }
const palette = $<HTMLDialogElement>('palette')
const field = $<HTMLInputElement>('palette-input')
const results = $('palette-results')
const find = $<HTMLButtonElement>('find')
find.hidden = false
if (/Mac|iPhone|iPad/.test(navigator.userAgent)) find.querySelector('kbd')!.textContent = '\u2318 K'

const openPalette = (): void => {
  if (palette.open) return
  palette.showModal()
  field.select()
  void search()
}
find.addEventListener('click', openPalette)
document.addEventListener('keydown', event => {
  const typing = (event.target as Element).closest?.('input, textarea, select')
  if (((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') || (event.key === '/' && !typing)) { event.preventDefault(); openPalette() }
  if (event.key === 'Escape') setMenu(false)
})
palette.addEventListener('click', event => { if (event.target === palette) palette.close() })

let latest = 0
async function search(): Promise<void> {
  const turn = ++latest
  const query = field.value.trim()
  try {
    const entries = await load<Entry[]>('index.json')
    // The command list is larger, so it loads with the first real query.
    const known = query.length > 1 ? await load<Known[]>('behaviors.json') : []
    if (turn !== latest) return
    const pages = query ? entries.filter(entry => matches(`${entry.title} ${entry.hint}`.toLowerCase(), query)) : entries.filter(entry => entry.group === 'Pages')
    const groups = Map.groupBy(pages, entry => entry.group)
    const commands = known.filter(b => matches(b.text.toLowerCase(), query))
    if (commands.length) groups.set('Attacker commands', commands.slice(0, 5).map(b => ({ group: '', title: short(b.text, 90), hint: LABEL[b.outcome], href: `behaviors/${b.id}/` })))
    const rows = [...groups].map(([group, items]) => `<h2>${escape(group)}</h2>${items.slice(0, group === 'Pages' ? 12 : 5).map(item => `<a href="${root}${escape(item.href)}"><span>${escape(item.title)}</span><small>${escape(short(item.hint, 60))}</small></a>`).join('')}`)
    if (query) rows.push(`<h2>Keep looking</h2><a href="${root}rules/?q=${encodeURIComponent(query)}"><span>Find rules for "${escape(short(query, 40))}"</span></a><a href="${root}behaviors/?q=${encodeURIComponent(query)}"><span>Find attacks with "${escape(short(query, 40))}"</span></a>`)
    results.innerHTML = rows.join('')
    results.querySelector('a')?.classList.add('active')
  } catch (error) { if (turn === latest) results.innerHTML = `<p class="meta">${escape(failed(error))}</p>` }
}
field.addEventListener('input', debounce(() => void search()))
field.addEventListener('keydown', event => {
  const links = [...results.querySelectorAll('a')]
  const at = links.findIndex(link => link.classList.contains('active'))
  if (event.key === 'Enter') { event.preventDefault(); links[at]?.click() }
  if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return
  event.preventDefault()
  const next = links[(at + (event.key === 'ArrowDown' ? 1 : -1) + links.length) % links.length]
  links[at]?.classList.remove('active')
  next?.classList.add('active')
  next?.scrollIntoView({ block: 'nearest' })
})
