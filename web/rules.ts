import { ruleRow, sigmaOnly } from '../src/site/result.ts'
import { escape } from '../src/site/text.ts'
import { isAlerting, literalText } from '../src/engine/verdict.ts'
import { $, failed, load, loadNotes, matches, root, saveKql, syncForm, type Known, type RuleBundle } from './shared.ts'

const PAGE = 30
const RANK = { critical: 4, high: 3, medium: 2, low: 1, informational: 0 }
const shown = $('shown')
const results = $('results')

void Promise.all([load<RuleBundle>('rules.json'), load<Known[]>('behaviors.json'), loadNotes()]).then(([{ rules, commit }, known]) => {
  const seen = new Map<string, number>()
  for (const b of known) for (const rule of b.rules) seen.set(rule.id, (seen.get(rule.id) ?? 0) + 1)
  // The strings a rule looks for are part of what people search by.
  const text = new Map(rules.map(rule => [rule, `${rule.id} ${rule.title} ${rule.author} ${rule.techniques.join(' ')} ${literalText(rule.ast)}`.toLowerCase()]))
  const ordered = [...rules].sort((a, b) => Number(isAlerting(b)) - Number(isAlerting(a)) || (seen.get(b.id) ?? 0) - (seen.get(a.id) ?? 0) || RANK[b.level] - RANK[a.level] || a.title.localeCompare(b.title))
  syncForm($<HTMLFormElement>('filters'), ({ q = '', level, platform, seen: only, kql, technique }) => {
    const list = ordered.filter(rule => (!level || rule.level === level) && (!platform || rule.platform === platform) && (!only || seen.has(rule.id)) && (!kql || !sigmaOnly.has(rule.id)) &&
      (!technique || rule.techniques.some(id => id.startsWith(technique))) && (!q || matches(text.get(rule)!, q)))
    // A match in the title is what people mean most of the time.
    if (q) list.sort((a, b) => Number(matches(b.title.toLowerCase(), q)) - Number(matches(a.title.toLowerCase(), q)))
    shown.innerHTML = `${list.length.toLocaleString('en-US')} of ${rules.length.toLocaleString('en-US')} rules${technique ? ` for ${escape(technique)}. <a href="./">Show all</a>` : ''}`
    const button = $<HTMLButtonElement>('save')
    button.hidden = !list.some(rule => !sigmaOnly.has(rule.id))
    button.onclick = () => void saveKql('huntdeck-queries.kql', q ? `Public rules for: ${q.replace(/\s+/g, ' ')}` : 'Public detection rules', list.map(rule => rule.id))
    let limit = PAGE
    const draw = (): void => {
      results.innerHTML = list.length
        ? `<ul class="rules boxed">${list.slice(0, limit).map(rule => {
          const n = seen.get(rule.id)
          return ruleRow(rule, commit, n ? `<a href="${root}behaviors/?rule=${rule.id}">Catches ${n} real attacker ${n === 1 ? 'command' : 'commands'}</a>` : '', list.length === 1)
        }).join('')}</ul>${list.length > limit ? '<button type="button" class="ghost wide-button" id="more">Show more</button>' : ''}`
        : '<div class="empty"><p>No rule matches. Try a program name or a different word.</p></div>'
      document.getElementById('more')?.addEventListener('click', () => { limit += PAGE * 3; draw() })
    }
    draw()
  })
}).catch(error => { shown.textContent = failed(error) })
