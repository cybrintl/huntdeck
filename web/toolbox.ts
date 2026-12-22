import { copyButton } from '../src/site/result.ts'
import { escape, icon } from '../src/site/text.ts'
import { decode, defang, indicators, refang, timestamps } from '../src/toolbox.ts'
import { $, debounce, root } from './shared.ts'

const input = $<HTMLTextAreaElement>('input')
const output = $('output')
const empty = output.innerHTML

const panel = (title: string, body: string, tools = ''): string => `<article class="card"><h2>${title}</h2>${body}${tools && `<div class="actions">${tools}</div>`}</article>`
const block = (text: string): string => `<pre><code>${escape(text)}</code></pre>`

function run(): void {
  const text = input.value.trim()
  if (!text) { output.innerHTML = empty; return }
  const parts: string[] = []
  const layers = decode(text)
  const last = layers.at(-1)
  if (last) {
    parts.push(panel('Decoded', layers.map((layer, i) => `<p class="meta">${layers.length > 1 ? `Step ${i + 1}. ` : ''}${escape(layer.how)}</p>${block(layer.text)}`).join(''),
      `${copyButton(last.text)}<a class="ghost" href="${root}check/#${encodeURIComponent(last.text.slice(0, 4000))}">Check it against rules${icon('arrow')}</a>`))
  }
  const found = [...indicators(text), ...layers.flatMap(layer => indicators(layer.text))].filter((item, i, all) => all.findIndex(other => other.type === item.type && other.value === item.value) === i)
  if (found.length) {
    const plain = found.map(item => item.value).join('\n')
    parts.push(panel(`${found.length} ${found.length === 1 ? 'indicator' : 'indicators'}`,
      [...Map.groupBy(found, item => item.type)].map(([type, items]) => `<h3>${escape(type)}</h3><ul class="plain">${items.map(item => `<li><code>${escape(defang(item.value))}</code></li>`).join('')}</ul>`).join(''),
      `${copyButton(defang(plain), 'Copy safe to share')}${copyButton(plain, 'Copy for searching')}`))
  }
  const moments = timestamps(text)
  if (moments.length) parts.push(panel('Timestamp', `<dl class="facts">${moments.map(({ how, iso }) => `<dt>${how}</dt><dd>${iso.replace('T', ' ').replace(/\.000Z|Z$/, '')} UTC</dd>`).join('')}</dl>`))
  const safe = defang(text)
  const live = refang(text)
  if (safe !== text && live === text) parts.push(panel('Safe to share', `<p class="meta">Addresses are broken up so nobody clicks them by accident.</p>${block(safe)}`, copyButton(safe)))
  else if (live !== text) parts.push(panel('Restored for searching', `<p class="meta">These addresses work. Do not click them.</p>${block(live)}`, copyButton(live)))
  output.innerHTML = parts.join('') || `<div class="empty"><p>Nothing to decode or extract here.</p><p>To test a command, <a href="${root}check/#${encodeURIComponent(text.slice(0, 4000))}">check it against the rules</a>.</p></div>`
}

input.addEventListener('input', debounce(run))
for (const chip of document.querySelectorAll<HTMLElement>('[data-example]')) chip.addEventListener('click', () => { input.value = chip.dataset.example!; run() })
