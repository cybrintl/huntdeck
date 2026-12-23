import { $ } from './shared.ts'

/** Recounts what a team can see as they tick the logs they collect. */
interface Data { total: number; order: string[]; groups: [visible: number, caught: number, n: number][] }
const data = JSON.parse(document.querySelector<HTMLElement>('[data-logging]')!.dataset.logging!) as Data
const boxes = [...document.querySelectorAll<HTMLInputElement>('[data-log]')]
const KEY = 'huntdeck-logs'
const sum = (test: (visible: number, caught: number) => boolean): number => data.groups.reduce((n, [visible, caught, size]) => n + (test(visible, caught) ? size : 0), 0)

function draw(): void {
  const mask = boxes.reduce((bits, box) => bits | (box.checked ? 1 << data.order.indexOf(box.dataset.log!) : 0), 0)
  const seen = sum(visible => Boolean(visible & mask))
  const caught = sum((_, rules) => Boolean(rules & mask))
  $('seen').textContent = seen.toLocaleString('en-US')
  $('caught').textContent = caught.toLocaleString('en-US')
  $('blind').textContent = (data.total - seen).toLocaleString('en-US')
  for (const box of boxes) {
    const bit = 1 << data.order.indexOf(box.dataset.log!)
    const adds = sum((visible) => Boolean(visible & bit) && !(visible & mask & ~bit))
    box.closest('.card')!.querySelector('[data-adds]')!.textContent = box.checked ? `${adds.toLocaleString('en-US')} commands are visible only here` : `Would show ${adds.toLocaleString('en-US')} more commands`
  }
  try { localStorage.setItem(KEY, String(mask)) } catch { /* applies to this visit only */ }
}
const saved = (() => { try { return localStorage.getItem(KEY) } catch { return null } })()
if (saved !== null) for (const box of boxes) box.checked = Boolean(Number(saved) & (1 << data.order.indexOf(box.dataset.log!)))
for (const box of boxes) box.addEventListener('change', draw)
draw()
