import { Extractor } from '../src/engine/extract.ts'
import type { Rule, Verdict } from '../src/engine/types.ts'
import { Engine } from '../src/engine/verdict.ts'

/** Runs the pipeline's engine in the browser. Input never leaves the page. */
interface Bundle { rules: Rule[]; programs: string[]; commit: string }

const $ = <T extends HTMLElement>(id: string): T => document.getElementById(id) as T
const input = $<HTMLTextAreaElement>('input')
const output = $('output')
const status = $('status')
const button = $<HTMLButtonElement>('run')

let ready: Promise<{ engine: Engine; extractor: Extractor; commit: string }> | undefined

const load = () => (ready ??= fetch(document.body.dataset.rules!).then(async response => {
  if (!response.ok) throw new Error(`rule bundle: HTTP ${response.status}`)
  const bundle = await response.json() as Bundle
  return { engine: new Engine(bundle.rules), extractor: new Extractor(bundle.programs), commit: bundle.commit }
}).catch(error => { ready = undefined; throw error }))

let translations: Promise<Record<string, { kql: string }>> | undefined
const loadKql = () => (translations ??= fetch(document.body.dataset.kql!).then(async response => {
  if (!response.ok) throw new Error(`HTTP ${response.status}`)
  return (await response.json() as { rules: Record<string, { kql: string }> }).rules
}).catch(error => { translations = undefined; throw error }))

/** The translations are a second download, so they load when first opened. */
function kql(rule: { id: string }): HTMLElement {
  const details = element('details')
  const code = element('code', '', 'Loading')
  const pre = element('pre')
  pre.append(code)
  details.append(element('summary', '', 'KQL'), pre)
  details.addEventListener('toggle', () => void loadKql()
    .then(rules => { code.textContent = rules[rule.id]?.kql ?? 'This rule has no KQL translation.' })
    .catch(error => { code.textContent = `Could not load: ${(error as Error).message}` }), { once: true })
  return details
}

function element(tag: string, className = '', text = ''): HTMLElement {
  const node = document.createElement(tag)
  if (className) node.className = className
  if (text) node.textContent = text
  return node
}

function ruleLink(rule: { title: string; path: string }, commit: string): HTMLElement {
  const link = element('a', '', rule.title) as HTMLAnchorElement
  link.href = `https://github.com/SigmaHQ/sigma/blob/${commit}/${rule.path}`
  link.rel = 'noopener'
  return link
}

function render(raw: string, verdict: Verdict, commit: string): HTMLElement {
  const item = element('article', 'result')
  const head = element('div', 'result-head')
  head.append(element('span', `verdict v-${verdict.outcome}`, verdict.outcome), element('code', '', raw))
  item.append(head)
  const lines = element('ul', 'plain')
  const add = (prefix: string, rule: Parameters<typeof ruleLink>[0] & { id: string }, suffix = '', query = false) => {
    const line = element('li')
    line.append(`${prefix} `, ruleLink(rule, commit), suffix)
    if (query) line.append(kql(rule))
    lines.append(line)
  }
  for (const rule of verdict.hits.slice(0, 6)) add('Fires:', rule, ` (${rule.level}, ${rule.author})`, true)
  for (const rule of verdict.depends.slice(0, 3)) add('Undecided:', rule, ` needs ${rule.needs?.join(', ')}`)
  if (!verdict.hits.length) {
    for (const rule of verdict.near.slice(0, 3)) {
      const test = rule.expected[0]!
      add('Nearest:', rule, ` wants ${test.field} ${test.op} ${test.values.slice(0, 4).join(test.every ? ' and ' : ' or ')}`)
    }
    for (const rule of verdict.underParent.slice(0, 2)) add('Only under a specific parent:', rule)
  }
  if (lines.childElementCount) item.append(lines)
  return item
}

async function run(): Promise<void> {
  button.disabled = true
  status.textContent = 'Loading rules'
  try {
    const { engine, extractor, commit } = await load()
    const blocks = input.value.split(/\r?\n/).map(text => ({ text, form: 'inline' as const, heading: '' }))
    const artifacts = extractor.extract(blocks)
    output.replaceChildren(...artifacts.map(artifact => render(artifact.raw, engine.judge(artifact), commit)))
    status.textContent = artifacts.length
      ? `${artifacts.length} tested against ${engine.rules.length.toLocaleString('en-US')} rules, SigmaHQ commit ${commit.slice(0, 7)}`
      : 'Nothing to test. Enter one command, registry path or pipe name per line.'
  } catch (error) {
    status.textContent = `Could not run: ${(error as Error).message}`
  } finally { button.disabled = false }
}

button.addEventListener('click', () => void run())
input.addEventListener('keydown', event => {
  if (event.key === 'Enter' && (event.ctrlKey || event.metaKey)) { event.preventDefault(); void run() }
})
input.addEventListener('focus', () => void load().catch(() => undefined), { once: true })
