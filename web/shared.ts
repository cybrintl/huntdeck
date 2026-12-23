import { Extractor } from '../src/engine/extract.ts'
import { findCommands } from '../src/engine/pasted.ts'
import type { Artifact, Outcome, Rule, Verdict } from '../src/engine/types.ts'
import { Engine } from '../src/engine/verdict.ts'
import type { Published } from '../src/engine/published.ts'
import type { ProgramNote, TelemetryNote } from '../src/pipeline/knowledge.ts'
import { sigmaOnly, type Saved } from '../src/site/result.ts'
import { queryFile } from '../src/site/queries.ts'
import type { Query } from '../src/pipeline/kql.ts'

/** Loading and storage shared by the page scripts. Input never leaves the page. */
export const root = document.body.dataset.root!
const version = new URL(import.meta.url).search
export const $ = <T extends HTMLElement>(id: string): T => document.getElementById(id) as T

const cache = new Map<string, Promise<unknown>>()
export function load<T>(file: string): Promise<T> {
  let request = cache.get(file)
  if (!request) {
    request = fetch(`${root}api/${file}${version}`).then(response => {
      if (!response.ok) throw new Error(`${file} returned HTTP ${response.status}`)
      return response.json()
    }).catch(error => { cache.delete(file); throw error })
    cache.set(file, request)
  }
  return request as Promise<T>
}

export interface RuleBundle { commit: string; programs: string[]; rules: Rule[] }
export interface Notes { sigmaOnly: string[]; programs: Record<string, ProgramNote>; telemetry: Record<string, TelemetryNote> }
export interface Known {
  id: string; kind: Artifact['kind']; platform: Artifact['platform']; program?: string; text: string; outcome: Outcome
  firstReported: string; source: string; reports: string[]; techniques: string[]; rules: { id: string; title: string }[]
}

/** The notes, which also say which rules have no KQL. Load them before drawing a rule. */
export const loadNotes = (): Promise<Notes> => load<Notes>('notes.json').then(notes => { for (const id of notes.sigmaOnly) sigmaOnly.add(id); return notes })

/** Saves the KQL of these rules as one file. */
export async function saveKql(name: string, title: string, ids: Iterable<string>, notes: string[] = []): Promise<void> {
  try {
    const { rules, commit } = await load<{ commit: string; rules: Record<string, Query> }>('kql.json')
    const queries = [...new Set(ids)].flatMap(id => (rules[id] ? [rules[id]] : []))
    if (!queries.length) { toast('None of these rules has a KQL version'); return }
    save(name, queryFile(title, queries, commit, notes))
    toast(`Saved ${queries.length} KQL ${queries.length === 1 ? 'query' : 'queries'}`)
  } catch (error) { toast(failed(error)) }
}

/** Names the commands that a set of queries will not find. */
export function uncovered(items: readonly Tested[]): string[] {
  const missed = items.filter(({ verdict }) => !verdict.hits.length && verdict.outcome !== 'routine')
  return missed.length ? ['No public Sigma rule matches these, so no query here finds them:', ...missed.map(item => `  ${item.artifact.raw.replace(/\s+/g, ' ').slice(0, 200)}`)] : []
}

export interface Workbench { microsoft: Published[]; engine: Engine; extractor: Extractor; commit: string; notes: Notes }
let bench: Promise<Workbench> | undefined
export const workbench = (): Promise<Workbench> => (bench ??= Promise.all([load<RuleBundle>('rules.json'), loadNotes(), load<{ queries: Published[] }>('microsoft.json')])
  .then(([bundle, notes, { queries }]) => ({ microsoft: queries, engine: new Engine(bundle.rules), extractor: new Extractor(bundle.programs), commit: bundle.commit, notes }))
  .catch(error => { bench = undefined; throw error }))

export interface Tested { artifact: Artifact; verdict: Verdict }

export const test = ({ engine, extractor }: Workbench, text: string): Tested[] =>
  findCommands(extractor, text).map(artifact => ({ artifact, verdict: engine.judge(artifact) }))

export interface ListItem extends Saved { state: 'todo' | 'clean' | 'found'; note: string }
const LIST = 'huntdeck-list'
export function readList(): ListItem[] {
  try {
    const items: unknown = JSON.parse(localStorage.getItem(LIST) ?? '[]')
    return Array.isArray(items) ? items.filter(item => typeof item?.raw === 'string') : []
  } catch { return [] }
}
export function writeList(items: ListItem[]): void {
  try { localStorage.setItem(LIST, JSON.stringify(items)) } catch { toast('This browser does not allow storage, so the list cannot be kept.') }
  document.dispatchEvent(new Event('huntdeck:list'))
}

let timer: ReturnType<typeof setTimeout> | undefined
export function toast(text: string): void {
  const node = $('toast')
  node.textContent = text
  node.classList.add('show')
  clearTimeout(timer)
  timer = setTimeout(() => node.classList.remove('show'), 2600)
}

export function save(name: string, text: string, type = 'text/plain'): void {
  const link = document.createElement('a')
  link.href = URL.createObjectURL(new Blob([text], { type }))
  link.download = name
  link.click()
  setTimeout(() => URL.revokeObjectURL(link.href), 1000)
}

/** Quotes a cell, and stops a spreadsheet from running it as a formula. */
export const csv = (rows: string[][]): string =>
  rows.map(row => row.map(cell => `"${(/^[=+\-@\t\r]/.test(cell) ? `'${cell}` : cell).replaceAll('"', '""')}"`).join(',')).join('\r\n')

/** A code fence longer than any run of backticks inside. */
export function fence(text: string): string {
  const ticks = '`'.repeat(Math.max(3, ...[...text.matchAll(/`+/g)].map(([run]) => run.length + 1)))
  return `${ticks}\n${text}\n${ticks}`
}

export function debounce(run: () => void, wait = 120): () => void {
  let pending: ReturnType<typeof setTimeout> | undefined
  return () => { clearTimeout(pending); pending = setTimeout(run, wait) }
}

/** Reads the address into a form, and writes it back on every change. */
export function syncForm(form: HTMLFormElement, apply: (values: Record<string, string>) => void): () => void {
  for (const [key, value] of new URLSearchParams(location.search)) {
    const control = form.elements.namedItem(key)
    if (control instanceof HTMLInputElement && control.type === 'checkbox') control.checked = value === control.value
    else if (control instanceof HTMLInputElement || control instanceof HTMLSelectElement) control.value = value
  }
  const update = (): void => {
    const values = Object.fromEntries([...new FormData(form)].map(([key, value]) => [key, String(value).trim()]))
    const query = new URLSearchParams(Object.entries(values).filter(([, value]) => value))
    history.replaceState(null, '', query.size ? `?${query}` : location.pathname)
    apply(values)
  }
  form.hidden = false
  form.addEventListener('input', debounce(update))
  form.addEventListener('submit', event => event.preventDefault())
  update()
  return update
}

export const matches = (text: string, query: string): boolean =>
  query.toLowerCase().split(/\s+/).every(word => text.includes(word))

export const failed = (error: unknown): string => `Could not load the data (${(error as Error).message}). Check the connection and try again.`
