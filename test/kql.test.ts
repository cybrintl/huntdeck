import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { readFile, readdir } from 'node:fs/promises'
import path from 'node:path'
import { test } from 'node:test'
import { evaluate } from '../src/engine/evaluate.ts'
import type { FieldValue } from '../src/engine/types.ts'
import { CORPUS_DIR, loadCorpus } from '../src/pipeline/corpus.ts'
import { eventsFor } from '../src/engine/events.ts'
import { compileKql } from '../src/engine/kql.ts'
import { eventText, requiredWords } from '../src/engine/prefilter.ts'
import { loadReports } from '../src/pipeline/store.ts'
import { isBroader, KQL_FILE, KQL_TESTS_FILE, readOptional, usable, type KqlTests } from '../src/pipeline/kql.ts'
import { related } from '../src/pipeline/related.ts'
import type { Reference } from '../src/pipeline/corpus.ts'

const reference = (title: string, terms: string): Reference =>
  ({ source: 'microsoft', type: 'hunt', title, url: 'https://x.test', techniques: [], terms })
const filler = Array.from({ length: 300 }, (_, i) => reference(`Filler ${i}`, `deviceprocessevents filler${i}`))

test('published KQL is linked on a rare shared string, not on everyday words', () => {
  const references = [...filler, reference('Shadow storage', 'filename =~ "vssadmin.exe" and processcommandline has "shadowstorage"'),
    reference('Registry', 'processcommandline has "reg.exe" and processcommandline has "reg_dword"')]
  const find = (program: string, raw: string) => related({ kind: 'command', platform: 'windows', program, raw }, references).map(item => item.title)
  assert.deepEqual(find('vssadmin.exe', 'vssadmin resize shadowstorage /for=c: /maxsize=401MB'), ['Shadow storage'])
  assert.deepEqual(find('reg.exe', 'reg add HKCU\\Software\\Zed /v Mode /t REG_DWORD /d 1'), [])
})

test('queries that fail or miss their event are not published', () => {
  const tests: KqlTests = { matches: { a: ['a#0'], b: [], d: [] }, events: {}, failed: { c: 'syntax' }, recorded: ['a'], missed: ['b'] }
  const { kql, proven } = usable({ a: 'A', b: 'B', c: 'C', d: 'D' }, tests)
  assert.deepEqual(kql, { a: 'A', d: 'D' })
  assert.ok(proven.has('a') && !proven.has('d'))
  assert.deepEqual(usable({ c: 'C' }, null).kql, { c: 'C' })
})

/**
 * Two implementations of the same rules: the evaluator reads Sysmon events, and
 * Kusto runs the translated query on the Defender form of the same events.
 */
test('Kusto and the evaluator agree on every recorded event', { skip: !existsSync(KQL_TESTS_FILE) && 'run `npm run kql:test` first' }, async () => {
  const tests = (await readOptional<KqlTests>(KQL_TESTS_FILE))!
  const queries = (await readOptional<Record<string, string>>(KQL_FILE))!
  const root = path.join(CORPUS_DIR, 'sigma', 'regression_data')
  const recorded = new Map<string, Record<string, FieldValue[]>>()
  for (const file of await readdir(root, { recursive: true })) {
    if (!file.endsWith('.json')) continue
    const documents = (await readFile(path.join(root, file), 'utf8')).trim().split(/\n(?=\{)/)
    documents.forEach((document, index) => {
      const data = Object.entries(JSON.parse(document).Event?.EventData ?? {}).filter(([, value]) => value !== null && typeof value !== 'object')
      // A recorded event is complete: a deletion has no value, which is not the same as an unreported one.
      if (data.some(([name]) => name === 'TargetObject') && !data.some(([name]) => name === 'Details')) data.push(['Details', ''])
      recorded.set(`${path.basename(file, '.json')}#${index}`, Object.fromEntries(data.map(([name, value]) => [name, [{ text: String(value) }]])))
    })
  }
  let pairs = 0
  const blind: string[] = []
  const loose: string[] = []
  for (const rule of (await loadCorpus()).rules) {
    const returned = tests.matches[rule.id]
    if (!returned) continue
    for (const event of tests.events[queries[rule.id]!.split(/\s/)[0]!]!) {
      pairs++
      const fires = evaluate(rule.ast, { category: rule.category, platform: rule.platform, fields: recorded.get(event)! }).value === true
      if (fires !== returned.includes(event)) (fires ? blind : loose).push(`${rule.title} on ${event}`)
    }
  }
  console.log(`kql: ${pairs - blind.length - loose.length}/${pairs} rule and event pairs agree, ${tests.recorded.length} queries return their recorded event`)
  assert.ok(pairs > 100_000, `only ${pairs} pairs were compared`)
  assert.deepEqual(blind, [], 'the query misses an event that its rule catches')
  // The converter drops the order of words around an inner wildcard, so a few queries are looser.
  assert.ok(loose.length <= 10, loose.join('\n'))
  assert.deepEqual(tests.missed, [])
  assert.ok(Object.keys(tests.failed).length <= 10, JSON.stringify(tests.failed))
})

test('the KQL reader and the Sigma engine agree on every translated rule', { skip: !existsSync(KQL_FILE) }, async () => {
  const { rules } = await loadCorpus()
  const kql = usable((await readOptional<Record<string, string>>(KQL_FILE))!, await readOptional<KqlTests>(KQL_TESTS_FILE)).kql
  const events = [...new Map((await loadReports()).flatMap(report => report.artifacts).flatMap(eventsFor).map(event => [JSON.stringify(event), event])).values()].map(event => ({ event, text: eventText(event) }))
  let both = 0
  for (const rule of rules) {
    if (!kql[rule.id]) continue
    const { ast } = compileKql(kql[rule.id]!)
    // The pre-filter has its own test. It skips events that neither version can match.
    const words = [requiredWords(rule.ast), requiredWords(ast)]
    for (const { event, text } of events) {
      if (event.category !== rule.category || event.platform !== rule.platform) continue
      if (words.every(need => need && !need.some(word => text.includes(word)))) continue
      const sigma = evaluate(rule.ast, event).value === true
      const own = evaluate(ast, event).value === true
      if (sigma && own) both++
      else if (sigma !== own) assert.ok(own && isBroader(rule.ast), `${rule.title}: ${JSON.stringify(event.fields)}`)
    }
  }
  assert.ok(both > 1000)
})
