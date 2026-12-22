import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { readFile, readdir } from 'node:fs/promises'
import path from 'node:path'
import { test } from 'node:test'
import { evaluate } from '../src/engine/evaluate.ts'
import type { FieldValue } from '../src/engine/types.ts'
import { CORPUS_DIR, loadCorpus } from '../src/pipeline/corpus.ts'

const root = path.join(CORPUS_DIR, 'sigma', 'regression_data')

/**
 * SigmaHQ publishes recorded events next to the rule each one must trigger.
 * They are the only independent ground truth for the evaluator.
 */
test('the evaluator fires on SigmaHQ regression events', { skip: !existsSync(root) && 'run `npm run corpus` first' }, async () => {
  const rules = new Map((await loadCorpus()).rules.map(rule => [rule.id, rule]))
  const failures: string[] = []
  let checked = 0
  for (const file of await readdir(root, { recursive: true })) {
    if (!file.endsWith('.json')) continue
    const rule = rules.get(path.basename(file, '.json'))
    if (!rule) continue
    // Files hold one or more pretty-printed objects back to back.
    const events = (await readFile(path.join(root, file), 'utf8')).trim()
      .split(/\n(?=\{)/).map(document => JSON.parse(document).Event)
    checked++
    const fired = events.some(event => {
      const data = event?.EventData ?? {}
      const fields: Record<string, FieldValue[]> = {}
      for (const [name, value] of Object.entries(data)) {
        if (value !== null && typeof value !== 'object') fields[name] = [{ text: String(value) }]
      }
      return evaluate(rule.ast, { category: rule.category, platform: rule.platform, fields }).value === true
    })
    if (!fired) failures.push(`${rule.path} (${file})`)
  }
  console.log(`conformance: ${checked - failures.length}/${checked} recorded events fire their rule`)
  assert.ok(checked > 200, `only ${checked} events were usable`)
  assert.deepEqual(failures, [])
})
