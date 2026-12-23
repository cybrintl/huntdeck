import assert from 'node:assert/strict'
import { access, readFile } from 'node:fs/promises'
import { test } from 'node:test'
import { compose, machinesWith } from '../src/editorial/compose.ts'
import { chooseEdition, type PastBrief } from '../src/editorial/editor.ts'
import { lintProse } from '../src/editorial/style.ts'
import { Engine } from '../src/engine/verdict.ts'
import { loadCorpus } from '../src/pipeline/corpus.ts'
import { loadKnowledge, loadParts } from '../src/pipeline/knowledge.ts'
import { buildBehaviours } from '../src/pipeline/ledger.ts'
import { loadReports } from '../src/pipeline/store.ts'
import type { Baseline } from '../src/triage/baseline.ts'
import { measure } from '../src/triage/desk.ts'

const skip = await access('.cache/corpus/sigma').then(() => false as const, () => 'run `npm run corpus` first')

test('every comparison article that can come up passes house style', { skip }, async () => {
  const [corpus, reports, notes, knowledge, baseline] = await Promise.all([loadCorpus(), loadReports(), loadParts(), loadKnowledge(), readFile('data/baseline.json', 'utf8').then(text => JSON.parse(text) as Baseline)])
  const behaviours = buildBehaviours(reports, new Engine(corpus.rules), corpus)
  const known = new Set(Object.entries(baseline.programs).filter(([name, usage]) => usage.starts >= 10 && machinesWith(baseline, name) >= 3).map(([name]) => `${name}.exe`))
  const parts = measure(notes, [...behaviours.values()].map(b => ({ kind: b.artifact.kind, text: b.artifact.raw, reports: b.reports.map(report => report.id) })), baseline)
  const past: PastBrief[] = []
  for (let week = 0; week < 30; week++) {
    const today = new Date(Date.UTC(2027, 0, 5 + week * 7)).toISOString().slice(0, 10)
    const edition = chooseEdition({ today, reports: [], behaviours, transitions: [], past, rules: 1, known })
    if (edition?.type !== 'normal') break
    for (const date of [today, today.replace(/\d$/, '1'), today.replace(/\d$/, '2')]) {
      const brief = compose(edition, { date, site: { url: 'https://example.org', repository: 'https://example.org/r' }, rules: corpus.rules.length, sigmaCommit: 'a'.repeat(40), knowledge, baseline, parts })
      assert.deepEqual(lintProse(`${brief.title}.\n\n${brief.description}\n\n${brief.body}`), [], `${edition.program} ${date}`)
      assert.doesNotMatch(brief.body, /undefined|NaN|\[object/)
    }
    past.push({ date: today, type: 'normal', reports: [], programs: [edition.program] })
  }
  assert.ok(past.length >= 8, `${past.length} programs`)
  assert.equal(new Set(past.flatMap(brief => brief.programs)).size, past.length)
})
