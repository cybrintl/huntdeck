import assert from 'node:assert/strict'
import { test } from 'node:test'
import { parse } from 'yaml'
import { readFile } from 'node:fs/promises'
import type { Artifact, RuleHit, Verdict } from '../src/engine/types.ts'
import { loadAttack, loadHunts, loadKnowledge } from '../src/pipeline/knowledge.ts'
import { slug } from '../src/site/views.ts'
import { resultCard, summary, wants } from '../src/site/result.ts'

const hostile = '<img src=x onerror=alert(1)>"\''
const rule: RuleHit = { id: 'a', title: hostile, author: hostile, level: 'high', set: 'core', date: '2025-01-01', path: 'rules/a.yml', techniques: [] }
const verdict = (part: Partial<Verdict>): Verdict => ({ outcome: 'silent', hits: [], depends: [], near: [], underParent: [], ...part }) as Verdict

test('a result card escapes everything it is given', () => {
  const artifact: Artifact = { kind: 'command', platform: 'windows', raw: `cmd /c echo ${hostile}` }
  const near = [{ ...rule, closeness: 2, expected: [{ field: hostile, op: 'contains' as const, values: [hostile], every: false }] }]
  for (const part of [{ outcome: 'fires' as const, hits: [rule, rule] }, { near }, { outcome: 'depends' as const, depends: [{ ...rule, needs: [hostile] }] }]) {
    const html = resultCard(artifact, verdict(part), { commit: 'abc', note: { normal: hostile, odd: hostile, ref: '' } })
    assert.doesNotMatch(html, /<img/)
    assert.match(html, /&lt;img/)
  }
})

test('the summary counts alerting rules only', () => {
  assert.equal(summary(verdict({ outcome: 'fires', hits: [rule, { ...rule, level: 'low' }] })), 'One public detection rule would alert on this.')
})

test('Windows and Unix programs of the same name have separate pages', () => {
  assert.notEqual(slug('curl.exe'), slug('curl'))
  assert.equal(slug('certutil.exe'), 'certutil')
})

test('expectations read as a sentence', () => {
  assert.equal(wants({ field: 'CommandLine', op: 'contains', values: ['a', 'b'], every: true }), 'the command line to contain <code>a</code> and <code>b</code>')
  assert.equal(wants({ field: 'Image', op: 'endswith', values: ['a', 'b', 'c', 'd'], every: false }), 'the program path to end with <code>a</code>, <code>b</code>, <code>c</code> or 1 other string')
})

test('hunts name real tactics and valid patterns', async () => {
  const [hunts, attack] = await Promise.all([loadHunts(), loadAttack()])
  const tactics = new Set(attack.tactics.map(([, name]) => name))
  for (const [id, hunt] of Object.entries(hunts)) {
    assert.ok(tactics.has(hunt.tactic), `${id}: ${hunt.tactic}`)
    assert.ok(hunt.steps.length >= 3 && hunt.question.endsWith('?'), id)
    assert.doesNotThrow(() => new RegExp(hunt.match, 'i'), id)
  }
})

test('notes sent to the browser are the notes in the repository', async () => {
  assert.deepEqual((await loadKnowledge()).all.programs, parse(await readFile('knowledge/programs.yml', 'utf8')))
})
