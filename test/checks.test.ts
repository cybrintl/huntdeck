import assert from 'node:assert/strict'
import { test } from 'node:test'
import { checkLog, parseCsv, readLog } from '../src/checks/logs.ts'
import { checkRules, nextRules, readRules, type Attack } from '../src/checks/rules.ts'
import { SAMPLE_LOG } from '../src/checks/sample.ts'
import { eventsFor } from '../src/engine/events.ts'
import { evaluate } from '../src/engine/evaluate.ts'
import { eventText, requiredWords } from '../src/engine/prefilter.ts'
import { Engine } from '../src/engine/verdict.ts'
import { loadCorpus } from '../src/pipeline/corpus.ts'
import { loadReports } from '../src/pipeline/store.ts'

const corpus = await loadCorpus()
const engine = new Engine(corpus.rules)
const none = new Map<string, string>()

test('the pre-filter never drops a rule that is true for a reported command', async () => {
  let checked = 0
  const words = new Map(corpus.rules.map(rule => [rule, requiredWords(rule.ast)]))
  const reports = await loadReports()
  for (const event of reports.flatMap(report => report.artifacts).flatMap(eventsFor)) {
    const text = eventText(event)
    for (const rule of engine.candidates(event)) {
      const need = words.get(rule)
      if (!need || need.some(word => text.includes(word))) continue
      assert.notEqual(evaluate(rule.ast, event).value, true, `${rule.title}: ${text}`)
      checked++
    }
  }
  assert.ok(checked > 100_000)
})

test('CSV keeps quotes, separators and line breaks inside a cell', () => {
  assert.deepEqual(parseCsv('a;b\r\n"x;""y""\nz";2\r\n'), [{ a: 'x;"y"\nz', b: '2' }])
})

test('exports from common products are understood', () => {
  const command = 'vssadmin.exe delete shadows /all /quiet'
  const exports: Record<string, string> = {
    defender: `Timestamp,DeviceName,AccountName,FolderPath,ProcessCommandLine\n2026-01-01,PC1,ann,C:\\Windows\\System32\\vssadmin.exe,${command}`,
    elastic: JSON.stringify({ hits: { hits: [{ _source: { process: { command_line: command, executable: 'C:\\Windows\\System32\\vssadmin.exe' }, host: { name: 'PC1' }, user: { name: 'ann' } } }] } }),
    lines: `${JSON.stringify({ Event: { System: { Computer: 'PC1' }, EventData: { CommandLine: command, Image: 'C:\\Windows\\System32\\vssadmin.exe', User: 'ann' } } })}\n`,
    winevent: `"TimeCreated","MachineName","Message"\n"1/1/2026","PC1","Process Create:\r\nImage: C:\\Windows\\System32\\vssadmin.exe\r\nCommandLine: ${command}\r\nUser: ann"`,
    security: `"TimeCreated","MachineName","Message"\n"1/1/2026","PC1","A new process has been created.\r\n\r\nProcess Information:\r\n\tNew Process Name:\tC:\\Windows\\System32\\vssadmin.exe\r\n\tProcess Command Line:\t${command}\r\n"`,
    plain: `${command}\nping.exe 10.0.0.5\n`,
  }
  for (const [name, text] of Object.entries(exports)) {
    const { entries } = readLog(text)
    assert.equal(entries[0]?.artifact.raw, command, name)
    if (name !== 'plain') assert.equal(entries[0]?.host, 'PC1', name)
    assert.ok(checkLog(entries, engine, none).alert.length, name)
  }
})

test('a file without commands gives nothing rather than a clean result', () => {
  assert.equal(readLog('name,age\nann,4\nbob,5').entries.length, 0)
  assert.equal(readLog('').entries.length, 0)
})

test('the sample log shows the attack first and leaves ordinary programs out of it', () => {
  const report = checkLog(readLog(SAMPLE_LOG).entries, engine, none)
  const alerts = report.alert.map(finding => finding.artifact.raw).join('\n')
  assert.match(alerts, /vssadmin/)
  assert.doesNotMatch(alerts, /OUTLOOK|chrome|gpupdate/)
})

test('repeated commands are grouped with the computers that ran them', () => {
  const log = readLog('ComputerName,CommandLine\nA,whoami /all\nB,whoami /all\nB,whoami /all')
  const report = checkLog(log.entries, engine, none)
  const all = [...report.alert, ...report.low, ...report.rare]
  assert.equal(all.length, 1)
  assert.equal(all[0]!.count, 3)
  assert.deepEqual(all[0]!.hosts, ['A', 'B'])
})

const RULE = `title: Shadow copies
id: 11111111-1111-4111-8111-111111111111
status: test
logsource: { category: process_creation, product: windows }
detection:
  selection: { CommandLine|contains|all: [delete, shadows] }
  condition: selection
level: high
`
const attack = (id: string, raw: string, rules: string[] = []): Attack =>
  ({ id, artifact: { kind: 'command', platform: 'windows', raw, program: raw.split(' ')[0]! }, outcome: rules.length ? 'fires' : 'silent', rules })

test('own rules are read, tested and explained', () => {
  const library = new Map(corpus.rules.map(rule => [rule.id, rule]))
  const own = readRules(`${RULE}---\ntitle: Cloud\nlogsource: { product: aws, service: cloudtrail }\ndetection: { a: { b: c }, condition: a }\n---\ntitle: Broken\nlogsource: { category: process_creation, product: windows }\ndetection: { a: { b: c }, condition: missing }\n`, library)
  assert.equal(own.length, 3)
  assert.ok(own[0]!.rule)
  assert.match(own[1]!.problem!, /aws cloudtrail/)
  assert.ok(own[2]!.problem)
  const report = checkRules([own[0]!.rule!], [attack('a', 'vssadmin.exe delete shadows /all'), attack('b', 'ping.exe 1.1.1.1')], library)
  assert.deepEqual(report.caught, ['a'])
  assert.deepEqual(report.unique, ['a'])
  assert.match(readRules('title: [unclosed\ndetection:\n  - {', library)[0]!.problem!, /YAML/)
  assert.equal(readRules(corpus.rules[0]!.id, library)[0]!.title, corpus.rules[0]!.title)
})

test('the next rule is always the one that adds most', () => {
  const attacks = [attack('1', 'x', ['p', 'q']), attack('2', 'x', ['p']), attack('3', 'x', ['q']), attack('4', 'x', ['p'])]
  assert.deepEqual(nextRules(attacks, new Set(), new Set(['p', 'q'])), [{ id: 'p', adds: 3 }, { id: 'q', adds: 1 }])
  assert.deepEqual(nextRules(attacks, new Set(['3']), new Set(['p', 'q'])), [{ id: 'p', adds: 3 }])
})
