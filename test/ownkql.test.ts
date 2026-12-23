import assert from 'node:assert/strict'
import { test } from 'node:test'
import { checkRules, readRules, type Attack } from '../src/checks/rules.ts'
import { evaluate } from '../src/engine/evaluate.ts'
import { eventsFor } from '../src/engine/events.ts'
import { compileKql, splitQueries } from '../src/engine/kql.ts'
import { publishedFor, selective, type Published } from '../src/engine/published.ts'
import { queryFile } from '../src/site/queries.ts'
import type { Artifact, Tri } from '../src/engine/types.ts'

const command = (raw: string, platform: Artifact['platform'] = 'windows'): Artifact => ({ kind: 'command', platform, raw, program: raw.split(' ')[0]! })
const ask = (query: string, artifact: Artifact): Tri => {
  const { ast, category } = compileKql(query)
  const results = eventsFor(artifact).filter(event => event.category === category).map(event => evaluate(ast, event).value)
  return results.includes(true) ? true : results.includes(null) ? null : false
}
const where = (filter: string): string => `DeviceProcessEvents\n| where ${filter}`
const DELETE = command('vssadmin.exe delete shadows /all /quiet')

test('text operators follow Kusto', () => {
  const cases: [string, boolean][] = [
    ['ProcessCommandLine contains "DELETE SHADOWS"', true], ['ProcessCommandLine contains_cs "DELETE"', false],
    ['ProcessCommandLine has "shadows"', true], ['ProcessCommandLine has "shadow"', false], ['ProcessCommandLine hasprefix "shad"', true],
    ['ProcessCommandLine has_any ("resize", "delete")', true], ['ProcessCommandLine has_all ("resize", "delete")', false],
    ['ProcessCommandLine has_all (dynamic(["shadows", "delete"]))', true], ['ProcessCommandLine !contains "resize"', true],
    ['ProcessCommandLine matches regex @"(?i)DELETE\\s+shadows"', true], ['ProcessCommandLine matches regex "DELETE"', false],
    ['FileName =~ "VSSADMIN.EXE"', true], ['FileName == "VSSADMIN.EXE"', false], ['FileName in~ ("wmic.exe", "vssadmin.exe")', true],
    ['FileName startswith "vss" and not(FileName endswith ".dll")', true], ['tolower(ProcessCommandLine) contains "delete"', true],
    ['Timestamp > ago(7d) and FileName =~ "vssadmin.exe"', true], ['ActionType == "ProcessCreated" and FileName =~ "vssadmin.exe"', true],
    ['FileName =~ "wmic.exe" or (FileName =~ "vssadmin.exe" and ProcessCommandLine has "delete")', true],
    ['isnotempty(ProcessCommandLine) and ProcessCommandLine contains "*"', false], ['* contains "shadows"', true],
  ]
  for (const [filter, expected] of cases) assert.equal(ask(where(filter), DELETE), expected, filter)
})

test('let, comments, several filters and later columns are read', () => {
  assert.equal(ask('// Title\nlet tools = dynamic(["vssadmin.exe", "wbadmin.exe"]);\nlet base = DeviceProcessEvents | where FileName in~ (tools);\nbase // all\n| extend Line = tolower(ProcessCommandLine)\n| where Line contains "https://" or Line has "shadows"\n| project Timestamp, DeviceName, Line\n| take 10', DELETE), true)
  assert.equal(compileKql(where('FileName =~ "a.exe" | summarize count() by DeviceName')).counts, true)
  assert.equal(ask('SecurityEvent | where EventID == 4688 | where CommandLine has "shadows"', DELETE), true)
  assert.equal(ask('SecurityEvent | where EventID == 4624', DELETE), false)
})

test('registry columns are matched against one path', () => {
  const add = command('reg add "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender" /v DisableAntiSpyware /t REG_DWORD /d 0x1 /f')
  const query = (filter: string): string => `DeviceRegistryEvents | where ${filter}`
  assert.equal(ask(query('RegistryKey == @"HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows Defender" and RegistryValueName =~ "DisableAntiSpyware" and RegistryValueData == "1"'), add), true)
  assert.equal(ask(query('RegistryKey endswith @"\\Windows Defender" and RegistryValueData == "0"'), add), false)
  assert.equal(ask(query('InitiatingProcessFileName =~ "reg.exe" and RegistryValueName has "DisableAntiSpyware"'), add), true)
})

test('a query that cannot be tested says why', () => {
  const cases: [string, RegExp][] = [
    ['DeviceProcessEvents | where FileName =~ "a" | join (DeviceNetworkEvents) on DeviceId', /join/],
    ['union DeviceProcessEvents, DeviceFileEvents | where FileName =~ "a"', /several tables/], ['DeviceLogonEvents | where LogonType == "x"', /DeviceLogonEvents/],
    ['DeviceProcessEvents | summarize n = count() by FileName | where n < 5', /count/], ['DeviceProcessEvents | take 5', /no filter/],
    [where('strlen(ProcessCommandLine) > 500'), /strlen/], [where('FileName =~ "a'), /not closed/], [where('FileName =~ Unknown'), /Unknown/],
    [where('(FileName =~ "a"'), /missing/], [where(''), /cannot read/], ['let a = 1;', /only definitions/],
  ]
  for (const [query, reason] of cases) assert.throws(() => compileKql(query), reason, query)
})

test('pasted queries, Markdown and Sentinel files are told apart', () => {
  const two = '// First\nDeviceProcessEvents\n| where FileName =~ "a.exe"\n\n// Second\nlet x = "b.exe";\n\nDeviceProcessEvents\n| where FileName =~ x\n\n| take 5'
  assert.deepEqual(splitQueries(two).map(item => item.title), ['First', 'Second'])
  assert.equal(splitQueries(`Text\n\`\`\`kql\n${where('FileName =~ "a.exe"')}\n\`\`\`\nMore text`).length, 1)
  const [rule] = readRules('id: 1\nname: Shadows\nseverity: High\nquery: |\n  SecurityEvent\n  | where CommandLine has "shadows"\n', new Map())
  assert.equal(rule?.title, 'Shadows')
  assert.equal(rule?.rule?.level, 'high')
})

test('own KQL is tested on every system it covers', () => {
  const [item] = readRules(where('ProcessCommandLine has "shadow" and DeviceName startswith "srv"'), new Map())
  assert.match(item!.note!, /DeviceName/)
  const own = readRules(`${where('ProcessCommandLine has_any ("shadows", "/etc/shadow")')}`, new Map()).map(found => found.rule!)
  const attacks: Attack[] = [DELETE, command('cat /etc/shadow', 'linux')].map((artifact, i) => ({ id: String(i), artifact, outcome: 'silent', rules: [] }))
  assert.deepEqual(checkRules(own, attacks, new Map()).caught, ['0', '1'])
})

test('a saved query names its author, source and limits', () => {
  const query = { title: 'T', author: 'A. Author', path: 'rules/t.yml', kql: 'DeviceProcessEvents', returnedRecordedEvent: true, broader: true as const }
  const text = queryFile('Set', [query, query], 'abc')
  for (const part of ['2 queries.', 'A. Author', 'sigma/blob/abc/rules/t.yml', 'Detection Rule License', 'can return more']) assert.ok(text.includes(part), part)
})

test('published queries are kept apart from alerts and must be specific', () => {
  const compile = (title: string, filter: string): Published => { const { ast, category, platforms } = compileKql(where(filter)); return { title, url: 'https://x.test', type: 'hunt', ast, category, platforms } }
  const queries = [compile('name only', 'FileName =~ "vssadmin.exe"'), compile('shadows', 'ProcessCommandLine has "shadows"'), compile('broad', 'ProcessCommandLine contains "e"')]
  assert.deepEqual(publishedFor(DELETE, queries).map(query => query.title), ['broad', 'shadows'])
  const library = [DELETE, ...Array.from({ length: 60 }, (_, i) => command(`tool.exe /e ${i}`))]
  assert.deepEqual(selective(queries, library).map(query => query.title), ['name only', 'shadows'])
  assert.equal(readRules('id: 1\nname: Hunt\nquery: |\n  DeviceProcessEvents\n  | where ProcessCommandLine has "x"\n', new Map())[0]!.rule!.set, 'hunting')
})
