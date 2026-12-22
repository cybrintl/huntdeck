import assert from 'node:assert/strict'
import { test } from 'node:test'
import { parse } from 'yaml'
import { eventsFor, programOf } from '../src/engine/events.ts'
import { evaluate } from '../src/engine/evaluate.ts'
import { compileRule, SigmaError } from '../src/engine/sigma.ts'
import type { Artifact, FieldValue, Rule } from '../src/engine/types.ts'
import { Engine } from '../src/engine/verdict.ts'

function rule(detection: string, extra: { level?: string; category?: string; path?: string; title?: string } = {}): Rule {
  const compiled = compileRule(parse(`
title: ${extra.title ?? 'Test rule'}
id: ${extra.title ?? 'test'}
author: Someone
date: 2024-01-02
level: ${extra.level ?? 'high'}
status: test
tags: [attack.execution, attack.t1059.001]
logsource: { product: windows, category: ${extra.category ?? 'process_creation'} }
detection:
${detection.replace(/^/gm, '  ')}
`), extra.path ?? 'rules/windows/test.yml')
  assert.ok(compiled)
  return compiled
}

const run = (compiled: Rule, fields: Record<string, FieldValue | string>) => evaluate(compiled.ast, {
  category: compiled.category, platform: 'windows',
  fields: Object.fromEntries(Object.entries(fields).map(([k, v]) => [k, [typeof v === 'string' ? { text: v } : v]])),
}).value

const command = (raw: string, program: string, extra: Partial<Artifact> = {}): Artifact =>
  ({ kind: 'command', platform: 'windows', raw, program, ...extra })

test('compiles metadata and rejects unsupported documents', () => {
  const compiled = rule('sel: { Image: a }\ncondition: sel')
  assert.deepEqual([compiled.date, compiled.level, compiled.set, compiled.techniques], ['2024-01-02', 'high', 'core', ['T1059.001']])
  assert.equal(compileRule({ title: 'x' }, 'a.yml'), null)
  assert.equal(compileRule({ logsource: { product: 'aws', service: 'cloudtrail' }, detection: { condition: 'a' } }, 'a.yml'), null)
  assert.throws(() => rule('sel: { Image: a }\ncondition: sel | count() > 5'), SigmaError)
  assert.throws(() => rule('sel: { Image: a }\ncondition: nope'), SigmaError)
  assert.throws(() => rule('sel: { Image: a }\ncondition: (sel'), SigmaError)
})

test('matches case-insensitively with wildcards and escapes', () => {
  assert.equal(run(rule("sel: { Image|endswith: '\\\\CERTUTIL.exe' }\ncondition: sel"), { Image: 'C:\\Windows\\certutil.EXE' }), true)
  assert.equal(run(rule("sel: { CommandLine: 'a*z?' }\ncondition: sel"), { CommandLine: 'abczy' }), true)
  assert.equal(run(rule("sel: { CommandLine|contains: '5\\*5' }\ncondition: sel"), { CommandLine: '5x5' }), false)
  assert.equal(run(rule("sel: { CommandLine|contains: '5\\*5' }\ncondition: sel"), { CommandLine: '5*5' }), true)
  assert.equal(run(rule("sel: { CommandLine|contains|cased: ABC }\ncondition: sel"), { CommandLine: 'abc' }), false)
  assert.equal(run(rule("sel: { CommandLine|re|i: 'a\\s+B' }\ncondition: sel"), { CommandLine: 'A   b' }), true)
})

test('honours |all, windash and quantifiers', () => {
  const all = rule("sel: { CommandLine|contains|all: [one, two] }\ncondition: sel")
  assert.equal(run(all, { CommandLine: 'one' }), false)
  assert.equal(run(all, { CommandLine: 'two one' }), true)
  assert.equal(run(rule("sel: { CommandLine|contains|windash: ' -enc' }\ncondition: sel"), { CommandLine: 'x /enc' }), true)
  assert.equal(run(rule("sel: { CommandLine|contains|windash: ' /accepteula' }\ncondition: sel"), { CommandLine: 'x -accepteula' }), true)
  const quantified = "a_1: { CommandLine|contains: x }\na_2: { CommandLine|contains: y }\ncondition: "
  assert.equal(run(rule(`${quantified}1 of a_*`), { CommandLine: 'y' }), true)
  assert.equal(run(rule(`${quantified}all of a_*`), { CommandLine: 'y' }), false)
  assert.equal(run(rule(`${quantified}all of them`), { CommandLine: 'xy' }), true)
  assert.equal(run(rule(`${quantified}a_1 or a_2 and not a_1`), { CommandLine: 'x' }), true)
})

test('a missing field is undecided, not false', () => {
  assert.equal(run(rule("sel: { CommandLine|contains: x, ParentImage|endswith: '\\w3wp.exe' }\ncondition: sel"), { CommandLine: 'x' }), null)
  assert.equal(run(rule("sel: { CommandLine|contains: x, ParentImage|endswith: '\\w3wp.exe' }\ncondition: sel"), { CommandLine: 'y' }), false)
})

test('a program quoted without its folder does not satisfy a location test', () => {
  const masquerade = rule("sel: { Image|endswith: '\\svchost.exe' }\nfilter: { Image|startswith: 'C:\\Windows\\' }\ncondition: sel and not filter")
  assert.equal(run(masquerade, { Image: { text: '\\svchost.exe', openStart: true } }), null)
  assert.equal(run(masquerade, { Image: 'C:\\Temp\\svchost.exe' }), true)
  assert.equal(run(masquerade, { Image: 'C:\\Windows\\svchost.exe' }), false)
})

test('an exclusion on an unmentioned field is assumed not to apply and is recorded', () => {
  const compiled = rule("sel: { CommandLine|contains: x }\nfilter: { User: SYSTEM }\ncondition: sel and not filter")
  const trace = evaluate(compiled.ast, { category: 'process_creation', platform: 'windows', fields: { CommandLine: [{ text: 'x' }] } })
  assert.equal(trace.value, true)
  assert.equal(trace.openExclusions, true)
})

test('verdicts separate alerting rules from hunting and low rules', () => {
  const body = "sel: { Image|endswith: '\\certutil.exe', CommandLine|contains: 'addstore' }\ncondition: sel"
  const artifact = command('certutil -addstore ca x.cer', 'certutil.exe')
  assert.equal(new Engine([rule(body)]).judge(artifact).outcome, 'fires')
  assert.equal(new Engine([rule(body, { level: 'low' })]).judge(artifact).outcome, 'weak')
  assert.equal(new Engine([rule(body, { path: 'rules-threat-hunting/a.yml' })]).judge(artifact).outcome, 'weak')
  assert.equal(new Engine([]).judge(artifact).outcome, 'silent')
  assert.equal(new Engine([]).judge({ ...artifact, truncated: true }).outcome, 'inconclusive')
})

test('a near miss names only the strings that are missing', () => {
  const every = rule("sel: { Image|endswith: '\\netsh.exe', CommandLine|contains|all: [' show', '=3389'] }\ncondition: sel")
  const verdict = new Engine([every]).judge(command('netsh wlan show profile', 'netsh.exe'))
  assert.equal(verdict.outcome, 'silent')
  assert.deepEqual(verdict.near[0]?.expected, [{ field: 'CommandLine', op: 'contains', values: ['=3389'], every: true }])
})

test('a rule bound to an unnamed parent is listed but does not change the verdict', () => {
  const bound = rule("sel: { ParentImage|endswith: '\\w3wp.exe', CommandLine|contains: 'addstore' }\ncondition: sel")
  const verdict = new Engine([bound]).judge(command('certutil -addstore ca x.cer', 'certutil.exe'))
  assert.equal(verdict.outcome, 'silent')
  assert.equal(verdict.underParent.length, 1)
})

test('child processes, encoded commands and registry side effects are replayed', () => {
  const vss = rule("sel: { Image|endswith: '\\vssadmin.exe', ParentImage|endswith: '\\cmd.exe' }\ncondition: sel")
  assert.equal(new Engine([vss]).judge(command('cmd.exe /c vssadmin delete shadows', 'cmd.exe')).outcome, 'fires')
  const block = rule("sel: { ScriptBlockText|contains: 'DownloadString' }\ncondition: sel", { category: 'ps_script' })
  const encoded = Buffer.from('IEX (New-Object Net.WebClient).DownloadString(1)', 'utf16le').toString('base64')
  assert.equal(new Engine([block]).judge(command(`powershell -enc ${encoded}`, 'powershell.exe')).outcome, 'fires')
  const runKey = rule("sel: { TargetObject|contains: '\\CurrentVersion\\Run\\' }\ncondition: sel", { category: 'registry_set' })
  assert.equal(new Engine([runKey]).judge(command('reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v a /d b', 'reg.exe')).outcome, 'fires')
  assert.equal(new Engine([runKey]).judge({ kind: 'registry', platform: 'windows', raw: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' }).outcome, 'fires')
})

test('looks through doubled quotes and launchers inside cmd', () => {
  const lines = (raw: string) => eventsFor({ kind: 'command', platform: 'windows', raw, program: 'cmd.exe' })
    .flatMap(event => event.fields.CommandLine?.map(value => value.text) ?? [])
  assert.ok(lines('cmd.exe /c ""vssadmin.exe Delete Shadows /all /quiet""').includes('vssadmin.exe Delete Shadows /all /quiet'))
  assert.ok(lines('cmd.exe /c start "" /min rundll32 a.dll,Job').includes('rundll32 a.dll,Job'))
})

test('everyday commands are routine, and changes made with everyday tools are not', () => {
  const outcome = (raw: string) => new Engine([]).judge({ kind: 'command', platform: 'windows', raw, program: programOf(raw) }).outcome
  for (const raw of ['ping 192.0.2.1', 'mmc.exe C:\\Windows\\system32\\dsa.msc', 'cmd.exe /C nslookup host', 'cmd.exe /C dir *.txt']) assert.equal(outcome(raw), 'routine', raw)
  for (const raw of ['netsh wlan show profile', 'cmd.exe /C rd /s /q C:\\$Recycle.Bin', 'echo y|C:\\windows\\temp\\ekern.exe -ssh -R 1:2', 'cmd.exe /c C:\\Windows\\Temp\\1.bat']) assert.equal(outcome(raw), 'silent', raw)
})

test('questions asked all day are routine, whatever shell they come through', () => {
  const outcome = (raw: string, platform: 'windows' | 'linux' = 'windows') => new Engine([]).judge({ kind: 'command', platform, raw, program: programOf(raw) }).outcome
  for (const raw of ['schtasks /query /fo list /v', 'powershell "Get-WmiObject -Class Win32_BIOS | Format-list"', 'sc.exe config Dnscache start= auto', 'cmd.exe /c %windir%\\system32\\inetsrv\\appcmd.exe list sites']) assert.equal(outcome(raw), 'routine', raw)
  assert.equal(outcome('cat /etc/os-release', 'linux'), 'routine')
  for (const raw of ['sc config TermService start= auto', 'schtasks /run /tn x', 'powershell netstat -ano > C:\\t.ini', 'powershell get-mpcomputerstatus']) assert.equal(outcome(raw), 'silent', raw)
})

test('PowerShell registry writes and the programs it starts leave their own events', () => {
  const events = (raw: string, kind: 'command' | 'script' = 'command') => eventsFor({ kind, platform: 'windows', raw, program: 'powershell.exe' })
  const written = (raw: string, kind?: 'command' | 'script') => events(raw, kind).filter(event => event.category === 'registry')
    .map(event => [event.fields.TargetObject![0]!.text, event.fields.Details?.at(-1)?.text])
  const expected = [['HKLM\\SOFTWARE\\X Y\\Name', 'DWORD (0x0000000a)']]
  assert.deepEqual(written('Set-ItemProperty -Path "HKLM:\\SOFTWARE\\X Y" -Name Name -Value 10 -Force', 'script'), expected)
  assert.deepEqual(written("powershell.exe New-ItemProperty -Force 'HKLM:\\SOFTWARE\\X Y' Name 10"), expected)
  assert.deepEqual(written('Set-ItemProperty -Path $key -Name Name -Value 1', 'script'), [])
  assert.deepEqual(written('Set-ItemProperty -Path C:\\a.txt -Name IsReadOnly -Value 1', 'script'), [])
  const child = events('powershell -c reg query HKLM\\SAM').filter(event => event.category === 'process_creation')
  assert.deepEqual(child.map(event => event.fields.OriginalFileName![0]!.text), ['powershell.exe', 'reg.exe'])
  assert.equal(events('powershell -c Get-Process').filter(event => event.category === 'process_creation').length, 1)
})

test('reads the script from a PowerShell command line with or without -Command', () => {
  const scripts = (raw: string) => eventsFor({ kind: 'command', platform: 'windows', raw, program: 'powershell.exe' })
    .flatMap(event => event.fields.ScriptBlockText?.map(value => value.text) ?? [])
  assert.deepEqual(scripts('powershell Get-ADComputer -Filter *'), ['Get-ADComputer -Filter *'])
  assert.deepEqual(scripts('powershell.exe -nop -w hidden -ep bypass "Get-Process | Out-File x"'), ['Get-Process | Out-File x'])
  assert.deepEqual(scripts('powershell.exe -nop -c Get-Process'), ['Get-Process'])
  assert.deepEqual(scripts('powershell.exe -ep bypass -File C:\\a.ps1'), [])
})

test('finds text at any Base64 offset, as the modifier defines', () => {
  const compiled = rule(`
  selection:
    CommandLine|base64offset|contains: 'IEX (New-Object'
  condition: selection`)
  for (const lead of ['', 'a', 'ab', 'abc']) {
    const line = `powershell -c ${btoa(`${lead}IEX (New-Object Net.WebClient)`)}`
    assert.equal(evaluate(compiled.ast, { category: 'process_creation', platform: 'windows', fields: { CommandLine: [{ text: line }] } }).value, true, lead)
  }
  assert.equal(evaluate(compiled.ast, { category: 'process_creation', platform: 'windows', fields: { CommandLine: [{ text: 'IEX (New-Object' }] } }).value, false)
})

test('the nearest rule is the one that knows the rarest shared string', () => {
  const services = rule(`
  selection:
    CommandLine|contains|all: ['reg', 'add', 'd 4', 'v Start']
    CommandLine|contains: ['\\WdFilter', '\\WdBoot']
  condition: selection`, { title: 'Security service disabled' })
  const generic = ['a', 'b', 'c'].map(name => rule(`
  selection:
    CommandLine|contains: '\\CurrentControlSet\\Services'
    CommandLine|endswith: '${name}.sys'
  condition: selection`, { title: `Generic ${name}` }))
  const verdict = new Engine([...generic, services]).judge({ kind: 'command', platform: 'windows', program: 'reg.exe', raw: 'reg add "HKLM\\System\\CurrentControlSet\\Services\\WdFilter" /v "Start" /t REG_DWORD /d "4" /f' })
  assert.equal(verdict.outcome, 'silent')
  assert.equal(verdict.near[0]?.title, 'Security service disabled')
  assert.deepEqual(verdict.near[0]?.expected[0]?.values.sort(), ['d 4', 'v Start'])
})
