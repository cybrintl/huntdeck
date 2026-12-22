import assert from 'node:assert/strict'
import { test } from 'node:test'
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
