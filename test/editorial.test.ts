import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { test } from 'node:test'
import { compose, type Context, type Edition } from '../src/editorial/compose.ts'
import { chooseEdition, type PastBrief } from '../src/editorial/editor.ts'
import { checkGrounding } from '../src/editorial/ground.ts'
import { modelConfig, summarizeReport } from '../src/editorial/llm.ts'
import { lintFile, lintProse } from '../src/editorial/style.ts'
import { compileRule } from '../src/engine/sigma.ts'
import type { Artifact, Rule } from '../src/engine/types.ts'
import { Engine } from '../src/engine/verdict.ts'
import type { Corpus } from '../src/pipeline/corpus.ts'
import { loadKnowledge } from '../src/pipeline/knowledge.ts'
import { buildBehaviours, summarize, updateLedger } from '../src/pipeline/ledger.ts'
import type { Ledger, ReportRecord } from '../src/pipeline/store.ts'

const rules = [compileRule({
  title: 'Root certificate installed', id: 'r1', author: 'A. Author, B. Other', date: '2023-03-05', level: 'medium', status: 'test',
  logsource: { product: 'windows', category: 'process_creation' },
  detection: { sel: { 'Image|endswith': '\\certutil.exe', 'CommandLine|contains|all': ['-addstore', 'root'] }, condition: 'sel' },
}, 'rules/windows/a.yml')] as Rule[]
const corpus: Corpus = { commits: { sigma: 'a'.repeat(40) }, rules, references: [], microsoft: [], programs: [], skipped: 0 }

const command = (raw: string, program: string): Artifact => ({ kind: 'command', platform: 'windows', raw, program })
const report = (id: string, published: string, artifacts: Artifact[]): ReportRecord => ({
  id, source: 's', sourceName: 'Example Labs', title: `Report ${id} \u2014 a story`, url: `https://example.com/${id}`, published,
  summary: 'An actor used a hotel network to install a certificate on the laptops of guests. The activity began in May.',
  techniques: ['T1016'], cves: [], queries: [], artifacts,
})
const covered = command('certutil -addstore root x.cer', 'certutil.exe')
const gap = command('certutil -addstore ca x.cer', 'certutil.exe')
const wlan = command('netsh wlan show profile', 'netsh.exe')

const context = async (date: string): Promise<Context> => ({
  date, site: { url: 'https://example.org', repository: 'https://example.org/r' }, rules: rules.length, sigmaCommit: 'a'.repeat(40), knowledge: await loadKnowledge(),
})
const ledger = (): Ledger => ({ updated: '', commits: {}, entries: {} })

test('house style rejects the usual tells and leaves quotations alone', () => {
  for (const text of [
    'This is big \u2014 very big.', 'Ranges 1\u20132 apply.', 'Great news \u{1F680} today.', 'Teams must leverage logs.', "It's worth noting that logs exist.",
    'This is not just a tool but a platform.', 'The result? Better hunts.', 'In my experience this works.', 'We tested this rule.', 'Act now!',
  ]) assert.ok(lintProse(text).length, text)
  assert.deepEqual(lintProse('Read `a \u2014 b` and [a \u2014 b](https://x.example).\n\n```text\nrobust --flag!\n```\n\n> Quoted \u2014 text.'), [])
  assert.deepEqual(lintProse('The rule fires on the reported command. Check that it is deployed.'), [])
})

test('every edition passes house style across a month of dates', async () => {
  const reports = [report('one', '2026-01-05', [covered, gap, wlan]), report('two', '2026-02-05', [command('certutil -encodehex a b 12', 'certutil.exe')])]
  const behaviours = buildBehaviours(reports, new Engine(rules), corpus)
  const all = [...behaviours.values()]
  for (let day = 1; day <= 28; day++) {
    const date = `2026-03-${String(day).padStart(2, '0')}`
    const own = all.filter(b => b.reports.includes(reports[0]!))
    const editions: Edition[] = [
      { type: 'report', report: reports[0]!, behaviours: own },
      { type: 'backlog', report: reports[0]!, behaviours: own },
      { type: 'report', report: reports[0]!, behaviours: own.filter(b => b.verdict.outcome === 'fires') },
      { type: 'program', program: 'certutil.exe', behaviours: all.filter(b => b.artifact.program === 'certutil.exe') },
      { type: 'closure', behaviours: all.filter(b => b.verdict.outcome === 'fires') },
      { type: 'review', stats: summarize(all, reports, 1), open: all.filter(b => b.verdict.outcome === 'silent'), busiest: [['certutil.exe', 3]] },
    ]
    for (const edition of editions) {
      const brief = compose(edition, await context(date))
      assert.deepEqual(lintProse(`${brief.title}.\n\n${brief.description}\n\n${brief.body}`), [], `${edition.type} ${date}`)
      assert.doesNotMatch(brief.body, /undefined|NaN|\[object/)
    }
  }
})

test('a brief credits the rule author and states what the rule lacks', async () => {
  const reports = [report('one', '2026-03-01', [covered, gap])]
  const behaviours = [...buildBehaviours(reports, new Engine(rules), corpus).values()]
  const brief = compose({ type: 'report', report: reports[0]!, behaviours }, await context('2026-03-02'))
  assert.match(brief.body, /by A\. Author/)
  assert.match(brief.body, /to contain `root`, which the reported text lacks/)
  assert.match(brief.body, /Of those, one triggers an alerting rule and one triggers nothing\./)
  assert.doesNotMatch(brief.body, /language model/)
  const assisted = compose({ type: 'report', report: reports[0]!, behaviours, summary: 'Text.' }, await context('2026-03-02'))
  assert.match(assisted.body, /drafted by a language model/)
})

test('the ledger records a gap closing, and that leads the next edition', () => {
  const reports = [report('one', '2022-01-01', [covered])]
  const state = ledger()
  updateLedger(state, buildBehaviours(reports, new Engine([]), corpus), corpus, '2026-03-01')
  const after = buildBehaviours(reports, new Engine(rules), corpus)
  const transitions = updateLedger(state, after, corpus, '2026-03-02')
  assert.deepEqual(transitions.map(t => [t.from, t.to, t.rule]), [['silent', 'fires', 'r1']])
  assert.equal([...after.values()][0]!.lag, 428)
  const edition = chooseEdition({ today: '2026-03-02', reports, behaviours: after, transitions, past: [], rules: 1 })
  assert.equal(edition?.type, 'closure')
  assert.deepEqual(updateLedger(state, after, corpus, '2026-03-03'), [])
  // Our own fixes to the evaluator are not Sigma closing a gap.
  const [entry] = Object.values(state.entries)
  assert.deepEqual(updateLedger(state, buildBehaviours(reports, new Engine([]), corpus), corpus, '2026-03-04', 'new engine'), [])
  assert.deepEqual([entry!.outcome, entry!.history.length], ['silent', 1])
})

test('the editor prefers fresh reports, never repeats one, and can stay silent', () => {
  const reports = [report('old', '2025-01-01', [gap]), report('new', '2026-03-01', [wlan])]
  const behaviours = buildBehaviours(reports, new Engine(rules), corpus)
  const choose = (past: PastBrief[]) => chooseEdition({ today: '2026-03-02', reports, behaviours, transitions: [], past, rules: 1 })
  const first = choose([])
  assert.ok(first && 'report' in first && first.report.id === 'new' && first.type === 'report')
  const second = choose([{ date: '2026-03-01', type: 'report', reports: ['new'], programs: [] }])
  assert.ok(second && 'report' in second && second.report.id === 'old' && second.type === 'backlog')
  assert.equal(choose([{ date: '2026-03-01', type: 'report', reports: ['new', 'old'], programs: [] }]), null)
})

const SOURCE = `Example Labs tracks the operators as Storm-0001. They compromised hotel networks in May 2026 and redirected guests to a page that offered a certificate. Guests who accepted it ran setup.exe, which installed a root certificate and a backdoor. The operators then read mail and browser sessions.`
const GOOD = 'Example Labs attributes the activity to a group it calls Storm-0001. The operators took control of hotel networks and sent guests to a page with a certificate on it. Anyone who installed that certificate also ran setup.exe. The program added a root certificate and left a backdoor behind. With that access in place, the operators read email and reused browser sessions. Example Labs dates the start of the activity to May 2026.'

test('grounding accepts a faithful summary and rejects invention and copying', () => {
  assert.deepEqual(checkGrounding(GOOD, SOURCE), [])
  assert.ok(checkGrounding(GOOD.replace('Storm-0001', 'Storm-0009'), SOURCE).some(p => p.includes('0009')))
  assert.ok(checkGrounding(GOOD.replace('setup.exe', 'update.exe'), SOURCE).some(p => p.includes('update.exe')))
  assert.ok(checkGrounding(GOOD.replace('The program', 'Lazarus'), SOURCE).some(p => p.includes('Lazarus')))
  assert.ok(checkGrounding(`${GOOD} ${SOURCE}`, SOURCE).some(p => p.startsWith('copies')))
})

test('a model draft is retried with its problems, then abandoned', async () => {
  const replies = ['Too short.', GOOD]
  let calls = 0
  const request = (async () => Response.json({ choices: [{ message: { content: replies[calls++] } }] })) as unknown as typeof fetch
  const config = { url: 'https://model.example', model: 'm', key: 'k' }
  assert.deepEqual(await summarizeReport({ sourceName: 'Example Labs', title: 'T' }, SOURCE, config, request), { text: GOOD })
  const bad = (async () => Response.json({ choices: [{ message: { content: 'No.' } }] })) as unknown as typeof fetch
  assert.ok('rejected' in await summarizeReport({ sourceName: 'E', title: 'T' }, SOURCE, config, bad))
  assert.equal(modelConfig({ GITHUB_TOKEN: 'ambient' } as NodeJS.ProcessEnv), null)
})

test('notes and pages in the repository follow house style', async () => {
  for (const file of ['knowledge/programs.yml', 'knowledge/telemetry.yml', 'content/pages/method.md', 'content/pages/about.md', 'README.md']) {
    assert.deepEqual(lintFile(file, await readFile(file, 'utf8')), [], file)
  }
})
