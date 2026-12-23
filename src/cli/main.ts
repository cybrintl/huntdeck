import { appendFile, readFile, readdir } from 'node:fs/promises'
import path from 'node:path'
import { parseArgs } from 'node:util'
import { compose, machinesWith, subject, type Brief, type Edition } from '../editorial/compose.ts'
import { measure } from '../triage/desk.ts'
import type { Baseline } from '../triage/baseline.ts'
import { chooseEdition, type PastBrief } from '../editorial/editor.ts'
import { modelConfig, summarizeReport } from '../editorial/llm.ts'
import { lintFile, lintProse, plainTypography } from '../editorial/style.ts'
import { Extractor, artifactKey, normalizeText } from '../engine/extract.ts'
import { isLabPost, isNoise } from '../engine/noise.ts'
import { Engine } from '../engine/verdict.ts'
import { loadBriefs, saveBrief, type StoredBrief } from '../pipeline/briefs.ts'
import { loadTranslations, queriesFor } from '../pipeline/kql.ts'
import { loadCorpus, syncCorpus } from '../pipeline/corpus.ts'
import { articleHtml, get, loadSources, plainText } from '../pipeline/feeds.ts'
import { cleanTitle, ingest } from '../pipeline/ingest.ts'
import { loadKnowledge, loadParts } from '../pipeline/knowledge.ts'
import { buildBehaviours, engineVersion, summarize, updateLedger } from '../pipeline/ledger.ts'
import { publishSummary, syndicate, type Site } from '../pipeline/publish.ts'
import { parseReport } from '../pipeline/report.ts'
import { related } from '../pipeline/related.ts'
import { deleteReport, loadLedger, loadReports, saveLedger, saveReport, slugify } from '../pipeline/store.ts'

const HELP = `huntdeck <command>

  check <file | url | ->    Replay a report's tradecraft against public Sigma rules
      --json                Machine-readable output
  corpus                    Download the rule repositories (needs git)
  ingest [--pages n]        Read the configured feeds and store new reports
  prune                     Apply the current extraction filters to stored reports
  daily [--date d] [--force]  Update the ledger and write today's brief
  publish                   Send the newest brief to the configured platforms
  triage <file | ->         Answer an alert: a command, event text, JSON or a CSV export
      --json                Machine-readable output. Exit code 3 means serious
      --parent <program>    The program that started the command
  serve [--port n] [--host a]  Run the site and the API on your own computer
  site                      Build the static site into dist/
  article <program>         Write an article that compares a program on clean machines and in attacks
  measure                   Measure how often the answers are right, and fail if they got worse
  baseline <directory>      Rebuild the picture of normal Windows from process logs
  lint                      Check briefs and notes against the house style
`

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    json: { type: 'boolean' }, force: { type: 'boolean' }, help: { type: 'boolean', short: 'h' },
    pages: { type: 'string' }, date: { type: 'string' }, parent: { type: 'string' }, port: { type: 'string' }, host: { type: 'string' },
  },
})

export const loadSite = async (): Promise<Site> => JSON.parse(await readFile('config/site.json', 'utf8')) as Site

async function check(target: string | undefined): Promise<void> {
  if (!target) throw new Error('check needs a file, a URL or - for standard input')
  let input: string
  if (target === '-') {
    const chunks: Buffer[] = []
    for await (const chunk of process.stdin) chunks.push(chunk as Buffer)
    input = Buffer.concat(chunks).toString('utf8')
  } else input = /^https?:\/\//.test(target) ? articleHtml(await get(target)) : await readFile(target, 'utf8')

  const corpus = await loadCorpus()
  const engine = new Engine(corpus.rules)
  const isHtml = /<(?:p|div|pre|code|article|body)[\s>]/i.test(input)
  // Plain text is a list of lines, each of which may be a command.
  const blocks = isHtml ? parseReport(input).blocks
    : input.split(/\r?\n/).map(text => ({ text, form: 'inline' as const, heading: '' }))
  const results = new Extractor(corpus.programs).extract(blocks).map(artifact => ({
    artifact, key: artifactKey(artifact), verdict: engine.judge(artifact), related: related(artifact, corpus.references),
  }))
  if (values.json) { console.log(JSON.stringify(results, null, 2)); return }
  if (!results.length) { console.log('Nothing replayable found.'); return }
  for (const { artifact, verdict, related: links } of results) {
    console.log(`\n${verdict.outcome.toUpperCase().padEnd(13)}${artifact.raw}`)
    for (const hit of verdict.hits.slice(0, 5)) console.log(`${' '.repeat(13)}fires    ${hit.title} [${hit.level}] ${hit.path}`)
    for (const rule of verdict.depends.slice(0, 3)) console.log(`${' '.repeat(13)}depends  ${rule.title}, needs ${rule.needs?.join(', ')}`)
    for (const rule of verdict.near.slice(0, 2)) {
      const test = rule.expected[0]!
      console.log(`${' '.repeat(13)}nearest  ${rule.title}, wants ${test.field} ${test.op} ${test.values.slice(0, 3).join(test.every ? ' and ' : ' or ')}`)
    }
    if (verdict.outcome !== 'fires') for (const link of links) console.log(`${' '.repeat(13)}see also ${link.source}: ${link.title.slice(0, 90)}`)
  }
  const tally = Object.entries(Object.groupBy(results, r => r.verdict.outcome)).map(([k, v]) => `${v!.length} ${k}`)
  console.log(`\n${results.length} artifacts against ${corpus.rules.length} rules: ${tally.join(', ')}`)
}

async function runIngest(): Promise<void> {
  const corpus = await loadCorpus()
  const results = await ingest(await loadSources(), new Extractor(corpus.programs), Number(values.pages ?? 1))
  for (const r of results) console.log(`${r.source.padEnd(16)}${r.status.padEnd(8)}${r.items} items, ${r.kept} kept${r.error ? ` (${r.error})` : ''}`)
  if (results.every(r => r.status === 'failed')) throw new Error('every source failed')
}

/** Stored reports keep the filters of the day they were read. This brings them up to date. */
async function prune(): Promise<void> {
  let dropped = 0
  let removed = 0
  for (const report of await loadReports()) {
    const artifacts = report.artifacts.map(artifact => ({ ...artifact, raw: normalizeText(artifact.raw) })).filter(artifact => !isNoise(artifact))
    removed += report.artifacts.length - artifacts.length
    if (report.published < '2005' || isLabPost(report.title) || !artifacts.some(artifact => artifact.kind !== 'file')) {
      await deleteReport(report)
      dropped++
    } else await saveReport({ ...report, title: cleanTitle(report.title, report.sourceName), summary: plainText(report.summary), artifacts })
  }
  console.log(`${removed} artifacts removed, ${dropped} reports dropped`)
}

async function daily(program?: string): Promise<void> {
  const today = values.date ?? new Date().toISOString().slice(0, 10)
  const [corpus, allReports, knowledge, site, ledger, briefs, translations, notes, baseline] = await Promise.all([
    loadCorpus(), loadReports(), loadKnowledge(), loadSite(), loadLedger(), loadBriefs(), loadTranslations(), loadParts(),
    readFile('data/baseline.json', 'utf8').then(text => JSON.parse(text) as Baseline),
  ])
  const reports = allReports.filter(report => report.published <= today)
  const engine = new Engine(corpus.rules)
  const behaviours = buildBehaviours(reports, engine, corpus)
  const transitions = updateLedger(ledger, behaviours, corpus, today, await engineVersion())
  await saveLedger(ledger)
  const stats = summarize(behaviours.values(), reports, corpus.rules.length)
  console.log(`ledger: ${stats.behaviours} behaviors, ${JSON.stringify(stats.outcomes)}, ${transitions.length} changed`)

  if (briefs.some(brief => brief.date === today) && !values.force && !program) { console.log(`brief for ${today} exists`); return }
  const past: PastBrief[] = briefs.filter(brief => brief.date < today)
  const context = { date: today, site, rules: corpus.rules.length, sigmaCommit: corpus.commits.sigma!, knowledge, kql: new Set(Object.keys(queriesFor(corpus.rules, translations))),
    baseline, parts: measure(notes, [...behaviours.values()].filter(b => b.verdict.outcome !== 'routine').map(b => ({ kind: b.artifact.kind, text: b.artifact.raw, reports: b.reports.map(report => report.id) })), baseline) }
  const known = new Set(Object.entries(baseline.programs).filter(([name, usage]) => usage.starts >= 10 && machinesWith(baseline, name) >= 3).map(([name]) => `${name}.exe`))
  let edition: Edition | null = null
  let brief: Brief | undefined
  // A rejected brief is reported and skipped, so one bad subject cannot block the days after it.
  for (let attempt = 0; attempt < 4 && !brief; attempt++) {
    edition = program ? { type: 'normal', program: `${program}.exe`, behaviours: [...behaviours.values()].filter(b => b.artifact.program === `${program}.exe`) } : chooseEdition({ today, reports, behaviours, transitions: attempt ? [] : transitions, past, rules: corpus.rules.length, known })
    if (!edition) break
    if ('report' in edition) edition.summary = await summary(edition)
    const draft = compose(edition, context)
    const title = 'report' in edition ? draft.title.replace(subject(plainTypography(edition.report.title)), 'this report') : draft.title
    const problems = lintProse(`${title}.\n\n${draft.description}\n\n${draft.body}`)
    if (!problems.length) { brief = draft; break }
    console.log(`::warning::brief rejected by house style: ${draft.title}: ${problems.map(p => `${p.rule}: ${p.excerpt}`).join('; ')}`)
    past.push({ date: today, type: edition.type, reports: draft.reports, programs: draft.programs })
  }
  if (!edition || !brief) { console.log('nothing worth publishing today'); return }

  const stored: StoredBrief = {
    slug: `${today}-${slugify(brief.title)}`, title: brief.title, date: today, type: edition.type,
    description: brief.description, tags: brief.tags, reports: brief.reports, programs: brief.programs,
    assisted: 'summary' in edition && Boolean(edition.summary), sigma: corpus.commits.sigma!, body: brief.body,
  }
  console.log(`wrote ${await saveBrief(stored)}`)
}

/** Any failure here means the brief quotes the publisher's own description instead. */
async function summary(edition: Extract<Edition, { report: unknown }>): Promise<string | undefined> {
  const config = modelConfig()
  if (!config) return undefined
  try {
    const { narrative } = parseReport(articleHtml(await get(edition.report.url)))
    if (narrative.length < 800) return undefined
    const result = await summarizeReport(edition.report, narrative, config)
    if ('text' in result) return result.text
    console.warn(`summary rejected: ${result.rejected.slice(0, 5).join('; ')}`)
  } catch (error) { console.warn(`summary unavailable: ${(error as Error).message}`) }
  return undefined
}

async function publish(): Promise<void> {
  const [brief] = await loadBriefs()
  const site = await loadSite()
  const today = new Date().toISOString().slice(0, 10)
  if (!brief || (brief.date !== today && !values.force)) { console.log('no brief for today'); return }
  const results = await syndicate(brief, site)
  const report = publishSummary(brief, site, results)
  console.log(report)
  if (process.env.GITHUB_STEP_SUMMARY) await appendFile(process.env.GITHUB_STEP_SUMMARY, report)
  if (results.some(result => result.status === 'failed')) process.exitCode = 1
}

async function lint(): Promise<void> {
  const files = [
    ...(await readdir('content/briefs').catch(() => [])).map(file => path.join('content/briefs', file)),
    ...(await readdir('knowledge')).filter(file => file.endsWith('.yml')).map(file => path.join('knowledge', file)),
    ...(await readdir('content/pages')).map(file => path.join('content/pages', file)),
    'README.md', 'CONTRIBUTING.md', 'docs/OPERATIONS.md', 'docs/ATTRIBUTION.md', 'SECURITY.md', 'CHANGELOG.md',
  ]
  let failed = 0
  for (const file of files) {
    for (const issue of lintFile(file, await readFile(file, 'utf8'))) {
      failed++
      console.error(`${file}: ${issue.rule}: ${issue.excerpt}`)
    }
  }
  console.log(`${files.length} files checked, ${failed} ${failed === 1 ? 'issue' : 'issues'}`)
  if (failed) process.exitCode = 1
}

const [command, target] = positionals
try {
  switch (values.help ? undefined : command) {
    case 'check': await check(target); break
    case 'corpus': await syncCorpus(); console.log(`${(await loadCorpus()).rules.length} rules compiled`); break
    case 'ingest': await runIngest(); break
    case 'prune': await prune(); break
    case 'daily': await daily(); break
    case 'article': if (!target) throw new Error('article needs a program, for example schtasks'); await daily(target); break
    case 'publish': await publish(); break
    case 'site': await (await import('../site/build.ts')).buildSite(); break
    case 'triage': await (await import('./serve.ts')).triageCommand(target, { json: Boolean(values.json), parent: values.parent ?? '' }); break
    case 'serve': await (await import('./serve.ts')).serve(Number(values.port ?? process.env.PORT ?? 8080), values.host ?? '127.0.0.1'); break
    case 'measure': await (await import('./measure.ts')).measureAccuracy(); break
    case 'baseline': if (!target) throw new Error('baseline needs a directory'); await (await import('./measure.ts')).writeBaseline(target); break
    case 'lint': await lint(); break
    default: console.log(HELP); if (command && !values.help) process.exitCode = 1
  }
} catch (error) {
  console.error(`huntdeck: ${(error as Error).message}`)
  process.exitCode = 1
}
