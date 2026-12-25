import { ACCURACY, BASELINE } from '../cli/measure.ts'
import { openDesk, type DeskFiles } from '../triage/desk.ts'
import type { Accuracy } from '../triage/score.ts'
import type { Baseline } from '../triage/baseline.ts'
import { zip } from './zip.ts'
import { build } from 'esbuild'
import { createHash } from 'node:crypto'
import { copyFile, mkdir, readFile, rm, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { byInterest } from '../editorial/compose.ts'
import { plainTypography } from '../editorial/style.ts'
import { Engine } from '../engine/verdict.ts'
import { loadBriefs, type StoredBrief } from '../pipeline/briefs.ts'
import { loadCorpus } from '../pipeline/corpus.ts'
import { loadTranslations, queriesFor } from '../pipeline/kql.ts'
import { queryText } from './queries.ts'
import { selective } from '../engine/published.ts'
import { sigmaOnly } from './result.ts'
import { loadAttack, loadHunts, loadKnowledge, loadParts, loadPicks } from '../pipeline/knowledge.ts'
import { buildBehaviours, isTracked, summarize } from '../pipeline/ledger.ts'
import type { Site } from '../pipeline/publish.ts'
import { loadLedger, loadReports } from '../pipeline/store.ts'
import { layout, markdown, NAV } from './html.ts'
import { escape } from './text.ts'
import { allPages, queryFiles, collectPrograms, slug, techniquesOf, type SiteData } from './views.ts'

const DIST = 'dist'
const SCRIPTS = ['app', 'check', 'library', 'rules', 'list', 'toolbox', 'filter', 'logs', 'worker', 'ownrules', 'logging', 'triage']

function feed(briefs: StoredBrief[], site: Site): string {
  const items = briefs.slice(0, 30).map(brief => {
    const url = `${site.url}/briefs/${brief.slug}/`
    return `<item><title>${escape(brief.title)}</title><link>${url}</link><guid>${url}</guid><pubDate>${new Date(`${brief.date}T06:00:00Z`).toUTCString()}</pubDate><description>${escape(brief.description)}</description><content:encoded><![CDATA[${markdown(brief.body).replaceAll(']]>', ']]]]><![CDATA[>')}]]></content:encoded></item>`
  })
  return `<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/"><channel><title>${escape(site.name)}</title><link>${site.url}/</link><description>${escape(site.tagline)}</description><language>en</language>
${items.join('\n')}
</channel></rss>
`
}

/** What the search box looks through, besides the commands. */
function searchIndex({ hunts, programs, attack, rules, reports }: SiteData) {
  const covered = new Set(rules.flatMap(rule => rule.techniques.map(id => id.slice(0, 5))))
  return [
    ...NAV.flatMap(([, items]) => items.map(([href, title]) => ({ group: 'Pages', title, hint: '', href }))),
    ...Object.entries(hunts).map(([id, hunt]) => ({ group: 'Hunts', title: hunt.title, hint: hunt.question, href: `hunts/${id}/` })),
    ...[...programs.values()].map(({ name, items }) => ({ group: 'Attacker tools', title: name, hint: `${items.length} commands`, href: `programs/${slug(name)}/` })),
    ...Object.entries(attack.techniques).filter(([id]) => covered.has(id)).map(([id, { name }]) => ({ group: 'ATT&CK', title: `${id} ${name}`, hint: '', href: `techniques/${id}/` })),
    ...reports.map(report => ({ group: 'Reports', title: plainTypography(report.title), hint: report.sourceName, href: `reports/${report.id}/` })),
  ]
}

/** Rule counts as a layer for MITRE's ATT&CK Navigator. */
function navigator({ attack, rules }: SiteData) {
  const score = new Map<string, number>()
  for (const rule of rules) for (const id of rule.techniques) score.set(id, (score.get(id) ?? 0) + 1)
  return {
    name: 'Public Sigma rules', domain: 'enterprise-attack', versions: { attack: attack.version.split('.')[0], navigator: '5.1.0', layer: '4.5' },
    description: 'Public Sigma rules per technique, for process, script, file, registry and pipe events. Compiled by HuntDeck.',
    techniques: [...score].filter(([id]) => attack.techniques[id]).map(([techniqueID, n]) => ({ techniqueID, score: n })),
    gradient: { colors: ['#e3eef2', '#0a6a8c'], minValue: 1, maxValue: 60 },
  }
}

export async function buildSite(): Promise<void> {
  const [corpus, reports, briefs, ledger, knowledge, site, translations, attack, hunts, picks, texts, parts, extension, baseline, accuracy] = await Promise.all([
    loadCorpus(), loadReports(), loadBriefs(), loadLedger(), loadKnowledge(),
    readFile('config/site.json', 'utf8').then(text => JSON.parse(text) as Site), loadTranslations(), loadAttack(), loadHunts(), loadPicks(),
    Promise.all(['guide', 'method', 'about', 'compare', 'connect'].map(async name => [name, await readFile(`content/pages/${name}.md`, 'utf8')] as const)).then(Object.fromEntries<string>), loadParts(),
    Promise.all(['manifest.json', 'background.js', 'icon-48.png', 'icon-128.png'].map(async name => ({ name, data: await readFile(`extension/${name}`) }))),
    readFile(BASELINE, 'utf8').then(text => JSON.parse(text) as Baseline), readFile(ACCURACY, 'utf8').then(text => JSON.parse(text) as Accuracy, () => undefined),
  ])
  const commit = corpus.commits.sigma!
  const rules = corpus.rules.map(rule => ({ ...rule, title: plainTypography(rule.title) }))
  const engine = new Engine(rules)
  const behaviours = [...buildBehaviours(reports, engine, corpus).values()]
  const tracked = behaviours.filter(b => isTracked(b.artifact)).sort(byInterest)
  const stats = summarize(tracked, reports, rules.length)
  const microsoft = selective(corpus.microsoft, tracked.map(b => b.artifact))
  const queries = queriesFor(rules, translations)
  for (const rule of rules) if (!queries[rule.id]) sigmaOnly.add(rule.id)
  const library = tracked.map(b => ({
    id: b.id, url: `${site.url}/behaviors/${b.id}/`, kind: b.artifact.kind, platform: b.artifact.platform, program: b.artifact.program, text: b.artifact.raw,
    outcome: b.verdict.outcome, firstReported: b.firstReported, source: b.reports[0]!.sourceName, reports: b.reports.map(report => report.url), titles: b.reports.map(report => plainTypography(report.title)), techniques: techniquesOf(b),
    rules: b.verdict.hits.map(rule => ({ id: rule.id, title: rule.title, level: rule.level, author: rule.author, date: rule.date })),
  }))
  const notes = { ...knowledge.all, sigmaOnly: [...sigmaOnly] }
  const desk = openDesk({ rules: { commit, programs: corpus.programs, rules }, behaviors: library as DeskFiles['behaviors'], parts, microsoft: { queries: microsoft }, baseline, notes }, engine)
  const data: SiteData = {
    desk, baseline, accuracy, site, queries, microsoft, briefs, behaviours, tracked, reports, stats, rules, knowledge, attack, hunts, picks, commit,
    since: b => ledger.entries[b.key]?.since, programs: collectPrograms(tracked, knowledge),
  }

  await rm(DIST, { recursive: true, force: true })
  await Promise.all(['fonts', 'sample'].map(name => mkdir(path.join(DIST, name), { recursive: true })))
  // The policy forbids inline styles, so bar lengths are classes.
  const css = `${await readFile('web/style.css', 'utf8')}\n${Array.from({ length: 40 }, (_, i) => `.w${i + 1}{flex-grow:${i + 1}}`).join('')}\n`
  await build({
    entryPoints: SCRIPTS.map(name => `web/${name}.ts`), bundle: true, minify: true, format: 'esm', target: 'es2022',
    outdir: DIST, logLevel: 'warning',
  })
  const pages = allPages(data, texts)
  const repeated = pages.find((page, i) => pages.findIndex(other => other.path === page.path) !== i)
  if (repeated) throw new Error(`two pages share the address ${repeated.path}`)
  const api: Record<string, unknown> = {
    stats: { updated: ledger.updated, commits: corpus.commits, ...stats },
    rules: { commit, programs: corpus.programs, rules },
    notes,
    microsoft: { commit: corpus.commits.microsoft, license: 'MIT, (c) Microsoft Corporation', queries: microsoft },
    parts: desk.parts,
    baseline,
    accuracy: accuracy ?? {},
    index: searchIndex(data),
    navigator: navigator(data),
    kql: {
      commit, translatedBy: 'pySigma with the Kusto backend, Microsoft XDR pipeline',
      rules: queries,
    },
    behaviors: library,
  }
  const json = Object.fromEntries(Object.entries(api).map(([name, value]) => [name, JSON.stringify(value)]))
  const theme = await readFile('web/theme.js', 'utf8')
  const scripts = await Promise.all(SCRIPTS.map(name => readFile(path.join(DIST, `${name}.js`), 'utf8')))
  // The data is part of the version, so an open page never mixes two days.
  const assets = createHash('sha256').update([css, theme, ...scripts, ...Object.values(json)].join('')).digest('hex').slice(0, 10)

  const write = async (file: string, body: string | Buffer): Promise<void> => {
    const target = path.join(DIST, file)
    await mkdir(path.dirname(target), { recursive: true })
    await writeFile(target, body)
  }
  await Promise.all(pages.map(page => write(page.path.endsWith('.html') ? page.path : `${page.path}index.html`, layout(page, site, assets))))
  await Promise.all([
    ...Object.entries(queries).map(([id, query]) => write(`kql/${id}.kql`, `${queryText(query, commit)}\n`)),
    ...queryFiles(data).map(file => write(file.path, file.text)),
    write('style.css', css),
    write('theme.js', theme),
    copyFile('content/proxylogon.jsonl', path.join(DIST, 'sample/proxylogon.jsonl')),
    write('huntdeck-extension.zip', zip(extension)),
    write('feed.xml', feed(briefs, site)),
    ...(site.indexNow ? [write(`${site.indexNow}.txt`, site.indexNow)] : []),
    write('robots.txt', `User-agent: *\nAllow: /\nSitemap: ${site.url}/sitemap.xml\n`),
    write('sitemap.xml', `<?xml version="1.0" encoding="utf-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${pages.filter(page => page.path !== '404.html' && !page.redirect).map(page => `<url><loc>${site.url}/${page.path}</loc></url>`).join('')}</urlset>\n`),
    ...Object.entries(json).map(([name, text]) => write(`api/${name}.json`, text)),
    copyFile('web/favicon.svg', path.join(DIST, 'favicon.svg')),
    copyFile('web/social.png', path.join(DIST, 'social.png')),
    // The previous HuntDeck installed a caching worker. This one removes it.
    copyFile('web/sw.js', path.join(DIST, 'sw.js')),
    copyFile('node_modules/@fontsource-variable/schibsted-grotesk/files/schibsted-grotesk-latin-wght-normal.woff2', path.join(DIST, 'fonts/schibsted.woff2')),
    copyFile('node_modules/@fontsource-variable/spline-sans-mono/files/spline-sans-mono-latin-wght-normal.woff2', path.join(DIST, 'fonts/spline-mono.woff2')),
  ])
  console.log(`site: ${pages.length} pages, ${tracked.length} commands, ${briefs.length} briefs`)
}
