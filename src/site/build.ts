import { build } from 'esbuild'
import { createHash } from 'node:crypto'
import { copyFile, mkdir, readFile, rm, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { byInterest, label, ruleUrl } from '../editorial/compose.ts'
import { plainTypography } from '../editorial/style.ts'
import { longDate, plural } from '../editorial/words.ts'
import type { Outcome, RuleRef } from '../engine/types.ts'
import { Engine } from '../engine/verdict.ts'
import { loadBriefs, type StoredBrief } from '../pipeline/briefs.ts'
import { loadCorpus } from '../pipeline/corpus.ts'
import { loadTranslations, type Translations } from '../pipeline/kql.ts'
import { loadKnowledge, loadPicks, type Knowledge } from '../pipeline/knowledge.ts'
import { buildBehaviours, isTracked, summarize, type Behaviour, type Stats } from '../pipeline/ledger.ts'
import type { Site } from '../pipeline/publish.ts'
import { loadLedger, loadReports, type ReportRecord } from '../pipeline/store.ts'
import { escape, layout, markdown, type Page } from './html.ts'

const DIST = 'dist'
const OUTCOMES: [Outcome, string][] = [
  ['silent', 'trigger nothing'], ['depends', 'depend on missing detail'], ['weak', 'trigger only a low-level or hunting rule'],
  ['fires', 'trigger an alerting rule'], ['routine', 'are everyday commands'], ['inconclusive', 'cut too short to test'],
]

const badge = (outcome: Outcome): string => `<span class="verdict v-${outcome}">${outcome}</span>`
const link = (href: string, text: string): string =>
  (/^https?:\/\//.test(href) ? `<a href="${escape(href)}">${escape(text)}</a>` : escape(text))
const short = (text: string, max: number): string => (text.length > max ? `${text.slice(0, max - 4)} ...` : text)

function briefList(briefs: StoredBrief[]): string {
  return `<ul class="list">${briefs.map(brief => `<li><time class="meta" datetime="${brief.date}">${longDate(brief.date)}</time><div><a href="{root}briefs/${brief.slug}/">${escape(brief.title)}</a><p>${escape(brief.description)}</p></div></li>`).join('')}</ul>`
}

function behaviourRows(items: Behaviour[]): string {
  return items.map(b => `<tr data-outcome="${b.verdict.outcome}" data-platform="${b.artifact.platform}"><td>${badge(b.verdict.outcome)}</td><td><a class="artifact" href="{root}behaviors/${b.id}/"><code>${escape(short(b.artifact.raw, 150))}</code></a></td><td class="source">${escape(b.reports[0]!.sourceName)}${b.reports.length > 1 ? ` and ${b.reports.length - 1} more` : ''}</td><td class="num"><time datetime="${b.firstReported}">${b.firstReported}</time></td></tr>`).join('')
}

const behaviourTable = (items: Behaviour[], id = ''): string =>
  `<div class="scroll"><table${id && ` id="${id}"`}><thead><tr><th scope="col">Verdict</th><th scope="col">Reported</th><th scope="col" class="source">Source</th><th scope="col">First reported</th></tr></thead><tbody>${behaviourRows(items)}</tbody></table></div>`

function home(briefs: StoredBrief[], tracked: Behaviour[], stats: Stats, picks: Record<string, string>): Page {
  const [latest, ...rest] = briefs
  const ordered = [...tracked].sort((a, b) => a.firstReported.localeCompare(b.firstReported) || a.key.localeCompare(b.key)).slice(-220)
  const silent = new Map(tracked.filter(b => b.verdict.outcome === 'silent').map(b => [b.id, b]))
  const open = Object.entries(picks).flatMap(([id, why]) => (silent.has(id) ? [{ b: silent.get(id)!, why }] : []))
  return {
    path: '', title: 'HuntDeck', description: `${stats.behaviours} attacker behaviors from ${stats.reports} public reports, replayed against ${stats.rules} public Sigma rules.`,
    body: `<h1>Hunt what the public rules miss</h1>
<p class="lede">Threat reports publish the commands attackers ran. HuntDeck replays each one against ${stats.rules.toLocaleString('en-US')} public Sigma rules and shows which ones trigger nothing.</p>
<ol class="strip" aria-label="Tracked behaviors by first report date">${ordered.map(b => `<li><a class="v-${b.verdict.outcome}" href="behaviors/${b.id}/" title="${escape(`${b.verdict.outcome}: ${short(b.artifact.raw, 90)}`)}" aria-label="${escape(`${b.verdict.outcome}: ${short(b.artifact.raw, 60)}`)}"></a></li>`).join('')}</ol>
<ul class="legend">${OUTCOMES.filter(([o]) => stats.outcomes[o]).map(([o, text]) => `<li class="v-${o}"><b>${stats.outcomes[o]}</b> ${text}</li>`).join('')}</ul>
${stats.coveredAfter ? `<p class="note">Of the behaviors that now trigger an alerting rule, ${stats.coveredBefore} had one before the report came out. The other ${stats.coveredAfter} waited a median of ${stats.medianLagAfter} days. The bars show the most recent behaviors, oldest on the left.</p>` : ''}
${latest ? `<section class="today"><span class="meta">Latest brief, ${longDate(latest.date)}</span><h2><a href="briefs/${latest.slug}/">${escape(latest.title)}</a></h2><p>${escape(latest.description)}</p></section>` : ''}
<h2>Open gaps</h2>
<p>Selected commands from published reports. No public Sigma rule fires on them. <a href="behaviors/">See all ${stats.behaviours} behaviors</a>.</p>
<div class="scroll"><table><thead><tr><th scope="col">Reported</th><th scope="col">What it does</th><th scope="col" class="source">Source</th><th scope="col" class="source">First reported</th></tr></thead><tbody>${open.map(({ b, why }) =>
    `<tr><td><a href="behaviors/${b.id}/"><code>${escape(short(b.artifact.raw, 110))}</code></a></td><td>${escape(why)}</td><td class="source">${escape(b.reports[0]!.sourceName)}</td><td class="source">${b.firstReported}</td></tr>`).join('')}</tbody></table></div>
${rest.length ? `<h2>Earlier briefs</h2>${briefList(rest.slice(0, 7))}` : ''}`,
  }
}

function ruleItem(rule: RuleRef, commit: string, extra = ''): string {
  return `<li>${link(ruleUrl(rule, commit), plainTypography(rule.title))}, ${rule.level}, created ${rule.date}, by ${escape(rule.author)}${extra}</li>`
}

const kqlTest = (id: string, { tested, proven }: Translations): string => (!tested ? '' : `<p class="meta">${proven.has(id)
  ? 'Tested: it returned the attack event that SigmaHQ recorded for this rule.'
  : 'Tested: it runs on the Defender table layout. SigmaHQ has no recorded event for this rule.'}</p>`)

/** Translated rules, with a warning where the translation shares the gap. */
function kqlSection({ verdict }: Behaviour, translations: Translations): string {
  const missed = !verdict.hits.length
  const rules = (missed ? [...verdict.depends, ...verdict.near.filter(rule => rule.closeness >= 1)].slice(0, 1) : verdict.hits.slice(0, 3)).filter(rule => translations.kql[rule.id])
  if (!rules.length) return ''
  return `<h2>${missed ? 'The nearest rule in KQL' : 'The same rules in KQL'}</h2><p>For Microsoft Defender XDR, translated from Sigma by <a href="https://github.com/AttackIQ/pySigma-backend-kusto">pySigma</a>. ${missed
    ? `<strong>${verdict.depends.length ? 'Whether it matches is as undecided as the rule itself.' : 'It does not match the text above.'}</strong> A translation has the same gap as its rule, so treat it as a starting point.`
    : 'Check how much it returns on your own data before turning it into an alert.'}</p>${rules.map(rule =>
    `<details><summary>${escape(plainTypography(rule.title))}</summary><pre><code>${escape(translations.kql[rule.id]!)}</code></pre>${kqlTest(rule.id, translations)}</details>`).join('')}`
}

function behaviourPage(b: Behaviour, knowledge: Knowledge, commit: string, since: string | undefined, translations: Translations): Page {
  const { verdict, artifact } = b
  const note = knowledge.program(artifact)
  const telemetry = knowledge.telemetry(artifact)
  const section = (title: string, items: string[]): string => (items.length ? `<h2>${title}</h2><ul>${items.join('')}</ul>` : '')
  const names = { elastic: 'Elastic', splunk: 'Splunk', hearth: 'HEARTH', microsoft: 'Microsoft KQL' }
  const meaning: Record<Outcome, string> = {
    fires: 'At least one public Sigma rule meant for alerting is true for this text.',
    weak: 'Only a hunting rule, or one of low or informational level, is true for this text.',
    depends: 'A rule matches in part. The rest turns on detail the report does not give.',
    silent: 'No public Sigma rule is true for this text.',
    routine: 'No public Sigma rule is true for this text, and none should be. It is an everyday command.',
    inconclusive: 'Nothing matched, but the report shortened the text, so a miss proves nothing.',
  }
  return {
    path: `behaviors/${b.id}/`, title: label(b),
    description: `${meaning[verdict.outcome]} First reported by ${b.reports[0]!.sourceName} on ${longDate(b.firstReported)}.`,
    body: `<div class="article"><h1>${escape(label(b))}</h1>
<pre><code>${escape(artifact.raw)}</code></pre>
<p>${badge(verdict.outcome)} ${meaning[verdict.outcome]}${since ? ` <span class="meta">Verdict unchanged since ${longDate(since)}.</span>` : ''}</p>
${section('Rules that fire', verdict.hits.slice(0, 15).map(rule => ruleItem(rule, commit)))}
${section('Undecided rules', verdict.depends.map(rule => ruleItem(rule, commit, `. Needs ${escape((rule.needs ?? []).join(', '))}`)))}
${section('Nearest rules, and what they want', verdict.near.map(rule => ruleItem(rule, commit, `. ${rule.expected.map(test => `Wants <code>${escape(test.field)}</code> ${test.op} ${test.values.slice(0, 4).map(value => `<code>${escape(value)}</code>`).join(test.every ? ' and ' : ' or ')}${test.values.length > 4 ? ' and more' : ''}`).join('. ')}`)))}
${section('Only under a specific parent process', verdict.underParent.map(rule => ruleItem(rule, commit)))}
${kqlSection(b, translations)}
${note ? `<h2>Program notes</h2><p><strong>Baseline.</strong> ${escape(note.normal)}</p><p><strong>Worth a look.</strong> ${escape(note.odd)} ${link(note.ref, 'Program documentation')}.</p>` : ''}
${telemetry ? `<h2>Where to look</h2><p>${escape(telemetry.what.replace(/^./, c => c.toUpperCase()))}.</p><ul>${telemetry.sources.map(source => `<li>${escape(source)}</li>`).join('')}</ul><p>${escape(telemetry.gap)}</p>` : ''}
${section('Published content that names the same thing', b.related.map(item => `<li>${names[item.source]} ${item.type}: ${link(item.url, plainTypography(item.title))}</li>`))}
${section(plural(b.reports.length, 'Report'), b.reports.map(report => `<li><a href="{root}reports/${report.id}/">${escape(plainTypography(report.title))}</a>, ${escape(report.sourceName)}, ${longDate(report.published)}</li>`))}</div>`,
  }
}

function reportPage(report: ReportRecord, behaviours: Behaviour[]): Page {
  const own = behaviours.filter(b => b.reports.includes(report)).sort(byInterest)
  const tracked = own.filter(b => isTracked(b.artifact))
  const files = own.filter(b => !isTracked(b.artifact))
  const title = plainTypography(report.title)
  return {
    path: `reports/${report.id}/`, title, description: `${tracked.length} behaviors extracted from this ${report.sourceName} report and tested against public Sigma rules.`,
    body: `<h1>${escape(title)}</h1>
<p class="lede">${escape(report.sourceName)}, ${longDate(report.published)}. ${link(report.url, 'Read the original report')}.</p>
<h2>Tested behaviors</h2>${behaviourTable(tracked)}
${report.queries.length ? `<h2>Queries in the report</h2><p>Written by the publisher and available in the original.</p><ul>${report.queries.map(query => `<li>${query.language}: ${escape(plainTypography(query.title))}</li>`).join('')}</ul>` : ''}
${files.length ? `<h2>Paths mentioned</h2><ul>${files.slice(0, 40).map(b => `<li><code>${escape(b.artifact.raw)}</code></li>`).join('')}</ul>` : ''}
${report.cves.length ? `<h2>Vulnerabilities mentioned</h2><p>${report.cves.slice(0, 40).map(cve => link(`https://nvd.nist.gov/vuln/detail/${cve}`, cve)).join(', ')}</p>` : ''}`,
  }
}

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

export async function buildSite(): Promise<void> {
  const [corpus, reports, briefs, ledger, knowledge, site, translations] = await Promise.all([
    loadCorpus(), loadReports(), loadBriefs(), loadLedger(), loadKnowledge(),
    readFile('config/site.json', 'utf8').then(text => JSON.parse(text) as Site), loadTranslations(),
  ])
  const commit = corpus.commits.sigma!
  const behaviours = [...buildBehaviours(reports, new Engine(corpus.rules), corpus).values()]
  const tracked = behaviours.filter(b => isTracked(b.artifact)).sort(byInterest)
  const stats = summarize(tracked, reports, corpus.rules.length)

  await rm(DIST, { recursive: true, force: true })
  await mkdir(path.join(DIST, 'fonts'), { recursive: true })
  const css = await readFile('web/style.css', 'utf8')
  await build({
    entryPoints: ['web/replay.ts', 'web/filter.ts'], bundle: true, minify: true, format: 'esm', target: 'es2022',
    outdir: DIST, logLevel: 'warning',
  })
  const scripts = await Promise.all(['replay.js', 'filter.js'].map(file => readFile(path.join(DIST, file), 'utf8')))
  const assets = createHash('sha256').update(css + scripts.join('')).digest('hex').slice(0, 10)

  const pages: Page[] = [
    home(briefs, tracked, stats, await loadPicks()),
    {
      path: 'briefs/', title: 'Briefs', description: 'Daily threat hunting briefs built from public reporting.',
      body: `<h1>Briefs</h1><p class="lede">One a day, when there is something to say. Also available by <a href="{root}feed.xml">RSS</a>.</p>${briefList(briefs)}`,
    },
    ...briefs.map((brief): Page => ({
      path: `briefs/${brief.slug}/`, title: brief.title, description: brief.description, article: { published: brief.date },
      body: `<article class="article"><p class="meta"><time datetime="${brief.date}">${longDate(brief.date)}</time></p><h1>${escape(brief.title)}</h1>${markdown(brief.body)}</article>`,
    })),
    {
      path: 'behaviors/', title: 'Behaviors', script: 'filter.js',
      description: 'Every tracked attacker behavior with its verdict against public Sigma rules.',
      body: `<h1>Behaviors</h1><p class="lede">Every command, script, registry path and pipe taken from the reports, with its current verdict.</p>
<form id="filters" class="filters" hidden><label>Search<input name="q" type="search" autocomplete="off"></label><label>Verdict<select name="outcome"><option value="">All</option>${OUTCOMES.map(([o]) => `<option value="${o}">${o.replace(/^./, c => c.toUpperCase())}</option>`).join('')}</select></label><label>Platform<select name="platform"><option value="">All</option><option value="windows">Windows</option><option value="linux">Linux</option><option value="macos">macOS</option></select></label><span class="meta" id="shown" role="status"></span></form>
${behaviourTable(tracked, 'behaviors')}`,
    },
    ...tracked.map(b => behaviourPage(b, knowledge, commit, ledger.entries[b.key]?.since, translations)),
    ...reports.map(report => reportPage(report, behaviours)),
    {
      path: 'replay/', title: 'Replay', script: 'replay.js', bodyAttributes: 'data-rules="../api/rules.json" data-kql="../api/kql.json"',
      description: 'Test your own command lines against public Sigma rules, in your browser.',
      body: `<h1>Replay your own</h1><p class="lede">Paste commands, registry paths or pipe names, one per line. The rules are downloaded to this page and evaluated here. Nothing you type is sent anywhere.</p>
<label for="input">Commands<textarea id="input" spellcheck="false" autocapitalize="off">netsh wlan show profile
certutil.exe -f -Enterprise -addstore root C:\\Users\\Public\\a.cer
vssadmin delete shadows /all /quiet</textarea></label>
<div class="run"><button id="run" type="button">Replay</button><span id="status" class="meta" role="status"></span></div><div id="output"></div>
<noscript><p>This page needs JavaScript. The same engine runs from the command line.</p></noscript>`,
    },
    ...await Promise.all(['method', 'about'].map(async (name): Promise<Page> => {
      const source = await readFile(`content/pages/${name}.md`, 'utf8')
      return {
        path: `${name}/`, title: name.replace(/^./, c => c.toUpperCase()),
        description: name === 'method' ? 'How HuntDeck turns a threat report into verdicts against public Sigma rules.' : 'What HuntDeck is, what it is not, and how to use it.',
        body: `<div class="article">${markdown(source)}</div>`,
      }
    })),
    { path: '404.html', title: 'Not found', description: 'This page does not exist.', body: '<h1>Not found</h1><p>This address does not exist. Start from the <a href="{root}">front page</a>.</p>' },
  ]

  const write = async (file: string, body: string): Promise<void> => {
    const target = path.join(DIST, file)
    await mkdir(path.dirname(target), { recursive: true })
    await writeFile(target, body)
  }
  await Promise.all(pages.map(page => write(page.path.endsWith('.html') ? page.path : `${page.path}index.html`, layout(page, site, assets))))
  await Promise.all([
    write('style.css', css),
    write('feed.xml', feed(briefs, site)),
    write('robots.txt', `User-agent: *\nAllow: /\nSitemap: ${site.url}/sitemap.xml\n`),
    write('sitemap.xml', `<?xml version="1.0" encoding="utf-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${pages.filter(page => page.path !== '404.html').map(page => `<url><loc>${site.url}/${page.path}</loc></url>`).join('')}</urlset>\n`),
    write('api/stats.json', JSON.stringify({ updated: ledger.updated, commits: corpus.commits, ...stats })),
    write('api/rules.json', JSON.stringify({ commit, programs: corpus.programs, rules: corpus.rules })),
    write('api/kql.json', JSON.stringify({
      commit, translatedBy: 'pySigma with the Kusto backend, Microsoft XDR pipeline',
      rules: Object.fromEntries(corpus.rules.filter(rule => translations.kql[rule.id]).map(rule => [rule.id, { title: rule.title, author: rule.author, path: rule.path, kql: translations.kql[rule.id], ...(translations.tested && { returnedRecordedEvent: translations.proven.has(rule.id) }) }])),
    })),
    write('api/behaviors.json', JSON.stringify(tracked.map(b => ({
      id: b.id, url: `${site.url}/behaviors/${b.id}/`, kind: b.artifact.kind, platform: b.artifact.platform, text: b.artifact.raw,
      outcome: b.verdict.outcome, firstReported: b.firstReported, reports: b.reports.map(report => report.url),
      rules: b.verdict.hits.map(rule => ({ id: rule.id, title: rule.title, level: rule.level, author: rule.author, date: rule.date })),
    })))),
    copyFile('web/favicon.svg', path.join(DIST, 'favicon.svg')),
    // The previous HuntDeck installed a caching worker. This one removes it.
    copyFile('web/sw.js', path.join(DIST, 'sw.js')),
    copyFile('node_modules/@fontsource-variable/schibsted-grotesk/files/schibsted-grotesk-latin-wght-normal.woff2', path.join(DIST, 'fonts/schibsted.woff2')),
    copyFile('node_modules/@fontsource-variable/spline-sans-mono/files/spline-sans-mono-latin-wght-normal.woff2', path.join(DIST, 'fonts/spline-mono.woff2')),
  ])
  console.log(`site: ${pages.length} pages, ${tracked.length} behaviors, ${briefs.length} briefs`)
}
