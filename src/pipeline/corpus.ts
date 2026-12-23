import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdir, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { promisify } from 'node:util'
import { parse as parseToml } from 'smol-toml'
import { parse as parseYaml, parseAllDocuments } from 'yaml'
import { compileKql } from '../engine/kql.ts'
import type { Published } from '../engine/published.ts'
import { compileRule } from '../engine/sigma.ts'
import type { Node, Rule } from '../engine/types.ts'

const run = promisify(execFile)

export const CORPUS_DIR = '.cache/corpus'

export interface Repository { id: string; name: string; url: string; branch: string; paths: string[]; patterns?: true }

export const REPOSITORIES: Repository[] = [
  { id: 'sigma', name: 'SigmaHQ', url: 'https://github.com/SigmaHQ/sigma', branch: 'master',
    paths: ['rules', 'rules-emerging-threats', 'rules-threat-hunting', 'regression_data'] },
  { id: 'elastic', name: 'Elastic detection-rules', url: 'https://github.com/elastic/detection-rules', branch: 'main',
    paths: ['rules', 'hunting'] },
  { id: 'splunk', name: 'Splunk Security Content', url: 'https://github.com/splunk/security_content', branch: 'develop',
    paths: ['detections/endpoint'] },
  { id: 'hearth', name: 'THOR Collective HEARTH', url: 'https://github.com/THORCollective/HEARTH', branch: 'main',
    paths: ['Flames', 'Embers', 'Alchemy'] },
  // Solutions also holds packages and images, so only the query files are fetched.
  { id: 'microsoft', name: 'Microsoft Sentinel', url: 'https://github.com/Azure/Azure-Sentinel', branch: 'master', patterns: true,
    paths: ['/Detections/**/*.yaml', '/Hunting Queries/**/*.yaml', '/Solutions/*/Analytic Rules/*.yaml', '/Solutions/*/Hunting Queries/*.yaml'] },
]

/** Published content we link to but do not evaluate. */
export interface Reference {
  source: 'elastic' | 'splunk' | 'hearth' | 'microsoft'
  type: 'rule' | 'hunt'
  title: string
  url: string
  techniques: string[]
  /** Lower-case literals taken from the query, used for lookup only. */
  terms: string
}

export interface Corpus {
  commits: Record<string, string>
  rules: Rule[]
  references: Reference[]
  /** Microsoft's own queries that can be tested. */
  microsoft: Published[]
  /** Program names that public Sigma rules key on. */
  programs: string[]
  skipped: number
}

async function* walk(directory: string, extension: RegExp): AsyncGenerator<string> {
  for (const entry of await readdir(directory, { withFileTypes: true }).catch(() => [])) {
    const full = path.join(directory, entry.name)
    if (entry.isDirectory()) yield* walk(full, extension)
    else if (extension.test(entry.name)) yield full
  }
}

/** Sparse, shallow checkouts. `HUNTDECK_CORPUS` may point at existing clones. */
export async function syncCorpus(): Promise<void> {
  await mkdir(CORPUS_DIR, { recursive: true })
  for (const repository of REPOSITORIES) {
    const target = path.join(CORPUS_DIR, repository.id)
    await rm(target, { recursive: true, force: true })
    await run('git', ['clone', '-q', '--depth=1', '--filter=blob:none', '--sparse', '--branch', repository.branch,
      repository.url, target])
    await run('git', ['-C', target, 'sparse-checkout', 'set', ...(repository.patterns ? ['--no-cone'] : []), ...repository.paths], { maxBuffer: 1 << 26 })
    console.log(`corpus: ${repository.name}`)
  }
}

export function programsIn(rules: readonly Rule[]): string[] {
  const names = new Set<string>()
  const visit = (node: Node): void => {
    if (node.k === 'not') return visit(node.of)
    if (node.k !== 'atom') return node.of.forEach(visit)
    if (!/^(?:Parent)?Image$/.test(node.field)) return
    for (const value of node.values) {
      const name = /[\\/]([\w.+-]+)$/.exec(value)?.[1]?.toLowerCase()
      if (name && name.length > 1) names.add(name)
    }
  }
  rules.forEach(rule => visit(rule.ast))
  return [...names].sort()
}

const unique = <T>(values: T[]): T[] => [...new Set(values)]
const techniquesIn = (source: string): string[] => unique(source.match(/\bT\d{4}(?:\.\d{3})?\b/g) ?? [])

async function sigmaRules(root: string): Promise<{ rules: Rule[]; skipped: number }> {
  const rules: Rule[] = []
  let skipped = 0
  for (const folder of ['rules', 'rules-emerging-threats', 'rules-threat-hunting']) {
    for await (const file of walk(path.join(root, folder), /\.yml$/)) {
      const relative = path.relative(root, file).split(path.sep).join('/')
      try {
        const doc = parseAllDocuments(await readFile(file, 'utf8'))[0]
        const rule = compileRule(doc?.toJS(), relative)
        if (rule) rules.push(rule)
      } catch (error) {
        skipped++
        console.warn(`sigma: skipped ${relative}: ${(error as Error).message}`)
      }
    }
  }
  return { rules: rules.sort((a, b) => a.path.localeCompare(b.path)), skipped }
}

async function elasticReferences(root: string): Promise<Reference[]> {
  const out: Reference[] = []
  for (const folder of ['rules', 'hunting']) {
    for await (const file of walk(path.join(root, folder), /\.toml$/)) {
      if (file.includes('_deprecated')) continue
      const source = await readFile(file, 'utf8')
      let doc: Record<string, any>
      try { doc = parseToml(source) } catch { continue }
      const body = folder === 'rules' ? doc.rule : doc.hunt
      const query = [body?.query].flat().filter(Boolean).join('\n')
      if (!body?.name || !query) continue
      out.push({
        source: 'elastic',
        type: folder === 'rules' ? 'rule' : 'hunt',
        title: body.name,
        url: `https://github.com/elastic/detection-rules/blob/main/${path.relative(root, file)}`,
        techniques: folder === 'rules' ? techniquesIn(JSON.stringify(body.threat ?? '')) : techniquesIn(JSON.stringify(body.mitre ?? '')),
        terms: query.toLowerCase(),
      })
    }
  }
  return out
}

async function splunkReferences(root: string): Promise<Reference[]> {
  const out: Reference[] = []
  for await (const file of walk(path.join(root, 'detections/endpoint'), /\.yml$/)) {
    let doc: Record<string, any>
    try { doc = parseYaml(await readFile(file, 'utf8')) } catch { continue }
    if (!doc?.name || !doc.search) continue
    out.push({
      source: 'splunk',
      type: doc.type === 'Hunting' ? 'hunt' : 'rule',
      title: doc.name,
      url: `https://github.com/splunk/security_content/blob/develop/${path.relative(root, file)}`,
      techniques: techniquesIn(JSON.stringify(doc.tags ?? doc.mitre_attack_id ?? '')),
      // `process_certutil` style macros name the program without ".exe".
      terms: String(doc.search).toLowerCase().replace(/`process_(\w+)`/g, '$1.exe'),
    })
  }
  return out
}

async function hearthReferences(root: string): Promise<Reference[]> {
  const out: Reference[] = []
  for (const folder of ['Flames', 'Embers', 'Alchemy']) {
    for await (const file of walk(path.join(root, folder), /^[HBMEA]\d+\.md$/i)) {
      const source = await readFile(file, 'utf8')
      const [, front, body] = /^---\n([\s\S]*?)\n---\n?([\s\S]*)$/.exec(source.replace(/\r/g, '')) ?? []
      if (!front) continue
      let doc: Record<string, any>
      try { doc = parseYaml(front) } catch { continue }
      if (!doc.hypothesis) continue
      out.push({
        source: 'hearth',
        type: 'hunt',
        title: `${doc.id}: ${String(doc.hypothesis).replace(/\s+/g, ' ').trim()}`,
        url: `https://github.com/THORCollective/HEARTH/blob/main/${folder}/${path.basename(file)}`,
        techniques: unique([doc.techniques ?? []].flat().map(String)),
        terms: `${doc.hypothesis} ${body}`.toLowerCase(),
      })
    }
  }
  return out
}

/** Tables that record programs, registry changes, files and scripts on a host. */
const HOST_TABLES = /\b(?:device(?:process|registry|file|imageload|network)?events|securityevent|windowsevent|sysmonevent|syslog)\b/

async function microsoftReferences(root: string): Promise<{ references: Reference[]; queries: Published[] }> {
  const queries: Published[] = []
  const byTitle = new Map<string, Reference>()
  for (const folder of ['Detections', 'Hunting Queries', 'Solutions']) {
    for await (const file of walk(path.join(root, folder), /\.yaml$/)) {
      let doc: Record<string, any>
      try { doc = parseYaml(await readFile(file, 'utf8')) } catch { continue }
      // Comments would let a query match on words it does not test.
      const terms = String(doc?.query ?? '').replace(/(^|\s)\/\/.*$/gm, '$1').toLowerCase()
      if (!doc?.name || !HOST_TABLES.test(terms) || byTitle.has(doc.name)) continue
      const relative = path.relative(root, file).split(path.sep)
      byTitle.set(doc.name, {
        source: 'microsoft',
        type: relative.some(part => part === 'Hunting Queries') ? 'hunt' : 'rule',
        title: String(doc.name).trim(),
        url: `https://github.com/Azure/Azure-Sentinel/blob/master/${relative.map(encodeURIComponent).join('/')}`,
        techniques: techniquesIn(JSON.stringify(doc.relevantTechniques ?? '')),
        terms,
      })
      try {
        const { ast, category, platforms, unseen, counts } = compileKql(String(doc.query))
        const { title, url, type } = byTitle.get(doc.name)!
        if (!unseen.length) queries.push({ title, url, type, category, platforms, ast, ...(counts && { counts: true as const }) })
      } catch { /* it needs more than one event */ }
    }
  }
  return { references: [...byTitle.values()], queries }
}

export async function loadCorpus(base = process.env.HUNTDECK_CORPUS ?? CORPUS_DIR): Promise<Corpus> {
  const commits: Record<string, string> = {}
  for (const { id } of REPOSITORIES) {
    const { stdout } = await run('git', ['-C', path.join(base, id), 'rev-parse', 'HEAD'])
    commits[id] = stdout.trim()
  }
  // Re-parsing several thousand YAML files is slow, so cache by commit and by
  // the code that does the parsing.
  const code = await Promise.all([new URL('../engine/sigma.ts', import.meta.url), new URL('../engine/kql.ts', import.meta.url), new URL(import.meta.url)].map(file => readFile(file)))
  const version = createHash('sha256').update(Buffer.concat(code)).digest('hex').slice(0, 10)
  const key = Object.values(commits).map(commit => commit.slice(0, 10)).join('-')
  const cacheFile = path.join('.cache', `corpus-${version}-${key}.json`)
  const cached = await readFile(cacheFile, 'utf8').catch(() => null)
  if (cached) return JSON.parse(cached) as Corpus

  const { rules, skipped } = await sigmaRules(path.join(base, 'sigma'))
  if (rules.length < 1500) throw new Error(`only ${rules.length} Sigma rules compiled; refusing to publish verdicts`)
  const microsoft = await microsoftReferences(path.join(base, 'microsoft'))
  const references = [
    ...await elasticReferences(path.join(base, 'elastic')),
    ...await splunkReferences(path.join(base, 'splunk')),
    ...await hearthReferences(path.join(base, 'hearth')),
    ...microsoft.references,
  ]
  const corpus: Corpus = { commits, rules, references, microsoft: microsoft.queries, programs: programsIn(rules), skipped }
  await mkdir('.cache', { recursive: true })
  await writeFile(cacheFile, JSON.stringify(corpus))
  return corpus
}
