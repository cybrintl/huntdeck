import { parseAllDocuments } from 'yaml'
import { compileRule } from '../engine/sigma.ts'
import { compileKql, looksLikeKql, splitQueries } from '../engine/kql.ts'
import { Engine, isAlerting } from '../engine/verdict.ts'
import type { Artifact, Level, Outcome, Platform, Rule } from '../engine/types.ts'

/** Tests someone's own KQL queries or Sigma rules against commands from real attacks. */
export interface OwnRule {
  rule?: Rule
  title: string
  problem?: string
  /** Something to know about a rule that was tested. */
  note?: string
}

/** KQL often covers every system. A Sigma rule names one. */
const platforms = new WeakMap<Rule, Platform[]>()

function fromKql(query: string, id: string, title: string, extra: { author?: string; level?: string; techniques?: string[]; hunt?: boolean } = {}): OwnRule {
  try {
    const { ast, category, platforms: systems, unseen, counts } = compileKql(query)
    const level = String(extra.level ?? '').toLowerCase() as Level
    const rule: Rule = {
      id, title, author: extra.author ?? 'You', level: ['informational', 'low', 'medium', 'high', 'critical'].includes(level) ? level : 'medium',
      status: '', date: '', modified: '', set: extra.hunt ? 'hunting' : 'core', path: '', platform: systems[0]!, category, techniques: extra.techniques ?? [], ast,
    }
    platforms.set(rule, systems)
    const note = [
      unseen.length ? `It also filters on ${unseen.slice(0, 3).join(', ')}, which reports do not show.` : '',
      counts ? 'It then counts or groups events. Only the filter was tested.' : '',
    ].filter(Boolean).join(' ')
    return { rule, title, ...(note && { note }) }
  } catch (error) { return { title, problem: (error as Error).message } }
}

/** A Microsoft Sentinel rule file holds KQL in its `query` field. */
function fromSentinel(source: string, name: string): OwnRule[] {
  return parseAllDocuments(source).flatMap((document, i) => {
    const doc = document.errors.length ? null : document.toJS() as Record<string, any> | null
    if (typeof doc?.query !== 'string') return []
    return [fromKql(doc.query, String(doc.id ?? `${name}#${i}`), String(doc.name ?? name), { author: doc.metadata?.author?.name ?? 'You', level: doc.severity, hunt: !doc.severity, techniques: Array.isArray(doc.relevantTechniques) ? doc.relevantTechniques.map(String) : [] })]
  })
}

const ID = /\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b/gi

/** Accepts KQL, Sentinel rule files, Sigma files, or any text that names public rules by ID. */
export function readRules(source: string, library: ReadonlyMap<string, Rule>, name = 'pasted text'): OwnRule[] {
  if (!/^\s*detection\s*:/m.test(source)) {
    if (/^query\s*:/m.test(source)) { const found = fromSentinel(source, name); if (found.length) return found }
    if (looksLikeKql(source)) return splitQueries(source).map(({ title, text }, i) => fromKql(text, `${name}#${i}`, title ?? (i ? `${name}, query ${i + 1}` : name)))
    return [...new Set(source.toLowerCase().match(ID) ?? [])].map(id => {
      const rule = library.get(id)
      return rule ? { rule, title: rule.title } : { title: id, problem: 'No public rule that HuntDeck can test has this ID.' }
    })
  }
  return parseAllDocuments(source).flatMap((document, i): OwnRule[] => {
    if (document.errors?.length) return [{ title: name, problem: `The YAML cannot be read: ${document.errors[0]!.message.split('\n')[0]}` }]
    const doc = document.toJS() as Record<string, any> | null
    if (!doc || typeof doc !== 'object') return []
    const title = String(doc.title ?? name)
    if (doc.correlation) return [{ title, problem: 'Correlation rules need several events and are not tested.' }]
    if (!doc.detection || !doc.logsource) return [{ title, problem: 'This has no detection or logsource section.' }]
    try {
      const rule = compileRule(doc, name)
      if (rule) return [{ rule: { ...rule, id: rule.id || `${name}#${i}`, author: doc.author ? rule.author : 'You' }, title }]
      const source = [doc.logsource.product, doc.logsource.category ?? doc.logsource.service].filter(Boolean).join(' ')
      return [{ title, problem: /^(?:deprecated|unsupported)$/.test(doc.status) ? `The rule is marked ${doc.status}.` : `HuntDeck has no commands for this log source (${source || 'none given'}).` }]
    } catch (error) { return [{ title, problem: (error as Error).message }] }
  })
}

export interface Attack { id: string; artifact: Artifact; outcome: Outcome; rules: string[] }
export interface Suggestion { id: string; adds: number }
export interface RulesReport {
  /** Attack IDs per rule ID. */
  catches: Map<string, string[]>
  caught: string[]
  /** Caught by these rules and by no public alerting rule. */
  unique: string[]
  suggestions: Suggestion[]
}

/** Repeatedly takes the rule that adds most, given what is already covered. */
export function nextRules(attacks: readonly Attack[], covered: ReadonlySet<string>, alerting: ReadonlySet<string>, limit = 10): Suggestion[] {
  const open = new Map<string, Set<string>>()
  for (const attack of attacks) {
    if (covered.has(attack.id)) continue
    for (const id of attack.rules) if (alerting.has(id)) open.set(id, (open.get(id) ?? new Set()).add(attack.id))
  }
  const out: Suggestion[] = []
  while (out.length < limit) {
    let best = ''
    for (const [id, set] of open) if (set.size > (open.get(best)?.size ?? 0) || (set.size && set.size === open.get(best)?.size && id < best)) best = id
    const taken = open.get(best)
    if (!taken?.size) break
    out.push({ id: best, adds: taken.size })
    open.delete(best)
    for (const set of open.values()) for (const id of taken) set.delete(id)
  }
  return out
}

export function checkRules(own: readonly Rule[], attacks: readonly Attack[], library: ReadonlyMap<string, Rule>): RulesReport {
  const engine = new Engine(own.flatMap(rule => (platforms.get(rule) ?? [rule.platform]).map(platform => ({ ...rule, platform }))))
  const catches = new Map<string, string[]>(own.map(rule => [rule.id, []]))
  const alerting = new Set(own.filter(isAlerting).map(rule => rule.id))
  const caught: string[] = []
  for (const attack of attacks) {
    const hits = engine.judge(attack.artifact).hits
    for (const hit of hits) catches.get(hit.id)?.push(attack.id)
    if (hits.some(hit => alerting.has(hit.id))) caught.push(attack.id)
  }
  const open = new Set(attacks.filter(attack => attack.outcome !== 'fires').map(attack => attack.id))
  const publicAlerting = new Set([...library.values()].filter(isAlerting).map(rule => rule.id))
  return { catches, caught, unique: caught.filter(id => open.has(id)), suggestions: nextRules(attacks, new Set(caught), publicAlerting) }
}
