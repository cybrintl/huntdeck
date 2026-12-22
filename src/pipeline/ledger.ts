import { createHash } from 'node:crypto'
import { readFile, readdir } from 'node:fs/promises'
import { artifactKey } from '../engine/extract.ts'
import type { Artifact, RuleHit, Verdict } from '../engine/types.ts'
import { isAlerting, type Engine } from '../engine/verdict.ts'
import type { Corpus } from './corpus.ts'
import { related, type Related } from './related.ts'
import type { Ledger, ReportRecord } from './store.ts'

export interface Behaviour {
  key: string
  /** Stable short identifier used in links. */
  id: string
  artifact: Artifact
  verdict: Verdict
  related: Related[]
  reports: ReportRecord[]
  firstReported: string
  /** Earliest alerting rule that fires today. */
  coveredBy?: RuleHit
  /** Days from first report to that rule. Negative when the rule came first. */
  lag?: number
}

export const daysBetween = (from: string, to: string): number =>
  Math.round((Date.parse(to) - Date.parse(from)) / 86_400_000)

export function shortId(key: string): string {
  let hash = 0xcbf29ce484222325n
  for (const char of key) hash = ((hash ^ BigInt(char.codePointAt(0)!)) * 0x100000001b3n) & 0xffffffffffffffffn
  return hash.toString(36).padStart(13, '0').slice(-10)
}

/** File drops are reported alongside a report but are too disposable to track as gaps. */
export const isTracked = (artifact: Artifact): boolean => artifact.kind !== 'file'

export function buildBehaviours(reports: readonly ReportRecord[], engine: Engine, corpus: Corpus): Map<string, Behaviour> {
  const out = new Map<string, Behaviour>()
  for (const report of [...reports].sort((a, b) => a.published.localeCompare(b.published))) {
    for (const artifact of report.artifacts) {
      const key = artifactKey(artifact)
      const known = out.get(key)
      if (known) {
        if (!known.reports.includes(report)) known.reports.push(report)
        continue
      }
      const verdict = engine.judge(artifact)
      const behaviour: Behaviour = {
        key, id: shortId(key), artifact, verdict,
        related: verdict.outcome === 'fires' ? [] : related(artifact, corpus.references),
        reports: [report],
        firstReported: report.published,
      }
      const first = verdict.hits.filter(isAlerting).sort((a, b) => a.date.localeCompare(b.date))[0]
      if (first) {
        behaviour.coveredBy = first
        behaviour.lag = daysBetween(report.published, first.date)
      }
      out.set(key, behaviour)
    }
  }
  return out
}

export interface Transition { key: string; from: Verdict['outcome']; to: Verdict['outcome']; rule?: string }

export async function engineVersion(): Promise<string> {
  const folder = new URL('../engine/', import.meta.url)
  const files = await Promise.all((await readdir(folder)).sort().map(file => readFile(new URL(file, folder))))
  return createHash('sha256').update(Buffer.concat(files)).digest('hex').slice(0, 12)
}

/**
 * Records verdicts that changed since the previous run. When the evaluator
 * itself changed, differences are corrections of ours and not news about
 * Sigma, so they are adopted without a history entry.
 */
export function updateLedger(ledger: Ledger, behaviours: Map<string, Behaviour>, corpus: Corpus, today: string, engine?: string): Transition[] {
  const corrected = ledger.engine !== engine
  const transitions: Transition[] = []
  for (const [key, behaviour] of behaviours) {
    if (!isTracked(behaviour.artifact)) continue
    const outcome = behaviour.verdict.outcome
    const entry = ledger.entries[key]
    if (!entry) {
      ledger.entries[key] = { firstReported: behaviour.firstReported, outcome, since: today, history: [] }
    } else if (entry.outcome !== outcome && corrected) {
      entry.outcome = outcome
      entry.since = today
    } else if (entry.outcome !== outcome) {
      const rule = behaviour.coveredBy?.id
      transitions.push({ key, from: entry.outcome, to: outcome, ...(rule && { rule }) })
      entry.history.push({ date: today, from: entry.outcome, to: outcome, ...(rule && { rule }) })
      entry.outcome = outcome
      entry.since = today
    }
  }
  // A key disappears when extraction improves; stale entries would inflate counts.
  for (const key of Object.keys(ledger.entries)) if (!behaviours.has(key)) delete ledger.entries[key]
  ledger.updated = today
  ledger.commits = corpus.commits
  if (engine) ledger.engine = engine
  return transitions
}

export interface Stats {
  reports: number
  sources: number
  behaviours: number
  outcomes: Record<Verdict['outcome'], number>
  /** Among covered behaviours: rule existed on publication day, or came later. */
  coveredBefore: number
  coveredAfter: number
  medianLagAfter: number | null
  rules: number
}

export function summarize(behaviours: Iterable<Behaviour>, reports: readonly ReportRecord[], rules: number): Stats {
  const tracked = [...behaviours].filter(behaviour => isTracked(behaviour.artifact))
  const outcomes = { fires: 0, weak: 0, depends: 0, silent: 0, routine: 0, inconclusive: 0 }
  for (const behaviour of tracked) outcomes[behaviour.verdict.outcome]++
  const later = tracked.flatMap(b => (b.lag !== undefined && b.lag > 0 ? [b.lag] : [])).sort((a, b) => a - b)
  return {
    reports: reports.length,
    sources: new Set(reports.map(report => report.source)).size,
    behaviours: tracked.length,
    outcomes,
    coveredBefore: tracked.filter(b => b.lag !== undefined && b.lag <= 0).length,
    coveredAfter: later.length,
    medianLagAfter: later.length ? later[Math.floor(later.length / 2)]! : null,
    rules,
  }
}
