import { daysBetween, isTracked, summarize, type Behaviour, type Transition } from '../pipeline/ledger.ts'
import type { ReportRecord } from '../pipeline/store.ts'
import { salience, type Edition } from './compose.ts'

export interface PastBrief { date: string; type: Edition['type']; reports: string[]; programs: string[] }

const FRESH_DAYS = 10
const PROGRAM_REST_DAYS = 90
const NORMAL_REST_DAYS = 240
const TUESDAY = 2
const FRIDAY = 5

/**
 * Chooses what is worth a reader's time today, or nothing. In order: a gap
 * that closed, the Friday count, the Tuesday comparison with clean machines, a
 * fresh report, an older report, a program seen in several reports. There is no filler edition.
 */
export function chooseEdition(input: {
  today: string
  reports: readonly ReportRecord[]
  behaviours: Map<string, Behaviour>
  transitions: readonly Transition[]
  past: readonly PastBrief[]
  rules: number
  /** Programs that enough clean machines ran to say what is normal. */
  known?: ReadonlySet<string>
}): Edition | null {
  const { today, reports, behaviours, transitions, past, rules, known } = input
  const all = [...behaviours.values()].filter(b => isTracked(b.artifact))

  const closed = transitions.filter(t => t.to === 'fires').map(t => behaviours.get(t.key)!)
  if (closed.length) return { type: 'closure', behaviours: closed }

  const lastReview = past.find(brief => brief.type === 'review')
  if (new Date(`${today}T00:00:00Z`).getUTCDay() === FRIDAY && all.length >= 20 &&
    (!lastReview || daysBetween(lastReview.date, today) >= 6)) {
    const programs = new Map<string, number>()
    for (const { artifact } of all) if (artifact.program) programs.set(artifact.program, (programs.get(artifact.program) ?? 0) + 1)
    return {
      type: 'review',
      stats: summarize(all, reports, rules),
      open: all.filter(b => b.verdict.outcome === 'silent').sort((a, b) => a.firstReported.localeCompare(b.firstReported))
        .filter(b => salience(b) >= 4),
      busiest: [...programs].filter(([, total]) => total > 1).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])),
    }
  }

  const comparison = compareProgram(all, known, past, today)
  if (comparison && new Date(`${today}T00:00:00Z`).getUTCDay() === TUESDAY && !past.some(brief => brief.type === 'normal' && daysBetween(brief.date, today) < 6)) return comparison

  // One command and no technique or CVE is usually advice, not an intrusion.
  const used = new Set(past.flatMap(brief => brief.reports))
  const scored = reports.filter(report => !used.has(report.id)).map(report => {
    const own = all.filter(b => b.reports.includes(report))
    const gaps = own.filter(b => b.verdict.outcome === 'silent' || b.verdict.outcome === 'depends').length
    // A second report of the same behaviour is weaker news than the first.
    const fresh = own.filter(b => b.reports[0] === report).length
    const evidence = own.length >= 3 || report.techniques.length > 0 || report.cves.length > 0
    return { report, own, gaps, evidence, score: Math.max(0, ...own.map(salience)) * 2 + gaps * 2 + Math.min(own.length, 6) + fresh * 0.1 }
  }).filter(({ own, gaps, evidence }) => evidence && (gaps >= 1 || own.length >= 3))

  const recent = scored.filter(({ report }) => daysBetween(report.published, today) <= FRESH_DAYS)
    .sort((a, b) => b.score - a.score || b.report.published.localeCompare(a.report.published))[0]
  if (recent) return { type: 'report', report: recent.report, behaviours: recent.own }

  const older = scored.filter(({ gaps }) => gaps >= 1)
    .sort((a, b) => b.score - a.score || b.report.published.localeCompare(a.report.published))[0]
  if (older) return { type: 'backlog', report: older.report, behaviours: older.own }

  if (comparison) return comparison

  const resting = new Set(past.filter(brief => brief.type === 'program' && daysBetween(brief.date, today) < PROGRAM_REST_DAYS)
    .flatMap(brief => brief.programs))
  const byProgram = Map.groupBy(all.filter(b => b.artifact.program), b => b.artifact.program!)
  const program = [...byProgram]
    .filter(([name, items]) => !resting.has(name) && items.length >= 3 && new Set(items.flatMap(b => b.reports)).size >= 2)
    .sort((a, b) => b[1].length - a[1].length || a[0].localeCompare(b[0]))[0]
  return program ? { type: 'program', program: program[0], behaviours: program[1] } : null
}

/** The program with the most reports that has not had its article yet. */
function compareProgram(all: readonly Behaviour[], known: ReadonlySet<string> | undefined, past: readonly PastBrief[], today: string): Edition | null {
  if (!known) return null
  const resting = new Set(past.filter(brief => brief.type === 'normal' && daysBetween(brief.date, today) < NORMAL_REST_DAYS).flatMap(brief => brief.programs))
  const [best] = [...Map.groupBy(all.filter(b => b.artifact.kind === 'command' && b.artifact.program && b.verdict.outcome !== 'routine'), b => b.artifact.program!)]
    .map(([program, items]) => ({ program, items, reports: new Set(items.flatMap(b => b.reports)).size }))
    .filter(({ program, reports }) => known.has(program) && !resting.has(program) && reports >= 5)
    .sort((a, b) => b.reports - a.reports || a.program.localeCompare(b.program))
  return best ? { type: 'normal', program: best.program, behaviours: best.items } : null
}
