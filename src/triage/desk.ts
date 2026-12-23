import { Extractor } from '../engine/extract.ts'
import { Engine } from '../engine/verdict.ts'
import type { Published } from '../engine/published.ts'
import type { Outcome, Rule } from '../engine/types.ts'
import type { ProgramNote, TelemetryNote } from '../pipeline/knowledge.ts'
import { partId, type Desk, type Part, type Precedent } from './assess.ts'
import type { Baseline } from './baseline.ts'
import { Precedents, type Reported } from './precedent.ts'

/** The files under `api/` that answer an alert. The page, the command line and the server all load these. */
export interface LibraryItem extends Reported { outcome: Outcome; firstReported: string; source: string; reports: string[]; titles: string[] }
export interface DeskFiles {
  rules: { commit: string; programs: string[]; rules: Rule[] }
  behaviors: LibraryItem[]
  parts: Part[]
  microsoft: { queries: Published[] }
  baseline: Baseline
  notes: { programs: Record<string, ProgramNote>; telemetry: Record<string, TelemetryNote>; sigmaOnly: string[] }
}
export const DESK_FILES = ['rules', 'behaviors', 'parts', 'microsoft', 'baseline', 'notes'] as const

export interface OpenDesk extends Desk { baseline: Baseline; vocabulary: Extractor; commit: string; notes: DeskFiles['notes']; reportsOf(id: string): Precedent[]; item(id: string): LibraryItem | undefined }

export function openDesk({ rules, behaviors, parts, microsoft, baseline, notes }: DeskFiles, engine = new Engine(rules.rules)): OpenDesk {
  const byId = new Map(behaviors.map(item => [item.id, item]))
  return {
    engine, precedents: new Precedents(behaviors), microsoft: microsoft.queries, baseline, notes, commit: rules.commit, programs: notes.programs,
    parts: measure(parts, behaviors, baseline), vocabulary: new Extractor(rules.programs), item: id => byId.get(id),
    reportsOf: id => { const item = byId.get(id); return item ? [{ title: item.titles[0]!, source: item.source, date: item.firstReported, url: item.reports[0]! }] : [] },
  }
}

/** Adds to each note how many reports and how many normal machines show it. */
export function measure(parts: readonly Part[], library: readonly Pick<LibraryItem, 'kind' | 'text' | 'reports'>[], baseline: Baseline): Part[] {
  return parts.map(part => {
    if (part.attacks !== undefined) return part
    const where = part.in ? new RegExp(`(?:^|[\\s"'\\\\/])(?:${part.in})(?:\\.exe)?(?=$|[\\s"'])`, 'i') : null
    const match = new RegExp(part.match, 'i')
    const reports = new Set(library.filter(item => item.kind === 'command' && (!where || where.test(item.text)) && match.test(item.text)).flatMap(item => item.reports))
    const normal = baseline.parts[partId(part)]
    return { ...part, attacks: reports.size, ...(normal !== undefined && { normal }) }
  })
}
