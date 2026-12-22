import { mkdir, readFile, readdir, unlink, writeFile } from 'node:fs/promises'
import path from 'node:path'
import type { Artifact, Outcome } from '../engine/types.ts'
import type { PublishedQuery } from './report.ts'

/** What HuntDeck keeps from a report: facts and short quotations, never the article. */
export interface ReportRecord {
  id: string
  source: string
  sourceName: string
  title: string
  url: string
  published: string
  summary: string
  techniques: string[]
  cves: string[]
  queries: PublishedQuery[]
  artifacts: Artifact[]
}

export interface LedgerEntry {
  firstReported: string
  outcome: Outcome
  since: string
  history: { date: string; from: Outcome; to: Outcome; rule?: string }[]
}

export interface Ledger {
  updated: string
  commits: Record<string, string>
  /** Fingerprint of the evaluator that produced the verdicts. */
  engine?: string
  entries: Record<string, LedgerEntry>
}

export const DATA = 'data'

const write = async (file: string, body: unknown): Promise<void> => {
  await mkdir(path.dirname(file), { recursive: true })
  await writeFile(file, `${JSON.stringify(body, null, 1)}\n`)
}

const read = async <T>(file: string, fallback: T): Promise<T> => {
  try { return JSON.parse(await readFile(file, 'utf8')) as T } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return fallback
    throw error
  }
}

export async function loadReports(): Promise<ReportRecord[]> {
  const root = path.join(DATA, 'reports')
  const files = (await readdir(root, { recursive: true }).catch(() => [])).filter(file => file.endsWith('.json'))
  const reports = await Promise.all(files.map(file => read<ReportRecord | null>(path.join(root, file), null)))
  return reports.filter(report => report !== null)
    .sort((a, b) => b.published.localeCompare(a.published) || a.id.localeCompare(b.id))
}

const reportFile = ({ published, id }: ReportRecord): string => path.join(DATA, 'reports', published.slice(0, 4), `${id}.json`)

export const saveReport = (report: ReportRecord): Promise<void> => write(reportFile(report), report)
export const deleteReport = (report: ReportRecord): Promise<void> => unlink(reportFile(report))

export const loadSeen = (): Promise<Record<string, string>> => read(path.join(DATA, 'seen.json'), {})
export const saveSeen = (seen: Record<string, string>): Promise<void> => write(
  path.join(DATA, 'seen.json'),
  Object.fromEntries(Object.entries(seen).sort(([a], [b]) => a.localeCompare(b))),
)

export const loadLedger = (): Promise<Ledger> =>
  read(path.join(DATA, 'ledger.json'), { updated: '', commits: {}, entries: {} })
export const saveLedger = (ledger: Ledger): Promise<void> => write(path.join(DATA, 'ledger.json'), {
  ...ledger,
  entries: Object.fromEntries(Object.entries(ledger.entries).sort(([a], [b]) => a.localeCompare(b))),
})

export const slugify = (value: string): string => value
  .normalize('NFKD').replace(/[^\w\s-]/g, '').trim().toLowerCase().replace(/[\s_-]+/g, '-')
  .slice(0, 64).replace(/-[^-]*$/, match => (match.length > 12 ? match : value.length > 64 ? '' : match))
  .replace(/^-|-$/g, '')
