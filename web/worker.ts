import { checkLog, readLog, type LogEntry, type LogReport } from '../src/checks/logs.ts'
import { normality, type Baseline } from '../src/triage/baseline.ts'
import { shape } from '../src/engine/shape.ts'
import { Engine } from '../src/engine/verdict.ts'
import type { Platform } from '../src/engine/types.ts'
import type { Known, RuleBundle } from './shared.ts'

/** Checks a log away from the page, so the page stays responsive on large files. */
export interface Job { api: string; version: string; data: ArrayBuffer; platform: Platform | '' }
export type Update = { progress: string } | { error: string } | { report: LogReport; rows: number; columns: string[]; commit: string }

const say = (update: Update): void => (self as unknown as Worker).postMessage(update)
let ready: Promise<{ engine: Engine; known: Map<string, string>; isNormal: (entry: LogEntry) => boolean; commit: string }> | undefined

const prepare = ({ api, version }: Job) => (ready ??= Promise.all(['rules.json', 'behaviors.json', 'baseline.json'].map(async file => {
  const response = await fetch(`${api}${file}${version}`)
  if (!response.ok) throw new Error(`${file} returned HTTP ${response.status}`)
  return response.json()
})).then(([bundle, behaviors, baseline]: [RuleBundle, Known[], Baseline] | any[]) => {
  const known = new Map<string, string>()
  for (const b of behaviors as Known[]) {
    const text = shape(b.text)
    // A short shape such as `cmd /c *` says too little to call it the same command.
    if (b.outcome !== 'routine' && b.outcome !== 'inconclusive' && text.replaceAll('*', '').length >= 12) known.set(`${b.kind}:${text}`, b.id)
  }
  const isNormal = ({ artifact, image, parent }: LogEntry): boolean => {
    if (artifact.kind !== 'command' || artifact.platform !== 'windows') return false
    const { same, usual, misplaced, strangeParent, strangeOptions } = normality(baseline as Baseline, { command: artifact.raw, image, parent })
    return !misplaced && !strangeParent && !strangeOptions && (same > 0 || usual)
  }
  return { isNormal, engine: new Engine(bundle.rules), known, commit: bundle.commit as string }
}).catch(error => { ready = undefined; throw error }))

/** PowerShell writes UTF-16 by default, with or without a byte order mark. */
function decode(data: ArrayBuffer): string {
  const bytes = new Uint8Array(data)
  const wide = (bytes[0] === 0xff && bytes[1] === 0xfe) || (bytes.length > 3 && bytes[0] !== 0 && bytes[1] === 0 && bytes[3] === 0)
  return new TextDecoder(wide ? 'utf-16le' : bytes[0] === 0xfe && bytes[1] === 0xff ? 'utf-16be' : 'utf-8').decode(data)
}

self.addEventListener('message', async (event: MessageEvent<Job>) => {
  try {
    say({ progress: 'Loading rules' })
    const { engine, known, isNormal, commit } = await prepare(event.data)
    say({ progress: 'Reading the log' })
    const log = readLog(decode(event.data.data), event.data.platform)
    if (!log.entries.length) throw new Error(log.rows
      ? 'No command lines found. The file needs a column with command lines, for example CommandLine or ProcessCommandLine.' : 'The file is empty.')
    const report = checkLog(log.entries, engine, known, isNormal, share => say({ progress: `Checking, ${Math.round(share * 100)}%` }))
    say({ report, rows: log.rows, columns: log.columns, commit })
  } catch (error) { say({ error: (error as Error).message }) }
})
