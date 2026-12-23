import { readFile, readdir, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { availableParallelism } from 'node:os'
import { isMainThread, parentPort, Worker, workerData } from 'node:worker_threads'
import { gunzipSync, gzipSync } from 'node:zlib'
import { programOf } from '../engine/events.ts'
import type { Artifact } from '../engine/types.ts'
import { loadParts } from '../pipeline/knowledge.ts'
import { partId, triage } from '../triage/assess.ts'
import { buildBaseline, commandKey, type Baseline, type ProcessStart } from '../triage/baseline.ts'
import { readEvents } from '../triage/alert.ts'
import { tell } from '../triage/story.ts'
import { readDesk } from './open.ts'
import { none, sum, total, type Accuracy, type Counts } from '../triage/score.ts'
import type { Match } from '../triage/precedent.ts'

/**
 * Accuracy, measured and not claimed. Each normal machine is judged with a
 * baseline built from the other machines, and each attacker command without
 * the reports it came from, so nothing is graded on what it has already seen.
 */
export const BASELINE = 'data/baseline.json'
const SAMPLE = 'data/normal-sample.jsonl.gz'
/** Attacks that were simulated and recorded, one JSON array of process events each. */
const RECORDINGS = 'data/recordings.json.gz'
export const ACCURACY = 'data/accuracy.json'

/** What the answers must never fall below. A change that does fails the build. */
const LIMITS = { normalSerious: 0.004, normalRecognized: 0.7, attacksFlagged: 0.78, attacksCalledNormal: 0.006, recordingsFlagged: 0.6 }

interface Sample extends ProcessStart { machine: number }
const windows = (raw: string, name: string): Artifact => ({ kind: 'command', platform: 'windows', raw, program: /\.\w+$/.test(name) ? name : `${name}.exe` })

/** Reads process logs, one JSON Lines file for each machine, and writes the baseline and the test sample. */
export async function writeBaseline(directory: string): Promise<void> {
  const files = (await readdir(directory)).filter(file => file.endsWith('.jsonl')).sort()
  const anonymous = (text: string): string => text.replace(/\\Users\\[^\\\s"]+/gi, '\\Users\\user')
  const machines = await Promise.all(files.map(async file => ({
    name: file.replace('.jsonl', ''),
    starts: (await readFile(path.join(directory, file), 'utf8')).split('\n').filter(Boolean).map(line => JSON.parse(line) as Record<string, string | number>)
      .filter(event => event.id === 1 && event.CommandLine).map((event): ProcessStart => ({ command: anonymous(String(event.CommandLine)), image: anonymous(String(event.Image ?? '')), parent: anonymous(String(event.ParentImage ?? '').replace(/^-$/, '')) })),
  })))
  const baseline = buildBaseline('https://github.com/NextronSystems/evtx-baseline (Apache-2.0), release v0.8.5', machines)
  for (const part of await loadParts()) {
    const match = new RegExp(part.match, 'i')
    const where = part.in && new RegExp(`^(?:${part.in})(?:\\.exe)?$`, 'i')
    baseline.parts[partId(part)] = machines.reduce((mask, { starts }, i) => (starts.some(start => match.test(start.command) && (!where || where.test(programOf(`"${start.image}"`)))) ? mask | (1 << i) : mask), 0)
  }
  await writeFile(BASELINE, `${JSON.stringify(baseline)}\n`)
  const sample = machines.flatMap(({ starts }, machine) => {
    const seen = new Set<string>()
    // Every third different command. The rest would only add time.
    return starts.filter(start => { const key = `${commandKey(start.command)}|${start.parent}`; return !seen.has(key) && seen.add(key) && seen.size % 3 === 0 }).map((start): Sample => ({ machine, ...start }))
  })
  await writeFile(SAMPLE, gzipSync(sample.map(item => JSON.stringify(item)).join('\n'), { level: 9 }))
  console.log(`baseline: ${machines.length} machines, ${baseline.starts} process starts, ${Object.keys(baseline.programs).length} programs, ${sample.length} commands to measure with`)
}

/** One share of the work. The engine is slow to build and quick to use, so threads pay off. */
async function part(share: number, of: number): Promise<{ machines: Counts[]; attacks: Counts; recordings: Counts; missed: string[] }> {
  const desk = await readDesk()
  const baseline = desk.baseline as Baseline
  const machines = baseline.machines.map(none)
  const missed: string[] = []
  const samples = gunzipSync(await readFile(SAMPLE)).toString().split('\n').map(line => JSON.parse(line) as Sample)
  const everyone = 2 ** baseline.machines.length - 1
  for (let i = share; i < samples.length; i += of) {
    const { machine, command, image, parent } = samples[i]!
    const { level } = triage(windows(command, programOf(`"${image}"`)), { ...desk, mask: everyone & ~(1 << machine) }, parent, image)
    machines[machine]![level]++
    if (level === 'serious') missed.push(`normal, called serious: ${command.slice(0, 160)}`)
  }
  const attacks = none()
  const items = (JSON.parse(await readFile('dist/api/behaviors.json', 'utf8')) as { id: string }[]).map(({ id }) => desk.item(id)!).filter(item => item.kind === 'command' && item.platform === 'windows' && item.outcome !== 'inconclusive' && item.outcome !== 'routine')
  for (let i = share; i < items.length; i += of) {
    const item = items[i]!
    const own = new Set(item.reports)
    const find = (raw: string, program?: string): Match[] => desk.precedents.find(raw, program, 8).filter(match => match.id !== item.id && desk.item(match.id)!.reports.some(url => !own.has(url))).slice(0, 3)
    const { level } = triage(windows(item.text, item.program ?? ''), { ...desk, precedents: { find } })
    attacks[level]++
    if (level === 'normal') missed.push(`attack, called normal: ${item.text.slice(0, 160)}`)
  }
  const recordings = none()
  const recorded = JSON.parse(gunzipSync(await readFile(RECORDINGS)).toString()) as { name: string; events: unknown[] }[]
  for (let i = share; i < recorded.length; i += of) recordings[(await tell(readEvents(JSON.stringify(recorded[i]!.events)), desk)).level]++
  return { machines, attacks, recordings, missed }
}

export async function measureAccuracy(): Promise<void> {
  const of = Math.min(4, availableParallelism())
  const shares = await Promise.all(Array.from({ length: of }, (_, share) => new Promise<Awaited<ReturnType<typeof part>>>((resolve, reject) => {
    new Worker(new URL('../../bin/measure-worker.mjs', import.meta.url), { workerData: { share, of } }).once('message', resolve).once('error', reject)
  })))
  const names = (JSON.parse(await readFile(BASELINE, 'utf8')) as Baseline).machines
  const machines = names.map((name, i) => ({ name, counts: sum(shares.map(share => share.machines[i]!)) }))
  const normal = sum(machines.map(machine => machine.counts))
  const attacks = sum(shares.map(share => share.attacks))
  const recordings = sum(shares.map(share => share.recordings))
  const accuracy: Accuracy = { measured: new Date().toISOString().slice(0, 10), machines, normal, attacks, recordings }
  await writeFile(ACCURACY, `${JSON.stringify(accuracy, null, 1)}\n`)
  const share = (n: number, all: Counts): number => n / total(all)
  const checks: [name: string, value: number, limit: number, atLeast: boolean][] = [
    ['normal commands called serious', share(normal.serious, normal), LIMITS.normalSerious, false],
    ['normal commands recognized', share(normal.normal, normal), LIMITS.normalRecognized, true],
    ['attacker commands flagged', share(attacks.serious + attacks.check, attacks), LIMITS.attacksFlagged, true],
    ['attacker commands called normal', share(attacks.normal, attacks), LIMITS.attacksCalledNormal, false],
    ['recorded attacks flagged', share(recordings.serious + recordings.check, recordings), LIMITS.recordingsFlagged, true],
  ]
  for (const line of shares.flatMap(item => item.missed)) console.log(line)
  let failed = 0
  for (const [name, value, limit, atLeast] of checks) {
    const ok = atLeast ? value >= limit : value <= limit
    if (!ok) failed++
    console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}: ${(value * 100).toFixed(2)}% (limit ${atLeast ? 'at least' : 'at most'} ${(limit * 100).toFixed(1)}%)`)
  }
  if (failed) throw new Error('the answers got worse than the limits in src/cli/measure.ts allow')
}

if (!isMainThread && workerData?.of) parentPort!.postMessage(await part(workerData.share, workerData.of))
