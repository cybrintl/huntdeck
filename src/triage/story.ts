import type { LogEntry } from '../checks/logs.ts'
import { programOf } from '../engine/events.ts'
import { defang } from '../toolbox.ts'
import { HEADLINE, triage, type Desk, type Level, type Precedent, type Triage } from './assess.ts'
import { commandKey } from './baseline.ts'

/** What happened around an alert: every process of an export, as a tree, with the ordinary ones folded away. */
export interface Step { entry: LogEntry; result: Triage; children: Step[]; hidden: number }
export interface Story { roots: Step[]; flagged: Step[]; total: number; quiet: number; hosts: string[]; users: string[]; level: Level; from: string; to: string; linked: boolean }

export const RANK: Record<Level, number> = { serious: 0, check: 1, unknown: 2, normal: 3 }
const flagged = (step: Step): boolean => RANK[step.result.level] < 2

/** Sorts what each product writes as a time. An unreadable one keeps its place. */
const order = (time: string): number => { const n = Date.parse(/^\d{4}-\d\d-\d\d \d/.test(time) ? time.replace(' ', 'T') : time); return Number.isNaN(n) ? 0 : n }

export async function tell(entries: readonly LogEntry[], desk: Desk, pause?: (share: number) => Promise<void>): Promise<Story> {
  const cache = new Map<string, Triage>()
  const steps: Step[] = []
  const sorted = [...entries].sort((a, b) => order(a.time) - order(b.time))
  for (const [i, entry] of sorted.entries()) {
    const { artifact, parent, image } = entry
    // The same command with other numbers gets the same answer.
    const key = `${artifact.kind}|${artifact.kind === 'command' ? commandKey(artifact.raw) : artifact.raw}|${parent.toLowerCase()}|${image.toLowerCase()}`
    let result = cache.get(key)
    if (!result) { cache.set(key, result = triage(artifact, desk, parent, image)); if (pause && cache.size % 10 === 0) await pause(i / sorted.length) }
    steps.push({ entry, result: { ...result, artifact }, children: [], hidden: 0 })
  }
  // A process ID is used again later, so the parent is the last process with that ID before this one.
  const last = new Map<string, Step>()
  const roots: Step[] = []
  let linked = false
  for (const step of steps) {
    const { host, pid, ppid, artifact } = step.entry
    const owner = artifact.kind === 'command' ? ppid : pid
    const parent = owner && owner !== '-' ? last.get(`${host}|${owner}`) : undefined
    if (parent && parent !== step) { parent.children.push(step); linked = true } else roots.push(step)
    if (artifact.kind === 'command' && pid) last.set(`${host}|${pid}`, step)
  }
  const bad = steps.filter(flagged)
  // Kept: what stands out, how it came to run, and what it started.
  const keep = (step: Step, below: boolean): Step | null => {
    const own = flagged(step)
    const children = step.children.flatMap(child => keep(child, below || own) ?? [])
    const plain = step.result.level === 'normal'
    if (!own && !children.length && (!below || plain)) return null
    return { ...step, children, hidden: step.children.length - children.length }
  }
  const kept = roots.flatMap(root => keep(root, false) ?? [])
  const count = (list: Step[]): number => list.reduce((n, step) => n + 1 + count(step.children), 0)
  const times = steps.map(step => step.entry.time).filter(Boolean)
  const distinct = (pick: (step: Step) => string): string[] => [...new Set((bad.length ? bad : steps).map(pick).filter(Boolean))]
  return {
    roots: kept, flagged: bad, total: steps.length, quiet: steps.length - count(kept), linked,
    hosts: distinct(step => step.entry.host), users: distinct(step => step.entry.user), from: times[0] ?? '', to: times.at(-1) ?? '',
    level: bad.reduce<Level>((worst, step) => (RANK[step.result.level] < RANK[worst] ? step.result.level : worst), steps.every(step => step.result.level === 'normal') ? 'normal' : 'unknown'),
  }
}

export const STORY: Record<Level, string> = {
  serious: 'Something here needs an answer today', check: 'A few steps are worth a look', unknown: 'Nothing stands out, but some of it is unknown', normal: 'Nothing stands out in these processes',
}
/** Said when nothing was found, because a quiet log is not a clean computer. */
export const BLIND = 'Process logs do not show everything. Code that runs inside a program that is already open, such as an injected agent, leaves no process event. If the alert was about memory, network or a sign-in, look there too.'

/** Findings that differ, the worst first. */
export function distinctSteps(steps: readonly Step[]): Step[] {
  const seen = new Set<string>()
  return [...steps].sort((a, b) => RANK[a.result.level] - RANK[b.result.level]).filter(({ entry }) => {
    const key = `${commandKey(entry.artifact.raw)}|${programOf(entry.parent)}`
    return !seen.has(key) && seen.add(key)
  })
}

export function storyNote(story: Story, reportsOf: (id: string) => Precedent[], today: string): string {
  const lines: string[] = [`Assessment: ${STORY[story.level]}.`, `${story.flagged.length} of ${story.total} processes stand out.`]
  if (!story.flagged.length) lines.push(BLIND)
  if (story.hosts.length) lines.push(`Computers: ${story.hosts.slice(0, 10).join(', ')}`)
  if (story.users.length) lines.push(`Accounts: ${story.users.slice(0, 10).join(', ')}`)
  if (story.from) lines.push(`Log covers: ${story.from} to ${story.to}`)
  const draw = (steps: Step[], depth: number): void => {
    for (const step of steps) {
      lines.push(`${'  '.repeat(depth)}${flagged(step) ? '!' : '-'} ${step.entry.time ? `${step.entry.time} ` : ''}${defang(step.entry.artifact.raw.replace(/\s+/g, ' ')).slice(0, 240)}${!depth && step.entry.parent ? ` (started by ${programOf(`"${step.entry.parent}"`)})` : ''}`)
      draw(step.children, depth + 1)
    }
  }
  lines.push('', 'What ran:')
  draw(story.roots, 0)
  const steps = distinctSteps(story.flagged).slice(0, 8)
  if (steps.length) lines.push('', 'Why:')
  for (const { entry, result } of steps) {
    lines.push(`- ${defang(entry.artifact.raw.replace(/\s+/g, ' ')).slice(0, 160)}`, `  ${HEADLINE[result.level]}. ${result.reasons.join(' ')}`)
    const [report] = result.matches.flatMap(match => reportsOf(match.id))
    if (report) lines.push(`  Seen in: ${report.title} (${report.source}, ${report.date}) ${report.url}`)
  }
  const questions = [...new Set(steps.flatMap(step => step.result.questions))].filter(text => !text.includes('Add it above')).slice(0, 8)
  if (questions.length) lines.push('', 'To check:', ...questions.map(text => `[ ] ${text}`))
  lines.push('', `Checked with HuntDeck on ${today}: https://cybrintl.github.io/huntdeck/`)
  return lines.join('\n')
}
