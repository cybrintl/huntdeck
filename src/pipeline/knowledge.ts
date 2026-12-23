import { readFile } from 'node:fs/promises'
import { parse } from 'yaml'
import type { Artifact } from '../engine/types.ts'
import type { Part } from '../triage/assess.ts'

export interface ProgramNote { normal: string; odd: string; ref: string }
export interface TelemetryNote { what: string; sources: string[]; gap: string }

export interface Knowledge {
  program(artifact: Artifact): ProgramNote | undefined
  telemetry(artifact: Artifact): TelemetryNote | undefined
  /** Everything, for the pages that look notes up in the browser. */
  all: { programs: Record<string, ProgramNote>; telemetry: Record<string, TelemetryNote> }
}

export interface Hunt { title: string; tactic: string; question: string; why: string; steps: string[]; match: string }
export interface Attack {
  version: string
  tactics: [key: string, name: string][]
  techniques: Record<string, { name: string; tactics: string[] }>
}

export const loadHunts = async (): Promise<Record<string, Hunt>> =>
  parse(await readFile('knowledge/hunts.yml', 'utf8')) as Record<string, Hunt>
export const loadParts = async (): Promise<Part[]> => parse(await readFile('knowledge/parts.yml', 'utf8')) as Part[]
export const loadAttack = async (): Promise<Attack> => JSON.parse(await readFile('knowledge/attack.json', 'utf8')) as Attack

/** Behaviour id to the reason it is on the home page. */
export const loadPicks = async (): Promise<Record<string, string>> =>
  parse(await readFile('knowledge/picks.yml', 'utf8')) as Record<string, string>

export async function loadKnowledge(): Promise<Knowledge> {
  const programs = parse(await readFile('knowledge/programs.yml', 'utf8')) as Record<string, ProgramNote>
  const telemetry = parse(await readFile('knowledge/telemetry.yml', 'utf8')) as Record<string, TelemetryNote>
  return {
    all: { programs, telemetry },
    program: artifact => (artifact.program ? programs[artifact.program] : undefined),
    telemetry: artifact => telemetry[`${artifact.kind}.${artifact.platform}`],
  }
}
