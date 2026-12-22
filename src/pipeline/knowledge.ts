import { readFile } from 'node:fs/promises'
import { parse } from 'yaml'
import type { Artifact } from '../engine/types.ts'

export interface ProgramNote { normal: string; odd: string; ref: string }
export interface TelemetryNote { what: string; sources: string[]; gap: string }

export interface Knowledge {
  program(artifact: Artifact): ProgramNote | undefined
  telemetry(artifact: Artifact): TelemetryNote | undefined
}

export async function loadKnowledge(): Promise<Knowledge> {
  const programs = parse(await readFile('knowledge/programs.yml', 'utf8')) as Record<string, ProgramNote>
  const telemetry = parse(await readFile('knowledge/telemetry.yml', 'utf8')) as Record<string, TelemetryNote>
  return {
    program: artifact => (artifact.program ? programs[artifact.program] : undefined),
    telemetry: artifact => telemetry[`${artifact.kind}.${artifact.platform}`],
  }
}
