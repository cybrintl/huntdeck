import type { Level } from './assess.ts'

/** How the answers were distributed over a set of commands. */
export type Counts = Record<Level, number>
export interface Accuracy { measured: string; machines: { name: string; counts: Counts }[]; normal: Counts; attacks: Counts; recordings: Counts }

export const none = (): Counts => ({ serious: 0, check: 0, unknown: 0, normal: 0 })
export const total = (counts: Counts): number => Object.values(counts).reduce((a, b) => a + b, 0)
export const sum = (list: Counts[]): Counts => list.reduce((all, one) => ({ serious: all.serious + one.serious, check: all.check + one.check, unknown: all.unknown + one.unknown, normal: all.normal + one.normal }), none())
