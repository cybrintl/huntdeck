import { readFile } from 'node:fs/promises'
import type { Node, Rule } from '../engine/types.ts'

export const KQL_FILE = '.cache/kql.json'
export const KQL_TESTS_FILE = '.cache/kql-tests.json'

/** Written by tools/kql_test.py after running every query in a Kusto engine. */
export interface KqlTests {
  /** Rule id to the recorded events its query returned. */
  matches: Record<string, string[]>
  events: Record<string, string[]>
  failed: Record<string, string>
  recorded: string[]
  missed: string[]
}

export interface Translations {
  /** Sigma rule id to KQL. Queries that failed their test are not in here. */
  kql: Record<string, string>
  /** Rules whose query returned the attack event recorded for them. */
  proven: Set<string>
  tested: boolean
}

export async function readOptional<T>(file: string): Promise<T | null> {
  try { return JSON.parse(await readFile(file, 'utf8')) as T } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw error
  }
}

export function usable(kql: Record<string, string>, tests: KqlTests | null): Translations {
  const missed = new Set(tests?.missed)
  return {
    kql: tests ? Object.fromEntries(Object.entries(kql).filter(([id]) => tests.matches[id] && !missed.has(id))) : kql,
    proven: new Set(tests?.recorded),
    tested: tests !== null,
  }
}

/** The site is complete without translations, so missing files are not an error. */
export const loadTranslations = async (): Promise<Translations> =>
  usable(await readOptional<Record<string, string>>(KQL_FILE) ?? {}, await readOptional<KqlTests>(KQL_TESTS_FILE))

/** The converter splits text at a wildcard and no longer checks the order of the parts. */
export function isBroader(node: Node): boolean {
  if (node.k === 'not') return isBroader(node.of)
  if (node.k !== 'atom') return node.of.some(isBroader)
  return ['contains', 'eq', 'startswith', 'endswith'].includes(node.op) &&
    node.values.some(value => /[*?]/.test(value.replace(/\\[\\*?]/g, 'x').replace(/^\*+|\*+$/g, '')))
}

export interface Query { title: string; author: string; path: string; kql: string; returnedRecordedEvent?: boolean; broader?: true }

export const queriesFor = (rules: readonly Rule[], { kql, tested, proven }: Translations): Record<string, Query> =>
  Object.fromEntries(rules.filter(rule => kql[rule.id]).map(rule => [rule.id, {
    title: rule.title, author: rule.author, path: rule.path, kql: kql[rule.id]!,
    ...(tested && { returnedRecordedEvent: proven.has(rule.id) }), ...(isBroader(rule.ast) && { broader: true as const }),
  }]))
