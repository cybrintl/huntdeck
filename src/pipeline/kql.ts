import { readFile } from 'node:fs/promises'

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
