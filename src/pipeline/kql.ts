import { readFile } from 'node:fs/promises'

export const KQL_FILE = '.cache/kql.json'

/** Sigma rule id to its KQL translation. */
export type Translations = Record<string, string>

/** Written by `npm run kql`. The site is complete without it, so a missing file is not an error. */
export async function loadTranslations(): Promise<Translations> {
  try { return JSON.parse(await readFile(KQL_FILE, 'utf8')) as Translations } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return {}
    throw error
  }
}
