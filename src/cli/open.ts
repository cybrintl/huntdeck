import { readFile } from 'node:fs/promises'
import path from 'node:path'
import { DESK_FILES, openDesk, type DeskFiles, type OpenDesk } from '../triage/desk.ts'

/** Loads what the site build wrote. */
export const readDesk = async (directory = 'dist/api'): Promise<OpenDesk> =>
  openDesk(Object.fromEntries(await Promise.all(DESK_FILES.map(async name => [name, JSON.parse(await readFile(path.join(directory, `${name}.json`), 'utf8'))]))) as unknown as DeskFiles)
