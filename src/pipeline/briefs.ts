import { mkdir, readFile, readdir, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { parse, stringify } from 'yaml'
import type { Edition } from '../editorial/compose.ts'

export interface StoredBrief {
  slug: string
  title: string
  date: string
  type: Edition['type']
  description: string
  tags: string[]
  reports: string[]
  programs: string[]
  /** True when a language model drafted the source summary. */
  assisted: boolean
  sigma: string
  body: string
}

export const BRIEFS = 'content/briefs'

export async function loadBriefs(): Promise<StoredBrief[]> {
  const files = (await readdir(BRIEFS).catch(() => [])).filter(file => /^\d{4}-\d\d-\d\d-.+\.md$/.test(file))
  const briefs = await Promise.all(files.map(async file => {
    const source = await readFile(path.join(BRIEFS, file), 'utf8')
    const [, front, body] = /^---\n([\s\S]*?)\n---\n+([\s\S]*)$/.exec(source) ?? []
    if (!front) throw new Error(`${file} has no front matter`)
    return { ...parse(front), slug: file.replace(/\.md$/, ''), body } as StoredBrief
  }))
  return briefs.sort((a, b) => b.slug.localeCompare(a.slug))
}

export async function saveBrief(brief: StoredBrief): Promise<string> {
  const { body, slug, ...front } = brief
  await mkdir(BRIEFS, { recursive: true })
  const file = path.join(BRIEFS, `${slug}.md`)
  await writeFile(file, `---\n${stringify(front, { lineWidth: 0 })}---\n\n${body.trim()}\n`)
  return file
}
