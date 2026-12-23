/** What the analyst decided about earlier commands. Kept in the browser, shared as a file. */
export interface Decision { raw: string; parent: string; answer: 'normal' | 'bad'; note: string; date: string }

/**
 * Two commands count as the same only when they differ in the user folder, a
 * GUID or a long number. Hosts, paths and encoded text must be equal, so one
 * approved command cannot excuse another. The program that started it counts
 * too: what is normal under an agent is not normal under Word.
 */
export const keyOf = ({ raw, parent }: Pick<Decision, 'raw' | 'parent'>): string => `${(parent.split(/[\\/]/).pop() ?? '').toLowerCase().replace(/\.exe$/, '')}|${raw.toLowerCase().replace(/\s+/g, ' ').trim()
  .replace(/\\users\\[^\\]+\\/g, '\\users\\*\\').replace(/\{?[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\}?/g, '*').replace(/(?<![\w.+/=-])\d{5,}(?![\w.+/=-])/g, '*')}`

export const recall = (all: readonly Decision[], command: Pick<Decision, 'raw' | 'parent'>): Decision | undefined => {
  const key = keyOf(command)
  return all.find(item => keyOf(item) === key)
}

export function merge(own: readonly Decision[], other: readonly Decision[]): Decision[] {
  const all = new Map<string, Decision>()
  // On the same day the more careful answer stays.
  for (const item of [...own, ...other]) {
    const old = all.get(keyOf(item))
    if (!old || item.date > old.date || (item.date === old.date && item.answer === 'bad')) all.set(keyOf(item), item)
  }
  return [...all.values()].sort((a, b) => b.date.localeCompare(a.date))
}

/** Reads a shared file. Anything that does not look like a decision is dropped. */
export function readDecisions(text: string): Decision[] {
  const value: unknown = JSON.parse(text)
  if (!Array.isArray(value)) return []
  return value.filter(item => typeof item?.raw === 'string' && item.raw && ['normal', 'bad'].includes(item.answer) && /^\d{4}-\d\d-\d\d$/.test(item.date))
    .map(({ raw, parent, answer, note, date }) => ({ raw: raw.slice(0, 8000), parent: String(parent ?? '').slice(0, 300), answer, note: String(note ?? '').slice(0, 500), date }))
}
