import { lintProse } from './style.ts'

const words = (value: string): string[] => value.toLowerCase().match(/[a-z0-9][\w.'-]*/g) ?? []

/** Sentence openers and common terms that are capitalised without being names. */
const ORDINARY = new Set(`the a an in on at after before once when while from with this that these those it its they
their attackers attacker operators researchers analysts victims users targets initial access persistence execution
windows linux macos powershell microsoft one two three several both each another some most no if as by to for and but
or however then next first second third finally later during since because where which who according report anyone
everyone people guests staff any all many most only such using through inside instead still there here what what's how
only over under until upon via within without`.split(/\s+/))

/**
 * Checks model output against the source it summarises. Anything specific that
 * the source does not contain is treated as invented and rejects the draft.
 */
export function checkGrounding(draft: string, source: string): string[] {
  const problems: string[] = []
  const haystack = source.toLowerCase()
  const flat = words(source).join(' ')

  for (const token of new Set(draft.match(/\b(?:CVE-\d{4}-\d+|T\d{4}(?:\.\d{3})?|\d[\d,.]*\d|\d)\b/g) ?? [])) {
    if (!haystack.includes(token.toLowerCase())) problems.push(`"${token}" is not in the source`)
  }
  for (const token of new Set(draft.match(/\b[\w-]+\.(?:exe|dll|ps1|js|bat|sys|py|sh|com|net|org|io)\b/gi) ?? [])) {
    if (!haystack.includes(token.toLowerCase())) problems.push(`"${token}" is not in the source`)
  }
  for (const [name] of draft.matchAll(/\b[A-Z][\w-]*(?:\s+[A-Z][\w-]*)*\b/g)) {
    for (const part of name.split(/\s+/)) {
      if (!ORDINARY.has(part.toLowerCase()) && !haystack.includes(part.toLowerCase())) problems.push(`name "${part}" is not in the source`)
    }
  }
  const list = words(draft)
  for (let i = 0; i + 10 <= list.length; i++) {
    const run = list.slice(i, i + 10).join(' ')
    if (flat.includes(run)) { problems.push(`copies ten words in a row: "${run}"`); break }
  }
  if (list.length < 50 || list.length > 170) problems.push(`length is ${list.length} words, expected 50 to 170`)
  if (/\b(?:we|our|us|I|my)\b/.test(draft)) problems.push('uses the first person')
  if (/^[#>*-]|\*\*|`/m.test(draft)) problems.push('contains markdown')
  return [...problems, ...lintProse(draft).map(issue => `style: ${issue.rule} ("${issue.excerpt}")`)]
}
