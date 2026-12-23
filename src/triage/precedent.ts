import { shape } from '../engine/shape.ts'
import type { Artifact, Outcome } from '../engine/types.ts'

/** Finds the commands in real attacks that are the same as, or close to, a given one. */
export interface Reported { id: string; kind: Artifact['kind']; platform: Artifact['platform']; program?: string; text: string; outcome: Outcome }

export interface Match { id: string; same: boolean; score: number; shared: string[] }

const clean = (token: string): string => token.replace(/^\/(?=[a-z?]{1,20}(?::|$))/, '-').replace(/^--?/, '-').replace(/\.exe$/, '').replace(/^[.:]+|[.:]+$/g, '')

/** The words of a command that would survive in another attack: no hosts, names or numbers. */
export function words(raw: string): string[] {
  return [...new Set(shape(raw).split(/[\s"',;|&()<>={}[\]]+/).flatMap(part => {
    const token = clean(part)
    return token.startsWith('-') ? [token.split(':')[0]!] : token.split(/[\\/:@]+/).map(clean)
  }).filter(token => token.replace(/[-*]/g, '').length > (token.startsWith('-') ? 0 : 1) && !token.includes('*')))]
}

const PROGRAM_SHARE = 0.4
/** `shape` hides encoded text, so two commands that carry some are never called the same. */
const PAYLOAD = /[A-Za-z0-9+/=_-]{40,}/

export class Precedents {
  private readonly shapes = new Map<string, string>()
  private readonly items: { id: string; program: string; words: Set<string>; weight: number }[]
  private readonly rarity = new Map<string, number>()
  private readonly top: number

  constructor(library: readonly Reported[]) {
    const known = library.filter(item => item.outcome !== 'routine' && item.outcome !== 'inconclusive')
    const parsed = known.map(item => ({ id: item.id, program: clean((item.program ?? item.kind).toLowerCase()), words: new Set(words(item.text)) }))
    const seen = new Map<string, number>()
    for (const item of parsed) for (const word of item.words) seen.set(word, (seen.get(word) ?? 0) + 1)
    this.top = Math.log(known.length + 1)
    for (const [word, n] of seen) this.rarity.set(word, Math.log((known.length + 1) / n))
    this.items = parsed.map(item => ({ ...item, weight: this.weigh(item.words, item.program) }))
    for (const item of known) {
      const text = shape(item.text)
      if (PAYLOAD.test(item.text)) continue
      if (text.replaceAll('*', '').length >= 10) this.shapes.set(text, item.id)
    }
  }

  private worth(word: string, program: string): number { return (this.rarity.get(word) ?? this.top) * (word === program ? PROGRAM_SHARE : 1) }
  private weigh(all: Iterable<string>, program: string): number { let sum = 0; for (const word of all) sum += this.worth(word, program); return sum }

  find(raw: string, program: string | undefined = '', limit = 3): Match[] {
    const same = PAYLOAD.test(raw) ? undefined : this.shapes.get(shape(raw))
    const own = words(raw)
    const name = clean(program.toLowerCase())
    const weight = this.weigh(own, name)
    const matches: Match[] = []
    for (const item of this.items) {
      if (item.id === same) { matches.push({ id: item.id, same: true, score: 1, shared: own }); continue }
      const shared = own.filter(word => item.words.has(word))
      // A program name alone, or one switch, says nothing about a relation.
      const telling = shared.filter(word => word !== name && word !== item.program && this.rarity.get(word)! > 2)
      if (telling.length < 2 && !telling.some(word => word.length > 5 && this.rarity.get(word)! > 4)) continue
      if (name && !item.words.has(name) && !own.includes(item.program)) continue
      const score = this.weigh(shared, name) / (0.65 * weight + 0.35 * item.weight)
      if (score >= 0.55) matches.push({ id: item.id, same: false, score, shared: telling })
    }
    return matches.sort((a, b) => Number(b.same) - Number(a.same) || b.score - a.score).slice(0, limit)
  }
}
