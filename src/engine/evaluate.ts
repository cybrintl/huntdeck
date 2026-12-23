import type { Atom, FieldValue, Node, SyntheticEvent, Tri } from './types.ts'

/** Shortest overlap at an open end that counts as "could still match". */
const MIN_OVERLAP = 8

const patternCache = new Map<string, RegExp | null>()

function cached(key: string, build: () => RegExp): RegExp | null {
  let hit = patternCache.get(key)
  if (hit === undefined) {
    try { hit = build() } catch { hit = null }
    patternCache.set(key, hit)
  }
  return hit
}

interface Literal { plain: string | null; lower: string; source: string }
const parsed = new WeakMap<Atom, Literal[]>()

/** Rule literals are tested against every event, so each atom is parsed once. */
function literalsOf(atom: Atom): Literal[] {
  let hit = parsed.get(atom)
  if (!hit) parsed.set(atom, hit = atom.values.map(atom.op === 're' ? value => ({ plain: null, lower: '', source: value }) : parseLiteral))
  return hit
}

/** Splits a Sigma literal into text and wildcards, honouring backslash escapes. */
function parseLiteral(value: string): Literal {
  let source = ''
  let plain: string | null = ''
  for (let i = 0; i < value.length; i++) {
    const char = value[i]!
    const next = value[i + 1]
    if (char === '\\' && (next === '*' || next === '?' || next === '\\')) {
      source += `\\${next}`
      if (plain !== null) plain += next
      i++
    } else if (char === '*' || char === '?') {
      source += char === '*' ? '[\\s\\S]*' : '[\\s\\S]'
      plain = null
    } else {
      source += char.replace(/[.*+?^${}()|[\]\\/-]/g, '\\$&')
      if (plain !== null) plain += char
    }
  }
  return { plain, lower: plain?.toLowerCase() ?? '', source }
}

function sigmaRegex(source: string): RegExp | null {
  return cached(`re:${source}`, () => {
    let flags = 'u'
    const body = source.replace(/^(?:\(\?[ims]+\))+/, inline => {
      for (const flag of 'ims') if (inline.includes(flag)) flags += flag
      return ''
    })
    try { return new RegExp(body, flags) } catch { return new RegExp(body, flags.replace('u', '')) }
  })
}

/** Length of the longest suffix of `a` that is a prefix of `b`. */
function overlap(a: string, b: string): number {
  for (let n = Math.min(a.length, b.length - 1); n > 0; n--) {
    if (a.endsWith(b.slice(0, n))) return n
  }
  return 0
}

const lowerCase = new WeakMap<FieldValue, string>()

function lowered(value: FieldValue): string {
  let text = lowerCase.get(value)
  if (text === undefined) lowerCase.set(value, text = value.text.toLowerCase())
  return text
}

function testOne(atom: Atom, literal: Literal, value: FieldValue): Tri {
  const open = value.openStart || value.openEnd
  if (atom.op === 're') {
    const expression = sigmaRegex(literal.source)
    if (!expression) return null
    return expression.test(value.text) ? true : open ? null : false
  }

  const { plain, lower, source } = literal
  if (plain === null) {
    const before = atom.op === 'eq' || atom.op === 'startswith' ? '^' : ''
    const after = atom.op === 'eq' || atom.op === 'endswith' ? '$' : ''
    const expression = cached(
      `${atom.cased ? 'c' : 'i'}:${before}${source}${after}`,
      () => new RegExp(`${before}${source}${after}`, atom.cased ? '' : 'i'),
    )
    if (!expression) return null
    return expression.test(value.text) ? true : open ? null : false
  }

  const subject = atom.cased ? value.text : lowered(value)
  const needle = atom.cased ? plain : lower

  switch (atom.op) {
    case 'eq':
      if (!open) return subject === needle
      if (value.openStart && value.openEnd) return needle.includes(subject) ? null : false
      return (value.openStart ? needle.endsWith(subject) : needle.startsWith(subject)) ? null : false
    case 'startswith':
      if (value.openStart) return null
      if (subject.startsWith(needle)) return true
      return value.openEnd && needle.startsWith(subject) ? null : false
    case 'endswith':
      if (!value.openEnd) {
        if (subject.endsWith(needle)) return true
        return value.openStart && needle.endsWith(subject) ? null : false
      }
      return null
    case 'contains':
      if (subject.includes(needle)) return true
      // Only a directory is missing in front of a program name, so a literal
      // that ends in another file name cannot be in it.
      if (value.openStart && !value.openEnd && /\.[a-z0-9]{2,4}$/.test(needle) && !needle.endsWith(subject)) return false
      return open ? null : false
    default:
      return null
  }
}

/**
 * True when an undecided test is undecided for a good reason: the quoted text
 * runs up to its open end partway through the literal the rule wants.
 */
function touches(atom: Atom, event: SyntheticEvent): boolean {
  if (atom.op === 're' || atom.op === 'unsupported') return false
  return (valuesOf(event, atom.field) ?? []).some(value => literalsOf(atom).some(literal => {
    const plain = literal.lower
    if (!plain) return false
    const subject = value.text.toLowerCase()
    if (value.openEnd) return overlap(subject, plain) >= MIN_OVERLAP
    return Boolean(value.openStart) && plain.endsWith(subject)
  }))
}

/** Kleene OR/AND over alternatives. */
function combine(results: Tri[], mode: 'any' | 'every'): Tri {
  const decisive = mode === 'any'
  if (results.includes(decisive)) return decisive
  return results.includes(null) ? null : !decisive
}

const lastParts = new WeakMap<FieldValue, FieldValue>()

/** `Image#name` is the last part of a path, which Defender keeps in a column of its own. */
function valuesOf(event: SyntheticEvent, field: string): FieldValue[] | undefined {
  if (!field.endsWith('#name')) return event.fields[field]
  return event.fields[field.slice(0, -5)]?.map(value => {
    let part = lastParts.get(value)
    if (!part) {
      const cut = Math.max(value.text.lastIndexOf('\\'), value.text.lastIndexOf('/'))
      part = { text: value.text.slice(cut + 1), ...(value.openStart && cut < 0 && { openStart: true as const }), ...(value.openEnd && { openEnd: true as const }) }
      lastParts.set(value, part)
    }
    return part
  })
}

export function testAtom(atom: Atom, event: SyntheticEvent): Tri {
  if (atom.op === 'unsupported') return null
  const candidates = atom.field === '*' ? Object.values(event.fields).flat() : valuesOf(event, atom.field)
  if (!candidates?.length) return null
  // A field with text in it exists, so a test for its absence fails.
  if (atom.op === 'absent') return candidates.every(value => value.text === '' && !value.openStart && !value.openEnd)
  if (atom.op === 'sameas') {
    const other = event.fields[atom.values[0] ?? '']
    if (!other?.length) return null
    return candidates.some(a => other.some(b => a.text.toLowerCase() === b.text.toLowerCase()))
  }
  // Kleene logic with early exit. This is the hot loop of the engine.
  const decisive = !atom.all
  let undecided = false
  for (const literal of literalsOf(atom)) {
    let one: Tri = false
    for (const value of candidates) {
      const result = testOne(atom, literal, value)
      if (result === true) { one = true; break }
      if (result === null) one = null
    }
    if (one === decisive) return decisive
    if (one === null) undecided = true
  }
  return undecided ? null : !decisive
}

export interface Trace {
  value: Tri
  /** Positive atoms by outcome, used to explain the verdict. */
  matched: Atom[]
  failed: Atom[]
  unknown: Atom[]
  /** Undecided atoms whose literal overlaps the quoted text. */
  touched: Atom[]
  /** An exclusion was skipped because its field is absent from the report. */
  openExclusions: boolean
}

/**
 * Evaluates a rule against one event.
 *
 * An exclusion (an atom under an odd number of NOTs) that nothing in the
 * report points to is assumed not to apply, and that assumption is recorded.
 * An exclusion on a program quoted without its directory stays unknown: `svchost.exe` without a directory must not trip a rule that looks
 * for svchost outside System32.
 */
export function evaluate(root: Node, event: SyntheticEvent): Trace {
  const trace: Trace = { value: null, matched: [], failed: [], unknown: [], touched: [], openExclusions: false }

  const walk = (node: Node, negated: boolean): Tri => {
    switch (node.k) {
      case 'and': return combine(node.of.map(child => walk(child, negated)), 'every')
      case 'or': return combine(node.of.map(child => walk(child, negated)), 'any')
      case 'not': {
        const inner = walk(node.of, !negated)
        return inner === null ? null : !inner
      }
      case 'atom': {
        const result = testAtom(node, event)
        if (negated) {
          const quoted = valuesOf(event, node.field)
          const unmentioned = !quoted || (quoted.some(value => value.openEnd) && !touches(node, event))
          if (result === null && node.field !== '*' && unmentioned) {
            trace.openExclusions = true
            return false
          }
          return result
        }
        ;(result === true ? trace.matched : result === false ? trace.failed : trace.unknown).push(node)
        if (result === null && touches(node, event)) trace.touched.push(node)
        return result
      }
    }
  }
  trace.value = walk(root, false)
  return trace
}
