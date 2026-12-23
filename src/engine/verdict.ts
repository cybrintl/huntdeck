import { eventText, requiredWords } from './prefilter.ts'
import { evaluate, testAtom, type Trace } from './evaluate.ts'
import { barePlatform } from './programs.ts'
import { eventsFor, isRoutine } from './events.ts'
import type { Artifact, Atom, Expectation, NearMiss, Node, Rule, RuleHit, RuleRef, SyntheticEvent, Verdict } from './types.ts'

const LEVEL_RANK = { informational: 0, low: 1, medium: 2, high: 3, critical: 4 } as const

/**
 * A rule counts as detection when it is meant to raise an alert. SigmaHQ marks
 * hunting rules and informational or low rules as unsuitable for that.
 */
export const isAlerting = (rule: Pick<Rule, 'set' | 'level'>): boolean =>
  rule.set !== 'hunting' && LEVEL_RANK[rule.level] >= 2

const reference = (rule: Rule): RuleRef => ({
  id: rule.id,
  title: rule.title,
  author: rule.author,
  level: rule.level,
  set: rule.set,
  date: rule.date,
  path: rule.path,
  techniques: rule.techniques,
})

const byStrength = (a: RuleRef, b: RuleRef): number =>
  Number(isAlerting(b)) - Number(isAlerting(a)) || LEVEL_RANK[b.level] - LEVEL_RANK[a.level] ||
  a.title.localeCompare(b.title)

/** Literals that identify a program, not a behaviour. */
const namesProgram = (atom: Atom): boolean => /^(?:Parent)?Image(?:#name)?$|^OriginalFileName$/.test(atom.field)

const IDENTITY = new Set(['Product', 'Description', 'Company', 'Hashes', 'Imphash', 'md5', 'sha1', 'sha256'])

/** The matching literal carries enough text to describe a behaviour. */
function isSpecific(atom: Atom, event: SyntheticEvent): boolean {
  if (atom.op === 're') return true
  const values = event.fields[atom.field] ?? []
  const matched = atom.values.filter(literal =>
    values.some(value => value.text.toLowerCase().includes(literal.toLowerCase().replaceAll('*', ''))))
  // `CommandLine|contains: 'certutil'` restates the program name.
  const text = matched.map(literal => literal.replace(/[\s*"]/g, '').toLowerCase())
    .filter(literal => barePlatform(literal.replace(/^.*[\\/]|\.exe$/g, ''), '') === null)
  return text.some(literal => literal.length >= 6) || (Boolean(atom.all) && text.length >= 2)
}

/** Paths under which half of Windows lives. Sharing one is not a relation. */
const COMMON_PATH = /^\W*(?:c:)?(?:\\?windows\\?)?(?:\\?(?:system32|syswow64|sysnative)\\?)?$|^\\?(?:cmd|powershell)(?:\.exe)?$|^\W*(?:users|appdata|local|roaming|temp|programdata|public)(?:\\(?:local|roaming|public|temp))?\W*$/

/** `cmd.exe /c` and `sh -c` start something. They do not describe it. */
const SHELL_CALL = /^\W*(?:bin\/)?(?:cmd|powershell|pwsh|sh|bash|zsh)(?:\.exe)?\W*(?:[a-z]{1,2}|command|noprofile|nop)?\W*$/

const normalLiteral = (literal: string): string => literal.replace(/[\s*"]/g, '').toLowerCase()

/** Every literal of a rule in one searchable string. */
export function literalText(node: Node): string {
  if (node.k === 'atom') return node.op === 're' ? '' : `${node.values.map(normalLiteral).join('\n')}\n`
  return node.k === 'not' ? literalText(node.of) : node.of.map(literalText).join('')
}

/** Failed tests that kept the rule from firing, cheapest explanation first. */
function blockers(node: Node, trace: Trace): Atom[] {
  if (node.k === 'atom') return trace.failed.includes(node) ? [node] : []
  if (node.k === 'not') return []
  const parts = node.of.map(child => ({ atoms: blockers(child, trace), child }))
  if (node.k === 'and') return parts.flatMap(part => part.atoms)
  const satisfied = parts.some(part => part.atoms.length === 0 && touchesMatch(part.child, trace))
  if (satisfied) return []
  return parts.map(part => part.atoms).filter(atoms => atoms.length).sort((a, b) => a.length - b.length)[0] ?? []
}

function touchesMatch(node: Node, trace: Trace): boolean {
  if (node.k === 'atom') return trace.matched.includes(node)
  if (node.k === 'not') return false
  return node.of.some(child => touchesMatch(child, trace))
}

function expectation(atom: Atom, event: SyntheticEvent): Expectation {
  const { all, ...single } = atom
  const missing = atom.values.filter(value => testAtom({ ...single, values: [value] }, event) !== true)
  // `windash` lists each option once per dash style. One is enough to read.
  const readable = [...new Set(missing.map(value => value.trim().replace(/^[/\u2013-\u2015]/, '-')))]
    .filter(Boolean).sort((a, b) => b.length - a.length)
  // One-letter fragments cannot be read on their own, so they give way to words.
  const words = readable.filter(value => value.replace(/\W/g, '').length > 1)
  return { field: atom.field, op: atom.op, values: words.length ? words : readable, every: Boolean(all) }
}

export class Engine {
  readonly rules: readonly Rule[]
  private readonly index = new Map<string, Rule[]>()
  private readonly texts: string[]
  private readonly words = new Map<Rule, string[] | null>()
  private readonly use = new Map<string, number>()

  constructor(rules: readonly Rule[]) {
    this.rules = rules
    this.texts = rules.map(rule => literalText(rule.ast))
    for (const rule of rules) {
      const key = `${rule.platform}:${rule.category}`
      const bucket = this.index.get(key)
      if (bucket) bucket.push(rule)
      else this.index.set(key, [rule])
    }
  }

  candidates(event: Pick<SyntheticEvent, 'platform' | 'category'>): readonly Rule[] {
    return this.index.get(`${event.platform}:${event.category}`) ?? []
  }

  /** How many rules look for this text, alone or inside a longer string. */
  private usedBy(text: string): number {
    let count = this.use.get(text)
    if (count === undefined) this.use.set(text, count = Math.max(1, this.texts.filter(own => own.includes(text)).length))
    return count
  }

  /**
   * How closely a near rule describes the event, from 0 to 3: the rarest string
   * they share. `\\WdFilter` says a lot. ` p` and `\\System32\\` say nothing.
   */
  private kinship(trace: Trace, event: SyntheticEvent): number {
    let best = 0
    const scale = Math.log(this.rules.length + 1)
    for (const { all: _all, ...atom } of [...trace.matched, ...trace.failed]) {
      if (namesProgram(atom) || atom.op === 're' || atom.field === 'Details') continue
      for (const literal of atom.values) {
        const text = normalLiteral(literal)
        if (text.length < 3 || COMMON_PATH.test(text) || SHELL_CALL.test(text) || barePlatform(text.replace(/\.exe$/, ''), '') !== null) continue
        // One word from a script is a coincidence. A cmdlet or a path is not.
        if (event.category === 'ps_script' && !/\w[-.\\]\w|::/.test(text)) continue
        if (testAtom({ ...atom, values: [literal] }, event) !== true) continue
        // By word, so that an unusual spelling of a common path stays common.
        for (const word of text.match(/[a-z0-9]{4,}/g) ?? [text]) {
          const rarity = Math.log((this.rules.length + 1) / this.usedBy(word)) / scale
          best = Math.max(best, 3 * rarity * Math.min(word.length, 6) / 6)
        }
      }
    }
    return best
  }

  /** Rules that are true for one recorded event. Nothing is inferred from a miss. */
  scan(event: SyntheticEvent): Rule[] {
    const text = eventText(event)
    return this.candidates(event).filter(rule => {
      let words = this.words.get(rule)
      if (words === undefined) this.words.set(rule, words = requiredWords(rule.ast))
      if (words && !words.some(word => text.includes(word))) return false
      const trace = evaluate(rule.ast, event)
      return trace.value === true && !(trace.openExclusions && trace.matched.every(namesProgram))
    })
  }

  judge(artifact: Artifact): Verdict {
    const hits = new Map<string, RuleHit>()
    const depends = new Map<string, RuleHit>()
    const underParent = new Map<string, RuleHit>()
    const near = new Map<string, NearMiss>()

    for (const event of eventsFor(artifact)) {
      for (const rule of this.candidates(event)) {
        const trace = evaluate(rule.ast, event)
        // With only the program name to go on, the exclusions are the rule.
        const onlyProgram = trace.matched.every(namesProgram)
        if (trace.value === true && !(trace.openExclusions && onlyProgram)) {
          hits.set(rule.id, { ...reference(rule), ...(trace.openExclusions && { openExclusions: true as const }) })
        } else if (trace.value === null) {
          // Undecided on its own is noise. Require evidence that the rule is
          // about this behaviour, beyond naming a program or a common folder.
          const specific = trace.matched.some(atom => !namesProgram(atom) && isSpecific(atom, event))
          const elsewhere = trace.unknown.some(atom => !(atom.field in event.fields) && atom.field !== 'Details')
          const evidence = event.category === 'process_creation' || event.category === 'ps_script'
            ? specific : trace.touched.length > 0 || (specific && !elsewhere)
          if (!evidence) continue
          // Version-resource tests only catch renamed copies of another program.
          if (trace.unknown.length && trace.unknown.every(atom => IDENTITY.has(atom.field))) continue
          const needs = [...new Set(trace.unknown.map(atom => atom.field))].filter(field => field !== '*')
          if (!needs.length) continue
          const parentBound = needs.some(field => field.startsWith('Parent'))
          ;(parentBound ? underParent : depends).set(rule.id, { ...reference(rule), needs })
        } else if (trace.matched.length) {
          const failed = blockers(rule.ast, trace)
          const sameProgram = trace.matched.some(namesProgram)
          const sameBehaviour = trace.matched.some(atom => !namesProgram(atom))
          if (!failed.length || failed.length > 2 || failed.some(namesProgram)) continue
          // A shell matches too much for its name alone to make a rule related.
          const kin = this.kinship(trace, event)
          const isShell = /^(?:cmd|powershell|pwsh|sh|bash|zsh)(?:\.exe)?$/.test(artifact.program ?? '')
          // Some rules read the command line only. They count when a rare string is shared.
          const related = sameProgram || (kin >= 1.8 && ![...trace.failed, ...trace.unknown].some(namesProgram))
          if (isShell && kin < 1.8) continue
          // `wmic` in the wanted text means the rule is about another program.
          const elsewhere = !sameProgram && failed.some(atom => expectation(atom, event).values.some(value => barePlatform(normalLiteral(value).replace(/\.exe$/, ''), '') !== null))
          if (elsewhere) continue
          if (event.category === 'process_creation' && (!related || rule.set === 'emerging')) continue
          if (!trace.matched.some(atom => !namesProgram(atom) && isSpecific(atom, event)) && (event.category !== 'process_creation' || /^(?:cmd|powershell|pwsh)\.exe$|^(?:sudo|nohup)$/.test(artifact.program ?? ''))) continue
          // With only the program in common, the rule must be one short test away.
          if (!kin && (event.category !== 'process_creation' || failed.length > 1 || failed[0]!.values.length > 6 ||
            trace.matched.some(atom => namesProgram(atom) && atom.values.length > 4))) continue
          const score = (sameBehaviour ? 2 : 0) + kin - failed.length + (isAlerting(rule) ? 0.5 : 0)
          near.set(rule.id, {
            ...reference(rule),
            closeness: Math.round(score * 100) / 100,
            expected: failed.map(atom => expectation(atom, event)),
          })
        }
      }
    }

    for (const id of hits.keys()) { depends.delete(id); near.delete(id); underParent.delete(id) }
    for (const id of depends.keys()) near.delete(id)

    const fired = [...hits.values()].sort(byStrength)
    const conditional = [...depends.values()].sort(byStrength)
    const outcome = fired.some(isAlerting) ? 'fires'
      : conditional.some(isAlerting) ? 'depends'
        : fired.length ? 'weak'
          : conditional.length ? 'depends'
            : artifact.truncated ? 'inconclusive' : isRoutine(artifact) ? 'routine' : 'silent'

    return {
      outcome,
      hits: fired,
      depends: conditional.slice(0, 8),
      underParent: outcome === 'fires' ? [] : [...underParent.values()].sort(byStrength).slice(0, 5),
      near: outcome === 'fires' ? [] : [...near.values()]
        .sort((a, b) => b.closeness - a.closeness || byStrength(a, b))
        .slice(0, 4),
    }
  }
}
