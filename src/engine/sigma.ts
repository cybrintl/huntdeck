import type { Atom, Category, Level, Node, Op, Platform, Rule, RuleSet } from './types.ts'

/**
 * Compiles a parsed Sigma document into a small expression tree.
 *
 * Only host telemetry that a report can describe in text is supported. A rule
 * for any other log source compiles to `null` and is not counted as evaluated.
 */

const CATEGORY: Record<string, Category> = {
  process_creation: 'process_creation',
  registry_set: 'registry',
  registry_add: 'registry',
  registry_event: 'registry',
  file_event: 'file_event',
  file_change: 'file_event',
  pipe_created: 'pipe_created',
  ps_script: 'ps_script',
}

const LEVELS: Level[] = ['informational', 'low', 'medium', 'high', 'critical']

type Doc = Record<string, unknown>

const isDoc = (value: unknown): value is Doc =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

const text = (value: unknown): string =>
  value instanceof Date ? value.toISOString().slice(0, 10) : value == null ? '' : String(value)

export class SigmaError extends Error {}

function compileAtom(key: string, raw: unknown): Node {
  const [field = '', ...modifiers] = key.split('|')
  const list = (Array.isArray(raw) ? raw : [raw]).map(v => (v === null ? null : text(v)))
  const atom: Atom = { k: 'atom', field: field || '*', op: 'eq', values: [] }

  if (list.some(v => v === null)) {
    const present = list.filter(v => v !== null)
    const absent: Atom = { ...atom, op: 'absent' }
    return present.length ? { k: 'or', of: [absent, compileAtom(key, present)] } : absent
  }
  let values = list as string[]

  for (const modifier of modifiers) {
    switch (modifier) {
      case 'contains':
      case 'startswith':
      case 'endswith':
        atom.op = modifier
        break
      case 're':
        atom.op = 're'
        break
      case 'i':
      case 'm':
      case 's':
        values = values.map(value => `(?${modifier})${value}`)
        break
      case 'fieldref':
        atom.op = 'sameas'
        break
      case 'cased':
        atom.cased = true
        break
      case 'all':
        atom.all = true
        break
      case 'windash':
        // Expansion happens per value; the variants of one value are alternatives.
        if (atom.all) return windashAll(atom, values)
        if (modifiers.includes('all')) return windashAll({ ...atom, all: true }, values)
        values = values.flatMap(dashVariants)
        break
      case 'wide':
      case 'utf16le':
        values = values.map(value => value.replace(/[\s\S]/g, char => `${char}\0`))
        break
      case 'base64':
        atom.cased = true
        values = values.map(value => btoa(value).replace(/=+$/, ''))
        break
      case 'base64offset':
        atom.cased = true
        values = values.flatMap(base64Offsets)
        break
      default:
        return { ...atom, op: 'unsupported' as Op, values }
    }
  }
  atom.values = values
  if (atom.all && values.length < 2) delete atom.all
  return atom
}

/** A string inside a longer Base64 text has three encodings, by position modulo three. */
function base64Offsets(value: string): string[] {
  return [0, 1, 2].map(offset => {
    const encoded = btoa(' '.repeat(offset) + value)
    const end = [0, 3, 2][(value.length + offset) % 3]!
    // Characters that also depend on the neighbouring bytes are cut off.
    return encoded.slice([0, 2, 3][offset], encoded.length - end)
  })
}

const DASHES = ['-', '/', '\u2013', '\u2014', '\u2015']

/** Any option marker, `-` or `/`, stands for all of them. */
const OPTION_MARK = /\B[-/]\b/g

function dashVariants(value: string): string[] {
  if (value.search(OPTION_MARK) < 0) return [value]
  return DASHES.map(dash => value.replace(OPTION_MARK, dash))
}

function windashAll(atom: Atom, values: string[]): Node {
  const { all: _all, ...single } = atom
  return { k: 'and', of: values.map(v => ({ ...single, values: dashVariants(v) })) }
}

function compileSelection(body: unknown): Node {
  if (Array.isArray(body)) {
    const keywords = body.filter(item => !isDoc(item)).map(text)
    const parts: Node[] = body.filter(isDoc).map(compileSelection)
    if (keywords.length) parts.push({ k: 'atom', field: '*', op: 'contains', values: keywords })
    return parts.length === 1 ? parts[0]! : { k: 'or', of: parts }
  }
  if (isDoc(body)) {
    const parts = Object.entries(body).map(([key, value]) => {
      const node = compileAtom(key, value)
      if (node.k === 'atom' && node.field === '*' && node.op === 'eq') node.op = 'contains'
      return node
    })
    return parts.length === 1 ? parts[0]! : { k: 'and', of: parts }
  }
  return { k: 'atom', field: '*', op: 'contains', values: [text(body)] }
}

/** Recursive descent over the Sigma condition grammar: or < and < not < primary. */
function compileCondition(source: string, selections: Map<string, Node>): Node {
  if (source.includes('|')) throw new SigmaError('aggregation conditions are not supported')
  const tokens = source.match(/\(|\)|[^\s()]+/g) ?? []
  let at = 0
  const peek = () => tokens[at]?.toLowerCase()

  const join = (k: 'and' | 'or', of: Node[]): Node => (of.length === 1 ? of[0]! : { k, of })

  const matching = (pattern: string): Node[] => {
    if (pattern.toLowerCase() === 'them') {
      return [...selections].filter(([name]) => !name.startsWith('_')).map(([, node]) => node)
    }
    const expression = new RegExp(
      `^${pattern.replace(/[.+^${}()|[\]\\?]/g, '\\$&').replaceAll('*', '.*')}$`,
    )
    return [...selections].filter(([name]) => expression.test(name)).map(([, node]) => node)
  }

  function primary(): Node {
    const token = tokens[at++]
    if (token === undefined) throw new SigmaError('unexpected end of condition')
    if (token === '(') {
      const inner = or()
      if (tokens[at++] !== ')') throw new SigmaError('unbalanced parenthesis')
      return inner
    }
    if ((token === '1' || token.toLowerCase() === 'all' || token.toLowerCase() === 'any') && peek() === 'of') {
      at++
      const pattern = tokens[at++]
      const nodes = pattern ? matching(pattern) : []
      if (!nodes.length) throw new SigmaError(`no selection matches ${pattern}`)
      return join(token.toLowerCase() === 'all' ? 'and' : 'or', nodes)
    }
    const node = selections.get(token)
    if (!node) throw new SigmaError(`unknown selection ${token}`)
    return node
  }
  function not(): Node {
    if (peek() !== 'not') return primary()
    at++
    return { k: 'not', of: not() }
  }
  function and(): Node {
    const parts = [not()]
    while (peek() === 'and') { at++; parts.push(not()) }
    return join('and', parts)
  }
  function or(): Node {
    const parts = [and()]
    while (peek() === 'or') { at++; parts.push(and()) }
    return join('or', parts)
  }

  const tree = or()
  if (at !== tokens.length) throw new SigmaError(`unexpected token ${tokens[at]}`)
  return tree
}

export function compileRule(doc: unknown, path: string): Rule | null {
  if (!isDoc(doc) || !isDoc(doc.logsource) || !isDoc(doc.detection)) return null
  const category = CATEGORY[text(doc.logsource.category)]
  const platform = text(doc.logsource.product) as Platform
  if (!category || !['windows', 'linux', 'macos'].includes(platform)) return null
  if (/^(deprecated|unsupported)$/.test(text(doc.status))) return null

  const selections = new Map<string, Node>()
  for (const [name, body] of Object.entries(doc.detection)) {
    if (name !== 'condition' && name !== 'timeframe') selections.set(name, compileSelection(body))
  }
  const conditions = Array.isArray(doc.detection.condition)
    ? doc.detection.condition.map(text)
    : [text(doc.detection.condition)]
  const trees = conditions.map(condition => compileCondition(condition.trim(), selections))

  const level = text(doc.level) as Level
  const set: RuleSet = path.startsWith('rules-threat-hunting/')
    ? 'hunting'
    : path.startsWith('rules-emerging-threats/') ? 'emerging' : 'core'
  const tags = Array.isArray(doc.tags) ? doc.tags.map(text) : []

  return {
    id: text(doc.id),
    title: text(doc.title),
    author: text(doc.author) || 'SigmaHQ contributors',
    level: LEVELS.includes(level) ? level : 'medium',
    status: text(doc.status),
    date: text(doc.date).replaceAll('/', '-'),
    modified: text(doc.modified ?? doc.date).replaceAll('/', '-'),
    set,
    path,
    platform,
    category,
    techniques: tags
      .map(tag => /^attack\.(t\d{4}(?:\.\d{3})?)$/i.exec(tag)?.[1]?.toUpperCase())
      .filter((id): id is string => Boolean(id)),
    ast: trees.length === 1 ? trees[0]! : { k: 'or', of: trees },
  }
}
