import type { Atom, Category, Node, Op, Platform } from './types.ts'

/**
 * Reads the filter of a KQL query into the same expression tree as a Sigma
 * rule, so both can be tested the same way. It covers `where` over the process,
 * registry and file tables. A query that needs more, such as a join or a count,
 * is refused with the reason, because half an answer would look like a miss.
 */
export class KqlError extends Error {}

export interface CompiledKql {
  category: Category
  platforms: Platform[]
  ast: Node
  /** Columns the query filters on that a published report never shows. */
  unseen: string[]
  /** The query goes on to count or group, which is not tested. */
  counts: boolean
}

type Column = string | { file: string } | 'time' | 'action' | { key: string }
interface Table { category: Category; platforms: Platform[]; columns: Record<string, Column>; actions?: RegExp }

const ALL: Platform[] = ['windows', 'linux', 'macos']
const TIME: Record<string, Column> = { timestamp: 'time', timegenerated: 'time' }
const ACTOR: Record<string, Column> = {
  initiatingprocessfolderpath: 'Image', initiatingprocessfilename: { file: 'Image' }, initiatingprocesscommandline: 'CommandLine',
}
const TABLES: Record<string, Table> = {
  deviceprocessevents: {
    category: 'process_creation', platforms: ALL, actions: /^processcreated$/i,
    columns: {
      ...TIME, actiontype: 'action', folderpath: 'Image', filename: { file: 'Image' }, processcommandline: 'CommandLine',
      initiatingprocessfolderpath: 'ParentImage', initiatingprocessfilename: { file: 'ParentImage' }, initiatingprocesscommandline: 'ParentCommandLine',
      processversioninfooriginalfilename: 'OriginalFileName', processversioninfofiledescription: 'Description', processversioninfoproductname: 'Product',
      processversioninfocompanyname: 'Company', processintegritylevel: 'IntegrityLevel', accountname: 'User', accountdomain: 'User',
    },
  },
  securityevent: {
    category: 'process_creation', platforms: ['windows'], actions: /^4688$/,
    columns: {
      ...TIME, eventid: 'action', commandline: 'CommandLine', newprocessname: 'Image', process: { file: 'Image' }, processname: 'Image',
      parentprocessname: 'ParentImage', subjectusername: 'User', account: 'User',
    },
  },
  deviceregistryevents: {
    category: 'registry', platforms: ['windows'], actions: /^registry(?:valueset|keycreated)$/i,
    columns: { ...TIME, actiontype: 'action', registrykey: { key: 'TargetObject' }, registryvaluename: { file: 'TargetObject' }, registryvaluedata: 'Details', ...ACTOR },
  },
  devicefileevents: {
    category: 'file_event', platforms: ALL, actions: /^file(?:created|renamed|modified)$/i,
    columns: { ...TIME, actiontype: 'action', folderpath: 'TargetFilename', filename: { file: 'TargetFilename' }, ...ACTOR },
  },
}

interface Token { t: 'str' | 'num' | 'id' | 'op'; v: string }

const ESCAPES: Record<string, string> = { n: '\n', t: '\t', r: '\r', '0': '\0' }
const WORD_OPERATOR = /^!?(?:contains(?:_cs)?|startswith(?:_cs)?|endswith(?:_cs)?|has(?:_cs|_any|_all|prefix(?:_cs)?|suffix(?:_cs)?)?|in~?)$/i

function tokenize(source: string): Token[] {
  const tokens: Token[] = []
  for (let i = 0; i < source.length;) {
    const rest = source.slice(i, i + 400)
    let match: RegExpExecArray | null
    if ((match = /^\s+/.exec(rest))) { i += match[0].length; continue }
    if (rest.startsWith('//')) { const end = source.indexOf('\n', i); i = end < 0 ? source.length : end; continue }
    if (rest.startsWith('```') || rest.startsWith('~~~')) {
      const end = source.indexOf(rest.slice(0, 3), i + 3)
      if (end < 0) throw new KqlError('A text value is not closed.')
      tokens.push({ t: 'str', v: source.slice(i + 3, end) }); i = end + 3; continue
    }
    if ((match = /^[hH]?(@?)(["'])/.exec(rest))) {
      const [, verbatim, quote] = match
      let value = ''
      let at = i + match[0].length
      for (;; at++) {
        const char = source[at]
        if (char === undefined || (char === '\n' && !verbatim)) throw new KqlError('A text value is not closed.')
        if (char === quote) { if (verbatim && source[at + 1] === quote) { value += quote; at++; continue } break }
        if (char === '\\' && !verbatim) {
          const next = source[++at] ?? ''
          const code = next === 'u' || next === 'x' ? /^[0-9a-f]{4}|^[0-9a-f]{2}/i.exec(source.slice(at + 1, at + (next === 'u' ? 5 : 3)))?.[0] : undefined
          if (code) { value += String.fromCharCode(parseInt(code, 16)); at += code.length } else value += ESCAPES[next] ?? next
        } else value += char
      }
      tokens.push({ t: 'str', v: value }); i = at + 1; continue
    }
    if ((match = /^!(?:in~|[a-z_]+)/i.exec(rest)) || (match = /^in~/i.exec(rest))) { tokens.push({ t: 'op', v: match[0].toLowerCase() }); i += match[0].length; continue }
    if ((match = /^\d+(?:\.\d+)?(?:[a-z]+)?/i.exec(rest))) { tokens.push({ t: 'num', v: match[0] }); i += match[0].length; continue }
    if ((match = /^(?:project|mv|make|parse|sample|top)-[a-z]+(?:-[a-z]+)*/i.exec(rest)) || (match = /^[A-Za-z_$][\w$]*/.exec(rest))) { tokens.push({ t: 'id', v: match[0] }); i += match[0].length; continue }
    if ((match = /^(?:==|=~|!=|!~|<=|>=|=>|\.\.|.)/s.exec(rest))) { tokens.push({ t: 'op', v: match[0] }); i += match[0].length }
  }
  return tokens
}

/** Splits at a separator that is not inside brackets. */
function split(tokens: Token[], separator: string): Token[][] {
  const parts: Token[][] = [[]]
  let depth = 0
  for (const token of tokens) {
    if (token.t === 'op' && '([{'.includes(token.v)) depth++
    if (token.t === 'op' && ')]}'.includes(token.v)) depth--
    if (token.t === 'op' && token.v === separator && !depth) parts.push([])
    else parts.at(-1)!.push(token)
  }
  return parts
}

/** Kusto text has no wildcards. Sigma text does, so they are escaped. */
const literal = (value: string): string => value.replace(/[\\*?]/g, '\\$&')
const pattern = (value: string): string => value.replace(/[.*+?^${}()|[\]\\/-]/g, '\\$&')
const YES: Node = { k: 'and', of: [] }
const NO: Node = { k: 'or', of: [] }
const constant = (value: boolean): Node => (value ? YES : NO)
const hive = (value: string): string => value.replace(/HKEY_LOCAL_MACHINE/gi, 'HKLM').replace(/HKEY_CURRENT_USER/gi, 'HKCU').replace(/HKEY_USERS/gi, 'HKU').replace(/HKEY_CLASSES_ROOT/gi, 'HKCR')

function test(column: Column, operator: string, values: string[], folded: boolean): Node {
  const cased = !folded && /^(?:==|in)$|_cs$/.test(operator)
  let kind = operator.replace(/_cs$/, '').replace(/^(?:==|=~|in|in~)$/, 'eq')
  const all = kind === 'has_all'
  if (kind === 'has_any' || all) kind = 'has'
  const field = typeof column === 'string' ? column : 'file' in column ? `${column.file}#name` : column.key
  const atom = (op: Op, texts: string[]): Atom => ({ k: 'atom', field, op, values: texts, ...(all && { all: true as const }), ...(cased && op !== 're' && { cased: true as const }) })
  const flag = cased ? '' : '(?i)'
  const edge = (text: string, side: 'start' | 'end'): string =>
    (/[a-z0-9]/i.test(side === 'start' ? text[0] ?? '' : text.at(-1) ?? '') ? side === 'start' ? '(?<![A-Za-z0-9])' : '(?![A-Za-z0-9])' : '')
  if (kind === 'regex') {
    for (const text of values) try { new RegExp(text.replace(/^\(\?[a-zA-Z]+\)/, '')) } catch { throw new KqlError('It has a regular expression that this page cannot read.') }
    return atom('re', folded ? values.map(text => `(?i)${text}`) : values)
  }
  if (field === 'TargetObject') values = values.map(hive)
  if (values.some(text => !text) && kind === 'eq') {
    const rest = values.filter(Boolean)
    const absent: Node = { k: 'atom', field, op: 'absent', values: [] }
    return rest.length ? { k: 'or', of: [absent, test(column, operator, rest, folded)] } : absent
  }
  if (kind === 'has' || kind === 'hasprefix' || kind === 'hassuffix') {
    return atom('re', values.map(text => `${flag}${kind === 'hassuffix' ? '' : edge(text, 'start')}${pattern(text)}${kind === 'hasprefix' ? '' : edge(text, 'end')}`))
  }
  if (typeof column === 'object' && 'key' in column && (kind === 'eq' || kind === 'endswith')) {
    // The value name follows the key in the event, and is another column here.
    return atom('re', values.map(text => `${flag}${kind === 'eq' ? '^' : ''}${pattern(text)}(?:\\\\[^\\\\]*)?$`))
  }
  if (field === 'Details' && kind === 'eq') {
    // Defender writes numbers in decimal. A report or Sysmon often has them in hex.
    values = values.flatMap(text => (/^\d{1,10}$/.test(text) ? [text, `DWORD (0x${Number(text).toString(16).padStart(8, '0')})`] : [text]))
  }
  if (!['eq', 'contains', 'startswith', 'endswith'].includes(kind)) throw new KqlError(`It uses "${operator}", which is not supported.`)
  return atom(kind as Op, values.map(literal))
}

class Filter {
  private at = 0
  constructor(private readonly tokens: Token[], private readonly table: Table, private readonly aliases: Map<string, Column | null>,
    private readonly lists: Map<string, string[]>, private readonly unseen: Set<string>) {}

  parse(): Node {
    const node = this.or()
    if (this.at < this.tokens.length) throw new KqlError(`It has an expression this page cannot read, near "${this.tokens[this.at]!.v}".`)
    return node
  }

  private peek(offset = 0): Token | undefined { return this.tokens[this.at + offset] }
  private is(value: string, offset = 0): boolean { const token = this.peek(offset); return token !== undefined && token.t !== 'str' && token.v.toLowerCase() === value }
  private take(value: string): void { if (!this.is(value)) throw new KqlError(`"${value}" is missing${this.peek() ? ` before "${this.peek()!.v}"` : ' at the end'}.`); this.at++ }

  private or(): Node { const of = [this.and()]; while (this.is('or')) { this.at++; of.push(this.and()) } return of.length > 1 ? { k: 'or', of } : of[0]! }
  private and(): Node { const of = [this.unary()]; while (this.is('and')) { this.at++; of.push(this.unary()) } return of.length > 1 ? { k: 'and', of } : of[0]! }

  private unary(): Node {
    if (this.is('not') && this.is('(', 1)) { this.at += 2; const of = this.or(); this.take(')'); return { k: 'not', of } }
    if (this.is('(')) { this.at++; const node = this.or(); this.take(')'); return node }
    const check = /^(?:is)?(not)?(?:empty|null)$/i.exec(this.peek()?.t === 'id' ? this.peek()!.v : '')
    if (check && this.is('(', 1)) {
      this.at += 2
      const { column } = this.operand()
      this.take(')')
      const absent: Node = column === 'time' || column === 'action' ? NO : { k: 'atom', field: typeof column === 'string' ? column : 'file' in column ? `${column.file}#name` : column.key, op: 'absent', values: [] }
      return check[1] ? { k: 'not', of: absent } : absent
    }
    return this.comparison()
  }

  private operand(): { column: Column; folded: boolean } {
    const token = this.peek()
    if (token?.t === 'op' && token.v === '*') { this.at++; return { column: '*', folded: false } }
    if (token?.t !== 'id') throw new KqlError(`It has an expression this page cannot read${token ? `, near "${token.v}"` : ''}.`)
    this.at++
    if (this.is('(')) {
      if (!/^(?:tolower|toupper|tostring|trim)$/i.test(token.v)) throw new KqlError(`It uses the function ${token.v}(), which is not supported.`)
      this.at++
      const inner = this.operand()
      this.take(')')
      return { column: inner.column, folded: inner.folded || /^to(?:lower|upper)$/i.test(token.v) }
    }
    const name = token.v.toLowerCase()
    const known = this.aliases.has(name) ? this.aliases.get(name) : this.table.columns[name]
    if (known === null) throw new KqlError(`It filters on ${token.v}, which the query calculates itself.`)
    if (known === undefined) { this.unseen.add(token.v); return { column: `kql:${token.v}`, folded: false } }
    return { column: known, folded: false }
  }

  private values(many: boolean): string[] {
    const token = this.peek()
    if (!token) throw new KqlError('A value is missing at the end.')
    if (token.t === 'str' || token.t === 'num') { this.at++; return [token.v] }
    if (token.t === 'op' && token.v === '-' && this.peek(1)?.t === 'num') { this.at += 2; return [`-${this.peek(-1)!.v}`] }
    if (token.t === 'id' && this.lists.has(token.v.toLowerCase())) { this.at++; return this.lists.get(token.v.toLowerCase())! }
    if (token.t === 'id' && /^(?:dynamic|tolower|toupper|tostring)$/i.test(token.v) && this.is('(', 1)) { this.at += 2; const list = this.values(true); this.take(')'); return list }
    if (token.t === 'op' && (token.v === '(' || token.v === '[')) {
      const close = token.v === '(' ? ')' : ']'
      this.at++
      const list: string[] = []
      while (!this.is(close)) { list.push(...this.values(many)); if (this.is(',')) this.at++; else if (!this.is(close)) throw new KqlError(`A list has something this page cannot read, near "${this.peek()?.v ?? 'the end'}".`) }
      this.at++
      return list
    }
    throw new KqlError(`It compares with "${token.v}", whose value is not in the query.`)
  }

  /** A time limit does not matter for a command from a report. */
  private skipTime(): void {
    let depth = 0
    for (; this.at < this.tokens.length; this.at++) {
      if (!depth && (this.is('and') || this.is('or') || this.is(')'))) return
      if (this.is('(')) depth++
      if (this.is(')')) depth--
    }
  }

  private comparison(): Node {
    const { column, folded } = this.operand()
    if (column === 'time') { this.skipTime(); return YES }
    const token = this.peek()
    if (!token) throw new KqlError('The filter ends too early.')
    let operator = token.v.toLowerCase()
    const word = token.t !== 'str' && WORD_OPERATOR.test(operator)
    if (operator === 'matches' && this.is('regex', 1)) { this.at++; operator = 'regex' } else if (!word && !['==', '=~', '!=', '!~'].includes(operator)) throw new KqlError(`It uses "${token.v}", which is not supported here.`)
    this.at++
    const negative = operator.startsWith('!')
    if (negative) operator = operator === '!=' ? '==' : operator === '!~' ? '=~' : operator.slice(1)
    const values = this.values(/^(?:in~?|has_any|has_all)$/.test(operator))
    if (!values.length) throw new KqlError('It compares with an empty list.')
    const node = column === 'action' ? constant(values.some(value => this.table.actions!.test(value))) : test(column, operator, values, folded)
    return negative ? { k: 'not', of: node } : node
  }
}

const words = (tokens: Token[]): string[] | null => {
  const inner = tokens.filter(token => !(token.t === 'op' && '()[],'.includes(token.v)) && !(token.t === 'id' && /^(?:dynamic|pack_array)$/i.test(token.v)))
  return inner.length && inner.every(token => token.t === 'str' || token.t === 'num') ? inner.map(token => token.v) : null
}

export function compileKql(source: string): CompiledKql {
  const lists = new Map<string, string[]>()
  const queries = new Map<string, Token[]>()
  let main: Token[] | undefined
  for (const statement of split(tokenize(source), ';')) {
    if (!statement.length) continue
    if (statement[0]!.t === 'id' && statement[0]!.v.toLowerCase() === 'let' && statement[2]?.v === '=') {
      const name = statement[1]!.v.toLowerCase()
      const list = words(statement.slice(3))
      if (list) lists.set(name, list)
      else queries.set(name, statement.slice(3))
    } else if (!/^(?:set|declare)$/i.test(statement[0]!.v)) main = statement
  }
  if (!main) throw new KqlError('There is no query here, only definitions.')

  let stages = split(main, '|')
  for (let depth = 0; depth < 5; depth++) {
    const [first] = stages
    const inner = first?.length === 1 ? queries.get(first[0]!.v.toLowerCase()) : undefined
    if (!inner) break
    stages = [...split(inner, '|'), ...stages.slice(1)]
  }
  const [head = [], ...rest] = stages
  const name = head[0]?.v ?? ''
  if (/^(?:union|search|find|materialize)$/i.test(name) || head.length > 1) throw new KqlError('It reads several tables at once, which is not supported.')
  const table = TABLES[name.toLowerCase()]
  if (!table) throw new KqlError(`It reads ${name || 'no table'}. Only DeviceProcessEvents, DeviceRegistryEvents, DeviceFileEvents and SecurityEvent can be tested.`)

  const aliases = new Map<string, Column | null>()
  const unseen = new Set<string>()
  const filters: Node[] = []
  let counts = false
  for (const stage of rest) {
    const verb = stage[0]?.v.toLowerCase() ?? ''
    if (verb === 'where' || verb === 'filter') {
      if (counts) throw new KqlError('It filters on a count or a group of events. Only single events can be tested.')
      filters.push(new Filter(stage.slice(1), table, aliases, lists, unseen).parse())
    } else if (/^(?:extend|project|project-rename|distinct)$/.test(verb)) {
      for (const part of split(stage.slice(1), ',')) {
        if (part[1]?.v !== '=') continue
        const target = part[0]!.v.toLowerCase()
        const value = part.slice(2)
        const text = value.map(token => token.v.toLowerCase())
        // How a key and a value name are joined into one path.
        if (target === 'registrykey' && text.includes('strcat') && text.includes('registryvaluename')) aliases.set(target, 'TargetObject')
        else if (value.length === 1 && value[0]!.t === 'id') aliases.set(target, aliases.get(text[0]!) ?? table.columns[text[0]!] ?? null)
        else if (value.length === 4 && /^to(?:lower|string)$/.test(text[0]!)) aliases.set(target, aliases.get(text[2]!) ?? table.columns[text[2]!] ?? null)
        else aliases.set(target, null)
      }
    } else if (/^(?:summarize|make-series|count|top-nested)$/.test(verb)) counts = true
    else if (!/^(?:project-away|project-keep|project-reorder|sort|order|take|limit|top|as|serialize|render|sample|getschema|invoke)$/.test(verb)) {
      throw new KqlError(`It uses "${verb}", which is not supported. Only filters on single events can be tested.`)
    }
  }
  if (!filters.length) throw new KqlError('It has no filter, so it returns every event.')
  return { category: table.category, platforms: table.platforms, ast: { k: 'and', of: filters }, unseen: [...unseen], counts }
}

const START = /^\s*(?:let\s+\w+\s*=|[A-Z]\w*\s*(?:$|\|)|(?:union|search)\b)/m
const bare = (text: string): string => text.replace(/^\s*\/\/.*$/gm, '').trim()
export const looksLikeKql = (text: string): boolean => /^\s*\|\s*where\b/im.test(text) || /\b(?:Device\w+Events|SecurityEvent)\b\s*\|/.test(text)

/** Divides pasted text into queries, each with the comments above it. */
export function splitQueries(source: string): { title?: string; text: string }[] {
  const fenced = [...source.matchAll(/```(?:kql|kusto|kusto-query|csl)\s*\n([\s\S]*?)```/gi)].map(match => match[1]!)
  const out: string[] = []
  for (const part of fenced.length ? fenced : [source]) {
    let current = ''
    for (const block of part.replaceAll('\r\n', '\n').split(/\n\s*\n/)) {
      const hasQuery = bare(current).split(';').some(statement => statement.trim() && !/^\s*let\s/.test(statement))
      if (hasQuery && !bare(current).endsWith('|') && (!bare(block) || START.test(bare(block)) && !bare(block).startsWith('|'))) { out.push(current); current = block } else current += `${current ? '\n\n' : ''}${block}`
    }
    if (bare(current)) out.push(current)
  }
  return out.filter(text => bare(text)).map(text => {
    const title = /^\s*\/\/+\s*(?:(?:title|name)\s*:\s*)?(\S.{2,120}?)\s*$/im.exec(text.slice(0, text.search(/^\s*[^/\s]/m) + 1 || undefined))?.[1]
    return { text, ...(title && { title }) }
  })
}
