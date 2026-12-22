const SMALL = ['no', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine', 'ten']

export const count = (n: number): string => SMALL[n] ?? n.toLocaleString('en-US')
export const Count = (n: number): string => count(n).replace(/^./, c => c.toUpperCase())
export const plural = (n: number, one: string, many = `${one}s`): string => (n === 1 ? one : many)
export const verb = (n: number, one: string, many: string): string => (n === 1 ? one : many)

export const longDate = (iso: string): string => new Date(`${iso}T00:00:00Z`)
  .toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric', timeZone: 'UTC' })

export const list = (items: string[]): string =>
  items.length < 3 ? items.join(' and ') : `${items.slice(0, -1).join(', ')} and ${items.at(-1)}`

/** Stable choice between equivalent phrasings, so a rebuild never rewrites history. */
export function pick<T>(seed: string, options: readonly T[]): T {
  let hash = 7
  for (const char of seed) hash = (hash * 31 + char.codePointAt(0)!) >>> 0
  return options[hash % options.length]!
}

/** Inline code that survives backticks and table pipes in a command line. */
export function code(value: string, max = 110): string {
  const short = value.length > max ? `${value.slice(0, max - 4).trimEnd()} ...` : value
  const fence = short.includes('`') ? '``' : '`'
  const pad = /^`|`$/.test(short) ? ' ' : ''
  return `${fence}${pad}${short}${pad}${fence}`
}

export const cell = (value: string): string => value.replace(/\|/g, '\\|').replace(/\s+/g, ' ')

export const linkText = (value: string): string => value.replace(/([[\]])/g, '\\$1').replace(/</g, '&lt;')
