import type { Node, SyntheticEvent } from './types.ts'

/**
 * Words of which at least one must occur in an event for a rule to be true, or
 * `null` when the rule gives no such guarantee. Looking for a word is far
 * cheaper than evaluating the rule, and most rules fail this for most events.
 */
export function requiredWords(node: Node): string[] | null {
  switch (node.k) {
    case 'atom': {
      if (!['eq', 'contains', 'startswith', 'endswith'].includes(node.op) || !node.values.length) return null
      const words = node.values.map(value => value.toLowerCase().match(/[a-z0-9]+/g)?.reduce((a, b) => (b.length > a.length ? b : a)) ?? '')
      if (node.all) { const best = words.reduce((a, b) => (b.length > a.length ? b : a)); return best.length > 1 ? [best] : null }
      return words.every(word => word.length > 1) ? [...new Set(words)] : null
    }
    case 'not': return null
    case 'or': {
      const parts = node.of.map(requiredWords)
      return parts.every(part => part !== null) ? [...new Set(parts.flat())] : null
    }
    case 'and': {
      // Any child will do. The one with the longest shortest word rules out most.
      const strength = (words: string[]): number => Math.min(...words.map(word => word.length)) - words.length / 50
      return node.of.map(requiredWords).filter(part => part !== null)
        .reduce<string[] | null>((best, part) => (!best || strength(part) > strength(best) ? part : best), null)
    }
  }
}

export const eventText = (event: SyntheticEvent): string =>
  Object.values(event.fields).flatMap(values => values.map(value => value.text)).join('\n').toLowerCase()
