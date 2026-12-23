import { evaluate } from './evaluate.ts'
import { eventsFor } from './events.ts'
import type { Artifact, Category, Node, Platform, SyntheticEvent } from './types.ts'

/** A query that Microsoft publishes, read by `compileKql`. */
export interface Published {
  title: string
  url: string
  /** A rule raises an alert. A hunt is run by a person. */
  type: 'rule' | 'hunt'
  category: Category
  platforms: Platform[]
  ast: Node
  /** It also counts or groups events, which is not tested. */
  counts?: true
}

const finds = (query: Published, events: readonly SyntheticEvent[]): boolean => events.some(event => {
  if (event.category !== query.category || !query.platforms.includes(event.platform)) return false
  const { value, matched } = evaluate(query.ast, event)
  return value === true && matched.some(atom => !/^(?:Parent)?Image|^OriginalFileName/.test(atom.field))
})

/** The queries whose filter finds this command by more than a program name. */
export function publishedFor(artifact: Artifact, queries: readonly Published[]): Published[] {
  const events = eventsFor(artifact)
  return queries.filter(query => finds(query, events)).sort((a, b) => Number(b.type === 'rule') - Number(a.type === 'rule') || a.title.localeCompare(b.title))
}

/** A query that finds a large part of all attacks is an inventory. It says little about one command. */
export function selective(queries: readonly Published[], artifacts: readonly Artifact[], share = 0.04): Published[] {
  const events = artifacts.map(eventsFor)
  return queries.filter(query => events.filter(own => finds(query, own)).length <= artifacts.length * share)
}
