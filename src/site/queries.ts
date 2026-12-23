import type { Query } from '../pipeline/kql.ts'

/** Writes queries as text that keeps its source, wherever it is pasted. */
export const testNote = ({ returnedRecordedEvent: found, broader }: Query): string => [
  found === undefined ? '' : found ? 'Tested: it finds the attack that the rule authors recorded.' : 'Tested: it runs. The rule authors recorded no attack to check it against.',
  broader ? 'It can return more than the Sigma rule, because it does not check the order of some words.' : '',
].filter(Boolean).join(' ')

export const queryText = (query: Query, commit: string): string => [
  `// ${query.title}`, `// Author: ${query.author}`,
  `// Source: https://github.com/SigmaHQ/sigma/blob/${commit}/${query.path}`,
  '// License: Detection Rule License 1.1. Converted by pySigma for Microsoft Defender XDR.',
  ...(testNote(query) ? [`// ${testNote(query)}`] : []), query.kql].join('\n')

export function queryFile(title: string, queries: readonly Query[], commit: string, notes: string[] = []): string {
  const head = [...(queries.length > 1 ? [title, `${queries.length} queries. Run them one at a time, over a short period first.`] : []), ...notes]
  return `${head.length ? `${head.map(line => `// ${line}`).join('\n')}\n\n` : ''}${queries.map(query => queryText(query, commit)).join('\n\n\n')}\n`
}
