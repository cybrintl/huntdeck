import { parse } from 'yaml'

/**
 * House style, enforced in code. Every sentence HuntDeck publishes passes
 * through `lintProse`, whether it came from a template, a note in
 * `knowledge/` or a language model. CI runs the same check on the repository.
 */

export interface StyleIssue { rule: string; excerpt: string }

const PATTERNS: [rule: string, pattern: RegExp][] = [
  ['em or en dash', /[\u2012-\u2015\u2212]| -- /u],
  ['emoji', /\p{Extended_Pictographic}|\p{Regional_Indicator}|\u{fe0f}/u],
  ['curly quote or ellipsis character', /[\u2018-\u201f\u2026]/u],
  ['exclamation mark', /!(?=\s|$)/],
  ['stock vocabulary', /\b(?:delv(?:e|es|ing)|leverag(?:e|es|ed|ing)|utili[sz](?:e|es|ed|ing)|robust|seamless(?:ly)?|holistic|cutting-edge|game.?chang\w+|unlock(?:s|ing)?|empower\w*|elevat(?:e|es|ing) your|supercharg\w+|landscape|realm|tapestry|testament|treasure trove|beacon|multifaceted|meticulous(?:ly)?|intricate|intricac\w+|pivotal|paramount|crucial(?:ly)?|vital|comprehensive|foster(?:s|ing)?|harness(?:es|ing)?|streamlin\w+|revolutioni[sz]\w+|underscor\w+|showcas\w+|bolster\w*|navigat(?:e|ing) the|ever-(?:evolving|changing|growing)|fast-paced|notably|moreover|furthermore|additionally|sophisticated|nuanced|actionable insights?|best-in-class|state-of-the-art|deep dive|myriad|plethora)\b/i],
  ['filler opening', /\b(?:it(?:'s| is) (?:worth|important to) (?:noting|note|mention\w*|remember\w*)|in today's|in (?:an|the) era of|in the world of|when it comes to|at the end of the day|in conclusion|in summary|to sum up|let's (?:explore|dive|take a look|break)|here's (?:the|what|why)|the bottom line|needless to say|buckle up|look no further)\b/i],
  ['negative parallelism', /\b(?:not (?:just|only|merely|simply)\b[^.]{0,80}\b(?:but|it's|it is)\b|isn't (?:just|about)\b|more than just)\b/i],
  ['rhetorical question', /\b(?:the (?:result|catch|kicker|takeaway|best part)|why|so what)\?/i],
  ['unearned certainty', /\b(?:undoubtedly|unquestionably|guarantee[sd]?|foolproof|bulletproof|undetect(?:able|ed)|no one (?:is|has)|nobody (?:is|has)|every vendor|completely invisible)\b/i],
  // The pipeline has no experience to report, so it must not claim any.
  ['invented experience', /\b(?:in my (?:experience|career|lab)|I(?:'ve| have) (?:seen|worked|tested|observed|found)|we (?:tested|observed|saw|found|recently)|our (?:team|customers|lab|SOC|telemetry)|I (?:tested|ran|saw|found|noticed))\b/i],
]

/** Removes quotations, code, links and tables, which are someone else's words. */
export function proseOnly(markdown: string): string {
  return markdown
    .replace(/^---\n[\s\S]*?\n---\n/, '')
    .replace(/```[\s\S]*?```/g, '\n')
    .replace(/^>.*$/gm, '')
    .replace(/^\|.*$/gm, '')
    .replace(/`[^`\n]*`/g, 'CODE')
    .replace(/\[([^\]]*)\]\([^)]*\)/g, 'LINK')
    .replace(/<[^>]+>/g, '')
}

export function lintProse(markdown: string): StyleIssue[] {
  const prose = proseOnly(markdown)
  const issues: StyleIssue[] = []
  for (const [rule, pattern] of PATTERNS) {
    const match = pattern.exec(prose)
    if (match) {
      issues.push({ rule, excerpt: prose.slice(Math.max(0, match.index - 30), match.index + 50).replace(/\s+/g, ' ').trim() })
    }
  }
  for (const paragraph of prose.split(/\n{2,}/)) {
    if (/^\s*(?:[-*#\d]|$)/.test(paragraph)) continue
    const sentences = paragraph.replace(/\s+/g, ' ').trim().split(/(?<=[.?])\s+(?=[A-Z])/)
    const long = sentences.find(sentence => sentence.split(' ').length > 42)
    if (long) issues.push({ rule: 'sentence over 42 words', excerpt: `${long.slice(0, 80)}...` })
    const starts = sentences.map(sentence => sentence.split(' ')[0])
    const repeat = starts.findIndex((word, i) => i > 1 && word === starts[i - 1] && word === starts[i - 2])
    if (repeat > 0) issues.push({ rule: 'three sentences in a row start alike', excerpt: sentences[repeat]!.slice(0, 80) })
  }
  return issues
}

/** Lints a repository file. In YAML every string stands alone. */
export function lintFile(file: string, source: string): StyleIssue[] {
  if (!/\.ya?ml$/.test(file)) return lintProse(source)
  const issues: StyleIssue[] = []
  const visit = (node: unknown): void => {
    if (typeof node === 'string') issues.push(...(/^https?:/.test(node) ? [] : lintProse(node)))
    else if (node && typeof node === 'object') Object.values(node).forEach(visit)
  }
  visit(parse(source))
  return issues
}

/** Typographic clean-up for third-party titles shown in our own headings. */
export const plainTypography = (value: string): string => value
  .replace(/[\u201c\u201d]/g, '"').replace(/[\u2018\u2019]/g, "'").replace(/\u2026/g, '...')
  .replace(/\s*[\u2012-\u2015]\s*/g, ' - ').replace(/\p{Extended_Pictographic}|\u{fe0f}/gu, '')
  .replace(/\s+/g, ' ').trim()
