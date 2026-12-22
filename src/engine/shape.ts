/**
 * Reduces an artifact to the part an adversary is unlikely to change between
 * intrusions. Hosts, hashes, random names and payloads become `*`, so the same
 * behaviour in two reports has one identity in the ledger.
 */
export function shape(raw: string): string {
  return raw
    .replace(/["'`^]/g, '')
    .replace(/\b[a-z][a-z0-9+.-]*:\/\/[^\s)]+/gi, 'http*')
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b/g, '*')
    .replace(/<[^<>\s][^<>]*>|\[[A-Z_ ]{4,}\]/g, '*')
    .replace(/\{?[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\}?/gi, '*')
    .replace(/[A-Za-z0-9+/=_-]{40,}/g, '*')
    .replace(/\bredacted\b/gi, '*')
    .replace(/\\Users\\[^\\]+\\/gi, '\\Users\\*\\')
    .replace(/\$(?!env\b)\w+/gi, '$*')
    .replace(/[^\s\\/=:,;|&()]+/g, token => (isDisposable(token) ? token.replace(/^[^.]*/, '*') : token))
    .toLowerCase()
    .replace(/\*(?:[\s*]*\*)+/g, '*')
    .replace(/\s+/g, ' ')
    .trim()
}

/** Random-looking stems: long digit runs, hex strings, or letters and digits interleaved. */
function isDisposable(token: string): boolean {
  const stem = token.replace(/^\$?/, '').replace(/\.\w{1,5}$/, '')
  if (stem.length < 5 || stem.startsWith('-')) return false
  if (/^\d{5,}$/.test(stem) || /^[0-9a-f]{12,}$/i.test(stem)) return true
  if (/^[a-z]+(?:32|64|86)?$/.test(stem) || /^[A-Z][a-z]+(?:[A-Z][a-z]+)*(?:32|64)?$/.test(stem)) return false
  if (!/^[A-Za-z0-9]+$/.test(stem)) return false
  let switches = 0
  for (let i = 1; i < stem.length; i++) if (characterClass(stem[i]!) !== characterClass(stem[i - 1]!)) switches++
  const vowels = stem.match(/[aeiou]/gi)?.length ?? 0
  return (switches >= 3 && vowels / stem.length < 0.45) || (switches >= 2 && vowels / stem.length <= 0.2)
}

const characterClass = (char: string): string => (/\d/.test(char) ? '0' : char < 'a' ? 'A' : 'a')

/** Strings worth searching for: the arguments and path parts that survive `shape`. */
export function anchors(raw: string): string[] {
  const seen = new Set<string>()
  for (const token of shape(raw).split(/[\s"',;|&()]+/)) {
    for (const part of token.split('*')) {
      const clean = part.replace(/^[\\/:=.]+(?=[a-z]:)|[\\/:=.]+$/g, '')
      if (clean.length >= 3 && !/^(?:http|https|the|and|c:|hklm|hkcu|\/dev\/null)$/.test(clean)) seen.add(clean)
    }
  }
  return [...seen].slice(0, 8)
}
