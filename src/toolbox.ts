/** Small helpers for the toolbox page. No network, no dependencies. */

const FILE_ENDINGS = new Set(('exe dll sys bat cmd ps1 psm1 vbs vbe js jse wsf hta lnk msi scr com cpl ocx inf txt log dat bin tmp cfg conf config ini xml json yml yaml ' +
  'csv doc docx xls xlsx ppt pptx pdf rtf zip rar cab iso img vhd jpg jpeg png gif svg ico html htm php asp aspx jsp jar class py pyc sh bash zsh plist pkg dmg app elf so dylib ko key pem crt cer pfx evtx db sqlite bak old md rs go cpp java kt swift hiv dit local lan internal localdomain').split(' '))
FILE_ENDINGS.delete('com')
FILE_ENDINGS.delete('app')

export const refang = (text: string): string => text
  .replace(/\bh(?:xx|XX|tt)p(s?)\b(?=\s*(?:\[?:\]?|:\/\/|\[:\/\/\]))/gi, 'http$1')
  .replace(/\[:\/\/\]|\[:\]\/\//g, '://').replace(/\s?[[({]\s?(?:\.|dot)\s?[\])}]\s?/gi, '.')
  .replace(/\s?[[({]\s?(?:@|at)\s?[\])}]\s?/gi, '@').replace(/\[:\]/g, ':')

export const defang = (text: string): string => text
  .replace(/\bhttp(s?):\/\//gi, 'hxxp$1://')
  .replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, ip => ip.replaceAll('.', '[.]'))
  .replace(/\b(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z]\b/gi, host => (isHost(host) ? host.replace(/\.(?=[^.]*$)/, '[.]') : host))

const isHost = (name: string): boolean => {
  const ending = name.split('.').pop()!.toLowerCase()
  return !FILE_ENDINGS.has(ending) && ending.length >= 2 && ending.length <= 18
}

export interface Indicator { type: string; value: string }

/** Pulls network and file indicators out of any text, fanged or not. */
export function indicators(source: string): Indicator[] {
  const text = refang(source)
  const found: Indicator[] = []
  const seen = new Set<string>()
  const add = (type: string, value: string) => {
    const key = `${type}:${value.toLowerCase()}`
    if (!seen.has(key)) { seen.add(key); found.push({ type, value }) }
  }
  for (const [url] of text.matchAll(/\bhttps?:\/\/[^\s"'<>|^`{}]+/gi)) add('URL', url.replace(/[),.;\]]+$/, ''))
  for (const [ip] of text.matchAll(/(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.]*\d)/g)) if (ip.split('.').every(part => Number(part) < 256)) add('IP address', ip)
  for (const [mail] of text.matchAll(/\b[\w.+-]+@(?:[a-z0-9-]+\.)+[a-z]{2,18}\b/gi)) add('Email', mail)
  for (const [host] of text.matchAll(/(?<![\w@\\/.-])(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,18}\b(?![\\(-])/gi)) if (isHost(host) && (/[a-z]$/.test(host) && !/\.\w*[A-Z]\w*$/.test(host) || host === host.toUpperCase())) add('Domain', host.toLowerCase())
  for (const { value } of found.filter(item => item.type === 'URL')) {
    try { const { hostname } = new URL(value); if (/[a-z]/i.test(hostname) && hostname.includes('.')) add('Domain', hostname) } catch { /* not a URL after all */ }
  }
  for (const [hash] of text.matchAll(/\b(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b/gi)) add({ 64: 'SHA-256', 40: 'SHA-1', 32: 'MD5' }[hash.length]!, hash.toLowerCase())
  for (const [cve] of text.matchAll(/\bCVE-\d{4}-\d{4,7}\b/gi)) add('CVE', cve.toUpperCase())
  for (const [technique] of text.matchAll(/\bT1\d{3}(?:\.\d{3})?\b/g)) add('ATT&CK technique', technique)
  return found
}

const printable = (text: string): boolean => text.length > 3 && (text.match(/[\x20-\x7e\r\n\t]/g)?.length ?? 0) / text.length > 0.92

function fromBase64(value: string): string | null {
  try {
    const bytes = Uint8Array.from(atob(value.replace(/\s/g, '').replaceAll('-', '+').replaceAll('_', '/')), char => char.charCodeAt(0))
    for (const encoding of ['utf-16le', 'utf-8']) {
      const text = new TextDecoder(encoding).decode(bytes).replace(/\0+$/, '')
      if (printable(text)) return text
    }
  } catch { /* not Base64 */ }
  return null
}

export interface Decoded { how: string; text: string }

/** Undoes the encodings seen in attacker commands, one layer at a time. */
export function decode(source: string): Decoded[] {
  const layers: Decoded[] = []
  let text = source.trim()
  for (let depth = 0; depth < 6; depth++) {
    const next = decodeOnce(text)
    if (!next || next.text === text) break
    layers.push(next)
    text = next.text
  }
  return layers
}

function decodeOnce(text: string): Decoded | null {
  for (const [candidate] of text.matchAll(/[A-Za-z0-9+/_-]{16,}={0,2}/g)) {
    if (/^[a-f0-9]+$/i.test(candidate) || (candidate.length % 4 === 1)) continue
    const plain = fromBase64(candidate)
    if (plain) return { how: 'Base64', text: plain }
  }
  if (/(?:%[0-9a-f]{2}){2,}|%[0-9a-f]{2}.*%[0-9a-f]{2}/i.test(text)) {
    try { return { how: 'URL encoding', text: decodeURIComponent(text) } } catch { /* a batch variable, not an encoding */ }
  }
  const hex = /(?:^|[^a-z0-9])(?:0x)?((?:[a-f0-9]{2}[\s,]?){8,})(?:$|[^a-z0-9])/i.exec(text)?.[1]?.replace(/[\s,]/g, '')
  if (hex && ![32, 40, 64].includes(hex.length)) {
    const plain = hex.match(/../g)!.map(pair => String.fromCharCode(parseInt(pair, 16))).join('').replaceAll('\0', '')
    if (printable(plain)) return { how: 'Hexadecimal', text: plain }
  }
  const list = /(?:\d{2,3}\s*,\s*){5,}\d{2,3}/.exec(text)?.[0]
  if (list) {
    const plain = list.split(',').map(Number).filter(n => n < 256).map(n => String.fromCharCode(n)).join('')
    if (printable(plain)) return { how: 'Character codes', text: plain }
  }
  if (/\^[a-z]|`[a-z]|['"]\s*\+\s*['"]/i.test(text)) return { how: 'Carets, backticks and joined strings removed', text: text.replace(/\^(.)/g, '$1').replace(/`([^0abfnrtv\s])/gi, '$1').replace(/['"]\s*\+\s*['"]/g, '') }
  return null
}

export interface Moment { how: string; iso: string }

/** Reads a bare number as each timestamp format it could be. */
export function timestamps(text: string): Moment[] {
  const value = text.trim()
  if (!/^\d{9,19}$/.test(value)) return []
  const n = Number(value)
  const readings: [string, number][] = [
    ['Unix seconds', n * 1000], ['Unix milliseconds', n], ['Unix microseconds', n / 1000],
    ['Windows FILETIME', n / 10_000 - 11_644_473_600_000], ['Chrome and WebKit', n / 1000 - 11_644_473_600_000],
    ['macOS absolute time', (n + 978_307_200) * 1000],
  ]
  return readings.filter(([, ms]) => ms > Date.UTC(2000, 0) && ms < Date.UTC(2040, 0)).map(([how, ms]) => ({ how, iso: new Date(ms).toISOString() }))
}
