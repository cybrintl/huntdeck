import { parseHTML } from 'linkedom'
import { detectQuery, isTradecraftSection, normalizeText, type Block, type QueryLanguage } from '../engine/extract.ts'

export interface PublishedQuery {
  language: QueryLanguage
  /** Section title or leading comment that says what the query looks for. */
  title: string
  /** Tables or data sources named by the query. */
  tables: string[]
}

export interface ParsedReport {
  blocks: Block[]
  queries: PublishedQuery[]
  techniques: string[]
  cves: string[]
  /** Paragraph text of tradecraft sections, for optional summarisation. */
  narrative: string
  words: number
}

const unique = <T>(values: Iterable<T>): T[] => [...new Set(values)]

function revealAddress(hex: string): string {
  const bytes = (hex.match(/../g) ?? []).map(pair => Number.parseInt(pair, 16))
  return bytes.slice(1).map(byte => String.fromCharCode(byte ^ bytes[0]!)).join('')
}

/** Reads article HTML into positioned blocks. Scripts and page furniture are dropped. */
export function parseReport(html: string): ParsedReport {
  const { document } = parseHTML(`<!doctype html><html><body>${html}</body></html>`)
  for (const node of document.querySelectorAll('script,style,nav,footer,aside,form,noscript,svg')) node.remove()
  // Cloudflare hides anything shaped like an address, including `ssh user@host`.
  for (const node of document.querySelectorAll('[data-cfemail]')) {
    node.replaceWith(document.createTextNode(revealAddress(node.getAttribute('data-cfemail') ?? '')))
  }
  for (const br of document.querySelectorAll('br')) br.replaceWith(document.createTextNode('\u2028'))

  const blocks: Block[] = []
  const queries: PublishedQuery[] = []
  const narrative: string[] = []
  let section = ''
  let sectionDepth = 9
  let title = ''
  /** Last short line before a query, which is where publishers explain it. */
  let caption = ''

  const selector = 'h1,h2,h3,h4,h5,h6,p,li,td,pre,code,em,strong,b,i,tt,kbd,blockquote'
  for (const element of document.querySelectorAll(selector)) {
    const tag = element.tagName.toLowerCase()
    const raw = element.textContent ?? ''
    if (!raw.trim()) continue

    if (/^h[1-6]$/.test(tag)) {
      const depth = Number(tag[1])
      title = normalizeText(raw)
      caption = ''
      // A subsection of "Mitigations" is still mitigation advice.
      if (depth <= sectionDepth || isTradecraftSection(section)) {
        section = title
        sectionDepth = depth
      }
      continue
    }

    if (tag === 'pre' || (tag === 'code' && !element.closest('pre'))) {
      const source = raw.replaceAll('\u2028', '\n')
      const language = raw.length > 40 ? detectQuery(source) : null
      if (language) {
        const comment = /^\s*(?:\/\/|#|--)\s*(.{8,120})$/m.exec(source)?.[1]
        queries.push({
          language,
          title: normalizeText(comment || caption || title).replace(/[:.]$/, '') || 'Untitled query',
          tables: unique(raw.match(/\b(?:Device\w+|SigninLogs|AuditLogs|OfficeActivity|CloudAppEvents|Email\w*Events|SecurityEvent|Identity\w+Events|\w+_CL|Entra\w+Events)\b/g) ?? [])
            .filter(name => !/^Device(?:Id|Name|Type|Custom\w*)$/.test(name)).slice(0, 6),
        })
        caption = ''
        continue
      }
      blocks.push({ text: source, form: 'code', heading: section })
      continue
    }
    if (element.closest('pre,code')) continue
    if (tag !== 'td' && raw.trim().length > 12 && raw.trim().length < 130 && !/^\s*(?:please )?note\b/i.test(raw)) caption = raw
    if (/^(?:em|strong|b|i|tt|kbd)$/.test(tag)) {
      blocks.push({ text: raw, form: 'inline', heading: section })
      continue
    }
    if (tag === 'li' && element.querySelector('p,li')) continue
    if (tag === 'blockquote' && element.querySelector('p')) continue
    // A table cell often holds exactly one command.
    blocks.push({ text: raw, form: tag === 'td' ? 'inline' : 'prose', heading: section })
    if (isTradecraftSection(section) && (tag === 'p' || tag === 'li')) narrative.push(normalizeText(raw))
  }

  const text = normalizeText(document.body.textContent ?? '')
  return {
    blocks,
    queries,
    techniques: unique(text.match(/\bT1\d{3}(?:\.\d{3})?\b/g) ?? []),
    cves: unique((text.match(/\bCVE-\d{4}-\d{4,7}\b/gi) ?? []).map(id => id.toUpperCase())),
    narrative: narrative.join('\n'),
    words: text.split(' ').length,
  }
}
