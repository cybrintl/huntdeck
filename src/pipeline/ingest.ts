import type { Extractor } from '../engine/extract.ts'
import { articleHtml, get, parseFeed, type FeedItem, type Source } from './feeds.ts'
import { parseReport } from './report.ts'
import { loadSeen, saveReport, saveSeen, slugify, type ReportRecord } from './store.ts'

const pause = (ms: number) => new Promise(resolve => setTimeout(resolve, ms))

/** Feeds that carry less than this many characters are treated as teasers. */
const FULL_TEXT = 4000

export function toRecord(item: FeedItem, sourceName: string, extractor: Extractor): ReportRecord | null {
  const parsed = parseReport(item.html)
  const artifacts = extractor.extract(parsed.blocks)
  // A report with only file paths is an indicator list, not tradecraft.
  if (!artifacts.some(artifact => artifact.kind !== 'file')) return null
  return {
    id: `${item.published}-${item.source}-${slugify(item.title)}`,
    source: item.source,
    sourceName,
    title: item.title,
    url: item.url,
    published: item.published,
    summary: item.summary,
    techniques: parsed.techniques,
    cves: parsed.cves,
    queries: parsed.queries,
    artifacts,
  }
}

export interface IngestResult { source: string; status: 'ok' | 'failed'; items: number; kept: number; error?: string }

/**
 * Reads each feed, skips anything already seen, and stores the reports that
 * contain replayable tradecraft. One failing source never stops the others.
 */
export async function ingest(sources: Source[], extractor: Extractor, pages = 1): Promise<IngestResult[]> {
  const seen = await loadSeen()
  const results = await Promise.all(sources.map(async (source): Promise<IngestResult> => {
    let items = 0
    let kept = 0
    const bodies = new Set<string>()
    try {
      for (let page = 1; page <= (source.paged ? pages : 1); page++) {
        const url = page === 1 ? source.feed : `${source.feed}?paged=${page}`
        let batch: FeedItem[]
        try { batch = parseFeed(await get(url), source.id) } catch (error) {
          if (page > 1) break
          throw error
        }
        if (!batch.length) break
        for (const item of batch) {
          items++
          if (seen[item.url]) continue
          if (item.html.length < FULL_TEXT) {
            await pause(500)
            try {
              item.html = articleHtml(await get(item.url))
              // Two articles with one body means we read the page furniture.
              if (bodies.has(item.html)) throw new Error('no article body found on the page')
              bodies.add(item.html)
            } catch (error) {
              // Leave it unseen so that tomorrow's run tries again.
              console.warn(`${source.id}: ${item.url}: ${(error as Error).message}`)
              continue
            }
          }
          seen[item.url] = item.published
          const record = toRecord(item, source.name, extractor)
          if (record) { await saveReport(record); kept++ }
        }
      }
      return { source: source.id, status: 'ok', items, kept }
    } catch (error) {
      return { source: source.id, status: 'failed', items, kept, error: (error as Error).message }
    }
  }))
  await saveSeen(seen)
  return results
}
