import type { StoredBrief } from './briefs.ts'

/** What `config/site.json` holds. */
export interface Site {
  name: string
  url: string
  repository: string
  tagline: string
  author: { name: string; url: string }
  /** Public key that tells search engines a page is new. The site serves it as a file. */
  indexNow?: string
}

export const briefUrl = (site: Site, brief: Pick<StoredBrief, 'slug'>): string => `${site.url}/briefs/${brief.slug}/`

/** Tells Bing and the engines that share its list about a new article. Google does not take part. */
export async function notifySearch(brief: Pick<StoredBrief, 'slug'>, site: Site, request: typeof fetch = fetch): Promise<string> {
  if (!site.indexNow) return 'no key in config/site.json, nothing sent'
  const response = await request('https://api.indexnow.org/indexnow', {
    method: 'POST',
    headers: { 'content-type': 'application/json; charset=utf-8' },
    body: JSON.stringify({
      host: new URL(site.url).host, key: site.indexNow, keyLocation: `${site.url}/${site.indexNow}.txt`,
      urlList: [briefUrl(site, brief), `${site.url}/briefs/`],
    }),
  })
  if (!response.ok) throw new Error(`IndexNow answered HTTP ${response.status}: ${(await response.text()).slice(0, 200)}`)
  return `accepted with HTTP ${response.status}`
}
