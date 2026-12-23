import type { StoredBrief } from './briefs.ts'

/**
 * Syndication. The brief on the project site is always the original; every
 * copy carries a canonical link back to it.
 */
export interface Site { name: string; url: string; repository: string; tagline: string; author: { name: string; url: string } }

export interface PublishResult { target: string; status: 'published' | 'exists' | 'skipped' | 'failed'; detail: string }

type Fetch = typeof fetch

export const briefUrl = (site: Site, brief: Pick<StoredBrief, 'slug'>): string => `${site.url}/briefs/${brief.slug}/`

async function json(response: Response): Promise<any> {
  if (!response.ok) throw new Error(`HTTP ${response.status}: ${(await response.text()).slice(0, 200)}`)
  return response.json()
}

async function devTo(brief: StoredBrief, site: Site, key: string, request: Fetch): Promise<PublishResult> {
  const canonical = briefUrl(site, brief)
  const headers = { 'api-key': key, accept: 'application/vnd.forem.api-v1+json', 'content-type': 'application/json' }
  // A re-run of the workflow must not post twice.
  const mine = await json(await request('https://dev.to/api/articles/me/all?per_page=100', { headers })) as { canonical_url: string; url: string }[]
  const existing = mine.find(article => article.canonical_url === canonical)
  if (existing) return { target: 'dev.to', status: 'exists', detail: existing.url }
  const created = await json(await request('https://dev.to/api/articles', {
    method: 'POST',
    headers,
    body: JSON.stringify({
      article: {
        title: brief.title, body_markdown: brief.body, published: true, canonical_url: canonical,
        description: brief.description, tags: brief.tags.slice(0, 4),
      },
    }),
  }))
  return { target: 'dev.to', status: 'published', detail: created.url }
}

/** Works only with an integration token issued before Medium closed its API to new ones. */
async function medium(brief: StoredBrief, site: Site, token: string, request: Fetch): Promise<PublishResult> {
  const headers = { authorization: `Bearer ${token}`, 'content-type': 'application/json', accept: 'application/json' }
  const me = await json(await request('https://api.medium.com/v1/me', { headers }))
  const created = await json(await request(`https://api.medium.com/v1/users/${me.data.id}/posts`, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      title: brief.title, contentFormat: 'markdown', content: `# ${brief.title}\n\n${brief.body}`,
      canonicalUrl: briefUrl(site, brief), tags: brief.tags.slice(0, 5), publishStatus: 'public',
    }),
  }))
  return { target: 'Medium', status: 'published', detail: created.data.url }
}

export async function syndicate(brief: StoredBrief, site: Site, env = process.env, request: Fetch = fetch): Promise<PublishResult[]> {
  const targets: [string, string | undefined, typeof devTo][] = [
    ['dev.to', env.DEVTO_API_KEY, devTo],
    ['Medium', env.MEDIUM_TOKEN, medium],
  ]
  const results: PublishResult[] = []
  for (const [target, secret, send] of targets) {
    if (!secret) { results.push({ target, status: 'skipped', detail: 'no credential configured' }); continue }
    // dev.to can be asked what is already there. Medium cannot.
    if (target === 'Medium' && env.NEW_BRIEF === 'false') { results.push({ target, status: 'exists', detail: 'sent by an earlier run today' }); continue }
    try { results.push(await send(brief, site, secret, request)) } catch (error) {
      results.push({ target, status: 'failed', detail: (error as Error).message })
    }
  }
  return results
}

export const publishSummary = (brief: StoredBrief, site: Site, results: PublishResult[]): string => [
  `## ${brief.title}`, '',
  `Original: ${briefUrl(site, brief)}`, '',
  '| Target | Status | Detail |', '| --- | --- | --- |',
  ...results.map(result => `| ${result.target} | ${result.status} | ${result.detail.replaceAll('|', '\\|')} |`), '',
  'To post by hand:', '',
  `- Medium: open https://medium.com/p/import and paste ${briefUrl(site, brief)}. The import keeps the canonical link.`,
  `- Substack: open ${briefUrl(site, brief)}, copy the article, and paste it into a new post. Substack has no publishing API.`, '',
].join('\n')
