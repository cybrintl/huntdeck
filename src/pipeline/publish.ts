import type { StoredBrief } from './briefs.ts'

/**
 * Syndication. The brief on the project site is always the original; every
 * copy carries a canonical link back to it.
 */
export interface Site { name: string; url: string; repository: string; tagline: string; author: { name: string; url: string }; /** Public key that tells search engines a page is new. The site serves it as a file. */ indexNow?: string }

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

const HASHTAGS = ['ThreatHunting', 'DFIR', 'InfoSec', 'BlueTeam']

/** Title, one line and tags, cut to what the network allows. The link is not part of the count. */
export function socialText(brief: Pick<StoredBrief, 'title' | 'description'>, limit: number): string {
  const tags = HASHTAGS.map(tag => `#${tag}`).join(' ')
  const room = limit - tags.length - 4
  const cut = (text: string, max: number): string => (text.length <= max ? text : `${text.slice(0, Math.max(0, max - 3)).replace(/\s+\S*$/, '')}...`)
  const title = cut(brief.title, room)
  const rest = room - title.length
  return [title, ...(rest > 40 ? [cut(brief.description, rest)] : []), tags].join('\n\n')
}

async function bluesky(brief: StoredBrief, site: Site, password: string, request: Fetch, env: NodeJS.ProcessEnv): Promise<PublishResult> {
  const service = 'https://bsky.social/xrpc'
  const url = briefUrl(site, brief)
  const session = await json(await request(`${service}/com.atproto.server.createSession`, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ identifier: env.BLUESKY_HANDLE!.trim().replace(/^@/, ''), password }),
  })) as { did: string; accessJwt: string }
  const authorization = `Bearer ${session.accessJwt}`
  const link = (uri: string): string => `https://bsky.app/profile/${session.did}/post/${uri.split('/').pop()}`
  const { records } = await json(await request(`${service}/com.atproto.repo.listRecords?${new URLSearchParams({ repo: session.did, collection: 'app.bsky.feed.post', limit: '50' })}`, { headers: { authorization } })) as { records: { uri: string; value: { embed?: { external?: { uri: string } } } }[] }
  const existing = records.find(record => record.value.embed?.external?.uri === url)
  if (existing) return { target: 'Bluesky', status: 'exists', detail: link(existing.uri) }
  const text = socialText(brief, 300)
  // Tags work only with their position in bytes.
  const facets = HASHTAGS.map(tag => {
    const byteStart = Buffer.byteLength(text.slice(0, text.lastIndexOf(`#${tag}`)))
    return { index: { byteStart, byteEnd: byteStart + tag.length + 1 }, features: [{ $type: 'app.bsky.richtext.facet#tag', tag }] }
  })
  const created = await json(await request(`${service}/com.atproto.repo.createRecord`, {
    method: 'POST', headers: { authorization, 'content-type': 'application/json' },
    body: JSON.stringify({ repo: session.did, collection: 'app.bsky.feed.post', record: {
      $type: 'app.bsky.feed.post', text, facets, langs: ['en'], createdAt: new Date().toISOString(),
      embed: { $type: 'app.bsky.embed.external', external: { uri: url, title: brief.title, description: brief.description } },
    } }),
  })) as { uri: string }
  return { target: 'Bluesky', status: 'published', detail: link(created.uri) }
}

async function mastodon(brief: StoredBrief, site: Site, token: string, request: Fetch, env: NodeJS.ProcessEnv): Promise<PublishResult> {
  const server = new URL(env.MASTODON_URL!).origin
  if (!server.startsWith('https://')) throw new Error('MASTODON_URL has to start with https://')
  const url = briefUrl(site, brief)
  const headers = { authorization: `Bearer ${token}` }
  const { id } = await json(await request(`${server}/api/v1/accounts/verify_credentials`, { headers })) as { id: string }
  const recent = await json(await request(`${server}/api/v1/accounts/${encodeURIComponent(id)}/statuses?limit=40`, { headers })) as { url: string; content: string }[]
  // The server splits a link with markup, but keeps the whole address in it.
  const existing = recent.find(status => status.content.includes(url))
  if (existing) return { target: 'Mastodon', status: 'exists', detail: existing.url }
  // Most servers allow 500 characters and count any link as 23.
  const created = await json(await request(`${server}/api/v1/statuses`, {
    method: 'POST', headers: { ...headers, 'content-type': 'application/json', 'idempotency-key': url },
    body: JSON.stringify({ status: `${socialText(brief, 470)}\n\n${url}`, language: 'en', visibility: 'public' }),
  })) as { url: string }
  return { target: 'Mastodon', status: 'published', detail: created.url }
}

/** Tells Bing and the engines that share its list about the new page. Google does not take part. */
async function indexNow(brief: StoredBrief, site: Site, key: string, request: Fetch): Promise<PublishResult> {
  const response = await request('https://api.indexnow.org/indexnow', {
    method: 'POST', headers: { 'content-type': 'application/json; charset=utf-8' },
    body: JSON.stringify({ host: new URL(site.url).host, key, keyLocation: `${site.url}/${key}.txt`, urlList: [briefUrl(site, brief), `${site.url}/briefs/`] }),
  })
  if (!response.ok) throw new Error(`HTTP ${response.status}: ${(await response.text()).slice(0, 200)}`)
  return { target: 'Search engines', status: 'published', detail: `accepted with HTTP ${response.status}` }
}

type Send = (brief: StoredBrief, site: Site, secret: string, request: Fetch, env: NodeJS.ProcessEnv) => Promise<PublishResult>

export async function syndicate(brief: StoredBrief, site: Site, env = process.env, request: Fetch = fetch): Promise<PublishResult[]> {
  const targets: [string, string | undefined, Send][] = [
    ['Search engines', site.indexNow, indexNow],
    ['Bluesky', env.BLUESKY_HANDLE && env.BLUESKY_APP_PASSWORD, bluesky],
    ['Mastodon', env.MASTODON_URL && env.MASTODON_TOKEN, mastodon],
    ['dev.to', env.DEVTO_API_KEY, devTo],
    ['Medium', env.MEDIUM_TOKEN, medium],
  ]
  const results: PublishResult[] = []
  for (const [target, secret, send] of targets) {
    if (!secret) { results.push({ target, status: 'skipped', detail: 'no credential configured' }); continue }
    // The networks can be asked what is already there, and search engines may hear it twice. Medium can do neither.
    if (target === 'Medium' && env.NEW_BRIEF === 'false') { results.push({ target, status: 'exists', detail: 'sent by an earlier run today' }); continue }
    try { results.push(await send(brief, site, secret, request, env)) } catch (error) {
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
