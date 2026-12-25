import assert from 'node:assert/strict'
import { test } from 'node:test'
import { readFile } from 'node:fs/promises'
import { parse } from 'yaml'
import type { StoredBrief } from '../src/pipeline/briefs.ts'
import { articleHtml, parseFeed } from '../src/pipeline/feeds.ts'
import { socialText, syndicate, type Site } from '../src/pipeline/publish.ts'
import { slugify } from '../src/pipeline/store.ts'
import { layout, markdown } from '../src/site/html.ts'

const site: Site = { name: 'HuntDeck', url: 'https://example.org/h', repository: 'https://example.org/r', tagline: 't', author: { name: 'A', url: 'https://example.org' } }
const brief: StoredBrief = {
  slug: '2026-01-01-x', title: 'X', date: '2026-01-01', type: 'report', description: 'd', tags: ['a', 'b', 'c', 'd', 'e'],
  reports: [], programs: [], assisted: false, sigma: 'a', body: 'Body.',
}

test('parses RSS and Atom and drops items without a date', () => {
  const rss = '<rss><channel><item><title>A &amp; B</title><link>https://e.example/a?utm_source=x</link><pubDate>Mon, 05 Jan 2026 10:00:00 GMT</pubDate><description>S</description></item><item><title>N</title><link>https://e.example/n</link></item></channel></rss>'
  assert.deepEqual(parseFeed(rss, 's').map(i => [i.title, i.url, i.published]), [['A & B', 'https://e.example/a', '2026-01-05']])
  const atom = '<feed><entry><title>T</title><link rel="alternate" href="https://e.example/t"/><updated>2026-01-06T00:00:00Z</updated><content type="html">&lt;p&gt;hi&lt;/p&gt;</content></entry></feed>'
  assert.deepEqual(parseFeed(atom, 's').map(i => [i.url, i.html]), [['https://e.example/t', '<p>hi</p>']])
  assert.throws(() => parseFeed('<html></html>', 's'))
})

test('finds the article among page furniture', () => {
  assert.equal(articleHtml('<html><body><nav>menu</nav><main><article><p>text</p></article></main></body></html>').includes('menu'), false)
  const builder = '<html><body><div><p>The operators ran several commands on the host.</p><pre>nltest /domain_trusts</pre></div><article><p>Subscribe</p></article></body></html>'
  assert.match(articleHtml(builder), /nltest/)
})

test('hostile report text cannot place markup or script links', () => {
  const html = markdown('A <script>alert(1)</script> [x](javascript:alert(1)) <img src=x onerror=y> `<b>` ![i](https://e.example/i.png)')
  assert.doesNotMatch(html, /<script|<img|javascript:|<b>/)
  const page = layout({ path: 'a/b/', title: '"><script>', description: '</title>', body: '', article: { published: '2026-01-01' } }, site, 'v')
  assert.doesNotMatch(page, /"><script>|<\/title><\/title>/)
  assert.match(page, /href="\.\.\/\.\.\/style\.css/)
})

test('publishing twice does not post twice, and one failure does not stop the rest', async () => {
  const calls: string[] = []
  const request = (async (url: string, init?: RequestInit) => {
    calls.push(`${init?.method ?? 'GET'} ${url}`)
    if (url.includes('medium')) return new Response('no', { status: 401 })
    if (init?.method === 'POST') {
      const { article } = JSON.parse(String(init.body))
      assert.equal(article.canonical_url, 'https://example.org/h/briefs/2026-01-01-x/')
      assert.equal(article.tags.length, 4)
      return Response.json({ url: 'https://dev.example/x' })
    }
    return Response.json([])
  }) as unknown as typeof fetch
  const env = { DEVTO_API_KEY: 'k', MEDIUM_TOKEN: 't' } as NodeJS.ProcessEnv
  assert.deepEqual((await syndicate(brief, site, env, request)).slice(3).map(r => r.status), ['published', 'failed'])
  const existing = (async () => Response.json([{ canonical_url: 'https://example.org/h/briefs/2026-01-01-x/', url: 'u' }])) as unknown as typeof fetch
  assert.equal((await syndicate(brief, site, { DEVTO_API_KEY: 'k' } as NodeJS.ProcessEnv, existing))[3]?.status, 'exists')
  assert.deepEqual((await syndicate(brief, site, { ...env, NEW_BRIEF: 'false' }, existing)).slice(3).map(r => r.status), ['exists', 'exists'])
  assert.deepEqual((await syndicate(brief, site, {} as NodeJS.ProcessEnv, request)).map(r => r.status), ['skipped', 'skipped', 'skipped', 'skipped', 'skipped'])
})

test('slugs are short and safe', () => {
  assert.equal(slugify('Hello, "World": a/b'), 'hello-world-ab')
  assert.ok(slugify('word '.repeat(60)).length <= 64)
  assert.equal(slugify('../../etc'), 'etc')
})

test('Bluesky and Mastodon get one post with the link, and never a second', async () => {
  const url = 'https://example.org/h/briefs/2026-01-01-x/'
  const posts: Record<string, any> = {}
  const network = (async (address: string, init?: RequestInit) => {
    const body = init?.body ? JSON.parse(String(init.body)) : undefined
    if (address.endsWith('createSession')) { assert.deepEqual(body, { identifier: 'a.bsky.social', password: 'p' }); return Response.json({ did: 'did:x', accessJwt: 'j' }) }
    if (address.includes('listRecords')) return Response.json({ records: posts.bluesky ? [{ uri: 'at://did:x/app.bsky.feed.post/1', value: posts.bluesky }] : [] })
    if (address.endsWith('createRecord')) { posts.bluesky = body.record; return Response.json({ uri: 'at://did:x/app.bsky.feed.post/1' }) }
    if (address.endsWith('verify_credentials')) return Response.json({ id: '7' })
    if (address.includes('/accounts/7/statuses')) return Response.json(posts.mastodon ? [{ url: 'm', content: `<a href="${url}">x</a>` }] : [])
    if (address === 'https://infosec.example/api/v1/statuses') { posts.mastodon = body; return Response.json({ url: 'm' }) }
    if (address.includes('indexnow')) { posts.index = body; return new Response('', { status: 202 }) }
    throw new Error(address)
  }) as unknown as typeof fetch
  const env = { BLUESKY_HANDLE: '@a.bsky.social', BLUESKY_APP_PASSWORD: 'p', MASTODON_URL: 'https://infosec.example/', MASTODON_TOKEN: 't' } as NodeJS.ProcessEnv
  const run = async (extra = {}) => (await syndicate(brief, { ...site, indexNow: 'abc' }, { ...env, ...extra }, network)).slice(0, 3).map(r => r.status)
  assert.deepEqual(await run(), ['published', 'published', 'published'])
  assert.equal(posts.bluesky.embed.external.uri, url)
  for (const { index, features } of posts.bluesky.facets) assert.equal(Buffer.from(posts.bluesky.text).subarray(index.byteStart, index.byteEnd).toString(), `#${features[0].tag}`)
  assert.ok(posts.mastodon.status.endsWith(url))
  assert.equal(posts.index.keyLocation, 'https://example.org/h/abc.txt')
  assert.deepEqual(await run({ NEW_BRIEF: 'false' }), ['published', 'exists', 'exists'])
  assert.equal((await syndicate(brief, site, { ...env, MASTODON_URL: 'http://plain.example' } as NodeJS.ProcessEnv, network))[2]!.status, 'failed')
})

test('a job that reads the output of another job names it', async () => {
  const { jobs } = parse(await readFile('.github/workflows/daily.yml', 'utf8')) as { jobs: Record<string, { needs?: string | string[] }> }
  for (const [name, job] of Object.entries(jobs)) for (const [, used] of JSON.stringify(job).matchAll(/needs\.(\w+)\./g)) assert.ok([job.needs].flat().includes(used), `${name} reads ${used}`)
})

test('a post fits the limit of the network', () => {
  const long = { title: 'word '.repeat(80).trim(), description: 'text '.repeat(200).trim() }
  for (const limit of [300, 470]) for (const item of [long, { ...long, title: 'Short' }, brief]) assert.ok(socialText(item, limit).length <= limit)
  assert.match(socialText(brief, 300), /^X\n\nd\n\n#ThreatHunting/)
})
