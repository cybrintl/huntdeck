import assert from 'node:assert/strict'
import { test } from 'node:test'
import { readFile } from 'node:fs/promises'
import { parse } from 'yaml'
import type { StoredBrief } from '../src/pipeline/briefs.ts'
import { articleHtml, parseFeed } from '../src/pipeline/feeds.ts'
import { notifySearch, type Site } from '../src/pipeline/publish.ts'
import { slugify } from '../src/pipeline/store.ts'
import { layout, markdown } from '../src/site/html.ts'

const site: Site = { name: 'HuntDeck', url: 'https://example.org/h', repository: 'https://example.org/r', tagline: 't', author: { name: 'A', url: 'https://example.org' } }
const brief: StoredBrief = {
  slug: '2026-01-01-x', title: 'X', date: '2026-01-01', type: 'report', description: 'd',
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

test('search engines hear about a new article, and a refusal is an error', async () => {
  let sent: Record<string, unknown> = {}
  const network = (status: number): typeof fetch => (async (_: string, init: RequestInit) => { sent = JSON.parse(String(init.body)); return new Response('', { status }) }) as unknown as typeof fetch
  assert.match(await notifySearch(brief, { ...site, indexNow: 'abc' }, network(202)), /202/)
  assert.deepEqual(sent, { host: 'example.org', key: 'abc', keyLocation: 'https://example.org/h/abc.txt', urlList: ['https://example.org/h/briefs/2026-01-01-x/', 'https://example.org/h/briefs/'] })
  await assert.rejects(notifySearch(brief, { ...site, indexNow: 'abc' }, network(403)), /403/)
  assert.match(await notifySearch(brief, site, network(500)), /nothing sent/)
})

test('slugs are short and safe', () => {
  assert.equal(slugify('Hello, "World": a/b'), 'hello-world-ab')
  assert.ok(slugify('word '.repeat(60)).length <= 64)
  assert.equal(slugify('../../etc'), 'etc')
})

test('a job that reads the output of another job names it', async () => {
  const { jobs } = parse(await readFile('.github/workflows/daily.yml', 'utf8')) as { jobs: Record<string, { needs?: string | string[] }> }
  for (const [name, job] of Object.entries(jobs)) for (const [, used] of JSON.stringify(job).matchAll(/needs\.(\w+)\./g)) assert.ok([job.needs].flat().includes(used), `${name} reads ${used}`)
})
