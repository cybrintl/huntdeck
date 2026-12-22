import { Marked } from 'marked'
import type { Site } from '../pipeline/publish.ts'

export const escape = (value: string): string => value
  .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')

const safeUrl = (href: string): string | null => (/^(?:https?:\/\/|\/|#)/i.test(href) ? href : null)

const id = (text: string): string => text.toLowerCase().replace(/<[^>]+>|&\w+;/g, '').replace(/[^\w]+/g, '-').replace(/^-|-$/g, '')

/**
 * Report titles and quotations are third-party text. Raw HTML is escaped and
 * only http links survive, so a hostile feed cannot place markup on the site.
 */
const marked = new Marked({
  gfm: true,
  renderer: {
    html: ({ text }) => escape(text),
    image: ({ text }) => escape(text),
    link({ href, tokens }) {
      const url = safeUrl(href)
      const text = this.parser.parseInline(tokens)
      return url ? `<a href="${escape(url)}">${text}</a>` : text
    },
    heading({ tokens, depth }) {
      const text = this.parser.parseInline(tokens)
      return `<h${depth} id="${id(text)}">${text}</h${depth}>\n`
    },
  },
})

export const markdown = (source: string): string => marked.parse(source, { async: false })

export interface Page {
  /** Directory path below the site root, with trailing slash, or a file name. */
  path: string
  title: string
  description: string
  body: string
  script?: string
  article?: { published: string }
  bodyAttributes?: string
}

const NAV: [string, string][] = [['briefs/', 'Briefs'], ['behaviors/', 'Behaviors'], ['replay/', 'Replay'], ['method/', 'Method'], ['about/', 'About']]

export function layout(page: Page, site: Site, assets: string): string {
  const depth = page.path === '404.html' ? null : page.path.split('/').length - 1
  // The 404 page is served from any depth, so it needs absolute links.
  const root = depth === null ? `${new URL(site.url).pathname.replace(/\/$/, '')}/` : '../'.repeat(depth) || './'
  const url = `${site.url}/${page.path}`
  const title = page.path === '' ? `${site.name}: ${site.tagline}` : `${page.title} | ${site.name}`
  const structured = page.article && JSON.stringify({
    '@context': 'https://schema.org', '@type': 'TechArticle', headline: page.title, description: page.description,
    datePublished: page.article.published, url, publisher: { '@type': 'Organization', name: site.name, url: site.url },
    editor: { '@type': 'Person', ...site.author },
  }).replace(/</g, '\\u003c')
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; script-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'">
<title>${escape(title)}</title>
<meta name="description" content="${escape(page.description)}">
<link rel="canonical" href="${escape(url)}">
<meta property="og:title" content="${escape(page.title)}">
<meta property="og:description" content="${escape(page.description)}">
<meta property="og:type" content="${page.article ? 'article' : 'website'}">
<meta property="og:url" content="${escape(url)}">
<link rel="icon" href="${root}favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="${root}style.css?${assets}">
<link rel="alternate" type="application/rss+xml" title="${escape(site.name)} briefs" href="${root}feed.xml">
${structured ? `<script type="application/ld+json">${structured}</script>` : ''}
</head>
<body${page.bodyAttributes ? ` ${page.bodyAttributes}` : ''}>
<a class="skip" href="#main">Skip to content</a>
<header class="site"><div class="wrap">
<a class="brand" href="${root}">${escape(site.name)}</a>
<nav aria-label="Main">${NAV.map(([href, text]) => `<a href="${root}${href}"${page.path.startsWith(href) ? ' aria-current="page"' : ''}>${text}</a>`).join('')}</nav>
</div></header>
<main id="main"><div class="wrap">
${page.body.replaceAll('{root}', root)}
</div></main>
<footer class="site"><div class="wrap">
<p>Maintained by <a href="${escape(site.author.url)}">${escape(site.author.name)}</a>. Compiled by an <a href="${escape(site.repository)}">open-source pipeline</a>. Verdicts describe public rule logic against reported text and nothing else.</p>
<p>Sigma rules belong to their authors under the <a href="https://github.com/SigmaHQ/Detection-Rule-License">Detection Rule License</a>. <a href="${root}feed.xml">RSS</a>, <a href="${root}api/behaviors.json">JSON</a></p>
</div></footer>
${page.script ? `<script type="module" src="${root}${page.script}?${assets}"></script>` : ''}
</body>
</html>
`
}
