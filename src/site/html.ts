import { Marked } from 'marked'
import type { Site } from '../pipeline/publish.ts'
import { escape, icon, type Icon } from './text.ts'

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
  /** Uses the full width, for tables and the map. */
  wide?: boolean
  /** Address below the site root that replaced this page. */
  redirect?: string
}

export const NAV: [group: string, items: [href: string, text: string, icon: Icon][]][] = [
  ['Alerts', [['triage/', 'Check an alert', 'alert'], ['logs/', 'Check my logs', 'logs'], ['connect/', 'Add to your SIEM', 'connect'], ['accuracy/', 'How often it is right', 'rules']]],
  ['Rules', [['check/', 'Rule coverage', 'check'], ['my-rules/', 'My rules', 'own'], ['logging/', 'My logging', 'logging'], ['rules/', 'KQL and Sigma rules', 'rules']]],
  ['Hunt', [['hunts/', 'Ready-made hunts', 'hunts'], ['list/', 'My hunt list', 'list'], ['behaviors/', 'Attack library', 'library']]],
  ['Look up', [['programs/', 'Attacker tools', 'tools'], ['coverage/', 'ATT&CK map', 'coverage'], ['toolbox/', 'Decoder', 'toolbox']]],
  ['Read', [['briefs/', 'Blog', 'briefs'], ['reports/', 'Threat reports', 'reports'], ['guide/', 'Guide', 'guide']]],
]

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
  const current = (href: string): string => (page.path.startsWith(href) && (href || !page.path) ? ' aria-current="page"' : '')
  const item = (href: string, text: string, name: Icon): string =>
    `<a href="${root}${href}"${current(href)}>${icon(name)}<span>${escape(text)}</span>${href === 'list/' ? '<b class="count" data-count hidden></b>' : ''}</a>`
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; script-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'">
<title>${escape(title)}</title>
<meta name="description" content="${escape(page.description)}">
<link rel="canonical" href="${escape(url)}">
<meta property="og:title" content="${escape(page.path ? page.title : title)}">
<meta property="og:description" content="${escape(page.description)}">
<meta property="og:type" content="${page.article ? 'article' : 'website'}">
<meta property="og:url" content="${escape(url)}">
<meta property="og:image" content="${escape(site.url)}/social.png">
<meta name="twitter:card" content="summary_large_image">
<link rel="icon" href="${root}favicon.svg" type="image/svg+xml">
<script src="${root}theme.js?${assets}"></script>
<link rel="stylesheet" href="${root}style.css?${assets}">
<link rel="alternate" type="application/rss+xml" title="${escape(site.name)} briefs" href="${root}feed.xml">
${page.redirect ? `<meta http-equiv="refresh" content="0; url=${root}${page.redirect}"><meta name="robots" content="noindex">` : ''}
${structured ? `<script type="application/ld+json">${structured}</script>` : ''}
</head>
<body data-root="${root}"${page.bodyAttributes ? ` ${page.bodyAttributes}` : ''}>
<a class="skip" href="#main">Skip to content</a>
<header class="bar">
<button type="button" class="icon-button menu" id="menu" aria-expanded="false" aria-controls="side" aria-label="Menu">${icon('menu')}</button>
<a class="brand" href="${root}"><svg viewBox="0 0 32 32" aria-hidden="true"><rect width="32" height="32" rx="8"/><path d="M8 24v-5h3v5zM14.5 24v-8h3v8z"/><path class="miss" d="M21 24V8h3v16z"/></svg>${escape(site.name)}</a>
<button type="button" class="find" id="find" hidden>${icon('search')}<span>Search commands, tools, rules</span><kbd>Ctrl K</kbd></button>
<button type="button" class="icon-button" id="theme" aria-label="Switch between light and dark" hidden>${icon('theme')}</button>
<a class="source-link" href="${escape(site.repository)}">GitHub</a>
</header>
<nav class="side" id="side" aria-label="Main">
${item('', 'Home', 'home')}
${NAV.map(([group, items]) => `<h2 id="nav-${group.toLowerCase().replace(' ', '-')}">${group}</h2>${items.map(entry => item(...entry)).join('')}`).join('')}
</nav>
<main id="main"${page.wide ? ' class="wide"' : ''}>
${page.body.replaceAll('{root}', root)}
<footer class="site">
<p>Free and <a href="${escape(site.repository)}">open source</a>, maintained by <a href="${escape(site.author.url)}">${escape(site.author.name)}</a>. Updated daily from public threat reports. <a href="${root}about/">About</a>, <a href="${root}method/">How it works</a>, <a href="${root}accuracy/">Accuracy</a>, <a href="${root}compare/">How it compares</a>, <a href="${root}feed.xml">RSS</a>, <a href="${root}api/behaviors.json">JSON</a></p>
<p>Detection rules belong to their authors under the <a href="https://github.com/SigmaHQ/Detection-Rule-License">Detection Rule License</a>. A result describes public rules against a piece of text. It says nothing about commercial products or your own rules.</p>
</footer>
</main>
<dialog class="palette" id="palette" aria-label="Search"><label class="visually-hidden" for="palette-input">Search</label><input id="palette-input" type="search" placeholder="Try certutil, ransomware or T1003" autocomplete="off" spellcheck="false"><div id="palette-results"></div></dialog>
<div class="toast" id="toast" role="status"></div>
<script type="module" src="${root}app.js?${assets}"></script>
${page.script ? `<script type="module" src="${root}${page.script}?${assets}"></script>` : ''}
</body>
</html>
`
}
