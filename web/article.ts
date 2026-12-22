/** Text of an HTML file, one block per line. Anything else is returned as it is. */
export function articleText(source: string): string {
  if (!/<(?:p|div|pre|code|article|body)[\s>]/i.test(source)) return source
  const page = new DOMParser().parseFromString(source, 'text/html')
  for (const node of page.querySelectorAll('script, style, nav, header, footer, noscript')) node.remove()
  for (const node of page.querySelectorAll('p, li, td, th, h1, h2, h3, h4, pre, div, br, tr')) node.append('\n')
  return page.body.textContent!.replace(/\n{2,}/g, '\n').trim()
}
