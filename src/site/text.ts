import type { Outcome } from '../engine/types.ts'

/** Shared by the build and the browser, so it must not import anything heavy. */
export const escape = (value: string): string => value
  .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')

export const short = (text: string, max: number): string => (text.length > max ? `${text.slice(0, max - 4)} ...` : text)

/** What the verdicts are called on the site. The data keeps the short codes. */
export const LABEL: Record<Outcome, string> = {
  fires: 'Caught', weak: 'Low signal', depends: 'Maybe', silent: 'Missed', routine: 'Everyday', inconclusive: 'Unclear',
}

export const MEANING: Record<Outcome, string> = {
  fires: 'A public Sigma rule meant for alerting matches.',
  weak: 'Only a hunting rule or a low-severity rule matches.',
  depends: 'A rule matches in part. The rest depends on details that are not in the text.',
  silent: 'No public Sigma rule matches.',
  routine: 'No rule matches, and none should. Administrators run this all the time.',
  inconclusive: 'The report cut the text short, so a miss proves nothing.',
}

export const ORDER: readonly Outcome[] = ['silent', 'depends', 'weak', 'fires', 'routine', 'inconclusive']

export const pill = (outcome: Outcome): string => `<span class="pill v-${outcome}" title="${MEANING[outcome]}">${LABEL[outcome]}</span>`

const PATHS = {
  home: '<path d="M4 11l8-7 8 7v8a1 1 0 0 1-1 1h-5v-6h-4v6H5a1 1 0 0 1-1-1z"/>',
  alert: '<path d="M12 4l9 16H3zM12 10v4M12 17v.01"/>',
  connect: '<path d="M9 3v5M15 3v5M6 8h12v3a6 6 0 0 1-12 0zM12 17v4"/>',
  check: '<path d="M5 7l5 5-5 5M12 17h7"/>',
  logs: '<path d="M6 3h8l4 4v14H6zM14 3v4h4M9 12h2M13 12h2M9 16h6"/>',
  own: '<path d="M12 3l7 3v5c0 5-3 8-7 10-4-2-7-5-7-10V6zM12 8v6M9 11h6"/>',
  logging: '<path d="M3 12s3.5-6 9-6 9 6 9 6-3.5 6-9 6-9-6-9-6z"/><circle cx="12" cy="12" r="2.5"/>',
  library: '<path d="M5 5h14M5 10h14M5 15h9M5 20h6"/>',
  tools: '<path d="M4 8h16v11H4zM9 8V5h6v3M4 13h16"/>',
  rules: '<path d="M12 3l7 3v5c0 5-3 8-7 10-4-2-7-5-7-10V6zM9 12l2 2 4-4"/>',
  hunts: '<circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/><path d="M12 2v4M12 18v4M2 12h4M18 12h4"/>',
  coverage: '<path d="M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z"/>',
  list: '<path d="M4 6l1.5 1.5L8 5M4 12l1.5 1.5L8 11M4 18l1.5 1.5L8 17M11 6h9M11 12h9M11 18h9"/>',
  briefs: '<path d="M4 5h13v14H6a2 2 0 0 1-2-2zM17 9h3v8a2 2 0 0 1-2 2M7 9h7M7 13h7"/>',
  reports: '<path d="M6 3h8l4 4v14H6zM14 3v4h4M9 12h6M9 16h6"/>',
  toolbox: '<path d="M14 6a4 4 0 0 1 5 5l-2-1-2 2 1 2a4 4 0 0 1-5-5L4 16l3 3 7-7"/>',
  guide: '<circle cx="12" cy="12" r="9"/><path d="M9.5 9.5a2.5 2.5 0 1 1 3.5 2.300c-.7.3-1 .8-1 1.7M12 17v.01"/>',
  search: '<circle cx="11" cy="11" r="6"/><path d="M20 20l-4.5-4.5"/>',
  theme: '<path d="M20 14A8 8 0 1 1 10 4a6.5 6.5 0 0 0 10 10z"/>',
  menu: '<path d="M4 7h16M4 12h16M4 17h16"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  copy: '<path d="M9 9h10v11H9zM5 15V4h10"/>',
  arrow: '<path d="M5 12h14M13 6l6 6-6 6"/>',
} as const
export type Icon = keyof typeof PATHS
export const icon = (name: Icon): string => `<svg class="icon" viewBox="0 0 24 24" aria-hidden="true">${PATHS[name]}</svg>`
