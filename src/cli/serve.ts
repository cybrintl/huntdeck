import { createReadStream } from 'node:fs'
import { readFile, stat } from 'node:fs/promises'
import { createServer, type IncomingMessage, type Server } from 'node:http'
import path from 'node:path'
import { readAlert, readEvents } from '../triage/alert.ts'
import { HEADLINE, ticket, triage, type Triage } from '../triage/assess.ts'
import type { OpenDesk } from '../triage/desk.ts'
import { distinctSteps, RANK, STORY, storyNote, tell } from '../triage/story.ts'
import { readDesk } from './open.ts'

/** The same answers for scripts and playbooks. Runs on your own computer or in a container, and calls nobody. */
/** The bundle sits next to its data. A checkout builds into `dist`. */
const SITE = process.env.HUNTDECK_SITE ?? 'dist'
const DATA = path.join(SITE, 'api')
const MAX_BODY = 20_000_000

/** The part of an answer that a playbook needs. Field names are a contract, so add and never rename. */
export function answer(result: Triage, desk: OpenDesk, today: string) {
  const { artifact, parent, level, reasons, matches, normal, verdict, parts, decoded, questions, indicators } = result
  return {
    command: artifact.raw, parent, level, headline: HEADLINE[level], reasons,
    parts: parts.map(({ piece, text, odd }) => ({ piece, text, unusual: odd })),
    decoded: decoded.at(-1)?.text ?? null,
    normal: normal ? { machines_with_same_command: normal.same, machines_with_program: normal.machines, machines_measured: normal.of } : null,
    attacks: matches.flatMap(match => desk.reportsOf(match.id).map(report => ({ same: match.same, ...report }))),
    rules: verdict.hits.map(rule => ({ id: rule.id, title: rule.title, level: rule.level, techniques: rule.techniques })),
    questions, indicators, note: ticket(result, desk.reportsOf, desk.commit, today),
  }
}

export async function answerText(text: string, desk: OpenDesk, parent = '') {
  const today = new Date().toISOString().slice(0, 10)
  const events = readEvents(text)
  if (events.length > 1) {
    const story = await tell(events, desk, () => new Promise(resolve => setImmediate(resolve)))
    return { kind: 'investigation' as const, level: story.level, headline: STORY[story.level], processes: story.total, flagged: story.flagged.length, hosts: story.hosts, users: story.users,
      findings: distinctSteps(story.flagged).map(step => ({ time: step.entry.time, host: step.entry.host, user: step.entry.user, ...answer(step.result, desk, today) })), note: storyNote(story, desk.reportsOf, today) }
  }
  const results = readAlert(text, desk.vocabulary).map(item => triage(item.artifact, desk, parent || item.parent, item.image)).sort((a, b) => RANK[a.level] - RANK[b.level])
  return results.length ? { kind: 'alert' as const, level: results[0]!.level, headline: HEADLINE[results[0]!.level], findings: results.map(result => answer(result, desk, today)), note: results.map(result => ticket(result, desk.reportsOf, desk.commit, today)).join('\n\n') } : null
}

export async function triageCommand(target: string | undefined, { json, parent }: { json: boolean; parent: string }): Promise<void> {
  if (!target) throw new Error('triage needs a file, a command in quotes, or - for standard input')
  const desk = await readDesk(DATA).catch(() => { throw new Error('no data found. In a checkout, run `npm run corpus && npm run build` first') })
  let text = target
  if (target === '-') { const chunks: Buffer[] = []; for await (const chunk of process.stdin) chunks.push(chunk as Buffer); text = Buffer.concat(chunks).toString() } else if (await stat(target).then(info => info.isFile(), () => false)) text = await readFile(target, 'utf8')
  const result = await answerText(text, desk, parent)
  if (!result) throw new Error('no command found in the input')
  console.log(json ? JSON.stringify(result, null, 2) : result.note)
  if (result.level === 'serious') process.exitCode = 3
}

const TYPES: Record<string, string> = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.svg': 'image/svg+xml', '.png': 'image/png', '.woff2': 'font/woff2', '.xml': 'application/xml', '.txt': 'text/plain; charset=utf-8', '.kql': 'text/plain; charset=utf-8', '.zip': 'application/zip' }

async function body(request: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  let size = 0
  for await (const chunk of request) { size += (chunk as Buffer).length; if (size > MAX_BODY) throw Object.assign(new Error('the request is larger than 20 MB'), { status: 413 }); chunks.push(chunk as Buffer) }
  return Buffer.concat(chunks).toString()
}

export function createApp(desk: OpenDesk, root = SITE): Server {
  const base = path.resolve(root)
  return createServer((request, response) => {
    const send = (status: number, value: unknown): void => { response.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' }); response.end(`${JSON.stringify(value)}\n`) }
    void (async () => {
      const url = new URL(request.url ?? '/', 'http://local')
      if (url.pathname === '/healthz') return send(200, { status: 'ok', rules: desk.engine.rules.length, commit: desk.commit })
      if (url.pathname === '/api/triage') {
        if (request.method !== 'POST') return send(405, { error: 'use POST' })
        // A web page can send text to this address without asking. It cannot send JSON, so only JSON is taken.
        if (!/^application\/json\b/.test(request.headers['content-type'] ?? '')) return send(415, { error: 'send application/json' })
        const text = await body(request)
        let value: unknown
        try { value = JSON.parse(text) } catch { return send(400, { error: 'the body is not JSON' }) }
        const { alert, parent } = (value ?? {}) as { alert?: unknown; parent?: unknown }
        // Either { "alert": "command or event text" }, or the alert itself.
        const result = await answerText(typeof alert === 'string' ? alert : text, desk, typeof parent === 'string' ? parent : '')
        return result ? send(200, result) : send(422, { error: 'no command found' })
      }
      if (request.method !== 'GET' && request.method !== 'HEAD') return send(405, { error: 'use GET' })
      let file = path.resolve(base, `.${path.posix.normalize(decodeURIComponent(url.pathname))}`)
      if (file !== base && !file.startsWith(base + path.sep)) return send(404, { error: 'not found' })
      let info = await stat(file).catch(() => null)
      if (info?.isDirectory()) {
        if (!url.pathname.endsWith('/')) { response.writeHead(301, { location: `${url.pathname.replace(/^\/+/, '/')}/` }); response.end(); return }
        info = await stat(file = path.join(file, 'index.html')).catch(() => null)
      }
      if (!info) return send(404, { error: 'not found' })
      response.writeHead(200, { 'content-type': TYPES[path.extname(file)] ?? 'application/octet-stream', 'content-length': info.size, 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'x-frame-options': 'DENY' })
      if (request.method === 'HEAD') response.end()
      else createReadStream(file).pipe(response)
    })().catch((error: Error & { status?: number }) => {
      if (response.headersSent) response.destroy()
      else send(error.status ?? (error instanceof URIError ? 400 : 500), { error: error.status || error instanceof URIError ? error.message : 'internal error' })
    })
  })
}

export async function serve(port: number, host: string): Promise<void> {
  const app = createApp(await readDesk(DATA))
  await new Promise<void>((resolve, reject) => { app.once('error', reject); app.listen(port, host, resolve) })
  console.log(`huntdeck: http://${host}:${port}/  API: POST /api/triage`)
  for (const signal of ['SIGINT', 'SIGTERM'] as const) process.once(signal, () => { app.close(() => process.exit(0)); app.closeIdleConnections() })
}
