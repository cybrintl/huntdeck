import path from 'node:path'
import { parseArgs } from 'node:util'

/** The release bundle: one file and the site next to it. Needs Node and nothing else. */
process.env.HUNTDECK_SITE ??= path.join(import.meta.dirname, 'site')
const { values, positionals: [command, target] } = parseArgs({ allowPositionals: true, options: { json: { type: 'boolean' }, parent: { type: 'string' }, port: { type: 'string' }, host: { type: 'string' } } })
try {
  const { serve, triageCommand } = await import('./serve.ts')
  if (command === 'triage') await triageCommand(target, { json: Boolean(values.json), parent: values.parent ?? '' })
  else if (command === 'serve') await serve(Number(values.port ?? process.env.PORT ?? 8080), values.host ?? process.env.HOST ?? '127.0.0.1')
  else { console.log('Usage: node huntdeck.mjs serve [--port 8080] [--host 127.0.0.1]\n       node huntdeck.mjs triage <file | command | -> [--json] [--parent program]'); process.exitCode = command ? 1 : 0 }
} catch (error) { console.error(`huntdeck: ${(error as Error).message}`); process.exitCode = 1 }
