import { build } from 'esbuild'
import { cp, mkdir, rm } from 'node:fs/promises'

// Writes build/huntdeck: the server, the command line and the site, with no dependencies to install.
const out = 'build/huntdeck'
await rm(out, { recursive: true, force: true })
await mkdir(out, { recursive: true })
await build({ entryPoints: ['src/cli/standalone.ts'], outfile: `${out}/huntdeck.mjs`, bundle: true, platform: 'node', format: 'esm', target: 'node22', legalComments: 'inline', banner: { js: "import { createRequire } from 'node:module'; const require = createRequire(import.meta.url);" } })
await Promise.all([cp('dist', `${out}/site`, { recursive: true }), ...['LICENSE', 'docs/ATTRIBUTION.md', 'CHANGELOG.md'].map(file => cp(file, `${out}/${file.split('/').pop()}`))])
console.log(`wrote ${out}`)
