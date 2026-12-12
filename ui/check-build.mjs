import { readFile, readdir } from 'node:fs/promises'
import { gunzipSync } from 'node:zlib'
import assert from 'node:assert/strict'

const html = await readFile('dist/index.html', 'utf8')
const initial = new Set([...html.matchAll(/(?:src|href)="\/assets\/([^"]+\.(?:css|js))"/g)].map(m => m[1]))
assert.ok(initial.size >= 2, 'Expected JS and CSS in the production HTML')
let initialBytes = 0
for (const file of await readdir('dist/assets')) {
  if (!/\.(?:js|css)$/.test(file)) continue
  const path = 'dist/assets/' + file
  const raw = await readFile(path)
  const encoded = raw.length < 1024 ? raw : await readFile(path + '.gz')
  if (raw !== encoded) assert.ok(gunzipSync(encoded).equals(raw), 'Stale gzip variant of ' + file)
  if (initial.delete(file)) initialBytes += encoded.length
}
assert.equal(initial.size, 0, 'Missing initial assets')
console.log('Initial JS and CSS, gzip bytes', initialBytes)
assert.ok(initialBytes <= 135 * 1024, 'Initial transfer budget exceeded. Check eager imports.')
