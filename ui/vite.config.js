import { readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { gzipSync } from 'node:zlib'
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react(), {
    name: 'precompress-ui',
    apply: 'build',
    // Read the final files after Vite has rewritten dynamic imports and CSS.
    async writeBundle({ dir }, bundle) {
      for (const name of Object.keys(bundle)) {
        if (!/\.(?:js|css)$/.test(name)) continue
        const path = join(dir, name)
        const data = await readFile(path)
        if (data.length < 1024) continue
        await writeFile(path + '.gz', gzipSync(data, { level: 9 }))
      }
    },
  }],
  server: {
    proxy: {
      '/api': 'http://localhost:8000'
    }
  },
  build: {
    outDir: 'dist',
    assetsDir: 'assets',
  }
})
