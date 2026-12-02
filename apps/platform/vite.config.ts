import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'vite';

const referenceSrc = fileURLToPath(new URL('../../reference/src/index.ts', import.meta.url));

/** Reference modules import sibling `.js` paths that live as `.ts` on disk. */
function referenceTsResolver() {
  return {
    name: 'reference-ts-js',
    enforce: 'pre' as const,
    resolveId(source: string, importer: string | undefined) {
      if (!importer || !source.endsWith('.js') || !importer.includes(`${path.sep}reference${path.sep}src${path.sep}`)) {
        return null;
      }
      const abs = path.resolve(path.dirname(importer), source.replace(/\.js$/, '.ts'));
      return existsSync(abs) ? abs : null;
    },
  };
}

export default defineConfig({
  plugins: [referenceTsResolver(), react(), tailwindcss()],
  resolve: { alias: { '@engine': referenceSrc } },
  optimizeDeps: {
    // Crawl the research modules at server start. Discovering
    // @noble/post-quantum on the first Research click reloads the page and
    // drops the tab back to Elections.
    entries: [
      'index.html',
      '../../packages/research/src/miller-bach.mjs',
      '../../packages/research/src/checkpoint-pq.mjs',
      '../../packages/research/src/transcript-fixture.mjs',
    ],
  },
  server: {
    host: '127.0.0.1',
    port: 5174,
    strictPort: true,
    proxy: {
      '/api': { target: 'http://127.0.0.1:8787', changeOrigin: true },
    },
    fs: { allow: ['../..'] },
  },
});
