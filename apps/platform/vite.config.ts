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

const apiPort = process.env.VVP_PORT ?? '8787';
const registrarPort = process.env.VVP_REGISTRAR_PORT ?? '8788';
const castPort = process.env.VVP_CAST_PORT ?? '8789';
const coordinatorPort = process.env.VVP_COORDINATOR_PORT ?? '8790';
const uiPort = Number(process.env.VVP_UI_PORT ?? 5174);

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
    port: uiPort,
    strictPort: true,
    proxy: {
      '/authority/registrar': {
        target: `http://127.0.0.1:${registrarPort}`,
        changeOrigin: true,
        rewrite: (p: string) => p.replace(/^\/authority\/registrar/, ''),
      },
      '/authority/cast': {
        target: `http://127.0.0.1:${castPort}`,
        changeOrigin: true,
        rewrite: (p: string) => p.replace(/^\/authority\/cast/, ''),
      },
      '/authority/coordinator': {
        target: `http://127.0.0.1:${coordinatorPort}`,
        changeOrigin: true,
        rewrite: (p: string) => p.replace(/^\/authority\/coordinator/, ''),
      },
      '/api': { target: `http://127.0.0.1:${apiPort}`, changeOrigin: true },
    },
    fs: { allow: ['../..'] },
  },
});
