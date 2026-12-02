/**
 * Serve the wasm-bindgen web package and prove Chromium executed it.
 * The page result is read from the DOM. A screenshot is not the check.
 */
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { extname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';
import pw from '/tmp/vvp-pw/node_modules/playwright-core/index.js';

const root = fileURLToPath(new URL('..', import.meta.url));
const types = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.wasm': 'application/wasm',
  '.d.ts': 'text/plain; charset=utf-8',
};

const server = createServer((req, res) => {
  const url = new URL(req.url ?? '/', 'http://127.0.0.1');
  const rel = normalize(url.pathname).replace(/^(\.\.(\/|\\|$))+/, '');
  const path = join(root, rel);
  if (!path.startsWith(root)) {
    res.writeHead(403);
    res.end('forbidden');
    return;
  }
  try {
    const body = readFileSync(path);
    res.writeHead(200, { 'content-type': types[extname(path)] ?? 'application/octet-stream' });
    res.end(body);
  } catch {
    res.writeHead(404);
    res.end('missing');
  }
});

await new Promise((resolve) => server.listen(8765, '127.0.0.1', resolve));

const { chromium } = pw;
const browser = await chromium.launch({
  executablePath: '/home/nimda/.cache/ms-playwright/chromium-1248/chrome-linux64/chrome',
  args: ['--no-sandbox'],
});

async function run(path, viewport) {
  const page = await browser.newPage({ viewport });
  const wasmResponses = [];
  page.on('response', async (response) => {
    if (!response.url().endsWith('.wasm')) return;
    const body = await response.body();
    wasmResponses.push({
      url: response.url(),
      status: response.status(),
      magic: body.subarray(0, 4).toString('hex'),
    });
  });
  await page.goto(`http://127.0.0.1:8765${path}`, { waitUntil: 'networkidle' });
  await page.waitForFunction(() => {
    const text = document.getElementById('report')?.textContent ?? '';
    return text !== 'pending' && text.startsWith('{');
  });
  const report = JSON.parse(await page.locator('#report').innerText());
  await page.close();
  return { report, wasmResponses, viewport };
}

const desktop = await run('/qualify/browser.html', { width: 1280, height: 800 });
const mobile = await run('/qualify/browser.html', { width: 390, height: 844 });
const failed = await run('/qualify/browser-fail.html', { width: 1280, height: 800 });
await browser.close();
server.close();

const fixture = '052958b36f57fbe3f907403307abc9726590b56e9fca809df62f9f1900fa2133';
function assertPage(name, result) {
  if (!result.report.ok) throw new Error(`${name} report not ok: ${JSON.stringify(result.report)}`);
  if (result.report.engine !== 'rust-wasm' || result.report.fallback !== false) throw new Error(`${name} engine label`);
  if (result.report.hash !== fixture) throw new Error(`${name} hash`);
  if (result.report.profile !== 'vvp-ristretto-1') throw new Error(`${name} profile`);
  if (!result.report.exports.includes('profile') || !result.report.exports.includes('hash_to_scalar_hex') || !result.report.exports.includes('prove_sum_equal_hex')) {
    throw new Error(`${name} exports`);
  }
  if (result.report.randomCalls < 5) throw new Error(`${name} randomness`);
  const fetched = result.wasmResponses.find((item) => item.magic === '0061736d' && item.status === 200);
  if (!fetched) throw new Error(`${name} did not fetch a wasm module: ${JSON.stringify(result.wasmResponses)}`);
  console.log(`ok ${name} ${result.viewport.width}x${result.viewport.height} wasm ${fetched.magic}`);
}

assertPage('desktop', desktop);
assertPage('mobile', mobile);
if (failed.report.ok !== false || failed.report.engine !== 'failed' || failed.report.fallback !== false) {
  throw new Error(`fail-closed page did not fail: ${JSON.stringify(failed.report)}`);
}
if (JSON.stringify(failed.report).includes(fixture)) {
  throw new Error('fail-closed page published the fixture hash');
}
const pageSource = readFileSync(new URL('./browser.html', import.meta.url), 'utf8');
if (pageSource.includes('@engine') || pageSource.includes('@noble') || pageSource.includes('hashToScalar')) {
  throw new Error('browser page references the TypeScript implementation');
}
console.log('ok fail-closed missing module');
console.log('browser wasm qualification passed');
