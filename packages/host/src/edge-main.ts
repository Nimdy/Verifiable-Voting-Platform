/**
 * Browser edge. It serves the built platform and forwards role routes.
 * It holds no bearer, database URL, or signing key.
 * Loopback on the workstation. 0.0.0.0 is allowed only when VVP_EDGE_CONTAINER=1.
 */
import { createServer, request as httpRequest, type IncomingMessage, type ServerResponse } from 'node:http';
import { existsSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';

const refused = [
  'VVP_DATABASE_URL',
  'VVP_BOARD_TOKEN',
  'VVP_BOARD_TOKEN_ADMIN',
  'VVP_BOARD_TOKEN_COORDINATOR',
  'VVP_BOARD_TOKEN_CAST',
  'VVP_BOARD_TOKEN_READER',
  'VVP_SIGNER_SERVICE_TOKEN',
  'VVP_PREPARE_TOKEN',
  'VVP_CAST_PREPARE_TOKEN',
  'VVP_REGISTRAR_PREPARE_TOKEN',
  'VVP_WITNESS_TOKEN',
];
for (const name of refused) {
  if (process.env[name]) throw new Error(`edge refuses ${name}`);
}

const webRoot = path.resolve(process.env.VVP_WEB_ROOT ?? '');
if (!process.env.VVP_WEB_ROOT || !existsSync(path.join(webRoot, 'index.html'))) {
  throw new Error('VVP_WEB_ROOT must contain index.html');
}

function requiredUrl(name: string): URL {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is required`);
  const url = new URL(value);
  if (url.protocol !== 'http:') throw new Error(`${name} must be http`);
  return url;
}

const publicUrl = requiredUrl('VVP_PUBLIC_URL');
const registrarUrl = requiredUrl('VVP_REGISTRAR_URL');
const castUrl = requiredUrl('VVP_CAST_URL');
const coordinatorUrl = requiredUrl('VVP_COORDINATOR_URL');

const types: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.wasm': 'application/wasm',
  '.svg': 'image/svg+xml',
  '.json': 'application/json; charset=utf-8',
  '.map': 'application/json',
  '.woff2': 'font/woff2',
};

function upstreamFor(pathname: string): { target: URL; path: string } | null {
  const roles: [string, URL][] = [
    ['/authority/registrar', registrarUrl],
    ['/authority/cast', castUrl],
    ['/authority/coordinator', coordinatorUrl],
  ];
  for (const [prefix, target] of roles) {
    if (pathname === prefix || pathname.startsWith(`${prefix}/`)) {
      const rest = pathname.slice(prefix.length);
      return { target, path: rest.length > 0 ? rest : '/' };
    }
  }
  if (pathname === '/api' || pathname.startsWith('/api/')) return { target: publicUrl, path: pathname };
  return null;
}

function send(res: ServerResponse, status: number, body: string, type = 'text/plain; charset=utf-8'): void {
  res.writeHead(status, { 'content-type': type, 'cache-control': 'no-store' });
  res.end(body);
}

function proxy(req: IncomingMessage, res: ServerResponse, target: URL, upstreamPath: string): void {
  const headers = { ...req.headers, host: target.host };
  delete headers.connection;
  delete headers['proxy-connection'];
  const proxied = httpRequest({
    protocol: target.protocol,
    hostname: target.hostname,
    port: target.port,
    method: req.method,
    path: `${upstreamPath}${new URL(req.url ?? '/', 'http://127.0.0.1').search}`,
    headers,
  }, (up) => {
    res.writeHead(up.statusCode ?? 502, up.headers);
    up.pipe(res);
  });
  proxied.on('error', () => {
    if (!res.headersSent) send(res, 502, 'upstream unavailable');
    else res.end();
  });
  req.pipe(proxied);
}

const server = createServer((req, res) => {
  const url = new URL(req.url ?? '/', 'http://127.0.0.1');
  if (req.method === 'GET' && url.pathname === '/edge-health') {
    send(res, 200, JSON.stringify({
      role: 'edge',
      holdsDatabaseUrl: false,
      holdsBoardToken: false,
      holdsSignerKey: false,
      holdsTrusteeShare: false,
      trustBoundary: 'shared-host',
      sameUserCanReadFiles: true,
    }), 'application/json');
    return;
  }
  const upstream = upstreamFor(url.pathname);
  if (upstream) {
    proxy(req, res, upstream.target, upstream.path);
    return;
  }
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    send(res, 405, 'method not allowed');
    return;
  }
  let rel: string;
  try { rel = decodeURIComponent(url.pathname); } catch { send(res, 400, 'bad path'); return; }
  rel = rel.replace(/^\/+/, '');
  const file = path.resolve(webRoot, rel);
  if (file !== webRoot && !file.startsWith(`${webRoot}${path.sep}`)) {
    send(res, 403, 'forbidden');
    return;
  }
  const target = existsSync(file) && statSync(file).isDirectory() ? path.join(file, 'index.html') : file;
  if (!existsSync(target) || !statSync(target).isFile()) {
    send(res, 404, 'missing');
    return;
  }
  const body = readFileSync(target);
  res.writeHead(200, {
    'content-type': types[path.extname(target)] ?? 'application/octet-stream',
    'cache-control': 'no-store',
  });
  if (req.method === 'HEAD') res.end();
  else res.end(body);
});

const bind = process.env.VVP_BIND ?? '127.0.0.1';
if (bind !== '127.0.0.1' && bind !== '::1' && process.env.VVP_EDGE_CONTAINER !== '1') {
  throw new Error('edge bind must be loopback unless VVP_EDGE_CONTAINER=1');
}
const port = Number(process.env.VVP_PORT ?? '8820');
if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('bad VVP_PORT');
server.listen(port, bind, () => {
  process.stdout.write(`vvp-edge-listening ${bind}:${port}\n`);
});
