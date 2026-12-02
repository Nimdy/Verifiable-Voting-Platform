import path from 'node:path';
import { ElectionHost } from './service.ts';
import { startServer } from './http.ts';

const data = process.env.VVP_DATA ?? path.join(process.cwd(), 'data');
const port = Number(process.env.VVP_PORT ?? 8787);
const bind = process.env.VVP_BIND ?? '127.0.0.1';
const host = new ElectionHost(data);
const bound = await startServer(host, port, bind);
console.log(`vvp-host listening on http://${bind}:${bound.port}`);
console.log('Digital-only elections are not software-independent and are not for binding government elections.');
