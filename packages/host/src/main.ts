import path from 'node:path';
import { spawn, type ChildProcess } from 'node:child_process';
import { ElectionHost, type HostRole } from './service.ts';
import { startServer } from './http.ts';
import { serviceChildEnv } from './child-env.ts';
import { ensureBoard, stopBoard } from './remote-board.ts';

const data = process.env.VVP_DATA ?? path.join(process.cwd(), 'data');
const bind = process.env.VVP_BIND ?? '127.0.0.1';
const requested = process.env.VVP_ROLE ?? 'supervisor';

function serve(role: HostRole, port: number): Promise<{ close: () => Promise<void>; host: ElectionHost }> {
  const host = new ElectionHost(data, role);
  return startServer(host, port, bind).then((bound) => {
    console.log(`vvp-host ${role} on http://${bind}:${bound.port}`);
    return { close: bound.close, host };
  });
}

function spawnRole(role: 'registrar' | 'cast' | 'coordinator', port: number): ChildProcess {
  const tsx = path.join(import.meta.dirname, '../node_modules/.bin/tsx');
  const child = spawn(tsx, [path.join(import.meta.dirname, 'main.ts')], {
    env: {
      ...serviceChildEnv(),
      VVP_ROLE: role,
      VVP_PORT: String(port),
      VVP_DATA: data,
      VVP_BIND: bind,
    },
    stdio: 'inherit',
  });
  return child;
}

const children: ChildProcess[] = [];

if (requested === 'board-starter') {
  if (!process.env.VVP_DATABASE_URL) throw new Error('board starter has no database url');
  ensureBoard(data);
  process.exit(0);
}

if (process.env.VVP_BOARD_URL) {
  if (!/^[0-9a-f]{64}$/.test(process.env.VVP_BOARD_TOKEN ?? '')) throw new Error('board url without a board credential');
  process.env.VVP_BOARD = 'postgres';
  delete process.env.VVP_DATABASE_URL;
  delete process.env.VVP_BOARD_FAULT;
} else if (process.env.VVP_DATABASE_URL || process.env.VVP_BOARD === 'postgres') {
  ensureBoard(data);
  // The board child already copied the URL. The public process and the role
  // children authenticate to that board. They do not keep the database credential.
  process.env.VVP_BOARD = 'postgres';
  delete process.env.VVP_DATABASE_URL;
  delete process.env.VVP_BOARD_FAULT;
}

if (requested === 'supervisor') {
  const registrarPort = Number(process.env.VVP_REGISTRAR_PORT ?? 8788);
  const castPort = Number(process.env.VVP_CAST_PORT ?? 8789);
  const coordinatorPort = Number(process.env.VVP_COORDINATOR_PORT ?? 8790);
  children.push(spawnRole('registrar', registrarPort));
  children.push(spawnRole('cast', castPort));
  children.push(spawnRole('coordinator', coordinatorPort));
}

const role: HostRole = requested === 'supervisor' ? 'public' : requested as HostRole;
if (role !== 'public' && role !== 'registrar' && role !== 'cast' && role !== 'coordinator' && role !== 'orchestrator') {
  throw new Error(`bad VVP_ROLE ${requested}`);
}
const port = Number(process.env.VVP_PORT ?? 8787);
const bound = await serve(role, port);
if (role === 'public' || role === 'orchestrator') {
  console.log('Digital-only elections are not software-independent and are not for binding government elections.');
}

function stopChildren(): void {
  for (const child of children) {
    if (!child.pid) continue;
    try { process.kill(child.pid, 'SIGTERM'); } catch { /* already gone */ }
  }
}

let stopping = false;
function shutdown(): void {
  if (stopping) return;
  stopping = true;
  stopChildren();
  stopBoard(data);
  bound.host.closeTrustees()
    .catch(() => undefined)
    .finally(() => {
      bound.close().catch(() => undefined).finally(() => process.exit(0));
    });
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
