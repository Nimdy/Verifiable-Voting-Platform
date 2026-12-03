// Fresh compose project on loopback. Postgres is the board. The image binds
// 0.0.0.0 inside the container. This file publishes 127.0.0.1 only. One
// container user on one kernel is a shared host, not a separate machine and
// not a pilot. The lab password is generated into a mode 0600 env file.

import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { chmodSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { issueCredential, sign } from '../../../reference/src/credentials.ts';
import { encryptSelection } from '../../../reference/src/election.ts';
import { electionContext, signingBytes } from '../../../reference/src/codec.ts';
import { pointFromHex, pointToHex } from '../../../reference/src/group.ts';

const docker = '/mnt/c/Program Files/Docker/Docker/resources/bin/docker.exe';
const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const composeFile = path.join(repo, 'docker-compose.yml');
const envFile = '/tmp/vvp-opsqual.env';
const py = path.join(repo, 'verifier/.venv/bin/python');
const verifier = path.join(repo, 'verifier/vvp-verify-py/vvp_verify.py');
const publicPort = 8791;
const registrarPort = 8792;
const castPort = 8793;
const coordinatorPort = 8794;

function compose(args: string[], input?: string): { status: number; stdout: string; stderr: string } {
  const result = spawnSync(docker, ['compose', '--env-file', envFile, '-p', 'vvp-opsqual', '-f', composeFile, ...args], {
    encoding: 'utf8',
    cwd: repo,
    input,
    maxBuffer: 32 * 1024 * 1024,
  });
  return { status: result.status ?? 1, stdout: result.stdout ?? '', stderr: result.stderr ?? '' };
}

function must(args: string[], input?: string): string {
  const result = compose(args, input);
  if (result.status !== 0) throw new Error(`${args.join(' ')} failed\n${result.stderr || result.stdout}`);
  return result.stdout;
}

async function api(port: number, method: string, route: string, body?: unknown): Promise<Record<string, unknown>> {
  const response = await fetch(`http://127.0.0.1:${port}${route}`, {
    method,
    headers: body === undefined ? undefined : { 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await response.text();
  let parsed: Record<string, unknown> = {};
  if (text) parsed = JSON.parse(text) as Record<string, unknown>;
  if (!response.ok) throw new Error(`${method} ${route} ${response.status} ${text}`);
  return parsed;
}

async function waitHealth(): Promise<Record<string, unknown>> {
  let last = 'not ready';
  for (let attempt = 0; attempt < 60; attempt += 1) {
    try {
      const health = await api(publicPort, 'GET', '/api/health');
      const registrar = await api(registrarPort, 'GET', '/api/health');
      const cast = await api(castPort, 'GET', '/api/health');
      const coordinator = await api(coordinatorPort, 'GET', '/api/health');
      if (health.role === 'public' && registrar.role === 'registrar' && cast.role === 'cast' && coordinator.role === 'coordinator') {
        return { health, registrar, cast, coordinator };
      }
      last = JSON.stringify({ health, registrar, cast, coordinator });
    } catch (err) {
      last = err instanceof Error ? err.message : String(err);
    }
    await new Promise((resolve) => setTimeout(resolve, 2000));
  }
  throw new Error(`services did not become ready: ${last}\n${must(['logs', '--tail', '80'])}`);
}

function castBody(view: { contest: string; candidates: string[]; publicKey: string }, cred: ReturnType<typeof issueCredential>, choice: number) {
  const pk = pointFromHex(view.publicKey);
  const { selection } = encryptSelection(pk, choice, view.candidates.length);
  const sig = sign(cred.secret, signingBytes(electionContext(view.contest, pk, view.candidates), selection));
  return {
    credentialPub: pointToHex(cred.pub),
    enc: selection.enc.map((cell) => ({ a: pointToHex(cell.a), b: pointToHex(cell.b) })),
    bitProofs: selection.bitProofs.map((proof) => ({
      T0g: pointToHex(proof.T0g), T0h: pointToHex(proof.T0h), T1g: pointToHex(proof.T1g), T1h: pointToHex(proof.T1h),
      c0: proof.c0.toString(10), c1: proof.c1.toString(10), s0: proof.s0.toString(10), s1: proof.s1.toString(10),
    })),
    sumProof: {
      Tg: pointToHex(selection.sumProof.Tg), Th: pointToHex(selection.sumProof.Th),
      c: selection.sumProof.c.toString(10), s: selection.sumProof.s.toString(10),
    },
    sigR: pointToHex(sig.R),
    sigS: sig.s.toString(10),
  };
}

async function main(): Promise<void> {
  const listening = spawnSync('ss', ['-ltn'], { encoding: 'utf8' });
  for (const port of [publicPort, registrarPort, castPort, coordinatorPort]) {
    if ((listening.stdout ?? '').includes(`:${port} `)) throw new Error(`port ${port} is already in use`);
  }

  writeFileSync(envFile, `POSTGRES_PASSWORD=${randomBytes(18).toString('hex')}\n`, { mode: 0o600 });
  chmodSync(envFile, 0o600);
  compose(['down', '-v', '--remove-orphans']);
  must(['build']);
  must(['up', '-d']);
  try {
    const ready = await waitHealth();
    const health = ready.health as Record<string, unknown>;
    const registrar = ready.registrar as Record<string, unknown>;
    const cast = ready.cast as Record<string, unknown>;
    const coordinator = ready.coordinator as Record<string, unknown>;
    if (health.holdsDatabaseUrl !== false || registrar.holdsDatabaseUrl !== false || cast.holdsDatabaseUrl !== false || coordinator.holdsDatabaseUrl !== false) {
      throw new Error('a service process still reports the database URL');
    }
    const status = await api(publicPort, 'GET', '/api/status');
    if (status.docker !== 'postgres-board' || status.trustBoundary !== 'shared-host' || status.softwareIndependent !== false) {
      throw new Error(`status is not the postgres shared-host board: ${JSON.stringify(status)}`);
    }
    const schemas = must(['exec', '-T', 'postgres', 'psql', '-U', 'vvp', '-d', 'vvp', '-tAc', "SELECT count(*) FROM information_schema.schemata WHERE schema_name LIKE 'b%'"]);
    if (schemas.trim() !== '0') throw new Error(`fresh database was not empty: ${schemas.trim()}`);

    const refused = await fetch('http://127.0.0.1:8791/api/elections/ignored/cast', { method: 'POST', body: '{}' });
    if (refused.status !== 403) throw new Error(`public cast returned ${refused.status}`);

    const created = await api(coordinatorPort, 'POST', '/api/elections', {
      contest: 'Compose chair',
      candidates: ['Ada', 'Grace'],
      trustees: 1,
      threshold: 1,
      profile: 'society',
    });
    const id = String(created.id);
    await api(coordinatorPort, 'POST', `/api/elections/${id}/transition`, { to: 'registration' });
    const cred = issueCredential();
    const roster = await api(registrarPort, 'POST', `/api/elections/${id}/roster`, { voterIds: ['ada'] }) as { voterId?: string; pickupToken?: string }[] | Record<string, unknown>;
    const token = Array.isArray(roster) ? roster[0] : undefined;
    if (!token?.voterId || !token.pickupToken) throw new Error('roster did not return a pickup token');
    await api(registrarPort, 'POST', `/api/elections/${id}/claim`, {
      voterId: token.voterId,
      pickupToken: token.pickupToken,
      credentialPub: pointToHex(cred.pub),
    });
    await api(registrarPort, 'POST', `/api/elections/${id}/freeze`);
    await api(coordinatorPort, 'POST', `/api/elections/${id}/transition`, { to: 'opening' });
    await api(coordinatorPort, 'POST', `/api/elections/${id}/transition`, { to: 'casting' });
    const view = await api(publicPort, 'GET', `/api/elections/${id}`);
    const body = castBody({
      contest: String(view.contest),
      candidates: view.candidates as string[],
      publicKey: String(view.publicKey),
    }, cred, 0);
    await api(castPort, 'POST', `/api/elections/${id}/cast`, body);
    const during = await api(publicPort, 'GET', `/api/elections/${id}`);
    if (during.phase !== 'casting' || during.numBallots !== 1) throw new Error(`cast did not stage one ballot: ${JSON.stringify(during)}`);
    await api(coordinatorPort, 'POST', `/api/elections/${id}/transition`, { to: 'closed' });
    await api(coordinatorPort, 'POST', `/api/elections/${id}/transition`, { to: 'tallying' });
    const tally = await api(coordinatorPort, 'POST', `/api/elections/${id}/tally`);
    if (JSON.stringify(tally.results) !== JSON.stringify([1, 0]) || tally.ok !== true || typeof tally.transcriptJson !== 'string') {
      throw new Error(`tally was not [1, 0]: ${JSON.stringify(tally.results)}`);
    }
    const checkpoint = await api(castPort, 'POST', `/api/elections/${id}/checkpoint`);
    const signed = checkpoint.signed as { root?: string; sigHex?: string; seq?: number } | undefined;
    if (!signed?.root || !signed.sigHex || signed.seq !== 1) throw new Error('checkpoint was not signed for one ballot');
    const transcriptPath = path.join('/tmp', `vvp-compose-${id}.json`);
    writeFileSync(transcriptPath, tally.transcriptJson);
    const verified = spawnSync(py, [verifier, transcriptPath], { encoding: 'utf8' });
    if (verified.status !== 0) throw new Error(verified.stderr || verified.stdout || 'python verifier rejected the transcript');

    const secret = must(['exec', '-T', 'host', 'python3', '-c', `print(open('/var/lib/vvp/${id}/signer/signer.key').read().strip())`]).trim();
    if (!/^[0-9a-f]{64}$/.test(secret)) throw new Error('signer key was not readable as the container user');
    const dump = must(['exec', '-T', 'postgres', 'pg_dump', '-U', 'vvp', '-d', 'vvp', '--no-owner', '--no-privileges']);
    if (dump.includes(secret)) throw new Error('database dump contains the signer secret');
    if (!dump.includes(signed.root)) throw new Error('database dump does not contain the checkpoint root');
    const sqlite = must(['exec', '-T', 'host', 'python3', '-c', `
import os
bad = []
roster = False
for root, dirs, files in os.walk('/var/lib/vvp'):
    for name in files:
        path = os.path.join(root, name)
        if name == 'board.sqlite' or (name.endswith('.sqlite') and (os.sep + 'leaves' + os.sep) in path):
            bad.append(path)
        if name == 'registrar.sqlite':
            roster = True
print('board-none' if not bad else '\\n'.join(bad))
print('roster-yes' if roster else 'roster-no')
`]);
    if (!sqlite.includes('board-none') || !sqlite.includes('roster-yes')) {
      throw new Error(`sqlite layout was not a postgres board with a registrar roster:\n${sqlite}`);
    }

    must(['restart', 'host']);
    await waitHealth();
    const afterHost = await api(publicPort, 'GET', `/api/elections/${id}`);
    const tallyAgain = await api(coordinatorPort, 'POST', `/api/elections/${id}/tally`);
    if (afterHost.phase !== 'tallying' || afterHost.numBallots !== 1 || tallyAgain.transcriptJson !== tally.transcriptJson) {
      throw new Error('host restart did not keep the tally');
    }
    const verifiedAgain = spawnSync(py, [verifier, transcriptPath], { encoding: 'utf8' });
    if (verifiedAgain.status !== 0) throw new Error('python verifier rejected the transcript after restart');

    must(['restart', 'postgres']);
    let recovered = false;
    let last = '';
    for (let attempt = 0; attempt < 30; attempt += 1) {
      try {
        const row = await api(publicPort, 'GET', `/api/elections/${id}`);
        if (row.phase === 'tallying' && row.numBallots === 1) {
          recovered = true;
          break;
        }
        last = JSON.stringify(row);
      } catch (err) {
        last = err instanceof Error ? err.message : String(err);
      }
      await new Promise((resolve) => setTimeout(resolve, 2000));
    }
    if (!recovered) throw new Error(`database restart did not recover the election: ${last}`);

    const environ = must(['exec', '-T', 'host', 'python3', '-c', `
import os
pid1 = open('/proc/1/environ','rb').read()
if b'VVP_DATABASE_URL=' in pid1:
    raise SystemExit('pid 1 startup environment contains the database URL')
if b'VVP_BOARD=postgres' not in pid1:
    raise SystemExit('pid 1 is not on the postgres board')
found = False
for name in os.listdir('/proc'):
    if not name.isdigit():
        continue
    try:
        cmd = open(f'/proc/{name}/cmdline','rb').read()
        env = open(f'/proc/{name}/environ','rb').read()
    except OSError:
        continue
    if b'board-main' in cmd and b'VVP_DATABASE_URL=' in env:
        found = True
if not found:
    raise SystemExit('board process is missing the database URL')
print('environ-ok')
`]);
    if (!environ.includes('environ-ok')) throw new Error(environ);
    console.log('docker qualification passed');
  } catch (err) {
    const logs = compose(['logs', '--tail', '120']);
    if (logs.stdout) console.error(logs.stdout);
    if (logs.stderr) console.error(logs.stderr);
    throw err;
  } finally {
    compose(['down', '-v', '--remove-orphans']);
  }
}

main().then(() => process.exit(0)).catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
