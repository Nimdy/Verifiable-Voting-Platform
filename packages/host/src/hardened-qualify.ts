// Fresh hardened compose project. Services have distinct users, mounts, and
// credentials. Postgres rejects a missing or wrong password. Stopping the
// board does not restart the other services. One kernel and the Docker
// administrator remain a shared host. Database passwords and bearer tokens
// are generated here and are not committed.

import { spawnSync } from 'node:child_process';
import { chmodSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ed25519 } from '@noble/curves/ed25519';
import { bytesToHex } from '@noble/hashes/utils';
import { issueCredential, sign } from '../../../reference/src/credentials.ts';
import { encryptSelection } from '../../../reference/src/election.ts';
import { electionContext, signingBytes } from '../../../reference/src/codec.ts';
import { pointFromHex, pointToHex } from '../../../reference/src/group.ts';
import { verifyWitness, type WitnessedRoot } from './board.ts';

const docker = '/mnt/c/Program Files/Docker/Docker/resources/bin/docker.exe';
const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const composeFile = path.join(repo, 'docker-compose.hardened.yml');
const envFile = '/tmp/vvp-hardened.env';
const py = path.join(repo, 'verifier/.venv/bin/python');
const verifier = path.join(repo, 'verifier/vvp-verify-py/vvp_verify.py');
const publicPort = 8801;
const registrarPort = 8802;
const castPort = 8803;
const coordinatorPort = 8804;
const witnessPort = 8805;

const coordinatorSecret = ed25519.utils.randomPrivateKey();
const coordinatorPub = bytesToHex(ed25519.getPublicKey(coordinatorSecret));
const tokens = {
  VVP_BOARD_TOKEN_ADMIN: randomBytes(32).toString('hex'),
  VVP_BOARD_TOKEN_COORDINATOR: randomBytes(32).toString('hex'),
  VVP_BOARD_TOKEN_CAST: randomBytes(32).toString('hex'),
  VVP_BOARD_TOKEN_READER: randomBytes(32).toString('hex'),
  VVP_CAST_PREPARE_TOKEN: randomBytes(32).toString('hex'),
  VVP_REGISTRAR_PREPARE_TOKEN: randomBytes(32).toString('hex'),
  VVP_SIGNER_SERVICE_TOKEN: randomBytes(32).toString('hex'),
  VVP_WITNESS_TOKEN: randomBytes(32).toString('hex'),
  VVP_COORDINATOR_PUB: coordinatorPub,
  POSTGRES_PASSWORD: randomBytes(18).toString('hex'),
  VVP_BOARD_DB_PASSWORD: randomBytes(18).toString('hex'),
  VVP_READER_DB_PASSWORD: randomBytes(18).toString('hex'),
};

function compose(args: string[], input?: string): { status: number; stdout: string; stderr: string } {
  const result = spawnSync(docker, ['compose', '--env-file', envFile, '-p', 'vvp-hardened', '-f', composeFile, ...args], {
    encoding: 'utf8',
    cwd: repo,
    input,
    maxBuffer: 64 * 1024 * 1024,
  });
  return { status: result.status ?? 1, stdout: result.stdout ?? '', stderr: result.stderr ?? '' };
}

function must(args: string[], input?: string): string {
  const result = compose(args, input);
  if (result.status !== 0) throw new Error(`${args.join(' ')} failed\n${result.stderr || result.stdout}`);
  return result.stdout;
}

function startedAt(service: string): string {
  const id = must(['ps', '-q', service]).trim();
  const result = spawnSync(docker, ['inspect', '-f', '{{.State.StartedAt}}', id], { encoding: 'utf8' });
  if (result.status !== 0) throw new Error(`inspect ${service} failed`);
  return (result.stdout ?? '').trim();
}

async function api(port: number, method: string, route: string, body?: unknown, headers?: Record<string, string>): Promise<{ status: number; body: Record<string, unknown>; text: string }> {
  const target = `http://127.0.0.1:${port}${route}`;
  let response: Response | undefined;
  let transport = 'fetch failed';
  for (let attempt = 0; attempt < 3; attempt += 1) {
    try {
      response = await fetch(target, {
        method,
        headers: { ...(body === undefined ? {} : { 'content-type': 'application/json' }), ...headers },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      break;
    } catch (err) {
      const cause = err instanceof Error && err.cause instanceof Error ? err.cause.message : '';
      transport = `${method} ${target} failed: ${err instanceof Error ? err.message : err}${cause ? ` (${cause})` : ''}`;
      if (attempt === 2) throw new Error(transport);
      await new Promise((resolve) => setTimeout(resolve, 400));
    }
  }
  if (!response) throw new Error(transport);
  const text = await response.text();
  let parsed: Record<string, unknown> = {};
  if (text) {
    try {
      parsed = JSON.parse(text) as Record<string, unknown>;
    } catch {
      parsed = {};
    }
  }
  return { status: response.status, body: parsed, text };
}

async function apiOk(port: number, method: string, route: string, body?: unknown): Promise<Record<string, unknown>> {
  const result = await api(port, method, route, body);
  if (result.status < 200 || result.status >= 300) throw new Error(`${method} ${route} ${result.status} ${result.text}`);
  return result.body;
}

function nodeOk(service: string, code: string): string {
  return must(['exec', '-T', service, 'node', '--input-type=module', '-e', code]);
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

async function waitHealth(): Promise<void> {
  let last = 'not ready';
  for (let attempt = 0; attempt < 60; attempt += 1) {
    try {
      const health = await apiOk(publicPort, 'GET', '/api/health');
      const registrar = await apiOk(registrarPort, 'GET', '/api/health');
      const cast = await apiOk(castPort, 'GET', '/api/health');
      const coordinator = await apiOk(coordinatorPort, 'GET', '/api/health');
      const witness = await apiOk(witnessPort, 'GET', '/health');
      if (health.role !== 'public' || registrar.role !== 'registrar' || cast.role !== 'cast' || coordinator.role !== 'coordinator' || witness.role !== 'witness') {
        throw new Error('roles are not the hardened services');
      }
      for (const row of [health, registrar, cast, coordinator]) {
        if (row.holdsDatabaseUrl !== false || row.trustBoundary !== 'shared-host' || row.opensBoardSigner !== false || row.opensTrusteeShare !== false) {
          throw new Error(`role health is not a shared-host client: ${JSON.stringify(row)}`);
        }
      }
      nodeOk('signer', "const r=await fetch('http://127.0.0.1:8092/health'); const j=await r.json(); if(!r.ok||j.role!=='signer-service'||j.holdsSignerKey!==true||j.holdsDatabaseUrl!==false||j.holdsTrusteeShare!==false) process.exit(1);");
      nodeOk('trustee', "const r=await fetch('http://127.0.0.1:8093/health'); const j=await r.json(); if(!r.ok||j.role!=='trustee'||j.holdsJointSecret!==false||j.trustBoundary!=='shared-host') process.exit(1);");
      nodeOk('board', "const r=await fetch('http://127.0.0.1:8091/health'); const j=await r.json(); if(!r.ok||j.role!=='board'||j.holdsSignerKey!==false||j.holdsTrusteeShare!==false) process.exit(1);");
      return;
    } catch (err) {
      last = err instanceof Error ? err.message : String(err);
    }
    await new Promise((resolve) => setTimeout(resolve, 2000));
  }
  throw new Error(`services did not become ready: ${last}\n${must(['logs', '--tail', '80'])}`);
}

async function main(): Promise<void> {
  const listening = spawnSync('ss', ['-ltn'], { encoding: 'utf8' });
  for (const port of [publicPort, registrarPort, castPort, coordinatorPort, witnessPort]) {
    if ((listening.stdout ?? '').includes(`:${port} `)) throw new Error(`port ${port} is already in use`);
  }
  writeFileSync(envFile, `${Object.entries(tokens).map(([key, value]) => `${key}=${value}`).join('\n')}\n`, { mode: 0o600 });
  chmodSync(envFile, 0o600);

  compose(['down', '-v', '--remove-orphans']);
  must(['build']);
  must(['up', '-d']);
  try {
    await waitHealth();
    console.log('step: services healthy');
    const status = await apiOk(publicPort, 'GET', '/api/status');
    if (status.docker !== 'postgres-board' || status.trustBoundary !== 'shared-host' || status.softwareIndependent !== false) {
      throw new Error(`status is not the hardened shared-host board: ${JSON.stringify(status)}`);
    }

    const localTrust = compose(['exec', '-T', 'postgres', 'psql', '-U', 'vvp', '-d', 'vvp', '-tAc', 'select 1']);
    if (localTrust.status === 0) throw new Error('local socket accepted a connection without a password');
    const wrongPassword = compose(['exec', '-T', 'postgres', 'bash', '-lc', 'PGPASSWORD=wrong psql -h 127.0.0.1 -U vvp_board -d vvp -tAc "select 1"']);
    if (wrongPassword.status === 0) throw new Error('wrong database password was accepted');
    const readerSchema = compose(['exec', '-T', 'postgres', 'bash', '-lc', 'PGPASSWORD="$VVP_READER_DB_PASSWORD" psql -h 127.0.0.1 -U vvp_reader -d vvp -c "CREATE SCHEMA nope"']);
    if (readerSchema.status === 0) throw new Error('reader role created a schema');
    const superuser = must(['exec', '-T', 'postgres', 'bash', '-lc', 'PGPASSWORD="$POSTGRES_PASSWORD" psql -h 127.0.0.1 -U vvp -d vvp -tAc "select 1"']);
    if (!superuser.includes('1')) throw new Error('superuser password was rejected');
    const schemas = must(['exec', '-T', 'postgres', 'bash', '-lc', "PGPASSWORD=\"$POSTGRES_PASSWORD\" psql -h 127.0.0.1 -U vvp -d vvp -tAc \"SELECT count(*) FROM information_schema.schemata WHERE schema_name LIKE 'b%'\""]);
    if (schemas.trim() !== '0') throw new Error(`fresh database was not empty: ${schemas.trim()}`);
    console.log('step: database credentials');

    nodeOk('public', "const r=await fetch('http://board:8091/rpc',{method:'POST',headers:{authorization:'Bearer '+('00'.repeat(32)),'content-type':'application/json'},body:JSON.stringify({op:'size',schema:'b000000000000000'})}); if(r.status!==401) process.exit(1);");
    nodeOk('coordinator', "const r=await fetch('http://board:8091/rpc',{method:'POST',headers:{authorization:'Bearer '+process.env.VVP_BOARD_TOKEN,'content-type':'application/json'},body:JSON.stringify({op:'accept',schema:'b000000000000000'})}); if(r.status!==403) process.exit(1);");
    console.log('step: board authorization');
    const refused = await api(publicPort, 'POST', '/api/elections/ignored/cast', {});
    if (refused.status !== 403) throw new Error(`public cast returned ${refused.status}`);

    const envCheck = `
import os, sys
env = open('/proc/1/environ','rb').read().split(b'\\0')
keys = {row.split(b'=',1)[0].decode() for row in env if b'=' in row}
need = [item for item in sys.argv[1].split(',') if item]
ban = [item for item in sys.argv[2].split(',') if item]
missing = [item for item in need if item not in keys]
present = [item for item in ban if item in keys]
if missing or present:
    raise SystemExit(f'missing {missing} forbidden {present}')
print('env-ok')
`;
    const checkEnv = (service: string, need: string, ban: string) => {
      const out = must(['exec', '-T', service, 'python3', '-c', envCheck, need, ban]);
      if (!out.includes('env-ok')) throw new Error(`${service} environment check failed: ${out}`);
    };
    checkEnv('public', 'VVP_BOARD_TOKEN', 'VVP_DATABASE_URL,VVP_SIGNER_SERVICE_TOKEN,VVP_PREPARE_TOKEN,VVP_CAST_PREPARE_TOKEN');
    checkEnv('registrar', 'VVP_BOARD_TOKEN,VVP_PREPARE_TOKEN', 'VVP_DATABASE_URL,VVP_SIGNER_SERVICE_TOKEN');
    checkEnv('cast', 'VVP_BOARD_TOKEN,VVP_SIGNER_SERVICE_TOKEN,VVP_PREPARE_TOKEN', 'VVP_DATABASE_URL,VVP_CAST_PREPARE_TOKEN');
    checkEnv('coordinator', 'VVP_BOARD_TOKEN,VVP_CAST_PREPARE_TOKEN,VVP_REGISTRAR_PREPARE_TOKEN', 'VVP_DATABASE_URL,VVP_SIGNER_SERVICE_TOKEN,VVP_PREPARE_TOKEN');
    checkEnv('board', 'VVP_DATABASE_URL,VVP_BOARD_TOKEN_ADMIN,VVP_BOARD_TOKEN_CAST', 'VVP_SIGNER_SERVICE_TOKEN');
    checkEnv('witness', 'VVP_WITNESS_TOKEN', 'VVP_DATABASE_URL,VVP_SIGNER_SERVICE_TOKEN,VVP_BOARD_TOKEN');
    checkEnv('signer', 'VVP_SIGNER_SERVICE_TOKEN', 'VVP_DATABASE_URL,VVP_BOARD_TOKEN');
    checkEnv('trustee', 'VVP_COORDINATOR_PUB', 'VVP_DATABASE_URL,VVP_SIGNER_SERVICE_TOKEN,VVP_BOARD_TOKEN');

    const stamps = Object.fromEntries(['public', 'registrar', 'cast', 'coordinator', 'signer', 'trustee', 'witness', 'postgres'].map((name) => [name, startedAt(name)]));
    console.log('step: create election');
    const created = await apiOk(coordinatorPort, 'POST', '/api/elections', {
      contest: 'Hardened chair',
      candidates: ['Ada', 'Grace'],
      trustees: 1,
      threshold: 1,
      profile: 'society',
      trusteeUrls: ['http://127.0.0.1:8093'],
      coordinatorSecretHex: bytesToHex(coordinatorSecret),
    });
    const id = String(created.id);
    if (!/^[a-f0-9]{16}$/.test(id)) throw new Error('election id was not assigned');

    const boundary = must(['exec', '-T', 'public', 'python3', '-c', `
import json, os
root='/var/lib/vvp/${id}/trustees-public.json'
row=json.load(open(root))
if row.get('trustBoundary')!='shared-host':
    raise SystemExit('trustee record is not shared-host')
if any(item.get('dir') for item in row.get('trustees', [])):
    raise SystemExit('coordinator learned a trustee directory')
print('boundary-ok')
`]);
    if (!boundary.includes('boundary-ok')) throw new Error(boundary);
    const castFiles = must(['exec', '-T', 'cast', 'python3', '-c', `
import os, sys
root='/var/lib/vvp'
secrets=[]
coords=[]
for dirpath, dirs, files in os.walk(root):
    for name in files:
        if name in ('signer.key','share.json'):
            secrets.append(os.path.join(dirpath, name))
        if name=='coordinator.key':
            coords.append(os.path.join(dirpath, name))
if secrets:
    raise SystemExit('cast can see ' + ','.join(secrets))
if not coords:
    raise SystemExit('coordinator key was not on the election volume')
for path in coords:
    try:
        open(path).read()
    except PermissionError:
        continue
    raise SystemExit('cast read coordinator.key')
print('cast-files-ok')
`]);
    if (!castFiles.includes('cast-files-ok')) throw new Error(castFiles);
    const coordinatorFiles = must(['exec', '-T', 'coordinator', 'python3', '-c', `
import os
for dirpath, dirs, files in os.walk('/var/lib/vvp'):
    for name in files:
        if name in ('signer.key','share.json'):
            raise SystemExit('coordinator can see ' + name)
print('coordinator-files-ok')
`]);
    if (!coordinatorFiles.includes('coordinator-files-ok')) throw new Error(coordinatorFiles);
    const signerKey = must(['exec', '-T', 'signer', 'python3', '-c', `
import os, stat, sys
found=[]
for dirpath, dirs, files in os.walk('/var/lib/vvp-signer'):
    if 'signer.key' in files:
        path=os.path.join(dirpath,'signer.key')
        mode=stat.S_IMODE(os.stat(path).st_mode)
        if mode!=0o600:
            raise SystemExit('signer key mode ' + oct(mode))
        found.append(path)
if len(found)!=1:
    raise SystemExit('expected one signer key, found ' + str(len(found)))
print(open(found[0]).read().strip())
`]).trim();
    if (!/^[0-9a-f]{64}$/.test(signerKey)) throw new Error('signer key was not a 32-byte secret');
    const trusteeShare = must(['exec', '-T', 'trustee', 'python3', '-c', `
import os, stat
found=[]
for dirpath, dirs, files in os.walk('/var/lib/vvp-trustee'):
    if 'share.json' in files:
        path=os.path.join(dirpath,'share.json')
        mode=stat.S_IMODE(os.stat(path).st_mode)
        if mode!=0o600:
            raise SystemExit('share mode ' + oct(mode))
        found.append(path)
if len(found)!=1:
    raise SystemExit('expected one share, found ' + str(len(found)))
print('trustee-share-ok')
`]);
    if (!trusteeShare.includes('trustee-share-ok')) throw new Error(trusteeShare);
    nodeOk('coordinator', "const share=await fetch('http://127.0.0.1:8093/share',{method:'POST',headers:{'content-type':'application/json'},body:'{}'}); const bad=await fetch('http://127.0.0.1:8093/decrypt',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({a:'aa',nonce:'n1',sig:'aa',signerPub:'aa'})}); if(share.status!==403||bad.status!==401) process.exit(1);");

    await apiOk(coordinatorPort, 'POST', `/api/elections/${id}/transition`, { to: 'registration' });
    const cred = issueCredential();
    const roster = await apiOk(registrarPort, 'POST', `/api/elections/${id}/roster`, { voterIds: ['ada'] });
    const token = Array.isArray(roster) ? roster[0] as { voterId?: string; pickupToken?: string } : undefined;
    if (!token?.voterId || !token.pickupToken) throw new Error(`roster did not return a pickup token: ${JSON.stringify(roster)}`);
    await apiOk(registrarPort, 'POST', `/api/elections/${id}/claim`, {
      voterId: token.voterId,
      pickupToken: token.pickupToken,
      credentialPub: pointToHex(cred.pub),
    });
    await apiOk(registrarPort, 'POST', `/api/elections/${id}/freeze`);
    await apiOk(coordinatorPort, 'POST', `/api/elections/${id}/transition`, { to: 'opening' });
    await apiOk(coordinatorPort, 'POST', `/api/elections/${id}/transition`, { to: 'casting' });
    const view = await apiOk(publicPort, 'GET', `/api/elections/${id}`);
    await apiOk(castPort, 'POST', `/api/elections/${id}/cast`, castBody({
      contest: String(view.contest),
      candidates: view.candidates as string[],
      publicKey: String(view.publicKey),
    }, cred, 0));
    const during = await apiOk(publicPort, 'GET', `/api/elections/${id}`);
    if (during.phase !== 'casting' || during.numBallots !== 1) throw new Error(`cast did not stage one ballot: ${JSON.stringify(during)}`);
    await apiOk(coordinatorPort, 'POST', `/api/elections/${id}/transition`, { to: 'closed' });
    await apiOk(coordinatorPort, 'POST', `/api/elections/${id}/transition`, { to: 'tallying' });
    const tally = await apiOk(coordinatorPort, 'POST', `/api/elections/${id}/tally`);
    if (JSON.stringify(tally.results) !== JSON.stringify([1, 0]) || tally.ok !== true || typeof tally.transcriptJson !== 'string') {
      throw new Error(`tally was not [1, 0]: ${JSON.stringify(tally.results)}`);
    }
    const checkpoint = await apiOk(castPort, 'POST', `/api/elections/${id}/checkpoint`);
    const signed = checkpoint.signed as { root?: string; sigHex?: string; signerPubHex?: string; seq?: number } | undefined;
    if (!signed?.root || !signed.sigHex || !signed.signerPubHex || signed.seq !== 1) throw new Error('checkpoint was not signed for one ballot');
    const transcriptPath = path.join('/tmp', `vvp-hardened-${id}.json`);
    writeFileSync(transcriptPath, String(tally.transcriptJson));
    const verified = spawnSync(py, [verifier, transcriptPath], { encoding: 'utf8' });
    if (verified.status !== 0) throw new Error(verified.stderr || verified.stdout || 'python verifier rejected the transcript');

    const anchored = must(['exec', '-T', 'public', 'python3', '-c', `import json; print(json.load(open('/var/lib/vvp/${id}/checkpoint.json'))['anchoredAt'])`]).trim();
    const witnessed = await api(witnessPort, 'POST', '/witness', {
      schema: `b${id}`,
      anchoredAt: anchored,
      checkpoint: signed,
    }, { authorization: `Bearer ${tokens.VVP_WITNESS_TOKEN}` });
    if (witnessed.status !== 200) throw new Error(`witness rejected the checkpoint: ${witnessed.status} ${witnessed.text}`);
    const witness = (witnessed.body.witness ?? witnessed.body) as WitnessedRoot;
    if (!verifyWitness(witness, anchored)) throw new Error('witness signature did not verify');
    const unwitnessed = await api(witnessPort, 'POST', '/witness', { schema: `b${id}`, anchoredAt: anchored, checkpoint: signed }, { authorization: 'Bearer ' + '11'.repeat(32) });
    if (unwitnessed.status !== 401) throw new Error(`bad witness credential returned ${unwitnessed.status}`);

    const dump = must(['exec', '-T', 'postgres', 'bash', '-lc', 'PGPASSWORD="$POSTGRES_PASSWORD" pg_dump -h 127.0.0.1 -U vvp -d vvp --no-owner --no-privileges']);
    if (dump.includes(signerKey)) throw new Error('database dump contains the signer secret');
    if (!dump.includes(signed.root)) throw new Error('database dump does not contain the checkpoint root');
    must(['exec', '-T', 'postgres', 'bash', '-lc', 'PGPASSWORD="$POSTGRES_PASSWORD" psql -h 127.0.0.1 -U vvp -d postgres -c "DROP DATABASE IF EXISTS vvp_restore"']);
    must(['exec', '-T', 'postgres', 'bash', '-lc', 'PGPASSWORD="$POSTGRES_PASSWORD" psql -h 127.0.0.1 -U vvp -d postgres -c "CREATE DATABASE vvp_restore OWNER vvp"']);
    const restored = compose(['exec', '-T', 'postgres', 'bash', '-lc', 'PGPASSWORD="$POSTGRES_PASSWORD" psql -h 127.0.0.1 -U vvp -d vvp_restore -v ON_ERROR_STOP=1'], dump);
    if (restored.status !== 0) throw new Error(`restore failed\n${restored.stderr}`);
    const restoredSchemas = must(['exec', '-T', 'postgres', 'bash', '-lc', "PGPASSWORD=\"$POSTGRES_PASSWORD\" psql -h 127.0.0.1 -U vvp -d vvp_restore -tAc \"SELECT count(*) FROM information_schema.schemata WHERE schema_name LIKE 'b%'\""]);
    if (restoredSchemas.trim() === '0') throw new Error('restored database has no election schema');
    must(['exec', '-T', 'postgres', 'bash', '-lc', 'PGPASSWORD="$POSTGRES_PASSWORD" psql -h 127.0.0.1 -U vvp -d postgres -c "DROP DATABASE vvp_restore"']);

    must(['stop', 'board']);
    let hidden = false;
    for (let attempt = 0; attempt < 10; attempt += 1) {
      try {
        await apiOk(publicPort, 'GET', `/api/elections/${id}`);
      } catch {
        hidden = true;
        break;
      }
      await new Promise((resolve) => setTimeout(resolve, 500));
    }
    if (!hidden) throw new Error('public read succeeded while the board was stopped');
    must(['start', 'board']);
    let recovered = false;
    let last = '';
    for (let attempt = 0; attempt < 30; attempt += 1) {
      try {
        const row = await apiOk(publicPort, 'GET', `/api/elections/${id}`);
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
    if (!recovered) throw new Error(`board start did not recover the election: ${last}`);
    for (const name of ['public', 'registrar', 'cast', 'coordinator', 'signer', 'trustee', 'witness', 'postgres']) {
      if (startedAt(name) !== stamps[name]) throw new Error(`${name} restarted when only the board was stopped`);
    }

    const witnessStamp = startedAt('witness');
    must(['stop', 'witness']);
    const whileWitnessDown = await apiOk(publicPort, 'GET', `/api/elections/${id}`);
    if (whileWitnessDown.numBallots !== 1) throw new Error('public read failed while the witness was stopped');
    must(['start', 'witness']);
    await waitHealth();
    if (startedAt('public') !== stamps.public || startedAt('cast') !== stamps.cast || startedAt('coordinator') !== stamps.coordinator) {
      throw new Error('stopping the witness restarted another role');
    }
    if (startedAt('witness') === witnessStamp) throw new Error('witness did not restart');
    console.log('hardened qualification passed');
  } catch (err) {
    const logs = compose(['logs', '--tail', '160']);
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
