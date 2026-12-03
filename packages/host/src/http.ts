import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { timingSafeEqual } from 'node:crypto';
import { ElectionHost, type CastBodyIn, type HostAction } from './service.ts';
import type { Phase } from './lifecycle.ts';
import { handleResearch } from './research-http.ts';
import { handleAdversary } from './adversary-http.ts';
import { castingBearerCacheSize, castingTokenReads } from './remote-casting.ts';
import { registrarBearerCacheSize, registrarTokenReads } from './remote-registrar.ts';
import { coordinatorKeyReads } from './remote-trustees.ts';

const VERSION = '0.1.0';

const ORCHESTRATOR_NOTE = 'New elections keep the board signing secret in a separate signer process. This process holds a coordinator key that can request decryption. It does not hold trustee shares. The signer does not hold the coordinator key or a trustee share. While the signer is dead and the key file is absent, this process cannot sign. A board file from an older host can still contain its signing secret, and this process signs that older file itself. The registrar key and roster for a new election are in a registrar process. Ballot acceptance for a new election runs in a casting process. That process holds the signer bearer and is the only process here that asks the board signer to sign. This process holds the registrar bearer and the casting bearer. It does not load the signing secret or the registrar key. A host that holds both bearers can still request enrollment and submit a ballot. These processes share the kernel, so a host administrator can still read their files. Separate files on one machine are not independent trust boundaries.';

function noteFor(role: ElectionHost['role']): string {
  if (role === 'orchestrator') return ORCHESTRATOR_NOTE;
  if (role === 'public') {
    return 'This process does not open the registrar token, the casting token, or the coordinator key. Enrollment is a registrar process. Ballot acceptance is a casting process reached through the cast process. Tally is a coordinator process, which holds the coordinator key and the local anchor witness key. The cast process holds the casting bearer. The registrar process holds the registrar bearer. This process does not hold trustee shares. The processes share this kernel and this user account, so an administrator can still read the files. Separate processes on one machine are not independent trust boundaries.';
  }
  if (role === 'registrar') {
    return 'This process opens registrar tokens for enrollment and freeze. It does not open the casting token, the coordinator key, or a trustee share. It does not hold trustee shares. The processes share this kernel and this user account, so an administrator can still read the files. Separate processes on one machine are not independent trust boundaries.';
  }
  if (role === 'cast') {
    return 'This process opens casting tokens to accept ballots and to request a checkpoint signature. It does not open the registrar token, the coordinator key, or a trustee share. It does not hold trustee shares. The processes share this kernel and this user account, so an administrator can still read the files. Separate processes on one machine are not independent trust boundaries.';
  }
  if (role === 'coordinator') {
    return 'This process opens coordinator.key when tallying and writes the local anchor witness key at close. It does not open registrar tokens or casting tokens. It does not hold trustee shares. The processes share this kernel and this user account, so an administrator can still read the files. Separate processes on one machine are not independent trust boundaries.';
  }
  return 'This per-election casting process asks the board signer to sign. It does not hold the coordinator key, the registrar key, or a trustee share. It does not hold trustee shares. Separate processes on one machine are not independent trust boundaries.';
}

function authorityFlags(): Record<string, boolean | number | string> {
  return {
    trustBoundary: 'shared-host',
    sameUserCanReadFiles: true,
    holdsDatabaseUrl: Boolean(process.env.VVP_DATABASE_URL),
    opensTrusteeShare: false,
    opensBoardSigner: false,
    opensRegistrarToken: registrarTokenReads() > 0,
    opensCastingToken: castingTokenReads() > 0,
    opensCoordinatorKey: coordinatorKeyReads() > 0,
    registrarTokenReads: registrarTokenReads(),
    castingTokenReads: castingTokenReads(),
    coordinatorKeyReads: coordinatorKeyReads(),
    registrarBearerCache: registrarBearerCacheSize(),
    castingBearerCache: castingBearerCacheSize(),
  };
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on('data', (c) => chunks.push(c as Buffer));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function readableError(err: unknown): string {
  if (err && typeof err === 'object' && 'issues' in err && Array.isArray((err as { issues: unknown }).issues)) {
    const text = (err as { issues: { message?: string }[] }).issues.map((issue) => issue.message).filter((message): message is string => Boolean(message)).join(' ');
    if (text) return text;
  }
  return err instanceof Error ? err.message : 'error';
}

function send(res: ServerResponse, status: number, body: unknown): void {
  const raw = JSON.stringify(body);
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  res.end(raw);
}

function refused(res: ServerResponse, host: ElectionHost, action: HostAction): boolean {
  if (host.allows(action)) return false;
  send(res, 403, { error: `this process is ${host.role} and cannot ${action}` });
  return true;
}

export function startServer(host: ElectionHost, port: number, bind = '127.0.0.1'): Promise<{ port: number; close: () => Promise<void> }> {
  const server = createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      const parts = url.pathname.split('/').filter(Boolean);
      if (req.method === 'POST' && url.pathname === '/api/internal/prepare') {
        const expected = process.env.VVP_PREPARE_TOKEN ?? '';
        if (!/^[0-9a-f]{64}$/.test(expected)) return send(res, 404, { error: 'not found' });
        const header = req.headers.authorization ?? '';
        const got = header.startsWith('Bearer ') ? header.slice('Bearer '.length).trim() : '';
        const a = Buffer.from(got);
        const b = Buffer.from(expected);
        if (a.length !== b.length || !timingSafeEqual(a, b)) return send(res, 401, { error: 'unauthorized' });
        const body = JSON.parse(await readBody(req) || '{}') as { electionId?: unknown };
        if (typeof body.electionId !== 'string') return send(res, 400, { error: 'bad election id' });
        return send(res, 200, host.prepareElection(body.electionId));
      }
      if (req.method === 'GET' && url.pathname === '/api/health') {
        return send(res, 200, { ok: true, version: VERSION, service: 'vvp-host', role: host.role, ...authorityFlags() });
      }
      if (req.method === 'GET' && url.pathname === '/api/status') {
        return send(res, 200, {
          version: VERSION,
          role: host.role,
          softwareIndependent: false,
          governmentElections: 'not-supported',
          electionGuardProfile: 'not-implemented',
          rustProfile: 'vvp-ristretto-1',
          docker: process.env.VVP_BOARD === 'postgres' || process.env.VVP_DATABASE_URL ? 'postgres-board' : 'sqlite-board',
          externalReview: 'not-done',
          trustBoundaryNote: noteFor(host.role),
          disclaimer: 'Digital-only voting does not achieve software independence and is not for binding government elections.',
          ...authorityFlags(),
        });
      }
      if (url.pathname.startsWith('/api/research/') || url.pathname.startsWith('/api/adversary/')) {
        if (host.role !== 'public' && host.role !== 'orchestrator') return send(res, 404, { error: 'not found' });
      }
      if (url.pathname.startsWith('/api/research/')) {
        const bodyText = req.method === 'POST' ? await readBody(req) : null;
        const research = handleResearch(req.method ?? 'GET', url, bodyText);
        return send(res, research.status, research.body);
      }
      if (url.pathname.startsWith('/api/adversary/')) {
        const bodyText = req.method === 'POST' ? await readBody(req) : null;
        const attack = handleAdversary(req.method ?? 'GET', url, bodyText);
        return send(res, attack.status, attack.body);
      }
      if (req.method === 'GET' && url.pathname === '/api/elections') {
        if (refused(res, host, 'read')) return;
        return send(res, 200, host.list());
      }
      if (req.method === 'POST' && url.pathname === '/api/elections') {
        if (refused(res, host, 'create')) return;
        const body = JSON.parse(await readBody(req) || '{}');
        return send(res, 201, await host.create(body));
      }
      if (parts[0] === 'api' && parts[1] === 'elections' && parts[2]) {
        const id = parts[2];
        const action = parts[3];
        if (req.method === 'GET' && !action) {
          if (refused(res, host, 'read')) return;
          return send(res, 200, host.public(id));
        }
        if (req.method === 'POST' && action === 'transition') {
          if (refused(res, host, 'coordinate')) return;
          const body = JSON.parse(await readBody(req) || '{}') as { to: Phase };
          return send(res, 200, host.transition(id, body.to));
        }
        if (req.method === 'POST' && action === 'roster') {
          if (refused(res, host, 'enroll')) return;
          const body = JSON.parse(await readBody(req) || '{}') as { voterIds: string[] };
          return send(res, 200, host.enroll(id, body.voterIds));
        }
        if (req.method === 'POST' && action === 'claim') {
          if (refused(res, host, 'enroll')) return;
          const body = JSON.parse(await readBody(req) || '{}') as { voterId: string; pickupToken: string; credentialPub: string };
          return send(res, 200, host.claim(id, body.voterId, body.pickupToken, body.credentialPub));
        }
        if (req.method === 'POST' && action === 'freeze') {
          if (refused(res, host, 'enroll')) return;
          return send(res, 200, host.freezeRoll(id));
        }
        if (req.method === 'POST' && action === 'cast') {
          if (refused(res, host, 'cast')) return;
          const body = JSON.parse(await readBody(req) || '{}') as CastBodyIn;
          return send(res, 200, host.cast(id, body));
        }
        if (req.method === 'POST' && action === 'governance-cast') {
          if (refused(res, host, 'cast')) return;
          const body = JSON.parse(await readBody(req) || '{}') as { voterId: string; choice: number; credentialPub: string; sigR: string; sigS: string };
          return send(res, 200, host.castGovernanceSigned(id, body.voterId, body.choice, body.credentialPub, body.sigR, body.sigS));
        }
        if (req.method === 'POST' && action === 'governance-tally') {
          if (refused(res, host, 'coordinate')) return;
          return send(res, 200, host.tallyGovernance(id));
        }
        if (req.method === 'POST' && action === 'spoil') {
          if (refused(res, host, 'cast')) return;
          const body = JSON.parse(await readBody(req) || '{}') as { ballotId: string };
          host.spoil(id, body.ballotId);
          return send(res, 200, { spoiled: true });
        }
        if (req.method === 'POST' && action === 'checkpoint') {
          if (refused(res, host, 'cast')) return;
          return send(res, 200, host.signPublished(id));
        }
        if (req.method === 'POST' && action === 'tally') {
          if (refused(res, host, 'coordinate')) return;
          return send(res, 200, await host.tally(id));
        }
        if (req.method === 'GET' && action === 'trustees') {
          if (refused(res, host, 'read')) return;
          return send(res, 200, host.trusteesPublic(id));
        }
        if (req.method === 'GET' && action === 'board') {
          if (refused(res, host, 'read')) return;
          const contest = url.searchParams.get('contest') ?? undefined;
          return send(res, 200, host.boardView(id, contest));
        }
        if (req.method === 'GET' && action === 'inclusion' && parts[4]) {
          if (refused(res, host, 'read')) return;
          const row = host.inclusion(id, parts[4]);
          if (!row) return send(res, 404, { error: 'no signed acceptance for that hash' });
          return send(res, 200, row);
        }
        if (req.method === 'GET' && action === 'acceptance' && parts[4]) {
          if (refused(res, host, 'read')) return;
          const row = host.acceptance(id, parts[4]);
          if (!row) return send(res, 404, { error: 'no signed acceptance for that hash' });
          return send(res, 200, row);
        }
        if (req.method === 'GET' && action === 'roll') {
          if (refused(res, host, 'read')) return;
          return send(res, 200, host.roll(id));
        }
        if (req.method === 'GET' && action === 'verify') {
          if (refused(res, host, 'read')) return;
          return send(res, 200, host.verify(id));
        }
        if (req.method === 'POST' && action === 'paper') {
          if (refused(res, host, 'read')) return;
          const body = JSON.parse(await readBody(req) || '{}') as { paperCounts: number[] };
          return send(res, 200, host.paperAudit(id, body.paperCounts));
        }
        if (req.method === 'GET' && action === 'transcript') {
          if (refused(res, host, 'read')) return;
          const tally = host.publishedTranscript(id);
          if (url.searchParams.get('download') === '1') {
            res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'content-disposition': 'attachment; filename="transcript.json"' });
            return res.end(tally.transcriptJson);
          }
          return send(res, 200, JSON.parse(tally.transcriptJson));
        }
      }
      send(res, 404, { error: 'not found' });
    } catch (err) {
      send(res, 400, { error: readableError(err) });
    }
  });
  return new Promise((resolve) => {
    server.listen(port, bind, () => {
      const addr = server.address();
      const bound = typeof addr === 'object' && addr ? addr.port : port;
      resolve({
        port: bound,
        close: () => new Promise((done, reject) => server.close((err) => (err ? reject(err) : done()))),
      });
    });
  });
}
