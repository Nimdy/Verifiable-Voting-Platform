import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { ElectionHost, type CastBodyIn } from './service.ts';
import type { Phase } from './lifecycle.ts';
import { handleResearch } from './research-http.ts';
import { handleAdversary } from './adversary-http.ts';

const VERSION = '0.1.0';

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on('data', (c) => chunks.push(c as Buffer));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function send(res: ServerResponse, status: number, body: unknown): void {
  const raw = JSON.stringify(body);
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  res.end(raw);
}

export function startServer(host: ElectionHost, port: number, bind = '127.0.0.1'): Promise<{ port: number; close: () => Promise<void> }> {
  const server = createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      const parts = url.pathname.split('/').filter(Boolean);
      if (req.method === 'GET' && url.pathname === '/api/health') {
        return send(res, 200, { ok: true, version: VERSION, service: 'vvp-host' });
      }
      if (req.method === 'GET' && url.pathname === '/api/status') {
        return send(res, 200, {
          version: VERSION,
          softwareIndependent: false,
          governmentElections: 'not-supported',
          electionGuardProfile: 'not-implemented',
          rustProfile: 'vvp-ristretto-1',
          docker: 'sqlite-board',
          externalReview: 'not-done',
          trustBoundary: 'shared-host',
          trustBoundaryNote: 'New elections keep the board signing secret in a separate signer process. This process holds a coordinator key that can request decryption. It does not hold trustee shares. The signer does not hold the coordinator key or a trustee share. While the signer is dead and the key file is absent, this process cannot sign. A board file from an older host can still contain its signing secret, and this process signs that older file itself. The registrar key and roster for a new election are in a registrar process. Ballot acceptance for a new election runs in a casting process. That process holds the signer bearer and is the only process here that asks the board signer to sign. This process holds the registrar bearer and the casting bearer. It does not load the signing secret or the registrar key. A host that holds both bearers can still request enrollment and submit a ballot. These processes share the kernel, so a host administrator can still read their files. Separate files on one machine are not independent trust boundaries.',
          disclaimer: 'Digital-only voting does not achieve software independence and is not for binding government elections.',
        });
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
      if (req.method === 'GET' && url.pathname === '/api/elections') return send(res, 200, host.list());
      if (req.method === 'POST' && url.pathname === '/api/elections') {
        const body = JSON.parse(await readBody(req) || '{}');
        return send(res, 201, await host.create(body));
      }
      if (parts[0] === 'api' && parts[1] === 'elections' && parts[2]) {
        const id = parts[2];
        const action = parts[3];
        if (req.method === 'GET' && !action) return send(res, 200, host.public(id));
        if (req.method === 'POST' && action === 'transition') {
          const body = JSON.parse(await readBody(req) || '{}') as { to: Phase };
          return send(res, 200, host.transition(id, body.to));
        }
        if (req.method === 'POST' && action === 'roster') {
          const body = JSON.parse(await readBody(req) || '{}') as { voterIds: string[] };
          return send(res, 200, host.enroll(id, body.voterIds));
        }
        if (req.method === 'POST' && action === 'claim') {
          const body = JSON.parse(await readBody(req) || '{}') as { voterId: string; pickupToken: string; credentialPub: string };
          return send(res, 200, host.claim(id, body.voterId, body.pickupToken, body.credentialPub));
        }
        if (req.method === 'POST' && action === 'cast') {
          const body = JSON.parse(await readBody(req) || '{}') as CastBodyIn;
          return send(res, 200, host.cast(id, body));
        }
        if (req.method === 'POST' && action === 'governance-cast') {
          const body = JSON.parse(await readBody(req) || '{}') as { voterId: string; choice: number; credentialPub: string; sigR: string; sigS: string };
          return send(res, 200, host.castGovernanceSigned(id, body.voterId, body.choice, body.credentialPub, body.sigR, body.sigS));
        }
        if (req.method === 'POST' && action === 'governance-tally') return send(res, 200, host.tallyGovernance(id));
        if (req.method === 'POST' && action === 'spoil') {
          const body = JSON.parse(await readBody(req) || '{}') as { ballotId: string };
          host.spoil(id, body.ballotId);
          return send(res, 200, { spoiled: true });
        }
        if (req.method === 'POST' && action === 'tally') return send(res, 200, await host.tally(id));
        if (req.method === 'GET' && action === 'trustees') return send(res, 200, host.trusteesPublic(id));
        if (req.method === 'GET' && action === 'board') {
          const contest = url.searchParams.get('contest') ?? undefined;
          return send(res, 200, host.boardView(id, contest));
        }
        if (req.method === 'GET' && action === 'inclusion' && parts[4]) {
          const row = host.inclusion(id, parts[4]);
          if (!row) return send(res, 404, { error: 'no signed acceptance for that hash' });
          return send(res, 200, row);
        }
        if (req.method === 'GET' && action === 'acceptance' && parts[4]) {
          const row = host.acceptance(id, parts[4]);
          if (!row) return send(res, 404, { error: 'no signed acceptance for that hash' });
          return send(res, 200, row);
        }
        if (req.method === 'GET' && action === 'roll') return send(res, 200, host.roll(id));
        if (req.method === 'GET' && action === 'verify') return send(res, 200, host.verify(id));
        if (req.method === 'POST' && action === 'paper') {
          const body = JSON.parse(await readBody(req) || '{}') as { paperCounts: number[] };
          return send(res, 200, host.paperAudit(id, body.paperCounts));
        }
        if (req.method === 'GET' && action === 'transcript') {
          const tally = await host.tally(id);
          if (url.searchParams.get('download') === '1') {
            res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'content-disposition': 'attachment; filename="transcript.json"' });
            return res.end(tally.transcriptJson);
          }
          return send(res, 200, JSON.parse(tally.transcriptJson));
        }
      }
      send(res, 404, { error: 'not found' });
    } catch (err) {
      send(res, 400, { error: err instanceof Error ? err.message : 'error' });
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
