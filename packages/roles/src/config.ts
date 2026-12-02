// Deployment description for independently addressed roles.
// A loopback deployment cannot claim to be separate machines.

export const SHARED_HOST_NOTE =
  'Separate directories on one kernel are a shared host trust boundary. A host administrator can read every trustee share and the board signing key.';

export interface RoleEndpoint { url: string }

export interface Deployment {
  trustBoundary: 'shared-host' | 'separate-machine';
  registrar: RoleEndpoint;
  casting: RoleEndpoint;
  coordinator: RoleEndpoint;
  board: RoleEndpoint;
  witness: RoleEndpoint;
  verifier: RoleEndpoint;
  trustees: RoleEndpoint[];
}

function endpoint(value: unknown, label: string): RoleEndpoint {
  if (!value || typeof value !== 'object' || typeof (value as { url?: unknown }).url !== 'string') {
    throw new Error(`${label} needs a url`);
  }
  const url = new URL((value as { url: string }).url);
  if (url.protocol !== 'http:' && url.protocol !== 'https:') throw new Error(`${label} url must be http(s)`);
  return { url: url.toString().replace(/\/$/, '') };
}

function isLoopback(url: string): boolean {
  const host = new URL(url).hostname;
  return host === '127.0.0.1' || host === 'localhost' || host === '::1';
}

export function parseDeployment(raw: unknown): Deployment {
  if (!raw || typeof raw !== 'object') throw new Error('deployment must be an object');
  const body = raw as Record<string, unknown>;
  if (body.trustBoundary !== 'shared-host' && body.trustBoundary !== 'separate-machine') {
    throw new Error('trustBoundary must be shared-host or separate-machine');
  }
  if (!Array.isArray(body.trustees) || body.trustees.length < 1) throw new Error('at least one trustee endpoint');
  const deployment: Deployment = {
    trustBoundary: body.trustBoundary,
    registrar: endpoint(body.registrar, 'registrar'),
    casting: endpoint(body.casting, 'casting'),
    coordinator: endpoint(body.coordinator, 'coordinator'),
    board: endpoint(body.board, 'board'),
    witness: endpoint(body.witness, 'witness'),
    verifier: endpoint(body.verifier, 'verifier'),
    trustees: body.trustees.map((item, i) => endpoint(item, `trustee ${i + 1}`)),
  };
  const urls = [
    deployment.registrar.url,
    deployment.casting.url,
    deployment.coordinator.url,
    deployment.board.url,
    deployment.witness.url,
    deployment.verifier.url,
    ...deployment.trustees.map((item) => item.url),
  ];
  if (deployment.trustBoundary === 'separate-machine' && urls.every(isLoopback)) {
    throw new Error('refusing to label a loopback deployment as separate machines');
  }
  return deployment;
}

export function boundaryNote(boundary: Deployment['trustBoundary']): string {
  if (boundary === 'shared-host') return SHARED_HOST_NOTE;
  return 'This deployment was configured as separate machines. A process cannot verify that claim from inside its own host.';
}
