/** Kernel lifecycle. Transition buttons use only the server's nextPhase. */
export const PHASES = [
  'draft',
  'registration',
  'opening',
  'casting',
  'closed',
  'tallying',
  'published',
] as const;

export type Phase = (typeof PHASES)[number];

export const WORKSPACES = [
  { id: 'elections', label: 'Elections' },
  { id: 'administration', label: 'Administration' },
  { id: 'trustees', label: 'Trustees' },
  { id: 'voting', label: 'Voting' },
  { id: 'verification', label: 'Verification' },
  { id: 'bulletin', label: 'Bulletin' },
  { id: 'adversary', label: 'Adversary Lab' },
  { id: 'research', label: 'Research Lab' },
  { id: 'system', label: 'System' },
] as const;

export type WorkspaceId = (typeof WORKSPACES)[number]['id'];

export const WORKSPACE_IDS: readonly WorkspaceId[] = WORKSPACES.map((w) => w.id);

export function isWorkspaceId(value: string): value is WorkspaceId {
  return (WORKSPACE_IDS as readonly string[]).includes(value);
}
