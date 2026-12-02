export const PHASES = ['draft', 'registration', 'opening', 'casting', 'closed', 'tallying', 'published'] as const;
export type Phase = (typeof PHASES)[number];

const NEXT: Record<Phase, Phase | null> = {
  draft: 'registration',
  registration: 'opening',
  opening: 'casting',
  casting: 'closed',
  closed: 'tallying',
  tallying: 'published',
  published: null,
};

export function nextPhase(phase: Phase): Phase | null {
  return NEXT[phase];
}

export function assertTransition(from: Phase, to: Phase): void {
  const legal = NEXT[from];
  if (legal !== to) {
    throw new Error(`illegal transition ${from} -> ${to}; the only legal next phase is ${legal ?? 'none'}`);
  }
}
