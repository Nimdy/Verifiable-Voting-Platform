import { describe, expect, it } from 'vitest';
import { authorityPath, paths } from './api';
import { PHASES, WORKSPACE_IDS } from './nav';

describe('nav exports', () => {
  it('exports the lifecycle phase list', () => {
    expect([...PHASES]).toEqual([
      'draft',
      'registration',
      'opening',
      'casting',
      'closed',
      'tallying',
      'published',
    ]);
  });

  it('exports workspace ids', () => {
    expect([...WORKSPACE_IDS]).toEqual([
      'elections',
      'administration',
      'trustees',
      'voting',
      'verification',
      'bulletin',
      'adversary',
      'research',
      'system',
    ]);
  });
});

describe('api paths', () => {
  const id = 'ab12';

  it('builds the platform routes', () => {
    expect(paths.elections()).toBe('/api/elections');
    expect(paths.election(id)).toBe('/api/elections/ab12');
    expect(paths.transition(id)).toBe('/api/elections/ab12/transition');
    expect(paths.roster(id)).toBe('/api/elections/ab12/roster');
    expect(paths.trustees(id)).toBe('/api/elections/ab12/trustees');
    expect(paths.tally(id)).toBe('/api/elections/ab12/tally');
    expect(paths.claim(id)).toBe('/api/elections/ab12/claim');
    expect(paths.cast(id)).toBe('/api/elections/ab12/cast');
    expect(paths.challenge(id)).toBe('/api/elections/ab12/challenge');
    expect(paths.transcript(id)).toBe('/api/elections/ab12/transcript');
    expect(paths.transcript(id, true)).toBe('/api/elections/ab12/transcript?download=1');
    expect(paths.verify(id)).toBe('/api/elections/ab12/verify');
    expect(paths.board(id)).toBe('/api/elections/ab12/board');
    expect(paths.inclusion(id, 'ab'.repeat(32))).toBe(`/api/elections/ab12/inclusion/${'ab'.repeat(32)}`);
    expect(paths.adversaryScenarios()).toBe('/api/adversary/scenarios');
    expect(paths.adversaryRun()).toBe('/api/adversary/run');
    expect(paths.researchAtlas()).toBe('/api/research/atlas');
    expect(paths.researchZeros()).toBe('/api/research/zeros');
    expect(paths.researchZeros(true)).toBe('/api/research/zeros?recompute=1');
    expect(paths.researchExperiments()).toBe('/api/research/experiments');
    expect(paths.health()).toBe('/api/health');
    expect(paths.status()).toBe('/api/status');
    expect(authorityPath('coordinator', '/api/elections')).toBe('/authority/coordinator/api/elections');
    expect(authorityPath('registrar', paths.roster('ab12'))).toBe('/authority/registrar/api/elections/ab12/roster');
    expect(authorityPath('cast', paths.cast('ab12'))).toBe('/authority/cast/api/elections/ab12/cast');
  });

  it('encodes election ids in paths', () => {
    expect(paths.election('a/b')).toBe('/api/elections/a%2Fb');
    expect(paths.cast('a b')).toBe('/api/elections/a%20b/cast');
  });
});
