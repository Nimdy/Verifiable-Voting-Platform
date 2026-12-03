# Public presentation check

Date: 2026-12-03. No publication, no tag, no license change.

The demonstration opens with a guided synthetic election. The existing workspaces remain available, including research. Digital ballots are still not software-independent. The host is still not for binding government elections. The trust boundary is still shared-host.

## Checks

- `npx tsc --noEmit` in `apps/platform` passed.
- `npm test` in `apps/platform` passed 4 tests.
- Screenshots at 1920×1080, 1440×900, 1280×800, 768×1024, and 390×844 were inspected. The guide, the government-election banner, and the research-room limits were visible. Page width stayed inside the viewport. Navigation controls were at least 44 pixels tall.
- The full Chromium election journey was started and then stopped because the machine was already busy. It is not recorded as passed in this pass. The prior qualification journey remains the evidence for cast, tally, and inclusion.

Instant-runoff stays out of the host. `apps/platform/src/workspaces/Elections.tsx` stays unmounted.
