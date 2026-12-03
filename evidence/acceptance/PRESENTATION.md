# Public presentation check

Date: 2026-12-03. No publication, no tag, no license change.

The demonstration opens with a guided synthetic election. The existing workspaces remain available, including research. Digital ballots are still not software-independent. The host is still not for binding government elections. The trust boundary is still shared-host.

## Checks

- `npx tsc --noEmit` in `apps/platform` passed.
- `npm test` in `apps/platform` passed 4 tests.
- Screenshots at 1920×1080, 1440×900, 1280×800, 768×1024, and 390×844 were inspected. The guide, the government-election banner, and the research-room limits were visible. Page width stayed inside the viewport. Navigation controls were at least 44 pixels tall.
- The full Chromium election journey passed on 2026-12-03 against the presentation UI at `http://127.0.0.1:5174`. Desktop plurality `74030c350edaf428`, hierarchical `f8fb54056637e8f3`, ranked `e93a31a6e83ad26f`, and mobile plurality `fe759fe55ffaf259`. The page showed the software-independence sentence, the Elections heading fit the phone width, and the Python verifier accepted both plurality transcripts. Hierarchical and ranked tallies were checked in the page. An earlier start of this same journey was stopped before it finished and was not a pass.

Instant-runoff stays out of the host. `apps/platform/src/workspaces/Elections.tsx` stays unmounted.
