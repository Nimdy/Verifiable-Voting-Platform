# Voting platform product qualification

Date: 2026-12-03. Baseline: `a441427433ef83c8bbff6c3adc6e8711fafe025c`. Product acceptance is `43e04120f946714a1e5eda0d5d9710163ab13a19`. The commit that records this hash is its child. This file cannot contain that child's hash.

The machine-readable inventory is `evidence/acceptance/matrix.json`.

## Counts

| Result | Count |
| --- | ---: |
| Inventoried capabilities | 45 |
| Tested | 38 |
| Passed | 33 |
| Passed with an explicit limitation | 5 |
| Failed | 0 |
| Untested | 0 |
| Obsolete | 1 |
| Intentionally deferred | 1 |
| Deferred | 4 |
| Externally blocked | 1 |

`apps/platform/src/workspaces/Elections.tsx` is obsolete. Nothing imports `ElectionsWorkspace`. The live Elections tab is the function in `App.tsx`. The file was not mounted and was not deleted. It is not a pass.

Playground instant-runoff is intentionally deferred. `packages/host/src` has no IRV method. The Elections form says this host does not offer it because the path publishes anonymized rankings. It is not a pass.

Deferred, and not complete: software independence, binding government elections, an ElectionGuard profile, and a separate-machine trust boundary. External cryptographic review is not done.

## Defects

Discovered and corrected in this acceptance:

- A whitespace contest name was accepted. The form and the manifest now reject it with `contest name cannot be blank`.
- A threshold above the trustee count was shown as a Zod issue dump. The browser alert and the HTTP error are now `threshold cannot exceed trustees`.
- A credential claimed in one election was reused in another, so Voting reported a phase error. Credentials are stored and reloaded only for the selected election. The retest from `20ad72c8a448333e` to `9f49c7019615ab3d` says to claim a credential in this browser first.
- Administration, Voting, Trustees, Verification, Bulletin, and Paper had no heading when no election was selected. Each now has an `h1`.
- `docs/OPERATOR.md` said the acceptance UI did not need the Rust module. Society, hierarchical, Borda, and polling-place ballots encrypt in the browser with `crates/vvp-crypto-wasm`. Both module URLs returned HTTP 200 during a society cast. A missing module fails closed. Governance is TypeScript-signed and sends the choice in the clear. The host tally remains the TypeScript reference. `docs/STATUS.md` still records the historical Benaloh scoreboard. That chronology was left as history.

The first `evidence/acceptance/browser-journey.json` still records the blank-contest failure and the cross-election credential failure. `evidence/acceptance/retest.json` is the retest. Those two are not open failures.

## Journeys

`apps/platform/qualify/browser-election.mjs` passed on the running UI:

- Desktop plurality `6a5a0c2885c9c27f`
- Desktop hierarchical `b723d4920aa80504`
- Desktop ranked Borda `aa36332ab7f8669d`
- Mobile plurality `efecc057f7db0a80`

The earlier acceptance journey on the same UI also passed society WASM cast `8c2d8c6be88db4a2` (acceptance `d2c0b06aed4a3ad9299bb2f0b6edc8b7dc40755f9344fcea6e487944048ed5c8`, choice not on the wire), duplicate rejection, cast-or-challenge, inclusion, threshold tally `1, 0` at 2 of 3, Python transcript verification, governance election `3a3e4a0cc113522e`, an unknown pickup token, the adversary suite, and the research samples. Polling-place election `2a1116e9be2d5552` encrypted in WASM. The Paper page states that the BRAVO comparison is illustrative and is not VotingWorks Arlo. A one-ballot sample did not confirm. That does not make the election software-independent.

## Visual evidence

Screenshots for all ten workspaces at 1920×1080, 1440×900, 1280×800, 768×1024, and 390×844 are in `evidence/acceptance/screenshots/`. Phone navigation scrolls. The research column stretches with the page. Words are not broken mid-glyph.

## Gates

- `packages/host` `npm test` passed, including the blank-contest and threshold sentences. It uses temporary directories and does not open `/tmp/vvp-demo`.
- `apps/platform` vitest passed 4 tests, and `npx tsc --noEmit` passed.

## Security and privacy

`GET /api/status` reports `softwareIndependent: false`, `governmentElections: not-supported`, `electionGuardProfile: not-implemented`, `externalReview: not-done`, and `trustBoundary: shared-host`. The public process does not hold the registrar token, the casting token, or the coordinator key. An administrator of this machine can still read the files. Society ballots are ciphertexts. Governance ballots publish the choice. Credential secrets stay in this browser's `sessionStorage`.

## Performance

No separate benchmark was added. The browser journeys completed inside the Playwright timeouts, including WASM load and a threshold tally.

## Research limitations

Miller–Bach, primality, the hybrid checkpoint, compression, and the Lean foundations check run and report that they do not refine the voting code. Invalid Lean fixtures are rejected. Zeta recomputation leaves `provesRh` false. The hybrid checkpoint does not make ballot encryption quantum-resistant.

## Launch

```bash
mkdir -p /tmp/vvp-demo
cd packages/host
VVP_DATA=/tmp/vvp-demo VVP_PORT=8787 npx tsx src/main.ts
```

In another shell:

```bash
cd apps/platform
npm run dev
```

Open `http://127.0.0.1:5174/`. The UI proxies reads to `127.0.0.1:8787`, the registrar to `8788`, casting to `8789`, and the coordinator to `8790`. Do not publish `/tmp/vvp-demo`. The existing SQLite board on this machine was kept, and the new elections in this acceptance were added to it.

## What remains outside this qualification

Software independence, binding government elections, ElectionGuard, external review, and a separate-machine trust boundary are not done. They are not marked passed.

## Final reconciliation

Product implementation remains `43e04120f946714a1e5eda0d5d9710163ab13a19`. `packages/` and `apps/` are unchanged from that commit, so the running host and the Vite UI correspond to it. This pass did not restart them. Both returned HTTP 200. `/api/status` still reports `softwareIndependent` false, `governmentElections` not-supported, and `trustBoundary` shared-host.

Screenshots at 1920×1080, 1440×900, 1280×800, 768×1024, and 390×844 were inspected. Elections, voting, and paper are readable. Phone navigation scrolls. No new material layout defect was found. The unused workspace and playground instant-runoff are classified above and are not passed.

Reconciliation classification commit: `0bd09837ed6616b577bd8d8a69244726ea632356`. The commit that records this line is its child. It does not change `packages/` or `apps/`. The running host remains product implementation `43e04120f946714a1e5eda0d5d9710163ab13a19`.
