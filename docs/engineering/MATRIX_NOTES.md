# Completion matrix notes

This file defines the vocabulary in `completion-matrix.json`. The matrix is the **pre-implementation baseline at commit `783bf078`** (`783bf0782ec4b4964018d9cd16ef0382800fc066`, `origin/main`). It was built from a read-only `gh issue list` of Nimdy/Verifiable-Voting-Platform and from `docs/STATUS.md` and `docs/ROADMAP.md`. It does not close, comment on, or relabel GitHub issues.

Score only what `git ls-tree` shows in that commit. Untracked files on a working tree, including any `crates/` directory that is not in `783bf078`, are out of scope. Rust, WASM, kernel packages, apps, Docker, Postgres, ElectionGuard interop, external audit, a pilot, and release tags are **not** in this commit. Do not treat a later working tree as if this baseline had already credited it.

Issues **60–64 do not exist**. They are omitted. The array has the 67 issues that do exist (1–59 and 65–72).

## Fields

- `githubState` is the GitHub issue state (`open` or `closed`).
- `milestone` is the GitHub milestone title (`M0`–`M7`), or `null` when the issue has none (#65).
- `statusDoc` is the label in the `docs/STATUS.md` scoreboard, not the GitHub label. GitHub still has a stale `status:partial` label on **#11**; the status doc classifies #11 as `done`.
- `implementationStatus` is what of that issue is actually in commit `783bf078`, and how it is checked. It is not a second copy of `statusDoc`.
- `location` is the primary path in that commit, or empty when the named deliverable is absent.
- `dependencies` are upstream **issue numbers** taken from the issue body. "Depends on" is included. "Informs", "related", and "easier after" are not, except where the body cites explicit `#N` links that the work builds on (#58, #66, #69, #71, #72). A phrase like "M1 crypto core" is mapped to the concrete crypto issues named in the notes. "M1–M3 feature-complete" on #54 is compressed to the milestone definition-of-done issues #24, #33, and #38. ADR-0009 is a file with no issue number, so it is not a dependency of #11.
- `testEvidence` names checks that exist in `783bf078` before any new engineering. The TypeScript reference, the Python verifier, and `.github/workflows/ci.yml` are real. Absence of a harness is stated, not implied.
- `securityAssumptions` is one sentence: what this commit is allowed to assume, and what it must not.

`statusDoc` counts match the status scoreboard: **12 done, 19 reference-done, 9 partial, 27 not-started**.

## `statusDoc`

| Value | Meaning in `docs/STATUS.md` |
| --- | --- |
| `done` | The named deliverable exists and the scoreboard treats its acceptance criteria as met. |
| `reference-done` | The capability exists in the TypeScript reference (and often in CI), but the issue's production artifact does not. The GitHub issue stays open. |
| `partial` | Meaningful work exists and the acceptance criteria are not fully met. |
| `not-started` | Nothing meaningful toward that deliverable is in the commit. |
| `null` | Not used. Every existing issue is classified in the status doc. |

## `implementationStatus`

| Value | When it is used |
| --- | --- |
| `verified` | The artifact is in `783bf078` and CI or `reference/src/selftest.ts` actually exercises it. Also used for #11 (`docs/CRYPTO_SPEC.md`) and #65 (the renamed Pages link plus `.github/workflows/pages.yml`), which this baseline records as verified. |
| `implemented` | A doc, reference module, or playground stand-in exists, but the issue is not fully covered by CI or the self-test, or the acceptance criteria are still open. This does **not** mean a production Rust, WASM, kernel, or app target is implemented. |
| `not-started` | The named deliverable is not in the commit. A nearby reference file is mentioned in `notes` or `testEvidence` when one exists and must not be counted (everlasting trail vs #69, in-memory anchor log vs #51). |
| `research-only` | Reserved for a spike whose only checked-in artifact is research prose and no protocol code. **Unused in this baseline.** #14, #70, and #71 are research tickets with no write-up, so they are `not-started`. |
| `externally-blocked` | The deliverable needs an outside party or a release/pilot process this repo cannot satisfy by itself. Used only for **#54** (external review), **#55** (signed releases), and **#56** (a real pilot). |
| `failed` | A checked-in attempt that is known broken. **Unused.** Nothing in this commit is scored as a failed implementation. |
| `untested` | Code for the deliverable exists and nothing in CI or the self-test exercises it. **Unused.** Where code exists but coverage is incomplete, the row is `implemented` and `testEvidence` names the gap. |

`reference-done` rows whose code lives in `reference/src` are `verified` only when the self-test or the CI cross-verify job covers that code. Otherwise they are `implemented`. They are never scored as the Rust, WASM, kernel, or app deliverable in the issue title.

## What "verified" is not

- The ristretto255 reference is **not** ElectionGuard-compatible. #25 is `not-started`. #24 is only the TypeScript-to-Python CI cross-check (`implemented`); the Rust verifier and the ElectionGuard verifier are absent.
- Terelius–Wikström (`reference/src/mixnet-tw.ts`, #49) is experimental and opt-in. Sako–Kilian in `reference/src/mixnet.ts` is the default shuffle. Neither is an audited production mixnet.
- The Python verifier (#23) is `verified` for the seven positive transcript kinds CI rechecks. `statusDoc` stays `partial` because the four named negative fixtures are not in the tree.
- #19 and #37 verify a **simulated**, single-process k-of-n tally. That is not a distributed DKG.
- Selene (#50) is coercion **mitigation**. Tracker assignment is still centralized (#72 is `not-started`). MACI, Semaphore, and JCJ are absent.
- Playground files (#36, #58) are `implemented` only as a Vite stand-in. CI builds them. They are not the Next.js voter app or a role-lane dashboard.

## CI evidence this baseline relies on

`.github/workflows/ci.yml` in `783bf078`:

1. `reference` job: `npm run typecheck` and `npm run selftest` (`reference/src/selftest.ts`).
2. `playground` job: typecheck and production build of `playground/`.
3. `cross-verify` job: `reference/src/demo.ts` writes seven transcripts, `reference/src/verify-cli.ts` rechecks them, and `verifier/vvp-verify-py/vvp_verify.py` (libsodium) rechecks the same seven: plurality, ranked, mixnet-irv, rla-export, everlasting-trail, selene, tw-shuffle.

No job runs Rust, WASM, Postgres, Docker, ElectionGuard, Arlo, SHANGRLA, fuzzing, or a negative-fixture suite for the Python verifier.
