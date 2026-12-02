# Directive, part 4 — product, qualification, handoff

## Adversary lab

Extend #53. Synthetic elections only. Cover ballot mutation, invalid credentials, duplicate voting, incorrect tallies, insufficient trustees, malformed proofs, conflicting histories, replay, lifecycle violations, and privacy failures.

For each experiment show the property, the components, expected behavior, observed behavior, which verifier fired, the evidence, the remaining assumptions, and whether the result is demonstrated, formally proved, or unresolved.

## UI

Keep the existing visual system. Workspaces: elections, administration, trustees, voting, public verification, bulletin and ledger, mathematics lab, adversary lab, evidence, system administration.

Every control performs a real function. No placeholder dashboards, fake progress, or manufactured verification results. Test routes in a real browser, including responsive layout, keyboard access, empty states, validation, loading, and recovery.

## Qualification

Unit and integration tests, independent verifier conformance, cryptographic negatives, property tests and fuzzing, database consistency, concurrency and recovery, API authorization, browser journeys, fresh install and upgrade, synthetic rehearsals, research reproducibility, formal checks where implemented, and performance notes.

Run one election from a clean install through registration, casting, threshold tally, publication, and independent offline verification.

A feature is not verified because it compiles.

## Execution rules

Small slices, but do not stop after each slice to ask permission. Keep this ledger. When a task is blocked, record it and continue. Do not weaken checks, rewrite acceptance criteria, or hide negative results. Preserve unrelated owner changes. Work locally.

## Engineering completion is not certification

Locally achievable roadmap items are implemented and demonstrated. User workflows run end to end. The research workspace is executable. A real browser was used. Independent verification passes on the supported implementations that were actually run. Boundaries and assumptions are written down. Install and recovery are reproducible. Every GitHub issue has a disposition. External dependencies and owner decisions are named.

## Handoff contents

1. What was implemented.
2. What was reused from the Riemann lab.
3. What new mathematical capabilities were found.
4. What was demonstrated or formally verified.
5. What hypotheses failed.
6. Test evidence and locations.
7. Blockers and external review.
8. Git history and working-tree status.
9. Install and launch instructions.
10. Release readiness grounded in evidence.
