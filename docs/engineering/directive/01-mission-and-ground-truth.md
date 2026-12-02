# Directive, part 1 — mission and ground truth

Saved 2026-12-01 from the engineering assignment. This is the assignment text, not a claim that every item is done. Evidence is in `../LEDGER.md`.

## Mission

Build a self-hostable, independently verifiable voting platform. Verify everything that can be verified. Reveal nothing that must remain private.

Suitable for researchers, developers, organizations, associations, HOAs, and other low-stakes voting. Also an advanced research environment for protocols, proofs, ledgers, and adversarial scenarios.

Stay honest about legally binding government elections, coercion, compromised endpoints, and software independence.

Primary repo: https://github.com/Nimdy/Verifiable-Voting-Platform (local clone).
Donor: https://github.com/Nimdy/zerobandwidth-studio. Reimplement public math. Do not commit private Studio source, data, credentials, media, or proprietary details.

Authorized: local implementation, tests, architecture, docs, research. Not authorized: push, merge, publish releases, close remote issues, change external repos, or change licensing.

## Ground truth

Before implementing, inspect branch, tree, history, dependencies, security policy, tests, CI, and docs (`README.md`, `SECURITY.md`, `docs/STATUS.md`, `ROADMAP.md`, `PROJECT_PLAN.md`, `BACKLOG.md`, `THREAT_MODEL.md`, `SCOPE.md`, `CRYPTO_SPEC.md`, `CRYPTO_REVIEW.md`, ADRs). Retrieve GitHub issues, milestones, and pull requests. Audit code against documented capabilities. Run the TypeScript engine, Python verifier, playground, and tests. Preserve passing behavior.

Do not assume documentation matches the code.

Completion matrix statuses: implemented, verified, research-only, externally-blocked, failed, untested. Reference completeness is not production completeness.

The frozen baseline is `completion-matrix.json` at `783bf078`. The working tree is scored separately.
