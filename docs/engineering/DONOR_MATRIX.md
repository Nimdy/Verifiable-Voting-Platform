# Donor capability matrix

Facts below were read from the ZeroBandwidth Studio Riemann notes (2026-12-01 closure). Nothing in this table was re-run from that tree. No Studio source is vendored here. Dispositions describe this research package only.

| Donor component | Disposition | Reason |
| --- | --- | --- |
| zeta zeros | reimplemented-locally | The first ten published imaginary parts are cited constants. `|zeta(1/2+it)|` is recomputed here with a truncated Dirichlet eta series (800 terms). The donor's larger zero computation was not re-run, and a small magnitude is not a proof of RH. |
| primality | reimplemented-locally | Unconditional deterministic Miller–Rabin for odd `n < 2^64` (Sinclair's seven bases), cross-checked here by trial division only below `10^6`. Miller–Bach is GRH-conditional, was measured slower than unconditional tests, and is not implemented or described as a speedup. |
| Lean proof exports | externally-blocked | Donor P00 checks (2026-12-01) ran on a private DGX Spark against pinned export files. Lean may be absent here. Those checks were not repeated, and this package does not claim the proofs were rechecked. |
| age encryption | excluded | The donor keeps confidentiality on the pinned official age v1.3.2 envelope and says not to port that cipher. This package does not implement age, X25519, or ChaCha20-Poly1305. |
| adaptive-pcm | excluded | `adaptive-pcm/v1` is an audio codec for PCM WAV. It must not be applied to election transcripts. No codec code is ported. |
| experiment harness concept | reimplemented-locally | A small lab harness: canonical spec hash, immutable pass/fail records, refusal of live-election access and of seeds used as secrets, and a held-out numeric comparison that requires a hypothesis. Not the donor's worker, resource profiles, or DGX runner. |
| no-novel-cipher finding | excluded | P10 on 2026-12-01 closed with no construction. Public zeta zeros and prime distributions are not secret entropy. A future cipher needs a new hypothesis with a security definition. That finding is cited in the atlas; no cipher is specified or prototyped, so the cipher work stays out. |
| GPU/DGX deploy | externally-blocked | Donor Riemann runs (Lean export checks, Schoenfeld blocks, model-cache measurements) were on a private DGX Spark. This package does not deploy there and does not claim those runs were repeated. |
| hosted AI | excluded | Tests and checks are local and make no network or model call. Donor offline verification is specified to run without an LLM, and an LLM explanation is not treated as a proof. No hosted-AI client is included. |
