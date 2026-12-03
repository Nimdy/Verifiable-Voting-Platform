# Apply Apache-2.0 only after an explicit approval

These files are prepared. They are not in force. The copyright holder has not confirmed the `Copyright 2026 ZeroBandwidth` line in `NOTICE`. Do not apply this license until that holder is confirmed and the owner explicitly authorizes it. npm packages stay private and the Rust crates stay `UNLICENSED` until then.

The `LICENSE` file in this directory is the Apache License, Version 2.0, copied from https://www.apache.org/licenses/LICENSE-2.0.txt without edits. Do not modify that text.

```bash
cp release/pending-apache-2.0/LICENSE LICENSE
cp release/pending-apache-2.0/NOTICE NOTICE
```

Then:

- Add `"license": "Apache-2.0"` to the root if a root `package.json` is introduced. The workspace packages `@vvp/platform` and `@vvp/host` stay `"private": true` unless they are published to a registry.
- In `crates/vvp-crypto/Cargo.toml` and `crates/vvp-crypto-wasm/Cargo.toml`, change `license = "UNLICENSED"` to `license = "Apache-2.0"`. Leave `publish = false`.

Commit that change on its own after approval. Do not rewrite earlier history to insert the license.
