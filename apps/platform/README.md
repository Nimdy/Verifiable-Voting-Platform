# Operator / voter platform

Client UI for the Verifiable Voting Platform HTTP API.

```bash
npm install && npm run dev
```

The API server is `packages/host` on port 8787. This package does not build or start that server.

`vite.config.ts` proxies `/api` to `http://127.0.0.1:8787`.

```bash
npm test
```

Ballot preparation runs in the browser against the reference protocol. The credential secret stays in the browser; cast posts a signed ciphertext, and a challenge is recorded with the host so that same ballot cannot be cast.
