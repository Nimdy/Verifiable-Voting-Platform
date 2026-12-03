# Getting started

Node.js 22 is the version used for qualification.

```bash
cd packages/host && npm install
cd ../../apps/platform && npm install
cd ../../reference && npm install && npm test
```

The platform UI:

```bash
cd apps/platform
npm test
npm run dev
```

The host, with a fresh directory so you do not mix in someone else's demonstration:

```bash
cd packages/host
mkdir -p data/public-demo
VVP_DATA="$PWD/data/public-demo" VVP_PORT=8787 npx tsx src/main.ts
```

`GET /api/status` reports `softwareIndependent: false`, `governmentElections: not-supported`, and `trustBoundary: shared-host`.

The browser playground is separate:

```bash
cd playground && npm install && npm run dev
```

Instant-runoff in the playground publishes anonymized rankings. The host does not offer that method.
