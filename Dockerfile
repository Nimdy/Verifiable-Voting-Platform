# Election host image. Trustee processes are started from packages/roles.
# The browser bundle is not in this image: it imports the generated wasm package,
# which is not source. The board inside the container is the SQLite file at VVP_DATA.
FROM node:22-bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-venv libsodium23 \
  && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY reference/package.json reference/package-lock.json reference/
RUN npm --prefix reference ci
COPY reference reference
RUN npm --prefix reference run build

COPY packages/host/package.json packages/host/package-lock.json packages/host/
RUN npm --prefix packages/host ci
COPY packages/host packages/host

COPY packages/roles/package.json packages/roles/package-lock.json packages/roles/
RUN npm --prefix packages/roles ci
COPY packages/roles packages/roles

COPY verifier verifier
RUN python3 -m venv /opt/vvp-venv && /opt/vvp-venv/bin/pip install --no-cache-dir pysodium

ENV VVP_DATA=/var/lib/vvp
ENV VVP_PORT=8787
ENV VVP_BIND=0.0.0.0
EXPOSE 8787
VOLUME /var/lib/vvp
WORKDIR /app/packages/host
CMD ["npx", "tsx", "src/main.ts"]
