# Local self-host image for the election host and the static platform UI.
# This Dockerfile is written to be built. It was not executed in the engineering
# environment that produced 0.1.0 because the docker CLI was not installed.
FROM node:22-bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends python3 libsodium23 \
  && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY reference/package.json reference/package-lock.json reference/
RUN npm --prefix reference ci
COPY reference reference
RUN npm --prefix reference run build

COPY packages/host/package.json packages/host/package-lock.json packages/host/
RUN npm --prefix packages/host ci
COPY packages/host packages/host

COPY apps/platform/package.json apps/platform/package-lock.json apps/platform/
RUN npm --prefix apps/platform ci
COPY apps/platform apps/platform
RUN npm --prefix apps/platform run build

COPY verifier verifier
RUN python3 -m venv /opt/vvp-venv && /opt/vvp-venv/bin/pip install --no-cache-dir pysodium

ENV VVP_DATA=/var/lib/vvp
ENV VVP_PORT=8787
EXPOSE 8787
VOLUME /var/lib/vvp
WORKDIR /app/packages/host
CMD ["npx", "tsx", "src/main.ts"]
