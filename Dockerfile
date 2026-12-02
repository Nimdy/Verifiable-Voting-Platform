# Election host image. Trustee processes are started from packages/roles.
# The browser bundle is not in this image: it imports the generated wasm package,
# which is not source. Compose sets VVP_DATABASE_URL and the entrypoint starts
# the Postgres board, then execs the supervisor without that URL. A run without
# the URL keeps the SQLite board at VVP_DATA.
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

COPY packages/research/package.json packages/research/package-lock.json packages/research/
RUN npm --prefix packages/research ci
COPY packages/research packages/research

COPY verifier verifier
RUN python3 -m venv /opt/vvp-venv && /opt/vvp-venv/bin/pip install --no-cache-dir pysodium

COPY packages/host/docker-entrypoint.sh /app/packages/host/docker-entrypoint.sh
RUN chmod 755 /app/packages/host/docker-entrypoint.sh \
 && groupadd --gid 2770 vvp \
 && useradd --uid 2001 --gid 2770 --no-create-home --shell /usr/sbin/nologin vvp-board \
 && useradd --uid 2002 --gid 2770 --no-create-home --shell /usr/sbin/nologin vvp-witness \
 && useradd --uid 2003 --gid 2770 --no-create-home --shell /usr/sbin/nologin vvp-registrar \
 && useradd --uid 2004 --gid 2770 --no-create-home --shell /usr/sbin/nologin vvp-cast \
 && useradd --uid 2005 --gid 2770 --no-create-home --shell /usr/sbin/nologin vvp-coordinator \
 && useradd --uid 2006 --gid 2770 --no-create-home --shell /usr/sbin/nologin vvp-signer \
 && useradd --uid 2007 --gid 2770 --no-create-home --shell /usr/sbin/nologin vvp-trustee \
 && useradd --uid 2008 --gid 2770 --no-create-home --shell /usr/sbin/nologin vvp-public

ENV VVP_DATA=/var/lib/vvp
ENV VVP_PORT=8787
ENV VVP_BIND=0.0.0.0
EXPOSE 8787
VOLUME /var/lib/vvp
WORKDIR /app/packages/host
ENTRYPOINT ["/app/packages/host/docker-entrypoint.sh"]
