# Build Open SIEM: bootstrap server image.
# Stage 1 builds the web console (Next.js, server rendered, Tailwind CSS, shadcn/ui) with the npm registry;
# the final image needs no internet access at run time.
# The container runs as an unprivileged user, keeps its state in /var/lib/siem-bootstrap (a volume),
# and starts locked: the vault passphrase is handed over with `siemctl unlock` and only lives in memory.
ARG NODE_IMAGE=node:22-bookworm-slim
ARG BASE_IMAGE=python:3.12-slim-bookworm

FROM ${NODE_IMAGE} AS ui
WORKDIR /src
ENV NEXT_TELEMETRY_DISABLED=1
COPY ui/package.json ui/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY ui/ ./
RUN npx next build \
 && mkdir -p /out && cp -a .next/standalone/. /out/ && cp -a .next/static /out/.next/static \
 && if [ -d public ]; then cp -a public /out/public; fi

FROM ${NODE_IMAGE} AS node

FROM ${BASE_IMAGE}
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    SIEM_NODE_DIR=/opt/build-open-siem/node SIEM_UI_DIR=/opt/build-open-siem/ui \
    SIEM_UNLOCK_FILE=/run/siem/vault.pass SIEM_IN_DOCKER=1

COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY server/requirements.txt /opt/build-open-siem/server/requirements.txt
RUN pip install --no-cache-dir -r /opt/build-open-siem/server/requirements.txt \
 && groupadd -r -g 10001 siem && useradd -r -u 10001 -g siem -d /var/lib/siem-bootstrap -s /usr/sbin/nologin siem \
 && install -d -o siem -g siem -m 0700 /var/lib/siem-bootstrap \
 && install -d -o siem -g siem -m 0700 /run/siem \
 && node --version

COPY server /opt/build-open-siem/server
COPY node /opt/build-open-siem/node
COPY --from=ui /out /opt/build-open-siem/ui
RUN find /opt/build-open-siem -name __pycache__ -prune -exec rm -rf {} + \
 && chmod -R a+rX,go-w /opt/build-open-siem \
 && printf '#!/bin/sh\nexec python /opt/build-open-siem/server/siemctl "$@"\n' > /usr/local/bin/siemctl \
 && chmod 755 /usr/local/bin/siemctl

USER siem
WORKDIR /var/lib/siem-bootstrap
VOLUME ["/var/lib/siem-bootstrap"]
EXPOSE 8443
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import ssl,urllib.request as u; c=ssl.create_default_context(); c.check_hostname=False; c.verify_mode=ssl.CERT_NONE; u.build_opener(u.ProxyHandler({}), u.HTTPSHandler(context=c)).open('https://127.0.0.1:8443/healthz', timeout=4)"
ENTRYPOINT ["/usr/local/bin/siemctl"]
CMD ["serve", "--port", "8443", "--wait-unlock", "/run/siem/vault.pass"]
