# cordon-control: control agent (Node only, no packages)
# Exact Node version (security release 2026-10-21) – keep in sync with monitor/app/Dockerfile
ARG NODE_IMAGE=node:22.23.4-alpine3.24
FROM ${NODE_IMAGE}
ARG APP_VERSION=dev
WORKDIR /app
COPY server.mjs sites.mjs updates.mjs restart.mjs renewals.mjs health.mjs read-capped.mjs ua-rules.mjs ban-paths.mjs ./
ENV NODE_ENV=production APP_VERSION=${APP_VERSION}
LABEL cordon.version=${APP_VERSION}
# needs the Docker socket (root) – the network is internal, see docker-compose.yml
HEALTHCHECK --interval=30s --timeout=5s CMD wget -qO- http://127.0.0.1:7070/health >/dev/null || exit 1
CMD ["node", "server.mjs"]
