# cordon-control: control agent (Node, no npm packages)
# Exact Node version (security release 2026-12-07) – keep in sync with monitor/app/Dockerfile
ARG NODE_IMAGE=node:22.24.0-alpine3.24
FROM ${NODE_IMAGE}
ARG APP_VERSION=dev
# for the host scripts, not for the agent itself: ssh-keygen checks the signature of a new version (verify-release.sh),
# age encrypts the backup (backup.sh, restore.sh). openssl makes the device certificates (devices.mjs)
RUN apk upgrade --no-cache && apk add --no-cache openssh-keygen age openssl
WORKDIR /app
COPY server.mjs sites.mjs site-login.mjs site-dashboard.mjs devices.mjs updates.mjs restart.mjs renewals.mjs health.mjs read-capped.mjs ua-rules.mjs ban-paths.mjs detect.mjs bot-list.json protect.mjs front.mjs backup.mjs waf-auto.mjs update-check.mjs software.mjs lockfile.mjs package-rules.mjs os-packages.mjs routes.mjs local-nets.mjs dns-providers.mjs dns_netcup.sh login.mjs ./
ENV NODE_ENV=production APP_VERSION=${APP_VERSION}
LABEL cordon.version=${APP_VERSION}
# needs the Docker socket (root) – the network is internal, see docker-compose.yml
HEALTHCHECK --interval=30s --timeout=5s CMD wget -qO- http://127.0.0.1:7070/health >/dev/null || exit 1
CMD ["node", "server.mjs"]
