# Cordon (Next.js, standalone)
# Exact Node version instead of "22-alpine": a floating tag can lag behind security releases (22.24.0 = Node.js
# security release of 2026-12-07) and makes rebuilds/rollbacks non-reproducible. Keep in sync with monitor/control.
ARG NODE_IMAGE=node:22.24.0-alpine3.24
FROM ${NODE_IMAGE} AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

FROM ${NODE_IMAGE} AS build
WORKDIR /app
ENV NEXT_TELEMETRY_DISABLED=1
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN npx next build

FROM ${NODE_IMAGE}
ARG APP_VERSION=dev
# the Node image is not rebuilt for every fix of Alpine: bring its packages up to date with each version of Cordon
RUN apk upgrade --no-cache
WORKDIR /app
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    HOSTNAME=0.0.0.0 \
    APP_VERSION=${APP_VERSION} \
    NODE_OPTIONS=--disable-warning=ExperimentalWarning
LABEL cordon.version=${APP_VERSION}
COPY --from=build /app/.next/standalone ./
COPY --from=build /app/.next/static ./.next/static
COPY --from=build /app/launch.mjs /app/front-gate.mjs ./
# read by the vulnerability check: the build bundles packages whose versions nothing else in the image tells
COPY --from=build /app/package-lock.json ./package-lock.json
# 80 = HTTP (redirects to HTTPS once a certificate is set up), 443 = HTTPS
EXPOSE 80 443
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s CMD wget -qO- http://127.0.0.1/api/health >/dev/null 2>&1 || exit 1
CMD ["node", "launch.mjs"]
