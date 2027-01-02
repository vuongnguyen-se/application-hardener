# syntax=docker/dockerfile:1
# Phase 3: zero-dependency Node API, non-root user, built-in healthcheck.
FROM node:22-alpine

ENV NODE_ENV=production
WORKDIR /app

COPY --chown=node:node package.json server.js ./

# Patch the base image packages (busybox, musl, ...) and drop the package
# managers: the app has no dependencies, so npm, yarn and corepack are never
# used at runtime and only add known-vulnerable code to the image.
RUN apk upgrade --no-cache \
    && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
              /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
              /opt/yarn-* /usr/local/bin/yarn /usr/local/bin/yarnpkg

USER node
EXPOSE 3080

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:3080/api/health').then((r) => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"]

CMD ["node", "server.js"]
