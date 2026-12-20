# syntax=docker/dockerfile:1
# Phase 1 skeleton: zero-dependency Node API, non-root user.
FROM node:22-alpine

ENV NODE_ENV=production
WORKDIR /app

COPY --chown=node:node package.json server.js ./

USER node
EXPOSE 3080

CMD ["node", "server.js"]
