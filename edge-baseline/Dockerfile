# syntax=docker/dockerfile:1
# P6-01.3: Deliberately insecure baseline edge (lab-only, loopback-only).
# Runs as root on stock nginx:1.27-alpine to contrast with the hardened
# unprivileged image in edge/Dockerfile. Never deploy outside a local lab.
FROM nginx:1.27-alpine

# - Drop stock default.conf so only our baseline server blocks answer.
# - Replace stdout/stderr symlinks with regular files so reading
#   /var/log/nginx/access.log during audit (LOG-01/LOG-02) never blocks.
RUN rm -f /etc/nginx/conf.d/default.conf \
    && rm -f /var/log/nginx/access.log /var/log/nginx/error.log \
    && touch /var/log/nginx/access.log /var/log/nginx/error.log

COPY nginx.conf /etc/nginx/nginx.conf
COPY site/index.html /srv/index.html
# Tracked synthetic fixture copied to /srv/.env at build time (HTTP-02).
COPY site/env.fixture /srv/.env

EXPOSE 8080 8443
