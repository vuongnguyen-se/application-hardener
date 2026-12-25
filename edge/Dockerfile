# syntax=docker/dockerfile:1
# Hardened edge on the official Nginx image, run as the image's nginx user
# (UID 101) on unprivileged ports 8080/8443. The -slim variant leaves out the
# optional dynamic modules and their libraries (libxml2, libxslt, curl); this
# config loads none of them.
FROM nginx:1.30-alpine-slim

# Build steps run as root (the image default):
# - Upgrade the packages already in the base image: the published image can
#   trail Alpine security fixes.
# - Drop the stock default.conf: it listens on port 80 and would answer
#   requests outside our hardened server blocks.
# - Replace the stdout symlinks in /var/log/nginx with a real directory owned
#   by nginx, so the edge-logs volume receives an actual access.log file.
# nginx.conf keeps the pid file and temp paths in /tmp (a tmpfs in compose),
# so nothing else needs to be writable.
RUN apk upgrade --no-cache \
    && rm -f /etc/nginx/conf.d/default.conf \
    && rm -f /var/log/nginx/access.log /var/log/nginx/error.log \
    && chown 101:101 /var/log/nginx
USER 101

COPY nginx.conf /etc/nginx/nginx.conf
COPY conf.d/ /etc/nginx/conf.d/
COPY snippets/ /etc/nginx/snippets/

EXPOSE 8080 8443
