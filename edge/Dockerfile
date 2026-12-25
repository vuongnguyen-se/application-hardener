# syntax=docker/dockerfile:1
# Hardened edge on the unprivileged Nginx image (runs as UID 101, ports 8080/8443).
# The -slim variant leaves out the optional dynamic modules and their libraries
# (libxml2, libxslt, curl); this config loads none of them.
FROM nginxinc/nginx-unprivileged:1.30-alpine-slim

USER root
# - Upgrade the packages already in the base image: the published image can trail
#   Alpine security fixes by weeks.
# - Drop the stock default.conf: it also listens on 8080 and would answer
#   requests outside our hardened server blocks.
# - Replace the stdout symlinks in /var/log/nginx with a real directory owned
#   by nginx, so the edge-logs volume receives an actual access.log file.
RUN apk upgrade --no-cache \
    && rm -f /etc/nginx/conf.d/default.conf \
    && rm -f /var/log/nginx/access.log /var/log/nginx/error.log \
    && chown 101:101 /var/log/nginx
USER 101

COPY nginx.conf /etc/nginx/nginx.conf
COPY conf.d/ /etc/nginx/conf.d/
COPY snippets/ /etc/nginx/snippets/

EXPOSE 8080 8443
