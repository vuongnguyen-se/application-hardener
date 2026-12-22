# syntax=docker/dockerfile:1
# Hardened edge on the unprivileged Nginx image (runs as UID 101, ports 8080/8443).
FROM nginxinc/nginx-unprivileged:1.27-alpine

USER root
# - Drop the stock default.conf: it also listens on 8080 and would answer
#   requests outside our hardened server blocks.
# - Replace the stdout symlinks in /var/log/nginx with a real directory owned
#   by nginx, so the edge-logs volume receives an actual access.log file.
RUN rm -f /etc/nginx/conf.d/default.conf \
    && rm -f /var/log/nginx/access.log /var/log/nginx/error.log \
    && chown 101:101 /var/log/nginx
USER 101

COPY nginx.conf /etc/nginx/nginx.conf
COPY conf.d/ /etc/nginx/conf.d/
COPY snippets/ /etc/nginx/snippets/

EXPOSE 8080 8443
