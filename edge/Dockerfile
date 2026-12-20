# syntax=docker/dockerfile:1
# Phase 1 skeleton: plain HTTP reverse proxy on an unprivileged Nginx image.
# Phase 2 adds TLS, security headers, limits and read-only container hardening.
FROM nginxinc/nginx-unprivileged:1.27-alpine

COPY nginx.conf /etc/nginx/nginx.conf

EXPOSE 8080
