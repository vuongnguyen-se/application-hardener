# Aegis - Linux/WSL mirror of aegis.ps1 (Windows primary entrypoint is aegis.ps1).
SHELL := /bin/sh
COMPOSE_FILE ?= compose.yaml
DC := docker compose -f $(COMPOSE_FILE)
# $(call gen_certs,<flags>): run pki/gen-certs.sh in alpine (host needs no openssl).
gen_certs = docker run --rm -v "$(CURDIR)/pki:/pki" alpine:3.20 sh -c "apk add --no-cache openssl >/dev/null && sh /pki/gen-certs.sh $(1)"

ENV_FILE := .env

.PHONY: help certs check-https-port pki-ready up down ps logs restart status config reset keys

## help: list targets
help:
	@sed -n 's/^## //p' $(MAKEFILE_LIST)

## certs: generate lab CA + edge TLS certificate in pki/out (FORCE=1 rotates the leaf)
certs:
	$(call gen_certs,$(if $(FORCE),--force,))

# HTTPS is fixed at 8443: the HTTP redirect points there (mirrors aegis.ps1).
check-https-port:
	@p=$$(sed -n 's/^[[:space:]]*EDGE_HTTPS_PORT[[:space:]]*=[[:space:]]*//p' $(ENV_FILE) 2>/dev/null | tr -d '\r ' | tail -n 1); \
	if [ -n "$$p" ] && [ "$$p" != "8443" ]; then \
		echo "ERROR: EDGE_HTTPS_PORT=$$p is not supported. HTTPS is fixed at 8443 because the HTTP redirect points there. Remove it from $(ENV_FILE)." >&2; exit 1; \
	fi

# Reissue the leaf when ca.crt, edge.crt or edge.key is missing; gen-certs.sh
# stops with recovery steps instead of replacing an incomplete CA.
pki-ready:
	@[ -f pki/out/ca.crt ] && [ -f pki/out/edge.crt ] && [ -f pki/out/edge.key ] || $(call gen_certs,)

## up: build and start the stack (checks the HTTPS port, prepares PKI and SSH key files first)
up: check-https-port pki-ready keys
	$(DC) up -d --build
	$(DC) ps

## down: stop and remove containers and networks (volumes kept)
down:
	$(DC) down

## ps: show container status
ps:
	$(DC) ps

## logs: follow logs (use SVC=edge to filter)
logs:
	$(DC) logs -f --tail=100 $(SVC)

## restart: start/recreate containers without rebuilding images
restart:
	$(DC) up -d
	$(DC) ps

## status: docker status for aegis containers
status:
	docker ps -a --filter 'name=aegis-' --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'

## config: print resolved compose configuration
config:
	$(DC) config

## keys: generate or validate the lab SSH keypair + authorized_keys in pki/out (kept if valid)
keys:
	@sh pki/ensure-keys.sh

## reset: also remove named volumes (destructive)
reset:
	$(DC) down -v --remove-orphans
