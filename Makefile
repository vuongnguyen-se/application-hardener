# Aegis - Linux/WSL mirror of aegis.ps1 (Windows primary entrypoint is aegis.ps1).
SHELL := /bin/sh
COMPOSE_FILE ?= compose.yaml
DC := docker compose -f $(COMPOSE_FILE)
# $(call gen_certs,<flags>): run pki/gen-certs.sh in alpine (host needs no openssl).
gen_certs = docker run --rm -v "$(CURDIR)/pki:/pki" alpine:3.20 sh -c "apk add --no-cache openssl >/dev/null && sh /pki/gen-certs.sh $(1)"

.PHONY: help certs up down ps logs restart status config reset

## help: list targets
help:
	@sed -n 's/^## //p' $(MAKEFILE_LIST)

## certs: generate lab CA + edge TLS certificate in pki/out (FORCE=1 rotates the leaf)
certs:
	$(call gen_certs,$(if $(FORCE),--force,))

# `up` generates certificates first if they are missing.
pki/out/edge.crt:
	$(call gen_certs,)

## up: build and start the stack
up: pki/out/edge.crt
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

## reset: also remove named volumes (destructive)
reset:
	$(DC) down -v --remove-orphans
