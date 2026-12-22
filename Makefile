# Aegis - Linux/WSL mirror of aegis.ps1 (Windows primary entrypoint is aegis.ps1).
SHELL := /bin/sh
COMPOSE_FILE ?= compose.yaml
DC := docker compose -f $(COMPOSE_FILE)

.PHONY: help up down ps logs restart status config reset keys

## help: list targets
help:
	@sed -n 's/^## //p' $(MAKEFILE_LIST)

## up: build and start the stack
up:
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

## keys: generate lab SSH keypair + authorized_keys in pki/out (kept if present)
keys:
	@mkdir -p pki/out
	@[ -f pki/out/id_ed25519 ] || ssh-keygen -q -t ed25519 -N "" -C aegis-lab -f pki/out/id_ed25519
	@printf '%s\n' "$$(cat pki/out/id_ed25519.pub)" > pki/out/authorized_keys
	@echo "private key     : pki/out/id_ed25519"
	@echo "authorized_keys : pki/out/authorized_keys"

## reset: also remove named volumes (destructive)
reset:
	$(DC) down -v --remove-orphans
