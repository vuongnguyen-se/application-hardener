# Aegis - Linux/WSL mirror of aegis.ps1 (Windows primary entrypoint is aegis.ps1).
SHELL := /bin/sh
COMPOSE_FILE ?= compose.yaml
DC := docker compose -f $(COMPOSE_FILE)

PYTHON ?= python3

.PHONY: help up down ps logs restart status config reset audit audit\:baseline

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

## audit: run compliance audit against the hardened stack
audit:
	@set -a; [ ! -f .env ] || . ./.env; set +a; $(PYTHON) audit/aegis_audit.py $(AUDIT_ARGS)

## audit\:baseline: placeholder for Phase 6 baseline audit orchestration
audit\:baseline:
	@printf '%s\n' "ERROR: audit:baseline stack orchestration is implemented in Phase 6 (compose.baseline.yaml)." >&2
	@exit 2

## reset: also remove named volumes (destructive)
reset:
	$(DC) down -v --remove-orphans
