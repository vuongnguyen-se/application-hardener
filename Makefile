# Aegis - Linux/WSL mirror of aegis.ps1 (Windows primary entrypoint is aegis.ps1).
SHELL := /bin/sh
COMPOSE_FILE ?= compose.yaml
DC := docker compose -f $(COMPOSE_FILE)

.PHONY: help up down ps logs restart status config reset keys

## help: list targets
help:
	@sed -n 's/^## //p' $(MAKEFILE_LIST)

## up: build and start the stack (prepares the SSH key files first)
up: keys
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
