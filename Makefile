# Aegis - Linux/WSL mirror of aegis.ps1 (Windows primary entrypoint is aegis.ps1).
SHELL := /bin/sh
COMPOSE_FILE ?= compose.yaml
DC := docker compose -f $(COMPOSE_FILE)
# Log viewer: its own Compose project (aegis-obs).
DC_OBS := docker compose -f compose.observability.yaml
# Optional Cloudflare Tunnel: layered on compose.yaml, same project (aegis).
DC_TUNNEL := $(DC) -f compose.tunnel.yaml --profile tunnel --profile tunnel-quick
# Published images from ghcr.io (compose.release.yaml): same project (aegis), no build.
DC_RELEASE := $(DC) -f compose.release.yaml
# $(call gen_certs,<flags>): run pki/gen-certs.sh in alpine (host needs no openssl).
gen_certs = docker run --rm -v "$(CURDIR)/pki:/pki" alpine:3.24 sh -c "apk add --no-cache openssl >/dev/null && sh /pki/gen-certs.sh $(1)"

ENV_FILE := .env
PYTHON ?= python3

.PHONY: help certs check-https-port pki-dir pki-ready prepare up up-release down ps logs restart status config reset keys audit baseline audit\:baseline evidence traffic obs-up obs-down obs-status tunnel-quick tunnel-up tunnel-down tunnel-status

## help: list targets
help:
	@sed -n 's/^## //p' $(MAKEFILE_LIST)

## certs: generate lab CA + edge TLS certificate in pki/out (FORCE=1 rotates the leaf)
certs: pki-dir
	$(call gen_certs,$(if $(FORCE),--force,))

# HTTPS is fixed at 8443: the HTTP redirect points there (mirrors aegis.ps1).
check-https-port:
	@p=$$(sed -n 's/^[[:space:]]*EDGE_HTTPS_PORT[[:space:]]*=[[:space:]]*//p' $(ENV_FILE) 2>/dev/null | tr -d '\r ' | tail -n 1); \
	if [ -n "$$p" ] && [ "$$p" != "8443" ]; then \
		echo "ERROR: EDGE_HTTPS_PORT=$$p is not supported. HTTPS is fixed at 8443 because the HTTP redirect points there. Remove it from $(ENV_FILE)." >&2; exit 1; \
	fi

# pki/out must belong to the invoking user before any container writes into it:
# a directory created by the (root) certificate container stops the host SSH
# key step with "Permission denied". Only the directory is checked; the CA and
# edge keys inside keep their owners and modes.
pki-dir:
	@mkdir -p pki/out
	@[ -w pki/out ] || { echo "ERROR: pki/out is not writable by $$(id -un) (owner: $$(stat -c %U pki/out)). An older certificate run created it as root. Fix the directory only, then rerun: sudo chown $$(id -u):$$(id -g) pki/out" >&2; exit 1; }

# Reissue the leaf when ca.crt, edge/edge.crt or edge/edge.key is missing; gen-certs.sh
# stops with recovery steps instead of replacing an incomplete CA.
pki-ready: pki-dir
	@[ -f pki/out/ca.crt ] && [ -f pki/out/edge/edge.crt ] && [ -f pki/out/edge/edge.key ] || $(call gen_certs,)

# Shared by up and restart: HTTPS port contract, then PKI, then SSH key files.
prepare: check-https-port pki-ready keys

## up: build and start the stack (checks the HTTPS port, prepares PKI and SSH key files first)
up: prepare
	$(DC) up -d --build
	$(DC) ps

## up-release: start the stack from the published, signed images (AEGIS_VERSION=v0.1.1; default latest)
up-release: prepare
	$(DC_RELEASE) pull edge app bastion
	$(DC_RELEASE) up -d --no-build
	$(DC_RELEASE) ps

## down: stop and remove containers and networks (volumes kept)
down:
	$(DC) down --remove-orphans

## ps: show container status
ps:
	$(DC) ps

## logs: follow logs (use SVC=edge to filter)
logs:
	$(DC) logs -f --tail=100 $(SVC)

## restart: start/recreate containers without rebuilding images (same checks as up)
restart: prepare
	$(DC) up -d
	$(DC) ps

## status: container health, certificate days left, fail2ban and the last audit verdict
status:
	@echo '==> Aegis containers'
	@docker ps -a --filter 'name=aegis-' --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'
	@echo '==> Edge and audit'
	@$(PYTHON) audit/status_info.py || echo 'Python 3 not found: certificate and audit lines skipped.'
	@if [ "$$(docker inspect -f '{{.State.Running}}' aegis-bastion 2>/dev/null)" = "true" ]; then \
		echo '==> Bastion'; \
		echo "fail2ban banaction : $$(docker exec aegis-bastion cat /var/lib/fail2ban/banaction 2>/dev/null)"; \
		echo "currently banned   : $$(docker exec aegis-bastion fail2ban-client status sshd 2>/dev/null | sed -n 's/.*Currently banned:[[:space:]]*//p')"; \
	fi

## traffic: summarize the edge access log into reports/traffic.md (TRAFFIC_ARGS='--since 2h')
traffic:
	@$(PYTHON) audit/logwatch.py $(TRAFFIC_ARGS)

## config: print resolved compose configuration
config:
	$(DC) config

## keys: generate or validate the lab SSH keypair + authorized_keys in pki/out (kept if valid)
keys: pki-dir
	@sh pki/ensure-keys.sh

## audit: run compliance audit against the hardened stack
audit:
	@set -a; [ ! -f .env ] || . ./.env; set +a; $(PYTHON) audit/aegis_audit.py $(AUDIT_ARGS)

## baseline: run isolated insecure baseline lab and capture reports/before.{json,md}
baseline:
	@$(PYTHON) audit/evidence_runner.py baseline $(EVIDENCE_ARGS)

## audit\:baseline: alias for baseline
audit\:baseline: baseline

## evidence: run baseline, clean teardown, hardened audit, and generate reports/score.md
evidence:
	@$(PYTHON) audit/evidence_runner.py evidence $(EVIDENCE_ARGS)

## obs-up: start the opt-in log viewer (Loki, Alloy, Grafana on 127.0.0.1:3002; needs GRAFANA_ADMIN_PASSWORD)
obs-up:
	$(DC_OBS) up -d
	$(DC_OBS) ps
	@p=$$(sed -n 's/^[[:space:]]*GRAFANA_PORT[[:space:]]*=[[:space:]]*//p' $(ENV_FILE) 2>/dev/null | tr -d '\r ' | tail -n 1); \
	echo "Grafana: http://127.0.0.1:$${p:-3002}  (dashboard: Aegis > Aegis edge)"

## obs-down: stop and remove the log viewer containers (log data kept)
obs-down:
	$(DC_OBS) down

## tunnel-quick: public *.trycloudflare.com address through a quick tunnel (testing only; changes on every start)
tunnel-quick:
	@docker inspect -f '{{.State.Health.Status}}' aegis-edge 2>/dev/null | grep -qx healthy || { echo "The stack is not running: make up first"; exit 1; }
	-@$(DC_TUNNEL) rm -sf tunnel >/dev/null 2>&1
	$(DC_TUNNEL) up -d --no-deps tunnel-quick
	@echo "Waiting for the tunnel address..."; \
	for i in $$(seq 30); do \
	  url=$$(docker logs aegis-tunnel-quick 2>&1 | grep -o 'https://[a-z0-9-]*\.trycloudflare\.com' | tail -n 1); \
	  [ -n "$$url" ] && { echo "Public address: $$url"; exit 0; }; sleep 2; \
	done; echo "No address yet: run make tunnel-status"; exit 1

## tunnel-up: named tunnel on your own domain (needs CF_TUNNEL_TOKEN; see docs/TUNNEL.md)
tunnel-up:
	@[ -n "$$CF_TUNNEL_TOKEN" ] || grep -q '^[[:space:]]*CF_TUNNEL_TOKEN[[:space:]]*=[[:space:]]*[^[:space:]]' $(ENV_FILE) 2>/dev/null || \
	  { echo "CF_TUNNEL_TOKEN is not set: create a tunnel in Cloudflare Zero Trust and put its token in $(ENV_FILE) (docs/TUNNEL.md)"; exit 1; }
	@docker inspect -f '{{.State.Health.Status}}' aegis-edge 2>/dev/null | grep -qx healthy || { echo "The stack is not running: make up first"; exit 1; }
	-@$(DC_TUNNEL) rm -sf tunnel-quick >/dev/null 2>&1
	$(DC_TUNNEL) up -d --no-deps tunnel
	@$(DC_TUNNEL) ps tunnel

## tunnel-down: stop and remove the tunnel (the stack keeps running on 127.0.0.1)
tunnel-down:
	$(DC_TUNNEL) rm -sf tunnel tunnel-quick

## tunnel-status: tunnel container and, for a quick tunnel, its address
tunnel-status:
	@docker ps -a --filter name=aegis-tunnel --format 'table {{.Names}}\t{{.Status}}'
	@docker logs aegis-tunnel-quick 2>&1 | grep -o 'https://[a-z0-9-]*\.trycloudflare\.com' | tail -n 1 || true

## obs-status: log viewer containers and readiness (checked from the Grafana container)
obs-status:
	@$(DC_OBS) ps
	@if [ "$$(docker inspect -f '{{.State.Running}}' aegis-grafana 2>/dev/null)" != "true" ]; then \
		echo 'aegis-grafana is not running: readiness checks skipped. Run: make obs-up'; exit 0; fi; \
	echo '==> Readiness'; \
	for c in 'loki    http://loki:3100/ready' 'alloy   http://alloy:12345/-/ready' 'grafana http://127.0.0.1:3000/api/health'; do \
		set -- $$c; \
		if docker exec aegis-grafana wget -q -T 5 -O /dev/null "$$2" 2>/dev/null; then s=ready; else s='NOT READY'; fi; \
		printf '%-7s : %s\n' "$$1" "$$s"; \
	done

## reset: also remove named volumes (destructive)
reset:
	$(DC) down -v --remove-orphans
