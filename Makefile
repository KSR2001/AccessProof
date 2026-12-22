.DEFAULT_GOAL := help

PYTHON ?= .venv/bin/python
COMPOSE_CONFIG ?= docker compose
PLAYWRIGHT_BROWSERS_PATH ?= $(CURDIR)/tmp/playwright-browsers
APP_SERVICES := accessproof-app accessproof-resource-api

.PHONY: help check-env config build up down status logs test test-core-integration test-acceptance lint security-check keycloak-up keycloak-check keycloak-down inventory browser-install authenticate audit demo-scenarios demo-restore

help:
	@printf '%s\n' \
	  'AccessProof — local development commands' \
	  '  make check-env      Inspect local Docker and Python prerequisites' \
	  '  make config         Validate Compose configuration' \
	  '  make build          Build the two Python application images' \
	  '  make up             Start the two applications and wait for liveness' \
	  '  make down           Stop the two applications; preserve volumes' \
	  '  make status         Display Compose project service status' \
	  '  make logs           Display the latest application logs' \
	  '  make test           Run unit tests; live integration tests are opt-in' \
	  '  make test-core-integration Run the Phase 9 end-to-end core pipeline suite' \
	  '  make test-acceptance Run the Phase 17 V1.0 Definition-of-Done acceptance suite' \
	  '  make lint           Run Ruff checks' \
	  '  make security-check Audit pinned Python dependencies' \
	  '  make keycloak-up    Start and provision the synthetic IAM realm' \
	  '  make keycloak-check Verify the live IAM laboratory baseline' \
	  '  make keycloak-down  Stop Keycloak; preserve its data' \
	  '  make inventory      Collect live realm inventory from the running app container' \
	  '  make browser-install Install pinned Playwright Chromium headless shell locally' \
	  '  make authenticate    Authenticate the five synthetic employees in the VM' \
	  '  make audit           Run a real 48-case audit and persist results to app SQLite' \
	  '  make demo-scenarios  Run controlled local IAM misconfiguration scenarios and restore' \
	  '  make demo-restore    Restore and verify the exact synthetic Keycloak baseline'

check-env:
	@status=0; \
	  if ! $(PYTHON) --version || ! $(PYTHON) -c 'import sys; sys.exit(0 if sys.version_info[:2] == (3, 12) else "Python 3.12 is required")'; then \
	    echo 'Create the project Python 3.12 virtual environment.'; status=1; \
	  fi; \
	  sh scripts/check-local-docker.sh || status=1; \
	  if ! command -v docker >/dev/null 2>&1 || ! docker compose version; then \
	    echo 'Docker Compose plugin is unavailable.'; status=1; \
	  fi; \
	  free -h; df -h .; \
	  printf '%s\n' 'Existing TCP listeners on the planned application ports:'; \
	  ss -H -ltn | awk '$$4 ~ /:(8000|8001|8080)$$/ {print $$4; found=1} END {if(!found) print "None"}'; \
	  exit $$status

config:
	$(COMPOSE_CONFIG) config --quiet
	$(COMPOSE_CONFIG) --profile keycloak config --quiet

build:
	@sh scripts/check-local-docker.sh
	docker compose build $(APP_SERVICES)

up:
	@sh scripts/check-local-docker.sh
	docker compose up -d --wait --wait-timeout 60 $(APP_SERVICES)

down:
	@sh scripts/check-local-docker.sh
	docker compose stop $(APP_SERVICES)

status:
	@sh scripts/check-local-docker.sh
	docker compose ps -a

logs:
	@sh scripts/check-local-docker.sh
	docker compose logs --tail=100 $(APP_SERVICES)

test:
	PLAYWRIGHT_BROWSERS_PATH="$(PLAYWRIGHT_BROWSERS_PATH)" $(PYTHON) -m pytest -ra

test-core-integration:
	ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 ACCESSPROOF_BROWSER_TEST=1 \
	  PLAYWRIGHT_BROWSERS_PATH="$(PLAYWRIGHT_BROWSERS_PATH)" \
	  $(PYTHON) -m pytest -ra tests/integration/test_core_pipeline.py

test-acceptance:
	ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 \
	  PLAYWRIGHT_BROWSERS_PATH="$(PLAYWRIGHT_BROWSERS_PATH)" \
	  $(PYTHON) -m pytest -ra tests/acceptance/test_v1_acceptance.py

lint:
	$(PYTHON) -m ruff check app demo_resource_api scripts tests

security-check:
	$(PYTHON) -m pip_audit --cache-dir tmp/pip-audit --require-hashes --no-deps -r requirements.lock
	$(PYTHON) -m pip_audit --cache-dir tmp/pip-audit --require-hashes --no-deps -r requirements-dev.lock

keycloak-up:
	$(PYTHON) scripts/keycloak_lab.py up

keycloak-check:
	$(PYTHON) scripts/keycloak_lab.py check

keycloak-down:
	@sh scripts/check-local-docker.sh
	docker compose --profile keycloak stop accessproof-keycloak

# The host helper sends only the inventory client secret over ephemeral stdin.
inventory:
	@$(PYTHON) -m scripts.run_inventory

# Run the browser on the VM so registered loopback endpoints remain reachable.
browser-install:
	PLAYWRIGHT_BROWSERS_PATH="$(PLAYWRIGHT_BROWSERS_PATH)" $(PYTHON) -m playwright install --only-shell chromium

authenticate:
	@PLAYWRIGHT_BROWSERS_PATH="$(PLAYWRIGHT_BROWSERS_PATH)" $(PYTHON) -m scripts.run_authentication

# Runs browser logins on the VM and pipes only sanitized JSON into the app container's SQLite.
audit:
	@PLAYWRIGHT_BROWSERS_PATH="$(PLAYWRIGHT_BROWSERS_PATH)" $(PYTHON) -m scripts.run_audit

# Controlled local IAM cybersecurity demonstration scenarios with guaranteed baseline restoration.
demo-scenarios:
	@PLAYWRIGHT_BROWSERS_PATH="$(PLAYWRIGHT_BROWSERS_PATH)" $(PYTHON) -m scripts.demo_scenarios run --scenario all

demo-restore:
	@$(PYTHON) -m scripts.demo_scenarios restore
