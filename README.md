# AccessProof

**Identity and Access Management Security Validation Framework**

Trust Your Identities. Verify Their Access.

AccessProof is a local-first cybersecurity portfolio project designed to compare organizational access policies, configured identity permissions and observed authorization responses from a separate protected API.

## Current status

**V1.0 Complete (Phases 0–19 PASS — Ready for Owner Release Review).** Keycloak 26.8.3 hosts five synthetic employees, six business roles, five department groups, scoped OIDC clients and a read-only inventory service account. The independent resource API enforces eight role-protected operations and verifies real Keycloak JWTs. Its live integration matrix returned all 48 expected outcomes (19 allows, 21 authenticated denials, eight anonymous rejections). The AccessProof inventory connector reads users, realm roles, groups and memberships and reconciles direct and inherited role assignments against Keycloak. The native browser authentication engine authenticates all five synthetic employees through real OIDC Authorization Code with PKCE and supplies validated short-lived access tokens. The independent YAML policy engine validates and resolves all 48 organizational expectations (19 allows and 29 denies) without deriving decisions from current permissions. The native authorization engine executes and compares all 48 cases against the independent API with sanitized evidence and separate authentication/infrastructure errors. The SQLite/SQLAlchemy persistence layer (`app/persistence/`) stores durable audit runs, per-case authorization results, run issues, normalized identity snapshots, security findings and drift events with enforced constraints and zero persisted authentication secrets. The Phase 9 core integration suite (`make test-core-integration`) and Phase 17 V1.0 acceptance suite (`make test-acceptance`) verify the complete Definition of Done end-to-end across real local services. The local security dashboard (`http://127.0.0.1:8000/dashboard`) provides all five V1 views (Overview, Identities & Roles, Access Matrix, Permission Drift, Findings & Exports) plus sanitized JSON and formula-safe CSV downloads. Phase 15 provides five controlled, reversible local cybersecurity demonstration scenarios (`make demo-scenarios` and `make demo-restore`), Phase 16 completes the threat model, Bandit/Bugbear security lint enforcement and dual-lockfile dependency review, Phase 18 delivers the complete learner and portfolio documentation suite, and Phase 19 verifies clean `--no-cache` container deployment and V1.0 release readiness (see [V1.0 Release Checklist](docs/RELEASE_CHECKLIST_V1.md)).

Both FastAPI services provide identification and process liveness. Liveness does not establish that the identity provider or protected endpoints are ready.

| Service | Local address | Implemented endpoints |
|---|---|---|
| AccessProof application | `http://127.0.0.1:8000` | `GET /`, `GET /api/v1/health`, `GET /auth/callback`, `GET /dashboard` (+ live inventory, matrix, drift, findings views, HTMX partials & JSON/CSV export downloads), `/static/*`; local inventory, authentication and audit commands |
| Demonstration resource API | `http://127.0.0.1:8001` | Identification, health and [eight protected operations](docs/RESOURCE_API.md) |
| Keycloak identity provider | `http://127.0.0.1:8080` | Admin console and `accessproof-demo` realm discovery |

## Prerequisites

- Ubuntu Linux x86-64 or compatible environment, with sufficient disk and memory. The initial local laboratory targets four vCPUs and six GB RAM.
- Docker Engine with Docker Compose plugin and access to a local Docker daemon.
- Make, Git and curl for the documented developer workflow.
- Python 3.12 for optional native tests; the two Docker images contain their own pinned Python 3.12.16 interpreter. The VM's system Python may remain at a newer version.

### Install Docker Engine (owner action)

Ubuntu 26.04 Resolute amd64 is supported by Docker's official installation repository. Review the [Ubuntu instructions](https://docs.docker.com/engine/install/ubuntu/) before running the following as the VM owner. Phase 1 observed no installed conflicting container packages; recheck first if the machine changes.

```bash
sudo apt update
sudo apt install ca-certificates curl
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc

sudo tee /etc/apt/sources.list.d/docker.sources >/dev/null <<'EOF'
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: resolute
Components: stable
Architectures: amd64
Signed-By: /etc/apt/keyrings/docker.asc
EOF

sudo apt update
sudo apt install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
```

This adds Docker's signing key and APT source, installs the engine, container runtime and plugins, and may start the Docker system service. Docker manages its own bridge networking and associated packet-filtering rules. The owner should review these system changes before proceeding.

Verify the installation and the selected local context:

```bash
docker --version
docker compose version
docker context show
docker context inspect --format '{{.Endpoints.docker.Host}}'
docker info --format '{{.ServerVersion}}'
```

The engine's Unix socket requires explicit access. The Docker group allows root-equivalent control of the daemon, so decide daemon access deliberately. See [Docker's Linux post-installation instructions](https://docs.docker.com/engine/install/linux-postinstall/). Do not loosen socket permissions. The owner resolved the Phase 1B access restriction independently, and ordinary local Compose access was verified. The [owner-run Phase 1B validation procedure](docs/PHASE_1B_VALIDATION.md) remains available for manual validation in an environment without authorized nonprivileged client access. The project Makefile checks the context before daemon operations and does not change host settings.

### Local development commands

Once the authorized local Docker Engine and Compose plugin are available, use these commands from the repository root:

```bash
make config
make build
make up
make status
curl --fail --max-time 5 http://127.0.0.1:8000/api/v1/health
curl --fail --max-time 5 http://127.0.0.1:8001/api/v1/health
ACCESSPROOF_SMOKE=1 make test
make down
```

The last command stops the two Python services while preserving named volumes. Keycloak is profile-gated and starts independently. The defaults need no `.env` file. The validated IAM baseline uses the documented default loopback ports and issuer.

### Keycloak laboratory (Phase 2)

```bash
make keycloak-up
make keycloak-check
```

The first setup generates synthetic credentials in an ignored owner-only local file and initializes the realm from the sanitized template. Subsequent startups verify the persisted baseline without overwriting it. Open the [Keycloak admin console](http://127.0.0.1:8080/admin/master/console/) inside the VM using the dedicated local operator `accessproof-admin`. Retrieve its password from `infrastructure/keycloak/local/credentials.json` privately. See the [IAM laboratory guide](docs/IAM_LAB.md) for role mappings, clients, security boundaries and test instructions. Stop Keycloak with `make keycloak-down` when finished.

### Protected resource API (Phase 3)

```bash
make keycloak-up
make build
make up
curl --include --max-time 5 http://127.0.0.1:8001/resources/directory
ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 make test
```

The directory request above is anonymous and returns HTTP 401. The integration suite authenticates the synthetic employees through real local PKCE flows and calls the resource API independently. See the [protected resource API guide](docs/RESOURCE_API.md) for methods, required realm roles, safe JSON write inputs and response codes.

### Keycloak identity inventory (Phase 4)

```bash
make keycloak-up
make build
make up
make inventory
```

The inventory command collects actual realm permissions inside the AccessProof application container and prints normalized JSON to the local terminal. The result contains five employee identities, nine realm roles (six business and three built-in), five groups and each direct and inherited assignment path. It uses the previously generated read-only inventory credential and excludes authentication data. See the [identity inventory guide](docs/IDENTITY_INVENTORY.md) for the normalized model, scope and security boundaries.

### Real synthetic identity authentication (Phase 5)

```bash
.venv/bin/python -m pip install --require-hashes --only-binary=:all: -r requirements-dev.lock
make browser-install
make keycloak-up
make build
make up
make authenticate
```

The native worker launches sandboxed Chromium with fresh browser contexts and authenticates the synthetic employees through the registered Keycloak client. It validates tokens and reports sanitized outcomes, then logs out each successful session. See the [authentication guide](docs/AUTHENTICATION.md) for the token lifecycle, callback checks, browser installation and integration tests.

### Independent expected access policy (Phase 6)

The reviewed [baseline policy](policies/baseline.yaml) records who should access each operation. It is separate from Keycloak grants and API enforcement, so an incorrect grant cannot redefine the expected answer. See the [policy guide](docs/EXPECTED_POLICY.md) for validation commands, strict completeness checks and normalized identity resolution.

### Automated authorization testing (Phase 7)

The native engine combines reviewed policy, live inventory, real browser logins and HTTPX requests. It distinguishes unexpected access from authentication failures and infrastructure errors. See the [authorization testing guide](docs/AUTHORIZATION_TESTING.md) for a runnable baseline and result interpretation.

### Database persistence (Phase 8)

`app/persistence/` stores durable audit runs, per-case authorization evidence, run issues, normalized identity snapshots (complete and explicitly incomplete) and relational findings/drift tables in local SQLite via SQLAlchemy 2.0. Database files use owner-only permissions (`0600`), enforced foreign keys, UTC timestamps and `CHECK` constraints that prevent incomplete runs or infrastructure/authentication errors from being recorded as passing. See the [database persistence guide](docs/PERSISTENCE.md) and [Phase 8 completion report](docs/PHASE_8_VALIDATION.md).

### Core integration testing (Phase 9)

`make test-core-integration` runs the repeatable end-to-end suite in `tests/integration/test_core_pipeline.py`, integrating Keycloak, read-only inventory, independent YAML policy, real authentication, 48-case authorization execution against the deployed resource API and SQLite persistence (including negative tokens, wrong-password incomplete runs, infrastructure failures, independent discrepancy detection and container-volume restart durability). See the [core integration testing guide](docs/CORE_INTEGRATION_TESTING.md) and [Phase 9 completion report](docs/PHASE_9_VALIDATION.md).

### Dashboard, identity interfaces, access matrix, drift and findings/exports (Phases 10–14)

Start the application (`make up`), optionally run `make audit` from your local terminal to execute and persist a real 48-case baseline audit into the container's SQLite volume, and open:
- `http://127.0.0.1:8000/dashboard` — local security overview with Chart.js breakdown and HTMX refresh (Phase 10).
- `http://127.0.0.1:8000/dashboard/inventory` — searchable **Identities**, **Roles** and **Groups** views showing direct, group-derived and composite provenance (Phase 11).
- `http://127.0.0.1:8000/dashboard/matrix` — interactive 48-cell access control matrix, per-case sanitized evidence inspector and historical audit navigation (Phase 12).
- `http://127.0.0.1:8000/dashboard/drift` — permission snapshot timeline and deterministic direct/inherited drift comparison (Phase 13).
- `http://127.0.0.1:8000/dashboard/findings` — categorized security findings with reproducible evidence links and sanitized JSON / formula-safe CSV downloads (Phase 14).

See the [dashboard guide](docs/DASHBOARD.md), [drift detection guide](docs/DRIFT_DETECTION.md), [findings and reporting guide](docs/FINDINGS_AND_REPORTING.md) and [Phase 14 completion report](docs/PHASE_14_VALIDATION.md).

### Controlled cybersecurity demonstration scenarios (Phase 15)

Run all five isolated, loopback-only demonstration scenarios (`baseline`, `excessive-iam`, `api-over-permissive`, `api-incorrect-deny`, `permission-drift`) with guaranteed baseline restoration:

```bash
make keycloak-up
make up
make demo-scenarios
make demo-restore
make keycloak-check
make down
```

See the [controlled demonstration scenarios guide](docs/DEMO_SCENARIOS.md) and [Phase 15 completion report](docs/PHASE_15_VALIDATION.md).

### Isolated Python tests

Use an available Python 3.12 interpreter to create the project environment and install the hash-pinned development lock. For this VM, a project-local Python 3.12.16 was used for Phase 1 tests while its system Python remained unchanged. The local validation interpreter and tools reside in ignored `tmp/` and `.venv/` paths. Recreate the environment if these disposable paths are cleaned.

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install --require-hashes --only-binary=:all: -r requirements-dev.lock
make check-env
make test
make lint
make security-check
```

`make check-env` reports missing or inaccessible Docker prerequisites even when isolated Python tests are available. After starting Keycloak and the Python services, `ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 ACCESSPROOF_BROWSER_TEST=1 make test` runs the full suite, including Docker liveness, real Keycloak configuration, internal backchannel, protected resources, inventory, real browser authentication and SQLite/container-volume persistence. The final Phase 19 clean-deployment validation reported **487 passed, 0 failed, 0 skipped** in 95.35 seconds (full live suite with `ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 ACCESSPROOF_BROWSER_TEST=1 make test`, including `make test-acceptance` and all 13 sandboxed Playwright Chromium OIDC PKCE tests after a clean `--no-cache` rebuild). Ruff (`E/F/I/UP/B/S`), Compose and dependency consistency checks passed. The security check audits both `requirements.lock` (28 packages) and `requirements-dev.lock` (59 packages) against published advisories; the latest audit reported no known vulnerabilities.

## Architecture and local security

Both Python services have separate Dockerfiles, entry points and unprivileged users (`10001:10001`). Docker Compose declares a dedicated bridge network, `accessproof-data` and `keycloak-data` volumes, and loopback-only host publishing (`127.0.0.1`). Both Python service root filesystems are read-only with all Linux capabilities dropped and `no-new-privileges:true`; `accessproof-app` persists its owner-only (`0600`) SQLite WAL database inside `accessproof-data` while `demo_resource_api` stays stateless with no persistent volume. The build-context allowlist includes only the required runtime modules, templates, local static assets and hash-pinned runtime lock. Keycloak runs its digest-pinned official `26.8.3` image with a separate persistent local development database. Development-mode Keycloak, synthetic identities and controlled local demonstration scenarios must stay confined to the authorized VM.

The repository is for an isolated IAM laboratory. Use synthetic data, keep credentials and session state out of version control, and target authorized local resources only. Agents must follow [AGENTS.md](AGENTS.md) and the owner retains responsibility for staging, committing and pushing changes.

## Documentation and licence

### Start here & learner guides
- [Setup and user guide](docs/USER_GUIDE.md)
- [IAM and authorization security fundamentals](docs/IAM_FUNDAMENTALS.md)
- [Portfolio demonstration script](docs/DEMO_SCRIPT.md)
- [Known limitations and non-production boundaries](docs/KNOWN_LIMITATIONS.md)

### Architecture, security & testing
- [Architecture](docs/ARCHITECTURE.md)
- [Threat model and security review](docs/THREAT_MODEL.md)
- [Security testing guide](docs/SECURITY_TESTING.md)
- [Controlled cybersecurity demonstration scenarios](docs/DEMO_SCENARIOS.md)

### Component references
- [Synthetic IAM laboratory](docs/IAM_LAB.md)
- [Protected resource API](docs/RESOURCE_API.md)
- [Keycloak identity inventory](docs/IDENTITY_INVENTORY.md)
- [Real synthetic identity authentication](docs/AUTHENTICATION.md)
- [Independent expected access policy](docs/EXPECTED_POLICY.md)
- [Automated authorization testing](docs/AUTHORIZATION_TESTING.md)
- [Database persistence](docs/PERSISTENCE.md)
- [Core integration testing](docs/CORE_INTEGRATION_TESTING.md)
- [Local security dashboard](docs/DASHBOARD.md)
- [Permission snapshots and drift detection](docs/DRIFT_DETECTION.md)
- [Security findings and report exports](docs/FINDINGS_AND_REPORTING.md)

### Planning, status & licence
- [V1.0 release-readiness checklist](docs/RELEASE_CHECKLIST_V1.md)
- [Project plan](docs/PROJECT_PLAN.md)
- [Development roadmap](docs/DEVELOPMENT_ROADMAP.md)
- [Project status and measured validation](docs/PROJECT_STATUS.md)
- [Apache License 2.0](LICENSE)
