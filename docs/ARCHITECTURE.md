# AccessProof architecture

**Status:** V1.0 Complete — Phases 0 through 19 (including 1B) PASS. Clean `--no-cache` deployment, container hardening, real Keycloak 26.8.3 integration (`accessproof-demo`, 5 synthetic employees, 6 business roles, 5 department groups, 3 scoped clients), independent JWT-verified resource API, read-only inventory connector, native Playwright OIDC PKCE authentication, independent YAML/Pydantic policy engine, 48-case authorization engine, SQLite/SQLAlchemy persistence, five hardened local dashboard views, provenance-aware drift detection, categorized security findings, sanitized JSON/CSV exports, five controlled reversible demonstration scenarios, the [threat model](THREAT_MODEL.md), the V1.0 acceptance suite (`make test-acceptance`) and the [V1.0 release checklist](RELEASE_CHECKLIST_V1.md) are all verified. Ready for manual owner release review.

## Implemented repository structure

```text
app/                         FastAPI identification, liveness, settings, local dashboard, inventory, policy and native authentication/authorization
app/persistence/             SQLite/SQLAlchemy engine, ORM models and transactional audit/snapshot repository
app/providers/               Keycloak read-only provider adapter
app/templates/               Jinja2 auto-escaped dashboard shell, HTMX partials and planned view templates
app/static/                  Local custom CSS, Chart.js/HTMX script and integrity-verified vendored JS bundles
policies/                    Reviewed independent expected access baseline
demo_resource_api/           Independent FastAPI liveness, JWT validation and protected operations
infrastructure/docker/      Two service-specific Dockerfiles
infrastructure/keycloak/    Sanitized realm template and ignored local credentials
scripts/                     Local Docker checks and Keycloak provisioning/validation
tests/unit/                  Foundation, JWT/RBAC, inventory and static infrastructure checks
tests/integration/           Opt-in live Keycloak, inventory and deployed resource authorization tests
docs/                        Scope, architecture, status and roadmap
docker-compose.yml           Three-service definition with a gated Keycloak profile
pyproject.toml               Python 3.12 metadata, direct pins and tool settings
requirements.lock            Runtime dependencies with exact versions and hashes
requirements-dev.lock        Runtime and development dependencies with hashes
Makefile                     Local development commands
.env.example                 Sanitized environment template
.dockerignore                Build-context allowlist
```

Additional engine, database, security, template, static asset and testing subdirectories will be created as their corresponding implementations are authorized. Both packages expose public identification and health endpoints. The AccessProof web application also includes the registered, inert OIDC callback. The resource API additionally registers eight protected business operations. Liveness indicates that a process can respond; token verification depends on the trusted Keycloak signing-key endpoint.

## Implemented system and trust boundaries

All components run within the isolated development VM. Three independently owned sources drive an audit: the reviewed expected policy, the identity provider's configured permissions and real HTTP responses from a separately authorized resource API.

```mermaid
flowchart LR
    Owner[Local reviewer / browser]
    subgraph VM[Isolated development VM]
        subgraph Auditor[AccessProof application]
            Dash[Dashboard]
            Inventory[Inventory and provider connector]
            Auth[Authentication engine]
            Policy[Expected policy engine]
            Audit[Authorization testing engine]
            Findings[Findings and reporting]
            Drift[Snapshots and drift]
            DB[(AccessProof SQLite)]
        end
        YAML[Reviewed expected policy YAML]
        KC[Keycloak identity provider]
        API[Independent protected resource API]
    end
    Owner -->|Loopback| Dash
    Dash --> Audit
    Inventory -->|Read-only service account| KC
    Auth -->|OIDC authorization code with PKCE| KC
    Auth -->|Short-lived access token| Audit
    YAML --> Policy
    Policy --> Findings
    Audit -->|Real authenticated or anonymous requests| API
    API -->|Trusted public signing keys| KC
    Audit -->|Observed decisions| Findings
    Inventory --> Drift
    Inventory --> Findings
    Drift --> DB
    Findings --> DB
    DB --> Dash
```

- Browser-to-application boundary: loopback-only exposure, validate inputs and keep audit UI operations local to the authorized operator.
- Provider boundary: read inventory with a separate least-privileged service account; trust OIDC tokens only after applicable validation. Provider responses are untrusted input until normalized.
- Resource boundary: the demonstration API validates each token and makes its own authorization decision. It does not import auditor policy or depend on the dashboard.
- Policy boundary: humans review organizational access requirements separately from provider configuration and resource enforcement. Preserve a policy version or digest with each audit.
- Persistence boundary: store minimum sanitized evidence; tokens, passwords, browser session state and cookies are transient or kept in ignored local test artifacts. Keycloak data is separate from application audit data.

## Components and responsibilities

| Component | Proposed responsibility |
|---|---|
| Identity provider connector | Implemented Keycloak adapter behind `InventoryProvider`. Retrieve realm users, roles, groups, memberships and assignments with pagination and explicit timeouts. |
| Identity inventory engine | Implemented normalized IDs and role relationships, including direct, group-derived and composite/inherited paths; reconcile with provider effective realm mappings. |
| Authentication engine | Implemented native Playwright worker with isolated context per synthetic login, Authorization Code with S256 PKCE, state, nonce, signed token validation and transient credential lifecycle. |
| Expected policy engine | Implemented independent YAML baseline and immutable Pydantic models. Parse YAML, validate its schema with Pydantic and return an explicit expected allow or deny for each supported identity and operation. Reject invalid or incomplete policy files before running a baseline audit. |
| Authorization testing engine | Implemented native 48-case orchestration and expectation comparison. Execute HTTPX requests against the independent API, handle explicit timeouts and retain sanitized outcome evidence. |
| Security findings engine | Implemented in Phase 14 (`app/findings.py`): classify excessive access, incorrect denials, authentication/infrastructure/contract errors, unexecuted cases and session issues with severity, factual snapshot provenance and deterministic `evidence_reference` links. |
| Identity snapshot engine | Implemented in Phase 13 (`app/drift.py:capture_snapshot` + `app/persistence/`): capture timestamped normalized inventory snapshots and explicitly record failed collections as `incomplete` without fabricating empty permissions. |
| Permission drift engine | Implemented in Phase 13 (`app/drift.py`): deterministic comparison across complete snapshots preserving direct, group-derived and composite assignment provenance, idempotent persistence and automatic skipping of incomplete snapshots. |
| Reporting engine | Implemented in Phase 14 (`app/reporting.py`): sanitized versioned JSON (`1.0`) and RFC 4180 formula-safe CSV exports (`findings.csv`, `results.csv`) with OWASP spreadsheet injection mitigation and final secret-pattern export guard. |
| Dashboard | Implemented through Phase 14 (`app/dashboard.py`, `app/dashboard_inventory.py`, `app/dashboard_matrix.py`, `app/dashboard_drift.py`, `app/dashboard_findings.py`, `app/templates/`, `app/static/`): FastAPI-rendered Jinja2 layout, HTMX partials, local vendored Chart.js outcome chart, searchable Identities/Roles/Groups provenance views, interactive 48-cell access matrix, per-case evidence inspector, historical run navigation, interactive permission drift comparison and live security findings & export console. |
| Persistent database | Implemented in `app/persistence/` using SQLAlchemy 2.0 and SQLite with enforced PRAGMAs, UTC timestamps, transactional persistence and relational constraints for snapshots, audit runs, results, issues, findings and drift events. |
| Demonstration resource API | A separate FastAPI deployment with resource-specific default-deny authorization and independent JWT validation using PyJWT with cryptography. |

## Docker services and ports

| Compose service | Host binding | Container port | Purpose |
|---|---|---|---|
| `accessproof-app` | `127.0.0.1:8000` | 8000 | Identification, liveness, inert OIDC callback, read-only local dashboard (5 views + JSON/CSV exports), SQLite persistence, drift & findings engines, and read-only Keycloak inventory CLI |
| `accessproof-resource-api` | `127.0.0.1:8001` | 8001 | Implemented independent JWT verification and eight protected operations |
| `accessproof-keycloak` | `127.0.0.1:8080` | 8080 | Verified local identity provider, explicitly started by `keycloak` profile |

The Compose file defines the project-scoped `laboratory` bridge network. The application mounts the named `accessproof-data` volume at `/var/lib/accessproof`, owned by UID/GID 10001 with directory mode 0750, storing the owner-only (`0600`) AccessProof SQLite WAL database (`accessproof.sqlite3`). Keycloak mounts its separate `keycloak-data` volume at `/opt/keycloak/data` for its file-backed development database. The resource API remains stateless with no persistent volume.

Both Python images use the official `python:3.12.16-slim-bookworm` image with a verified manifest digest, and install exact wheel dependencies from `requirements.lock` using `--require-hashes`. The source and dependencies are root-owned. Runtime inspection confirmed UID/GID 10001 for PID 1, read-only root filesystems, zero effective Linux capabilities, `NoNewPrivs: 1`, and the intended temporary filesystem configuration. Both verified Python 3.12.16 runtimes are independent of the VM's system Python 3.14.4. The two services each had an actual 256 MiB memory limit. One Phase 1B idle sample measured 38.29 MiB and 0.28% CPU for the application, and 34.97 MiB and 0.20% CPU for the resource API. Keycloak runs the digest-pinned official `26.8.3` image with a 1.5 GiB memory limit and internal management health probe. Runtime inspection verified its vendor-configured non-root UID 1000, GID 0 within the container, zero effective Linux capabilities and `NoNewPrivs: 1`. A Phase 2 sample taken during concurrent validation measured Keycloak at 604.6 MiB (39.36% of its limit).

The Compose file defines no privileged containers, socket mounts, public host interfaces, host networking, or host filesystem binds. Use the local HTTP configuration in the isolated lab and development-mode Keycloak only for synthetic testing. Future real deployment would require HTTPS and a production Keycloak configuration.

Phase 1B validated the resolved Compose model and actual Docker deployment. Both application containers became healthy in 6.187 seconds with VM-loopback HTTP 200 responses. Docker inspection and VM listening sockets confirmed only `127.0.0.1:8000` and `127.0.0.1:8001` were published. The project bridge contained just the two Python containers, and direct application-container HTTP access to the resource API through Compose DNS succeeded. Both direct non-loopback checks on the VM's own default-route IPv4 interface were refused. No Keycloak layers were pulled or containers started. The full foundation suite passed with 26 tests, including the two Docker-hosted smoke cases. See [measured results](PROJECT_STATUS.md).

### Networking and issuer design

```mermaid
flowchart LR
    B[VM browser and local reviewer]
    subgraph Net[Compose laboratory bridge]
        A[accessproof-app:8000]
        R[accessproof-resource-api:8001]
        K[accessproof-keycloak:8080]
    end
    B -->|127.0.0.1:8000| A
    B -->|127.0.0.1:8001 — native audit requests| R
    B -->|127.0.0.1:8080| K
    A -->|client credentials and read-only inventory| K
    R -->|trusted internal JWKS URL| K
```

Browser and host clients reach published loopback ports. Inside the network a service can resolve other services by their Compose DNS names; `127.0.0.1` inside a container refers to that container itself. Phase 2 integration tests executed actual internal discovery, key retrieval and inventory reads from the application container. Phase 4 implements the real inventory connector accessed through the local `make inventory` command in the application container. Phase 5 adds the registered callback used by the native authentication worker.

| Purpose | Verified Phase 2 value |
|---|---|
| Browser-facing Keycloak base | `http://127.0.0.1:8080` |
| Stable OIDC issuer (`iss`) | `http://127.0.0.1:8080/realms/accessproof-demo` |
| Browser authorization endpoint base | The browser-facing realm issuer |
| Internal Keycloak base | `http://accessproof-keycloak:8080` |
| Internal JWKS retrieval | `http://accessproof-keycloak:8080/realms/accessproof-demo/protocol/openid-connect/certs` |
| Resource API internal base | `http://accessproof-resource-api:8001` |

The gated Keycloak service declares a full browser-facing `KC_HOSTNAME` and `KC_HOSTNAME_BACKCHANNEL_DYNAMIC=true`, allowing internal backchannel routing with a fixed frontchannel issuer. Phase 2 verified discovery metadata, registered callback, token issuer and audience through actual PKCE smoke flows, and internal signing-key retrieval through the running application container. The internal signing keys matched the public key IDs; an inventory token retrieved from the internal endpoint successfully read the synthetic realm. The validation issuer remains exactly the expected browser-facing URL; the key URL is separately pinned to the trusted internal host. Never trust a token-supplied key URL, disable signature or claim verification, accept an alternate issuer, or modify the VM hosts file to work around an unverified mismatch.

See [IAM laboratory](IAM_LAB.md) for the five employee identities, six business roles, direct/group/composite assignments, client scopes, bootstrap lifecycle and verified least-privilege inventory access.

References: [Keycloak hostname configuration](https://www.keycloak.org/server/hostname), [Keycloak health management](https://www.keycloak.org/observability/health).

## Identity inventory workflow (implemented in Phase 4)

The `InventoryProvider.collect()` interface returns a normalized, in-memory inventory. The Keycloak adapter reads realm-role catalog, composite edges, group hierarchy, user memberships and explicit user/group role mappings using the dedicated service account. It resolves every inheritance path and compares its derived effective roles with Keycloak's effective realm-role endpoint. Provider failures or inconsistent relationships abort collection.

The deployed command obtains the inventory secret on the host from the existing owner-only file and passes only that secret to the application container via stdin. The API container never receives it. No inventory endpoint is exposed publicly, and inventory collection has no persistence dependency. The scope is realm roles visible through the existing least-privilege account, including the six business roles and the three built-in realm roles in the baseline. The [identity inventory guide](IDENTITY_INVENTORY.md) details the model and validation boundaries.

## Authentication workflow (implemented in Phase 5)

```mermaid
sequenceDiagram
    participant A as AccessProof authentication engine
    participant B as Isolated browser context
    participant K as Keycloak
    A->>B: Start authorization request with state and PKCE challenge
    B->>K: Authenticate synthetic identity in OIDC flow
    K-->>B: Redirect browser to registered callback
    B-->>A: Observe callback; validate issuer, state and deadline
    A->>B: Close isolated browser context
    A->>K: Exchange code with PKCE verifier
    K-->>A: ID token and short-lived access token
    A->>A: Validate signed token claims and retain credential transiently
    A->>K: End the provider session after use
```

The native VM worker uses the existing public browser client with the fixed realm issuer and registered loopback callback. It launches sandboxed Chromium with a fresh context per employee, validates the callback URI, state, issuer and deadline, exchanges the code using the original S256 verifier, and verifies both token signatures and required claims using the trusted realm signing keys. The callback endpoint is an inert acknowledgment, with callback query details excluded from application access logs. The context-managed credential is usable until expiration or context closure, with Keycloak logout attempted after use. Authentication errors are distinct from authorization outcomes; the inventory service account keeps its own scope. See the [authentication guide](AUTHENTICATION.md) for the host browser runtime and token validation contract.

## Resource authorization workflow (implemented in Phase 3)

```mermaid
flowchart TD
    R[Real request to protected operation] --> T{Token present and valid?}
    T -->|Verification infrastructure unavailable| S[503 service unavailable]
    T -->|No| U[401 authentication rejection]
    T -->|Yes| P{Independent required permission present?}
    P -->|No| D[403 authorization denial]
    P -->|Yes| A[Contract-defined successful response]
    R -.->|Transport failure or unexpected response| E[Inconclusive audit outcome]
```

Each protected operation validates a bearer access token's signature with trusted signing keys, allowed algorithms, issuer, audience, required expiration and applicable time claims before applying its independently implemented permission rule. Missing, invalid or expired tokens produce 401; valid tokens without permission produce 403. The service returns 503 when trusted signing keys are unavailable. It accepts only the configured RS256 algorithm and Keycloak bearer access tokens. POST operations validate a fixed synthetic reference after authorization and return repeatable simulation acknowledgments. See the [resource API contract](RESOURCE_API.md) for the eight methods and role gates. Only operation-specific documented success responses count as allowed. For authenticated negative cases, a 401 is an authentication failure requiring investigation, while anonymous negative cases expect 401. Unexpected status codes, malformed responses, timeouts and server errors are recorded as inconclusive or errors, never equivalent to access denial.

## End-to-end audit execution workflow (implemented)

1. Validate the expected policy (`policies/baseline.yaml`) and operation catalog; record policy version and SHA-256 `policy_digest`.
2. Read and normalize the current Keycloak inventory, including direct, group and composite role inheritance; persist a timestamped snapshot.
3. Authenticate each of the five synthetic identities sequentially in isolated native browser contexts (OIDC Authorization Code with S256 PKCE); plan the eight anonymous cases separately.
4. Execute the 40 authenticated and 8 anonymous operation requests against the independent resource API (`127.0.0.1:8001`) with allowlisted sanitized evidence only.
5. Classify each observed decision and compare it with the independent expectation; record unexpected allow/deny, authentication errors, infrastructure errors and unexecuted cases distinctly.
6. Persist the audit run, per-case results, run issues, categorized security findings and snapshot links transactionally into SQLite; compare complete snapshots to record permission drift.
7. Inspect all five views through the read-only local dashboard (`/dashboard`, `/dashboard/inventory`, `/dashboard/matrix`, `/dashboard/drift`, `/dashboard/findings`) and download sanitized JSON and formula-safe CSV reports.

## Data persistence design (implemented in Phase 8)

`app/persistence/` implements the normalized SQLite/SQLAlchemy 2.0 schema: `schema_metadata`, `identity_snapshots`, `snapshot_identities`, `snapshot_roles`, `snapshot_groups`, `snapshot_memberships`, `snapshot_assignments` (preserving full direct/group/composite provenance with deterministic SHA-256 uniqueness keys), `audit_runs`, `audit_run_issues`, `authorization_results`, `findings` and `drift_events`.

Connections enforce `PRAGMA foreign_keys = ON`, `journal_mode = WAL`, `synchronous = FULL`, `busy_timeout = 5000` and `secure_delete = ON`, with owner-only `0600` database files and strict UTC timestamps. Database-level `CHECK` constraints and transactional repository guards prevent incomplete runs or infrastructure/authentication errors from being stored as passed/matched, and refuse to link audit runs or drift events to incomplete snapshots. Stored records exclude passwords, bearer tokens, refresh tokens, cookies and raw authentication payloads. The persistence package avoids importing Playwright so it runs inside `accessproof-app` on `/var/lib/accessproof/accessproof.sqlite3` while directly persisting native Phase 7 `AuthorizationRun` objects. See [PERSISTENCE.md](PERSISTENCE.md), [PHASE_8_VALIDATION.md](PHASE_8_VALIDATION.md) and [FINDINGS_AND_REPORTING.md](FINDINGS_AND_REPORTING.md). Formula-safe CSV and sanitized JSON report exports are implemented in Phase 14 (`app/reporting.py`).

## Provider extensibility

Phase 4 defines the narrow `InventoryProvider` connector interface around normalized identities and assignments. Keep Keycloak endpoints and role mapping details in the Keycloak adapter. Expected policy, authorization execution, findings, persistence and reporting consume stable normalized models. Implement Keycloak only for V1.0. Design new provider capabilities when a later authorized phase requires them.

## Compatibility references

- [Docker Engine installation on Ubuntu](https://docs.docker.com/engine/install/ubuntu/)
- [Docker Compose plugin](https://docs.docker.com/compose/install/linux/)
- [Playwright Python system requirements](https://playwright.dev/python/docs/intro)
- [Keycloak container configuration](https://www.keycloak.org/server/containers)

See [project plan](PROJECT_PLAN.md) and [roadmap](DEVELOPMENT_ROADMAP.md) for scope and validation milestones.

## Expected policy workflow (implemented in Phase 6)

`app/policy.py` loads the reviewed `policies/baseline.yaml` through bounded safe YAML parsing and strict Pydantic validation. Every requester/operation pair has one explicit allow or deny. The auditor owns its operation catalog independently of API role enforcement. Resolution binds exact usernames to unique enabled inventory IDs, with a separate anonymous requester, without consulting observed permissions. Invalid or incomplete policies and ambiguous scope stop planning. See the [policy guide](EXPECTED_POLICY.md) for the public interface and validation boundaries. No authorization execution or persistence is added in this phase.

## Authorization testing workflow (implemented in Phase 7)

The native `AuthorizationEngine` resolves the complete independent policy against the
normalized inventory before login. It authenticates each employee through the Phase 5
context, binds the verified subject to the inventory ID, and executes eight operations
with that identity's transient credential. Anonymous has a separate client and no token.
Cookies are cleared per operation. The target is an explicit IPv4 loopback origin;
redirects and environment proxies are disabled, and HTTP timeouts/body bounds are enforced.

Case results retain only reviewed identity/operation context, expectation, classified
observation, comparison verdict, allowlisted evidence code, available HTTP status and
timing. Authentication, infrastructure and contract errors cannot become successful
denials. Run metadata includes a normalized policy digest and records session cleanup
issues separately. No persistent history or full findings/reporting engine is introduced.
The worker runs natively with Playwright, outside the existing browser-free Docker images.
See the [authorization testing guide](AUTHORIZATION_TESTING.md) for the interface and
[Phase 7 report](PHASE_7_VALIDATION.md) for measured results.
