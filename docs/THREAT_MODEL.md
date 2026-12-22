# AccessProof threat model and security review

AccessProof is a local-first IAM security validation laboratory designed to run inside an isolated
development VM on loopback (`127.0.0.1`). This document summarizes its trust boundaries, analyzed
threats, implemented controls, Phase 16 hardening improvements, dependency audit results and
residual risk dispositions.

## Scope and trust boundaries

```mermaid
flowchart LR
    Operator[Local VM Reviewer] -->|127.0.0.1:8000| App[accessproof-app<br/>UID 10001 · RO rootfs]
    Operator -->|Native VM Playwright| Auth[Browser Auth Worker<br/>Sandboxed Chromium]
    Auth -->|OIDC Auth Code + S256 PKCE| KC[Keycloak 26.8.3<br/>127.0.0.1:8080]
    Auth -->|Transient RS256 Bearer| API[accessproof-resource-api<br/>127.0.0.1:8001 · UID 10001]
    App -->|Read-only service account| KC
    API -->|Pinned internal JWKS URL| KC
    App -->|0600 SQLite WAL| DB[(accessproof-data volume)]
    YAML[policies/baseline.yaml] -->|Bounded SafeLoader| App
```

1. **Local reviewer ↔ Dashboard (`accessproof-app`):** Loopback-only (`127.0.0.1:8000`), strictly
   read-only SQLite access, strict CSP, Jinja2 auto-escaping, HTMX hardened (`allowEval: false`,
   `allowScriptTags: false`, `selfRequestsOnly: true`), zero external CDN scripts or fonts.
2. **Inventory service account ↔ Keycloak:** Dedicated confidential client (`accessproof-inventory`)
   with read-only realm scopes (`view-users`, `view-realm`, `kc-admin-api`), verified HTTP 403 on
   write/admin and master-realm access. Secret stays in ignored `0600` local file and is passed
   only over ephemeral stdin.
3. **Interactive synthetic authentication ↔ Keycloak:** Public client (`accessproof-browser`) with
   required Authorization Code + S256 PKCE, exact loopback redirect URI, isolated Chromium contexts,
   state/nonce/RS256 validation, transient bearer tokens and forced logout in `finally`.
4. **Independent resource API (`demo_resource_api`):** Separate container with zero database,
   zero secrets, zero dependency on `app/` or `policies/baseline.yaml`, enforcing default-deny
   RBAC after independent RS256 JWKS, issuer, audience, expiration, `typ`, `sub` and `kid` checks.
5. **Independent expected policy (`policies/baseline.yaml`):** Human-reviewed YAML parsed via a
   bounded `yaml.SafeLoader` subclass that rejects aliases, merge keys and duplicate keys.
6. **Persistence & exports (`app/persistence/`, `app/reporting.py`):** Owner-only `0600` SQLite
   with enforced foreign keys, `CHECK` constraints, symlink rejection, secret-pattern guards and
   OWASP CSV formula-injection neutralization.

## Threat analysis (STRIDE)

| Category | Threat | Controls in place |
|---|---|---|
| **Spoofing** | Forged, expired, `alg: none`, HS256-downgraded, wrong-issuer, wrong-audience or ID tokens accepted by the resource API | `demo_resource_api/security.py` enforces `RS256` only, `enforce_minimum_key_length=True`, pinned operator JWKS URL (ignoring token-supplied URLs and redirects), unique `kid`, exact `iss`, `aud="accessproof-resource-api"`, `typ="Bearer"`, non-empty `sub` and integer `exp`/`iat`/`nbf`. Verified by unit and live negative token tests. |
| **Tampering** | Incomplete runs, auth failures or 5xx errors recorded as passing/denied; YAML alias/override attacks; symlink clobbering of SQLite files | SQLite `CHECK` constraints forbid `passed=1` on incomplete/failed runs and forbid `verdict='match'` on errors; `_PolicyLoader` rejects aliases/duplicate keys; `validate_database_path` and `_restrict_database_permissions` reject symlinks and traversal (`..`). |
| **Repudiation** | Discrepancies cannot be traced back to policy, inventory or HTTP evidence | Every audit run records UTC timestamps, `policy_version`, SHA-256 `policy_digest` and linked `snapshot_id`; every finding stores a deterministic `evidence_reference` and structured reproduction details in JSON/CSV exports. |
| **Information Disclosure** | Passwords, JWTs, cookies, stack traces or host paths leaked in logs, SQLite, HTML or CSV/JSON exports | `--no-access-log` on both Uvicorn containers; Playwright tracing/debug logging disabled; allowlisted evidence enums only; `FindingInput` and `assert_secret_free_export` reject JWT/Bearer/cookie/password patterns; `503` UI pages withhold raw paths and tracebacks; `Cache-Control: no-store` set on API, dashboard and downloads. |
| **Denial of Service** | Oversized Bearer tokens, JWKS documents, JSON POST bodies, YAML policies, API responses or CLI stdin payloads | Bounded limits enforced across every boundary: `MAX_BEARER_TOKEN_BYTES=16384`, `MAX_JWKS_BYTES=262144`, `MAX_WRITE_BODY_BYTES=4096`, `MAX_POLICY_BYTES=65536`, `max_response_bytes=65536`, `MAX_AUDIT_ENVELOPE_BYTES=5242880`, explicit HTTP timeouts (3–10s) and `256 MiB` container memory limits. |
| **Elevation of Privilege** | Container breakout, XSS in dashboard, CSV formula execution in spreadsheets, or overly broad IAM service account | Non-root UID/GID `10001`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, loopback-only ports; strict CSP + Jinja2 auto-escaping + HTMX `allowEval: false`; OWASP CSV formula neutralization (`= + - @ \t \r \n`); least-privilege `accessproof-inventory` client verified `403` on writes. |

## Phase 16 hardening improvements applied

1. **Enabled Ruff Bugbear (`B`) and Bandit security (`S`) lint rules** in [pyproject.toml](../pyproject.toml) across `app/`, `demo_resource_api/`, `scripts/` and `tests/`, and audited both lockfiles in `make security-check`.
2. **Removed runtime `assert` statements (`S101`)** in [app/persistence/repository.py](../app/persistence/repository.py) and [scripts/demo_scenarios.py](../scripts/demo_scenarios.py) so safety checks remain active under `python -O`.
3. **Bounded token, JWKS, write body and CLI stdin sizes** (`MAX_BEARER_TOKEN_BYTES`, `MAX_JWKS_BYTES`, `MAX_WRITE_BODY_BYTES`, `MAX_AUDIT_ENVELOPE_BYTES`).
4. **Added default HTTP security headers middleware** to both [demo_resource_api/main.py](../demo_resource_api/main.py) (`Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`) and [app/main.py](../app/main.py).
5. **Hardened HTMX client configuration** via `<meta name="htmx-config" content='{"allowEval":false,"allowScriptTags":false,"includeIndicatorStyles":false,"selfRequestsOnly":true}'>` in [app/templates/base.html](../app/templates/base.html).
6. **Added symlink rejection** in [app/persistence/engine.py](../app/persistence/engine.py) for SQLite database files and `-wal`/`-shm` sidecars.
7. **Fixed explicit `snapshot_id` handling in `record_incomplete_snapshot`** in [app/persistence/repository.py](../app/persistence/repository.py).
8. **Percent-encoded finding deep-link query parameters** via `urllib.parse.urlencode` in [app/dashboard_findings.py](../app/dashboard_findings.py).

## Dependency and supply-chain audit

| Artifact | Verification method | Phase 16 result |
|---|---|---|
| `requirements.lock` (28 runtime packages) | `pip-audit --require-hashes --no-deps` + in-container `pip check` | **0 known vulnerabilities**, 0 broken requirements |
| `requirements-dev.lock` (59 combined packages) | `pip-audit --require-hashes --no-deps` + host `pip check` | **0 known vulnerabilities**, 0 broken requirements |
| `app/static/vendor/` (`htmx.org@2.0.11`, `chart.js@4.6.3`) | Locally vendored, SHA-512 integrity verified at install, zero external CDNs | Verified (see `THIRD_PARTY_NOTICES.md`) |
| Container base images | Digest-pinned `python:3.12.16-slim-bookworm@sha256:...` & `keycloak:26.8.3@sha256:...` | Verified |

## Residual risks and owner dispositions

| Risk / Limitation | Disposition | Rationale |
|---|---|---|
| Local HTTP (non-TLS) on `127.0.0.1` and Keycloak `start-dev` | **Accepted for isolated V1.0 lab** | Strictly loopback-bound inside an isolated VM with synthetic identities only; production deployment is explicitly out of scope for V1.0 and would require TLS, production Keycloak and hardened external DB. |
| Dashboard has no operator login | **Accepted for isolated V1.0 lab** | Bound exclusively to `127.0.0.1:8000` and strictly read-only over sanitized SQLite records (no write/mutation endpoints). |
| `StarletteDeprecationWarning` (`TestClient` with `httpx`) and `pip-audit` `--no-deps` advisory | **Accepted (nonblocking)** | Upstream informational warnings only; HTTPX remains on the approved stack and `--require-hashes` enforces full pinned integrity. |
| Ubuntu AppArmor `userns` restriction in unconfined agent shells | **Accepted (environment boundary)** | Never weaken `chromium_sandbox=True` or alter host AppArmor; full Playwright Chromium browser suites execute cleanly from the owner's VS Code terminal (`code` AppArmor profile). |
| Static analysis exceptions (`# noqa: S506` in `app/policy.py`, `S603/S607` in `scripts/`) | **Reviewed and accepted** | `_PolicyLoader` subclasses `yaml.SafeLoader`; `scripts/` invoke fixed local CLI commands with `shell=False` and static arguments only. |
