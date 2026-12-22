# Known limitations and non-production boundaries

AccessProof V1.0 is an **isolated, local-first IAM security validation laboratory and portfolio
project**. It is intentionally scoped for reproducible local verification—not production
deployment. This document clearly separates verified V1.0 capabilities from known limitations.

## Explicit non-production scope

| Area | V1.0 laboratory design | What production use would require |
|---|---|---|
| **Transport security** | Local HTTP on loopback (`127.0.0.1:8000`, `8001`, `8080`) inside an isolated VM | End-to-end TLS/HTTPS with managed certificates and HSTS |
| **Identity provider** | Keycloak 26.8.3 in `start-dev` mode with file-backed H2 storage (`keycloak-data` volume) | Production Keycloak with PostgreSQL, clustered HA, hardened reverse proxy, and formal secret management |
| **Provider coverage** | Keycloak only (behind the provider-neutral `InventoryProvider` boundary) | Additional connectors (e.g., Okta, Microsoft Entra ID, AWS IAM Identity Center) in future phases |
| **Database** | Embedded single-node SQLite (`WAL` mode) inside `accessproof-data` volume | Client-server RDBMS (e.g., PostgreSQL) for multi-user concurrency and retention management |
| **Dashboard access control** | Read-only console bound strictly to `127.0.0.1:8000` with no operator login | Operator authentication, RBAC for reviewers, audit logging, and CSRF protection for any future mutating actions |
| **Audit scope** | 5 synthetic employees, 6 business roles, 8 protected API operations (48 baseline cases), sequential execution | Larger policy catalogs, dynamic resource/ABAC attributes, multi-tenant pagination, and parallelized execution |
| **Remediation** | Read-only detection & reporting only (never mutates target IAM automatically) | Explicit human-approved IGA / ticketing workflows |

## Technical & environment limitations

1. **Synthetic laboratory proof, not exhaustive application assurance:** Passing all 48 baseline
   cases proves that the configured test matrix matches expected policy on those eight endpoints
   at audit time. It does not prove the absence of vulnerabilities outside the tested routes,
   business logic flaws, or undocumented endpoints.
2. **Realm-role inventory scope:** The Phase 4 Keycloak connector inventories all visible realm
   roles (6 custom business roles + 3 built-in realm roles) and reconciles effective realm-role
   inheritance. Client-role catalog enumeration is intentionally outside the least-privilege
   `accessproof-inventory` service account's permissions (verified `HTTP 403`).
3. **Playwright Chromium sandbox & Ubuntu AppArmor user namespaces:** On Ubuntu 26.04 with
   `kernel.apparmor_restrict_unprivileged_userns = 1`, Chromium's mandatory sandbox requires a
   permitted AppArmor profile (such as the VS Code terminal's `/etc/apparmor.d/code`). Unconfined
   automated shells skip the 13 `ACCESSPROOF_BROWSER_TEST=1` Playwright tests rather than weakening
   `chromium_sandbox=True` or altering host AppArmor settings.
4. **Read-only web dashboard:** Triggering audits (`make audit`) and controlled demonstrations
   (`make demo-scenarios`) happens through local CLI commands so credentials and Chromium remain
   outside the web container.
5. **Nonblocking upstream informational warnings:**
   - `StarletteDeprecationWarning` when `fastapi.testclient.TestClient` uses `httpx` (HTTPX remains
     on the approved dependency stack).
   - `pip-audit` advisory noting `--no-deps` is redundant alongside `--require-hashes`.
   - In-container `pip check` notice that `/home/<user>/.cache/pip` is disabled under the
     read-only container filesystem.

## Deferred future roadmap enhancements (post-V1.0)

Per [PROJECT_PLAN.md](PROJECT_PLAN.md), the following enhancements remain explicitly deferred until
separately authorized after V1.0 completion:
- Interactive identity relationship graph visualization
- PDF audit report generation
- Light/dark dashboard theme switcher
- Additional IdP connectors beyond Keycloak
- Scheduled local audits and CI/GitHub Actions integration
