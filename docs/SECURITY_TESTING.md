# Security testing guide

AccessProof distinguishes clearly between **offline mocked unit tests**, **live local service
integration tests**, **native Chromium browser tests**, and **release-level V1.0 acceptance tests**.
No unexecuted test is ever claimed as passing, and infrastructure errors never count as access
denials.

## Test pyramid and commands

| Tier | Command | Requirements | What it verifies |
|---|---|---|---|
| **Offline unit & static suite** | `make test` | `.venv` only (containers may be stopped) | Policy parsing & completeness (99 cases), mocked authorization verdicts (61), resource JWT/RBAC crypto & negatives (53), Keycloak connector pagination/cycles (34), persistence constraints/transactions (31), findings/CSV formula defense/secret guard (32), dashboard/XSS/HTMX/drift/matrix/inventory views, Phase 16 hardening bounds & symlink refusal (9), Compose security boundaries (6). |
| **Live non-browser suite** | `make up && ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 make test` | Running Keycloak + both Python containers | All offline unit tests **plus** live Keycloak discovery/least-privilege, deployed resource API 48-case matrix & negative tokens, live read-only inventory, live container SQLite persistence, live dashboard/export reconciliation, controlled live drift + restore, all 5 controlled cybersecurity scenarios, and the V1.0 acceptance suite. |
| **Full suite (incl. Chromium)** | `make up && ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 ACCESSPROOF_BROWSER_TEST=1 make test` | Running services + VS Code / desktop terminal permitting Chromium userns | Everything above **plus** all 13 live Playwright sandboxed Chromium OIDC PKCE login, wrong-password, PKCE-mismatch, code-replay, and end-to-end browser pipeline tests. |
| **Core pipeline suite (Phase 9)** | `make test-core-integration` | Running services + Chromium | 6 end-to-end scenarios integrating Keycloak, inventory, policy, authentication, resource API and container-volume persistence. |
| **V1.0 Acceptance suite (Phase 17)** | `make test-acceptance` | Running Keycloak + both Python containers | Release-level Definition-of-Done verification: 5-user/6-role/15-path inventory, exact 48 baseline cases (19 allow / 21 auth 403 / 8 anon 401), negative tokens, 48-case unreachable infrastructure error check, all 5 misconfiguration/drift scenarios, all 5 dashboard views, secret-free JSON/CSV exports & baseline restore. |
| **Static security & style lint** | `make lint` | `.venv` | Ruff `E`, `F`, `I`, `UP`, `B` (Bugbear), and `S` (Bandit security checks) across `app`, `demo_resource_api`, `scripts`, and `tests`. |
| **Dependency vulnerability audit** | `make security-check` | `.venv` | `pip-audit --require-hashes --no-deps` against **both** `requirements.lock` (28 runtime packages) and `requirements-dev.lock` (59 dev/runtime packages). |
| **IAM baseline verification** | `make keycloak-check` | Running Keycloak | Verifies PKCE enforcement, 5 synthetic employees, 6 business roles, 5 groups, read-only inventory `403` on writes & `master` realm, and OIDC token issuance. |

## Negative security cases verified

1. **JWT & Resource API (`test_resource_security.py`, `test_resource_api.py`, `test_security_hardening.py`):**
   - Missing, duplicate, malformed, and oversized (>16 KiB) `Authorization` headers → `401`.
   - Expired tokens, missing `exp`/`iat`/`sub`/`iss`/`aud`/`typ`, wrong issuer, wrong audience
     (including inventory service-account token), ID token, `alg: none`, HS256 downgrade, forged
     RS256 signature, unknown `kid`, and non-integer time claims → `401`.
   - Unreachable or oversized (>256 KiB) JWKS endpoint → fails closed with `503`.
   - Oversized (>4 KiB) or invalid POST JSON body → `422` without echoing submitted input.
2. **Policy & YAML safety (`test_policy.py`):**
   - Missing, duplicate, conflicting, or unknown operations/identities, YAML aliases, merge keys,
     duplicate mapping keys, unsafe tags, and oversized (>64 KiB) files → rejected with generic
     redacted `PolicyError`.
3. **Authorization verdicts & persistence invariants (`test_authorization_engine.py`, `test_persistence.py`):**
   - Authenticated `401`, timeouts, `5xx`, redirects, malformed/oversized responses, and failed
     logins are classified as `error` / `not_executed` and blocked at the SQLite `CHECK` constraint
     level from ever being saved as `passed=1` or `verdict='match'`.
   - Incomplete snapshots cannot be linked to audit runs or used for drift comparisons.
   - Symlinks for SQLite DB files or `-wal`/`-shm` sidecars are rejected.
4. **Dashboard & export defenses (`test_dashboard*.py`, `test_findings_and_reporting.py`, `test_security_hardening.py`):**
   - Stored `<script>` and `<img onerror=...>` payloads are Jinja2 auto-escaped; Chart.js JSON
     escapes `<`, `>`, `&`, `\u2028`, `\u2029`; HTMX disables `eval` and inline `<script>` tags.
   - CSV cells neutralize spreadsheet formula triggers (`=`, `+`, `-`, `@`, `\t`, `\r`, `\n`, and
     leading-whitespace formulas) with a leading `'`.
   - Export secret guard rejects JWT shapes, `Bearer <token>`, `access_token`, `refresh_token`,
     `id_token`, `client_secret`, `Authorization:`, `Cookie:`, `Set-Cookie`, `password=`, and NUL
     bytes.
   - Template query links percent-encode special characters (`&`, `#`, `=`) in run and snapshot IDs.

## Measured Phase 17 baseline snapshot

- `make test-acceptance`: **4 passed, 0 failed** (14.76s).
- `ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 make test`: **474 passed, 0 failed, 13 existing browser tests skipped** (67.03s; **487** total when `ACCESSPROOF_BROWSER_TEST=1` is enabled in a VS Code terminal).
- Offline `make test`: **433 passed, 54 skipped, 0 failed** (6.67s).
- `make lint`: **All checks passed** (`E, F, I, UP, B, S`).
- `make security-check`: **0 known vulnerabilities** in both `requirements.lock` and `requirements-dev.lock`.
