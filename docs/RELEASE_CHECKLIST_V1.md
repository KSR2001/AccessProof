# AccessProof V1.0 release-readiness checklist

This checklist maps every mandatory V1.0 Definition-of-Done requirement from [AGENTS.md](../AGENTS.md)
Section P to measured Phase 19 verification evidence. AccessProof V1.0 is a **local-first,
isolated IAM security validation laboratory**—not a production service.

## V1.0 Definition of Done verification

| # | Mandatory V1.0 criterion | Measured status | Verification evidence |
|---|---|---|---|
| 1 | Clean deployment through documented commands | **PASS** | `make check-env`, `make config`, `docker compose build --no-cache accessproof-app accessproof-resource-api` (~7s each from digest-pinned `python:3.12.16-slim-bookworm` + hash-pinned `requirements.lock`), `docker compose up -d --force-recreate --wait` (both healthy in `6.1s`), loopback health `200`, in-container `pip check` clean, and `make inventory` live (`5` identities, `9` roles, `5` groups). |
| 2 | Real Keycloak integration with 5 synthetic identities, 6 business roles & 8 protected API operations | **PASS** | `make keycloak-check` and `tests/acceptance/test_v1_acceptance.py::test_dod_01_deployed_services_and_real_keycloak_inventory` verified `alice`, `bob`, `charlie`, `david`, `emma`, 6 custom business roles (+ 3 built-in), 5 department groups, and 8 independent operations on `127.0.0.1:8001`. |
| 3 | All 48 secure baseline authorization tests pass, including anonymous cases (19 allow / 29 deny) | **PASS** | `test_dod_02_all_48_secure_baseline_authorization_cases_pass` verified **19 allowed (`HTTP 200`)**, **21 authenticated denials (`HTTP 403`)**, and **8 anonymous rejections (`HTTP 401` + `WWW-Authenticate: Bearer`)** against the deployed resource API. |
| 4 | Excessive permissions, application authorization misconfigurations & incorrect denials detected | **PASS** | `make test-acceptance` and `scripts/demo_scenarios.py` verified `excessive-iam` (2 excessive allows + 2 drift additions), `api-over-permissive` (3 excessive allows, 0 IAM drift), and `api-incorrect-deny` (1 incorrect denial, 0 IAM drift). |
| 5 | Direct & inherited roles distinguishable; permission history, drift detection & audit history work | **PASS** | Verified `1 direct · 4 group · 10 composite` provenance paths, snapshot timeline (`complete` vs. `incomplete` guard), exact `5` addition / `5` removal drift events with `0` net drift, and multi-run historical switching in `/dashboard/inventory`, `/dashboard/matrix`, and `/dashboard/drift`. |
| 6 | Findings contain reproducible evidence; CSV and JSON reports work | **PASS** | Verified deterministic `evidence_reference` links, structured JSON (`schema_version = "1.0"`), RFC 4180 formula-safe CSV (`findings.csv`, `results.csv`) with OWASP `= + - @ \t \r \n` neutralization, and hardened download headers (`CSP: default-src 'none'`, `Content-Disposition: attachment`). |
| 7 | Invalid access tokens rejected; automated tests pass | **PASS** | Missing, malformed, tampered-signature, expired, wrong-issuer, wrong-audience (inventory), ID-token, `alg: none`, HS256-downgraded, and oversized (>16 KiB) tokens rejected `HTTP 401`; unreachable API yields 48 `infrastructure_error` findings (never denials). `make test-acceptance`: **4 passed**; full owner-verified Chromium + live suite: **487 passed, 0 failed, 0 skipped** (95.35s); offline suite: **433 passed, 0 failed**. |
| 8 | Sensitive authentication data excluded from reports & repository | **PASS** | Export secret guard rejects JWT/Bearer/cookie/password patterns; raw SQLite byte scans confirm zero secrets/JWTs; repository-wide scan verified **0 secret hits** across all non-ignored files (`credentials.json` mode `0o600`); `.gitignore` verified for `.venv`, `tmp`, `infrastructure/keycloak/local/credentials.json`, `.sqlite3`, and `.env`. |
| 9 | Security hardening, static lint & dependency audit pass | **PASS** | `make lint` (`ruff` `E, F, I, UP, B, S`): **0 issues**; `make security-check` (`pip-audit --require-hashes --no-deps`): **0 known vulnerabilities** across `requirements.lock` (28 packages) and `requirements-dev.lock` (59 packages); all containers verified non-root, `capDrop=[ALL]`, `no-new-privileges:true`, loopback-only. |
| 10 | Documentation complete & secure baseline restored after demonstrations | **PASS** | Complete learner, user, architecture, threat-model, security-testing, limitations and demo docs verified with **0 broken relative links**; `make keycloak-check` confirmed exact baseline restoration; Python services cleanly stopped (`Exited (0)`). |

## Owner manual release actions (Git & GitHub)

Per [AGENTS.md](../AGENTS.md) Section C, all Git and GitHub release operations belong exclusively
to the repository owner. Follow these steps from your VS Code terminal when ready:

### 1. Recommended final full 487-test Chromium browser verification
```bash
source .venv/bin/activate
make up && ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 ACCESSPROOF_BROWSER_TEST=1 make test && make down
```
This executes all **487** tests, including the 13 sandboxed Playwright Chromium OIDC PKCE tests
that are skipped in unconfined agent shells due to Ubuntu AppArmor user-namespace policy.

### 2. Inspect working tree and verify no ignored artifacts are staged
```bash
git status
git config --local --list
```
Verify that `infrastructure/keycloak/local/credentials.json`, `.venv/`, `tmp/`, and `.env` do
**not** appear in `git status`.

### 3. Stage, commit, push, and optionally tag V1.0
```bash
git add .
git status   # Final sanity check of staged files
git commit -m "Release AccessProof V1.0 — local IAM security validation framework"
git tag -a v1.0.0 -m "AccessProof V1.0 portfolio release"
git push origin main --follow-tags
```

*(Non-production notice: AccessProof V1.0 is designed and tested strictly as a local-first VM
security validation laboratory. See [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) and
[THREAT_MODEL.md](THREAT_MODEL.md).)*
