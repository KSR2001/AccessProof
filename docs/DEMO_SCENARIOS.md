# Controlled cybersecurity demonstration scenarios

Phase 15 provides five reproducible, strictly local demonstration scenarios in
[scripts/demo_scenarios.py](../scripts/demo_scenarios.py) showing why organizations must verify
**expected policy**, **configured IAM permissions**, and **actual API authorization enforcement**
independently.

> **Laboratory safety boundaries:** Every scenario targets only `127.0.0.1` inside the isolated
> local VM using synthetic identities (`alice`, `bob`, `charlie`, `david`, `emma`). No external
> hosts are contacted, `demo_resource_api/` and `policies/baseline.yaml` are never modified, JWT
> signature/issuer/audience/expiration validation is never disabled, and every temporary Keycloak
> change is reverted inside a `try ... finally` block.

## Quick start

```bash
# Ensure Keycloak and both Python containers are running on loopback:
make keycloak-up
make up

# Run all 5 controlled scenarios (uses real Playwright browser logins on the VM):
make demo-scenarios

# Or run a single scenario (optional --pkce-direct uses verified RS256 OIDC PKCE without Chromium):
.venv/bin/python -m scripts.demo_scenarios run --scenario excessive-iam
.venv/bin/python -m scripts.demo_scenarios run --scenario api-over-permissive
.venv/bin/python -m scripts.demo_scenarios run --scenario api-incorrect-deny
.venv/bin/python -m scripts.demo_scenarios run --scenario permission-drift

# Explicitly restore and verify the exact baseline at any time:
make demo-restore
make keycloak-check
make down
```

To inspect the recorded scenarios interactively in the local dashboard, pass a local database path
or copy the scenario SQLite file, or view live baseline runs created via `make audit`.

## The five controlled scenarios and measured outcomes

| # | Scenario | Controlled change | Measured AccessProof detection | Restoration |
|---|---|---|---|---|
| 1 | `baseline` | Untouched local Keycloak + deployed `accessproof-resource-api` | **48 / 48 matched** (`19` allowed, `21` authenticated 403 denials, `8` anonymous 401 rejections), **0 findings**, **0 drift**, 48-row Results CSV & 0-row Findings CSV | Verified (`passed: true`) |
| 2 | `excessive-iam` | Temporarily grant direct `finance-user` role to `emma` (Intern) in local Keycloak | **2 drift additions** (`finance-user` direct + `employee` composite) and **2 Excessive Access findings** against the deployed API: `emma` on `finance.write` (`critical`) and `finance.read` (`high`), citing `finance-user (direct)` provenance | Direct role removed in `finally`, **2 drift removals**, **0 net drift**, post-restore 48/48 baseline **PASS** |
| 3 | `api-over-permissive` | Ephemeral loopback API (`127.0.0.1`) allows `employee` on `GET /resources/finance/reports` while Keycloak stays untouched and JWT verification remains intact | **0 permission drift** (IAM looks clean!) and **3 Excessive Access findings** (`high`): `alice`, `charlie` and `emma` on `finance.read`, while `anonymous` still receives `401` | Ephemeral server shut down in `finally`; deployed `127.0.0.1:8001` baseline **PASS** |
| 4 | `api-incorrect-deny` | Ephemeral loopback API (`127.0.0.1`) restricts `GET /resources/hr/records` to `administrator` only while Keycloak stays untouched | **0 permission drift** and **1 Incorrect Denial finding** (`medium`): `alice` denied (`HTTP 403`) on `hr.read`, citing `hr-manager (group: Human Resources)` provenance | Ephemeral server shut down in `finally`; deployed `127.0.0.1:8001` baseline **PASS** |
| 5 | `permission-drift` | Temporarily add direct `finance-user` role and `Human Resources` group membership to `emma` across snapshots | **5 exact drift additions** (`membership_added` + direct, group and composite role paths) | Both changes removed in `finally`, **5 exact drift removals**, **0 net drift**, post-restore 48/48 baseline **PASS** |

## Why these five scenarios matter in IAM security

- **IAM-only audits miss Scenarios 3 and 4:** If you only inspect Keycloak roles, `alice`,
  `charlie` and `emma` look correctly configured (`0` drift). Only real authorization testing
  against the protected API catches overly permissive (`api-over-permissive`) or overly strict
  (`api-incorrect-deny`) application rules.
- **API-only tests without an independent policy miss Scenario 2:** Because `emma` received a
  valid `finance-user` JWT from Keycloak, the resource API behaved consistently with the token.
  AccessProof's independent `policies/baseline.yaml` and snapshot provenance expose both the
  unauthorized access and the exact direct role assignment that caused it.
- **Snapshot diffing (Scenario 5) shows *how* permissions changed:** Provenance-aware drift
  distinguishes direct grants from group-derived and composite-inherited paths so reviewers can
  trace the exact source of privilege creep.

## Manual and automated baseline restoration

Every scenario automatically reverts temporary changes in `finally` and verifies the restored
baseline. If a local run is ever interrupted manually (for example with `Ctrl+C`), restore and
verify the exact baseline with:

```bash
make demo-restore
make keycloak-check
```

`make demo-restore` reconciles every synthetic employee's direct realm roles and group memberships
against the sanitized [realm baseline template](../infrastructure/keycloak/accessproof-demo-realm.json)
without deleting named volumes or resetting synthetic passwords, then executes the complete Phase 2
Keycloak verification suite.

## Automated tests

```bash
# Offline unit tests (verifies JWT enforcement on misconfigured demo APIs and loopback binding):
.venv/bin/python -m pytest tests/unit/test_demo_scenarios.py -v

# Live integration suite executing all 5 scenarios + secret-free SQLite check + baseline restore:
make up
ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 .venv/bin/python -m pytest -ra tests/integration/test_live_demo_scenarios.py
make keycloak-check
make down
```
