# Automated authorization testing

Phase 7 implements the native, in-memory `AuthorizationEngine` in
[app/authorization.py](../app/authorization.py). It connects the independently reviewed
policy, normalized identity inventory, real browser authentication and protected resource API.

Authentication answers **who is asking**. Authorization answers **whether that identity
may perform this operation**. The engine compares what the policy says should happen
with the API's actual response. It never uses the policy to grant access inside the API.

## Run the baseline

Use the existing project-local Python 3.12 environment and Playwright browser. Start the
laboratory using `make keycloak-up` and `make up` as documented in the README. No dependency
upgrade or new browser installation is needed on the validated VM.

The engine's Python interface can execute a baseline without writing a report or database:

```bash
PLAYWRIGHT_BROWSERS_PATH="$PWD/tmp/playwright-browsers" .venv/bin/python - <<'PY'
from pydantic import SecretStr
from app.authentication import KeycloakAuthentication
from app.authorization import AuthorizationEngine
from app.policy import load_policy
from app.providers.keycloak import KeycloakConnector, KeycloakSettings
from scripts.keycloak_lab import BASE_URL, local_credentials

policy = load_policy()
credentials = local_credentials()
inventory = KeycloakConnector(
    KeycloakSettings(internal_url=BASE_URL),
    SecretStr(credentials["inventory_secret"]),
).collect()
passwords = {
    name: SecretStr(value)
    for name, value in credentials["employee_passwords"].items()
}
run = AuthorizationEngine(KeycloakAuthentication()).run(policy, inventory, passwords)
print(f"Passed: {run.passed}; cases: {len(run.results)}; issues: {len(run.issues)}")
for result in run.results:
    print(result.case.identity, result.case.operation.id, result.case.expected,
          result.observed, result.http_status, result.verdict)
raise SystemExit(0 if run.passed else 1)
PY
```

This selects only the inventory credential for inventory collection, then employee
passwords for authentication. Administrative credentials are never passed to the engine.
Do not print the credential dictionary or transient bearer headers. Stop the Python
services with `make down` after use; named volumes remain intact.

## Execution and evidence

`run(policy, inventory, passwords)` validates identity resolution before any login or
resource request. Invalid or incomplete scope raises `PolicyError`; provider inventory
failure must abort collection and must not be replaced with an empty inventory.

The engine runs sequentially in stable policy/catalog order. Each employee authenticates
once through the Phase 5 context manager. Its verified username and subject must match
the resolved inventory identity before sending any request. All eight operations use that
employee's short-lived access credential. The authentication context logs out after use.
Anonymous uses a separate fresh HTTP client, with no employee session or authorization
header. Cookie jars are cleared before and after every request, including within a group.

The default target is `http://127.0.0.1:8001`. `AuthorizationSettings` permits only an explicit
HTTP IPv4 loopback origin/port, with no user information, path, query or fragment. A custom
port is for the owner's authorized local resource instance. The engine cannot target public
hosts or follow redirects. HTTPX uses explicit five-second I/O timeouts, disabled environment
proxies, no automatic retries and bounded response parsing (64 KiB by default). These are
per-I/O timeouts, not a hard deadline for an entire audit. POST requests send only the fixed
synthetic `{"reference": "demo"}` input. The existing API writes are stateless simulations.

Every `CaseResult` contains the resolved expected case, observation, comparison verdict,
allowlisted evidence code, HTTP status when available, request-attempt flag, UTC observation
time and elapsed milliseconds. Raw headers, cookies, response bodies, redirect locations,
passwords, tokens and exception text are excluded. Results identify a method/path through
the reviewed operation catalog, so a reviewer can repeat the case without storing credentials.

An `AuthorizationRun` holds 48 case results, a unique run ID, UTC run times, target origin,
reviewed policy version, SHA-256 digest of the normalized policy model JSON and sanitized
session issues. The digest identifies the policy model used; whitespace/comments in the YAML
are excluded, while row/list ordering remains significant. This is in-memory reproducibility
metadata; immutable persisted audit history is not implemented in Phase 7.

## Classification

| Response or failure | Observation | Comparison behavior |
|---|---|---|
| 200 with JSON object, matching operation ID and a `data` object | `allowed` | Match an expected allow; otherwise `unexpected_allow`. |
| Authenticated 403 with the documented denial body | `denied` | Match an expected deny; otherwise `unexpected_deny`. |
| Anonymous 401 with the documented body and Bearer challenge | `anonymous_rejected` | Match the anonymous expected deny. |
| Authenticated 401 with that body/challenge | `authentication_failed` | Error, even when policy expects deny. |
| 5xx | `infrastructure_error` | Error; never successful denial. |
| Timeout, connection/protocol/read failure | `infrastructure_error` | Error; retain available HTTP status if headers arrived. |
| Redirect, unexpected status, malformed/mismatched or oversized response | `unexpected_response` | Error; never successful denial. |
| Anonymous 403 | `unexpected_response` | Error: the API contract requires missing identity to be rejected with 401. |
| Missing credential, failed/expired login or inventory/session identity mismatch | `not_executed` | Error; no anonymous fallback and no fabricated HTTP outcome. |

Oversized bodies and stream failures take precedence over HTTP status classification.

Valid denial and authentication-rejection bodies/challenges must match the independent API
contract. Response content must be JSON. A login page returning 200 or an unknown endpoint
returning 404 therefore cannot be mistaken for an allow or a successful deny.

A failed login leaves eight explicit unexecuted error results, while other identities and
anonymous continue. Token expiration during an identity's group preserves measured results
and marks remaining unavailable requests unexecuted. Logout failure retains the actual
measured cases and adds a `cleanup_failed` run issue. A run passes only with exactly 48
matching results and no session issues. `all_cases_attempted` means requests were attempted;
it does not mean they succeeded or received an HTTP response.

## Validation and phase boundary

```bash
.venv/bin/python -m pytest tests/unit/test_authorization_engine.py -q
ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 ACCESSPROOF_BROWSER_TEST=1 make test
make lint
make config
make security-check
```

Unit tests mock HTTP transport and authentication. They exercise the complete matrix,
unexpected allow/deny, authentication failures, response contracts, infrastructure errors,
credential isolation, logout/expiration and redaction. Live tests in
`tests/integration/test_live_authorization.py` use real inventory, sandboxed Chromium,
Keycloak tokens and the independently deployed API for all 48 cases. A second live test
reserves a non-listening loopback port and proves that all 48 connection failures remain
errors. No live realm permission or API authorization rule is changed for discrepancy tests.

This worker runs natively alongside the Phase 5 browser worker. It is intentionally excluded
from Docker images, which do not include Playwright. Existing container boundaries remain
unchanged. `AuthorizationRun` objects can now be persisted durably with the Phase 8
[database persistence layer](PERSISTENCE.md); no public endpoint, report export, dashboard,
policy editor or remediation is included.
