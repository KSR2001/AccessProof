# Real synthetic identity authentication

Phase 5 provides the AccessProof native browser authentication worker. It uses real Keycloak employee logins with OpenID Connect Authorization Code and PKCE, verifies the issued tokens, and makes a short-lived access credential available inside a Python context manager for subsequent authorization tests.

## Run the worker

From the repository root, use the existing Python 3.12 virtual environment and the updated hash-pinned development dependencies. The Playwright browser is installed into the ignored project-local `tmp/playwright-browsers` directory.

```bash
.venv/bin/python -m pip install --require-hashes --only-binary=:all: -r requirements-dev.lock
make browser-install
make keycloak-up
make build
make up
make authenticate
```

The native worker runs on the VM so Chromium can reach the registered loopback browser issuer and callback. It uses Playwright 1.66.1 with the matching Chromium 161.0.8219.4 headless shell, Chromium sandbox enabled, and a fresh non-persistent browser context for each employee. The validated VM already provides the necessary browser libraries. If another VM lacks those libraries, the owner may review the [official installation requirements](https://playwright.dev/python/docs/browsers) and install the reported system dependencies. Preserve host sandbox and security settings.

The command reads the existing owner-only synthetic credentials file through the host helper and selects the five employee passwords. It prints only each fictional employee's authentication and cleanup result. It exits with failure if any employee cannot authenticate or complete session cleanup. The browser package is in the host development lock; the Docker images continue to use their existing runtime lock. `PLAYWRIGHT_BROWSERS_PATH` may be set to another approved local browser installation path. `ACCESSPROOF_AUTH_FLOW_TIMEOUT_SECONDS` can adjust the authorization deadline (default 45 seconds).

Use the code interface in the native Python environment when authorization tests need an employee credential. Pass the synthetic password as a Pydantic `SecretStr`, then use `KeycloakAuthentication.authenticate(username, password)` as a context manager. Its `AuthenticatedSession.authorization_headers()` method returns a transient bearer header while the context is active and the access token has not expired. The session exposes the verified username, subject and expiration time. Do not copy the header into logs, stored results or command arguments. Closing the context invalidates the session object's credential and logs out the Keycloak session using its refresh token.

## OIDC flow and security properties

Authentication establishes which identity is requesting access. The identity provider issues a signed access token that a separate application can use for authorization. Proof Key for Code Exchange (PKCE) binds the authorization code to the same worker that started the login.

1. Fetch discovery metadata from the fixed local realm and verify the exact issuer, authorization, token, logout and signing-key endpoints. Require advertised S256 PKCE and authorization-response issuer support.
2. Generate a fresh random state, nonce and 64-character PKCE code verifier in memory. Compute the S256 challenge using standard SHA-256 and base64url encoding. The browser receives the challenge, state and nonce; the private verifier is reserved for the token exchange.
3. Launch a sandboxed headless Chromium process with a fresh isolated context. Navigate to the provider login form, check the realm origin and form action before filling synthetic credentials, and require a successful registered callback response. The context restricts routed requests to the local provider and exact callback, blocks service workers and disables downloads. Browser credentials and cookies remain scoped to that temporary context.
4. Observe the actual redirect to `http://127.0.0.1:8000/auth/callback`. Require an exact callback address, a matching state and issuer, a single nonempty authorization code and an unexpired transaction. Reject duplicates, OAuth errors, unexpected token parameters and fragment-based responses.
5. Send the one-time authorization code and original verifier to Keycloak's token endpoint with the registered public client ID and redirect URI. Keycloak enforces the PKCE binding. No client secret or employee password is sent during this exchange.
6. Retrieve the trusted realm JWKS and validate the RS256 signatures, exact issuer, required time claims, subject, authorized party and audience of both tokens using PyJWT with cryptography. Verify `ID`/`Bearer` token types. The ID token must match the request nonce and authenticated username, and the access token must target the resource API and match the same identity subject and username. Verify `at_hash` if present.
7. Yield the short-lived access credential in memory. After use, end the Keycloak session with its transient refresh token and invalidate the local session. Browser contexts and processes close on success or error.

The callback endpoint returns a fixed acknowledgment with no-store, no-referrer and restrictive content security headers. It never echoes its query parameters. The worker performs the security decisions against its own transaction before exchanging a code. The deployed application's HTTP access logs are disabled to keep authorization codes out of request logs. If launching the application natively, use Uvicorn's `--no-access-log` option as well.

| Trust coordinate | Fixed local value |
|---|---|
| OIDC issuer | `http://127.0.0.1:8080/realms/accessproof-demo` |
| Public client ID and ID token audience | `accessproof-browser` |
| Access token audience | `accessproof-resource-api` |
| Redirect URI | `http://127.0.0.1:8000/auth/callback` |
| Allowed signing algorithm | `RS256` |
| PKCE method | `S256` |

## Failure handling

| Error category | Outcome |
|---|---|
| `credentials_rejected` | The provider explicitly rejected the synthetic login or required credentials were missing. |
| `invalid_callback` | The callback target, state, issuer, code or response structure failed validation. |
| `expired` | The authorization deadline or validated access token expired, or the access context was closed. |
| `token_rejected` | Keycloak denied the exchange or issued credentials failed signature/claim validation. |
| `protocol_error` | The login, discovery or token response was unexpected. |
| `unavailable` | The provider, signing keys or callback was unavailable. |
| `browser_unavailable` | The browser failed or sensitive debug logging was enabled. |
| `cleanup_failed` | Keycloak logout failed after token acquisition. |

These categories describe authentication and infrastructure outcomes independently of the resource API's access decisions. The worker uses bounded HTTP and browser timeouts, redacted errors, no traces, screenshots, HAR files or storage-state exports, and no refresh-token renewal. Successful and validated-token error paths attempt logout. Incomplete authorization attempts that never return a refresh credential remain subject to Keycloak's server-side session deadlines. Previously copied JWTs may remain usable at the independent resource API until expiration because that service verifies tokens locally. The session API is therefore intended for immediate, in-context use only.

## Validation

```bash
ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 ACCESSPROOF_BROWSER_TEST=1 make test
make lint
make config
make security-check
```

The new live integration suite logs in all five synthetic employees through actual Chromium sessions with valid PKCE and compares their signed token subjects with the real inventory IDs. Each access token succeeds against the deployed directory resource. Keycloak UserInfo rejects each token after its session is logged out. Separate live tests reject an incorrect password, an incorrect verifier and replay of an already exchanged code. Unit tests cover state and callback validation, expired attempts and tokens, signed claim and signature failures, malformed responses, cleanup and secret redaction. The Phase 3 48-case authorization matrix and Phase 4 inventory tests remain in the full regression suite.

See [project status](PROJECT_STATUS.md) for measured results. The completed worker supplies authenticated credentials for the Phase 7 [authorization-testing engine](AUTHORIZATION_TESTING.md), which uses the independent Phase 6 policy. Audit persistence and interactive dashboard login remain later authorized phases.

References: [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html), [PKCE RFC 7636](https://www.rfc-editor.org/rfc/rfc7636.html), [Playwright Python browser installation](https://playwright.dev/python/docs/browsers).
