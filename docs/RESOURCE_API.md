# Independent protected demonstration resource API

Phase 3 implements a separate FastAPI service that protects eight synthetic operations. It authenticates requests using real Keycloak access tokens and independently decides whether the requested operation is allowed. The AccessProof audit application and its expected policy are separate from this service.

## Run the service

From the repository root, with the documented Docker access and Python environment:

```bash
make keycloak-up
make build
make up
curl --fail --max-time 5 http://127.0.0.1:8001/api/v1/health
```

The resource API listens on VM loopback at `http://127.0.0.1:8001`. The two public endpoints, `GET /` and `GET /api/v1/health`, identify the service and report process liveness. A healthy process can still be unable to contact Keycloak.

An anonymous request to a protected endpoint must receive HTTP 401:

```bash
curl --include --max-time 5 http://127.0.0.1:8001/resources/directory
```

Use the integration tests below for authenticated requests. The Phase 3 regression tests obtain short-lived access tokens with the existing local Authorization Code and PKCE smoke flow. Phase 5 also exercises the actual Chromium authentication worker and proves each employee’s real access token succeeds at the deployed directory endpoint. Both use a transient bearer header and end authenticated test sessions. Tokens and credentials remain in memory during the tests. Do not copy tokens into shell commands, URLs or documentation.

## Resource contract

The API reads effective business **realm roles** from a validated token. A role is a named permission grouping. The application's own rules associate the appropriate roles with individual operations. In particular, the `intern` role permits reading the demo IT repository while deployment requires `developer`. The synthetic business administrator gains departmental access through Keycloak's composite role relationships. Each operation still checks its own role requirement.

| Operation | Method | Path | Permitted realm roles (any listed) |
|---|---|---|---|
| `directory.read` | GET | `/resources/directory` | `employee` |
| `hr.read` | GET | `/resources/hr/records` | `hr-manager` |
| `hr.write` | POST | `/resources/hr/records` | `hr-manager` |
| `finance.read` | GET | `/resources/finance/reports` | `finance-user` |
| `finance.write` | POST | `/resources/finance/transactions` | `finance-user` |
| `it.read` | GET | `/resources/it/repository` | `developer`, `intern` |
| `it.deploy` | POST | `/resources/it/deployment` | `developer` |
| `admin.read` | GET | `/resources/admin/settings` | `administrator` |

Every POST takes the same required JSON payload, `{"reference": "demo"}`. Other reference values and extra fields are rejected. The three writes each return a deterministic simulation acknowledgment and never make changes to real HR, financial, deployment or Keycloak data. Repeating an authorized write therefore produces the same result. GET operations return fixed fictional data.

Every successful operation returns HTTP 200 and a JSON object with an `operation` identifier and `data` object. For example, directory access returns:

```json
{
  "operation": "directory.read",
  "data": {"department": "Demo Corporation"}
}
```

| HTTP status | Meaning |
|---|---|
| 200 | Authentication and authorization succeeded and the operation completed. |
| 401 | Bearer token missing or invalid, with `WWW-Authenticate: Bearer`. |
| 403 | Valid access token without a required realm role. |
| 422 | Authorized write with an invalid synthetic input. |
| 503 | Trusted signing-key retrieval or the signing-key document failed. Verification could not establish identity. |

Authentication and role checks precede POST input validation. Unknown routes and unsupported methods receive standard HTTP 404 and 405 responses. Responses exclude JWT contents, credentials and submitted invalid input. A 503 or other unexpected error must be investigated as an inconclusive security test.

## Access-token verification and trust boundaries

A JSON Web Token (JWT) carries claims about an authenticated identity. Keycloak digitally signs it using a private key. The API obtains public signing keys (JWKS) from its configured provider endpoint and uses PyJWT with cryptography to verify that the token has a valid signature. It applies the following checks before using any role claim:

- Exactly one bearer authorization header, with a nonempty key ID and the explicitly allowed RS256 signing algorithm. The key must be published for signing by the trusted provider.
- Exact issuer (`iss`) match to the demo realm and the presence of the API's audience (`aud`). The audience identifies the service for which the access token was issued.
- Required expiration (`exp`), issuance time (`iat`), subject (`sub`) and Keycloak token type (`typ=Bearer`). Applicable not-before (`nbf`) claims are also checked. Numeric dates must be integers and no expiration leeway is configured.
- Roles are read only from `realm_access.roles` after all token checks succeed. Missing roles confer no permissions. Malformed role claims are rejected.

A token with a valid signature can still be unsuitable for the API, such as a token issued for the inventory service. Default-deny authorization then requires at least one role explicitly permitted for the requested resource. Role names supplied through request bodies, client-role claims or query parameters confer no permissions.

| Setting | Default laboratory value |
|---|---|
| Trusted issuer (`RESOURCE_API_ISSUER`) | `http://127.0.0.1:8080/realms/accessproof-demo` |
| Trusted JWKS URL in Docker (`RESOURCE_API_JWKS_URL`) | `http://accessproof-keycloak:8080/realms/accessproof-demo/protocol/openid-connect/certs` |
| Audience | `accessproof-resource-api` |
| Algorithm | `RS256` |

Compose sets the resource API issuer from `KEYCLOAK_ISSUER_URL` and constructs the JWKS URL from `KEYCLOAK_INTERNAL_URL` and `KEYCLOAK_REALM`. A native API process defaults to the loopback JWKS URL, using port 8080. The stable issuer is still the exact public realm URL inside Docker, where loopback identifies the resource container itself. The API uses the trusted operator-configured JWKS URL for current keys with a three-second HTTP timeout, no redirects and no environment proxies. It does not choose issuers or key locations based on token input. A failed key retrieval produces 503, and a token naming an unknown key in a valid key set produces 401. The Docker resource API disables request access logs so a token accidentally placed in a URL cannot be logged there.

The service needs no Keycloak administrative credential, client secret, audit policy, database or writable persistent volume. It uses only public signing keys and the caller's bearer token. This local HTTP laboratory is limited to synthetic identities and loopback-published services. The API validates JWTs locally and does not query session revocation on every call, so a previously issued token may remain usable until expiration; the lab issues short-lived access tokens.

## Repeat Phase 3 validation

```bash
make keycloak-check
ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 make test
make lint
make config
.venv/bin/python -m pip check
make security-check
```

The real integration suite independently encodes the reviewed [project plan](PROJECT_PLAN.md) matrix, calls the deployed API with all five real Keycloak employee tokens, and tests all eight anonymous cases. It also checks rejection of a real inventory token, a real ID token, a modified access-token signature and a malformed token. A separate probe inside the resource container checks a real issuer mismatch and an unavailable local JWKS endpoint against transient API instances. Unit tests use ephemeral RSA keys with mocked JWKS HTTP responses to verify signature and claims, explicit role checks, invalid input, repeatable writes and provider errors without altering the lab's Keycloak realm.

The validated Phase 3 matrix is 19 successes (200), 21 authenticated authorization denials (403) and 8 anonymous authentication rejections (401), for 48 expected outcomes. This is the independent resource-service integration check. Phase 6 separately implements the expected policy, and Phase 7 executes it through the native [authorization testing engine](AUTHORIZATION_TESTING.md). Persistence and the remaining audit pipeline are later phases. See [project status](PROJECT_STATUS.md) for measured test results.

Stop the two Python services with `make down`. Stop Keycloak separately with `make keycloak-down` when finished. Both commands preserve named volumes.

References: [PyJWT usage](https://pyjwt.readthedocs.io/en/latest/usage.html), [Keycloak administration guide](https://www.keycloak.org/docs/26.8.0/server_admin/).
