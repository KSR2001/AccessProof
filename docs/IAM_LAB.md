# AccessProof synthetic IAM laboratory

Phase 2 provides a working, VM-local Keycloak 26.8.3 identity provider for AccessProof Demo Corporation. Phase 3 adds the independently protected resource API, which accepts verified access tokens and checks effective realm roles. Phase 4 adds the AccessProof read-only realm inventory connector. The web application exposes identification and liveness, while the local `make inventory` command collects normalized identity relationships. Phase 5 provides a real Chromium OIDC worker for all five employees. Phase 6 adds an independent reviewed expected policy; Phase 7 adds native real authorization testing; Phase 8 adds durable SQLite/SQLAlchemy persistence for snapshots, audit runs, authorization results and findings/drift relationships. Core integration testing, findings/drift computation engines, dashboard and exports are later milestones.

## Start and inspect the laboratory

From the repository root with the documented Python 3.12 development environment and authorized local Docker access:

```bash
make keycloak-up
make keycloak-check
```

The setup uses `infrastructure/keycloak/accessproof-demo-realm.json`, a sanitized realm template, and `scripts/keycloak_lab.py`. On first use the script creates unique synthetic credentials, starts the pinned Keycloak container, creates the realm and its mappings, verifies the local operator and inventory account, and removes the temporary bootstrap administrator service account. It then recreates Keycloak without bootstrap credentials and validates the persisted realm. Later runs start and verify the existing realm without resetting passwords, mappings or data. A baseline mismatch is reported for owner review.

The validated baseline uses Keycloak at `http://127.0.0.1:8080` and the registered application callback at `http://127.0.0.1:8000/auth/callback`. Use the default local ports for this configuration. Keycloak runs in development mode with its separate named `keycloak-data` volume and file-backed development database. It is profile-gated and requires explicit startup. Stop it with `make keycloak-down` when finished; the realm and data remain persistent.

### Inspect the admin console

Inside the VM, open [the Keycloak admin console](http://127.0.0.1:8080/admin/master/console/). The dedicated local operator username is `accessproof-admin` in the `master` realm. Retrieve its generated `admin_password` from the local ignored file `infrastructure/keycloak/local/credentials.json`. Select the `accessproof-demo` realm in the console to view the employees, groups, roles and clients. The local file also holds the independent synthetic employee passwords and inventory client secret; keep it private. Do not copy its values into tickets, logs, screenshots or Git. It is created with mode 0600 and its directory is restricted to the owner.

The administrative operator exists in the `master` realm. Its privileges are used for setup and operator inspection. The business administrator David is a distinct identity in the demo realm and holds no Keycloak management permission.

## Identity and role baseline

A realm isolates identity configuration. A user is an identity, a role represents a named authorization capability, and a group lets its members inherit assigned roles. A composite role includes other roles. Effective roles are the result of these direct and inherited relationships.

| Synthetic identity | Department group | Direct business role | Effective business roles |
|---|---|---|---|
| alice (HR Manager) | Human Resources | — | `employee`, `hr-manager` |
| bob (Accountant) | Finance | — | `employee`, `finance-user` |
| charlie (Developer) | Engineering | — | `employee`, `developer` |
| david (Administrator) | Administration | `administrator` | `employee`, `hr-manager`, `finance-user`, `developer`, `administrator` |
| emma (Intern) | Interns | — | `employee`, `intern` |

| Business realm role | Included composite roles | Assignment |
|---|---|---|
| `employee` | — | Base role inherited from other business roles |
| `hr-manager` | `employee` | Human Resources group |
| `finance-user` | `employee` | Finance group |
| `developer` | `employee` | Engineering group |
| `intern` | `employee` | Interns group |
| `administrator` | `hr-manager`, `finance-user`, `developer` | Direct assignment to David |

Administration membership establishes David's department while his administrator role is direct, providing a contrasting provenance example. Keycloak also has built-in realm roles such as default roles, offline access and UMA authorization; the six roles above are the custom business roles under test. Employee identifiers and example.com addresses are fictional. The independent expected access matrix remains in [PROJECT_PLAN.md](PROJECT_PLAN.md) and is implemented independently in Phase 6 as [reviewed YAML](../policies/baseline.yaml); see the [policy guide](EXPECTED_POLICY.md).

## OIDC clients and trust boundaries

| Client ID | Mode | Responsibility |
|---|---|---|
| `accessproof-browser` | Public, Authorization Code with required PKCE S256 | Synthetic employee sign-in, exact local callback, explicit business role scope and resource API audience. Password and implicit grants are disabled. |
| `accessproof-resource-api` | Bearer-only resource audience | Identifies the intended protected API. Interactive and service-account grants are disabled. |
| `accessproof-inventory` | Confidential service account, client credentials | Read users, groups, roles, membership and mappings. No interactive grants or full scope. |

The read-only inventory service account is assigned only `realm-management` roles `view-users` and `view-realm`, together with the necessary explicit role scope. Keycloak inherits `query-users` and `query-groups` from `view-users`. The dedicated `kc-admin-api` client scope supplies the Admin REST API audience required by Keycloak 26.8.2 and later. It is assigned only to the inventory client among the three lab clients. Real Admin REST API reads succeeded, a user creation request was rejected with HTTP 403, and access to the master realm was rejected with HTTP 403. The browser client's token is scoped to the resource API and business roles, excluding management privileges. Phase 4 also verified that the same limited inventory account is forbidden from client-management enumeration and that its normalized realm-role inventory matches the actual configured memberships and effective roles. See the [identity inventory guide](IDENTITY_INVENTORY.md).

| Endpoint purpose | Verified value |
|---|---|
| Stable OIDC issuer | `http://127.0.0.1:8080/realms/accessproof-demo` |
| VM discovery | `http://127.0.0.1:8080/realms/accessproof-demo/.well-known/openid-configuration` |
| Internal provider address | `http://accessproof-keycloak:8080` |
| Internal signing keys | `http://accessproof-keycloak:8080/realms/accessproof-demo/protocol/openid-connect/certs` |
| Registered callback | `http://127.0.0.1:8000/auth/callback` |

Keycloak uses a fixed public hostname and dynamic backchannel routing. Actual discovery from the application container returned the canonical public issuer, public authorization endpoint, internal token endpoint and internal signing-key URL. The internal signing keys matched the public key IDs, and a client credentials token obtained using the internal endpoint successfully read the employee inventory. The deployed resource API verifies this exact issuer, the API audience, token signatures and required time claims using the trusted internal signing-key URL. See [resource API verification and operation rules](RESOURCE_API.md).

## Validation and limitations

The existing setup verification conducts five local Authorization Code with PKCE smoke flows against the Keycloak login form. Each token was accepted by Keycloak's UserInfo endpoint and its business roles, issuer and API audience checked for configuration evidence; each smoke session was logged out. A request missing PKCE was rejected. The temporary HTTPX client models browser cookie behavior only for the fixed loopback origin; it retains cookies in memory and does not change Keycloak cookie or token verification settings. Phase 5 adds the separate AccessProof authentication engine using actual sandboxed Chromium, the registered callback handler, and independently validated ID and access tokens. See the [real synthetic authentication guide](AUTHENTICATION.md).

To run all foundation, Keycloak, resource API, identity inventory and browser integration tests while the local services are available:

```bash
make browser-install
make keycloak-up
make build
make up
ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 ACCESSPROOF_BROWSER_TEST=1 make test
make lint
make security-check
make down
make keycloak-down
```

Keycloak remains an isolated synthetic development laboratory. Only the VM loopback port 8080 is published; its management health port 9000 and HTTPS port 8443 are not published. Independent resource authorization testing is confined to this local synthetic laboratory. Phase 3 verified all 48 planned resource-service cases using actual Keycloak tokens and anonymous requests.

Official references: [Keycloak administration guide](https://www.keycloak.org/docs/latest/server_admin/), [administrative API audience change](https://www.keycloak.org/docs/latest/upgrading/), [hostname configuration](https://www.keycloak.org/server/hostname), [temporary administrator bootstrapping](https://www.keycloak.org/server/bootstrap-admin-recovery).
