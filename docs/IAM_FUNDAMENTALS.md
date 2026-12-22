# IAM and authorization security fundamentals

This guide explains the Identity and Access Management (IAM) concepts behind **AccessProof** in
straightforward language, using the project's fictional company—**AccessProof Demo Corporation**—
as a concrete learning laboratory.

## 1. Authentication vs. authorization

| Question | Concept | Protocol in AccessProof | Typical HTTP failure |
|---|---|---|---|
| **Who are you?** | **Authentication (AuthN)** | OpenID Connect (OIDC) Authorization Code + S256 PKCE | `401 Unauthorized` (`WWW-Authenticate: Bearer`) |
| **What are you allowed to do?** | **Authorization (AuthZ)** | OAuth 2.0 Bearer JWT + Role-Based Access Control (RBAC) | `403 Forbidden` |
| **Did the system fail to answer?** | **Infrastructure / Contract Error** | Timeouts, transport errors, `5xx` responses | `500`–`599` or network error (**never** counts as a denial) |

A common security mistake is treating any non-`200` status as "access denied." AccessProof keeps
these outcomes strictly separate:
- An **anonymous** caller sending no token must get **`401`** (authentication rejection).
- An **authenticated** employee lacking the required role must get **`403`** (authorization denial).
- An **authenticated** employee receiving **`401`** indicates an **authentication error** (e.g.,
  expired token, wrong issuer, or signing-key mismatch)—not a valid authorization denial.
- A **timeout or `503`** indicates an **inconclusive infrastructure error** and always causes an
  audit run to fail rather than silently pass.

## 2. Why three independent sources of truth matter

Real-world access breaches happen when these three sources disagree:

1. **Expected organizational policy ([policies/baseline.yaml](../policies/baseline.yaml)):** Who
   *should* access each business operation according to human-reviewed organizational rules.
2. **Configured identity permissions (Keycloak `accessproof-demo` realm):** Which groups, roles,
   and composite inheritance paths are *configured* in the Identity Provider (IdP).
3. **Observed API enforcement ([demo_resource_api/](../demo_resource_api/main.py)):** What the
   protected application *actually permits or denies* when presented with a real signed token.

- Auditing **only Keycloak** misses application RBAC bugs (such as an endpoint accidentally
  accepting the broad `employee` role—demonstrated in Scenario `api-over-permissive`).
- Auditing **only the API** without an independent policy misses excessive IAM grants (such as an
  intern mistakenly granted `finance-user`, whose valid token the API dutifully accepts—
  demonstrated in Scenario `excessive-iam`).

AccessProof compares all three independently so neither Keycloak nor the API can grade its own
homework.

## 3. Direct, group-derived, and composite role inheritance

In real enterprises, permissions are rarely assigned only one way. AccessProof Demo Corporation
models all three common patterns across five synthetic employees and six business roles:

| Employee | Title | Direct assignment | Group membership | Effective business roles |
|---|---|---|---|---|
| `alice` | HR Manager | None | `Human Resources` (`hr-manager`) | `hr-manager`, `employee` (composite) |
| `bob` | Accountant | None | `Finance` (`finance-user`) | `finance-user`, `employee` (composite) |
| `charlie` | Developer | None | `Engineering` (`developer`) | `developer`, `employee` (composite) |
| `david` | Administrator | `administrator` (direct) | `Administration` | `administrator`, `hr-manager`, `finance-user`, `developer`, `employee` (3 composite paths) |
| `emma` | Intern | None | `Interns` (`intern`) | `intern`, `employee` (composite) |

Because AccessProof records full **assignment provenance** (direct vs. group vs. composite role
paths), a reviewer inspecting `/dashboard/inventory` or `/dashboard/drift` can answer not just
*"what roles does David have?"* but *"exactly how did David inherit `employee`?"* (through three
distinct composite paths via `administrator -> hr-manager/finance-user/developer -> employee`).

## 4. OpenID Connect Authorization Code with S256 PKCE

Interactive logins in AccessProof use **OIDC Authorization Code with S256 PKCE**:
- The client generates a random secret `code_verifier` and sends only its SHA-256 hash
  (`code_challenge`) on the authorization request, along with random `state` and `nonce` values.
- Keycloak authenticates the synthetic user and redirects back to the exact registered loopback
  callback (`http://127.0.0.1:8000/auth/callback`) with a one-time authorization `code`.
- The client exchanges `code` + original `code_verifier` at Keycloak's token endpoint and
  independently validates the returned RS256 JWTs against Keycloak's trusted JWKS signing keys.
- Implicit grants and Resource Owner Password Credentials (ROPC) are disabled for employee clients.

## 5. Least privilege and trust-boundary separation

- **Separate service account for inventory:** `accessproof-inventory` has read-only realm scopes
  (`view-users`, `view-realm`, `kc-admin-api`). It cannot create users or read Keycloak's `master`
  realm (verified `HTTP 403`).
- **Independent JWT verification:** `demo_resource_api` validates RS256 signature, pinned operator
  JWKS URL, exact `iss`, `aud="accessproof-resource-api"`, `exp`, `iat`, `sub`, and `typ="Bearer"`
  on every protected call.
- **Permission drift vs. snapshots:** Capturing complete, timestamped snapshots lets AccessProof
  detect exact additions and removals over time—while refusing to compare incomplete snapshots so
  temporary provider outages never trigger false mass-revocation alerts.

## Next steps

- Follow the [User Guide](USER_GUIDE.md) to run AccessProof locally.
- Explore the five live misconfiguration workflows in [Controlled Demonstration Scenarios](DEMO_SCENARIOS.md).
- Review the full security design in [Threat Model and Security Review](THREAT_MODEL.md).
