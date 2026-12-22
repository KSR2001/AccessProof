# AccessProof project plan

**AccessProof — Identity and Access Management Security Validation Framework**

Trust Your Identities. Verify Their Access.

**Status:** Original V1.0 planning specification, with all V1.0 phases (0–19) complete (PASS) and verified in [RELEASE_CHECKLIST_V1.md](RELEASE_CHECKLIST_V1.md) and [PROJECT_STATUS.md](PROJECT_STATUS.md). The reviewed expected matrix is implemented independently in [policies/baseline.yaml](../policies/baseline.yaml).

## Vision and problem statement

Organizations define who ought to access protected resources, configure users and permissions in an identity provider, and rely on applications to enforce those permissions. Configuration errors, inherited roles, stale access and application authorization bugs may make those three sources disagree. A correct-looking role assignment alone does not establish that the application actually enforces the intended decision.

AccessProof will independently compare expected organizational access policy, configured identity permissions and observed authorization responses. It will identify discrepancies, track changes over time and produce evidence a reviewer can reproduce. It is an IAM security validation and auditing tool for learners, security practitioners, developers and portfolio reviewers. Authentication is a supporting capability for its security tests.

## Functional requirements and mandatory features

| Area | V1.0 requirements |
|---|---|
| Provider | Real Keycloak integration. Inventory users, roles and groups, including direct and inherited role visibility. |
| Policy and identity authentication | Independent expected access policy; real authentication of synthetic identities through OIDC. |
| Authorization | Automated tests against an independent protected API, including anonymous access; interactive access control matrix. |
| Findings | Detect unauthorized access and incorrect access denials; present reproducible evidence and explanations. |
| History | Persistent audit history, identity and permission snapshots, permission drift detection. |
| Reporting | CSV and JSON exports with sensitive authentication data excluded. |
| User interface | Interactive local security dashboard with inventory, audit results, access matrix, drift and findings. |
| Deployment and quality | Docker Compose deployment; automated unit and integration tests; controlled IAM demonstration scenarios; complete technical documentation. |

## Non-functional requirements

- Local-first deployment inside an isolated VM, with services published only on loopback.
- Target a complete, demonstrable two-day portfolio MVP. Prefer modest resource use, sequential authentication testing and a simple single-node database.
- Use readable, modular Python with explicit interfaces and validation, pinned dependencies, meaningful errors, timeouts and useful redacted logging.
- Preserve the independence of expected policy, observed identity configuration and resource authorization.
- Maintain reproducible audit evidence and documented clean deployment and baseline restoration procedures.
- Support future identity provider extensions through a connector boundary. V1.0 supports Keycloak only.

## Synthetic IAM laboratory

Fictional organization: AccessProof Demo Corporation.

| Username | Business role |
|---|---|
| alice | HR Manager |
| bob | Accountant |
| charlie | Developer |
| david | Administrator |
| emma | Intern |

Six planned business roles: `employee`, `hr-manager`, `finance-user`, `developer`, `intern`, `administrator`. Configure synthetic group and composite-role relationships in Phase 2 to demonstrate direct and inherited permissions. The anonymous requester has no identity or token.

### Protected API operations

| Resource ID | Method | Endpoint |
|---|---|---|
| `directory.read` | GET | `/resources/directory` |
| `hr.read` | GET | `/resources/hr/records` |
| `hr.write` | POST | `/resources/hr/records` |
| `finance.read` | GET | `/resources/finance/reports` |
| `finance.write` | POST | `/resources/finance/transactions` |
| `it.read` | GET | `/resources/it/repository` |
| `it.deploy` | POST | `/resources/it/deployment` |
| `admin.read` | GET | `/resources/admin/settings` |

POST operations must use harmless synthetic inputs and isolate or reset any demo state so repeated audits do not cause uncontrolled changes.

### Independent expected access matrix

| Identity | Directory | HR Read | HR Write | Finance Read | Finance Write | IT Read | IT Deploy | Admin |
|---|---|---|---|---|---|---|---|---|
| Alice | Allow | Allow | Allow | Deny | Deny | Deny | Deny | Deny |
| Bob | Allow | Deny | Deny | Allow | Allow | Deny | Deny | Deny |
| Charlie | Allow | Deny | Deny | Deny | Deny | Allow | Allow | Deny |
| David | Allow | Allow | Allow | Allow | Allow | Allow | Allow | Allow |
| Emma | Allow | Deny | Deny | Deny | Deny | Allow | Deny | Deny |
| Anonymous | Deny | Deny | Deny | Deny | Deny | Deny | Deny | Deny |

Every cell is one planned test case. The five authenticated identities yield 40 cases, with eight additional anonymous cases. The matrix contains 19 expected allowed requests and 29 expected denied requests for 48 total baseline tests. No authorization tests have been executed in Phase 0.

The expected policy is separately maintained as reviewed YAML in `policies/baseline.yaml` (Phase 6). Neither live Keycloak role assignments nor resource API authorization code may generate the expected decisions.

### Controlled demonstration scenarios

- Establish the secure baseline and reproduce the expected matrix.
- Grant an excessive permission to a synthetic identity and observe configuration drift and unauthorized access when the API permits it.
- Misconfigure the demonstration API's authorization rule to allow an otherwise denied request; detect the discrepancy independently of provider inventory.
- Introduce an incorrect denial and detect the expected allowed request being forbidden.
- Demonstrate permission addition and removal across snapshots. Restore the secure baseline and rerun acceptance tests after each controlled change.

## Security requirements

- Use default-deny RBAC, least privilege and separate trust boundaries for inventory, interactive authentication, auditing and the resource API.
- Authenticate synthetic identities through Authorization Code with PKCE. Use a separate, minimally privileged inventory service account.
- Independently validate JWT signatures, trusted issuer, audience and expiration in the resource API. Reject invalid or missing access tokens; enforce per-operation permissions.
- Distinguish authenticated authorization denials from authentication failures and inconclusive infrastructure or unexpected response errors. Never treat a timeout or server error as a successful denial.
- Use synthetic data, input validation, established libraries, explicit secret handling and redacted logs, evidence and exports. Keep tokens, cookies, passwords and local databases out of tracked data.
- Restrict security testing to explicitly authorized local resources. Restore secure configuration after demonstrations. No automatic access remediation.

## Optional enhancements

Identity relationship graph, PDF reporting, dark and light themes, CLI authorization testing, GitHub Actions integration and scheduled local audits are optional and deferred until the mandatory release criteria are met and the owner authorizes their scope.

## Excluded features and limitations

V1.0 excludes production deployment, other IAM providers, enterprise-scale governance workflows and approval automation, live employee data, external security scanning, automated remediation, distributed storage and high availability. This small laboratory provides reproducible evidence for its configured test matrix; it cannot establish that every access path in an arbitrary application is secure. SQLite and the local development identity provider are suitable for the controlled MVP and their capacity must be revisited before a larger deployment.

## Definition of done

- Clean deployment verified through documented commands; real Keycloak integration operating with five identities, six roles and eight resource operations.
- All 48 secure-baseline authorization tests actually pass, including anonymous cases and the planned 19 allowed and 29 denied decisions. Invalid access tokens are rejected in separate negative tests.
- Excessive permissions, application authorization misconfigurations and incorrect access denials are detectable.
- Direct and inherited role visibility, snapshots, permission drift, audit history, security findings with reproducible evidence and CSV/JSON exports work.
- Dashboard presents the inventory, results and history; reports exclude sensitive authentication data.
- Automated unit and integration tests pass; documentation is complete; the secure baseline is restored after demonstrations.

Completion requires measured results and owner review. See [architecture](ARCHITECTURE.md), [roadmap](DEVELOPMENT_ROADMAP.md) and [current status](PROJECT_STATUS.md).
