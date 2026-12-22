# AccessProof agent instructions

## A. Project identity

**AccessProof — Identity and Access Management Security Validation Framework**

Trust Your Identities. Verify Their Access.

AccessProof is a professional, open-source portfolio project in Identity and Access Management (IAM), authorization security, identity governance and administration (IGA), permission auditing, drift analysis, access control regression testing, DevSecOps and security validation.

Its objective is to independently compare expected organizational access policy, configured identity permissions and observed protected application access through real authorization tests. It records discrepancies and permission changes and produces reproducible assessments. The intended audience includes IAM beginners, security practitioners, developers and portfolio reviewers. Explain meaningful IAM and security decisions in straightforward language while maintaining professional engineering standards.

The initial target is a lightweight, local-first, two-day demonstrable V1.0 MVP within an isolated virtual machine. Keycloak is the sole supported identity provider in V1.0. Preserve modular provider integration boundaries for future extensions. The project proceeds through explicitly authorized phases defined in `docs/DEVELOPMENT_ROADMAP.md`; consult `docs/PROJECT_STATUS.md` for current progress. Production deployment is outside the initial scope.

## B. Mandatory instruction reading

- Read this root `AGENTS.md` explicitly at the beginning of every task, including environments that do not discover it automatically.
- Read the relevant project documentation and applicable directory-level instructions before changing files.
- Inspect the actual repository and working tree before relying on previously stated development decisions.

## C. Absolute Git restrictions

The repository owner retains exclusive control over Git operations that modify version control state or remote resources. Agents must never execute:

- `git add`, `git commit`, `git commit --amend`, `git push`, `git pull`.
- `git merge`, `git rebase`, `git reset`, `git clean`, `git stash`.
- `git cherry-pick`, `git revert`, `git tag`, `git switch`, `git checkout`.
- Branch creation or deletion, worktree creation, history rewriting or force pushes.
- Automated releases, pull request creation, repository creation or deletion, repository visibility changes or remote configuration changes.

Agents may perform non-destructive inspection with `git status`, `git diff`, `git log`, `git show`, `git branch --show-current`, `git rev-parse` and read-only Git configuration inspection. Redact sensitive output, including personal addresses and credentials embedded in remotes.

The only Git configuration changes authorized during Phase 0 were repository-local `user.name` and `user.email` using the confirmed GitHub no-reply address. Future Git configuration changes require separate owner authorization. Global and system Git configuration and credential helpers are outside scope. The owner will manually review changes, stage files, create commits and push them.

Never circumvent these restrictions using GitHub CLI, MCP servers, APIs, shell scripts, graphical interfaces or other tools.

## D. Privacy requirements

- Never store or expose personal email addresses, real passwords, API keys, access tokens, refresh tokens, GitHub authentication credentials, private SSH keys, personal identity documents, real employee information, private system configuration or authentication cookies.
- Use synthetic identities and synthetic data throughout the IAM laboratory. Never hardcode real credentials.
- Keep secret-bearing local artifacts out of version control. Never print secrets in logs, test output, screenshots or reports.
- Collect only information relevant to this repository. Never collect unrelated host or user information or transmit private repository content to unauthorized external services.

## E. Cybersecurity boundaries

AccessProof is an authorized, isolated IAM security validation laboratory. All security tests must target its local Keycloak instance, independent local demonstration resource API or explicitly authorized local test resources using synthetic identities and data.

- Do not scan public IP addresses or external organizations, or test real third-party identities or systems.
- Do not introduce malware, use production credentials or expose deliberately misconfigured services to external networks.
- Do not perform automatic access remediation or make unauthorized changes to host security settings.

## F. Security architecture principles

Apply least privilege, default-deny authorization, defense in depth, secure defaults, separation of concerns, data minimization, input validation, secure secret handling, independent access policy validation, reproducible testing and explicit trust boundaries.

- Use established security libraries. Never implement custom cryptographic algorithms.
- Never disable JWT signature verification, issuer validation, audience validation or expiration checks to make tests pass. Never bypass authentication or authorization as a shortcut.
- Use OpenID Connect Authorization Code with PKCE for interactive synthetic identity authentication.
- Use a minimally privileged service account for identity inventory. Keep administrative credentials out of audit requests.
- Distinguish authentication failures, authorization denials and infrastructure errors throughout execution, findings and reporting.

## G. Approved technology stack

| Responsibility | Approved technology |
|---|---|
| Language | Python 3.12 or compatible newer version |
| Backend | FastAPI |
| Frontend | Jinja2, HTMX and JavaScript |
| Styling and charts | Custom CSS, Chart.js |
| Identity provider | Keycloak |
| Authentication | OpenID Connect |
| Authorization | OAuth 2.0 and RBAC |
| JWT validation | PyJWT with cryptography |
| HTTP client | HTTPX |
| Browser authentication testing | Playwright |
| Application database and ORM | SQLite, SQLAlchemy |
| Validation and policy files | Pydantic, YAML |
| Automated testing | Pytest |
| Containers and orchestration | Docker, Docker Compose |
| Quality and dependency security | Ruff, pip-audit |
| Version control and hosting | Git, GitHub |

Use pinned, compatible dependency versions and prefer lightweight, maintainable implementations. Introduce additional frameworks, dependencies, cloud services or architectural complexity only when a justified requirement warrants it. Verify compatibility before selecting a newer Python version or changing an approved technology.

## H. Software architecture

| Component | Responsibility |
|---|---|
| Identity provider connector | Retrieve and normalize provider-specific identity information through a defined interface. |
| Authentication engine | Obtain legitimate synthetic identity access tokens using OIDC with PKCE. |
| Inventory engine | Collect users, groups, roles and direct and inherited role assignments. |
| Expected policy engine | Load, validate and evaluate independent expected-access policies. |
| Authorization testing engine | Send real requests to each protected operation and record observed outcomes. |
| Findings engine | Compare expected and observed outcomes and explain discrepancies with evidence. |
| Snapshot engine | Record timestamped normalized identities and permission assignments. |
| Permission drift engine | Compare snapshots and identify additions, removals and changed assignments. |
| Reporting engine | Export reproducible, sanitized audit findings and results as CSV and JSON. |
| Dashboard | Present inventory, matrix, findings, audit history and drift. |
| Persistent database | Maintain application audit history, findings and snapshots using SQLite. |
| Independent demonstration resource API | Validate access tokens and independently enforce resource-specific authorization. |

Keep expected policy independent of observed IAM configuration and API authorization logic. The resource API must enforce its own authorization; it must not consult the audit application's expected results. Never fabricate test results.

## I. Coding standards

Use clear, readable, modular Python with appropriate type annotations, descriptive naming, Pydantic validation, consistent error handling, structured logging with secret redaction, parameterized database queries, explicit network timeouts and useful comments about security-sensitive decisions. Minimize code duplication, write meaningful automated tests and document public interfaces.

Avoid unnecessary abstraction, overengineering, large unrelated refactoring, dead code, placeholders presented as working features, silently swallowed exceptions, hardcoded credentials and unnecessary dependencies.

## J. Testing requirements

Every functional implementation phase must include relevant tests.

- Execute relevant tests when the required environment is available. Report actual commands and outcomes, including failed and skipped tests, with explanations of unresolved failures.
- Distinguish mocked tests from real integration tests. Verify negative security cases and preserve existing working functionality.
- Never claim that unexecuted tests passed or manipulate tests to conceal implementation defects.
- Never count timeouts, unexpected server errors or infrastructure failures as successful access denials.

## K. Agent execution workflow

For every development phase:

1. Read `AGENTS.md`.
2. Inspect relevant repository files.
3. Inspect the current working tree.
4. Understand the explicitly authorized phase scope.
5. Identify implementation dependencies.
6. Present a concise execution plan.
7. Implement only authorized changes.
8. Run relevant validation and tests.
9. Review changes for security and privacy.
10. Update relevant documentation.
11. Produce a final implementation report.
12. Stop at the phase boundary.

Do not continue automatically to another phase, implement unrequested enhancements or modify unrelated files.

## L. Multi-agent collaboration rules

Each agent must inspect repository state and identify existing uncommitted changes before editing. Preserve other agents' work, avoid editing unrelated components, follow the shared architecture and coding standards, and reuse existing functionality. Never assume an incomplete file can be overwritten. Report conflicts instead of silently resolving them destructively. Do not automatically create branches or Git worktrees. The repository owner controls version-control organization.

## M. Dependency and environment management

- Do not install software globally without authorization or use `sudo` without explicit approval.
- Prefer isolated Python virtual environments and project-local dependencies.
- Do not execute unreviewed internet installation scripts, including `curl | bash`.
- Do not alter host firewall, networking, virtualization or security configurations without explicit authorization.
- Do not use privileged Docker containers or mount the Docker socket into application containers.
- Publish laboratory service ports on loopback only.

## N. Documentation requirements

Maintain appropriate documentation covering the project overview, architecture, installation, IAM fundamentals, user guide, threat model, security testing, known limitations, future roadmap and actual project status. Describe only capabilities that are implemented and verified as operational. Clearly distinguish planned targets, illustrative examples and measured results.

## O. Phase completion report format

Every implementation phase must conclude with:

1. Phase name.
2. Completion status.
3. Implemented functionality.
4. Files created.
5. Files modified.
6. Commands executed.
7. Test results.
8. Security and privacy review.
9. Architectural decisions.
10. Assumptions.
11. Known limitations.
12. Unresolved issues.
13. Manual actions required from the owner.
14. Suggested next phase.

Use PASS, PARTIAL, FAIL or BLOCKED with supporting explanations. Do not report PASS when mandatory requirements remain unresolved.

## P. Definition of done

AccessProof V1.0 is complete only when all of the following are verified:

- The application deploys through documented commands; clean deployment has been verified.
- Real Keycloak integration works with five synthetic employee identities, six business roles and eight protected API operations.
- All 48 secure baseline authorization tests pass, including the anonymous cases.
- Excessive permissions, application authorization misconfigurations and incorrect access denials are detected.
- Direct and inherited roles are distinguishable; permission history, drift detection and historical audit results work.
- Findings contain reproducible evidence; CSV and JSON reports work.
- Invalid access tokens are rejected; automated tests pass.
- Sensitive authentication data is excluded from reports.
- Documentation is complete and the secure baseline configuration is restored following demonstrations.

Do not claim production readiness.

## Q. Instruction changes

Do not remove, weaken or bypass security or Git restrictions in this file. Future changes to `AGENTS.md` require explicit owner authorization. If a requested operation conflicts with these instructions, identify the conflict and obtain clarification before performing it.
