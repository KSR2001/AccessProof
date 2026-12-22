# AccessProof development roadmap

Each phase is a separate owner-authorized milestone. The roadmap defines planned scope and validation. Only Phase 0 is authorized at initialization. A prior phase must satisfy its completion criteria before dependent work proceeds; consult `PROJECT_STATUS.md` for measured progress. Future phases inherit the security, privacy, Git and reporting requirements in `../AGENTS.md`.

## Phase 0 — Initialization, Git privacy and environment verification

- **Objective:** Establish a verified, private, well-documented project foundation.
- **Authorized scope:** Read-only environment and repository inspection, confirmed repository-local Git identity, agent instructions, planning documents and ignore protections.
- **Prerequisites and dependencies:** Existing cloned AccessProof repository; no previous phase.
- **Expected deliverables:** Root `AGENTS.md`, `.gitignore`, project plan, architecture, roadmap and status tracker; environment and privacy assessment.
- **Validation requirements:** Verify effective Git identity, history and index preservation, documentation coverage, safe ignore rules, and report missing prerequisites.
- **Completion criteria:** Every mandatory Phase 0 task is completed or its precise blocker is reported. No application implementation, installations, service startup or Git operations reserved for the owner.

## Phase 1 — Repository structure and Docker Compose foundation

- **Objective:** Establish the modular repository structure and local service orchestration.
- **Authorized scope:** Project skeleton, compatible pinned dependencies, Dockerfiles and Compose service definitions, example configuration and developer setup guidance.
- **Prerequisites and dependencies:** Phase 0; owner authorization; usable Docker Engine and Compose, adequate memory and available ports.
- **Expected deliverables:** Proposed application/resource API package structure, local development configuration, Compose network/volume/loopback definitions and initial smoke checks.
- **Validation requirements:** Compose configuration validation, image builds and minimal service smoke tests as authorized; check loopback bindings and absence of secrets in tracked files.
- **Completion criteria:** The container/dependency foundation builds reproducibly and documented smoke checks succeed.

## Phase 2 — Keycloak installation and IAM laboratory setup

- **Objective:** Create the isolated fictional organization's identity configuration.
- **Authorized scope:** Pinned local Keycloak service, synthetic realm, clients, six business roles, five identities, group and inherited relationships and least-privileged inventory service account.
- **Prerequisites and dependencies:** Phase 1; working Docker, agreed local issuer/redirects and safe configuration input.
- **Expected deliverables:** Reproducible sanitized realm setup and baseline identity/role documentation.
- **Validation requirements:** Check realm discovery, identities and relationships, client and audience settings, inventory service account scope and local-only exposure.
- **Completion criteria:** The five synthetic identities and six roles exist in a reproducibly configured local realm with no tracked secrets.

## Phase 3 — Independent protected demonstration resource API

- **Objective:** Implement the eight operations and independently enforce their authorization rules.
- **Authorized scope:** Separate FastAPI service, synthetic resources, validated JWT handling, default-deny RBAC and safe write operations.
- **Prerequisites and dependencies:** Phases 1–2; trusted issuer, audience, algorithms and key discovery available.
- **Expected deliverables:** Protected resource endpoints, independent permission mapping, API documentation and tests.
- **Validation requirements:** Test all methods, allowed/forbidden behavior, missing/malformed/expired/wrong-issuer/wrong-audience tokens and unexpected errors.
- **Completion criteria:** Eight operations enforce the documented independent contract, with tested authentication and authorization boundaries.

## Phase 4 — Keycloak connector and identity inventory

- **Objective:** Obtain real configured permissions through a normalized provider interface.
- **Authorized scope:** Keycloak adapter, service account access, users/roles/groups/memberships, direct and inherited assignment resolution.
- **Prerequisites and dependencies:** Phases 1–2; local Keycloak with configured relationships and limited read credentials.
- **Expected deliverables:** Connector, normalized inventory models, assignment provenance and unit/integration tests.
- **Validation requirements:** Verify inventory and inheritance against the synthetic realm, pagination and error handling; confirm the service account cannot perform unrelated administration.
- **Completion criteria:** Real inventory reflects all five identities, six roles and configured direct/inherited membership accurately.

## Phase 5 — Real synthetic identity authentication

- **Objective:** Obtain legitimate short-lived access tokens for each test identity.
- **Authorized scope:** OIDC Authorization Code with PKCE, Playwright sessions, callback validation and transient token handling.
- **Prerequisites and dependencies:** Phases 1–2; browser runtime and system dependencies available; approved realm/client redirects reachable.
- **Expected deliverables:** Authentication engine, isolated synthetic login flow and tests.
- **Validation requirements:** Authenticate all five identities; verify state/PKCE, wrong-credential and failed/expired-flow cases and secret redaction.
- **Completion criteria:** Each tested identity obtains its own usable access token through real login and failed login is reported accurately.

## Phase 6 — Independent expected access policy engine

- **Objective:** Represent the organizational baseline independently of configured roles and API enforcement.
- **Authorized scope:** YAML policy schema, Pydantic validation, identity/operation resolution, reviewed 48-case expected matrix.
- **Prerequisites and dependencies:** Phase 0 policy specification; Phases 2–3 identifiers and operation catalog; normalized identities from Phase 4.
- **Expected deliverables:** Policy engine, sanitized baseline policy and validation tests.
- **Validation requirements:** Validate 19 allow and 29 deny decisions, including eight anonymous denies; reject conflicting or incomplete policy and invalid identifiers.
- **Completion criteria:** All expected decisions are reproducible from the independent reviewed policy and schema checks succeed.
- **Measured status:** PASS. Independent baseline and resolution verified; full suite 287 passed, zero failed/skipped. See [Phase 6 validation](PHASE_6_VALIDATION.md). Subsequent phases require separate owner authorization.

## Phase 7 — Automated authorization testing engine

- **Objective:** Execute real requests and compare independently expected and observed decisions.
- **Authorized scope:** HTTPX execution, status classification, 48-case run orchestration, discrepancy detection and sanitized evidence.
- **Prerequisites and dependencies:** Phases 3, 5 and 6; Phase 4 inventory for contextual evidence.
- **Expected deliverables:** Authorization testing engine, case outcomes and tests.
- **Validation requirements:** Exercise 40 authenticated and 8 anonymous cases; verify unexpected allow/deny and infrastructure error handling.
- **Completion criteria:** Every planned case can be executed and reported; no server or transport error is treated as a successful denial.
- **Measured status:** PASS. Real 48-case orchestration and infrastructure failure handling verified; full suite 350 passed, zero failed/skipped. See [Phase 7 validation](PHASE_7_VALIDATION.md). Phase 8 remains separately authorized.

## Phase 8 — Database persistence

- **Objective:** Make local audit results and historical security data durable.
- **Authorized scope:** SQLite/SQLAlchemy models, schema initialization, transactional persistence for runs, results, findings and snapshots.
- **Prerequisites and dependencies:** Phases 4, 6–7; normalized result models and local volume.
- **Expected deliverables:** Database layer, model/schema documentation and persistence tests.
- **Validation requirements:** Verify constraints, transactions, reopen/restart durability, incomplete runs and redacted stored data.
- **Completion criteria:** Audit runs and relevant evidence survive process restarts without persisting authentication secrets.
- **Measured status:** PASS. SQLite/SQLAlchemy models, constraints, transactional persistence, reopen/restart durability (host + container volume) and full live suite verified (**389 passed, 0 failed, 0 skipped**). See [Phase 8 validation](PHASE_8_VALIDATION.md). Phase 9 remains separately authorized.

## Phase 9 — Core integration testing

- **Objective:** Verify the core audit pipeline against real local services.
- **Authorized scope:** End-to-end tests integrating Keycloak, resource API, inventory, authentication, policy, authorization and database.
- **Prerequisites and dependencies:** Phases 2–8; all required services and browser runtime available.
- **Expected deliverables:** Repeatable integration suite and documented commands/results.
- **Validation requirements:** Execute real baseline matrix; confirm 48 correct decisions, the 19/29 distribution, negative token and infrastructure cases, and persisted audit evidence.
- **Completion criteria:** Core integration suite passes in the controlled baseline; failures are diagnosed with reproducible evidence.
- **Measured status:** PASS. 6-scenario end-to-end suite (`make test-core-integration`: **6 passed**) and full live regression (**395 passed, 0 failed, 0 skipped**) verified. See [Phase 9 validation](PHASE_9_VALIDATION.md). Phase 10 remains separately authorized.

## Phase 10 — Dashboard foundation

- **Objective:** Build a usable local security dashboard foundation.
- **Authorized scope:** FastAPI/Jinja2 layout, HTMX and JavaScript interactions, custom CSS, Chart.js and links to planned views.
- **Prerequisites and dependencies:** Phases 8–9; reliable backend results and persistent data.
- **Expected deliverables:** Local dashboard shell, routing/navigation and basic audit summary.
- **Validation requirements:** Verify rendering, responsive usability, successful and error states, local binding and safe output escaping.
- **Completion criteria:** Dashboard loads reliably and displays actual stored or explicitly empty audit state.
- **Measured status:** PASS. Local Jinja2/HTMX/Chart.js dashboard foundation, strict CSP/XSS escaping, explicit empty/populated/error states, container smoke checks and 401-test live suite verified. See [Phase 10 validation](PHASE_10_VALIDATION.md). Phase 11 remains separately authorized.

## Phase 11 — Identity, role and group interfaces

- **Objective:** Make configured identity relationships understandable through the dashboard.
- **Authorized scope:** User, role, group and membership views with direct and inherited role visibility.
- **Prerequisites and dependencies:** Phases 4 and 10; normalized inventory and dashboard base.
- **Expected deliverables:** Searchable or navigable inventory views and UI tests.
- **Validation requirements:** Compare displayed counts and assignment provenance against real inventory; test empty and unavailable data.
- **Completion criteria:** Reviewers can identify the five identities, six roles, groups and direct/inherited assignments accurately.
- **Measured status:** PASS. Searchable Identities, Roles and Groups views with direct/group/composite provenance, live Keycloak UI reconciliation and 407-test live suite verified. See [Phase 11 validation](PHASE_11_VALIDATION.md). Phase 12 remains separately authorized.

## Phase 12 — Access matrix and audit history

- **Objective:** Present actual observed access and historical audit decisions interactively.
- **Authorized scope:** Matrix view, expected/observed cell details, run selections, audit trigger as appropriate and history navigation.
- **Prerequisites and dependencies:** Phases 7–10; persisted audit records and dashboard.
- **Expected deliverables:** Interactive access matrix, run history and sanitized per-case evidence display.
- **Validation requirements:** Reconcile all 48 displayed cells with stored outcomes; distinguish incomplete, anonymous and infrastructure cases; test history selection.
- **Completion criteria:** Reviewers can inspect reproducible baseline and historical run decisions without exposing tokens or credentials.
- **Measured status:** PASS. Interactive 48-cell access matrix, per-case sanitized evidence inspector, audit history switching, native `make audit` persistence workflow and 413-test live suite verified. See [Phase 12 validation](PHASE_12_VALIDATION.md). Phase 13 remains separately authorized.

## Phase 13 — Permission snapshots and drift detection

- **Objective:** Establish permission change history and reliable drift detection.
- **Authorized scope:** Complete normalized snapshots, comparison algorithm, change provenance and dashboard history.
- **Prerequisites and dependencies:** Phases 4, 8, 11–12; persistent inventory and baseline data.
- **Expected deliverables:** Snapshot and drift engines, drift view and tests.
- **Validation requirements:** Add/remove direct and inherited assignments in a synthetic controlled scenario; verify exact diffs and incomplete-snapshot handling.
- **Completion criteria:** Additions and removals are accurately identified across comparable snapshots and secure state is restored.
- **Measured status:** PASS. Snapshot/drift engine (`app/drift.py`), interactive `/dashboard/drift` UI, incomplete-snapshot guard, controlled live Keycloak add/remove/restore scenario (`make keycloak-check` verified) and 418-test live suite passed. See [Phase 13 validation](PHASE_13_VALIDATION.md). Phase 14 remains separately authorized.

## Phase 14 — Security findings and report exports

- **Objective:** Turn audit evidence into actionable, reproducible findings and portable reports.
- **Authorized scope:** Findings categorization, explanations, evidence links, dashboard findings view, CSV and JSON exports.
- **Prerequisites and dependencies:** Phases 7–8, 12–13; recorded access and drift results.
- **Expected deliverables:** Findings/reporting engines and tested export schemas.
- **Validation requirements:** Verify excessive access and incorrect denial classification, evidence reproducibility, CSV text escaping/formula-injection mitigation and secret-free output.
- **Completion criteria:** Findings and both exports faithfully represent measured results with no sensitive authentication data.
- **Measured status:** PASS. Findings engine (`app/findings.py`), formula-safe CSV and sanitized JSON exporters (`app/reporting.py`), live `/dashboard/findings` UI, hardened download endpoints and 454-test live suite passed. See [Phase 14 validation](PHASE_14_VALIDATION.md). Phase 15 remains separately authorized.

## Phase 15 — Controlled cybersecurity demonstration scenarios

- **Objective:** Demonstrate security validation through realistic synthetic misconfigurations.
- **Authorized scope:** Local lab scenarios for excessive provider permissions, incorrect API grants/denials and permission drift, with reproducible restoration.
- **Prerequisites and dependencies:** Phases 9, 12–14; verified secure baseline and reliable reporting.
- **Expected deliverables:** Demonstration procedures, measured findings and restoration instructions.
- **Validation requirements:** Execute scenarios only in the isolated local lab; verify expected discrepancies and rerun baseline after restoration.
- **Completion criteria:** Each required scenario is detected with evidence and the secure baseline is restored.
- **Measured status:** PASS. All five controlled local scenarios (`scripts/demo_scenarios.py`, `make demo-scenarios`, `make demo-restore`), verified baseline restoration (`make keycloak-check`) and 461-test live suite passed. See [Phase 15 validation](PHASE_15_VALIDATION.md). Phase 16 remains separately authorized.

## Phase 16 — Security hardening and dependency review

- **Objective:** Review application security and reduce avoidable implementation risk.
- **Authorized scope:** Threat model, JWT and authorization controls, secret/log review, input and export validation, Ruff and pip-audit review.
- **Prerequisites and dependencies:** Phases 9–15; mature dependency declarations and tested lab.
- **Expected deliverables:** Security review, documented dependency audit and authorized fixes.
- **Validation requirements:** Run quality/security checks, relevant negative tests and regressions; assess remaining advisories and document limitations.
- **Completion criteria:** Required controls pass and any unresolved security risks have an explicit owner-reviewed disposition.
- **Measured status:** PASS. Threat model (`docs/THREAT_MODEL.md`), Ruff `B`/`S` security lint enforcement, HTTP header/size-bound/symlink/HTMX hardening, dual-lockfile `pip-audit` (0 vulnerabilities), negative hardening tests and 469-test live suite passed. See [Phase 16 validation](PHASE_16_VALIDATION.md). Phase 17 remains separately authorized.

## Phase 17 — Automated acceptance tests and bug fixes

- **Objective:** Verify release-level behavior against the V1.0 definition of done.
- **Authorized scope:** Acceptance suite, fixes for verified defects and regression tests.
- **Prerequisites and dependencies:** Phases 9–16; all mandatory features implemented and lab restorable.
- **Expected deliverables:** Actual automated acceptance test results and bug fixes.
- **Validation requirements:** Run 48 secure-baseline cases, token negatives, drift and findings scenarios, dashboard, history and export checks and relevant regression suites.
- **Completion criteria:** Mandatory acceptance checks all pass, including the 19 allowed and 29 denied baseline outcomes.
- **Measured status:** PASS. V1.0 Definition-of-Done acceptance suite (`make test-acceptance`: **4 passed**), template URL-encoding bug fix + regression test, and 474-test live regression suite passed. See [Phase 17 validation](PHASE_17_VALIDATION.md). Phase 18 remains separately authorized.

## Phase 18 — Documentation and demonstration preparation

- **Objective:** Prepare accurate technical and user-facing portfolio documentation.
- **Authorized scope:** README, setup and user guide, IAM fundamentals, architecture, threat model, security-testing guide, limitations, roadmap/status and demo script.
- **Prerequisites and dependencies:** Phases 15–17; verified actual features and measured results.
- **Expected deliverables:** Complete technical documentation and clean, synthetic demonstration materials.
- **Validation requirements:** Review instructions and links against implemented behavior and replay demo steps; check examples and screenshots for secrets.
- **Completion criteria:** A new learner can follow the documented workflows and distinguish verified capabilities from limitations.
- **Measured status:** PASS. Complete learner/portfolio documentation suite (`IAM_FUNDAMENTALS.md`, `USER_GUIDE.md`, `SECURITY_TESTING.md`, `KNOWN_LIMITATIONS.md`, `DEMO_SCRIPT.md`), polished `README.md` & `ARCHITECTURE.md`, 0 broken links across all docs and 0 secret hits verified. See [Phase 18 validation](PHASE_18_VALIDATION.md). Phase 19 remains separately authorized.

## Phase 19 — Final clean deployment and release review

- **Objective:** Establish readiness for owner review of the V1.0 portfolio release.
- **Authorized scope:** Authorized isolated clean deployment, final test/security review and release-readiness summary. Owner retains all Git and release actions.
- **Prerequisites and dependencies:** Phases 16–18 and completed prior mandatory milestones; owner-authorized test resources.
- **Expected deliverables:** Clean deployment verification, final acceptance/security results, release checklist and updated project status.
- **Validation requirements:** Follow installation documentation from a clean authorized environment; verify all definition-of-done criteria and restore the secure lab baseline.
- **Completion criteria:** Real integration and all required features and tests are verified, documentation matches reality and the owner has evidence for manual release review.
- **Measured status:** PASS. Clean `--no-cache` rebuild & deployment, `make test-acceptance` (**4 passed**), 474-test live regression, dual-lockfile `pip-audit` (0 vulnerabilities), 0 broken links, 0 secret hits and [V1.0 release checklist](RELEASE_CHECKLIST_V1.md) verified. Ready for manual owner review and release. See [Phase 19 validation](PHASE_19_VALIDATION.md).
