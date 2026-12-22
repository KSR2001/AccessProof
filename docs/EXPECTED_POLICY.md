# Independent expected access policy

Phase 6 implements the organizational baseline in [baseline.yaml](../policies/baseline.yaml)
using the Pydantic models and loader in [app/policy.py](../app/policy.py).

An expected decision says what a person **should** be able to do. Keycloak inventory
says what permissions they **currently have**. The protected API makes its own decision
when a request arrives. Keeping these sources independent lets later audits detect a
mistaken grant instead of copying that grant into the expected answer.

## Review and validate

From the repository root with the documented development environment:

```bash
.venv/bin/python - <<'PY'
from app.policy import BASELINE_IDENTITIES, OPERATIONS, load_policy

policy = load_policy()
decisions = [policy.decision(name, op.id) for name in BASELINE_IDENTITIES for op in OPERATIONS]
print(f"{policy.policy_version}: {len(decisions)} expectations; "
      f"{decisions.count('allow')} allow; {decisions.count('deny')} deny")
PY
.venv/bin/python -m pytest tests/unit/test_policy.py -q
```

The shipped reviewed baseline produces **48 expectations: 19 allow and 29 deny**.
The 29 denies include eight anonymous cases. These are policy expectations, not measured
HTTP outcomes. The earlier resource integration suite measures the API independently;
Phase 7 now executes the independent matrix through the [authorization engine](AUTHORIZATION_TESTING.md).

## YAML contract

`schema_version: 1` selects this fixed V1 laboratory schema. `policy_version: baseline-v1`
identifies the reviewed policy revision. Update the policy version when reviewing a changed
organizational baseline; version labels do not provide tamper detection or persistence.

`rows` contains exactly one row for each of `alice`, `bob`, `charlie`, `david`, `emma`
and the reserved requester `anonymous`. Each row has an `identity`, an explicit `allow`
list and an explicit `deny` list. Together those two lists must contain each of the eight
operation IDs exactly once. An empty list must still be written as `[]`. For example:

```yaml
identity: alice
allow: [directory.read, hr.read, hr.write]
deny: [finance.read, finance.write, it.read, it.deploy, admin.read]
```

The schema rejects missing rows or decisions, repeated or conflicting decisions,
unknown identities or operations, wrong types, unsupported schema versions and extra
fields. Anonymous allows are unsupported in this protected V1 laboratory. The baseline
cell values are checked against the reviewed project-plan matrix by independent tests;
the engine does not hardcode the 19 allows, allowing a later reviewed policy revision.

The loader uses PyYAML's safe loader with duplicate mapping keys, aliases and merge keys
rejected. Files are limited to 64 KiB; malformed, excessive nesting, unsafe tags, invalid
UTF-8 and unreadable files raise a generic `PolicyError` without printing submitted content.
No partial policy is returned. Unknown lookups raise an error instead of becoming a deny.
This preserves default-deny behavior while distinguishing a broken policy from a valid
organizational denial. Policy files are reviewed local input and must contain synthetic
identifiers only, never credentials.

## Identity and operation resolution

`policy.decision("alice", "hr.write")` returns `"allow"`.
`resolve_operation("hr.write")` returns the auditor-owned contract for
`POST /resources/hr/records`. `hr.read` resolves separately to GET on the same path.
The catalog follows [PROJECT_PLAN.md](PROJECT_PLAN.md); it imports no API enforcement
rules and includes no URLs, credentials or arbitrary request bodies.

`policy.resolve(inventory)` accepts the normalized Phase 4 `Inventory` and returns an
immutable tuple of 48 `ExpectedCase` values in stable requester/catalog order. Each case
has the policy version, requester name, provider identity ID, operation and expectation.
The caller must supply a successfully collected inventory; provider collection errors
must propagate rather than be replaced with an empty inventory.

Names match exactly and resolve to unique enabled provider IDs. Missing or disabled
required users, duplicate inventory names or IDs, and a real user named `anonymous`
stop resolution. Anonymous is represented by `identity_id=None`; no employee credential
is selected for those cases. Additional inventory users are outside the reviewed V1 scope
and do not silently acquire test cases. Roles, groups and assignment paths are never used
to calculate expectations. Unit tests change role assignments in memory and verify the
expected cases stay identical; live integration checks bind all employees to real Keycloak IDs.

The application image includes the engine and baseline as root-owned, read-only source
files. The resource API image includes neither file. PyYAML 6.0.5 was promoted from the
existing development dependency to the hash-pinned runtime set without changing versions.

## Verification boundaries

Unit tests exercise all 48 reviewed cells, total counts, operation methods/paths, policy
rejection, safe YAML handling, identity resolution and independence from role changes.
Opt-in live tests in `tests/integration/test_inventory.py` verify real identity resolution
and identical native/container cases. Run the full suite using the flags documented in
the README after building and starting both Python services with the existing Keycloak lab.

The policy engine itself performs no HTTP audit orchestration, findings comparison, database write,
policy editor, remediation or IAM mutation. It supports the fixed five-employee/eight-operation
V1 scope. Audit persistence and policy evidence retention belong to later authorized phases.
