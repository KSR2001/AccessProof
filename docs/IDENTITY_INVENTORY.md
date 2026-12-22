# Keycloak connector and identity inventory

Phase 4 implements the AccessProof read-only identity inventory. It collects configured realm permissions from Keycloak through a dedicated service account and returns provider-neutral Pydantic models for later audit, snapshot and interface phases.

## Run the live inventory

From the repository root with the documented local Docker and Python environment:

```bash
make keycloak-up
make build
make up
make inventory
```

The command writes normalized JSON to the local terminal. Its diagnostics go to standard error. Use `make --no-print-directory inventory` when piping the JSON from a nested Make invocation. The host helper retrieves the existing inventory secret from the ignored, owner-only laboratory credentials file and forwards only that value through ephemeral stdin to `python -m app.inventory_cli` in the running AccessProof application container. Administrative and employee credentials are never forwarded. No secret is baked into the image, configured in the Compose environment or written into inventory output.

The command exits with a nonzero status and a redacted diagnostic on failure. The web application still provides only public identification and process liveness. Interactive views for the inventory are Phase 11 work.

## Inventory scope and model

Keycloak realm roles represent capabilities at realm level. The protected resource API uses those roles. Phase 4 enumerates every realm role available to the existing inventory service account, including newly configured custom roles and built-in roles. It never uses the six expected business role names as a production filter. It also collects each visible user, group and direct group membership. Disabled users remain part of the inventory.

| Model | Key fields |
|---|---|
| `Inventory` | Provider, realm, identities, roles, groups |
| `Identity` | Stable provider ID, username, enabled flag, group IDs, direct role IDs and assignment paths |
| `Role` | Stable provider ID, name and direct composite child role IDs |
| `Group` | Stable provider ID, name, path, parent group ID and direct role IDs |
| `RoleAssignment` | Effective role ID, source type, optional membership/source group IDs and role path |

IDs represent actual provider objects, allowing later comparisons even when a name changes. The model omits email addresses, personal profile attributes, raw provider responses and authentication data. The `Identity.effective_role_ids` property deduplicates all effective role IDs. JSON includes the underlying `assignments`, which preserve every distinct path; the role catalog maps their IDs to readable role names.

### Assignment provenance

- **Direct** means the user itself has the named realm role mapped explicitly.
- **Group** means the role is mapped to a group the user belongs to or an ancestor of that group. `membership_group_id` identifies the group joined by the user; `source_group_id` identifies the group that holds the role.
- **Composite** means a mapped role includes another role, which may itself include additional roles. `role_path` begins at the explicit user/group mapping and ends at the effective role. Group identifiers are retained if the composite path originated from a group.

A single effective permission may have several independent assignment paths. Removing one of them may still leave the employee with access if another remains. AccessProof preserves each path for later drift analysis.

For example, the verified baseline includes the following business-role relationships.

| Identity | Explicit user role | Group-derived role | Composite-derived role(s) |
|---|---|---|---|
| alice | — | `hr-manager` | `employee` |
| bob | — | `finance-user` | `employee` |
| charlie | — | `developer` | `employee` |
| david | `administrator` | — | `hr-manager`, `finance-user`, `developer`, `employee` |
| emma | — | `intern` | `employee` |

David has three separate paths to `employee` because each of `hr-manager`, `finance-user` and `developer` includes it. His five unique effective roles are represented by seven assignment paths. The complete baseline contains five user identities, five groups, nine realm roles (six business and three built-in), thirteen unique effective identity/role pairs and fifteen assignment paths.

## Connector boundary and failure handling

`app.inventory.InventoryProvider.collect()` defines the provider boundary. `app.providers.keycloak.KeycloakConnector` implements it with Pydantic models and HTTPX. An application caller supplies `KeycloakSettings` and its inventory `SecretStr`, then obtains a complete `Inventory` in memory. The adapter performs these steps:

1. Obtain a fresh OAuth 2.0 client-credentials access token from the configured realm using `accessproof-inventory`.
2. Read realm-role, user and group lists with explicit `first`/`max` pagination. Child groups and user memberships are paginated as well. Continue until an empty page, even when the provider returns fewer records than requested.
3. Read explicit user and group role mappings, plus direct realm composite relationships using role IDs. Derive role assignment paths through the group hierarchy and composite relationships.
4. Reconcile calculated effective role IDs for every user with Keycloak's effective realm-role endpoint.
5. Return the complete normalized inventory; discard the temporary HTTP client and service-account access token.

The adapter authenticates only to the operator-configured provider origin, with a five-second HTTP timeout, redirects disabled and environment proxies disabled. It uses the bearer credential solely for Keycloak Admin REST API GET requests within the configured realm. Keycloak validates the service-account token on those reads. The connector does not use operator tokens or perform changes to provider configuration.

| Error category | Meaning |
|---|---|
| `authentication` | Token exchange or authenticated request rejected, or credential missing |
| `forbidden` | Keycloak denied the inventory operation |
| `unavailable` | Network, timeout, rate limit or server failure |
| `invalid_response` | Unexpected response status, malformed JSON, token or record |
| `inconsistent` | Duplicate objects/pages, unknown relationships, cycles or conflicting effective roles |

Any collection failure prevents a successful result. A genuinely empty realm can return an empty inventory. Provider responses are read over several requests, so the inventory represents a best-effort current collection in the isolated lab, with relationship and effective-role consistency checks. Collection is non-atomic and may span configuration changes between requests.

### Configuration

| Setting | Default in Docker |
|---|---|
| `KEYCLOAK_INTERNAL_URL` | `http://accessproof-keycloak:8080` |
| `KEYCLOAK_REALM` | `accessproof-demo` |
| `KEYCLOAK_INVENTORY_CLIENT_ID` | `accessproof-inventory` |
| `KEYCLOAK_INVENTORY_PAGE_SIZE` | `100` |

A native process defaults to the VM loopback origin `http://127.0.0.1:8080`. Use only the authorized local provider. The service-account secret is supplied separately and kept in memory. The application container requires no credential bind mount. The inventory account has `view-users` and `view-realm`, and is forbidden from enumerating the client-management inventory or creating users. Client-role catalog and organization inventory are outside the realm-role contract; no extra role was granted. If roles cannot be explained through the supported realm graph and group mappings, the effective-role check fails the collection. A successful response requires reconciled provenance.

## Validation

```bash
make keycloak-check
ACCESSPROOF_SMOKE=1 ACCESSPROOF_KEYCLOAK_TEST=1 make test
make lint
make config
make security-check
```

Mocked HTTP tests exercise multi-page results, nested group inheritance, overlapping grants, malformed responses, credential errors, timeouts, denied operations and inconsistent relationships. The live integration tests compare actual inventory to the independently reviewed synthetic realm; force multiple pages using a page size of two; verify that the existing service account is denied administrative operations; and compare the deployed inventory command with the native connector's normalized result. The previous 48-case resource API integration matrix remains part of the full suite.

See [project status](PROJECT_STATUS.md) for measured results. The inventory is in memory only. Scheduled collection, historical persistence, drift detection and the dashboard are later authorized phases.

References: [Keycloak Admin REST API 26.8](https://www.keycloak.org/docs-api/26.8.0/rest-api/index.html), [Keycloak administration guide](https://www.keycloak.org/docs/latest/server_admin/).
