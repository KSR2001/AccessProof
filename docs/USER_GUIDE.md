# AccessProof setup and user guide

This guide walks a new learner or reviewer from a fresh checkout to running real 48-case IAM
authorization audits, exploring all five local dashboard views, exporting sanitized reports, and
shutting down cleanly.

## 1. Prerequisites

- **OS:** Ubuntu Linux x86-64 (or compatible Linux VM) with ~4 vCPUs, 6+ GiB RAM, and local
  loopback ports `8000`, `8001`, and `8080` available.
- **Tools:** Docker Engine + Docker Compose plugin (non-root local daemon access), Python 3.12,
  `make`, `git`, and `curl`.

Verify prerequisites from the repository root:

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install --require-hashes --only-binary=:all: -r requirements-dev.lock
make check-env
```

## 2. Start the isolated IAM laboratory

```bash
# 1. Start and provision local Keycloak (127.0.0.1:8080) with 5 synthetic employees & 6 roles
make keycloak-up
make keycloak-check

# 2. Build and start AccessProof (127.0.0.1:8000) and the independent Resource API (127.0.0.1:8001)
make config
make build
make up
make status
```

First-time `make keycloak-up` creates owner-only (`0600`), Git-ignored synthetic credentials in
`infrastructure/keycloak/local/credentials.json` and removes its temporary bootstrap client
automatically.

## 3. Install the local headless Chromium runtime (for native browser logins)

Playwright runs natively on the VM so registered loopback redirects (`127.0.0.1:8000/auth/callback`)
work without bundling browsers into Docker containers:

```bash
make browser-install
make authenticate
```

> **Note on Ubuntu 26.04 AppArmor:** Run Chromium-backed commands (`make authenticate`,
> `make audit`, `make demo-scenarios`, or `ACCESSPROOF_BROWSER_TEST=1`) from an ordinary desktop
> or VS Code terminal whose AppArmor profile allows unprivileged user namespaces. Never disable
> Chromium sandboxing or host AppArmor protections.

## 4. Run a real 48-case persisted audit

```bash
make audit
```

What `make audit` does:
1. Collects the live normalized realm inventory from Keycloak using the read-only service account.
2. Authenticates all five synthetic employees sequentially via real OIDC Authorization Code + PKCE.
3. Executes all 48 independent policy cases (40 authenticated + 8 anonymous) against
   `http://127.0.0.1:8001`.
4. Pipes **only sanitized JSON** (zero tokens or passwords) into `accessproof-app`'s SQLite volume
   (`/var/lib/accessproof/accessproof.sqlite3`), automatically generating findings and comparing
   against the previous complete snapshot for permission drift.

## 5. Explore the local security dashboard

Open [http://127.0.0.1:8000/dashboard](http://127.0.0.1:8000/dashboard) in your VM browser. All
five V1 views are live, read-only, loopback-only, and free of external CDNs:

| View | URL | What you can inspect |
|---|---|---|
| **Overview** | `/dashboard` | Latest audit verdict banner, KPI cards, Chart.js 6-category breakdown, recent runs, recent snapshots, and HTMX **Refresh Summary** button. |
| **Identities & Roles** | `/dashboard/inventory` | Searchable **Identities**, **Roles**, and **Groups** tabs showing direct, group-derived, and composite assignment provenance (`1 direct · 4 group · 10 composite` in baseline) plus historical snapshot switcher. |
| **Access Matrix** | `/dashboard/matrix` | Interactive 6×8 (48-cell) expected-vs-observed matrix, verdict highlight filters (`Discrepancies`, `Errors`, `Matches`), historical run selector, and click-to-inspect sanitized per-case evidence panel. |
| **Permission Drift** | `/dashboard/drift` | Snapshot timeline (marking `complete` vs. `incomplete`) and side-by-side comparison of any two complete snapshots highlighting exact direct, group, and composite additions/removals. |
| **Findings & Exports** | `/dashboard/findings` | Categorized findings (`Excessive Access`, `Incorrect Denial`, `Auth Error`, `Infrastructure Error`, `Session Issue`) with severity/category HTMX filters, deep-links into Matrix & Inventory, and one-click downloads. |

### Download sanitized reports

From `/dashboard/findings` (or directly via `curl` on loopback):
- **Audit Report JSON (`1.0`):** `GET http://127.0.0.1:8000/dashboard/exports/audit.json`
- **Findings CSV (formula-safe):** `GET http://127.0.0.1:8000/dashboard/exports/findings.csv`
- **All Results CSV (48 cases, formula-safe):** `GET http://127.0.0.1:8000/dashboard/exports/results.csv`

Add `?run_id=<id>` to export any historical audit run. All downloads exclude passwords, tokens,
cookies, and raw HTTP headers, and neutralize spreadsheet formula triggers (`=`, `+`, `-`, `@`).

## 6. Run controlled cybersecurity scenarios and restore baseline

```bash
make demo-scenarios
make demo-restore
make keycloak-check
```

See [Controlled Demonstration Scenarios](DEMO_SCENARIOS.md) and the presenter [Demo Script](DEMO_SCRIPT.md).

## 7. Stop services cleanly (preserving volumes)

```bash
make down          # Stops accessproof-app and accessproof-resource-api; preserves SQLite volume
make keycloak-down # Optional: stops Keycloak while preserving its realm volume
make status        # Confirms container state
```

## 8. Common troubleshooting

- **Dashboard shows "Explicit Empty State":** Expected on a fresh volume before your first audit.
  Run `make audit` (or `make inventory`) to persist real records.
- **Dashboard shows HTTP 503 ("Persisted Audit Database Unavailable"):** The SQLite file configured
  by `ACCESSPROOF_DATABASE_PATH` is unreadable, corrupt, or has an unsupported schema version.
  Raw filesystem paths and SQLite errors are intentionally withheld.
- **Keycloak check fails after an interrupted demo:** Run `make demo-restore && make keycloak-check`
  to reconcile all synthetic role/group assignments without resetting passwords or deleting volumes.
- **Port conflict on 8000/8001/8080:** Run `make check-env` to inspect existing local listeners.
