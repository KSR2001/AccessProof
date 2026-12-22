# Portfolio demonstration script

Use this 10–15 minute walkthrough to demonstrate **AccessProof** live in an interview, portfolio
review, or classroom session. Every command targets `127.0.0.1` using synthetic identities only
and contains zero real credentials.

## Preparation (before presenting)

Ensure the isolated local laboratory is running and clean:

```bash
source .venv/bin/activate
make keycloak-up
make keycloak-check
make up
make status
```

Verify `http://127.0.0.1:8000/dashboard` opens cleanly in your local browser.

---

## Step 1 — Show the clean 48-case secure baseline (~2 min)

Explain the core thesis: *"Trust Your Identities. Verify Their Access."* AccessProof independently
compares `policies/baseline.yaml` (expected policy), Keycloak (configured IAM permissions), and
`demo_resource_api` (observed HTTP enforcement).

```bash
make audit
```

**Point out in the JSON summary:**
- `status: "completed"`, `passed: true`, `recorded_case_count: 48`, `finding_count: 0`,
  `drift_event_count: 0`.
- Credentials stayed strictly on the VM host; only sanitized JSON entered the container's SQLite DB.

**Show in the browser (`http://127.0.0.1:8000/dashboard`):**
1. **Overview (`/dashboard`):** Green *Baseline Verified* banner, Chart.js doughnut showing
   **19 Allowed**, **21 Authenticated 403 Denials**, and **8 Anonymous 401 Rejections**.
2. **Identities & Roles (`/dashboard/inventory`):** Show `1 direct · 4 group · 10 composite`
   provenance—highlight how **David** holds `administrator` directly and inherits `employee` via
   three composite paths, while **Alice**, **Bob**, **Charlie**, and **Emma** inherit roles through
   department groups.
3. **Access Matrix (`/dashboard/matrix`):** Click any `ALLOW · 200`, `DENY · 403`, and `ANON · 401`
   cell to show the HTMX evidence panel (method, path, expected vs. observed, allowlisted evidence
   code, zero tokens).

---

## Step 2 — Run all five controlled cybersecurity scenarios (~4 min)

Run the reproducible local demonstration suite:

```bash
make demo-scenarios
```

*(If running in an environment where Chromium user-namespace sandboxing is unavailable, add
`--pkce-direct` via `.venv/bin/python -m scripts.demo_scenarios run --scenario all --pkce-direct`.)*

**Walk through the three security lessons in the output:**
1. **Excessive IAM Grant (`excessive-iam`):** Temporarily granting direct `finance-user` to
   `emma` (Intern) causes **2 drift additions** (`finance-user` direct + `employee` composite) and
   **2 Excessive Access findings** (`finance.write` **critical**, `finance.read` **high**) citing
   `finance-user (direct)` provenance—then automatically rolls back.
2. **Overly Permissive API Rule (`api-over-permissive`):** Even with **0 Keycloak drift** (IAM
   configuration looks spotless!), an ephemeral loopback API accepting `employee` on
   `finance.read` produces **3 Excessive Access findings** (`alice`, `charlie`, `emma`), while
   `anonymous` is still rejected `401`.
3. **Incorrect API Denial (`api-incorrect-deny`):** Restricting `hr.read` to `administrator`
   produces **0 Keycloak drift** and **1 Incorrect Denial finding** (`alice`, **medium**) citing
   `hr-manager (group: Human Resources)`.
4. **Direct + Inherited Drift (`permission-drift`):** Adding/removing direct `finance-user` and
   `Human Resources` group on `emma` records **5 exact additions**, **5 exact removals**, and
   **0 net drift** after rollback.

---

## Step 3 — Inspect findings, drift, and sanitized exports (~3 min)

Open **`/dashboard/findings`** and **`/dashboard/drift`** in the browser:
- Show the **Portable Sanitized Report Exports** toolbar on `/dashboard/findings`.
- Click **Download Audit JSON**, **Download Findings CSV**, and **Download All Results CSV (48)**.
- Highlight two concrete security controls:
  - **Zero secrets:** No JWTs, `Bearer` headers, passwords, or cookies ever appear in reports.
  - **CSV formula-injection defense:** Any cell beginning with `=`, `+`, `-`, `@`, `\t`, `\r`, or
    `\n` is neutralized with a leading apostrophe (`'`).

---

## Step 4 — Verify release acceptance and clean teardown (~2 min)

```bash
make test-acceptance
make security-check
make keycloak-check
make down
make status
```

**Closing points:**
- `make test-acceptance` verifies all V1.0 Definition-of-Done criteria live.
- `make security-check` confirms `0` known vulnerabilities across all hash-pinned runtime and dev
  dependencies.
- `make keycloak-check` confirms the exact synthetic baseline is restored cleanly after all demos.
- `make down` stops both Python containers while preserving named volumes.
