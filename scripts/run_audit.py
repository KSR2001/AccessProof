"""Native VM helper to run a real 48-case audit and persist sanitized results to SQLite.

Credentials stay strictly on the VM host. Only sanitized Inventory and AuthorizationRun
JSON are piped over ephemeral stdin to app.persistence_cli inside accessproof-app (or
written directly when --local-db is specified).
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

from pydantic import SecretStr

from app.authentication import KeycloakAuthentication
from app.authorization import AuthorizationEngine, AuthorizationSettings
from app.drift import compare_with_previous
from app.findings import generate_and_save_findings
from app.persistence import AuditRepository, create_sqlite_engine
from app.policy import load_policy
from app.providers.keycloak import KeycloakConnector, KeycloakSettings
from scripts.keycloak_lab import BASE_URL, INVENTORY, REALM, local_credentials

ROOT = Path(__file__).resolve().parents[1]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Execute a real local 48-case audit and persist sanitized results."
    )
    parser.add_argument(
        "--local-db",
        type=Path,
        default=None,
        help="Persist directly to a host SQLite path instead of the running app container.",
    )
    args = parser.parse_args(argv)

    credentials = local_credentials()
    inventory = KeycloakConnector(
        KeycloakSettings(internal_url=BASE_URL, realm=REALM, inventory_client_id=INVENTORY),
        SecretStr(credentials["inventory_secret"]),
    ).collect()
    passwords = {
        name: SecretStr(value) for name, value in credentials["employee_passwords"].items()
    }
    resource_port = int(os.environ.get("RESOURCE_API_PORT", "8001"))
    run = AuthorizationEngine(
        KeycloakAuthentication(),
        AuthorizationSettings(resource_url=f"http://127.0.0.1:{resource_port}"),
    ).run(load_policy(), inventory, passwords)

    if args.local_db is not None:
        engine = create_sqlite_engine(args.local_db)
        try:
            repo = AuditRepository(engine)
            repo.initialize()
            snapshot = repo.save_inventory_snapshot(inventory)
            stored = repo.save_audit_run(run, snapshot_id=snapshot.snapshot_id)
            saved_findings = generate_and_save_findings(repo, stored.run_id)
            drift_outcome = compare_with_previous(repo, snapshot.snapshot_id, persist=True)
            drift_count = len(drift_outcome[0].events) if drift_outcome is not None else 0
        finally:
            engine.dispose()
        summary = {
            "snapshot_id": snapshot.snapshot_id,
            "run_id": stored.run_id,
            "status": stored.status,
            "passed": stored.passed,
            "recorded_case_count": stored.recorded_case_count,
            "expected_case_count": stored.expected_case_count,
            "finding_count": len(saved_findings),
            "drift_event_count": drift_count,
        }
    else:
        envelope = json.dumps(
            {
                "inventory": json.loads(inventory.model_dump_json()),
                "run": json.loads(run.model_dump_json()),
            }
        )
        subprocess.run(["sh", "scripts/check-local-docker.sh"], cwd=ROOT, check=True)
        persisted = subprocess.run(
            [
                "docker",
                "compose",
                "exec",
                "-T",
                "accessproof-app",
                "python",
                "-m",
                "app.persistence_cli",
            ],
            cwd=ROOT,
            input=envelope,
            text=True,
            capture_output=True,
            timeout=30,
            check=False,
        )
        if persisted.returncode != 0:
            print(persisted.stderr.strip() or "Failed to persist audit run", file=sys.stderr)
            return 1
        summary = json.loads(persisted.stdout.strip())

    print(json.dumps(summary, indent=2))
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
