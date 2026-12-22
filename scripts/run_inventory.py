"""Run the inventory in the deployed app, forwarding only its own secret via stdin."""

import subprocess
import sys

from scripts.keycloak_lab import ROOT, LabError, local_credentials


def main() -> int:
    try:
        secret = local_credentials()["inventory_secret"]
        if not isinstance(secret, str) or not secret:
            raise LabError("Inventory service account credential is missing")
    except (LabError, KeyError, ValueError, OSError):
        print("Cannot load the local inventory credential; run make keycloak-up", file=sys.stderr)
        return 1
    subprocess.run(["sh", "scripts/check-local-docker.sh"], cwd=ROOT, stdout=sys.stderr, check=True)
    result = subprocess.run(
        ["docker", "compose", "exec", "-T", "accessproof-app", "python", "-m", "app.inventory_cli"],
        cwd=ROOT,
        input=secret,
        text=True,
        check=False,
    )
    return result.returncode


if __name__ == "__main__":
    sys.exit(main())
