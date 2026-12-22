import json
import os
import subprocess
import sys
from pathlib import Path
from textwrap import dedent

import httpx
import pytest

from scripts.keycloak_lab import ISSUER, local_credentials

pytestmark = pytest.mark.skipif(
    os.environ.get("ACCESSPROOF_KEYCLOAK_TEST") != "1",
    reason="requires the provisioned local Keycloak laboratory",
)


def test_live_keycloak_baseline() -> None:
    root = Path(__file__).resolve().parents[2]
    subprocess.run([sys.executable, "scripts/keycloak_lab.py", "check"], cwd=root, check=True)


@pytest.mark.skipif(
    os.environ.get("ACCESSPROOF_SMOKE") != "1",
    reason="requires the running AccessProof application container",
)
def test_internal_keycloak_discovery_and_inventory() -> None:
    public = httpx.get(f"{ISSUER}/protocol/openid-connect/certs", timeout=10, trust_env=False)
    public.raise_for_status()
    key_ids = [key["kid"] for key in public.json()["keys"]]
    # Pass the inventory secret through ephemeral stdin, avoiding command arguments and logs.
    probe_input = json.dumps(
        {"key_ids": key_ids, "inventory_secret": local_credentials()["inventory_secret"]}
    )
    probe = dedent("""
        import base64
        import json
        import sys
        import urllib.parse
        import urllib.request

        inputs = json.load(sys.stdin)
        origin = "http://accessproof-keycloak:8080"
        realm = "accessproof-demo"
        internal = f"{origin}/realms/{realm}"
        issuer = "http://127.0.0.1:8080/realms/accessproof-demo"
        protocol = "/protocol/openid-connect"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def get(url, headers=None):
            request = urllib.request.Request(url, headers=headers or {})
            with opener.open(request, timeout=10) as response:
                return json.load(response)

        discovery = get(f"{internal}/.well-known/openid-configuration")
        assert discovery["issuer"] == issuer
        assert discovery["authorization_endpoint"] == issuer + protocol + "/auth"
        assert discovery["token_endpoint"] == internal + protocol + "/token"
        assert discovery["jwks_uri"] == internal + protocol + "/certs"
        keys = get(discovery["jwks_uri"])
        assert {key["kid"] for key in keys["keys"]} == set(inputs["key_ids"])

        form = urllib.parse.urlencode({
            "grant_type": "client_credentials", "client_id": "accessproof-inventory",
            "client_secret": inputs["inventory_secret"],
        }).encode()
        request = urllib.request.Request(discovery["token_endpoint"], data=form,
            headers={"Content-Type": "application/x-www-form-urlencoded"})
        with opener.open(request, timeout=10) as response:
            access_token = json.load(response)["access_token"]
        users = get(f"{origin}/admin/realms/{realm}/users",
                    {"Authorization": f"Bearer {access_token}"})
        employees = {u["username"] for u in users
                     if not u["username"].startswith("service-account-")}
        assert employees == {"alice", "bob", "charlie", "david", "emma"}
        # The provider accepted the token; inspect its claims solely for configuration evidence.
        payload = access_token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        assert claims["iss"] == issuer and claims["azp"] == "accessproof-inventory"
        audience = claims["aud"]
        assert "http://127.0.0.1:8080/admin/realms/accessproof-demo" in audience
    """)
    root = Path(__file__).resolve().parents[2]
    subprocess.run(["sh", "scripts/check-local-docker.sh"], cwd=root, check=True)
    subprocess.run(
        ["docker", "compose", "exec", "-T", "accessproof-app", "python", "-c", probe],
        input=probe_input,
        text=True,
        cwd=root,
        check=True,
    )
