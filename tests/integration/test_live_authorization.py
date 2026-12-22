"""Real Phase 7 policy/inventory/browser/HTTP execution in the isolated VM."""

import os
import socket

import pytest
from pydantic import SecretStr

from app.authentication import KeycloakAuthentication
from app.authorization import AuthorizationEngine, AuthorizationSettings
from app.policy import load_policy
from app.providers.keycloak import KeycloakConnector, KeycloakSettings
from scripts.keycloak_lab import BASE_URL, local_credentials

pytestmark = pytest.mark.skipif(
    any(
        os.environ.get(flag) != "1"
        for flag in (
            "ACCESSPROOF_SMOKE",
            "ACCESSPROOF_KEYCLOAK_TEST",
            "ACCESSPROOF_BROWSER_TEST",
        )
    ),
    reason="requires deployed services, provisioned Keycloak and sandboxed Chromium",
)


@pytest.fixture(scope="module")
def audit_inputs():
    credentials = local_credentials()
    inventory = KeycloakConnector(
        KeycloakSettings(internal_url=BASE_URL), SecretStr(credentials["inventory_secret"])
    ).collect()
    passwords = {
        name: SecretStr(value) for name, value in credentials["employee_passwords"].items()
    }
    return inventory, passwords


def test_real_engine_executes_all_48_baseline_cases(audit_inputs):
    inventory, passwords = audit_inputs
    settings = AuthorizationSettings(
        resource_url=f"http://127.0.0.1:{os.environ.get('RESOURCE_API_PORT', '8001')}"
    )
    run = AuthorizationEngine(KeycloakAuthentication(), settings).run(
        load_policy(), inventory, passwords
    )
    assert run.passed and run.all_cases_attempted
    assert run.issues == ()
    assert len(run.results) == 48
    assert sum(r.http_status == 200 and r.observed == "allowed" for r in run.results) == 19
    assert sum(r.http_status == 403 and r.observed == "denied" for r in run.results) == 21
    assert (
        sum(r.http_status == 401 and r.observed == "anonymous_rejected" for r in run.results) == 8
    )
    assert all(r.verdict == "match" for r in run.results)
    users = {user.username: user.id for user in inventory.identities}
    assert all(r.case.identity_id == users.get(r.case.identity) for r in run.results)
    encoded = run.model_dump_json()
    assert all(password.get_secret_value() not in encoded for password in passwords.values())
    assert local_credentials()["inventory_secret"] not in encoded
    assert all(
        word not in encoded.lower()
        for word in ("access_token", "refresh_token", "cookie", "bearer")
    )


def test_real_unavailable_resource_is_never_a_successful_denial(audit_inputs):
    inventory, passwords = audit_inputs
    # Reserve our own loopback port without listening. This is a deterministic
    # connection-refusal target, not a scan of other host services.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as unavailable:
        unavailable.bind(("127.0.0.1", 0))
        port = unavailable.getsockname()[1]
        engine = AuthorizationEngine(
            KeycloakAuthentication(),
            AuthorizationSettings(resource_url=f"http://127.0.0.1:{port}", timeout_seconds=1),
        )
        run = engine.run(load_policy(), inventory, passwords)
    assert len(run.results) == 48 and run.all_cases_attempted
    assert not run.passed
    assert all(
        r.observed == "infrastructure_error"
        and r.verdict == "error"
        and r.http_status is None
        and r.evidence == "transport_error"
        for r in run.results
    )
