"""Opt-in live Docker deployment checks on the VM's loopback interface."""

import json
import os
from urllib.request import urlopen

import pytest

pytestmark = pytest.mark.skipif(
    os.environ.get("ACCESSPROOF_SMOKE") != "1",
    reason="requires the two running local Docker application services",
)


@pytest.mark.parametrize(
    ("port_variable", "default_port", "expected"),
    [
        (
            "ACCESSPROOF_PORT",
            8000,
            {"service": "accessproof", "status": "ok", "version": "0.1.0"},
        ),
        ("RESOURCE_API_PORT", 8001, {"service": "accessproof-resource-api", "status": "ok"}),
    ],
)
def test_running_service_liveness(
    port_variable: str, default_port: int, expected: dict[str, str]
) -> None:
    port = int(os.environ.get(port_variable, str(default_port)))
    with urlopen(f"http://127.0.0.1:{port}/api/v1/health", timeout=3) as response:
        assert response.status == 200
        assert json.load(response) == expected
