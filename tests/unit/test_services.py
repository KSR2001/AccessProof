import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app import __version__
from app.main import app as accessproof_app
from demo_resource_api.main import app as resource_api


def test_accessproof_import() -> None:
    assert isinstance(accessproof_app, FastAPI)


def test_accessproof_root() -> None:
    with TestClient(accessproof_app) as client:
        response = client.get("/")
    assert response.status_code == 200
    body = response.json()
    assert body["project"] == "AccessProof"
    assert body["version"] == __version__
    assert "security findings and report exports implemented" in body["development_status"]
    assert "Phase 14" in body["milestone"]


def test_accessproof_liveness() -> None:
    with TestClient(accessproof_app) as client:
        response = client.get("/api/v1/health")
    assert response.status_code == 200
    assert response.json() == {"service": "accessproof", "status": "ok", "version": __version__}


def test_resource_api_import() -> None:
    assert isinstance(resource_api, FastAPI)
    assert resource_api is not accessproof_app


def test_resource_api_root() -> None:
    with TestClient(resource_api) as client:
        response = client.get("/")
    assert response.status_code == 200
    assert response.json() == {
        "service": "accessproof-resource-api",
        "development_status": "Protected demonstration resources",
    }


def test_resource_api_liveness() -> None:
    with TestClient(resource_api) as client:
        response = client.get("/api/v1/health")
    assert response.status_code == 200
    assert response.json() == {"service": "accessproof-resource-api", "status": "ok"}


@pytest.mark.parametrize("application", [accessproof_app, resource_api])
def test_health_response_contains_only_public_fields(application: FastAPI) -> None:
    with TestClient(application) as client:
        body = client.get("/api/v1/health").json()
    expected_keys = (
        {"service", "status", "version"}
        if application is accessproof_app
        else {"service", "status"}
    )
    assert set(body) == expected_keys
    assert body["status"] == "ok"


def test_auditor_documented_routes_registered() -> None:
    assert {route.path for route in accessproof_app.routes} == {
        "/",
        "/api/v1/health",
        "/auth/callback",
        "/dashboard",
        "/dashboard/partials/summary",
        "/dashboard/inventory",
        "/dashboard/partials/inventory",
        "/dashboard/matrix",
        "/dashboard/partials/matrix",
        "/dashboard/partials/matrix/cell",
        "/dashboard/drift",
        "/dashboard/partials/drift",
        "/dashboard/findings",
        "/dashboard/partials/findings",
        "/dashboard/exports/audit.json",
        "/dashboard/exports/findings.csv",
        "/dashboard/exports/results.csv",
        "/static",
    }


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/resources/directory"),
        ("GET", "/resources/hr/records"),
        ("POST", "/resources/hr/records"),
        ("GET", "/resources/finance/reports"),
        ("POST", "/resources/finance/transactions"),
        ("GET", "/resources/it/repository"),
        ("POST", "/resources/it/deployment"),
        ("GET", "/resources/admin/settings"),
    ],
)
def test_business_endpoints_require_authentication(method: str, path: str) -> None:
    with TestClient(resource_api) as client:
        response = client.request(method, path)
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


def test_resource_api_has_only_documented_routes() -> None:
    expected = {
        ("GET", "/"),
        ("GET", "/api/v1/health"),
        ("GET", "/resources/directory"),
        ("GET", "/resources/hr/records"),
        ("POST", "/resources/hr/records"),
        ("GET", "/resources/finance/reports"),
        ("POST", "/resources/finance/transactions"),
        ("GET", "/resources/it/repository"),
        ("POST", "/resources/it/deployment"),
        ("GET", "/resources/admin/settings"),
    }
    actual = {(method, route.path) for route in resource_api.routes for method in route.methods}
    assert actual == expected


def test_oidc_callback_is_inert_and_never_echoes_query() -> None:
    with TestClient(accessproof_app) as client:
        response = client.get("/auth/callback", params={"code": "fixture", "state": "fixture"})
    assert response.status_code == 200
    assert "fixture" not in response.text
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["Referrer-Policy"] == "no-referrer"
