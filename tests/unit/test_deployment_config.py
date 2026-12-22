from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def test_compose_service_boundaries() -> None:
    with (ROOT / "docker-compose.yml").open() as file:
        definition = yaml.safe_load(file)
    services = definition["services"]
    assert set(services) == {"accessproof-app", "accessproof-resource-api", "accessproof-keycloak"}
    assert set(definition["volumes"]) == {"accessproof-data", "keycloak-data"}
    assert definition["networks"] == {"laboratory": {"driver": "bridge"}}

    default_bindings = {
        "accessproof-app": "127.0.0.1:${ACCESSPROOF_PORT:-8000}:8000",
        "accessproof-resource-api": "127.0.0.1:${RESOURCE_API_PORT:-8001}:8001",
        "accessproof-keycloak": "127.0.0.1:${KEYCLOAK_PORT:-8080}:8080",
    }
    for name, service in services.items():
        assert service["ports"] == [default_bindings[name]]
        assert service["networks"] == ["laboratory"]
        assert not service.get("privileged", False)
        assert "network_mode" not in service
        assert "cap_add" not in service
        assert service["cap_drop"] == ["ALL"]
        assert "no-new-privileges:true" in service["security_opt"]
        assert "healthcheck" in service
        assert "devices" not in service

    assert services["accessproof-keycloak"]["profiles"] == ["keycloak"]
    assert services["accessproof-keycloak"]["volumes"] == ["keycloak-data:/opt/keycloak/data"]
    assert services["accessproof-app"]["volumes"] == ["accessproof-data:/var/lib/accessproof"]
    assert not services["accessproof-resource-api"].get("volumes")
    for name in ("accessproof-app", "accessproof-resource-api"):
        assert not services[name].get("profiles")
        assert services[name]["user"] == "10001:10001"
        assert services[name]["read_only"] is True
        assert "depends_on" not in services[name]
        dockerfile = ROOT / services[name]["build"]["dockerfile"]
        contents = dockerfile.read_text()
        assert "FROM python:3.12.16-slim-bookworm@sha256:" in contents
        assert "--require-hashes" in contents
        assert "USER 10001:10001" in contents


def test_resource_api_trusted_oidc_coordinates() -> None:
    definition = yaml.safe_load((ROOT / "docker-compose.yml").read_text())
    environment = definition["services"]["accessproof-resource-api"]["environment"]
    assert environment["RESOURCE_API_ISSUER"] == (
        "${KEYCLOAK_ISSUER_URL:-http://127.0.0.1:8080/realms/accessproof-demo}"
    )
    assert environment["RESOURCE_API_JWKS_URL"] == (
        "${KEYCLOAK_INTERNAL_URL:-http://accessproof-keycloak:8080}/realms/"
        "${KEYCLOAK_REALM:-accessproof-demo}/protocol/openid-connect/certs"
    )
    dockerfile = ROOT / "infrastructure/docker/Dockerfile.resource-api"
    assert "--no-access-log" in dockerfile.read_text()


def test_inventory_modules_are_in_image_without_secret_environment() -> None:
    definition = yaml.safe_load((ROOT / "docker-compose.yml").read_text())
    environment = definition["services"]["accessproof-app"]["environment"]
    assert environment["KEYCLOAK_INTERNAL_URL"] == (
        "${KEYCLOAK_INTERNAL_URL:-http://accessproof-keycloak:8080}"
    )
    assert environment["KEYCLOAK_REALM"] == "${KEYCLOAK_REALM:-accessproof-demo}"
    assert environment["KEYCLOAK_INVENTORY_CLIENT_ID"] == (
        "${KEYCLOAK_INVENTORY_CLIENT_ID:-accessproof-inventory}"
    )
    assert not any("SECRET" in key or "PASSWORD" in key or "TOKEN" in key for key in environment)
    dockerfile = (ROOT / "infrastructure/docker/Dockerfile.app").read_text()
    allowlist = (ROOT / ".dockerignore").read_text().splitlines()
    for module in (
        "app/inventory.py",
        "app/inventory_cli.py",
        "app/providers/__init__.py",
        "app/providers/keycloak.py",
    ):
        assert module in dockerfile
        assert f"!{module}" in allowlist


def test_application_callback_access_logging_disabled() -> None:
    dockerfile = ROOT / "infrastructure/docker/Dockerfile.app"
    assert "--no-access-log" in dockerfile.read_text()


def test_persistence_modules_are_packaged_for_app_only() -> None:
    definition = yaml.safe_load((ROOT / "docker-compose.yml").read_text())
    app_env = definition["services"]["accessproof-app"]["environment"]
    assert app_env["ACCESSPROOF_DATABASE_PATH"] == (
        "${ACCESSPROOF_DATABASE_PATH:-/var/lib/accessproof/accessproof.sqlite3}"
    )
    app_dockerfile = (ROOT / "infrastructure/docker/Dockerfile.app").read_text()
    resource_dockerfile = (ROOT / "infrastructure/docker/Dockerfile.resource-api").read_text()
    allowlist = (ROOT / ".dockerignore").read_text().splitlines()
    for module in (
        "app/persistence/__init__.py",
        "app/persistence/engine.py",
        "app/persistence/models.py",
        "app/persistence/repository.py",
    ):
        assert module in app_dockerfile
        assert f"!{module}" in allowlist
        assert module not in resource_dockerfile
    assert "app/authorization.py" not in app_dockerfile
    assert "app/authentication.py" not in app_dockerfile


def test_dashboard_assets_are_packaged_for_app_only() -> None:
    app_dockerfile = (ROOT / "infrastructure/docker/Dockerfile.app").read_text()
    resource_dockerfile = (ROOT / "infrastructure/docker/Dockerfile.resource-api").read_text()
    allowlist = (ROOT / ".dockerignore").read_text().splitlines()
    for item in (
        "app/dashboard.py",
        "app/dashboard_drift.py",
        "app/dashboard_findings.py",
        "app/dashboard_inventory.py",
        "app/dashboard_matrix.py",
        "app/drift.py",
        "app/findings.py",
        "app/persistence_cli.py",
        "app/reporting.py",
        "app/templates/",
        "app/static/",
    ):
        assert item in app_dockerfile
        assert item not in resource_dockerfile
    for asset in (
        "app/dashboard.py",
        "app/dashboard_drift.py",
        "app/dashboard_findings.py",
        "app/dashboard_inventory.py",
        "app/dashboard_matrix.py",
        "app/drift.py",
        "app/findings.py",
        "app/persistence_cli.py",
        "app/reporting.py",
        "app/templates/base.html",
        "app/templates/dashboard.html",
        "app/templates/drift.html",
        "app/templates/findings.html",
        "app/templates/inventory.html",
        "app/templates/matrix.html",
        "app/templates/planned.html",
        "app/templates/partials/summary.html",
        "app/templates/partials/drift_panel.html",
        "app/templates/partials/findings_panel.html",
        "app/templates/partials/inventory_panel.html",
        "app/templates/partials/matrix_panel.html",
        "app/templates/partials/case_detail.html",
        "app/static/css/dashboard.css",
        "app/static/js/dashboard.js",
        "app/static/vendor/htmx.min.js",
        "app/static/vendor/chart.umd.min.js",
    ):
        assert f"!{asset}" in allowlist
