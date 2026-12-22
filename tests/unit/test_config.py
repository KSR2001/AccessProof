import pytest
from pydantic import ValidationError

from app.config import Settings
from app.main import create_app


def test_settings_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ACCESSPROOF_ENVIRONMENT", raising=False)
    monkeypatch.delenv("ACCESSPROOF_LOG_LEVEL", raising=False)
    monkeypatch.delenv("ACCESSPROOF_DATABASE_PATH", raising=False)
    settings = Settings()
    assert settings.environment == "local"
    assert settings.log_level == "info"
    assert str(settings.database_path) == "tmp/accessproof.sqlite3"


def test_settings_read_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ACCESSPROOF_ENVIRONMENT", "test")
    monkeypatch.setenv("ACCESSPROOF_LOG_LEVEL", "warning")
    monkeypatch.setenv("ACCESSPROOF_DATABASE_PATH", "/var/lib/accessproof/accessproof.sqlite3")
    settings = create_app().state.settings
    assert settings.environment == "test"
    assert settings.log_level == "warning"
    assert str(settings.database_path) == "/var/lib/accessproof/accessproof.sqlite3"


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("ACCESSPROOF_ENVIRONMENT", "production"),
        ("ACCESSPROOF_LOG_LEVEL", "invalid"),
        ("ACCESSPROOF_DATABASE_PATH", ":memory:"),
        ("ACCESSPROOF_DATABASE_PATH", "sqlite:///tmp/bad.sqlite3"),
        ("ACCESSPROOF_DATABASE_PATH", "../escape/secret.sqlite3"),
        ("ACCESSPROOF_DATABASE_PATH", "   "),
    ],
)
def test_invalid_settings_rejected(monkeypatch: pytest.MonkeyPatch, name: str, value: str) -> None:
    monkeypatch.setenv(name, value)
    with pytest.raises(ValidationError) as error:
        create_app()
    assert f"input_value={value!r}" not in str(error.value)


def test_future_dependencies_not_required(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("KEYCLOAK_INTERNAL_URL", "KEYCLOAK_INVENTORY_CLIENT_SECRET"):
        monkeypatch.delenv(name, raising=False)
    assert isinstance(create_app().state.settings, Settings)
