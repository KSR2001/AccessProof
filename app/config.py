"""Settings for the local AccessProof application."""

from pathlib import Path
from typing import Literal

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.persistence.engine import PersistenceError, validate_database_path


class Settings(BaseSettings):
    """Validate the application's local environment, logging level and SQLite path."""

    model_config = SettingsConfigDict(
        env_prefix="ACCESSPROOF_", extra="ignore", hide_input_in_errors=True
    )

    environment: Literal["local", "test"] = "local"
    log_level: Literal["debug", "info", "warning", "error", "critical"] = "info"
    database_path: Path = Path("tmp/accessproof.sqlite3")

    @field_validator("database_path")
    @classmethod
    def check_database_path(cls, value: Path) -> Path:
        try:
            return validate_database_path(value)
        except PersistenceError:
            raise ValueError("Invalid local SQLite database path") from None
