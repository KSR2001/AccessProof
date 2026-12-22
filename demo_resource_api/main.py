"""Independent resource API, with synthetic and repeatable protected operations."""

import json
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Request
from pydantic import BaseModel, ConfigDict

from demo_resource_api.security import Settings, require_roles

MAX_WRITE_BODY_BYTES = 4096


class DemoWrite(BaseModel):
    """Every write is an isolated simulation with a fixed synthetic input."""

    model_config = ConfigDict(extra="forbid")
    reference: Literal["demo"]


async def validate_write(request: Request) -> None:
    # Authorization dependencies run before reading the input. Invalid or oversized bodies
    # never expose submitted data in an error response and cannot mutate any state.
    try:
        raw = await request.body()
        if len(raw) > MAX_WRITE_BODY_BYTES:
            raise ValueError("Write payload exceeds size bound")
        DemoWrite.model_validate(json.loads(raw))
    except (ValueError, UnicodeDecodeError):
        raise HTTPException(422, "Expected the synthetic demo reference") from None


def create_app(settings: Settings | None = None) -> FastAPI:
    app = FastAPI(
        title="AccessProof resource API",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.settings = settings if settings is not None else Settings()

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("Cache-Control", "no-store")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

    @app.get("/")
    def identify() -> dict[str, str]:
        return {
            "service": "accessproof-resource-api",
            "development_status": "Protected demonstration resources",
        }

    @app.get("/api/v1/health")
    def health() -> dict[str, str]:
        """Report liveness without claiming authorization readiness."""
        return {"service": "accessproof-resource-api", "status": "ok"}

    # Each operation owns its rule. Roles are effective realm roles issued by Keycloak;
    # the resource API has no dependency on the auditor or its expected policy.
    @app.get("/resources/directory", dependencies=[Depends(require_roles("employee"))])
    def directory() -> dict:
        return {"operation": "directory.read", "data": {"department": "Demo Corporation"}}

    @app.get("/resources/hr/records", dependencies=[Depends(require_roles("hr-manager"))])
    def hr_read() -> dict:
        return {"operation": "hr.read", "data": {"record_id": "demo-employee-001"}}

    @app.post("/resources/hr/records", dependencies=[Depends(require_roles("hr-manager"))])
    async def hr_write(request: Request) -> dict:
        await validate_write(request)
        return {"operation": "hr.write", "data": {"simulation": "record update accepted"}}

    @app.get("/resources/finance/reports", dependencies=[Depends(require_roles("finance-user"))])
    def finance_read() -> dict:
        return {"operation": "finance.read", "data": {"report_id": "demo-report-001"}}

    @app.post(
        "/resources/finance/transactions", dependencies=[Depends(require_roles("finance-user"))]
    )
    async def finance_write(request: Request) -> dict:
        await validate_write(request)
        return {"operation": "finance.write", "data": {"simulation": "transaction accepted"}}

    @app.get(
        "/resources/it/repository", dependencies=[Depends(require_roles("developer", "intern"))]
    )
    def it_read() -> dict:
        return {"operation": "it.read", "data": {"repository": "demo-repository"}}

    @app.post("/resources/it/deployment", dependencies=[Depends(require_roles("developer"))])
    async def it_deploy(request: Request) -> dict:
        await validate_write(request)
        return {"operation": "it.deploy", "data": {"simulation": "deployment accepted"}}

    @app.get("/resources/admin/settings", dependencies=[Depends(require_roles("administrator"))])
    def admin_read() -> dict:
        return {"operation": "admin.read", "data": {"mode": "synthetic-laboratory"}}

    return app


app = create_app()
