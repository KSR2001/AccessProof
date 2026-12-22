"""AccessProof service identification, liveness, OIDC callback and local dashboard."""

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles

from app import __version__
from app.config import Settings
from app.dashboard import STATIC_DIR, register_dashboard_routes


def create_app() -> FastAPI:
    """Validate local settings and create the application."""
    application = FastAPI(
        title="AccessProof",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    application.state.settings = Settings()
    application.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    register_dashboard_routes(application)

    @application.middleware("http")
    async def default_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

    @application.get("/", response_model=None)
    def identify(request: Request) -> Response:
        if "text/html" in request.headers.get("accept", "").lower():
            return RedirectResponse(url="/dashboard", status_code=303)
        return JSONResponse(
            {
                "project": "AccessProof",
                "version": __version__,
                "development_status": (
                    "Inventory, browser authentication, persistence, dashboard views, "
                    "permission drift detection, security findings and report exports implemented"
                ),
                "milestone": "Phase 14 — Security findings and report exports",
            }
        )

    @application.get("/api/v1/health")
    def health() -> dict[str, str]:
        """Report process liveness independently of future dependency readiness."""
        return {"service": "accessproof", "status": "ok", "version": __version__}

    @application.get("/auth/callback")
    def oidc_callback() -> PlainTextResponse:
        """The native authentication worker validates the redirect in its browser context."""
        return PlainTextResponse(
            "Authorization callback received. You may close this page.",
            headers={
                "Cache-Control": "no-store",
                "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": "default-src 'none'",
            },
        )

    return application


app = create_app()
