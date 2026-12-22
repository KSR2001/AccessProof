"""Native, in-memory authorization audits against the isolated demonstration API."""

import hashlib
import time
from collections.abc import Mapping
from contextlib import AbstractContextManager
from datetime import UTC, datetime
from typing import Literal, Protocol
from urllib.parse import urlsplit
from uuid import uuid4

import httpx
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

from app.authentication import AuthenticatedSession, AuthenticationError
from app.inventory import Inventory
from app.policy import ExpectedCase, ExpectedPolicy, PolicyModel

Observed = Literal[
    "allowed",
    "denied",
    "anonymous_rejected",
    "authentication_failed",
    "infrastructure_error",
    "unexpected_response",
    "not_executed",
]
Verdict = Literal["match", "unexpected_allow", "unexpected_deny", "error"]
Evidence = Literal[
    "success_contract",
    "authorization_denial",
    "anonymous_rejection",
    "api_authentication_failed",
    "timeout",
    "transport_error",
    "server_error",
    "unexpected_status",
    "invalid_response",
    "response_too_large",
    "credential_missing",
    "authentication_failed",
    "identity_mismatch",
]


class AuthenticationProvider(Protocol):
    """The Phase 5 context owns token validation, expiration checks and logout."""

    def authenticate(
        self, username: str, password: SecretStr
    ) -> AbstractContextManager[AuthenticatedSession]: ...


class AuthorizationSettings(BaseModel):
    """Native execution is restricted to the VM's IPv4 loopback resource service."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    resource_url: str = "http://127.0.0.1:8001"
    timeout_seconds: float = Field(default=5, ge=0.1, le=30, allow_inf_nan=False)
    max_response_bytes: int = Field(default=65536, ge=1024, le=1048576)

    @field_validator("resource_url")
    @classmethod
    def local_resource_only(cls, value: str) -> str:
        try:
            parts = urlsplit(value)
            if (
                parts.scheme != "http"
                or parts.hostname != "127.0.0.1"
                or parts.username is not None
                or parts.password is not None
                or parts.path
                or parts.query
                or parts.fragment
                or parts.port is None
                or not 1 <= parts.port <= 65535
                or value != f"http://127.0.0.1:{parts.port}"
            ):
                raise ValueError
        except ValueError:
            raise ValueError("Expected an explicit HTTP IPv4 loopback origin and port") from None
        return value


class CaseResult(PolicyModel):
    """Allowlisted evidence only; never retain requests, headers or response bodies."""

    case: ExpectedCase
    observed: Observed
    verdict: Verdict
    evidence: Evidence
    http_status: int | None
    attempted: bool
    measured_at: datetime
    duration_ms: float


class RunIssue(PolicyModel):
    identity: str
    kind: Literal["session_failed", "cleanup_failed"]


class AuthorizationRun(PolicyModel):
    run_id: str
    started_at: datetime
    finished_at: datetime
    resource_url: str
    policy_version: str
    policy_digest: str
    results: tuple[CaseResult, ...]
    issues: tuple[RunIssue, ...]

    @property
    def passed(self) -> bool:
        return (
            len(self.results) == 48
            and not self.issues
            and all(result.verdict == "match" for result in self.results)
        )

    @property
    def all_cases_attempted(self) -> bool:
        return len(self.results) == 48 and all(result.attempted for result in self.results)


def _verdict(case: ExpectedCase, observed: Observed) -> Verdict:
    if observed == "allowed":
        return "match" if case.expected == "allow" else "unexpected_allow"
    if observed in {"denied", "anonymous_rejected"}:
        return "match" if case.expected == "deny" else "unexpected_deny"
    return "error"


class AuthorizationEngine:
    """Execute the complete reviewed matrix sequentially, with one login per employee.

    The optional transport is a test seam; normal execution uses HTTPX's real HTTP
    transport. Browser authentication runs natively and is not added to Docker images.
    """

    def __init__(
        self,
        authentication: AuthenticationProvider,
        settings: AuthorizationSettings | None = None,
        *,
        transport: httpx.BaseTransport | None = None,
    ):
        self.authentication = authentication
        self.settings = settings or AuthorizationSettings()
        self._transport = transport

    def _client(self) -> httpx.Client:
        return httpx.Client(
            base_url=self.settings.resource_url,
            timeout=self.settings.timeout_seconds,
            follow_redirects=False,
            trust_env=False,
            transport=self._transport,
        )

    @staticmethod
    def _not_executed(case: ExpectedCase, evidence: Evidence) -> CaseResult:
        return CaseResult(
            case=case,
            observed="not_executed",
            verdict="error",
            evidence=evidence,
            http_status=None,
            attempted=False,
            measured_at=datetime.now(UTC),
            duration_ms=0.0,
        )

    def _execute(
        self, client: httpx.Client, case: ExpectedCase, headers: dict[str, str]
    ) -> CaseResult:
        started = time.monotonic()
        measured = datetime.now(UTC)
        status = None
        observed: Observed = "unexpected_response"
        evidence: Evidence = "invalid_response"
        # Never accept cookies set by a previous operation or identity. No redirects,
        # retries or credential-bearing query strings are used in audit requests.
        client.cookies.clear()
        try:
            kwargs = {"json": {"reference": "demo"}} if case.operation.method == "POST" else {}
            with client.stream(
                case.operation.method, case.operation.path, headers=headers, **kwargs
            ) as response:
                status = response.status_code
                body = bytearray()
                too_large = False
                for chunk in response.iter_bytes():
                    if len(body) + len(chunk) > self.settings.max_response_bytes:
                        too_large = True
                        break
                    body.extend(chunk)
                if too_large:
                    evidence = "response_too_large"
                elif 500 <= status <= 599:
                    observed, evidence = "infrastructure_error", "server_error"
                elif status not in {200, 401, 403}:
                    evidence = "unexpected_status"
                else:
                    # Parse only the bounded body. Nothing from it is copied to evidence.
                    try:
                        document = httpx.Response(200, content=bytes(body)).json()
                    except (ValueError, UnicodeError, RecursionError):
                        document = None
                    is_json = response.headers.get("content-type", "").split(";")[0] == (
                        "application/json"
                    )
                    if not is_json or not isinstance(document, dict):
                        pass
                    elif status == 200 and (
                        document.get("operation") == case.operation.id
                        and isinstance(document.get("data"), dict)
                    ):
                        observed, evidence = "allowed", "success_contract"
                    elif status == 403 and document == {"detail": "Insufficient permissions"}:
                        # A forbidden anonymous request is an unexpected contract response:
                        # the protected API must reject its missing identity with 401.
                        if case.identity_id is not None:
                            observed, evidence = "denied", "authorization_denial"
                    elif status == 401 and (
                        document == {"detail": "Valid bearer access token required"}
                        and response.headers.get("www-authenticate") == "Bearer"
                    ):
                        if case.identity_id is None:
                            observed, evidence = "anonymous_rejected", "anonymous_rejection"
                        else:
                            observed, evidence = (
                                "authentication_failed",
                                "api_authentication_failed",
                            )
        except httpx.TimeoutException:
            observed, evidence = "infrastructure_error", "timeout"
        except httpx.HTTPError:
            observed, evidence = "infrastructure_error", "transport_error"
        finally:
            client.cookies.clear()
        return CaseResult(
            case=case,
            observed=observed,
            verdict=_verdict(case, observed),
            evidence=evidence,
            http_status=status,
            attempted=True,
            measured_at=measured,
            duration_ms=round((time.monotonic() - started) * 1000, 3),
        )

    def run(
        self,
        policy: ExpectedPolicy,
        inventory: Inventory,
        passwords: Mapping[str, SecretStr],
    ) -> AuthorizationRun:
        """Resolve before sending anything; report all 48 cases even if login fails.

        Inventory/policy failures abort before any authentication or request. Login
        and cleanup failures remain separate from resource authorization decisions.
        """
        cases = policy.resolve(inventory)
        started = datetime.now(UTC)
        results: list[CaseResult] = []
        issues: list[RunIssue] = []
        usernames = tuple(dict.fromkeys(case.identity for case in cases))
        for username in usernames:
            group = tuple(case for case in cases if case.identity == username)
            if username == "anonymous":
                # Separate client has no token, cookie jar or employee session.
                with self._client() as client:
                    results.extend(self._execute(client, case, {}) for case in group)
                continue
            password = passwords.get(username)
            if not isinstance(password, SecretStr) or not password.get_secret_value():
                results.extend(self._not_executed(case, "credential_missing") for case in group)
                continue
            completed: list[CaseResult] = []
            try:
                with self.authentication.authenticate(username, password) as session:
                    if session.username != username or session.subject != group[0].identity_id:
                        completed.extend(
                            self._not_executed(case, "identity_mismatch") for case in group
                        )
                    else:
                        with self._client() as client:
                            for case in group:
                                try:
                                    headers = session.authorization_headers()
                                except AuthenticationError:
                                    completed.append(
                                        self._not_executed(case, "authentication_failed")
                                    )
                                else:
                                    completed.append(self._execute(client, case, headers))
            except AuthenticationError as error:
                completed.extend(
                    self._not_executed(case, "authentication_failed")
                    for case in group[len(completed) :]
                )
                issues.append(
                    RunIssue(
                        identity=username,
                        kind="cleanup_failed"
                        if error.kind == "cleanup_failed"
                        else "session_failed",
                    )
                )
            results.extend(completed)
        return AuthorizationRun(
            run_id=str(uuid4()),
            started_at=started,
            finished_at=datetime.now(UTC),
            resource_url=self.settings.resource_url,
            policy_version=policy.policy_version,
            policy_digest=hashlib.sha256(policy.model_dump_json().encode()).hexdigest(),
            results=tuple(results),
            issues=tuple(issues),
        )
