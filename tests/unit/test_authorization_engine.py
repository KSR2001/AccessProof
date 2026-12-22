"""Mocked HTTP/authentication boundary tests; live execution is tested separately."""

import json
import time
from contextlib import contextmanager

import httpx
import pytest
from pydantic import SecretStr, ValidationError

from app.authentication import AuthenticatedSession, AuthenticationError
from app.authorization import AuthorizationEngine, AuthorizationSettings
from app.inventory import Identity, Inventory
from app.policy import BASELINE_IDENTITIES, OPERATIONS, PolicyError, load_policy

GRANTS = {
    "alice": {"directory.read", "hr.read", "hr.write"},
    "bob": {"directory.read", "finance.read", "finance.write"},
    "charlie": {"directory.read", "it.read", "it.deploy"},
    "david": {operation.id for operation in OPERATIONS},
    "emma": {"directory.read", "it.read"},
}
PASSWORDS = {name: SecretStr("synthetic-test-password") for name in GRANTS}


def inventory():
    return Inventory(
        provider="test",
        realm="demo",
        identities=tuple(Identity(id=f"id-{name}", username=name, enabled=True) for name in GRANTS),
        roles=(),
        groups=(),
    )


class Authentication:
    def __init__(self, *, failure=None, cleanup=None, mismatch=None, expires=None):
        self.failure = failure
        self.cleanup = cleanup
        self.mismatch = mismatch
        self.expires = expires
        self.logins = []
        self.closed = []
        self.sessions = []

    @contextmanager
    def authenticate(self, username, password):
        self.logins.append(username)
        assert password == PASSWORDS[username]
        if username == self.failure:
            raise AuthenticationError("credentials_rejected", "private-error-marker")
        session = AuthenticatedSession(
            username=username,
            subject=f"id-{username}",
            expires_at=int(time.time()) + 300,
            _access_token=SecretStr(f"test-{username}-credential"),
        )
        if username == self.mismatch:
            session.subject = "another-identity"
        if username == self.expires:
            session.expires_at = 0
        self.sessions.append(session)
        try:
            yield session
            if username == self.cleanup:
                raise AuthenticationError("cleanup_failed", "private-error-marker")
        finally:
            session.close()
            self.closed.append(username)


def baseline_response(request):
    operation = next(
        op for op in OPERATIONS if (op.method, op.path) == (request.method, request.url.path)
    )
    header = request.headers.get("authorization")
    if header is None:
        return httpx.Response(
            401,
            json={"detail": "Valid bearer access token required"},
            headers={"WWW-Authenticate": "Bearer"},
        )
    username = header.removeprefix("Bearer test-").removesuffix("-credential")
    if operation.id in GRANTS[username]:
        return httpx.Response(200, json={"operation": operation.id, "data": {"demo": True}})
    return httpx.Response(403, json={"detail": "Insufficient permissions"})


def engine(handler=baseline_response, auth=None):
    return AuthorizationEngine(auth or Authentication(), transport=httpx.MockTransport(handler))


def test_full_matrix_requests_independent_expected_and_observed():
    requests = []

    def handler(request):
        requests.append(request)
        assert request.url.host == "127.0.0.1"
        assert request.url.port == 8001
        assert not request.url.query
        assert "cookie" not in request.headers
        if request.method == "POST":
            assert json.loads(request.content) == {"reference": "demo"}
        else:
            assert request.content == b""
        response = baseline_response(request)
        response.headers["Set-Cookie"] = "private-cookie-marker=1; Path=/"
        return response

    auth = Authentication()
    run = engine(handler, auth).run(load_policy(), inventory(), PASSWORDS)
    assert run.passed and run.all_cases_attempted
    assert len(run.results) == len(requests) == 48
    assert auth.logins == auth.closed == list(GRANTS)
    assert all(session._access_token is None for session in auth.sessions)
    assert sum(result.observed == "allowed" for result in run.results) == 19
    assert sum(result.observed == "denied" for result in run.results) == 21
    assert sum(result.observed == "anonymous_rejected" for result in run.results) == 8
    assert all("authorization" in request.headers for request in requests[:40])
    assert all("authorization" not in request.headers for request in requests[40:])
    assert [r.case.identity for r in run.results] == [
        n for n in BASELINE_IDENTITIES for _ in OPERATIONS
    ]
    assert len({(r.case.identity, r.case.operation.id) for r in run.results}) == 48
    assert len(run.policy_digest) == 64
    assert run.started_at <= run.finished_at
    assert all(result.duration_ms >= 0 and result.measured_at.tzinfo for result in run.results)
    encoded = run.model_dump_json()
    for value in ("synthetic-test-password", "credential", "private-cookie-marker"):
        assert value not in encoded
    again = engine().run(load_policy(), inventory(), PASSWORDS)
    assert run.policy_digest == again.policy_digest
    assert run.run_id != again.run_id


@pytest.mark.parametrize(
    "username,operation,status,expected_verdict",
    [
        ("alice", "finance.read", 200, "unexpected_allow"),
        ("anonymous", "directory.read", 200, "unexpected_allow"),
        ("alice", "hr.read", 403, "unexpected_deny"),
        ("david", "admin.read", 403, "unexpected_deny"),
    ],
)
def test_detect_unexpected_allow_and_deny(username, operation, status, expected_verdict):
    cases = load_policy().resolve(inventory())
    target = next(
        case for case in cases if case.identity == username and case.operation.id == operation
    )

    def handler(request):
        if request.url.path == target.operation.path and request.method == target.operation.method:
            if status == 200:
                return httpx.Response(
                    200, json={"operation": operation, "data": {"private": "marker"}}
                )
            return httpx.Response(403, json={"detail": "Insufficient permissions"})
        return baseline_response(request)

    run = engine(handler).run(load_policy(), inventory(), PASSWORDS)
    result = next(r for r in run.results if r.case == target)
    assert result.verdict == expected_verdict
    assert not run.passed
    assert '"private"' not in run.model_dump_json()


@pytest.mark.parametrize(
    "status", [201, 204, 301, 302, 307, 400, 404, 405, 422, 429, 500, 502, 503]
)
def test_unexpected_and_server_status_never_pass_a_denial(status):
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(
            status,
            content=b"private-response-marker",
            headers={
                "Location": "https://unrelated.invalid/private-location-marker",
                "Set-Cookie": "private-cookie-marker=1",
            },
        )

    run = engine(handler).run(load_policy(), inventory(), PASSWORDS)
    assert len(seen) == 48  # No redirect follow or retry.
    assert all(result.verdict == "error" for result in run.results)
    assert all(result.http_status == status for result in run.results)
    assert all(
        result.observed == ("infrastructure_error" if status >= 500 else "unexpected_response")
        for result in run.results
    )
    assert "private-" not in run.model_dump_json()
    assert not run.passed


@pytest.mark.parametrize(
    "failure",
    [
        httpx.ReadTimeout,
        httpx.ConnectTimeout,
        httpx.ConnectError,
        httpx.RemoteProtocolError,
        httpx.ReadError,
    ],
)
def test_transport_failures_are_redacted_and_every_case_reported(failure):
    def handler(request):
        raise failure("private-error-marker", request=request)

    run = engine(handler).run(load_policy(), inventory(), PASSWORDS)
    assert len(run.results) == 48 and run.all_cases_attempted
    assert all(
        result.observed == "infrastructure_error"
        and result.verdict == "error"
        and result.http_status is None
        for result in run.results
    )
    assert "private-error-marker" not in run.model_dump_json()
    assert not run.passed


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(200, text="not json private-marker"),
        httpx.Response(200, json=[]),
        httpx.Response(200, json={"operation": "wrong.read", "data": {}}),
        httpx.Response(200, json={"operation": "directory.read", "data": []}),
        httpx.Response(200, content=b"{", headers={"Content-Type": "application/json"}),
        httpx.Response(403, json={"detail": "private-marker"}),
        httpx.Response(401, json={"detail": "Valid bearer access token required"}),
        httpx.Response(
            401, json={"detail": "private-marker"}, headers={"WWW-Authenticate": "Bearer"}
        ),
        httpx.Response(200, content=b"x" * 65537),
    ],
)
def test_malformed_contract_is_never_an_allow_or_successful_denial(response):
    run = engine(lambda request: response).run(load_policy(), inventory(), PASSWORDS)
    assert all(result.verdict == "error" for result in run.results)
    assert "private-marker" not in run.model_dump_json()
    assert not run.passed


def test_authenticated_401_is_authentication_failure_even_when_deny_expected():
    def handler(request):
        return httpx.Response(
            401,
            json={"detail": "Valid bearer access token required"},
            headers={"WWW-Authenticate": "Bearer"},
        )

    run = engine(handler).run(load_policy(), inventory(), PASSWORDS)
    assert all(
        r.observed == "authentication_failed" and r.verdict == "error" for r in run.results[:40]
    )
    assert all(r.verdict == "match" for r in run.results[40:])
    assert not run.passed


def test_anonymous_403_is_an_unexpected_contract_response():
    run = engine(lambda r: httpx.Response(403, json={"detail": "Insufficient permissions"})).run(
        load_policy(), inventory(), PASSWORDS
    )
    assert all(
        r.observed == "unexpected_response" and r.verdict == "error" for r in run.results[40:]
    )


@pytest.mark.parametrize(
    "mode", ["failure", "mismatch", "expires", "missing", "empty", "wrong_type"]
)
def test_employee_failures_do_not_fabricate_denials_or_block_other_identities(mode):
    auth = (
        Authentication(**{mode: "alice"})
        if mode in {"failure", "mismatch", "expires"}
        else Authentication()
    )
    passwords = dict(PASSWORDS)
    if mode == "missing":
        del passwords["alice"]
    elif mode == "empty":
        passwords["alice"] = SecretStr("")
    elif mode == "wrong_type":
        passwords["alice"] = "private-password-marker"
    run = engine(auth=auth).run(load_policy(), inventory(), passwords)
    assert len(run.results) == 48
    assert all(
        not r.attempted and r.verdict == "error" and r.http_status is None for r in run.results[:8]
    )
    assert all(r.verdict == "match" for r in run.results[8:])
    assert not run.passed and not run.all_cases_attempted
    assert "private-" not in run.model_dump_json()
    assert not auth.sessions or all(s._access_token is None for s in auth.sessions)


def test_cleanup_failure_preserves_measured_results_but_fails_run():
    run = engine(auth=Authentication(cleanup="alice")).run(load_policy(), inventory(), PASSWORDS)
    assert all(r.verdict == "match" for r in run.results)
    assert run.all_cases_attempted and not run.passed
    assert [(issue.identity, issue.kind) for issue in run.issues] == [("alice", "cleanup_failed")]
    assert "private-" not in run.model_dump_json()


def test_partial_expiration_keeps_observed_evidence_and_unattempted_cases():
    auth = Authentication()
    count = 0

    def handler(request):
        nonlocal count
        count += 1
        if count == 3:
            auth.sessions[0].close()
        return baseline_response(request)

    run = engine(handler, auth).run(load_policy(), inventory(), PASSWORDS)
    assert all(r.attempted for r in run.results[:3])
    assert all(not r.attempted for r in run.results[3:8])
    assert all(r.verdict == "match" for r in run.results[8:])
    assert not run.passed


def test_invalid_inventory_aborts_before_any_login_or_http():
    auth = Authentication()

    def handler(request):
        pytest.fail("Invalid scope sent a request")

    bad = inventory().model_copy(update={"identities": ()})
    with pytest.raises(PolicyError):
        engine(handler, auth).run(load_policy(), bad, PASSWORDS)
    assert auth.logins == []


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com",
        "http://192.0.2.1:8001",
        "http://localhost:8001",
        "http://127.0.0.1",
        "http://127.0.0.1:0",
        "http://127.0.0.1:65536",
        "http://127.0.0.1:8001/",
        "http://127.0.0.1:8001?token=private-marker",
        "http://user:private-marker@127.0.0.1:8001",
        "http://127.0.0.1:8001#fragment",
        "http://127.0.0.1:8001/../../",
        "http://127.0.0.1:abc",
        "https://127.0.0.1:8001",
    ],
)
def test_reject_out_of_scope_target(url):
    with pytest.raises(ValidationError) as error:
        AuthorizationSettings(resource_url=url)
    assert "private-marker" not in str(error.value)


@pytest.mark.parametrize("timeout", [0, -1, 31, float("nan"), float("inf")])
def test_require_bounded_timeout(timeout):
    with pytest.raises(ValidationError):
        AuthorizationSettings(timeout_seconds=timeout)
