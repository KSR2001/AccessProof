"""Provision and verify the isolated Phase 2 Keycloak realm."""

import base64
import hashlib
import json
import os
import secrets
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from html.parser import HTMLParser
from http.cookiejar import CookieJar, DefaultCookiePolicy
from pathlib import Path
from urllib.parse import parse_qs, urljoin, urlsplit

import httpx

ROOT = Path(__file__).resolve().parents[1]
REALM = "accessproof-demo"
BASE_URL = "http://127.0.0.1:8080"
ISSUER = f"{BASE_URL}/realms/{REALM}"
CALLBACK = "http://127.0.0.1:8000/auth/callback"
BROWSER = "accessproof-browser"
INVENTORY = "accessproof-inventory"
RESOURCE_API = "accessproof-resource-api"
OPERATOR = "accessproof-admin"
BOOTSTRAP = "accessproof-bootstrap"
TEMPLATE = ROOT / "infrastructure/keycloak/accessproof-demo-realm.json"
CREDENTIALS = ROOT / "infrastructure/keycloak/local/credentials.json"
READ_ROLES = {"view-users", "view-realm"}
EXPECTED_ROLES = {
    "alice": {"employee", "hr-manager"},
    "bob": {"employee", "finance-user"},
    "charlie": {"employee", "developer"},
    "david": {"employee", "hr-manager", "finance-user", "developer", "administrator"},
    "emma": {"employee", "intern"},
}
BUSINESS_ROLES = set().union(*EXPECTED_ROLES.values())


class LabError(RuntimeError):
    """An initialization or validation error with a credential-free message."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise LabError(message)


def save_credentials(data: dict) -> None:
    CREDENTIALS.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(not CREDENTIALS.parent.is_symlink(), "Credential directory must be local")
    temporary = CREDENTIALS.with_name(".credentials.tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(data, stream, indent=2)
            stream.write("\n")
        temporary.replace(CREDENTIALS)
    finally:
        temporary.unlink(missing_ok=True)


def local_credentials(create: bool = False) -> dict:
    if not CREDENTIALS.exists():
        require(create, "Run make keycloak-up to create local laboratory credentials")
        data = {
            "ready": False,
            "bootstrap_secret": secrets.token_urlsafe(32),
            "admin_password": secrets.token_urlsafe(32),
            "inventory_secret": secrets.token_urlsafe(32),
            "employee_passwords": {
                username: secrets.token_urlsafe(24) for username in EXPECTED_ROLES
            },
        }
        save_credentials(data)
        print("Generated synthetic credentials in the ignored local credential file")
    require(not CREDENTIALS.is_symlink(), "Credential file must not be a symlink")
    require(CREDENTIALS.stat().st_mode & 0o077 == 0, "Credential file must be owner-only")
    return json.loads(CREDENTIALS.read_text())


def start_keycloak(bootstrap_secret: str = "") -> None:
    env = os.environ.copy()
    # Keycloak distinguishes absent bootstrap settings from empty strings.
    for name in ("KC_BOOTSTRAP_ADMIN_CLIENT_ID", "KC_BOOTSTRAP_ADMIN_CLIENT_SECRET"):
        env.pop(name, None)
    if bootstrap_secret:
        env["KC_BOOTSTRAP_ADMIN_CLIENT_ID"] = BOOTSTRAP
        env["KC_BOOTSTRAP_ADMIN_CLIENT_SECRET"] = bootstrap_secret
    subprocess.run(["sh", "scripts/check-local-docker.sh"], cwd=ROOT, check=True)
    compose = ["docker", "compose", "--profile", "keycloak"]
    model = json.loads(
        subprocess.check_output([*compose, "config", "--format", "json"], cwd=ROOT, env=env)
    )
    service = model["services"]["accessproof-keycloak"]
    if not bootstrap_secret:
        require(
            not any(
                service["environment"].get(name)
                for name in ("KC_BOOTSTRAP_ADMIN_CLIENT_ID", "KC_BOOTSTRAP_ADMIN_CLIENT_SECRET")
            ),
            "Remove inherited bootstrap credentials before starting the configured lab",
        )
    require(service["environment"]["KC_HOSTNAME"] == BASE_URL, "Use the documented local issuer")
    require(
        [(p["host_ip"], str(p["published"]), p["target"]) for p in service["ports"]]
        == [("127.0.0.1", "8080", 8080)],
        "Use the documented Keycloak loopback port 8080",
    )
    require(
        not service.get("privileged") and "network_mode" not in service,
        "Keycloak must use the unprivileged laboratory network",
    )
    subprocess.run(
        [*compose, "up", "-d", "--wait", "--wait-timeout", "180", "accessproof-keycloak"],
        cwd=ROOT,
        env=env,
        check=True,
    )


def request(client: httpx.Client, method: str, path: str, expected: int = 200, **kwargs):
    response = client.request(method, path, **kwargs)
    require(
        response.status_code == expected,
        f"{method} {path.split('?')[0]} returned HTTP {response.status_code}; expected {expected}",
    )
    if response.content and "application/json" in response.headers.get("content-type", ""):
        return response.json()
    return None


def token(client: httpx.Client, realm: str, **form) -> str:
    result = request(client, "POST", f"/realms/{realm}/protocol/openid-connect/token", data=form)
    return result["access_token"]


def operator_token(client: httpx.Client, credentials: dict) -> str:
    # The built-in admin-cli password flow is reserved for the local setup operator.
    return token(
        client,
        "master",
        grant_type="password",
        client_id="admin-cli",
        username=OPERATOR,
        password=credentials["admin_password"],
    )


def one(items: list, description: str) -> dict:
    require(len(items) == 1, f"Expected one {description}, found {len(items)}")
    return items[0]


def find_client(admin: httpx.Client, realm: str, client_id: str) -> dict:
    records = request(
        admin, "GET", f"/admin/realms/{realm}/clients", params={"clientId": client_id}
    )
    return one([item for item in records if item["clientId"] == client_id], client_id)


def create_operator(admin: httpx.Client, credentials: dict) -> None:
    path = "/admin/realms/master/users"
    matches = request(admin, "GET", path, params={"username": OPERATOR, "exact": "true"})
    if not matches:
        request(
            admin,
            "POST",
            path,
            201,
            json={
                "username": OPERATOR,
                "enabled": True,
                "firstName": "AccessProof",
                "lastName": "Lab Operator",
                "email": "accessproof-admin@example.com",
                "emailVerified": True,
                "credentials": [
                    {"type": "password", "value": credentials["admin_password"], "temporary": False}
                ],
            },
        )
        matches = request(admin, "GET", path, params={"username": OPERATOR, "exact": "true"})
    user = one(matches, "local operator")
    role = request(admin, "GET", "/admin/realms/master/roles/admin")
    request(admin, "POST", f"{path}/{user['id']}/role-mappings/realm", 204, json=[role])


def provision(admin: httpx.Client, credentials: dict) -> None:
    realm_path = f"/admin/realms/{REALM}"
    response = admin.get(realm_path)
    if response.status_code == 404:
        baseline = json.loads(TEMPLATE.read_text())
        for employee in baseline["users"]:
            employee["credentials"] = [
                {
                    "type": "password",
                    "temporary": False,
                    "value": credentials["employee_passwords"][employee["username"]],
                }
            ]
        for client in baseline["clients"]:
            if client["clientId"] == INVENTORY:
                client["secret"] = credentials["inventory_secret"]
        request(admin, "POST", "/admin/realms", 201, json=baseline)
        print("Created synthetic realm, five employees, groups, roles and clients")
    else:
        require(response.status_code == 200, "Existing realm is inaccessible")

    browser = find_client(admin, REALM, BROWSER)
    inventory = find_client(admin, REALM, INVENTORY)
    management = find_client(admin, REALM, "realm-management")
    business = [
        request(admin, "GET", f"{realm_path}/roles/{name}") for name in sorted(BUSINESS_ROLES)
    ]
    permission_roles = [
        request(admin, "GET", f"{realm_path}/clients/{management['id']}/roles/{name}")
        for name in sorted(READ_ROLES)
    ]
    request(
        admin,
        "POST",
        f"{realm_path}/clients/{browser['id']}/scope-mappings/realm",
        204,
        json=business,
    )
    service_user = request(
        admin, "GET", f"{realm_path}/clients/{inventory['id']}/service-account-user"
    )
    request(
        admin,
        "POST",
        f"{realm_path}/users/{service_user['id']}/role-mappings/clients/{management['id']}",
        204,
        json=permission_roles,
    )
    request(
        admin,
        "POST",
        f"{realm_path}/clients/{inventory['id']}/scope-mappings/clients/{management['id']}",
        204,
        json=permission_roles,
    )
    scopes = request(admin, "GET", f"{realm_path}/client-scopes")
    # Keycloak 26.8 requires a dedicated Admin API audience and scope.
    for client, scope_name in ((inventory, "kc-admin-api"), (browser, "basic")):
        scope = one([scope for scope in scopes if scope["name"] == scope_name], scope_name)
        path = f"{realm_path}/clients/{client['id']}/default-client-scopes/{scope['id']}"
        request(admin, "PUT", path, 204)
    print("Configured explicit browser role scope and inventory read-only role/scope mappings")


def claims(access_token: str) -> dict:
    # Diagnostic claims only. Keycloak must first accept the token at a protected endpoint.
    body = access_token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


def audiences(payload: dict) -> set[str]:
    value = payload.get("aud", [])
    return {value} if isinstance(value, str) else set(value)


def role_names(records: list) -> set[str]:
    return {item["name"] for item in records}


class LoginForm(HTMLParser):
    action: str | None = None

    def handle_starttag(self, tag: str, attrs: list) -> None:
        fields = dict(attrs)
        if tag == "form" and fields.get("id") == "kc-form-login":
            self.action = fields.get("action")


class LoopbackCookiePolicy(DefaultCookiePolicy):
    """Model browser treatment of cookies on this one loopback HTTP origin."""

    def return_ok_secure(self, cookie, request) -> bool:
        url = urlsplit(request.get_full_url())
        if url.scheme == "http" and url.netloc == urlsplit(BASE_URL).netloc:
            return True
        return super().return_ok_secure(cookie, request)


@contextmanager
def browser_token_session(username: str, password: str, discovery: dict) -> Iterator[dict]:
    """Yield transient real tokens for local configuration and resource API tests."""
    # A local OIDC configuration smoke check, independent of the future authentication engine.
    verifier = secrets.token_urlsafe(48)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    )
    state = secrets.token_urlsafe(24)
    auth_params = {
        "client_id": BROWSER,
        "response_type": "code",
        "scope": "openid",
        "redirect_uri": CALLBACK,
        "state": state,
        "nonce": secrets.token_urlsafe(24),
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    # Browsers treat loopback HTTP as a trustworthy context. This temporary HTTPX
    # cookie jar models that behavior for the fixed, verified local provider only.
    cookies = CookieJar(policy=LoopbackCookiePolicy())
    with httpx.Client(
        timeout=10, trust_env=False, follow_redirects=False, cookies=cookies
    ) as browser:
        response = browser.get(discovery["authorization_endpoint"], params=auth_params)
        require(response.status_code == 200, f"OIDC login form unavailable for {username}")
        form = LoginForm()
        form.feed(response.text)
        require(form.action is not None, f"OIDC login form missing for {username}")
        action = urljoin(BASE_URL, form.action)
        require(
            urlsplit(action).netloc == urlsplit(BASE_URL).netloc
            and urlsplit(action).scheme == "http",
            "OIDC login form points outside the local provider",
        )
        login_request = browser.build_request(
            "POST", action, data={"username": username, "password": password, "credentialId": ""}
        )
        # HTTPX copies client cookies into a default-policy jar in build_request.
        # Reapply the scoped loopback cookie policy to this verified local request.
        login_request.headers.pop("Cookie", None)
        browser.cookies.set_cookie_header(login_request)
        response = browser.send(login_request)
        require(response.status_code in {302, 303}, f"Synthetic OIDC login failed for {username}")
        location = urlsplit(response.headers.get("Location", ""))
        actual_callback = f"{location.scheme}://{location.netloc}{location.path}"
        params = parse_qs(location.query)
        require(
            actual_callback == CALLBACK
            and params.get("state") == [state]
            and len(params.get("code", [])) == 1,
            f"Unexpected authorization redirect for {username}",
        )
        response = browser.post(
            discovery["token_endpoint"],
            data={
                "grant_type": "authorization_code",
                "client_id": BROWSER,
                "redirect_uri": CALLBACK,
                "code": params["code"][0],
                "code_verifier": verifier,
            },
        )
        require(response.status_code == 200, f"PKCE code exchange failed for {username}")
        tokens = response.json()
        try:
            access_token = tokens["access_token"]
            info = browser.get(
                discovery["userinfo_endpoint"], headers={"Authorization": f"Bearer {access_token}"}
            )
            require(
                info.status_code == 200 and info.json().get("preferred_username") == username,
                f"Keycloak rejected the user token for {username}",
            )
            payload = claims(access_token)
            require(
                payload.get("iss") == ISSUER
                and RESOURCE_API in audiences(payload)
                and payload.get("azp") == BROWSER,
                f"Unexpected issuer/audience/client for {username}",
            )
            granted = set(payload.get("realm_access", {}).get("roles", [])) & BUSINESS_ROLES
            require(
                granted == EXPECTED_ROLES[username],
                f"Unexpected issued business roles for {username}",
            )
            require(
                "realm-management" not in payload.get("resource_access", {}),
                f"Unexpected management privileges for {username}",
            )
            yield tokens
        finally:
            request(
                browser,
                "POST",
                f"{ISSUER}/protocol/openid-connect/logout",
                204,
                data={"client_id": BROWSER, "refresh_token": tokens["refresh_token"]},
            )


def verify_browser_login(username: str, password: str, discovery: dict) -> None:
    with browser_token_session(username, password, discovery):
        print(f"OIDC PKCE smoke: {username} — issuer, API audience and business roles verified")


def verify(credentials: dict) -> None:
    baseline = json.loads(TEMPLATE.read_text())
    realm_path = f"/admin/realms/{REALM}"
    with httpx.Client(base_url=BASE_URL, timeout=10, trust_env=False) as public:
        discovery = request(public, "GET", f"/realms/{REALM}/.well-known/openid-configuration")
        for key, suffix in {
            "issuer": "",
            "authorization_endpoint": "/protocol/openid-connect/auth",
            "token_endpoint": "/protocol/openid-connect/token",
            "userinfo_endpoint": "/protocol/openid-connect/userinfo",
            "jwks_uri": "/protocol/openid-connect/certs",
        }.items():
            require(discovery[key] == ISSUER + suffix, f"Unexpected discovery value: {key}")
        require(
            bool(public.get(discovery["jwks_uri"]).json().get("keys")), "No signing keys returned"
        )
        missing_pkce = public.get(
            discovery["authorization_endpoint"],
            params={
                "client_id": BROWSER,
                "response_type": "code",
                "scope": "openid",
                "redirect_uri": CALLBACK,
                "state": secrets.token_urlsafe(24),
            },
        )
        error = parse_qs(urlsplit(missing_pkce.headers.get("Location", "")).query)
        require(
            missing_pkce.status_code == 400
            or (
                missing_pkce.status_code in {302, 303} and "error" in error and "code" not in error
            ),
            "Authorization request without PKCE was not rejected",
        )
        print("Authorization without PKCE rejected")
        access_token = token(
            public,
            REALM,
            grant_type="client_credentials",
            client_id=INVENTORY,
            client_secret=credentials["inventory_secret"],
        )
        with httpx.Client(
            base_url=BASE_URL,
            timeout=10,
            trust_env=False,
            headers={"Authorization": f"Bearer {access_token}"},
        ) as inventory:
            realm = request(inventory, "GET", realm_path)
            require(realm["realm"] == REALM and realm["enabled"], "Unexpected identity realm")
            require(
                not realm["registrationAllowed"] and realm["bruteForceProtected"],
                "Unexpected realm security settings",
            )
            roles = request(inventory, "GET", f"{realm_path}/roles")
            built_in = {f"default-roles-{REALM}", "offline_access", "uma_authorization"}
            require(role_names(roles) == BUSINESS_ROLES | built_in, "Unexpected realm roles")
            for role in baseline["roles"]["realm"]:
                expected = set(role.get("composites", {}).get("realm", []))
                actual = request(inventory, "GET", f"{realm_path}/roles/{role['name']}/composites")
                require(role_names(actual) == expected, f"Unexpected composites for {role['name']}")
            groups = request(inventory, "GET", f"{realm_path}/groups")
            require(
                {g["name"] for g in groups} == {g["name"] for g in baseline["groups"]},
                "Unexpected groups",
            )
            for group in baseline["groups"]:
                actual = one([g for g in groups if g["name"] == group["name"]], group["name"])
                mapped = request(
                    inventory, "GET", f"{realm_path}/groups/{actual['id']}/role-mappings/realm"
                )
                require(
                    role_names(mapped) & BUSINESS_ROLES == set(group.get("realmRoles", [])),
                    f"Unexpected group roles for {group['name']}",
                )
            users = request(
                inventory, "GET", f"{realm_path}/users", params={"first": 0, "max": 100}
            )
            employees = [u for u in users if not u["username"].startswith("service-account-")]
            require(
                {u["username"] for u in employees} == set(EXPECTED_ROLES),
                "Unexpected employee inventory",
            )
            for employee in baseline["users"]:
                actual = one(
                    [u for u in employees if u["username"] == employee["username"]],
                    employee["username"],
                )
                require(actual["enabled"], f"Employee disabled: {employee['username']}")
                membership = request(inventory, "GET", f"{realm_path}/users/{actual['id']}/groups")
                direct = request(
                    inventory, "GET", f"{realm_path}/users/{actual['id']}/role-mappings/realm"
                )
                require(
                    {g["path"] for g in membership} == set(employee["groups"]),
                    f"Unexpected memberships: {employee['username']}",
                )
                require(
                    role_names(direct) & BUSINESS_ROLES == set(employee.get("realmRoles", [])),
                    f"Unexpected direct roles: {employee['username']}",
                )
            request(inventory, "POST", f"{realm_path}/users", 403, json={"username": ""})
            cross_realm = inventory.get("/admin/realms/master/users")
            require(
                cross_realm.status_code in {401, 403}, "Inventory token accessed the master realm"
            )
        inventory_claims = claims(access_token)
        actual_roles = set(
            inventory_claims.get("resource_access", {}).get("realm-management", {}).get("roles", [])
        )
        audience = audiences(inventory_claims)
        require(
            f"{BASE_URL}/admin/realms/{REALM}" in audience
            and "kc-admin-api" in inventory_claims.get("scope", "").split()
            and inventory_claims.get("iss") == ISSUER
            and inventory_claims.get("azp") == INVENTORY
            and RESOURCE_API not in audience,
            "Inventory Admin API audience or scope missing",
        )
        require(
            actual_roles == READ_ROLES | {"query-users", "query-groups"},
            "Inventory token has unexpected administrative scope",
        )
        print(
            "Read-only inventory verified: 5 employees, 5 groups, 6 business roles; "
            f"write HTTP 403, master access HTTP {cross_realm.status_code}"
        )

        with httpx.Client(
            base_url=BASE_URL,
            timeout=10,
            trust_env=False,
            headers={"Authorization": f"Bearer {operator_token(public, credentials)}"},
        ) as admin:
            if credentials["ready"]:
                bootstrap = request(
                    admin, "GET", "/admin/realms/master/clients", params={"clientId": BOOTSTRAP}
                )
                require(not bootstrap, "Temporary bootstrap account still exists")
            for wanted in baseline["clients"]:
                actual = find_client(admin, REALM, wanted["clientId"])
                for key in (
                    "publicClient",
                    "bearerOnly",
                    "standardFlowEnabled",
                    "directAccessGrantsEnabled",
                    "implicitFlowEnabled",
                    "serviceAccountsEnabled",
                    "fullScopeAllowed",
                ):
                    if key in wanted:
                        require(
                            actual.get(key, False) == wanted[key],
                            f"Unexpected {key}: {wanted['clientId']}",
                        )
                if wanted["clientId"] == BROWSER:
                    require(
                        actual["redirectUris"] == [CALLBACK]
                        and actual["attributes"].get("pkce.code.challenge.method") == "S256",
                        "Unexpected interactive OIDC configuration",
                    )
            management = find_client(admin, REALM, "realm-management")
            inventory_client = find_client(admin, REALM, INVENTORY)
            service_user = request(
                admin, "GET", f"{realm_path}/clients/{inventory_client['id']}/service-account-user"
            )
            assigned = request(
                admin,
                "GET",
                f"{realm_path}/users/{service_user['id']}/role-mappings/clients/{management['id']}",
            )
            require(
                role_names(assigned) == READ_ROLES,
                "Inventory service account has unexpected direct roles",
            )
        for username, password in credentials["employee_passwords"].items():
            verify_browser_login(username, password, discovery)
        print("Phase 2 OIDC configuration, synthetic identities and least-privilege checks passed")


def main() -> None:
    require(
        len(sys.argv) == 2 and sys.argv[1] in {"up", "check"}, "Usage: keycloak_lab.py up|check"
    )
    action = sys.argv[1]
    credentials = local_credentials(create=action == "up")
    if action == "check":
        require(credentials["ready"], "Run make keycloak-up to finish initial provisioning")
    if action == "up":
        start_keycloak(credentials.get("bootstrap_secret", "") if not credentials["ready"] else "")
        if not credentials["ready"]:
            with httpx.Client(base_url=BASE_URL, timeout=10, trust_env=False) as public:
                try:
                    admin_token = token(
                        public,
                        "master",
                        grant_type="client_credentials",
                        client_id=BOOTSTRAP,
                        client_secret=credentials["bootstrap_secret"],
                    )
                except LabError:
                    admin_token = operator_token(public, credentials)
                with httpx.Client(
                    base_url=BASE_URL,
                    timeout=10,
                    trust_env=False,
                    headers={"Authorization": f"Bearer {admin_token}"},
                ) as admin:
                    create_operator(admin, credentials)
                    provision(admin, credentials)
            verify(credentials)
            with httpx.Client(base_url=BASE_URL, timeout=10, trust_env=False) as public:
                with httpx.Client(
                    base_url=BASE_URL,
                    timeout=10,
                    trust_env=False,
                    headers={"Authorization": f"Bearer {operator_token(public, credentials)}"},
                ) as admin:
                    accounts = request(
                        admin, "GET", "/admin/realms/master/clients", params={"clientId": BOOTSTRAP}
                    )
                    for account in accounts:
                        require(account["clientId"] == BOOTSTRAP, "Unexpected bootstrap account")
                        request(
                            admin, "DELETE", f"/admin/realms/master/clients/{account['id']}", 204
                        )
            credentials.pop("bootstrap_secret", None)
            credentials["ready"] = True
            save_credentials(credentials)
            start_keycloak()
            print("Temporary bootstrap account removed and startup secret cleared")
    verify(credentials)


if __name__ == "__main__":
    try:
        main()
    except LabError as error:
        print(f"Keycloak laboratory error: {error}", file=sys.stderr)
        sys.exit(1)
    except (
        httpx.HTTPError,
        OSError,
        subprocess.SubprocessError,
        KeyError,
        ValueError,
        TypeError,
    ) as error:
        print(f"Keycloak laboratory operation failed ({type(error).__name__})", file=sys.stderr)
        sys.exit(1)
