"""Owner-local demonstration of the native synthetic login worker."""

import sys

from pydantic import SecretStr, ValidationError

from app.authentication import AuthenticationError, KeycloakAuthentication
from scripts.keycloak_lab import EXPECTED_ROLES, LabError, local_credentials


def main() -> int:
    try:
        credentials = local_credentials()["employee_passwords"]
        engine = KeycloakAuthentication()
    except (LabError, KeyError, ValueError, OSError, ValidationError):
        print("Cannot load the local synthetic authentication configuration", file=sys.stderr)
        return 1
    failed = False
    for username in EXPECTED_ROLES:
        try:
            with engine.authenticate(username, SecretStr(credentials[username])) as session:
                session.authorization_headers()  # Ensure the validated bearer credential is usable.
            print(f"{username}: authenticated and session ended")
        except AuthenticationError as error:
            print(f"{username}: authentication failed ({error.kind}): {error}", file=sys.stderr)
            failed = True
        except (KeyError, TypeError):
            print(f"{username}: synthetic credential missing or invalid", file=sys.stderr)
            failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
