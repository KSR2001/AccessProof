"""Local process entry point. The service-account secret arrives on stdin."""

import sys

from pydantic import SecretStr, ValidationError

from app.inventory import InventoryError, InventoryProvider
from app.providers.keycloak import KeycloakConnector, KeycloakSettings


def main() -> int:
    if sys.stdin.isatty():
        print(
            "Use make inventory to supply the local inventory credential privately.",
            file=sys.stderr,
        )
        return 1
    try:
        provider: InventoryProvider = KeycloakConnector(
            KeycloakSettings(), SecretStr(sys.stdin.read().rstrip("\r\n"))
        )
        inventory = provider.collect()
    except ValidationError:
        print("Invalid inventory provider configuration", file=sys.stderr)
        return 1
    except InventoryError as error:
        print(f"Inventory collection failed ({error.kind}): {error}", file=sys.stderr)
        return 1
    print(inventory.model_dump_json(indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
