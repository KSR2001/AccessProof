# Phase 1B owner-run Docker validation

Phase 1B has passed after the owner established authorized local Docker access. The [project status](PROJECT_STATUS.md) records the actual results. This procedure was prepared when the coding process initially received permission denied on the Docker socket. It remains a manual alternative for a repository owner who has authorized sudo access in their own terminal. It does not require changing group membership, socket permissions, firewall rules or the daemon configuration. Agents must follow `AGENTS.md` and the current phase authorization.

## 1. Confirm the local target and start the two services

Run the following from the AccessProof repository root in a Bash terminal. The helper functions explicitly target the local VM Unix socket and AccessProof Compose project. Review any existing project containers before building or starting services. If an unexpected service is present, stop the procedure and report it.

```bash
cd /path/to/AccessProof

owner_docker() { sudo docker --host unix:///var/run/docker.sock "$@"; }
owner_compose() { owner_docker compose --project-name accessproof --file docker-compose.yml "$@"; }

owner_docker info --format '{{.ServerVersion}}'
owner_compose version
owner_compose config --quiet
owner_compose config --services
owner_compose config --profiles
owner_compose ps -a
owner_docker ps -a --filter label=com.docker.compose.project=accessproof --format '{{.Names}} {{.Status}}'

owner_compose build accessproof-app accessproof-resource-api
time owner_compose up -d --wait --wait-timeout 60 accessproof-app accessproof-resource-api
owner_compose ps -a
owner_docker ps -a --filter label=com.docker.compose.project=accessproof --format '{{.Names}} {{.Status}}'
owner_compose images accessproof-app accessproof-resource-api
```

Only `accessproof-app` and `accessproof-resource-api` should start. If a build or readiness check fails, retain the error output. Inspect the affected project's logs with `owner_compose logs --tail=100 accessproof-app accessproof-resource-api`; review and redact any sensitive values before sharing.

## 2. Verify liveness and run smoke tests

```bash
curl --noproxy '*' --fail --max-time 10 --write-out '\nHTTP %{http_code}\n' http://127.0.0.1:8000/api/v1/health
curl --noproxy '*' --fail --max-time 10 --write-out '\nHTTP %{http_code}\n' http://127.0.0.1:8001/api/v1/health
ACCESSPROOF_SMOKE=1 make test
```

The expected HTTP status is 200 for both services. The exact expected response bodies are documented in the project README and smoke tests.

## 3. Verify runtime configuration and effective privileges

```bash
app_id=$(owner_compose ps -q accessproof-app)
resource_id=$(owner_compose ps -q accessproof-resource-api)

for id in "$app_id" "$resource_id"; do
  owner_docker inspect --format 'name={{.Name}} user={{.Config.User}} running={{.State.Running}} health={{.State.Health.Status}} privileged={{.HostConfig.Privileged}} readonly={{.HostConfig.ReadonlyRootfs}} dropped={{json .HostConfig.CapDrop}} added={{json .HostConfig.CapAdd}} security={{json .HostConfig.SecurityOpt}} memory={{.HostConfig.Memory}} network={{.HostConfig.NetworkMode}} ports={{json .NetworkSettings.Ports}}{{range .Mounts}} mount={{.Type}}:{{.Name}}:{{.Destination}}:rw={{.RW}}{{end}}' "$id"
  owner_docker exec "$id" python --version
  owner_docker exec "$id" python -m pip check
  owner_docker exec "$id" python -c 'import os; from pathlib import Path; print(f"UID={os.geteuid()} GID={os.getegid()}"); print("\n".join(line for line in Path("/proc/1/status").read_text().splitlines() if line.startswith(("Uid:", "Gid:", "CapEff:", "NoNewPrivs:"))))'
  owner_docker exec "$id" python -c 'import importlib.metadata as m; names={d.metadata["Name"].lower().replace("_", "-") for d in m.distributions()}; assert not names.intersection({"pytest", "ruff", "pip-audit", "httpx"}); print("Phase 1 development-only packages absent")'
done

owner_docker network inspect accessproof_laboratory --format 'driver={{.Driver}} members={{range .Containers}}{{.Name}} {{end}}'
owner_compose exec -T accessproof-app python -c 'import json,urllib.request; response=urllib.request.urlopen("http://accessproof-resource-api:8001/api/v1/health",timeout=3); data=json.load(response); assert data=={"service":"accessproof-resource-api","status":"ok"}; print("Resource API reachable via Compose DNS")'
owner_docker stats --no-stream "$app_id" "$resource_id"
free -h
df -h .
ss -ltn | awk '$4 ~ /:(8000|8001|8080)$/ {print $4}'
```

Expected results include UID/GID 10001, zero effective Linux capabilities, `NoNewPrivs: 1`, nonprivileged containers, no host bind or socket mounts, and 256 MiB memory limits. Only ports 8000 and 8001 should be published and both should use `127.0.0.1`.

For a narrowly scoped non-loopback check, the following tests only those two ports on this VM's own default-route interface IPv4 addresses. It prints interface names and outcomes, without printing the addresses. A refused connection is direct negative evidence; a timeout or other error is inconclusive.

```bash
.venv/bin/python - <<'PY'
import json
import socket
import subprocess

routes = json.loads(subprocess.check_output(["ip", "-j", "-4", "route", "show", "default"]))
if not routes:
    print("Non-loopback check skipped: no default IPv4 route")
for interface in sorted({route["dev"] for route in routes if "dev" in route}):
    addresses = json.loads(subprocess.check_output(["ip", "-j", "-4", "addr", "show", "dev", interface]))
    for entry in addresses:
        for address in entry.get("addr_info", []):
            if address.get("scope") != "global":
                continue
            for port in (8000, 8001):
                try:
                    with socket.create_connection((address["local"], port), timeout=2):
                        print(interface, port, "REACHABLE — investigate")
                except ConnectionRefusedError:
                    print(interface, port, "connection refused")
                except OSError as error:
                    print(interface, port, "inconclusive", type(error).__name__)
PY
```

## 4. Verify application volume persistence

The test creates a uniquely named temporary file with synthetic content in the application data volume, reads it, restarts the application container, reads the same data again and removes only that file. Keep the printed path if an interruption requires manual cleanup. Do not remove the volume or any unrelated files.

```bash
owner_docker volume inspect accessproof_accessproof-data --format 'volume={{.Name}} driver={{.Driver}}'

probe_path=$(owner_compose exec -T accessproof-app python -c 'from pathlib import Path; from tempfile import NamedTemporaryFile; f=NamedTemporaryFile(mode="w",dir="/var/lib/accessproof",prefix=".phase1b-volume-",delete=False); f.write("AccessProof synthetic persistence check"); f.close(); assert Path(f.name).read_text()=="AccessProof synthetic persistence check"; print(f.name)')
printf 'Temporary persistence probe: %s\n' "$probe_path"
owner_compose restart accessproof-app
owner_compose up -d --wait --wait-timeout 60 accessproof-app
owner_compose exec -T accessproof-app python -c 'import sys; from pathlib import Path; p=Path(sys.argv[1]); assert p.parent==Path("/var/lib/accessproof") and p.name.startswith(".phase1b-volume-"); assert p.read_text()=="AccessProof synthetic persistence check"; p.unlink(); assert not p.exists(); print("Volume write, read, persistence across restart and cleanup passed")' "$probe_path"
```

## 5. Stop the services and return evidence

```bash
owner_compose stop accessproof-app accessproof-resource-api
owner_compose ps -a
owner_docker ps -a --filter label=com.docker.compose.project=accessproof --format '{{.Names}} {{.Status}}'
owner_compose images accessproof-app accessproof-resource-api
owner_docker volume inspect accessproof_accessproof-data --format 'volume={{.Name}} driver={{.Driver}}'
ss -ltn | awk '$4 ~ /:(8000|8001|8080)$/ {print $4}'
```

Return the sanitized console output from each section, including build errors if any, startup duration, container states and health responses, runtime UID/GID, privilege settings, actual bindings, network checks, resource measurements, smoke test results, volume persistence result and final stopped service state. Keep the images and data volumes. Keycloak stays inactive throughout this procedure.
