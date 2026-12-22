#!/bin/sh
# Inspect only a local Unix-socket Docker context and its daemon.
set -eu

if ! command -v docker >/dev/null 2>&1; then
    echo 'Docker Engine CLI is missing. See README.md for owner installation steps.' >&2
    exit 1
fi

if [ -n "${DOCKER_CONTEXT:-}" ]; then
    endpoint=$(docker context inspect "$DOCKER_CONTEXT" --format '{{.Endpoints.docker.Host}}')
elif [ -n "${DOCKER_HOST:-}" ]; then
    endpoint=$DOCKER_HOST
else
    context=$(docker context show)
    endpoint=$(docker context inspect "$context" --format '{{.Endpoints.docker.Host}}')
fi

case "$endpoint" in
    unix:///*) ;;
    *) echo 'A local Unix-socket Docker context is required.' >&2; exit 1 ;;
esac

docker --version
if server_version=$(timeout 10 docker info --format '{{.ServerVersion}}' 2>/dev/null); then
    printf 'Docker server %s\n' "$server_version"
else
    socket_path=${endpoint#unix://}
    if [ -S "$socket_path" ] && [ ! -w "$socket_path" ]; then
        echo 'Local Docker socket access denied. Owner-authorized daemon access is required.' >&2
    else
        echo 'Local Docker daemon is unavailable or access is denied.' >&2
    fi
    exit 1
fi
