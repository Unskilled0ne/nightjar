#!/usr/bin/env bash
# Run a command inside the build toolchain container as the current user.
set -euo pipefail
cd "$(dirname "$0")"
docker build -q -f Dockerfile.build -t nightjar-build . >/dev/null
mkdir -p "${HOME}/.cache/nightjar-go"
exec docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -e GOPATH=/go -e GOCACHE=/go/cache -e GOFLAGS=-buildvcs=false \
    -v "${HOME}/.cache/nightjar-go:/go" -v "$PWD:/src" -w /src nightjar-build "$@"
