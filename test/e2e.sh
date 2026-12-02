#!/usr/bin/env bash
# Load nightjar into the running kernel, replay every scenario in a separate container
# and require each rule to fire. Needs Docker with --privileged (CI runners allow it).
set -euo pipefail
cd "$(dirname "$0")/.."
out="$(mktemp -d)"
trap 'docker rm -f nightjar-e2e >/dev/null 2>&1 || true; rm -rf "$out"' EXIT

docker run -d --name nightjar-e2e --privileged --pid=host \
    -v /sys/kernel/tracing:/sys/kernel/tracing \
    -v "$PWD/bin/nightjar:/nightjar:ro" -v "$out:/out" \
    debian:trixie-slim /nightjar -output /out/alerts.jsonl >/dev/null
for _ in $(seq 1 30); do
    docker logs nightjar-e2e 2>&1 | grep -q "nightjar attached" && break
    sleep 1
done
docker logs nightjar-e2e 2>&1 | tail -3
grep -E "^Seccomp" /proc/self/status | sed "s/^/host /"
systemctl show docker containerd -p SystemCallFilter 2>/dev/null | cut -c1-200
docker run --rm --security-opt seccomp=unconfined debian:trixie-slim grep -E "^Seccomp" /proc/self/status | sed "s/^/container /"
echo "kernel $(uname -r), docker $(docker version -f '{{.Server.Version}}')"

# Docker's default seccomp profile rejects init_module and bpf() before the syscall
# tracepoint fires, so those attempts are only visible from unconfined containers, which
# are exactly where they matter.
docker run --rm --security-opt seccomp=unconfined \
    -v "$PWD/test/scenarios.sh:/scenarios.sh:ro" python:3.12-slim bash /scenarios.sh
sleep 3

docker exec nightjar-e2e cat /out/alerts.jsonl > "$out/alerts.copy"
fail=0
for rule in NJ001 NJ002 NJ003 NJ004 NJ005 NJ006 NJ007 NJ008; do
    if grep -q "\"id\":\"$rule\"" "$out/alerts.copy"; then
        echo "PASS $rule $(grep -m1 "\"id\":\"$rule\"" "$out/alerts.copy" | python3 -c 'import json,sys; a=json.load(sys.stdin); print(a["rule"]["severity"], "-", a["message"][:80])')"
    else
        echo "FAIL $rule did not fire"; fail=1
    fi
done
exit $fail
