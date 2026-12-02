#!/usr/bin/env bash
# Temporary: is finit_module seen when called from the host vs from a container?
set -u
T=/sys/kernel/tracing
out=$(mktemp -d)
docker run -d --name nj-diag --privileged --pid=host -v $T:$T -v "$PWD/bin/nightjar:/nightjar:ro" -v "$out:/out" \
  debian:trixie-slim /nightjar -output /out/alerts.jsonl >/dev/null
sudo sysctl -q kernel.bpf_stats_enabled=1
for _ in $(seq 1 30); do docker logs nj-diag 2>&1 | grep -q attached && break; sleep 1; done
echo 1 | sudo tee $T/events/syscalls/sys_enter_finit_module/enable >/dev/null; echo | sudo tee $T/trace >/dev/null
python3 -c 'import ctypes; ctypes.CDLL(None).syscall(313, -1, b"", 0)'; echo "host call done"
sleep 1
docker run --rm --security-opt seccomp=unconfined python:3.12-slim python3 -c 'import ctypes; ctypes.CDLL(None).syscall(313, -1, b"", 0); print("container call done")'
docker run --rm --security-opt seccomp=unconfined python:3.12-slim sh -c 'cat /proc/self/status | grep -iE "^(Cap|NoNewPrivs|Seccomp)"'
sleep 3
echo "--- ftrace"; sudo grep -E 'sys_finit_module\(' $T/trace | awk '{print $1}'
echo "--- nightjar NJ004 alerts"; docker exec nj-diag cat /out/alerts.jsonl | grep -o '"id":"NJ004"[^}]*"message":"[^"]*"' || echo none
docker logs nj-diag 2>&1 | tail -5
command -v bpftool >/dev/null || sudo apt-get install -qq -y linux-tools-common "linux-tools-$(uname -r)" >/dev/null 2>&1 || true
echo "--- bpftool"; sudo bpftool prog show 2>&1 | grep -A1 -E "on_(finit|init)_module|on_bpf|on_ptrace|on_memfd" | grep -oE "name [a-z_]+|run_cnt [0-9]+" | paste - - ; sudo bpftool perf list 2>&1 | grep -E "finit|init_module|tracepoint" | head
docker rm -f nj-diag >/dev/null
