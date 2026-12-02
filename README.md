# nightjar

**An eBPF runtime security sensor written from scratch:** CO-RE kernel programs in C, a Go userspace built on [cilium/ebpf](https://github.com/cilium/ebpf), and eight detections that are proven by loading the sensor into a real kernel on every CI run.

*Built by [Vasilis Tsiamouras](https://github.com/Unskilled0ne) for a self-hosted detection lab, alongside Falco, to understand the layer Falco abstracts away.*

## What it watches

| Hook | Kind | Why |
| --- | --- | --- |
| `sched_process_exec` | BTF tracepoint | Every exec, with filename and argv read from the new `mm` |
| `tcp_connect` | fentry | Outbound TCP (v4 and v6) with destination |
| `commit_creds` | fentry | Credential changes **outside** exec |
| `begin_new_exec` | fentry + fexit | Marks the exec window so normal setuid execs are not reported |
| `sys_enter`, filtered to `init_module` / `finit_module` | BTF raw tracepoint | Kernel module loading (see below for why not the per-syscall tracepoints) |
| `ptrace` | syscall tracepoint | `TRACEME`, `ATTACH`, `SEIZE`, `POKETEXT`/`POKEDATA` |
| `memfd_create` | syscall tracepoint | Anonymous memory files used for fileless payloads |
| `bpf(BPF_PROG_LOAD)` | syscall tracepoint | eBPF rootkits load programs too |

Events go through a 16 MB ring buffer. The sensor filters its own process in the kernel via a `const volatile` set at load time.

### CO-RE without a 3 MB `vmlinux.h`

`bpf/vmlinux_min.h` declares only the ten struct fields nightjar reads (`task_struct.real_parent`, `cred.euid`, `sock_common.skc_daddr`, …), each marked `preserve_access_index`. libbpf resolves every access against the running kernel's BTF at load time, so the same object runs on the development machine (Linux 7.2) and the CI runner (Ubuntu's 6.x) without recompiling. The file is about 100 lines and reviewable, unlike a generated header.

## Detections

| ID | Detection | How | ATT&CK |
| --- | --- | --- | --- |
| NJ001 | Reverse shell | A shell starts with a **TCP/UDP** socket on stdin/stdout/stderr; the socket inode is looked up in `/proc/<pid>/net/{tcp,tcp6,udp,udp6}` and the peer address reported | T1059.004, T1071 |
| NJ002 | Fileless execution | The process image is `/memfd:…`; reported with whether the same process called `memfd_create` just before | T1620, T1027 |
| NJ003 | Privilege escalation | `commit_creds` makes euid 0 from non-zero **outside** `begin_new_exec`. Critical when the saved uid is not 0 (the `commit_creds(prepare_kernel_cred(0))` exploit pattern), medium for a saved-uid regain | T1068 |
| NJ004 | Kernel module load | Any `init_module`/`finit_module` call; medium for `modprobe`/`udevd` | T1547.006, T1014 |
| NJ005 | ptrace abuse | `POKETEXT`/`POKEDATA` is critical (code injection), attach is high, and debuggers and `TRACEME` are low | T1055.008, T1622 |
| NJ006 | Exec from writable dirs | `/tmp`, `/dev/shm`, `/var/tmp`, `/run/user` | T1204.002, T1036 |
| NJ007 | Unexpected BPF loader | `BPF_PROG_LOAD` by a process outside the allowlist (runc, systemd, dockerd, falco, …) | T1014 |
| NJ008 | Shell beaconing out | A shell process opening a non-loopback TCP connection | T1071, T1059.004 |

Alerts are JSON lines with ECS-style fields (`process.*`, `process.parent.*`, `container.id`, `destination.*`, `rule.*`), ready for Wazuh, Loki or any SIEM. `-metrics :9310` exposes Prometheus counters per event type and rule.

### False positives found by running it, and fixed

Running the first versions on a real desktop produced three classes of noise, both now regression-tested:

- **runc and systemd execute through `/proc/self/fd/N`.** runc re-executes itself that way and systemd runs `systemd-executor` that way, so "exec path is an fd" is not fileless. NJ002 now requires the *image* to be an anonymous memfd.
- **sudo regains root through its saved uid.** It swaps euid by design. A saved-uid regain by a setuid-root image is ignored; reaching root without a saved root uid stays critical.
- **IDEs and supervisors give shells socket stdio.** They use Unix socketpairs. NJ001 now requires an inet socket, which also lets it report the remote end.

- **Per-syscall tracepoints are not reliable for module loading.** On GitHub's `ubuntu-latest` runner (Azure kernel 7.0) the `sys_enter_finit_module` event reached ftrace, yet the kernel's run counter showed the attached BPF program never ran, while the `bpf()` program on the same kind of tracepoint ran normally. NJ004 now hooks the generic `sys_enter` raw tracepoint and filters on the syscall number, as Falco and Tetragon do. CI on that kernel caught it.

A further finding is documented rather than fixed: **Docker's default seccomp profile rejects `init_module` and `bpf()` before the syscall tracepoint fires**, so NJ004 and NJ007 only see those attempts in unconfined or privileged containers, which is where they can succeed.

## Proof

`test/e2e.sh` loads the sensor into the host kernel in a privileged container, runs `test/scenarios.sh` in a separate container, and requires every rule to fire:

```
PASS NJ001 critical - /usr/bin/bash started with fd 0 connected to 127.0.0.1:4444 (parent /usr/local/bin/python3)
PASS NJ002 critical - executed /proc/self/fd/3 (image /memfd:payload (deleted))
PASS NJ003 medium   - effective uid regained 0 through the saved set-user-ID: uid 1000/euid 1000/suid 0 -> uid 0/euid 0
PASS NJ004 high     - python3 (uid 0) called init_module
PASS NJ005 high     - python3 PTRACE_ATTACH pid 15
PASS NJ006 medium   - /tmp/probe run by /usr/bin/bash
PASS NJ007 medium   - python3 (uid 0) loaded a BPF program
PASS NJ008 high     - bash connected to 192.0.2.10:80
```

Every scenario is benign: a loopback reverse shell, `/bin/true` executed from a memfd, a module syscall with an invalid fd, a BPF syscall with no program, and connections to documentation addresses. NJ003's critical path, a real kernel exploit, is covered by unit tests rather than an exploit. CI runs the same e2e on GitHub's runner kernel.

## Build and run

Everything builds inside a container (`clang`, `libbpf-dev`, Go 1.25):

```bash
./build.sh sh -c 'cd internal/sensor && go generate ./...'     # compile BPF, generate bindings
./build.sh sh -c 'go test ./... && CGO_ENABLED=0 go build -o bin/nightjar ./cmd/nightjar'

sudo bin/nightjar -output /var/log/nightjar/alerts.jsonl -metrics :9310
# or
docker build -t nightjar . && docker run --privileged --pid=host \
  -v /sys/kernel/tracing:/sys/kernel/tracing nightjar -output -
```

Requires Linux 5.8+ with BTF (`/sys/kernel/btf/vmlinux`), for fentry, BTF tracepoints and the ring buffer.

## Limitations

- argv is read from the new process's memory and capped at 512 bytes; the filename is capped at 256.
- `/proc` lookups for stdio sockets and the image race with very short-lived processes. A shell that exits within microseconds can be missed by NJ001.
- An attacker with root can unload BPF programs; NJ007 exists so that loading a competing program is at least seen.

## License

The BPF program (`bpf/`) is GPL-2.0, as required for the kernel helpers it uses. Everything else is MIT.
