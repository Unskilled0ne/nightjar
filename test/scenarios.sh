#!/bin/bash
# Benign reproductions of each behaviour nightjar detects. Runs in a throwaway container.
set -u
echo "NJ006: exec from /tmp";   cp /bin/true /tmp/probe && /tmp/probe
echo "NJ001: reverse shell";    python3 - <<'PY'
import socket, subprocess, time
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 4444)); s.listen(1)
p = subprocess.Popen(["bash", "-c", "exec bash -i >& /dev/tcp/127.0.0.1/4444 0>&1"])
c, _ = s.accept(); c.sendall(b"exit\n"); time.sleep(0.5); c.close(); p.wait(timeout=5)
PY
echo "NJ002: fileless exec";    python3 -c 'import os; fd=os.memfd_create("payload"); os.write(fd, open("/bin/true","rb").read()); pid=os.fork(); os.execv(f"/proc/self/fd/{fd}", ["payload"]) if pid == 0 else os.waitpid(pid, 0)'
echo "NJ003: saved-uid regain"; python3 -c 'import os; os.setresuid(1000,1000,0); os.setresuid(0,0,0)'
echo "NJ004: module load";      python3 -c 'import ctypes; libc=ctypes.CDLL(None, use_errno=True); r=libc.syscall(313, -1, b"", 0); print("  finit_module ->", r, "errno", ctypes.get_errno())'
echo "NJ005: ptrace attach";    sleep 20 & python3 -c "import ctypes; ctypes.CDLL(None).ptrace(16, $!, 0, 0)"; kill %1
echo "NJ007: bpf prog load";    python3 -c 'import ctypes; ctypes.CDLL(None).syscall(321, 5, None, 0)'
echo "NJ008: shell connect";    timeout 2 bash -c 'exec 3<>/dev/tcp/192.0.2.10/80' 2>/dev/null
echo done
