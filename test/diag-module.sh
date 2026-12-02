#!/usr/bin/env bash
# Temporary: does the kernel's own syscall tracing see finit_module / init_module here?
set -u
T=/sys/kernel/tracing
for ev in sys_enter_finit_module sys_enter_init_module sys_enter_bpf; do
  echo "$ev id=$(sudo cat $T/events/syscalls/$ev/id 2>&1)"
  echo 1 | sudo tee $T/events/syscalls/$ev/enable >/dev/null
done
echo | sudo tee $T/trace >/dev/null
python3 -c 'import ctypes; l=ctypes.CDLL(None, use_errno=True); print("finit", l.syscall(313, -1, b"", 0), ctypes.get_errno()); print("init", l.syscall(175, None, 0, b""), ctypes.get_errno()); print("bpf", l.syscall(321, 5, None, 0), ctypes.get_errno())'
sudo grep -E 'sys_(finit_module|init_module|bpf)\(' $T/trace | tail -5 || echo "ftrace saw none"
for ev in sys_enter_finit_module sys_enter_init_module sys_enter_bpf; do echo 0 | sudo tee $T/events/syscalls/$ev/enable >/dev/null; done
grep -E 'finit_module|init_module' /proc/kallsyms | head -6
