// Package detect turns sensor events into alerts. Every rule documents why it fires and
// which ATT&CK technique it maps to; the process table supplies lineage and context.
package detect

import (
	"fmt"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/Unskilled0ne/nightjar/internal/sensor"
)

// Severity levels, ordered.
const (
	Low      = "low"
	Medium   = "medium"
	High     = "high"
	Critical = "critical"
)

// Alert is one detection.
type Alert struct {
	Rule     string
	Name     string
	Severity string
	MITRE    []string
	Reason   string
	Event    sensor.Event
	Process  Process
	Parent   Process
}

// Process is what the table knows about a pid.
type Process struct {
	PID       uint32
	PPID      uint32
	Exe       string
	Args      []string
	Comm      string
	Container string
	SeenMemfd time.Time
}

// Host gives the engine access to /proc, so tests can replace it.
type Host interface {
	FDTargets(pid uint32) []string // readlink of fd 0, 1 and 2
	// InetPeer returns the remote endpoint of a TCP/UDP socket inode owned by pid.
	// Unix sockets (socketpairs used for IPC by IDEs, supervisors, ...) are not found.
	InetPeer(pid uint32, inode string) (string, bool)
	// SetuidRoot reports whether the process image is a setuid-root file (sudo, su, ...).
	SetuidRoot(pid uint32) bool
	Exe(pid uint32) string
	Container(pid uint32) string
}

// Engine keeps the process table and evaluates rules.
type Engine struct {
	mu        sync.Mutex
	procs     map[uint32]*Process
	host      Host
	BPFAllow  map[string]bool // comms allowed to load BPF programs
	Debuggers map[string]bool // comms whose ptrace use is expected
}

var shells = map[string]bool{"sh": true, "bash": true, "dash": true, "zsh": true, "ash": true, "ksh": true, "busybox": true}

// NewEngine creates an engine with sensible allowlists.
func NewEngine(host Host) *Engine {
	return &Engine{
		procs: map[uint32]*Process{},
		host:  host,
		BPFAllow: map[string]bool{
			"runc": true, "systemd": true, "(sd-mkdcreds)": true, "dockerd": true, "containerd": true,
			"falco": true, "bpftool": true, "systemd-journal": true, "systemd-logind": true,
		},
		Debuggers: map[string]bool{"gdb": true, "strace": true, "ltrace": true, "lldb": true, "rr": true},
	}
}

func (e *Engine) lookup(pid uint32) Process {
	if p, ok := e.procs[pid]; ok {
		return *p
	}
	p := Process{PID: pid, Exe: e.host.Exe(pid), Container: e.host.Container(pid)}
	return p
}

// Handle updates the table and returns any alerts for the event.
func (e *Engine) Handle(ev sensor.Event) []Alert {
	e.mu.Lock()
	defer e.mu.Unlock()

	switch ev.Type {
	case sensor.TypeExec:
		prev := e.procs[ev.PID]
		p := &Process{PID: ev.PID, PPID: ev.PPID, Exe: ev.Path, Args: ev.Args, Comm: ev.Comm,
			Container: e.host.Container(ev.PID)}
		if prev != nil {
			p.SeenMemfd = prev.SeenMemfd
		}
		e.procs[ev.PID] = p
		if len(e.procs) > 65536 {
			e.prune()
		}
	case sensor.TypeMemfd:
		p, ok := e.procs[ev.PID]
		if !ok {
			lp := e.lookup(ev.PID)
			p = &lp
			e.procs[ev.PID] = p
		}
		p.SeenMemfd = ev.Time
	}

	proc := e.lookup(ev.PID)
	parent := e.lookup(ev.PPID)
	var alerts []Alert
	add := func(rule, name, sev, reason string, mitre ...string) {
		alerts = append(alerts, Alert{rule, name, sev, mitre, reason, ev, proc, parent})
	}

	switch ev.Type {
	case sensor.TypeExec:
		base := path.Base(ev.Path)
		if shells[base] || shells[ev.Comm] {
			for i, target := range e.host.FDTargets(ev.PID) {
				inode, ok := strings.CutPrefix(target, "socket:[")
				if !ok {
					continue
				}
				if peer, inet := e.host.InetPeer(ev.PID, strings.TrimSuffix(inode, "]")); inet {
					add("NJ001", "Reverse shell: shell with a network socket on stdio", Critical,
						fmt.Sprintf("%s started with fd %d connected to %s (parent %s)", ev.Path, i, peer, parent.Exe),
						"T1059.004", "T1071")
					break
				}
			}
		}
		// Executing through /proc/self/fd/N is normal (runc and systemd re-exec real binaries
		// that way). Fileless means the image itself is an anonymous memory file.
		exe := e.host.Exe(ev.PID)
		fileless := strings.HasPrefix(exe, "/memfd:") || strings.HasPrefix(ev.Path, "/memfd:")
		if fileless {
			reason := fmt.Sprintf("executed %s (image %s)", ev.Path, exe)
			if !proc.SeenMemfd.IsZero() && ev.Time.Sub(proc.SeenMemfd) < time.Minute {
				reason += "; memfd_create by the same process just before"
			}
			add("NJ002", "Fileless execution from an anonymous memory file", Critical, reason, "T1620", "T1027")
		}
		for _, dir := range []string{"/tmp/", "/dev/shm/", "/var/tmp/", "/run/user/"} {
			if strings.HasPrefix(ev.Path, dir) {
				add("NJ006", "Binary executed from a world-writable directory", Medium,
					fmt.Sprintf("%s run by %s", ev.Path, parent.Exe), "T1204.002", "T1036")
				break
			}
		}

	case sensor.TypeCreds:
		sev, reason := Critical, "effective uid became 0 outside exec with no saved root uid: kernel exploit pattern"
		if ev.OldSUID == 0 && e.host.SetuidRoot(ev.PID) {
			// sudo, su and pkexec swap euid through the saved root uid by design.
			break
		}
		if ev.OldSUID == 0 {
			// A process that started as root, dropped to a user and regains root through its
			// saved set-user-ID is allowed by the kernel; unusual but not an exploit by itself.
			sev, reason = Medium, "effective uid regained 0 through the saved set-user-ID"
		}
		add("NJ003", "Privilege escalation to root outside exec", sev,
			fmt.Sprintf("%s: uid %d/euid %d/suid %d -> uid %d/euid %d",
				reason, ev.OldUID, ev.OldEUID, ev.OldSUID, ev.NewUID, ev.NewEUID), "T1068")

	case sensor.TypeModule:
		sev := High
		if ev.Comm == "modprobe" || ev.Comm == "systemd-udevd" || ev.Comm == "kmod" {
			sev = Medium
		}
		add("NJ004", "Kernel module load", sev, fmt.Sprintf("%s (uid %d) called init_module", ev.Comm, ev.UID),
			"T1547.006", "T1014")

	case sensor.TypePtrace:
		names := map[int64]string{0: "PTRACE_TRACEME", 4: "PTRACE_POKETEXT", 5: "PTRACE_POKEDATA",
			16: "PTRACE_ATTACH", 0x4206: "PTRACE_SEIZE"}
		req := names[ev.Request]
		switch {
		case ev.Request == 0:
			add("NJ005", "Anti-debugging: PTRACE_TRACEME", Low, ev.Comm+" asked to be traced by its parent", "T1622")
		case e.Debuggers[ev.Comm]:
			add("NJ005", "Debugger attached to a process", Low,
				fmt.Sprintf("%s %s pid %d", ev.Comm, req, ev.TargetPID), "T1055.008")
		case ev.Request == 4 || ev.Request == 5:
			add("NJ005", "Process memory written through ptrace", Critical,
				fmt.Sprintf("%s %s pid %d: code injection", ev.Comm, req, ev.TargetPID), "T1055.008")
		default:
			add("NJ005", "Process attached to another with ptrace", High,
				fmt.Sprintf("%s %s pid %d", ev.Comm, req, ev.TargetPID), "T1055.008")
		}

	case sensor.TypeBPF:
		if !e.BPFAllow[ev.Comm] {
			add("NJ007", "BPF program loaded by an unexpected process", Medium,
				fmt.Sprintf("%s (uid %d) loaded a BPF program", ev.Comm, ev.UID), "T1014")
		}

	case sensor.TypeConnect:
		if shells[ev.Comm] && ev.DestAddr.IsValid() && !ev.DestAddr.IsLoopback() {
			add("NJ008", "Shell opened an outbound connection", High,
				fmt.Sprintf("%s connected to %s:%d", ev.Comm, ev.DestAddr, ev.DestPort), "T1071", "T1059.004")
		}
	}
	return alerts
}

func (e *Engine) prune() {
	for pid := range e.procs {
		if e.host.Exe(pid) == "" {
			delete(e.procs, pid)
		}
	}
}
