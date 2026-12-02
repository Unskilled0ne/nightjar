package detect

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Unskilled0ne/nightjar/internal/sensor"
)

type fakeHost struct {
	fds    map[uint32][]string
	exe    map[uint32]string
	inet   map[string]string
	setuid map[uint32]bool
}

func (f fakeHost) FDTargets(pid uint32) []string { return f.fds[pid] }
func (f fakeHost) Exe(pid uint32) string         { return f.exe[pid] }
func (f fakeHost) Container(uint32) string       { return "" }
func (f fakeHost) InetPeer(_ uint32, inode string) (string, bool) {
	peer, ok := f.inet[inode]
	return peer, ok
}

func rules(alerts []Alert) map[string]string {
	out := map[string]string{}
	for _, a := range alerts {
		out[a.Rule] = a.Severity
	}
	return out
}

func TestReverseShellNeedsANetworkSocket(t *testing.T) {
	host := fakeHost{
		fds:  map[uint32][]string{10: {"socket:[111]"}, 11: {"socket:[222]"}},
		inet: map[string]string{"111": "203.0.113.5:4444"},
	}
	e := NewEngine(host)
	got := rules(e.Handle(sensor.Event{Type: sensor.TypeExec, PID: 10, Path: "/usr/bin/bash", Comm: "bash"}))
	if got["NJ001"] != Critical {
		t.Fatalf("tcp socket on stdio: got %v", got)
	}
	// A socketpair (unix socket) on stdio is how IDEs and supervisors run shells.
	got = rules(e.Handle(sensor.Event{Type: sensor.TypeExec, PID: 11, Path: "/usr/bin/bash", Comm: "bash"}))
	if _, ok := got["NJ001"]; ok {
		t.Fatalf("unix socketpair must not alert: %v", got)
	}
}

func TestFilelessIsAboutTheImageNotTheExecPath(t *testing.T) {
	host := fakeHost{exe: map[uint32]string{20: "/memfd:payload (deleted)", 21: "/usr/bin/runc"}}
	e := NewEngine(host)
	now := time.Now()
	e.Handle(sensor.Event{Type: sensor.TypeMemfd, PID: 20, Path: "payload", Time: now})
	got := e.Handle(sensor.Event{Type: sensor.TypeExec, PID: 20, Path: "/proc/self/fd/3", Time: now.Add(time.Second)})
	if len(got) != 1 || got[0].Rule != "NJ002" {
		t.Fatalf("memfd image: %v", got)
	}
	if want := "memfd_create by the same process"; !strings.Contains(got[0].Reason, want) {
		t.Fatalf("reason %q lacks %q", got[0].Reason, want)
	}
	if got := rules(e.Handle(sensor.Event{Type: sensor.TypeExec, PID: 21, Path: "/proc/self/fd/6"})); len(got) != 0 {
		t.Fatalf("runc re-exec of a real binary must not alert: %v", got)
	}
}

func TestPrivilegeEscalationSeverityDependsOnSavedUID(t *testing.T) {
	e := NewEngine(fakeHost{})
	exploit := e.Handle(sensor.Event{Type: sensor.TypeCreds, OldUID: 1000, OldEUID: 1000, OldSUID: 1000})
	regain := e.Handle(sensor.Event{Type: sensor.TypeCreds, OldUID: 1000, OldEUID: 1000, OldSUID: 0})
	if exploit[0].Severity != Critical || regain[0].Severity != Medium {
		t.Fatalf("exploit %s, regain %s", exploit[0].Severity, regain[0].Severity)
	}
	// sudo regains root through its saved uid on purpose.
	sudo := NewEngine(fakeHost{setuid: map[uint32]bool{50: true}})
	if got := sudo.Handle(sensor.Event{Type: sensor.TypeCreds, PID: 50, OldEUID: 1, OldSUID: 0}); len(got) != 0 {
		t.Fatalf("setuid-root binary must not alert: %v", got)
	}
	if got := sudo.Handle(sensor.Event{Type: sensor.TypeCreds, PID: 50, OldEUID: 1000, OldSUID: 1000}); len(got) != 1 {
		t.Fatalf("a setuid binary reaching root without a saved root uid is still critical: %v", got)
	}
}

func TestPtraceSeverities(t *testing.T) {
	e := NewEngine(fakeHost{})
	cases := []struct {
		comm string
		req  int64
		want string
	}{
		{"python3", 0, Low},   // TRACEME: anti-debugging
		{"gdb", 16, Low},      // debugger
		{"python3", 16, High}, // attach to another process
		{"evil", 5, Critical}, // POKEDATA: injection
	}
	for _, c := range cases {
		got := e.Handle(sensor.Event{Type: sensor.TypePtrace, Comm: c.comm, Request: c.req, TargetPID: 99})
		if got[0].Severity != c.want {
			t.Errorf("%s request %d: got %s want %s", c.comm, c.req, got[0].Severity, c.want)
		}
	}
}

func TestBPFAllowlistAndShellConnect(t *testing.T) {
	e := NewEngine(fakeHost{})
	if got := e.Handle(sensor.Event{Type: sensor.TypeBPF, Comm: "runc"}); len(got) != 0 {
		t.Fatalf("runc loads device-cgroup programs: %v", got)
	}
	if got := rules(e.Handle(sensor.Event{Type: sensor.TypeBPF, Comm: "implant"})); got["NJ007"] == "" {
		t.Fatal("unknown BPF loader must alert")
	}
	loop := e.Handle(sensor.Event{Type: sensor.TypeConnect, Comm: "bash", DestAddr: netip.MustParseAddr("127.0.0.1")})
	remote := e.Handle(sensor.Event{Type: sensor.TypeConnect, Comm: "bash", DestAddr: netip.MustParseAddr("198.51.100.4"), DestPort: 443})
	if len(loop) != 0 || len(remote) != 1 {
		t.Fatalf("loopback %v remote %v", loop, remote)
	}
}

func TestWorldWritableExec(t *testing.T) {
	e := NewEngine(fakeHost{})
	if got := rules(e.Handle(sensor.Event{Type: sensor.TypeExec, PID: 5, Path: "/dev/shm/.x"})); got["NJ006"] != Medium {
		t.Fatalf("got %v", got)
	}
	if got := e.Handle(sensor.Event{Type: sensor.TypeExec, PID: 6, Path: "/usr/bin/ls"}); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
}

func TestParseHexEndpoint(t *testing.T) {
	if got := parseHexEndpoint("0100007F:115C"); got != "127.0.0.1:4444" {
		t.Fatalf("v4: %s", got)
	}
	if got := parseHexEndpoint("0000000000000000FFFF00000100007F:0035"); got != "127.0.0.1:53" {
		t.Fatalf("v4-mapped v6: %s", got)
	}
}

func (f fakeHost) SetuidRoot(pid uint32) bool { return f.setuid[pid] }
