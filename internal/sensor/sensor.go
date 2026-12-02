package sensor

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// Event types, matching enum event_type in nightjar.bpf.c.
const (
	TypeExec    = 1
	TypeConnect = 2
	TypeCreds   = 3
	TypeModule  = 4
	TypePtrace  = 5
	TypeMemfd   = 6
	TypeBPF     = 7
)

// TypeName is the human name of an event type.
var TypeName = map[uint32]string{
	TypeExec: "exec", TypeConnect: "connect", TypeCreds: "creds", TypeModule: "module_load",
	TypePtrace: "ptrace", TypeMemfd: "memfd_create", TypeBPF: "bpf_prog_load",
}

// Event is a decoded kernel event.
type Event struct {
	Type      uint32
	Time      time.Time
	PID       uint32
	TID       uint32
	PPID      uint32
	UID       uint32
	EUID      uint32
	CgroupID  uint64
	Comm      string
	Path      string
	Args      []string
	DestAddr  netip.Addr
	DestPort  uint16
	OldUID    uint32
	OldEUID   uint32
	OldSUID   uint32
	NewUID    uint32
	NewEUID   uint32
	Request   int64
	TargetPID uint32
}

// Sensor owns the loaded programs, their links and the ring buffer reader.
type Sensor struct {
	objs   nightjarObjects
	links  []link.Link
	reader *ringbuf.Reader
	boot   time.Time
}

// Open loads and attaches every program. It needs CAP_BPF and CAP_PERFMON (or root).
func Open() (*Sensor, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock limit: %w", err)
	}
	spec, err := loadNightjar()
	if err != nil {
		return nil, err
	}
	if err := spec.Variables["self_tgid"].Set(uint32(os.Getpid())); err != nil {
		return nil, fmt.Errorf("set self_tgid: %w", err)
	}
	s := &Sensor{boot: bootTime()}
	if err := spec.LoadAndAssign(&s.objs, nil); err != nil {
		var verr *ebpf.VerifierError
		if errors.As(err, &verr) {
			return nil, fmt.Errorf("verifier: %+v", verr)
		}
		return nil, err
	}
	attach := []func() (link.Link, error){
		func() (link.Link, error) { return link.AttachTracing(link.TracingOptions{Program: s.objs.OnExec}) },
		func() (link.Link, error) { return link.AttachTracing(link.TracingOptions{Program: s.objs.OnConnect}) },
		func() (link.Link, error) { return link.AttachTracing(link.TracingOptions{Program: s.objs.ExecEnter}) },
		func() (link.Link, error) { return link.AttachTracing(link.TracingOptions{Program: s.objs.ExecExit}) },
		func() (link.Link, error) {
			return link.AttachTracing(link.TracingOptions{Program: s.objs.OnCommitCreds})
		},
		func() (link.Link, error) {
			return link.Tracepoint("syscalls", "sys_enter_finit_module", s.objs.OnFinitModule, nil)
		},
		func() (link.Link, error) {
			return link.Tracepoint("syscalls", "sys_enter_init_module", s.objs.OnInitModule, nil)
		},
		func() (link.Link, error) {
			return link.Tracepoint("syscalls", "sys_enter_ptrace", s.objs.OnPtrace, nil)
		},
		func() (link.Link, error) {
			return link.Tracepoint("syscalls", "sys_enter_memfd_create", s.objs.OnMemfd, nil)
		},
		func() (link.Link, error) { return link.Tracepoint("syscalls", "sys_enter_bpf", s.objs.OnBpf, nil) },
	}
	for _, fn := range attach {
		l, err := fn()
		if err != nil {
			s.Close()
			return nil, fmt.Errorf("attach: %w", err)
		}
		s.links = append(s.links, l)
	}
	if s.reader, err = ringbuf.NewReader(s.objs.Events); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// Read blocks until the next event. It returns ringbuf.ErrClosed after Close.
func (s *Sensor) Read() (Event, error) {
	rec, err := s.reader.Read()
	if err != nil {
		return Event{}, err
	}
	var raw nightjarEvent
	if err := binary.Read(bytes.NewReader(rec.RawSample), binary.NativeEndian, &raw); err != nil {
		return Event{}, fmt.Errorf("decode: %w", err)
	}
	return s.decode(&raw), nil
}

// Close detaches everything.
func (s *Sensor) Close() {
	if s.reader != nil {
		s.reader.Close()
	}
	for _, l := range s.links {
		l.Close()
	}
	s.objs.Close()
}

func (s *Sensor) decode(r *nightjarEvent) Event {
	e := Event{
		Type: r.Type, Time: s.boot.Add(time.Duration(r.TsNs)), PID: r.Pid, TID: r.Tid, PPID: r.Ppid,
		UID: r.Uid, EUID: r.Euid, CgroupID: r.CgroupId, Comm: cstr(r.Comm[:]), Path: cstr(r.Path[:]),
		OldUID: r.OldUid, OldEUID: r.OldEuid, OldSUID: r.OldSuid, NewUID: r.NewUid, NewEUID: r.NewEuid,
		Request: r.Request, TargetPID: r.TargetPid, DestPort: r.Dport,
	}
	if r.ArgsLen > 0 {
		raw := make([]byte, 0, r.ArgsLen)
		for _, c := range r.Args[:min(int(r.ArgsLen), len(r.Args))] {
			raw = append(raw, byte(c))
		}
		e.Args = strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
	}
	switch r.Family {
	case 2:
		e.DestAddr = netip.AddrFrom4([4]byte(r.Daddr[:4]))
	case 10:
		e.DestAddr = netip.AddrFrom16(r.Daddr).Unmap()
	}
	return e
}

func cstr(b []int8) string {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c == 0 {
			break
		}
		out = append(out, byte(c))
	}
	return string(out)
}

// bootTime converts bpf_ktime_get_boot_ns() (time since boot, including suspend) to wall time.
func bootTime() time.Time {
	var ts [2]int64
	data, err := os.ReadFile("/proc/uptime")
	if err == nil {
		var up float64
		if _, err := fmt.Sscanf(string(data), "%f", &up); err == nil {
			ts[0] = int64(up * float64(time.Second))
		}
	}
	return time.Now().Add(-time.Duration(ts[0]))
}
