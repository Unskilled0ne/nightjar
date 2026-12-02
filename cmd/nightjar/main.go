// nightjar: an eBPF runtime security sensor.
//
// It attaches CO-RE programs to exec, TCP connect, commit_creds, module loading, ptrace,
// memfd_create and bpf(), enriches events with process lineage and container identity,
// and writes alerts (and optionally every event) as JSON lines.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf/ringbuf"

	"github.com/Unskilled0ne/nightjar/internal/detect"
	"github.com/Unskilled0ne/nightjar/internal/sensor"
)

type metrics struct {
	mu     sync.Mutex
	events map[string]uint64
	alerts map[string]uint64
}

func (m *metrics) inc(set map[string]uint64, key string) {
	m.mu.Lock()
	set[key]++
	m.mu.Unlock()
}

func (m *metrics) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	write := func(name, help, label string, set map[string]uint64) {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n", name, help, name)
		keys := make([]string, 0, len(set))
		for k := range set {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(w, "%s{%s=%q} %d\n", name, label, k, set[k])
		}
	}
	write("nightjar_events_total", "Kernel events received.", "type", m.events)
	write("nightjar_alerts_total", "Alerts raised.", "rule", m.alerts)
}

func record(a detect.Alert) map[string]any {
	ev := a.Event
	out := map[string]any{
		"@timestamp": ev.Time.UTC().Format(time.RFC3339Nano),
		"sensor":     "nightjar",
		"event":      map[string]any{"kind": "alert", "type": sensor.TypeName[ev.Type]},
		"rule":       map[string]any{"id": a.Rule, "name": a.Name, "severity": a.Severity, "mitre": a.MITRE},
		"message":    a.Reason,
		"process": map[string]any{
			"pid": ev.PID, "ppid": ev.PPID, "name": ev.Comm, "executable": a.Process.Exe,
			"args": a.Process.Args, "uid": ev.UID, "euid": ev.EUID,
			"parent": map[string]any{"pid": a.Parent.PID, "executable": a.Parent.Exe, "args": a.Parent.Args},
		},
	}
	if a.Process.Container != "" {
		out["container"] = map[string]any{"id": a.Process.Container}
	}
	if ev.DestAddr.IsValid() {
		out["destination"] = map[string]any{"ip": ev.DestAddr.String(), "port": ev.DestPort}
	}
	return out
}

func main() {
	output := flag.String("output", "-", "alert file (JSON lines), - for stdout")
	procRoot := flag.String("proc", "/proc", "proc filesystem to read process context from")
	metricsAddr := flag.String("metrics", "", "serve Prometheus metrics on this address, e.g. :9310")
	verbose := flag.Bool("all-events", false, "also log every exec event")
	flag.Parse()

	var w io.Writer = os.Stdout
	if *output != "-" {
		f, err := os.OpenFile(*output, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
		if err != nil {
			log.Fatal(err)
		}
		defer f.Close()
		w = f
	}
	enc := json.NewEncoder(w)

	s, err := sensor.Open()
	if err != nil {
		log.Fatalf("load BPF programs: %v", err)
	}
	defer s.Close()
	log.Printf("nightjar attached: exec, connect, commit_creds, init_module, ptrace, memfd_create, bpf")

	m := &metrics{events: map[string]uint64{}, alerts: map[string]uint64{}}
	if *metricsAddr != "" {
		go func() { log.Println(http.ListenAndServe(*metricsAddr, m)) }()
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	go func() { <-stop; s.Close() }()

	engine := detect.NewEngine(detect.ProcFS{Root: strings.TrimRight(*procRoot, "/")})
	for {
		ev, err := s.Read()
		if errors.Is(err, ringbuf.ErrClosed) {
			return
		}
		if err != nil {
			log.Printf("read: %v", err)
			continue
		}
		m.inc(m.events, sensor.TypeName[ev.Type])
		if *verbose && ev.Type == sensor.TypeExec {
			_ = enc.Encode(map[string]any{"@timestamp": ev.Time.UTC().Format(time.RFC3339Nano),
				"event":   map[string]any{"kind": "event", "type": "exec"},
				"process": map[string]any{"pid": ev.PID, "ppid": ev.PPID, "executable": ev.Path, "args": ev.Args}})
		}
		for _, a := range engine.Handle(ev) {
			m.inc(m.alerts, a.Rule)
			if err := enc.Encode(record(a)); err != nil {
				log.Printf("write: %v", err)
			}
		}
	}
}
