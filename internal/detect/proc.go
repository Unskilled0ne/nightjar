package detect

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

// ProcFS reads process context from a /proc mount (the host's, when containerised).
type ProcFS struct{ Root string }

var containerID = regexp.MustCompile(`(?:docker[-/]|cri-containerd-|crio-|libpod-)([0-9a-f]{64})`)

// FDTargets returns the link targets of fds 0-2.
func (p ProcFS) FDTargets(pid uint32) []string {
	out := make([]string, 0, 3)
	for fd := 0; fd < 3; fd++ {
		t, err := os.Readlink(fmt.Sprintf("%s/%d/fd/%d", p.Root, pid, fd))
		if err == nil {
			out = append(out, t)
		}
	}
	return out
}

// Exe returns the executable link target, or "" when the process is gone.
func (p ProcFS) Exe(pid uint32) string {
	t, _ := os.Readlink(fmt.Sprintf("%s/%d/exe", p.Root, pid))
	return t
}

// Container returns the 12-character container ID from the process's cgroup, if any.
func (p ProcFS) Container(pid uint32) string {
	data, err := os.ReadFile(fmt.Sprintf("%s/%d/cgroup", p.Root, pid))
	if err != nil {
		return ""
	}
	if m := containerID.FindSubmatch(data); m != nil {
		return string(m[1][:12])
	}
	return ""
}

// SetuidRoot stats the process image through /proc/<pid>/exe.
func (p ProcFS) SetuidRoot(pid uint32) bool {
	info, err := os.Stat(fmt.Sprintf("%s/%d/exe", p.Root, pid))
	if err != nil {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.Mode()&os.ModeSetuid != 0 && st.Uid == 0
}

// InetPeer looks the socket inode up in the process's network namespace tables.
func (p ProcFS) InetPeer(pid uint32, inode string) (string, bool) {
	for _, table := range []string{"tcp", "tcp6", "udp", "udp6"} {
		f, err := os.Open(fmt.Sprintf("%s/%d/net/%s", p.Root, pid, table))
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(f)
		scanner.Scan() // header
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) > 9 && fields[9] == inode {
				f.Close()
				return parseHexEndpoint(fields[2]), true
			}
		}
		f.Close()
	}
	return "", false
}

// parseHexEndpoint decodes /proc/net/tcp's "0100007F:115C" (little-endian words) form.
func parseHexEndpoint(s string) string {
	host, portHex, ok := strings.Cut(s, ":")
	if !ok {
		return s
	}
	raw, err := hex.DecodeString(host)
	if err != nil {
		return s
	}
	for i := 0; i+4 <= len(raw); i += 4 { // each 32-bit word is stored little-endian
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	port, _ := strconv.ParseUint(portHex, 16, 16)
	addr, ok := netip.AddrFromSlice(raw)
	if !ok {
		return s
	}
	return netip.AddrPortFrom(addr.Unmap(), uint16(port)).String()
}
