package cli

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/conn-castle/agent-access/protocol"
	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
)

var (
	loopbackDiscoveryPollInterval    = 500 * time.Millisecond
	discoverChildLoopbackListenersFn = discoverChildLoopbackListeners
)

type discoveredLoopbackTarget struct {
	host string // "127.0.0.1" or "::1"
	port uint32 // 1..65535
}

type procEntry struct {
	pid  int
	ppid int
	pgid int
}

func normalizeDiscoveredTargets(targets []discoveredLoopbackTarget) []discoveredLoopbackTarget {
	slices.SortFunc(targets, func(a, b discoveredLoopbackTarget) int {
		return cmp.Or(cmp.Compare(a.port, b.port), cmp.Compare(a.host, b.host))
	})
	targets = slices.Compact(targets)
	return targets[:min(len(targets), protocol.MaxLoopbackListeners)]
}

func discoveredTargetsToProto(targets []discoveredLoopbackTarget) *pb.LoopbackListeners {
	pbTargets := make([]*pb.LoopbackTarget, 0, len(targets))
	for _, t := range targets {
		pbTargets = append(pbTargets, &pb.LoopbackTarget{
			Host: t.host,
			Port: t.port,
		})
	}
	return &pb.LoopbackListeners{Targets: pbTargets}
}

func loopbackListener(addr netip.Addr, port uint16) (discoveredLoopbackTarget, bool) {
	host := addr.Unmap().String()
	return discoveredLoopbackTarget{host: host, port: uint32(port)}, port != 0 && (host == "127.0.0.1" || host == "::1")
}

// collectProcessTreePIDs returns all PIDs belonging to rootPID's process tree
// or process group (since the child runs as a session/process-group leader via Setsid).
func collectProcessTreePIDs(rootPID int, procs []procEntry) []int {
	if rootPID <= 0 {
		return nil
	}
	children := make(map[int][]int)
	seen := make(map[int]bool)
	var pids []int
	include := func(pid int) {
		if !seen[pid] {
			seen[pid] = true
			pids = append(pids, pid)
		}
	}
	for _, p := range procs {
		children[p.ppid] = append(children[p.ppid], p.pid)
		if p.pid == rootPID || p.pgid == rootPID {
			include(p.pid)
		}
	}
	for i := 0; i < len(pids); i++ {
		for _, child := range children[pids[i]] {
			include(child)
		}
	}
	slices.Sort(pids)
	return pids
}

func parsePSProcessTable(output string) []procEntry {
	var procs []procEntry
	for line := range strings.SplitSeq(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		pid, err1 := strconv.Atoi(fields[0])
		ppid, err2 := strconv.Atoi(fields[1])
		pgid, err3 := strconv.Atoi(fields[2])
		if err1 != nil || err2 != nil || err3 != nil || pid <= 0 {
			continue
		}
		procs = append(procs, procEntry{pid: pid, ppid: ppid, pgid: pgid})
	}
	return procs
}

// parseLsofNameOutput parses `lsof -nP -a -p <pids> -iTCP -sTCP:LISTEN -Fn`
// output and returns canonical loopback TCP LISTEN targets (127.0.0.1 or ::1).
func parseLsofNameOutput(output string) []discoveredLoopbackTarget {
	var found []discoveredLoopbackTarget
	for line := range strings.SplitSeq(output, "\n") {
		if len(line) < 2 || line[0] != 'n' {
			continue
		}
		addr, err := netip.ParseAddrPort(strings.TrimSpace(line[1:]))
		if err != nil {
			continue
		}
		if target, ok := loopbackListener(addr.Addr(), addr.Port()); ok {
			found = append(found, target)
		}
	}
	return found
}

// parseProcStatPIDs extracts (ppid, pgid) from a Linux /proc/<pid>/stat line,
// safely handling process names containing spaces or parentheses.
func parseProcStatPIDs(statContent string) (ppid, pgid int, ok bool) {
	idx := strings.LastIndexByte(statContent, ')')
	if idx < 0 || idx+1 >= len(statContent) {
		return 0, 0, false
	}
	fields := strings.Fields(statContent[idx+1:])
	if len(fields) < 3 {
		return 0, 0, false
	}
	ppid, err1 := strconv.Atoi(fields[1])
	pgid, err2 := strconv.Atoi(fields[2])
	return ppid, pgid, err1 == nil && err2 == nil
}

// parseProcNetTCP parses Linux /proc/<pid>/net/tcp or /proc/<pid>/net/tcp6
// entries filtered to LISTEN sockets (state 0A) owned by ownedInodes and bound
// strictly to 127.0.0.1 or ::1.
func parseProcNetTCP(content string, ipv6 bool, ownedInodes map[uint64]struct{}) []discoveredLoopbackTarget {
	var found []discoveredLoopbackTarget
	for line := range strings.SplitSeq(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 || fields[3] != "0A" {
			continue
		}
		inode, err := strconv.ParseUint(fields[9], 10, 64)
		if err != nil || inode == 0 {
			continue
		}
		if _, owned := ownedInodes[inode]; !owned {
			continue
		}
		ipHex, portHex, hasColon := strings.Cut(fields[1], ":")
		if !hasColon {
			continue
		}
		portVal, err := strconv.ParseUint(portHex, 16, 16)
		if err != nil {
			continue
		}
		addr, ok := parseProcNetHexAddr(ipHex, ipv6)
		if !ok {
			continue
		}
		if target, ok := loopbackListener(addr, uint16(portVal)); ok {
			found = append(found, target)
		}
	}
	return found
}

// Linux prints each 32-bit word in native byte order.
func parseProcNetHexAddr(ipHex string, ipv6 bool) (netip.Addr, bool) {
	size := 4
	if ipv6 {
		size = 16
	}
	if len(ipHex) != 2*size {
		return netip.Addr{}, false
	}
	var b [16]byte
	for i := 0; i < size; i += 4 {
		v, err := strconv.ParseUint(ipHex[2*i:2*i+8], 16, 32)
		if err != nil {
			return netip.Addr{}, false
		}
		binary.NativeEndian.PutUint32(b[i:], uint32(v))
	}
	return netip.AddrFromSlice(b[:size])
}

func isExternalNonLoopbackURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && !isLoopbackHost(u.Hostname())
}

type childLoopbackWatcher struct {
	cancel  context.CancelFunc
	refresh chan chan error
	done    chan struct{}
}

func startChildLoopbackWatcher(parent context.Context, rootPID int, onChange func([]discoveredLoopbackTarget)) *childLoopbackWatcher {
	ctx, cancel := context.WithCancel(parent)
	w := &childLoopbackWatcher{cancel: cancel, refresh: make(chan chan error, 4), done: make(chan struct{})}
	go func() {
		defer close(w.done)
		ticker := time.NewTicker(loopbackDiscoveryPollInterval)
		defer ticker.Stop()
		var last []discoveredLoopbackTarget

		for {
			var reply chan error
			select {
			case <-ctx.Done():
				return
			case reply = <-w.refresh:
			case <-ticker.C:
			}

			pollCtx, cancelPoll := context.WithTimeout(ctx, 2*time.Second)
			targets, err := discoverChildLoopbackListenersFn(pollCtx, rootPID)
			cancelPoll()
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				targets = nil // Withdraw stale listeners on inspection failure.
			}
			targets = normalizeDiscoveredTargets(targets)
			if !slices.Equal(targets, last) {
				last = targets
				onChange(targets)
			}
			if reply != nil {
				reply <- err
			}
		}
	}()
	return w
}

// Refresh serializes capture-time discovery and pre-replay ownership checks
// with periodic polling. The caller can stop waiting without blocking the watcher.
func (w *childLoopbackWatcher) Refresh(ctx context.Context) error {
	reply := make(chan error, 1)
	select {
	case <-w.done:
		return errors.New("child loopback listener watcher stopped")
	case <-ctx.Done():
		return ctx.Err()
	case w.refresh <- reply:
	}
	select {
	case err := <-reply:
		return err
	case <-w.done:
		return errors.New("child loopback listener watcher stopped")
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (w *childLoopbackWatcher) Stop() {
	w.cancel()
	<-w.done
}
