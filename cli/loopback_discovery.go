package cli

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/conn-castle/agent-access/protocol"
	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
)

var (
	loopbackDiscoveryPollInterval    = 500 * time.Millisecond
	loopbackDiscoveryPollTimeout     = 2 * time.Second
	loopbackDiscoverySyncRefreshWait = 250 * time.Millisecond
	discoverChildLoopbackListenersFn = discoverChildLoopbackListeners

	ipv4LoopbackAddr = netip.MustParseAddr("127.0.0.1")
	ipv6LoopbackAddr = netip.MustParseAddr("::1")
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
	if len(targets) == 0 {
		return nil
	}
	seen := make(map[discoveredLoopbackTarget]struct{}, len(targets))
	out := make([]discoveredLoopbackTarget, 0, len(targets))
	for _, t := range targets {
		if (t.host != "127.0.0.1" && t.host != "::1") || t.port == 0 || t.port > 65535 {
			continue
		}
		if _, dup := seen[t]; dup {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	if len(out) == 0 {
		return nil
	}
	slices.SortFunc(out, func(a, b discoveredLoopbackTarget) int {
		if c := cmp.Compare(a.port, b.port); c != 0 {
			return c
		}
		return cmp.Compare(a.host, b.host)
	})
	if len(out) > protocol.MaxLoopbackListeners {
		out = out[:protocol.MaxLoopbackListeners]
	}
	return out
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

func canonicalLoopbackIP(addr netip.Addr) (string, bool) {
	if !addr.IsValid() {
		return "", false
	}
	unmapped := addr.Unmap()
	if unmapped == ipv4LoopbackAddr {
		return "127.0.0.1", true
	}
	if unmapped == ipv6LoopbackAddr {
		return "::1", true
	}
	return "", false
}

// collectProcessTreePIDs returns all PIDs belonging to rootPID's process tree
// or process group (since the child runs as a session/process-group leader via Setsid).
func collectProcessTreePIDs(rootPID int, procs []procEntry) []int {
	if rootPID <= 0 || len(procs) == 0 {
		return nil
	}
	children := make(map[int][]int, len(procs))
	included := make(map[int]struct{})
	var queue []int

	for _, p := range procs {
		if p.pid <= 0 {
			continue
		}
		if p.ppid > 0 {
			children[p.ppid] = append(children[p.ppid], p.pid)
		}
		if p.pid == rootPID || p.pgid == rootPID {
			if _, ok := included[p.pid]; !ok {
				included[p.pid] = struct{}{}
				queue = append(queue, p.pid)
			}
		}
	}
	if len(queue) == 0 {
		return nil
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, child := range children[cur] {
			if _, ok := included[child]; !ok {
				included[child] = struct{}{}
				queue = append(queue, child)
			}
		}
	}
	out := make([]int, 0, len(included))
	for pid := range included {
		out = append(out, pid)
	}
	slices.Sort(out)
	return out
}

func parsePSProcessTable(output string) []procEntry {
	var procs []procEntry
	for _, line := range strings.Split(output, "\n") {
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
	for _, line := range strings.Split(output, "\n") {
		if len(line) < 2 || line[0] != 'n' {
			continue
		}
		name := strings.TrimSpace(line[1:])
		if name == "" || strings.Contains(name, "->") {
			continue
		}
		hostStr, portStr, err := net.SplitHostPort(name)
		if err != nil {
			continue
		}
		port, err := parseStrictPort(portStr)
		if err != nil {
			continue
		}
		addr, err := netip.ParseAddr(hostStr)
		if err != nil {
			continue
		}
		canonical, ok := canonicalLoopbackIP(addr)
		if !ok {
			continue
		}
		found = append(found, discoveredLoopbackTarget{host: canonical, port: port})
	}
	return normalizeDiscoveredTargets(found)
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
	ppidVal, err1 := strconv.Atoi(fields[1])
	pgidVal, err2 := strconv.Atoi(fields[2])
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return ppidVal, pgidVal, true
}

// parseProcNetTCP parses Linux /proc/<pid>/net/tcp or /proc/<pid>/net/tcp6
// entries filtered to LISTEN sockets (state 0A) owned by ownedInodes and bound
// strictly to 127.0.0.1 or ::1.
func parseProcNetTCP(content string, ipv6 bool, ownedInodes map[uint64]struct{}) []discoveredLoopbackTarget {
	if len(ownedInodes) == 0 {
		return nil
	}
	var found []discoveredLoopbackTarget
	lines := strings.Split(content, "\n")
	for i, line := range lines {
		if i == 0 {
			continue // header
		}
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		// 0A == TCP_LISTEN
		if !strings.EqualFold(fields[3], "0A") {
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
		if err != nil || portVal == 0 || portVal > 65535 {
			continue
		}
		addr, ok := parseProcNetHexAddr(ipHex, ipv6)
		if !ok {
			continue
		}
		canonical, ok := canonicalLoopbackIP(addr)
		if !ok {
			continue
		}
		found = append(found, discoveredLoopbackTarget{host: canonical, port: uint32(portVal)})
	}
	return normalizeDiscoveredTargets(found)
}

func parseProcNetHexAddr(ipHex string, ipv6 bool) (netip.Addr, bool) {
	if !ipv6 {
		if len(ipHex) != 8 {
			return netip.Addr{}, false
		}
		v, err := strconv.ParseUint(ipHex, 16, 32)
		if err != nil {
			return netip.Addr{}, false
		}
		var b [4]byte
		binary.NativeEndian.PutUint32(b[:], uint32(v))
		return netip.AddrFrom4(b), true
	}
	if len(ipHex) != 32 {
		return netip.Addr{}, false
	}
	var b [16]byte
	for i := 0; i < 4; i++ {
		v, err := strconv.ParseUint(ipHex[i*8:(i+1)*8], 16, 32)
		if err != nil {
			return netip.Addr{}, false
		}
		binary.NativeEndian.PutUint32(b[i*4:(i+1)*4], uint32(v))
	}
	return netip.AddrFrom16(b), true
}

func isExternalNonLoopbackURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return false
	}
	return host != "localhost" && host != "127.0.0.1" && host != "::1"
}

type watcherVerifyReq struct {
	reply chan error
}

type childLoopbackWatcher struct {
	cancel    context.CancelFunc
	refreshCh chan chan struct{}
	verifyCh  chan watcherVerifyReq
	doneCh    chan struct{}
	stopOnce  sync.Once
}

func startChildLoopbackWatcher(
	parentCtx context.Context,
	rootPID int,
	onChange func([]discoveredLoopbackTarget),
) *childLoopbackWatcher {
	ctx, cancel := context.WithCancel(parentCtx)
	w := &childLoopbackWatcher{
		cancel:    cancel,
		refreshCh: make(chan chan struct{}, 4),
		verifyCh:  make(chan watcherVerifyReq),
		doneCh:    make(chan struct{}),
	}
	if rootPID <= 0 {
		close(w.doneCh)
		return w
	}

	go func() {
		defer close(w.doneCh)
		var last []discoveredLoopbackTarget

		pollOnce := func() error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			pCtx, pCancel := context.WithTimeout(ctx, loopbackDiscoveryPollTimeout)
			targets, err := discoverChildLoopbackListenersFn(pCtx, rootPID)
			pCancel()
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				if len(last) > 0 {
					last = nil
					if onChange != nil {
						onChange(nil)
					}
				}
				return err
			}
			normalized := normalizeDiscoveredTargets(targets)
			if !slices.Equal(normalized, last) {
				last = normalized
				if onChange != nil {
					onChange(slices.Clone(normalized))
				}
			}
			return nil
		}

		interval := loopbackDiscoveryPollInterval
		if interval <= 0 {
			interval = 500 * time.Millisecond
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case req := <-w.verifyCh:
				req.reply <- pollOnce()
			case ack := <-w.refreshCh:
				_ = pollOnce()
				if ack != nil {
					close(ack)
				}
			case <-ticker.C:
				_ = pollOnce()
			}
		}
	}()
	return w
}

// VerifyNow performs a serialized live discovery pass and returns any
// inspection failure so callers fail closed before replaying to a discovered
// loopback target.
func (w *childLoopbackWatcher) VerifyNow(ctx context.Context) error {
	if w == nil {
		return errors.New("child loopback listener watcher is unavailable")
	}
	reply := make(chan error, 1)
	select {
	case <-w.doneCh:
		return errors.New("child loopback listener watcher stopped")
	case <-ctx.Done():
		return ctx.Err()
	case w.verifyCh <- watcherVerifyReq{reply: reply}:
	}
	select {
	case err := <-reply:
		return err
	case <-w.doneCh:
		return errors.New("child loopback listener watcher stopped")
	case <-ctx.Done():
		return ctx.Err()
	}
}

// RefreshNow requests an immediate serialized discovery pass and waits up to
// loopbackDiscoverySyncRefreshWait so PAR loopback targets are advertised ahead
// of CapturedURL without stalling PTY streaming.
func (w *childLoopbackWatcher) RefreshNow(ctx context.Context) {
	if w == nil {
		return
	}
	ack := make(chan struct{})
	select {
	case <-w.doneCh:
		return
	case <-ctx.Done():
		return
	case w.refreshCh <- ack:
	default:
		return
	}

	wait := loopbackDiscoverySyncRefreshWait
	if wait <= 0 {
		return
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ack:
	case <-w.doneCh:
	case <-ctx.Done():
	case <-timer.C:
	}
}

func (w *childLoopbackWatcher) Stop() {
	if w == nil {
		return
	}
	w.stopOnce.Do(func() {
		w.cancel()
		<-w.doneCh
	})
}
