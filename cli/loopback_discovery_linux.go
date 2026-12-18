//go:build linux

package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func discoverChildLoopbackListeners(ctx context.Context, rootPID int) ([]discoveredLoopbackTarget, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var procs []procEntry
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, convErr := strconv.Atoi(entry.Name())
		if convErr != nil || pid <= 0 {
			continue
		}
		statBytes, readErr := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if readErr != nil {
			continue
		}
		ppid, pgid, ok := parseProcStatPIDs(string(statBytes))
		if !ok {
			continue
		}
		procs = append(procs, procEntry{pid: pid, ppid: ppid, pgid: pgid})
	}
	pids := collectProcessTreePIDs(rootPID, procs)
	if len(pids) == 0 {
		return nil, nil
	}

	ownedInodes := make(map[uint64]struct{})
	for _, pid := range pids {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		fdDir := fmt.Sprintf("/proc/%d/fd", pid)
		fdEntries, readErr := os.ReadDir(fdDir)
		if readErr != nil {
			continue
		}
		for _, fdEntry := range fdEntries {
			target, linkErr := os.Readlink(filepath.Join(fdDir, fdEntry.Name()))
			if linkErr != nil {
				continue
			}
			if !strings.HasPrefix(target, "socket:[") || !strings.HasSuffix(target, "]") {
				continue
			}
			inodeStr := target[len("socket:[") : len(target)-1]
			if inode, parseErr := strconv.ParseUint(inodeStr, 10, 64); parseErr == nil && inode > 0 {
				ownedInodes[inode] = struct{}{}
			}
		}
	}
	if len(ownedInodes) == 0 {
		return nil, nil
	}

	var found []discoveredLoopbackTarget
	// Always read /proc/self/net/tcp{,6} so only child sockets in the helper's
	// own network namespace (the namespace ReplayLoopbackHTTP dials) qualify.
	readNetTable := func(name string, ipv6 bool) error {
		data, readErr := os.ReadFile("/proc/self/net/" + name)
		if readErr != nil {
			return readErr
		}
		found = append(found, parseProcNetTCP(string(data), ipv6, ownedInodes)...)
		return nil
	}
	if err := readNetTable("tcp", false); err != nil {
		return nil, err
	}
	if err := readNetTable("tcp6", true); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return normalizeDiscoveredTargets(found), nil
}
