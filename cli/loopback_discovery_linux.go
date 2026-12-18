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
	// Read per-PID net tables from each unique network namespace or rootPID (falling back to /proc/net).
	readNetTable := func(name string, ipv6 bool) {
		data, readErr := os.ReadFile(fmt.Sprintf("/proc/%d/net/%s", rootPID, name))
		if readErr != nil {
			data, readErr = os.ReadFile("/proc/net/" + name)
			if readErr != nil {
				return
			}
		}
		found = append(found, parseProcNetTCP(string(data), ipv6, ownedInodes)...)
	}
	readNetTable("tcp", false)
	readNetTable("tcp6", true)
	return normalizeDiscoveredTargets(found), nil
}
