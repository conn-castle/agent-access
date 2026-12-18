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
	for _, name := range []string{"tcp", "tcp6"} {
		data, err := os.ReadFile("/proc/self/net/" + name)
		if name == "tcp6" && os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		found = append(found, parseProcNetTCP(string(data), name == "tcp6", ownedInodes)...)
	}
	return found, nil
}
