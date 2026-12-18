//go:build darwin

package cli

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
)

func discoverChildLoopbackListeners(ctx context.Context, rootPID int) ([]discoveredLoopbackTarget, error) {
	psCmd := exec.CommandContext(ctx, "/bin/ps", "-ax", "-o", "pid=,ppid=,pgid=")
	psOut, err := psCmd.Output()
	if err != nil {
		return nil, err
	}
	pids := collectProcessTreePIDs(rootPID, parsePSProcessTable(string(psOut)))
	if len(pids) == 0 {
		return nil, nil
	}

	pidStrs := make([]string, len(pids))
	for i, pid := range pids {
		pidStrs[i] = strconv.Itoa(pid)
	}
	lsofCmd := exec.CommandContext(
		ctx,
		"/usr/sbin/lsof",
		"-nP",
		"-a",
		"-p", strings.Join(pidStrs, ","),
		"-iTCP",
		"-sTCP:LISTEN",
		"-Fn",
	)
	stdout, err := lsofCmd.Output()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	// lsof returns status 1 when no sockets match.
	if exit, ok := err.(*exec.ExitError); ok && exit.ExitCode() == 1 {
		err = nil
	}
	if err != nil {
		return nil, err
	}
	return parseLsofNameOutput(string(stdout)), nil
}
