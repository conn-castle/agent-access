//go:build darwin

package cli

import (
	"bytes"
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
	var stdout bytes.Buffer
	lsofCmd.Stdout = &stdout
	err = lsofCmd.Run()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if stdout.Len() > 0 {
		return parseLsofNameOutput(stdout.String()), nil
	}
	if err != nil {
		// lsof exits with status 1 when none of the target PIDs have matching LISTEN sockets.
		if _, ok := err.(*exec.ExitError); ok {
			return nil, nil
		}
		return nil, err
	}
	return nil, nil
}
