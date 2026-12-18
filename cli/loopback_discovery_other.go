//go:build !darwin && !linux

package cli

import "context"

func discoverChildLoopbackListeners(_ context.Context, _ int) ([]discoveredLoopbackTarget, error) {
	return nil, nil
}
