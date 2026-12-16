package cli

import (
	"context"
	"errors"
	"fmt"
	"time"

	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
)

const (
	reorderMaxWindow = 64
)

var (
	reorderGapTimeout       = 5 * time.Second
	reorderBlobFetchTimeout = 15 * time.Second

	errReorderWindowExceeded = errors.New("reorder window exceeded")
	errReorderGapTimeout     = errors.New("reorder gap timeout")
)

// ReorderEntry represents a single inbound session frame slot: either an
// inline WireFrame or an S3 WireFrameBlobRef fetched at head-of-line.
type ReorderEntry struct {
	WireFrame *pb.WireFrame
	BlobRef   *pb.WireFrameBlobRef
}

func (e ReorderEntry) Seq() uint64 {
	if e.WireFrame != nil && e.WireFrame.Envelope != nil {
		return e.WireFrame.Envelope.Seq
	}
	if e.BlobRef != nil {
		return e.BlobRef.Seq
	}
	return 0
}

// SessionReorderBuffer reassembles out-of-order frames delivered by concurrent
// Lambda WebSocket invocations before E2EE decryption (ARCHITECTURE.md §3.5).
type SessionReorderBuffer struct {
	nextExpectedSeq uint64
	maxWindow       uint64
	pending         map[uint64]ReorderEntry
	gapSince        time.Time
}

func NewSessionReorderBuffer() *SessionReorderBuffer {
	return &SessionReorderBuffer{
		nextExpectedSeq: 1,
		maxWindow:       reorderMaxWindow,
		pending:         make(map[uint64]ReorderEntry),
	}
}

// Push inserts an entry and returns all contiguous ready entries starting at
// nextExpectedSeq. Duplicate or already-delivered sequences are dropped silently.
func (b *SessionReorderBuffer) Push(entry ReorderEntry, now time.Time) ([]ReorderEntry, error) {
	seq := entry.Seq()
	if seq == 0 {
		return nil, errors.New("frame sequence must be >= 1")
	}
	if seq < b.nextExpectedSeq {
		return nil, nil
	}
	if _, exists := b.pending[seq]; exists {
		return nil, nil
	}
	if seq >= b.nextExpectedSeq+b.maxWindow {
		return nil, fmt.Errorf("%w: seq=%d next=%d window=%d", errReorderWindowExceeded, seq, b.nextExpectedSeq, b.maxWindow)
	}

	b.pending[seq] = entry
	var ready []ReorderEntry
	for {
		next, ok := b.pending[b.nextExpectedSeq]
		if !ok {
			break
		}
		delete(b.pending, b.nextExpectedSeq)
		b.nextExpectedSeq++
		ready = append(ready, next)
	}

	if len(b.pending) == 0 {
		b.gapSince = time.Time{}
	} else if len(ready) > 0 || b.gapSince.IsZero() {
		// Reset gap timer whenever progress was made or a new gap opened.
		b.gapSince = now
	}
	return ready, nil
}

func (b *SessionReorderBuffer) HasGap() bool {
	return len(b.pending) > 0
}

func (b *SessionReorderBuffer) GapSince() time.Time {
	return b.gapSince
}

// ResetGapClock restarts the gap clock after a head-of-line blob fetch so blob
// download duration is never charged against the 5s gap timeout.
func (b *SessionReorderBuffer) ResetGapClock(now time.Time) {
	if len(b.pending) > 0 {
		b.gapSince = now
	}
}

func resolveReorderEntry(ctx context.Context, client *Client, entry ReorderEntry) (*pb.WireFrame, error) {
	if entry.WireFrame != nil {
		return entry.WireFrame, nil
	}
	if entry.BlobRef == nil {
		return nil, errors.New("empty reorder entry")
	}
	if client == nil {
		return nil, errors.New("relay client required to fetch session blob")
	}
	fetchCtx, cancel := context.WithTimeout(ctx, reorderBlobFetchTimeout)
	defer cancel()
	return client.GetSessionBlob(fetchCtx, entry.BlobRef.RequestId, entry.BlobRef.Attempt, entry.BlobRef.Direction, entry.BlobRef.Seq)
}
