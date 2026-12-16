package relay

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sfn"
)

// TimerScheduler schedules a future EvaluateRequest invocation for requestID at fireAt.
type TimerScheduler interface {
	Schedule(ctx context.Context, requestID string, fireAt time.Time) error
}

// TimerEvent is the JSON input passed to Step Functions TimerMachine and
// delivered back to the Lambda entrypoint when the timer fires.
type TimerEvent struct {
	Source    string `json:"source"`
	RequestID string `json:"request_id"`
	FireAt    string `json:"fire_at"`
}

// SFNTimerScheduler schedules timers by starting a 2-state Step Functions
// Standard execution with a random UUID execution name.
type SFNTimerScheduler struct {
	Client          *sfn.Client
	StateMachineARN string
}

func (s *SFNTimerScheduler) Schedule(ctx context.Context, requestID string, fireAt time.Time) error {
	execName, err := newUUIDv4()
	if err != nil {
		return fmt.Errorf("generate timer execution name: %w", err)
	}
	payload, err := json.Marshal(TimerEvent{
		Source:    "timer",
		RequestID: requestID,
		FireAt:    fireAt.UTC().Format(time.RFC3339),
	})
	if err != nil {
		return err
	}
	_, err = s.Client.StartExecution(ctx, &sfn.StartExecutionInput{
		StateMachineArn: aws.String(s.StateMachineARN),
		Name:            aws.String(execName),
		Input:           aws.String(string(payload)),
	})
	return err
}

// LocalTimerScheduler implements TimerScheduler for in-process local relay runs
// (real-clock mode) and deterministic unit tests (manual virtual-clock mode).
type LocalTimerScheduler struct {
	realClock bool
	onFire    func(ctx context.Context, requestID string, fireAt time.Time)

	mu        sync.Mutex
	stopped   bool
	scheduled map[string]time.Time   // requestID -> earliest pending fireAt
	timers    map[string]*time.Timer // requestID -> active time.Timer (realClock mode only)
}

var _ TimerScheduler = (*LocalTimerScheduler)(nil)

// NewLocalTimerScheduler creates a LocalTimerScheduler. When realClock is true,
// timers automatically fire via time.AfterFunc; when false, callers drive due
// timers explicitly via FireDue(ctx, now).
func NewLocalTimerScheduler(realClock bool, onFire func(ctx context.Context, requestID string, fireAt time.Time)) *LocalTimerScheduler {
	return &LocalTimerScheduler{
		realClock: realClock,
		onFire:    onFire,
		scheduled: make(map[string]time.Time),
		timers:    make(map[string]*time.Timer),
	}
}

func (l *LocalTimerScheduler) Schedule(_ context.Context, requestID string, fireAt time.Time) error {
	fireAt = fireAt.UTC()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stopped {
		return nil
	}
	if prev, ok := l.scheduled[requestID]; ok && !fireAt.Before(prev) {
		return nil
	}
	l.scheduled[requestID] = fireAt
	if l.realClock {
		if old := l.timers[requestID]; old != nil {
			old.Stop()
		}
		l.timers[requestID] = time.AfterFunc(time.Until(fireAt), func() {
			l.mu.Lock()
			if l.stopped {
				l.mu.Unlock()
				return
			}
			if cur, ok := l.scheduled[requestID]; ok && cur.Equal(fireAt) {
				delete(l.scheduled, requestID)
				delete(l.timers, requestID)
			}
			cb := l.onFire
			l.mu.Unlock()
			if cb != nil {
				cb(context.Background(), requestID, fireAt)
			}
		})
	}
	return nil
}

// FireDue runs onFire for every scheduled timer with fireAt <= now.
func (l *LocalTimerScheduler) FireDue(ctx context.Context, now time.Time) int {
	var due []string
	l.mu.Lock()
	for reqID, fireAt := range l.scheduled {
		if !fireAt.After(now) {
			due = append(due, reqID)
			delete(l.scheduled, reqID)
			if t := l.timers[reqID]; t != nil {
				t.Stop()
				delete(l.timers, reqID)
			}
		}
	}
	cb := l.onFire
	l.mu.Unlock()

	if cb != nil {
		for _, id := range due {
			cb(ctx, id, now)
		}
	}
	return len(due)
}

// Stop cancels all pending timers.
func (l *LocalTimerScheduler) Stop() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.stopped = true
	for id, t := range l.timers {
		t.Stop()
		delete(l.timers, id)
	}
	clear(l.scheduled)
}
