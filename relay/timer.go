package relay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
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

// SFNAPI defines the subset of AWS Step Functions client used by SFNTimerScheduler.
type SFNAPI interface {
	StartExecution(ctx context.Context, params *sfn.StartExecutionInput, optFns ...func(*sfn.Options)) (*sfn.StartExecutionOutput, error)
}

var _ SFNAPI = (*sfn.Client)(nil)

// SFNTimerScheduler schedules timers by starting a 2-state Step Functions
// Standard execution with a random UUID execution name.
type SFNTimerScheduler struct {
	client          SFNAPI
	stateMachineARN string
}

var _ TimerScheduler = (*SFNTimerScheduler)(nil)

// NewSFNTimerScheduler creates a Step Functions timer scheduler.
func NewSFNTimerScheduler(client SFNAPI, stateMachineARN string) (*SFNTimerScheduler, error) {
	if client == nil {
		return nil, errors.New("sfn client is required")
	}
	stateMachineARN = strings.TrimSpace(stateMachineARN)
	if stateMachineARN == "" {
		return nil, errors.New("state machine arn is required")
	}
	return &SFNTimerScheduler{
		client:          client,
		stateMachineARN: stateMachineARN,
	}, nil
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
	_, err = s.client.StartExecution(ctx, &sfn.StartExecutionInput{
		StateMachineArn: aws.String(s.stateMachineARN),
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
		delay := time.Until(fireAt)
		if delay < 0 {
			delay = 0
		}
		target := fireAt
		l.timers[requestID] = time.AfterFunc(delay, func() {
			l.mu.Lock()
			if l.stopped {
				l.mu.Unlock()
				return
			}
			if cur, ok := l.scheduled[requestID]; ok && cur.Equal(target) {
				delete(l.scheduled, requestID)
				delete(l.timers, requestID)
			}
			cb := l.onFire
			l.mu.Unlock()
			if cb != nil {
				cb(context.Background(), requestID, target)
			}
		})
	}
	return nil
}

// FireDue runs onFire for every scheduled timer with fireAt <= now.
func (l *LocalTimerScheduler) FireDue(ctx context.Context, now time.Time) int {
	type dueItem struct {
		reqID  string
		fireAt time.Time
	}
	var due []dueItem
	l.mu.Lock()
	for reqID, fireAt := range l.scheduled {
		if !fireAt.After(now) {
			due = append(due, dueItem{reqID: reqID, fireAt: fireAt})
			delete(l.scheduled, reqID)
			if t := l.timers[reqID]; t != nil {
				t.Stop()
				delete(l.timers, reqID)
			}
		}
	}
	cb := l.onFire
	l.mu.Unlock()

	if cb == nil {
		return len(due)
	}
	for _, item := range due {
		evalTime := now
		if item.fireAt.After(evalTime) {
			evalTime = item.fireAt
		}
		cb(ctx, item.reqID, evalTime)
	}
	return len(due)
}

// Scheduled returns a snapshot of currently pending scheduled timers (for tests).
func (l *LocalTimerScheduler) Scheduled() map[string]time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	cp := make(map[string]time.Time, len(l.scheduled))
	for k, v := range l.scheduled {
		cp[k] = v
	}
	return cp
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
