//go:build darwin

package process

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/0xv1n/macnoise/pkg/module"
)

func TestProcInject_CancelledChildReportsError(t *testing.T) {
	target := filepath.Join(t.TempDir(), "wait.sh")
	marker := filepath.Join(t.TempDir(), "started")
	if err := os.WriteFile(target, []byte("#!/bin/sh\n: > \"$MACNOISE_INJECT_STARTED\"\nexec /bin/sleep 5\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MACNOISE_INJECT_STARTED", marker)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type result struct {
		err    error
		events []module.TelemetryEvent
	}
	done := make(chan result, 1)
	go func() {
		var events []module.TelemetryEvent
		// Loader refusal is covered separately; this test needs a child that stays alive.
		err := (&procInject{}).Generate(ctx, module.Params{
			"target":     target,
			"dylib_path": "",
		}, func(event module.TelemetryEvent) error {
			events = append(events, event)
			return nil
		})
		done <- result{err: err, events: events}
	}()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	for {
		if _, err := os.Stat(marker); err == nil {
			break
		}
		select {
		case got := <-done:
			t.Fatalf("child exited before starting: %v", got.err)
		case <-ticker.C:
		case <-deadline.C:
			t.Fatal("child did not start")
		}
	}
	cancel()
	got := <-done
	if !errors.Is(got.err, context.Canceled) {
		t.Fatalf("Generate error = %v, want context canceled", got.err)
	}
	if len(got.events) != 1 || got.events[0].Outcome != module.OutcomeError {
		t.Fatalf("events = %+v, want one interruption error event", got.events)
	}
}
