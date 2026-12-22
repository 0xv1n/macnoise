//go:build darwin

package process

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/0xv1n/macnoise/pkg/module"
)

func TestProcInject_CancelledChildReportsError(t *testing.T) {
	target := filepath.Join(t.TempDir(), "wait.sh")
	marker := filepath.Join(t.TempDir(), "started")
	source := filepath.Join(t.TempDir(), "probe.c")
	dylib := filepath.Join(t.TempDir(), "probe.dylib")
	if err := os.WriteFile(source, []byte("int macnoise_probe(void) { return 0; }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cc", "-dynamiclib", "-o", dylib, source).CombinedOutput(); err != nil {
		t.Fatalf("build test dylib: %v: %s", err, out)
	}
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
		err := (&procInject{}).Generate(ctx, module.Params{
			"target":     target,
			"dylib_path": dylib,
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
