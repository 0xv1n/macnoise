//go:build integration && darwin

package process

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/0xv1n/macnoise/pkg/module"
)

func TestSpctlStatusRunsAndReportsObservedProcess(t *testing.T) {
	var events []module.TelemetryEvent
	if err := (&procSpctlStatus{}).Generate(context.Background(), nil, captureProcessEvents(&events)); err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].EventType != "spctl_status_check" || events[0].Outcome != module.OutcomeExecuted {
		t.Fatalf("events = %+v", events)
	}
	if events[0].Subject.Process.PID <= 0 || len(events[0].MITRE) != 0 {
		t.Fatalf("status probe has no observed PID or claims a technique: %+v", events[0])
	}
}

func TestSpctlStatusLaunchFailureEmitsNoAttempt(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	var events []module.TelemetryEvent
	if err := (&procSpctlStatus{}).Generate(context.Background(), nil, captureProcessEvents(&events)); err == nil {
		t.Fatal("missing spctl did not fail")
	}
	if len(events) != 0 {
		t.Fatalf("unlaunched spctl emitted events: %+v", events)
	}
}

func TestSpctlStatusNonzeroExitIsObserved(t *testing.T) {
	binDir := t.TempDir()
	path := filepath.Join(binDir, "spctl")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nprintf 'assessments disabled\\n'\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir)
	var events []module.TelemetryEvent
	if err := (&procSpctlStatus{}).Generate(context.Background(), nil, captureProcessEvents(&events)); err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Outcome != module.OutcomeExecuted || events[0].Details["exit_code"] != 1 {
		t.Fatalf("nonzero status was not reported as an executed probe: %+v", events)
	}
}
