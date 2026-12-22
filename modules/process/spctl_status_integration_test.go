//go:build integration && darwin

package process

import (
	"context"
	"fmt"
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

func TestSpctlStatusUnexpectedNonzeroExitIsError(t *testing.T) {
	for _, tc := range []struct {
		name   string
		output string
		exit   int
	}{
		{name: "unrecognized exit one", output: "internal error", exit: 1},
		{name: "disabled text with exit two", output: "assessments disabled", exit: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binDir := t.TempDir()
			path := filepath.Join(binDir, "spctl")
			script := fmt.Sprintf("#!/bin/sh\nprintf '%s\\n'\nexit %d\n", tc.output, tc.exit)
			if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", binDir)
			var events []module.TelemetryEvent
			err := (&procSpctlStatus{}).Generate(context.Background(), nil, captureProcessEvents(&events))
			if err == nil || len(events) != 1 || events[0].Outcome != module.OutcomeError || events[0].Error == "" || events[0].Details["exit_code"] != tc.exit {
				t.Fatalf("unexpected status failure: err=%v events=%+v", err, events)
			}
		})
	}
}
