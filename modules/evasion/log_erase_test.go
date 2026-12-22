package evasion

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xv1n/macnoise/pkg/module"
)

func TestLogEraseGenerate_MissingCommandIsErrorWithoutTechnique(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	var events []module.TelemetryEvent
	err := (&evadeLogErase{}).Generate(context.Background(), nil, func(ev module.TelemetryEvent) error {
		events = append(events, ev)
		return nil
	})
	if err == nil || len(events) != 1 {
		t.Fatalf("error = %v, events = %+v", err, events)
	}
	if events[0].Outcome != module.OutcomeError || events[0].Error == "" || len(events[0].MITRE) != 0 {
		t.Errorf("unlaunched command event = %+v", events[0])
	}
	if events[0].Subject.Process == nil || events[0].Subject.Process.PID != 0 {
		t.Errorf("unlaunched command has PID: %+v", events[0].Subject)
	}
}

func TestLogEraseGenerate_UnexpectedExitIsError(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "log"), []byte("#!/bin/sh\nprintf 'unexpected failure\\n'\nexit 4\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	var events []module.TelemetryEvent
	err := (&evadeLogErase{}).Generate(context.Background(), nil, func(ev module.TelemetryEvent) error {
		events = append(events, ev)
		return nil
	})
	if err == nil || len(events) != 1 {
		t.Fatalf("error = %v, events = %+v", err, events)
	}
	if events[0].Outcome != module.OutcomeError || events[0].Error == "" {
		t.Errorf("unexpected exit event = %+v", events[0])
	}
	if events[0].Subject.Process == nil || events[0].Subject.Process.PID <= 0 {
		t.Errorf("missing launched child PID: %+v", events[0].Subject)
	} else if events[0].Subject.Process.Executable != filepath.Join(dir, "log") {
		t.Errorf("executable = %q, want invoked command path", events[0].Subject.Process.Executable)
	}
	if out, _ := events[0].Details["output"].(string); !strings.Contains(out, "unexpected failure") {
		t.Errorf("output omitted failure reason")
	}
}

func TestLogEraseDenied(t *testing.T) {
	for _, output := range []string{"log: Must be root to run 'erase' command", "permission denied", "operation not permitted"} {
		if !logEraseDenied(output) {
			t.Errorf("%q not classified as denied", output)
		}
	}
	if logEraseDenied("unexpected failure") {
		t.Error("unrelated failure classified as denied")
	}
}
