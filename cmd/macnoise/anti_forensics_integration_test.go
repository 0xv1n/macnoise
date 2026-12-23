//go:build integration && darwin

package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/0xv1n/macnoise/internal/runner"
	"github.com/0xv1n/macnoise/pkg/module"
)

func TestAntiForensicsScenario_ComposesIndependentActions(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("log erase must never execute as root in tests")
	}
	t.Setenv("PATH", "/usr/bin:/bin")
	dir := t.TempDir()
	paths := []string{filepath.Join(dir, ".zsh_history"), filepath.Join(dir, ".bash_history")}
	for _, path := range paths {
		if err := os.WriteFile(path, []byte("test command\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	scenarioPath := filepath.Join("..", "..", "configs", "scenarios", "anti_forensics.yaml")
	var events []module.TelemetryEvent
	report, err := runner.RunScenario(context.Background(), scenarioPath, func(ev module.TelemetryEvent) error {
		events = append(events, ev)
		return nil
	}, runner.Options{RunID: "anti-forensics-test", ScenarioInputs: module.Params{
		"stage_dir": filepath.Join(dir, "stage"), "history_paths": paths,
	}})
	if err != nil || report.Status != "passed" || len(report.Steps) != 3 {
		t.Fatalf("report = %+v, error = %v", report, err)
	}
	for i, name := range []string{"evade_timestomp", "evade_log_erase", "evade_history_clear"} {
		if report.Steps[i].Module != name || report.Steps[i].Status != "passed" {
			t.Errorf("step %d = %+v, want %s passed", i, report.Steps[i], name)
		}
	}
	if len(events) != 4 {
		t.Fatalf("events = %+v, want four events", events)
	}
	for i, kind := range []string{"file_timestomp", "log_erase_attempt", "history_clear", "history_clear"} {
		if events[i].EventType != kind {
			t.Errorf("event %d = %s, want %s", i, events[i].EventType, kind)
		}
	}
	if events[1].Outcome != module.OutcomeDenied {
		t.Errorf("log erase outcome = %s, want denied", events[1].Outcome)
	}
	for _, path := range paths {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("history survived: %s: %v", path, err)
		}
	}
}
