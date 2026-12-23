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

func TestMasqueradeScenarioExecutesExactCopy(t *testing.T) {
	stage := filepath.Join(t.TempDir(), "stage")
	var events []module.TelemetryEvent
	report, err := runner.RunScenario(context.Background(), filepath.Join("..", "..", "configs", "scenarios", "masquerade.yaml"), func(ev module.TelemetryEvent) error {
		events = append(events, ev)
		return nil
	}, runner.Options{RunID: "masquerade-test", ScenarioInputs: module.Params{"stage_dir": stage}})
	if err != nil || report.Status != "passed" || len(report.Steps) != 2 {
		t.Fatalf("report = %+v, error = %v", report, err)
	}
	if report.Steps[0].Module != "evade_masquerade_copy" || report.Steps[1].Module != "proc_exec" {
		t.Fatalf("steps = %+v", report.Steps)
	}
	if len(events) != 2 || events[0].EventType != "masquerade_copy" || events[0].Outcome != module.OutcomeExecuted || events[1].EventType != "process_exec" || events[1].Outcome != module.OutcomeExecuted {
		t.Fatalf("events = %+v", events)
	}
	want := stage + "_masquerade-test"
	want = filepath.Join(want, "com.apple.WindowServer")
	if events[0].Subject.File == nil || events[0].Subject.File.Path != want || report.Outputs["path"] != want {
		t.Errorf("copy path or scenario output differs from %q: event=%+v output=%v", want, events[0].Subject, report.Outputs["path"])
	}
	if events[1].Subject.Process == nil || events[1].Subject.Process.Executable != want || events[1].Subject.Process.PID <= 0 {
		t.Errorf("process did not launch exact copy: %+v", events[1].Subject)
	}
	if _, err := os.Stat(want); !os.IsNotExist(err) {
		t.Errorf("owned copy survived scenario cleanup: %v", err)
	}
}

func TestMasqueradeScenarioNonzeroExitIsErrorWithPID(t *testing.T) {
	stage := filepath.Join(t.TempDir(), "stage")
	var events []module.TelemetryEvent
	report, err := runner.RunScenario(context.Background(), filepath.Join("..", "..", "configs", "scenarios", "masquerade.yaml"), func(ev module.TelemetryEvent) error {
		events = append(events, ev)
		return nil
	}, runner.Options{ScenarioInputs: module.Params{"stage_dir": stage, "source_binary": "/usr/bin/false"}})
	if err == nil || report.Status != "failed" || len(report.Steps) != 2 {
		t.Fatalf("report = %+v, error = %v", report, err)
	}
	if len(events) != 2 || events[0].Outcome != module.OutcomeExecuted || events[1].EventType != "process_exec" || events[1].Outcome != module.OutcomeError {
		t.Fatalf("events = %+v", events)
	}
	if events[1].Subject.Process == nil || events[1].Subject.Process.PID <= 0 || events[1].Subject.Process.Executable != events[0].Subject.File.Path {
		t.Errorf("nonzero child path or PID is wrong: %+v", events[1].Subject)
	}
	if _, err := os.Stat(filepath.Join(stage, "com.apple.WindowServer")); !os.IsNotExist(err) {
		t.Errorf("owned copy survived failed scenario cleanup: %v", err)
	}
}

func TestMasqueradeScenarioMissingSourceStopsBeforeExec(t *testing.T) {
	stage := filepath.Join(t.TempDir(), "stage")
	var events []module.TelemetryEvent
	report, err := runner.RunScenario(context.Background(), filepath.Join("..", "..", "configs", "scenarios", "masquerade.yaml"), func(ev module.TelemetryEvent) error {
		events = append(events, ev)
		return nil
	}, runner.Options{ScenarioInputs: module.Params{"stage_dir": stage, "source_binary": filepath.Join(t.TempDir(), "missing")}})
	if err == nil || report.Status != "failed" || len(events) != 1 || events[0].EventType != "masquerade_copy" || events[0].Outcome != module.OutcomeIndeterminate || len(events[0].MITRE) != 0 {
		t.Fatalf("report = %+v, error = %v, events = %+v", report, err, events)
	}
	if _, err := os.Stat(stage); !os.IsNotExist(err) {
		t.Errorf("stage survived failed scenario cleanup: %v", err)
	}
}

func TestFullSweepPreviewsMasqueradeCopyAndExecution(t *testing.T) {
	path := filepath.Join("..", "..", "configs", "scenarios", "full_sweep.yaml")
	report, err := runner.RunScenario(context.Background(), path, func(module.TelemetryEvent) error {
		t.Fatal("dry run emitted telemetry")
		return nil
	}, runner.Options{DryRun: true})
	if err != nil || report.Status != "previewed" {
		t.Fatalf("full sweep preview = %+v, error = %v", report, err)
	}
	for _, step := range report.Steps {
		if step.ID != "masquerade" {
			continue
		}
		if len(step.Steps) != 2 || step.Steps[0].Module != "evade_masquerade_copy" || step.Steps[1].Module != "proc_exec" {
			t.Fatalf("masquerade steps = %+v", step.Steps)
		}
		return
	}
	t.Fatal("full sweep has no composed masquerade execution")
}
