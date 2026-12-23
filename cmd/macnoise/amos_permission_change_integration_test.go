//go:build integration && darwin

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xv1n/macnoise/internal/runner"
	"github.com/0xv1n/macnoise/pkg/module"
)

func TestAMOSPermissionChangeSetsExecutableBit(t *testing.T) {
	workDir := filepath.Join(t.TempDir(), "decoys")
	scenario := filepath.Join("..", "..", "configs", "scenarios", "amos_permission_change.yaml")
	var events []module.TelemetryEvent
	report, err := runner.RunScenario(context.Background(), scenario, func(ev module.TelemetryEvent) error {
		events = append(events, ev)
		return nil
	}, runner.Options{NoCleanup: true, ScenarioInputs: module.Params{"work_dir": workDir}})
	if report.Workspace != "" {
		if !strings.HasPrefix(filepath.Clean(report.Workspace), filepath.Join(os.TempDir(), "macnoise-scenario-")) {
			t.Fatalf("unexpected scenario workspace %q", report.Workspace)
		}
		t.Cleanup(func() { _ = os.RemoveAll(report.Workspace) })
	}
	if err != nil || report.Status != "passed" {
		t.Fatalf("RunScenario = %v, report = %+v", err, report)
	}
	path := filepath.Join(workDir, "payload")
	if report.Outputs["path"] != path {
		t.Fatalf("reported path = %v, want %s", report.Outputs["path"], path)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm()&0o111 == 0 {
		t.Fatalf("chmod did not set executable bit: info=%v err=%v", info, err)
	}
	var created, chmodRan bool
	for _, ev := range events {
		switch ev.EventType {
		case "file_create":
			created = ev.Outcome == module.OutcomeExecuted && ev.Subject.File != nil && ev.Subject.File.Path == path
		case "process_exec":
			chmodRan = ev.Outcome == module.OutcomeExecuted && ev.Subject.Process != nil && ev.Subject.Process.PID > 0 && ev.Subject.Process.Executable == "/bin/chmod" && ev.Details["working_directory"] == workDir
		}
	}
	if !created || !chmodRan {
		t.Fatalf("connected chmod events missing: created=%t chmod=%t events=%+v", created, chmodRan, events)
	}
}
