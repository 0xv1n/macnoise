//go:build integration && darwin

package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/0xv1n/macnoise/internal/runner"
	"github.com/0xv1n/macnoise/pkg/module"
)

func TestGatekeeperScenarioUsesOneConnectedDecoy(t *testing.T) {
	workDir := t.TempDir()
	path := filepath.Join("..", "..", "configs", "scenarios", "gatekeeper_quarantine.yaml")
	var createdPath, setPath, removedPath string
	var statusPID int
	report, err := runner.RunScenario(context.Background(), path, func(ev module.TelemetryEvent) error {
		switch ev.EventType {
		case "file_create":
			createdPath = ev.Subject.File.Path
		case "xattr_quarantine_set":
			setPath = ev.Subject.File.Path
			if _, err := exec.Command("xattr", "-p", "com.apple.quarantine", setPath).Output(); err != nil {
				t.Errorf("set event has no quarantine attribute: %v", err)
			}
		case "xattr_quarantine_remove":
			removedPath = ev.Subject.File.Path
			if _, err := exec.Command("xattr", "-p", "com.apple.quarantine", removedPath).Output(); err == nil {
				t.Error("remove event still has quarantine attribute")
			}
		case "spctl_status_check":
			statusPID = ev.Subject.Process.PID
		}
		return nil
	}, runner.Options{ScenarioInputs: module.Params{"work_dir": workDir}})
	if err != nil || report.Status != "passed" {
		t.Fatalf("RunScenario: err = %v, report = %+v", err, report)
	}
	if createdPath == "" || createdPath != setPath || setPath != removedPath || statusPID <= 0 {
		t.Fatalf("disconnected actions: create=%q set=%q remove=%q spctl_pid=%d", createdPath, setPath, removedPath, statusPID)
	}
	entries, err := os.ReadDir(workDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("scenario cleanup left entries=%v err=%v", entries, err)
	}
}

func TestGatekeeperScenarioMissingXattrHasNoPhantomAction(t *testing.T) {
	workDir := t.TempDir()
	t.Setenv("PATH", t.TempDir())
	path := filepath.Join("..", "..", "configs", "scenarios", "gatekeeper_quarantine.yaml")
	var events []module.TelemetryEvent
	report, err := runner.RunScenario(context.Background(), path, func(ev module.TelemetryEvent) error {
		events = append(events, ev)
		return nil
	}, runner.Options{ScenarioInputs: module.Params{"work_dir": workDir}})
	if err == nil || report.Status != "failed" {
		t.Fatalf("missing xattr: err=%v report=%+v", err, report)
	}
	for _, ev := range events {
		if ev.EventType == "xattr_quarantine_set" || ev.EventType == "xattr_quarantine_remove" || ev.EventType == "spctl_status_check" {
			t.Fatalf("unlaunched action emitted %+v", ev)
		}
	}
	entries, err := os.ReadDir(workDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("failed scenario cleanup left entries=%v err=%v", entries, err)
	}
}
