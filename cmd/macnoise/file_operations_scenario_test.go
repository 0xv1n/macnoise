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

func TestFileOperationsScenarioConnectsRenameToRead(t *testing.T) {
	baseDir := t.TempDir()
	sentinel := filepath.Join(baseDir, "existing.txt")
	if err := os.WriteFile(sentinel, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	scenarioPath := filepath.Join("..", "..", "configs", "scenarios", "file_operations.yaml")
	var events []module.TelemetryEvent
	report, err := runner.RunScenario(context.Background(), scenarioPath, func(ev module.TelemetryEvent) error {
		events = append(events, ev)
		return nil
	}, runner.Options{ScenarioInputs: module.Params{"base_dir": baseDir}})
	if err != nil || report.Status != "passed" {
		t.Fatalf("RunScenario: err=%v report=%+v", err, report)
	}
	var renamed, read, deleted string
	for _, ev := range events {
		if ev.Outcome != module.OutcomeExecuted {
			t.Fatalf("unexpected event outcome: %+v", ev)
		}
		switch ev.EventType {
		case "file_rename":
			renamed, _ = ev.Details["destination_path"].(string)
		case "file_read":
			read = ev.Subject.File.Path
		case "file_delete":
			deleted = ev.Subject.File.Path
		}
	}
	if renamed == "" || read != renamed || deleted == "" || deleted == renamed {
		t.Fatalf("connected paths: renamed=%q read=%q deleted=%q", renamed, read, deleted)
	}
	entries, err := os.ReadDir(baseDir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "existing.txt" {
		t.Fatalf("cleanup left entries=%v err=%v", entries, err)
	}
	if data, err := os.ReadFile(sentinel); err != nil || string(data) != "keep" {
		t.Fatalf("preexisting file changed: data=%q err=%v", data, err)
	}
}
