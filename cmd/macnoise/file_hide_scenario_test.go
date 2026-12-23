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

func TestFileHideScenarioComposesChflagsAndDotfile(t *testing.T) {
	workDir := t.TempDir()
	path := filepath.Join("..", "..", "configs", "scenarios", "file_hide.yaml")
	var events []module.TelemetryEvent
	report, err := runner.RunScenario(context.Background(), path, func(ev module.TelemetryEvent) error {
		events = append(events, ev)
		return nil
	}, runner.Options{ScenarioInputs: module.Params{"work_dir": workDir}})
	if err != nil || report.Status != "passed" {
		t.Fatalf("RunScenario: err=%v report=%+v", err, report)
	}
	var chflags, dotfile bool
	for _, ev := range events {
		if ev.EventType == "file_hide_chflags" && ev.Outcome == module.OutcomeExecuted {
			chflags = true
		}
		if ev.EventType == "file_create" && ev.Outcome == module.OutcomeExecuted && filepath.Base(ev.Subject.File.Path) == ".macnoise_hidden" {
			dotfile = len(ev.MITRE) == 1 && ev.MITRE[0].Technique == "T1564" && ev.MITRE[0].SubTech == ".001"
		}
	}
	if !chflags || !dotfile {
		t.Fatalf("hide scenario events: chflags=%v dotfile=%v events=%+v", chflags, dotfile, events)
	}
	entries, err := os.ReadDir(workDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("scenario cleanup left entries=%v err=%v", entries, err)
	}
}
