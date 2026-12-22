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

func TestStockScenariosDryRun(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("..", "..", "configs", "scenarios", "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Fatal("no top-level stock scenarios found")
	}
	for _, path := range paths {
		t.Run(filepath.Base(path), func(t *testing.T) {
			report, err := runner.RunScenario(context.Background(), path, func(ev module.TelemetryEvent) error {
				t.Errorf("dry-run emitted event %q", ev.EventType)
				return nil
			}, runner.Options{DryRun: true})
			if err != nil || report.Status != "previewed" {
				t.Fatalf("dry-run: err=%v status=%q", err, report.Status)
			}
			if _, err := os.Stat(report.Workspace); !os.IsNotExist(err) {
				t.Fatalf("dry-run left workspace %q: %v", report.Workspace, err)
			}
		})
	}
}
