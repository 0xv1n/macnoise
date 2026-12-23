//go:build unix

package tcc

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/0xv1n/macnoise/internal/runner"
	"github.com/0xv1n/macnoise/pkg/module"
)

func TestProbeFailurePolicy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "scenario.yaml")
	for _, tc := range []struct{ policy, next string }{{"stop", "skipped"}, {"continue", "passed"}} {
		scenario := fmt.Sprintf(`version: 1
name: probe
on_error: %s
steps:
  - module: tcc_contacts
    params:
      addressbook_path: %q
  - module: tcc_contacts
    params:
      addressbook_path: %q
`, tc.policy, path, dir)
		if err := os.WriteFile(path, []byte(scenario), 0o600); err != nil {
			t.Fatal(err)
		}
		var outcomes []module.Outcome
		report, err := runner.RunScenario(context.Background(), path, func(ev module.TelemetryEvent) error {
			outcomes = append(outcomes, ev.Outcome)
			return nil
		}, runner.Options{})
		if err == nil || report.Status != "failed" || len(report.Steps) != 2 || report.Steps[0].Status != "failed" || report.Steps[1].Status != tc.next || len(outcomes) == 0 || outcomes[0] != module.OutcomeError {
			t.Errorf("%s: report %+v, events %v, error %v", tc.policy, report, outcomes, err)
		}
	}
}

func TestProbePreservesToolAndDeliveryErrors(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	delivery := errors.New("delivery failed")
	var outcome module.Outcome
	err := (&tccAccessibility{}).Generate(context.Background(), nil, func(ev module.TelemetryEvent) error {
		outcome = ev.Outcome
		return delivery
	})
	if !errors.Is(err, delivery) || !errors.Is(err, exec.ErrNotFound) || outcome != module.OutcomeError {
		t.Fatalf("outcome %s, error %v", outcome, err)
	}
}

func TestFDARejectsNonregularInputs(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{dir, fifo} {
		done := make(chan error, 1)
		var outcome module.Outcome
		go func() {
			done <- (&tccFDA{}).Generate(context.Background(), module.Params{"tcc_path": path}, func(ev module.TelemetryEvent) error {
				outcome = ev.Outcome
				return nil
			})
		}()
		select {
		case err := <-done:
			if err == nil || outcome != module.OutcomeError {
				t.Errorf("%s: outcome %q, error %v", path, outcome, err)
			}
		case <-time.After(2 * time.Second):
			if f, err := os.OpenFile(fifo, os.O_RDWR|syscall.O_NONBLOCK, 0); err == nil {
				_ = f.Close()
			}
			t.Fatal("probe blocked on a nonregular input")
		}
	}
}
