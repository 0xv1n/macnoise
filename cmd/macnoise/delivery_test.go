package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xv1n/macnoise/internal/audit"
	"github.com/0xv1n/macnoise/internal/output"
	"github.com/0xv1n/macnoise/internal/runner"
	"github.com/spf13/cobra"
)

type closeAuditOnWrite struct {
	bytes.Buffer
	logger *audit.Logger
}

func (w *closeAuditOnWrite) Write(p []byte) (int, error) {
	if w.Len() == 0 {
		if err := w.logger.Close(); err != nil {
			return 0, err
		}
	}
	return w.Buffer.Write(p)
}

func TestScenarioReportsAuditFailureWithoutChangingExecution(t *testing.T) {
	preserveCommandGlobals(t)
	globalFormat = string(output.FormatJSONL)
	globalOutput, globalRunID = "", "test-audit-delivery"
	globalDryRun, globalNoCleanup = false, false
	dir := t.TempDir()
	scenarioPath := filepath.Join(dir, "scenario.yaml")
	const scenario = `version: 1
name: audit delivery
steps:
  - module: file_create
    params:
      base_dir: %q
      filename: first.txt
  - module: file_create
    params:
      base_dir: %q
      filename: second.txt
`
	if err := os.WriteFile(scenarioPath, []byte(fmt.Sprintf(scenario, dir, dir)), 0o600); err != nil {
		t.Fatal(err)
	}
	logger, err := audit.NewLogger(filepath.Join(dir, "audit.jsonl"), version, globalRunID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	cmd := buildScenario(commandResources{
		emitter: buildEmitter,
		auditLogger: func(string, string) (*audit.Logger, func() error, error) {
			return logger, logger.Close, nil
		},
	})
	root := &cobra.Command{Use: "macnoise"}
	root.AddCommand(cmd)
	stdout := &closeAuditOnWrite{logger: logger}
	var stderr bytes.Buffer
	root.SetOut(stdout)
	root.SetErr(&stderr)
	reportPath := filepath.Join(dir, "report.json")
	root.SetArgs([]string{"scenario", scenarioPath, "--report", reportPath})
	if err := root.Execute(); err == nil || !strings.Contains(err.Error(), "audit: logger is closed") {
		t.Errorf("Execute error = %v, want audit delivery failure", err)
	}
	if got := strings.Count(stderr.String(), "audit: logger is closed"); got != 1 {
		t.Errorf("audit failure printed %d times: %q", got, stderr.String())
	}
	if stdout := stdout.String(); strings.Count(stdout, `"event_type":"file_create"`) != 2 || strings.Count(stdout, "\n") != 2 {
		t.Errorf("stdout = %q, want two file creation events", stdout)
	}
	data, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	var report runner.ScenarioReport
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	if report.Status != "passed" || report.Error != "" || len(report.Steps) != 2 {
		t.Errorf("report = %+v, want two successful steps and no execution error", report)
	}
	for _, step := range report.Steps {
		if step.Status != "passed" || step.CleanupStatus != "ok" || step.Error != "" {
			t.Errorf("step = %+v, want execution and cleanup to pass", step)
		}
	}
	for _, filename := range []string{"first.txt", "second.txt"} {
		if _, err := os.Stat(filepath.Join(dir, filename)); !os.IsNotExist(err) {
			t.Errorf("cleanup left %s: %v", filename, err)
		}
	}
}

func TestRunReportsPrimaryDeliveryFailureOnce(t *testing.T) {
	preserveCommandGlobals(t)
	globalFormat = string(output.FormatJSONL)
	globalRunID = "test-primary-delivery"
	globalDryRun, globalNoCleanup = false, false
	writeErr := errors.New("telemetry destination failed")
	cmd := buildRun(commandResources{
		emitter: func(w io.Writer) (*output.Emitter, func() error, error) {
			return output.NewEmitter(output.FormatJSONL, w, &failOnceWriter{err: writeErr}), func() error { return nil }, nil
		},
		auditLogger: func(string, string) (*audit.Logger, func() error, error) {
			return nil, func() error { return nil }, nil
		},
	})
	dir := t.TempDir()
	root := &cobra.Command{Use: "macnoise"}
	root.AddCommand(cmd)
	var stdout, stderr bytes.Buffer
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs([]string{"run", "file_create", "--param", "base_dir=" + dir, "--param", "filename=output.txt"})
	if err := root.Execute(); !errors.Is(err, writeErr) {
		t.Errorf("Execute error = %v, want primary delivery failure", err)
	}
	if got := strings.Count(stderr.String(), writeErr.Error()); got != 1 {
		t.Errorf("delivery failure printed %d times: %q", got, stderr.String())
	}
	if stdout := stdout.String(); strings.Count(stdout, `"event_type":"file_create"`) != 1 || strings.Count(stdout, "\n") != 1 {
		t.Errorf("stdout = %q, want one file creation event", stdout)
	}
	if _, err := os.Stat(filepath.Join(dir, "output.txt")); !os.IsNotExist(err) {
		t.Errorf("cleanup left output.txt: %v", err)
	}
}
