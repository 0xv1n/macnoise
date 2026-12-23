package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xv1n/macnoise/internal/audit"
	"github.com/0xv1n/macnoise/internal/runner"
	"github.com/0xv1n/macnoise/pkg/module"
)

func TestScenarioPreviewDefersFileCountUntilExecution(t *testing.T) {
	executable, err := exec.LookPath("false")
	if err != nil {
		t.Skip("requires the false utility")
	}
	dir := t.TempDir()
	files := filepath.Join(dir, "files")
	path := filepath.Join(dir, "scenario.yaml")
	const scenario = `version: 1
name: deferred count
steps:
  - id: status
    module: proc_exec
    params:
      executable: %q
      accept_nonzero: true
  - id: files
    module: file_create
    params:
      base_dir: %q
      count: {output: status.exit_code}
outputs:
  count: {output: status.exit_code}
`
	if err := os.WriteFile(path, []byte(fmt.Sprintf(scenario, executable, files)), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	preview, err := runner.RunScenario(ctx, path, func(event module.TelemetryEvent) error {
		t.Errorf("preview emitted %s", event.EventType)
		return nil
	}, runner.Options{DryRun: true})
	if err != nil || preview.Status != "previewed" || len(preview.Steps) != 2 || preview.Steps[1].Status != "previewed" {
		t.Errorf("preview = %+v, err=%v, want both steps previewed", preview, err)
	}
	if len(preview.Outputs) != 0 || len(preview.Steps) != 2 || len(preview.Steps[0].Outputs) != 0 || len(preview.Steps[1].Outputs) != 0 {
		t.Errorf("preview published runtime values: %+v", preview)
	}
	if _, err := os.Stat(files); !os.IsNotExist(err) {
		t.Errorf("preview created file directory: %v", err)
	}
	var created int
	report, err := runner.RunScenario(ctx, path, func(event module.TelemetryEvent) error {
		if event.EventType == "file_create" {
			created++
		}
		return nil
	}, runner.Options{})
	if err != nil || report.Status != "passed" || report.Outputs["count"] != 1 || created != 1 {
		t.Errorf("execution = %+v, err=%v, created=%d, want one file", report, err, created)
	}
	if _, err := os.Stat(files); !os.IsNotExist(err) {
		t.Errorf("cleanup left file directory: %v", err)
	}
}

func TestScenarioPreviewDefersUnresolvedValidatorInputs(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "scenario.yaml")
	const scenario = `version: 1
name: deferred URL validation
steps:
  - id: source
    module: proc_exec
  - include: request.yaml
    inputs:
      target: {output: source.output}
`
	const request = `version: 1
name: request
inputs:
  target: {type: string, required: true}
steps:
  - module: net_http
    params:
      target: {input: target}
`
	if err := os.WriteFile(path, []byte(scenario), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "request.yaml"), []byte(request), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := runner.RunScenario(context.Background(), path, func(event module.TelemetryEvent) error {
		t.Errorf("preview emitted %s", event.EventType)
		return nil
	}, runner.Options{DryRun: true})
	if err != nil || report.Status != "previewed" || len(report.Steps) != 2 || report.Steps[1].Status != "previewed" {
		t.Fatalf("preview = %+v, err=%v, want both steps previewed", report, err)
	}
	if child := report.Steps[1].Steps; len(child) != 1 || child[0].Status != "previewed" || len(child[0].Outputs) != 0 {
		t.Errorf("included steps = %+v, want preview with no request outputs", child)
	}
}

func TestScenarioPreviewRejectsKnownConstraints(t *testing.T) {
	for _, tc := range []struct {
		name, step, want string
	}{
		{"literal count", "module: file_create\n    params: {count: 0}", `parameter "count"`},
		{"concrete input count", "module: file_create\n    params: {count: {input: count}}", `parameter "count"`},
		{"reference type", "module: file_create\n    params: {count: {output: status.output}}", "requires integer, got string"},
		{"literal choice with dynamic target", "module: net_http\n    params: {target: {output: status.output}, method: PATCH}", `parameter "method"`},
		{"known path combination", "module: file_archive\n    params: {source_path: /tmp/source, output_path: /tmp/source/inside.zip}", "archive output must be outside source path"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "scenario.yaml")
			const scenario = `version: 1
name: invalid known parameter
inputs:
  count: {type: integer, default: 0}
steps:
  - id: status
    module: proc_exec
  - %s
`
			if err := os.WriteFile(path, []byte(fmt.Sprintf(scenario, tc.step)), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := runner.RunScenario(context.Background(), path, nil, runner.Options{DryRun: true}); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("preview error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestScenarioPreviewOmitsSkippedPrerequisiteResult(t *testing.T) {
	if _, err := exec.LookPath("zip"); err != nil {
		t.Skip("requires zip to reach the archive source check")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "scenario.yaml")
	const scenario = `version: 1
name: absent archive source
steps:
  - module: file_archive
    params:
      source_path: %q
      output_path: %q
`
	if err := os.WriteFile(path, []byte(fmt.Sprintf(scenario, filepath.Join(dir, "missing"), filepath.Join(dir, "archive.zip"))), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, dryRun := range []bool{true, false} {
		auditPath := filepath.Join(dir, fmt.Sprintf("audit-%t.jsonl", dryRun))
		logger, err := audit.NewLogger(auditPath, version, "")
		if err != nil {
			t.Fatal(err)
		}
		report, runErr := runner.RunScenario(context.Background(), path, nil, runner.Options{DryRun: dryRun, AuditLog: logger})
		if err := logger.Close(); err != nil {
			t.Fatal(err)
		}
		records, err := os.ReadFile(auditPath)
		if err != nil {
			t.Fatal(err)
		}
		if dryRun {
			if runErr != nil || report.Status != "previewed" || !strings.Contains(string(records), `"activity_name":"module_dry_run"`) || strings.Contains(string(records), `"prereq_result"`) {
				t.Errorf("preview reported a prerequisite result: status=%q err=%v records=%s", report.Status, runErr, records)
			}
		} else if !errors.Is(runErr, os.ErrNotExist) || !strings.Contains(string(records), `"prereq_result":"fail"`) {
			t.Errorf("execution did not record the absent source prerequisite: status=%q err=%v records=%s", report.Status, runErr, records)
		}
	}
}
