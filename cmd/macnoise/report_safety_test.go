//go:build unix

package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/0xv1n/macnoise/internal/runner"
)

func TestReportRefusesFileCreatedAfterPreflight(t *testing.T) {
	path := filepath.Join(t.TempDir(), "late")
	if err := checkDestinations("", "", path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("later save"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeScenarioReport(path, runner.ScenarioReport{}); !errors.Is(err, os.ErrExist) {
		t.Fatalf("want exclusive creation failure, got %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "later save" {
		t.Fatalf("lost later save: %q, %v", got, err)
	}
}

func TestReportPreservesExistingInputs(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "input")
	alias := filepath.Join(dir, "alias")
	if err := os.WriteFile(data, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(data, alias); err != nil {
		t.Fatal(err)
	}
	const scenario = "version: 1\nname: test\ninputs:\n  file: {type: path, required: true}\nsteps:\n  - module: file_modify\n    params: {target_path: {input: file}}\n"
	path := filepath.Join(dir, "test.yaml")
	if err := os.WriteFile(path, []byte(scenario), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, report := range []string{data, alias} {
		audit := filepath.Join(dir, "audit")
		if err := executePreview(t, "scenario", path, "--input", "file="+data, "--report", report, "--audit-log", audit); err == nil {
			t.Errorf("accepted existing report destination %q", report)
		}
		if got, err := os.ReadFile(data); err != nil || string(got) != "original" {
			t.Errorf("input was overwritten: %q, %v", got, err)
		}
		if _, err := os.Stat(audit); !os.IsNotExist(err) {
			t.Errorf("opened audit before rejecting report: %v", err)
		}
	}
}
