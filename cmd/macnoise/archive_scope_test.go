//go:build integration && darwin

package main

import (
	"archive/zip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xv1n/macnoise/internal/runner"
	"github.com/0xv1n/macnoise/pkg/module"
)

func TestStockArchivesUseOwnedFiles(t *testing.T) {
	for file, wanted := range map[string]string{
		"amos_atomic_stealer.yaml": "sysinfo.path",
		"full_sweep.yaml":          "file_create.path",
	} {
		t.Run(file, func(t *testing.T) {
			sc, err := runner.LoadScenario(filepath.Join("..", "..", "configs", "scenarios", file))
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, step := range sc.Steps {
				if step.Module == "file_archive" {
					found = true
					if got := step.Params["source_path"].Output; got != wanted {
						t.Errorf("archive source = %q, want %q", got, wanted)
					}
				}
			}
			if !found {
				t.Fatal("missing archive step")
			}
		})
	}
}

func TestArchiveOfOwnedFileExcludesStaleSibling(t *testing.T) {
	dir := t.TempDir()
	stage := filepath.Join(dir, "stage")
	if err := os.Mkdir(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "stale.txt"), []byte("unrelated"), 0o600); err != nil {
		t.Fatal(err)
	}
	scenario := `version: 1
name: archive scope
steps:
  - id: owned
    module: file_create
    params:
      base_dir: ` + stage + `
      filename: owned.txt
      content: fixture
  - module: file_archive
    params:
      source_path: {output: owned.path}
      output_path: ` + filepath.Join(dir, "result.zip") + `
      tool: zip
`
	path := filepath.Join(dir, "scenario.yaml")
	if err := os.WriteFile(path, []byte(scenario), 0o600); err != nil {
		t.Fatal(err)
	}
	var names []string
	report, err := runner.RunScenario(context.Background(), path, func(ev module.TelemetryEvent) error {
		if ev.EventType != "archive_create" || ev.Outcome != module.OutcomeExecuted {
			return nil
		}
		archive, err := zip.OpenReader(filepath.Join(dir, "result.zip"))
		if err != nil {
			return err
		}
		defer archive.Close()
		for _, member := range archive.File {
			if !member.FileInfo().IsDir() {
				names = append(names, member.Name)
			}
		}
		return nil
	}, runner.Options{})
	if err != nil || report.Status != "passed" {
		t.Fatalf("scenario status %s, error %v", report.Status, err)
	}
	if len(names) != 1 || !strings.HasSuffix(names[0], "owned.txt") {
		t.Fatalf("archive members = %q, want only owned.txt", names)
	}
	if got, err := os.ReadFile(filepath.Join(stage, "stale.txt")); err != nil || string(got) != "unrelated" {
		t.Fatalf("stale sibling was changed: %q, %v", got, err)
	}
}
