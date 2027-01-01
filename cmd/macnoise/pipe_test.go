//go:build unix

package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/0xv1n/macnoise/internal/runner"
)

// A failing io.Writer cannot reproduce SIGPIPE on descriptor 1.
func TestBrokenStdoutRestoresFile(t *testing.T) {
	if os.Getenv("MACNOISE_TEST_BROKEN_STDOUT") == "1" {
		os.Args = []string{"macnoise", "scenario", "test.yaml", "--format", "jsonl", "--output", "events", "--report", "report.json"}
		main()
		return
	}

	dir := t.TempDir()
	target := filepath.Join(dir, "data")
	if err := os.WriteFile(target, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	const scenario = "version: 1\nname: pipe\nsteps:\n  - module: file_modify\n    params: {target_path: data}\n"
	if err := os.WriteFile(filepath.Join(dir, "test.yaml"), []byte(scenario), 0o600); err != nil {
		t.Fatal(err)
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	reader.Close()
	defer writer.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestBrokenStdoutRestoresFile$")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "MACNOISE_TEST_BROKEN_STDOUT=1", "TMPDIR="+dir)
	cmd.Stdout = writer
	cmd.Stderr = os.Stderr
	var exit *exec.ExitError
	if err := cmd.Run(); !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Errorf("want ordinary delivery failure, got %v", err)
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != "original" {
		t.Errorf("rollback left %q, err=%v", data, err)
	}
	if data, err := os.ReadFile(filepath.Join(dir, "events")); err != nil || !json.Valid(data) {
		t.Errorf("secondary writer lost the event: %q, err=%v", data, err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var report runner.ScenarioReport
	if err := json.Unmarshal(data, &report); err != nil || report.Status != "failed" ||
		len(report.Steps) != 1 || report.Steps[0].CleanupStatus != "ok" {
		t.Fatalf("unexpected result: %s, err=%v", data, err)
	}
	if _, err := os.Stat(report.Workspace); !os.IsNotExist(err) {
		t.Fatalf("workspace survived: %v", err)
	}
}
