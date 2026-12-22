//go:build integration && darwin

package file

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/0xv1n/macnoise/pkg/module"
)

func TestFileChflags_GenerateAndCleanup(t *testing.T) {
	workDir := filepath.Join(t.TempDir(), "hide")
	f := &fileChflags{}
	var events []module.TelemetryEvent
	if err := f.Generate(context.Background(), module.Params{"work_dir": workDir}, func(ev module.TelemetryEvent) error {
		events = append(events, ev)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(workDir, "visible_file.txt")
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Sys().(*syscall.Stat_t).Flags&0x8000 == 0 {
		t.Fatal("chflags did not set the hidden flag")
	}
	if len(events) != 1 || events[0].EventType != "file_hide_chflags" || events[0].Outcome != module.OutcomeExecuted || events[0].Subject.File.Path != path {
		t.Fatalf("events = %+v, want one successful chflags event", events)
	}
	if err := f.Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(workDir); !os.IsNotExist(err) {
		t.Fatalf("workspace remains after cleanup: %v", err)
	}
}

func TestFileChflags_CleanupPreservesLaterChanges(t *testing.T) {
	workDir := filepath.Join(t.TempDir(), "hide")
	f := &fileChflags{}
	if err := f.Generate(context.Background(), module.Params{"work_dir": workDir}, func(module.TelemetryEvent) error { return nil }); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(workDir, "visible_file.txt")
	if err := os.WriteFile(path, []byte("later change"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.Cleanup(context.Background()); err == nil {
		t.Fatal("cleanup removed a file changed after this invocation")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "later change" {
		t.Fatalf("later change lost: data=%q err=%v", data, err)
	}
}

func TestFileChflags_CommandLaunchFailure(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	f := &fileChflags{}
	var events []module.TelemetryEvent
	err := f.Generate(context.Background(), module.Params{"work_dir": filepath.Join(t.TempDir(), "hide")}, func(ev module.TelemetryEvent) error {
		events = append(events, ev)
		return nil
	})
	if err == nil {
		t.Fatal("Generate succeeded when chflags could not start")
	}
	if len(events) != 1 || events[0].EventType != "file_hide_chflags" || events[0].Outcome != module.OutcomeError || events[0].Error == "" {
		t.Fatalf("events = %+v, want one launch error", events)
	}
	if err := f.Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
}
