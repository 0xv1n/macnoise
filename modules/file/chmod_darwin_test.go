//go:build darwin

package file

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xv1n/macnoise/pkg/module"
)

func TestFileChmodChangesOwnedDecoy(t *testing.T) {
	dir := t.TempDir()
	neighbor := filepath.Join(dir, "existing.txt")
	if err := os.WriteFile(neighbor, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	gen := &fileChmod{}
	ctx, outputs := outputContext()
	var events []module.TelemetryEvent
	if err := gen.Generate(ctx, module.Params{"work_dir": dir, "mode": "0755"}, func(ev module.TelemetryEvent) error {
		events = append(events, ev)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].EventType != "file_chmod" || events[0].Outcome != module.OutcomeExecuted {
		t.Fatalf("events = %#v, want one successful file_chmod", events)
	}
	path, ok := outputs["path"].(string)
	if !ok || filepath.Dir(path) != dir || path == neighbor {
		t.Fatalf("path output = %#v, want a new decoy in %s", outputs["path"], dir)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o755 {
		t.Fatalf("file mode = %04o, want 0755", got)
	}
	if outputs["mode"] != "0755" || events[0].Details["old_mode"] != "0600" || events[0].Details["new_mode"] != "0755" || events[0].Subject.File.Path != path {
		t.Fatalf("outputs = %#v, event = %#v", outputs, events[0])
	}
	if err := gen.Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("decoy remains after cleanup: %v", err)
	}
	if data, err := os.ReadFile(neighbor); err != nil || string(data) != "keep" {
		t.Fatalf("neighbor changed: data=%q err=%v", data, err)
	}
}

func TestFileChmodRejectsUncleanableModesBeforeCreation(t *testing.T) {
	for _, mode := range []string{"0000", "0200", "07777", "not-octal"} {
		t.Run(mode, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "not-created")
			gen := &fileChmod{}
			if err := gen.ValidateParams(module.Params{"mode": mode}); err == nil {
				t.Fatal("ValidateParams accepted invalid mode")
			}
			if err := gen.Generate(context.Background(), module.Params{"mode": mode, "work_dir": dir}, noopEmit); err == nil {
				t.Fatal("Generate accepted invalid mode")
			}
			if _, err := os.Stat(dir); !os.IsNotExist(err) {
				t.Fatalf("invalid mode created work directory: %v", err)
			}
		})
	}
}

func TestFileChmodCleanupPreservesLaterContent(t *testing.T) {
	gen := &fileChmod{}
	ctx, outputs := outputContext()
	if err := gen.Generate(ctx, module.Params{"work_dir": t.TempDir()}, noopEmit); err != nil {
		t.Fatal(err)
	}
	path := outputs["path"].(string)
	if err := os.WriteFile(path, []byte("later change"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := gen.Cleanup(context.Background()); err == nil || !strings.Contains(err.Error(), "cleanup conflict") {
		t.Fatalf("Cleanup = %v, want ownership conflict", err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "later change" {
		t.Fatalf("later content changed: data=%q err=%v", data, err)
	}
}

func TestFileChmodCleanupPreservesLaterMode(t *testing.T) {
	gen := &fileChmod{}
	ctx, outputs := outputContext()
	if err := gen.Generate(ctx, module.Params{"work_dir": t.TempDir()}, noopEmit); err != nil {
		t.Fatal(err)
	}
	path := outputs["path"].(string)
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := gen.Cleanup(context.Background()); err == nil || !strings.Contains(err.Error(), "cleanup conflict") {
		t.Fatalf("Cleanup = %v, want ownership conflict", err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("later mode changed: info=%v err=%v", info, err)
	}
}
