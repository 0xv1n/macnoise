//go:build integration && darwin

package file

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xv1n/macnoise/pkg/module"
)

func TestFileDelete_DeletesOnlyItsDecoy(t *testing.T) {
	baseDir := t.TempDir()
	sentinel := filepath.Join(baseDir, "existing.txt")
	if err := os.WriteFile(sentinel, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &fileDelete{}
	var deletedPath, privateDir string
	emit := func(ev module.TelemetryEvent) error {
		if ev.Outcome != module.OutcomeExecuted || ev.Subject.File == nil {
			t.Fatalf("unexpected event: %+v", ev)
		}
		if ev.EventType != "file_delete" && len(ev.MITRE) != 0 {
			t.Fatalf("setup event claims deletion technique: %+v", ev.MITRE)
		}
		if ev.EventType == "file_delete" && (len(ev.MITRE) != 1 || ev.MITRE[0].SubTech != ".004") {
			t.Fatalf("delete event mapping = %+v", ev.MITRE)
		}
		switch ev.EventType {
		case "dir_create":
			privateDir = ev.Subject.File.Path
		case "file_create":
			deletedPath = ev.Subject.File.Path
			if _, err := os.Stat(deletedPath); err != nil {
				t.Fatalf("decoy absent at creation event: %v", err)
			}
		case "file_delete":
			if ev.Subject.File.Path != deletedPath {
				t.Fatalf("deleted subject = %q, want %q", ev.Subject.File.Path, deletedPath)
			}
			if _, err := os.Stat(deletedPath); !os.IsNotExist(err) {
				t.Fatalf("decoy still exists at deletion event: %v", err)
			}
		default:
			t.Fatalf("unexpected event type %q", ev.EventType)
		}
		return nil
	}
	if err := f.Generate(context.Background(), module.Params{"base_dir": baseDir}, emit); err != nil {
		t.Fatal(err)
	}
	if deletedPath == "" || privateDir == "" || filepath.Dir(deletedPath) != privateDir {
		t.Fatalf("decoy path %q, private directory %q", deletedPath, privateDir)
	}
	if err := f.Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(privateDir); !os.IsNotExist(err) {
		t.Fatalf("private directory remains: %v", err)
	}
	if data, err := os.ReadFile(sentinel); err != nil || string(data) != "keep" {
		t.Fatalf("preexisting file changed: data=%q err=%v", data, err)
	}
}

func TestFileRename_PublishesResultAndCleansUp(t *testing.T) {
	baseDir := t.TempDir()
	sentinel := filepath.Join(baseDir, "existing.txt")
	if err := os.WriteFile(sentinel, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &fileRename{}
	ctx, outputs := outputContext()
	var source, destination, privateDir string
	emit := func(ev module.TelemetryEvent) error {
		if ev.Outcome != module.OutcomeExecuted || ev.Subject.File == nil {
			t.Fatalf("unexpected event: %+v", ev)
		}
		switch ev.EventType {
		case "dir_create":
			privateDir = ev.Subject.File.Path
		case "file_create":
			source = ev.Subject.File.Path
		case "file_rename":
			if ev.Subject.File.Path != source || ev.Details["source_path"] != source {
				t.Fatalf("rename source = %+v, want %s", ev, source)
			}
			destination, _ = ev.Details["destination_path"].(string)
			if _, err := os.Stat(source); !os.IsNotExist(err) {
				t.Fatalf("source remains after rename: %v", err)
			}
			if data, err := os.ReadFile(destination); err != nil || string(data) != "MacNoise file rename decoy\n" {
				t.Fatalf("renamed decoy = %q, err=%v", data, err)
			}
		default:
			t.Fatalf("unexpected event type %q", ev.EventType)
		}
		return nil
	}
	if err := f.Generate(ctx, module.Params{"base_dir": baseDir}, emit); err != nil {
		t.Fatal(err)
	}
	paths, ok := outputs["paths"].([]string)
	if !ok || len(paths) != 1 || paths[0] != destination || outputs["path"] != destination || filepath.Dir(destination) != privateDir {
		t.Fatalf("rename outputs = %+v, destination = %q", outputs, destination)
	}
	if err := f.Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(privateDir); !os.IsNotExist(err) {
		t.Fatalf("private directory remains: %v", err)
	}
	if data, err := os.ReadFile(sentinel); err != nil || string(data) != "keep" {
		t.Fatalf("preexisting file changed: data=%q err=%v", data, err)
	}
}

func TestFileRename_CleanupPreservesLaterChanges(t *testing.T) {
	f := &fileRename{}
	ctx, outputs := outputContext()
	if err := f.Generate(ctx, module.Params{"base_dir": t.TempDir()}, func(module.TelemetryEvent) error { return nil }); err != nil {
		t.Fatal(err)
	}
	path := outputs["path"].(string)
	if err := os.WriteFile(path, []byte("later change"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.Cleanup(context.Background()); err == nil || !strings.Contains(err.Error(), "cleanup conflict") {
		t.Fatalf("Cleanup = %v, want conflict", err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "later change" {
		t.Fatalf("later change was removed: data=%q err=%v", data, err)
	}
}

func TestFileDelete_CleanupAfterEmitterFailure(t *testing.T) {
	f := &fileDelete{}
	var privateDir string
	err := f.Generate(context.Background(), module.Params{"base_dir": t.TempDir()}, func(ev module.TelemetryEvent) error {
		if ev.EventType == "dir_create" {
			privateDir = ev.Subject.File.Path
			return errors.New("stop after directory creation")
		}
		return nil
	})
	if err == nil {
		t.Fatal("Generate succeeded after emitter failure")
	}
	if err := f.Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(privateDir); !os.IsNotExist(err) {
		t.Fatalf("private directory remains: %v", err)
	}
}
