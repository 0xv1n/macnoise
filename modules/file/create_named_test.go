package file

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xv1n/macnoise/pkg/module"
)

func TestFileCreate_GenerateNamedFile(t *testing.T) {
	dir := t.TempDir()
	f := &fileCreate{}
	params := module.Params{
		"base_dir": dir,
		"filename": "RECOVER_YOUR_FILES.txt",
		"content":  "MacNoise simulation",
		"count":    "99",
		"prefix":   "ignored_",
	}
	ctx, _ := outputContext()
	if err := f.Generate(ctx, params, noopEmit); err != nil {
		t.Fatalf("Generate: %v", err)
	}

	path := filepath.Join(dir, "RECOVER_YOUR_FILES.txt")
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read named file: %v", err)
	}
	if got, want := string(content), "MacNoise simulation"; got != want {
		t.Errorf("content = %q, want %q", got, want)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("created %d files, want 1", len(entries))
	}

	if err := f.Cleanup(context.Background()); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("named file should be removed, stat err = %v", err)
	}
}

func TestFileCreate_GeneratedNamesDifferWithinRun(t *testing.T) {
	dir := t.TempDir()
	params := module.Params{"base_dir": dir, "count": 1, "prefix": "fixture_"}
	for i := 0; i < 3; i++ {
		f := &fileCreate{}
		t.Cleanup(func() {
			if err := f.Cleanup(context.Background()); err != nil {
				t.Error(err)
			}
		})
		ctx, outputs := outputContext()
		ctx = module.ContextWithRunID(ctx, "shared-run")
		if err := f.Generate(ctx, params, noopEmit); err != nil {
			t.Fatalf("Generate invocation %d: %v", i+1, err)
		}
		path, ok := outputs["path"].(string)
		if !ok || !strings.HasPrefix(filepath.Base(path), "fixture_shared-run_") {
			t.Fatalf("unexpected published path: %v", outputs["path"])
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatalf("created %d files, want 3", len(entries))
	}
}

func TestFileCreate_NeverOverwritesExistingFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "existing.txt")
	if err := os.WriteFile(path, []byte("preexisting"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &fileCreate{}
	ctx, _ := outputContext()
	err := f.Generate(ctx, module.Params{"base_dir": dir, "filename": "existing.txt", "content": "replacement"}, noopEmit)
	if err == nil || !strings.Contains(err.Error(), "exists") {
		t.Fatalf("Generate = %v, want existing-file error", err)
	}
	if err := f.Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "preexisting" {
		t.Fatalf("existing file changed: data=%q err=%v", data, err)
	}
}

func TestFileCreate_CleanupRefusesSymlinkReplacement(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "owned.txt")
	movedPath := filepath.Join(dir, "moved.txt")
	f := &fileCreate{}
	ctx, _ := outputContext()
	if err := f.Generate(ctx, module.Params{"base_dir": dir, "filename": "owned.txt", "content": "created"}, noopEmit); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, movedPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(movedPath, path); err != nil {
		t.Fatal(err)
	}

	if err := f.Cleanup(context.Background()); err == nil || !strings.Contains(err.Error(), "cleanup conflict") {
		t.Fatalf("Cleanup = %v, want conflict", err)
	}
	if info, err := os.Lstat(path); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("replacement symlink was not preserved: info=%v err=%v", info, err)
	}
}

func TestFileCreate_RejectsNestedFilename(t *testing.T) {
	f := &fileCreate{}
	err := f.Generate(context.Background(), module.Params{
		"base_dir": t.TempDir(),
		"filename": "nested/RECOVER_YOUR_FILES.txt",
	}, noopEmit)
	if err == nil {
		t.Fatal("Generate succeeded with a nested filename")
	}
}
