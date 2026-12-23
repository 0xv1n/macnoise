package file

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/0xv1n/macnoise/pkg/module"
)

func noopEmit(module.TelemetryEvent) error { return nil }

func TestFileModify_PreservesInterveningSave(t *testing.T) {
	const saved = "saved by editor"
	if target := os.Getenv("MACNOISE_MODIFY_TEST_TARGET"); target != "" {
		f := &fileModify{}
		ctx, _ := outputContext()
		err := f.Generate(ctx, module.Params{"target_path": target}, noopEmit)
		if err != nil && !strings.Contains(err.Error(), "conflict") {
			t.Fatalf("Generate: %v", err)
		}
		if err := f.Cleanup(context.Background()); err != nil {
			t.Fatalf("Cleanup: %v", err)
		}
		if data, err := os.ReadFile(target); err != nil || string(data) != saved {
			t.Fatalf("intervening save was not preserved: data=%q err=%v", data, err)
		}
		return
	}

	dir := t.TempDir()
	target := filepath.Join(dir, "existing.txt")
	if err := os.WriteFile(target, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A fresh process runs ps once, at the first telemetry event. Use that
	// boundary to save a disposable file while Generate is preparing its write.
	ps := "#!/bin/sh\nprintf '%s' '" + saved + "' > \"$MACNOISE_MODIFY_TEST_TARGET\"\n"
	if err := os.WriteFile(filepath.Join(dir, "ps"), []byte(ps), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("MACNOISE_MODIFY_TEST_TARGET", target)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(exe, "-test.run=^TestFileModify_PreservesInterveningSave$").CombinedOutput()
	if err != nil {
		t.Fatalf("subprocess: %v\n%s", err, out)
	}
}

func TestFileModify_NoCleanupAfterTargetRejection(t *testing.T) {
	f := &fileModify{}
	ctx, _ := outputContext()
	if err := f.Generate(ctx, module.Params{"target_path": t.TempDir()}, noopEmit); err == nil {
		t.Fatal("Generate succeeded for a directory")
	}
	if err := f.Cleanup(context.Background()); err != nil {
		t.Fatalf("Cleanup after rejected target: %v", err)
	}
}

func TestFileModify_RejectsAppendOnlyFile(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("requires macOS file flags")
	}
	target := filepath.Join(t.TempDir(), "append-only.txt")
	if err := os.WriteFile(target, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("chflags", "uappnd", target).CombinedOutput(); err != nil {
		t.Fatalf("enable append-only flag: %v\n%s", err, out)
	}
	t.Cleanup(func() {
		if out, err := exec.Command("chflags", "nouappnd", target).CombinedOutput(); err != nil {
			t.Errorf("clear append-only flag: %v\n%s", err, out)
		}
	})
	f := &fileModify{}
	ctx, _ := outputContext()
	if err := f.Generate(ctx, module.Params{"target_path": target}, noopEmit); err == nil {
		t.Error("Generate succeeded for an append-only file")
	}
	if err := f.Cleanup(context.Background()); err != nil {
		t.Errorf("Cleanup after rejected target: %v", err)
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != "original" {
		t.Fatalf("append-only file changed: data=%q err=%v", data, err)
	}
}

// Cleanup must delete a file that fileModify itself created, not leave an
// empty file behind. The bug: origContent was set to a non-nil empty slice
// when the target didn't exist, so Cleanup's `origContent == nil` check
// never took the os.Remove branch.
func TestFileModify_CleanupRemovesFileItCreated(t *testing.T) {
	target := filepath.Join(t.TempDir(), "does-not-exist-yet.txt")

	f := &fileModify{}
	params := module.Params{"target_path": target}
	ctx, _ := outputContext()
	if err := f.Generate(ctx, params, noopEmit); err != nil {
		t.Fatalf("Generate: %v", err)
	}

	if _, err := os.Stat(target); err != nil {
		t.Fatalf("expected Generate to create %s: %v", target, err)
	}

	if err := f.Cleanup(context.Background()); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}

	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Errorf("expected %s to be removed by Cleanup, stat err = %v", target, err)
	}
}

func TestFileModify_CleanupRefusesLaterChanges(t *testing.T) {
	target := filepath.Join(t.TempDir(), "existing.txt")
	if err := os.WriteFile(target, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &fileModify{}
	ctx, _ := outputContext()
	if err := f.Generate(ctx, module.Params{"target_path": target, "content": "macnoise"}, noopEmit); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	saved := strings.Repeat("x", int(info.Size()))
	if err := os.WriteFile(target, []byte(saved), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.Cleanup(context.Background()); err == nil || !strings.Contains(err.Error(), "cleanup conflict") {
		t.Fatalf("Cleanup = %v, want conflict", err)
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != saved {
		t.Fatalf("later change was not preserved: data=%q err=%v", data, err)
	}
}

func TestFileModify_CleanupRefusesLaterReplacement(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "existing.txt")
	if err := os.WriteFile(target, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &fileModify{}
	ctx, _ := outputContext()
	if err := f.Generate(ctx, module.Params{"target_path": target}, noopEmit); err != nil {
		t.Fatal(err)
	}
	modified, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	replacement := filepath.Join(dir, "replacement.txt")
	if err := os.WriteFile(replacement, modified, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, target); err != nil {
		t.Fatal(err)
	}
	if err := f.Cleanup(context.Background()); err == nil || !strings.Contains(err.Error(), "cleanup conflict") {
		t.Fatalf("Cleanup = %v, want conflict", err)
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != string(modified) {
		t.Fatalf("replacement was not preserved: data=%q err=%v", data, err)
	}
}

// Cleanup must restore a pre-existing file's exact original content, not
// leave macnoise's appended modification in place.
func TestFileModify_CleanupRestoresPriorContent(t *testing.T) {
	target := filepath.Join(t.TempDir(), "existing.txt")
	original := []byte("original content\n")
	if err := os.WriteFile(target, original, 0o644); err != nil {
		t.Fatalf("seed file: %v", err)
	}

	f := &fileModify{}
	params := module.Params{"target_path": target}
	ctx, _ := outputContext()
	if err := f.Generate(ctx, params, noopEmit); err != nil {
		t.Fatalf("Generate: %v", err)
	}

	modified, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read after Generate: %v", err)
	}
	if !strings.HasPrefix(string(modified), string(original)+"\nmacnoise modification [") {
		t.Fatalf("Generate did not append the expected content: %q", modified)
	}

	if err := f.Cleanup(context.Background()); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}

	restored, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read after Cleanup: %v", err)
	}
	if string(restored) != string(original) {
		t.Errorf("Cleanup did not restore original content:\n got:  %q\n want: %q", restored, original)
	}
}

func TestFileModify_CleanupRestoresSymlinkTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.txt")
	link := filepath.Join(dir, "link.txt")
	original := []byte("original content\n")
	if err := os.WriteFile(target, original, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	f := &fileModify{}
	ctx, _ := outputContext()
	if err := f.Generate(ctx, module.Params{"target_path": link}, noopEmit); err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if err := f.Cleanup(context.Background()); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if restored, err := os.ReadFile(target); err != nil || string(restored) != string(original) {
		t.Fatalf("symlink target was not restored: data=%q err=%v", restored, err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink changed: info=%v err=%v", info, err)
	}
}
