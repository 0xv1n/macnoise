package file

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xv1n/macnoise/pkg/module"
)

func TestFileArchiveCleanupRefusesLaterChangesAndPreservesSource(t *testing.T) {
	if _, err := exec.LookPath("tar"); err != nil {
		t.Skip("tar is required")
	}
	dir := t.TempDir()
	source := filepath.Join(dir, "source.txt")
	writeTestFile(t, source, "source")
	archive := filepath.Join(dir, "archive.tar.gz")
	f := &fileArchive{}
	ctx, _ := outputContext()
	if err := f.Generate(ctx, module.Params{"source_path": source, "output_path": archive, "tool": "tar"}, noopEmit); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(archive, []byte("later archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.Cleanup(context.Background()); err == nil || !strings.Contains(err.Error(), "cleanup conflict") {
		t.Fatalf("Cleanup = %v, want conflict", err)
	}
	if data, err := os.ReadFile(archive); err != nil || string(data) != "later archive" {
		t.Fatalf("later archive change was not preserved: data=%q err=%v", data, err)
	}
	if data, err := os.ReadFile(source); err != nil || string(data) != "source" {
		t.Fatalf("archive source changed: data=%q err=%v", data, err)
	}
}

func TestFileArchiveRejectsOutputInsideSource(t *testing.T) {
	source := filepath.Join(t.TempDir(), "source")
	err := (&fileArchive{}).ValidateParams(module.Params{
		"source_path": source,
		"output_path": filepath.Join(source, "archive.zip"),
	})
	if err == nil {
		t.Fatal("archive accepted an output path inside its source")
	}
}

func TestFileArchiveRejectsOutputInsideAliasedSource(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "source")
	inside := filepath.Join(source, "inside")
	if err := os.MkdirAll(inside, 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(inside, alias); err != nil {
		t.Fatal(err)
	}
	separator := string(filepath.Separator)
	for name, destination := range map[string]string{
		"alias":               filepath.Join(alias, "archive.zip"),
		"missing descendants": filepath.Join(alias, "new", "nested", "archive.zip"),
		"aliased parent":      alias + separator + ".." + separator + "archive.zip",
	} {
		t.Run(name, func(t *testing.T) {
			f := &fileArchive{}
			params := module.Params{"source_path": source, "output_path": destination}
			if err := f.ValidateParams(params); err == nil || !strings.Contains(err.Error(), "outside source") {
				t.Errorf("ValidateParams = %v, want an outside-source error", err)
			}
			ctx, _ := outputContext()
			if err := f.Generate(ctx, params, noopEmit); err == nil || !strings.Contains(err.Error(), "outside source") {
				t.Errorf("Generate = %v, want an outside-source error", err)
			}
			if _, err := os.Lstat(destination); !os.IsNotExist(err) {
				t.Errorf("destination changed, stat err = %v", err)
			}
			if _, err := os.Lstat(filepath.Join(inside, "new")); !os.IsNotExist(err) {
				t.Errorf("destination parents changed, stat err = %v", err)
			}
			if err := f.Cleanup(context.Background()); err != nil {
				t.Error(err)
			}
		})
	}
}

func TestFileArchiveAllowsOutputThroughExternalAlias(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "source")
	if err := os.Mkdir(source, 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(t.TempDir(), "external")
	if err := os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	err := (&fileArchive{}).ValidateParams(module.Params{
		"source_path": source,
		"output_path": filepath.Join(alias, "new", "archive.zip"),
	})
	if err != nil {
		t.Fatalf("ValidateParams for external output: %v", err)
	}
}
