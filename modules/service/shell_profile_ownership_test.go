package service

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/0xv1n/macnoise/pkg/module"
)

func TestRemoveOwnedBlock(t *testing.T) {
	owned := "\n# macnoise-marker-start mn:owned\nexport OWNED=1\n# macnoise-marker-end\n"
	other := "\n# macnoise-marker-start mn:other\nexport OTHER=1\n# macnoise-marker-end\n"
	content := "# user config\n" + other + owned + "# later user edit\n"

	got, err := removeOwnedBlock(content, owned)
	if err != nil {
		t.Fatalf("removeOwnedBlock: %v", err)
	}
	want := "# user config\n" + other + "# later user edit\n"
	if got != want {
		t.Errorf("content = %q, want %q", got, want)
	}
}

func TestRemoveOwnedBlock_ReportsConflict(t *testing.T) {
	block := "\n# macnoise-marker-start mn:owned\npayload\n# macnoise-marker-end\n"
	for _, content := range []string{
		"# user removed it\n",
		block + block,
		block + block[1:],
		"\n# macnoise-marker-start mn:owned\nchanged\n# macnoise-marker-end\n",
	} {
		if _, err := removeOwnedBlock(content, block); err == nil {
			t.Errorf("removeOwnedBlock(%q) succeeded, want ownership conflict", content)
		}
	}
}

func TestShellProfile_RefusesSymlink(t *testing.T) {
	for _, dangling := range []bool{false, true} {
		name := "existing target"
		if dangling {
			name = "dangling target"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "profile")
			link := filepath.Join(dir, "link")
			if !dangling {
				if err := os.WriteFile(target, []byte("# user profile\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink(target, link); err != nil {
				t.Skipf("symlink unavailable: %v", err)
			}
			s := &svcShellProfile{}
			ctx := context.Background()
			if err := s.Generate(ctx, module.Params{"target": link}, ignoreServiceEvent); err == nil {
				t.Error("Generate accepted a symlink")
			}
			if err := s.Cleanup(ctx); err != nil {
				t.Fatalf("Cleanup after refused Generate: %v", err)
			}
			if got, err := os.Readlink(link); err != nil || got != target {
				t.Errorf("symlink = %q, %v, want %q", got, err, target)
			}
			data, err := os.ReadFile(target)
			if dangling {
				if !os.IsNotExist(err) {
					t.Errorf("dangling target was created with content %q, err=%v", data, err)
				}
			} else if err != nil || string(data) != "# user profile\n" {
				t.Errorf("target changed to %q, err=%v", data, err)
			}
		})
	}
}

func TestShellProfile_RefusesReplacedTarget(t *testing.T) {
	ctx := context.Background()
	s := &svcShellProfile{}
	target := filepath.Join(t.TempDir(), "profile")
	if err := s.Generate(ctx, module.Params{"target": target}, ignoreServiceEvent); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(target, target+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Cleanup(ctx); err == nil {
		t.Error("Cleanup accepted a replacement with the same contents")
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != string(data) {
		t.Errorf("replacement changed to %q, err=%v", got, err)
	}
}

func TestShellProfile_RefusesExistingBlock(t *testing.T) {
	ctx := context.Background()
	s := &svcShellProfile{}
	target := filepath.Join(t.TempDir(), "profile")
	const original = "# user profile\n\n# macnoise-marker-start\nexport MACNOISE_PERSIST=1\n# macnoise-marker-end\n"
	if err := os.WriteFile(target, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Generate(ctx, module.Params{"target": target}, ignoreServiceEvent); err == nil {
		t.Error("Generate accepted an identical pre-existing block")
	}
	if err := s.Cleanup(ctx); err != nil {
		t.Errorf("Cleanup after refused Generate: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != original {
		t.Errorf("profile changed to %q, err=%v", got, err)
	}
}

func ignoreServiceEvent(module.TelemetryEvent) error { return nil }

func TestSvcShellProfileCleanup_ReportsMissingTarget(t *testing.T) {
	s := &svcShellProfile{}
	ctx := context.Background()
	target := filepath.Join(t.TempDir(), "profile")
	if err := s.Generate(ctx, module.Params{"target": target}, ignoreServiceEvent); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if err := s.Cleanup(ctx); err == nil {
		t.Fatal("Cleanup succeeded, want ownership conflict")
	}
}
