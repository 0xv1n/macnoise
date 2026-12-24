package runner_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xv1n/macnoise/internal/ownership"
	"github.com/0xv1n/macnoise/internal/runner"
	"github.com/0xv1n/macnoise/pkg/module"
)

type workspaceFixture struct {
	mockGen
	change string
	file   ownership.File
}

func (g *workspaceFixture) Generate(ctx context.Context, _ module.Params, _ module.EventEmitter) error {
	dir := module.WorkspaceFromContext(ctx)
	path := filepath.Join(dir, "data")
	switch g.change {
	case "replacement":
		if err := os.Rename(dir, dir+".old"); err != nil {
			return err
		}
		return os.Mkdir(dir, 0o700)
	case "edited":
		var err error
		g.file, err = ownership.CreateFile(path, []byte("original"), 0o600)
		if err != nil {
			return err
		}
	}
	return os.WriteFile(path, []byte("later save"), 0o600)
}

func (g *workspaceFixture) Cleanup(context.Context) error { return g.file.Remove() }

func TestScenarioPreservesUnexpectedWorkspaceState(t *testing.T) {
	for _, change := range []string{"edited", "untracked", "replacement"} {
		t.Run(change, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("TMPDIR", dir)
			reg := new(module.Registry)
			reg.Register(func() module.Generator {
				return &workspaceFixture{mockGen: mockGen{name: "fixture"}, change: change}
			})
			path := writeScenarioFile(t, dir, "root.yaml", "version: 1\nname: test\nsteps:\n  - module: fixture\n")
			report, err := runner.RunScenario(context.Background(), path, discardEvent, runner.Options{Registry: reg})
			if err == nil || report.Status != "failed" || report.Workspace == "" || !strings.Contains(report.Error, report.Workspace) {
				t.Errorf("expected a failure identifying the retained path: %+v, %v", report, err)
			}
			if change == "replacement" {
				if info, err := os.Stat(report.Workspace); err != nil || !info.IsDir() {
					t.Errorf("replacement missing: %v", err)
				}
				return
			}
			if data, err := os.ReadFile(filepath.Join(report.Workspace, "data")); err != nil || string(data) != "later save" {
				t.Errorf("lost later save: %q, %v", data, err)
			}
			if change == "edited" && report.Steps[0].CleanupStatus != "error" {
				t.Error("missing module cleanup conflict")
			}
		})
	}
}
