//go:build unix

package runner_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/0xv1n/macnoise/internal/runner"
)

func TestScenarioResolvesSymlinksBeforeParentComponents(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "physical", "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("physical/child", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	const steps = "\nsteps:\n  - module: noop\n"
	writeScenarioFile(t, dir, "demo.yaml", "version: 1\nname: wrong"+steps)
	want := writeScenarioFile(t, dir, "physical/demo.yaml", "version: 1\nname: physical"+steps)
	parent := writeScenarioFile(t, dir, "parent.yaml", "version: 1\nname: parent\nsteps:\n  - include: link/../demo.yaml\n")
	literal := dir + "/link/../demo.yaml"
	for _, root := range []string{literal, parent} {
		prepared, err := runner.PrepareScenario(root, nil, flowRegistry(&artifactFlow{}, "noop"))
		if err != nil {
			t.Fatal(err)
		}
		paths := prepared.SourcePaths()
		resolved, err := filepath.EvalSymlinks(want)
		if err != nil || paths[len(paths)-1] != resolved {
			t.Errorf("protected sources %q, want %q, err=%v", paths, resolved, err)
		}
		report, err := prepared.Run(context.Background(), discardEvent, runner.Options{DryRun: true})
		if err != nil {
			t.Fatal(err)
		}
		if root == literal && report.Scenario != "physical" {
			t.Errorf("previewed %q instead of the requested file", report.Scenario)
		}
	}
}
