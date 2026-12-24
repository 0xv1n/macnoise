package main

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/0xv1n/macnoise/internal/runner"
	"github.com/0xv1n/macnoise/pkg/module"
)

func TestHistoryEmptySelectionDoesNotExpand(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	for _, params := range []module.Params{{"history_paths": []string{}}} {
		gen, ok := module.Get("evade_history_clear")
		if !ok {
			t.Fatal("missing history module")
		}
		if actions := gen.DryRun(params); len(actions) != 0 {
			t.Errorf("preview expanded an empty selection: %v", actions)
		}
		err := runner.RunSingle(context.Background(), gen, params, func(ev module.TelemetryEvent) error {
			t.Fatalf("unexpected action on an empty selection: %s", ev.EventType)
			return nil
		}, runner.Options{})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestHistoryExplicitDecoyAndOmittedDefault(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	gen, ok := module.Get("evade_history_clear")
	if !ok {
		t.Fatal("missing history module")
	}
	if actions := gen.DryRun(nil); len(actions) != 2 {
		t.Errorf("omitted selection changed: %v", actions)
	}
	if actions := gen.DryRun(module.Params{"history_paths": []string{filepath.Join(home, "decoy")}}); len(actions) != 1 {
		t.Errorf("explicit selection changed: %v", actions)
	}
}

func TestFullSweepExcludesIrreversibleClearing(t *testing.T) {
	path := filepath.Join("..", "..", "configs", "scenarios", "full_sweep.yaml")
	report, err := runner.RunScenario(context.Background(), path, nil, runner.Options{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	var check func([]runner.ScenarioStepReport)
	check = func(steps []runner.ScenarioStepReport) {
		for _, step := range steps {
			switch step.Module {
			case "evade_history_clear", "evade_log_erase":
				t.Errorf("full sweep includes %s", step.Module)
			}
			check(step.Steps)
		}
	}
	check(report.Steps)
}
