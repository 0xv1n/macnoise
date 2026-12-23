//go:build darwin

package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/0xv1n/macnoise/internal/runner"
	"github.com/0xv1n/macnoise/pkg/module"
)

const injectionTestChild = "MACNOISE_INJECTION_TEST_CHILD"

func init() {
	if os.Getenv(injectionTestChild) == "1" {
		os.Exit(0)
	}
}

func TestStockInjectionScenariosReachDyld(t *testing.T) {
	for _, name := range []string{"lazarus_group.yaml", "amos_atomic_stealer.yaml", "edr_validation.yaml"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(injectionTestChild, "1")
			path := filepath.Join("..", "..", "configs", "scenarios", name)
			scenario, err := runner.LoadScenario(path)
			if err != nil {
				t.Fatal(err)
			}
			var params module.Params
			for _, step := range scenario.Steps {
				if step.Module != "proc_inject" {
					continue
				}
				params = make(module.Params, len(step.Params))
				for key, value := range step.Params {
					if value.Input != "" || value.Output != "" {
						t.Fatalf("proc_inject %s uses an unresolved scenario reference", key)
					}
					params[key] = value.Literal
				}
				break
			}
			if params == nil {
				t.Fatal("scenario has no proc_inject step")
			}
			params["dylib_path"] = filepath.Join(t.TempDir(), "missing.dylib")
			gen, ok := module.Get("proc_inject")
			if !ok {
				t.Fatal("proc_inject is not registered")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var events []module.TelemetryEvent
			if err := gen.Generate(ctx, params, func(ev module.TelemetryEvent) error {
				events = append(events, ev)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if len(events) != 1 {
				t.Fatalf("emitted %d injection events, want 1", len(events))
			}
			self, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			if events[0].Details["target"] != self || events[0].Details["outcome"] != "honored" || events[0].Outcome != module.OutcomeExecuted {
				t.Fatalf("injection event = %+v, want dyld to honor injection into %s", events[0], self)
			}
		})
	}
}
