package runner_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0xv1n/macnoise/internal/runner"
	"github.com/0xv1n/macnoise/pkg/module"
)

type waitForDeadline struct{ mockGen }

func (*waitForDeadline) Generate(ctx context.Context, _ module.Params, _ module.EventEmitter) error {
	<-ctx.Done()
	return ctx.Err()
}

func TestScenarioModuleDeadlineFollowsFailurePolicy(t *testing.T) {
	for _, tc := range []struct {
		policy     string
		nextStatus string
	}{
		{policy: "continue", nextStatus: "passed"},
		{policy: "stop", nextStatus: "skipped"},
	} {
		t.Run(tc.policy, func(t *testing.T) {
			registry := &module.Registry{}
			registry.Register(func() module.Generator { return &waitForDeadline{mockGen{name: "wait"}} })
			registry.Register(func() module.Generator { return &mockGen{name: "next"} })
			path := writeScenarioFile(t, t.TempDir(), "deadline.yaml", fmt.Sprintf(`version: 1
name: module deadline
steps:
  - module: wait
    on_error: %s
  - module: next
`, tc.policy))
			report, err := runner.RunScenario(context.Background(), path, discardEvent, runner.Options{
				Registry: registry, Timeout: 50 * time.Millisecond,
			})
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("RunScenario error = %v, want context.DeadlineExceeded", err)
			}
			if len(report.Steps) != 2 || report.Status != "failed" || report.Steps[0].Status != "failed" || report.Steps[1].Status != tc.nextStatus {
				t.Fatalf("scenario report = %+v, want failed scenario with failed, %s steps", report, tc.nextStatus)
			}
		})
	}
}

func TestScenarioParentDeadlineInterrupts(t *testing.T) {
	registry := &module.Registry{}
	registry.Register(func() module.Generator { return &mockGen{name: "next"} })
	path := writeScenarioFile(t, t.TempDir(), "deadline.yaml", `version: 1
name: parent deadline
steps:
  - module: next
    on_error: continue
`)
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	report, err := runner.RunScenario(ctx, path, discardEvent, runner.Options{Registry: registry})
	if !errors.Is(err, context.DeadlineExceeded) || report.Status != "interrupted" || len(report.Steps) != 1 || report.Steps[0].Status != "skipped" {
		t.Fatalf("RunScenario = %+v, %v, want interrupted scenario with skipped step", report, err)
	}
}

func TestScenarioDeferredCleanupFailureReachesEnclosingIncludes(t *testing.T) {
	firstErr := errors.New("first cleanup failed")
	secondErr := errors.New("second cleanup failed")
	registry := &module.Registry{}
	registry.Register(func() module.Generator { return &mockGen{name: "first", cleanupErr: firstErr} })
	registry.Register(func() module.Generator { return &mockGen{name: "second", cleanupErr: secondErr} })
	registry.Register(func() module.Generator { return &mockGen{name: "next"} })
	dir := t.TempDir()
	writeScenarioFile(t, dir, "leaf.yaml", `version: 1
name: leaf
steps:
  - module: first
`)
	writeScenarioFile(t, dir, "middle.yaml", `version: 1
name: middle
steps:
  - include: leaf.yaml
  - module: second
`)
	path := writeScenarioFile(t, dir, "root.yaml", `version: 1
name: root
steps:
  - include: middle.yaml
  - module: next
`)
	report, err := runner.RunScenario(context.Background(), path, discardEvent, runner.Options{Registry: registry})
	if !errors.Is(err, firstErr) || !errors.Is(err, secondErr) {
		t.Fatalf("RunScenario error = %v, want both cleanup errors", err)
	}
	wantOrder := "[second] cleanup: second cleanup failed\n[first] cleanup: first cleanup failed"
	if err.Error() != wantOrder || report.Error != wantOrder {
		t.Errorf("cleanup errors = %q, report error = %q, want %q", err, report.Error, wantOrder)
	}
	if report.Status != "failed" || len(report.Steps) != 2 || report.Steps[1].Status != "passed" {
		t.Fatalf("root report = %+v, want failed root with passing next step", report)
	}
	middle := report.Steps[0]
	if middle.Status != "failed" || !strings.Contains(middle.Error, firstErr.Error()) || !strings.Contains(middle.Error, secondErr.Error()) || len(middle.Steps) != 2 {
		t.Fatalf("middle include = %+v, want both cleanup failures", middle)
	}
	leaf := middle.Steps[0]
	if leaf.Status != "failed" || !strings.Contains(leaf.Error, firstErr.Error()) || len(leaf.Steps) != 1 {
		t.Fatalf("leaf include = %+v, want first cleanup failure", leaf)
	}
	first := leaf.Steps[0]
	if first.Status != "failed" || first.CleanupStatus != "error" || first.CleanupError != firstErr.Error() {
		t.Errorf("first step = %+v, want recorded cleanup failure", first)
	}
}

func TestScenarioErrorsRetainExecutionOrder(t *testing.T) {
	firstErr := errors.New("first prereq failed")
	secondErr := errors.New("second prereq failed")
	registry := &module.Registry{}
	registry.Register(func() module.Generator { return &mockGen{name: "first", prereqErr: firstErr} })
	registry.Register(func() module.Generator { return &mockGen{name: "second", prereqErr: secondErr} })
	path := writeScenarioFile(t, t.TempDir(), "errors.yaml", `version: 1
name: ordered failures
steps:
  - id: a
    module: first
    on_error: continue
  - id: b
    module: second
`)
	report, err := runner.RunScenario(context.Background(), path, discardEvent, runner.Options{Registry: registry})
	if !errors.Is(err, firstErr) || !errors.Is(err, secondErr) {
		t.Fatalf("RunScenario error = %v, want both prerequisite errors", err)
	}
	want := "a: [first] prereqs: first prereq failed\nb: [second] prereqs: second prereq failed"
	if err.Error() != want || report.Error != want {
		t.Errorf("execution errors = %q, report error = %q, want %q", err, report.Error, want)
	}
}

func BenchmarkScenarioFailedPrereqs(b *testing.B) {
	// Keep per-step diagnostics out of the benchmark output and timing.
	discard, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		b.Fatal(err)
	}
	previous := os.Stderr
	os.Stderr = discard
	b.Cleanup(func() {
		os.Stderr = previous
		_ = discard.Close()
	})

	prereqErr := errors.New("prerequisite failed")
	registry := &module.Registry{}
	registry.Register(func() module.Generator { return &mockGen{name: "unavailable", prereqErr: prereqErr} })
	for _, count := range []int{250, 500, 1000} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			path := filepath.Join(b.TempDir(), "scenario.yaml")
			body := "version: 1\nname: prerequisite failures\nsteps:\n" + strings.Repeat("  - module: unavailable\n    on_error: continue\n", count)
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				b.Fatal(err)
			}
			prepared, err := runner.PrepareScenario(path, nil, registry)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				report, err := prepared.Run(context.Background(), discardEvent, runner.Options{})
				if !errors.Is(err, prereqErr) || report.Status != "failed" || len(report.Steps) != count {
					b.Fatalf("run result = %q, %d steps, %v", report.Status, len(report.Steps), err)
				}
			}
		})
	}
}
