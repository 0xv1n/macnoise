//go:build integration && darwin

package process

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/0xv1n/macnoise/pkg/module"
)

// Exercises the real xattr/spctl path on macOS: the module must create its
// test file, set and remove the quarantine xattr, and check Gatekeeper status,
// folding the run ID into the tagged file path.
func TestGatekeeperGenerate_FullCycle(t *testing.T) {
	target := filepath.Join(t.TempDir(), "gk_target")

	var events []module.TelemetryEvent
	emit := captureProcessEvents(&events)
	p := &procGatekeeper{}
	ctx := module.ContextWithRunID(context.Background(), "gkrun7")
	if err := p.Generate(ctx, module.Params{"target_path": target}, emit); err != nil {
		t.Fatalf("Generate: %v", err)
	}
	t.Cleanup(func() { _ = p.Cleanup(context.Background()) })

	byType := map[string]module.TelemetryEvent{}
	for _, ev := range events {
		byType[ev.EventType] = ev
	}

	for _, et := range []string{"xattr_quarantine_set", "xattr_quarantine_remove", "spctl_status_check"} {
		if _, ok := byType[et]; !ok {
			t.Errorf("missing expected event %q; got %v", et, events)
		}
	}

	set := byType["xattr_quarantine_set"]
	if set.Outcome != module.OutcomeExecuted {
		t.Fatalf("quarantine set failed: %s", set.Message)
	}
	if byType["xattr_quarantine_remove"].Outcome != module.OutcomeExecuted {
		t.Errorf("quarantine remove failed: %s", byType["xattr_quarantine_remove"].Message)
	}
	if pid := byType["spctl_status_check"].Subject.Process.PID; pid <= 0 {
		t.Errorf("spctl process PID = %d, want launched child PID", pid)
	}
	// The run ID must ride on the tagged file path.
	if path, _ := set.Details["path"].(string); filepath.Base(path) != "gk_target_gkrun7" {
		t.Errorf("set event path = %q, want base gk_target_gkrun7", path)
	}
}

func TestGatekeeperMissingSpctlIsError(t *testing.T) {
	binDir := t.TempDir()
	if err := os.Symlink("/usr/bin/xattr", filepath.Join(binDir, "xattr")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir)
	gen := &procGatekeeper{}
	t.Cleanup(func() { _ = gen.Cleanup(context.Background()) })
	var events []module.TelemetryEvent
	err := gen.Generate(context.Background(), module.Params{"target_path": filepath.Join(t.TempDir(), "target")}, captureProcessEvents(&events))
	if err == nil || len(events) != 3 || events[2].EventType != "spctl_status_check" || events[2].Outcome != module.OutcomeError || events[2].Subject.Process.PID != 0 {
		t.Fatalf("Generate = %v, events = %+v; want spctl launch error", err, events)
	}
}

func TestGatekeeperMissingXattrStopsWithError(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	gen := &procGatekeeper{}
	t.Cleanup(func() { _ = gen.Cleanup(context.Background()) })
	var events []module.TelemetryEvent
	err := gen.Generate(context.Background(), module.Params{"target_path": filepath.Join(t.TempDir(), "target")}, captureProcessEvents(&events))
	if err == nil || len(events) != 1 || events[0].EventType != "xattr_quarantine_set" || events[0].Outcome != module.OutcomeError {
		t.Fatalf("Generate = %v, events = %+v; want xattr launch error without later actions", err, events)
	}
}

func TestGatekeeperFailedXattrRemovalStopsWithError(t *testing.T) {
	binDir := t.TempDir()
	xattr := "#!/bin/sh\nif [ \"$1\" = \"-d\" ]; then exit 1; fi\nexec /usr/bin/xattr \"$@\"\n"
	if err := os.WriteFile(filepath.Join(binDir, "xattr"), []byte(xattr), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir)
	gen := &procGatekeeper{}
	t.Cleanup(func() { _ = gen.Cleanup(context.Background()) })
	var events []module.TelemetryEvent
	err := gen.Generate(context.Background(), module.Params{"target_path": filepath.Join(t.TempDir(), "target")}, captureProcessEvents(&events))
	if err == nil || len(events) != 2 || events[1].EventType != "xattr_quarantine_remove" || events[1].Outcome != module.OutcomeError {
		t.Fatalf("Generate = %v, events = %+v; want removal error without later actions", err, events)
	}
}
