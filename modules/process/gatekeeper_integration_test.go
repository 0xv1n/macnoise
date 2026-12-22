//go:build integration && darwin

package process

import (
	"context"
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
