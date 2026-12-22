//go:build integration && darwin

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

func TestQuarantineSetRemoveUsesLiteralTarget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "decoy")
	if err := os.WriteFile(path, []byte("decoy"), 0o600); err != nil {
		t.Fatal(err)
	}
	params := module.Params{"target_path": path}
	var events []module.TelemetryEvent
	emit := func(ev module.TelemetryEvent) error { events = append(events, ev); return nil }
	ctx, outputs := outputContext()
	ctx = module.ContextWithRunID(ctx, "gatekeeper7")
	if err := (&fileQuarantineSet{}).Generate(ctx, params, emit); err != nil {
		t.Fatal(err)
	}
	if outputs["path"] != path {
		t.Fatalf("set path output = %v, want %s", outputs["path"], path)
	}
	value, err := exec.Command("xattr", "-p", quarantineXattr, path).Output()
	if err != nil || !strings.Contains(string(value), "macnoise-gatekeeper7") {
		t.Fatalf("quarantine value = %q, err = %v", value, err)
	}
	if err := (&fileQuarantineRemove{}).Generate(ctx, params, emit); err != nil {
		t.Fatal(err)
	}
	if outputs["path"] != path {
		t.Fatalf("remove path output = %v, want %s", outputs["path"], path)
	}
	if _, err := exec.Command("xattr", "-p", quarantineXattr, path).Output(); err == nil {
		t.Fatal("quarantine attribute remains after remove")
	}
	if len(events) != 2 || events[0].EventType != "xattr_quarantine_set" || events[1].EventType != "xattr_quarantine_remove" {
		t.Fatalf("events = %+v", events)
	}
	if events[0].Outcome != module.OutcomeExecuted || len(events[0].MITRE) != 0 || events[1].Outcome != module.OutcomeExecuted || len(events[1].MITRE) != 1 || events[1].MITRE[0].Technique != "T1553" {
		t.Fatalf("incorrect quarantine attribution: %+v", events)
	}
	if err := (&fileQuarantineRemove{}).Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("caller-owned file was removed: %v", err)
	}
}

func TestQuarantineToolLaunchFailureEmitsNoAttempt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "decoy")
	if err := os.WriteFile(path, []byte("decoy"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", t.TempDir())
	for _, gen := range []module.Generator{&fileQuarantineSet{}, &fileQuarantineRemove{}} {
		var events []module.TelemetryEvent
		err := gen.Generate(context.Background(), module.Params{"target_path": path}, func(ev module.TelemetryEvent) error {
			events = append(events, ev)
			return nil
		})
		if err == nil || len(events) != 0 {
			t.Fatalf("%s: err = %v, events = %+v", gen.Info().Name, err, events)
		}
	}
}

func TestQuarantineRemoveFailureReportsAttempt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "decoy")
	if err := os.WriteFile(path, []byte("decoy"), 0o600); err != nil {
		t.Fatal(err)
	}
	var events []module.TelemetryEvent
	err := (&fileQuarantineRemove{}).Generate(context.Background(), module.Params{"target_path": path}, func(ev module.TelemetryEvent) error {
		events = append(events, ev)
		return nil
	})
	if err == nil || len(events) != 1 || events[0].Outcome != module.OutcomeError || events[0].Error == "" {
		t.Fatalf("failed xattr attempt: err = %v, events = %+v", err, events)
	}
	if pid, ok := events[0].Details["pid"].(int); !ok || pid <= 0 {
		t.Fatalf("failed xattr event has no launched process PID: %+v", events[0])
	}
}

func TestQuarantineSetMissingTargetReportsToolError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing")
	var events []module.TelemetryEvent
	err := (&fileQuarantineSet{}).Generate(context.Background(), module.Params{"target_path": path}, func(ev module.TelemetryEvent) error {
		events = append(events, ev)
		return nil
	})
	if err == nil || len(events) != 1 || events[0].Outcome != module.OutcomeError || events[0].Error == "" || len(events[0].MITRE) != 0 {
		t.Fatalf("failed xattr set: err = %v, events = %+v", err, events)
	}
}
