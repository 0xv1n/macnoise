//go:build integration && darwin

package file

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xv1n/macnoise/internal/runner"
	"github.com/0xv1n/macnoise/pkg/module"
)

func TestQuarantineSetRemoveUsesLiteralTarget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "decoy")
	if err := os.WriteFile(path, []byte("decoy"), 0o600); err != nil {
		t.Fatal(err)
	}
	params := module.Params{"target_path": path}
	set := &fileQuarantineSet{}
	remove := &fileQuarantineRemove{}
	var events []module.TelemetryEvent
	emit := func(ev module.TelemetryEvent) error { events = append(events, ev); return nil }
	ctx, outputs := outputContext()
	ctx = module.ContextWithRunID(ctx, "gatekeeper7")
	if err := set.Generate(ctx, params, emit); err != nil {
		t.Fatal(err)
	}
	if outputs["path"] != path {
		t.Fatalf("set path output = %v, want %s", outputs["path"], path)
	}
	value, err := exec.Command("xattr", "-p", quarantineXattr, path).Output()
	if err != nil || !strings.Contains(string(value), "macnoise-gatekeeper7") {
		t.Fatalf("quarantine value = %q, err = %v", value, err)
	}
	if err := remove.Generate(ctx, params, emit); err != nil {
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
	if err := remove.Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := exec.Command("xattr", "-p", quarantineXattr, path).Output(); err != nil {
		t.Fatalf("remove cleanup did not restore the set value: %v", err)
	}
	if err := set.Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := exec.Command("xattr", "-p", quarantineXattr, path).Output(); err == nil {
		t.Fatal("set cleanup did not restore the absent attribute")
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

func TestQuarantineWriteLaunchFailureAfterInspectionEmitsNoAttempt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "decoy")
	if err := os.WriteFile(path, []byte("decoy"), 0o600); err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	tool := filepath.Join(binDir, "xattr")
	if err := os.WriteFile(tool, []byte("#!/bin/sh\n/bin/rm \"$0\"\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	originalPath := os.Getenv("PATH")
	t.Setenv("PATH", binDir)
	set := &fileQuarantineSet{}
	var events []module.TelemetryEvent
	err := set.Generate(context.Background(), module.Params{"target_path": path}, func(ev module.TelemetryEvent) error {
		events = append(events, ev)
		return nil
	})
	if err == nil || len(events) != 0 {
		t.Fatalf("unlaunched xattr write emitted an attempt: err=%v events=%+v", err, events)
	}
	t.Setenv("PATH", originalPath)
	if err := set.Cleanup(context.Background()); err != nil {
		t.Fatalf("cleanup after no write: %v", err)
	}
}

func TestQuarantineRemoveAbsentReportsNoChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "decoy")
	if err := os.WriteFile(path, []byte("decoy"), 0o600); err != nil {
		t.Fatal(err)
	}
	var events []module.TelemetryEvent
	err := runner.RunSingle(context.Background(), &fileQuarantineRemove{}, module.Params{"target_path": path}, func(ev module.TelemetryEvent) error {
		events = append(events, ev)
		return nil
	}, runner.Options{})
	if err != nil || len(events) != 1 || events[0].EventType != "xattr_quarantine_check" || events[0].Outcome != module.OutcomeIndeterminate || len(events[0].MITRE) != 0 || events[0].Details["changed"] != false {
		t.Fatalf("absent xattr was reported as a removal: err = %v, events = %+v", err, events)
	}
}

func TestQuarantineSetMissingTargetEmitsNoAttempt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing")
	var events []module.TelemetryEvent
	err := (&fileQuarantineSet{}).Generate(context.Background(), module.Params{"target_path": path}, func(ev module.TelemetryEvent) error {
		events = append(events, ev)
		return nil
	})
	if err == nil || len(events) != 0 {
		t.Fatalf("missing target emitted an xattr attempt: err = %v, events = %+v", err, events)
	}
}

func TestQuarantineCleanupRestoresPriorBinaryValue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "decoy")
	if err := os.WriteFile(path, []byte("decoy"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("xattr", "-w", "-x", quarantineXattr, "41420043", path).CombinedOutput(); err != nil {
		t.Fatalf("seed quarantine xattr: %v: %s", err, out)
	}
	for _, gen := range []module.Generator{&fileQuarantineSet{}, &fileQuarantineRemove{}} {
		ctx, _ := outputContext()
		if err := gen.Generate(ctx, module.Params{"target_path": path}, func(module.TelemetryEvent) error { return nil }); err != nil {
			t.Fatalf("%s: %v", gen.Info().Name, err)
		}
		if err := gen.Cleanup(context.Background()); err != nil {
			t.Fatalf("%s cleanup: %v", gen.Info().Name, err)
		}
		out, err := exec.Command("xattr", "-p", "-x", quarantineXattr, path).Output()
		if err != nil || strings.ToLower(strings.Join(strings.Fields(string(out)), "")) != "41420043" {
			t.Fatalf("%s did not restore prior bytes: %q, %v", gen.Info().Name, out, err)
		}
	}
}

func TestQuarantineCleanupPreservesLaterAttributeChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "decoy")
	if err := os.WriteFile(path, []byte("decoy"), 0o600); err != nil {
		t.Fatal(err)
	}
	set := &fileQuarantineSet{}
	ctx, _ := outputContext()
	if err := set.Generate(ctx, module.Params{"target_path": path}, func(module.TelemetryEvent) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("xattr", "-w", quarantineXattr, "later-writer", path).CombinedOutput(); err != nil {
		t.Fatalf("change quarantine xattr: %v: %s", err, out)
	}
	if err := set.Cleanup(context.Background()); err == nil || !strings.Contains(err.Error(), "cleanup conflict") {
		t.Fatalf("cleanup = %v, want conflict", err)
	}
	if out, err := exec.Command("xattr", "-p", quarantineXattr, path).Output(); err != nil || strings.TrimSpace(string(out)) != "later-writer" {
		t.Fatalf("later attribute change lost: %q, %v", out, err)
	}
}

func TestQuarantineCleanupPreservesReplacementFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "decoy")
	if err := os.WriteFile(path, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	set := &fileQuarantineSet{}
	ctx, _ := outputContext()
	if err := set.Generate(ctx, module.Params{"target_path": path}, func(module.TelemetryEvent) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("replacement"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := set.Cleanup(context.Background()); err == nil || !strings.Contains(err.Error(), "cleanup conflict") {
		t.Fatalf("cleanup = %v, want identity conflict", err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "replacement" {
		t.Fatalf("replacement file changed: %q, %v", data, err)
	}
}
