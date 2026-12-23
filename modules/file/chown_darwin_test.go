//go:build darwin

package file

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xv1n/macnoise/pkg/module"
)

func testAlternateGroup(t *testing.T) int {
	t.Helper()
	group, err := alternateGroup(os.Getgid())
	if err != nil {
		t.Skip(err)
	}
	return group
}

func TestFileChownChangesOwnedDecoyGroup(t *testing.T) {
	base := t.TempDir()
	neighbor := filepath.Join(base, "neighbor.txt")
	if err := os.WriteFile(neighbor, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	gen := &fileChown{}
	ctx, outputs := outputContext()
	var events []module.TelemetryEvent
	if err := gen.Generate(ctx, module.Params{"base_dir": base, "gid": testAlternateGroup(t)}, func(ev module.TelemetryEvent) error {
		events = append(events, ev)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Outcome != module.OutcomeExecuted || events[0].EventType != "file_chown" {
		t.Fatalf("events = %+v", events)
	}
	path, ok := outputs["path"].(string)
	if !ok || path == neighbor || filepath.Dir(filepath.Dir(path)) != base {
		t.Fatalf("path output = %#v", outputs["path"])
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	uid, gid, err := ownerIDs(info)
	if err != nil || uid != os.Getuid() || gid != testAlternateGroup(t) || events[0].Details["old_gid"] == events[0].Details["new_gid"] {
		t.Fatalf("observed owner = %d:%d, details = %+v, err = %v", uid, gid, events[0].Details, err)
	}
	if err := gen.Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("decoy remains: %v", err)
	}
	if data, err := os.ReadFile(neighbor); err != nil || string(data) != "keep" {
		t.Fatalf("neighbor changed: %q, %v", data, err)
	}
}

func TestFileChownDeniedOwnerChange(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires an unprivileged user")
	}
	gen := &fileChown{}
	ctx, _ := outputContext()
	var event module.TelemetryEvent
	err := gen.Generate(ctx, module.Params{"base_dir": t.TempDir(), "uid": 0}, func(ev module.TelemetryEvent) error {
		event = ev
		return nil
	})
	if err != nil || event.Outcome != module.OutcomeDenied || event.EventType != "file_chown" || event.Details["requested_uid"] != 0 {
		t.Fatalf("Generate = %v, event = %+v; want denied ownership change", err, event)
	}
	if err := gen.Cleanup(context.Background()); err != nil {
		t.Fatalf("cleanup after denial: %v", err)
	}
}

func TestFileChownNoOpEmitsNoAttributeChange(t *testing.T) {
	gen := &fileChown{}
	ctx, outputs := outputContext()
	var events []module.TelemetryEvent
	if err := gen.Generate(ctx, module.Params{"base_dir": t.TempDir(), "uid": os.Getuid(), "gid": -1}, func(ev module.TelemetryEvent) error {
		events = append(events, ev)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(events) != 0 {
		t.Fatalf("unchanged ownership emitted file telemetry: %+v", events)
	}
	path, ok := outputs["path"].(string)
	if !ok || path == "" {
		t.Fatalf("path output = %#v", outputs["path"])
	}
	if err := gen.Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("decoy remains after cleanup: %v", err)
	}
}

func TestFileChownCleanupPreservesLaterOwnershipChange(t *testing.T) {
	gen := &fileChown{}
	ctx, outputs := outputContext()
	if err := gen.Generate(ctx, module.Params{"base_dir": t.TempDir(), "gid": testAlternateGroup(t)}, noopEmit); err != nil {
		t.Fatal(err)
	}
	path := outputs["path"].(string)
	if err := os.Chown(path, -1, os.Getgid()); err != nil {
		t.Fatal(err)
	}
	if err := gen.Cleanup(context.Background()); err == nil || !strings.Contains(err.Error(), "cleanup conflict") {
		t.Fatalf("Cleanup = %v, want ownership conflict", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("later-owned file was removed: %v", err)
	}
}

func TestFileChownRejectsInvalidIDsBeforeCreation(t *testing.T) {
	base := filepath.Join(t.TempDir(), "absent")
	gen := &fileChown{}
	if err := gen.Generate(context.Background(), module.Params{"base_dir": base, "gid": -2}, noopEmit); err == nil {
		t.Fatal("accepted invalid group ID")
	}
	if _, err := os.Stat(base); !os.IsNotExist(err) {
		t.Fatalf("invalid ID created directory: %v", err)
	}
	if err := gen.Cleanup(context.Background()); err != nil {
		t.Fatalf("cleanup before creation: %v", err)
	}
}
