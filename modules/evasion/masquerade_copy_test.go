package evasion

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xv1n/macnoise/pkg/module"
)

func TestCopyExecutable_CopiesContentAndIsExecutable(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	dst := filepath.Join(dir, "dst")
	if err := os.WriteFile(src, []byte("test executable"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := copyExecutable(src, dst); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(dst); err != nil || string(got) != "test executable" {
		t.Fatalf("copied content = %q, error = %v", got, err)
	}
	if info, err := os.Stat(dst); err != nil || (os.PathSeparator == '/' && info.Mode().Perm()&0o111 == 0) {
		t.Fatalf("copied file is not executable: info=%v err=%v", info, err)
	}
}

func TestMasqueradeCopyPublishesExactExecutablePath(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "source")
	if err := os.WriteFile(source, []byte("test executable"), 0o755); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(dir, "stage")
	ctx := module.ContextWithRunID(context.Background(), "copyrun")
	var published string
	ctx = module.ContextWithOutputSink(ctx, func(name string, value any) error {
		if name != "path" {
			t.Errorf("unexpected output %s", name)
		}
		published, _ = value.(string)
		return nil
	})
	var events []module.TelemetryEvent
	g := &evadeMasqueradeCopy{}
	err := g.Generate(ctx, module.Params{"stage_dir": base, "source_binary": source, "masquerade_name": "com.apple.WindowServer"}, func(ev module.TelemetryEvent) error {
		events = append(events, ev)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(base+"_copyrun", "com.apple.WindowServer")
	if published != want || len(events) != 1 || events[0].EventType != "masquerade_copy" || events[0].Outcome != module.OutcomeExecuted || events[0].Subject.File == nil || events[0].Subject.File.Path != want {
		t.Fatalf("path = %q, events = %+v, want copied path %q", published, events, want)
	}
	if len(events[0].MITRE) != 2 || events[0].MITRE[0].SubTech != ".003" || events[0].MITRE[1].SubTech != ".005" {
		t.Errorf("MITRE = %+v, want both masquerading techniques", events[0].MITRE)
	}
	if err := g.Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(want); !os.IsNotExist(err) {
		t.Errorf("owned copy survived cleanup: %v", err)
	}
}

func TestMasqueradeCopyRejectsEscapingName(t *testing.T) {
	dir := t.TempDir()
	stage := filepath.Join(dir, "stage")
	outside := filepath.Join(dir, "outside")
	if err := os.WriteFile(outside, []byte("keep"), 0o755); err != nil {
		t.Fatal(err)
	}
	params := module.Params{"stage_dir": stage, "source_binary": outside, "masquerade_name": "../outside"}
	if err := (&evadeMasqueradeCopy{}).Generate(context.Background(), params, discardMasqueradeEvent); err == nil {
		t.Fatal("Generate accepted escaping name")
	}
	if _, err := os.Stat(stage); !os.IsNotExist(err) {
		t.Errorf("invalid name created stage: %v", err)
	}
	if data, err := os.ReadFile(outside); err != nil || string(data) != "keep" {
		t.Fatalf("outside file changed: data=%q err=%v", data, err)
	}
}

func TestMasqueradeCopyMissingSourceHasNoTechnique(t *testing.T) {
	g := &evadeMasqueradeCopy{}
	var events []module.TelemetryEvent
	err := g.Generate(context.Background(), module.Params{
		"stage_dir": filepath.Join(t.TempDir(), "stage"), "source_binary": filepath.Join(t.TempDir(), "missing"),
	}, func(ev module.TelemetryEvent) error { events = append(events, ev); return nil })
	if err == nil || len(events) != 1 || events[0].Outcome != module.OutcomeIndeterminate || len(events[0].MITRE) != 0 {
		t.Fatalf("error = %v, events = %+v", err, events)
	}
	if err := g.Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestMasqueradeCopyNeverOverwritesAndPreservesUnrelatedFiles(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "source")
	stage := filepath.Join(dir, "stage")
	if err := os.WriteFile(source, []byte("source"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(stage, 0o755); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(stage, "com.apple.WindowServer")
	if err := os.WriteFile(destination, []byte("keep"), 0o755); err != nil {
		t.Fatal(err)
	}
	g := &evadeMasqueradeCopy{}
	var events []module.TelemetryEvent
	err := g.Generate(context.Background(), module.Params{"stage_dir": stage, "source_binary": source}, func(ev module.TelemetryEvent) error {
		events = append(events, ev)
		return nil
	})
	if err == nil || len(events) != 1 || events[0].Outcome != module.OutcomeError || len(events[0].MITRE) != 0 {
		t.Fatalf("error = %v, events = %+v", err, events)
	}
	if err := g.Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(destination); err != nil || string(data) != "keep" {
		t.Fatalf("existing destination changed: data=%q err=%v", data, err)
	}
}

func TestMasqueradeCopyDestinationPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission denial requires a nonroot user")
	}
	dir := t.TempDir()
	source := filepath.Join(dir, "source")
	stage := filepath.Join(dir, "stage")
	if err := os.WriteFile(source, []byte("source"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(stage, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(stage, 0o700) })
	g := &evadeMasqueradeCopy{}
	var events []module.TelemetryEvent
	err := g.Generate(context.Background(), module.Params{"stage_dir": stage, "source_binary": source}, func(ev module.TelemetryEvent) error {
		events = append(events, ev)
		return nil
	})
	if err == nil || len(events) != 1 || events[0].Outcome != module.OutcomeDenied || len(events[0].MITRE) != 0 {
		t.Fatalf("error = %v, events = %+v", err, events)
	}
	if err := g.Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestMasqueradeCopyCleanupRefusesChangedDestination(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "source")
	stage := filepath.Join(dir, "stage")
	if err := os.WriteFile(source, []byte("source"), 0o755); err != nil {
		t.Fatal(err)
	}
	g := &evadeMasqueradeCopy{}
	ctx := module.ContextWithOutputSink(context.Background(), func(string, any) error { return nil })
	if err := g.Generate(ctx, module.Params{"stage_dir": stage, "source_binary": source}, discardMasqueradeEvent); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(stage, defaultMasqueradeName)
	if err := os.WriteFile(destination, []byte("changed"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := g.Cleanup(context.Background()); err == nil || !strings.Contains(err.Error(), "cleanup conflict") {
		t.Fatalf("Cleanup = %v, want conflict", err)
	}
	if data, err := os.ReadFile(destination); err != nil || string(data) != "changed" {
		t.Fatalf("changed destination was not preserved: data=%q err=%v", data, err)
	}
}

func discardMasqueradeEvent(module.TelemetryEvent) error { return nil }
