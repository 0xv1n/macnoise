package file

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xv1n/macnoise/pkg/module"
)

func TestFileReadPublishesOnlySuccessfulLiteralPaths(t *testing.T) {
	existing := filepath.Join(t.TempDir(), "literal.txt")
	writeTestFile(t, existing, "payload")
	missing := filepath.Join(t.TempDir(), "missing.txt")
	ctx, outputs := outputContext()
	var events []module.TelemetryEvent
	if err := (&fileRead{}).Generate(ctx, module.Params{"paths": []string{existing, missing}}, func(ev module.TelemetryEvent) error {
		events = append(events, ev)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	paths, ok := outputs["paths"].([]string)
	if !ok || len(paths) != 1 || paths[0] != existing {
		t.Fatalf("paths = %#v, want only %s", outputs["paths"], existing)
	}
	if len(events) != 2 || events[0].Outcome != module.OutcomeExecuted || events[1].Outcome != module.OutcomeIndeterminate {
		t.Fatalf("events = %+v", events)
	}
	if len(events[1].MITRE) != 0 {
		t.Errorf("absent file probe claims ATT&CK techniques: %+v", events[1].MITRE)
	}
}

func TestFileCopyCleanupRefusesLaterChanges(t *testing.T) {
	source := filepath.Join(t.TempDir(), "source.txt")
	writeTestFile(t, source, "original")
	destinationDir := filepath.Join(t.TempDir(), "stage")
	ctx, outputs := outputContext()
	f := &fileCopy{}
	var events []module.TelemetryEvent
	if err := f.Generate(ctx, module.Params{"source_paths": []string{source}, "destination_dir": destinationDir}, func(ev module.TelemetryEvent) error {
		events = append(events, ev)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || len(events[0].MITRE) != 1 || events[0].MITRE[0].Technique != "T1005" ||
		len(events[1].MITRE) != 1 || events[1].MITRE[0].Technique != "T1074" || events[1].MITRE[0].SubTech != ".001" {
		t.Fatalf("read/copy MITRE = %+v / %+v", events[0].MITRE, events[1].MITRE)
	}
	copied := outputs["paths"].([]string)[0]
	if err := os.WriteFile(copied, []byte("later change"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.Cleanup(context.Background()); err == nil || !strings.Contains(err.Error(), "cleanup conflict") {
		t.Fatalf("Cleanup = %v, want conflict", err)
	}
	if data, err := os.ReadFile(copied); err != nil || string(data) != "later change" {
		t.Fatalf("later change was not preserved: data=%q err=%v", data, err)
	}
}

func TestFileCopyAbsentSourceHasNoTechnique(t *testing.T) {
	for _, tt := range []struct {
		name string
		path string
	}{
		{name: "missing", path: filepath.Join(t.TempDir(), "missing.txt")},
		{name: "directory", path: t.TempDir()},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := &fileCopy{}
			ctx, _ := outputContext()
			var events []module.TelemetryEvent
			err := f.Generate(ctx, module.Params{
				"source_paths":    []string{tt.path},
				"destination_dir": filepath.Join(t.TempDir(), "stage"),
			}, func(ev module.TelemetryEvent) error {
				events = append(events, ev)
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(events) != 1 || events[0].EventType != "file_read" || events[0].Outcome != module.OutcomeIndeterminate || len(events[0].MITRE) != 0 {
				t.Fatalf("events = %+v, want unclaimed source probe", events)
			}
			if err := f.Cleanup(context.Background()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestFileCopyNeverOverwritesDestination(t *testing.T) {
	source := filepath.Join(t.TempDir(), "same.txt")
	writeTestFile(t, source, "source")
	destinationDir := t.TempDir()
	destination := filepath.Join(destinationDir, "same.txt")
	writeTestFile(t, destination, "preexisting")
	ctx, _ := outputContext()
	f := &fileCopy{}
	if err := f.Generate(ctx, module.Params{"source_paths": []string{source}, "destination_dir": destinationDir}, noopEmit); err == nil {
		t.Fatal("Generate overwrote an existing destination")
	}
	if err := f.Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(destination); err != nil || string(data) != "preexisting" {
		t.Fatalf("destination changed: data=%q err=%v", data, err)
	}
}
