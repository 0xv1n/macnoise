//go:build integration && darwin

package plistmod

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/0xv1n/macnoise/pkg/module"
	"howett.net/plist"
)

func TestPlistCreate_GenerateAndCleanup(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "test.plist")
	p := &plistCreate{}
	var events []module.TelemetryEvent
	emit := func(ev module.TelemetryEvent) error { events = append(events, ev); return nil }

	params := module.Params{"output_path": outPath, "bundle_id": "com.macnoise.integrationtest"}
	if err := p.Generate(context.Background(), params, emit); err != nil {
		t.Fatalf("Generate: %v", err)
	}

	f, err := os.Open(outPath)
	if err != nil {
		t.Fatalf("plist not created: %v", err)
	}
	defer f.Close()
	var decoded map[string]any
	if err := plist.NewDecoder(f).Decode(&decoded); err != nil {
		t.Fatalf("created file is not a valid plist: %v", err)
	}
	if decoded["CFBundleIdentifier"] != "com.macnoise.integrationtest" {
		t.Errorf("CFBundleIdentifier = %v, want com.macnoise.integrationtest", decoded["CFBundleIdentifier"])
	}

	var sawSuccess bool
	for _, ev := range events {
		if !slices.Contains(p.Info().EventTypes, ev.EventType) {
			t.Errorf("emitted event type %q is not declared", ev.EventType)
		}
		if ev.EventType == "plist_create" && ev.Outcome == module.OutcomeExecuted {
			sawSuccess = true
			if len(ev.MITRE) != 0 {
				t.Errorf("bundle plist event claims ATT&CK techniques: %+v", ev.MITRE)
			}
		}
	}
	if !sawSuccess {
		t.Error("expected a successful plist_create event")
	}

	if err := p.Cleanup(context.Background()); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if _, err := os.Stat(outPath); !os.IsNotExist(err) {
		t.Errorf("expected plist to be removed after Cleanup, stat err = %v", err)
	}
}

func TestPlistCreate_LaunchAgentMode(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "agent.plist")
	p := &plistCreate{}
	var events []module.TelemetryEvent
	emit := func(ev module.TelemetryEvent) error {
		events = append(events, ev)
		return nil
	}

	params := module.Params{
		"output_path": outPath,
		"mode":        "launchagent",
		"label":       "com.macnoise.integrationtest.agent",
		"program":     "/usr/bin/true",
	}
	if err := p.Generate(context.Background(), params, emit); err != nil {
		t.Fatalf("Generate: %v", err)
	}
	defer p.Cleanup(context.Background()) //nolint:errcheck

	f, err := os.Open(outPath)
	if err != nil {
		t.Fatalf("plist not created: %v", err)
	}
	defer f.Close()
	var decoded map[string]any
	if err := plist.NewDecoder(f).Decode(&decoded); err != nil {
		t.Fatalf("created file is not a valid plist: %v", err)
	}
	if decoded["Label"] != "com.macnoise.integrationtest.agent" {
		t.Errorf("Label = %v, want com.macnoise.integrationtest.agent", decoded["Label"])
	}
	if decoded["RunAtLoad"] != true {
		t.Errorf("RunAtLoad = %v, want true", decoded["RunAtLoad"])
	}
	if len(events) != 1 || events[0].EventType != "plist_create_launchagent" {
		t.Fatalf("events = %+v, want plist_create_launchagent", events)
	}
	if !slices.Contains(p.Info().EventTypes, events[0].EventType) {
		t.Fatalf("emitted event type %q is not declared", events[0].EventType)
	}
	if len(events[0].MITRE) != 0 {
		t.Fatalf("uninstalled LaunchAgent plist claims ATT&CK techniques: %+v", events[0].MITRE)
	}
}
