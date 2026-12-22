//go:build integration && darwin

package service

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/0xv1n/macnoise/pkg/module"
	"howett.net/plist"
)

func captureServiceEvents(events *[]module.TelemetryEvent) module.EventEmitter {
	return func(ev module.TelemetryEvent) error {
		*events = append(*events, ev)
		return nil
	}
}

func discardServiceEvent(module.TelemetryEvent) error { return nil }

func TestSvcLaunchDaemon_PrereqRequiresRoot(t *testing.T) {
	s := &svcLaunchDaemon{}
	err := s.CheckPrereqs(context.Background(), nil)
	if os.Getuid() == 0 {
		if err != nil {
			t.Errorf("CheckPrereqs as root: %v, want nil", err)
		}
		return
	}
	if err == nil {
		t.Error("CheckPrereqs must reject a non-root process, this gate is what keeps Generate from writing to /Library/LaunchDaemons")
	}
}

// Writes to /Library/LaunchDaemons, so this only runs under sudo. CI runs the
// integration job as the unprivileged runner user, which means this module's
// Generate/Cleanup cycle is exercised only when someone runs the suite as root
// on a real Mac.
func TestSvcLaunchDaemon_GenerateAndCleanup(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("requires root: writes to /Library/LaunchDaemons")
	}

	const label = "com.macnoise.integrationtest.daemon"
	plistPath := filepath.Join("/Library/LaunchDaemons", label+".plist")
	t.Cleanup(func() { _ = os.Remove(plistPath) })

	s := &svcLaunchDaemon{}
	var events []module.TelemetryEvent
	emit := captureServiceEvents(&events)

	params := module.Params{"label": label, "program": "/usr/bin/true"}
	generateErr := s.Generate(context.Background(), params, emit)

	f, err := os.Open(plistPath)
	if err != nil {
		t.Fatalf("LaunchDaemon plist not created: %v", err)
	}
	var decoded map[string]any
	decodeErr := plist.NewDecoder(f).Decode(&decoded)
	_ = f.Close()
	if decodeErr != nil {
		t.Fatalf("created file is not a valid plist: %v", decodeErr)
	}
	if decoded["Label"] != label {
		t.Errorf("Label = %v, want %v", decoded["Label"], label)
	}

	var sawCreate bool
	for _, ev := range events {
		if ev.EventType == "launchdaemon_create" && ev.Outcome == module.OutcomeExecuted {
			sawCreate = true
		}
	}
	if !sawCreate {
		t.Error("expected a successful launchdaemon_create event")
	}
	var loadEvent *module.TelemetryEvent
	for i := range events {
		if events[i].EventType == "launchdaemon_load" {
			loadEvent = &events[i]
		}
	}
	if loadEvent == nil {
		t.Fatalf("missing launchdaemon_load event: %+v", events)
	}
	if (loadEvent.Outcome == module.OutcomeError) != (generateErr != nil) {
		t.Fatalf("Generate = %v, load outcome = %s; they must agree", generateErr, loadEvent.Outcome)
	}

	if err := s.Cleanup(context.Background()); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if _, err := os.Stat(plistPath); !os.IsNotExist(err) {
		t.Errorf("expected plist to be removed after Cleanup, stat err = %v", err)
	}
}

func TestSvcLaunchDaemon_BootstrapFailure(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("requires root: writes to /Library/LaunchDaemons")
	}
	fakeLaunchctlFailure(t)
	label := fmt.Sprintf("com.macnoise.integrationtest.daemon-bootstrap-failure.%d.%d", os.Getpid(), time.Now().UnixNano())
	plistPath := filepath.Join("/Library/LaunchDaemons", label+".plist")
	s := &svcLaunchDaemon{}
	t.Cleanup(func() {
		_ = s.Cleanup(context.Background())
	})
	var events []module.TelemetryEvent
	err := s.Generate(context.Background(), module.Params{"label": label}, captureServiceEvents(&events))
	if err == nil {
		t.Fatal("Generate succeeded after launchctl bootstrap failed")
	}
	if len(events) != 2 || events[0].Outcome != module.OutcomeExecuted ||
		events[1].EventType != "launchdaemon_load" || events[1].Outcome != module.OutcomeError || events[1].Error == "" {
		t.Fatalf("events = %+v, want plist creation then bootstrap error", events)
	}
	if _, err := os.Stat(plistPath); err != nil {
		t.Fatalf("plist should exist until cleanup: %v", err)
	}
	if err := s.Cleanup(context.Background()); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if _, err := os.Stat(plistPath); !os.IsNotExist(err) {
		t.Fatalf("plist remains after cleanup: %v", err)
	}
}
