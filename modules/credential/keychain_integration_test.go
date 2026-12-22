//go:build integration && darwin

package credential

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/0xv1n/macnoise/pkg/module"
)

func captureKeychainEvent(t *testing.T, gen module.Generator, params module.Params) (module.TelemetryEvent, error) {
	t.Helper()
	var events []module.TelemetryEvent
	err := gen.Generate(context.Background(), params, func(ev module.TelemetryEvent) error {
		events = append(events, ev)
		return nil
	})
	if len(events) != 1 {
		t.Fatalf("events = %+v, want exactly one", events)
	}
	return events[0], err
}

func installSecurityStub(t *testing.T, script string) {
	t.Helper()
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "security"), []byte("#!/bin/sh\n"+script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
}

func TestKeychainAbsentTargetDoesNotEmitAttempt(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent.keychain-db")
	for _, action := range []string{"unlock", "dump"} {
		t.Run(action, func(t *testing.T) {
			ev, err := captureKeychainEvent(t, &credKeychainAction{action: action}, module.Params{"keychain_path": missing})
			if err != nil || ev.EventType != "keychain_target_check" || ev.Outcome != module.OutcomeIndeterminate || len(ev.MITRE) != 0 {
				t.Fatalf("event = %+v, err = %v", ev, err)
			}
		})
	}
}

func TestKeychainNoConfiguredTargetDoesNotEmitAttempt(t *testing.T) {
	installSecurityStub(t, "exit 0\n")
	for _, action := range []string{"unlock", "dump"} {
		ev, err := captureKeychainEvent(t, &credKeychainAction{action: action}, nil)
		if err != nil || ev.EventType != "keychain_target_check" || ev.Outcome != module.OutcomeIndeterminate || len(ev.MITRE) != 0 {
			t.Fatalf("%s: event = %+v, err = %v", action, ev, err)
		}
	}
}

func TestKeychainDefaultResolutionDeniedDoesNotEmitAttempt(t *testing.T) {
	installSecurityStub(t, "case \"$1\" in\n  default-keychain) echo 'User interaction is not allowed.' >&2; exit 1;;\n  list-keychains) exit 0;;\nesac\n")
	ev, err := captureKeychainEvent(t, &credKeychainAction{action: "unlock"}, nil)
	if err != nil || ev.EventType != "keychain_target_check" || ev.Outcome != module.OutcomeDenied || len(ev.MITRE) != 0 {
		t.Fatalf("event = %+v, err = %v", ev, err)
	}
}

func TestKeychainListEmitsOnlyList(t *testing.T) {
	installSecurityStub(t, "echo '\"/tmp/macnoise-demo.keychain-db\"'\n")
	ev, err := captureKeychainEvent(t, &credKeychainList{}, nil)
	if err != nil || ev.EventType != "keychain_list" || ev.Outcome != module.OutcomeExecuted || len(ev.MITRE) != 0 {
		t.Fatalf("event = %+v, err = %v", ev, err)
	}
	if ev.Details["count"] != 1 {
		t.Errorf("list count = %v, want 1", ev.Details["count"])
	}
}

func TestKeychainListFailureDoesNotParseErrorAsPath(t *testing.T) {
	installSecurityStub(t, "echo 'password database is corrupt' >&2\nexit 1\n")
	ev, err := captureKeychainEvent(t, &credKeychainList{}, nil)
	if err == nil || ev.EventType != "keychain_list" || ev.Outcome != module.OutcomeError || ev.Details["count"] != 0 {
		t.Fatalf("event = %+v, err = %v", ev, err)
	}
}

func TestKeychainActionsClassifyCommandResults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sample.keychain-db")
	if err := os.WriteFile(path, []byte("synthetic"), 0o600); err != nil {
		t.Fatal(err)
	}
	installSecurityStub(t, "case \"$1\" in\n  unlock-keychain) echo 'The user name or passphrase you entered is not correct.' >&2; exit 1;;\n  dump-keychain) echo 'invalid database' >&2; exit 1;;\nesac\n")
	unlock, unlockErr := captureKeychainEvent(t, &credKeychainAction{action: "unlock"}, module.Params{"keychain_path": path})
	if unlockErr != nil || unlock.EventType != "keychain_unlock_attempt" || unlock.Outcome != module.OutcomeDenied {
		t.Fatalf("unlock event = %+v, err = %v", unlock, unlockErr)
	}
	dump, dumpErr := captureKeychainEvent(t, &credKeychainAction{action: "dump"}, module.Params{"keychain_path": path})
	if dumpErr == nil || dump.EventType != "keychain_dump_attempt" || dump.Outcome != module.OutcomeError {
		t.Fatalf("dump event = %+v, err = %v", dump, dumpErr)
	}
}

func TestKeychainTargetDisappearsDuringAttempt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sample.keychain-db")
	if err := os.WriteFile(path, []byte("synthetic"), 0o600); err != nil {
		t.Fatal(err)
	}
	installSecurityStub(t, "echo 'The specified keychain could not be found.' >&2\nexit 1\n")
	ev, err := captureKeychainEvent(t, &credKeychainAction{action: "dump"}, module.Params{"keychain_path": path})
	if err != nil || ev.EventType != "keychain_dump_attempt" || ev.Outcome != module.OutcomeIndeterminate || ev.Details["reason"] != "absent" {
		t.Fatalf("event = %+v, err = %v", ev, err)
	}
}
