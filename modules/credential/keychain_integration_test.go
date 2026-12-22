//go:build integration && darwin

package credential

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/0xv1n/macnoise/pkg/module"
)

func captureKeychainEvent(t *testing.T, gen module.Generator, params module.Params) (module.TelemetryEvent, error) {
	t.Helper()
	var events []module.TelemetryEvent
	ctx := module.ContextWithOutputSink(context.Background(), func(string, any) error { return nil })
	err := gen.Generate(ctx, params, func(ev module.TelemetryEvent) error {
		events = append(events, ev)
		return nil
	})
	if len(events) != 1 {
		t.Fatalf("events = %+v, want exactly one", events)
	}
	return events[0], err
}

func installSecurityStub(t *testing.T, script string) string {
	t.Helper()
	bin := t.TempDir()
	path := filepath.Join(bin, "security")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	return path
}

func TestKeychainPostPrereqLaunchFailureEmitsNoAttempt(t *testing.T) {
	target := filepath.Join(t.TempDir(), "sample.keychain-db")
	if err := os.WriteFile(target, []byte("synthetic"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, gen := range []module.Generator{&credKeychainList{}, &credKeychainAction{action: "unlock"}, &credKeychainAction{action: "dump"}} {
		t.Run(gen.Info().Name, func(t *testing.T) {
			stub := installSecurityStub(t, "exit 0\n")
			params := module.Params{"keychain_path": target}
			if gen.Info().Name == "cred_keychain_list" {
				params = nil
			}
			if err := gen.CheckPrereqs(context.Background(), params); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(stub); err != nil {
				t.Fatal(err)
			}
			var events []module.TelemetryEvent
			err := gen.Generate(context.Background(), params, func(ev module.TelemetryEvent) error {
				events = append(events, ev)
				return nil
			})
			if err == nil || len(events) != 0 {
				t.Fatalf("post-prereq launch failure: err=%v events=%+v", err, events)
			}
		})
	}
}

func TestKeychainCanceledAfterLaunchEmitsIndeterminate(t *testing.T) {
	target := filepath.Join(t.TempDir(), "sample.keychain-db")
	if err := os.WriteFile(target, []byte("synthetic"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, gen := range []module.Generator{&credKeychainList{}, &credKeychainAction{action: "unlock"}, &credKeychainAction{action: "dump"}} {
		t.Run(gen.Info().Name, func(t *testing.T) {
			started := filepath.Join(t.TempDir(), "started")
			t.Setenv("KC_STARTED", started)
			installSecurityStub(t, "printf started > \"$KC_STARTED\"\n/bin/sleep 10\n")
			params := module.Params{"keychain_path": target}
			if gen.Info().Name == "cred_keychain_list" {
				params = nil
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var events []module.TelemetryEvent
			done := make(chan error, 1)
			go func() {
				done <- gen.Generate(ctx, params, func(ev module.TelemetryEvent) error {
					events = append(events, ev)
					return nil
				})
			}()
			deadline := time.Now().Add(3 * time.Second)
			for {
				if _, err := os.Stat(started); err == nil {
					break
				}
				if time.Now().After(deadline) {
					cancel()
					t.Fatal("security stub did not launch")
				}
				time.Sleep(10 * time.Millisecond)
			}
			cancel()
			err := <-done
			if !errors.Is(err, context.Canceled) || len(events) != 1 || events[0].Outcome != module.OutcomeIndeterminate {
				t.Fatalf("canceled run: err=%v events=%+v", err, events)
			}
		})
	}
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

func TestKeychainListReportsDeniedTargetSelection(t *testing.T) {
	installSecurityStub(t, "case \"$1\" in\n  list-keychains) exit 0;;\n  default-keychain) echo 'User interaction is not allowed.' >&2; exit 1;;\nesac\n")
	var events []module.TelemetryEvent
	var selected any
	ctx := module.ContextWithOutputSink(context.Background(), func(name string, value any) error {
		if name == "target_path" {
			selected = value
		}
		return nil
	})
	err := (&credKeychainList{}).Generate(ctx, nil, func(ev module.TelemetryEvent) error {
		events = append(events, ev)
		return nil
	})
	if err != nil || len(events) != 2 || events[0].EventType != "keychain_list" || events[1].EventType != "keychain_target_check" || events[1].Outcome != module.OutcomeDenied || len(events[1].MITRE) != 0 || selected != "" {
		t.Fatalf("list target selection: err=%v events=%+v selected=%#v", err, events, selected)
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
