package service

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/0xv1n/macnoise/pkg/module"
)

func installFakeServiceCommand(t *testing.T, name, script string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fixture requires /bin/sh")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
}

func TestLoginItemOwnership(t *testing.T) {
	for _, state := range []string{"existing", "duplicate", "changed", "owned"} {
		t.Run(state, func(t *testing.T) {
			installFakeServiceCommand(t, "osascript", `case "$2" in
  *'make login item'*)
    case "$2" in
      *'whose name is "AuditItem"'*'count of matches'*)
        if [ "$FAKE_LOGIN_STATE" = existing ]; then printf 'name already exists\n' >&2; exit 1; fi
        ;;
    esac
    : > "$FAKE_LOGIN_LOG.add"
    printf 'added\n'
    ;;
  *'get the name of every login item'*) printf 'AuditItem\n' ;;
  *'delete '*)
    case "$2" in
      *'whose name is "AuditItem"'*'count of matches'*'path of ownedItem'*'"/usr/bin/true"'*)
        if [ "$FAKE_LOGIN_STATE" != owned ]; then printf 'ownership conflict\n' >&2; exit 1; fi
        ;;
    esac
    : > "$FAKE_LOGIN_LOG.delete"
    ;;
  *) exit 2 ;;
esac
`)
			log := filepath.Join(t.TempDir(), "operations")
			t.Setenv("FAKE_LOGIN_LOG", log)
			t.Setenv("FAKE_LOGIN_STATE", state)
			ctx := context.Background()
			s := &svcLoginItem{}
			err := s.Generate(ctx, module.Params{"name": "AuditItem"}, ignoreServiceEvent)
			if state == "existing" {
				if err == nil || !strings.Contains(err.Error(), "name already exists") {
					t.Errorf("Generate error = %v, want a name conflict", err)
				}
				if _, err := os.Stat(log + ".add"); !os.IsNotExist(err) {
					t.Errorf("Generate added an item with a pre-existing name, err=%v", err)
				}
			} else if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			wantCleanupError := state == "duplicate" || state == "changed"
			if err := s.Cleanup(ctx); (err != nil) != wantCleanupError {
				t.Errorf("Cleanup error = %v, want error: %v", err, wantCleanupError)
			}
			if _, err := os.Stat(log + ".delete"); (state == "owned" && err != nil) || (state != "owned" && !os.IsNotExist(err)) {
				t.Errorf("delete command state: %v", err)
			}
		})
	}
}

func TestLoginItemEnvironmentOutcomesAreNonfatal(t *testing.T) {
	for _, tc := range []struct {
		message string
		outcome module.Outcome
	}{
		{message: "Not authorized to send Apple events (-1743)", outcome: module.OutcomeDenied},
		{message: "An error of type -10810 has occurred", outcome: module.OutcomeIndeterminate},
	} {
		t.Run(string(tc.outcome), func(t *testing.T) {
			installFakeServiceCommand(t, "osascript", "printf '%s\\n' \"$FAKE_LOGIN_ERROR\" >&2\nexit 1\n")
			t.Setenv("FAKE_LOGIN_ERROR", tc.message)
			s := &svcLoginItem{}
			ctx := context.Background()
			var events []module.TelemetryEvent
			if err := s.Generate(ctx, nil, func(ev module.TelemetryEvent) error {
				events = append(events, ev)
				return nil
			}); err != nil {
				t.Errorf("Generate returned %v", err)
			}
			if len(events) != 1 || events[0].Outcome != tc.outcome {
				t.Errorf("events = %+v, want one %s event", events, tc.outcome)
			}
			if err := s.Cleanup(ctx); err != nil {
				t.Errorf("Cleanup after %s: %v", tc.outcome, err)
			}
		})
	}
}
