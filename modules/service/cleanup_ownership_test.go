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

func TestCronOwnership(t *testing.T) {
	const entry = "*/5 * * * * /usr/bin/true # macnoise"
	const baseline = "# user jobs\n\n\n"
	const later = "# later user edit\n"
	for _, tc := range []struct {
		name        string
		original    string
		modified    string
		restored    string
		generateErr bool
		cleanupErr  bool
	}{
		{name: "pre-existing identical", original: baseline + entry + "\n", generateErr: true},
		{name: "edited", original: baseline, modified: baseline + entry + " changed\n", cleanupErr: true},
		{name: "missing", original: baseline, modified: baseline, cleanupErr: true},
		{name: "duplicate", original: baseline, modified: baseline + entry + "\n" + entry + "\n", cleanupErr: true},
		{name: "ambiguous whitespace", original: baseline, modified: baseline + entry + "\n " + entry + "\n", cleanupErr: true},
		{name: "whitespace changed", original: baseline, modified: baseline + " " + entry + "\n", cleanupErr: true},
		{name: "owned entry and unrelated edits", original: baseline, modified: baseline + entry + "\n" + later, restored: baseline + later},
		{name: "empty"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			installFakeServiceCommand(t, "crontab", `case "$1" in
  -l) /bin/cat "$FAKE_CRONTAB" ;;
  -) /bin/cat > "$FAKE_CRONTAB" ;;
  *) exit 2 ;;
esac
`)
			table := filepath.Join(t.TempDir(), "crontab")
			t.Setenv("FAKE_CRONTAB", table)
			if err := os.WriteFile(table, []byte(tc.original), 0o600); err != nil {
				t.Fatal(err)
			}
			s := &svcCron{}
			ctx := context.Background()
			generateErr := s.Generate(ctx, nil, ignoreServiceEvent)
			want := tc.original
			if tc.generateErr {
				if generateErr == nil {
					t.Error("Generate accepted an identical pre-existing cron entry")
				}
				if err := s.Cleanup(ctx); err != nil {
					t.Errorf("Cleanup after refused Generate: %v", err)
				}
			} else {
				if generateErr != nil {
					t.Fatalf("Generate: %v", generateErr)
				}
				if got, err := os.ReadFile(table); err != nil || string(got) != tc.original+entry+"\n" {
					t.Errorf("Generate changed existing bytes: %q, err=%v", got, err)
				}
				if tc.modified != "" {
					if err := os.WriteFile(table, []byte(tc.modified), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				if err := s.Cleanup(ctx); (err != nil) != tc.cleanupErr {
					t.Errorf("Cleanup error = %v, want error: %v", err, tc.cleanupErr)
				}
				want = tc.modified
				if !tc.cleanupErr {
					want = tc.restored
				}
			}
			if got, err := os.ReadFile(table); err != nil || string(got) != want {
				t.Errorf("final crontab = %q, err=%v, want %q", got, err, want)
			}
		})
	}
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
