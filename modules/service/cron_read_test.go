package service

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/0xv1n/macnoise/internal/runner"
	"github.com/0xv1n/macnoise/pkg/module"
)

func TestCronNeverReplacesSharedTable(t *testing.T) {
	installFakeServiceCommand(t, "crontab", `case "$1" in
  -l) /bin/cat "$FAKE_CRONTAB" ;;
  *) echo write >> "$ATTEMPTS"; /bin/cat > "$FAKE_CRONTAB" ;;
esac
`)
	dir := t.TempDir()
	table := filepath.Join(dir, "table")
	attempts := filepath.Join(dir, "writes")
	t.Setenv("FAKE_CRONTAB", table)
	t.Setenv("ATTEMPTS", attempts)
	if err := os.WriteFile(table, []byte("# before\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const after = "# before\n# concurrent edit\n"
	events := 0
	err := runner.RunSingle(context.Background(), &svcCron{}, nil, func(ev module.TelemetryEvent) error {
		events++
		if ev.EventType != "cron_job_list" || ev.Outcome != module.OutcomeExecuted {
			t.Errorf("unexpected event: %s %s", ev.EventType, ev.Outcome)
			return nil
		}
		return os.WriteFile(table, []byte(after), 0o600)
	}, runner.Options{})
	if err != nil || events != 1 {
		t.Errorf("events=%d, err=%v", events, err)
	}
	if _, err := os.Stat(attempts); !os.IsNotExist(err) {
		t.Errorf("attempted a table replacement: %v", err)
	}
	if got, err := os.ReadFile(table); err != nil || string(got) != after {
		t.Errorf("lost edit: %q, err=%v", got, err)
	}
}
