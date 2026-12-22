//go:build integration && darwin

package main

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/0xv1n/macnoise/internal/runner"
	"github.com/0xv1n/macnoise/pkg/module"
)

func TestKeychainScenarioBindsOneConcreteTarget(t *testing.T) {
	temp := t.TempDir()
	first := filepath.Join(temp, "first.keychain-db")
	second := filepath.Join(temp, "second.keychain-db")
	for _, path := range []string{first, second} {
		if err := os.WriteFile(path, []byte("synthetic"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bin := filepath.Join(temp, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
case "$1" in
  list-keychains) printf '"%s"\n"%s"\n' "$KC_FIRST" "$KC_SECOND" ;;
  default-keychain)
    n=0
    if [ -f "$KC_COUNT" ]; then read n < "$KC_COUNT"; fi
    n=$((n+1))
    printf '%s\n' "$n" > "$KC_COUNT"
    if [ "$n" -eq 1 ]; then printf '"%s"\n' "$KC_FIRST"; else printf '"%s"\n' "$KC_SECOND"; fi ;;
  unlock-keychain) printf 'unlock %s\n' "$4" >> "$KC_LOG" ;;
  dump-keychain) printf 'dump %s\n' "$2" >> "$KC_LOG" ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "security"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(temp, "commands.log")
	countPath := filepath.Join(temp, "count")
	t.Setenv("PATH", bin)
	t.Setenv("KC_FIRST", first)
	t.Setenv("KC_SECOND", second)
	t.Setenv("KC_LOG", logPath)
	t.Setenv("KC_COUNT", countPath)
	path := filepath.Join("..", "..", "configs", "scenarios", "keychain_access.yaml")
	var actions []string
	report, err := runner.RunScenario(context.Background(), path, func(ev module.TelemetryEvent) error {
		if ev.EventType == "keychain_unlock_attempt" || ev.EventType == "keychain_dump_attempt" {
			actions = append(actions, ev.Subject.Resource.Path)
		}
		return nil
	}, runner.Options{})
	if err != nil || report.Status != "passed" {
		t.Fatalf("RunScenario: err=%v report=%+v", err, report)
	}
	if !reflect.DeepEqual(actions, []string{first, first}) {
		t.Fatalf("action targets = %q, want both %q", actions, first)
	}
	logData, err := os.ReadFile(logPath)
	if err != nil || strings.TrimSpace(string(logData)) != "unlock "+first+"\ndump "+first {
		t.Fatalf("security commands = %q, err=%v", logData, err)
	}
	countData, err := os.ReadFile(countPath)
	if err != nil || strings.TrimSpace(string(countData)) != "1" {
		t.Fatalf("default-keychain queries = %q, err=%v", countData, err)
	}
}

func TestKeychainScenarioSkipsActionsWithoutTarget(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "security"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	path := filepath.Join("..", "..", "configs", "scenarios", "keychain_access.yaml")
	var types []string
	report, err := runner.RunScenario(context.Background(), path, func(ev module.TelemetryEvent) error {
		types = append(types, ev.EventType)
		return nil
	}, runner.Options{})
	if err != nil || report.Status != "passed" {
		t.Fatalf("RunScenario: err=%v report=%+v", err, report)
	}
	if !reflect.DeepEqual(types, []string{"keychain_list", "keychain_target_check", "keychain_target_check"}) {
		t.Fatalf("events without configured target = %v", types)
	}
}
