//go:build integration && darwin

package evasion

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0xv1n/macnoise/pkg/module"
)

func TestTimestompGenerate_RealExecutionAndCleanup(t *testing.T) {
	base := filepath.Join(t.TempDir(), "stage")
	stage := base + "_execution"
	if err := os.Mkdir(stage, 0o755); err != nil {
		t.Fatal(err)
	}
	unrelated := filepath.Join(stage, "unrelated")
	if err := os.WriteFile(unrelated, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := module.ContextWithRunID(context.Background(), "execution")
	g := &evadeTimestomp{}
	var events []module.TelemetryEvent
	if err := g.Generate(ctx, module.Params{"stage_dir": base}, func(ev module.TelemetryEvent) error {
		events = append(events, ev)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].EventType != "file_timestomp" || events[0].Outcome != module.OutcomeExecuted {
		t.Fatalf("events = %+v, want one successful timestomp", events)
	}
	if len(events[0].MITRE) != 1 || events[0].MITRE[0].SubTech != ".006" {
		t.Errorf("MITRE = %+v, want T1070.006", events[0].MITRE)
	}
	target := filepath.Join(stage, "timestomp_target")
	stat, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC); !stat.ModTime().Equal(want) {
		t.Errorf("mtime = %v, want %v", stat.ModTime(), want)
	}
	if err := g.Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(unrelated); err != nil || string(data) != "keep" {
		t.Fatalf("unrelated content changed: data=%q err=%v", data, err)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Errorf("owned target survived cleanup: %v", err)
	}
}

func TestLogEraseGenerate_RealNonRootDenial(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("log erase must never execute as root in tests")
	}
	t.Setenv("PATH", "/usr/bin:/bin")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var events []module.TelemetryEvent
	if err := (&evadeLogErase{}).Generate(ctx, nil, func(ev module.TelemetryEvent) error {
		events = append(events, ev)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].EventType != "log_erase_attempt" || events[0].Outcome != module.OutcomeDenied || events[0].Error == "" {
		t.Fatalf("events = %+v, want one denied log erase", events)
	}
	if events[0].Subject.Process == nil || events[0].Subject.Process.PID <= 0 {
		t.Errorf("missing launched child PID: %+v", events[0].Subject)
	}
	if len(events[0].MITRE) != 1 || events[0].MITRE[0].SubTech != ".002" {
		t.Errorf("MITRE = %+v, want T1070.002", events[0].MITRE)
	}
	if out, _ := events[0].Details["output"].(string); !strings.Contains(strings.ToLower(out), "root") {
		t.Errorf("output does not explain root requirement")
	}
}

func TestHistoryClearGenerate_RealFiles(t *testing.T) {
	dir := t.TempDir()
	paths := []string{filepath.Join(dir, ".zsh_history"), filepath.Join(dir, ".bash_history")}
	for _, path := range paths {
		if err := os.WriteFile(path, []byte("test command\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	g := &evadeHistoryClear{}
	var events []module.TelemetryEvent
	if err := g.Generate(context.Background(), module.Params{"history_paths": paths}, func(ev module.TelemetryEvent) error {
		events = append(events, ev)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(events) != len(paths) {
		t.Fatalf("events = %+v, want one per path", events)
	}
	for i, path := range paths {
		if events[i].EventType != "history_clear" || events[i].Outcome != module.OutcomeExecuted || events[i].Details["path"] != path {
			t.Errorf("event %d = %+v", i, events[i])
		}
		if len(events[i].MITRE) != 1 || events[i].MITRE[0].SubTech != ".003" {
			t.Errorf("MITRE = %+v, want T1070.003", events[i].MITRE)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("history not removed: %v", err)
		}
	}
	if err := g.Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("cleanup restored removed history: %v", err)
		}
	}
}
