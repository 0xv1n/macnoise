//go:build unix

package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func executePreview(t *testing.T, args ...string) error {
	t.Helper()
	preserveCommandGlobals(t)
	cmd := buildRoot()
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetOut(io.Discard)
	cmd.SetArgs(append([]string{"--dry-run"}, args...))
	return cmd.Execute()
}

func TestRunSelectionBeforeWriters(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--all"}, "unknown flag"},
		{[]string{"file_read", "--category", "tcc"}, "exactly one"},
		{[]string{"--category", "file"}, "scenario"},
		{[]string{"--category", "volume"}, "scenario"},
		{[]string{"--category", "tcc", "--param", "unknown=1"}, "scenario"},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "events")
			args := append([]string{"run", "--output", path}, tc.args...)
			if err := executePreview(t, args...); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("output created before validation: %v", err)
			}
		})
	}
	if err := executePreview(t, "run", "--category", "tcc"); err != nil {
		t.Fatal(err)
	}
}

func TestOutputCollisionsBeforeWriters(t *testing.T) {
	dir := t.TempDir()
	seed := func(name, contents string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	audit := seed("audit", "prior record\n")
	hard := filepath.Join(dir, "hard")
	if err := os.Link(audit, hard); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	config := seed("config.yaml", "output_file: "+audit+"\n")
	child := seed("child.yaml", "version: 1\nname: child\nsteps:\n  - module: file_create\n")
	scenario := seed("scenario.yaml", "version: 1\nname: root\naudit_log: "+audit+"\nsteps:\n  - include: child.yaml\n")
	missing := filepath.Join(dir, "new")
	for _, args := range [][]string{
		{"scenario", scenario, "--report", hard},
		{"scenario", scenario, "--report", scenario},
		{"scenario", scenario, "--output", child},
		{"scenario", scenario, "--output", missing, "--report", filepath.Join(alias, "new")},
		{"scenario", scenario, "--report", config, "--config", config, "--audit-log", missing},
		{"run", "file_create", "--config", config, "--audit-log", hard},
		{"run", "file_create", "--output", missing, "--audit-log", dir + "/./new"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			if err := executePreview(t, args...); err == nil || !strings.Contains(err.Error(), "same file") {
				t.Errorf("expected file collision, got %v", err)
			}
			if data, err := os.ReadFile(audit); err != nil || string(data) != "prior record\n" {
				t.Errorf("prior audit changed: %v", err)
			}
			if _, err := os.Stat(missing); !os.IsNotExist(err) {
				t.Errorf("output created before validation: %v", err)
			}
		})
	}
}
