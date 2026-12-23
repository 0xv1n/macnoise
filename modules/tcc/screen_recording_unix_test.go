//go:build unix

package tcc

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xv1n/macnoise/internal/runner"
	"github.com/0xv1n/macnoise/pkg/module"
)

func TestScreenRecordingCleanup(t *testing.T) {
	binDir := t.TempDir()
	fakeCapture := "#!/bin/sh\nprintf 'synthetic data' > \"$2\"\n"
	if err := os.WriteFile(filepath.Join(binDir, "screencapture"), []byte(fakeCapture), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir)
	for _, blocked := range []bool{false, true} {
		name := "removed"
		if blocked {
			name = "removal denied"
		}
		t.Run(name, func(t *testing.T) {
			if blocked && os.Geteuid() == 0 {
				t.Skip("directory permissions do not block root")
			}
			dir := t.TempDir()
			t.Setenv("TMPDIR", dir)
			var emitted bool
			gen := &tccScreenRecording{}
			err := runner.RunSingle(context.Background(), gen, nil, func(ev module.TelemetryEvent) error {
				emitted = true
				if ev.Outcome != module.OutcomeExecuted {
					t.Fatalf("outcome = %s, want executed", ev.Outcome)
				}
				if blocked {
					if err := os.Chmod(dir, 0o500); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						if err := os.Chmod(dir, 0o700); err != nil {
							t.Error(err)
						}
					})
				}
				return nil
			}, runner.Options{})
			if !emitted {
				t.Fatal("no synthetic capture event")
			}
			if blocked {
				if !errors.Is(err, os.ErrPermission) || !strings.Contains(err.Error(), "[tcc_screen_recording] cleanup:") {
					t.Errorf("RunSingle error = %v, want cleanup permission failure", err)
				}
				if err := os.Chmod(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				entries, err := os.ReadDir(dir)
				if err != nil || len(entries) != 1 {
					t.Fatalf("temporary directory entries = %v, error = %v", entries, err)
				}
				capturePath := filepath.Join(dir, entries[0].Name())
				replacement := filepath.Join(dir, "replacement")
				if err := os.WriteFile(replacement, []byte("replacement data"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(replacement, capturePath); err != nil {
					t.Fatal(err)
				}
				if err := gen.Cleanup(context.Background()); !errors.Is(err, os.ErrPermission) {
					t.Errorf("Cleanup error = %v, want original cleanup permission failure", err)
				}
				if got, err := os.ReadFile(capturePath); err != nil || string(got) != "replacement data" {
					t.Errorf("replacement = %q, error = %v", got, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
				t.Errorf("temporary directory entries = %v, error = %v", entries, err)
			}
		})
	}
}
