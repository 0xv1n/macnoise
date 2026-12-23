//go:build unix

package clipboard

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xv1n/macnoise/pkg/module"
)

func TestClipboardReadCountsWithoutPublishingData(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	for _, tc := range []struct {
		name    string
		script  string
		size    int
		outcome module.Outcome
	}{
		{"empty", "exit 0", 0, module.OutcomeIndeterminate},
		{"multiple writes", "printf 'test-marker'; /bin/dd if=/dev/zero bs=1024 count=256 2>/dev/null", 11 + 256*1024, module.OutcomeExecuted},
		{"failed", "printf 'test-marker'; exit 1", 0, module.OutcomeError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(dir, "pbpaste"), []byte("#!/bin/sh\n"+tc.script+"\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			var event module.TelemetryEvent
			err := (&clipboardRead{}).Generate(context.Background(), nil, func(ev module.TelemetryEvent) error {
				event = ev
				return nil
			})
			if (err != nil) != (tc.outcome == module.OutcomeError) || event.Outcome != tc.outcome {
				t.Fatalf("outcome %s, err %v", event.Outcome, err)
			}
			if err == nil && event.Details["bytes_read"] != tc.size {
				t.Errorf("byte count = %v, want %d", event.Details["bytes_read"], tc.size)
			}
			data, err := json.Marshal(event)
			if err != nil || strings.Contains(string(data), "test-marker") {
				t.Fatal("expected telemetry with no pasteboard contents")
			}
		})
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := (&clipboardRead{}).Generate(ctx, nil, func(module.TelemetryEvent) error { return nil }); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
}
