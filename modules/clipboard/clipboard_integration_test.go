//go:build integration && darwin

package clipboard

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xv1n/macnoise/internal/runner"
	"github.com/0xv1n/macnoise/pkg/module"
)

func TestClipboardCommandRoundTrip(t *testing.T) {
	bin := t.TempDir()
	clipboardFile := filepath.Join(t.TempDir(), "pasteboard")
	for name, script := range map[string]string{
		"pbcopy":  "#!/bin/sh\ncat > \"$MACNOISE_TEST_PASTEBOARD_FILE\"\n",
		"pbpaste": "#!/bin/sh\ncat \"$MACNOISE_TEST_PASTEBOARD_FILE\"\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("MACNOISE_TEST_PASTEBOARD_FILE", clipboardFile)

	const marker = "MacNoise clipboard integration test"
	var write, read module.TelemetryEvent
	if err := runner.RunSingle(context.Background(), &clipboardWrite{}, module.Params{"pasteboard": "find", "text": marker}, func(ev module.TelemetryEvent) error {
		write = ev
		return nil
	}, runner.Options{}); err != nil {
		t.Fatal(err)
	}
	if err := runner.RunSingle(context.Background(), &clipboardRead{}, module.Params{"pasteboard": "find"}, func(ev module.TelemetryEvent) error {
		read = ev
		return nil
	}, runner.Options{}); err != nil {
		t.Fatal(err)
	}
	if write.Outcome != module.OutcomeExecuted || read.Outcome != module.OutcomeExecuted {
		t.Fatalf("write/read outcomes = %s/%s", write.Outcome, read.Outcome)
	}
	if write.Details["bytes_written"] != len(marker) || read.Details["bytes_read"] != len(marker) {
		t.Fatalf("write/read byte counts = %v/%v", write.Details, read.Details)
	}
	if data, err := os.ReadFile(clipboardFile); err != nil || string(data) != marker {
		t.Fatalf("pasteboard subprocess did not preserve synthetic input: %v", err)
	}
	if strings.Contains(write.Message, marker) || strings.Contains(read.Message, marker) || write.Details["text"] != nil || read.Details["text"] != nil {
		t.Fatal("clipboard contents leaked into event")
	}
	if write.Subject.Resource == nil || read.Subject.Resource == nil || write.Subject.Resource.Name != "find" || read.Subject.Resource.Name != "find" {
		t.Fatalf("clipboard subjects = %+v / %+v", write.Subject, read.Subject)
	}
}

func TestClipboardEmptyOutputIsIndeterminate(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "pbpaste"), []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	var event module.TelemetryEvent
	if err := (&clipboardRead{}).Generate(context.Background(), module.Params{"pasteboard": "find"}, func(ev module.TelemetryEvent) error {
		event = ev
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if event.Outcome != module.OutcomeIndeterminate || event.Details["bytes_read"] != 0 || event.Error != "" || event.MITRE == nil || len(event.MITRE) != 0 {
		t.Fatalf("empty pasteboard result = %+v, want indeterminate with zero bytes", event)
	}
}
