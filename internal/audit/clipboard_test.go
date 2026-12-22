package audit

import (
	"testing"

	"github.com/0xv1n/macnoise/pkg/module"
)

func TestClipboardActivityRecord(t *testing.T) {
	for _, tc := range []struct {
		eventType string
		activity  int
	}{
		{"clipboard_read", 1},
		{"clipboard_write", 2},
	} {
		t.Run(tc.eventType, func(t *testing.T) {
			logger, path := newTestLogger(t)
			ev := module.TelemetryEvent{
				Category: "clipboard", EventType: tc.eventType,
				Outcome: module.OutcomeExecuted,
				Subject: module.Resource("clipboard", "find", ""),
			}
			if err := logger.LogEvent(ev, module.ModuleInfo{Name: tc.eventType, Category: module.CategoryClipboard}, nil); err != nil {
				t.Fatal(err)
			}
			if err := logger.Close(); err != nil {
				t.Fatal(err)
			}
			rec := readRecords(t, path)[0]
			if rec.ClassUID != 1012 || rec.ActivityID != tc.activity || rec.TypeUID != 101200+tc.activity || rec.Clipboard == nil || rec.Clipboard.Name != "find" || rec.Actor == nil || rec.Device == nil {
				t.Fatalf("clipboard record = %+v", rec)
			}
		})
	}
}
