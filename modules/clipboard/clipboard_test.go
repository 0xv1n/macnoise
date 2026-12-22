package clipboard

import (
	"context"
	"testing"

	"github.com/0xv1n/macnoise/pkg/module"
)

func TestClipboardModulesReportLaunchFailure(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	for _, tc := range []struct {
		name string
		gen  module.Generator
	}{
		{"read", &clipboardRead{}},
		{"write", &clipboardWrite{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var events []module.TelemetryEvent
			err := tc.gen.Generate(context.Background(), module.Params{"pasteboard": "find"}, func(ev module.TelemetryEvent) error {
				events = append(events, ev)
				return nil
			})
			if err == nil || len(events) != 1 || events[0].Outcome != module.OutcomeError || events[0].Error == "" {
				t.Fatalf("Generate error=%v events=%+v, want one error event", err, events)
			}
			if events[0].Subject.Resource == nil || events[0].Subject.Resource.Name != "find" {
				t.Fatalf("event subject = %+v", events[0].Subject)
			}
			if tc.name == "read" && (events[0].MITRE == nil || len(events[0].MITRE) != 0) {
				t.Fatalf("failed read attributed to ATT&CK: %+v", events[0].MITRE)
			}
		})
	}
}
