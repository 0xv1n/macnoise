//go:build integration && darwin && cgo

package tcc

import (
	"context"
	"testing"

	"github.com/0xv1n/macnoise/pkg/module"
)

func TestMediaStatusOnlyWithoutPrompt(t *testing.T) {
	for _, kind := range []int{mediaCamera, mediaMicrophone} {
		gen := &tccMedia{kind: kind}
		var event module.TelemetryEvent
		err := gen.Generate(context.Background(), module.Params{"request_access": false}, func(ev module.TelemetryEvent) error {
			event = ev
			return nil
		})
		if err != nil {
			t.Fatalf("kind %d: %v", kind, err)
		}
		if event.EventType != gen.Info().EventTypes[0] || !event.Outcome.Valid() || event.Details["request_made"] != false {
			t.Errorf("kind %d: unexpected event: %+v", kind, event)
		}
	}
}
