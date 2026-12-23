package tcc

import (
	"context"
	"errors"
	"testing"

	"github.com/0xv1n/macnoise/pkg/module"
)

type fakeMediaBackend struct {
	initial  int
	final    int
	usage    bool
	grant    bool
	err      error
	checks   int
	requests int
}

func (f *fakeMediaBackend) status(int) int {
	f.checks++
	if f.checks == 1 {
		return f.initial
	}
	return f.final
}
func (f *fakeMediaBackend) hasUsageDescription(int) bool { return f.usage }
func (f *fakeMediaBackend) request(ctx context.Context, _ int) (bool, bool, error) {
	f.requests++
	if err := ctx.Err(); err != nil {
		return false, false, err
	}
	if f.err != nil {
		return false, true, f.err
	}
	return f.grant, true, nil
}

func TestMediaOutcomes(t *testing.T) {
	tests := []struct {
		name      string
		initial   int
		final     int
		request   bool
		grant     bool
		want      module.Outcome
		wantCalls int
	}{
		{"existing grant", mediaAuthorized, 0, true, false, module.OutcomeExecuted, 0},
		{"existing denial", mediaDenied, 0, true, false, module.OutcomeDenied, 0},
		{"restricted", mediaRestricted, 0, true, false, module.OutcomeDenied, 0},
		{"status only undecided", mediaNotDetermined, 0, false, false, module.OutcomeIndeterminate, 0},
		{"first grant", mediaNotDetermined, mediaAuthorized, true, true, module.OutcomeExecuted, 1},
		{"first denial", mediaNotDetermined, mediaDenied, true, false, module.OutcomeDenied, 1},
		{"first denial before status updates", mediaNotDetermined, mediaNotDetermined, true, false, module.OutcomeDenied, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, kind := range []int{mediaCamera, mediaMicrophone} {
				backend := &fakeMediaBackend{initial: tt.initial, final: tt.final, usage: true, grant: tt.grant}
				gen := &tccMedia{kind: kind, backend: backend}
				var events []module.TelemetryEvent
				err := gen.Generate(context.Background(), module.Params{"request_access": tt.request}, func(ev module.TelemetryEvent) error {
					events = append(events, ev)
					return nil
				})
				if err != nil || len(events) != 1 {
					t.Fatalf("Generate err = %v, events = %d", err, len(events))
				}
				if events[0].Outcome != tt.want || backend.requests != tt.wantCalls {
					t.Errorf("kind %d: outcome = %q, requests = %d; want %q, %d", kind, events[0].Outcome, backend.requests, tt.want, tt.wantCalls)
				}
				if events[0].Details["request_made"] != (tt.wantCalls == 1) {
					t.Errorf("kind %d: request_made = %v", kind, events[0].Details["request_made"])
				}
			}
		})
	}
}

func TestMediaRequestRequiresUsageDescription(t *testing.T) {
	backend := &fakeMediaBackend{initial: mediaNotDetermined}
	gen := &tccMedia{kind: mediaCamera, backend: backend}
	var event module.TelemetryEvent
	err := gen.Generate(context.Background(), nil, func(ev module.TelemetryEvent) error { event = ev; return nil })
	if err == nil || event.Outcome != module.OutcomeError || backend.requests != 0 {
		t.Fatalf("err = %v, outcome = %q, requests = %d", err, event.Outcome, backend.requests)
	}
}

func TestMediaRequestCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	backend := &fakeMediaBackend{initial: mediaNotDetermined, usage: true, err: context.Canceled}
	gen := &tccMedia{kind: mediaMicrophone, backend: backend}
	var event module.TelemetryEvent
	err := gen.Generate(ctx, nil, func(ev module.TelemetryEvent) error { event = ev; return nil })
	if !errors.Is(err, context.Canceled) || event.Outcome != module.OutcomeIndeterminate {
		t.Fatalf("err = %v, outcome = %q", err, event.Outcome)
	}
}

func TestMediaUnknownStatusReturnsError(t *testing.T) {
	gen := &tccMedia{kind: mediaCamera, backend: &fakeMediaBackend{initial: -1}}
	var event module.TelemetryEvent
	err := gen.Generate(context.Background(), module.Params{"request_access": false}, func(ev module.TelemetryEvent) error {
		event = ev
		return nil
	})
	if err == nil || event.Outcome != module.OutcomeError {
		t.Fatalf("err = %v, outcome = %q", err, event.Outcome)
	}
}
