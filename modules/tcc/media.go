package tcc

import (
	"context"
	"errors"
	"fmt"

	"github.com/0xv1n/macnoise/internal/output"
	"github.com/0xv1n/macnoise/pkg/module"
)

const (
	mediaCamera = iota
	mediaMicrophone
)

const (
	mediaNotDetermined = iota
	mediaRestricted
	mediaDenied
	mediaAuthorized
)

type mediaBackend interface {
	status(kind int) int
	hasUsageDescription(kind int) bool
	request(context.Context, int) (granted bool, attempted bool, err error)
}

type tccMedia struct {
	kind    int
	backend mediaBackend
}

func (t *tccMedia) label() string {
	if t.kind == mediaCamera {
		return "camera"
	}
	return "microphone"
}

func (t *tccMedia) Info() module.ModuleInfo {
	name := "tcc_" + t.label()
	privilege := module.PrivilegeCamera
	if t.kind == mediaMicrophone {
		privilege = module.PrivilegeMicrophone
	}
	return module.ModuleInfo{
		Name:        name,
		EventTypes:  []string{name + "_permission"},
		Description: "Checks or requests " + t.label() + " permission through AVFoundation",
		Category:    module.CategoryTCC,
		Tags:        []string{"tcc", t.label(), "privacy", "avfoundation"},
		Privileges:  privilege,
		Author:      "0xv1n",
		MinMacOS:    "10.15",
	}
}

func (t *tccMedia) ParamSpecs() []module.ParamSpec {
	return []module.ParamSpec{{
		Name:        "request_access",
		Description: "Request permission when the current status is not determined (may show a macOS dialog)",
		Type:        module.ParamBoolean,
		Default:     true,
	}}
}

func (t *tccMedia) CheckPrereqs(context.Context, module.Params) error { return nil }

func mediaStatusName(status int) string {
	switch status {
	case mediaNotDetermined:
		return "not_determined"
	case mediaRestricted:
		return "restricted"
	case mediaDenied:
		return "denied"
	case mediaAuthorized:
		return "authorized"
	default:
		return "unknown"
	}
}

func mediaOutcome(status int) module.Outcome {
	switch status {
	case mediaAuthorized:
		return module.OutcomeExecuted
	case mediaRestricted, mediaDenied:
		return module.OutcomeDenied
	case mediaNotDetermined:
		return module.OutcomeIndeterminate
	default:
		return module.OutcomeError
	}
}

func (t *tccMedia) Generate(ctx context.Context, params module.Params, emit module.EventEmitter) error {
	backend := t.backend
	if backend == nil {
		backend = nativeMediaBackend{}
	}
	info := t.Info()
	initial := backend.status(t.kind)
	status := initial
	requested := false
	var decision *bool
	var runErr error
	if mediaOutcome(initial) == module.OutcomeError {
		runErr = fmt.Errorf("unknown %s authorization status %d", t.label(), initial)
	}

	if initial == mediaNotDetermined && params.Bool("request_access", true) {
		if !backend.hasUsageDescription(t.kind) {
			key := "NSCameraUsageDescription"
			if t.kind == mediaMicrophone {
				key = "NSMicrophoneUsageDescription"
			}
			runErr = fmt.Errorf("%s permission request requires an embedded %s; build with make build", t.label(), key)
		} else {
			granted, attempted, err := backend.request(ctx, t.kind)
			requested = attempted
			runErr = err
			if err == nil {
				decision = &granted
				status = backend.status(t.kind)
			}
		}
	}

	outcome := mediaOutcome(status)
	if decision != nil {
		if *decision {
			outcome = module.OutcomeExecuted
		} else {
			outcome = module.OutcomeDenied
		}
	}
	if runErr != nil {
		if errors.Is(runErr, context.Canceled) || errors.Is(runErr, context.DeadlineExceeded) {
			outcome = module.OutcomeIndeterminate
		} else {
			outcome = module.OutcomeError
		}
	}

	message := fmt.Sprintf("%s permission status: %s", t.label(), mediaStatusName(status))
	details := map[string]any{
		"initial_status": mediaStatusName(initial),
		"status":         mediaStatusName(status),
		"request_made":   requested,
		"api":            "AVCaptureDevice",
	}
	if decision != nil {
		result := "denied"
		if *decision {
			result = "granted"
		}
		details["request_result"] = result
		message = fmt.Sprintf("%s permission request: %s", t.label(), result)
	}
	ev := output.NewEvent(info, info.EventTypes[0], outcome, module.Resource(info.Name, t.label()+" permission", ""), message)
	ev = output.WithDetails(ev, details)
	ev = output.WithOutcome(ev, outcome, runErr)
	if err := emit(ev); err != nil {
		return err
	}
	return runErr
}

func (t *tccMedia) DryRun(params module.Params) []string {
	if params.Bool("request_access", true) {
		return []string{"check " + t.label() + " permission with AVFoundation; request access if not determined"}
	}
	return []string{"check " + t.label() + " permission with AVFoundation without requesting access"}
}

func (t *tccMedia) Cleanup(context.Context) error { return nil }

func init() {
	module.Register(func() module.Generator { return &tccMedia{kind: mediaCamera} })
	module.Register(func() module.Generator { return &tccMedia{kind: mediaMicrophone} })
}
