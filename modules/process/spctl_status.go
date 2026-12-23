package process

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/0xv1n/macnoise/internal/output"
	"github.com/0xv1n/macnoise/internal/subprocess"
	"github.com/0xv1n/macnoise/pkg/module"
)

type procSpctlStatus struct{}

func (p *procSpctlStatus) Info() module.ModuleInfo {
	return module.ModuleInfo{
		Name:        "proc_spctl_status",
		EventTypes:  []string{"spctl_status_check"},
		Description: "Checks the global Gatekeeper status with spctl --status",
		Category:    module.CategoryProcess,
		Tags:        []string{"gatekeeper", "spctl", "status"},
		Privileges:  module.PrivilegeNone,
		Author:      "0xv1n",
		MinMacOS:    "12.0",
	}
}

func (p *procSpctlStatus) ParamSpecs() []module.ParamSpec { return nil }

func (p *procSpctlStatus) CheckPrereqs(context.Context, module.Params) error { return nil }

func (p *procSpctlStatus) Generate(ctx context.Context, _ module.Params, emit module.EventEmitter) error {
	result, err := subprocess.Run(ctx, "spctl", "--status")
	if result.PID == 0 {
		return fmt.Errorf("spctl --status did not launch: %w", err)
	}
	status := strings.TrimSpace(string(result.Output))
	ev := output.NewEvent(p.Info(), "spctl_status_check", module.OutcomeExecuted,
		module.Process("spctl", result.ExecutablePath, "spctl --status", result.PID),
		fmt.Sprintf("Gatekeeper status: %s", status))
	details := map[string]any{"output": status, "exit_code": result.ExitCode}
	if ctxErr := ctx.Err(); ctxErr != nil {
		ev.Message = "Gatekeeper status check interrupted"
		ev = output.WithOutcome(ev, module.OutcomeIndeterminate, ctxErr)
		return errors.Join(ctxErr, emit(output.WithDetails(ev, details)))
	}
	if err != nil {
		details["error"] = err.Error()
		if result.ExitCode != 1 || !strings.Contains(strings.ToLower(status), "assessments disabled") {
			ev.Message = "Gatekeeper status check failed"
			ev = output.WithError(ev, err)
			return errors.Join(err, emit(output.WithDetails(ev, details)))
		}
		ev.Message = "Gatekeeper status: assessments disabled"
	}
	return emit(output.WithDetails(ev, details))
}

func (p *procSpctlStatus) DryRun(module.Params) []string { return []string{"spctl --status"} }

func (p *procSpctlStatus) Cleanup(context.Context) error { return nil }

func init() {
	module.Register(func() module.Generator { return &procSpctlStatus{} })
}
