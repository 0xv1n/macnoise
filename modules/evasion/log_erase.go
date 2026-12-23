package evasion

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"github.com/0xv1n/macnoise/internal/output"
	"github.com/0xv1n/macnoise/pkg/module"
)

type evadeLogErase struct{}

func (e *evadeLogErase) Info() module.ModuleInfo {
	return module.ModuleInfo{
		Name:        "evade_log_erase",
		EventTypes:  []string{"log_erase_attempt"},
		Description: "Attempts to erase macOS unified logs",
		Category:    module.CategoryEvasion,
		Tags:        []string{"evasion", "anti-forensics", "log-clear"},
		Privileges:  module.PrivilegeNone,
		MITRE:       []module.MITRE{{Technique: "T1070", SubTech: ".002", Name: "Indicator Removal: Clear Linux or Mac System Logs"}},
		Author:      "0xv1n",
		MinMacOS:    "12.0",
	}
}

func (e *evadeLogErase) ParamSpecs() []module.ParamSpec { return nil }

func (e *evadeLogErase) CheckPrereqs(context.Context, module.Params) error { return nil }

func (e *evadeLogErase) Generate(ctx context.Context, _ module.Params, emit module.EventEmitter) error {
	cmd := exec.CommandContext(ctx, "log", "erase", "--all")
	out, runErr := cmd.CombinedOutput()
	pid := 0
	if cmd.Process != nil {
		pid = cmd.Process.Pid
	}
	ev := output.NewEvent(e.Info(), "log_erase_attempt", module.OutcomeExecuted,
		module.Process("log", cmd.Path, "log erase --all", pid), "log erase --all succeeded")
	ev = output.WithDetails(ev, map[string]any{"command": "log erase --all", "output": string(out)})
	if runErr == nil {
		return emit(ev)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		ev.Message = "log erase --all was interrupted"
		if pid == 0 {
			ev.MITRE = []module.MITRE{}
		}
		return errors.Join(ctxErr, emit(output.WithError(ev, ctxErr)))
	}
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) && logEraseDenied(string(out)) {
		ev.Message = "log erase --all denied"
		return emit(output.WithOutcome(ev, module.OutcomeDenied, runErr))
	}
	ev.Message = fmt.Sprintf("log erase --all failed: %v", runErr)
	if pid == 0 {
		ev.MITRE = []module.MITRE{}
	}
	return errors.Join(runErr, emit(output.WithError(ev, runErr)))
}

func logEraseDenied(output string) bool {
	lower := strings.ToLower(output)
	return strings.Contains(lower, "must be root") || strings.Contains(lower, "permission denied") || strings.Contains(lower, "operation not permitted")
}

func (e *evadeLogErase) DryRun(module.Params) []string {
	return []string{"run log erase --all (requires root to succeed)"}
}

func (e *evadeLogErase) Cleanup(context.Context) error { return nil }

func init() {
	module.Register(func() module.Generator { return &evadeLogErase{} })
}
