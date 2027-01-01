package evasion

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/0xv1n/macnoise/internal/output"
	"github.com/0xv1n/macnoise/pkg/module"
)

type evadeHistoryClear struct{}

func (e *evadeHistoryClear) Info() module.ModuleInfo {
	return module.ModuleInfo{
		Name:        "evade_history_clear",
		EventTypes:  []string{"history_clear"},
		Description: "Removes specified real shell history files",
		Category:    module.CategoryEvasion,
		Tags:        []string{"evasion", "anti-forensics", "history"},
		Privileges:  module.PrivilegeNone,
		MITRE:       []module.MITRE{{Technique: "T1070", SubTech: ".003", Name: "Indicator Removal: Clear Command History"}},
		Author:      "0xv1n",
		MinMacOS:    "12.0",
	}
}

func (e *evadeHistoryClear) ParamSpecs() []module.ParamSpec {
	return []module.ParamSpec{{
		Name: "history_paths", Description: "Real shell history files to remove (defaults to the current user's zsh and bash histories)",
		Type: module.ParamPathList, Example: []string{"/Users/test/.zsh_history", "/Users/test/.bash_history"},
	}}
}

func historyPaths(params module.Params) ([]string, error) {
	if _, supplied := params["history_paths"]; supplied {
		return params.Paths("history_paths", nil), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("resolve current user home for shell history: %w", err)
	}
	return []string{filepath.Join(home, ".zsh_history"), filepath.Join(home, ".bash_history")}, nil
}

func (e *evadeHistoryClear) CheckPrereqs(_ context.Context, params module.Params) error {
	_, err := historyPaths(params)
	return err
}

func clearHistory(info module.ModuleInfo, path string) (module.TelemetryEvent, error) {
	ev := output.NewEvent(info, "history_clear", module.OutcomeError, module.File(path),
		fmt.Sprintf("removing shell history: %s", path))
	err := os.Remove(path)
	switch {
	case err == nil:
		ev.Outcome = module.OutcomeExecuted
		ev.Message = fmt.Sprintf("shell history removed: %s", path)
	case os.IsNotExist(err):
		ev = output.WithOutcome(ev, module.OutcomeIndeterminate, err)
		ev.MITRE = []module.MITRE{}
		ev.Message = fmt.Sprintf("shell history was not present: %s", path)
	case os.IsPermission(err):
		ev = output.WithOutcome(ev, module.OutcomeDenied, err)
		ev.Message = fmt.Sprintf("shell history removal denied: %s", path)
	default:
		ev = output.WithError(ev, err)
	}
	ev = output.WithDetails(ev, map[string]any{"path": path})
	if ev.Outcome == module.OutcomeError {
		return ev, err
	}
	return ev, nil
}

func (e *evadeHistoryClear) Generate(ctx context.Context, params module.Params, emit module.EventEmitter) error {
	paths, err := historyPaths(params)
	if err != nil {
		return err
	}
	var resultErr error
	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			return errors.Join(resultErr, err)
		}
		ev, removeErr := clearHistory(e.Info(), path)
		resultErr = errors.Join(resultErr, removeErr)
		if err := emit(ev); err != nil {
			return errors.Join(resultErr, err)
		}
	}
	return resultErr
}

func (e *evadeHistoryClear) DryRun(params module.Params) []string {
	paths, err := historyPaths(params)
	if err != nil {
		return []string{"remove ~/.zsh_history and ~/.bash_history"}
	}
	steps := make([]string, 0, len(paths))
	for _, path := range paths {
		steps = append(steps, fmt.Sprintf("remove real shell history %s", path))
	}
	return steps
}

func (e *evadeHistoryClear) Cleanup(context.Context) error { return nil }

func init() {
	module.Register(func() module.Generator { return &evadeHistoryClear{} })
}
