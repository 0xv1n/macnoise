package credential

import (
	"context"

	"github.com/0xv1n/macnoise/internal/output"
	"github.com/0xv1n/macnoise/internal/prereqs"
	"github.com/0xv1n/macnoise/internal/subprocess"
	"github.com/0xv1n/macnoise/pkg/module"
)

type credKeychainList struct{}

func (*credKeychainList) Info() module.ModuleInfo {
	return module.ModuleInfo{
		Name:        "cred_keychain_list",
		EventTypes:  []string{"keychain_list", "keychain_target_check"},
		Description: "Lists configured user keychains and selects one target path",
		Category:    module.CategoryCredential,
		Tags:        []string{"credentials", "keychain", "security", "discovery"},
		Privileges:  module.PrivilegeNone,
		Author:      "0xv1n",
		MinMacOS:    "12.0",
	}
}

func (*credKeychainList) ParamSpecs() []module.ParamSpec {
	return []module.ParamSpec{{Name: "keychain_path", Description: "Optional literal target path (otherwise selects the configured user keychain)", Type: module.ParamPath, Example: "/tmp/macnoise-demo.keychain-db"}}
}

func (*credKeychainList) OutputSpecs() []module.OutputSpec {
	return []module.OutputSpec{{Name: "target_path", Description: "Selected keychain path, empty when none is configured", Type: module.ParamPath}}
}
func (*credKeychainList) CheckPrereqs(context.Context, module.Params) error {
	return prereqs.CheckCommand("security")
}

func (c *credKeychainList) Generate(ctx context.Context, params module.Params, emit module.EventEmitter) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	result, runErr := subprocess.Run(ctx, "security", "list-keychains", "-d", "user")
	if result.PID == 0 {
		return keychainCommandError("list-keychains", runErr, result.Output)
	}
	paths := []string{}
	if runErr == nil {
		paths = parseKeychainPaths(result.Output)
	}
	outcome := keychainCommandOutcome(runErr, string(result.Output))
	if err := ctx.Err(); err != nil {
		outcome = module.OutcomeIndeterminate
		runErr = err
	}
	ev := output.NewEvent(c.Info(), "keychain_list", outcome, module.Resource("keychain", "user search list", ""), "listing configured user keychains")
	ev = output.WithDetails(ev, map[string]any{"paths": paths, "count": len(paths)})
	if runErr != nil {
		ev = output.WithOutcome(ev, outcome, keychainCommandError("list-keychains", runErr, result.Output))
	}
	if err := emit(ev); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if outcome == module.OutcomeError {
		return keychainCommandError("list-keychains", runErr, result.Output)
	}
	if outcome != module.OutcomeExecuted {
		return module.PublishOutput(ctx, "target_path", "")
	}
	if explicit := params.String("keychain_path", ""); explicit != "" {
		return module.PublishOutput(ctx, "target_path", explicit)
	}
	path, selectedOutcome, selectErr := resolveDefaultKeychain(ctx, paths)
	if err := ctx.Err(); err != nil {
		return err
	}
	if selectedOutcome == module.OutcomeError || selectedOutcome == module.OutcomeDenied {
		if err := emit(keychainTargetEvent(c.Info(), "select", path, selectedOutcome, selectErr)); err != nil {
			return err
		}
		if selectedOutcome == module.OutcomeError {
			return selectErr
		}
		return module.PublishOutput(ctx, "target_path", "")
	}
	return module.PublishOutput(ctx, "target_path", path)
}

func (*credKeychainList) DryRun(module.Params) []string {
	return []string{"security list-keychains -d user; select one target path"}
}

func (*credKeychainList) Cleanup(context.Context) error { return nil }

func init() {
	module.Register(func() module.Generator { return &credKeychainList{} })
}
