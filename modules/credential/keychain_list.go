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
		EventTypes:  []string{"keychain_list"},
		Description: "Lists configured user keychains",
		Category:    module.CategoryCredential,
		Tags:        []string{"credentials", "keychain", "security", "discovery"},
		Privileges:  module.PrivilegeNone,
		Author:      "0xv1n",
		MinMacOS:    "12.0",
	}
}

func (*credKeychainList) ParamSpecs() []module.ParamSpec { return nil }
func (*credKeychainList) CheckPrereqs(context.Context, module.Params) error {
	return prereqs.CheckCommand("security")
}

func (c *credKeychainList) Generate(ctx context.Context, _ module.Params, emit module.EventEmitter) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	result, runErr := subprocess.Run(ctx, "security", "list-keychains", "-d", "user")
	if err := ctx.Err(); err != nil {
		return err
	}
	paths := []string{}
	if runErr == nil {
		paths = parseKeychainPaths(result.Output)
	}
	outcome := keychainCommandOutcome(runErr, string(result.Output))
	ev := output.NewEvent(c.Info(), "keychain_list", outcome, module.Resource("keychain", "user search list", ""), "listing configured user keychains")
	ev = output.WithDetails(ev, map[string]any{"paths": paths, "count": len(paths)})
	if runErr != nil {
		ev = output.WithOutcome(ev, outcome, keychainCommandError("list-keychains", runErr, result.Output))
	}
	if err := emit(ev); err != nil {
		return err
	}
	if outcome == module.OutcomeError {
		return keychainCommandError("list-keychains", runErr, result.Output)
	}
	return nil
}

func (*credKeychainList) DryRun(module.Params) []string {
	return []string{"security list-keychains -d user"}
}

func (*credKeychainList) Cleanup(context.Context) error { return nil }

func init() {
	module.Register(func() module.Generator { return &credKeychainList{} })
}
