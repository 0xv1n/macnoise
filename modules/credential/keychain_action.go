package credential

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/0xv1n/macnoise/internal/prereqs"
	"github.com/0xv1n/macnoise/internal/subprocess"
	"github.com/0xv1n/macnoise/pkg/module"
)

type credKeychainAction struct{ action string }

func (c *credKeychainAction) Info() module.ModuleInfo {
	return module.ModuleInfo{
		Name:        "cred_keychain_" + c.action,
		EventTypes:  []string{"keychain_" + c.action + "_attempt", "keychain_target_check"},
		Description: "Attempts to " + c.action + " a configured user keychain",
		Category:    module.CategoryCredential,
		Tags:        []string{"credentials", "keychain", "security"},
		Privileges:  module.PrivilegeNone,
		MITRE: []module.MITRE{
			{Technique: "T1555", SubTech: ".001", Name: "Credentials from Password Stores: Keychain"},
		},
		Author:   "0xv1n",
		MinMacOS: "12.0",
	}
}

func (c *credKeychainAction) ParamSpecs() []module.ParamSpec {
	specs := []module.ParamSpec{{
		Name:        "keychain_path",
		Description: "Literal keychain path (defaults to the configured user keychain)",
		Type:        module.ParamPath,
		Example:     "/tmp/macnoise-demo.keychain-db",
	}}
	if c.action == "unlock" {
		specs = append(specs, module.ParamSpec{
			Name:        "password",
			Description: "Password for the unlock attempt (empty commonly produces denial telemetry)",
			Type:        module.ParamString,
			Sensitive:   true,
			Default:     "",
		})
	}
	return specs
}

func (*credKeychainAction) CheckPrereqs(context.Context, module.Params) error {
	return prereqs.CheckCommand("security")
}

func (c *credKeychainAction) Generate(ctx context.Context, params module.Params, emit module.EventEmitter) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	info := c.Info()
	var path string
	var targetOutcome module.Outcome
	var targetErr error
	if _, provided := params["keychain_path"]; provided {
		path, targetOutcome, targetErr = inspectKeychain(params.String("keychain_path", ""))
	} else {
		path, targetOutcome, targetErr = resolveDefaultKeychain(ctx, nil)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if targetOutcome != module.OutcomeExecuted {
		if err := emit(keychainTargetEvent(info, c.action, path, targetOutcome, targetErr)); err != nil {
			return err
		}
		if targetOutcome == module.OutcomeError {
			return targetErr
		}
		return nil
	}

	args := []string{"dump-keychain", path}
	if c.action == "unlock" {
		args = []string{"unlock-keychain", "-p", params.String("password", ""), path}
	}
	result, runErr := subprocess.Run(ctx, "security", args...)
	if result.PID == 0 {
		return keychainCommandError(args[0], runErr, result.Output)
	}
	commandOutput := strings.TrimSpace(string(result.Output))
	if err := ctx.Err(); err != nil {
		return errors.Join(err, emit(keychainAttemptEvent(info, c.action, path, module.OutcomeIndeterminate, err, commandOutput)))
	}
	outcome := keychainCommandOutcome(runErr, commandOutput)
	var observationErr error
	if runErr != nil {
		observationErr = keychainCommandError(args[0], runErr, result.Output)
	}
	if err := emit(keychainAttemptEvent(info, c.action, path, outcome, observationErr, commandOutput)); err != nil {
		return err
	}
	if outcome == module.OutcomeError {
		return observationErr
	}
	return nil
}

func (c *credKeychainAction) DryRun(params module.Params) []string {
	path := params.String("keychain_path", "")
	steps := make([]string, 0, 2)
	if path == "" {
		path = "<configured user keychain>"
		steps = append(steps, "resolve configured user keychain (default, then search list)")
	}
	if c.action == "unlock" {
		return append(steps, fmt.Sprintf("security unlock-keychain -p %s %s", module.RedactedValue, path))
	}
	return append(steps, fmt.Sprintf("security dump-keychain %s", path))
}

func (*credKeychainAction) Cleanup(context.Context) error { return nil }

func init() {
	module.Register(func() module.Generator { return &credKeychainAction{action: "unlock"} })
	module.Register(func() module.Generator { return &credKeychainAction{action: "dump"} })
}
