package file

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/0xv1n/macnoise/internal/output"
	"github.com/0xv1n/macnoise/internal/subprocess"
	"github.com/0xv1n/macnoise/pkg/module"
)

const quarantineXattr = "com.apple.quarantine"

type fileQuarantineSet struct{}
type fileQuarantineRemove struct{}

func (f *fileQuarantineSet) Info() module.ModuleInfo {
	return module.ModuleInfo{
		Name:        "file_quarantine_set",
		EventTypes:  []string{"xattr_quarantine_set"},
		Description: "Sets the quarantine extended attribute on one literal file",
		Category:    module.CategoryFile,
		Tags:        []string{"quarantine", "xattr", "set"},
		Privileges:  module.PrivilegeNone,
		Author:      "0xv1n",
		MinMacOS:    "12.0",
	}
}

func (f *fileQuarantineRemove) Info() module.ModuleInfo {
	return module.ModuleInfo{
		Name:        "file_quarantine_remove",
		EventTypes:  []string{"xattr_quarantine_remove"},
		Description: "Removes the quarantine extended attribute from one literal file",
		Category:    module.CategoryFile,
		Tags:        []string{"quarantine", "xattr", "remove", "gatekeeper"},
		Privileges:  module.PrivilegeNone,
		MITRE: []module.MITRE{
			{Technique: "T1553", SubTech: ".001", Name: "Subvert Trust Controls: Gatekeeper Bypass"},
		},
		Author:   "0xv1n",
		MinMacOS: "12.0",
	}
}

func quarantineParams() []module.ParamSpec {
	return []module.ParamSpec{{Name: "target_path", Description: "Literal file whose quarantine attribute to change", Type: module.ParamPath, Required: true, Example: "/tmp/owned-decoy"}}
}

func quarantineOutputs() []module.OutputSpec {
	return []module.OutputSpec{{Name: "path", Description: "Literal file whose quarantine attribute changed", Type: module.ParamPath}}
}

func quarantineTarget(params module.Params) (string, error) {
	path := params.String("target_path", "")
	if path == "" {
		return "", errors.New("target_path is required")
	}
	return path, nil
}

func (f *fileQuarantineSet) ParamSpecs() []module.ParamSpec    { return quarantineParams() }
func (f *fileQuarantineRemove) ParamSpecs() []module.ParamSpec { return quarantineParams() }
func (f *fileQuarantineSet) OutputSpecs() []module.OutputSpec  { return quarantineOutputs() }
func (f *fileQuarantineRemove) OutputSpecs() []module.OutputSpec {
	return quarantineOutputs()
}
func (f *fileQuarantineSet) CheckPrereqs(_ context.Context, params module.Params) error {
	_, err := quarantineTarget(params)
	return err
}
func (f *fileQuarantineRemove) CheckPrereqs(_ context.Context, params module.Params) error {
	_, err := quarantineTarget(params)
	return err
}

func runQuarantineXattr(ctx context.Context, info module.ModuleInfo, action, path string, args []string, emit module.EventEmitter) error {
	result, err := subprocess.Run(ctx, "xattr", args...)
	if result.PID == 0 {
		return fmt.Errorf("xattr %s did not launch: %w", action, err)
	}
	ev := output.NewEvent(info, info.EventTypes[0], module.OutcomeExecuted, module.File(path),
		fmt.Sprintf("%s quarantine xattr on %s", action, path))
	details := map[string]any{"path": path, "action": action, "xattr": quarantineXattr, "pid": result.PID, "exit_code": result.ExitCode}
	if out := strings.TrimSpace(string(result.Output)); out != "" {
		details["output"] = out
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		ev = output.WithOutcome(ev, module.OutcomeIndeterminate, ctxErr)
		return errors.Join(ctxErr, emit(output.WithDetails(ev, details)))
	}
	if err != nil {
		ev = output.WithError(ev, fmt.Errorf("xattr %s: %w: %s", action, err, strings.TrimSpace(string(result.Output))))
		return errors.Join(err, emit(output.WithDetails(ev, details)))
	}
	return emit(output.WithDetails(ev, details))
}

func (f *fileQuarantineSet) Generate(ctx context.Context, params module.Params, emit module.EventEmitter) error {
	path, err := quarantineTarget(params)
	if err != nil {
		return err
	}
	value := "0081;00000000;macnoise;"
	if runID := module.RunIDFromContext(ctx); runID != "" {
		value = "0081;00000000;macnoise-" + runID + ";"
	}
	if err := runQuarantineXattr(ctx, f.Info(), "set", path, []string{"-w", quarantineXattr, value, path}, emit); err != nil {
		return err
	}
	return module.PublishOutput(ctx, "path", path)
}

func (f *fileQuarantineRemove) Generate(ctx context.Context, params module.Params, emit module.EventEmitter) error {
	path, err := quarantineTarget(params)
	if err != nil {
		return err
	}
	if err := runQuarantineXattr(ctx, f.Info(), "remove", path, []string{"-d", quarantineXattr, path}, emit); err != nil {
		return err
	}
	return module.PublishOutput(ctx, "path", path)
}

func (f *fileQuarantineSet) DryRun(params module.Params) []string {
	return []string{fmt.Sprintf("xattr -w %s %q %q", quarantineXattr, "0081;00000000;macnoise;", params.String("target_path", ""))}
}

func (f *fileQuarantineRemove) DryRun(params module.Params) []string {
	return []string{fmt.Sprintf("xattr -d %s %q", quarantineXattr, params.String("target_path", ""))}
}

func (f *fileQuarantineSet) Cleanup(context.Context) error    { return nil }
func (f *fileQuarantineRemove) Cleanup(context.Context) error { return nil }

func init() {
	module.Register(func() module.Generator { return &fileQuarantineSet{} })
	module.Register(func() module.Generator { return &fileQuarantineRemove{} })
}
