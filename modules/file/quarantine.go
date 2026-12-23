package file

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/0xv1n/macnoise/internal/output"
	"github.com/0xv1n/macnoise/internal/subprocess"
	"github.com/0xv1n/macnoise/pkg/module"
)

const quarantineXattr = "com.apple.quarantine"

type quarantineChange struct {
	path          string
	file          os.FileInfo
	before        string
	beforePresent bool
	after         string
	afterPresent  bool
}

type fileQuarantineSet struct{ change quarantineChange }
type fileQuarantineRemove struct{ change quarantineChange }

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
		EventTypes:  []string{"xattr_quarantine_remove", "xattr_quarantine_check"},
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
	return []module.OutputSpec{{Name: "path", Description: "Literal file checked by this invocation", Type: module.ParamPath}}
}

func quarantineTarget(params module.Params) (string, error) {
	path := params.String("target_path", "")
	if path == "" {
		return "", errors.New("target_path is required")
	}
	return path, nil
}

func readQuarantine(ctx context.Context, path string) (string, bool, error) {
	listed, err := subprocess.Run(ctx, "xattr", path)
	if err != nil {
		return "", false, fmt.Errorf("list xattrs on %s: %w: %s", path, err, strings.TrimSpace(string(listed.Output)))
	}
	for _, name := range strings.Split(string(listed.Output), "\n") {
		if strings.TrimSpace(name) != quarantineXattr {
			continue
		}
		value, err := subprocess.Run(ctx, "xattr", "-p", "-x", quarantineXattr, path)
		if err != nil {
			return "", false, fmt.Errorf("read quarantine xattr on %s: %w: %s", path, err, strings.TrimSpace(string(value.Output)))
		}
		return strings.ToLower(strings.Join(strings.Fields(string(value.Output)), "")), true, nil
	}
	return "", false, nil
}

func captureQuarantine(ctx context.Context, path string) (quarantineChange, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return quarantineChange{}, fmt.Errorf("inspect %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return quarantineChange{}, fmt.Errorf("quarantine target is not a regular file: %s", path)
	}
	value, present, err := readQuarantine(ctx, path)
	if err != nil {
		return quarantineChange{}, err
	}
	return quarantineChange{path: path, file: info, before: value, beforePresent: present}, nil
}

func (c *quarantineChange) restore(ctx context.Context) error {
	if c.path == "" {
		return nil
	}
	info, err := os.Lstat(c.path)
	if err != nil {
		return fmt.Errorf("cleanup conflict: inspect quarantine target %s: %w", c.path, err)
	}
	if !info.Mode().IsRegular() || !os.SameFile(c.file, info) {
		return fmt.Errorf("cleanup conflict: quarantine target %s changed identity", c.path)
	}
	value, present, err := readQuarantine(ctx, c.path)
	if err != nil {
		return err
	}
	if present == c.beforePresent && value == c.before {
		*c = quarantineChange{}
		return nil
	}
	if present != c.afterPresent || value != c.after {
		return fmt.Errorf("cleanup conflict: quarantine xattr on %s changed after macnoise wrote it", c.path)
	}
	var result subprocess.Result
	if c.beforePresent {
		result, err = subprocess.Run(ctx, "xattr", "-w", "-x", quarantineXattr, c.before, c.path)
	} else {
		result, err = subprocess.Run(ctx, "xattr", "-d", quarantineXattr, c.path)
	}
	if err != nil {
		return fmt.Errorf("restore quarantine xattr on %s: %w: %s", c.path, err, strings.TrimSpace(string(result.Output)))
	}
	*c = quarantineChange{}
	return nil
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
	change, err := captureQuarantine(ctx, path)
	if err != nil {
		return err
	}
	value := "0081;00000000;macnoise;"
	if runID := module.RunIDFromContext(ctx); runID != "" {
		value = "0081;00000000;macnoise-" + runID + ";"
	}
	change.after, change.afterPresent = hex.EncodeToString([]byte(value)), true
	f.change = change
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
	change, err := captureQuarantine(ctx, path)
	if err != nil {
		return err
	}
	if !change.beforePresent {
		info := f.Info()
		ev := output.NewEvent(info, info.EventTypes[1], module.OutcomeIndeterminate, module.File(path),
			fmt.Sprintf("quarantine xattr already absent on %s", path))
		ev.MITRE = []module.MITRE{}
		ev = output.WithDetails(ev, map[string]any{"path": path, "xattr": quarantineXattr, "changed": false, "reason": "attribute_absent"})
		return errors.Join(emit(ev), module.PublishOutput(ctx, "path", path))
	}
	f.change = change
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

func (f *fileQuarantineSet) Cleanup(ctx context.Context) error    { return f.change.restore(ctx) }
func (f *fileQuarantineRemove) Cleanup(ctx context.Context) error { return f.change.restore(ctx) }

func init() {
	module.Register(func() module.Generator { return &fileQuarantineSet{} })
	module.Register(func() module.Generator { return &fileQuarantineRemove{} })
}
