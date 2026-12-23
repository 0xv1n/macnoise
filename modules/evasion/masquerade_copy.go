package evasion

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/0xv1n/macnoise/internal/output"
	"github.com/0xv1n/macnoise/internal/ownership"
	"github.com/0xv1n/macnoise/pkg/module"
)

const (
	defaultMasqueradeStageDir = "/tmp/macnoise_masquerade"
	defaultMasqueradeSource   = "/usr/bin/true"
	defaultMasqueradeName     = "com.apple.WindowServer"
)

var errMasqueradeSourceNotRegular = errors.New("source is not a regular file")
var errMasqueradeDestination = errors.New("copy destination failed")

type evadeMasqueradeCopy struct {
	stagedBinary ownership.File
	createdDirs  []ownership.Directory
}

func (e *evadeMasqueradeCopy) Info() module.ModuleInfo {
	return module.ModuleInfo{
		Name:        "evade_masquerade_copy",
		EventTypes:  []string{"masquerade_copy"},
		Description: "Copies a benign executable under a name impersonating a legitimate macOS process",
		Category:    module.CategoryEvasion,
		Tags:        []string{"evasion", "masquerade", "rename", "defense-evasion"},
		Privileges:  module.PrivilegeNone,
		MITRE: []module.MITRE{
			{Technique: "T1036", SubTech: ".003", Name: "Masquerading: Rename System Utilities"},
			{Technique: "T1036", SubTech: ".005", Name: "Masquerading: Match Legitimate Name or Location"},
		},
		Author:   "0xv1n",
		MinMacOS: "12.0",
	}
}

func (e *evadeMasqueradeCopy) ParamSpecs() []module.ParamSpec {
	return []module.ParamSpec{
		{Name: "stage_dir", Description: "Directory for the masqueraded binary", Type: module.ParamPath, Default: defaultMasqueradeStageDir, Example: "/var/tmp/macnoise_masquerade"},
		{Name: "source_binary", Description: "Benign system utility to copy", Type: module.ParamPath, Default: defaultMasqueradeSource, Example: "/bin/cp"},
		{Name: "masquerade_name", Description: "Legitimate-looking filename for the copy", Type: module.ParamString, Default: defaultMasqueradeName, Example: "mdworker_shared"},
	}
}

func (e *evadeMasqueradeCopy) OutputSpecs() []module.OutputSpec {
	return []module.OutputSpec{{Name: "path", Description: "Concrete path of the copied executable", Type: module.ParamPath}}
}

func (e *evadeMasqueradeCopy) ValidateParams(params module.Params) error {
	name := params.String("masquerade_name", defaultMasqueradeName)
	if name == "" || name == "." || name == ".." || filepath.Base(name) != name {
		return fmt.Errorf("masquerade_name must be a filename: %q", name)
	}
	return nil
}

func (e *evadeMasqueradeCopy) CheckPrereqs(_ context.Context, params module.Params) error {
	return e.ValidateParams(params)
}

func copyExecutable(src, dst string) (ownership.File, error) {
	in, err := os.Open(src)
	if err != nil {
		return ownership.File{}, err
	}
	defer func() { _ = in.Close() }()
	info, err := in.Stat()
	if err != nil {
		return ownership.File{}, err
	}
	if !info.Mode().IsRegular() {
		return ownership.File{}, fmt.Errorf("%w: %s", errMasqueradeSourceNotRegular, src)
	}
	owned, err := ownership.CreateFileFrom(dst, in, 0o755)
	if err != nil {
		return ownership.File{}, fmt.Errorf("%w: %w", errMasqueradeDestination, err)
	}
	return owned, nil
}

func (e *evadeMasqueradeCopy) Generate(ctx context.Context, params module.Params, emit module.EventEmitter) error {
	if err := e.ValidateParams(params); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	stageDir := module.TagPath(params.String("stage_dir", defaultMasqueradeStageDir), module.RunIDFromContext(ctx))
	source := params.String("source_binary", defaultMasqueradeSource)
	dest := filepath.Join(stageDir, params.String("masquerade_name", defaultMasqueradeName))
	info := e.Info()
	ev := output.NewEvent(info, "masquerade_copy", module.OutcomeError, module.File(dest),
		fmt.Sprintf("copying %s to %s", source, dest))
	ev.MITRE = []module.MITRE{}
	dirs, err := ownership.EnsureDirectories(stageDir, 0o755)
	e.createdDirs = append(e.createdDirs, dirs...)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return errors.Join(err, emit(output.WithOutcome(ev, module.OutcomeDenied, err)))
		}
		return errors.Join(err, emit(output.WithError(ev, err)))
	}
	owned, err := copyExecutable(source, dest)
	if err != nil {
		switch {
		case (errors.Is(err, os.ErrNotExist) && !errors.Is(err, errMasqueradeDestination)), errors.Is(err, errMasqueradeSourceNotRegular):
			ev = output.WithOutcome(ev, module.OutcomeIndeterminate, err)
		case errors.Is(err, os.ErrPermission):
			ev = output.WithOutcome(ev, module.OutcomeDenied, err)
		default:
			ev = output.WithError(ev, err)
		}
		return errors.Join(err, emit(ev))
	}
	e.stagedBinary = owned
	ev.Outcome = module.OutcomeExecuted
	ev.MITRE = info.MITRE
	ev.Message = fmt.Sprintf("staged %s as %s", source, dest)
	ev = output.WithDetails(ev, map[string]any{
		"source": source, "path": dest, "masqueraded_as": filepath.Base(dest), "bytes_copied": owned.Size(),
	})
	if err := emit(ev); err != nil {
		return err
	}
	return module.PublishOutput(ctx, "path", dest)
}

func (e *evadeMasqueradeCopy) DryRun(params module.Params) []string {
	source := params.String("source_binary", defaultMasqueradeSource)
	dest := filepath.Join(params.String("stage_dir", defaultMasqueradeStageDir), params.String("masquerade_name", defaultMasqueradeName))
	return []string{fmt.Sprintf("copy %s to %s with executable permissions", source, dest)}
}

func (e *evadeMasqueradeCopy) Cleanup(context.Context) error {
	return errors.Join(e.stagedBinary.Remove(), ownership.RemoveDirectories(e.createdDirs))
}

func init() {
	module.Register(func() module.Generator { return &evadeMasqueradeCopy{} })
}
