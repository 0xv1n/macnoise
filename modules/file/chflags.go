package file

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"

	"github.com/0xv1n/macnoise/internal/output"
	"github.com/0xv1n/macnoise/internal/ownership"
	"github.com/0xv1n/macnoise/pkg/module"
)

type fileChflags struct {
	file ownership.File
	dirs []ownership.Directory
}

func (f *fileChflags) Info() module.ModuleInfo {
	return module.ModuleInfo{
		Name:        "file_chflags",
		EventTypes:  []string{"file_hide_chflags"},
		Description: "Hides an owned decoy file using chflags",
		Category:    module.CategoryFile,
		Tags:        []string{"hide", "chflags", "file-flags"},
		Privileges:  module.PrivilegeNone,
		MITRE: []module.MITRE{
			{Technique: "T1564", SubTech: ".001", Name: "Hide Artifacts: Hidden Files and Directories"},
		},
		Author:   "0xv1n",
		MinMacOS: "12.0",
	}
}

func (f *fileChflags) ParamSpecs() []module.ParamSpec {
	return []module.ParamSpec{{
		Name: "work_dir", Description: "Working directory for the decoy file", Type: module.ParamPath,
		Required: true, Default: "/tmp/macnoise_hide", Example: "/var/tmp/macnoise_hide",
	}}
}

func (f *fileChflags) CheckPrereqs(context.Context, module.Params) error { return nil }

func (f *fileChflags) Generate(ctx context.Context, params module.Params, emit module.EventEmitter) error {
	workDir := params.String("work_dir", "/tmp/macnoise_hide")
	createdDirs, err := ownership.EnsureDirectories(workDir, 0o755)
	f.dirs = append(f.dirs, createdDirs...)
	if err != nil {
		return fmt.Errorf("mkdir %s: %w", workDir, err)
	}
	path := filepath.Join(workDir, "visible_file.txt")
	f.file, err = ownership.CreateFile(path, []byte("macnoise chflags hidden test\n"), 0o644)
	if err != nil {
		return err
	}
	info := f.Info()
	ev := output.NewEvent(info, "file_hide_chflags", module.OutcomeError, module.File(path), fmt.Sprintf("hiding %s via chflags", path))
	out, err := exec.CommandContext(ctx, "chflags", "hidden", path).CombinedOutput()
	if err != nil {
		return errors.Join(err, emit(output.WithError(ev, fmt.Errorf("chflags hidden: %w: %s", err, out))))
	}
	ev.Outcome = module.OutcomeExecuted
	ev.Message = fmt.Sprintf("file hidden via chflags: %s", path)
	ev = output.WithDetails(ev, map[string]any{"path": path, "method": "chflags hidden"})
	return emit(ev)
}

func (f *fileChflags) DryRun(params module.Params) []string {
	workDir := params.String("work_dir", "/tmp/macnoise_hide")
	return []string{fmt.Sprintf("create %s/visible_file.txt and run chflags hidden on it", workDir)}
}

func (f *fileChflags) Cleanup(context.Context) error {
	err := errors.Join(f.file.Remove(), ownership.RemoveDirectories(f.dirs))
	f.file = ownership.File{}
	f.dirs = nil
	return err
}

func init() {
	module.Register(func() module.Generator { return &fileChflags{} })
}
