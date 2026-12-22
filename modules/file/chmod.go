package file

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"

	"github.com/0xv1n/macnoise/internal/output"
	"github.com/0xv1n/macnoise/internal/ownership"
	"github.com/0xv1n/macnoise/pkg/module"
)

type fileChmod struct {
	file ownership.File
	dirs []ownership.Directory
	mode os.FileMode
}

func (f *fileChmod) Info() module.ModuleInfo {
	return module.ModuleInfo{
		Name:        "file_chmod",
		EventTypes:  []string{"file_chmod"},
		Description: "Sets the mode of a newly created decoy file",
		Category:    module.CategoryFile,
		Tags:        []string{"file", "chmod", "permissions"},
		Privileges:  module.PrivilegeNone,
		MITRE: []module.MITRE{
			{Technique: "T1222", SubTech: ".002", Name: "File and Directory Permissions Modification: Linux and Mac Permissions"},
		},
		MinMacOS: "12.0",
	}
}

func (f *fileChmod) ParamSpecs() []module.ParamSpec {
	return []module.ParamSpec{
		{Name: "work_dir", Description: "Directory for the decoy file", Type: module.ParamPath, Required: true, Default: "/tmp/macnoise_chmod", Example: "/var/tmp/macnoise_chmod"},
		{Name: "mode", Description: "New permission mode in four-digit octal form (owner read required)", Type: module.ParamString, Default: "0755", Example: "0644"},
	}
}

func chmodMode(params module.Params) (os.FileMode, error) {
	raw := params.String("mode", "0755")
	if len(raw) != 4 || raw[0] != '0' {
		return 0, fmt.Errorf("mode must be four octal digits from 0400 to 0777 with owner read permission")
	}
	parsed, err := strconv.ParseUint(raw, 8, 9)
	if err != nil || parsed&0o400 == 0 {
		return 0, fmt.Errorf("mode must be four octal digits from 0400 to 0777 with owner read permission")
	}
	return os.FileMode(parsed), nil
}

func (f *fileChmod) ValidateParams(params module.Params) error {
	if params.String("work_dir", "/tmp/macnoise_chmod") == "" {
		return fmt.Errorf("work_dir must not be empty")
	}
	_, err := chmodMode(params)
	return err
}

func (f *fileChmod) CheckPrereqs(ctx context.Context, params module.Params) error {
	return f.ValidateParams(params)
}

func (f *fileChmod) OutputSpecs() []module.OutputSpec {
	return []module.OutputSpec{
		{Name: "path", Description: "Concrete decoy path whose mode was set", Type: module.ParamPath},
		{Name: "mode", Description: "Observed permission mode after the change", Type: module.ParamString},
	}
}

func (f *fileChmod) Generate(ctx context.Context, params module.Params, emit module.EventEmitter) error {
	mode, err := chmodMode(params)
	if err != nil {
		return err
	}
	workDir := params.String("work_dir", "/tmp/macnoise_chmod")
	if workDir == "" {
		return fmt.Errorf("work_dir must not be empty")
	}
	createdDirs, err := ownership.EnsureDirectories(workDir, 0o700)
	f.dirs = append(f.dirs, createdDirs...)
	if err != nil {
		return err
	}

	temp, err := os.CreateTemp(workDir, "macnoise_mode_*.txt")
	if err != nil {
		return err
	}
	path := temp.Name()
	initialInfo, err := temp.Stat()
	if err != nil {
		_ = temp.Close()
		return err
	}
	defer func() { _ = temp.Close() }()
	tracked := false
	defer func() {
		if !tracked {
			if current, err := os.Lstat(path); err == nil && os.SameFile(initialInfo, current) {
				_ = os.Remove(path)
			}
		}
	}()
	if _, err := temp.WriteString("MacNoise file mode telemetry\n"); err != nil {
		return err
	}
	f.file, err = ownership.CaptureFile(path)
	if err != nil {
		return err
	}
	tracked = true

	oldMode := initialInfo.Mode().Perm()
	f.mode = oldMode
	ev := output.NewEvent(f.Info(), "file_chmod", module.OutcomeError, module.File(path), fmt.Sprintf("changing mode of %s", path))
	if err := temp.Chmod(mode); err != nil {
		ev = output.WithError(ev, err)
		return errors.Join(err, emit(ev))
	}
	changedInfo, err := temp.Stat()
	if err == nil {
		err = f.file.Verify()
	}
	if err != nil {
		ev = output.WithError(ev, err)
		return errors.Join(err, emit(ev))
	}
	newMode := changedInfo.Mode().Perm()
	if newMode != mode {
		err := fmt.Errorf("observed mode %04o does not match requested mode %04o", newMode, mode)
		ev = output.WithError(ev, err)
		return errors.Join(err, emit(ev))
	}
	f.mode = newMode
	ev.Outcome = module.OutcomeExecuted
	ev.Message = fmt.Sprintf("set mode of %s from %04o to %04o", path, oldMode, newMode)
	ev = output.WithDetails(ev, map[string]any{
		"path":     path,
		"old_mode": fmt.Sprintf("%04o", oldMode),
		"new_mode": fmt.Sprintf("%04o", newMode),
	})
	if err := emit(ev); err != nil {
		return err
	}
	return errors.Join(
		module.PublishOutput(ctx, "path", path),
		module.PublishOutput(ctx, "mode", fmt.Sprintf("%04o", newMode)),
	)
}

func (f *fileChmod) DryRun(params module.Params) []string {
	return []string{fmt.Sprintf("create a private decoy in %s and change its mode from 0600 to %s", params.String("work_dir", "/tmp/macnoise_chmod"), params.String("mode", "0755"))}
}

func (f *fileChmod) Cleanup(ctx context.Context) error {
	if f.file.Path() != "" {
		if current, err := os.Lstat(f.file.Path()); err == nil && current.Mode().Perm() != f.mode {
			return fmt.Errorf("cleanup conflict: %s mode changed after macnoise set it", f.file.Path())
		} else if err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return errors.Join(f.file.Remove(), ownership.RemoveDirectories(f.dirs))
}

func init() {
	module.Register(func() module.Generator { return &fileChmod{} })
}
