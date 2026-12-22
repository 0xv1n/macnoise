package file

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

type fileRename struct {
	file ownership.File
	dir  ownership.Directory
}

func (f *fileRename) Info() module.ModuleInfo {
	return module.ModuleInfo{
		Name:        "file_rename",
		EventTypes:  []string{"dir_create", "file_create", "file_rename"},
		Description: "Renames one owned decoy file in a private directory",
		Category:    module.CategoryFile,
		Tags:        []string{"file", "rename"},
		Privileges:  module.PrivilegeNone,
		Author:      "0xv1n",
		MinMacOS:    "12.0",
	}
}

func (f *fileRename) ParamSpecs() []module.ParamSpec {
	return []module.ParamSpec{{
		Name: "base_dir", Description: "Existing directory for the private decoy directory",
		Type: module.ParamPath, Default: "/tmp", Example: "/var/tmp",
	}}
}

func (f *fileRename) OutputSpecs() []module.OutputSpec {
	return []module.OutputSpec{
		{Name: "path", Description: "Concrete path of the renamed decoy", Type: module.ParamPath},
		{Name: "paths", Description: "Renamed decoy as a path list for later steps", Type: module.ParamPathList},
	}
}

func (f *fileRename) CheckPrereqs(context.Context, module.Params) error { return nil }

func (f *fileRename) Generate(ctx context.Context, params module.Params, emit module.EventEmitter) error {
	info := f.Info()
	baseDir := params.String("base_dir", "/tmp")
	dir, err := ownership.CreateTempDirectory(baseDir, "macnoise-rename-")
	if err != nil {
		ev := output.NewEvent(info, "dir_create", module.OutcomeError, module.File(baseDir), "could not create private decoy directory")
		return errors.Join(err, emit(output.WithError(ev, err)))
	}
	f.dir = dir
	ev := output.NewEvent(info, "dir_create", module.OutcomeExecuted, module.File(dir.Path()), "created private decoy directory")
	if err := emit(ev); err != nil {
		return err
	}

	source := filepath.Join(dir.Path(), "before.txt")
	destination := filepath.Join(dir.Path(), "after.txt")
	content := []byte("MacNoise file rename decoy\n")
	owned, err := ownership.CreateFile(source, content, 0o600)
	if err != nil {
		ev := output.NewEvent(info, "file_create", module.OutcomeError, module.File(source), "could not create rename decoy")
		return errors.Join(err, emit(output.WithError(ev, err)))
	}
	f.file = owned
	ev = output.NewEvent(info, "file_create", module.OutcomeExecuted, module.File(source), "created rename decoy")
	ev = output.WithDetails(ev, map[string]any{"path": source, "size": len(content)})
	if err := emit(ev); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	err = owned.Verify()
	if err == nil {
		_, err = os.Lstat(destination)
		switch {
		case err == nil:
			err = fmt.Errorf("rename destination already exists: %s", destination)
		case os.IsNotExist(err):
			err = os.Rename(source, destination)
		}
	}
	ev = output.NewEvent(info, "file_rename", module.OutcomeExecuted, module.File(source), fmt.Sprintf("renamed %s to %s", source, destination))
	ev = output.WithDetails(ev, map[string]any{"source_path": source, "destination_path": destination})
	if err != nil {
		ev = output.WithError(ev, err)
		return errors.Join(err, emit(ev))
	}
	f.file = owned.AtPath(destination)
	if err := emit(ev); err != nil {
		return err
	}
	return errors.Join(module.PublishOutput(ctx, "path", destination), module.PublishOutput(ctx, "paths", []string{destination}))
}

func (f *fileRename) DryRun(params module.Params) []string {
	return []string{fmt.Sprintf("create a private directory under %s, create one decoy file, then rename it", params.String("base_dir", "/tmp"))}
}

func (f *fileRename) Cleanup(context.Context) error {
	err := f.file.Remove()
	if f.dir.Path() != "" {
		err = errors.Join(err, ownership.RemoveDirectories([]ownership.Directory{f.dir}))
	}
	f.file = ownership.File{}
	f.dir = ownership.Directory{}
	return err
}

func init() {
	module.Register(func() module.Generator { return &fileRename{} })
}
