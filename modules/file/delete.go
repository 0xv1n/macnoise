package file

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/0xv1n/macnoise/internal/output"
	"github.com/0xv1n/macnoise/internal/ownership"
	"github.com/0xv1n/macnoise/pkg/module"
)

type fileDelete struct {
	file ownership.File
	dir  ownership.Directory
}

func (f *fileDelete) Info() module.ModuleInfo {
	return module.ModuleInfo{
		Name:        "file_delete",
		EventTypes:  []string{"dir_create", "file_create", "file_delete"},
		Description: "Creates and deletes one owned decoy file in a private directory",
		Category:    module.CategoryFile,
		Tags:        []string{"file", "delete"},
		Privileges:  module.PrivilegeNone,
		MITRE:       []module.MITRE{{Technique: "T1070", SubTech: ".004", Name: "Indicator Removal: File Deletion"}},
		Author:      "0xv1n",
		MinMacOS:    "12.0",
	}
}

func (f *fileDelete) ParamSpecs() []module.ParamSpec {
	return []module.ParamSpec{{
		Name: "base_dir", Description: "Existing directory for the private decoy directory",
		Type: module.ParamPath, Default: "/tmp", Example: "/var/tmp",
	}}
}

func (f *fileDelete) CheckPrereqs(context.Context, module.Params) error { return nil }

func (f *fileDelete) Generate(ctx context.Context, params module.Params, emit module.EventEmitter) error {
	info := f.Info()
	baseDir := params.String("base_dir", "/tmp")
	dir, err := ownership.CreateTempDirectory(baseDir, "macnoise-delete-")
	if err != nil {
		ev := output.NewEvent(info, "dir_create", module.OutcomeError, module.File(baseDir), "could not create private decoy directory")
		ev.MITRE = []module.MITRE{}
		return errors.Join(err, emit(output.WithError(ev, err)))
	}
	f.dir = dir
	ev := output.NewEvent(info, "dir_create", module.OutcomeExecuted, module.File(dir.Path()), "created private decoy directory")
	ev.MITRE = []module.MITRE{}
	if err := emit(ev); err != nil {
		return err
	}

	path := filepath.Join(dir.Path(), "delete-me.txt")
	content := []byte("MacNoise file deletion decoy\n")
	owned, err := ownership.CreateFile(path, content, 0o600)
	if err != nil {
		ev := output.NewEvent(info, "file_create", module.OutcomeError, module.File(path), "could not create deletion decoy")
		ev.MITRE = []module.MITRE{}
		return errors.Join(err, emit(output.WithError(ev, err)))
	}
	f.file = owned
	ev = output.NewEvent(info, "file_create", module.OutcomeExecuted, module.File(path), "created deletion decoy")
	ev.MITRE = []module.MITRE{}
	ev = output.WithDetails(ev, map[string]any{"path": path, "size": len(content)})
	if err := emit(ev); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	err = owned.Remove()
	ev = output.NewEvent(info, "file_delete", module.OutcomeExecuted, module.File(path), fmt.Sprintf("deleted %s", path))
	if err != nil {
		ev = output.WithError(ev, err)
		return errors.Join(err, emit(ev))
	}
	return emit(ev)
}

func (f *fileDelete) DryRun(params module.Params) []string {
	return []string{fmt.Sprintf("create a private directory under %s, create one decoy file, then delete it", params.String("base_dir", "/tmp"))}
}

func (f *fileDelete) Cleanup(context.Context) error {
	err := f.file.Remove()
	if f.dir.Path() != "" {
		err = errors.Join(err, ownership.RemoveDirectories([]ownership.Directory{f.dir}))
	}
	f.file = ownership.File{}
	f.dir = ownership.Directory{}
	return err
}

func init() {
	module.Register(func() module.Generator { return &fileDelete{} })
}
