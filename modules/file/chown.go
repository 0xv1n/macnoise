package file

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/0xv1n/macnoise/internal/output"
	"github.com/0xv1n/macnoise/internal/ownership"
	"github.com/0xv1n/macnoise/pkg/module"
)

type fileChown struct {
	file ownership.File
	dir  ownership.Directory
	uid  int
	gid  int
}

func (f *fileChown) Info() module.ModuleInfo {
	return module.ModuleInfo{
		Name:        "file_chown",
		EventTypes:  []string{"file_chown"},
		Description: "Changes the owner or group of a newly created decoy file",
		Category:    module.CategoryFile,
		Tags:        []string{"file", "chown", "ownership"},
		Privileges:  module.PrivilegeNone,
		MITRE:       []module.MITRE{{Technique: "T1222", SubTech: ".002", Name: "File and Directory Permissions Modification: Linux and Mac Permissions"}},
		MinMacOS:    "12.0",
	}
}

func (f *fileChown) ParamSpecs() []module.ParamSpec {
	return []module.ParamSpec{
		{Name: "base_dir", Description: "Parent for a private decoy directory", Type: module.ParamPath, Required: true, Default: "/tmp", Example: "/var/tmp"},
		{Name: "uid", Description: "New owner ID (-1 preserves the current owner)", Type: module.ParamInteger, Default: -1, Example: 0, Range: &module.IntegerRange{Min: -1}},
		{Name: "gid", Description: "New group ID (-1 chooses a different group when uid is also -1)", Type: module.ParamInteger, Default: -1, Example: 12, Range: &module.IntegerRange{Min: -1}},
	}
}

func (f *fileChown) CheckPrereqs(context.Context, module.Params) error { return nil }

func (f *fileChown) OutputSpecs() []module.OutputSpec {
	return []module.OutputSpec{{Name: "path", Description: "Concrete decoy path used for the ownership action", Type: module.ParamPath}}
}

func alternateGroup(current int) (int, error) {
	groups, err := os.Getgroups()
	if err != nil {
		return 0, err
	}
	for _, group := range groups {
		if group != current {
			return group, nil
		}
	}
	return 0, fmt.Errorf("no alternate group is available; set uid or gid explicitly")
}

func ownerIDs(info os.FileInfo) (int, int, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, fmt.Errorf("file ownership metadata is unavailable")
	}
	return int(stat.Uid), int(stat.Gid), nil
}

func (f *fileChown) Generate(ctx context.Context, params module.Params, emit module.EventEmitter) error {
	baseDir := params.String("base_dir", "/tmp")
	if baseDir == "" {
		return fmt.Errorf("base_dir must not be empty")
	}
	uid := params.Int("uid", -1)
	gid := params.Int("gid", -1)
	if uid < -1 || gid < -1 {
		return fmt.Errorf("uid and gid must be -1 or nonnegative")
	}
	var err error
	f.dir, err = ownership.CreateTempDirectory(baseDir, "macnoise_chown_*")
	if err != nil {
		return err
	}
	path := filepath.Join(f.dir.Path(), "decoy.txt")
	f.file, err = ownership.CreateFile(path, []byte("MacNoise file owner telemetry\n"), 0o600)
	if err != nil {
		return err
	}
	target, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = target.Close() }()
	before, err := target.Stat()
	if err != nil {
		return err
	}
	oldUID, oldGID, err := ownerIDs(before)
	if err != nil {
		return err
	}
	f.uid, f.gid = oldUID, oldGID
	if uid == -1 && gid == -1 {
		gid, err = alternateGroup(oldGID)
		if err != nil {
			return err
		}
	}
	ev := output.NewEvent(f.Info(), "file_chown", module.OutcomeError, module.File(path), fmt.Sprintf("changing ownership of %s", path))
	ev = output.WithDetails(ev, map[string]any{"path": path, "old_uid": oldUID, "old_gid": oldGID, "requested_uid": uid, "requested_gid": gid})
	targetUID, targetGID := oldUID, oldGID
	if uid >= 0 {
		targetUID = uid
	}
	if gid >= 0 {
		targetGID = gid
	}
	if targetUID == oldUID && targetGID == oldGID {
		ev.Outcome = module.OutcomeIndeterminate
		ev.Message = fmt.Sprintf("ownership of %s is already %d:%d", path, oldUID, oldGID)
		if err := emit(ev); err != nil {
			return err
		}
		return module.PublishOutput(ctx, "path", path)
	}
	if err := target.Chown(uid, gid); err != nil {
		outcome := module.OutcomeError
		if os.IsPermission(err) {
			outcome = module.OutcomeDenied
			ev.Message = fmt.Sprintf("ownership change denied for %s", path)
		}
		ev = output.WithOutcome(ev, outcome, err)
		if emitErr := emit(ev); emitErr != nil {
			return errors.Join(err, emitErr)
		}
		if outcome == module.OutcomeDenied {
			return module.PublishOutput(ctx, "path", path)
		}
		return err
	}
	after, err := target.Stat()
	if err != nil {
		return errors.Join(err, emit(output.WithError(ev, err)))
	}
	newUID, newGID, err := ownerIDs(after)
	if err != nil {
		return errors.Join(err, emit(output.WithError(ev, err)))
	}
	if uid >= 0 && newUID != uid || gid >= 0 && newGID != gid {
		err := fmt.Errorf("observed owner %d:%d does not match requested %d:%d", newUID, newGID, uid, gid)
		return errors.Join(err, emit(output.WithError(ev, err)))
	}
	f.uid, f.gid = newUID, newGID
	ev.Outcome = module.OutcomeExecuted
	ev.Message = fmt.Sprintf("changed ownership of %s from %d:%d to %d:%d", path, oldUID, oldGID, newUID, newGID)
	ev = output.WithDetails(ev, map[string]any{"path": path, "old_uid": oldUID, "old_gid": oldGID, "new_uid": newUID, "new_gid": newGID})
	if err := emit(ev); err != nil {
		return err
	}
	return module.PublishOutput(ctx, "path", path)
}

func (f *fileChown) DryRun(params module.Params) []string {
	uid, gid := params.Int("uid", -1), params.Int("gid", -1)
	if uid == -1 && gid == -1 {
		return []string{fmt.Sprintf("create a private decoy beneath %s and change its group to another group of the current user with fchown", params.String("base_dir", "/tmp"))}
	}
	return []string{fmt.Sprintf("create a private decoy beneath %s and call fchown with uid=%d gid=%d (-1 preserves the current value)", params.String("base_dir", "/tmp"), uid, gid)}
}

func (f *fileChown) Cleanup(context.Context) error {
	if f.dir.Path() == "" {
		return nil
	}
	if path := f.file.Path(); path != "" {
		if info, err := os.Lstat(path); err == nil {
			uid, gid, err := ownerIDs(info)
			if err != nil {
				return err
			}
			if uid != f.uid || gid != f.gid {
				return fmt.Errorf("cleanup conflict: %s ownership changed after macnoise set it", path)
			}
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	return errors.Join(f.file.Remove(), ownership.RemoveDirectories([]ownership.Directory{f.dir}))
}

func init() {
	module.Register(func() module.Generator { return &fileChown{} })
}
