package file

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/0xv1n/macnoise/internal/output"
	"github.com/0xv1n/macnoise/internal/ownership"
	"github.com/0xv1n/macnoise/pkg/module"
)

type fileModify struct {
	created      ownership.File
	dirs         []ownership.Directory
	modifiedPath string
	before       os.FileInfo
	modifiedSize int64
	modifiedHash [sha256.Size]byte
}

func (f *fileModify) Info() module.ModuleInfo {
	return module.ModuleInfo{
		Name:        "file_modify",
		EventTypes:  []string{"file_modify"},
		Description: "Modifies an existing file's content to generate file write/modify telemetry",
		Category:    module.CategoryFile,
		Tags:        []string{"file", "modify", "write"},
		Privileges:  module.PrivilegeNone,
		MITRE: []module.MITRE{
			{Technique: "T1565", SubTech: ".001", Name: "Data Manipulation: Stored Data Manipulation"},
		},
		Author:   "0xv1n",
		MinMacOS: "12.0",
	}
}

func (f *fileModify) ParamSpecs() []module.ParamSpec {
	return []module.ParamSpec{
		{Name: "target_path", Description: "File to modify (created if absent)", Type: module.ParamPath, Required: true, Default: "/tmp/macnoise_modify_target.txt", Example: "/tmp/test.txt"},
		{Name: "content", Description: "Content to append", Type: module.ParamString, Default: "macnoise modification", Example: "injected data"},
	}
}

func (f *fileModify) CheckPrereqs(ctx context.Context, params module.Params) error { return nil }

func (f *fileModify) OutputSpecs() []module.OutputSpec {
	return []module.OutputSpec{{Name: "path", Description: "Concrete path modified by this invocation", Type: module.ParamPath}}
}

func (f *fileModify) Generate(ctx context.Context, params module.Params, emit module.EventEmitter) error {
	targetPath := params.String("target_path", "/tmp/macnoise_modify_target.txt")
	content := params.String("content", "macnoise modification")
	info := f.Info()

	var file *os.File
	var before os.FileInfo
	var originalSize int64
	digest := sha256.New()
	writePath, err := filepath.EvalSymlinks(targetPath)
	switch {
	case os.IsNotExist(err):
		f.dirs, err = ownership.EnsureDirectories(filepath.Dir(targetPath), 0o755)
		if err != nil {
			err = fmt.Errorf("create parent directory: %w", err)
		}
	case err == nil:
		// Cleanup must be able to open the same file for truncation.
		file, err = openNonblockingFile(writePath, os.O_RDWR)
		if err == nil {
			before, err = file.Stat()
		}
		if err == nil && !before.Mode().IsRegular() {
			err = fmt.Errorf("file modify target is not a regular file: %s", targetPath)
		}
		if err == nil {
			originalSize = before.Size()
			_, err = io.CopyN(digest, file, originalSize)
		}
	}

	addition := fmt.Sprintf("\n%s [%s]", content, time.Now().UTC())
	ev := output.NewEvent(info, "file_modify", module.OutcomeError, module.File(targetPath), fmt.Sprintf("modifying %s", targetPath))
	if file != nil {
		if err == nil {
			err = f.appendToFile(writePath, before, digest, addition)
		}
		err = errors.Join(err, file.Close())
	} else if err == nil {
		f.created, err = ownership.CreateFileFrom(targetPath, strings.NewReader(addition), 0o644)
	}
	if err != nil {
		ev = output.WithError(ev, err)
		return errors.Join(err, emit(ev))
	}
	ev.Outcome = module.OutcomeExecuted
	ev.Message = fmt.Sprintf("modified %s (+%d bytes)", targetPath, len(addition))
	ev = output.WithDetails(ev, map[string]any{
		"path":      targetPath,
		"orig_size": originalSize,
		"new_size":  originalSize + int64(len(addition)),
	})
	return errors.Join(module.PublishOutput(ctx, "path", targetPath), emit(ev))
}

func (f *fileModify) appendToFile(path string, before os.FileInfo, digest hash.Hash, addition string) (err error) {
	file, err := openNonblockingFile(path, os.O_WRONLY|os.O_APPEND)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	current, err := file.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(before, current) {
		return fmt.Errorf("file modify conflict: %s was replaced", path)
	}
	if err := verifyModifySnapshot(path, before); err != nil {
		return fmt.Errorf("file modify conflict: %w", err)
	}

	written, err := file.WriteString(addition)
	if written > 0 {
		// Track the version produced by this write, including a partial append.
		_, _ = io.WriteString(digest, addition[:written])
		f.modifiedPath = path
		f.before = before
		f.modifiedSize = before.Size() + int64(written)
		copy(f.modifiedHash[:], digest.Sum(nil))
	}
	return err
}

func verifyModifySnapshot(path string, expected os.FileInfo) error {
	current, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect %s: %w", path, err)
	}
	if !os.SameFile(expected, current) || current.Size() != expected.Size() ||
		current.Mode() != expected.Mode() || !current.ModTime().Equal(expected.ModTime()) {
		return fmt.Errorf("%s changed during inspection", path)
	}
	return nil
}

func (f *fileModify) DryRun(params module.Params) []string {
	target := params.String("target_path", "/tmp/macnoise_modify_target.txt")
	content := params.String("content", "macnoise modification")
	return []string{
		fmt.Sprintf("read original content of %s", target),
		fmt.Sprintf("append %q with timestamp to %s", content, target),
	}
}

func (f *fileModify) Cleanup(ctx context.Context) error {
	if f.modifiedPath == "" {
		return errors.Join(f.created.Remove(), ownership.RemoveDirectories(f.dirs))
	}
	file, err := openNonblockingFile(f.modifiedPath, os.O_RDWR)
	if err != nil {
		return fmt.Errorf("cleanup conflict: open %s: %w", f.modifiedPath, err)
	}
	defer func() { _ = file.Close() }()
	current, err := file.Stat()
	if err != nil {
		return fmt.Errorf("cleanup conflict: inspect %s: %w", f.modifiedPath, err)
	}
	if !current.Mode().IsRegular() || !os.SameFile(f.before, current) || current.Size() != f.modifiedSize {
		return fmt.Errorf("cleanup conflict: %s changed after macnoise wrote it", f.modifiedPath)
	}
	digest := sha256.New()
	if _, err := io.CopyN(digest, file, f.modifiedSize); err != nil {
		return fmt.Errorf("cleanup conflict: read %s: %w", f.modifiedPath, err)
	}
	var actual [sha256.Size]byte
	copy(actual[:], digest.Sum(nil))
	if actual != f.modifiedHash {
		return fmt.Errorf("cleanup conflict: %s changed after macnoise wrote it", f.modifiedPath)
	}
	if err := verifyModifySnapshot(f.modifiedPath, current); err != nil {
		return fmt.Errorf("cleanup conflict: %w", err)
	}
	if err := file.Truncate(f.before.Size()); err != nil {
		return err
	}
	f.modifiedPath = ""
	f.before = nil
	return nil
}

func init() {
	module.Register(func() module.Generator { return &fileModify{} })
}
