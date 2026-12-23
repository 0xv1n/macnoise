package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/0xv1n/macnoise/internal/output"
	"github.com/0xv1n/macnoise/pkg/module"
)

const (
	shellProfileMarkerStart = "# macnoise-marker-start"
	shellProfileMarkerEnd   = "# macnoise-marker-end"
)

type svcShellProfile struct {
	targetFile string
	block      string
	file       os.FileInfo
	created    bool
}

func (s *svcShellProfile) Info() module.ModuleInfo {
	return module.ModuleInfo{
		Name:        "svc_shell_profile",
		EventTypes:  []string{"shell_profile_modify"},
		Description: "Appends a marked payload block to a shell profile file to simulate shell persistence",
		Category:    module.CategoryService,
		Tags:        []string{"shell-profile", "persistence", "zshrc", "bashrc"},
		Privileges:  module.PrivilegeNone,
		MITRE: []module.MITRE{
			{Technique: "T1546", SubTech: ".004", Name: "Event Triggered Execution: Unix Shell Configuration Modification"},
		},
		Author:   "0xv1n",
		MinMacOS: "12.0",
	}
}

func (s *svcShellProfile) ParamSpecs() []module.ParamSpec {
	return []module.ParamSpec{
		{Name: "target", Description: "Shell profile file to modify", Type: module.ParamPath, Default: "~/.zshrc", Example: "~/.bash_profile"},
		{Name: "payload", Description: "Shell expression to inject between markers", Type: module.ParamString, Default: "export MACNOISE_PERSIST=1", Example: "alias ls='ls -la'"},
	}
}

func (s *svcShellProfile) CheckPrereqs(ctx context.Context, params module.Params) error { return nil }

func (s *svcShellProfile) Generate(ctx context.Context, params module.Params, emit module.EventEmitter) error {
	target := params.String("target", "~/.zshrc")
	payload := params.String("payload", "export MACNOISE_PERSIST=1")
	info := s.Info()

	if strings.HasPrefix(target, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return fmt.Errorf("cannot determine home directory: %w", err)
		}
		target = filepath.Join(home, target[2:])
	}
	// The run ID on the start marker correlates the profile change to the run.
	startMarker := shellProfileMarkerStart
	if runID := module.RunIDFromContext(ctx); runID != "" {
		startMarker += " mn:" + runID
	}
	block := fmt.Sprintf("\n%s\n%s\n%s\n", startMarker, payload, shellProfileMarkerEnd)

	ev := output.NewEvent(info, "shell_profile_modify", module.OutcomeError, module.File(target), fmt.Sprintf("appending persistence marker to %s", target))
	if err := s.appendBlock(target, block); err != nil {
		ev = output.WithError(ev, err)
		return errors.Join(err, emit(ev))
	}

	ev.Outcome = module.OutcomeExecuted
	ev.Message = fmt.Sprintf("persistence marker block appended to %s", target)
	ev = output.WithDetails(ev, map[string]any{
		"target":  target,
		"payload": payload,
		"block":   block,
	})
	return emit(ev)
}

func (s *svcShellProfile) appendBlock(target, block string) (err error) {
	before, err := os.Lstat(target)
	created := os.IsNotExist(err)
	flags := os.O_APPEND | os.O_RDWR
	if created {
		flags |= os.O_CREATE | os.O_EXCL
	} else if err != nil {
		return err
	} else if !before.Mode().IsRegular() {
		return fmt.Errorf("profile %s is not a regular file", target)
	}

	f, err := os.OpenFile(target, flags, 0o644)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	opened, err := f.Stat()
	if err != nil {
		return err
	}
	if created {
		s.targetFile, s.file, s.created = target, opened, true
	} else {
		if !os.SameFile(before, opened) {
			return fmt.Errorf("profile %s was replaced", target)
		}
		data, err := io.ReadAll(f)
		if err != nil {
			return err
		}
		if strings.Contains(string(data), block) {
			return fmt.Errorf("profile %s already contains the marker block", target)
		}
	}
	if err := verifyProfileVersion(target, opened); err != nil {
		return err
	}
	written, err := f.WriteString(block)
	if written > 0 {
		s.targetFile, s.file, s.created, s.block = target, opened, created, block
	}
	return err
}

func (s *svcShellProfile) DryRun(params module.Params) []string {
	target := params.String("target", "~/.zshrc")
	payload := params.String("payload", "export MACNOISE_PERSIST=1")
	return []string{
		fmt.Sprintf("append %s/%s/%s block to %s", shellProfileMarkerStart, payload, shellProfileMarkerEnd, target),
	}
}

func (s *svcShellProfile) Cleanup(ctx context.Context) error {
	if s.file == nil {
		return nil
	}
	if err := s.cleanupBlock(); err != nil {
		return fmt.Errorf("svc_shell_profile cleanup %s: %w", s.targetFile, err)
	}
	s.targetFile, s.block, s.file, s.created = "", "", nil, false
	return nil
}

func (s *svcShellProfile) cleanupBlock() (err error) {
	current, err := os.Lstat(s.targetFile)
	if err != nil {
		return err
	}
	if !current.Mode().IsRegular() || !os.SameFile(s.file, current) {
		return fmt.Errorf("owned profile was replaced")
	}
	f, err := os.OpenFile(s.targetFile, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	opened, err := f.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(current, opened) {
		return fmt.Errorf("owned profile was replaced")
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return err
	}
	content := string(data)
	if s.block != "" {
		content, err = removeOwnedBlock(content, s.block)
		if err != nil {
			return err
		}
	}
	if err := verifyProfileVersion(s.targetFile, opened); err != nil {
		return err
	}
	if s.created && content == "" {
		return os.Remove(s.targetFile)
	}
	if s.block == "" {
		return nil
	}
	if _, err := f.WriteAt([]byte(content), 0); err != nil {
		return err
	}
	return f.Truncate(int64(len(content)))
}

func verifyProfileVersion(path string, opened os.FileInfo) error {
	current, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !current.Mode().IsRegular() || !os.SameFile(opened, current) || current.Mode() != opened.Mode() ||
		current.Size() != opened.Size() || current.ModTime() != opened.ModTime() {
		return fmt.Errorf("profile %s changed while it was inspected", path)
	}
	return nil
}

func removeOwnedBlock(content, block string) (string, error) {
	start := strings.Index(content, block)
	if start < 0 {
		return "", fmt.Errorf("owned marker block was removed or modified")
	}
	if start != strings.LastIndex(content, block) {
		return "", fmt.Errorf("owned marker block occurs more than once")
	}
	return content[:start] + content[start+len(block):], nil
}

func init() {
	module.Register(func() module.Generator { return &svcShellProfile{} })
}
