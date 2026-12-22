package process

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/0xv1n/macnoise/internal/output"
	"github.com/0xv1n/macnoise/pkg/module"
)

type procInject struct{}

// injectOutcome records whether dyld actually acted on DYLD_INSERT_LIBRARIES.
type injectOutcome string

const (
	injectHonored       injectOutcome = "honored"
	injectStripped      injectOutcome = "stripped"
	injectIndeterminate injectOutcome = "indeterminate"
)

func (p *procInject) Info() module.ModuleInfo {
	return module.ModuleInfo{
		Name:        "proc_inject",
		EventTypes:  []string{"dylib_inject_attempt"},
		Description: "Spawns a process with DYLD_INSERT_LIBRARIES to generate dylib injection telemetry",
		Category:    module.CategoryProcess,
		Tags:        []string{"dylib", "injection", "execution", "dyld"},
		Privileges:  module.PrivilegeNone,
		MITRE: []module.MITRE{
			{Technique: "T1574", SubTech: ".006", Name: "Hijack Execution Flow: Dynamic Linker Hijacking"},
		},
		Author:   "0xv1n",
		MinMacOS: "12.0",
	}
}

func (p *procInject) ParamSpecs() []module.ParamSpec {
	return []module.ParamSpec{
		{Name: "dylib_path", Description: "Path to the dylib to insert; it need not exist, dyld's refusal to find it is itself the evidence", Type: module.ParamPath, Default: "/tmp/macnoise_inject.dylib", Example: "/tmp/evil.dylib"},
		{Name: "target", Description: "Binary to spawn with the injection env (defaults to macnoise itself, which is injectable)", Type: module.ParamPath, Example: "/tmp/my_unsigned_binary"},
	}
}

func (p *procInject) CheckPrereqs(ctx context.Context, params module.Params) error { return nil }

// defaultTarget returns macnoise's own executable.
//
// System binaries under /usr/bin and /bin cannot be used: they are protected,
// and dyld drops DYLD_INSERT_LIBRARIES before the process starts, so the
// injection path is never exercised. Verified on macOS 26 that this holds even
// for a copy of the binary with its signature removed or re-signed ad-hoc, so
// there is no way to derive a usable target from a system binary. macnoise is
// built locally and is only ad-hoc signed, so dyld honours the variable, and
// it is guaranteed present on any host running this module.
func defaultTarget() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("cannot determine own executable path: %w", err)
	}
	return exe, nil
}

// classifyInjection reports whether dyld acted on DYLD_INSERT_LIBRARIES.
//
// A protected target has the variable stripped before dyld sees it, and the
// process then runs normally with no diagnostic at all. So when the dylib does
// not exist, a dyld complaint proves the variable survived and its absence
// proves it did not. When the dylib does exist and loads cleanly there is no
// diagnostic either way, and the outcome is reported as indeterminate rather
// than guessed.
func classifyInjection(dylibExists bool, stderr string) injectOutcome {
	if strings.Contains(stderr, "inserted dylib") {
		return injectHonored
	}
	if dylibExists {
		return injectIndeterminate
	}
	return injectStripped
}

func (p *procInject) Generate(ctx context.Context, params module.Params, emit module.EventEmitter) error {
	dylibPath := module.TagPath(params.String("dylib_path", "/tmp/macnoise_inject.dylib"), module.RunIDFromContext(ctx))
	targetBin := params.String("target", "")
	if targetBin == "" {
		var err error
		if targetBin, err = defaultTarget(); err != nil {
			return err
		}
	}
	info := p.Info()

	var stderr strings.Builder
	cmd := exec.CommandContext(ctx, targetBin)
	cmd.Env = append(cmd.Environ(), fmt.Sprintf("DYLD_INSERT_LIBRARIES=%s", dylibPath))
	cmd.Stderr = &stderr

	// The child's exit status is deliberately not treated as failure. dyld
	// aborts the process when an inserted dylib cannot be loaded, so the
	// successful injection path exits non-zero by design.
	runErr := cmd.Run()
	pid := 0
	if cmd.Process != nil {
		pid = cmd.Process.Pid
	}

	ev := output.NewEvent(info, "dylib_inject_attempt", module.OutcomeExecuted,
		module.Process(filepath.Base(targetBin), targetBin, targetBin, pid),
		fmt.Sprintf("spawned %s with DYLD_INSERT_LIBRARIES=%s", targetBin, dylibPath))
	details := map[string]any{
		"target":           targetBin,
		"dyld_insert_libs": dylibPath,
	}
	if runErr != nil {
		details["exit_error"] = runErr.Error()
		if ctxErr := ctx.Err(); ctxErr != nil {
			ev.Message = fmt.Sprintf("injection attempt into %s was interrupted", targetBin)
			return errors.Join(ctxErr, emit(output.WithDetails(output.WithError(ev, ctxErr), details)))
		}
		var exitErr *exec.ExitError
		if !errors.As(runErr, &exitErr) {
			ev.Message = fmt.Sprintf("failed to spawn %s with DYLD_INSERT_LIBRARIES=%s", targetBin, dylibPath)
			return errors.Join(runErr, emit(output.WithDetails(output.WithError(ev, runErr), details)))
		}
	}

	_, statErr := os.Stat(dylibPath)
	outcome := classifyInjection(statErr == nil, stderr.String())
	details["outcome"] = string(outcome)

	switch outcome {
	case injectHonored:
		ev.Message = fmt.Sprintf("dyld honoured DYLD_INSERT_LIBRARIES for %s", targetBin)
	case injectStripped:
		ev.Message = fmt.Sprintf("%s stripped DYLD_INSERT_LIBRARIES before dyld ran; the target is protected", targetBin)
		ev = output.WithOutcome(ev, module.OutcomeDenied, nil)
	default:
		ev.Message = fmt.Sprintf("spawned %s with DYLD_INSERT_LIBRARIES=%s, dyld raised no diagnostic", targetBin, dylibPath)
		ev = output.WithOutcome(ev, module.OutcomeIndeterminate, nil)
	}
	return emit(output.WithDetails(ev, details))
}

func (p *procInject) DryRun(params module.Params) []string {
	dylib := params.String("dylib_path", "/tmp/macnoise_inject.dylib")
	target := params.String("target", "")
	if target == "" {
		target, _ = defaultTarget()
	}
	return []string{
		fmt.Sprintf("spawn %s with env DYLD_INSERT_LIBRARIES=%s", target, dylib),
	}
}

func (p *procInject) Cleanup(ctx context.Context) error { return nil }

func init() {
	module.Register(func() module.Generator { return &procInject{} })
}
