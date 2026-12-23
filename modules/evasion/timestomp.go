package evasion

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/0xv1n/macnoise/internal/output"
	"github.com/0xv1n/macnoise/internal/ownership"
	"github.com/0xv1n/macnoise/pkg/module"
)

const defaultEvasionStageDir = "/tmp/macnoise_evasion"

type evadeTimestomp struct {
	target ownership.File
	dirs   []ownership.Directory
}

func (e *evadeTimestomp) Info() module.ModuleInfo {
	return module.ModuleInfo{
		Name:        "evade_timestomp",
		EventTypes:  []string{"file_timestomp"},
		Description: "Creates an owned decoy file and sets its timestamps in the past",
		Category:    module.CategoryEvasion,
		Tags:        []string{"evasion", "anti-forensics", "timestomp"},
		Privileges:  module.PrivilegeNone,
		MITRE:       []module.MITRE{{Technique: "T1070", SubTech: ".006", Name: "Indicator Removal: Timestomp"}},
		Author:      "0xv1n",
		MinMacOS:    "12.0",
	}
}

func (e *evadeTimestomp) ParamSpecs() []module.ParamSpec {
	return []module.ParamSpec{{
		Name: "stage_dir", Description: "Directory for the owned timestomp decoy",
		Type: module.ParamPath, Default: defaultEvasionStageDir, Example: "/var/tmp/macnoise_evasion",
	}}
}

func (e *evadeTimestomp) CheckPrereqs(context.Context, module.Params) error { return nil }

func timestomp(info module.ModuleInfo, target string) (module.TelemetryEvent, ownership.File, error) {
	owned, err := ownership.CreateFile(target, []byte("macnoise timestomp target\n"), 0o644)
	if err != nil {
		ev := output.NewEvent(info, "file_timestomp", module.OutcomeError, module.File(target),
			fmt.Sprintf("failed to create timestomp target: %s", target))
		ev.MITRE = []module.MITRE{}
		return output.WithError(ev, err), ownership.File{}, err
	}
	past := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(target, past, past); err != nil {
		ev := output.NewEvent(info, "file_timestomp", module.OutcomeDenied, module.File(target),
			fmt.Sprintf("timestomp denied: %s", target))
		ev = output.WithOutcome(ev, module.OutcomeDenied, err)
		return output.WithDetails(ev, map[string]any{"path": target, "target_mtime": past.Format(time.RFC3339)}), owned, nil
	}
	ev := output.NewEvent(info, "file_timestomp", module.OutcomeExecuted, module.File(target),
		fmt.Sprintf("timestomped %s to %s", target, past.Format("2006-01-02")))
	return output.WithDetails(ev, map[string]any{"path": target, "target_mtime": past.Format(time.RFC3339)}), owned, nil
}

func (e *evadeTimestomp) Generate(ctx context.Context, params module.Params, emit module.EventEmitter) error {
	stageDir := module.TagPath(params.String("stage_dir", defaultEvasionStageDir), module.RunIDFromContext(ctx))
	dirs, err := ownership.EnsureDirectories(stageDir, 0o755)
	e.dirs = append(e.dirs, dirs...)
	if err != nil {
		return fmt.Errorf("mkdir %s: %w", stageDir, err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	ev, owned, runErr := timestomp(e.Info(), filepath.Join(stageDir, "timestomp_target"))
	e.target = owned
	return errors.Join(runErr, emit(ev))
}

func (e *evadeTimestomp) DryRun(params module.Params) []string {
	stageDir := params.String("stage_dir", defaultEvasionStageDir)
	return []string{fmt.Sprintf("create %s/timestomp_target and set its timestamp to 2000-01-01", stageDir)}
}

func (e *evadeTimestomp) Cleanup(context.Context) error {
	return errors.Join(e.target.Remove(), ownership.RemoveDirectories(e.dirs))
}

func init() {
	module.Register(func() module.Generator { return &evadeTimestomp{} })
}
