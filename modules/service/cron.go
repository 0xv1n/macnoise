package service

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"github.com/0xv1n/macnoise/internal/output"
	"github.com/0xv1n/macnoise/pkg/module"
)

type svcCron struct{}

func (s *svcCron) Info() module.ModuleInfo {
	return module.ModuleInfo{
		Name:        "svc_cron",
		EventTypes:  []string{"cron_job_list"},
		Description: "Lists the current user's cron entries without changing the crontab",
		Category:    module.CategoryService,
		Tags:        []string{"cron", "scheduled-task", "discovery"},
		Privileges:  module.PrivilegeNone,
		MITRE:       []module.MITRE{{Technique: "T1007", Name: "System Service Discovery"}},
		Author:      "0xv1n",
		MinMacOS:    "12.0",
	}
}

func (s *svcCron) ParamSpecs() []module.ParamSpec { return nil }

func (s *svcCron) CheckPrereqs(context.Context, module.Params) error { return nil }

// A failed listing is safe to treat as empty only when the command explicitly
// reports that no table exists.
const noCrontabMarker = "no crontab for"

func classifyCrontabList(out []byte, err error) (string, bool) {
	if err == nil {
		return string(out), true
	}
	if strings.Contains(strings.ToLower(string(out)), noCrontabMarker) {
		return "", true
	}
	return "", false
}

func (s *svcCron) Generate(ctx context.Context, _ module.Params, emit module.EventEmitter) error {
	info := s.Info()
	ev := output.NewEvent(info, "cron_job_list", module.OutcomeError, module.Service("crontab", "user", ""), "listing current crontab entries")
	out, err := exec.CommandContext(ctx, "crontab", "-l").CombinedOutput()
	existing, safe := classifyCrontabList(out, err)
	if !safe {
		ev = output.WithError(ev, fmt.Errorf("crontab -l failed: %w: %s", err, strings.TrimSpace(string(out))))
		return errors.Join(fmt.Errorf("svc_cron: list crontab: %w", err), emit(ev))
	}
	ev.Outcome = module.OutcomeExecuted
	if err != nil {
		ev.Message = "no existing crontab"
	} else {
		ev.Message = fmt.Sprintf("retrieved crontab (%d bytes)", len(existing))
	}
	ev = output.WithDetails(ev, map[string]any{"entries": existing})
	return emit(ev)
}

func (s *svcCron) DryRun(module.Params) []string { return []string{"crontab -l"} }

func (s *svcCron) Cleanup(context.Context) error { return nil }

func init() { module.Register(func() module.Generator { return &svcCron{} }) }
