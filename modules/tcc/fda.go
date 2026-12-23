// Package tcc provides telemetry modules for TCC (Transparency, Consent, and Control)
// permission probing. Modules attempt to access protected resources and emit telemetry
// whether access is granted or denied, since both outcomes represent EDR-relevant events.
package tcc

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/0xv1n/macnoise/internal/output"
	"github.com/0xv1n/macnoise/pkg/module"
)

type tccFDA struct{}

func (t *tccFDA) Info() module.ModuleInfo {
	return module.ModuleInfo{
		Name:        "tcc_fda",
		EventTypes:  []string{"tcc_fda_probe"},
		Description: "Attempts to read TCC.db to probe Full Disk Access permission",
		Category:    module.CategoryTCC,
		Tags:        []string{"tcc", "fda", "full-disk-access", "privacy"},
		Privileges:  module.PrivilegeFullDiskAccess,
		MITRE: []module.MITRE{
			{Technique: "T1555", Name: "Credentials from Password Stores"},
			{Technique: "T1082", Name: "System Information Discovery"},
		},
		Author:   "0xv1n",
		MinMacOS: "10.15",
	}
}

func (t *tccFDA) ParamSpecs() []module.ParamSpec {
	return []module.ParamSpec{
		{
			Name:        "tcc_path",
			Description: "Path to the TCC-gated file to probe (defaults to the per-user TCC.db)",
			Type:        module.ParamPath,
			Default:     "",
			Example:     "/Library/Application Support/com.apple.TCC/TCC.db",
		},
	}
}

func (t *tccFDA) CheckPrereqs(ctx context.Context, params module.Params) error { return nil }

// defaultFDAPath returns the per-user TCC database.
//
// The system database under /Library is root-owned, so an unprivileged process
// is refused by ordinary POSIX permissions before TCC is ever consulted, and
// the probe cannot tell a privacy denial from a plain mode-bit denial. The
// per-user database is owned by the user running the probe, so POSIX permits
// the read and only Full Disk Access decides the outcome.
func defaultFDAPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cannot determine home directory: %w", err)
	}
	return filepath.Join(home, "Library", "Application Support", "com.apple.TCC", "TCC.db"), nil
}

func (t *tccFDA) Generate(ctx context.Context, params module.Params, emit module.EventEmitter) error {
	tccPath := params.String("tcc_path", "")
	if tccPath == "" {
		var err error
		if tccPath, err = defaultFDAPath(); err != nil {
			return err
		}
	}
	info := t.Info()

	ev := output.NewEvent(info, "tcc_fda_probe", module.OutcomeExecuted, module.Resource("tcc_fda", "TCC.db", tccPath), fmt.Sprintf("attempting to read %s", tccPath))
	details := map[string]any{"path": tccPath}

	// Opening a FIFO without O_NONBLOCK can outlive the module deadline.
	f, err := os.OpenFile(tccPath, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err == nil {
		defer func() { _ = f.Close() }()
		var stat os.FileInfo
		stat, err = f.Stat()
		if err == nil {
			if !stat.Mode().IsRegular() {
				err = fmt.Errorf("FDA target is not a regular file: %s", tccPath)
			} else {
				details["file_size"] = stat.Size()
			}
		}
	}
	outcome := classifyProbe(err)
	details["result"] = string(outcome)

	switch outcome {
	case probeGranted:
		ev.Message = fmt.Sprintf("TCC FDA probe: read access granted to %s", tccPath)
	case probeDenied:
		ev.Message = fmt.Sprintf("TCC FDA probe: access denied to %s (expected without FDA)", tccPath)
	case probeAbsent:
		ev.Message = fmt.Sprintf("TCC FDA probe: %s does not exist, no TCC decision was made", tccPath)
	default:
		ev.Message = fmt.Sprintf("TCC FDA probe: unexpected failure reading %s", tccPath)
	}

	ev = output.WithOutcome(ev, eventOutcome(outcome), err)
	ev = output.WithDetails(ev, details)
	return emitProbe(emit, ev, err)
}

func (t *tccFDA) DryRun(params module.Params) []string {
	path := params.String("tcc_path", "")
	if path == "" {
		path, _ = defaultFDAPath()
	}
	return []string{fmt.Sprintf("open %s for reading (probes FDA permission)", path)}
}

func (t *tccFDA) Cleanup(ctx context.Context) error { return nil }

func init() {
	module.Register(func() module.Generator { return &tccFDA{} })
}
