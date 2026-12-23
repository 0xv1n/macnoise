package clipboard

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"github.com/0xv1n/macnoise/internal/output"
	"github.com/0xv1n/macnoise/pkg/module"
)

var pasteboards = []string{"general", "find", "ruler", "font"}

func pasteboardParams() []module.ParamSpec {
	return []module.ParamSpec{{Name: "pasteboard", Description: "macOS pasteboard to access", Type: module.ParamString, Default: "general", Choices: pasteboards, Example: "find"}}
}

// byteCounter discards each chunk immediately, retaining only the length.
type byteCounter int

func (n *byteCounter) Write(p []byte) (int, error) {
	*n += byteCounter(len(p))
	return len(p), nil
}

type clipboardRead struct{}

func (c *clipboardRead) Info() module.ModuleInfo {
	return module.ModuleInfo{
		Name: "clipboard_read", EventTypes: []string{"clipboard_read"},
		Description: "Reads macOS pasteboard data without emitting its contents",
		Category:    module.CategoryClipboard, Tags: []string{"clipboard", "pasteboard", "collection"},
		Privileges: module.PrivilegeNone,
		MITRE:      []module.MITRE{{Technique: "T1115", Name: "Clipboard Data"}},
		MinMacOS:   "12.0",
	}
}

func (c *clipboardRead) ParamSpecs() []module.ParamSpec { return pasteboardParams() }

func (c *clipboardRead) CheckPrereqs(context.Context, module.Params) error {
	_, err := exec.LookPath("pbpaste")
	return err
}

func (c *clipboardRead) Generate(ctx context.Context, params module.Params, emit module.EventEmitter) error {
	board := params.String("pasteboard", "general")
	var count byteCounter
	cmd := exec.CommandContext(ctx, "pbpaste", "-pboard", board, "-Prefer", "txt")
	cmd.Stdout = &count
	err := cmd.Run()
	ev := output.NewEvent(c.Info(), "clipboard_read", module.OutcomeExecuted,
		module.Resource("clipboard", board, ""), fmt.Sprintf("pbpaste returned %d bytes from %s pasteboard", int(count), board))
	if err != nil {
		ev.Message = fmt.Sprintf("failed to read %s pasteboard", board)
		ev.MITRE = []module.MITRE{}
		return errors.Join(err, emit(output.WithError(ev, err)))
	}
	if count == 0 {
		ev.Outcome = module.OutcomeIndeterminate
		ev.Message = fmt.Sprintf("pbpaste returned no data from %s pasteboard", board)
		ev.MITRE = []module.MITRE{}
	}
	ev = output.WithDetails(ev, map[string]any{"pasteboard": board, "bytes_read": int(count)})
	return emit(ev)
}

func (c *clipboardRead) DryRun(params module.Params) []string {
	return []string{fmt.Sprintf("read data from %s pasteboard and discard it", params.String("pasteboard", "general"))}
}

func (c *clipboardRead) Cleanup(context.Context) error { return nil }

type clipboardWrite struct{}

func (c *clipboardWrite) Info() module.ModuleInfo {
	return module.ModuleInfo{
		Name: "clipboard_write", EventTypes: []string{"clipboard_write"},
		Description: "Writes supplied text to a macOS pasteboard",
		Category:    module.CategoryClipboard, Tags: []string{"clipboard", "pasteboard", "write"},
		Privileges: module.PrivilegeNone, MinMacOS: "12.0",
	}
}

func (c *clipboardWrite) ParamSpecs() []module.ParamSpec {
	return append(pasteboardParams(), module.ParamSpec{Name: "text", Description: "Text to place on the pasteboard", Type: module.ParamString, Sensitive: true, Default: "MacNoise clipboard telemetry", Example: "decoy text"})
}

func (c *clipboardWrite) CheckPrereqs(context.Context, module.Params) error {
	_, err := exec.LookPath("pbcopy")
	return err
}

func (c *clipboardWrite) Generate(ctx context.Context, params module.Params, emit module.EventEmitter) error {
	board := params.String("pasteboard", "general")
	value := params.String("text", "MacNoise clipboard telemetry")
	cmd := exec.CommandContext(ctx, "pbcopy", "-pboard", board)
	cmd.Stdin = strings.NewReader(value)
	err := cmd.Run()
	ev := output.NewEvent(c.Info(), "clipboard_write", module.OutcomeExecuted,
		module.Resource("clipboard", board, ""), fmt.Sprintf("wrote text to %s pasteboard", board))
	if err != nil {
		ev.Message = fmt.Sprintf("failed to write %s pasteboard", board)
		return errors.Join(err, emit(output.WithError(ev, err)))
	}
	ev = output.WithDetails(ev, map[string]any{"pasteboard": board, "bytes_written": len(value)})
	return emit(ev)
}

func (c *clipboardWrite) DryRun(params module.Params) []string {
	return []string{fmt.Sprintf("replace text on %s pasteboard", params.String("pasteboard", "general"))}
}

func (c *clipboardWrite) Cleanup(context.Context) error { return nil }

func init() {
	module.Register(func() module.Generator { return &clipboardRead{} })
	module.Register(func() module.Generator { return &clipboardWrite{} })
}
