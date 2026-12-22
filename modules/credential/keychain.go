// Package credential provides native credential-store operations.
package credential

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/0xv1n/macnoise/internal/output"
	"github.com/0xv1n/macnoise/internal/subprocess"
	"github.com/0xv1n/macnoise/pkg/module"
)

const maxKeychainPaths = 100

func parseKeychainPaths(out []byte) []string {
	lines := strings.Split(string(out), "\n")
	paths := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if unquoted, err := strconv.Unquote(line); err == nil {
			line = unquoted
		}
		if line != "" {
			paths = append(paths, line)
			if len(paths) == maxKeychainPaths {
				break
			}
		}
	}
	return paths
}

func keychainCommandOutcome(err error, combinedOutput string) module.Outcome {
	if err == nil {
		return module.OutcomeExecuted
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		return module.OutcomeError
	}
	text := strings.ToLower(combinedOutput)
	switch {
	case strings.Contains(text, "could not be found"),
		strings.Contains(text, "does not exist"),
		strings.Contains(text, "no such file"):
		return module.OutcomeIndeterminate
	case strings.Contains(text, "passphrase you entered is not correct"),
		strings.Contains(text, "password you entered is not correct"),
		strings.Contains(text, "incorrect passphrase"),
		strings.Contains(text, "incorrect password"),
		strings.Contains(text, "interaction is not allowed"),
		strings.Contains(text, "authorization denied"),
		strings.Contains(text, "user canceled"):
		return module.OutcomeDenied
	default:
		return module.OutcomeError
	}
}

func keychainCommandError(command string, err error, commandOutput []byte) error {
	return fmt.Errorf("security %s: %w: %s", command, err, strings.TrimSpace(string(commandOutput)))
}

func inspectKeychain(path string) (string, module.Outcome, error) {
	if path == "" {
		return "", module.OutcomeIndeterminate, nil
	}
	_, err := os.Stat(path)
	switch {
	case err == nil:
		return path, module.OutcomeExecuted, nil
	case os.IsNotExist(err):
		return path, module.OutcomeIndeterminate, nil
	case os.IsPermission(err):
		return path, module.OutcomeDenied, err
	default:
		return path, module.OutcomeError, err
	}
}

func resolveDefaultKeychain(ctx context.Context, listed []string) (string, module.Outcome, error) {
	var defaultErr error
	var defaultOutcome module.Outcome
	result, err := subprocess.Run(ctx, "security", "default-keychain", "-d", "user")
	if ctx.Err() != nil {
		return "", module.OutcomeIndeterminate, ctx.Err()
	}
	if err == nil {
		if paths := parseKeychainPaths(result.Output); len(paths) > 0 {
			return inspectKeychain(paths[0])
		}
	} else {
		defaultOutcome = keychainCommandOutcome(err, string(result.Output))
		defaultErr = keychainCommandError("default-keychain", err, result.Output)
		if defaultOutcome == module.OutcomeError {
			return "", defaultOutcome, defaultErr
		}
	}

	if listed == nil {
		listResult, listErr := subprocess.Run(ctx, "security", "list-keychains", "-d", "user")
		if ctx.Err() != nil {
			return "", module.OutcomeIndeterminate, ctx.Err()
		}
		if listErr != nil {
			return "", keychainCommandOutcome(listErr, string(listResult.Output)), keychainCommandError("list-keychains", listErr, listResult.Output)
		}
		listed = parseKeychainPaths(listResult.Output)
	}
	for _, path := range listed {
		if _, statErr := os.Stat(path); statErr == nil {
			return path, module.OutcomeExecuted, nil
		}
	}
	if len(listed) > 0 {
		return inspectKeychain(listed[0])
	}
	if defaultOutcome == module.OutcomeDenied {
		return "", defaultOutcome, defaultErr
	}
	return "", module.OutcomeIndeterminate, nil
}

func keychainTargetEvent(info module.ModuleInfo, action, path string, outcome module.Outcome, err error) module.TelemetryEvent {
	result := "absent"
	if outcome == module.OutcomeDenied {
		result = "denied"
	} else if outcome == module.OutcomeError {
		result = "error"
	}
	ev := output.NewEvent(info, info.EventTypes[1], outcome, module.Resource("keychain", "target", path),
		fmt.Sprintf("keychain target check for %s: %s", action, result))
	ev.MITRE = []module.MITRE{}
	ev = output.WithDetails(ev, map[string]any{"action": action, "path": path, "result": result})
	return output.WithOutcome(ev, outcome, err)
}

func keychainAttemptEvent(info module.ModuleInfo, action, path string, outcome module.Outcome, err error, commandOutput string) module.TelemetryEvent {
	ev := output.NewEvent(info, info.EventTypes[0], outcome, module.Resource("keychain", "target", path),
		fmt.Sprintf("keychain %s %s for %s", action, outcome, path))
	details := map[string]any{"path": path, "result": string(outcome)}
	if outcome == module.OutcomeIndeterminate {
		details["reason"] = "absent"
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			details["reason"] = "interrupted"
		}
	}
	if commandOutput != "" && outcome != module.OutcomeExecuted {
		details["output"] = commandOutput
	}
	ev = output.WithDetails(ev, details)
	return output.WithOutcome(ev, outcome, err)
}
