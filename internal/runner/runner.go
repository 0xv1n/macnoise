// Package runner orchestrates the execution of macnoise telemetry modules.
// It provides RunSingle for individual module execution, RunMany for sequential
// batch execution, and RunScenario for YAML-driven multi-step execution. When
// an audit.Logger is provided in Options, lifecycle records are written for
// each module run alongside the normal telemetry event stream.
package runner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/0xv1n/macnoise/internal/audit"
	"github.com/0xv1n/macnoise/internal/output"
	"github.com/0xv1n/macnoise/internal/redact"
	"github.com/0xv1n/macnoise/pkg/module"
)

// Options controls module execution behaviour in RunSingle, RunMany, and RunScenario.
type Options struct {
	Registry *module.Registry
	DryRun   bool
	// NoCleanup leaves module artifacts in place after Generate. Validation
	// workflows need the installed artifact to persist so the persistence
	// itself can be detected, not just the install event.
	NoCleanup bool
	Timeout   time.Duration
	Verbose   bool
	// AuditLog records activity. Check its Err method after the run for delivery failures.
	AuditLog *audit.Logger
	// RunID is the correlation identifier for this invocation. Modules
	// retrieve it via module.RunIDFromContext so they can fold it into
	// artifact names, DNS labels, and command arguments.
	RunID string
	// ScenarioInputs supplies typed values declared by a scenario to
	// RunScenario. PrepareScenario captures inputs before PreparedScenario.Run.
	ScenarioInputs module.Params

	workspace            string
	deferCleanup         func(func() error)
	cleanupResult        func(string, string)
	invocationOutput     *module.Params
	auditSensitiveParams []string
	redactions           *redact.Values
}

// ValidateParams applies the same input checks during category preflight and execution.
func ValidateParams(gen module.Generator, params module.Params) (module.Params, error) {
	normalized, _, err := normalizeInvocationParams(gen, params)
	if err != nil {
		values := redact.New("")
		rememberSensitiveParams(values, gen.ParamSpecs(), nil, params)
		rememberSensitiveParams(values, gen.ParamSpecs(), nil, normalized)
		return nil, fmt.Errorf("[%s] params: %w", gen.Info().Name, values.Error(err))
	}
	return normalized, nil
}

// RunSingle executes one module through its full lifecycle (prereqs → generate → cleanup).
func RunSingle(ctx context.Context, gen module.Generator, params module.Params, emit module.EventEmitter, opts Options) (resultErr error) {
	if err := audit.ValidateRunID(opts.RunID); err != nil {
		return fmt.Errorf("run ID: %w", err)
	}
	info := gen.Info()
	specs := gen.ParamSpecs()
	values := opts.redactions
	if values == nil {
		values = redact.New(opts.RunID)
	}
	defer func() { resultErr = values.Error(resultErr) }()
	rememberSensitiveParams(values, specs, opts.auditSensitiveParams, params)
	normalized, unresolved, err := normalizeInvocationParams(gen, params)
	rememberSensitiveParams(values, specs, opts.auditSensitiveParams, normalized)
	if err != nil {
		return fmt.Errorf("[%s] params: %w", info.Name, err)
	}
	params = normalized
	redaction := audit.EventRedaction{Values: values}
	auditParams := module.RedactParams(specs, params)
	for name, value := range auditParams {
		if slices.Contains(opts.auditSensitiveParams, name) {
			auditParams[name] = module.RedactedValue
		} else {
			auditParams[name] = values.Value(value)
		}
	}
	startTime := time.Now()

	lifecycle := audit.LifecycleData{
		StartTime: startTime,
		DryRun:    opts.DryRun,
	}

	runCtx := module.ContextWithRunID(ctx, opts.RunID)
	if opts.workspace != "" {
		runCtx = module.ContextWithWorkspace(runCtx, opts.workspace)
	}
	if opts.Timeout > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(runCtx, opts.Timeout)
		defer cancel()
	}
	if err := runCtx.Err(); err != nil {
		return err
	}
	if !opts.DryRun {
		if err := gen.CheckPrereqs(runCtx, params); err != nil {
			lifecycle.PrereqResult = "fail"
			lifecycle.PrereqError = values.String(err.Error())
			if opts.AuditLog != nil {
				lifecycle.EndTime = time.Now()
				_ = opts.AuditLog.LogLifecycle("module_prereq_fail", info, auditParams, lifecycle, redaction)
			}
			return fmt.Errorf("[%s] prereqs: %w", info.Name, err)
		}
	}
	if opts.DryRun {
		for _, action := range previewActions(gen, params, unresolved) {
			fmt.Fprintf(os.Stderr, "[dry-run] [%s] %s\n", info.Name, values.String(action))
		}
		if opts.AuditLog != nil {
			lifecycle.EndTime = time.Now()
			_ = opts.AuditLog.LogLifecycle("module_dry_run", info, auditParams, lifecycle, redaction)
		}
		return nil
	}
	lifecycle.PrereqResult = "pass"

	collector := newOutputCollector(gen, values)
	var eventsEmitted int
	eventEmit := emit
	if opts.AuditLog != nil {
		eventEmit = opts.AuditLog.WrapEmitter(emit, info, auditParams, &eventsEmitted, audit.EventRedaction{
			Values: values, HasUnpublishedSensitiveOutput: collector.hasUnpublishedSensitiveOutput,
		})
	}
	var emitMu sync.Mutex
	var emitErrs []error
	normalizedEmit := func(ev module.TelemetryEvent) error {
		ev, err := output.NormalizeEvent(info, ev)
		if err == nil {
			err = eventEmit(ev)
		}
		if err != nil {
			emitMu.Lock()
			emitErrs = append(emitErrs, err)
			emitMu.Unlock()
		}
		return err
	}

	runCtx = module.ContextWithOutputSink(runCtx, collector.publish)

	var generateErr error
	defer func() {
		finish := func() error {
			cleanupResult := "ok"
			cleanupErrStr := ""
			var finishErr error
			switch {
			case opts.NoCleanup:
				// Always announced, not gated behind --verbose: leaving real
				// persistence installed is the kind of thing an operator must not
				// discover later by accident.
				cleanupResult = "skipped"
				fmt.Fprintf(os.Stderr, "[%s] cleanup skipped (--no-cleanup); artifacts left in place, see 'macnoise info %s'\n", info.Name, info.Name)
			default:
				cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(runCtx), 10*time.Second)
				defer cancel()
				if err := gen.Cleanup(cleanupCtx); err != nil {
					cleanupResult = "error"
					cleanupErrStr = values.String(err.Error())
					finishErr = fmt.Errorf("[%s] cleanup: %w", info.Name, values.Error(err))
					fmt.Fprintf(os.Stderr, "[%s] cleanup error: %s\n", info.Name, cleanupErrStr)
				}
			}
			if opts.cleanupResult != nil {
				opts.cleanupResult(cleanupResult, cleanupErrStr)
			}
			if opts.AuditLog != nil {
				lifecycle.EndTime = time.Now()
				lifecycle.EventsEmitted = eventsEmitted
				lifecycle.CleanupResult = cleanupResult
				lifecycle.CleanupError = cleanupErrStr
				if generateErr != nil {
					lifecycle.GenerateError = values.String(generateErr.Error())
				}
				_ = opts.AuditLog.LogLifecycle("module_run", info, auditParams, lifecycle, redaction)
			}
			return finishErr
		}
		if opts.deferCleanup != nil {
			opts.deferCleanup(finish)
			return
		}
		resultErr = errors.Join(resultErr, finish())
	}()

	generateErr = gen.Generate(runCtx, params, normalizedEmit)
	if outputErr := collector.err(); outputErr != nil && !errors.Is(generateErr, outputErr) {
		generateErr = errors.Join(generateErr, outputErr)
	}
	if generateErr == nil {
		generateErr = collector.requireAll()
	}
	if opts.invocationOutput != nil {
		*opts.invocationOutput = collector.values()
	}
	emitMu.Lock()
	for _, emitErr := range emitErrs {
		if !errors.Is(generateErr, emitErr) {
			generateErr = errors.Join(generateErr, emitErr)
		}
	}
	emitMu.Unlock()
	if runCtx.Err() != nil {
		generateErr = errors.Join(generateErr, runCtx.Err())
	}
	return generateErr
}

func rememberSensitiveParams(values *redact.Values, specs []module.ParamSpec, bindingNames []string, params module.Params) {
	for _, spec := range specs {
		if spec.Sensitive || slices.Contains(bindingNames, spec.Name) {
			value, ok := params[spec.Name]
			if !ok {
				value = spec.Default
			}
			values.Add(value, spec.Type)
		}
	}
}

// RunMany sequentially executes each generator in gens, collecting errors without aborting early.
func RunMany(ctx context.Context, gens []module.Generator, params module.Params, emit module.EventEmitter, opts Options) error {
	var errs []error
	for _, g := range gens {
		select {
		case <-ctx.Done():
			if len(errs) == 0 {
				return ctx.Err()
			}
			return fmt.Errorf("%d module(s) failed: %w", len(errs), errors.Join(errors.Join(errs...), ctx.Err()))
		default:
		}
		if err := RunSingle(ctx, g, params, emit, opts); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%d module(s) failed: %w", len(errs), errors.Join(errs...))
	}
	return nil
}
