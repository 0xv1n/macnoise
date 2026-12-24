package runner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/0xv1n/macnoise/internal/audit"
	"github.com/0xv1n/macnoise/internal/ownership"
	"github.com/0xv1n/macnoise/internal/redact"
	"github.com/0xv1n/macnoise/pkg/module"
)

// ScenarioReportVersion identifies the JSON execution report contract.
const ScenarioReportVersion = "1.0"

// ScenarioReport is the deterministic, versioned result of one scenario run.
// Step order follows the preflighted execution order.
type ScenarioReport struct {
	SchemaVersion string               `json:"schema_version"`
	Scenario      string               `json:"scenario"`
	Source        string               `json:"source"`
	RunID         string               `json:"run_id,omitempty"`
	Workspace     string               `json:"workspace,omitempty"`
	StartedAt     time.Time            `json:"started_at"`
	FinishedAt    time.Time            `json:"finished_at"`
	Status        string               `json:"status"`
	Inputs        module.Params        `json:"inputs,omitempty"`
	Outputs       module.Params        `json:"outputs,omitempty"`
	Steps         []ScenarioStepReport `json:"steps"`
	Error         string               `json:"error,omitempty"`
}

// ScenarioStepReport records one expanded module invocation or include.
type ScenarioStepReport struct {
	ID            string               `json:"id"`
	Module        string               `json:"module,omitempty"`
	Include       string               `json:"include,omitempty"`
	OnError       string               `json:"on_error"`
	Status        string               `json:"status"`
	StartedAt     time.Time            `json:"started_at,omitempty"`
	FinishedAt    time.Time            `json:"finished_at,omitempty"`
	Outputs       module.Params        `json:"outputs,omitempty"`
	CleanupStatus string               `json:"cleanup_status"`
	CleanupError  string               `json:"cleanup_error,omitempty"`
	Error         string               `json:"error,omitempty"`
	Steps         []ScenarioStepReport `json:"steps,omitempty"`
}

type cleanupTask struct {
	report *ScenarioStepReport
	run    func() error
}

type scenarioExecution struct {
	ctx         context.Context
	registry    *module.Registry
	emit        module.EventEmitter
	opts        Options
	workspace   string
	cleanups    []cleanupTask
	interrupted bool
}

// RunScenario preflights and executes a scenario, then returns its report even
// when execution or cleanup fails.
func RunScenario(ctx context.Context, path string, emit module.EventEmitter, opts Options) (report ScenarioReport, resultErr error) {
	prepared, err := PrepareScenario(path, opts.ScenarioInputs, opts.Registry)
	if err != nil {
		return ScenarioReport{SchemaVersion: ScenarioReportVersion, Source: path, Status: "failed", Error: err.Error()}, err
	}
	return prepared.Run(ctx, emit, opts)
}

// Run executes a prepared scenario without reading its source files again.
// PrepareScenario has already captured the registry and scenario inputs.
func (p *PreparedScenario) Run(ctx context.Context, emit module.EventEmitter, opts Options) (report ScenarioReport, resultErr error) {
	plan := p.plan
	values := redact.New(opts.RunID)
	opts.redactions = values
	plan.rememberSensitiveLiterals(values)
	source := plan.path
	if values.Value(source) == module.RedactedValue {
		source = module.RedactedValue
	}
	start := time.Now().UTC()
	report = ScenarioReport{
		SchemaVersion: ScenarioReportVersion,
		Scenario:      plan.scenario.Name,
		Source:        source,
		RunID:         opts.RunID,
		StartedAt:     start,
		Status:        "running",
		Inputs:        reportInputs(plan, values),
		Steps:         []ScenarioStepReport{},
	}
	execution := scenarioExecution{ctx: ctx, registry: p.registry, emit: emit, opts: opts}
	defer func() {
		resultErr = values.Error(resultErr)
		report.FinishedAt = time.Now().UTC()
		switch {
		case execution.interrupted:
			report.Status = "interrupted"
		case resultErr != nil:
			report.Status = "failed"
		case opts.DryRun:
			report.Status = "previewed"
		default:
			report.Status = "passed"
		}
		if resultErr != nil {
			report.Error = resultErr.Error()
		}
	}()
	if err := audit.ValidateRunID(opts.RunID); err != nil {
		return report, fmt.Errorf("run ID: %w", err)
	}

	var workspace ownership.Directory
	if !opts.DryRun {
		var err error
		workspace, err = ownership.CreateTempDirectory("", "macnoise-scenario-")
		if err != nil {
			return report, fmt.Errorf("scenario: create workspace: %w", err)
		}
		if err := os.Chmod(workspace.Path(), 0o700); err != nil {
			secureErr := fmt.Errorf("scenario: secure workspace: %w", err)
			if removeErr := ownership.RemoveDirectories([]ownership.Directory{workspace}); removeErr != nil {
				report.Workspace = workspace.Path()
				secureErr = errors.Join(secureErr, fmt.Errorf("scenario: remove insecure workspace: %w", removeErr))
			}
			return report, secureErr
		}
		report.Workspace = workspace.Path()
	}
	fmt.Fprintf(os.Stderr, "Running scenario: %s\n", values.String(plan.scenario.Name))
	if plan.scenario.Description != "" {
		fmt.Fprintf(os.Stderr, "  %s\n", values.String(plan.scenario.Description))
	}

	execution.workspace = workspace.Path()
	inputValues, err := resolvePlanInputs(plan.inputs, nil, nil, false)
	if err == nil {
		var outputs module.Params
		report.Steps, outputs, err = execution.runPlan(plan, inputValues)
		report.Outputs = redactScenarioOutputs(outputs, plan.outputs, values)
	}
	resultErr = err

	var cleanupFailures map[*ScenarioStepReport]error
	for index := len(execution.cleanups) - 1; index >= 0; index-- {
		task := execution.cleanups[index]
		if cleanupErr := task.run(); cleanupErr != nil {
			if cleanupFailures == nil {
				cleanupFailures = make(map[*ScenarioStepReport]error)
			}
			cleanupFailures[task.report] = cleanupErr
		}
	}
	if len(cleanupFailures) > 0 {
		resultErr = errors.Join(recordCleanupFailures(report.Steps, cleanupFailures, []error{resultErr})...)
	}

	if !opts.DryRun {
		if opts.NoCleanup {
			fmt.Fprintf(os.Stderr, "scenario workspace retained at %s (--no-cleanup)\n", workspace.Path())
		} else if cleanupErr := ownership.RemoveDirectories([]ownership.Directory{workspace}); cleanupErr != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("scenario: remove workspace: %w", cleanupErr))
		}
	}

	stepsPassed, stepsFailed, totalSteps := reportCounts(report.Steps)
	if opts.AuditLog != nil {
		data := audit.LifecycleData{
			StartTime:   start,
			EndTime:     time.Now().UTC(),
			DryRun:      opts.DryRun,
			StepsPassed: stepsPassed,
			StepsFailed: stepsFailed,
			TotalSteps:  totalSteps,
		}
		if resultErr != nil {
			data.GenerateError = values.String(resultErr.Error())
		}
		_ = opts.AuditLog.LogScenario(plan.scenario.Name, source, data, audit.EventRedaction{Values: values})
	}

	return report, resultErr
}

// recordCleanupFailures walks reports in reverse execution order, so includes
// and the scenario retain the order in which descendant cleanups failed.
func recordCleanupFailures(reports []ScenarioStepReport, failures map[*ScenarioStepReport]error, errs []error) []error {
	for index := len(reports) - 1; index >= 0; index-- {
		report := &reports[index]
		start := len(errs)
		errs = recordCleanupFailures(report.Steps, failures, errs)
		if err := failures[report]; err != nil {
			errs = append(errs, err)
		}
		if len(errs) == start {
			continue
		}
		if report.Status != "interrupted" {
			report.Status = "failed"
		}
		report.Error = joinMessage(report.Error, errors.Join(errs[start:]...).Error())
	}
	return errs
}

func (e *scenarioExecution) runPlan(plan *scenarioPlan, inputValues module.Params) ([]ScenarioStepReport, module.Params, error) {
	for name, binding := range plan.inputs {
		if binding.sensitive {
			e.opts.redactions.Add(inputValues[name], binding.typeName)
		}
	}
	reports := make([]ScenarioStepReport, len(plan.steps))
	stepValues := make(map[string]module.Params)
	var runErrors []error
	stopped := false

	for index, step := range plan.steps {
		report := &reports[index]
		report.ID = step.id
		report.Module = step.module
		report.Include = step.includePath
		report.OnError = step.policy
		report.Status = "skipped"
		report.CleanupStatus = "not_started"

		if stopped {
			continue
		}
		if err := e.ctx.Err(); err != nil {
			e.interrupted = true
			runErrors = append(runErrors, fmt.Errorf("scenario %q interrupted before %s: %w", plan.scenario.Name, step.id, err))
			stopped = true
			continue
		}

		report.StartedAt = time.Now().UTC()
		var stepErr error
		var outputs module.Params
		if step.include != nil {
			childInputs, err := resolvePlanInputs(step.include.inputs, inputValues, stepValues, e.opts.DryRun)
			if err != nil {
				stepErr = err
			} else {
				report.Steps, outputs, stepErr = e.runPlan(step.include, childInputs)
			}
			report.CleanupStatus = "not_applicable"
		} else {
			gen, _ := e.registry.Get(step.module)
			params, err := resolveBindings(step.params, inputValues, stepValues, e.opts.DryRun)
			if err != nil {
				stepErr = err
			} else {
				invocationOpts := e.opts
				invocationOpts.workspace = e.workspace
				invocationOpts.invocationOutput = &outputs
				invocationOpts.auditSensitiveParams = sensitiveBindingNames(step.params)
				registered := false
				invocationOpts.deferCleanup = func(run func() error) {
					registered = true
					report.CleanupStatus = "pending"
					e.cleanups = append(e.cleanups, cleanupTask{report: report, run: run})
				}
				invocationOpts.cleanupResult = func(status, message string) {
					report.CleanupStatus = status
					report.CleanupError = message
				}
				stepErr = RunSingle(e.ctx, gen, params, e.emit, invocationOpts)
				if !registered {
					report.CleanupStatus = "not_required"
				}
			}
		}
		report.FinishedAt = time.Now().UTC()
		report.Outputs = redactOutputs(outputs, step.outputs, e.opts.redactions)
		stepValues[step.id] = outputs
		stepErr = e.opts.redactions.Error(stepErr)

		if err := e.ctx.Err(); err != nil {
			e.interrupted = true
			report.Status = "interrupted"
			interruptedErr := errors.Join(stepErr, err)
			report.Error = interruptedErr.Error()
			runErrors = append(runErrors, fmt.Errorf("scenario %q interrupted during %s: %w", plan.scenario.Name, step.id, interruptedErr))
			stopped = true
			continue
		}
		if stepErr != nil {
			report.Status = "failed"
			report.Error = stepErr.Error()
			fmt.Fprintf(os.Stderr, "%s error: %v\n", step.id, stepErr)
			runErrors = append(runErrors, fmt.Errorf("%s: %w", step.id, stepErr))
			if step.policy == "stop" {
				stopped = true
			}
			continue
		}
		if e.opts.DryRun {
			report.Status = "previewed"
		} else {
			report.Status = "passed"
		}
	}

	if e.opts.DryRun {
		return reports, nil, errors.Join(runErrors...)
	}
	exported := make(module.Params, len(plan.outputs))
	for name, binding := range plan.outputs {
		value, err := resolveBinding(binding, inputValues, stepValues, false)
		if err != nil {
			runErrors = append(runErrors, fmt.Errorf("scenario %q output %q: %w", plan.scenario.Name, name, err))
			continue
		}
		exported[name] = value
	}
	return reports, exported, errors.Join(runErrors...)
}

func sensitiveBindingNames(bindings map[string]valueBinding) []string {
	names := make([]string, 0)
	for name, binding := range bindings {
		if binding.sensitive {
			names = append(names, name)
		}
	}
	return names
}

func (p *scenarioPlan) rememberSensitiveLiterals(values *redact.Values) {
	remember := func(bindings map[string]valueBinding) {
		for _, binding := range bindings {
			if binding.sensitive {
				values.Add(binding.literal, binding.typeName)
			}
		}
	}
	remember(p.inputs)
	for _, step := range p.steps {
		remember(step.params)
		if step.include != nil {
			step.include.rememberSensitiveLiterals(values)
		}
	}
}

func resolvePlanInputs(bindings map[string]valueBinding, parentInputs module.Params, parentSteps map[string]module.Params, preview bool) (module.Params, error) {
	values := make(module.Params, len(bindings))
	for _, name := range sortedKeys(bindings) {
		binding := bindings[name]
		value, err := resolveBinding(binding, parentInputs, parentSteps, preview)
		if err != nil {
			return nil, fmt.Errorf("input %q: %w", name, err)
		}
		values[name] = value
	}
	return values, nil
}

func resolveBindings(bindings map[string]valueBinding, inputs module.Params, steps map[string]module.Params, preview bool) (module.Params, error) {
	params := make(module.Params, len(bindings))
	for _, name := range sortedKeys(bindings) {
		value, err := resolveBinding(bindings[name], inputs, steps, preview)
		if err != nil {
			return nil, fmt.Errorf("parameter %q: %w", name, err)
		}
		params[name] = value
	}
	return params, nil
}

func resolveBinding(binding valueBinding, inputs module.Params, steps map[string]module.Params, preview bool) (any, error) {
	switch {
	case binding.input != "":
		value, ok := inputs[binding.input]
		if !ok {
			return nil, fmt.Errorf("input %q has no runtime value", binding.input)
		}
		return value, nil
	case binding.ref != nil:
		if preview {
			return unresolvedBinding(binding.label), nil
		}
		if outputs, ok := steps[binding.ref.step]; ok {
			if value, ok := outputs[binding.ref.name]; ok {
				return value, nil
			}
		}
		return nil, fmt.Errorf("output %s.%s has no runtime value", binding.ref.step, binding.ref.name)
	default:
		return binding.literal, nil
	}
}

func redactOutputs(outputs module.Params, specs map[string]module.OutputSpec, values *redact.Values) module.Params {
	redacted := make(module.Params, len(outputs))
	for name, value := range outputs {
		if specs[name].Sensitive {
			redacted[name] = module.RedactedValue
		} else {
			redacted[name] = values.Value(value)
		}
	}
	return redacted
}

func redactScenarioOutputs(outputs module.Params, specs map[string]valueBinding, values *redact.Values) module.Params {
	redacted := make(module.Params, len(outputs))
	for name, value := range outputs {
		if specs[name].sensitive {
			redacted[name] = module.RedactedValue
		} else {
			redacted[name] = values.Value(value)
		}
	}
	return redacted
}

func reportInputs(plan *scenarioPlan, values *redact.Values) module.Params {
	inputs := make(module.Params, len(plan.inputs))
	for name, binding := range plan.inputs {
		switch {
		case binding.sensitive:
			inputs[name] = module.RedactedValue
		case binding.literal != nil:
			inputs[name] = values.Value(binding.literal)
		default:
			inputs[name] = "<" + binding.label + ">"
		}
	}
	return inputs
}

func reportCounts(reports []ScenarioStepReport) (passed, failed, total int) {
	for _, report := range reports {
		if report.Module != "" {
			total++
			switch report.Status {
			case "passed", "previewed":
				passed++
			case "failed":
				failed++
			}
		}
		childPassed, childFailed, childTotal := reportCounts(report.Steps)
		passed += childPassed
		failed += childFailed
		total += childTotal
	}
	return passed, failed, total
}

func joinMessage(first, second string) string {
	if first == "" {
		return second
	}
	return first + "; " + second
}
