package runner_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/0xv1n/macnoise/internal/audit"
	"github.com/0xv1n/macnoise/internal/runner"
	"github.com/0xv1n/macnoise/pkg/module"
)

type artifactFlow struct {
	mu             sync.Mutex
	cleanupOrder   []string
	generatedPaths map[string]string
	consumedSecret string
	generateCalls  int
}

type artifactModule struct {
	name string
	flow *artifactFlow
	path string
}

func (m *artifactModule) Info() module.ModuleInfo {
	return module.ModuleInfo{Name: m.name, Category: "scenario_test"}
}

func (m *artifactModule) ParamSpecs() []module.ParamSpec {
	switch m.name {
	case "flow_create":
		return []module.ParamSpec{{Name: "content", Type: module.ParamString, Required: true}}
	case "flow_modify":
		return []module.ParamSpec{{Name: "path", Type: module.ParamPath, Required: true}}
	case "flow_archive":
		return []module.ParamSpec{{Name: "source", Type: module.ParamPath, Required: true}}
	case "secret_consumer":
		return []module.ParamSpec{{Name: "secret", Type: module.ParamString, Required: true, Sensitive: true}}
	case "validated_input":
		return []module.ParamSpec{{Name: "target", Type: module.ParamString, Required: true}}
	default:
		return nil
	}
}

func (m *artifactModule) ValidateParams(params module.Params) error {
	if m.name == "validated_input" && params.String("target", "") != "https://example.com" {
		return fmt.Errorf("invalid target %q", params.String("target", ""))
	}
	return nil
}

func (m *artifactModule) OutputSpecs() []module.OutputSpec {
	switch m.name {
	case "flow_create", "flow_modify":
		return []module.OutputSpec{{Name: "path", Type: module.ParamPath}}
	case "flow_archive":
		return []module.OutputSpec{{Name: "archive", Type: module.ParamPath}}
	case "secret_source":
		return []module.OutputSpec{{Name: "value", Type: module.ParamString, Sensitive: true}}
	default:
		return nil
	}
}

func (m *artifactModule) CheckPrereqs(context.Context, module.Params) error { return nil }

func (m *artifactModule) Generate(ctx context.Context, params module.Params, _ module.EventEmitter) error {
	m.flow.mu.Lock()
	m.flow.generateCalls++
	m.flow.mu.Unlock()
	workspace := module.WorkspaceFromContext(ctx)
	if workspace == "" {
		return errors.New("missing scenario workspace")
	}
	switch m.name {
	case "flow_create":
		m.path = filepath.Join(workspace, "artifact.txt")
		if err := os.WriteFile(m.path, []byte(params.String("content", "")), 0o600); err != nil {
			return err
		}
		m.recordPath(m.path)
		return module.PublishOutput(ctx, "path", m.path)
	case "flow_modify":
		m.path = params.String("path", "")
		data, err := os.ReadFile(m.path)
		if err != nil {
			return err
		}
		if err := os.WriteFile(m.path, append(data, []byte(" modified")...), 0o600); err != nil {
			return err
		}
		m.recordPath(m.path)
		return module.PublishOutput(ctx, "path", m.path)
	case "flow_archive":
		source := params.String("source", "")
		data, err := os.ReadFile(source)
		if err != nil {
			return err
		}
		if string(data) != "original modified" {
			return errors.New("archive did not receive modified artifact")
		}
		m.path = filepath.Join(workspace, "artifact.archive")
		if err := os.WriteFile(m.path, data, 0o600); err != nil {
			return err
		}
		m.recordPath(source)
		return module.PublishOutput(ctx, "archive", m.path)
	case "secret_source":
		return module.PublishOutput(ctx, "value", "classified")
	case "secret_consumer":
		m.flow.mu.Lock()
		m.flow.consumedSecret = params.String("secret", "")
		m.flow.mu.Unlock()
		return nil
	default:
		return nil
	}
}

func (m *artifactModule) DryRun(params module.Params) []string {
	return []string{"preview " + m.name}
}

func (m *artifactModule) Cleanup(ctx context.Context) error {
	if module.WorkspaceFromContext(ctx) == "" {
		return errors.New("cleanup lost scenario workspace")
	}
	m.flow.mu.Lock()
	m.flow.cleanupOrder = append(m.flow.cleanupOrder, m.name)
	m.flow.mu.Unlock()
	if m.path != "" && m.name != "flow_modify" {
		return os.Remove(m.path)
	}
	return nil
}

func (m *artifactModule) recordPath(path string) {
	m.flow.mu.Lock()
	defer m.flow.mu.Unlock()
	if m.flow.generatedPaths == nil {
		m.flow.generatedPaths = make(map[string]string)
	}
	m.flow.generatedPaths[m.name] = path
}

func flowRegistry(flow *artifactFlow, names ...string) *module.Registry {
	registry := &module.Registry{}
	for _, name := range names {
		name := name
		registry.Register(func() module.Generator { return &artifactModule{name: name, flow: flow} })
	}
	return registry
}

func writeScenarioFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestScenarioWorkspaceSetupFailureReturnsVersionedReport(t *testing.T) {
	dir := t.TempDir()
	badTempRoot := filepath.Join(dir, "not-a-directory")
	if err := os.WriteFile(badTempRoot, []byte("blocked"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", badTempRoot)

	path := writeScenarioFile(t, dir, "setup-failure.yaml", `version: 1
name: setup failure
steps:
  - module: secret_source
`)
	report, err := runner.RunScenario(context.Background(), path, discardEvent, runner.Options{
		Registry: flowRegistry(&artifactFlow{}, "secret_source"),
	})
	if err == nil {
		t.Fatal("workspace setup unexpectedly succeeded")
	}
	if !strings.Contains(err.Error(), "create workspace") {
		t.Fatalf("RunScenario error = %v, want workspace creation error", err)
	}
	wantSource, resolveErr := filepath.EvalSymlinks(path)
	if resolveErr != nil {
		t.Fatal(resolveErr)
	}
	if report.SchemaVersion != runner.ScenarioReportVersion || report.Scenario != "setup failure" || report.Source != wantSource || report.Status != "failed" {
		t.Fatalf("setup failure report identity = %+v", report)
	}
	if report.StartedAt.IsZero() || report.FinishedAt.IsZero() || report.Error != err.Error() || report.Steps == nil || len(report.Steps) != 0 {
		t.Fatalf("setup failure report is incomplete: %+v", report)
	}
}

func TestScenarioDryRunDoesNotCreateWorkspace(t *testing.T) {
	for _, noCleanup := range []bool{false, true} {
		t.Run(fmt.Sprintf("no_cleanup_%t", noCleanup), func(t *testing.T) {
			tempRoot := t.TempDir()
			path := writeScenarioFile(t, t.TempDir(), "preview.yaml", `version: 1
name: preview
steps:
  - module: secret_source
`)
			auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
			logger, err := audit.NewLogger(auditPath, "test", "run")
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("TMPDIR", tempRoot)
			flow := &artifactFlow{}
			report, err := runner.RunScenario(context.Background(), path, discardEvent, runner.Options{
				Registry:  flowRegistry(flow, "secret_source"),
				DryRun:    true,
				NoCleanup: noCleanup,
				AuditLog:  logger,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := logger.Close(); err != nil {
				t.Fatal(err)
			}
			if report.Status != "previewed" || report.Workspace != "" || len(report.Steps) != 1 || report.Steps[0].Status != "previewed" {
				t.Fatalf("dry-run report = %+v", report)
			}
			if flow.generateCalls != 0 {
				t.Fatalf("Generate called %d times during dry-run", flow.generateCalls)
			}
			entries, err := os.ReadDir(tempRoot)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Fatalf("dry-run created workspace artifacts: %v", entries)
			}
			data, err := os.ReadFile(auditPath)
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(strings.TrimSpace(string(data)), "\n")
			var record struct {
				Message  string `json:"message"`
				Unmapped struct {
					DryRun bool `json:"dry_run"`
				} `json:"unmapped"`
			}
			if err := json.Unmarshal([]byte(lines[len(lines)-1]), &record); err != nil {
				t.Fatal(err)
			}
			if !record.Unmapped.DryRun || !strings.Contains(record.Message, "steps previewed") {
				t.Fatalf("scenario audit record = %+v", record)
			}
		})
	}
}

func TestScenarioDataflowWorkspaceAndReverseCleanup(t *testing.T) {
	flow := &artifactFlow{}
	registry := flowRegistry(flow, "flow_create", "flow_modify", "flow_archive")
	path := writeScenarioFile(t, t.TempDir(), "flow.yaml", `version: 1
name: artifact flow
on_error: stop
inputs:
  content:
    type: string
    required: true
steps:
  - id: create
    module: flow_create
    params:
      content:
        input: content
  - id: modify
    module: flow_modify
    params:
      path:
        output: create.path
  - id: archive
    module: flow_archive
    params:
      source:
        output: modify.path
outputs:
  archive:
    output: archive.archive
`)

	report, err := runner.RunScenario(context.Background(), path, discardEvent, runner.Options{
		Registry:       registry,
		RunID:          "flow-run",
		ScenarioInputs: module.Params{"content": "original"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Status != "passed" || len(report.Steps) != 3 {
		t.Fatalf("report = %+v", report)
	}
	if got, want := flow.cleanupOrder, []string{"flow_archive", "flow_modify", "flow_create"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("cleanup order = %v, want %v", got, want)
	}
	if flow.generatedPaths["flow_create"] != flow.generatedPaths["flow_modify"] || flow.generatedPaths["flow_modify"] != flow.generatedPaths["flow_archive"] {
		t.Fatalf("steps did not consume one artifact: %#v", flow.generatedPaths)
	}
	if _, err := os.Stat(report.Workspace); !os.IsNotExist(err) {
		t.Fatalf("workspace survived cleanup: %v", err)
	}
	for _, step := range report.Steps {
		if step.CleanupStatus != "ok" {
			t.Errorf("%s cleanup = %q", step.ID, step.CleanupStatus)
		}
	}
}

func TestScenarioPreflightRejectsLaterErrorBeforeMutation(t *testing.T) {
	flow := &artifactFlow{}
	registry := flowRegistry(flow, "flow_create")
	path := writeScenarioFile(t, t.TempDir(), "invalid.yaml", `version: 1
name: invalid before mutation
steps:
  - module: flow_create
    params:
      content: should-not-run
  - module: missing_module
`)

	report, err := runner.RunScenario(context.Background(), path, discardEvent, runner.Options{Registry: registry})
	if err == nil || !strings.Contains(err.Error(), `module "missing_module" not found`) {
		t.Fatalf("RunScenario error = %v", err)
	}
	if flow.generateCalls != 0 {
		t.Fatalf("preflight failure allowed %d mutation(s)", flow.generateCalls)
	}
	if report.Workspace != "" {
		t.Fatalf("preflight failure created workspace %q", report.Workspace)
	}
}

func TestScenarioPreflightValidatesBoundInputValue(t *testing.T) {
	flow := &artifactFlow{}
	registry := flowRegistry(flow, "validated_input")
	path := writeScenarioFile(t, t.TempDir(), "validated.yaml", `version: 1
name: validated input
inputs:
  target:
    type: string
    default: https://example.com
steps:
  - module: validated_input
    params:
      target:
        input: target
`)

	if err := runner.ValidateScenario(path, nil, registry); err != nil {
		t.Fatalf("valid default: %v", err)
	}
	if err := runner.ValidateScenario(path, module.Params{"target": "invalid"}, registry); err == nil || !strings.Contains(err.Error(), `invalid target "invalid"`) {
		t.Fatalf("invalid override error = %v", err)
	}
}

func TestScenarioIncludeDataflowAndCycleValidation(t *testing.T) {
	flow := &artifactFlow{}
	registry := flowRegistry(flow, "secret_source", "secret_consumer")
	dir := t.TempDir()
	writeScenarioFile(t, dir, "child.yaml", `version: 1
name: child
steps:
  - id: source
    module: secret_source
outputs:
  secret:
    output: source.value
`)
	parent := writeScenarioFile(t, dir, "parent.yaml", `version: 1
name: parent
steps:
  - id: child
    include: child.yaml
  - module: secret_consumer
    params:
      secret:
        output: child.secret
`)

	report, err := runner.RunScenario(context.Background(), parent, discardEvent, runner.Options{Registry: registry})
	if err != nil {
		t.Fatal(err)
	}
	if flow.consumedSecret != "classified" {
		t.Fatalf("include output = %q", flow.consumedSecret)
	}
	if len(report.Steps[0].Steps) != 1 || report.Steps[0].Outputs["secret"] != module.RedactedValue {
		t.Fatalf("include report did not redact output: %+v", report.Steps[0])
	}

	writeScenarioFile(t, dir, "a.yaml", "version: 1\nname: a\nsteps:\n  - include: b.yaml\n")
	b := writeScenarioFile(t, dir, "b.yaml", "version: 1\nname: b\nsteps:\n  - include: a.yaml\n")
	if err := runner.ValidateScenario(b, nil, registry); err == nil || !strings.Contains(err.Error(), "include cycle") {
		t.Fatalf("cycle validation error = %v", err)
	}

	for index := 0; index < 10; index++ {
		body := "version: 1\nname: depth\nsteps:\n"
		if index == 9 {
			body += "  - module: secret_source\n"
		} else {
			body += "  - include: depth_" + strconv.Itoa(index+1) + ".yaml\n"
		}
		writeScenarioFile(t, dir, "depth_"+strconv.Itoa(index)+".yaml", body)
	}
	if err := runner.ValidateScenario(filepath.Join(dir, "depth_0.yaml"), nil, registry); err == nil || !strings.Contains(err.Error(), "include depth exceeds") {
		t.Fatalf("depth validation error = %v", err)
	}
}

func TestScenarioIncludeRejectsSymlinkEscape(t *testing.T) {
	flow := &artifactFlow{}
	registry := flowRegistry(flow, "secret_source")
	root := t.TempDir()
	outside := t.TempDir()
	outsideScenario := writeScenarioFile(t, outside, "outside.yaml", `version: 1
name: outside
steps:
  - module: secret_source
`)
	if err := os.Symlink(outsideScenario, filepath.Join(root, "child.yaml")); err != nil {
		t.Fatal(err)
	}
	parent := writeScenarioFile(t, root, "parent.yaml", `version: 1
name: parent
steps:
  - include: child.yaml
`)

	err := runner.ValidateScenario(parent, nil, registry)
	if err == nil || !strings.Contains(err.Error(), "escapes scenario root") {
		t.Fatalf("ValidateScenario error = %v, want symlink escape rejection", err)
	}
}

func TestScenarioIncludeDetectsSymlinkAliasCycle(t *testing.T) {
	flow := &artifactFlow{}
	registry := flowRegistry(flow, "secret_source")
	dir := t.TempDir()
	root := writeScenarioFile(t, dir, "root.yaml", `version: 1
name: root
steps:
  - include: sub/alias.yaml
`)
	nested := dir
	for range 10 {
		nested = filepath.Join(nested, "sub")
		if err := os.MkdirAll(nested, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(root, filepath.Join(nested, "alias.yaml")); err != nil {
			t.Fatal(err)
		}
	}

	err := runner.ValidateScenario(root, nil, registry)
	if err == nil || !strings.Contains(err.Error(), "include cycle") {
		t.Fatalf("ValidateScenario error = %v, want symlink cycle rejection", err)
	}
}

func TestPreparedScenarioRunsWithoutReadingSourceFilesAgain(t *testing.T) {
	flow := &artifactFlow{}
	registry := flowRegistry(flow, "secret_source", "secret_consumer")
	dir := t.TempDir()
	child := writeScenarioFile(t, dir, "child.yaml", `version: 1
name: child
steps:
  - id: source
    module: secret_source
outputs:
  secret:
    output: source.value
`)
	parent := writeScenarioFile(t, dir, "parent.yaml", `version: 1
name: parent
audit_log: audit.jsonl
steps:
  - id: child
    include: child.yaml
  - module: secret_consumer
    params:
      secret:
        output: child.secret
`)

	prepared, err := runner.PrepareScenario(parent, nil, registry)
	if err != nil {
		t.Fatalf("PrepareScenario: %v", err)
	}
	if prepared.AuditLog() != "audit.jsonl" {
		t.Fatalf("AuditLog = %q, want audit.jsonl", prepared.AuditLog())
	}
	if err := errors.Join(os.Remove(parent), os.Remove(child)); err != nil {
		t.Fatal(err)
	}

	report, err := prepared.Run(context.Background(), discardEvent, runner.Options{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if report.Status != "passed" || flow.consumedSecret != "classified" {
		t.Fatalf("report status = %q, consumed secret = %q", report.Status, flow.consumedSecret)
	}
}

func TestScenarioStepFailurePolicyAndOutputContract(t *testing.T) {
	flow := &artifactFlow{}
	registry := flowRegistry(flow, "secret_consumer")
	registry.Register(func() module.Generator { return &missingOutputModule{} })
	path := writeScenarioFile(t, t.TempDir(), "continue.yaml", `version: 1
name: continue one invocation
on_error: stop
steps:
  - module: missing_output
    on_error: continue
  - module: secret_consumer
    params:
      secret: reached
`)

	report, err := runner.RunScenario(context.Background(), path, discardEvent, runner.Options{Registry: registry})
	if err == nil || !strings.Contains(err.Error(), `did not publish declared output "value"`) {
		t.Fatalf("RunScenario error = %v", err)
	}
	if flow.consumedSecret != "reached" || report.Steps[0].OnError != "continue" || report.Steps[1].Status != "passed" {
		t.Fatalf("per-invocation policy report = %+v, consumed = %q", report, flow.consumedSecret)
	}
}

type missingOutputModule struct{}

func (*missingOutputModule) Info() module.ModuleInfo {
	return module.ModuleInfo{Name: "missing_output", Category: "scenario_test"}
}
func (*missingOutputModule) ParamSpecs() []module.ParamSpec { return nil }
func (*missingOutputModule) OutputSpecs() []module.OutputSpec {
	return []module.OutputSpec{{Name: "value", Type: module.ParamString}}
}
func (*missingOutputModule) CheckPrereqs(context.Context, module.Params) error { return nil }
func (*missingOutputModule) Generate(context.Context, module.Params, module.EventEmitter) error {
	return nil
}
func (*missingOutputModule) DryRun(module.Params) []string { return nil }
func (*missingOutputModule) Cleanup(context.Context) error { return nil }

func TestScenarioCancellationOverridesContinueAndCleansUp(t *testing.T) {
	flow := &artifactFlow{}
	registry := flowRegistry(flow, "flow_create", "flow_modify")
	ctx, cancel := context.WithCancel(context.Background())
	registry.Register(func() module.Generator {
		return &cancelModule{name: "cancel_now", cancel: cancel, flow: flow}
	})
	path := writeScenarioFile(t, t.TempDir(), "cancel.yaml", `version: 1
name: cancel
on_error: continue
steps:
  - module: flow_create
    params:
      content: original
  - module: cancel_now
  - module: flow_modify
    params:
      path: never
`)

	report, err := runner.RunScenario(ctx, path, discardEvent, runner.Options{Registry: registry})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("RunScenario error = %v", err)
	}
	if report.Status != "interrupted" || report.Steps[2].Status != "skipped" {
		t.Fatalf("cancellation report = %+v", report)
	}
	if got, want := flow.cleanupOrder, []string{"cancel_now", "flow_create"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("cleanup order = %v, want %v", got, want)
	}
}

func TestScenarioCancellationPreservesModuleError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	moduleErr := errors.New("module generation failed")
	registry := &module.Registry{}
	registry.Register(func() module.Generator {
		return &mockGen{name: "cancel_with_error", generateErr: moduleErr, onGenerate: cancel}
	})
	path := writeScenarioFile(t, t.TempDir(), "cancel.yaml", `version: 1
name: cancel
steps:
  - module: cancel_with_error
`)

	report, err := runner.RunScenario(ctx, path, discardEvent, runner.Options{Registry: registry})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("RunScenario error = %v, want context.Canceled", err)
	}
	if !errors.Is(err, moduleErr) {
		t.Errorf("RunScenario error = %v, want module error", err)
	}
	if !strings.Contains(report.Steps[0].Error, moduleErr.Error()) {
		t.Errorf("step error = %q, want module error", report.Steps[0].Error)
	}
}

type cancelModule struct {
	name   string
	cancel context.CancelFunc
	flow   *artifactFlow
}

func (m *cancelModule) Info() module.ModuleInfo {
	return module.ModuleInfo{Name: m.name, Category: "scenario_test"}
}
func (m *cancelModule) ParamSpecs() []module.ParamSpec                    { return nil }
func (m *cancelModule) CheckPrereqs(context.Context, module.Params) error { return nil }
func (m *cancelModule) Generate(context.Context, module.Params, module.EventEmitter) error {
	m.flow.mu.Lock()
	m.flow.generateCalls++
	m.flow.mu.Unlock()
	m.cancel()
	return nil
}
func (m *cancelModule) DryRun(module.Params) []string { return nil }
func (m *cancelModule) Cleanup(context.Context) error {
	m.flow.mu.Lock()
	defer m.flow.mu.Unlock()
	m.flow.cleanupOrder = append(m.flow.cleanupOrder, m.name)
	return nil
}
