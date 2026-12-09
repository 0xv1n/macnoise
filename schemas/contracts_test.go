package schemas_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/0xv1n/macnoise/internal/output"
	"github.com/0xv1n/macnoise/internal/runner"
	"github.com/0xv1n/macnoise/pkg/module"
)

func compileSchema(t *testing.T, path string) *jsonschema.Schema {
	t.Helper()
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	schema, err := compiler.Compile(path)
	if err != nil {
		t.Fatalf("compile %s: %v", path, err)
	}
	return schema
}

func validateJSON(data []byte, schema *jsonschema.Schema) error {
	document, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return err
	}
	return schema.Validate(document)
}

func TestTelemetryExamplesMatchSchema(t *testing.T) {
	schema := compileSchema(t, "telemetry-event-2.0.schema.json")
	file, err := os.Open("examples/telemetry-events-2.0.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	seenSubjects := make(map[string]bool)
	line := 0
	for scanner.Scan() {
		line++
		if err := validateJSON(scanner.Bytes(), schema); err != nil {
			t.Errorf("line %d: %v", line, err)
		}
		var event struct {
			Subject map[string]json.RawMessage `json:"subject"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			t.Fatalf("line %d: %v", line, err)
		}
		for subject := range event.Subject {
			seenSubjects[subject] = true
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	for _, subject := range []string{"file", "process", "network", "service", "resource"} {
		if !seenSubjects[subject] {
			t.Errorf("examples do not cover %s subject", subject)
		}
	}
}

func TestScenarioExampleMatchesSchema(t *testing.T) {
	schema := compileSchema(t, "scenario-report-1.0.schema.json")
	data, err := os.ReadFile("examples/scenario-report-1.0.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := validateJSON(data, schema); err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeTelemetryMatchesSchema(t *testing.T) {
	schema := compileSchema(t, "telemetry-event-2.0.schema.json")
	info := module.ModuleInfo{Name: "file_create", Category: module.CategoryFile}
	event := output.NewEvent(info, "file_create", module.OutcomeExecuted, module.File("/tmp/macnoise/artifact.txt"), "Created decoy file")
	var data bytes.Buffer
	if err := output.NewEmitter(output.FormatJSONL, &data).Emit(event); err != nil {
		t.Fatal(err)
	}
	if err := validateJSON(data.Bytes(), schema); err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeScenarioReportMatchesSchema(t *testing.T) {
	schema := compileSchema(t, "scenario-report-1.0.schema.json")
	path := filepath.Join(t.TempDir(), "runtime-example.yaml")
	if err := os.WriteFile(path, []byte("version: 1\nname: runtime example\nsteps:\n  - module: contract_example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	registry := &module.Registry{}
	registry.Register(func() module.Generator { return contractGenerator{} })
	report, err := runner.RunScenario(context.Background(), path, func(module.TelemetryEvent) error { return nil }, runner.Options{
		Registry: registry,
		RunID:    "0123456789abcdef",
	})
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateJSON(data, schema); err != nil {
		t.Fatal(err)
	}
}

type contractGenerator struct{}

func (contractGenerator) Info() module.ModuleInfo {
	return module.ModuleInfo{Name: "contract_example", Category: module.CategoryProcess}
}

func (contractGenerator) ParamSpecs() []module.ParamSpec { return nil }

func (contractGenerator) CheckPrereqs(context.Context, module.Params) error { return nil }

func (contractGenerator) Generate(context.Context, module.Params, module.EventEmitter) error {
	return nil
}

func (contractGenerator) DryRun(module.Params) []string { return nil }

func (contractGenerator) Cleanup(context.Context) error { return nil }

func TestTelemetrySchemaRejectsIncompatibleEvents(t *testing.T) {
	schema := compileSchema(t, "telemetry-event-2.0.schema.json")
	cases := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{name: "wrong version", mutate: func(event map[string]any) { event["schema_version"] = "1.0" }},
		{name: "invalid outcome", mutate: func(event map[string]any) { event["outcome"] = "success" }},
		{name: "missing subject", mutate: func(event map[string]any) { delete(event, "subject") }},
		{name: "duplicate subject", mutate: func(event map[string]any) {
			event["subject"] = map[string]any{
				"file":    map[string]any{"path": "/tmp/example"},
				"process": map[string]any{"pid": 42},
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			event := firstTelemetryExample(t)
			tc.mutate(event)
			data, err := json.Marshal(event)
			if err != nil {
				t.Fatal(err)
			}
			if err := validateJSON(data, schema); err == nil {
				t.Fatal("incompatible event passed schema validation")
			}
		})
	}
}

func TestScenarioSchemaRejectsWrongVersion(t *testing.T) {
	schema := compileSchema(t, "scenario-report-1.0.schema.json")
	data, err := os.ReadFile("examples/scenario-report-1.0.json")
	if err != nil {
		t.Fatal(err)
	}
	var report map[string]any
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	report["schema_version"] = "2.0"
	data, err = json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateJSON(data, schema); err == nil {
		t.Fatal("wrong report version passed schema validation")
	}
}

func firstTelemetryExample(t *testing.T) map[string]any {
	t.Helper()
	file, err := os.Open("examples/telemetry-events-2.0.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	if !scanner.Scan() {
		t.Fatalf("read first telemetry example: %v", scanner.Err())
	}
	var event map[string]any
	if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
		t.Fatal(err)
	}
	return event
}
