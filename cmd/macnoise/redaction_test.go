package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScenarioManagedOutputRedactsSensitivePaths(t *testing.T) {
	const marker = "path-list-sensitive-fixture-6790"
	const child = `version: 1
name: child
inputs:
  paths: {type: path_list, required: true}
steps:
  - id: child_read
    module: file_read
    params:
      paths: {input: paths}
outputs:
  paths: {output: child_read.paths}
`
	const scenario = `version: 1
name: managed-output-redaction
inputs:
  paths: {type: path_list, required: true, sensitive: true}
steps:
  - id: nested
    include: child.yaml
    inputs:
      paths: {input: paths}
  - id: read_again
    module: file_read
    params:
      paths: {output: nested.paths}
outputs:
  paths: {output: read_again.paths}
`
	const failed = `version: 1
name: sensitive-diagnostics
inputs:
  target: {type: path, required: true, sensitive: true}
steps:
  - module: proc_exec
    params:
      executable: {input: target}
`
	const sensitiveParameter = `version: 1
name: sensitivity-from-module-contract
inputs:
  arguments: {type: string_list, required: true}
steps:
  - module: proc_exec
    params:
      executable: /usr/bin/printf
      args: {input: arguments}
`
	for _, tt := range []struct{ name, body string }{
		{"execution", scenario}, {"preview", scenario}, {"diagnostics", failed}, {"module sensitivity", sensitiveParameter},
	} {
		t.Run(tt.name, func(t *testing.T) {
			preserveCommandGlobals(t)
			dir := t.TempDir()
			for name, body := range map[string]string{"scenario.yaml": tt.body, "child.yaml": child, marker: "synthetic contents"} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			diagnostics, err := os.Create(filepath.Join(dir, "diagnostics"))
			if err != nil {
				t.Fatal(err)
			}
			defer diagnostics.Close()
			previousStderr := os.Stderr
			os.Stderr = diagnostics
			defer func() { os.Stderr = previousStderr }()

			input := "paths=" + filepath.Join(dir, marker)
			if tt.name == "diagnostics" {
				input = "target=" + filepath.Join(dir, "missing-"+marker)
			}
			if tt.name == "module sensitivity" {
				input = "arguments=" + marker
			}
			auditPath := filepath.Join(dir, "audit.jsonl")
			reportPath := filepath.Join(dir, "report.json")
			outputPath := filepath.Join(dir, "telemetry.jsonl")
			args := []string{"--format", "jsonl", "--audit-log", auditPath, "--output", outputPath, "scenario", filepath.Join(dir, "scenario.yaml"), "--input", input, "--report", reportPath}
			if tt.name == "preview" {
				args = append(args, "--dry-run")
			}
			root := buildRoot()
			root.SilenceUsage = true
			var stdout bytes.Buffer
			root.SetOut(&stdout)
			root.SetErr(diagnostics)
			root.SetArgs(args)
			err = root.Execute()
			if (err != nil) != (tt.name == "diagnostics") {
				t.Fatalf("Execute error = %v", err)
			}
			if err != nil && strings.Contains(err.Error(), marker) {
				t.Errorf("diagnostic error contains sensitive fixture")
			}
			for _, path := range []string{auditPath, reportPath, diagnostics.Name()} {
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if bytes.Contains(data, []byte(marker)) {
					t.Errorf("%s contains sensitive fixture", filepath.Base(path))
				}
			}
			if tt.name != "preview" {
				data, err := os.ReadFile(outputPath)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Contains(data, []byte(marker)) || !bytes.Equal(data, stdout.Bytes()) {
					t.Error("raw stdout and file should carry the same unmodified telemetry")
				}
			}
			if tt.name == "execution" && bytes.Count(stdout.Bytes(), []byte(`"event_type":"file_read"`)) != 2 {
				t.Error("nested source and consumer should both read the original synthetic file")
			}
		})
	}
}
