package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVersionRejectsInvalidConfig(t *testing.T) {
	for _, tc := range []struct {
		name, content, want string
		create              bool
	}{
		{name: "invalid format", content: "default_format: csv\n", want: `config: default_format "csv"`, create: true},
		{name: "missing file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			format := globalFormat
			outputPath := globalOutput
			verbose := globalVerbose
			dryRun := globalDryRun
			noCleanup := globalNoCleanup
			configPath := globalConfig
			timeout := globalTimeout
			auditLog := globalAuditLog
			runID := globalRunID
			cfg := loadedConfig
			t.Cleanup(func() {
				globalFormat = format
				globalOutput = outputPath
				globalVerbose = verbose
				globalDryRun = dryRun
				globalNoCleanup = noCleanup
				globalConfig = configPath
				globalTimeout = timeout
				globalAuditLog = auditLog
				globalRunID = runID
				loadedConfig = cfg
			})

			path := filepath.Join(t.TempDir(), "config.yaml")
			if tc.create {
				if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want := tc.want
			if !tc.create {
				want = "config: read " + path
			}

			root := buildRoot()
			root.SilenceErrors = true
			root.SilenceUsage = true
			var output bytes.Buffer
			root.SetOut(&output)
			root.SetArgs([]string{"--config", path, "version"})

			err := root.Execute()
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("Execute error = %v, want error containing %q", err, want)
			}
			if output.Len() != 0 {
				t.Fatalf("version printed output before config validation: %q", output.String())
			}
		})
	}
}
