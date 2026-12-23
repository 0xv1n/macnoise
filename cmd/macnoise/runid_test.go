//go:build unix

package main

import (
	"io"
	"strings"
	"testing"
)

func TestRunRejectsInvalidRunIDBeforeExecution(t *testing.T) {
	preserveCommandGlobals(t)

	for _, runID := range []string{"bad..id", "bad_thing", "-bad", strings.Repeat("a", 64), "bad\n0 0 * * * /bin/true"} {
		t.Run(runID, func(t *testing.T) {
			root := buildRoot()
			root.SilenceErrors = true
			root.SilenceUsage = true
			root.SetOut(io.Discard)
			root.SetArgs([]string{"--run-id", runID, "--dry-run", "run", "net_dns_exfil"})
			if err := root.Execute(); err == nil || !strings.Contains(err.Error(), "--run-id") {
				t.Fatalf("Execute error = %v, want run ID validation error", err)
			}
		})
	}
}
