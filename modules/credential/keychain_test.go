package credential

import (
	"errors"
	"os/exec"
	"reflect"
	"strings"
	"testing"

	"github.com/0xv1n/macnoise/pkg/module"
)

func TestParseKeychainPaths(t *testing.T) {
	out := []byte("    \"/Users/test/Library/Keychains/login.keychain-db\"\n    \"/Library/Keychains/System.keychain\"\n")
	want := []string{"/Users/test/Library/Keychains/login.keychain-db", "/Library/Keychains/System.keychain"}
	if got := parseKeychainPaths(out); !reflect.DeepEqual(got, want) {
		t.Fatalf("paths = %#v, want %#v", got, want)
	}
}

func TestKeychainCommandOutcomeDoesNotLaunderFailures(t *testing.T) {
	exitErr := &exec.ExitError{}
	tests := []struct {
		name   string
		err    error
		output string
		want   module.Outcome
	}{
		{name: "success", want: module.OutcomeExecuted},
		{name: "missing keychain", err: exitErr, output: "The specified keychain could not be found.", want: module.OutcomeIndeterminate},
		{name: "wrong passphrase", err: exitErr, output: "The user name or passphrase you entered is not correct.", want: module.OutcomeDenied},
		{name: "password database error", err: exitErr, output: "password database is corrupt", want: module.OutcomeError},
		{name: "unexpected command failure", err: exitErr, output: "invalid database", want: module.OutcomeError},
		{name: "executable missing", err: errors.New("security executable missing"), want: module.OutcomeError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := keychainCommandOutcome(tt.err, tt.output); got != tt.want {
				t.Fatalf("outcome = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestKeychainContract(t *testing.T) {
	list := &credKeychainList{}
	if list.Info().Category != module.CategoryCredential || len(list.Info().MITRE) != 0 {
		t.Fatalf("list info = %+v", list.Info())
	}
	if steps := list.DryRun(nil); len(steps) != 1 || !strings.Contains(steps[0], "list-keychains") {
		t.Errorf("list dry run = %q", steps)
	}
	unlock := &credKeychainAction{action: "unlock"}
	dump := &credKeychainAction{action: "dump"}
	if unlock.Info().Name != "cred_keychain_unlock" || dump.Info().Name != "cred_keychain_dump" {
		t.Fatalf("module names = %q, %q", unlock.Info().Name, dump.Info().Name)
	}
	steps := strings.Join(unlock.DryRun(module.Params{"keychain_path": "/tmp/macnoise-demo.keychain-db", "password": "secret"}), "\n")
	for _, want := range []string{"unlock-keychain", "/tmp/macnoise-demo.keychain-db", module.RedactedValue} {
		if !strings.Contains(steps, want) {
			t.Errorf("dry run missing %q: %s", want, steps)
		}
	}
	if strings.Contains(steps, "secret") || strings.Contains(steps, "dump-keychain") {
		t.Fatal("dry run exposed the keychain password")
	}
	if dumpSteps := strings.Join(dump.DryRun(nil), "\n"); !strings.Contains(dumpSteps, "dump-keychain") || strings.Contains(dumpSteps, "unlock-keychain") {
		t.Errorf("dump dry run = %q", dumpSteps)
	}
}
