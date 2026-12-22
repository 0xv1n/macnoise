//go:build !windows

package audit

import (
	"os"
	"syscall"
	"testing"
)

func TestNewLogger_CreatesOwnerOnlyFile(t *testing.T) {
	originalUmask := syscall.Umask(0)
	t.Cleanup(func() { syscall.Umask(originalUmask) })

	l, path := newTestLogger(t)
	defer l.Close()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat audit file: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Errorf("audit file permissions = %04o, want 0600", got)
	}
}
