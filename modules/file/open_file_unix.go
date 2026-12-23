//go:build unix

package file

import (
	"os"
	"syscall"
)

func openNonblockingFile(path string, flags int) (*os.File, error) {
	return os.OpenFile(path, flags|syscall.O_NONBLOCK, 0)
}
