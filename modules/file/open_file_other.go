//go:build !unix

package file

import "os"

func openNonblockingFile(path string, flags int) (*os.File, error) {
	return os.OpenFile(path, flags, 0)
}
