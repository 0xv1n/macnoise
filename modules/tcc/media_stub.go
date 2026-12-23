//go:build !darwin || !cgo

package tcc

import (
	"context"
	"errors"
)

type nativeMediaBackend struct{}

func (nativeMediaBackend) status(int) int               { return -1 }
func (nativeMediaBackend) hasUsageDescription(int) bool { return false }
func (nativeMediaBackend) request(context.Context, int) (bool, bool, error) {
	return false, false, errors.New("AVFoundation requires macOS with cgo enabled")
}
