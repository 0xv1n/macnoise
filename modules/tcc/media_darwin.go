//go:build darwin && cgo

package tcc

/*
#cgo CFLAGS: -fblocks
#cgo LDFLAGS: -framework AVFoundation -framework Foundation
#include "media_darwin.h"
*/
import "C"

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

type nativeMediaBackend struct{}

func (nativeMediaBackend) status(kind int) int {
	return int(C.mediaAuthorizationStatus(C.int(kind)))
}

func (nativeMediaBackend) hasUsageDescription(kind int) bool {
	return C.mediaHasUsageDescription(C.int(kind)) != 0
}

var mediaRequestID atomic.Uint64
var mediaRequests = struct {
	sync.Mutex
	waiters map[uint64]chan bool
}{waiters: make(map[uint64]chan bool)}

func (nativeMediaBackend) request(ctx context.Context, kind int) (bool, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return false, false, err
	}
	token := mediaRequestID.Add(1)
	result := make(chan bool, 1)
	mediaRequests.Lock()
	mediaRequests.waiters[token] = result
	mediaRequests.Unlock()
	C.mediaRequestAccess(C.int(kind), C.uint64_t(token))
	select {
	case granted := <-result:
		return granted, true, nil
	case <-ctx.Done():
		mediaRequests.Lock()
		delete(mediaRequests.waiters, token)
		mediaRequests.Unlock()
		return false, true, ctx.Err()
	}
}

//export mediaRequestCallback
func mediaRequestCallback(token C.uint64_t, granted C.int) {
	mediaRequests.Lock()
	result := mediaRequests.waiters[uint64(token)]
	delete(mediaRequests.waiters, uint64(token))
	mediaRequests.Unlock()
	if result != nil {
		result <- granted != 0
	}
}
