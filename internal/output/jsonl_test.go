package output_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/0xv1n/macnoise/internal/output"
)

type serialNumber int

func (n *serialNumber) MarshalJSON() ([]byte, error) {
	*n += 1
	return []byte(fmt.Sprint(*n)), nil
}

func TestJSONLSerializesOncePerEvent(t *testing.T) {
	var first, second bytes.Buffer
	var calls serialNumber
	ev := sampleEvent()
	ev.Details = map[string]any{"serial": &calls}
	emitter := output.NewEmitter(output.FormatJSONL, &first, &second)
	for i := 0; i < 2; i++ {
		if err := emitter.Emit(ev); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 2 || !bytes.Equal(first.Bytes(), second.Bytes()) || bytes.Count(first.Bytes(), []byte{'\n'}) != 2 {
		t.Fatalf("encodes = %d, first = %q, second = %q", calls, first.Bytes(), second.Bytes())
	}
}

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestJSONLShortWriteDoesNotSkipNextWriter(t *testing.T) {
	var buf bytes.Buffer
	err := output.NewEmitter(output.FormatJSONL, shortWriter{}, &buf).Emit(sampleEvent())
	if !errors.Is(err, io.ErrShortWrite) || buf.Len() == 0 {
		t.Fatalf("got %v, second writer received %d bytes", err, buf.Len())
	}
}

func BenchmarkJSONL(b *testing.B) {
	ev := sampleEvent()
	ev.Details = map[string]any{"size": 100, "path": "sample.txt", "read": true, "count": 10}
	for _, n := range []int{1, 2} {
		b.Run(fmt.Sprintf("%d-writers", n), func(b *testing.B) {
			emitter := output.NewEmitter(output.FormatJSONL, []io.Writer{io.Discard, io.Discard}[:n]...)
			b.ReportAllocs()
			for b.Loop() {
				if err := emitter.Emit(ev); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
