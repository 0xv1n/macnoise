package volume

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/0xv1n/macnoise/internal/runner"
	"github.com/0xv1n/macnoise/internal/subprocess"
	"github.com/0xv1n/macnoise/pkg/module"
	"howett.net/plist"
)

func TestVolumeMountCleanup(t *testing.T) {
	const device = "/dev/disk7"
	const mountPoint = "/Volumes/Test"
	const complete = `<dict><key>dev-entry</key><string>/dev/disk7</string></dict>
<dict><key>dev-entry</key><string>/dev/disk7s2</string><key>mount-point</key><string>/Volumes/Test</string></dict>`
	const partial = `<dict><key>dev-entry</key><string>/dev/disk7</string></dict>`
	const unrelated = `<dict><key>dev-entry</key><string>/dev/disk7</string></dict>
<dict><key>dev-entry</key><string>/dev/disk8s2</string><key>mount-point</key><string>/Volumes/Test</string></dict>`
	const invalid = `<dict><key>dev-entry</key><string>/dev/disk7untrusted</string></dict>
<dict><key>dev-entry</key><string>/dev/disk7s2</string><key>mount-point</key><string>/Volumes/Test</string></dict>`

	for _, tt := range []struct {
		name        string
		entities    string
		cancel      bool
		failed      bool
		preexisting bool
		replaceWith string
		wantDetach  bool
		wantCleanup bool
	}{
		{name: "normal", entities: complete, wantDetach: true},
		{name: "late cancellation", entities: complete, cancel: true, wantDetach: true},
		{name: "partial response", entities: partial, wantCleanup: true},
		{name: "invalid device node", entities: invalid, wantCleanup: true},
		{name: "failed attach with device", entities: complete, failed: true, wantCleanup: true},
		{name: "unrelated devices", entities: unrelated, wantCleanup: true},
		{name: "preexisting image", entities: complete, preexisting: true},
		{name: "reused device by other image", entities: complete, replaceWith: "other image", wantCleanup: true},
		{name: "remounted device", entities: complete, replaceWith: "same image", wantCleanup: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			command := "hdiutil"
			if runtime.GOOS == "windows" {
				command += ".exe"
			}
			if err := os.WriteFile(filepath.Join(dir, command), nil, 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir)
			imagePath := filepath.Join(dir, "test.dmg")
			if err := os.WriteFile(imagePath, []byte("synthetic image"), 0o600); err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var attachCalled, detachCalled bool
			var observedAfterAttach bool
			gen := &volumeMount{run: func(ctx context.Context, command string, args ...string) (subprocess.Result, error) {
				if command != "hdiutil" || len(args) == 0 {
					t.Fatalf("unexpected command %q %q", command, args)
				}
				switch args[0] {
				case "info":
					if ctx.Err() != nil || len(args) != 2 || args[1] != "-plist" {
						t.Fatalf("unexpected info args %q or context error %v", args, ctx.Err())
					}
					images := []map[string]any{}
					if tt.preexisting || attachCalled {
						path := imagePath
						pid := 1234
						if observedAfterAttach {
							switch tt.replaceWith {
							case "other image":
								path = filepath.Join(dir, "unrelated.dmg")
							case "same image":
								pid++
							}
						}
						observedAfterAttach = attachCalled
						images = append(images, map[string]any{
							"image-path": path, "process-id": pid,
							"system-entities": []map[string]string{{"dev-entry": device}, {"dev-entry": device + "s2", "mount-point": mountPoint}},
						})
					}
					data, err := plist.Marshal(map[string]any{"images": images}, plist.XMLFormat)
					if err != nil {
						t.Fatal(err)
					}
					return subprocess.Result{Output: data, PID: 100}, nil
				case "attach":
					attachCalled = true
					if tt.cancel {
						cancel()
					}
					data := []byte(`<?xml version="1.0"?><plist version="1.0"><dict><key>system-entities</key><array>` + tt.entities + `</array></dict></plist>`)
					if tt.failed {
						return subprocess.Result{Output: data, PID: 101, ExitCode: 1}, errors.New("attach failed")
					}
					return subprocess.Result{Output: data, PID: 101}, ctx.Err()
				case "detach":
					detachCalled = true
					if ctx.Err() != nil || len(args) != 3 || args[1] != device || args[2] != "-force" {
						t.Fatalf("unexpected detach args %q or context error %v", args, ctx.Err())
					}
					return subprocess.Result{PID: 102}, nil
				}
				t.Fatalf("unexpected args %q", args)
				return subprocess.Result{}, nil
			}}
			err := runner.RunSingle(ctx, gen, module.Params{"image_path": imagePath}, func(module.TelemetryEvent) error { return nil }, runner.Options{})
			if tt.cancel && !errors.Is(err, context.Canceled) {
				t.Errorf("RunSingle error = %v, want context cancellation", err)
			}
			if got := err != nil && strings.Contains(err.Error(), "[volume_mount] cleanup:"); got != tt.wantCleanup {
				t.Errorf("RunSingle error = %v, want cleanup error %t", err, tt.wantCleanup)
			}
			if tt.name == "normal" && err != nil {
				t.Errorf("RunSingle error = %v", err)
			}
			if detachCalled != tt.wantDetach {
				t.Errorf("detach called = %t, want %t", detachCalled, tt.wantDetach)
			}
		})
	}
}

func TestParseAttachPlist(t *testing.T) {
	data := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>system-entities</key><array>
<dict><key>dev-entry</key><string>/dev/disk4</string></dict>
<dict><key>dev-entry</key><string>/dev/disk4s1</string><key>mount-point</key><string>/Volumes/MacNoise Delivery 1</string></dict>
</array></dict></plist>`
	got, err := parseAttachPlist([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if got.device != "/dev/disk4" || got.mountPoint != "/Volumes/MacNoise Delivery 1" {
		t.Fatalf("result = %+v", got)
	}
}

func TestMountArgvAndCleanupContract(t *testing.T) {
	if got := strings.Join(attachArgs("/tmp/image.dmg"), " "); got != "attach -plist -nobrowse -readonly /tmp/image.dmg" {
		t.Fatalf("attach args = %q", got)
	}
	if got := strings.Join(detachArgs("/dev/disk4"), " "); got != "detach /dev/disk4 -force" {
		t.Fatalf("detach args = %q", got)
	}
	if err := (&volumeMount{}).Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestParseAttachPlistDerivesWholeDiskFromMountedSlice(t *testing.T) {
	data := []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>system-entities</key><array><dict><key>dev-entry</key><string>/dev/disk7s2</string><key>mount-point</key><string>/Volumes/Test</string></dict></array></dict></plist>`)
	got, err := parseAttachPlist(data)
	if err != nil {
		t.Fatal(err)
	}
	if got.device != "/dev/disk7" {
		t.Fatalf("device = %q, want whole disk", got.device)
	}
}
