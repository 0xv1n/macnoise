package volume

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/0xv1n/macnoise/internal/output"
	"github.com/0xv1n/macnoise/internal/prereqs"
	"github.com/0xv1n/macnoise/internal/subprocess"
	"github.com/0xv1n/macnoise/pkg/module"
	"howett.net/plist"
)

type attachResult struct {
	device        string
	mountedDevice string
	mountPoint    string
}

type diskEntity struct {
	Device     string `plist:"dev-entry"`
	MountPoint string `plist:"mount-point"`
}

type diskImage struct {
	Path     string       `plist:"image-path"`
	PID      int          `plist:"process-id"`
	Entities []diskEntity `plist:"system-entities"`
}

type volumeMount struct {
	run        func(context.Context, string, ...string) (subprocess.Result, error)
	attached   attachResult
	image      os.FileInfo
	imagePID   int
	cleanupErr error
}

var diskDevicePattern = regexp.MustCompile(`^(/dev/disk[0-9]+)(s[0-9]+)*$`)

func (v *volumeMount) Info() module.ModuleInfo {
	return module.ModuleInfo{
		Name:        "volume_mount",
		EventTypes:  []string{"volume_mount"},
		Description: "Mounts one literal disk image read-only and publishes the observed mount point",
		Category:    module.CategoryVolume,
		Tags:        []string{"volume", "disk-image", "dmg", "mount"},
		Privileges:  module.PrivilegeNone,
		Author:      "0xv1n",
		MinMacOS:    "12.0",
	}
}

func (v *volumeMount) ParamSpecs() []module.ParamSpec {
	return []module.ParamSpec{{Name: "image_path", Description: "Literal disk-image path to mount", Type: module.ParamPath, Required: true, Example: "/tmp/macnoise_delivery.dmg"}}
}

func (v *volumeMount) OutputSpecs() []module.OutputSpec {
	return []module.OutputSpec{
		{Name: "mount_point", Description: "Observed mounted-volume path", Type: module.ParamPath},
		{Name: "device", Description: "Observed whole-disk device node", Type: module.ParamPath},
	}
}

func (v *volumeMount) CheckPrereqs(ctx context.Context, params module.Params) error {
	return prereqs.CheckCommand("hdiutil")
}

func attachArgs(imagePath string) []string {
	return []string{"attach", "-plist", "-nobrowse", "-readonly", imagePath}
}

func detachArgs(device string) []string {
	return []string{"detach", device, "-force"}
}

func parseAttachPlist(data []byte) (attachResult, error) {
	var response struct {
		Entities []diskEntity `plist:"system-entities"`
	}
	if err := plist.NewDecoder(bytes.NewReader(data)).Decode(&response); err != nil {
		return attachResult{}, err
	}
	var result attachResult
	for _, entity := range response.Entities {
		wholeDevice := wholeDiskDevice(entity.Device)
		if wholeDevice == "" {
			return attachResult{}, fmt.Errorf("attach response contains an invalid disk device %q", entity.Device)
		}
		if result.device == "" && entity.Device == wholeDevice && entity.MountPoint == "" {
			result.device = entity.Device
		}
		if result.mountPoint == "" && entity.MountPoint != "" {
			if !path.IsAbs(entity.MountPoint) || entity.MountPoint == "/" || path.Clean(entity.MountPoint) != entity.MountPoint {
				return attachResult{}, fmt.Errorf("attach response contains an invalid mount point %q", entity.MountPoint)
			}
			result.mountPoint = entity.MountPoint
			result.mountedDevice = entity.Device
		}
	}
	if result.device == "" {
		result.device = wholeDiskDevice(result.mountedDevice)
	}
	if result.device == "" || result.mountPoint == "" {
		return attachResult{}, fmt.Errorf("attach response did not contain a device and mount point")
	}
	return result, nil
}

func wholeDiskDevice(device string) string {
	if matches := diskDevicePattern.FindStringSubmatch(device); len(matches) > 1 {
		return matches[1]
	}
	return ""
}

func (v *volumeMount) attachedImages(ctx context.Context) ([]diskImage, error) {
	result, err := v.run(ctx, "hdiutil", "info", "-plist")
	if err != nil {
		return nil, fmt.Errorf("hdiutil info: %w", err)
	}
	var response struct {
		Images []diskImage `plist:"images"`
	}
	if err := plist.NewDecoder(bytes.NewReader(result.Output)).Decode(&response); err != nil {
		return nil, fmt.Errorf("parse hdiutil info result: %w", err)
	}
	if response.Images == nil {
		return nil, fmt.Errorf("hdiutil info response has no images array")
	}
	return response.Images, nil
}

func (a attachResult) findImage(images []diskImage, info os.FileInfo) (*diskImage, error) {
	var match *diskImage
	for i := range images {
		image := &images[i]
		var device, mounted, overlap bool
		for _, entity := range image.Entities {
			device = device || wholeDiskDevice(entity.Device) == a.device
			mounted = mounted || (entity.Device == a.mountedDevice && entity.MountPoint == a.mountPoint)
			overlap = overlap || entity.Device == a.mountedDevice || entity.MountPoint == a.mountPoint
		}
		if !device && !overlap {
			continue
		}
		if !device || !mounted || !filepath.IsAbs(image.Path) || match != nil {
			return nil, fmt.Errorf("cannot verify ownership of disk device %s at %s", a.device, a.mountPoint)
		}
		current, err := os.Stat(image.Path)
		if err != nil || !os.SameFile(info, current) {
			return nil, fmt.Errorf("cannot verify ownership of disk device %s at %s", a.device, a.mountPoint)
		}
		match = image
	}
	return match, nil
}

func (v *volumeMount) trackAttachment(ctx context.Context, attached attachResult, before []diskImage, info os.FileInfo) error {
	previous, err := attached.findImage(before, info)
	if err != nil {
		return err
	}
	// Capture identity even when cancellation arrives just after attach finishes.
	inspectCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	after, err := v.attachedImages(inspectCtx)
	if err != nil {
		return err
	}
	current, err := attached.findImage(after, info)
	if err != nil {
		return err
	}
	if current == nil {
		return fmt.Errorf("cannot locate attached disk device %s at %s", attached.device, attached.mountPoint)
	}
	if previous != nil {
		if previous.PID != current.PID {
			return fmt.Errorf("attachment for disk device %s at %s changed during attach", attached.device, attached.mountPoint)
		}
		return nil
	}
	v.attached, v.image, v.imagePID = attached, info, current.PID
	return nil
}

func (v *volumeMount) Generate(ctx context.Context, params module.Params, emit module.EventEmitter) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	imagePath := params.String("image_path", "")
	info, err := os.Stat(imagePath)
	if err != nil {
		return fmt.Errorf("inspect disk image %s: %w", imagePath, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("disk image %s is not a regular file", imagePath)
	}
	before, err := v.attachedImages(ctx)
	if err != nil {
		return err
	}

	result, runErr := v.run(ctx, "hdiutil", attachArgs(imagePath)...)
	attached, parseErr := parseAttachPlist(result.Output)
	if result.PID != 0 {
		switch {
		case parseErr != nil:
			v.cleanupErr = parseErr
		case result.ExitCode != 0:
			v.cleanupErr = fmt.Errorf("hdiutil attach did not complete successfully")
		default:
			v.cleanupErr = v.trackAttachment(ctx, attached, before, info)
		}
		if v.cleanupErr != nil {
			v.cleanupErr = fmt.Errorf("cleanup incomplete for disk image %s: %w", imagePath, v.cleanupErr)
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if runErr != nil {
		runErr = fmt.Errorf("hdiutil attach: %w: %s", runErr, strings.TrimSpace(string(result.Output)))
		ev := output.NewEvent(v.Info(), "volume_mount", module.OutcomeError, module.File(imagePath), fmt.Sprintf("mounting disk image %s", imagePath))
		ev = output.WithError(ev, runErr)
		return errors.Join(runErr, emit(ev))
	}
	if parseErr != nil {
		return fmt.Errorf("parse hdiutil attach result: %w", parseErr)
	}
	if v.cleanupErr != nil {
		return v.cleanupErr
	}
	ev := output.NewEvent(v.Info(), "volume_mount", module.OutcomeExecuted, module.Resource("volume", attached.mountPoint, attached.mountPoint), fmt.Sprintf("mounted %s at %s", imagePath, attached.mountPoint))
	ev = output.WithDetails(ev, map[string]any{"image_path": imagePath, "device": attached.device, "mount_point": attached.mountPoint})
	return errors.Join(
		emit(ev),
		module.PublishOutput(ctx, "mount_point", attached.mountPoint),
		module.PublishOutput(ctx, "device", attached.device),
	)
}

func (v *volumeMount) DryRun(params module.Params) []string {
	return []string{"hdiutil " + strings.Join(attachArgs(params.String("image_path", "")), " ")}
}

func (v *volumeMount) Cleanup(ctx context.Context) error {
	if v.cleanupErr != nil {
		return v.cleanupErr
	}
	if v.attached.device == "" {
		return nil
	}
	images, err := v.attachedImages(ctx)
	if err != nil {
		return err
	}
	current, err := v.attached.findImage(images, v.image)
	if err != nil {
		return err
	}
	if current != nil {
		if current.PID != v.imagePID {
			return fmt.Errorf("cleanup conflict: attachment for disk device %s at %s changed", v.attached.device, v.attached.mountPoint)
		}
		result, err := v.run(ctx, "hdiutil", detachArgs(v.attached.device)...)
		if err != nil {
			return fmt.Errorf("hdiutil detach %s: %w: %s", v.attached.device, err, strings.TrimSpace(string(result.Output)))
		}
	}
	v.attached, v.image, v.imagePID = attachResult{}, nil, 0
	return nil
}

func init() {
	module.Register(func() module.Generator { return &volumeMount{run: subprocess.Run} })
}
