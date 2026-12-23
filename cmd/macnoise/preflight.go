package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/0xv1n/macnoise/internal/runner"
	"github.com/0xv1n/macnoise/pkg/module"
)

func selectModules(args []string, category string, params module.Params) ([]module.Generator, error) {
	if (len(args) == 1) == (category != "") {
		return nil, errors.New("specify exactly one module name or --category")
	}
	if category == "" {
		gen, ok := module.Get(args[0])
		if !ok {
			return nil, fmt.Errorf("module %q not found, run 'macnoise list' to see available modules", args[0])
		}
		return []module.Generator{gen}, nil
	}

	gens := module.ByCategory(module.Category(category))
	if len(gens) == 0 {
		return nil, fmt.Errorf("no modules found for category %q", category)
	}
	for _, gen := range gens {
		if _, err := runner.ValidateParams(gen, params); err != nil {
			return nil, fmt.Errorf("category %q requires compatible parameters for every module, use a scenario for individual inputs: %w", category, err)
		}
	}
	return gens, nil
}

// checkDestinations protects inputs and keeps each output stream in its own file.
func checkDestinations(output, audit, report string, inputs ...string) error {
	paths := append([]string{output, audit, report}, inputs...)
	for i, path := range paths[:3] {
		if path == "" {
			continue
		}
		info, err := os.Stat(path)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if info == nil {
			if _, err := os.Lstat(path); err == nil {
				return fmt.Errorf("output %q is a dangling symlink", path)
			} else if !os.IsNotExist(err) {
				return err
			}
		}
		for _, other := range paths[i+1:] {
			if other == "" {
				continue
			}
			otherInfo, err := os.Stat(other)
			if err != nil && !os.IsNotExist(err) {
				return err
			}
			if os.SameFile(info, otherInfo) || (info == nil && otherInfo == nil && sameNewPath(path, other)) {
				return fmt.Errorf("%q and %q refer to the same file, use separate input and output paths", path, other)
			}
		}
	}
	return nil
}

// New files have no inode yet. Compare their parent directories, including
// symlink aliases, and conservatively handle case-insensitive macOS volumes.
func sameNewPath(a, b string) bool {
	aDir, aName := filepath.Split(a)
	bDir, bName := filepath.Split(b)
	if aName != bName && (runtime.GOOS != "darwin" || !strings.EqualFold(aName, bName)) {
		return false
	}
	if aDir == "" {
		aDir = "."
	}
	if bDir == "" {
		bDir = "."
	}
	if aDir == bDir {
		return true
	}
	aParent, _ := os.Stat(aDir)
	bParent, _ := os.Stat(bDir)
	return os.SameFile(aParent, bParent)
}
