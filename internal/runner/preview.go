package runner

import (
	"fmt"
	"maps"

	"github.com/0xv1n/macnoise/pkg/module"
)

type unresolvedBinding string

func normalizeInvocationParams(gen module.Generator, params module.Params) (module.Params, map[string]unresolvedBinding, error) {
	specs := gen.ParamSpecs()
	var unresolved map[string]unresolvedBinding
	for _, spec := range specs {
		if value, ok := params[spec.Name].(unresolvedBinding); ok {
			if unresolved == nil {
				unresolved = make(map[string]unresolvedBinding)
			}
			unresolved[spec.Name] = value
		}
	}
	if len(unresolved) > 0 {
		params = maps.Clone(params)
		knownSpecs := make([]module.ParamSpec, 0, len(specs)-len(unresolved))
		for _, spec := range specs {
			if _, deferred := unresolved[spec.Name]; deferred {
				delete(params, spec.Name)
			} else {
				knownSpecs = append(knownSpecs, spec)
			}
		}
		specs = knownSpecs
	}
	normalized, err := module.NormalizeParams(specs, params)
	if err != nil {
		return nil, nil, err
	}
	// Module validators take a complete parameter set. Execute them when the
	// bound values are known, without replacing a binding with a default.
	if len(unresolved) == 0 {
		if validator, ok := gen.(module.ParamValidator); ok {
			// A validation error can quote an individual normalized list item.
			return normalized, nil, validator.ValidateParams(normalized)
		}
	}
	return normalized, unresolved, nil
}

func previewActions(gen module.Generator, params module.Params, unresolved map[string]unresolvedBinding) []string {
	if len(unresolved) == 0 {
		return gen.DryRun(params)
	}
	actions := make([]string, 0, len(unresolved))
	for _, name := range sortedKeys(unresolved) {
		actions = append(actions, fmt.Sprintf("parameter %s resolves at execution from %s", name, unresolved[name]))
	}
	return actions
}
