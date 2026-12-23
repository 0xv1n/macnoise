// Package redact masks known sensitive values at managed output boundaries.
package redact

import (
	"fmt"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/0xv1n/macnoise/pkg/module"
)

// Values holds the sensitive values observed in one invocation or scenario.
type Values struct {
	mu       sync.Mutex
	runID    string
	values   map[string]struct{}
	scalars  map[any]struct{}
	replacer *strings.Replacer
}

// New prepares redaction for one execution and its run-tagged HTTP URLs.
func New(runID string) *Values { return &Values{runID: runID} }

// Add records a sensitive parameter value and representations used in diagnostics.
func (v *Values) Add(value any, kind module.ParamType) {
	v.addValue(value, kind, true)
}

// AddOutput records a published value without making a quoted copy of it.
func (v *Values) AddOutput(value any, kind module.ParamType) {
	v.addValue(value, kind, false)
}

func (v *Values) addValue(value any, kind module.ParamType, quote bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	switch value := value.(type) {
	case string:
		v.addString(value, kind == module.ParamPath || kind == module.ParamPathList, quote)
	case []string:
		for _, item := range value {
			v.addString(item, kind == module.ParamPathList, quote)
		}
	case []any:
		for _, item := range value {
			if s, ok := item.(string); ok {
				v.addString(s, kind == module.ParamPathList, quote)
			}
		}
	case int, bool:
		if v.scalars == nil {
			v.scalars = make(map[any]struct{})
		}
		v.scalars[value] = struct{}{}
		v.add(fmt.Sprint(value), false, false)
	}
}

func (v *Values) addString(value string, isPath, quote bool) {
	v.add(value, isPath, quote)
	scheme, _, _ := strings.Cut(value, ":")
	if isPath || (!strings.EqualFold(scheme, "http") && !strings.EqualFold(scheme, "https")) {
		return
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Hostname() == "" {
		return
	}
	v.add(parsed.Hostname(), false, quote)
	if v.runID != "" {
		// Match the query form produced when net_http adds the run identifier.
		query := parsed.Query()
		query.Set("mn", v.runID)
		parsed.RawQuery = query.Encode()
		v.add(parsed.String(), false, quote)
	}
	v.add(parsed.Redacted(), false, quote)
}

func (v *Values) add(value string, isPath, quote bool) {
	if value == "" || value == module.RedactedValue {
		return
	}
	if v.values == nil {
		v.values = make(map[string]struct{})
	}
	v.values[value] = struct{}{}
	if quote {
		quoted := strconv.Quote(value)
		v.values[quoted[1:len(quoted)-1]] = struct{}{}
	}
	if isPath {
		for _, alias := range []string{filepath.Base(value), filepath.Clean(value), filepath.ToSlash(value)} {
			if alias != "." && alias != string(filepath.Separator) {
				v.add(alias, false, quote)
			}
		}
	}
	v.replacer = nil
}

func (v *Values) String(s string) string {
	if v == nil || s == "" || s == module.RedactedValue {
		return s
	}
	v.mu.Lock()
	if len(v.values) == 0 {
		v.mu.Unlock()
		return s
	}
	if v.replacer == nil {
		keys := make([]string, 0, len(v.values))
		for key := range v.values {
			keys = append(keys, key)
		}
		sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })
		pairs := []string{module.RedactedValue, module.RedactedValue}
		for _, key := range keys {
			pairs = append(pairs, key, module.RedactedValue)
		}
		v.replacer = strings.NewReplacer(pairs...)
	}
	replacer := v.replacer
	v.mu.Unlock()
	return replacer.Replace(s)
}

type managedError struct {
	message string
	cause   error
}

func (e managedError) Error() string { return e.message }
func (e managedError) Unwrap() error { return e.cause }

func (v *Values) Error(err error) error {
	if err == nil {
		return nil
	}
	message := err.Error()
	if redacted := v.String(message); redacted != message {
		return managedError{message: redacted, cause: err}
	}
	return err
}

// Value masks a complete typed managed field when it carries a known value.
func (v *Values) Value(value any) any {
	switch value := value.(type) {
	case string:
		if v.matchesField(value) {
			return module.RedactedValue
		}
	case []string:
		for _, item := range value {
			if v.matchesField(item) {
				return module.RedactedValue
			}
		}
	case int, bool:
		if v != nil {
			v.mu.Lock()
			_, sensitive := v.scalars[value]
			v.mu.Unlock()
			if sensitive {
				return module.RedactedValue
			}
		}
	}
	return value
}

func (v *Values) matchesField(value string) bool {
	if v == nil || value == module.RedactedValue {
		return false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, known := v.values[value]; known {
		return true
	}
	for secret := range v.values {
		if len(secret) > 2 && strings.Contains(value, secret) {
			return true
		}
	}
	return false
}
