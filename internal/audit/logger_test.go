package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0xv1n/macnoise/internal/output"
	"github.com/0xv1n/macnoise/internal/redact"
	"github.com/0xv1n/macnoise/pkg/module"
)

func newTestLogger(t *testing.T) (*Logger, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	l, err := NewLogger(path, "test-version", "")
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	return l, path
}

func readRecords(t *testing.T, path string) []Record {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open audit file: %v", err)
	}
	defer f.Close()

	var records []Record
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			continue
		}
		var rec Record
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("unmarshal record: %v\nline: %s", err, line)
		}
		records = append(records, rec)
	}
	return records
}

func TestAuditWriteFailureRedactsSensitivePath(t *testing.T) {
	l, path := newTestLogger(t)
	// Keep the closed file in the logger to exercise a write error with a path.
	if err := l.f.Close(); err != nil {
		t.Fatal(err)
	}
	values := redact.New("")
	values.Add(path, module.ParamPath)
	err := l.LogEvent(module.TelemetryEvent{
		EventType: "file_read", Outcome: module.OutcomeExecuted, Subject: module.File("public.txt"),
	}, module.ModuleInfo{Name: "file_read", Category: module.CategoryFile}, nil, EventRedaction{Values: values})
	for _, got := range []error{err, l.Err()} {
		if !errors.Is(got, os.ErrClosed) || strings.Contains(got.Error(), filepath.Base(path)) || !strings.Contains(got.Error(), module.RedactedValue) {
			t.Errorf("write error = %v, want masked path and original cause", got)
		}
	}
}

func TestNewLogger_AppendsToExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	existing, err := json.Marshal(Record{Message: "existing record"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(existing, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	l, err := NewLogger(path, "test-version", "test-run")
	if err != nil {
		t.Fatal(err)
	}
	if err := l.write(Record{Message: "new record"}); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	records := readRecords(t, path)
	if len(records) != 2 || records[0].Message != "existing record" || records[1].Message != "new record" {
		t.Fatalf("audit records = %#v, want existing and new records in order", records)
	}
}

func TestLogEvent_WritesValidOCSFRecord(t *testing.T) {
	l, path := newTestLogger(t)
	defer l.Close()

	info := module.ModuleInfo{
		Name:       "net_connect",
		Category:   "network",
		Privileges: module.PrivilegeNone,
		MITRE: []module.MITRE{
			{Technique: "T1071", SubTech: ".001", Name: "Application Layer Protocol: Web Protocols"},
		},
	}
	params := module.Params{"target": "127.0.0.1", "port": "8080"}
	eventTime := time.Date(2026, time.September, 11, 12, 34, 56, 789000000, time.FixedZone("test", -7*60*60))

	ev := module.TelemetryEvent{
		Timestamp: eventTime,
		Module:    "net_connect",
		Category:  "network",
		EventType: "tcp_connect",
		Outcome:   module.OutcomeExecuted,
		Subject:   module.Network("127.0.0.1:8080", "", ""),
		Message:   "TCP connection established",
	}
	if err := l.LogEvent(ev, info, params); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	records := readRecords(t, path)
	if len(records) != 1 {
		t.Fatalf("expected 1 record, got %d", len(records))
	}

	rec := records[0]

	// OCSF required fields
	if rec.ClassUID != 4001 {
		t.Errorf("class_uid: expected 4001, got %d", rec.ClassUID)
	}
	if rec.CategoryUID != 4 {
		t.Errorf("category_uid: expected 4, got %d", rec.CategoryUID)
	}
	if rec.ActivityID != 1 {
		t.Errorf("activity_id: expected 1, got %d", rec.ActivityID)
	}
	if rec.TypeUID != 400101 {
		t.Errorf("type_uid: expected 400101, got %d", rec.TypeUID)
	}
	if rec.SeverityID != 1 {
		t.Errorf("severity_id: expected 1, got %d", rec.SeverityID)
	}
	if rec.Time != epochMS(eventTime) {
		t.Errorf("time = %d, want event time %d", rec.Time, epochMS(eventTime))
	}
	if rec.Metadata.Version != "1.10.0" {
		t.Errorf("metadata.version: expected 1.10.0, got %q", rec.Metadata.Version)
	}
	if rec.Metadata.Product.Name != "MacNoise" {
		t.Errorf("metadata.product.name: expected MacNoise, got %q", rec.Metadata.Product.Name)
	}
	if rec.Metadata.Product.Version != "test-version" {
		t.Errorf("metadata.product.version: expected test-version, got %q", rec.Metadata.Product.Version)
	}
	if rec.Metadata.Product.VendorName != "0xv1n" {
		t.Errorf("metadata.product.vendor_name: expected 0xv1n, got %q", rec.Metadata.Product.VendorName)
	}
	if rec.Metadata.CorrelationUID == "" {
		t.Error("correlation_uid should be non-empty")
	}
	if rec.StatusID != 1 {
		t.Errorf("status_id: expected 1, got %d", rec.StatusID)
	}

	unmapped, ok := rec.Unmapped.(map[string]any)
	if !ok {
		t.Fatalf("unmapped = %T, want object", rec.Unmapped)
	}
	attacks, ok := unmapped["attacks"].([]any)
	if !ok || len(attacks) != 1 {
		t.Fatalf("unmapped.attacks = %v, want one technique", unmapped["attacks"])
	}
}

func TestLogEventMatchesEmittedEventMITRE(t *testing.T) {
	info := module.ModuleInfo{Name: "file_test", Category: module.CategoryFile, MITRE: []module.MITRE{{Technique: "T1074", Name: "Data Staged"}}}
	tests := []struct {
		name  string
		mitre []module.MITRE
		want  string
	}{
		{name: "inherits module mapping", want: "T1074"},
		{name: "uses event mapping", mitre: []module.MITRE{{Technique: "T1070", Name: "Indicator Removal"}}, want: "T1070"},
		{name: "suppresses setup mapping", mitre: []module.MITRE{}, want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l, path := newTestLogger(t)
			ev := output.NewEvent(info, "file_create", module.OutcomeExecuted, module.File("/tmp/decoy"), "created decoy")
			ev.MITRE = tt.mitre
			ev, err := output.NormalizeEvent(info, ev)
			if err != nil {
				t.Fatal(err)
			}
			if err := l.LogEvent(ev, info, nil); err != nil {
				t.Fatal(err)
			}
			if err := l.Close(); err != nil {
				t.Fatal(err)
			}
			var stdout bytes.Buffer
			if err := output.NewEmitter(output.FormatJSONL, &stdout).Emit(ev); err != nil {
				t.Fatal(err)
			}
			var emitted map[string]any
			if err := json.Unmarshal(stdout.Bytes(), &emitted); err != nil {
				t.Fatal(err)
			}
			record := readRecords(t, path)[0]
			unmapped := record.Unmapped.(map[string]any)
			if tt.want == "" {
				if emitted["mitre"] != nil || unmapped["attacks"] != nil {
					t.Fatalf("setup event has ATT&CK mapping in event or audit: %v / %v", emitted["mitre"], unmapped["attacks"])
				}
				return
			}
			mitre := emitted["mitre"].([]any)[0].(map[string]any)
			attacks := unmapped["attacks"].([]any)[0].(map[string]any)
			technique := attacks["technique"].(map[string]any)
			if mitre["Technique"] != tt.want || technique["uid"] != tt.want {
				t.Fatalf("event/audit technique = %v/%v, want %s", mitre["Technique"], technique["uid"], tt.want)
			}
		})
	}
}

func TestLogEvent_FailureEvent(t *testing.T) {
	l, path := newTestLogger(t)
	defer l.Close()

	info := module.ModuleInfo{Name: "test_mod", Category: "network", Privileges: module.PrivilegeNone}
	params := module.Params{}
	ev := module.TelemetryEvent{
		Category:  "network",
		EventType: "tcp_connect",
		Outcome:   module.OutcomeError,
		Subject:   module.Network("127.0.0.1:1", "", ""),
		Message:   "connection refused",
	}

	l.LogEvent(ev, info, params)
	l.Close()

	records := readRecords(t, path)
	if len(records) != 1 {
		t.Fatalf("expected 1 record, got %d", len(records))
	}
	if records[0].SeverityID != 3 {
		t.Errorf("expected severity_id 3 (Medium) for failure, got %d", records[0].SeverityID)
	}
	if records[0].StatusID != 2 {
		t.Errorf("expected status_id 2 (Failure) for failed event, got %d", records[0].StatusID)
	}
}

func TestLogLifecycle_ModuleRun(t *testing.T) {
	l, path := newTestLogger(t)
	defer l.Close()

	info := module.ModuleInfo{Name: "net_connect", Category: "network", Privileges: module.PrivilegeNone}
	params := module.Params{"target": "1.2.3.4"}
	now := time.Now()
	data := LifecycleData{
		StartTime:     now.Add(-500 * time.Millisecond),
		EndTime:       now,
		PrereqResult:  "pass",
		EventsEmitted: 3,
		CleanupResult: "ok",
	}

	l.LogLifecycle("module_run", info, params, data)
	l.Close()

	records := readRecords(t, path)
	if len(records) != 1 {
		t.Fatalf("expected 1 record, got %d", len(records))
	}

	rec := records[0]
	if rec.ClassUID != 6003 {
		t.Errorf("lifecycle class_uid: expected 6003, got %d", rec.ClassUID)
	}
	if rec.StartTime == 0 {
		t.Error("start_time should be set")
	}
	if rec.EndTime == 0 {
		t.Error("end_time should be set")
	}
	if rec.Duration <= 0 {
		t.Error("duration should be positive")
	}
	if rec.StatusID != 1 {
		t.Errorf("expected status_id 1 (Success), got %d", rec.StatusID)
	}
}

func TestLogLifecycleDoesNotClaimAnActionTechnique(t *testing.T) {
	info := module.ModuleInfo{
		Name:     "file_chown",
		Category: module.CategoryFile,
		MITRE:    []module.MITRE{{Technique: "T1222", SubTech: ".002"}},
	}
	for _, tc := range []struct {
		name       string
		recordType string
		data       LifecycleData
	}{
		{name: "no-op run", recordType: "module_run"},
		{name: "run with action events", recordType: "module_run", data: LifecycleData{EventsEmitted: 1}},
		{name: "dry run", recordType: "module_dry_run", data: LifecycleData{DryRun: true}},
		{name: "prerequisite failure", recordType: "module_prereq_fail", data: LifecycleData{PrereqResult: "fail"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, path := newTestLogger(t)
			if err := l.LogLifecycle(tc.recordType, info, module.Params{}, tc.data); err != nil {
				t.Fatal(err)
			}
			if err := l.Close(); err != nil {
				t.Fatal(err)
			}
			records := readRecords(t, path)
			if len(records) != 1 {
				t.Fatalf("records = %d, want one lifecycle record", len(records))
			}
			unmapped := records[0].Unmapped.(map[string]any)
			if attacks, ok := unmapped["attacks"]; ok {
				t.Fatalf("lifecycle record claims an action technique: %v", attacks)
			}
		})
	}
}

func TestLogLifecycle_CleanupFail(t *testing.T) {
	l, path := newTestLogger(t)

	info := module.ModuleInfo{Name: "file_create", Category: "file", Privileges: module.PrivilegeNone}
	data := LifecycleData{
		StartTime:     time.Now(),
		EndTime:       time.Now(),
		PrereqResult:  "pass",
		CleanupResult: "error",
		CleanupError:  "remove artifact: permission denied",
	}

	l.LogLifecycle("module_run", info, module.Params{}, data)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	records := readRecords(t, path)
	if len(records) != 1 {
		t.Fatalf("expected 1 record, got %d", len(records))
	}
	if records[0].SeverityID != 3 {
		t.Errorf("severity_id = %d, want 3 (Medium)", records[0].SeverityID)
	}
	if records[0].StatusID != 2 {
		t.Errorf("status_id = %d, want 2 (Failure)", records[0].StatusID)
	}
	if !strings.Contains(records[0].Message, "cleanup failed") {
		t.Errorf("message = %q, want cleanup failure", records[0].Message)
	}
}

func TestLogLifecycle_PrereqFail(t *testing.T) {
	l, path := newTestLogger(t)
	defer l.Close()

	info := module.ModuleInfo{Name: "some_mod", Category: "process", Privileges: module.PrivilegeRoot}
	params := module.Params{}
	data := LifecycleData{
		StartTime:    time.Now(),
		EndTime:      time.Now(),
		PrereqResult: "fail",
		PrereqError:  "requires root",
	}

	l.LogLifecycle("module_prereq_fail", info, params, data)
	l.Close()

	records := readRecords(t, path)
	if records[0].SeverityID != 2 {
		t.Errorf("expected severity_id 2 (Low) for prereq fail, got %d", records[0].SeverityID)
	}
	if records[0].StatusID != 2 {
		t.Errorf("expected status_id 2 (Failure) for prereq fail, got %d", records[0].StatusID)
	}
}

func TestWrapEmitter_DelegatesAndCounts(t *testing.T) {
	l, path := newTestLogger(t)
	defer l.Close()

	info := module.ModuleInfo{Name: "net_connect", Category: "network", Privileges: module.PrivilegeNone}
	params := module.Params{}

	var received []module.TelemetryEvent
	original := func(ev module.TelemetryEvent) error {
		received = append(received, ev)
		return nil
	}

	var count int
	wrapped := l.WrapEmitter(original, info, params, &count)

	ev1 := module.TelemetryEvent{Category: "network", EventType: "tcp_connect", Outcome: module.OutcomeExecuted, Subject: module.Network("one:1", "", ""), Message: "ok1"}
	ev2 := module.TelemetryEvent{Category: "network", EventType: "tcp_connect", Outcome: module.OutcomeExecuted, Subject: module.Network("two:2", "", ""), Message: "ok2"}
	if err := wrapped(ev1); err != nil {
		t.Fatal(err)
	}
	if err := wrapped(ev2); err != nil {
		t.Fatal(err)
	}
	l.Close()

	// Original emitter received both events.
	if len(received) != 2 {
		t.Errorf("expected 2 delegated events, got %d", len(received))
	}
	// Counter incremented.
	if count != 2 {
		t.Errorf("expected count 2, got %d", count)
	}
	// Audit log received 2 records.
	records := readRecords(t, path)
	if len(records) != 2 {
		t.Errorf("expected 2 audit records from WrapEmitter, got %d", len(records))
	}
}

func TestLogScenario_WritesRecord(t *testing.T) {
	l, path := newTestLogger(t)
	defer l.Close()

	now := time.Now()
	data := LifecycleData{
		StartTime:   now.Add(-2 * time.Second),
		EndTime:     now,
		StepsPassed: 3,
		StepsFailed: 0,
		TotalSteps:  3,
	}
	l.LogScenario("edr_validation", "/tmp/edr.yaml", data)
	l.Close()

	records := readRecords(t, path)
	if len(records) != 1 {
		t.Fatalf("expected 1 scenario record, got %d", len(records))
	}
	if records[0].ClassUID != 6003 {
		t.Errorf("expected class_uid 6003, got %d", records[0].ClassUID)
	}
	if records[0].StatusID != 1 {
		t.Errorf("expected status_id 1 (Success), got %d", records[0].StatusID)
	}
}

func TestCorrelationUID_SameAcrossRecords(t *testing.T) {
	l, path := newTestLogger(t)
	defer l.Close()

	info := module.ModuleInfo{Name: "mod_a", Category: "network", Privileges: module.PrivilegeNone}
	params := module.Params{}

	ev := module.TelemetryEvent{Category: "network", EventType: "tcp_connect", Outcome: module.OutcomeExecuted, Subject: module.Network("example:1", "", "")}
	l.LogEvent(ev, info, params)
	l.LogEvent(ev, info, params)
	l.Close()

	records := readRecords(t, path)
	if len(records) != 2 {
		t.Fatalf("expected 2 records")
	}
	if records[0].Metadata.CorrelationUID != records[1].Metadata.CorrelationUID {
		t.Error("correlation_uid must be the same across records in one run")
	}
	if records[0].Metadata.CorrelationUID == "" {
		t.Error("correlation_uid must not be empty")
	}
}

func TestNewLogger_ExternalRunID(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	l, err := NewLogger(path, "v1", "deadbeef01234567")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	info := module.ModuleInfo{Name: "test", Category: "network", Privileges: module.PrivilegeNone}
	ev := module.TelemetryEvent{Category: "network", EventType: "tcp_connect", Outcome: module.OutcomeExecuted, Subject: module.Network("example:1", "", "")}
	l.LogEvent(ev, info, module.Params{})
	l.Close()

	records := readRecords(t, path)
	if records[0].Metadata.CorrelationUID != "deadbeef01234567" {
		t.Errorf("correlation_uid = %q, want deadbeef01234567", records[0].Metadata.CorrelationUID)
	}
}

func TestGenerateRunID_Format(t *testing.T) {
	id := GenerateRunID()
	if len(id) != 16 {
		t.Errorf("RunID length = %d, want 16", len(id))
	}
	for _, c := range id {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			t.Fatalf("RunID contains non-hex char %q: %s", c, id)
		}
	}
}

func TestRedactedCommandLine(t *testing.T) {
	const secret = "correct-horse-battery-staple"
	got := redactedCommandLine([]string{
		"macnoise", "run", "cred_keychain",
		"--param", "password=" + secret,
		"--param=payload=" + secret,
		"--input", "token=" + secret,
		"--input=body=" + secret,
	})
	if strings.Contains(got, secret) {
		t.Fatalf("redacted command line contains sensitive value: %q", got)
	}
	if count := strings.Count(got, module.RedactedValue); count != 4 {
		t.Fatalf("redaction markers = %d, want 4 in %q", count, got)
	}
}

func TestLogScenarioReturnsWriteFailure(t *testing.T) {
	l, _ := newTestLogger(t)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if err := l.LogScenario("closed", "scenario.yaml", LifecycleData{}); err == nil {
		t.Fatal("LogScenario succeeded after logger was closed")
	}
}

func TestMITREMapping_NoSubTech(t *testing.T) {
	mitre := []module.MITRE{
		{Technique: "T1059", Name: "Command and Scripting Interpreter"},
	}
	attacks := mitreToAttacks(mitre)
	if len(attacks) != 1 {
		t.Fatalf("expected 1 attack")
	}
	if attacks[0].SubTechnique != nil {
		t.Error("sub_technique should be nil when SubTech is empty")
	}
	if attacks[0].Technique.UID != "T1059" {
		t.Errorf("expected T1059, got %q", attacks[0].Technique.UID)
	}
}
