package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/0xv1n/macnoise/pkg/module"
)

// LifecycleData carries timing and outcome fields recorded for each module execution lifecycle event.
type LifecycleData struct {
	StartTime     time.Time
	EndTime       time.Time
	PrereqResult  string
	PrereqError   string
	GenerateError string
	EventsEmitted int
	CleanupResult string
	CleanupError  string
	DryRun        bool
	ScenarioName  string
	ScenarioFile  string
	StepsPassed   int
	StepsFailed   int
	TotalSteps    int
}

// Logger writes OCSF-aligned JSONL audit records to a file, safe for concurrent use.
type Logger struct {
	mu      sync.Mutex
	f       *os.File
	err     error
	runID   string
	version string
	actor   *OCSFActor
	device  *OCSFDevice
}

// NewLogger opens (or creates) path for append and returns a ready Logger.
// runID is the correlation identifier for this invocation; pass an empty
// string to have one generated automatically.
func NewLogger(path, version, runID string) (*Logger, error) {
	hostname, err := os.Hostname()
	if err != nil {
		return nil, fmt.Errorf("audit: hostname: %w", err)
	}
	if hostname == "" {
		return nil, errors.New("audit: hostname is empty")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: open %s: %w", path, err)
	}
	if runID == "" {
		runID = GenerateRunID()
	}
	return &Logger{
		f:       f,
		runID:   runID,
		version: version,
		actor:   currentActor(),
		device:  &OCSFDevice{TypeID: 0, Hostname: hostname},
	}, nil
}

// Close flushes and closes the underlying audit log file.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil {
		err := l.f.Close()
		l.f = nil
		return err
	}
	return nil
}

// Err returns the first record error, if any. Record failures do not affect execution.
func (l *Logger) Err() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.err
}

func (l *Logger) rememberError(err error) error {
	if err != nil {
		l.mu.Lock()
		if l.err == nil {
			l.err = err
		}
		l.mu.Unlock()
	}
	return err
}

// WrapEmitter returns an EventEmitter that forwards events to emit and also logs each one via LogEvent.
func (l *Logger) WrapEmitter(emit module.EventEmitter, info module.ModuleInfo, params module.Params, count *int, redactions ...EventRedaction) module.EventEmitter {
	return func(ev module.TelemetryEvent) error {
		emitErr := emit(ev)
		l.mu.Lock()
		*count++
		l.mu.Unlock()
		_ = l.LogEvent(ev, info, params, redactions...) // Err reports audit failures after cleanup.
		return emitErr
	}
}

// LogEvent writes an OCSF audit record for a single telemetry event emitted by a module.
func (l *Logger) LogEvent(ev module.TelemetryEvent, info module.ModuleInfo, params module.Params, redactions ...EventRedaction) error {
	if !ev.Outcome.Valid() {
		return l.rememberError(fmt.Errorf("audit: event %q has invalid outcome %q", ev.EventType, ev.Outcome))
	}
	if err := ev.Subject.Validate(); err != nil {
		return l.rememberError(fmt.Errorf("audit: event %q subject: %w", ev.EventType, err))
	}
	cl := Classify(ev.Category, ev.EventType)
	// OCSF process describes a running instance and requires a real PID, UID,
	// or CPID. A pre-launch attempt has none, so audit the MacNoise operation
	// and retain the intended target in unmapped instead.
	processAttempt := cl.ClassUID == 1007 && (ev.Subject.Process == nil || ev.Subject.Process.PID <= 0)
	if processAttempt {
		cl = Classification{6003, "API Activity", 6, "Application Activity", 99, "Other"}
	}
	if cl.ActivityID == 99 && cl.ActivityName == "Other" {
		cl.ActivityName = ev.EventType
	}
	typeNameActivity := cl.ActivityName
	if cl.ActivityID == 99 {
		typeNameActivity = "Other"
	}
	eventTime := ev.Timestamp
	if eventTime.IsZero() {
		eventTime = time.Now().UTC()
	}

	st := statusForOutcome(ev.Outcome)

	mitre := ev.MITRE
	if mitre == nil {
		mitre = info.MITRE
	}
	unmapped := UnmappedData{
		Module:         info.Name,
		ModuleCategory: string(info.Category),
		Params:         map[string]any(params),
		Privileges:     string(info.Privileges),
		Outcome:        string(ev.Outcome),
		Attacks:        mitreToAttacks(mitre),
	}
	if processAttempt {
		unmapped.Subject = &ev.Subject
	}
	rec := Record{
		ActivityID:   cl.ActivityID,
		ActivityName: cl.ActivityName,
		CategoryUID:  cl.CategoryUID,
		CategoryName: cl.CategoryName,
		ClassUID:     cl.ClassUID,
		ClassName:    cl.ClassName,
		SeverityID:   st.SeverityID,
		Severity:     st.Severity,
		Time:         epochMS(eventTime),
		TypeUID:      cl.ClassUID*100 + cl.ActivityID,
		TypeName:     fmt.Sprintf("%s: %s", cl.ClassName, typeNameActivity),
		Message:      ev.Message,
		StatusID:     st.StatusID,
		Status:       st.Status,
		Metadata:     l.metadata(),
		Unmapped:     unmapped,
	}

	switch cl.ClassUID {
	case 1001:
		rec.Actor = l.actor
		rec.Device = l.device
		rec.File = extractFile(ev.EventType, ev.Subject)
		if ev.EventType == "file_rename" && ev.Outcome == module.OutcomeExecuted {
			if destination, ok := ev.Details["destination_path"].(string); ok && destination != "" {
				rec.FileResult = extractFile(ev.EventType, module.File(destination))
			}
		}
	case 1007:
		rec.Actor = l.actor
		rec.Device = l.device
		rec.Process = extractProcess(ev.Subject, l.actor.Process)
	case 1006:
		rec.Actor = l.actor
		rec.Device = l.device
		rec.Job = extractJob(ev)
	case 1012:
		if ev.Subject.Resource == nil || ev.Subject.Resource.Kind != "clipboard" {
			return l.rememberError(fmt.Errorf("audit: clipboard event %q has no clipboard resource", ev.EventType))
		}
		rec.Actor = l.actor
		rec.Device = l.device
		rec.Clipboard = &OCSFClipboard{Name: ev.Subject.Resource.Name}
	case 4001, 4002, 4003:
		rec.SrcEndpoint = localEndpoint(l.device)
		if ev.EventType == "udp_send" || ev.EventType == "udp_receive" {
			direction := 2
			if ev.EventType == "udp_receive" || ev.Details["local"] == true {
				direction = 4
			}
			rec.ConnectionInfo = &OCSFConnectionInfo{DirectionID: direction, ProtocolName: "udp", ProtocolNum: 17}
			if source, ok := ev.Details["source_addr"].(string); ok {
				if endpoint := networkEndpoint(&module.NetworkSubject{Address: source}); endpoint != nil {
					rec.SrcEndpoint = endpoint
				}
			}
		}
		if ev.Subject.Network != nil {
			switch ev.EventType {
			case "tcp_listen":
				if endpoint := networkEndpoint(ev.Subject.Network); endpoint != nil {
					rec.SrcEndpoint = endpoint
				}
			case "tcp_accept":
				rec.SrcEndpoint = networkEndpoint(ev.Subject.Network)
				rec.DstEndpoint = localEndpoint(l.device)
			case "udp_receive":
				if ev.Outcome == module.OutcomeError {
					rec.SrcEndpoint = nil
					rec.DstEndpoint = networkEndpoint(ev.Subject.Network)
				} else {
					rec.SrcEndpoint = networkEndpoint(ev.Subject.Network)
					rec.DstEndpoint = localEndpoint(l.device)
					if local, ok := ev.Details["local_addr"].(string); ok {
						if endpoint := networkEndpoint(&module.NetworkSubject{Address: local}); endpoint != nil {
							rec.DstEndpoint = endpoint
						}
					}
				}
			default:
				if cl.ClassUID != 4003 {
					rec.DstEndpoint = networkEndpoint(ev.Subject.Network)
				}
			}
			switch cl.ClassUID {
			case 4002:
				rec.HTTPRequest = &OCSFHTTPRequest{HTTPMethod: strings.ToUpper(cl.ActivityName), URL: &OCSFURL{URLString: ev.Subject.Network.URL}}
				if code, ok := ev.Details["status_code"].(int); ok {
					rec.HTTPResponse = &OCSFHTTPResponse{Code: code}
				}
			case 4003:
				rec.Query = &OCSFDNSQuery{Hostname: ev.Subject.Network.Domain}
			}
		}
	case 6003:
		rec.Actor = l.actor
		rec.API = &OCSFAPI{Operation: ev.EventType}
		rec.SrcEndpoint = localEndpoint(l.device)
	}

	return l.write(rec, redactions...)
}

// LogLifecycle writes an OCSF audit record for a module lifecycle event (prereq, run, dry-run, cleanup).
func (l *Logger) LogLifecycle(recordType string, info module.ModuleInfo, params module.Params, data LifecycleData, redactions ...EventRedaction) error {
	now := epochMS(time.Now())

	severityID, severity := lifecycleSeverity(data)
	statusID, status := lifecycleStatus(data)
	message := lifecycleMessage(recordType, info.Name, data)

	var startMS, endMS, dur int64
	if !data.StartTime.IsZero() {
		startMS = epochMS(data.StartTime)
	}
	if !data.EndTime.IsZero() {
		endMS = epochMS(data.EndTime)
	}
	if startMS > 0 && endMS > 0 {
		dur = endMS - startMS
	}

	unmapped := UnmappedData{
		Module:         info.Name,
		ModuleCategory: string(info.Category),
		Params:         map[string]any(params),
		Privileges:     string(info.Privileges),
		DryRun:         data.DryRun,
		PrereqResult:   data.PrereqResult,
		PrereqError:    data.PrereqError,
		EventsEmitted:  data.EventsEmitted,
		CleanupResult:  data.CleanupResult,
		CleanupError:   data.CleanupError,
		ScenarioName:   data.ScenarioName,
		ScenarioFile:   data.ScenarioFile,
	}

	rec := Record{
		ActivityID:   99,
		ActivityName: recordType,
		CategoryUID:  6,
		CategoryName: "Application Activity",
		ClassUID:     6003,
		ClassName:    "API Activity",
		SeverityID:   severityID,
		Severity:     severity,
		Time:         now,
		TypeUID:      6003*100 + 99,
		TypeName:     "API Activity: Other",
		Message:      message,
		StatusID:     statusID,
		Status:       status,
		StartTime:    startMS,
		EndTime:      endMS,
		Duration:     dur,
		Metadata:     l.metadata(),
		Actor:        l.actor,
		API:          &OCSFAPI{Operation: recordType},
		SrcEndpoint:  localEndpoint(l.device),
		Unmapped:     unmapped,
	}

	return l.write(rec, redactions...)
}

// LogScenario writes an OCSF audit record summarising the outcome of a full scenario run.
func (l *Logger) LogScenario(name, path string, data LifecycleData, redactions ...EventRedaction) error {
	now := epochMS(time.Now())

	severityID := 1
	severity := "Informational"
	statusID := 1
	status := "Success"
	if data.StepsFailed > 0 || data.GenerateError != "" {
		severityID = 3
		severity = "Medium"
		statusID = 2
		status = "Failure"
	}

	var startMS, endMS, dur int64
	if !data.StartTime.IsZero() {
		startMS = epochMS(data.StartTime)
	}
	if !data.EndTime.IsZero() {
		endMS = epochMS(data.EndTime)
	}
	if startMS > 0 && endMS > 0 {
		dur = endMS - startMS
	}

	verb := "passed"
	if data.DryRun {
		verb = "previewed"
	}
	msg := fmt.Sprintf("Scenario %q: %d/%d steps %s", name, data.StepsPassed, data.TotalSteps, verb)
	if data.GenerateError != "" {
		msg += ": " + data.GenerateError
	}

	rec := Record{
		ActivityID:   99,
		ActivityName: "scenario_run",
		CategoryUID:  6,
		CategoryName: "Application Activity",
		ClassUID:     6003,
		ClassName:    "API Activity",
		SeverityID:   severityID,
		Severity:     severity,
		Time:         now,
		TypeUID:      6003*100 + 99,
		TypeName:     "API Activity: Other",
		Message:      msg,
		StatusID:     statusID,
		Status:       status,
		StartTime:    startMS,
		EndTime:      endMS,
		Duration:     dur,
		Metadata:     l.metadata(),
		Actor:        l.actor,
		API:          &OCSFAPI{Operation: "scenario_run"},
		SrcEndpoint:  localEndpoint(l.device),
		Unmapped: ScenarioUnmappedData{
			ScenarioName:  name,
			ScenarioFile:  path,
			DryRun:        data.DryRun,
			StepsPassed:   data.StepsPassed,
			StepsFailed:   data.StepsFailed,
			TotalSteps:    data.TotalSteps,
			ScenarioError: data.GenerateError,
		},
	}

	return l.write(rec, redactions...)
}

func (l *Logger) write(rec Record, redactions ...EventRedaction) (err error) {
	for _, redaction := range redactions {
		unknown := redaction.HasUnpublishedSensitiveOutput != nil && redaction.HasUnpublishedSensitiveOutput()
		rec.redact(redaction.Values, unknown)
	}
	defer func() {
		if err != nil {
			for _, redaction := range redactions {
				err = redaction.Values.Error(err)
			}
			_ = l.rememberError(err)
		}
	}()
	b, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("audit: marshal record: %w", err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return fmt.Errorf("audit: logger is closed")
	}
	b = append(b, '\n')
	n, err := l.f.Write(b)
	if err != nil {
		return fmt.Errorf("audit: write record: %w", err)
	}
	if n != len(b) {
		return fmt.Errorf("audit: write record: %w", io.ErrShortWrite)
	}
	return nil
}

func (l *Logger) metadata() OCSFMetadata {
	return OCSFMetadata{
		Version: "1.10.0",
		Product: OCSFProduct{
			Name:       "MacNoise",
			Version:    l.version,
			VendorName: "0xv1n",
		},
		LogName:        "audit",
		CorrelationUID: l.runID,
	}
}

func epochMS(t time.Time) int64 {
	return t.UnixNano() / int64(time.Millisecond)
}

func currentActor() *OCSFActor {
	// cmd_line is declared by OCSF and was never populated. It is what an
	// analyst needs to tell one macnoise run from another in a shared log.
	proc := &OCSFProcess{
		PID:     os.Getpid(),
		Name:    "MacNoise",
		CmdLine: redactedCommandLine(os.Args),
	}
	if u, err := user.Current(); err == nil {
		proc.User = &OCSFUser{Name: u.Username}
	}
	return &OCSFActor{Process: proc}
}

func redactedCommandLine(args []string) string {
	redacted := append([]string(nil), args...)
	for i := 0; i < len(redacted); i++ {
		switch {
		case (redacted[i] == "--param" || redacted[i] == "--input") && i+1 < len(redacted):
			redacted[i+1] = module.RedactedValue
			i++
		case strings.HasPrefix(redacted[i], "--param="):
			redacted[i] = "--param=" + module.RedactedValue
		case strings.HasPrefix(redacted[i], "--input="):
			redacted[i] = "--input=" + module.RedactedValue
		}
	}
	return strings.Join(redacted, " ")
}

// extractFile builds the file object required by OCSF file activity from the
// event's typed subject.
func extractFile(eventType string, subject module.Subject) *OCSFFile {
	name := ""
	path := ""
	if subject.File != nil {
		name = subject.File.Name
		path = subject.File.Path
	} else if subject.Resource != nil {
		name = subject.Resource.Name
		path = subject.Resource.Path
		if path != "" {
			name = filepath.Base(path)
		}
	} else if subject.Service != nil {
		path = subject.Service.Path
		if path != "" {
			name = filepath.Base(path)
		}
	}
	typeID := 1 // Regular File
	if eventType == "dir_create" || (eventType == "volume_mount" && subject.Resource != nil) {
		typeID = 2 // Folder
	}
	if name == "" && path != "" {
		name = filepath.Base(path)
	}
	if name == "" {
		name = eventType
	}
	if path == "" {
		return &OCSFFile{Name: name, TypeID: typeID}
	}
	return &OCSFFile{Name: name, Path: path, TypeID: typeID}
}

// extractProcess builds the process object required by OCSF process activity
// from the event's typed subject.
func extractProcess(subject module.Subject, fallback *OCSFProcess) *OCSFProcess {
	if subject.Process == nil {
		return fallback
	}
	s := subject.Process
	name := s.Name
	if name == "" {
		name = s.Executable
	}
	if name == "" {
		name = s.Command
	}
	return &OCSFProcess{PID: s.PID, Name: name, Path: s.Executable, CmdLine: s.Command}
}

func localEndpoint(device *OCSFDevice) *OCSFEndpoint {
	return &OCSFEndpoint{Hostname: device.Hostname}
}

func networkEndpoint(subject *module.NetworkSubject) *OCSFEndpoint {
	if subject == nil {
		return nil
	}
	host, port := "", ""
	if subject.Address != "" {
		if h, p, err := net.SplitHostPort(subject.Address); err == nil {
			host, port = h, p
		} else {
			host = subject.Address
		}
	} else if subject.URL != "" {
		if u, err := url.Parse(subject.URL); err == nil {
			host, port = u.Hostname(), u.Port()
		}
	} else {
		host = subject.Domain
	}
	if host == "" {
		return nil
	}
	ep := &OCSFEndpoint{}
	if net.ParseIP(host) != nil {
		ep.IP = host
	} else {
		ep.Hostname = host
	}
	if n, err := strconv.Atoi(port); err == nil && n >= 0 && n <= 65535 {
		ep.Port = n
	}
	return ep
}

func extractJob(ev module.TelemetryEvent) *OCSFJob {
	job := &OCSFJob{}
	switch ev.EventType {
	case "cron_job_create":
		job.TypeID = 2
	case "launchagent_load", "launchdaemon_load":
		job.TypeID = 4
	}
	if ev.Subject.Service != nil {
		if ev.EventType != "cron_job_create" {
			job.Name = ev.Subject.Service.Name
		}
		if ev.Subject.Service.Path != "" {
			job.File = extractFile(ev.EventType, module.File(ev.Subject.Service.Path))
		}
	}
	return job
}

func mitreToAttacks(mitre []module.MITRE) []OCSFAttack {
	if len(mitre) == 0 {
		return nil
	}
	attacks := make([]OCSFAttack, 0, len(mitre))
	for _, m := range mitre {
		attack := OCSFAttack{
			Technique: OCSFTechnique{
				UID:  m.Technique,
				Name: techniqueName(m.Name),
			},
		}
		if m.SubTech != "" {
			attack.SubTechnique = &OCSFSubTechnique{
				UID:  m.Technique + m.SubTech,
				Name: subTechniqueName(m.Name),
			}
		}
		attacks = append(attacks, attack)
	}
	return attacks
}

func techniqueName(name string) string {
	if i := strings.Index(name, ": "); i >= 0 {
		return name[:i]
	}
	return name
}

func subTechniqueName(name string) string {
	if i := strings.Index(name, ": "); i >= 0 {
		return name[i+2:]
	}
	return ""
}

func lifecycleSeverity(data LifecycleData) (int, string) {
	if data.PrereqResult == "fail" {
		return 2, "Low"
	}
	if data.GenerateError != "" || data.CleanupError != "" {
		return 3, "Medium"
	}
	return 1, "Informational"
}

func lifecycleStatus(data LifecycleData) (int, string) {
	if data.PrereqResult == "fail" || data.GenerateError != "" || data.CleanupError != "" {
		return 2, "Failure"
	}
	return 1, "Success"
}

func lifecycleMessage(recordType, moduleName string, data LifecycleData) string {
	switch recordType {
	case "module_prereq_fail":
		return fmt.Sprintf("Module %s prereq check failed: %s", moduleName, data.PrereqError)
	case "module_dry_run":
		return fmt.Sprintf("Module %s dry-run completed", moduleName)
	default:
		if data.GenerateError != "" && data.CleanupError != "" {
			return fmt.Sprintf("Module %s failed: %s; cleanup failed: %s", moduleName, data.GenerateError, data.CleanupError)
		}
		if data.GenerateError != "" {
			return fmt.Sprintf("Module %s failed: %s", moduleName, data.GenerateError)
		}
		if data.CleanupError != "" {
			return fmt.Sprintf("Module %s cleanup failed: %s", moduleName, data.CleanupError)
		}
		return fmt.Sprintf("Module %s completed successfully (%d events emitted)", moduleName, data.EventsEmitted)
	}
}
