package audit

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/0xv1n/macnoise/pkg/module"
)

func TestOCSF110SerializedEventContracts(t *testing.T) {
	tests := []struct {
		name      string
		category  string
		eventType string
		subject   module.Subject
		details   map[string]any
		classUID  int
	}{
		{"tcp connect", "network", "tcp_connect", module.Network("127.0.0.1:443", "", ""), nil, 4001},
		{"udp send", "network", "udp_send", module.Network("127.0.0.1:5353", "", ""), map[string]any{"source_addr": "127.0.0.1:41000", "local": true}, 4001},
		{"udp receive", "network", "udp_receive", module.Network("127.0.0.1:41000", "", ""), map[string]any{"local_addr": "127.0.0.1:5353"}, 4001},
		{"tcp listen", "network", "tcp_listen", module.Network("127.0.0.1:8080", "", ""), nil, 4001},
		{"dns query", "network", "dns_lookup", module.Network("", "", "example.com"), nil, 4003},
		{"http post", "network", "http_post", module.Network("", "https://example.com:8443/upload", ""), map[string]any{"status_code": 200}, 4002},
		{"file encrypt", "file", "file_encrypt", module.File("/tmp/decoy.enc"), nil, 1001},
		{"quarantine xattr", "process", "xattr_quarantine_set", module.File("/tmp/decoy"), nil, 1001},
		{"plist preference", "plist", "plist_modify", module.Resource("preference", "com.macnoise.test:key", ""), nil, 6003},
		{"shell profile", "service", "shell_profile_modify", module.File("/tmp/profile"), nil, 1001},
		{"volume mount", "volume", "volume_mount", module.Resource("volume", "/Volumes/Decoy", "/Volumes/Decoy"), nil, 1001},
		{"cron job", "service", "cron_job_create", module.Service("crontab", "user", ""), nil, 1006},
		{"launchd plist", "service", "launchagent_create", module.Service("com.macnoise.test", "gui/501", "/tmp/test.plist"), nil, 1001},
		{"launchd job", "service", "launchagent_load", module.Service("com.macnoise.test", "gui/501", "/tmp/test.plist"), nil, 1006},
		{"service list", "service", "service_enumerate", module.Resource("launchd_domain", "gui/501", ""), nil, 6003},
		{"known process", "process", "process_fork", module.Process("sh", "/bin/sh", "sh -c true", os.Getpid()), nil, 1007},
		{"pre-launch attempt", "process", "process_exec", module.Process("sh", "/bin/sh", "sh -c true", 0), nil, 6003},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l, path := newTestLogger(t)
			ev := module.TelemetryEvent{Category: tt.category, EventType: tt.eventType, Outcome: module.OutcomeExecuted, Subject: tt.subject, Details: tt.details}
			info := module.ModuleInfo{Name: "test", Category: module.Category(tt.category), MITRE: []module.MITRE{{Technique: "T1071", Name: "Application Layer Protocol"}}}
			if err := l.LogEvent(ev, info, module.Params{}); err != nil {
				t.Fatal(err)
			}
			if err := l.Close(); err != nil {
				t.Fatal(err)
			}
			rec := serializedRecord(t, path)
			checkOCSF110Contract(t, rec, tt.classUID)
			switch tt.eventType {
			case "udp_send":
				connection := nested(t, rec, "connection_info")
				if rec["activity_id"] != float64(6) || nested(t, rec, "dst_endpoint")["port"] != float64(5353) ||
					nested(t, rec, "src_endpoint")["port"] != float64(41000) ||
					connection["protocol_name"] != "udp" || connection["protocol_num"] != float64(17) || connection["direction_id"] != float64(4) {
					t.Fatalf("UDP send mapping = %v", rec)
				}
			case "udp_receive":
				if rec["activity_id"] != float64(6) || nested(t, rec, "src_endpoint")["port"] != float64(41000) ||
					nested(t, rec, "dst_endpoint")["port"] != float64(5353) || nested(t, rec, "connection_info")["direction_id"] != float64(4) {
					t.Fatalf("UDP receive mapping = %v", rec)
				}
			case "http_post":
				if nested(t, rec, "http_request")["http_method"] != "POST" || nested(t, rec, "http_response")["code"] != float64(200) {
					t.Fatalf("HTTP request/response = %v/%v", rec["http_request"], rec["http_response"])
				}
			case "dns_lookup":
				if nested(t, rec, "query")["hostname"] != "example.com" {
					t.Fatalf("DNS query = %v", rec["query"])
				}
			case "file_encrypt":
				if rec["activity_id"] != float64(10) {
					t.Fatalf("file encryption activity = %v, want 10", rec["activity_id"])
				}
			case "volume_mount":
				if nested(t, rec, "file")["type_id"] != float64(2) {
					t.Fatalf("mount point type = %v, want Folder", nested(t, rec, "file")["type_id"])
				}
			case "process_exec":
				if rec["process"] != nil {
					t.Fatal("pre-launch attempt must not claim a running process")
				}
				if nested(t, nested(t, nested(t, rec, "unmapped"), "subject"), "process")["executable"] != "/bin/sh" {
					t.Fatalf("unmapped subject lost target command: %v", rec["unmapped"])
				}
			}
		})
	}
}

func TestOCSF110LifecycleAndScenarioContracts(t *testing.T) {
	l, path := newTestLogger(t)
	info := module.ModuleInfo{Name: "file_create", Category: module.Category("file")}
	if err := l.LogLifecycle("module_run", info, module.Params{}, LifecycleData{}); err != nil {
		t.Fatal(err)
	}
	if err := l.LogScenario("example", "example.yaml", LifecycleData{}); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatal(err)
		}
		checkOCSF110Contract(t, rec, 6003)
	}
}

func TestOCSF110OmitsOutOfRangeEndpointPort(t *testing.T) {
	l, path := newTestLogger(t)
	ev := module.TelemetryEvent{
		Category:  "network",
		EventType: "http_post",
		Outcome:   module.OutcomeDenied,
		Subject:   module.Network("", "https://example.com:70000/upload", ""),
	}
	if err := l.LogEvent(ev, module.ModuleInfo{Name: "net_http", Category: module.CategoryNetwork}, nil); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	rec := serializedRecord(t, path)
	if port := nested(t, rec, "dst_endpoint")["port"]; port != nil {
		t.Fatalf("out-of-range destination port = %v, want omitted", port)
	}
}

func TestOCSF110FailedUDPReceiveDoesNotInventSource(t *testing.T) {
	l, path := newTestLogger(t)
	ev := module.TelemetryEvent{
		Category:  "network",
		EventType: "udp_receive",
		Outcome:   module.OutcomeError,
		Subject:   module.Network("127.0.0.1:5353", "", ""),
	}
	if err := l.LogEvent(ev, module.ModuleInfo{Name: "net_udp", Category: module.CategoryNetwork}, nil); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	rec := serializedRecord(t, path)
	if rec["src_endpoint"] != nil || nested(t, rec, "dst_endpoint")["port"] != float64(5353) {
		t.Fatalf("failed UDP receive endpoints = %v/%v", rec["src_endpoint"], rec["dst_endpoint"])
	}
}

func TestOCSF110UDPSendDirection(t *testing.T) {
	for _, tt := range []struct {
		name      string
		address   string
		local     bool
		outcome   module.Outcome
		direction int
	}{
		{"explicit loopback", "127.0.0.1:5353", true, module.OutcomeExecuted, 4},
		{"failed explicit loopback", "127.0.0.1:5353", true, module.OutcomeDenied, 4},
		{"outbound target", "192.0.2.1:5353", false, module.OutcomeExecuted, 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			l, path := newTestLogger(t)
			ev := module.TelemetryEvent{
				Category:  "network",
				EventType: "udp_send",
				Outcome:   tt.outcome,
				Subject:   module.Network(tt.address, "", ""),
				Details:   map[string]any{"local": tt.local},
			}
			if err := l.LogEvent(ev, module.ModuleInfo{Name: "net_udp", Category: module.CategoryNetwork}, nil); err != nil {
				t.Fatal(err)
			}
			if err := l.Close(); err != nil {
				t.Fatal(err)
			}
			rec := serializedRecord(t, path)
			if got := nested(t, rec, "connection_info")["direction_id"]; got != float64(tt.direction) {
				t.Fatalf("direction_id = %v, want %d", got, tt.direction)
			}
		})
	}
}

func serializedRecord(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rec map[string]any
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatal(err)
	}
	return rec
}

func nested(t *testing.T, rec map[string]any, key string) map[string]any {
	t.Helper()
	v, ok := rec[key].(map[string]any)
	if !ok {
		t.Fatalf("%s is missing or not an object: %v", key, rec[key])
	}
	return v
}

func checkOCSF110Contract(t *testing.T, rec map[string]any, classUID int) {
	t.Helper()
	if nested(t, rec, "metadata")["version"] != "1.10.0" {
		t.Fatalf("metadata.version = %v", nested(t, rec, "metadata")["version"])
	}
	if rec["class_uid"] != float64(classUID) {
		t.Fatalf("class_uid = %v, want %d", rec["class_uid"], classUID)
	}
	if rec["attacks"] != nil {
		t.Fatalf("record has attacks without the security_control profile: %v", rec["attacks"])
	}
	if rec["type_uid"] != float64(classUID*100)+rec["activity_id"].(float64) {
		t.Fatalf("type_uid = %v, class/activity = %v/%v", rec["type_uid"], rec["class_uid"], rec["activity_id"])
	}
	switch classUID {
	case 1001:
		if _, ok := nested(t, nested(t, rec, "actor"), "process")["pid"]; !ok {
			t.Fatal("actor.process.pid is missing")
		}
		file := nested(t, rec, "file")
		if file["name"] == "" || file["type_id"] == nil {
			t.Fatalf("file identity is incomplete: %v", file)
		}
	case 1006:
		if _, ok := nested(t, nested(t, rec, "actor"), "process")["pid"]; !ok {
			t.Fatal("actor.process.pid is missing")
		}
		job := nested(t, rec, "job")
		if job["name"] == nil && job["type_id"] == nil {
			t.Fatalf("job has neither name nor type_id: %v", job)
		}
	case 1007:
		if _, ok := nested(t, nested(t, rec, "actor"), "process")["pid"]; !ok {
			t.Fatal("actor.process.pid is missing")
		}
		if _, ok := nested(t, rec, "process")["pid"]; !ok {
			t.Fatal("process has no pid, uid, or cpid")
		}
	case 4001, 4002, 4003:
		if rec["actor"] != nil || rec["device"] != nil {
			t.Fatalf("network record has unsupported actor or device: %v/%v", rec["actor"], rec["device"])
		}
		if rec["src_endpoint"] == nil && rec["dst_endpoint"] == nil {
			t.Fatal("network event has neither endpoint")
		}
		for _, key := range []string{"src_endpoint", "dst_endpoint"} {
			if rec[key] != nil {
				ep := nested(t, rec, key)
				if ep["ip"] == nil && ep["hostname"] == nil && ep["domain"] == nil {
					t.Fatalf("%s has no network identity: %v", key, ep)
				}
			}
		}
		if classUID == 4002 && rec["http_request"] == nil && rec["http_response"] == nil {
			t.Fatal("HTTP event has neither request nor response")
		}
	case 6003:
		if rec["device"] != nil {
			t.Fatalf("API record has unsupported device: %v", rec["device"])
		}
		if _, ok := nested(t, nested(t, rec, "actor"), "process")["pid"]; !ok {
			t.Fatal("actor.process.pid is missing")
		}
		if nested(t, rec, "api")["operation"] == "" || rec["src_endpoint"] == nil {
			t.Fatalf("API operation/source endpoint is incomplete: %v/%v", rec["api"], rec["src_endpoint"])
		}
	}
}
