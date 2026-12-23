package audit

import "testing"

// One row per event type actually emitted by a module (re-derived with
// grep -rhoP 'NewEvent\(info,\s*"\K[a-z_0-9]+' modules/ | sort -u, plus
// plist_create/plist_create_launchagent which build their event type via a
// variable rather than a literal and so don't show up in that grep).
func TestClassify(t *testing.T) {
	tests := []struct {
		category     string
		eventType    string
		wantClassUID int
		wantActID    int
	}{
		// network
		{"network", "dns_lookup", 4003, 1},
		{"network", "dns_exfil_query", 4003, 1},
		{"network", "http_get", 4002, 3},
		{"network", "http_post", 4002, 6},
		{"network", "tcp_connect", 4001, 1},
		{"network", "tcp_accept", 4001, 1},
		{"network", "tcp_listen", 4001, 7},
		{"network", "udp_send", 4001, 6},
		{"network", "udp_receive", 4001, 6},
		{"network", "reverse_shell_attempt", 4001, 1},
		{"network", "tls_connect", 4001, 1},

		// file
		{"file", "archive_create", 1001, 1},
		{"file", "dir_create", 1001, 1},
		{"file", "file_create", 1001, 1},
		{"file", "file_chmod", 1001, 6},
		{"file", "file_chown", 1001, 6},
		{"file", "file_delete", 1001, 4},
		{"file", "file_copy", 1001, 1},
		{"file", "file_discover", 1001, 8},
		{"file", "file_encrypt", 1001, 10},
		{"file", "file_hide_chflags", 1001, 6},
		{"file", "file_modify", 1001, 3},
		{"file", "file_probe", 1001, 8},
		{"file", "file_read", 1001, 2},
		{"file", "file_rename", 1001, 5},
		// plist (routed through the file/plist case)
		{"plist", "plist_modify", 6003, 3},
		{"plist", "plist_read_prior", 6003, 2},
		{"plist", "plist_create", 1001, 1},
		{"plist", "plist_create_launchagent", 1001, 1},
		{"service", "service_enumerate", 6003, 5},

		// process
		{"process", "dylib_inject_attempt", 1007, 4},
		{"process", "osascript_exec", 1007, 1},
		{"process", "process_exec", 1007, 1},
		{"process", "process_fork", 1007, 1},
		{"process", "signal_send", 1007, 99},
		{"process", "spctl_status_check", 1007, 1},
		{"file", "xattr_quarantine_remove", 1001, 6},
		{"file", "xattr_quarantine_set", 1001, 6},
		{"file", "xattr_quarantine_check", 1001, 8},

		// service
		{"service", "cron_job_create", 1006, 1},
		{"service", "cron_job_list", 6003, 5},
		{"service", "launchagent_create", 1001, 1},
		{"service", "launchagent_load", 1006, 1},
		{"service", "launchdaemon_create", 1001, 1},
		{"service", "launchdaemon_load", 1006, 1},
		{"service", "login_item_add", 6003, 1},
		{"service", "shell_profile_modify", 1001, 3},

		// tcc / credential
		{"credential", "keychain_dump_attempt", 6003, 2},
		{"credential", "keychain_list", 6003, 2},
		{"credential", "keychain_target_check", 6003, 2},
		{"credential", "keychain_unlock_attempt", 6003, 3},
		{"tcc", "tcc_accessibility_probe", 6003, 2},
		{"tcc", "tcc_contacts_probe", 6003, 2},
		{"tcc", "tcc_fda_probe", 6003, 2},
		{"tcc", "screen_capture_attempt", 6003, 2},
		{"volume", "volume_image_create", 1001, 1},
		{"volume", "volume_mount", 1001, 12},

		// evasion (routed by event type, not category)
		{"evasion", "file_timestomp", 1001, 6},
		{"evasion", "log_erase_attempt", 1007, 1},
		{"evasion", "history_clear", 1001, 4},
		{"evasion", "masquerade_copy", 1001, 1},
		{"evasion", "masquerade_exec", 1007, 1},

		// unmapped category/event falls back to API Activity/Other
		{"unknown_category", "unknown_event", 6003, 99},
	}

	for _, tt := range tests {
		t.Run(tt.category+"/"+tt.eventType, func(t *testing.T) {
			cl := Classify(tt.category, tt.eventType)
			if cl.ClassUID != tt.wantClassUID {
				t.Errorf("ClassUID = %d, want %d", cl.ClassUID, tt.wantClassUID)
			}
			if cl.ActivityID != tt.wantActID {
				t.Errorf("ActivityID = %d, want %d", cl.ActivityID, tt.wantActID)
			}
		})
	}
}

func TestClassify_TypeUIDConsistency(t *testing.T) {
	cl := Classify("network", "tcp_connect")
	typeUID := cl.ClassUID*100 + cl.ActivityID
	if typeUID != 400101 {
		t.Errorf("type_uid = %d, want 400101", typeUID)
	}
}
