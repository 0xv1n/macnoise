package audit

import "github.com/0xv1n/macnoise/pkg/module"

// OutcomeStatus holds the OCSF severity and status identifiers implied by an
// event outcome.
type OutcomeStatus struct {
	SeverityID int
	Severity   string
	StatusID   int
	Status     string
}

// statusForOutcome maps an event outcome to OCSF severity and status.
//
// OCSF status describes the activity being reported rather than macnoise's own
// health, so a denied read is a failed read: denied and error both map to
// Failure. Their distinction is preserved in unmapped.outcome, where a consumer
// that needs it can read it without OCSF semantics having to bend.
//
// Severity is where the two do diverge. Only a genuine macnoise fault is
// elevated; a refused probe is the expected result this tool exists to produce,
// and raising its severity would bury real faults under routine denials.
func statusForOutcome(o module.Outcome) OutcomeStatus {
	switch o {
	case module.OutcomeDenied:
		return OutcomeStatus{1, "Informational", 2, "Failure"}
	case module.OutcomeIndeterminate:
		return OutcomeStatus{1, "Informational", 0, "Unknown"}
	case module.OutcomeError:
		return OutcomeStatus{3, "Medium", 2, "Failure"}
	default:
		return OutcomeStatus{1, "Informational", 1, "Success"}
	}
}

// Classification holds the OCSF class, category, and activity identifiers for an event.
type Classification struct {
	ClassUID     int
	ClassName    string
	CategoryUID  int
	CategoryName string
	ActivityID   int
	ActivityName string
}

// Classify maps a macnoise category and event type to its OCSF Classification.
func Classify(category, eventType string) Classification {
	switch eventType {
	case "http_get":
		return Classification{4002, "HTTP Activity", 4, "Network Activity", 3, "Get"}
	case "http_post":
		return Classification{4002, "HTTP Activity", 4, "Network Activity", 6, "Post"}
	case "dns_lookup", "dns_exfil_query":
		return Classification{4003, "DNS Activity", 4, "Network Activity", 1, "Query"}
	case "file_timestomp":
		return Classification{1001, "File System Activity", 1, "System Activity", 6, "Set Attributes"}
	case "log_erase_attempt":
		return Classification{1007, "Process Activity", 1, "System Activity", 1, "Launch"}
	case "history_clear":
		return Classification{1001, "File System Activity", 1, "System Activity", 4, "Delete"}
	case "masquerade_copy":
		return Classification{1001, "File System Activity", 1, "System Activity", 1, "Create"}
	case "masquerade_exec":
		return Classification{1007, "Process Activity", 1, "System Activity", 1, "Launch"}
	case "service_enumerate":
		return Classification{6003, "API Activity", 6, "Application Activity", 5, "List"}
	case "cron_job_list":
		return Classification{6003, "API Activity", 6, "Application Activity", 5, "List"}
	case "launchagent_create", "launchdaemon_create":
		return Classification{1001, "File System Activity", 1, "System Activity", 1, "Create"}
	case "login_item_add":
		return Classification{6003, "API Activity", 6, "Application Activity", 1, "Create"}
	case "plist_read_prior":
		return Classification{6003, "API Activity", 6, "Application Activity", 2, "Read"}
	case "plist_modify":
		return Classification{6003, "API Activity", 6, "Application Activity", 3, "Update"}
	case "shell_profile_modify":
		return Classification{1001, "File System Activity", 1, "System Activity", 3, "Update"}
	case "xattr_quarantine_set", "xattr_quarantine_remove":
		return Classification{1001, "File System Activity", 1, "System Activity", 6, "Set Attributes"}
	case "xattr_quarantine_check":
		return Classification{1001, "File System Activity", 1, "System Activity", 8, "Get Attributes"}
	case "volume_image_create":
		return Classification{1001, "File System Activity", 1, "System Activity", 1, "Create"}
	case "volume_mount":
		return Classification{1001, "File System Activity", 1, "System Activity", 12, "Mount"}
	}

	switch category {
	case "network":
		actID, actName := networkActivity(eventType)
		return Classification{4001, "Network Activity", 4, "Network Activity", actID, actName}

	case "clipboard":
		switch eventType {
		case "clipboard_read":
			return Classification{1012, "Clipboard Activity", 1, "System Activity", 1, "Read"}
		case "clipboard_write":
			return Classification{1012, "Clipboard Activity", 1, "System Activity", 2, "Write"}
		}
		return Classification{1012, "Clipboard Activity", 1, "System Activity", 99, "Other"}

	case "process":
		actID, actName := processActivity(eventType)
		return Classification{1007, "Process Activity", 1, "System Activity", actID, actName}

	case "file", "plist":
		actID, actName := fileActivity(eventType)
		return Classification{1001, "File System Activity", 1, "System Activity", actID, actName}

	case "tcc", "credential":
		actID, actName := apiActivity(eventType)
		return Classification{6003, "API Activity", 6, "Application Activity", actID, actName}

	case "service":
		actID, actName := serviceActivity(eventType)
		return Classification{1006, "Scheduled Job Activity", 1, "System Activity", actID, actName}
	}

	return Classification{6003, "API Activity", 6, "Application Activity", 99, "Other"}
}

func networkActivity(eventType string) (int, string) {
	switch eventType {
	case "tcp_listen":
		return 7, "Listen"
	case "udp_send", "udp_receive":
		return 6, "Traffic"
	case "tcp_connect", "tcp_accept", "reverse_shell_attempt", "tls_connect":
		return 1, "Open"
	}
	return 99, "Other"
}

func processActivity(eventType string) (int, string) {
	switch eventType {
	case "process_exec", "process_fork", "osascript_exec", "spctl_status_check":
		return 1, "Launch"
	case "dylib_inject_attempt":
		return 4, "Inject"
	}
	return 99, "Other"
}

func fileActivity(eventType string) (int, string) {
	switch eventType {
	case "file_create", "dir_create", "archive_create",
		"file_copy", "plist_create", "plist_create_launchagent":
		return 1, "Create"
	case "file_read":
		return 2, "Read"
	case "file_modify":
		return 3, "Update"
	case "file_delete":
		return 4, "Delete"
	case "file_rename":
		return 5, "Rename"
	case "file_hide_chflags", "file_chmod", "file_chown":
		return 6, "Set Attributes"
	case "file_discover", "file_probe":
		return 8, "Get Attributes"
	case "file_encrypt":
		return 10, "Encrypt"
	}
	return 99, "Other"
}

func serviceActivity(eventType string) (int, string) {
	switch eventType {
	case "cron_job_create", "launchagent_load", "launchdaemon_load":
		return 1, "Create"
	}
	return 99, "Other"
}

func apiActivity(eventType string) (int, string) {
	switch eventType {
	case "keychain_list", "keychain_target_check", "keychain_dump_attempt", "tcc_contacts_probe",
		"tcc_fda_probe", "tcc_accessibility_probe", "screen_capture_attempt":
		return 2, "Read"
	case "keychain_unlock_attempt":
		return 3, "Update"
	}
	return 99, "Other"
}
