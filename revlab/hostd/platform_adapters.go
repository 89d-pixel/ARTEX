package hostd

import "slices"

// PlatformMatrix is a protocol declaration, not a record of successful executions.
// Only known tools are reported; neither paths nor device identifiers cross the API.
type PlatformMatrix struct {
	Protocol  int                  `json:"protocol"`
	Tools     []string             `json:"tools"`
	IOSOnline bool                 `json:"ios_online"`
	Adapters  []PlatformCapability `json:"adapters"`
}

type PlatformCapability struct {
	ID                   string `json:"id"`
	ExecutionPlane       string `json:"execution_plane"`
	Attach               string `json:"attach"`
	Spawn                bool   `json:"spawn"`
	Read                 string `json:"read"`
	Modify               bool   `json:"modify"`
	Restore              bool   `json:"restore"`
	ProcessIdentity      string `json:"process_identity"`
	InstallationIdentity string `json:"installation_identity"`
	Acceptance           string `json:"acceptance"`
	Limitation           string `json:"limitation"`
}

func platformMatrix(has func(string) bool, ios bool) *PlatformMatrix {
	m := &PlatformMatrix{Protocol: 1, Tools: []string{}, IOSOnline: ios}
	for _, id := range []string{"cdb", "frida_python", "lldb", "pymobiledevice3", "unicorn", "unidbg"} {
		if has(id) {
			m.Tools = append(m.Tools, id)
		}
	}
	m.Adapters = []PlatformCapability{
		{ID: "ios", ExecutionPlane: "static", Attach: "unsupported", Read: "artifact", ProcessIdentity: "unobserved", InstallationIdentity: "unobserved", Acceptance: "not_run", Limitation: "artifact_not_installation"},
		{ID: "native", ExecutionPlane: "static", Attach: "unsupported", Read: "artifact", ProcessIdentity: "unobserved", InstallationIdentity: "unobserved", Acceptance: "not_run", Limitation: "artifact_not_installation"},
		{ID: "unicorn", ExecutionPlane: "emulated", Attach: "unsupported", Read: "unavailable", ProcessIdentity: "none", InstallationIdentity: "none", Acceptance: "not_run", Limitation: "not_device_evidence"},
		{ID: "unidbg", ExecutionPlane: "emulated", Attach: "unsupported", Read: "unsupported", ProcessIdentity: "none", InstallationIdentity: "none", Acceptance: "unsupported", Limitation: "no_route"},
		{ID: "traffic", ExecutionPlane: "proxy", Attach: "unsupported", Read: "references", ProcessIdentity: "none", InstallationIdentity: "none", Acceptance: "not_run", Limitation: "candidate_without_invocation"},
	}
	if has("cdb") || has("lldb") {
		n := &m.Adapters[1]
		n.Read = "artifact_session"
		n.Attach = "existing_only"
		n.ProcessIdentity = "session_pid_unverified"
		n.Limitation = "close_not_restore"
	}
	if has("frida_python") {
		n := &m.Adapters[1]
		n.ExecutionPlane = "frida"
		n.Attach = "local"
		n.Read = "trace"
		n.ProcessIdentity = "pid_executable_sha256"
		n.InstallationIdentity = "artifact_sha256"
		n.Restore = true
		n.Limitation = "local_restart_trace_only"
	}
	if has("unicorn") {
		m.Adapters[2].Read = "boundary"
	}
	return m
}

// Valid rejects version drift, invented success, duplicated rows and privilege expansion.
func (m *PlatformMatrix) Valid() bool {
	if m == nil || m.Protocol != 1 || m.Tools == nil {
		return false
	}
	expected := platformMatrix(func(id string) bool { return slices.Contains(m.Tools, id) }, m.IOSOnline)
	return slices.Equal(expected.Tools, m.Tools) && slices.Equal(expected.Adapters, m.Adapters)
}
