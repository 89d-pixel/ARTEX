package emulator

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/revlab"
)

// DefaultMuMuCLIMac is where MuMuPlayer Pro ships its CLI (same binary as mumutool).
const DefaultMuMuCLIMac = "/Applications/MuMuPlayer Pro.app/Contents/MacOS/mumu-cli"

// DefaultMuMuManagerWin is MuMu 12's CLI under the default install location.
const DefaultMuMuManagerWin = `C:\Program Files\Netease\MuMuPlayer-12.0\shell\MuMuManager.exe`

// mumuWinBasePort / mumuWinPortStep: MuMu 12 assigns 16384 + 32*index when
// `info` does not report adb_port (instance not booted yet).
const (
	mumuWinBasePort = 16384
	mumuWinPortStep = 32
)

// ---------- macOS: MuMuPlayer Pro (mumu-cli) ----------

// MuMuMac drives MuMuPlayer Pro on macOS (Apple Silicon, arm64 guests).
//
//	list:  mumu-cli info all
//	start: mumu-cli open <index>
//	stop:  mumu-cli close <index>
type MuMuMac struct{ Path string }

// NewMuMuMac returns a provider; empty path uses DefaultMuMuCLIMac.
func NewMuMuMac(path string) *MuMuMac {
	if path == "" {
		path = DefaultMuMuCLIMac
	}
	return &MuMuMac{Path: path}
}

func (m *MuMuMac) Kind() revlab.EmulatorKind { return revlab.EmuMuMu }
func (m *MuMuMac) HostOS() revlab.HostOS     { return revlab.HostDarwin }

func (m *MuMuMac) ListCommand() (Command, error) { return cmd(m.Path, "info", "all") }

func (m *MuMuMac) StartCommand(instance string, _ StartOptions) (Command, error) {
	if _, err := validateIndex(instance); err != nil {
		return Command{}, err
	}
	return cmd(m.Path, "open", instance)
}

func (m *MuMuMac) StopCommand(instance string) (Command, error) {
	if _, err := validateIndex(instance); err != nil {
		return Command{}, err
	}
	return cmd(m.Path, "close", instance)
}

// mumuMacInfo mirrors `mumu-cli info all` (verified against MuMuPlayer Pro):
//
//	{"errcode":0,"message":"","return":{"count":3,"results":[
//	  {"index":2,"name":"我的安卓(2)","state":"running","adb_port":26688,"pid":36489,...}]}}
type mumuMacInfo struct {
	ErrCode int    `json:"errcode"`
	Message string `json:"message"`
	Return  struct {
		Count   int `json:"count"`
		Results []struct {
			Index   int    `json:"index"`
			Name    string `json:"name"`
			State   string `json:"state"`
			ADBPort int    `json:"adb_port"`
		} `json:"results"`
	} `json:"return"`
}

func (m *MuMuMac) ParseList(stdout []byte) ([]revlab.DeviceSummary, error) {
	var info mumuMacInfo
	if err := json.Unmarshal(stdout, &info); err != nil {
		return nil, fmt.Errorf("mumu-cli info all: unexpected output (not JSON): %w; first bytes: %q", err, head(stdout))
	}
	if info.ErrCode != 0 {
		return nil, fmt.Errorf("mumu-cli info all: errcode=%d message=%q", info.ErrCode, info.Message)
	}
	out := make([]revlab.DeviceSummary, 0, len(info.Return.Results))
	for _, r := range info.Return.Results {
		d := revlab.DeviceSummary{
			ID:       "mumu-" + strconv.Itoa(r.Index),
			Name:     r.Name,
			Kind:     revlab.EmuMuMu,
			Platform: revlab.PlatformAndroid,
			ABI:      "arm64-v8a",
			Online:   r.State == "running" && r.ADBPort > 0,
		}
		if r.ADBPort > 0 {
			// adb serial is the stable handle hostd uses for screencap/input.
			d.ADBAddr = "127.0.0.1:" + strconv.Itoa(r.ADBPort)
			d.ID = d.ADBAddr
		}
		out = append(out, d)
	}
	return out, nil
}

// ---------- Windows: MuMu 12 (MuMuManager.exe) ----------

// MuMuWindows drives MuMu 12 on Windows (x86_64 guests).
//
//	list:  MuMuManager.exe info -v all
//	start: MuMuManager.exe control -v <index> launch
//	stop:  MuMuManager.exe control -v <index> shutdown
type MuMuWindows struct{ Path string }

// NewMuMuWindows returns a provider; empty path uses DefaultMuMuManagerWin.
func NewMuMuWindows(path string) *MuMuWindows {
	if path == "" {
		path = DefaultMuMuManagerWin
	}
	return &MuMuWindows{Path: path}
}

func (m *MuMuWindows) Kind() revlab.EmulatorKind { return revlab.EmuMuMu }
func (m *MuMuWindows) HostOS() revlab.HostOS     { return revlab.HostWindows }

func (m *MuMuWindows) ListCommand() (Command, error) { return cmd(m.Path, "info", "-v", "all") }

func (m *MuMuWindows) StartCommand(instance string, _ StartOptions) (Command, error) {
	if _, err := validateIndex(instance); err != nil {
		return Command{}, err
	}
	return cmd(m.Path, "control", "-v", instance, "launch")
}

func (m *MuMuWindows) StopCommand(instance string) (Command, error) {
	if _, err := validateIndex(instance); err != nil {
		return Command{}, err
	}
	return cmd(m.Path, "control", "-v", instance, "shutdown")
}

// mumuWinInstance is one entry of `MuMuManager.exe info`. Field types vary
// between MuMu 12 builds (index as "0" or 0), hence json.Number/flexBool.
type mumuWinInstance struct {
	Index            json.Number `json:"index"`
	Name             string      `json:"name"`
	IsAndroidStarted flexBool    `json:"is_android_started"`
	IsProcessStarted flexBool    `json:"is_process_started"`
	ADBHostIP        string      `json:"adb_host_ip"`
	ADBPort          json.Number `json:"adb_port"`
}

// ParseList accepts both shapes MuMuManager prints: a single instance object
// (one VM configured) or an object keyed by index ("0": {...}, "1": {...}).
func (m *MuMuWindows) ParseList(stdout []byte) ([]revlab.DeviceSummary, error) {
	trimmed := []byte(strings.TrimSpace(string(stdout)))
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &probe); err != nil {
		return nil, fmt.Errorf("MuMuManager info -v all: unexpected output (not a JSON object): %w; first bytes: %q", err, head(stdout))
	}
	if raw, ok := probe["errcode"]; ok {
		var code int
		if json.Unmarshal(raw, &code) == nil && code != 0 {
			var msg string
			_ = json.Unmarshal(probe["errmsg"], &msg)
			return nil, fmt.Errorf("MuMuManager info -v all: errcode=%d errmsg=%q", code, msg)
		}
	}

	var instances []mumuWinInstance
	if _, single := probe["index"]; single {
		var one mumuWinInstance
		if err := json.Unmarshal(trimmed, &one); err != nil {
			return nil, fmt.Errorf("MuMuManager info: decode instance: %w", err)
		}
		instances = append(instances, one)
	} else {
		keys := make([]string, 0, len(probe))
		for k := range probe {
			if _, err := strconv.Atoi(k); err == nil {
				keys = append(keys, k)
			}
		}
		sort.Slice(keys, func(i, j int) bool {
			a, _ := strconv.Atoi(keys[i])
			b, _ := strconv.Atoi(keys[j])
			return a < b
		})
		for _, k := range keys {
			var inst mumuWinInstance
			if err := json.Unmarshal(probe[k], &inst); err != nil {
				return nil, fmt.Errorf("MuMuManager info: decode instance %s: %w", k, err)
			}
			if inst.Index == "" {
				inst.Index = json.Number(k)
			}
			instances = append(instances, inst)
		}
	}

	out := make([]revlab.DeviceSummary, 0, len(instances))
	for _, inst := range instances {
		idx, err := strconv.Atoi(inst.Index.String())
		if err != nil {
			return nil, fmt.Errorf("MuMuManager info: non-numeric index %q", inst.Index)
		}
		port, _ := strconv.Atoi(inst.ADBPort.String())
		if port == 0 {
			port = mumuWinBasePort + mumuWinPortStep*idx
		}
		host := inst.ADBHostIP
		if host == "" {
			host = "127.0.0.1"
		}
		addr := host + ":" + strconv.Itoa(port)
		out = append(out, revlab.DeviceSummary{
			ID:       addr,
			Name:     inst.Name,
			Kind:     revlab.EmuMuMu,
			Platform: revlab.PlatformAndroid,
			ABI:      "x86_64",
			Online:   bool(inst.IsAndroidStarted),
			ADBAddr:  addr,
		})
	}
	return out, nil
}

// flexBool decodes true/false, "true"/"false", 1/0.
type flexBool bool

func (b *flexBool) UnmarshalJSON(data []byte) error {
	s := strings.Trim(strings.TrimSpace(string(data)), `"`)
	switch strings.ToLower(s) {
	case "true", "1":
		*b = true
	case "false", "0", "", "null":
		*b = false
	default:
		return fmt.Errorf("flexBool: cannot parse %q", s)
	}
	return nil
}

func head(b []byte) string {
	const n = 120
	if len(b) > n {
		return string(b[:n]) + "…"
	}
	return string(b)
}
