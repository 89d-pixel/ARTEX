package emulator

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/revlab"
)

// maliciousInstances are values an attacker-controlled task/LLM could pass as
// an instance id. None may ever reach argv.
var maliciousInstances = []string{
	"",
	"0; rm -rf ~",
	"0 && calc.exe",
	"0|id",
	"$(id)",
	"`id`",
	"0\nrm -rf /",
	"0\x00",
	"--help",
	"-1",
	"0,1,2", // MuMu multi-select syntax
	"../../etc/passwd",
	"0 --command whoami",
	"%COMSPEC%",
	"0&whoami",
}

// indexOnlyRejects are valid AVD names but must be refused by providers that
// take a numeric instance index.
var indexOnlyRejects = []string{
	"all",   // mass start/stop is not a single-instance operation
	"12345", // too many digits for an index
	"pixel_6",
}

var shellLauncher = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "cmd": true, "cmd.exe": true,
	"powershell": true, "powershell.exe": true, "pwsh": true, "pwsh.exe": true,
}

func allProviders() []Provider {
	return []Provider{
		NewMuMuMac(""),
		NewMuMuWindows(""),
		NewLDPlayer(""),
		NewAVD(revlab.HostDarwin, "", ""),
		NewAVD(revlab.HostWindows, "", ""),
		NewRedroid(RedroidConfig{}),
	}
}

// assertNoShell checks invariants every generated Command must satisfy.
func assertNoShell(t *testing.T, c Command) {
	t.Helper()
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(c.Path, `\`, "/")))
	if shellLauncher[base] {
		t.Fatalf("command runs through a shell: %v", c.Argv())
	}
	for _, a := range c.Args {
		if a == "-c" || strings.EqualFold(a, "/c") || strings.EqualFold(a, "-Command") {
			t.Fatalf("shell-eval flag in argv: %v", c.Argv())
		}
		if strings.ContainsAny(a, ";|&`$\n\r\x00<>") {
			t.Fatalf("shell metacharacter in argv element %q: %v", a, c.Argv())
		}
	}
}

func TestStartStopRejectInjection(t *testing.T) {
	for _, p := range allProviders() {
		bads := maliciousInstances
		if p.Kind() != revlab.EmuAVD {
			bads = append(append([]string{}, maliciousInstances...), indexOnlyRejects...)
		}
		for _, bad := range bads {
			if c, err := p.StartCommand(bad, StartOptions{}); err == nil {
				t.Errorf("%s/%s StartCommand(%q) accepted: %v", p.HostOS(), p.Kind(), bad, c.Argv())
			} else if !errors.Is(err, ErrInvalidArgument) {
				t.Errorf("%s/%s StartCommand(%q) err not ErrInvalidArgument: %v", p.HostOS(), p.Kind(), bad, err)
			}
			if c, err := p.StopCommand(bad); err == nil {
				t.Errorf("%s/%s StopCommand(%q) accepted: %v", p.HostOS(), p.Kind(), bad, c.Argv())
			}
		}
	}
}

func TestAVDRejectsMaliciousNamesAndProxies(t *testing.T) {
	a := NewAVD(revlab.HostDarwin, "", "")
	for _, name := range []string{"-qemu", "pixel 6", "pixel_6;id", "$(id)", ".hidden", strings.Repeat("a", 101)} {
		if _, err := a.StartCommand(name, StartOptions{}); err == nil {
			t.Errorf("AVD name %q accepted", name)
		}
	}
	for _, proxy := range []string{"10.0.2.2", "10.0.2.2:0", "10.0.2.2:70000", "evil;id:8788", "-x:1", "h:8788 -qemu", "http://10.0.2.2:8788"} {
		if _, err := a.StartCommand("pixel_6", StartOptions{HTTPProxy: proxy}); err == nil {
			t.Errorf("proxy %q accepted", proxy)
		}
	}
	for _, serial := range []string{"emulator-5555", "emulator-1", "emulator-05554", "emulator-5554;id", "127.0.0.1:5555", "emulator-9999"} {
		if _, err := a.StopCommand(serial); err == nil {
			t.Errorf("AVD serial %q accepted", serial)
		}
	}
}

func TestValidCommandsExactArgv(t *testing.T) {
	cases := []struct {
		name string
		got  func() (Command, error)
		want []string
	}{
		{"mumu mac list", NewMuMuMac("").ListCommand, []string{DefaultMuMuCLIMac, "info", "all"}},
		{"mumu mac start", func() (Command, error) { return NewMuMuMac("").StartCommand("2", StartOptions{}) },
			[]string{DefaultMuMuCLIMac, "open", "2"}},
		{"mumu mac stop", func() (Command, error) { return NewMuMuMac("").StopCommand("2") },
			[]string{DefaultMuMuCLIMac, "close", "2"}},
		{"mumu win list", NewMuMuWindows("").ListCommand, []string{DefaultMuMuManagerWin, "info", "-v", "all"}},
		{"mumu win start", func() (Command, error) { return NewMuMuWindows("").StartCommand("1", StartOptions{}) },
			[]string{DefaultMuMuManagerWin, "control", "-v", "1", "launch"}},
		{"mumu win stop", func() (Command, error) { return NewMuMuWindows("").StopCommand("1") },
			[]string{DefaultMuMuManagerWin, "control", "-v", "1", "shutdown"}},
		{"ldplayer list", NewLDPlayer("").ListCommand, []string{DefaultLDConsole, "list2"}},
		{"ldplayer start", func() (Command, error) { return NewLDPlayer("").StartCommand("0", StartOptions{}) },
			[]string{DefaultLDConsole, "launch", "--index", "0"}},
		{"ldplayer stop", func() (Command, error) { return NewLDPlayer("").StopCommand("0") },
			[]string{DefaultLDConsole, "quit", "--index", "0"}},
		{"avd list", NewAVD(revlab.HostDarwin, "/sdk/emulator/emulator", "/sdk/platform-tools/adb").ListCommand,
			[]string{"/sdk/emulator/emulator", "-list-avds"}},
		{"avd start full", func() (Command, error) {
			return NewAVD(revlab.HostDarwin, "/sdk/emulator/emulator", "").StartCommand("pixel_6_api35",
				StartOptions{Headless: true, HTTPProxy: "10.0.2.2:8788", WritableSystem: true})
		}, []string{"/sdk/emulator/emulator", "-avd", "pixel_6_api35", "-no-snapshot-save", "-no-boot-anim",
			"-no-window", "-http-proxy", "http://10.0.2.2:8788", "-writable-system"}},
		{"avd start windows default exe", func() (Command, error) {
			return NewAVD(revlab.HostWindows, "", "").StartCommand("g1_play", StartOptions{})
		}, []string{"emulator.exe", "-avd", "g1_play", "-no-snapshot-save", "-no-boot-anim"}},
		{"avd stop", func() (Command, error) {
			return NewAVD(revlab.HostDarwin, "", "/sdk/platform-tools/adb").StopCommand("emulator-5556")
		}, []string{"/sdk/platform-tools/adb", "-s", "emulator-5556", "emu", "kill"}},
		{"redroid list", NewRedroid(RedroidConfig{}).ListCommand,
			[]string{"docker", "ps", "-a", "--filter", "label=artex.revlab.kind=redroid", "--format", "{{.Names}}\t{{.State}}"}},
		{"redroid start", func() (Command, error) {
			return NewRedroid(RedroidConfig{Runtime: "podman"}).StartCommand("3", StartOptions{HTTPProxy: "192.168.1.10:8788"})
		}, []string{"podman", "run", "-d", "--privileged", "--name", "artex-redroid-3",
			"--label", "artex.revlab.kind=redroid", "--label", "artex.revlab.adb_port=5558",
			"-p", "127.0.0.1:5558:5555", DefaultRedroidImage,
			"androidboot.redroid_width=720", "androidboot.redroid_height=1280",
			"androidboot.redroid_dpi=320", "androidboot.redroid_gpu_mode=guest"}},
		{"redroid stop", func() (Command, error) { return NewRedroid(RedroidConfig{}).StopCommand("3") },
			[]string{"docker", "rm", "-f", "artex-redroid-3"}},
	}
	for _, c := range cases {
		cmd, err := c.got()
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if !reflect.DeepEqual(cmd.Argv(), c.want) {
			t.Errorf("%s:\n got %q\nwant %q", c.name, cmd.Argv(), c.want)
		}
		// The list format's tab is the only allowed control char and it is a
		// literal docker template, not shell syntax.
		if c.name != "redroid list" {
			assertNoShell(t, cmd)
		}
	}
}

func TestRedroidPublishesADBOnLoopbackOnly(t *testing.T) {
	c, err := NewRedroid(RedroidConfig{}).StartCommand("0", StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for i, a := range c.Args {
		if a == "-p" && !strings.HasPrefix(c.Args[i+1], "127.0.0.1:") {
			t.Fatalf("adb published beyond loopback: %q", c.Args[i+1])
		}
	}
}

func TestRedroidRejectsBadConfig(t *testing.T) {
	bad := []RedroidConfig{
		{Image: "redroid/redroid:14; rm -rf /"},
		{Image: "--privileged"},
		{Image: "Redroid/Upper"},
		{Width: -1},
		{Height: 99999},
		{DPI: 5},
		{GPUMode: "host;id"},
	}
	for _, cfg := range bad {
		if c, err := NewRedroid(cfg).StartCommand("0", StartOptions{}); err == nil {
			t.Errorf("config %+v accepted: %v", cfg, c.Argv())
		}
	}
	for _, img := range []string{"redroid/redroid:12.0.0_64only-latest", "ghcr.io:443/org/redroid:13", "redroid/redroid@sha256:" + strings.Repeat("a", 64)} {
		if _, err := NewRedroid(RedroidConfig{Image: img}).StartCommand("0", StartOptions{}); err != nil {
			t.Errorf("valid image %q rejected: %v", img, err)
		}
	}
}

func TestBinaryPathValidation(t *testing.T) {
	for _, p := range []string{"-rf", "mumu\ncli", "x\x00y"} {
		if _, err := NewLDPlayer(p).ListCommand(); err == nil {
			t.Errorf("binary path %q accepted", p)
		}
	}
	// Spaces are legitimate (app bundles / Program Files) because argv is not shell-split.
	if _, err := NewMuMuMac("/Applications/MuMuPlayer Pro.app/Contents/MacOS/mumu-cli").ListCommand(); err != nil {
		t.Fatal(err)
	}
}

func TestMuMuMacParseRealOutput(t *testing.T) {
	// Captured from MuMuPlayer Pro `mumu-cli info all`.
	out := []byte(`{
  "errcode" : 0,
  "message" : "",
  "return" : {
    "count" : 3,
    "results" : [
      {"bundle_path" : "\/Users\/x\/mumu_0.gmad", "index" : 0, "name" : "我的安卓", "state" : "stopped"},
      {"bundle_path" : "\/Users\/x\/mumu_1.gmad", "index" : 1, "name" : "我的安卓(1)", "state" : "stopped"},
      {"adb_port" : 26688, "bundle_path" : "\/Users\/x\/mumu_2.gmad", "index" : 2, "name" : "我的安卓(2)",
       "pid" : 36489, "state" : "running", "state_detail" : {"enableScreen" : true}}
    ]
  }
}`)
	devs, err := NewMuMuMac("").ParseList(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(devs) != 3 {
		t.Fatalf("got %d devices", len(devs))
	}
	if devs[0].ID != "mumu-0" || devs[0].Online || devs[0].ADBAddr != "" {
		t.Errorf("stopped instance: %+v", devs[0])
	}
	want := revlab.DeviceSummary{ID: "127.0.0.1:26688", Name: "我的安卓(2)", Kind: revlab.EmuMuMu,
		Platform: revlab.PlatformAndroid, ABI: "arm64-v8a", Online: true, ADBAddr: "127.0.0.1:26688"}
	if devs[2] != want {
		t.Errorf("running instance:\n got %+v\nwant %+v", devs[2], want)
	}

	if _, err := NewMuMuMac("").ParseList([]byte(`{"errcode":-1,"message":"no such device"}`)); err == nil ||
		!strings.Contains(err.Error(), "no such device") {
		t.Errorf("errcode not surfaced: %v", err)
	}
	if _, err := NewMuMuMac("").ParseList([]byte("Error: unknown")); err == nil {
		t.Error("non-JSON accepted")
	}
	if devs, err := NewMuMuMac("").ParseList([]byte(`{"errcode":0,"return":{"count":0,"results":[]}}`)); err != nil || len(devs) != 0 {
		t.Errorf("empty list: %v %v", devs, err)
	}
}

func TestMuMuWindowsParseBothShapes(t *testing.T) {
	single := []byte(`{"adb_host_ip":"127.0.0.1","adb_port":16384,"index":"0","is_android_started":true,"name":"MuMu安卓设备"}`)
	devs, err := NewMuMuWindows("").ParseList(single)
	if err != nil || len(devs) != 1 || devs[0].ADBAddr != "127.0.0.1:16384" || !devs[0].Online {
		t.Fatalf("single: %+v %v", devs, err)
	}

	multi := []byte(`{
		"1": {"index":"1","name":"B","is_android_started":false},
		"0": {"index":"0","name":"A","is_android_started":"true","adb_host_ip":"127.0.0.1","adb_port":"16384"},
		"10": {"index":10,"name":"K","is_android_started":0}
	}`)
	devs, err = NewMuMuWindows("").ParseList(multi)
	if err != nil {
		t.Fatal(err)
	}
	if len(devs) != 3 || devs[0].Name != "A" || devs[1].Name != "B" || devs[2].Name != "K" {
		t.Fatalf("order/len wrong: %+v", devs)
	}
	if devs[1].ADBAddr != "127.0.0.1:16416" || devs[1].Online {
		t.Errorf("fallback port for index 1: %+v", devs[1])
	}
	if devs[2].ADBAddr != "127.0.0.1:16704" {
		t.Errorf("fallback port for index 10: %+v", devs[2])
	}
	if _, err := NewMuMuWindows("").ParseList([]byte(`{"errcode":-200,"errmsg":"player not found"}`)); err == nil {
		t.Error("errcode not surfaced")
	}
	if _, err := NewMuMuWindows("").ParseList([]byte(`[1,2]`)); err == nil {
		t.Error("array accepted")
	}
}

func TestLDPlayerParseList2(t *testing.T) {
	out := []byte("0,雷电模拟器,1312,1442,1,10724,10812,1280,720,240\r\n" +
		"1,雷电模拟器-1,0,0,0,-1,-1,960,540,240\r\n" +
		"2,old,0,0,1,555,556\r\n" +
		"3,title,with,commas,0,0,1,7,8,1280,720,240\r\n\r\n")
	devs, err := NewLDPlayer("").ParseList(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(devs) != 4 {
		t.Fatalf("got %d: %+v", len(devs), devs)
	}
	checks := []struct {
		name, id, addr string
		online         bool
	}{
		{"雷电模拟器", "emulator-5554", "127.0.0.1:5555", true},
		{"雷电模拟器-1", "emulator-5556", "127.0.0.1:5557", false},
		{"old", "emulator-5558", "127.0.0.1:5559", true},
		{"title,with,commas", "emulator-5560", "127.0.0.1:5561", true},
	}
	for i, c := range checks {
		d := devs[i]
		if d.Name != c.name || d.ID != c.id || d.ADBAddr != c.addr || d.Online != c.online || d.Kind != revlab.EmuLDPlayer {
			t.Errorf("row %d: got %+v want %+v", i, d, c)
		}
	}
	if _, err := NewLDPlayer("").ParseList([]byte("garbage")); err == nil {
		t.Error("garbage accepted")
	}
	if _, err := NewLDPlayer("").ParseList([]byte("x,a,0,0,0,0,0")); err == nil {
		t.Error("non-numeric index accepted")
	}
}

func TestAVDParseListSkipsDiagnostics(t *testing.T) {
	out := []byte("INFO    | Storing crashdata in: /tmp/x\ng1_play\nn41probe\r\npixel_6\npixel_6_api35\n\n")
	devs, err := NewAVD(revlab.HostDarwin, "", "").ParseList(out)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, d := range devs {
		names = append(names, d.Name)
	}
	if !reflect.DeepEqual(names, []string{"g1_play", "n41probe", "pixel_6", "pixel_6_api35"}) {
		t.Fatalf("names=%v", names)
	}
}

func TestRedroidParseList(t *testing.T) {
	out := []byte("artex-redroid-0\trunning\nartex-redroid-2\texited\nsomeone-else\trunning\n")
	devs, err := NewRedroid(RedroidConfig{}).ParseList(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(devs) != 2 || !devs[0].Online || devs[0].ADBAddr != "127.0.0.1:5555" || devs[1].Online || devs[1].ADBAddr != "127.0.0.1:5557" {
		t.Fatalf("%+v", devs)
	}
	if _, err := NewRedroid(RedroidConfig{}).ParseList([]byte("no-tab-here")); err == nil {
		t.Error("malformed line accepted")
	}
}

func TestRegistry(t *testing.T) {
	r := DefaultRegistry(Paths{})
	kinds := func(os revlab.HostOS) []revlab.EmulatorKind {
		var ks []revlab.EmulatorKind
		for _, p := range r.ForOS(os) {
			ks = append(ks, p.Kind())
		}
		return ks
	}
	if got := kinds(revlab.HostDarwin); !reflect.DeepEqual(got, []revlab.EmulatorKind{revlab.EmuMuMu, revlab.EmuAVD}) {
		t.Errorf("darwin order %v", got)
	}
	if got := kinds(revlab.HostWindows); !reflect.DeepEqual(got, []revlab.EmulatorKind{revlab.EmuLDPlayer, revlab.EmuMuMu, revlab.EmuAVD}) {
		t.Errorf("windows order %v", got)
	}
	if got := kinds(revlab.HostLinux); !reflect.DeepEqual(got, []revlab.EmulatorKind{revlab.EmuRedroid, revlab.EmuAVD}) {
		t.Errorf("linux order %v", got)
	}
	p, ok := r.Get(revlab.HostWindows, revlab.EmuMuMu)
	if !ok {
		t.Fatal("windows mumu missing")
	}
	if _, isWin := p.(*MuMuWindows); !isWin {
		t.Errorf("windows mumu is %T", p)
	}
	if _, ok := r.Get(revlab.HostDarwin, revlab.EmuLDPlayer); ok {
		t.Error("ldplayer must not exist on darwin")
	}
	if err := r.Register(NewLDPlayer("")); err == nil {
		t.Error("duplicate registration accepted")
	}
	if err := r.Register(nil); err == nil {
		t.Error("nil registration accepted")
	}

	r2 := DefaultRegistry(Paths{LDConsole: `D:\LD\dnconsole.exe`})
	p, _ = r2.Get(revlab.HostWindows, revlab.EmuLDPlayer)
	if c, _ := p.ListCommand(); c.Path != `D:\LD\dnconsole.exe` {
		t.Errorf("path override ignored: %q", c.Path)
	}
}

func TestListWithFakeRunner(t *testing.T) {
	var seen Command
	run := func(_ context.Context, c Command) ([]byte, error) {
		seen = c
		return []byte("pixel_6\n"), nil
	}
	devs, err := List(context.Background(), NewAVD(revlab.HostDarwin, "/e", ""), run)
	if err != nil || len(devs) != 1 || seen.Path != "/e" {
		t.Fatalf("devs=%v err=%v seen=%v", devs, err, seen)
	}
	boom := errors.New("boom")
	if _, err := List(context.Background(), NewAVD(revlab.HostDarwin, "/e", ""), func(context.Context, Command) ([]byte, error) { return nil, boom }); !errors.Is(err, boom) {
		t.Fatalf("runner error lost: %v", err)
	}
}

// TestExecRunnerPassesMetacharactersLiterally proves argv is not shell-split:
// a script that echoes its args receives "a;b" and "$(id)" verbatim.
func TestExecRunnerPassesMetacharactersLiterally(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX shell script as the fake emulator CLI")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "pwned")
	script := filepath.Join(dir, "fake-cli")
	// printf each arg on its own line; never eval.
	if err := os.WriteFile(script, []byte("#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	payloads := []string{"a;touch " + marker, "$(touch " + marker + ")", "`touch " + marker + "`"}
	out, err := ExecRunner(context.Background(), Command{Path: script, Args: payloads})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n"); !reflect.DeepEqual(got, payloads) {
		t.Fatalf("args mangled: %q", got)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("payload was executed by a shell")
	}
	if _, err := ExecRunner(context.Background(), Command{Path: "-bad"}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("ExecRunner accepted bad path: %v", err)
	}
}

func TestCommandStringQuotesForAudit(t *testing.T) {
	c := Command{Path: "/Applications/MuMuPlayer Pro.app/Contents/MacOS/mumu-cli", Args: []string{"open", "2"}}
	if got := c.String(); got != `"/Applications/MuMuPlayer Pro.app/Contents/MacOS/mumu-cli" open 2` {
		t.Fatalf("String()=%s", got)
	}
}
