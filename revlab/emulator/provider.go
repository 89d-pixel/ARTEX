// Package emulator builds and parses the CLI invocations that start, stop and
// enumerate Android emulators on a revlab-hostd node.
//
// Security model: every operation is expressed as a Command{Path, Args} argv
// that is executed with os/exec directly — never through `sh -c`, `cmd /c` or
// PowerShell. Instance identifiers and options are validated against strict
// allow-lists before they reach argv, so a value such as "0; rm -rf ~" or
// "--help" is rejected instead of being interpreted by a shell or by the
// emulator CLI's own option parser. Vendor "run arbitrary shell" passthroughs
// (dnconsole `adb --command`, MuMuManager `adb -c`) are intentionally not
// exposed; device-side commands go through hostd's own adb layer.
//
// The package only uses the Go stdlib.
package emulator

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/revlab"
)

// Command is one argv to execute without a shell.
type Command struct {
	Path string   `json:"path"`
	Args []string `json:"args"`
}

// Argv returns Path followed by Args.
func (c Command) Argv() []string {
	return append([]string{c.Path}, c.Args...)
}

// String renders the command for logs/audit only (quoted with strconv.Quote
// where needed). It is NOT meant to be fed back into a shell.
func (c Command) String() string {
	parts := make([]string, 0, len(c.Args)+1)
	for _, a := range c.Argv() {
		if a == "" || strings.ContainsAny(a, " \t\n\"'\\$`;&|<>()*?[]{}!#~") {
			a = strconv.Quote(a)
		}
		parts = append(parts, a)
	}
	return strings.Join(parts, " ")
}

// StartOptions are provider-independent launch knobs. Providers ignore what
// they cannot honour (documented per provider).
type StartOptions struct {
	// Headless asks for no emulator window (AVD -no-window). The screen is
	// still streamed through hostd's scrcpy/screencap pipeline.
	Headless bool
	// HTTPProxy is "host:port" for the traffic recorder, e.g. "10.0.2.2:8788".
	HTTPProxy string
	// WritableSystem allows pushing the mitm CA into /system (AVD -writable-system).
	WritableSystem bool
}

// Provider drives one emulator product on one host OS.
type Provider interface {
	Kind() revlab.EmulatorKind
	HostOS() revlab.HostOS
	// ListCommand enumerates instances; feed its stdout to ParseList.
	ListCommand() (Command, error)
	ParseList(stdout []byte) ([]revlab.DeviceSummary, error)
	StartCommand(instance string, opts StartOptions) (Command, error)
	StopCommand(instance string) (Command, error)
}

// Runner executes a Command and returns stdout. Injected so tests and hostd's
// sandboxed executor can replace os/exec.
type Runner func(ctx context.Context, c Command) ([]byte, error)

// ExecRunner runs c via os/exec with no shell in between.
func ExecRunner(ctx context.Context, c Command) ([]byte, error) {
	if err := validateBinary(c.Path); err != nil {
		return nil, err
	}
	out, err := exec.CommandContext(ctx, c.Path, c.Args...).Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && len(ee.Stderr) > 0 {
			return out, fmt.Errorf("%s: %w: %s", c.String(), err, strings.TrimSpace(string(ee.Stderr)))
		}
		return out, fmt.Errorf("%s: %w", c.String(), err)
	}
	return out, nil
}

// List runs p's list command through run and parses the result.
func List(ctx context.Context, p Provider, run Runner) ([]revlab.DeviceSummary, error) {
	c, err := p.ListCommand()
	if err != nil {
		return nil, err
	}
	out, err := run(ctx, c)
	if err != nil {
		return nil, err
	}
	return p.ParseList(out)
}

// ---------- validation ----------

// ErrInvalidArgument is wrapped by every validation failure.
var ErrInvalidArgument = errors.New("emulator: invalid argument")

func invalid(field, value, rule string) error {
	return fmt.Errorf("%w: %s %q %s", ErrInvalidArgument, field, value, rule)
}

var (
	reIndex    = regexp.MustCompile(`^[0-9]{1,4}$`)
	reAVDName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	reHostname = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*$`)
	// Docker reference: [registry[:port]/]repo[/repo...][:tag][@sha256:digest]
	reImage = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]*[a-z0-9])?(:[0-9]{1,5})?(/[a-z0-9]([a-z0-9._-]*[a-z0-9])?)*(:[A-Za-z0-9_][A-Za-z0-9._-]{0,127})?(@sha256:[a-f0-9]{64})?$`)
)

// validateIndex accepts a numeric instance index (MuMu / LDPlayer / redroid).
// Rejects "all" and comma lists on purpose: start/stop act on one instance.
func validateIndex(s string) (int, error) {
	if !reIndex.MatchString(s) {
		return 0, invalid("instance index", s, "must be 1-4 decimal digits (e.g. \"0\")")
	}
	n, _ := strconv.Atoi(s)
	return n, nil
}

func validateAVDName(s string) error {
	if !reAVDName.MatchString(s) {
		return invalid("AVD name", s, "must match [A-Za-z0-9][A-Za-z0-9._-]* (see `emulator -list-avds`)")
	}
	return nil
}

// validateHostPort accepts "host:port" where host is an IP or DNS name.
func validateHostPort(s string) (string, error) {
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return "", invalid("proxy", s, "must be host:port (e.g. 10.0.2.2:8788)")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", invalid("proxy port", portStr, "must be 1-65535")
	}
	if net.ParseIP(host) == nil && !reHostname.MatchString(host) {
		return "", invalid("proxy host", host, "must be an IP or DNS hostname")
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

// validateBinary guards Command.Path: it may contain spaces (macOS app
// bundles, "Program Files"), but no control characters and no leading '-'.
func validateBinary(p string) error {
	if p == "" {
		return invalid("binary path", p, "is empty")
	}
	if strings.HasPrefix(p, "-") {
		return invalid("binary path", p, "must not start with '-'")
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return invalid("binary path", p, "must not contain control characters")
		}
	}
	return nil
}

func cmd(path string, args ...string) (Command, error) {
	if err := validateBinary(path); err != nil {
		return Command{}, err
	}
	return Command{Path: path, Args: args}, nil
}

// ---------- registry ----------

type registryKey struct {
	os   revlab.HostOS
	kind revlab.EmulatorKind
}

// Registry holds providers per (host OS, emulator kind) in preference order.
type Registry struct {
	mu    sync.RWMutex
	byKey map[registryKey]Provider
	order []registryKey
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{byKey: make(map[registryKey]Provider)}
}

// Register adds p. Registration order is preference order within an OS.
func (r *Registry) Register(p Provider) error {
	if p == nil {
		return errors.New("emulator: Register(nil)")
	}
	k := registryKey{p.HostOS(), p.Kind()}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.byKey[k]; dup {
		return fmt.Errorf("emulator: provider %s/%s already registered", k.os, k.kind)
	}
	r.byKey[k] = p
	r.order = append(r.order, k)
	return nil
}

// Get returns the provider for kind on os.
func (r *Registry) Get(os revlab.HostOS, kind revlab.EmulatorKind) (Provider, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.byKey[registryKey{os, kind}]
	return p, ok
}

// ForOS lists providers for os, most preferred first.
func (r *Registry) ForOS(os revlab.HostOS) []Provider {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []Provider
	for _, k := range r.order {
		if k.os == os {
			out = append(out, r.byKey[k])
		}
	}
	return out
}

// Paths overrides binary locations (normally filled from hostd's probe).
// Empty fields fall back to each provider's default.
type Paths struct {
	MuMuCLIMac       string // mumu-cli inside MuMuPlayer Pro.app
	MuMuManagerWin   string // MuMuManager.exe (MuMu 12)
	LDConsole        string // dnconsole.exe
	AVDEmulator      string // <sdk>/emulator/emulator[.exe]
	ADB              string // adb[.exe], used to stop AVDs
	ContainerRuntime string // docker or podman for redroid
}

// DefaultRegistry wires every built-in provider in the preference order used
// by host selection (REVLAB-DESIGN.md §3):
//
//	darwin:  mumu → avd
//	windows: ldplayer → mumu → avd
//	linux:   redroid → avd
func DefaultRegistry(p Paths) *Registry {
	r := NewRegistry()
	for _, prov := range []Provider{
		NewMuMuMac(p.MuMuCLIMac),
		NewAVD(revlab.HostDarwin, p.AVDEmulator, p.ADB),
		NewLDPlayer(p.LDConsole),
		NewMuMuWindows(p.MuMuManagerWin),
		NewAVD(revlab.HostWindows, p.AVDEmulator, p.ADB),
		NewRedroid(RedroidConfig{Runtime: p.ContainerRuntime}),
		NewAVD(revlab.HostLinux, p.AVDEmulator, p.ADB),
	} {
		// Built-ins have distinct keys; a failure here is a programming error.
		if err := r.Register(prov); err != nil {
			panic(err)
		}
	}
	return r
}
