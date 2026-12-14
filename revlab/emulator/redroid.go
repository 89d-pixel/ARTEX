package emulator

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/revlab"
)

const (
	// DefaultRedroidImage: arm64 hosts pull the matching manifest automatically.
	DefaultRedroidImage = "redroid/redroid:14.0.0_64only-latest"
	// redroidLabel marks containers this provider owns so List/Stop never
	// touch unrelated containers.
	redroidLabel     = "artex.revlab.kind=redroid"
	redroidNameBase  = "artex-redroid-"
	redroidADBBase   = 5555
	redroidMaxWidth  = 4096
	redroidMaxHeight = 4096
)

// RedroidConfig configures the Linux container provider.
type RedroidConfig struct {
	Runtime string // "docker" (default) or "podman"
	Image   string
	Width   int // default 720
	Height  int // default 1280
	DPI     int // default 320
	// GPUMode: "guest" (swiftshader, works everywhere; default), "host", "auto".
	GPUMode string
}

// Redroid runs Android in a Linux container (requires binder/ashmem modules).
//
//	list:  docker ps -a --filter label=artex.revlab.kind=redroid --format {{.Names}}\t{{.State}}
//	start: docker run -d --privileged --name artex-redroid-<n> --label ... -p 127.0.0.1:<5555+n>:5555 <image> androidboot.redroid_*=...
//	stop:  docker rm -f artex-redroid-<n>
//
// adb is published on 127.0.0.1 only: redroid's adbd is unauthenticated root,
// exposing it on 0.0.0.0 would hand the device to anyone on the LAN.
type Redroid struct{ cfg RedroidConfig }

// NewRedroid applies defaults to cfg.
func NewRedroid(cfg RedroidConfig) *Redroid {
	if cfg.Runtime == "" {
		cfg.Runtime = "docker"
	}
	if cfg.Image == "" {
		cfg.Image = DefaultRedroidImage
	}
	if cfg.Width == 0 {
		cfg.Width = 720
	}
	if cfg.Height == 0 {
		cfg.Height = 1280
	}
	if cfg.DPI == 0 {
		cfg.DPI = 320
	}
	if cfg.GPUMode == "" {
		cfg.GPUMode = "guest"
	}
	return &Redroid{cfg: cfg}
}

func (r *Redroid) Kind() revlab.EmulatorKind { return revlab.EmuRedroid }
func (r *Redroid) HostOS() revlab.HostOS     { return revlab.HostLinux }

func (r *Redroid) ListCommand() (Command, error) {
	return cmd(r.cfg.Runtime, "ps", "-a", "--filter", "label="+redroidLabel, "--format", "{{.Names}}\t{{.State}}")
}

func (r *Redroid) validateConfig() error {
	if !reImage.MatchString(r.cfg.Image) {
		return invalid("redroid image", r.cfg.Image, "must be a docker reference like redroid/redroid:14.0.0_64only-latest")
	}
	if r.cfg.Width < 1 || r.cfg.Width > redroidMaxWidth || r.cfg.Height < 1 || r.cfg.Height > redroidMaxHeight {
		return invalid("redroid size", fmt.Sprintf("%dx%d", r.cfg.Width, r.cfg.Height), fmt.Sprintf("must be within 1..%d x 1..%d", redroidMaxWidth, redroidMaxHeight))
	}
	if r.cfg.DPI < 72 || r.cfg.DPI > 960 {
		return invalid("redroid dpi", strconv.Itoa(r.cfg.DPI), "must be 72-960")
	}
	switch r.cfg.GPUMode {
	case "guest", "host", "auto":
	default:
		return invalid("redroid gpu mode", r.cfg.GPUMode, "must be guest, host or auto")
	}
	return nil
}

// StartCommand runs container index `instance`. Headless is implicit
// (containers have no window). HTTPProxy is validated but applied after boot by
// hostd's POST /v1/devices/{id}/proxy (adb `settings put global http_proxy`),
// the same path MuMu/LDPlayer use — redroid has no documented boot-time proxy flag.
func (r *Redroid) StartCommand(instance string, opts StartOptions) (Command, error) {
	idx, err := validateIndex(instance)
	if err != nil {
		return Command{}, err
	}
	if err := r.validateConfig(); err != nil {
		return Command{}, err
	}
	port := redroidADBBase + idx
	if port > 65535 {
		return Command{}, invalid("instance index", instance, "maps to an adb port above 65535")
	}
	args := []string{
		"run", "-d", "--privileged",
		"--name", redroidNameBase + instance,
		"--label", redroidLabel,
		"--label", "artex.revlab.adb_port=" + strconv.Itoa(port),
		"-p", "127.0.0.1:" + strconv.Itoa(port) + ":5555",
		r.cfg.Image,
		"androidboot.redroid_width=" + strconv.Itoa(r.cfg.Width),
		"androidboot.redroid_height=" + strconv.Itoa(r.cfg.Height),
		"androidboot.redroid_dpi=" + strconv.Itoa(r.cfg.DPI),
		"androidboot.redroid_gpu_mode=" + r.cfg.GPUMode,
	}
	if opts.HTTPProxy != "" {
		// Validate anyway so a bad value fails here rather than later in hostd.
		if _, err := validateHostPort(opts.HTTPProxy); err != nil {
			return Command{}, err
		}
	}
	return cmd(r.cfg.Runtime, args...)
}

// StopCommand removes container index `instance` (state is disposable by design).
func (r *Redroid) StopCommand(instance string) (Command, error) {
	if _, err := validateIndex(instance); err != nil {
		return Command{}, err
	}
	return cmd(r.cfg.Runtime, "rm", "-f", redroidNameBase+instance)
}

// ParseList parses "name\tstate" lines from ListCommand.
func (r *Redroid) ParseList(stdout []byte) ([]revlab.DeviceSummary, error) {
	var out []revlab.DeviceSummary
	for lineNo, line := range strings.Split(strings.ReplaceAll(string(stdout), "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, state, ok := strings.Cut(line, "\t")
		if !ok {
			return nil, fmt.Errorf("%s ps line %d: want \"name<TAB>state\", got %q", r.cfg.Runtime, lineNo+1, line)
		}
		idxStr := strings.TrimPrefix(name, redroidNameBase)
		idx, err := validateIndex(idxStr)
		if err != nil || idxStr == name {
			continue // labelled by someone else with a foreign name; not ours to manage
		}
		addr := "127.0.0.1:" + strconv.Itoa(redroidADBBase+idx)
		out = append(out, revlab.DeviceSummary{
			ID:       addr,
			Name:     name,
			Kind:     revlab.EmuRedroid,
			Platform: revlab.PlatformAndroid,
			Online:   strings.EqualFold(strings.TrimSpace(state), "running"),
			ADBAddr:  addr,
		})
	}
	return out, nil
}
