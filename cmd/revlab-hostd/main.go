// Command revlab-hostd runs the cross-platform ARTEX RevLab host bridge daemon
// (macOS arm64, Windows amd64, Linux amd64). It probes local RE tools and
// emulators/devices, serves a bearer-authenticated REST API + async SSE screen
// stream, and exposes a Streamable HTTP MCP endpoint at /mcp.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/revlab/hostd"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == hostd.NativeCheckArg {
		if err := hostd.NativeFixtureMain(); err != nil {
			os.Exit(1)
		}
		return
	}
	var (
		listen        = flag.String("listen", envOr("REVLAB_HOSTD_LISTEN", "127.0.0.1:9100"), "HTTP listen address")
		token         = flag.String("token", os.Getenv("REVLAB_HOSTD_TOKEN"), "Bearer token required on every API and /mcp request")
		endpoint      = flag.String("endpoint", os.Getenv("REVLAB_HOSTD_ENDPOINT"), "Base URL ARTEX should use to reach this hostd (default: derived from -listen); required when listening on all interfaces")
		workspaceRoot = flag.String("workspace-root", envOr("REVLAB_WORKSPACE_ROOT", "./data/tasks"), "Task workspace root directory")
		toolsConfig   = flag.String("tools-config", os.Getenv("REVLAB_TOOLS_CONFIG"), "Tool configuration file (default: <workspace-root>/tools.json)")
		hostID        = flag.String("host-id", os.Getenv("REVLAB_HOST_ID"), "Optional stable host identifier")
		hostName      = flag.String("host-name", os.Getenv("REVLAB_HOST_NAME"), "Optional human display name")
		registerURL   = flag.String("register-url", os.Getenv("REVLAB_REGISTER_URL"), "Optional ARTEX server heartbeat URL (…/api/revlab/hosts/heartbeat)")
		registerToken = flag.String("register-token", os.Getenv("REVLAB_REGISTER_TOKEN"), "ARTEX session/API token sent with heartbeats (never the hostd -token)")
		allowOrigins  = flag.String("allowed-origins", os.Getenv("REVLAB_HOSTD_ALLOWED_ORIGINS"), "Comma-separated browser Origins allowed to call hostd (default: none)")
		allowHosts    = flag.String("allowed-hosts", os.Getenv("REVLAB_HOSTD_ALLOWED_HOSTS"), "Comma-separated extra Host header names accepted when no token is set")
		insecure      = flag.Bool("insecure-no-auth", envBool("REVLAB_HOSTD_INSECURE_NO_AUTH"), "Allow listening on a non-loopback address without -token (anyone on the network can drive adb/frida/lldb)")
		probeOnly     = flag.Bool("probe-only", false, "Probe local RE tools/devices, print JSON, and exit")
	)
	flag.Parse()

	cfg := hostd.Config{
		OwnedNativeCheck: true,
		HostID:           *hostID,
		HostName:         *hostName,
		ListenAddr:       *listen,
		Endpoint:         strings.TrimSpace(*endpoint),
		Token:            *token,
		WorkspaceRoot:    *workspaceRoot,
		ToolsConfigPath:  *toolsConfig,
		RegisterURL:      *registerURL,
		AllowedOrigins:   splitList(*allowOrigins),
		AllowedHosts:     splitList(*allowHosts),
	}

	if *probeOnly {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		res := hostd.Probe(ctx, cfg)
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			log.Fatalf("encode probe result: %v", err)
		}
		return
	}

	if err := checkListenSecurity(cfg.ListenAddr, cfg.Token, *insecure); err != nil {
		log.Fatalf("[revlab-hostd] %v", err)
	}
	if cfg.Token == "" {
		log.Printf("[revlab-hostd] WARNING: no -token set; only loopback clients with an IP/localhost Host header are served")
	}
	if cfg.Endpoint == "" && listensOnAllInterfaces(cfg.ListenAddr) {
		log.Printf("[revlab-hostd] WARNING: listening on all interfaces without -endpoint; heartbeats will advertise an unusable address (set -endpoint http://<lan-ip>:<port>)")
	}

	srv, err := hostd.NewServer(cfg)
	if err != nil {
		log.Fatalf("init revlab-hostd: %v", err)
	}
	defer srv.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if parentPID := parseParentPID(os.Getenv("REVLAB_PARENT_PID")); parentPID > 1 {
		go watchParentPID(ctx, stop, parentPID)
	}

	if u := strings.TrimSpace(*registerURL); u != "" {
		if strings.TrimSpace(*registerToken) == "" {
			log.Printf("[revlab-hostd] WARNING: -register-url set without -register-token; ARTEX will reject heartbeats with 401")
		}
		go runHeartbeat(ctx, srv, u, strings.TrimSpace(*registerToken))
	}

	httpSrv := &http.Server{
		BaseContext:       func(net.Listener) context.Context { return ctx },
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		// No ReadTimeout/WriteTimeout: the SSE screen stream is long-lived
		// and /v1/workspace/upload streams large APKs. Idle keep-alive
		// connections are still reclaimed.
		IdleTimeout:    2 * time.Minute,
		MaxHeaderBytes: 64 << 10,
	}

	errCh := make(chan error, 1)
	go func() {
		snap := srv.Snapshot()
		log.Printf("[revlab-hostd] listening on http://%s (host=%s os=%s/%s tools=%d devices=%d)",
			cfg.ListenAddr, snap.Host.ID, snap.Host.OS, snap.Host.Arch, len(snap.Host.Tools), len(snap.Devices))
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		log.Printf("[revlab-hostd] shutting down...")
		shutdownHostdServer(httpSrv, srv, 5*time.Second)
	case err := <-errCh:
		srv.Close()
		if err != nil {
			log.Fatalf("[revlab-hostd] server error: %v", err)
		}
	}
}

func shutdownHostdServer(httpSrv *http.Server, hostdServer interface{ Close() }, timeout time.Duration) {
	if httpSrv != nil {
		shCtx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		_ = httpSrv.Shutdown(shCtx)
	}
	if hostdServer != nil {
		hostdServer.Close()
	}
}

// checkListenSecurity refuses the one configuration that hands the host to
// the network: a non-loopback listener without a token. Every route then
// lets anyone reachable install APKs, inject Frida and run lldb on this host.
func checkListenSecurity(listen, token string, insecureNoAuth bool) error {
	if strings.TrimSpace(token) != "" || insecureNoAuth {
		return nil
	}
	if isLoopbackListen(listen) {
		return nil
	}
	return fmt.Errorf("refusing to listen on %q without a token: anyone who can reach it could drive adb/frida/lldb on this host. "+
		"Set -token / REVLAB_HOSTD_TOKEN (and ARTEX_REVLAB_HOSTD_TOKEN on the server), listen on 127.0.0.1, "+
		"or pass -insecure-no-auth if the network is isolated", listen)
}

func isLoopbackListen(listen string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(listen))
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

func listensOnAllInterfaces(listen string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(listen))
	if err != nil {
		return false
	}
	if host == "" {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsUnspecified()
}

// runHeartbeat registers this host with ARTEX every 30s. It authenticates
// with the ARTEX token, not the hostd token: the heartbeat URL is a different
// service, and sending hostd's own secret there would hand it to whoever
// runs (or intercepts) that URL.
func runHeartbeat(ctx context.Context, srv *hostd.Server, url, registerToken string) {
	client := &http.Client{Timeout: 8 * time.Second}
	send := func() {
		snap := srv.Snapshot()
		body, err := json.Marshal(snap.Host)
		if err != nil {
			log.Printf("[revlab-hostd] heartbeat: marshal host: %v", err)
			return
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			log.Printf("[revlab-hostd] heartbeat: %v", err)
			return
		}
		req.Header.Set("Content-Type", "application/json")
		if registerToken != "" {
			req.Header.Set("Authorization", "Bearer "+registerToken)
		}
		resp, err := client.Do(req)
		if err != nil {
			log.Printf("[revlab-hostd] heartbeat error: %v", err)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 300 {
			msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			log.Printf("[revlab-hostd] heartbeat rejected by %s: HTTP %d %s", url, resp.StatusCode, strings.TrimSpace(string(msg)))
		}
	}

	send()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			send()
		}
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string) bool {
	v := strings.TrimSpace(os.Getenv(key))
	return v == "1" || strings.EqualFold(v, "true")
}

func splitList(raw string) []string {
	var out []string
	for _, item := range strings.Split(raw, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

func parseParentPID(raw string) int {
	pid, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || pid <= 1 {
		return 0
	}
	return pid
}

// watchParentPID exits revlab-hostd if the launching desktop process dies
// unexpectedly (e.g. SIGKILL / crash), avoiding orphaned hostd processes holding
// the listen port.
func watchParentPID(ctx context.Context, stop context.CancelFunc, parentPID int) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !isParentProcessAlive(parentPID) {
				log.Printf("[revlab-hostd] parent process (pid=%d) is gone; shutting down", parentPID)
				stop()
				return
			}
		}
	}
}

func isParentProcessAlive(parentPID int) bool {
	if runtime.GOOS != "windows" {
		if os.Getppid() == 1 {
			return false
		}
		proc, err := os.FindProcess(parentPID)
		if err != nil {
			return false
		}
		err = proc.Signal(syscall.Signal(0))
		if err != nil && !errors.Is(err, syscall.EPERM) {
			return false
		}
		return true
	}
	// On Windows, os.FindProcess calls OpenProcess and fails once the PID exits.
	proc, err := os.FindProcess(parentPID)
	if err != nil {
		return false
	}
	_ = proc.Release()
	return true
}
