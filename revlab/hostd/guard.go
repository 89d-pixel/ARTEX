package hostd

import (
	"net"
	"net/http"
	"net/url"
	"strings"
)

// guardBrowser keeps web pages out of hostd.
//
// hostd listens on 127.0.0.1 by default, often without a token on a developer
// machine. Any page the operator visits could otherwise
//   - POST to http://127.0.0.1:9100/mcp with Content-Type text/plain (a
//     "simple" request, no CORS preflight) and drive frida/lldb/adb install,
//     or write files through /v1/workspace/sync;
//   - DNS-rebind its own hostname to 127.0.0.1 and read /v1/probe.
//
// Browsers always attach Origin to cross-origin and to POST requests, while
// hostd's real clients (ARTEX server, mcphttp, the desktop shell) never do, so
// an unexpected Origin is refused. Rebinding is caught by the Host header,
// which still carries the attacker's hostname; that check only runs without
// a token, because with one the browser cannot authenticate anyway.
func (s *Server) guardBrowser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if origin := r.Header.Get("Origin"); origin != "" && !s.originAllowed(origin) {
			writeJSONError(w, http.StatusForbidden,
				"cross-origin browser request refused (Origin "+origin+"); add it to REVLAB_HOSTD_ALLOWED_ORIGINS if this client is trusted")
			return
		}
		if s.cfg.Token == "" && !s.hostHeaderAllowed(r.Host) {
			writeJSONError(w, http.StatusForbidden,
				"unexpected Host header "+r.Host+" (DNS-rebinding protection for token-less hostd); set REVLAB_HOSTD_TOKEN or add the name to REVLAB_HOSTD_ALLOWED_HOSTS")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) originAllowed(origin string) bool {
	for _, o := range s.cfg.AllowedOrigins {
		if strings.EqualFold(strings.TrimRight(strings.TrimSpace(o), "/"), strings.TrimRight(origin, "/")) {
			return true
		}
	}
	return false
}

// hostHeaderAllowed accepts names an attacker cannot point at 127.0.0.1 from
// the outside: IP literals, localhost, the container-runtime host aliases, the
// configured endpoint's host and operator-listed names.
func (s *Server) hostHeaderAllowed(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host == "" {
		return true // HTTP/1.0 without Host; nothing a browser would send
	}
	if net.ParseIP(host) != nil {
		return true
	}
	switch host {
	case "localhost", "host.docker.internal", "host.containers.internal", "gateway.docker.internal":
		return true
	}
	if strings.HasSuffix(host, ".localhost") {
		return true // RFC 6761: always loopback, never resolved via DNS
	}
	if ep := strings.TrimSpace(s.cfg.Endpoint); ep != "" {
		if u, err := url.Parse(ep); err == nil && strings.EqualFold(u.Hostname(), host) {
			return true
		}
	}
	for _, h := range s.cfg.AllowedHosts {
		if strings.EqualFold(strings.TrimSpace(h), host) {
			return true
		}
	}
	return false
}
