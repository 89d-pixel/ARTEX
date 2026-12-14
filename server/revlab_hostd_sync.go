package server

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	revlabHostdAutoSyncMaxBytes  = revlabMaxUploadBytes // 256 MiB
	revlabHostdAutoSyncTimeout   = 2 * time.Minute
	revlabHostdSyncCacheMaxItems = 2048
)

var (
	revlabHostdArtifactExactTools = map[string]bool{
		"revlab_static_triage":   true,
		"revlab_ida_analyze":     true,
		"revlab_ghidra_analyze":  true,
		"revlab_neverd_analyze":  true,
		"revlab_deobf_run":       true,
		"revlab_emulate_unicorn": true,
		"revlab_device_exec":     true,
		"revlab_frida_run":       true,
		"revlab_dbg_exec":        true,
		"revlab_custom_tool_run": true,
	}

	revlabHostdArtifactToolPrefixes = []string{
		"revlab_neverd_",
		"revlab_ghidra_",
		"revlab_ida_",
		"revlab_r2_",
		"revlab_jadx_",
		"revlab_apktool_",
	}

	revlabHostdArtifactPathFields = []string{
		"rel_path",
		"script_rel_path",
		"script",
		"file_path",
		"binary_path",
		"apk_path",
		"path",
	}
)

type revlabSyncedArtifactKey struct {
	baseURL string
	taskID  string
	relPath string
}

type revlabSyncedArtifactMeta struct {
	size    int64
	modNano int64
	sha256  string
}

type revlabSyncInflight struct {
	done chan struct{}
	err  error
}

// revlabHostdArtifactSyncer automatically syncs task-workspace artifacts (such
// as unpacked .so binaries or Frida scripts created inside a worker container)
// to revlab-hostd's /v1/workspace/upload endpoint before forwarding hostd MCP
// tool calls. A lightweight size+mtime cache avoids redundant uploads on repeat
// calls to the same file, and per-key singleflight deduplicates concurrent uploads.
type revlabHostdArtifactSyncer struct {
	dataDir          string
	fallbackAuth     func(*url.URL) (string, error)
	validateEndpoint func(string) (string, error)
	maxBytes         int64

	mu             sync.Mutex
	cache          map[revlabSyncedArtifactKey]revlabSyncedArtifactMeta
	inflight       map[revlabSyncedArtifactKey]*revlabSyncInflight
	client         *http.Client
	insecureClient *http.Client
}

func newRevlabHostdArtifactSyncerWithGuards(
	dataDir string,
	fallbackAuth func(*url.URL) (string, error),
	dialControl func(network, address string, c syscall.RawConn) error,
	validateEndpoint func(string) (string, error),
) *revlabHostdArtifactSyncer {
	if dialControl == nil {
		defaultSvc := &revlabService{}
		dialControl = defaultSvc.dialControl
	}
	if validateEndpoint == nil {
		defaultSvc := &revlabService{}
		validateEndpoint = defaultSvc.validateHostdEndpoint
	}
	mkClient := func(insecure bool) *http.Client {
		tr := &http.Transport{
			Proxy: nil, // hostd traffic stays direct, matching revlab_routes.go
			DialContext: (&net.Dialer{
				Timeout:   15 * time.Second,
				KeepAlive: 30 * time.Second,
				Control:   dialControl,
			}).DialContext,
			ResponseHeaderTimeout: 30 * time.Second,
		}
		if insecure {
			tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // mirrors MCP row's explicit insecure flag
		}
		return &http.Client{
			Transport: tr,
			Timeout:   revlabHostdAutoSyncTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return &revlabHostdArtifactSyncer{
		dataDir:          strings.TrimSpace(dataDir),
		fallbackAuth:     fallbackAuth,
		validateEndpoint: validateEndpoint,
		maxBytes:         revlabHostdAutoSyncMaxBytes,
		cache:            make(map[revlabSyncedArtifactKey]revlabSyncedArtifactMeta),
		inflight:         make(map[revlabSyncedArtifactKey]*revlabSyncInflight),
		client:           mkClient(false),
		insecureClient:   mkClient(true),
	}
}

func newRevlabHostdArtifactSyncer(dataDir string, fallbackAuth func(*url.URL) (string, error)) *revlabHostdArtifactSyncer {
	return newRevlabHostdArtifactSyncerWithGuards(dataDir, fallbackAuth, nil, nil)
}

func (s *Server) revlabHostdSyncer(dataDir string) *revlabHostdArtifactSyncer {
	dir := strings.TrimSpace(dataDir)
	if dir == "" && s != nil && s.m != nil {
		dir = s.m.dir
	}
	var (
		dialControl      func(network, address string, c syscall.RawConn) error
		validateEndpoint func(string) (string, error)
	)
	if s != nil {
		svc := s.revlabSvc()
		if svc != nil {
			dialControl = svc.dialControl
			validateEndpoint = svc.validateHostdEndpoint
		}
	}
	return newRevlabHostdArtifactSyncerWithGuards(dir, func(u *url.URL) (string, error) {
		if s == nil {
			return "", nil
		}
		svc := s.revlabSvc()
		if svc == nil {
			return "", nil
		}
		return svc.hostdAuthorization(u)
	}, dialControl, validateEndpoint)
}

// isRevlabHostdArtifactTool reports whether a tool exposed by an HTTP/SSE MCP
// server is a revlab-hostd workspace-file tool whose path arguments should be
// normalized and auto-synced from ARTEX's task data directory.
func isRevlabHostdArtifactTool(m *db.MCPServer, fullToolName string) bool {
	if m == nil || strings.TrimSpace(m.URL) == "" {
		return false
	}
	if m.Transport != "http" && m.Transport != "sse" {
		return false
	}
	bare := fullToolName
	prefix := "mcp__" + m.Name + "__"
	if strings.HasPrefix(bare, prefix) {
		bare = strings.TrimPrefix(bare, prefix)
	}
	if revlabHostdArtifactExactTools[bare] {
		return true
	}
	for _, p := range revlabHostdArtifactToolPrefixes {
		if strings.HasPrefix(bare, p) {
			return true
		}
	}
	return false
}

// revlabHostdBaseURLFromMCP derives the revlab-hostd REST base URL from its
// Streamable HTTP MCP URL (e.g. "http://host.docker.internal:9100/mcp" ->
// "http://host.docker.internal:9100").
func revlabHostdBaseURLFromMCP(mcpURL string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(mcpURL))
	if err != nil {
		return "", fmt.Errorf("invalid hostd MCP URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Hostname() == "" {
		return "", fmt.Errorf("invalid hostd MCP URL %q: must be http or https with a host", mcpURL)
	}
	u.Scheme = scheme
	u.RawQuery = ""
	u.Fragment = ""
	p := strings.TrimRight(u.Path, "/")
	switch {
	case strings.HasSuffix(p, "/mcp"):
		p = strings.TrimSuffix(p, "/mcp")
	case strings.HasSuffix(p, "/sse"):
		p = strings.TrimSuffix(p, "/sse")
	}
	u.Path = strings.TrimRight(p, "/")
	return strings.TrimRight(u.String(), "/"), nil
}

// normalizeRevlabTaskRelPath strips allowed task-root prefixes (/workspace/,
// /app/data/tasks/<taskID>/, <dataDir>/tasks/<taskID>/, ./) and rejects any
// traversal (".."), NUL byte, drive-letter, or absolute path escaping the task
// workspace.
func normalizeRevlabTaskRelPath(raw, taskID, dataDir string) (string, error) {
	s := strings.ReplaceAll(strings.TrimSpace(raw), `\`, "/")
	if s == "" || len(s) > 512 || strings.ContainsRune(s, 0) {
		return "", errors.New("rel_path must be a non-empty relative path inside the task workspace")
	}
	// Reject any raw ".." segment before stripping prefixes so inputs like
	// "/workspace/../../etc/passwd" or "a/../../etc/passwd" are always blocked.
	for _, seg := range strings.Split(s, "/") {
		if seg == ".." {
			return "", fmt.Errorf("rel_path %q contains forbidden '..' traversal", raw)
		}
	}
	if len(s) >= 2 && s[1] == ':' {
		return "", fmt.Errorf("rel_path %q must not contain a drive letter", raw)
	}

	prefixes := []string{"/workspace/"}
	if taskID != "" {
		prefixes = append(prefixes, "/app/data/tasks/"+taskID+"/")
		if dataDir != "" {
			cleanData := strings.TrimRight(filepath.ToSlash(filepath.Clean(dataDir)), "/")
			if cleanData != "" {
				prefixes = append(prefixes, cleanData+"/tasks/"+taskID+"/")
			}
			if realData, err := filepath.EvalSymlinks(dataDir); err == nil {
				cleanReal := strings.TrimRight(filepath.ToSlash(filepath.Clean(realData)), "/")
				if cleanReal != "" && cleanReal != cleanData {
					prefixes = append(prefixes, cleanReal+"/tasks/"+taskID+"/")
				}
			}
		}
	}
	for _, pref := range prefixes {
		if strings.HasPrefix(s, pref) {
			s = strings.TrimPrefix(s, pref)
			break
		}
	}
	for strings.HasPrefix(s, "./") {
		s = strings.TrimPrefix(s, "./")
	}
	if strings.HasPrefix(s, "/") {
		return "", fmt.Errorf("rel_path %q must be relative to the task workspace (absolute path outside workspace)", raw)
	}
	cleaned := path.Clean(s)
	if cleaned == "" || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("rel_path %q escapes task workspace", raw)
	}
	if !filepath.IsLocal(filepath.FromSlash(cleaned)) {
		return "", fmt.Errorf("rel_path %q is not a valid local workspace path", raw)
	}
	return cleaned, nil
}

// resolveLocalTaskArtifact resolves a normalized relPath inside
// <dataDir>/tasks/<taskID>, rejecting symlinks and escapes outside the task
// directory. If the file does not exist at task root and intentID > 0, it also
// checks i<intentID>/<relPath>. Returns found=false when the file does not
// exist locally (e.g. a file generated on hostd itself).
func (syncer *revlabHostdArtifactSyncer) resolveLocalTaskArtifact(taskID string, intentID int64, cleanRel string) (localPath, resolvedRel string, info os.FileInfo, found bool, err error) {
	if syncer == nil || syncer.dataDir == "" {
		return "", cleanRel, nil, false, nil
	}
	taskNum, parseErr := strconv.ParseInt(taskID, 10, 64)
	if parseErr != nil || taskNum <= 0 {
		return "", cleanRel, nil, false, nil
	}
	taskRoot := filepath.Join(syncer.dataDir, "tasks", strconv.FormatInt(taskNum, 10))
	if _, rootErr := os.Stat(taskRoot); errors.Is(rootErr, os.ErrNotExist) {
		return "", cleanRel, nil, false, nil
	}

	candidates := []string{cleanRel}
	if intentID > 0 {
		intentPrefix := fmt.Sprintf("i%d/", intentID)
		if !strings.HasPrefix(cleanRel, intentPrefix) {
			candidates = append(candidates, intentPrefix+cleanRel)
		}
	}

	var matchedRel, matchedFull string
	var matchedInfo os.FileInfo
	for _, cand := range candidates {
		full := filepath.Join(taskRoot, filepath.FromSlash(cand))
		st, stErr := os.Lstat(full)
		if stErr != nil {
			if errors.Is(stErr, os.ErrNotExist) {
				continue
			}
			return "", cleanRel, nil, false, fmt.Errorf("stat workspace artifact %q: %w", cand, stErr)
		}
		matchedRel, matchedFull, matchedInfo = cand, full, st
		break
	}
	// Fallback: if not found at task root or current intent, scan sibling i*/<rel>
	// directories across intents. If multiple intents contain files with different
	// SHA-256 hashes, fail explicitly instead of guessing.
	if matchedFull == "" {
		entries, readErr := os.ReadDir(taskRoot)
		if readErr == nil {
			type intentMatch struct {
				rel  string
				full string
				info os.FileInfo
				sha  string
			}
			var intentDirs []string
			for _, ent := range entries {
				name := ent.Name()
				if !ent.IsDir() || len(name) < 2 || name[0] != 'i' || !isNumeric(name[1:]) {
					continue
				}
				if intentID > 0 && name == fmt.Sprintf("i%d", intentID) {
					continue
				}
				intentDirs = append(intentDirs, name)
			}
			sort.Strings(intentDirs)
			var matches []intentMatch
			for _, dirName := range intentDirs {
				candRel := dirName + "/" + cleanRel
				full := filepath.Join(taskRoot, filepath.FromSlash(candRel))
				st, stErr := os.Lstat(full)
				if stErr != nil {
					continue
				}
				if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
					continue
				}
				f, finfo, openErr := revlabOpenRegularNoFollow(full)
				if openErr != nil {
					continue
				}
				h := sha256.New()
				_, copyErr := io.Copy(h, io.LimitReader(f, revlabHostdAutoSyncMaxBytes+1))
				_ = f.Close()
				if copyErr != nil {
					continue
				}
				matches = append(matches, intentMatch{
					rel:  candRel,
					full: full,
					info: finfo,
					sha:  hex.EncodeToString(h.Sum(nil)),
				})
			}
			if len(matches) == 1 {
				matchedRel, matchedFull, matchedInfo = matches[0].rel, matches[0].full, matches[0].info
			} else if len(matches) > 1 {
				firstHash := matches[0].sha
				conflict := false
				rels := make([]string, 0, len(matches))
				for _, m := range matches {
					rels = append(rels, m.rel)
					if m.sha != firstHash {
						conflict = true
					}
				}
				if conflict {
					return "", cleanRel, nil, false, fmt.Errorf("ambiguous workspace artifact %q found with different contents across multiple intents (%s); specify the exact intent-prefixed path", cleanRel, strings.Join(rels, ", "))
				}
				// Identical content across intents: deterministically pick the last (highest intent).
				last := matches[len(matches)-1]
				matchedRel, matchedFull, matchedInfo = last.rel, last.full, last.info
			}
		}
	}
	if matchedFull == "" {
		return "", cleanRel, nil, false, nil
	}
	if matchedInfo.Mode()&os.ModeSymlink != 0 {
		return "", matchedRel, nil, false, fmt.Errorf("workspace artifact %q must not be a symlink", matchedRel)
	}
	if !matchedInfo.Mode().IsRegular() {
		return "", matchedRel, nil, false, fmt.Errorf("workspace artifact %q is not a regular file", matchedRel)
	}

	realRoot, err := filepath.EvalSymlinks(taskRoot)
	if err != nil {
		return "", matchedRel, nil, false, fmt.Errorf("resolve task workspace root: %w", err)
	}
	realFull, err := filepath.EvalSymlinks(matchedFull)
	if err != nil {
		return "", matchedRel, nil, false, fmt.Errorf("resolve workspace artifact %q: %w", matchedRel, err)
	}
	relCheck, err := filepath.Rel(realRoot, realFull)
	if err != nil || !filepath.IsLocal(relCheck) {
		return "", matchedRel, nil, false, fmt.Errorf("workspace artifact %q resolves outside task workspace", matchedRel)
	}
	limit := syncer.maxBytes
	if limit <= 0 {
		limit = revlabHostdAutoSyncMaxBytes
	}
	if matchedInfo.Size() > limit {
		return "", matchedRel, nil, false, fmt.Errorf("workspace artifact %q is %.1f MiB, exceeding the %d MiB auto-sync limit",
			matchedRel, float64(matchedInfo.Size())/(1024*1024), limit>>20)
	}
	return matchedFull, matchedRel, matchedInfo, true, nil
}

// syncArtifact uploads localPath to <baseURL>/v1/workspace/upload at
// (taskID, relPath) unless the size+mtime cache already confirms this exact
// revision was uploaded. Concurrent callers for the same key share one upload
// via per-key singleflight. Returns cacheHit=true when skipped via cache.
func (syncer *revlabHostdArtifactSyncer) syncArtifact(
	ctx context.Context,
	baseURL string,
	headers map[string]string,
	insecure bool,
	taskID, relPath, localPath string,
	info os.FileInfo,
	force bool,
) (cacheHit bool, err error) {
	if syncer.validateEndpoint != nil {
		validated, vErr := syncer.validateEndpoint(baseURL)
		if vErr != nil {
			return false, fmt.Errorf("validate hostd endpoint %q: %w", baseURL, vErr)
		}
		baseURL = validated
	}
	key := revlabSyncedArtifactKey{baseURL: baseURL, taskID: taskID, relPath: relPath}
	modNano := info.ModTime().UnixNano()
	size := info.Size()

	for {
		syncer.mu.Lock()
		if !force {
			if prev, ok := syncer.cache[key]; ok && prev.size == size && prev.modNano == modNano {
				syncer.mu.Unlock()
				return true, nil
			}
		}
		if call, busy := syncer.inflight[key]; busy {
			syncer.mu.Unlock()
			select {
			case <-call.done:
				if call.err != nil {
					return false, call.err
				}
				if !force {
					return true, nil
				}
				continue
			case <-ctx.Done():
				return false, ctx.Err()
			}
		}
		call := &revlabSyncInflight{done: make(chan struct{})}
		if syncer.inflight == nil {
			syncer.inflight = make(map[revlabSyncedArtifactKey]*revlabSyncInflight)
		}
		syncer.inflight[key] = call
		syncer.mu.Unlock()

		uploadErr := syncer.doSyncArtifact(ctx, key, baseURL, headers, insecure, taskID, relPath, localPath)

		syncer.mu.Lock()
		call.err = uploadErr
		delete(syncer.inflight, key)
		close(call.done)
		syncer.mu.Unlock()
		return false, uploadErr
	}
}

func (syncer *revlabHostdArtifactSyncer) doSyncArtifact(
	ctx context.Context,
	key revlabSyncedArtifactKey,
	baseURL string,
	headers map[string]string,
	insecure bool,
	taskID, relPath, localPath string,
) error {
	limit := syncer.maxBytes
	if limit <= 0 {
		limit = revlabHostdAutoSyncMaxBytes
	}

	// Open the regular file ONCE with O_NOFOLLOW, verify size via fstat,
	// hash, Seek(0), and upload from that single file descriptor.
	f, fInfo, err := revlabOpenRegularNoFollow(localPath)
	if err != nil {
		return fmt.Errorf("open workspace artifact %q: %w", relPath, err)
	}
	defer f.Close()

	if fInfo.Size() > limit {
		return fmt.Errorf("workspace artifact %q is %.1f MiB, exceeding the %d MiB auto-sync limit",
			relPath, float64(fInfo.Size())/(1024*1024), limit>>20)
	}

	h := sha256.New()
	actualSize, err := io.Copy(h, io.LimitReader(f, limit+1))
	if err != nil {
		return fmt.Errorf("hash workspace artifact %q: %w", relPath, err)
	}
	if actualSize > limit {
		return fmt.Errorf("workspace artifact %q is %.1f MiB, exceeding the %d MiB auto-sync limit",
			relPath, float64(actualSize)/(1024*1024), limit>>20)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("seek workspace artifact %q: %w", relPath, err)
	}
	shaHex := hex.EncodeToString(h.Sum(nil))
	modNano := fInfo.ModTime().UnixNano()

	q := url.Values{"task_id": {taskID}, "rel_path": {relPath}, "sha256": {shaHex}}
	uploadURL := strings.TrimRight(baseURL, "/") + "/v1/workspace/upload?" + q.Encode()

	uploadCtx, cancel := context.WithTimeout(ctx, revlabHostdAutoSyncTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(uploadCtx, http.MethodPost, uploadURL, io.LimitReader(f, actualSize))
	if err != nil {
		return fmt.Errorf("build hostd upload request: %w", err)
	}
	req.ContentLength = actualSize
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Accept", "application/json")

	hasAuth := false
	for k, v := range headers {
		clean := strings.TrimSpace(k)
		if clean == "" || strings.ContainsAny(clean, "\r\n") {
			continue
		}
		if strings.EqualFold(clean, "Host") {
			req.Host = v
			continue
		}
		if strings.EqualFold(clean, "Authorization") && strings.TrimSpace(v) != "" {
			hasAuth = true
		}
		req.Header.Set(clean, v)
	}
	if !hasAuth && syncer.fallbackAuth != nil {
		auth, authErr := syncer.fallbackAuth(req.URL)
		if authErr != nil {
			return fmt.Errorf("resolve hostd authorization for %s: %w", baseURL, authErr)
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
	}

	client := syncer.client
	if insecure && syncer.insecureClient != nil {
		client = syncer.insecureClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("upload %q to hostd %s: %w", relPath, baseURL, err)
	}
	defer resp.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if readErr != nil {
		return fmt.Errorf("read hostd upload response: %w", readErr)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("hostd upload %q returned HTTP %d: %s", relPath, resp.StatusCode, revlabErrorText(body))
	}

	syncer.mu.Lock()
	if len(syncer.cache) >= revlabHostdSyncCacheMaxItems {
		clear(syncer.cache)
	}
	syncer.cache[key] = revlabSyncedArtifactMeta{
		size:    actualSize,
		modNano: modNano,
		sha256:  shaHex,
	}
	syncer.mu.Unlock()
	log.Printf("[revlab-hostd-sync] task #%s synced %s (%d bytes, sha256=%s) -> %s", taskID, relPath, actualSize, shaHex[:12], baseURL)
	return nil
}

func (syncer *revlabHostdArtifactSyncer) invalidate(baseURL, taskID, relPath string) {
	syncer.mu.Lock()
	delete(syncer.cache, revlabSyncedArtifactKey{baseURL: baseURL, taskID: taskID, relPath: relPath})
	syncer.mu.Unlock()
}

// revlabHostdSyncTool wraps a single revlab-hostd MCP CoreTool so workspace
// paths are normalized and local task files are transparently synced to hostd
// before the JSON-RPC tools/call executes.
type revlabHostdSyncTool struct {
	actool.CoreTool
	mcp    *db.MCPServer
	syncer *revlabHostdArtifactSyncer
}

type revlabPendingArtifactSync struct {
	relPath   string
	localPath string
	info      os.FileInfo
	cacheHit  bool
}

func (t *revlabHostdSyncTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if t.syncer == nil || t.mcp == nil || len(in) == 0 {
		return t.CoreTool.Call(ctx, in, tc)
	}
	var args map[string]any
	dec := json.NewDecoder(strings.NewReader(string(in)))
	dec.UseNumber()
	if err := dec.Decode(&args); err != nil || args == nil {
		return t.CoreTool.Call(ctx, in, tc)
	}

	baseURL, err := revlabHostdBaseURLFromMCP(t.mcp.URL)
	if err != nil {
		return t.CoreTool.Call(ctx, in, tc)
	}

	ctxTaskID, intentID := revlabTaskContextIDs(ctx)
	rawTaskArg, hadTaskArg := args["task_id"]
	argTaskID := revlabExtractTaskIDArg(rawTaskArg)
	taskID := argTaskID
	changed := false
	if ctxTaskID != "" {
		if argTaskID != "" && argTaskID != ctxTaskID {
			return actool.Errorf(fmt.Sprintf("task_id %q does not match active task %q", argTaskID, ctxTaskID)), nil
		}
		taskID = ctxTaskID
		if !hadTaskArg || argTaskID != ctxTaskID {
			args["task_id"] = ctxTaskID
			changed = true
		}
	}
	// Always normalize numeric/non-string args["task_id"] to string so hostd's
	// string task_id schema never rejects JSON numbers like 42.
	if hadTaskArg && taskID != "" {
		if strVal, isStr := rawTaskArg.(string); !isStr || strVal != taskID {
			args["task_id"] = taskID
			changed = true
		}
	}

	headers := jsonStrMap(t.mcp.Env)
	var synced []revlabPendingArtifactSync

	for _, field := range revlabHostdArtifactPathFields {
		rawVal, exists := args[field]
		if !exists {
			continue
		}
		rawStr, ok := rawVal.(string)
		if !ok || strings.TrimSpace(rawStr) == "" {
			continue
		}
		cleanRel, normErr := normalizeRevlabTaskRelPath(rawStr, taskID, t.syncer.dataDir)
		if normErr != nil {
			return actool.Errorf(normErr.Error()), nil
		}

		finalRel := cleanRel
		if taskID != "" {
			localPath, resolvedRel, info, found, resErr := t.syncer.resolveLocalTaskArtifact(taskID, intentID, cleanRel)
			if resErr != nil {
				return actool.Errorf(resErr.Error()), nil
			}
			finalRel = resolvedRel
			if found {
				hit, syncErr := t.syncer.syncArtifact(ctx, baseURL, headers, t.mcp.Insecure, taskID, finalRel, localPath, info, false)
				if syncErr != nil {
					return actool.Errorf(fmt.Sprintf("auto-sync %s to revlab-hostd failed: %v", finalRel, syncErr)), nil
				}
				synced = append(synced, revlabPendingArtifactSync{
					relPath:   finalRel,
					localPath: localPath,
					info:      info,
					cacheHit:  hit,
				})
			}
		}

		if finalRel != rawStr {
			args[field] = finalRel
			changed = true
		}
	}

	callIn := in
	if changed {
		marshaled, mErr := json.Marshal(args)
		if mErr != nil {
			return actool.Errorf(fmt.Sprintf("marshal normalized hostd tool arguments: %v", mErr)), nil
		}
		callIn = marshaled
	}

	res, err := t.CoreTool.Call(ctx, callIn, tc)
	if err != nil || !res.IsError || len(synced) == 0 || !revlabHostdResultMissingArtifact(res) {
		return res, err
	}

	// Self-heal if hostd restarted/cleared its workspace while our size+mtime
	// cache still held an entry: invalidate cache hits, re-upload once, retry.
	retriedUpload := false
	for _, item := range synced {
		if !item.cacheHit {
			continue
		}
		t.syncer.invalidate(baseURL, taskID, item.relPath)
		if _, syncErr := t.syncer.syncArtifact(ctx, baseURL, headers, t.mcp.Insecure, taskID, item.relPath, item.localPath, item.info, true); syncErr != nil {
			return actool.Errorf(fmt.Sprintf("re-sync %s to revlab-hostd failed: %v", item.relPath, syncErr)), nil
		}
		retriedUpload = true
	}
	if !retriedUpload {
		return res, err
	}
	return t.CoreTool.Call(ctx, callIn, tc)
}

func revlabTaskContextIDs(ctx context.Context) (taskID string, intentID int64) {
	if ri := agent.RunInfoFrom(ctx); ri.TaskID > 0 {
		return strconv.FormatInt(ri.TaskID, 10), ri.IntentID
	}
	if info, ok := agent.SandboxRunInfoFromContext(ctx); ok && strings.TrimSpace(info.TaskID) != "" {
		return strings.TrimSpace(info.TaskID), 0
	}
	return "", 0
}

func revlabExtractTaskIDArg(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case json.Number:
		return strings.TrimSpace(x.String())
	case float64:
		return strconv.FormatInt(int64(x), 10)
	case int64:
		return strconv.FormatInt(x, 10)
	default:
		return ""
	}
}

func revlabToolResultText(res actool.Result) string {
	var b strings.Builder
	for _, blk := range res.Content {
		if blk.Text != "" {
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(blk.Text)
		}
	}
	return b.String()
}

func revlabHostdResultMissingArtifact(res actool.Result) bool {
	if !res.IsError {
		return false
	}
	text := strings.ToLower(revlabToolResultText(res))
	return strings.Contains(text, "artifact not accessible") ||
		strings.Contains(text, "no such file or directory") ||
		strings.Contains(text, "is not in this host's workspace")
}
