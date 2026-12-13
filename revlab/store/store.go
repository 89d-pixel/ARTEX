// Package store provides the standalone persistence layer for RevLab.
//
// When initialized with a non-nil *sql.DB (PostgreSQL), Open runs embedded
// migrations tracked in revlab_schema_migrations and persists all data into
// standalone revlab_* tables without touching ARTEX's db/migrations/.
// When initialized with db == nil, Store transparently runs a thread-safe
// in-memory fallback with identical semantics for unit tests and local runs.
package store

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/revlab"
	"github.com/Autumn-27/artex/revlab/callgraph"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Migration describes one embedded SQL migration file.
type Migration struct {
	Version int
	Name    string
	SQL     string
}

// HostRecord is the persisted representation of a registered revlab-hostd node.
type HostRecord struct {
	ID        string                 `json:"id"`
	Name      string                 `json:"name"`
	OS        revlab.HostOS          `json:"os"`
	Arch      revlab.HostArch        `json:"arch"`
	Endpoint  string                 `json:"endpoint"`
	Online    bool                   `json:"online"`
	Tools     []string               `json:"tools"`
	Devices   []revlab.DeviceSummary `json:"devices,omitempty"`
	LastSeen  time.Time              `json:"last_seen"`
	UpdatedAt time.Time              `json:"updated_at"`
}

// ToHostNode converts HostRecord into the routing domain type revlab.HostNode.
func (h HostRecord) ToHostNode() revlab.HostNode {
	tools := make([]string, len(h.Tools))
	copy(tools, h.Tools)
	devices := make([]revlab.DeviceSummary, len(h.Devices))
	copy(devices, h.Devices)
	return revlab.HostNode{
		ID:       h.ID,
		Name:     h.Name,
		OS:       h.OS,
		Arch:     h.Arch,
		Endpoint: h.Endpoint,
		Online:   h.Online,
		Tools:    tools,
		Devices:  devices,
	}
}

// TargetRecord stores sample metadata associated with an ARTEX task and asset.
type TargetRecord struct {
	ID              string            `json:"id"`
	TaskID          int64             `json:"task_id"`
	AssetID         int64             `json:"asset_id"`
	Kind            revlab.TargetKind `json:"kind"`
	Platform        revlab.Platform   `json:"platform"`
	SHA256          string            `json:"sha256"`
	Label           string            `json:"label,omitempty"`
	RelPath         string            `json:"rel_path,omitempty"`
	IsPacked        bool              `json:"is_packed"`
	IsObfuscated    bool              `json:"is_obfuscated"`
	ObfuscationTags []string          `json:"obfuscation_tags,omitempty"`
	Meta            map[string]any    `json:"meta,omitempty"`
	CreatedAt       time.Time         `json:"created_at"`
}

// EntityRecord stores one fine-grained extracted entity (component, permission,
// native_lib, packer, sdk, pe_section, etc.) belonging to a TargetRecord.
type EntityRecord struct {
	ID        string         `json:"id"`
	TargetID  string         `json:"target_id"`
	Kind      string         `json:"kind"`
	Name      string         `json:"name"`
	Attrs     map[string]any `json:"attrs,omitempty"`
	CreatedAt time.Time      `json:"created_at"`
}

// DeviceSession tracks which agent or human operator currently holds control of
// a device stream/session.
type DeviceSession struct {
	ID         string    `json:"id"`
	HostID     string    `json:"host_id"`
	DeviceID   string    `json:"device_id"`
	TaskID     int64     `json:"task_id"`
	Controller string    `json:"controller"` // "agent" | "operator"
	AgentName  string    `json:"agent_name,omitempty"`
	LockUntil  time.Time `json:"lock_until,omitempty"`
	UpdatedAt  time.Time `json:"updated_at"`
}

type memState struct {
	appliedMigrations map[int]time.Time
	hosts             map[string]HostRecord
	targets           map[string]TargetRecord
	entities          map[string]EntityRecord
	graphs            map[string]*callgraph.Graph
	deviceSessions    map[string]DeviceSession
	researchLines     map[string]ResearchLineRecord
	researchEntries   map[string]ResearchEntryRecord
	projects          map[string]BusinessProjectRecord
	projectObjects    map[string]ProjectObjectRecord // key: projectID + "\x00" + targetID
	symbolMappings    map[string]SymbolMappingRecord // key: targetID + "\x00" + symbolID
	structDefs        map[string]StructRecord        // key: targetID + "\x00" + structID
	verificationPlans map[string]VerificationPlan    // key: targetID + "\x00" + planID
	baselines         map[string]BaselineRecord      // key: targetID + "\x00" + baselineID
	timelineEvents    map[string][]TimelineEvent     // key: targetID
	timelineSeq       map[string]int64               // key: targetID -> last assigned seq
	targetPolicies    map[string]TargetPolicy        // key: targetID
}

func newMemState() *memState {
	return &memState{
		appliedMigrations: make(map[int]time.Time),
		hosts:             make(map[string]HostRecord),
		targets:           make(map[string]TargetRecord),
		entities:          make(map[string]EntityRecord),
		graphs:            make(map[string]*callgraph.Graph),
		deviceSessions:    make(map[string]DeviceSession),
		researchLines:     make(map[string]ResearchLineRecord),
		researchEntries:   make(map[string]ResearchEntryRecord),
		projects:          make(map[string]BusinessProjectRecord),
		projectObjects:    make(map[string]ProjectObjectRecord),
		symbolMappings:    make(map[string]SymbolMappingRecord),
		structDefs:        make(map[string]StructRecord),
		verificationPlans: make(map[string]VerificationPlan),
		baselines:         make(map[string]BaselineRecord),
		timelineEvents:    make(map[string][]TimelineEvent),
		timelineSeq:       make(map[string]int64),
		targetPolicies:    make(map[string]TargetPolicy),
	}
}

// Store persists RevLab state into PostgreSQL (when db != nil) or a thread-safe
// in-memory fallback (when db == nil).
type Store struct {
	db  *sql.DB
	now func() time.Time

	mu  sync.RWMutex
	mem *memState
}

// Open constructs a Store and automatically runs Migrate(ctx).
// Passing db == nil enables the thread-safe in-memory fallback.
func Open(ctx context.Context, db *sql.DB) (*Store, error) {
	s := New(db)
	if err := s.Migrate(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// New creates a Store without immediately running Migrate.
func New(db *sql.DB) *Store {
	s := &Store{
		db:  db,
		now: func() time.Time { return time.Now().UTC() },
	}
	if db == nil {
		s.mem = newMemState()
	}
	return s
}

// NewMemory creates an in-memory Store ready for immediate use.
func NewMemory() *Store {
	s := New(nil)
	_ = s.Migrate(context.Background())
	return s
}

// SetClock overrides the clock used for timestamps (intended for tests).
func (s *Store) SetClock(fn func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if fn == nil {
		s.now = func() time.Time { return time.Now().UTC() }
		return
	}
	s.now = fn
}

func (s *Store) currentTime() time.Time {
	s.mu.RLock()
	fn := s.now
	s.mu.RUnlock()
	return fn().UTC()
}

// Migrations loads and parses all embedded SQL migration files sorted by version.
func Migrations() ([]Migration, error) {
	entries, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		return nil, fmt.Errorf("read embedded migrations: %w", err)
	}
	var out []Migration
	seen := make(map[int]string)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		ver, err := parseMigrationVersion(entry.Name())
		if err != nil {
			return nil, err
		}
		if prev, dup := seen[ver]; dup {
			return nil, fmt.Errorf("duplicate migration version %d (%s and %s)", ver, prev, entry.Name())
		}
		seen[ver] = entry.Name()
		raw, err := migrationsFS.ReadFile(path.Join("migrations", entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("read migration %s: %w", entry.Name(), err)
		}
		out = append(out, Migration{
			Version: ver,
			Name:    entry.Name(),
			SQL:     string(raw),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	return out, nil
}

func parseMigrationVersion(filename string) (int, error) {
	prefix, _, ok := strings.Cut(filename, "_")
	if !ok || prefix == "" {
		return 0, fmt.Errorf("invalid migration filename %q: expected NNNN_name.sql", filename)
	}
	v, err := strconv.Atoi(prefix)
	if err != nil || v <= 0 {
		return 0, fmt.Errorf("invalid migration version in %q", filename)
	}
	return v, nil
}

// Migrate applies all pending standalone RevLab migrations.
func (s *Store) Migrate(ctx context.Context) error {
	migs, err := Migrations()
	if err != nil {
		return err
	}
	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		now := s.now().UTC()
		for _, m := range migs {
			if _, ok := s.mem.appliedMigrations[m.Version]; !ok {
				s.mem.appliedMigrations[m.Version] = now
			}
		}
		return nil
	}

	const ensureTableSQL = `
CREATE TABLE IF NOT EXISTS revlab_schema_migrations (
	version    INT PRIMARY KEY,
	applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
)`
	if _, err := s.db.ExecContext(ctx, ensureTableSQL); err != nil {
		return fmt.Errorf("ensure revlab_schema_migrations: %w", err)
	}

	rows, err := s.db.QueryContext(ctx, `SELECT version FROM revlab_schema_migrations`)
	if err != nil {
		return fmt.Errorf("query applied migrations: %w", err)
	}
	applied := make(map[int]bool)
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan migration version: %w", err)
		}
		applied[v] = true
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}

	for _, m := range migs {
		if applied[m.Version] {
			continue
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin migration %d: %w", m.Version, err)
		}
		if _, err := tx.ExecContext(ctx, m.SQL); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("exec migration %d (%s): %w", m.Version, m.Name, err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO revlab_schema_migrations (version) VALUES ($1) ON CONFLICT (version) DO NOTHING`,
			m.Version,
		); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record migration %d: %w", m.Version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit migration %d: %w", m.Version, err)
		}
	}
	return nil
}

// ---------- Hosts ----------

// UpsertHost inserts or updates a revlab-hostd node registration/heartbeat.
func (s *Store) UpsertHost(ctx context.Context, host HostRecord) error {
	if strings.TrimSpace(host.ID) == "" {
		return errors.New("host id is required")
	}
	now := s.currentTime()
	if host.LastSeen.IsZero() {
		host.LastSeen = now
	} else {
		host.LastSeen = host.LastSeen.UTC()
	}
	host.UpdatedAt = now

	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.mem.hosts[host.ID] = cloneHostRecord(host)
		return nil
	}

	toolsJSON, err := marshalJSONSlice(host.Tools)
	if err != nil {
		return fmt.Errorf("marshal host tools: %w", err)
	}
	devicesJSON, err := marshalJSONSlice(host.Devices)
	if err != nil {
		return fmt.Errorf("marshal host devices: %w", err)
	}

	_, err = s.db.ExecContext(ctx, `
INSERT INTO revlab_hosts (id, name, os, arch, endpoint, online, tools_json, devices_json, last_seen, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8::jsonb, $9, $10)
ON CONFLICT (id) DO UPDATE SET
	name         = EXCLUDED.name,
	os           = EXCLUDED.os,
	arch         = EXCLUDED.arch,
	endpoint     = EXCLUDED.endpoint,
	online       = EXCLUDED.online,
	tools_json   = EXCLUDED.tools_json,
	devices_json = EXCLUDED.devices_json,
	last_seen    = EXCLUDED.last_seen,
	updated_at   = EXCLUDED.updated_at`,
		host.ID, host.Name, string(host.OS), string(host.Arch), host.Endpoint,
		host.Online, string(toolsJSON), string(devicesJSON), host.LastSeen, host.UpdatedAt,
	)
	return err
}

// ListHosts returns all registered host nodes sorted by ID.
func (s *Store) ListHosts(ctx context.Context) ([]HostRecord, error) {
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		out := make([]HostRecord, 0, len(s.mem.hosts))
		for _, h := range s.mem.hosts {
			out = append(out, cloneHostRecord(h))
		}
		sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
		return out, nil
	}

	rows, err := s.db.QueryContext(ctx, `
SELECT id, name, os, arch, endpoint, online, tools_json, devices_json, last_seen, updated_at
FROM revlab_hosts
ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []HostRecord
	for rows.Next() {
		rec, err := scanHostRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// GetHost looks up one host node by ID.
func (s *Store) GetHost(ctx context.Context, id string) (HostRecord, bool, error) {
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		h, ok := s.mem.hosts[id]
		if !ok {
			return HostRecord{}, false, nil
		}
		return cloneHostRecord(h), true, nil
	}

	row := s.db.QueryRowContext(ctx, `
SELECT id, name, os, arch, endpoint, online, tools_json, devices_json, last_seen, updated_at
FROM revlab_hosts
WHERE id = $1`, id)
	rec, err := scanHostRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return HostRecord{}, false, nil
	}
	if err != nil {
		return HostRecord{}, false, err
	}
	return rec, true, nil
}

// MarkStaleHostsOffline marks all online hosts whose last_seen is strictly
// before staleBefore as offline and returns the count of updated hosts.
func (s *Store) MarkStaleHostsOffline(ctx context.Context, staleBefore time.Time) (int64, error) {
	cutoff := staleBefore.UTC()
	now := s.currentTime()
	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		var affected int64
		for id, h := range s.mem.hosts {
			if h.Online && h.LastSeen.Before(cutoff) {
				h.Online = false
				h.UpdatedAt = now
				s.mem.hosts[id] = h
				affected++
			}
		}
		return affected, nil
	}

	res, err := s.db.ExecContext(ctx, `
UPDATE revlab_hosts
SET online = FALSE, updated_at = $1
WHERE online = TRUE AND last_seen < $2`, now, cutoff)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ---------- Targets ----------

// UpsertTarget inserts or updates a target sample record.
func (s *Store) UpsertTarget(ctx context.Context, target TargetRecord) error {
	if strings.TrimSpace(target.ID) == "" {
		return errors.New("target id is required")
	}
	if target.CreatedAt.IsZero() {
		target.CreatedAt = s.currentTime()
	} else {
		target.CreatedAt = target.CreatedAt.UTC()
	}

	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		if existing, ok := s.mem.targets[target.ID]; ok && !existing.CreatedAt.IsZero() {
			target.CreatedAt = existing.CreatedAt
		}
		s.mem.targets[target.ID] = cloneTargetRecord(target)
		return nil
	}

	tagsJSON, err := marshalJSONSlice(target.ObfuscationTags)
	if err != nil {
		return fmt.Errorf("marshal obfuscation_tags: %w", err)
	}
	metaJSON, err := marshalJSONMap(target.Meta)
	if err != nil {
		return fmt.Errorf("marshal target meta: %w", err)
	}

	_, err = s.db.ExecContext(ctx, `
INSERT INTO revlab_targets (
	id, task_id, asset_id, kind, platform, sha256, label, rel_path,
	is_packed, is_obfuscated, obfuscation_tags, meta_json, created_at
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::jsonb, $12::jsonb, $13)
ON CONFLICT (id) DO UPDATE SET
	task_id          = EXCLUDED.task_id,
	asset_id         = EXCLUDED.asset_id,
	kind             = EXCLUDED.kind,
	platform         = EXCLUDED.platform,
	sha256           = EXCLUDED.sha256,
	label            = EXCLUDED.label,
	rel_path         = EXCLUDED.rel_path,
	is_packed        = EXCLUDED.is_packed,
	is_obfuscated    = EXCLUDED.is_obfuscated,
	obfuscation_tags = EXCLUDED.obfuscation_tags,
	meta_json        = EXCLUDED.meta_json`,
		target.ID, target.TaskID, target.AssetID, string(target.Kind), string(target.Platform),
		target.SHA256, target.Label, target.RelPath, target.IsPacked, target.IsObfuscated,
		string(tagsJSON), string(metaJSON), target.CreatedAt,
	)
	return err
}

// ListTargetsByTask returns all targets belonging to taskID sorted by creation time and ID.
// For a positive taskID, explicit project_task links supplement the original task binding.
func (s *Store) ListTargetsByTask(ctx context.Context, taskID int64) ([]TargetRecord, error) {
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		var linked map[string]bool
		if taskID > 0 {
			linked = make(map[string]bool)
			name := strconv.FormatInt(taskID, 10)
			for _, e := range s.mem.entities {
				if e.Kind == ProjectTaskEntityKind && e.Name == name {
					linked[e.TargetID] = true
				}
			}
		}
		var out []TargetRecord
		for _, t := range s.mem.targets {
			if t.TaskID == taskID || linked[t.ID] {
				out = append(out, cloneTargetRecord(t))
			}
		}
		sortTargets(out)
		return out, nil
	}

	query := `
SELECT ` + targetColumns + `
FROM revlab_targets
WHERE task_id = $1`
	args := []any{taskID}
	if taskID > 0 {
		query += `
   OR EXISTS (
       SELECT 1
       FROM revlab_entities e
       WHERE e.target_id = revlab_targets.id AND e.kind = $2 AND e.name = $3
   )`
		args = append(args, ProjectTaskEntityKind, strconv.FormatInt(taskID, 10))
	}
	rows, err := s.db.QueryContext(ctx, query+` ORDER BY created_at ASC, id ASC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []TargetRecord
	for rows.Next() {
		rec, err := scanTargetRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// targetColumns is the column list scanTargetRow expects, in order.
const targetColumns = `id, task_id, asset_id, kind, platform, sha256, label, rel_path,
       is_packed, is_obfuscated, obfuscation_tags, meta_json, created_at`

func scanTargetRow(sc rowScanner) (TargetRecord, error) {
	var rec TargetRecord
	var kind, platform string
	var tagsRaw, metaRaw []byte
	if err := sc.Scan(
		&rec.ID, &rec.TaskID, &rec.AssetID, &kind, &platform, &rec.SHA256,
		&rec.Label, &rec.RelPath, &rec.IsPacked, &rec.IsObfuscated,
		&tagsRaw, &metaRaw, &rec.CreatedAt,
	); err != nil {
		return TargetRecord{}, err
	}
	rec.Kind = revlab.TargetKind(kind)
	rec.Platform = revlab.Platform(platform)
	rec.CreatedAt = rec.CreatedAt.UTC()
	if len(tagsRaw) > 0 {
		if err := json.Unmarshal(tagsRaw, &rec.ObfuscationTags); err != nil {
			return TargetRecord{}, fmt.Errorf("unmarshal obfuscation_tags: %w", err)
		}
	}
	if len(metaRaw) > 0 {
		if err := json.Unmarshal(metaRaw, &rec.Meta); err != nil {
			return TargetRecord{}, fmt.Errorf("unmarshal target meta: %w", err)
		}
	}
	return rec, nil
}

// GetTargetByID looks up one target regardless of the task it is bound to.
func (s *Store) GetTargetByID(ctx context.Context, id string) (TargetRecord, bool, error) {
	if strings.TrimSpace(id) == "" {
		return TargetRecord{}, false, nil
	}
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		t, ok := s.mem.targets[id]
		if !ok {
			return TargetRecord{}, false, nil
		}
		return cloneTargetRecord(t), true, nil
	}
	rec, err := scanTargetRow(s.db.QueryRowContext(ctx,
		`SELECT `+targetColumns+` FROM revlab_targets WHERE id = $1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return TargetRecord{}, false, nil
	}
	if err != nil {
		return TargetRecord{}, false, err
	}
	return rec, true, nil
}

// FindTargetBySHA256 returns the canonical target for a sample hash: the
// oldest one (created_at, then id). Before upload dedup existed the same APK
// could be imported several times; returning the oldest keeps every later
// import converging on one project instead of picking a random duplicate.
func (s *Store) FindTargetBySHA256(ctx context.Context, sha256 string) (TargetRecord, bool, error) {
	sha256 = strings.ToLower(strings.TrimSpace(sha256))
	if sha256 == "" {
		return TargetRecord{}, false, nil
	}
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		var (
			best  TargetRecord
			found bool
		)
		for _, t := range s.mem.targets {
			if strings.ToLower(t.SHA256) != sha256 {
				continue
			}
			if !found || t.CreatedAt.Before(best.CreatedAt) || (t.CreatedAt.Equal(best.CreatedAt) && t.ID < best.ID) {
				best, found = t, true
			}
		}
		if !found {
			return TargetRecord{}, false, nil
		}
		return cloneTargetRecord(best), true, nil
	}
	// idx_revlab_targets_sha256 serves this lookup.
	rec, err := scanTargetRow(s.db.QueryRowContext(ctx, `
SELECT `+targetColumns+`
FROM revlab_targets
WHERE sha256 = $1
ORDER BY created_at ASC, id ASC
LIMIT 1`, sha256))
	if errors.Is(err, sql.ErrNoRows) {
		return TargetRecord{}, false, nil
	}
	if err != nil {
		return TargetRecord{}, false, err
	}
	return rec, true, nil
}

// ListTargetsBySHA256 returns every target recording this sample hash, so
// callers can tell whether a sample file is still referenced before removing it.
func (s *Store) ListTargetsBySHA256(ctx context.Context, sha256 string) ([]TargetRecord, error) {
	sha256 = strings.ToLower(strings.TrimSpace(sha256))
	if sha256 == "" {
		return nil, nil
	}
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		var out []TargetRecord
		for _, t := range s.mem.targets {
			if strings.ToLower(t.SHA256) == sha256 {
				out = append(out, cloneTargetRecord(t))
			}
		}
		sortTargets(out)
		return out, nil
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT `+targetColumns+`
FROM revlab_targets
WHERE sha256 = $1
ORDER BY created_at ASC, id ASC`, sha256)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TargetRecord
	for rows.Next() {
		rec, err := scanTargetRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func sortTargets(out []TargetRecord) {
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
}

// DeleteTarget removes a target together with its call graph (nodes, edges)
// and every entity (flows, project meta, task links). The call-graph tables
// have no FK to revlab_targets, so the cascade is done explicitly in one
// transaction: a crash midway must not leave an orphan graph that a later
// target with the same id would silently inherit. Returns false, nil when the
// target does not exist.
func (s *Store) DeleteTarget(ctx context.Context, id string) (bool, error) {
	if strings.TrimSpace(id) == "" {
		return false, nil
	}
	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, ok := s.mem.targets[id]; !ok {
			return false, nil
		}
		delete(s.mem.targets, id)
		delete(s.mem.graphs, id)
		for eid, e := range s.mem.entities {
			if e.TargetID == id {
				delete(s.mem.entities, eid)
			}
		}
		for rid, e := range s.mem.researchEntries {
			if e.TargetID == id {
				delete(s.mem.researchEntries, rid)
			}
		}
		for lid, l := range s.mem.researchLines {
			if l.TargetID == id {
				delete(s.mem.researchLines, lid)
			}
		}
		for k, po := range s.mem.projectObjects {
			if po.TargetID == id {
				delete(s.mem.projectObjects, k)
			}
		}
		for k, sm := range s.mem.symbolMappings {
			if sm.TargetID == id {
				delete(s.mem.symbolMappings, k)
			}
		}
		for k, sr := range s.mem.structDefs {
			if sr.TargetID == id {
				delete(s.mem.structDefs, k)
			}
		}
		for k, vp := range s.mem.verificationPlans {
			if vp.TargetID == id {
				delete(s.mem.verificationPlans, k)
			}
		}
		for k, bl := range s.mem.baselines {
			if bl.TargetID == id {
				delete(s.mem.baselines, k)
			}
		}
		delete(s.mem.timelineEvents, id)
		delete(s.mem.timelineSeq, id)
		delete(s.mem.targetPolicies, id)
		return true, nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	for _, q := range []string{
		`DELETE FROM revlab_target_policies WHERE target_id = $1`,
		`DELETE FROM revlab_timeline_events WHERE target_id = $1`,
		`DELETE FROM revlab_baselines WHERE target_id = $1`,
		`DELETE FROM revlab_verification_plans WHERE target_id = $1`,
		`DELETE FROM revlab_struct_defs WHERE target_id = $1`,
		`DELETE FROM revlab_symbol_mappings WHERE target_id = $1`,
		`DELETE FROM revlab_project_objects WHERE target_id = $1`,
		`DELETE FROM revlab_research_entries WHERE target_id = $1`,
		`DELETE FROM revlab_research_lines WHERE target_id = $1`,
		`DELETE FROM revlab_callgraph_edges WHERE target_id = $1`,
		`DELETE FROM revlab_callgraph_nodes WHERE target_id = $1`,
		`DELETE FROM revlab_entities WHERE target_id = $1`,
	} {
		if _, err := tx.ExecContext(ctx, q, id); err != nil {
			_ = tx.Rollback()
			return false, fmt.Errorf("delete target %s: %w", id, err)
		}
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM revlab_targets WHERE id = $1`, id)
	if err != nil {
		_ = tx.Rollback()
		return false, fmt.Errorf("delete target %s: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		_ = tx.Rollback()
		return false, err
	}
	if n == 0 {
		// Nothing existed; rolling back also undoes deleting graph rows that
		// were orphaned under this id, keeping DELETE free of side effects
		// when it answers 404.
		_ = tx.Rollback()
		return false, nil
	}
	return true, tx.Commit()
}

// ---------- Entities ----------

// UpsertEntities batch-upserts fine-grained target entities.
func (s *Store) UpsertEntities(ctx context.Context, entities []EntityRecord) error {
	if len(entities) == 0 {
		return nil
	}
	now := s.currentTime()
	for _, e := range entities {
		if strings.TrimSpace(e.ID) == "" || strings.TrimSpace(e.TargetID) == "" {
			return errors.New("entity id and target_id are required")
		}
	}

	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, e := range entities {
			if _, ok := s.mem.targets[e.TargetID]; !ok {
				return fmt.Errorf("target %q does not exist", e.TargetID)
			}
			cp := cloneEntityRecord(e)
			if cp.CreatedAt.IsZero() {
				cp.CreatedAt = now
			} else {
				cp.CreatedAt = cp.CreatedAt.UTC()
			}
			if existing, ok := s.mem.entities[cp.ID]; ok && !existing.CreatedAt.IsZero() {
				cp.CreatedAt = existing.CreatedAt
			}
			s.mem.entities[cp.ID] = cp
		}
		return nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	stmt, err := tx.PrepareContext(ctx, `
INSERT INTO revlab_entities (id, target_id, kind, name, attrs_json, created_at)
VALUES ($1, $2, $3, $4, $5::jsonb, $6)
ON CONFLICT (id) DO UPDATE SET
	target_id  = EXCLUDED.target_id,
	kind       = EXCLUDED.kind,
	name       = EXCLUDED.name,
	attrs_json = EXCLUDED.attrs_json`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	defer stmt.Close()

	for _, e := range entities {
		attrsJSON, err := marshalJSONMap(e.Attrs)
		if err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("marshal entity attrs: %w", err)
		}
		created := e.CreatedAt.UTC()
		if e.CreatedAt.IsZero() {
			created = now
		}
		if _, err := stmt.ExecContext(ctx, e.ID, e.TargetID, e.Kind, e.Name, string(attrsJSON), created); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// ListEntities returns entities belonging to targetID, optionally filtered by kind.
func (s *Store) ListEntities(ctx context.Context, targetID, kind string) ([]EntityRecord, error) {
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		var out []EntityRecord
		for _, e := range s.mem.entities {
			if e.TargetID != targetID {
				continue
			}
			if kind != "" && e.Kind != kind {
				continue
			}
			out = append(out, cloneEntityRecord(e))
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].Kind != out[j].Kind {
				return out[i].Kind < out[j].Kind
			}
			if out[i].Name != out[j].Name {
				return out[i].Name < out[j].Name
			}
			return out[i].ID < out[j].ID
		})
		return out, nil
	}

	var (
		rows *sql.Rows
		err  error
	)
	if kind == "" {
		rows, err = s.db.QueryContext(ctx, `
SELECT id, target_id, kind, name, attrs_json, created_at
FROM revlab_entities
WHERE target_id = $1
ORDER BY kind ASC, name ASC, id ASC`, targetID)
	} else {
		rows, err = s.db.QueryContext(ctx, `
SELECT id, target_id, kind, name, attrs_json, created_at
FROM revlab_entities
WHERE target_id = $1 AND kind = $2
ORDER BY kind ASC, name ASC, id ASC`, targetID, kind)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []EntityRecord
	for rows.Next() {
		var rec EntityRecord
		var attrsRaw []byte
		if err := rows.Scan(&rec.ID, &rec.TargetID, &rec.Kind, &rec.Name, &attrsRaw, &rec.CreatedAt); err != nil {
			return nil, err
		}
		if len(attrsRaw) > 0 {
			if err := json.Unmarshal(attrsRaw, &rec.Attrs); err != nil {
				return nil, fmt.Errorf("unmarshal entity attrs: %w", err)
			}
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// ---------- Call Graph ----------

// SaveCallGraph upserts all nodes and edges from g under targetID.
func (s *Store) SaveCallGraph(ctx context.Context, targetID string, g *callgraph.Graph) error {
	if strings.TrimSpace(targetID) == "" {
		return errors.New("target_id is required")
	}
	if g == nil {
		return nil
	}
	nodes := g.Nodes()
	edges := g.Edges()

	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		stored, ok := s.mem.graphs[targetID]
		if !ok {
			stored = callgraph.New(targetID)
			s.mem.graphs[targetID] = stored
		}
		stored.Merge(nodes, edges)
		return nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}

	nodeStmt, err := tx.PrepareContext(ctx, `
INSERT INTO revlab_callgraph_nodes (target_id, node_id, name, lang, pkg, addr, file_path, hit_count, meta_json)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb)
ON CONFLICT (target_id, node_id) DO UPDATE SET
	name      = CASE WHEN EXCLUDED.name <> '' THEN EXCLUDED.name ELSE revlab_callgraph_nodes.name END,
	lang      = CASE WHEN EXCLUDED.lang <> '' THEN EXCLUDED.lang ELSE revlab_callgraph_nodes.lang END,
	pkg       = CASE WHEN EXCLUDED.pkg <> '' THEN EXCLUDED.pkg ELSE revlab_callgraph_nodes.pkg END,
	addr      = CASE WHEN EXCLUDED.addr <> '' THEN EXCLUDED.addr ELSE revlab_callgraph_nodes.addr END,
	file_path = CASE WHEN EXCLUDED.file_path <> '' THEN EXCLUDED.file_path ELSE revlab_callgraph_nodes.file_path END,
	hit_count = GREATEST(revlab_callgraph_nodes.hit_count, EXCLUDED.hit_count),
	meta_json = revlab_callgraph_nodes.meta_json || EXCLUDED.meta_json`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	defer nodeStmt.Close()

	for _, n := range nodes {
		metaJSON, err := marshalJSONMap(n.Meta)
		if err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("marshal node meta: %w", err)
		}
		if _, err := nodeStmt.ExecContext(ctx,
			targetID, n.ID, n.Name, string(n.Lang), n.Pkg, n.Addr, n.FilePath, n.HitCount, string(metaJSON),
		); err != nil {
			_ = tx.Rollback()
			return err
		}
	}

	edgeStmt, err := tx.PrepareContext(ctx, `
INSERT INTO revlab_callgraph_edges (target_id, src_id, dst_id, kind, hit_count, first_hit_at, sample_args)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (target_id, src_id, dst_id, kind) DO UPDATE SET
	hit_count    = GREATEST(revlab_callgraph_edges.hit_count, EXCLUDED.hit_count),
	first_hit_at = CASE
		WHEN revlab_callgraph_edges.first_hit_at IS NULL THEN EXCLUDED.first_hit_at
		WHEN EXCLUDED.first_hit_at IS NULL THEN revlab_callgraph_edges.first_hit_at
		ELSE LEAST(revlab_callgraph_edges.first_hit_at, EXCLUDED.first_hit_at)
	END,
	sample_args  = CASE WHEN EXCLUDED.sample_args <> '' THEN EXCLUDED.sample_args ELSE revlab_callgraph_edges.sample_args END`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	defer edgeStmt.Close()

	for _, e := range edges {
		var firstHit sql.NullTime
		if e.FirstHitAt != nil {
			firstHit = sql.NullTime{Time: e.FirstHitAt.UTC(), Valid: true}
		}
		kind := e.Kind
		if kind == "" {
			kind = callgraph.EdgeStatic
		}
		if _, err := edgeStmt.ExecContext(ctx,
			targetID, e.SrcID, e.DstID, string(kind), e.HitCount, firstHit, e.SampleArgs,
		); err != nil {
			_ = tx.Rollback()
			return err
		}
	}

	return tx.Commit()
}

// RecordDynamicHit accumulates a runtime dynamic hit onto a target's call graph,
// synthesizing missing nodes and dynamic edges when static analysis missed them.
func (s *Store) RecordDynamicHit(ctx context.Context, targetID string, hit callgraph.DynamicHit) error {
	return s.RecordDynamicHits(ctx, targetID, []callgraph.DynamicHit{hit})
}

// RecordDynamicHits applies a batch of hits atomically: either every hit is
// counted or none is. Recording them one transaction at a time meant a failure
// halfway left the first half committed, and the tracer's retry then counted
// those hits twice. Every hit is validated (callgraph.NormalizeHit) before
// anything is written; a bad hit fails the batch with an error wrapping
// callgraph.ErrInvalidHit.
func (s *Store) RecordDynamicHits(ctx context.Context, targetID string, hits []callgraph.DynamicHit) error {
	if strings.TrimSpace(targetID) == "" {
		return errors.New("target_id is required")
	}
	if len(hits) == 0 {
		return nil
	}
	now := s.currentTime()
	normalized := make([]callgraph.DynamicHit, 0, len(hits))
	for i, hit := range hits {
		clean, err := callgraph.NormalizeHit(hit)
		if err != nil {
			return fmt.Errorf("hit %d: %w", i, err)
		}
		if clean.Timestamp.IsZero() {
			clean.Timestamp = now
		} else {
			clean.Timestamp = clean.Timestamp.UTC()
		}
		normalized = append(normalized, clean)
	}

	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		g, ok := s.mem.graphs[targetID]
		if !ok {
			g = callgraph.New(targetID)
			s.mem.graphs[targetID] = g
		}
		g.ApplyDynamicHits(normalized)
		return nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	for _, hit := range normalized {
		if err := recordDynamicHitTx(ctx, tx, targetID, hit); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// hitCountCeilingSQL mirrors callgraph.MaxHitCount. Counters saturate there;
// with per-hit counts capped at callgraph.MaxHitCountPerEvent the addition
// inside LEAST cannot overflow BIGINT.
var hitCountCeilingSQL = strconv.FormatInt(callgraph.MaxHitCount, 10)

func recordDynamicHitTx(ctx context.Context, tx *sql.Tx, targetID string, hit callgraph.DynamicHit) error {
	upsertHitNode := func(id, name string, lang callgraph.MethodLang, pkg string) error {
		if name == "" {
			name = id
		}
		_, err := tx.ExecContext(ctx, `
INSERT INTO revlab_callgraph_nodes (target_id, node_id, name, lang, pkg, hit_count, meta_json)
VALUES ($1, $2, $3, $4, $5, $6, '{}'::jsonb)
ON CONFLICT (target_id, node_id) DO UPDATE SET
	name      = CASE WHEN revlab_callgraph_nodes.name = '' OR revlab_callgraph_nodes.name = revlab_callgraph_nodes.node_id THEN EXCLUDED.name ELSE revlab_callgraph_nodes.name END,
	lang      = CASE WHEN revlab_callgraph_nodes.lang = '' THEN EXCLUDED.lang ELSE revlab_callgraph_nodes.lang END,
	pkg       = CASE WHEN revlab_callgraph_nodes.pkg = '' THEN EXCLUDED.pkg ELSE revlab_callgraph_nodes.pkg END,
	hit_count = LEAST(revlab_callgraph_nodes.hit_count + EXCLUDED.hit_count, `+hitCountCeilingSQL+`)`,
			targetID, id, name, string(lang), pkg, hit.Count,
		)
		return err
	}

	if hit.SrcID != "" {
		if err := upsertHitNode(hit.SrcID, hit.SrcName, hit.SrcLang, hit.SrcPkg); err != nil {
			return err
		}
	}
	if hit.DstID != "" && hit.DstID != hit.SrcID {
		if err := upsertHitNode(hit.DstID, hit.DstName, hit.DstLang, hit.DstPkg); err != nil {
			return err
		}
	}
	if hit.SrcID == "" || hit.DstID == "" {
		return nil
	}

	edgeKind := hit.Kind
	if edgeKind == "" {
		// Match an existing static/JNI edge if present; otherwise synthesize EdgeDynamic.
		var existingKind string
		err := tx.QueryRowContext(ctx, `
SELECT kind FROM revlab_callgraph_edges
WHERE target_id = $1 AND src_id = $2 AND dst_id = $3
ORDER BY CASE kind
	WHEN 'jni' THEN 0
	WHEN 'static' THEN 1
	WHEN 'reflect' THEN 2
	WHEN 'vm_handler' THEN 3
	WHEN 'deobf_recovered' THEN 4
	WHEN 'dynamic' THEN 5
	ELSE 6
END ASC
LIMIT 1`, targetID, hit.SrcID, hit.DstID).Scan(&existingKind)
		switch {
		case err == nil && existingKind != "":
			edgeKind = callgraph.EdgeKind(existingKind)
		case err != nil && !errors.Is(err, sql.ErrNoRows):
			return err
		default:
			edgeKind = callgraph.EdgeDynamic
		}
	}

	_, err := tx.ExecContext(ctx, `
INSERT INTO revlab_callgraph_edges (target_id, src_id, dst_id, kind, hit_count, first_hit_at, sample_args)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (target_id, src_id, dst_id, kind) DO UPDATE SET
	hit_count    = LEAST(revlab_callgraph_edges.hit_count + EXCLUDED.hit_count, `+hitCountCeilingSQL+`),
	first_hit_at = CASE
		WHEN revlab_callgraph_edges.first_hit_at IS NULL THEN EXCLUDED.first_hit_at
		ELSE LEAST(revlab_callgraph_edges.first_hit_at, EXCLUDED.first_hit_at)
	END,
	sample_args  = CASE WHEN EXCLUDED.sample_args <> '' THEN EXCLUDED.sample_args ELSE revlab_callgraph_edges.sample_args END`,
		targetID, hit.SrcID, hit.DstID, string(edgeKind), hit.Count, hit.Timestamp, hit.SampleArgs,
	)
	return err
}

// TargetExists reports whether a target with id has been registered. The hit
// ingestion route checks it so authenticated clients cannot grow call-graph
// rows for arbitrary, never-uploaded target IDs.
func (s *Store) TargetExists(ctx context.Context, id string) (bool, error) {
	if strings.TrimSpace(id) == "" {
		return false, nil
	}
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		_, ok := s.mem.targets[id]
		return ok, nil
	}
	var one int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM revlab_targets WHERE id = $1`, id).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// LoadCallGraph loads the full call graph (nodes + edges) for targetID.
func (s *Store) LoadCallGraph(ctx context.Context, targetID string) (*callgraph.Graph, error) {
	g := callgraph.New(targetID)

	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		stored, ok := s.mem.graphs[targetID]
		if !ok {
			return g, nil
		}
		g.MergeStatic(stored.Nodes(), stored.Edges())
		return g, nil
	}

	nodeRows, err := s.db.QueryContext(ctx, `
SELECT node_id, name, lang, pkg, addr, file_path, hit_count, meta_json
FROM revlab_callgraph_nodes
WHERE target_id = $1
ORDER BY node_id`, targetID)
	if err != nil {
		return nil, err
	}
	var nodes []callgraph.Node
	for nodeRows.Next() {
		var n callgraph.Node
		var lang string
		var metaRaw []byte
		if err := nodeRows.Scan(&n.ID, &n.Name, &lang, &n.Pkg, &n.Addr, &n.FilePath, &n.HitCount, &metaRaw); err != nil {
			_ = nodeRows.Close()
			return nil, err
		}
		n.Lang = callgraph.MethodLang(lang)
		if len(metaRaw) > 0 {
			if err := json.Unmarshal(metaRaw, &n.Meta); err != nil {
				_ = nodeRows.Close()
				return nil, fmt.Errorf("unmarshal node meta: %w", err)
			}
		}
		nodes = append(nodes, n)
	}
	if err := nodeRows.Close(); err != nil {
		return nil, err
	}
	if err := nodeRows.Err(); err != nil {
		return nil, err
	}

	edgeRows, err := s.db.QueryContext(ctx, `
SELECT src_id, dst_id, kind, hit_count, first_hit_at, sample_args
FROM revlab_callgraph_edges
WHERE target_id = $1
ORDER BY src_id, dst_id, kind`, targetID)
	if err != nil {
		return nil, err
	}
	var edges []callgraph.Edge
	for edgeRows.Next() {
		var e callgraph.Edge
		var kind string
		var firstHit sql.NullTime
		if err := edgeRows.Scan(&e.SrcID, &e.DstID, &kind, &e.HitCount, &firstHit, &e.SampleArgs); err != nil {
			_ = edgeRows.Close()
			return nil, err
		}
		e.Kind = callgraph.EdgeKind(kind)
		if firstHit.Valid {
			ts := firstHit.Time.UTC()
			e.FirstHitAt = &ts
		}
		edges = append(edges, e)
	}
	if err := edgeRows.Close(); err != nil {
		return nil, err
	}
	if err := edgeRows.Err(); err != nil {
		return nil, err
	}

	g.MergeStatic(nodes, edges)
	return g, nil
}

// ---------- Project summaries ----------

// Entity kinds shared between the store and the server.
const (
	// FlowEntityKind holds one callgraph.FeatureFlow per entity (attrs = flow JSON).
	FlowEntityKind = "feature_flow"
	// ProjectMetaEntityKind holds the project's device/host/package binding;
	// one entity per target, named ProjectMetaName.
	ProjectMetaEntityKind = "project_meta"
	ProjectMetaName       = "default"
	// ProjectTaskEntityKind links an ARTEX task to the project; Name = task id.
	ProjectTaskEntityKind = "project_task"
)

// GraphCounts summarizes one target's call graph for project cards.
type GraphCounts struct {
	Nodes int `json:"node_count"`
	Edges int `json:"edge_count"`
	Sinks int `json:"sink_count"`
	Flows int `json:"flow_count"`
}

// TargetGraphCounts returns node/edge/sink/flow counts for one target.
func (s *Store) TargetGraphCounts(ctx context.Context, targetID string) (nodes, edges, sinks, flows int, err error) {
	all, err := s.TargetGraphCountsBatch(ctx, []string{targetID})
	if err != nil {
		return 0, 0, 0, 0, err
	}
	c := all[targetID]
	return c.Nodes, c.Edges, c.Sinks, c.Flows, nil
}

// TargetGraphCountsBatch computes GraphCounts for many targets with a fixed
// number of queries (4 in Postgres, independent of len(targetIDs)), so the
// project list never degrades into one LoadCallGraph per card.
//
// A sink is counted exactly like the call-graph view does: InferLayer(n) ==
// LayerSink, or the node is a sink_node_id of one of the target's flows.
// Postgres only fetches the few columns InferLayer reads, and only for nodes
// that can be sinks at all, instead of loading pseudocode-heavy meta_json.
func (s *Store) TargetGraphCountsBatch(ctx context.Context, targetIDs []string) (map[string]GraphCounts, error) {
	out := make(map[string]GraphCounts, len(targetIDs))
	ids := make([]string, 0, len(targetIDs))
	for _, id := range targetIDs {
		if strings.TrimSpace(id) == "" {
			continue
		}
		if _, dup := out[id]; dup {
			continue
		}
		out[id] = GraphCounts{}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return out, nil
	}

	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		flowSinks := make(map[string]map[string]bool, len(ids))
		flowCounts := make(map[string]int, len(ids))
		for _, e := range s.mem.entities {
			if e.Kind != FlowEntityKind {
				continue
			}
			if _, want := out[e.TargetID]; !want {
				continue
			}
			flowCounts[e.TargetID]++
			for _, sid := range anyStrings(e.Attrs["sink_node_ids"]) {
				if flowSinks[e.TargetID] == nil {
					flowSinks[e.TargetID] = map[string]bool{}
				}
				flowSinks[e.TargetID][sid] = true
			}
		}
		for _, id := range ids {
			c := GraphCounts{Flows: flowCounts[id]}
			if g, ok := s.mem.graphs[id]; ok {
				c.Nodes = g.NodeCount()
				c.Edges = g.EdgeCount()
				for _, n := range g.Nodes() {
					if flowSinks[id][n.ID] || callgraph.InferLayer(n) == callgraph.LayerSink {
						c.Sinks++
					}
				}
			}
			out[id] = c
		}
		return out, nil
	}

	countBy := func(query string, set func(*GraphCounts, int)) error {
		rows, err := s.db.QueryContext(ctx, query, ids)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var n int
			if err := rows.Scan(&id, &n); err != nil {
				return err
			}
			c := out[id]
			set(&c, n)
			out[id] = c
		}
		return rows.Err()
	}
	if err := countBy(`SELECT target_id, COUNT(*) FROM revlab_callgraph_nodes WHERE target_id = ANY($1::text[]) GROUP BY target_id`,
		func(c *GraphCounts, n int) { c.Nodes = n }); err != nil {
		return nil, fmt.Errorf("count call-graph nodes: %w", err)
	}
	if err := countBy(`SELECT target_id, COUNT(*) FROM revlab_callgraph_edges WHERE target_id = ANY($1::text[]) GROUP BY target_id`,
		func(c *GraphCounts, n int) { c.Edges = n }); err != nil {
		return nil, fmt.Errorf("count call-graph edges: %w", err)
	}

	// Flows: count them and collect their sink ids in one pass.
	flowSinks := make(map[string]map[string]bool)
	var allFlowSinks []string
	flowRows, err := s.db.QueryContext(ctx, `
SELECT target_id, COALESCE(attrs_json->'sink_node_ids', '[]'::jsonb)
FROM revlab_entities
WHERE target_id = ANY($1::text[]) AND kind = $2`, ids, FlowEntityKind)
	if err != nil {
		return nil, fmt.Errorf("load flow sinks: %w", err)
	}
	for flowRows.Next() {
		var id string
		var raw []byte
		if err := flowRows.Scan(&id, &raw); err != nil {
			_ = flowRows.Close()
			return nil, err
		}
		c := out[id]
		c.Flows++
		out[id] = c
		var sinkIDs []string
		if json.Unmarshal(raw, &sinkIDs) == nil {
			for _, sid := range sinkIDs {
				if flowSinks[id] == nil {
					flowSinks[id] = map[string]bool{}
				}
				if !flowSinks[id][sid] {
					flowSinks[id][sid] = true
					allFlowSinks = append(allFlowSinks, sid)
				}
			}
		}
	}
	if err := flowRows.Close(); err != nil {
		return nil, err
	}
	if err := flowRows.Err(); err != nil {
		return nil, err
	}
	if allFlowSinks == nil {
		allFlowSinks = []string{}
	}

	// Sink candidates: every node InferLayer could classify as a sink.
	sinkRows, err := s.db.QueryContext(ctx, `
SELECT target_id, node_id, name,
       jsonb_build_object(
           'layer',    meta_json->'layer',
           'is_entry', meta_json->'is_entry',
           'is_sink',  meta_json->'is_sink',
           'behavior', meta_json->'behavior')
FROM revlab_callgraph_nodes
WHERE target_id = ANY($1::text[])
  AND (meta_json->'layer' IS NOT NULL
       OR meta_json->'is_sink' IS NOT NULL
       OR meta_json->'behavior' IS NOT NULL
       OR node_id LIKE 'sink:%'
       OR node_id = ANY($2::text[]))`, ids, allFlowSinks)
	if err != nil {
		return nil, fmt.Errorf("load sink candidates: %w", err)
	}
	defer sinkRows.Close()
	for sinkRows.Next() {
		var id string
		var n callgraph.Node
		var metaRaw []byte
		if err := sinkRows.Scan(&id, &n.ID, &n.Name, &metaRaw); err != nil {
			return nil, err
		}
		if len(metaRaw) > 0 {
			_ = json.Unmarshal(metaRaw, &n.Meta)
		}
		if flowSinks[id][n.ID] || callgraph.InferLayer(n) == callgraph.LayerSink {
			c := out[id]
			c.Sinks++
			out[id] = c
		}
	}
	return out, sinkRows.Err()
}

// ListEntitiesForTargets returns the entities of several targets whose kind is
// in kinds (all kinds when empty), in one query.
func (s *Store) ListEntitiesForTargets(ctx context.Context, targetIDs []string, kinds ...string) ([]EntityRecord, error) {
	if len(targetIDs) == 0 {
		return nil, nil
	}
	if s.db == nil {
		want := make(map[string]bool, len(targetIDs))
		for _, id := range targetIDs {
			want[id] = true
		}
		s.mu.RLock()
		defer s.mu.RUnlock()
		var out []EntityRecord
		for _, e := range s.mem.entities {
			if want[e.TargetID] && (len(kinds) == 0 || containsStr(kinds, e.Kind)) {
				out = append(out, cloneEntityRecord(e))
			}
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].TargetID != out[j].TargetID {
				return out[i].TargetID < out[j].TargetID
			}
			if out[i].Kind != out[j].Kind {
				return out[i].Kind < out[j].Kind
			}
			return out[i].ID < out[j].ID
		})
		return out, nil
	}
	if kinds == nil {
		kinds = []string{}
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, target_id, kind, name, attrs_json, created_at
FROM revlab_entities
WHERE target_id = ANY($1::text[]) AND (cardinality($2::text[]) = 0 OR kind = ANY($2::text[]))
ORDER BY target_id ASC, kind ASC, id ASC`, targetIDs, kinds)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EntityRecord
	for rows.Next() {
		var rec EntityRecord
		var attrsRaw []byte
		if err := rows.Scan(&rec.ID, &rec.TargetID, &rec.Kind, &rec.Name, &attrsRaw, &rec.CreatedAt); err != nil {
			return nil, err
		}
		if len(attrsRaw) > 0 {
			if err := json.Unmarshal(attrsRaw, &rec.Attrs); err != nil {
				return nil, fmt.Errorf("unmarshal entity attrs: %w", err)
			}
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func containsStr(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// anyStrings flattens an attrs value that went through JSON ([]any) or was
// set directly in Go ([]string).
func anyStrings(v any) []string {
	switch x := v.(type) {
	case []string:
		return x
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// ---------- Device Sessions ----------

// SetDeviceController persists who currently controls a device ("agent" or "operator").
func (s *Store) SetDeviceController(ctx context.Context, sess DeviceSession) error {
	if strings.TrimSpace(sess.HostID) == "" || strings.TrimSpace(sess.DeviceID) == "" {
		return errors.New("host_id and device_id are required")
	}
	if sess.ID == "" {
		sess.ID = sess.HostID + ":" + sess.DeviceID
	}
	if sess.Controller == "" {
		sess.Controller = "agent"
	}
	if sess.Controller != "agent" && sess.Controller != "operator" {
		return fmt.Errorf("invalid controller %q: must be agent or operator", sess.Controller)
	}
	sess.UpdatedAt = s.currentTime()
	if !sess.LockUntil.IsZero() {
		sess.LockUntil = sess.LockUntil.UTC()
	}

	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.mem.deviceSessions[sess.HostID+":"+sess.DeviceID] = sess
		return nil
	}

	var lockUntil sql.NullTime
	if !sess.LockUntil.IsZero() {
		lockUntil = sql.NullTime{Time: sess.LockUntil, Valid: true}
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO revlab_device_sessions (id, host_id, device_id, task_id, controller, agent_name, lock_until, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
ON CONFLICT (id) DO UPDATE SET
	host_id    = EXCLUDED.host_id,
	device_id  = EXCLUDED.device_id,
	task_id    = EXCLUDED.task_id,
	controller = EXCLUDED.controller,
	agent_name = EXCLUDED.agent_name,
	lock_until = EXCLUDED.lock_until,
	updated_at = EXCLUDED.updated_at`,
		sess.ID, sess.HostID, sess.DeviceID, sess.TaskID, sess.Controller,
		sess.AgentName, lockUntil, sess.UpdatedAt,
	)
	return err
}

// GetDeviceSession fetches the control state for (hostID, deviceID).
func (s *Store) GetDeviceSession(ctx context.Context, hostID, deviceID string) (DeviceSession, bool, error) {
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		sess, ok := s.mem.deviceSessions[hostID+":"+deviceID]
		return sess, ok, nil
	}

	var sess DeviceSession
	var lockUntil sql.NullTime
	err := s.db.QueryRowContext(ctx, `
SELECT id, host_id, device_id, task_id, controller, agent_name, lock_until, updated_at
FROM revlab_device_sessions
WHERE host_id = $1 AND device_id = $2
ORDER BY updated_at DESC
LIMIT 1`, hostID, deviceID).Scan(
		&sess.ID, &sess.HostID, &sess.DeviceID, &sess.TaskID,
		&sess.Controller, &sess.AgentName, &lockUntil, &sess.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return DeviceSession{}, false, nil
	}
	if err != nil {
		return DeviceSession{}, false, err
	}
	if lockUntil.Valid {
		sess.LockUntil = lockUntil.Time.UTC()
	}
	return sess, true, nil
}

// ---------- Helpers ----------

type rowScanner interface {
	Scan(dest ...any) error
}

func scanHostRow(sc rowScanner) (HostRecord, error) {
	var rec HostRecord
	var osStr, archStr string
	var toolsRaw, devicesRaw []byte
	if err := sc.Scan(
		&rec.ID, &rec.Name, &osStr, &archStr, &rec.Endpoint, &rec.Online,
		&toolsRaw, &devicesRaw, &rec.LastSeen, &rec.UpdatedAt,
	); err != nil {
		return HostRecord{}, err
	}
	rec.OS = revlab.HostOS(osStr)
	rec.Arch = revlab.HostArch(archStr)
	if len(toolsRaw) > 0 {
		if err := json.Unmarshal(toolsRaw, &rec.Tools); err != nil {
			return HostRecord{}, fmt.Errorf("unmarshal host tools: %w", err)
		}
	}
	if len(devicesRaw) > 0 {
		if err := json.Unmarshal(devicesRaw, &rec.Devices); err != nil {
			return HostRecord{}, fmt.Errorf("unmarshal host devices: %w", err)
		}
	}
	return rec, nil
}

func marshalJSONSlice[T any](in []T) ([]byte, error) {
	if len(in) == 0 {
		return []byte("[]"), nil
	}
	return json.Marshal(in)
}

func marshalJSONMap(in map[string]any) ([]byte, error) {
	if len(in) == 0 {
		return []byte("{}"), nil
	}
	return json.Marshal(in)
}

func cloneHostRecord(h HostRecord) HostRecord {
	out := h
	if h.Tools != nil {
		out.Tools = make([]string, len(h.Tools))
		copy(out.Tools, h.Tools)
	}
	if h.Devices != nil {
		out.Devices = make([]revlab.DeviceSummary, len(h.Devices))
		copy(out.Devices, h.Devices)
	}
	return out
}

func cloneTargetRecord(t TargetRecord) TargetRecord {
	out := t
	if t.ObfuscationTags != nil {
		out.ObfuscationTags = make([]string, len(t.ObfuscationTags))
		copy(out.ObfuscationTags, t.ObfuscationTags)
	}
	if t.Meta != nil {
		out.Meta = make(map[string]any, len(t.Meta))
		maps.Copy(out.Meta, t.Meta)
	}
	return out
}

func cloneEntityRecord(e EntityRecord) EntityRecord {
	out := e
	if e.Attrs != nil {
		out.Attrs = make(map[string]any, len(e.Attrs))
		maps.Copy(out.Attrs, e.Attrs)
	}
	return out
}
