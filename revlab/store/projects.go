package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// BusinessProjectRecord represents a multi-object reverse-engineering project
// container (e.g. "登录姿势") that can hold zero, one, or many RevLab targets
// (different app versions, APK + .so components, Android + iOS companions).
type BusinessProjectRecord struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	Description     string    `json:"description,omitempty"`
	ResearchGoal    string    `json:"research_goal,omitempty"`
	Status          string    `json:"status"`
	DefaultDeviceID string    `json:"default_device_id,omitempty"`
	DefaultHostID   string    `json:"default_host_id,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// ProjectObjectRecord links one RevLab TargetRecord to a BusinessProjectRecord
// with an explicit role and version label so multiple projects can share a
// deduplicated target without polluting each other's scope or notes.
type ProjectObjectRecord struct {
	ProjectID  string    `json:"project_id"`
	TargetID   string    `json:"target_id"`
	Role       string    `json:"role"` // primary | version | component | companion
	VersionTag string    `json:"version_tag,omitempty"`
	Notes      string    `json:"notes,omitempty"`
	AddedAt    time.Time `json:"added_at"`
}

func projectObjectKey(projectID, targetID string) string {
	return projectID + "\x00" + targetID
}

var ErrProjectTargetMissing = errors.New("project target not found")

// CreateBusinessProject creates a project and its initial links atomically.
func (s *Store) CreateBusinessProject(ctx context.Context, p BusinessProjectRecord, targetIDs []string) (BusinessProjectRecord, error) {
	p.ID, p.Name = strings.TrimSpace(p.ID), strings.TrimSpace(p.Name)
	if p.ID == "" || p.Name == "" {
		return BusinessProjectRecord{}, errors.New("business project requires id and name")
	}
	now := s.currentTime()
	p.CreatedAt, p.UpdatedAt, p.Status = now, now, "active"
	ids := make([]string, 0, len(targetIDs))
	seen := make(map[string]bool, len(targetIDs))
	for _, id := range targetIDs {
		id = strings.TrimSpace(id)
		if !seen[id] {
			ids = append(ids, id)
			seen[id] = true
		}
	}
	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, ok := s.mem.projects[p.ID]; ok {
			return BusinessProjectRecord{}, errors.New("project already exists")
		}
		for _, id := range ids {
			if _, ok := s.mem.targets[id]; !ok {
				return BusinessProjectRecord{}, ErrProjectTargetMissing
			}
		}
		s.mem.projects[p.ID] = p
		for i, id := range ids {
			role := "component"
			if i == 0 {
				role = "primary"
			}
			s.mem.projectObjects[projectObjectKey(p.ID, id)] = ProjectObjectRecord{ProjectID: p.ID, TargetID: id, Role: role, AddedAt: now}
		}
		return p, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return BusinessProjectRecord{}, err
	}
	defer tx.Rollback()
	err = tx.QueryRowContext(ctx, `
INSERT INTO revlab_projects (id, name, description, research_goal, status, default_device_id, default_host_id, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)
RETURNING created_at, updated_at`, p.ID, p.Name, p.Description, p.ResearchGoal, p.Status, p.DefaultDeviceID, p.DefaultHostID, now).Scan(&p.CreatedAt, &p.UpdatedAt)
	if err != nil {
		return BusinessProjectRecord{}, err
	}
	if len(ids) > 0 {
		res, err := tx.ExecContext(ctx, `
INSERT INTO revlab_project_objects (project_id,target_id,role,added_at)
SELECT $1,t.id,CASE WHEN obj.pos=1 THEN 'primary' ELSE 'component' END,$3
FROM unnest($2::text[]) WITH ORDINALITY AS obj(id,pos)
JOIN revlab_targets t ON t.id=obj.id`, p.ID, ids, now)
		if err != nil {
			return BusinessProjectRecord{}, err
		}
		count, err := res.RowsAffected()
		if err != nil {
			return BusinessProjectRecord{}, err
		}
		if count != int64(len(ids)) {
			return BusinessProjectRecord{}, ErrProjectTargetMissing
		}
	}
	if err := tx.Commit(); err != nil {
		return BusinessProjectRecord{}, err
	}
	p.CreatedAt = p.CreatedAt.UTC()
	p.UpdatedAt = p.UpdatedAt.UTC()
	return p, nil
}

// UpsertBusinessProject creates or updates a business project container.
func (s *Store) UpsertBusinessProject(ctx context.Context, p BusinessProjectRecord) (BusinessProjectRecord, error) {
	p.ID = strings.TrimSpace(p.ID)
	p.Name = strings.TrimSpace(p.Name)
	if p.ID == "" || p.Name == "" {
		return BusinessProjectRecord{}, errors.New("business project requires id and name")
	}
	p.Status = strings.TrimSpace(p.Status)
	if p.Status == "" {
		p.Status = "active"
	} else if p.Status != "active" && p.Status != "archived" {
		return BusinessProjectRecord{}, errors.New("invalid project status")
	}
	now := s.currentTime()
	if p.CreatedAt.IsZero() {
		p.CreatedAt = now
	}
	p.UpdatedAt = now

	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		if prev, ok := s.mem.projects[p.ID]; ok {
			p.CreatedAt = prev.CreatedAt
		}
		s.mem.projects[p.ID] = p
		return p, nil
	}

	err := s.db.QueryRowContext(ctx, `
INSERT INTO revlab_projects (id, name, description, research_goal, status, default_device_id, default_host_id, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    description = EXCLUDED.description,
    research_goal = EXCLUDED.research_goal,
    status = EXCLUDED.status,
    default_device_id = EXCLUDED.default_device_id,
    default_host_id = EXCLUDED.default_host_id,
    updated_at = EXCLUDED.updated_at
RETURNING created_at, updated_at
`, p.ID, p.Name, p.Description, p.ResearchGoal, p.Status, p.DefaultDeviceID, p.DefaultHostID, p.CreatedAt, p.UpdatedAt).
		Scan(&p.CreatedAt, &p.UpdatedAt)
	if err != nil {
		return BusinessProjectRecord{}, fmt.Errorf("upsert business project %s: %w", p.ID, err)
	}
	p.CreatedAt = p.CreatedAt.UTC()
	p.UpdatedAt = p.UpdatedAt.UTC()
	return p, nil
}

// GetBusinessProject returns a single business project by ID.
func (s *Store) GetBusinessProject(ctx context.Context, id string) (BusinessProjectRecord, bool, error) {
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		p, ok := s.mem.projects[id]
		return p, ok, nil
	}
	var p BusinessProjectRecord
	err := s.db.QueryRowContext(ctx, `
SELECT id, name, description, research_goal, status, default_device_id, default_host_id, created_at, updated_at
FROM revlab_projects WHERE id = $1
`, id).Scan(&p.ID, &p.Name, &p.Description, &p.ResearchGoal, &p.Status, &p.DefaultDeviceID, &p.DefaultHostID, &p.CreatedAt, &p.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return BusinessProjectRecord{}, false, nil
	}
	if err != nil {
		return BusinessProjectRecord{}, false, fmt.Errorf("get business project %s: %w", id, err)
	}
	p.CreatedAt = p.CreatedAt.UTC()
	p.UpdatedAt = p.UpdatedAt.UTC()
	return p, true, nil
}

// ListBusinessProjects returns all business projects ordered newest updated first.
func (s *Store) ListBusinessProjects(ctx context.Context) ([]BusinessProjectRecord, error) {
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		out := make([]BusinessProjectRecord, 0, len(s.mem.projects))
		for _, p := range s.mem.projects {
			out = append(out, p)
		}
		sort.Slice(out, func(i, j int) bool {
			if !out[i].UpdatedAt.Equal(out[j].UpdatedAt) {
				return out[i].UpdatedAt.After(out[j].UpdatedAt)
			}
			return out[i].ID < out[j].ID
		})
		return out, nil
	}

	rows, err := s.db.QueryContext(ctx, `
SELECT id, name, description, research_goal, status, default_device_id, default_host_id, created_at, updated_at
FROM revlab_projects
ORDER BY updated_at DESC, id ASC
`)
	if err != nil {
		return nil, fmt.Errorf("list business projects: %w", err)
	}
	defer rows.Close()
	out := make([]BusinessProjectRecord, 0)
	for rows.Next() {
		var p BusinessProjectRecord
		if err := rows.Scan(&p.ID, &p.Name, &p.Description, &p.ResearchGoal, &p.Status, &p.DefaultDeviceID, &p.DefaultHostID, &p.CreatedAt, &p.UpdatedAt); err != nil {
			return nil, err
		}
		p.CreatedAt = p.CreatedAt.UTC()
		p.UpdatedAt = p.UpdatedAt.UTC()
		out = append(out, p)
	}
	return out, rows.Err()
}

// DeleteBusinessProject deletes a business project container, its object links,
// and its project-scoped research lines, keeping the underlying shared RevLab
// targets and other projects' research untouched.
func (s *Store) DeleteBusinessProject(ctx context.Context, id string) (bool, error) {
	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, ok := s.mem.projects[id]; !ok {
			return false, nil
		}
		delete(s.mem.projects, id)
		for k, po := range s.mem.projectObjects {
			if po.ProjectID == id {
				delete(s.mem.projectObjects, k)
			}
		}
		removedLines := make(map[string]bool)
		for k, line := range s.mem.researchLines {
			if line.ProjectID == id {
				removedLines[line.ID] = true
				delete(s.mem.researchLines, k)
			}
		}
		for k, entry := range s.mem.researchEntries {
			if removedLines[entry.LineID] {
				delete(s.mem.researchEntries, k)
			}
		}
		return true, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin delete business project %s: %w", id, err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `DELETE FROM revlab_projects WHERE id = $1`, id)
	if err != nil {
		return false, fmt.Errorf("delete business project %s: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if n > 0 {
		if _, err := tx.ExecContext(ctx, `DELETE FROM revlab_research_lines WHERE project_id = $1`, id); err != nil {
			return false, fmt.Errorf("delete project-scoped research lines for %s: %w", id, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit delete business project %s: %w", id, err)
	}
	return n > 0, nil
}

// AttachProjectObject attaches or updates a target inside a business project.
func (s *Store) AttachProjectObject(ctx context.Context, obj ProjectObjectRecord) (ProjectObjectRecord, error) {
	obj.ProjectID = strings.TrimSpace(obj.ProjectID)
	obj.TargetID = strings.TrimSpace(obj.TargetID)
	if obj.ProjectID == "" || obj.TargetID == "" {
		return ProjectObjectRecord{}, errors.New("project object requires project_id and target_id")
	}
	obj.Role = strings.TrimSpace(obj.Role)
	switch obj.Role {
	case "":
		obj.Role = "primary"
	case "primary", "version", "component", "companion":
	default:
		return ProjectObjectRecord{}, errors.New("invalid object role")
	}
	if obj.AddedAt.IsZero() {
		obj.AddedAt = s.currentTime()
	}

	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, ok := s.mem.projects[obj.ProjectID]; !ok {
			return ProjectObjectRecord{}, fmt.Errorf("business project %q not found", obj.ProjectID)
		}
		if _, ok := s.mem.targets[obj.TargetID]; !ok {
			return ProjectObjectRecord{}, fmt.Errorf("target %q not found", obj.TargetID)
		}
		k := projectObjectKey(obj.ProjectID, obj.TargetID)
		if prev, ok := s.mem.projectObjects[k]; ok {
			obj.AddedAt = prev.AddedAt
		}
		s.mem.projectObjects[k] = obj
		return obj, nil
	}

	err := s.db.QueryRowContext(ctx, `
INSERT INTO revlab_project_objects (project_id, target_id, role, version_tag, notes, added_at)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (project_id, target_id) DO UPDATE SET
    role = EXCLUDED.role,
    version_tag = EXCLUDED.version_tag,
    notes = EXCLUDED.notes
RETURNING added_at
`, obj.ProjectID, obj.TargetID, obj.Role, obj.VersionTag, obj.Notes, obj.AddedAt).Scan(&obj.AddedAt)
	if err != nil {
		return ProjectObjectRecord{}, fmt.Errorf("attach object %s to project %s: %w", obj.TargetID, obj.ProjectID, err)
	}
	obj.AddedAt = obj.AddedAt.UTC()
	return obj, nil
}

// DetachProjectObject removes a target link from a business project without deleting the target.
func (s *Store) DetachProjectObject(ctx context.Context, projectID, targetID string) (bool, error) {
	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		k := projectObjectKey(projectID, targetID)
		if _, ok := s.mem.projectObjects[k]; !ok {
			return false, nil
		}
		delete(s.mem.projectObjects, k)
		return true, nil
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM revlab_project_objects WHERE project_id = $1 AND target_id = $2`, projectID, targetID)
	if err != nil {
		return false, fmt.Errorf("detach project object: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// ListProjectObjects returns all object links for one or all business projects.
// If projectID is empty, returns links across all projects.
func (s *Store) ListProjectObjects(ctx context.Context, projectID string) ([]ProjectObjectRecord, error) {
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		var out []ProjectObjectRecord
		for _, po := range s.mem.projectObjects {
			if projectID != "" && po.ProjectID != projectID {
				continue
			}
			out = append(out, po)
		}
		sort.Slice(out, func(i, j int) bool {
			if !out[i].AddedAt.Equal(out[j].AddedAt) {
				return out[i].AddedAt.Before(out[j].AddedAt)
			}
			return out[i].TargetID < out[j].TargetID
		})
		return out, nil
	}

	var (
		rows *sql.Rows
		err  error
	)
	if projectID != "" {
		rows, err = s.db.QueryContext(ctx, `
SELECT project_id, target_id, role, version_tag, notes, added_at
FROM revlab_project_objects
WHERE project_id = $1
ORDER BY added_at ASC, target_id ASC
`, projectID)
	} else {
		rows, err = s.db.QueryContext(ctx, `
SELECT project_id, target_id, role, version_tag, notes, added_at
FROM revlab_project_objects
ORDER BY added_at ASC, target_id ASC
`)
	}
	if err != nil {
		return nil, fmt.Errorf("list project objects: %w", err)
	}
	defer rows.Close()
	out := make([]ProjectObjectRecord, 0)
	for rows.Next() {
		var po ProjectObjectRecord
		if err := rows.Scan(&po.ProjectID, &po.TargetID, &po.Role, &po.VersionTag, &po.Notes, &po.AddedAt); err != nil {
			return nil, err
		}
		po.AddedAt = po.AddedAt.UTC()
		out = append(out, po)
	}
	return out, rows.Err()
}

// HasOtherProjectReferences reports whether targetID is still referenced by any
// business project other than excludeProjectID (when excludeProjectID is empty,
// checks whether targetID is referenced by ANY business project). Callers use
// this before DeleteTarget to refuse deleting targets shared across projects.
func (s *Store) HasOtherProjectReferences(ctx context.Context, targetID, excludeProjectID string) (bool, error) {
	targetID = strings.TrimSpace(targetID)
	excludeProjectID = strings.TrimSpace(excludeProjectID)
	if targetID == "" {
		return false, nil
	}
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		for _, po := range s.mem.projectObjects {
			if po.TargetID == targetID && po.ProjectID != excludeProjectID {
				return true, nil
			}
		}
		return false, nil
	}
	var exists bool
	err := s.db.QueryRowContext(ctx, `
SELECT EXISTS (
    SELECT 1 FROM revlab_project_objects
    WHERE target_id = $1 AND project_id <> $2
)`, targetID, excludeProjectID).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("check project references for target %s: %w", targetID, err)
	}
	return exists, nil
}
