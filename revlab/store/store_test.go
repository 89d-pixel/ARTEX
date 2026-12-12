package store

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab"
	"github.com/Autumn-27/artex/revlab/callgraph"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestMigrationsEmbeddedSQLValidation(t *testing.T) {
	migs, err := Migrations()
	if err != nil {
		t.Fatalf("Migrations() error: %v", err)
	}
	if len(migs) == 0 {
		t.Fatal("expected at least one embedded migration")
	}
	if migs[0].Version != 1 || migs[0].Name != "0001_init.sql" {
		t.Fatalf("unexpected first migration: %+v", migs[0])
	}

	requiredTables := []string{
		"revlab_schema_migrations",
		"revlab_hosts",
		"revlab_targets",
		"revlab_entities",
		"revlab_callgraph_nodes",
		"revlab_callgraph_edges",
		"revlab_device_sessions",
	}
	sqlText := migs[0].SQL
	for _, tbl := range requiredTables {
		if !strings.Contains(sqlText, "CREATE TABLE IF NOT EXISTS "+tbl) {
			t.Errorf("0001_init.sql missing CREATE TABLE IF NOT EXISTS %s", tbl)
		}
	}
	if !strings.Contains(sqlText, "REFERENCES revlab_targets(id) ON DELETE CASCADE") {
		t.Errorf("0001_init.sql missing ON DELETE CASCADE FK for revlab_entities")
	}
	// Ensure official ARTEX tables are never altered or created.
	// Word-boundary match: the upstream table is "schema_migrations", but our own
	// "revlab_schema_migrations" contains it as a substring and must not trip this.
	forbidden := []*regexp.Regexp{
		regexp.MustCompile(`(?i)(^|[^a-z0-9_])schema_migrations\s*\(`),
		regexp.MustCompile(`(?i)CREATE TABLE (IF NOT EXISTS )?assets\b`),
		regexp.MustCompile(`(?i)ALTER TABLE `),
	}
	for _, re := range forbidden {
		if loc := re.FindStringIndex(sqlText); loc != nil {
			t.Errorf("0001_init.sql must not touch official tables (%q matched %q)", re.String(), sqlText[loc[0]:loc[1]])
		}
	}
}

func TestMemoryStoreCRUDAndHeartbeatStaleness(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, nil)
	if err != nil {
		t.Fatalf("Open(nil) error: %v", err)
	}

	baseTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	st.SetClock(func() time.Time { return baseTime })

	// Upsert 3 hosts with different heartbeat timestamps.
	hosts := []HostRecord{
		{
			ID:       "mac-arm64",
			Name:     "MacBook Pro M4",
			OS:       revlab.HostDarwin,
			Arch:     revlab.ArchARM64,
			Endpoint: "http://127.0.0.1:9701",
			Online:   true,
			Tools:    []string{"ida_pro", "frida", "mumu"},
			Devices: []revlab.DeviceSummary{
				{ID: "mumu-0", Name: "MuMu 12", Kind: revlab.EmuMuMu, Platform: revlab.PlatformAndroid, ABI: "arm64-v8a", Online: true, ADBAddr: "127.0.0.1:26688"},
			},
			LastSeen: baseTime.Add(-10 * time.Second), // fresh
		},
		{
			ID:       "win-amd64",
			Name:     "Win11 RE Box",
			OS:       revlab.HostWindows,
			Arch:     revlab.ArchAMD64,
			Endpoint: "http://10.0.0.5:9701",
			Online:   true,
			Tools:    []string{"x64dbg", "ldplayer"},
			LastSeen: baseTime.Add(-95 * time.Second), // stale
		},
		{
			ID:       "linux-redroid",
			Name:     "Linux Redroid",
			OS:       revlab.HostLinux,
			Arch:     revlab.ArchAMD64,
			Endpoint: "http://10.0.0.6:9701",
			Online:   false, // already offline
			LastSeen: baseTime.Add(-5 * time.Minute),
		},
	}
	for _, h := range hosts {
		if err := st.UpsertHost(ctx, h); err != nil {
			t.Fatalf("UpsertHost(%s) error: %v", h.ID, err)
		}
	}

	gotList, err := st.ListHosts(ctx)
	if err != nil || len(gotList) != 3 {
		t.Fatalf("ListHosts = %d, err=%v", len(gotList), err)
	}
	mac, ok, err := st.GetHost(ctx, "mac-arm64")
	if err != nil || !ok || !mac.ToHostNode().HasOnlineDevice(revlab.PlatformAndroid) {
		t.Fatalf("GetHost(mac-arm64) unexpected: ok=%v err=%v rec=%+v", ok, err, mac)
	}

	// Mark hosts stale if last_seen < baseTime - 60s -> only win-amd64 should flip offline.
	affected, err := st.MarkStaleHostsOffline(ctx, baseTime.Add(-60*time.Second))
	if err != nil {
		t.Fatalf("MarkStaleHostsOffline error: %v", err)
	}
	if affected != 1 {
		t.Fatalf("affected = %d, want 1", affected)
	}
	win, ok, err := st.GetHost(ctx, "win-amd64")
	if err != nil || !ok || win.Online {
		t.Fatalf("win-amd64 should be offline now: %+v", win)
	}
	macAfter, _, _ := st.GetHost(ctx, "mac-arm64")
	if !macAfter.Online {
		t.Fatal("mac-arm64 should still be online")
	}

	// Targets CRUD.
	target := TargetRecord{
		ID:              "tgt-1",
		TaskID:          42,
		AssetID:         1001,
		Kind:            revlab.KindAPK,
		Platform:        revlab.PlatformAndroid,
		SHA256:          "abcdef0123456789",
		Label:           "com.demo.vip",
		RelPath:         "samples/app.apk",
		IsPacked:        true,
		IsObfuscated:    true,
		ObfuscationTags: []string{"ollvm_fla", "string_enc"},
		Meta:            map[string]any{"min_sdk": 24},
	}
	if err := st.UpsertTarget(ctx, target); err != nil {
		t.Fatalf("UpsertTarget error: %v", err)
	}
	targets, err := st.ListTargetsByTask(ctx, 42)
	if err != nil || len(targets) != 1 || targets[0].Label != "com.demo.vip" || !targets[0].IsPacked {
		t.Fatalf("ListTargetsByTask unexpected: %+v err=%v", targets, err)
	}

	// Entities CRUD.
	entities := []EntityRecord{
		{ID: "ent-1", TargetID: "tgt-1", Kind: "native_lib", Name: "libcheck.so", Attrs: map[string]any{"abi": "arm64-v8a"}},
		{ID: "ent-2", TargetID: "tgt-1", Kind: "permission", Name: "android.permission.INTERNET"},
		{ID: "ent-3", TargetID: "tgt-1", Kind: "packer", Name: "360Jiagu"},
	}
	if err := st.UpsertEntities(ctx, entities); err != nil {
		t.Fatalf("UpsertEntities error: %v", err)
	}
	allEnts, err := st.ListEntities(ctx, "tgt-1", "")
	if err != nil || len(allEnts) != 3 {
		t.Fatalf("ListEntities(all) = %d err=%v", len(allEnts), err)
	}
	libs, err := st.ListEntities(ctx, "tgt-1", "native_lib")
	if err != nil || len(libs) != 1 || libs[0].Name != "libcheck.so" {
		t.Fatalf("ListEntities(native_lib) unexpected: %+v err=%v", libs, err)
	}

	// Device session controller CRUD.
	lockUntil := baseTime.Add(15 * time.Minute)
	err = st.SetDeviceController(ctx, DeviceSession{
		HostID:     "mac-arm64",
		DeviceID:   "mumu-0",
		TaskID:     42,
		Controller: "operator",
		AgentName:  "revlab-dynamic-debug",
		LockUntil:  lockUntil,
	})
	if err != nil {
		t.Fatalf("SetDeviceController error: %v", err)
	}
	sess, ok, err := st.GetDeviceSession(ctx, "mac-arm64", "mumu-0")
	if err != nil || !ok || sess.Controller != "operator" || !sess.LockUntil.Equal(lockUntil) {
		t.Fatalf("GetDeviceSession unexpected: ok=%v err=%v sess=%+v", ok, err, sess)
	}
	if err := st.SetDeviceController(ctx, DeviceSession{HostID: "mac-arm64", DeviceID: "mumu-0", Controller: "bogus"}); err == nil {
		t.Fatal("expected error for invalid controller")
	}
}

func TestMemoryStoreCallGraphDynamicHitAccumulation(t *testing.T) {
	ctx := context.Background()
	st := NewMemory()

	g := callgraph.New("tgt-cg")
	g.MergeStatic(
		[]callgraph.Node{
			{ID: "a", Name: "Activity.onStart", Lang: callgraph.LangJava, Pkg: "com.demo"},
			{ID: "b", Name: "Java_com_demo_check", Lang: callgraph.LangNative, Pkg: "libcheck.so", Addr: "0x1000"},
			{ID: "c", Name: "secret_hmac", Lang: callgraph.LangNative, Pkg: "libcheck.so", Addr: "0x2000"},
		},
		[]callgraph.Edge{
			{SrcID: "a", DstID: "b", Kind: callgraph.EdgeJNI},
		},
	)
	if err := st.SaveCallGraph(ctx, "tgt-cg", g); err != nil {
		t.Fatalf("SaveCallGraph error: %v", err)
	}

	t0 := time.Date(2026, 6, 1, 15, 0, 0, 0, time.UTC)
	// Concurrent dynamic hits on both existing JNI edge (a->b) and missing dynamic edge (b->c).
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_ = st.RecordDynamicHit(ctx, "tgt-cg", callgraph.DynamicHit{
				SrcID:      "a",
				DstID:      "b",
				Count:      1,
				Timestamp:  t0.Add(time.Duration(idx) * time.Second),
				SampleArgs: "arg_ab",
			})
			_ = st.RecordDynamicHit(ctx, "tgt-cg", callgraph.DynamicHit{
				SrcID:      "b",
				DstID:      "c",
				Count:      2,
				Timestamp:  t0.Add(time.Duration(idx) * time.Second),
				SampleArgs: "arg_bc",
			})
		}(i)
	}
	wg.Wait()

	loaded, err := st.LoadCallGraph(ctx, "tgt-cg")
	if err != nil {
		t.Fatalf("LoadCallGraph error: %v", err)
	}

	jniEdge, ok := loaded.Edge("a", "b", callgraph.EdgeJNI)
	if !ok {
		t.Fatal("missing JNI edge a->b")
	}
	if jniEdge.HitCount != 10 {
		t.Fatalf("a->b HitCount = %d, want 10", jniEdge.HitCount)
	}
	if jniEdge.FirstHitAt == nil || !jniEdge.FirstHitAt.Equal(t0) {
		t.Fatalf("a->b FirstHitAt = %v, want %v", jniEdge.FirstHitAt, t0)
	}

	dynEdge, ok := loaded.Edge("b", "c", callgraph.EdgeDynamic)
	if !ok {
		t.Fatal("expected synthesized dynamic edge b->c")
	}
	if dynEdge.HitCount != 20 {
		t.Fatalf("b->c HitCount = %d, want 20", dynEdge.HitCount)
	}

	nodeC, ok := loaded.Node("c")
	if !ok || nodeC.HitCount != 20 {
		t.Fatalf("node c unexpected: ok=%v node=%+v", ok, nodeC)
	}
}

func TestRecordDynamicHitsClampsAndSaturatesCounts(t *testing.T) {
	ctx := context.Background()
	st := NewMemory()
	hit := callgraph.DynamicHit{SrcID: "java:A.a", DstID: "native:b", Count: math.MaxInt64}
	// Before the clamp, the second report overflowed the int64 counter to a
	// negative number (and to "bigint out of range" in Postgres).
	for i := 0; i < 3; i++ {
		if err := st.RecordDynamicHits(ctx, "tgt-1", []callgraph.DynamicHit{hit}); err != nil {
			t.Fatalf("RecordDynamicHits #%d: %v", i, err)
		}
	}
	g, err := st.LoadCallGraph(ctx, "tgt-1")
	if err != nil {
		t.Fatalf("LoadCallGraph: %v", err)
	}
	for _, n := range g.Nodes() {
		if n.HitCount != 3*callgraph.MaxHitCountPerEvent {
			t.Fatalf("node %s HitCount = %d, want %d (3 clamped reports)", n.ID, n.HitCount, 3*callgraph.MaxHitCountPerEvent)
		}
	}
}

func TestRecordDynamicHitsRejectsWholeBatchOnInvalidHit(t *testing.T) {
	ctx := context.Background()
	st := NewMemory()
	batch := []callgraph.DynamicHit{
		{SrcID: "java:ok.a", DstID: "java:ok.b"},
		{SrcID: strings.Repeat("x", callgraph.MaxHitIDLen+1), DstID: "java:ok.c"},
	}
	err := st.RecordDynamicHits(ctx, "tgt-1", batch)
	if !errors.Is(err, callgraph.ErrInvalidHit) {
		t.Fatalf("RecordDynamicHits err = %v, want ErrInvalidHit", err)
	}
	g, err := st.LoadCallGraph(ctx, "tgt-1")
	if err != nil {
		t.Fatalf("LoadCallGraph: %v", err)
	}
	if n := len(g.Nodes()); n != 0 {
		t.Fatalf("batch with one invalid hit applied %d nodes, want 0 (all-or-nothing)", n)
	}
	if err := st.RecordDynamicHits(ctx, "tgt-1", []callgraph.DynamicHit{{SrcID: "a\x00b", DstID: "c"}}); !errors.Is(err, callgraph.ErrInvalidHit) {
		t.Fatalf("NUL in src_id err = %v, want ErrInvalidHit", err)
	}
}

func TestTargetExists(t *testing.T) {
	ctx := context.Background()
	st := NewMemory()
	if ok, err := st.TargetExists(ctx, "tgt-missing"); err != nil || ok {
		t.Fatalf("TargetExists(missing) = %v, %v; want false, nil", ok, err)
	}
	if err := st.UpsertTarget(ctx, TargetRecord{ID: "tgt-present", Kind: revlab.KindAPK}); err != nil {
		t.Fatalf("UpsertTarget: %v", err)
	}
	if ok, err := st.TargetExists(ctx, "tgt-present"); err != nil || !ok {
		t.Fatalf("TargetExists(present) = %v, %v; want true, nil", ok, err)
	}
	if ok, _ := st.TargetExists(ctx, "  "); ok {
		t.Fatalf("TargetExists(blank) = true, want false")
	}
}

func TestTargetLookupByIDAndSHA256(t *testing.T) {
	ctx := context.Background()
	st := NewMemory()
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	sha := strings.Repeat("ab", 32)
	// Pre-dedup history: the same APK imported three times (two tasks).
	for i, rec := range []TargetRecord{
		{ID: "tgt-c", TaskID: 0, SHA256: sha, Label: "third", CreatedAt: base.Add(2 * time.Hour)},
		{ID: "tgt-a", TaskID: 2, SHA256: sha, Label: "first", CreatedAt: base},
		{ID: "tgt-b", TaskID: 0, SHA256: sha, Label: "second", CreatedAt: base.Add(time.Hour)},
		{ID: "tgt-other", SHA256: strings.Repeat("cd", 32), CreatedAt: base},
	} {
		if err := st.UpsertTarget(ctx, rec); err != nil {
			t.Fatalf("UpsertTarget #%d: %v", i, err)
		}
	}

	got, ok, err := st.GetTargetByID(ctx, "tgt-a")
	if err != nil || !ok || got.TaskID != 2 || got.Label != "first" {
		t.Fatalf("GetTargetByID(task-bound) = %+v, %v, %v", got, ok, err)
	}
	got.Meta = map[string]any{"mutated": true}
	if again, _, _ := st.GetTargetByID(ctx, "tgt-a"); again.Meta != nil {
		t.Fatalf("GetTargetByID returned shared state: %+v", again)
	}
	for _, id := range []string{"tgt-missing", "", "  "} {
		if _, ok, err := st.GetTargetByID(ctx, id); ok || err != nil {
			t.Fatalf("GetTargetByID(%q) = %v, %v; want false, nil", id, ok, err)
		}
	}

	// Oldest wins, whatever the task binding; lookup is case-insensitive.
	got, ok, err = st.FindTargetBySHA256(ctx, strings.ToUpper(sha))
	if err != nil || !ok || got.ID != "tgt-a" {
		t.Fatalf("FindTargetBySHA256 = %q, %v, %v; want tgt-a (oldest)", got.ID, ok, err)
	}
	if _, ok, err := st.FindTargetBySHA256(ctx, strings.Repeat("ef", 32)); ok || err != nil {
		t.Fatalf("FindTargetBySHA256(unknown) = %v, %v", ok, err)
	}
	if _, ok, _ := st.FindTargetBySHA256(ctx, ""); ok {
		t.Fatal("FindTargetBySHA256(\"\") matched a target")
	}
	all, err := st.ListTargetsBySHA256(ctx, sha)
	if err != nil || len(all) != 3 || all[0].ID != "tgt-a" || all[2].ID != "tgt-c" {
		t.Fatalf("ListTargetsBySHA256 = %+v, %v", all, err)
	}
}

func TestDeleteTargetCascades(t *testing.T) {
	ctx := context.Background()
	st := NewMemory()
	for _, id := range []string{"tgt-del", "tgt-keep"} {
		if err := st.UpsertTarget(ctx, TargetRecord{ID: id, SHA256: strings.Repeat("0", 64)}); err != nil {
			t.Fatal(err)
		}
		g := callgraph.New(id)
		g.MergeStatic([]callgraph.Node{{ID: "a"}, {ID: "b"}}, []callgraph.Edge{{SrcID: "a", DstID: "b", Kind: callgraph.EdgeStatic}})
		if err := st.SaveCallGraph(ctx, id, g); err != nil {
			t.Fatal(err)
		}
		if err := st.UpsertEntities(ctx, []EntityRecord{
			{ID: "ff:" + id, TargetID: id, Kind: FlowEntityKind, Name: "flow"},
			{ID: "pm:" + id, TargetID: id, Kind: ProjectMetaEntityKind, Name: ProjectMetaName, Attrs: map[string]any{"device_id": "emulator-5554"}},
			{ID: "pt:" + id + ":7", TargetID: id, Kind: ProjectTaskEntityKind, Name: "7"},
		}); err != nil {
			t.Fatal(err)
		}
	}

	deleted, err := st.DeleteTarget(ctx, "tgt-del")
	if err != nil || !deleted {
		t.Fatalf("DeleteTarget = %v, %v; want true, nil", deleted, err)
	}
	if ok, _ := st.TargetExists(ctx, "tgt-del"); ok {
		t.Fatal("target row survived DeleteTarget")
	}
	if g, _ := st.LoadCallGraph(ctx, "tgt-del"); g.NodeCount() != 0 || g.EdgeCount() != 0 {
		t.Fatalf("call graph survived: %d nodes %d edges", g.NodeCount(), g.EdgeCount())
	}
	if ents, _ := st.ListEntities(ctx, "tgt-del", ""); len(ents) != 0 {
		t.Fatalf("entities survived: %+v", ents)
	}
	// The neighbour is untouched.
	if g, _ := st.LoadCallGraph(ctx, "tgt-keep"); g.NodeCount() != 2 || g.EdgeCount() != 1 {
		t.Fatalf("other target's graph damaged: %d nodes %d edges", g.NodeCount(), g.EdgeCount())
	}
	if ents, _ := st.ListEntities(ctx, "tgt-keep", ""); len(ents) != 3 {
		t.Fatalf("other target's entities damaged: %d", len(ents))
	}
	// Second delete and unknown ids: false, nil (the route turns that into 404).
	for _, id := range []string{"tgt-del", "tgt-never", ""} {
		if deleted, err := st.DeleteTarget(ctx, id); deleted || err != nil {
			t.Fatalf("DeleteTarget(%q) = %v, %v; want false, nil", id, deleted, err)
		}
	}
}

func TestTargetGraphCountsMatchesViewSinkRule(t *testing.T) {
	ctx := context.Background()
	st := NewMemory()
	if err := st.UpsertTarget(ctx, TargetRecord{ID: "tgt-g"}); err != nil {
		t.Fatal(err)
	}
	g := callgraph.New("tgt-g")
	g.MergeStatic([]callgraph.Node{
		{ID: "entry:main", Meta: map[string]any{"is_entry": true}},
		{ID: "java:A.net", Meta: map[string]any{"behavior": "network"}}, // sink: behavior
		{ID: "java:A.flag", Meta: map[string]any{"is_sink": true}},      // sink: flag
		{ID: "sink:crypto"}, // sink: id prefix
		{ID: "java:A.layered", Meta: map[string]any{"layer": "sink"}},                  // sink: explicit layer
		{ID: "java:A.override", Meta: map[string]any{"layer": "app", "is_sink": true}}, // explicit layer wins: not a sink
		{ID: "java:A.both", Meta: map[string]any{"is_entry": true, "is_sink": true}},   // entry wins: not a sink
		{ID: "java:A.flowsink"}, // sink only via a flow
		{ID: "java:A.plain"},
	}, []callgraph.Edge{
		{SrcID: "entry:main", DstID: "java:A.net", Kind: callgraph.EdgeStatic},
		{SrcID: "entry:main", DstID: "java:A.flag", Kind: callgraph.EdgeStatic},
		{SrcID: "java:A.net", DstID: "sink:crypto", Kind: callgraph.EdgeJNI},
	})
	if err := st.SaveCallGraph(ctx, "tgt-g", g); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertEntities(ctx, []EntityRecord{
		// Attrs exactly as the server stores them (JSON round trip -> []any).
		{ID: "ff:1", TargetID: "tgt-g", Kind: FlowEntityKind, Attrs: map[string]any{"sink_node_ids": []any{"java:A.flowsink", "java:A.net", "ghost"}}},
		{ID: "ff:2", TargetID: "tgt-g", Kind: FlowEntityKind, Attrs: map[string]any{"sink_node_ids": []string{"java:A.flowsink"}}},
		{ID: "pm:x", TargetID: "tgt-g", Kind: ProjectMetaEntityKind, Name: ProjectMetaName},
	}); err != nil {
		t.Fatal(err)
	}

	nodes, edges, sinks, flows, err := st.TargetGraphCounts(ctx, "tgt-g")
	if err != nil {
		t.Fatal(err)
	}
	if nodes != 9 || edges != 3 || sinks != 5 || flows != 2 {
		t.Fatalf("counts = nodes %d edges %d sinks %d flows %d; want 9 3 5 2", nodes, edges, sinks, flows)
	}

	batch, err := st.TargetGraphCountsBatch(ctx, []string{"tgt-g", "tgt-g", "tgt-empty", ""})
	if err != nil {
		t.Fatal(err)
	}
	if len(batch) != 2 || batch["tgt-g"].Sinks != 5 || batch["tgt-empty"] != (GraphCounts{}) {
		t.Fatalf("batch = %+v", batch)
	}
	if empty, err := st.TargetGraphCountsBatch(ctx, nil); err != nil || len(empty) != 0 {
		t.Fatalf("batch(nil) = %+v, %v", empty, err)
	}
}

func TestListEntitiesForTargetsFiltersKinds(t *testing.T) {
	ctx := context.Background()
	st := NewMemory()
	for _, id := range []string{"tgt-1", "tgt-2", "tgt-3"} {
		if err := st.UpsertTarget(ctx, TargetRecord{ID: id}); err != nil {
			t.Fatal(err)
		}
		if err := st.UpsertEntities(ctx, []EntityRecord{
			{ID: "pm:" + id, TargetID: id, Kind: ProjectMetaEntityKind, Name: ProjectMetaName},
			{ID: "pt:" + id, TargetID: id, Kind: ProjectTaskEntityKind, Name: "1"},
			{ID: "ff:" + id, TargetID: id, Kind: FlowEntityKind, Name: "f"},
		}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := st.ListEntitiesForTargets(ctx, []string{"tgt-1", "tgt-2"}, ProjectMetaEntityKind, ProjectTaskEntityKind)
	if err != nil || len(got) != 4 {
		t.Fatalf("ListEntitiesForTargets = %d entities (%v), want 4", len(got), err)
	}
	for _, e := range got {
		if e.TargetID == "tgt-3" || e.Kind == FlowEntityKind {
			t.Fatalf("unexpected entity %+v", e)
		}
	}
	if all, _ := st.ListEntitiesForTargets(ctx, []string{"tgt-3"}); len(all) != 3 {
		t.Fatalf("no kind filter = %d entities, want 3", len(all))
	}
	if none, err := st.ListEntitiesForTargets(ctx, nil); err != nil || none != nil {
		t.Fatalf("no targets = %v, %v", none, err)
	}
}

// TestPostgresProjectQueries runs the project/dedup/delete SQL against a real
// Postgres. It needs a throwaway database (the test creates and drops its own
// rows but runs migrations), so it only runs when ARTEX_REVLAB_TEST_PG_DSN is
// set, e.g.:
//
//	docker run -d --rm -p 55432:5432 -e POSTGRES_PASSWORD=pw postgres:16-alpine
//	ARTEX_REVLAB_TEST_PG_DSN='postgres://postgres:pw@127.0.0.1:55432/postgres?sslmode=disable' go test ./revlab/store
func TestPostgresProjectQueries(t *testing.T) {
	dsn := os.Getenv("ARTEX_REVLAB_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("ARTEX_REVLAB_TEST_PG_DSN not set")
	}
	ctx := context.Background()
	conn, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	st, err := Open(ctx, conn)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	sha := strings.Repeat("9", 48) + strconv.FormatInt(time.Now().UnixNano()%1e15, 16)
	sha = (sha + strings.Repeat("0", 64))[:64]
	idOld, idNew, idOther := "tgt-old-"+suffix, "tgt-new-"+suffix, "tgt-oth-"+suffix
	t.Cleanup(func() {
		for _, id := range []string{idOld, idNew, idOther} {
			_, _ = st.DeleteTarget(ctx, id)
		}
	})
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	for _, rec := range []TargetRecord{
		{ID: idNew, TaskID: 0, SHA256: sha, Label: "new", CreatedAt: base.Add(time.Minute), Meta: map[string]any{"filename": "a.apk"}},
		{ID: idOld, TaskID: 4, SHA256: sha, Label: "old", CreatedAt: base},
		{ID: idOther, SHA256: strings.Repeat("e", 64), CreatedAt: base},
	} {
		if err := st.UpsertTarget(ctx, rec); err != nil {
			t.Fatalf("UpsertTarget %s: %v", rec.ID, err)
		}
	}
	got, ok, err := st.GetTargetByID(ctx, idNew)
	if err != nil || !ok || got.Meta["filename"] != "a.apk" || got.Label != "new" {
		t.Fatalf("GetTargetByID = %+v, %v, %v", got, ok, err)
	}
	if _, ok, err := st.GetTargetByID(ctx, "tgt-missing-"+suffix); ok || err != nil {
		t.Fatalf("GetTargetByID(missing) = %v, %v", ok, err)
	}
	got, ok, err = st.FindTargetBySHA256(ctx, strings.ToUpper(sha))
	if err != nil || !ok || got.ID != idOld {
		t.Fatalf("FindTargetBySHA256 = %q, %v, %v; want %s", got.ID, ok, err, idOld)
	}
	if all, err := st.ListTargetsBySHA256(ctx, sha); err != nil || len(all) != 2 {
		t.Fatalf("ListTargetsBySHA256 = %d, %v", len(all), err)
	}

	g := callgraph.New(idOld)
	g.MergeStatic([]callgraph.Node{
		{ID: "entry:main", Meta: map[string]any{"is_entry": true}},
		{ID: "java:A.net", Meta: map[string]any{"behavior": "network", "pseudocode": strings.Repeat("x", 1000)}},
		{ID: "java:A.flag", Meta: map[string]any{"is_sink": true}},
		{ID: "sink:crypto"},
		{ID: "java:A.override", Meta: map[string]any{"layer": "app", "is_sink": true}},
		{ID: "java:A.both", Meta: map[string]any{"is_entry": true, "is_sink": true}},
		{ID: "java:A.flowsink"},
		{ID: "java:A.plain"},
	}, []callgraph.Edge{
		{SrcID: "entry:main", DstID: "java:A.net", Kind: callgraph.EdgeStatic},
		{SrcID: "java:A.net", DstID: "sink:crypto", Kind: callgraph.EdgeJNI},
	})
	if err := st.SaveCallGraph(ctx, idOld, g); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertEntities(ctx, []EntityRecord{
		{ID: "ff:" + idOld, TargetID: idOld, Kind: FlowEntityKind, Attrs: map[string]any{"sink_node_ids": []any{"java:A.flowsink", "java:A.net"}}},
		{ID: "pm:" + idOld, TargetID: idOld, Kind: ProjectMetaEntityKind, Name: ProjectMetaName, Attrs: map[string]any{"device_id": "emulator-5554"}},
		{ID: "pt:" + idOld + ":4", TargetID: idOld, Kind: ProjectTaskEntityKind, Name: "4"},
		{ID: "pm:" + idNew, TargetID: idNew, Kind: ProjectMetaEntityKind, Name: ProjectMetaName},
	}); err != nil {
		t.Fatal(err)
	}
	counts, err := st.TargetGraphCountsBatch(ctx, []string{idOld, idNew})
	if err != nil {
		t.Fatalf("TargetGraphCountsBatch: %v", err)
	}
	if c := counts[idOld]; c != (GraphCounts{Nodes: 8, Edges: 2, Sinks: 4, Flows: 1}) {
		t.Fatalf("counts[%s] = %+v; want 8 nodes, 2 edges, 4 sinks, 1 flow", idOld, c)
	}
	if c := counts[idNew]; c != (GraphCounts{}) {
		t.Fatalf("counts[%s] = %+v, want zero", idNew, c)
	}
	ents, err := st.ListEntitiesForTargets(ctx, []string{idOld, idNew}, ProjectMetaEntityKind, ProjectTaskEntityKind)
	if err != nil || len(ents) != 3 {
		t.Fatalf("ListEntitiesForTargets = %d, %v; want 3", len(ents), err)
	}
	if all, err := st.ListEntitiesForTargets(ctx, []string{idOld}); err != nil || len(all) != 3 {
		t.Fatalf("ListEntitiesForTargets(no kinds) = %d, %v; want 3", len(all), err)
	}

	deleted, err := st.DeleteTarget(ctx, idOld)
	if err != nil || !deleted {
		t.Fatalf("DeleteTarget = %v, %v", deleted, err)
	}
	var left int
	for _, q := range []string{
		`SELECT COUNT(*) FROM revlab_callgraph_nodes WHERE target_id = $1`,
		`SELECT COUNT(*) FROM revlab_callgraph_edges WHERE target_id = $1`,
		`SELECT COUNT(*) FROM revlab_entities WHERE target_id = $1`,
		`SELECT COUNT(*) FROM revlab_targets WHERE id = $1`,
	} {
		if err := conn.QueryRowContext(ctx, q, idOld).Scan(&left); err != nil || left != 0 {
			t.Fatalf("%s -> %d rows left (%v)", q, left, err)
		}
	}
	if deleted, err := st.DeleteTarget(ctx, idOld); deleted || err != nil {
		t.Fatalf("second DeleteTarget = %v, %v; want false, nil", deleted, err)
	}
	if got, ok, _ := st.FindTargetBySHA256(ctx, sha); !ok || got.ID != idNew {
		t.Fatalf("after delete FindTargetBySHA256 = %q, %v; want %s", got.ID, ok, idNew)
	}
}
