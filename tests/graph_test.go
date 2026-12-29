package tests

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"aegischain/internal/graph"
	"aegischain/internal/models"
	"aegischain/internal/reporter"
	"aegischain/internal/telemetry"
)

func samplePath(name string) string {
	return filepath.Join("..", "sample_data", name)
}

func loadSampleTopology(t *testing.T) *models.Topology {
	t.Helper()
	topo, err := graph.LoadTopology(samplePath("enterprise_graph.json"))
	if err != nil {
		t.Fatalf("LoadTopology(sample) = %v", err)
	}
	return topo
}

func writeTempJSON(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "input.json")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp file: %v", err)
	}
	return p
}

func TestLoadTopologySample(t *testing.T) {
	topo := loadSampleTopology(t)
	if topo.Name == "" {
		t.Fatal("expected non-empty topology name")
	}
	if len(topo.Nodes) != 13 {
		t.Errorf("nodes = %d, want 13", len(topo.Nodes))
	}
	if len(topo.Edges) != 18 {
		t.Errorf("edges = %d, want 18", len(topo.Edges))
	}
	if len(topo.Scenario) != 8 {
		t.Errorf("scenario steps = %d, want 8", len(topo.Scenario))
	}
}

func TestLoadTopologyValidationFailures(t *testing.T) {
	cases := []struct {
		name    string
		content string
		want    string
	}{
		{"invalid json", `{broken`, "decode"},
		{"trailing garbage", `{"nodes":[]} trailing`, "trailing"},
		{"no nodes", `{"name":"x","nodes":[],"edges":[]}`, "at least one node"},
		{"duplicate node", `{"nodes":[{"id":"a"},{"id":"a"}],"edges":[]}`, "duplicate node"},
		{"dangling edge", `{"nodes":[{"id":"a"}],"edges":[{"id":"e1","from":"a","to":"ghost"}]}`, "unknown target"},
		{"self loop", `{"nodes":[{"id":"a"}],"edges":[{"id":"e1","from":"a","to":"a"}]}`, "self-loop"},
		{"negative weight", `{"nodes":[{"id":"a"},{"id":"b"}],"edges":[{"id":"e1","from":"a","to":"b","weight":-1}]}`, "non-negative"},
		{"criticality range", `{"nodes":[{"id":"a","criticality":9}],"edges":[]}`, "criticality"},
		{"scenario tactic", `{"nodes":[{"id":"a"}],"edges":[],"scenario":[{"id":"S1","tactic_id":""}]}`, "tactic_id"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := graph.LoadTopology(writeTempJSON(t, tc.content))
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.want)) {
				t.Fatalf("LoadTopology() error = %v, want substring %q", err, tc.want)
			}
		})
	}

	if _, err := graph.LoadTopology(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("expected error for missing file")
	}
	if _, err := graph.LoadTopology(t.TempDir()); err == nil {
		t.Error("expected error when path is a directory")
	}
}

func TestLoadTelemetryFormats(t *testing.T) {
	arrayFile := writeTempJSON(t, `[{"id":"e1","tactic_id":"ta0001","confidence":0.9,"status":"fired"}]`)
	wrapperFile := writeTempJSON(t, `{"events":[{"id":"e1","tactic_id":" ta0006 ","severity":"HIGH"}]}`)

	for _, path := range []string{arrayFile, wrapperFile} {
		events, err := graph.LoadTelemetry(path)
		if err != nil {
			t.Fatalf("LoadTelemetry(%s) = %v", path, err)
		}
		if len(events) != 1 {
			t.Fatalf("events = %d, want 1", len(events))
		}
		if events[0].TacticID != "TA0001" && events[0].TacticID != "TA0006" {
			t.Errorf("tactic not normalized: %q", events[0].TacticID)
		}
	}
}

func TestLoadScenarioFormats(t *testing.T) {
	arrayFile := writeTempJSON(t, `[{"id":"S1","tactic_id":"ta0002"}]`)
	wrapperFile := writeTempJSON(t, `{"steps":[{"id":"S1","tactic_id":"TA0002"}]}`)
	for _, path := range []string{arrayFile, wrapperFile} {
		steps, err := graph.LoadScenario(path)
		if err != nil {
			t.Fatalf("LoadScenario(%s) = %v", path, err)
		}
		if len(steps) != 1 || steps[0].Order != 1 || steps[0].TacticID != "TA0002" {
			t.Errorf("unexpected steps: %+v", steps)
		}
	}
}

func TestFindShortestPathsSample(t *testing.T) {
	topo := loadSampleTopology(t)
	paths, err := graph.FindShortestPaths(topo)
	if err != nil {
		t.Fatalf("FindShortestPaths() = %v", err)
	}
	if len(paths) == 0 {
		t.Fatal("expected at least one shortest path")
	}
	for _, p := range paths {
		if p.Length != 3 || !p.Critical {
			t.Errorf("path %s length=%d critical=%v, want length 3 and critical", p.ID, p.Length, p.Critical)
		}
		if p.EntryID != "ext-contractor-vpn" || p.TargetID != "vault-secrets" {
			t.Errorf("unexpected shortest path endpoints: %s -> %s", p.EntryID, p.TargetID)
		}
		if len(p.NodeIDs) != p.Length+1 || len(p.EdgeIDs) != p.Length {
			t.Errorf("path %s has inconsistent node/edge slices", p.ID)
		}
	}

	again, err := graph.FindShortestPaths(topo)
	if err != nil {
		t.Fatalf("second FindShortestPaths() = %v", err)
	}
	if !reflect.DeepEqual(paths, again) {
		t.Error("path enumeration is not deterministic")
	}
}

func TestFindCriticalPathsSample(t *testing.T) {
	topo := loadSampleTopology(t)
	paths, err := graph.FindAttackPaths(topo)
	if err != nil {
		t.Fatalf("FindAttackPaths() = %v", err)
	}
	if len(paths) < 4 {
		t.Fatalf("expected several critical/alternate paths, got %d", len(paths))
	}
	seen := map[string]bool{}
	shortest := 0
	for i, p := range paths {
		if p.Length < 3 || p.Length > 4 {
			t.Errorf("path %s has length %d outside [3,4]", p.ID, p.Length)
		}
		if i > 0 && paths[i-1].Length > p.Length {
			t.Error("paths are not sorted by ascending length")
		}
		if p.Critical {
			shortest++
		}
		key := strings.Join(p.NodeIDs, ">") + "|" + strings.Join(p.EdgeIDs, ",")
		if seen[key] {
			t.Errorf("duplicate path enumerated: %s", key)
		}
		seen[key] = true
		if len(p.TacticIDs) != p.Length {
			t.Errorf("path %s tactic count %d != length %d", p.ID, len(p.TacticIDs), p.Length)
		}
	}
	if shortest == 0 || shortest == len(paths) {
		t.Errorf("expected a mix of shortest and alternate paths, got %d/%d shortest", shortest, len(paths))
	}
}

func TestFindPathsCycleSafety(t *testing.T) {
	topo := &models.Topology{
		Name: "cyclic",
		Nodes: []models.Node{
			{ID: "entry", IsEntry: true},
			{ID: "a"}, {ID: "b"},
			{ID: "jewel", IsCrownJewel: true},
		},
		Edges: []models.Edge{
			{ID: "e1", From: "entry", To: "a", Weight: 1},
			{ID: "e2", From: "a", To: "b", Weight: 1},
			{ID: "e3", From: "b", To: "a", Weight: 1},
			{ID: "e4", From: "b", To: "jewel", Weight: 1},
			{ID: "e5", From: "a", To: "jewel", Weight: 1},
		},
	}
	paths, err := graph.FindCriticalPaths(topo, graph.PathOptions{MaxExtraHops: 3, MaxPaths: 100})
	if err != nil {
		t.Fatalf("FindCriticalPaths() = %v", err)
	}
	if len(paths) < 2 {
		t.Fatalf("expected 2 simple paths through cycle, got %d", len(paths))
	}
	for _, p := range paths {
		seen := map[string]bool{}
		for _, id := range p.NodeIDs {
			if seen[id] {
				t.Errorf("path %s repeats node %s", p.ID, id)
			}
			seen[id] = true
		}
	}
}

func TestFindPathsEdgeCases(t *testing.T) {
	base := func() *models.Topology {
		return &models.Topology{
			Nodes: []models.Node{{ID: "a", IsEntry: true}, {ID: "b"}, {ID: "c", IsCrownJewel: true}},
			Edges: []models.Edge{{ID: "e1", From: "a", To: "b"}, {ID: "e2", From: "b", To: "c"}},
		}
	}
	if _, err := graph.FindAttackPaths(&models.Topology{Nodes: []models.Node{{ID: "x"}}}); err == nil {
		t.Error("expected error when no entry nodes exist")
	}
	noJewel := base()
	noJewel.Nodes[2].IsCrownJewel = false
	if _, err := graph.FindAttackPaths(noJewel); err == nil {
		t.Error("expected error when no crown jewels exist")
	}
	unreachable := base()
	unreachable.Edges = unreachable.Edges[:1]
	paths, err := graph.FindAttackPaths(unreachable)
	if err != nil || len(paths) != 0 {
		t.Errorf("unreachable graph = (%v, %v), want empty, nil", paths, err)
	}
}

func TestReporterOutputs(t *testing.T) {
	topo := loadSampleTopology(t)
	paths, err := graph.FindAttackPaths(topo)
	if err != nil {
		t.Fatal(err)
	}
	before, err := graph.LoadTelemetry(samplePath("telemetry_before.json"))
	if err != nil {
		t.Fatal(err)
	}
	result := models.AnalysisResult{
		TopologyName:    topo.Name,
		GeneratedAt:     models.NowStamp(),
		NodeCount:       len(topo.Nodes),
		EdgeCount:       len(topo.Edges),
		Entries:         []string{"ext-contractor-vpn", "ext-web-gateway"},
		CrownJewels:     []string{"code-signing-ca", "db-payroll", "vault-secrets"},
		TotalPaths:      len(paths),
		CriticalPaths:   paths,
		ChokePoints:     graph.RankChokePoints(topo, paths),
		Coverage:        telemetry.Audit("before", topo.Scenario, before),
		TelemetrySource: "telemetry_before.json",
	}

	var cliBuf bytes.Buffer
	if err := reporter.WriteAnalysisCLI(&cliBuf, result); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cliBuf.String(), "DEFENSIVE CHOKE POINTS") || !strings.Contains(cliBuf.String(), "Blind Spot") {
		t.Error("CLI report missing expected sections")
	}

	var mdBuf bytes.Buffer
	if err := reporter.WriteAnalysisMarkdown(&mdBuf, result); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(mdBuf.String(), "# AegisChain Analysis:") || !strings.Contains(mdBuf.String(), "## Methodology & Ethics") {
		t.Error("Markdown report missing expected sections")
	}

	jsonBytes, err := reporter.MarshalJSON(result)
	if err != nil {
		t.Fatal(err)
	}
	var decoded models.AnalysisResult
	if err := json.Unmarshal(jsonBytes, &decoded); err != nil {
		t.Fatalf("invalid JSON report: %v", err)
	}
	if decoded.TotalPaths != result.TotalPaths {
		t.Errorf("JSON round-trip total paths = %d, want %d", decoded.TotalPaths, result.TotalPaths)
	}
}
