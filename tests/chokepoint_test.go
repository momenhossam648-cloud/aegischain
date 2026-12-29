package tests

import (
	"testing"

	"aegischain/internal/graph"
	"aegischain/internal/models"
)

func diamondTopology() *models.Topology {
	return &models.Topology{
		Name: "diamond",
		Nodes: []models.Node{
			{ID: "E", Label: "Entry", IsEntry: true},
			{ID: "A", Label: "Pivot A", Type: "host", Zone: "DMZ"},
			{ID: "B", Label: "Pivot B", Type: "identity", Zone: "Corp"},
			{ID: "C", Label: "Central Choke", Type: "identity", Zone: "Tier0"},
			{ID: "CJ", Label: "Crown Jewel", IsCrownJewel: true},
		},
		Edges: []models.Edge{
			{ID: "e1", From: "E", To: "A", Weight: 1},
			{ID: "e2", From: "E", To: "B", Weight: 1},
			{ID: "e3", From: "A", To: "C", Weight: 1},
			{ID: "e4", From: "B", To: "C", Weight: 1},
			{ID: "e5", From: "C", To: "CJ", Weight: 1},
		},
	}
}

func TestRankChokePointsDiamond(t *testing.T) {
	topo := diamondTopology()
	paths, err := graph.FindAttackPaths(topo)
	if err != nil {
		t.Fatalf("FindAttackPaths() = %v", err)
	}
	if len(paths) != 2 {
		t.Fatalf("paths = %d, want 2", len(paths))
	}
	points := graph.RankChokePoints(topo, paths)
	if len(points) == 0 {
		t.Fatal("expected ranked choke points")
	}
	first := points[0]
	if first.Kind != "node" || first.ID != "C" {
		t.Fatalf("top choke point = %s/%s, want node/C", first.Kind, first.ID)
	}
	if first.PathsNeutralized != 2 || first.ImpactPercent != 100 {
		t.Errorf("central choke point stats = %d paths, %.1f%% impact; want 2, 100%%",
			first.PathsNeutralized, first.ImpactPercent)
	}

	for _, p := range points {
		if p.ID == "E" || p.ID == "CJ" {
			t.Errorf("entry/crown-jewel endpoint %s should be excluded from node ranking", p.ID)
		}
		if p.Score < 0 || p.Score > 100 || p.Betweenness < 0 || p.Betweenness > 1 {
			t.Errorf("out-of-range score/betweenness on %s: %.2f / %.2f", p.ID, p.Score, p.Betweenness)
		}
		if p.Recommendation == "" {
			t.Errorf("missing recommendation on %s", p.ID)
		}
	}
	for i := 1; i < len(points); i++ {
		if points[i-1].Score < points[i].Score {
			t.Fatalf("choke points not sorted descending by score at index %d", i)
		}
	}
}

func TestRankChokePointsSample(t *testing.T) {
	topo := loadSampleTopology(t)
	paths, err := graph.FindAttackPaths(topo)
	if err != nil {
		t.Fatal(err)
	}
	points := graph.RankChokePoints(topo, paths)
	if len(points) == 0 {
		t.Fatal("expected choke points for sample topology")
	}
	if points[0].ID != "id-svc-deploy" {
		t.Errorf("top choke point = %s, want id-svc-deploy", points[0].ID)
	}
	hasEdge := false
	for _, p := range points {
		if p.Kind == "edge" {
			hasEdge = true
		}
		if p.ID == "ext-contractor-vpn" || p.ID == "ext-web-gateway" || p.ID == "vault-secrets" || p.ID == "db-payroll" {
			t.Errorf("entry/crown-jewel node %s should be excluded", p.ID)
		}
	}
	if !hasEdge {
		t.Error("expected at least one edge choke point")
	}
}

func TestRankChokePointsEmptyAndEdgeOnly(t *testing.T) {
	if got := graph.RankChokePoints(diamondTopology(), nil); len(got) != 0 {
		t.Errorf("empty paths = %d choke points, want 0", len(got))
	}

	paths := []models.AttackPath{
		{NodeIDs: []string{"E", "A", "CJ"}, EdgeIDs: []string{"e1", "e5"}},
	}
	topo := diamondTopology()
	points := graph.RankChokePoints(topo, paths)
	if len(points) != 3 {
		t.Fatalf("expected 1 node + 2 edge choke points, got %d", len(points))
	}
	edges := map[string]bool{}
	for _, p := range points {
		if p.PathsNeutralized != 1 || p.ImpactPercent != 100 {
			t.Errorf("unexpected choke point: %+v", p)
		}
		if p.Kind == "edge" {
			edges[p.ID] = true
		}
	}
	if !edges["e1"] || !edges["e5"] {
		t.Errorf("expected edges e1 and e5, got %v", edges)
	}
}
