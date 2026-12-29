package graph

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"aegischain/internal/models"
)

// PathOptions controls critical-path enumeration.
type PathOptions struct {
	// MaxExtraHops includes alternate paths up to MaxExtraHops longer than the
	// global minimum hop count. Zero means shortest (hop-minimal) paths only.
	MaxExtraHops int
	// MaxPaths bounds enumeration on dense synthetic graphs.
	MaxPaths int
}

// DefaultPathOptions returns the defaults used by the CLI.
func DefaultPathOptions() PathOptions {
	return PathOptions{MaxExtraHops: 1, MaxPaths: 2000}
}

// DirectedGraph is an indexed, read-only view of a validated topology.
type DirectedGraph struct {
	Nodes       map[string]models.Node
	Out         map[string][]models.Edge
	Entries     []string
	CrownJewels []string
}

// BuildGraph validates a topology and constructs sorted adjacency indexes.
func BuildGraph(topo *models.Topology) (*DirectedGraph, error) {
	if err := ValidateTopology(topo); err != nil {
		return nil, err
	}
	g := &DirectedGraph{
		Nodes: make(map[string]models.Node, len(topo.Nodes)),
		Out:   make(map[string][]models.Edge, len(topo.Nodes)),
	}
	for _, n := range topo.Nodes {
		g.Nodes[n.ID] = n
		if n.IsEntry {
			g.Entries = append(g.Entries, n.ID)
		}
		if n.IsCrownJewel {
			g.CrownJewels = append(g.CrownJewels, n.ID)
		}
	}
	for _, e := range topo.Edges {
		g.Out[e.From] = append(g.Out[e.From], e)
	}
	for id := range g.Out {
		sort.Slice(g.Out[id], func(i, j int) bool {
			return g.Out[id][i].ID < g.Out[id][j].ID
		})
	}
	sort.Strings(g.Entries)
	sort.Strings(g.CrownJewels)
	return g, nil
}

// FindAttackPaths returns hop-minimal critical paths plus bounded
// near-shortest alternatives using DefaultPathOptions.
func FindAttackPaths(topo *models.Topology) ([]models.AttackPath, error) {
	return FindCriticalPaths(topo, DefaultPathOptions())
}

// FindShortestPaths returns every minimum-hop path from any entry node to any
// crown-jewel asset, enumerated with multi-source BFS depth plus DFS.
func FindShortestPaths(topo *models.Topology) ([]models.AttackPath, error) {
	return FindCriticalPaths(topo, PathOptions{MaxExtraHops: 0, MaxPaths: 2000})
}

// FindCriticalPaths enumerates all shortest paths and up to opts.MaxExtraHops
// additional hop levels of alternate critical routes. Results are deduplicated
// and sorted deterministically by length, weight, and node/edge identifiers.
func FindCriticalPaths(topo *models.Topology, opts PathOptions) ([]models.AttackPath, error) {
	if opts.MaxPaths <= 0 {
		opts.MaxPaths = 2000
	}
	if opts.MaxExtraHops < 0 {
		opts.MaxExtraHops = 0
	}
	g, err := BuildGraph(topo)
	if err != nil {
		return nil, err
	}
	if len(g.Entries) == 0 {
		return nil, errors.New("topology defines no entry nodes (is_entry: true)")
	}
	if len(g.CrownJewels) == 0 {
		return nil, errors.New("topology defines no crown-jewel assets (is_crown_jewel: true)")
	}

	minHops := g.shortestHopDistance()
	if minHops < 0 {
		return []models.AttackPath{}, nil
	}

	targets := make(map[string]struct{}, len(g.CrownJewels))
	for _, id := range g.CrownJewels {
		targets[id] = struct{}{}
	}

	seen := make(map[string]struct{})
	var collected []models.AttackPath

	// Phase 1: all hop-minimal (shortest) paths.
	g.enumerate(minHops, targets, func(p models.AttackPath) bool {
		key := pathKey(p)
		if _, dup := seen[key]; dup {
			return false
		}
		seen[key] = struct{}{}
		p.Critical = true
		collected = append(collected, p)
		return len(collected) >= opts.MaxPaths
	})

	// Phase 2: bounded near-shortest alternatives.
	if opts.MaxExtraHops > 0 && len(collected) < opts.MaxPaths {
		upper := minHops + opts.MaxExtraHops
		g.enumerate(upper, targets, func(p models.AttackPath) bool {
			if p.Length <= minHops {
				return false
			}
			key := pathKey(p)
			if _, dup := seen[key]; dup {
				return false
			}
			seen[key] = struct{}{}
			p.Critical = false
			collected = append(collected, p)
			return len(collected) >= opts.MaxPaths
		})
	}

	sortPaths(collected)
	for i := range collected {
		collected[i].ID = fmt.Sprintf("path-%03d", i+1)
	}
	return collected, nil
}

// shortestHopDistance performs a multi-source BFS from all entry nodes and
// returns the minimum hop count needed to reach any crown-jewel asset.
func (g *DirectedGraph) shortestHopDistance() int {
	dist := make(map[string]int, len(g.Nodes))
	queue := make([]string, 0, len(g.Entries))
	for _, id := range g.Entries {
		dist[id] = 0
		queue = append(queue, id)
	}
	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		d := dist[cur]
		for _, e := range g.Out[cur] {
			if _, visited := dist[e.To]; !visited {
				dist[e.To] = d + 1
				queue = append(queue, e.To)
			}
		}
	}

	best := -1
	for _, id := range g.CrownJewels {
		if d, ok := dist[id]; ok && (best < 0 || d < best) {
			best = d
		}
	}
	return best
}

// enumerate performs depth-bounded DFS over simple paths (no repeated nodes)
// from every entry, invoking emit on each path that ends at a crown jewel.
// emit returns true to stop enumeration once a caller-defined cap is reached.
func (g *DirectedGraph) enumerate(maxHops int, targets map[string]struct{}, emit func(models.AttackPath) bool) {
	visited := make(map[string]bool, len(g.Nodes))
	for _, entry := range g.Entries {
		visited[entry] = true
		nodes := []string{entry}
		edges := []string{}
		tactics := []string{}
		g.walk(entry, 0, 0, maxHops, targets, visited, nodes, edges, tactics, emit)
		visited[entry] = false
	}
}

func (g *DirectedGraph) walk(
	cur string,
	hops int,
	weight float64,
	maxHops int,
	targets map[string]struct{},
	visited map[string]bool,
	nodes, edges, tactics []string,
	emit func(models.AttackPath) bool,
) bool {
	if _, isTarget := targets[cur]; isTarget && hops > 0 {
		p := models.AttackPath{
			NodeIDs:     append([]string(nil), nodes...),
			EdgeIDs:     append([]string(nil), edges...),
			TacticIDs:   append([]string(nil), tactics...),
			Length:      hops,
			TotalWeight: weight,
			EntryID:     nodes[0],
			TargetID:    cur,
		}
		if emit(p) {
			return true
		}
	}
	if hops >= maxHops {
		return false
	}
	for _, e := range g.Out[cur] {
		if visited[e.To] {
			continue
		}
		visited[e.To] = true
		newTactics := tactics
		if e.TacticID != "" {
			newTactics = append(append([]string(nil), tactics...), e.TacticID)
		}
		stop := g.walk(
			e.To, hops+1, weight+effectiveWeight(e), maxHops, targets, visited,
			append(nodes, e.To), append(edges, e.ID), newTactics, emit,
		)
		visited[e.To] = false
		if stop {
			return true
		}
	}
	return false
}

// effectiveWeight treats an omitted/zero edge weight as one hop-cost unit.
func effectiveWeight(e models.Edge) float64 {
	if e.Weight <= 0 {
		return 1
	}
	return e.Weight
}

func pathKey(p models.AttackPath) string {
	return strings.Join(p.NodeIDs, ">") + "|" + strings.Join(p.EdgeIDs, ",")
}

func sortPaths(paths []models.AttackPath) {
	sort.Slice(paths, func(i, j int) bool {
		a, b := paths[i], paths[j]
		if a.Length != b.Length {
			return a.Length < b.Length
		}
		if a.TotalWeight != b.TotalWeight {
			return a.TotalWeight < b.TotalWeight
		}
		if a.EntryID != b.EntryID {
			return a.EntryID < b.EntryID
		}
		if a.TargetID != b.TargetID {
			return a.TargetID < b.TargetID
		}
		if ka, kb := strings.Join(a.NodeIDs, ">"), strings.Join(b.NodeIDs, ">"); ka != kb {
			return ka < kb
		}
		return strings.Join(a.EdgeIDs, ",") < strings.Join(b.EdgeIDs, ",")
	})
}
