package graph

import (
	"sort"
	"strings"

	"aegischain/internal/models"
)

// Score weights used to combine path-neutralization frequency with
// betweenness centrality on the critical-path subgraph.
const (
	impactWeight      = 0.70
	betweennessWeight = 0.30
)

// RankChokePoints scores nodes and edges by how many critical attack paths they
// neutralize if hardened or monitored, blended with normalized Brandes
// betweenness centrality over the union of those paths.
//
// Score = 100 * (0.70 * pathsNeutralized/totalPaths + 0.30 * betweenness).
// Entry and crown-jewel nodes are excluded from node ranking because they are
// endpoints of every path rather than intermediate defensive pivots.
func RankChokePoints(topo *models.Topology, paths []models.AttackPath) []models.ChokePoint {
	total := len(paths)
	if total == 0 {
		return []models.ChokePoint{}
	}

	nodes := map[string]models.Node{}
	edges := map[string]models.Edge{}
	if topo != nil {
		for _, n := range topo.Nodes {
			nodes[n.ID] = n
		}
		for _, e := range topo.Edges {
			edges[e.ID] = e
		}
	}

	nodeHits := map[string]int{}
	edgeHits := map[string]int{}
	seenEdges := map[string]struct{}{}
	for _, p := range paths {
		pathNodes := map[string]struct{}{}
		for _, id := range p.NodeIDs {
			pathNodes[id] = struct{}{}
		}
		for id := range pathNodes {
			if n, ok := nodes[id]; ok && (n.IsEntry || n.IsCrownJewel) {
				continue
			}
			nodeHits[id]++
		}
		pathEdges := map[string]struct{}{}
		for _, id := range p.EdgeIDs {
			pathEdges[id] = struct{}{}
			edgeHits[id]++
		}
		for id := range pathEdges {
			seenEdges[id] = struct{}{}
		}
	}

	subOut, subNodes := criticalSubgraph(edges, seenEdges, paths)
	nodeBetween, edgeBetween := brandesBetweenness(subNodes, subOut)

	var out []models.ChokePoint
	for id, hits := range nodeHits {
		if hits <= 0 {
			continue
		}
		n := nodes[id]
		label := n.Label
		if label == "" {
			label = id
		}
		impact := float64(hits) / float64(total)
		between := clamp01(nodeBetween[id])
		out = append(out, models.ChokePoint{
			ID:               id,
			Kind:             "node",
			Label:            label,
			Zone:             n.Zone,
			PathsNeutralized: hits,
			TotalPaths:       total,
			ImpactPercent:    round2(impact * 100),
			Betweenness:      round2(between),
			Score:            round2(100 * (impactWeight*impact + betweennessWeight*between)),
			Controls:         append([]string(nil), n.Controls...),
			Recommendation:   nodeRecommendation(n),
		})
	}

	for id, hits := range edgeHits {
		if hits <= 0 {
			continue
		}
		e := edges[id]
		label := e.Relation
		if label == "" {
			label = e.From + " -> " + e.To
		}
		impact := float64(hits) / float64(total)
		between := clamp01(edgeBetween[edgeKey(e.From, e.To)])
		rec := "Control and monitor this relationship: restrict access and add high-fidelity detections"
		if e.TacticID != "" {
			rec += " mapped to " + e.TacticID
		}
		rec += "."
		out = append(out, models.ChokePoint{
			ID:               id,
			Kind:             "edge",
			Label:            label,
			Zone:             nodes[e.From].Zone,
			PathsNeutralized: hits,
			TotalPaths:       total,
			ImpactPercent:    round2(impact * 100),
			Betweenness:      round2(between),
			Score:            round2(100 * (impactWeight*impact + betweennessWeight*between)),
			Recommendation:   rec,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if a.PathsNeutralized != b.PathsNeutralized {
			return a.PathsNeutralized > b.PathsNeutralized
		}
		if a.Kind != b.Kind {
			return a.Kind == "node"
		}
		return a.ID < b.ID
	})
	return out
}

// criticalSubgraph builds the directed graph formed by the union of edges
// present in the critical paths.
func criticalSubgraph(edges map[string]models.Edge, selected map[string]struct{}, paths []models.AttackPath) (map[string][]string, []string) {
	out := map[string][]string{}
	nodeSet := map[string]struct{}{}
	addEdge := func(from, to string) {
		if from == to {
			return
		}
		for _, existing := range out[from] {
			if existing == to {
				return
			}
		}
		out[from] = append(out[from], to)
		nodeSet[from] = struct{}{}
		nodeSet[to] = struct{}{}
	}

	for id := range selected {
		if e, ok := edges[id]; ok {
			addEdge(e.From, e.To)
		}
	}
	// Fall back to consecutive path node pairs when edge metadata is absent.
	if len(out) == 0 {
		for _, p := range paths {
			for i := 0; i+1 < len(p.NodeIDs); i++ {
				addEdge(p.NodeIDs[i], p.NodeIDs[i+1])
			}
		}
	}

	nodes := make([]string, 0, len(nodeSet))
	for id := range nodeSet {
		nodes = append(nodes, id)
	}
	sort.Strings(nodes)
	for id := range out {
		sort.Strings(out[id])
	}
	return out, nodes
}

// brandesBetweenness computes normalized Brandes betweenness centrality for
// nodes and directed edges of the critical-path subgraph.
func brandesBetweenness(nodes []string, out map[string][]string) (map[string]float64, map[string]float64) {
	nodeCentrality := map[string]float64{}
	edgeCentrality := map[string]float64{}
	n := len(nodes)
	if n <= 2 {
		return nodeCentrality, edgeCentrality
	}

	for _, s := range nodes {
		stack := []string{}
		queue := []string{s}
		pred := map[string][]string{}
		sigma := map[string]float64{s: 1}
		dist := map[string]int{s: 0}

		for head := 0; head < len(queue); head++ {
			v := queue[head]
			stack = append(stack, v)
			for _, w := range out[v] {
				if _, seen := dist[w]; !seen {
					dist[w] = dist[v] + 1
					queue = append(queue, w)
				}
				if dist[w] == dist[v]+1 {
					sigma[w] += sigma[v]
					pred[w] = append(pred[w], v)
				}
			}
		}

		delta := map[string]float64{}
		for i := len(stack) - 1; i >= 0; i-- {
			w := stack[i]
			for _, v := range pred[w] {
				if sigma[w] == 0 {
					continue
				}
				contrib := (sigma[v] / sigma[w]) * (1 + delta[w])
				delta[v] += contrib
				if v != s {
					edgeCentrality[edgeKey(v, w)] += contrib
				}
			}
			if w != s {
				nodeCentrality[w] += delta[w]
			}
		}
	}

	normalizer := float64((n - 1) * (n - 2))
	for id := range nodeCentrality {
		nodeCentrality[id] /= normalizer
	}
	for key := range edgeCentrality {
		edgeCentrality[key] /= normalizer
	}
	return nodeCentrality, edgeCentrality
}

func edgeKey(from, to string) string {
	return from + "->" + to
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func round2(v float64) float64 {
	return float64(int(v*100+0.5)) / 100
}

func nodeRecommendation(n models.Node) string {
	switch strings.ToLower(n.Type) {
	case "identity":
		return "Harden this identity: enforce phishing-resistant MFA, least privilege, Tier-0 separation, and IdP alerting on anomalous use."
	case "service":
		return "Harden this service account: scope privileges, use just-in-time access, and alert on unusual service logons."
	case "host":
		return "Harden this host: deploy behavioral EDR, restrict local admin rights, and patch exposed services."
	case "crown_jewel":
		return "Protect this asset with strict access control, encryption, and DLP validation."
	default:
		return "Prioritize least-privilege hardening and high-fidelity monitoring at this pivot."
	}
}
