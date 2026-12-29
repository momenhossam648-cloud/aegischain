// Package graph loads offline topology documents and performs deterministic
// attack-path and choke-point analysis on them.
//
// All input is read from local JSON files with a hard size limit; no network
// access or live system interaction is performed.
package graph

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"aegischain/internal/models"
)

// maxFileBytes caps JSON input size to protect against malformed or huge files.
const maxFileBytes = 10 << 20 // 10 MiB

// LoadTopology reads and validates an offline attack-graph JSON document.
func LoadTopology(path string) (*models.Topology, error) {
	var topo models.Topology
	if err := readJSONFile(path, &topo); err != nil {
		return nil, fmt.Errorf("load topology: %w", err)
	}
	normalizeTopology(&topo)
	if err := ValidateTopology(&topo); err != nil {
		return nil, fmt.Errorf("invalid topology %q: %w", path, err)
	}
	return &topo, nil
}

// LoadTelemetry reads offline detection logs. Both a bare JSON array of events
// and an object with an "events" array are accepted.
func LoadTelemetry(path string) ([]models.TelemetryEvent, error) {
	raw, err := readRawFile(path)
	if err != nil {
		return nil, fmt.Errorf("load telemetry: %w", err)
	}

	var events []models.TelemetryEvent
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		if err := decodeStrict(trimmed, &events); err != nil {
			return nil, fmt.Errorf("decode telemetry %q: %w", path, err)
		}
	} else {
		var wrapper struct {
			Events []models.TelemetryEvent `json:"events"`
		}
		if err := decodeStrict(trimmed, &wrapper); err != nil {
			return nil, fmt.Errorf("decode telemetry %q: %w", path, err)
		}
		events = wrapper.Events
	}

	for i := range events {
		events[i].TacticID = strings.ToUpper(strings.TrimSpace(events[i].TacticID))
		events[i].TechniqueID = strings.ToUpper(strings.TrimSpace(events[i].TechniqueID))
		events[i].AssetID = strings.TrimSpace(events[i].AssetID)
		events[i].Source = strings.TrimSpace(events[i].Source)
		events[i].Detector = strings.TrimSpace(events[i].Detector)
		events[i].Severity = strings.ToLower(strings.TrimSpace(events[i].Severity))
		events[i].Status = strings.ToLower(strings.TrimSpace(events[i].Status))
	}
	return events, nil
}

// LoadScenario optionally loads an external emulated-scenario JSON file. Both
// a bare array of steps and an object with "steps" or "scenario" are accepted.
func LoadScenario(path string) ([]models.ScenarioStep, error) {
	raw, err := readRawFile(path)
	if err != nil {
		return nil, fmt.Errorf("load scenario: %w", err)
	}

	var steps []models.ScenarioStep
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		if err := decodeStrict(trimmed, &steps); err != nil {
			return nil, fmt.Errorf("decode scenario %q: %w", path, err)
		}
	} else {
		var wrapper struct {
			Steps    []models.ScenarioStep `json:"steps"`
			Scenario []models.ScenarioStep `json:"scenario"`
		}
		if err := decodeStrict(trimmed, &wrapper); err != nil {
			return nil, fmt.Errorf("decode scenario %q: %w", path, err)
		}
		if len(wrapper.Steps) > 0 {
			steps = wrapper.Steps
		} else {
			steps = wrapper.Scenario
		}
	}

	for i := range steps {
		steps[i].TacticID = strings.ToUpper(strings.TrimSpace(steps[i].TacticID))
		steps[i].TechniqueID = strings.ToUpper(strings.TrimSpace(steps[i].TechniqueID))
		if steps[i].Order == 0 {
			steps[i].Order = i + 1
		}
	}
	return steps, nil
}

// ValidateTopology checks referential integrity and field constraints of a topology.
func ValidateTopology(t *models.Topology) error {
	if t == nil {
		return errors.New("topology is nil")
	}
	if len(t.Nodes) == 0 {
		return errors.New("topology must define at least one node")
	}

	nodeIDs := make(map[string]struct{}, len(t.Nodes))
	for i, n := range t.Nodes {
		if strings.TrimSpace(n.ID) == "" {
			return fmt.Errorf("nodes[%d]: missing id", i)
		}
		if _, exists := nodeIDs[n.ID]; exists {
			return fmt.Errorf("duplicate node id %q", n.ID)
		}
		if n.Criticality < 0 || n.Criticality > 5 {
			return fmt.Errorf("node %q: criticality must be between 0 and 5", n.ID)
		}
		nodeIDs[n.ID] = struct{}{}
	}

	edgeIDs := make(map[string]struct{}, len(t.Edges))
	for i, e := range t.Edges {
		if strings.TrimSpace(e.ID) == "" {
			return fmt.Errorf("edges[%d]: missing id", i)
		}
		if _, exists := edgeIDs[e.ID]; exists {
			return fmt.Errorf("duplicate edge id %q", e.ID)
		}
		if e.From == e.To {
			return fmt.Errorf("edge %q: self-loop on node %q is not allowed", e.ID, e.From)
		}
		if _, ok := nodeIDs[e.From]; !ok {
			return fmt.Errorf("edge %q: unknown source node %q", e.ID, e.From)
		}
		if _, ok := nodeIDs[e.To]; !ok {
			return fmt.Errorf("edge %q: unknown target node %q", e.ID, e.To)
		}
		if e.Weight < 0 {
			return fmt.Errorf("edge %q: weight must be non-negative", e.ID)
		}
		edgeIDs[e.ID] = struct{}{}
	}

	stepIDs := make(map[string]struct{}, len(t.Scenario))
	for i, s := range t.Scenario {
		if s.TacticID == "" {
			return fmt.Errorf("scenario[%d]: missing tactic_id", i)
		}
		if s.ID != "" {
			if _, exists := stepIDs[s.ID]; exists {
				return fmt.Errorf("duplicate scenario step id %q", s.ID)
			}
			stepIDs[s.ID] = struct{}{}
		}
	}
	return nil
}

func normalizeTopology(t *models.Topology) {
	for i := range t.Nodes {
		t.Nodes[i].ID = strings.TrimSpace(t.Nodes[i].ID)
		t.Nodes[i].Label = strings.TrimSpace(t.Nodes[i].Label)
	}
	for i := range t.Edges {
		t.Edges[i].ID = strings.TrimSpace(t.Edges[i].ID)
		t.Edges[i].From = strings.TrimSpace(t.Edges[i].From)
		t.Edges[i].To = strings.TrimSpace(t.Edges[i].To)
		t.Edges[i].TacticID = strings.ToUpper(strings.TrimSpace(t.Edges[i].TacticID))
		t.Edges[i].TechniqueID = strings.ToUpper(strings.TrimSpace(t.Edges[i].TechniqueID))
	}
	for i := range t.Scenario {
		t.Scenario[i].ID = strings.TrimSpace(t.Scenario[i].ID)
		t.Scenario[i].TacticID = strings.ToUpper(strings.TrimSpace(t.Scenario[i].TacticID))
		t.Scenario[i].TechniqueID = strings.ToUpper(strings.TrimSpace(t.Scenario[i].TechniqueID))
		if t.Scenario[i].Order == 0 {
			t.Scenario[i].Order = i + 1
		}
	}
}

func readRawFile(path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("empty file path")
	}
	clean := filepath.Clean(path)
	info, err := os.Stat(clean)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%q is not a regular file", clean)
	}
	if info.Size() > maxFileBytes {
		return nil, fmt.Errorf("%q exceeds the %d-byte safety limit", clean, maxFileBytes)
	}
	return os.ReadFile(clean)
}

func readJSONFile(path string, dst any) error {
	raw, err := readRawFile(path)
	if err != nil {
		return err
	}
	if err := decodeStrict(raw, dst); err != nil {
		return fmt.Errorf("decode JSON: %w", err)
	}
	return nil
}

// decodeStrict rejects trailing garbage after the first JSON value.
func decodeStrict(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("unexpected trailing content after JSON document")
	}
	return nil
}
