// Package models defines the domain types shared by every AegisChain package.
//
// AegisChain operates exclusively on offline, synthetic JSON topology and
// telemetry files. Nothing in this package represents live network access,
// exploitation tooling, or credential material.
package models

import "time"

// Node represents a synthetic asset in an offline attack graph: an entry
// point, host, service, identity, or high-value crown-jewel asset.
type Node struct {
	ID           string   `json:"id"`
	Label        string   `json:"label"`
	Type         string   `json:"type"`
	Zone         string   `json:"zone"`
	Criticality  int      `json:"criticality"`
	IsEntry      bool     `json:"is_entry,omitempty"`
	IsCrownJewel bool     `json:"is_crown_jewel,omitempty"`
	Controls     []string `json:"controls,omitempty"`
}

// Edge represents a modeled, directed relationship that an assumed adversary
// could traverse between two nodes. Relation is descriptive metadata only.
type Edge struct {
	ID          string  `json:"id"`
	From        string  `json:"from"`
	To          string  `json:"to"`
	Relation    string  `json:"relation"`
	TacticID    string  `json:"tactic_id,omitempty"`
	TechniqueID string  `json:"technique_id,omitempty"`
	Weight      float64 `json:"weight,omitempty"`
	Description string  `json:"description,omitempty"`
}

// ScenarioStep is one emulated, documented step in an authorized purple-team
// scenario, annotated with a MITRE ATT&CK tactic ID.
type ScenarioStep struct {
	ID          string `json:"id"`
	Order       int    `json:"order"`
	TacticID    string `json:"tactic_id"`
	TacticName  string `json:"tactic_name,omitempty"`
	TechniqueID string `json:"technique_id,omitempty"`
	Actor       string `json:"actor,omitempty"`
	AssetID     string `json:"asset_id,omitempty"`
	Description string `json:"description,omitempty"`
}

// Topology is the root document of an offline attack-graph model.
type Topology struct {
	Name        string         `json:"name"`
	Version     string         `json:"version,omitempty"`
	Description string         `json:"description,omitempty"`
	Nodes       []Node         `json:"nodes"`
	Edges       []Edge         `json:"edges"`
	Scenario    []ScenarioStep `json:"scenario,omitempty"`
}

// AttackPath is an ordered chain of nodes and edges from an entry node to a
// crown-jewel asset. Critical marks hop-minimal (shortest) paths.
type AttackPath struct {
	ID          string   `json:"id"`
	NodeIDs     []string `json:"node_ids"`
	EdgeIDs     []string `json:"edge_ids"`
	TacticIDs   []string `json:"tactic_ids"`
	Length      int      `json:"length"`
	TotalWeight float64  `json:"total_weight"`
	EntryID     string   `json:"entry_id"`
	TargetID    string   `json:"target_id"`
	Critical    bool     `json:"critical"`
}

// TelemetryEvent is a single offline detection-log record produced by a
// security control (EDR, SIEM, IdP, DLP, etc.) during an emulated scenario.
type TelemetryEvent struct {
	ID          string  `json:"id"`
	Timestamp   string  `json:"timestamp,omitempty"`
	TacticID    string  `json:"tactic_id"`
	TechniqueID string  `json:"technique_id,omitempty"`
	AssetID     string  `json:"asset_id,omitempty"`
	Source      string  `json:"source"`
	Detector    string  `json:"detector"`
	Severity    string  `json:"severity"`
	Confidence  float64 `json:"confidence"`
	Status      string  `json:"status"`
	Message     string  `json:"message,omitempty"`
}

// CoverageStatus is the audit verdict for a single scenario step.
type CoverageStatus string

const (
	Detected  CoverageStatus = "Detected"
	Partial   CoverageStatus = "Partial"
	BlindSpot CoverageStatus = "Blind Spot"
)

// StepCoverage holds the audit verdict and supporting evidence for one step.
type StepCoverage struct {
	Step          ScenarioStep   `json:"step"`
	Status        CoverageStatus `json:"status"`
	MatchedEvents int            `json:"matched_events"`
	Sources       []string       `json:"sources,omitempty"`
	Detectors     []string       `json:"detectors,omitempty"`
	MaxConfidence float64        `json:"max_confidence"`
	Notes         string         `json:"notes"`
}

// CoverageReport summarizes telemetry coverage for an entire scenario.
type CoverageReport struct {
	Name                    string         `json:"name"`
	GeneratedAt             string         `json:"generated_at"`
	TotalSteps              int            `json:"total_steps"`
	Detected                int            `json:"detected"`
	Partial                 int            `json:"partial"`
	BlindSpots              int            `json:"blind_spots"`
	CoveragePercent         float64        `json:"coverage_percent"`
	WeightedCoveragePercent float64        `json:"weighted_coverage_percent"`
	Steps                   []StepCoverage `json:"steps"`
}

// ChokePoint ranks a node or edge by how many critical attack paths it
// disrupts if hardened or monitored.
type ChokePoint struct {
	ID               string   `json:"id"`
	Kind             string   `json:"kind"` // "node" or "edge"
	Label            string   `json:"label"`
	Zone             string   `json:"zone,omitempty"`
	PathsNeutralized int      `json:"paths_neutralized"`
	TotalPaths       int      `json:"total_paths"`
	ImpactPercent    float64  `json:"impact_percent"`
	Betweenness      float64  `json:"betweenness"`
	Score            float64  `json:"score"`
	Controls         []string `json:"controls,omitempty"`
	Recommendation   string   `json:"recommendation"`
}

// AnalysisResult is the complete output of the analyze command.
type AnalysisResult struct {
	TopologyName    string         `json:"topology_name"`
	GeneratedAt     string         `json:"generated_at"`
	NodeCount       int            `json:"node_count"`
	EdgeCount       int            `json:"edge_count"`
	Entries         []string       `json:"entries"`
	CrownJewels     []string       `json:"crown_jewels"`
	TotalPaths      int            `json:"total_paths"`
	CriticalPaths   []AttackPath   `json:"critical_paths"`
	ChokePoints     []ChokePoint   `json:"choke_points"`
	Coverage        CoverageReport `json:"coverage"`
	TelemetrySource string         `json:"telemetry_source"`
}

// StepDiff captures a status transition for a single scenario step.
type StepDiff struct {
	StepID      string         `json:"step_id"`
	TacticID    string         `json:"tactic_id"`
	Before      CoverageStatus `json:"before"`
	After       CoverageStatus `json:"after"`
	Direction   string         `json:"direction"` // "improved", "regressed", "unchanged"
	BeforeNotes string         `json:"before_notes,omitempty"`
	AfterNotes  string         `json:"after_notes,omitempty"`
}

// DiffReport compares two coverage audits of the same scenario.
type DiffReport struct {
	GeneratedAt        string     `json:"generated_at"`
	ScenarioSteps      int        `json:"scenario_steps"`
	BeforeSource       string     `json:"before_source"`
	AfterSource        string     `json:"after_source"`
	BeforeCoverage     float64    `json:"before_coverage_percent"`
	AfterCoverage      float64    `json:"after_coverage_percent"`
	CoverageDelta      float64    `json:"coverage_delta_percent"`
	BeforeWeighted     float64    `json:"before_weighted_coverage_percent"`
	AfterWeighted      float64    `json:"after_weighted_coverage_percent"`
	WeightedDelta      float64    `json:"weighted_delta_percent"`
	Improved           []StepDiff `json:"improved"`
	Regressed          []StepDiff `json:"regressed"`
	Unchanged          []StepDiff `json:"unchanged"`
	NewlyCovered       int        `json:"newly_covered"`
	ResolvedBlindSpots int        `json:"resolved_blind_spots"`
	ResidualBlindSpots int        `json:"residual_blind_spots"`
}

// Tactic describes an informational MITRE ATT&CK enterprise tactic.
type Tactic struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

// NowStamp returns an RFC3339 UTC timestamp suitable for report metadata.
func NowStamp() string {
	return time.Now().UTC().Format(time.RFC3339)
}
