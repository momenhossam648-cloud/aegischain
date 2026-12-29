package tests

import (
	"testing"

	"aegischain/internal/graph"
	"aegischain/internal/models"
	"aegischain/internal/telemetry"
)

func TestAuditClassification(t *testing.T) {
	scenario := []models.ScenarioStep{
		{ID: "S1", Order: 1, TacticID: "TA0001", TechniqueID: "T1078", AssetID: "host-1"},
		{ID: "S2", Order: 2, TacticID: "TA0002", TechniqueID: "T1059", AssetID: "host-1"},
		{ID: "S3", Order: 3, TacticID: "TA0006", TechniqueID: "T1552", AssetID: "host-1"},
	}
	events := []models.TelemetryEvent{
		{ID: "e1", TacticID: "ta0001", TechniqueID: "T1078", AssetID: "host-1", Source: "edr", Detector: "Logon Rule", Severity: "high", Confidence: 0.9, Status: "fired"},
		{ID: "e2", TacticID: "TA0002", TechniqueID: "T1059", AssetID: "host-1", Source: "edr", Detector: "Script Rule", Severity: "low", Confidence: 0.35, Status: "informational"},
	}
	report := telemetry.Audit("unit", scenario, events)
	if report.TotalSteps != 3 || report.Detected != 1 || report.Partial != 1 || report.BlindSpots != 1 {
		t.Fatalf("counts = %d/%d/%d/%d, want 3/1/1/1",
			report.TotalSteps, report.Detected, report.Partial, report.BlindSpots)
	}
	if report.CoveragePercent != 33.33 || report.WeightedCoveragePercent != 50 {
		t.Errorf("coverage = %.2f / %.2f, want 33.33 / 50", report.CoveragePercent, report.WeightedCoveragePercent)
	}
	if report.Steps[0].Status != models.Detected || report.Steps[1].Status != models.Partial || report.Steps[2].Status != models.BlindSpot {
		t.Errorf("unexpected step verdicts: %+v", report.Steps)
	}
	if len(report.Steps[2].Sources) != 0 {
		t.Error("blind spot should have no correlated sources")
	}
}

func TestAuditCorrelationRules(t *testing.T) {
	step := models.ScenarioStep{ID: "S1", Order: 1, TacticID: "TA0008", TechniqueID: "T1021", AssetID: "srv-1"}
	cases := []struct {
		name   string
		events []models.TelemetryEvent
		want   models.CoverageStatus
	}{
		{
			"suppressed alert",
			[]models.TelemetryEvent{{TacticID: "TA0008", TechniqueID: "T1021", AssetID: "srv-1", Source: "edr", Severity: "critical", Confidence: 0.95, Status: "suppressed"}},
			models.Partial,
		},
		{
			"asset mismatch caps at partial",
			[]models.TelemetryEvent{{TacticID: "TA0008", TechniqueID: "T1021", AssetID: "srv-2", Source: "edr", Severity: "high", Confidence: 0.95, Status: "fired"}},
			models.Partial,
		},
		{
			"tactic-only match caps at partial",
			[]models.TelemetryEvent{{TacticID: "TA0008", TechniqueID: "T9999", AssetID: "srv-1", Source: "edr", Severity: "high", Confidence: 0.95, Status: "fired"}},
			models.Partial,
		},
		{
			"two independent corroborating sources",
			[]models.TelemetryEvent{
				{TacticID: "TA0008", TechniqueID: "T1021", AssetID: "srv-1", Source: "edr", Severity: "medium", Confidence: 0.55, Status: "alert"},
				{TacticID: "TA0008", TechniqueID: "T1021", AssetID: "srv-1", Source: "netflow", Severity: "medium", Confidence: 0.60, Status: "alert"},
			},
			models.Detected,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := telemetry.Audit(tc.name, []models.ScenarioStep{step}, tc.events)
			if got.Steps[0].Status != tc.want {
				t.Errorf("status = %s, want %s (%s)", got.Steps[0].Status, tc.want, got.Steps[0].Notes)
			}
		})
	}
}

func TestCompareBeforeAfterSample(t *testing.T) {
	topo := loadSampleTopology(t)
	beforeEvents, err := graph.LoadTelemetry(samplePath("telemetry_before.json"))
	if err != nil {
		t.Fatal(err)
	}
	afterEvents, err := graph.LoadTelemetry(samplePath("telemetry_after.json"))
	if err != nil {
		t.Fatal(err)
	}

	before := telemetry.Audit("before", topo.Scenario, beforeEvents)
	after := telemetry.Audit("after", topo.Scenario, afterEvents)
	diff := telemetry.Compare(before, after)

	if before.Detected != 1 || before.Partial != 3 || before.BlindSpots != 4 {
		t.Errorf("before counts = %d/%d/%d, want 1/3/4", before.Detected, before.Partial, before.BlindSpots)
	}
	if after.Detected != 7 || after.Partial != 0 || after.BlindSpots != 1 {
		t.Errorf("after counts = %d/%d/%d, want 7/0/1", after.Detected, after.Partial, after.BlindSpots)
	}
	if diff.NewlyCovered != 6 || diff.ResidualBlindSpots != 1 || len(diff.Regressed) != 0 {
		t.Errorf("diff newly covered=%d residual=%d regressed=%d, want 6/1/0",
			diff.NewlyCovered, diff.ResidualBlindSpots, len(diff.Regressed))
	}
	if diff.CoverageDelta <= 0 || diff.WeightedDelta <= 0 {
		t.Errorf("expected positive coverage deltas, got %.2f / %.2f", diff.CoverageDelta, diff.WeightedDelta)
	}
}

func TestCompareRegression(t *testing.T) {
	step := []models.ScenarioStep{{ID: "S1", Order: 1, TacticID: "TA0009"}}
	before := telemetry.Audit("before", step, []models.TelemetryEvent{
		{TacticID: "TA0009", Source: "dlp", Detector: "Rule", Severity: "high", Confidence: 0.9, Status: "fired"},
	})
	after := telemetry.Audit("after", step, []models.TelemetryEvent{
		{TacticID: "TA0009", Source: "dlp", Detector: "Rule", Severity: "low", Confidence: 0.2, Status: "informational"},
	})
	diff := telemetry.Compare(before, after)
	if len(diff.Regressed) != 1 || diff.Regressed[0].Direction != "regressed" {
		t.Errorf("expected one regression, got %+v", diff.Regressed)
	}
	if diff.CoverageDelta >= 0 {
		t.Errorf("expected negative coverage delta, got %.2f", diff.CoverageDelta)
	}
}

func TestListTactics(t *testing.T) {
	tactics := telemetry.ListTactics()
	if len(tactics) != 14 {
		t.Fatalf("tactics = %d, want 14", len(tactics))
	}
	seen := map[string]bool{}
	for _, tac := range tactics {
		if seen[tac.ID] {
			t.Errorf("duplicate tactic ID %s", tac.ID)
		}
		if tac.Name == "" || tac.Description == "" {
			t.Errorf("incomplete catalog entry %+v", tac)
		}
		seen[tac.ID] = true
	}
	for _, id := range []string{"TA0001", "TA0008", "TA0040", "TA0043"} {
		if !seen[id] {
			t.Errorf("missing expected tactic %s", id)
		}
	}
}
