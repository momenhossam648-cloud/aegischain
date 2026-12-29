// Package telemetry audits offline emulated-scenario steps against offline
// detection logs and reports Detected, Partial, or Blind Spot coverage.
//
// It performs only local JSON record correlation; it does not ingest live logs,
// query endpoints, or execute any adversary behavior.
package telemetry

import (
	"fmt"
	"sort"
	"strings"

	"aegischain/internal/models"
)

const (
	// strongConfidence is the minimum confidence for a single alert to mark a
	// step as Detected (when status and asset correlation also agree).
	strongConfidence = 0.70
	// corroborationConfidence is the minimum confidence for each of two
	// independent sources to collectively mark a step as Detected.
	corroborationConfidence = 0.45
)

// Audit correlates each scenario step with telemetry events by MITRE ATT&CK
// tactic ID, then classifies coverage as Detected, Partial, or Blind Spot.
func Audit(name string, scenario []models.ScenarioStep, events []models.TelemetryEvent) models.CoverageReport {
	report := models.CoverageReport{
		Name:        name,
		GeneratedAt: models.NowStamp(),
		TotalSteps:  len(scenario),
		Steps:       make([]models.StepCoverage, 0, len(scenario)),
	}

	ordered := append([]models.ScenarioStep(nil), scenario...)
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].Order != ordered[j].Order {
			return ordered[i].Order < ordered[j].Order
		}
		return ordered[i].ID < ordered[j].ID
	})

	for _, step := range ordered {
		audit := auditStep(step, events)
		report.Steps = append(report.Steps, audit)
		switch audit.Status {
		case models.Detected:
			report.Detected++
		case models.Partial:
			report.Partial++
		default:
			report.BlindSpots++
		}
	}

	if report.TotalSteps > 0 {
		report.CoveragePercent = round2(100 * float64(report.Detected) / float64(report.TotalSteps))
		weighted := float64(report.Detected) + 0.5*float64(report.Partial)
		report.WeightedCoveragePercent = round2(100 * weighted / float64(report.TotalSteps))
	}
	return report
}

func auditStep(step models.ScenarioStep, events []models.TelemetryEvent) models.StepCoverage {
	result := models.StepCoverage{
		Step:   step,
		Status: models.BlindSpot,
	}
	if step.TacticID == "" {
		result.Notes = "Scenario step has no tactic ID; cannot correlate telemetry."
		return result
	}

	var tacticMatches []models.TelemetryEvent
	for _, ev := range events {
		if strings.EqualFold(strings.TrimSpace(ev.TacticID), step.TacticID) {
			tacticMatches = append(tacticMatches, ev)
		}
	}
	if len(tacticMatches) == 0 {
		result.Notes = fmt.Sprintf("No telemetry events mapped to %s.", step.TacticID)
		return result
	}

	// Prefer technique-specific events when the scenario names a technique.
	matched := tacticMatches
	techniqueFiltered := false
	if step.TechniqueID != "" {
		var exact []models.TelemetryEvent
		for _, ev := range tacticMatches {
			if ev.TechniqueID == step.TechniqueID {
				exact = append(exact, ev)
			}
		}
		if len(exact) > 0 {
			matched = exact
			techniqueFiltered = true
		}
	}

	strongCount := 0
	corroboratingSources := map[string]struct{}{}
	sources := map[string]struct{}{}
	detectors := map[string]struct{}{}
	suppressedOnly := true
	assetMismatch := false
	tacticOnly := false
	maxConf := 0.0

	for _, ev := range matched {
		result.MatchedEvents++
		if ev.Source != "" {
			sources[ev.Source] = struct{}{}
		}
		if ev.Detector != "" {
			detectors[ev.Detector] = struct{}{}
		}
		if ev.Confidence > maxConf {
			maxConf = ev.Confidence
		}
		suppressed := isSuppressed(ev.Status)
		if !suppressed {
			suppressedOnly = false
		}
		if step.TechniqueID != "" && !techniqueFiltered {
			tacticOnly = true
			continue
		}
		if ev.AssetID != "" && step.AssetID != "" && !strings.EqualFold(ev.AssetID, step.AssetID) {
			assetMismatch = true
			continue
		}
		if isStrongEvent(ev, suppressed) {
			strongCount++
		} else if !suppressed && ev.Source != "" && ev.Confidence >= corroborationConfidence {
			corroboratingSources[strings.ToLower(ev.Source)] = struct{}{}
		}
	}

	result.MaxConfidence = round2(maxConf)
	result.Sources = sortedKeys(sources)
	result.Detectors = sortedKeys(detectors)

	switch {
	case strongCount > 0:
		result.Status = models.Detected
		result.Notes = fmt.Sprintf("High-confidence alert from %s (confidence %.2f).", describeList(result.Detectors, result.Sources), maxConf)
	case len(corroboratingSources) >= 2:
		result.Status = models.Detected
		result.Notes = fmt.Sprintf("Corroborated by %d independent telemetry sources (max confidence %.2f).", len(corroboratingSources), maxConf)
	default:
		result.Status = models.Partial
		result.Notes = explainPartial(suppressedOnly, assetMismatch, tacticOnly, maxConf, result.Sources)
	}
	return result
}

func isSuppressed(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "suppressed", "muted", "ignored", "disabled":
		return true
	default:
		return false
	}
}

func isActionable(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "fired", "alert", "alerted", "detected", "triggered", "blocked":
		return true
	default:
		return false
	}
}

func isStrongEvent(ev models.TelemetryEvent, suppressed bool) bool {
	if suppressed || ev.Confidence < strongConfidence {
		return false
	}
	severity := strings.ToLower(strings.TrimSpace(ev.Severity))
	return isActionable(ev.Status) || severity == "high" || severity == "critical"
}

func explainPartial(suppressedOnly, assetMismatch, tacticOnly bool, maxConf float64, sources []string) string {
	var reasons []string
	switch {
	case suppressedOnly:
		reasons = append(reasons, "matching detection was suppressed")
	case maxConf < strongConfidence:
		reasons = append(reasons, fmt.Sprintf("only low/medium-confidence telemetry observed (max %.2f)", maxConf))
	default:
		reasons = append(reasons, "no actionable alert status")
	}
	if assetMismatch {
		reasons = append(reasons, "telemetry correlated to a different asset")
	}
	if tacticOnly {
		reasons = append(reasons, "tactic-level match only; technique did not align")
	}
	if len(sources) == 1 {
		reasons = append(reasons, "single source; no independent corroboration")
	}
	return "Partial coverage: " + strings.Join(reasons, "; ") + "."
}

func describeList(detectors, sources []string) string {
	if len(detectors) > 0 {
		return strings.Join(detectors, ", ")
	}
	if len(sources) > 0 {
		return strings.Join(sources, ", ")
	}
	return "unknown source"
}

func sortedKeys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func round2(v float64) float64 {
	return float64(int(v*100+0.5)) / 100
}

// Compare computes before/after coverage transitions for the same scenario.
func Compare(before, after models.CoverageReport) models.DiffReport {
	diff := models.DiffReport{
		GeneratedAt:    models.NowStamp(),
		ScenarioSteps:  after.TotalSteps,
		BeforeSource:   before.Name,
		AfterSource:    after.Name,
		BeforeCoverage: before.CoveragePercent,
		AfterCoverage:  after.CoveragePercent,
		CoverageDelta:  round2(after.CoveragePercent - before.CoveragePercent),
		BeforeWeighted: before.WeightedCoveragePercent,
		AfterWeighted:  after.WeightedCoveragePercent,
		WeightedDelta:  round2(after.WeightedCoveragePercent - before.WeightedCoveragePercent),
		Improved:       []models.StepDiff{},
		Regressed:      []models.StepDiff{},
		Unchanged:      []models.StepDiff{},
	}

	beforeByKey := map[string]models.StepCoverage{}
	beforeKeys := []string{}
	for _, s := range before.Steps {
		k := stepKey(s.Step)
		beforeByKey[k] = s
		beforeKeys = append(beforeKeys, k)
	}
	afterByKey := map[string]models.StepCoverage{}
	afterKeys := []string{}
	for _, s := range after.Steps {
		k := stepKey(s.Step)
		afterByKey[k] = s
		afterKeys = append(afterKeys, k)
	}
	sort.Strings(beforeKeys)
	sort.Strings(afterKeys)

	allKeys := append([]string(nil), afterKeys...)
	seen := map[string]struct{}{}
	for _, k := range afterKeys {
		seen[k] = struct{}{}
	}
	for _, k := range beforeKeys {
		if _, ok := seen[k]; !ok {
			allKeys = append(allKeys, k)
		}
	}
	sort.Strings(allKeys)

	for _, k := range allKeys {
		b, hasBefore := beforeByKey[k]
		a, hasAfter := afterByKey[k]
		statusBefore := models.BlindSpot
		notesBefore := "Step absent from before-log audit."
		if hasBefore {
			statusBefore = b.Status
			notesBefore = b.Notes
		}
		statusAfter := models.BlindSpot
		notesAfter := "Step absent from after-log audit."
		if hasAfter {
			statusAfter = a.Status
			notesAfter = a.Notes
			if statusAfter == models.BlindSpot {
				diff.ResidualBlindSpots++
			}
		}

		id := a.Step.ID
		tactic := a.Step.TacticID
		if !hasAfter {
			id = b.Step.ID
			tactic = b.Step.TacticID
		}

		entry := models.StepDiff{
			StepID:      id,
			TacticID:    tactic,
			Before:      statusBefore,
			After:       statusAfter,
			BeforeNotes: notesBefore,
			AfterNotes:  notesAfter,
		}
		switch {
		case rank(statusAfter) > rank(statusBefore):
			entry.Direction = "improved"
			diff.NewlyCovered++
			if statusBefore == models.BlindSpot {
				diff.ResolvedBlindSpots++
			}
			diff.Improved = append(diff.Improved, entry)
		case rank(statusAfter) < rank(statusBefore):
			entry.Direction = "regressed"
			diff.Regressed = append(diff.Regressed, entry)
		default:
			entry.Direction = "unchanged"
			diff.Unchanged = append(diff.Unchanged, entry)
		}
	}
	return diff
}

func stepKey(s models.ScenarioStep) string {
	if s.ID != "" {
		return "id:" + s.ID
	}
	return fmt.Sprintf("order:%d:tactic:%s", s.Order, strings.ToUpper(s.TacticID))
}

func rank(s models.CoverageStatus) int {
	switch s {
	case models.Detected:
		return 2
	case models.Partial:
		return 1
	default:
		return 0
	}
}

// ListTactics returns the informational MITRE ATT&CK Enterprise tactic catalog
// used by the list-tactics command and for validating scenario annotations.
func ListTactics() []models.Tactic {
	return []models.Tactic{
		{ID: "TA0043", Name: "Reconnaissance", Description: "Adversary gathers information about targets before active engagement."},
		{ID: "TA0042", Name: "Resource Development", Description: "Adversary establishes resources to support operations."},
		{ID: "TA0001", Name: "Initial Access", Description: "Adversary gains an initial foothold in the environment."},
		{ID: "TA0002", Name: "Execution", Description: "Adversary runs malicious or authorized emulation code."},
		{ID: "TA0003", Name: "Persistence", Description: "Adversary maintains access across restarts or credential changes."},
		{ID: "TA0004", Name: "Privilege Escalation", Description: "Adversary obtains higher-level permissions."},
		{ID: "TA0005", Name: "Defense Evasion", Description: "Adversary avoids detection or security controls."},
		{ID: "TA0006", Name: "Credential Access", Description: "Adversary obtains account credentials or secrets."},
		{ID: "TA0007", Name: "Discovery", Description: "Adversary learns about the environment and its topology."},
		{ID: "TA0008", Name: "Lateral Movement", Description: "Adversary moves from one controlled asset to another."},
		{ID: "TA0009", Name: "Collection", Description: "Adversary gathers data of interest from compromised systems."},
		{ID: "TA0010", Name: "Exfiltration", Description: "Adversary transfers collected data out of the environment."},
		{ID: "TA0011", Name: "Command and Control", Description: "Adversary communicates with and controls compromised assets."},
		{ID: "TA0040", Name: "Impact", Description: "Adversary disrupts, destroys, or manipulates systems and data."},
	}
}
