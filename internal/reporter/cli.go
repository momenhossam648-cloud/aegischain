// Package reporter renders AegisChain analysis results to terminal, JSON,
// and Markdown outputs without external dependencies.
package reporter

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"aegischain/internal/models"
)

// WriteAnalysisCLI prints a clean, plain-text terminal report.
func WriteAnalysisCLI(w io.Writer, result models.AnalysisResult) error {
	if _, err := fmt.Fprintln(w, "================================================================================"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, " AegisChain | Attack Graph, Choke-Point & Telemetry Coverage Report"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "================================================================================"); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, " Topology      : %s\n", result.TopologyName); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, " Generated     : %s\n", result.GeneratedAt); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, " Graph         : %d nodes, %d edges, %d entries, %d crown jewels\n",
		result.NodeCount, result.EdgeCount, len(result.Entries), len(result.CrownJewels)); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, " Entry nodes   : %s\n", strings.Join(result.Entries, ", ")); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, " Crown jewels  : %s\n", strings.Join(result.CrownJewels, ", ")); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, " Analyzed paths: %d (%d shortest/critical)\n",
		result.TotalPaths, countCritical(result.CriticalPaths)); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, " Telemetry log : %s\n\n", result.TelemetrySource); err != nil {
		return err
	}

	if err := writePathsSection(w, result.CriticalPaths); err != nil {
		return err
	}
	if err := writeChokePointsSection(w, result.ChokePoints); err != nil {
		return err
	}
	if err := writeCoverageSection(w, result.Coverage); err != nil {
		return err
	}
	return writeRecommendationsSection(w, result.ChokePoints, result.Coverage)
}

func writePathsSection(w io.Writer, paths []models.AttackPath) error {
	if _, err := fmt.Fprintf(w, "--- CRITICAL ATTACK PATHS (%d) ---\n", len(paths)); err != nil {
		return err
	}
	if len(paths) == 0 {
		_, err := fmt.Fprintln(w, "  No entry-to-crown-jewel paths found.")
		return err
	}
	for _, p := range paths {
		tag := "alternate"
		if p.Critical {
			tag = "shortest"
		}
		if _, err := fmt.Fprintf(w, "  %-9s [%s] %d hops, cost %.1f\n",
			p.ID, tag, p.Length, p.TotalWeight); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "    %s\n", strings.Join(p.NodeIDs, " -> ")); err != nil {
			return err
		}
		if len(p.TacticIDs) > 0 {
			if _, err := fmt.Fprintf(w, "    Tactics: %s\n", strings.Join(p.TacticIDs, ", ")); err != nil {
				return err
			}
		}
	}
	_, err := fmt.Fprintln(w)
	return err
}

func writeChokePointsSection(w io.Writer, points []models.ChokePoint) error {
	if _, err := fmt.Fprintf(w, "--- DEFENSIVE CHOKE POINTS (top %d of %d) ---\n", minInt(10, len(points)), len(points)); err != nil {
		return err
	}
	if len(points) == 0 {
		_, err := fmt.Fprintln(w, "  No choke points to rank.")
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "  RANK\tID\tKIND\tLABEL\tPATHS\tIMPACT\tBETWEEN\tSCORE"); err != nil {
		return err
	}
	limit := minInt(10, len(points))
	for i := 0; i < limit; i++ {
		p := points[i]
		if _, err := fmt.Fprintf(tw, "  %d\t%s\t%s\t%s\t%d/%d\t%.1f%%\t%.2f\t%.1f\n",
			i+1, p.ID, p.Kind, truncate(p.Label, 36), p.PathsNeutralized, p.TotalPaths,
			p.ImpactPercent, p.Betweenness, p.Score); err != nil {
			return err
		}
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	_, err := fmt.Fprintln(w)
	return err
}

func writeCoverageSection(w io.Writer, report models.CoverageReport) error {
	if _, err := fmt.Fprintf(w, "--- PURPLE-TEAM TELEMETRY COVERAGE: %s ---\n", report.Name); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "  Detected: %d | Partial: %d | Blind Spots: %d | Strict: %.1f%% | Weighted: %.1f%%\n",
		report.Detected, report.Partial, report.BlindSpots,
		report.CoveragePercent, report.WeightedCoveragePercent); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "  STEP\tTACTIC\tSTATUS\tCONF\tSOURCES\tNOTES"); err != nil {
		return err
	}
	for _, s := range report.Steps {
		stepID := s.Step.ID
		if stepID == "" {
			stepID = fmt.Sprintf("#%d", s.Step.Order)
		}
		if _, err := fmt.Fprintf(tw, "  %s\t%s\t%s\t%.2f\t%s\t%s\n",
			stepID, s.Step.TacticID, s.Status, s.MaxConfidence,
			truncate(strings.Join(s.Sources, ","), 20), truncate(s.Notes, 60)); err != nil {
			return err
		}
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	_, err := fmt.Fprintln(w)
	return err
}

func writeRecommendationsSection(w io.Writer, points []models.ChokePoint, coverage models.CoverageReport) error {
	if _, err := fmt.Fprintln(w, "--- PRIORITIZED DEFENSIVE ACTIONS ---"); err != nil {
		return err
	}
	limit := minInt(3, len(points))
	for i := 0; i < limit; i++ {
		p := points[i]
		if _, err := fmt.Fprintf(w, "  %d. [%s / %s, score %.1f] %s\n", i+1, p.ID, p.Kind, p.Score, p.Recommendation); err != nil {
			return err
		}
	}
	for _, s := range coverage.Steps {
		if s.Status == models.BlindSpot {
			if _, err := fmt.Fprintf(w, "  + Add detection for blind-spot step %s (%s): %s\n",
				nonEmpty(s.Step.ID, "step"), s.Step.TacticID, s.Step.Description); err != nil {
				return err
			}
		}
	}
	_, err := fmt.Fprintln(w, "================================================================================")
	return err
}

// WriteDiffCLI prints a before/after telemetry coverage comparison.
func WriteDiffCLI(w io.Writer, diff models.DiffReport) error {
	if _, err := fmt.Fprintln(w, "================================================================================"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, " AegisChain | Before / After Telemetry Coverage Diff"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "================================================================================"); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, " Before : %s\n After  : %s\n", diff.BeforeSource, diff.AfterSource); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, " Strict coverage   : %.1f%% -> %.1f%% (%+.1f pp)\n",
		diff.BeforeCoverage, diff.AfterCoverage, diff.CoverageDelta); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, " Weighted coverage : %.1f%% -> %.1f%% (%+.1f pp)\n",
		diff.BeforeWeighted, diff.AfterWeighted, diff.WeightedDelta); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, " Newly covered     : %d | Resolved blind spots: %d | Regressions: %d | Residual blind spots: %d\n\n",
		diff.NewlyCovered, diff.ResolvedBlindSpots, len(diff.Regressed), diff.ResidualBlindSpots); err != nil {
		return err
	}

	sections := []struct {
		title string
		items []models.StepDiff
	}{
		{"IMPROVED", diff.Improved},
		{"REGRESSED", diff.Regressed},
		{"UNCHANGED", diff.Unchanged},
	}
	for _, section := range sections {
		if _, err := fmt.Fprintf(w, "--- %s (%d) ---\n", section.title, len(section.items)); err != nil {
			return err
		}
		if len(section.items) == 0 {
			if _, err := fmt.Fprintln(w, "  (none)"); err != nil {
				return err
			}
			continue
		}
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		for _, d := range section.items {
			if _, err := fmt.Fprintf(tw, "  %s\t%s\t%s -> %s\t%s\n",
				nonEmpty(d.StepID, "-"), d.TacticID, d.Before, d.After,
				truncate(d.AfterNotes, 55)); err != nil {
				return err
			}
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintln(w, "================================================================================")
	return err
}

// WriteTacticsCLI prints the informational MITRE ATT&CK tactic catalog.
func WriteTacticsCLI(w io.Writer, tactics []models.Tactic) error {
	if _, err := fmt.Fprintln(w, "AegisChain | MITRE ATT&CK Enterprise Tactic Reference (informational)"); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "ID\tNAME\tDESCRIPTION"); err != nil {
		return err
	}
	for _, t := range tactics {
		if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\n", t.ID, t.Name, t.Description); err != nil {
			return err
		}
	}
	return tw.Flush()
}

func countCritical(paths []models.AttackPath) int {
	n := 0
	for _, p := range paths {
		if p.Critical {
			n++
		}
	}
	return n
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func truncate(s string, max int) string {
	s = strings.ReplaceAll(strings.TrimSpace(s), "\n", " ")
	if len(s) <= max {
		return s
	}
	if max <= 3 {
		return s[:max]
	}
	return s[:max-3] + "..."
}

func nonEmpty(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}
