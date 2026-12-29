package reporter

import (
	"fmt"
	"io"
	"strings"

	"aegischain/internal/models"
)

// WriteAnalysisMarkdown renders an executive and technical Markdown report.
func WriteAnalysisMarkdown(w io.Writer, result models.AnalysisResult) error {
	if _, err := fmt.Fprintf(w, "# AegisChain Analysis: %s\n\n", result.TopologyName); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "_Generated %s from offline synthetic topology and telemetry files._\n\n", result.GeneratedAt); err != nil {
		return err
	}

	if _, err := fmt.Fprintln(w, "## Executive Summary"); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w,
		"The modeled topology contains **%d nodes**, **%d directed relationships**, **%d entry points**, and **%d crown-jewel assets**. "+
			"Enumeration identified **%d entry-to-crown-jewel paths** (%d shortest/critical). "+
			"Telemetry from `%s` covers **%.1f%%** of scenario steps strictly and **%.1f%%** on the weighted scale, "+
			"with **%d detected**, **%d partial**, and **%d blind-spot** steps.\n\n",
		result.NodeCount, result.EdgeCount, len(result.Entries), len(result.CrownJewels),
		result.TotalPaths, countCritical(result.CriticalPaths), result.TelemetrySource,
		result.Coverage.CoveragePercent, result.Coverage.WeightedCoveragePercent,
		result.Coverage.Detected, result.Coverage.Partial, result.Coverage.BlindSpots); err != nil {
		return err
	}

	if _, err := fmt.Fprintln(w, "| Metric | Value |"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "| --- | --- |"); err != nil {
		return err
	}
	metrics := [][2]string{
		{"Entry nodes", mdCell(strings.Join(result.Entries, ", "))},
		{"Crown jewels", mdCell(strings.Join(result.CrownJewels, ", "))},
		{"Total analyzed paths", fmt.Sprintf("%d", result.TotalPaths)},
		{"Shortest/critical paths", fmt.Sprintf("%d", countCritical(result.CriticalPaths))},
		{"Ranked choke points", fmt.Sprintf("%d", len(result.ChokePoints))},
		{"Strict coverage", fmt.Sprintf("%.1f%%", result.Coverage.CoveragePercent)},
		{"Weighted coverage", fmt.Sprintf("%.1f%%", result.Coverage.WeightedCoveragePercent)},
	}
	for _, m := range metrics {
		if _, err := fmt.Fprintf(w, "| %s | %s |\n", m[0], m[1]); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}

	if err := writeMarkdownPaths(w, result.CriticalPaths); err != nil {
		return err
	}
	if err := writeMarkdownChokePoints(w, result.ChokePoints); err != nil {
		return err
	}
	if err := writeMarkdownCoverage(w, result.Coverage); err != nil {
		return err
	}

	if _, err := fmt.Fprintln(w, "## Methodology & Ethics"); err != nil {
		return err
	}
	if _, err := fmt.Fprint(w,
		"Choke-point score blends path neutralization frequency (70%) with normalized Brandes betweenness centrality (30%) "+
			"over the critical-path subgraph. Coverage is evaluated strictly (`Detected / TotalSteps`) and with partial credit "+
			"(`(Detected + 0.5 * Partial) / TotalSteps`). AegisChain is an offline modeling and telemetry-validation tool; "+
			"it contains no exploitation, scanning, lateral-movement, or credential-dumping capabilities.\n"); err != nil {
		return err
	}
	return nil
}

func writeMarkdownPaths(w io.Writer, paths []models.AttackPath) error {
	if _, err := fmt.Fprintf(w, "## Critical Attack Paths (%d)\n\n", len(paths)); err != nil {
		return err
	}
	if len(paths) == 0 {
		_, err := fmt.Fprint(w, "No entry-to-crown-jewel paths were found.\n\n")
		return err
	}
	for _, p := range paths {
		kind := "Alternate"
		if p.Critical {
			kind = "Shortest / critical"
		}
		if _, err := fmt.Fprintf(w, "### %s — %s\n\n", p.ID, kind); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "- **Hops:** %d | **Cost:** %.1f | **Entry:** `%s` | **Target:** `%s`\n",
			p.Length, p.TotalWeight, p.EntryID, p.TargetID); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "- **Chain:** %s\n", mdCell(strings.Join(p.NodeIDs, " → "))); err != nil {
			return err
		}
		if len(p.TacticIDs) > 0 {
			if _, err := fmt.Fprintf(w, "- **Tactics:** %s\n", strings.Join(p.TacticIDs, ", ")); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
	}
	return nil
}

func writeMarkdownChokePoints(w io.Writer, points []models.ChokePoint) error {
	if _, err := fmt.Fprintf(w, "## Defensive Choke Points (Top %d of %d)\n\n", minInt(10, len(points)), len(points)); err != nil {
		return err
	}
	if len(points) == 0 {
		_, err := fmt.Fprint(w, "No choke points to rank.\n\n")
		return err
	}
	if _, err := fmt.Fprintln(w, "| Rank | ID | Kind | Label | Paths Neutralized | Impact | Betweenness | Score |"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "| ---: | --- | --- | --- | ---: | ---: | ---: | ---: |"); err != nil {
		return err
	}
	for i := 0; i < minInt(10, len(points)); i++ {
		p := points[i]
		if _, err := fmt.Fprintf(w, "| %d | `%s` | %s | %s | %d/%d | %.1f%% | %.2f | %.1f |\n",
			i+1, p.ID, p.Kind, mdCell(p.Label), p.PathsNeutralized, p.TotalPaths,
			p.ImpactPercent, p.Betweenness, p.Score); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	if _, err := fmt.Fprint(w, "### Top Recommendations\n\n"); err != nil {
		return err
	}
	for i := 0; i < minInt(3, len(points)); i++ {
		p := points[i]
		if _, err := fmt.Fprintf(w, "%d. **%s (`%s`)**: %s\n", i+1, mdCell(p.Label), p.ID, p.Recommendation); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintln(w)
	return err
}

func writeMarkdownCoverage(w io.Writer, report models.CoverageReport) error {
	if _, err := fmt.Fprintf(w, "## Purple-Team Telemetry Coverage: %s\n\n", mdCell(report.Name)); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "| Step | Tactic | Status | Max Confidence | Sources | Assessment |"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "| --- | --- | --- | ---: | --- | --- |"); err != nil {
		return err
	}
	for _, s := range report.Steps {
		stepID := s.Step.ID
		if stepID == "" {
			stepID = fmt.Sprintf("#%d", s.Step.Order)
		}
		if _, err := fmt.Fprintf(w, "| %s | %s | **%s** | %.2f | %s | %s |\n",
			mdCell(stepID), mdCell(s.Step.TacticID), s.Status, s.MaxConfidence,
			mdCell(strings.Join(s.Sources, ", ")), mdCell(s.Notes)); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintln(w)
	return err
}

// WriteDiffMarkdown renders a before/after coverage comparison in Markdown.
func WriteDiffMarkdown(w io.Writer, diff models.DiffReport) error {
	if _, err := fmt.Fprintln(w, "# AegisChain Telemetry Coverage Diff"); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "\n_Generated %s._\n\n", diff.GeneratedAt); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "- **Before:** `%s`\n- **After:** `%s`\n", diff.BeforeSource, diff.AfterSource); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "- **Strict coverage:** %.1f%% → %.1f%% (%+.1f pp)\n",
		diff.BeforeCoverage, diff.AfterCoverage, diff.CoverageDelta); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "- **Weighted coverage:** %.1f%% → %.1f%% (%+.1f pp)\n",
		diff.BeforeWeighted, diff.AfterWeighted, diff.WeightedDelta); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "- **Newly covered:** %d | **Resolved blind spots:** %d | **Regressions:** %d | **Residual blind spots:** %d\n",
		diff.NewlyCovered, diff.ResolvedBlindSpots, len(diff.Regressed), diff.ResidualBlindSpots); err != nil {
		return err
	}

	sections := []struct {
		title string
		items []models.StepDiff
	}{
		{"Improved", diff.Improved},
		{"Regressed", diff.Regressed},
		{"Unchanged", diff.Unchanged},
	}
	for _, section := range sections {
		if _, err := fmt.Fprintf(w, "## %s (%d)\n\n", section.title, len(section.items)); err != nil {
			return err
		}
		if len(section.items) == 0 {
			if _, err := fmt.Fprint(w, "(none)\n\n"); err != nil {
				return err
			}
			continue
		}
		if _, err := fmt.Fprintln(w, "| Step | Tactic | Before | After | After Assessment |"); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(w, "| --- | --- | --- | --- | --- |"); err != nil {
			return err
		}
		for _, d := range section.items {
			if _, err := fmt.Fprintf(w, "| %s | %s | %s | %s | %s |\n",
				mdCell(nonEmpty(d.StepID, "-")), mdCell(d.TacticID), d.Before, d.After, mdCell(d.AfterNotes)); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
	}
	return nil
}

// WriteTacticsMarkdown renders the informational tactic catalog in Markdown.
func WriteTacticsMarkdown(w io.Writer, tactics []models.Tactic) error {
	if _, err := fmt.Fprintln(w, "# MITRE ATT&CK Enterprise Tactics (Reference)"); err != nil {
		return err
	}
	if _, err := fmt.Fprint(w, "\nInformational catalog provided by `aegischain list-tactics`.\n\n"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "| ID | Tactic | Description |"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "| --- | --- | --- |"); err != nil {
		return err
	}
	for _, t := range tactics {
		if _, err := fmt.Fprintf(w, "| %s | %s | %s |\n", t.ID, mdCell(t.Name), mdCell(t.Description)); err != nil {
			return err
		}
	}
	return nil
}

func mdCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\r", " ")
	return strings.ReplaceAll(s, "\n", " ")
}
