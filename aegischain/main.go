// Command aegischain is an offline attack-graph, choke-point, and
// purple-team telemetry-coverage validator for authorized adversary emulation
// planning and defensive gap analysis.
//
// It reads only local JSON topology and telemetry files and produces terminal,
// JSON, or Markdown reports. It contains no scanning, exploitation, lateral
// movement, or credential-dumping functionality.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"aegischain/internal/graph"
	"aegischain/internal/models"
	"aegischain/internal/reporter"
	"aegischain/internal/telemetry"
)

const version = "1.0.0"

const (
	defaultTopology = "sample_data/enterprise_graph.json"
	defaultBefore   = "sample_data/telemetry_before.json"
	defaultAfter    = "sample_data/telemetry_after.json"
)

const usageText = `AegisChain v1.0.0 — Offline Attack Graph, Choke-Point & Telemetry Coverage Validator

Usage:
  aegischain analyze [flags]
  aegischain diff [flags]
  aegischain list-tactics [flags]
  aegischain help [command]
  aegischain version

Commands:
  analyze        Enumerate critical attack paths, rank choke points, and audit
                 emulated scenario steps against an offline telemetry log.
  diff           Compare before/after telemetry logs to quantify detection gains,
                 regressions, and residual blind spots.
  list-tactics   Print the informational MITRE ATT&CK Enterprise tactic catalog.

Common flags:
  --format       Output format: cli (default), json, markdown
  --output       Write report to a local file instead of stdout

Run "aegischain help <command>" for command-specific flags.

Ethics: AegisChain is a strictly offline modeling, graph-analysis, and
detection-coverage validation tool for authorized defensive planning.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stdout, usageText)
		return 0
	}
	switch args[0] {
	case "-h", "--help", "help":
		if len(args) > 1 {
			return printCommandHelp(args[1], stdout, stderr)
		}
		fmt.Fprint(stdout, usageText)
		return 0
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "aegischain %s\n", version)
		return 0
	case "analyze":
		return runAnalyze(args[1:], stdout, stderr)
	case "diff":
		return runDiff(args[1:], stdout, stderr)
	case "list-tactics":
		return runListTactics(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "aegischain: unknown command %q\n\n", args[0])
		fmt.Fprint(stderr, usageText)
		return 2
	}
}

func printCommandHelp(cmd string, stdout, stderr io.Writer) int {
	switch cmd {
	case "analyze":
		fmt.Fprint(stdout, `Usage: aegischain analyze [flags]

Flags:
  --topology        Offline graph topology JSON (default: sample_data/enterprise_graph.json)
  --telemetry       Offline detection log JSON (default: sample_data/telemetry_before.json)
  --scenario        Optional external scenario steps JSON (default: topology.scenario)
  --format          cli | json | markdown (default: cli)
  --output          Optional local output file path
  --max-extra-hops  Extra hop levels beyond shortest paths to include (default: 1; 0 = shortest only)
  --top             Limit choke points in output (default: 0 = all)
`)
		return 0
	case "diff":
		fmt.Fprint(stdout, `Usage: aegischain diff [flags]

Flags:
  --topology   Offline graph topology JSON (default: sample_data/enterprise_graph.json)
  --before     Baseline telemetry log JSON (default: sample_data/telemetry_before.json)
  --after      Improved telemetry log JSON (default: sample_data/telemetry_after.json)
  --scenario   Optional external scenario steps JSON (default: topology.scenario)
  --format     cli | json | markdown (default: cli)
  --output     Optional local output file path
`)
		return 0
	case "list-tactics":
		fmt.Fprint(stdout, `Usage: aegischain list-tactics [flags]

Flags:
  --format  cli | json | markdown (default: cli)
  --output  Optional local output file path
`)
		return 0
	default:
		fmt.Fprintf(stderr, "aegischain: unknown command %q\n", cmd)
		return 2
	}
}

func runAnalyze(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("analyze", stderr)
	topologyPath := fs.String("topology", defaultTopology, "offline topology JSON path")
	telemetryPath := fs.String("telemetry", defaultBefore, "offline detection log JSON path")
	scenarioPath := fs.String("scenario", "", "optional external scenario steps JSON path")
	format := fs.String("format", "cli", "output format: cli, json, markdown")
	outputPath := fs.String("output", "", "optional output file path")
	maxExtraHops := fs.Int("max-extra-hops", 1, "extra hop levels beyond shortest paths (0 = shortest only)")
	top := fs.Int("top", 0, "limit ranked choke points (0 = all)")

	if err := parseFlags(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *maxExtraHops < 0 || *top < 0 {
		return fail(stderr, errors.New("--max-extra-hops and --top must be non-negative"))
	}
	outFormat, err := normalizeFormat(*format)
	if err != nil {
		return fail(stderr, err)
	}

	topo, err := graph.LoadTopology(*topologyPath)
	if err != nil {
		return fail(stderr, err)
	}
	scenario, err := resolveScenario(topo, *scenarioPath)
	if err != nil {
		return fail(stderr, err)
	}
	events, err := graph.LoadTelemetry(*telemetryPath)
	if err != nil {
		return fail(stderr, err)
	}
	paths, err := graph.FindCriticalPaths(topo, graph.PathOptions{
		MaxExtraHops: *maxExtraHops,
		MaxPaths:     2000,
	})
	if err != nil {
		return fail(stderr, err)
	}
	chokePoints := graph.RankChokePoints(topo, paths)
	if *top > 0 && len(chokePoints) > *top {
		chokePoints = chokePoints[:*top]
	}

	result := models.AnalysisResult{
		TopologyName:    nonEmpty(topo.Name, filepath.Base(*topologyPath)),
		GeneratedAt:     models.NowStamp(),
		NodeCount:       len(topo.Nodes),
		EdgeCount:       len(topo.Edges),
		Entries:         sortedIDs(topo.Nodes, func(n models.Node) bool { return n.IsEntry }),
		CrownJewels:     sortedIDs(topo.Nodes, func(n models.Node) bool { return n.IsCrownJewel }),
		TotalPaths:      len(paths),
		CriticalPaths:   paths,
		ChokePoints:     chokePoints,
		Coverage:        telemetry.Audit(*telemetryPath, scenario, events),
		TelemetrySource: *telemetryPath,
	}

	return renderOutput(*outputPath, outFormat, stdout, func(w io.Writer) error {
		switch outFormat {
		case "cli":
			return reporter.WriteAnalysisCLI(w, result)
		case "json":
			return reporter.WriteJSON(w, result)
		case "markdown":
			return reporter.WriteAnalysisMarkdown(w, result)
		default:
			return fmt.Errorf("unsupported format %q", outFormat)
		}
	}, stderr)
}

func runDiff(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("diff", stderr)
	topologyPath := fs.String("topology", defaultTopology, "offline topology JSON path")
	beforePath := fs.String("before", defaultBefore, "baseline telemetry log JSON path")
	afterPath := fs.String("after", defaultAfter, "improved telemetry log JSON path")
	scenarioPath := fs.String("scenario", "", "optional external scenario steps JSON path")
	format := fs.String("format", "cli", "output format: cli, json, markdown")
	outputPath := fs.String("output", "", "optional output file path")

	if err := parseFlags(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	outFormat, err := normalizeFormat(*format)
	if err != nil {
		return fail(stderr, err)
	}

	topo, err := graph.LoadTopology(*topologyPath)
	if err != nil {
		return fail(stderr, err)
	}
	scenario, err := resolveScenario(topo, *scenarioPath)
	if err != nil {
		return fail(stderr, err)
	}
	beforeEvents, err := graph.LoadTelemetry(*beforePath)
	if err != nil {
		return fail(stderr, err)
	}
	afterEvents, err := graph.LoadTelemetry(*afterPath)
	if err != nil {
		return fail(stderr, err)
	}

	before := telemetry.Audit(*beforePath, scenario, beforeEvents)
	after := telemetry.Audit(*afterPath, scenario, afterEvents)
	diff := telemetry.Compare(before, after)

	return renderOutput(*outputPath, outFormat, stdout, func(w io.Writer) error {
		switch outFormat {
		case "cli":
			return reporter.WriteDiffCLI(w, diff)
		case "json":
			return reporter.WriteJSON(w, diff)
		case "markdown":
			return reporter.WriteDiffMarkdown(w, diff)
		default:
			return fmt.Errorf("unsupported format %q", outFormat)
		}
	}, stderr)
}

func runListTactics(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("list-tactics", stderr)
	format := fs.String("format", "cli", "output format: cli, json, markdown")
	outputPath := fs.String("output", "", "optional output file path")

	if err := parseFlags(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	outFormat, err := normalizeFormat(*format)
	if err != nil {
		return fail(stderr, err)
	}
	tactics := telemetry.ListTactics()

	return renderOutput(*outputPath, outFormat, stdout, func(w io.Writer) error {
		switch outFormat {
		case "cli":
			return reporter.WriteTacticsCLI(w, tactics)
		case "json":
			return reporter.WriteJSON(w, tactics)
		case "markdown":
			return reporter.WriteTacticsMarkdown(w, tactics)
		default:
			return fmt.Errorf("unsupported format %q", outFormat)
		}
	}, stderr)
}

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func parseFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional argument %q", fs.Arg(0))
	}
	return nil
}

func normalizeFormat(format string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "cli", "text", "terminal":
		return "cli", nil
	case "json":
		return "json", nil
	case "markdown", "md":
		return "markdown", nil
	default:
		return "", fmt.Errorf("unsupported format %q (expected cli, json, or markdown)", format)
	}
}

func resolveScenario(topo *models.Topology, path string) ([]models.ScenarioStep, error) {
	if strings.TrimSpace(path) != "" {
		return graph.LoadScenario(path)
	}
	if len(topo.Scenario) == 0 {
		return nil, errors.New("no scenario steps defined in topology; provide --scenario")
	}
	return topo.Scenario, nil
}

func renderOutput(path, format string, stdout io.Writer, render func(io.Writer) error, stderr io.Writer) int {
	if strings.TrimSpace(path) == "" {
		if err := render(stdout); err != nil {
			return fail(stderr, fmt.Errorf("write %s output: %w", format, err))
		}
		return 0
	}
	dir := filepath.Dir(path)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fail(stderr, fmt.Errorf("create output directory: %w", err))
		}
	}
	f, err := os.Create(path)
	if err != nil {
		return fail(stderr, fmt.Errorf("create output file: %w", err))
	}
	if err := render(f); err != nil {
		_ = f.Close()
		return fail(stderr, fmt.Errorf("write %s output: %w", format, err))
	}
	if err := f.Close(); err != nil {
		return fail(stderr, fmt.Errorf("close output file: %w", err))
	}
	fmt.Fprintf(stdout, "Wrote %s report to %s\n", format, path)
	return 0
}

func sortedIDs(nodes []models.Node, match func(models.Node) bool) []string {
	var out []string
	for _, n := range nodes {
		if match(n) {
			out = append(out, n.ID)
		}
	}
	sort.Strings(out)
	return out
}

func nonEmpty(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

func fail(stderr io.Writer, err error) int {
	fmt.Fprintf(stderr, "aegischain: %v\n", err)
	return 1
}
