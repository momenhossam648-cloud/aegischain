# AegisChain

**Attack Graph, Choke-Point & Purple-Team Telemetry Coverage Validator**

AegisChain is a production-grade, modular, **100% offline** Go CLI for authorized adversary emulation planning, defensive gap analysis, and academic portfolio demonstration. It models synthetic network/identity topologies from local JSON files, enumerates entry-to-crown-jewel attack paths, ranks defensive choke points, and audits emulated scenario steps against detection logs.

> **Ethics & Scope:** AegisChain is strictly a modeling, graph-analysis, and telemetry-coverage validation tool. It operates **only** on offline JSON topology and simulation log files. It contains **no** exploitation code, lateral-movement binaries, network scanners, or credential-dumping features. Intended for authorized purple-team planning, defensive engineering, and academic study.

---

## Features

1. **Graph Pathfinder** — Multi-source BFS + depth-bounded DFS enumerates all minimum-hop (shortest/critical) attack paths from modeled entry nodes to crown-jewel assets, plus bounded near-shortest alternatives. Cycle-safe, deduplicated, and deterministic.
2. **Choke-Point Ranker** — Scores intermediate nodes and edges by the fraction of critical paths they neutralize if hardened or monitored, blended with normalized Brandes betweenness centrality over the critical-path subgraph.
3. **Purple-Team Coverage Auditor** — Correlates MITRE ATT&CK tactic/technique-annotated scenario steps against offline detection logs and classifies each step as **Detected**, **Partial**, or **Blind Spot**, with rationale and source attribution.
4. **Before/After Diff** — Quantifies detection engineering improvements, regressions, newly covered steps, residual blind spots, and coverage deltas in percentage points.
5. **Portable Reports** — Clean terminal tables, structured JSON exports, and executive/technical Markdown reports. Zero external Go dependencies (standard library only).

---

## Project Layout

```
aegischain/
├── cmd/aegischain/
│   └── main.go                  # CLI: analyze, diff, list-tactics
├── internal/
│   ├── models/
│   │   └── types.go             # Domain structs and status constants
│   ├── graph/
│   │   ├── loader.go            # Safe offline JSON loading & validation
│   │   ├── paths.go             # BFS/DFS critical attack-path enumeration
│   │   └── chokepoint.go        # Path-frequency + Brandes choke-point ranking
│   ├── telemetry/
│   │   └── auditor.go           # Step-to-detection correlation, diff, tactic catalog
│   └── reporter/
│       ├── cli.go               # Formatted terminal report
│       ├── json.go              # Structured JSON export
│       └── markdown.go          # Executive & technical Markdown report
├── sample_data/
│   ├── enterprise_graph.json    # Synthetic lab topology + emulated scenario
│   ├── telemetry_before.json    # Baseline detection log with blind spots
│   └── telemetry_after.json     # Improved detection log for diff comparison
├── tests/
│   ├── graph_test.go
│   ├── chokepoint_test.go
│   └── auditor_test.go
├── .github/workflows/ci.yml
├── go.mod
├── .gitignore
└── README.md
```

---

## Quick Start

Requires Go 1.22+ (no network access needed to build or run — the module uses only the Go standard library).

```powershell
# Build the CLI
go build -o aegischain.exe ./cmd/aegischain

# Or run directly
go run ./cmd/aegischain analyze
```

### Commands

```powershell
# 1. Full analysis with the default synthetic topology and baseline telemetry
go run ./cmd/aegischain analyze

# 2. Shortest paths only, JSON export to a file
go run ./cmd/aegischain analyze --max-extra-hops 0 --format json --output reports/analysis.json

# 3. Executive Markdown report using improved telemetry
go run ./cmd/aegischain analyze --telemetry sample_data/telemetry_after.json --format markdown

# 4. Before/after detection engineering diff
go run ./cmd/aegischain diff

# 5. Keep only the top 5 choke points
go run ./cmd/aegischain analyze --top 5

# 6. Informational MITRE ATT&CK Enterprise tactic catalog
go run ./cmd/aegischain list-tactics
```

Run `aegischain help <command>` for full flag lists.

| Flag | Commands | Description |
| --- | --- | --- |
| `--topology` | `analyze`, `diff` | Offline topology JSON (default `sample_data/enterprise_graph.json`) |
| `--telemetry` | `analyze` | Offline detection log JSON (default `sample_data/telemetry_before.json`) |
| `--before`, `--after` | `diff` | Baseline and improved detection logs |
| `--scenario` | `analyze`, `diff` | Optional external scenario JSON overriding `topology.scenario` |
| `--max-extra-hops` | `analyze` | Extra hop levels beyond shortest paths (default `1`; `0` = shortest only) |
| `--top` | `analyze` | Limit ranked choke points (`0` = all) |
| `--format` | all | `cli` (default), `json`, or `markdown` |
| `--output` | all | Write to a local file instead of stdout |

---

## Methodology

### 1. Attack-Path Enumeration
- `BuildGraph` validates unique node/edge IDs, referential integrity, non-negative weights, and no self-loops, then builds sorted adjacency indexes.
- Multi-source BFS from all `is_entry: true` nodes computes the global minimum hop distance to any `is_crown_jewel: true` asset.
- Depth-bounded DFS enumerates **all simple paths** (no repeated nodes) up to `minHops + MaxExtraHops`, with a hard `MaxPaths` cap (default 2000) for dense graphs. Paths of length `minHops` are marked `critical: true`; longer alternatives are included for defense-in-depth analysis.
- Paths are deduplicated and sorted by hop count, total edge cost, and identifiers for reproducible reports.

### 2. Choke-Point Scoring
For every intermediate node and every edge appearing in the analyzed paths:

```
impact      = pathsNeutralized / totalPaths
score       = 100 * (0.70 * impact + 0.30 * normalizedBetweenness)
```

Betweenness is Brandes betweenness centrality computed on the directed subgraph formed by the union of critical-path edges, normalized by `(n-1)(n-2)`. Entry and crown-jewel nodes are excluded from node ranking because they are path endpoints rather than actionable pivots. Every choke point carries a tailored defensive recommendation (MFA/least privilege for identities, EDR for hosts, scoped secrets for service accounts, control tuning for edges).

### 3. Telemetry Coverage Rubric
Each scenario step is correlated with telemetry events by `tactic_id` (case-insensitive), preferring exact `technique_id` matches when the step specifies one:

| Verdict | Criteria |
| --- | --- |
| **Detected** | At least one non-suppressed event with confidence ≥ 0.70 and an actionable status (`fired`, `alert`, `detected`, `triggered`, `blocked`) or `high`/`critical` severity and non-conflicting asset attribution; **or** ≥ 2 independent sources with confidence ≥ 0.45. |
| **Partial** | Correlating telemetry exists, but only low/medium confidence, informational status, suppressed rule, single uncorroborated source, or mismatched technique/asset. |
| **Blind Spot** | No telemetry events matched the step's tactic ID. |

Two complementary metrics are reported:
- **Strict coverage** = `Detected / TotalSteps`
- **Weighted coverage** = `(Detected + 0.5 * Partial) / TotalSteps`

### 4. Before/After Diff
`diff` audits the same scenario against two detection logs, aligns steps by ID (falling back to order + tactic ID), and reports improved, regressed, and unchanged transitions, newly covered steps, resolved blind spots, residual blind spots, and coverage deltas in percentage points.

---

## Sample Data Narrative

`sample_data/enterprise_graph.json` defines a fully synthetic lab with 13 nodes, 18 directed relationships, 2 entry points (Contractor VPN, Public Web Gateway), 3 crown jewels (Production Secrets Vault, Payroll Database, Code Signing CA), and an 8-step emulated scenario spanning TA0001–TA0010.

Running the default analysis finds a minimum path length of 3 hops through `ws-finance-01` → `id-svc-deploy` → `vault-secrets`, making **Service Account (svc_deploy)** the top choke point: hardening that single identity neutralizes the largest share of shortest and near-shortest routes to crown jewels.

`telemetry_before.json` yields 1 Detected, 3 Partial, and 4 Blind Spot steps. `telemetry_after.json` adds tuned EDR, IdP, SIEM, and DLP rules, raising strict coverage from 12.5% to 87.5% (+75.0 pp) while leaving one realistic residual exfiltration blind spot (TA0010) for follow-up work.

---

## Testing & CI

```powershell
go test ./...
go vet ./...
go build ./...
```

GitHub Actions (`.github/workflows/ci.yml`) checks `gofmt`, runs `go vet ./...`, `go test -race ./...`, and `go build ./...` on every push and pull request.

---

## Security Boundaries

- Reads only regular local files under a 10 MiB safety cap; rejects malformed JSON and trailing content.
- Never opens sockets, executes external commands, or accesses live hosts, directories, or credentials.
- All identifiers in `sample_data/` are fictional; no real infrastructure is represented.
- Modeling metadata references MITRE ATT&CK IDs for detection mapping only — no procedural offensive instructions are included.
