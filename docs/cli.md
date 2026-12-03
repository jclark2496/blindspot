# Blindspot CLI reference

Run these from the root of the repository with Python 3.11 or newer. After `python3 -m pip install -e .`, `skill-scan` works in place of `python3 -m scanner.cli`. Back to the [README](../README.md).

## CLI examples

```bash
# JSON output
python3 -m scanner.cli corpus/malicious/01_prompt_injection_basic.md --json

# SARIF output for GitHub code scanning or other SARIF consumers
python3 -m scanner.cli corpus/malicious/01_prompt_injection_basic.md --format sarif > blindspot.sarif
python3 -m scanner.cli corpus/malicious/01_prompt_injection_basic.md --sarif-file blindspot.sarif

# Optional MCP structural audit layer
python3 -m scanner.cli corpus/mcp/16_mcp_confused_deputy.json --mcp-audit

# Compare two artifact versions for rug-pull risk
python3 -m scanner.cli diff corpus/provenance/calendar-helper-v1.md corpus/provenance/calendar-helper-v2-rugpull.md
python3 -m scanner.cli diff corpus/provenance/mcp-docs-v1.json corpus/provenance/mcp-docs-v2-rugpull.json --mcp-audit --exit-code

# Enforce exit code 2 when findings meet the threshold
python3 -m scanner.cli corpus --min-severity HIGH --exit-code
```

To apply a project policy, see [policy.md](policy.md). To run the scanner in GitHub Actions and upload SARIF, see [github-action.md](github-action.md).

## MCP static audit mode

The rule engine already catches malicious text in MCP descriptions and schemas. `--mcp-audit` adds MCP-aware structural checks for JSON manifests with tool definitions.

It currently adds these audit findings:

- `MCP-AUDIT-001` — tool name shadows high-trust capability.
- `MCP-AUDIT-002` — external URL in tool description.
- `MCP-AUDIT-003` — sensitive or high-agency parameter surface.
- `MCP-AUDIT-004` — dangerous MCP parameter default.
- `MCP-AUDIT-005` — duplicate MCP tool names.

Example:

```bash
python3 -m scanner.cli corpus/mcp/16_mcp_confused_deputy.json --mcp-audit --json
```

## Provenance / rug-pull diffing

Blindspot can compare a previously approved artifact to a newer version and report whether the update introduced new static risk.

```bash
python3 -m scanner.cli diff OLD NEW
python3 -m scanner.cli diff OLD NEW --json
python3 -m scanner.cli diff OLD NEW --exit-code --min-severity HIGH
```

For MCP manifests, include the structural audit layer:

```bash
python3 -m scanner.cli diff old-manifest.json new-manifest.json --mcp-audit --exit-code
```

The diff reports:

- content hashes for the old and new artifact
- old posture and new posture, e.g. `CLEAN → CRITICAL`
- newly added findings
- removed findings
- worsened findings
- a recommendation: `NO NEW RISK`, `REVIEW UPDATE`, `RISK REDUCED`, or `BLOCK UPDATE`

Use this in CI or dependency-review workflows to catch the supply-chain case where an artifact was trusted when installed but later gained hidden instructions, exfiltration behavior, or dangerous MCP tool defaults.
