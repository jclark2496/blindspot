# SARIF and GitHub code scanning

Back to the [README](../README.md).

The CLI can emit SARIF 2.1.0:

```bash
python3 -m scanner.cli corpus --format sarif --no-policy > blindspot.sarif
```

Or write SARIF while still printing another output format:

```bash
python3 -m scanner.cli corpus --sarif-file blindspot.sarif
```

The GitHub Action always writes a SARIF file by default:

```yaml
name: Blindspot
on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: ./github-action
        id: blindspot
        with:
          path: .
          min-severity: HIGH
          output-format: table
          mcp-audit: 'true'
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: ${{ steps.blindspot.outputs.sarif-file }}
```

The repository's own workflow exercises the local action against a safe file (`SECURITY.md`) so CI proves the action installs from source before the package is published. It uploads SARIF on push when code scanning is available, but the SARIF upload is allowed to fail so private-repo code-scanning availability does not break normal CI.

The action can also run provenance diff mode to block AI artifact rug pulls in PRs:

```yaml
- uses: jclark2496/blindspot/github-action@main
  id: blindspot-diff
  with:
    mode: diff
    before-path: approved-ai-artifacts
    after-path: incoming-ai-artifacts
    min-severity: HIGH
    fail-on-findings: 'true'
    output-format: table
    mcp-audit: 'true'
```

Diff mode fails when the updated artifact introduces new or worsened findings at the configured severity threshold. See [`examples/github-actions/rugpull-diff.yml`](../examples/github-actions/rugpull-diff.yml) for a complete workflow skeleton.
