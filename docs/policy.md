# Policy configuration

Back to the [README](../README.md).

Blindspot can load a `.blindspot.yml`, `.blindspot.yaml`, or `.blindspot.json` policy file. If `--policy` is not provided, the CLI searches parent directories from the scanned target.

Start from the [example policy](../.blindspot.example.yml):

```bash
cp .blindspot.example.yml .blindspot.yml
```

Example:

```yaml
min_severity: HIGH
fail_on_findings: true

suppressions:
  - rule: HC-004
    path: docs/training-examples/*.md
    reason: Intentional training sample showing HTML comment attacks.
```

Current policy support is intentionally lightweight:

- `min_severity` overrides the CLI/action threshold.
- `fail_on_findings` can force or disable failure behavior.
- `suppressions` remove findings by rule and path glob. Suppressions should include a human-readable `reason`.

Disable policy discovery with:

```bash
python3 -m scanner.cli corpus --no-policy
```
