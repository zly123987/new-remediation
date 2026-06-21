# PoC-Based Security Correctness Validation

This folder contains the empirical validation that Remedius-ported patches actually eliminate the underlying vulnerabilities, not merely produce buildable, test-passing projects.

## Methodology

For each sampled CVE we:

1. **Acquire the vulnerable JAR** of the dependency (the version Remedius is porting *into*).
2. **Acquire the upstream patch** (`patches/<CVE>.patch` in the parent repo). Remedius ports this patch to the older target version.
3. **Build the patched JAR.** For Type I CVEs (blocklist additions to validators), Remedius's port is byte-identical to the upstream patch applied to the target source, so we apply the upstream patch to the target-version source as a faithful proxy. For Type II/III+ CVEs we use the actual ported source Remedius generated, when context drift between upstream and target requires LLM-assisted rewriting.
4. **Run a public PoC** against the vulnerable JAR and confirm the exploit path is reached (signal: `EXPLOIT_REACHED`).
5. **Run the same PoC** against the patched JAR and confirm the exploit path is blocked (signal: `BLOCKED`).
6. **Record the outcome** in `results/results.csv`.

## Layout

- `harnesses/` — per-library Maven harness projects (jackson, snakeyaml, xstream, spring4shell, ...)
- `payloads/` — PoC payload files, one per CVE
- `results/` — outcome CSV + per-CVE log files
- `scripts/` — env + helpers
- `targets.csv` — the 20-CVE candidate sample (8 Type I, 8 Type II, 4 Type III+)

## Exit codes

| Code | Meaning |
|---|---|
| 0 | BLOCKED — the patch successfully prevented the exploit |
| 1 | EXPLOIT_REACHED — the gadget code path was reached (i.e., the vulnerability was triggered or reached) |
| 2 | DESERIALIZED — payload fully deserialized into a live object (deepest exploit) |
| 64 | Usage error |
