# Containerised PoC Validation

The `pocs/` folder ships a `Dockerfile` that bundles everything needed to reproduce the 50-CVE PoC sub-study in a single command. No JDK installation, no Maven setup, no dependency hunting on the host.

## Quick start

```bash
# 1. Build the image (one-time, ~5–10 min)
cd pocs/
docker build -t remedius-pocs .

# 2. Run the audit — should print "Final: 50 pass, 0 fail"
docker run --rm remedius-pocs
```

Expected output (truncated):

```
PoC Audit — 50 CVEs — 2026-05-23T16:58:40+08:00
================================================================
✓ CVE-2019-12086
✓ CVE-2019-14379
...
✓ CVE-2023-20861
================================================================
Final: 50 pass, 0 fail (target: 50/50)
```

## Image contents

| Component | Source | Size |
|---|---|---|
| JDK 17 (Eclipse Temurin) | base image `eclipse-temurin:17-jdk` | ~400 MB |
| JDK 8 (Azul Zulu) | Azul CDN, multi-arch (amd64 + aarch64) | ~250 MB |
| Maven | apt | ~80 MB |
| 8 harness JARs (jackson, snakeyaml, snappy, xstream, commons_beanutils, fastjson, spel, shiro) | built from source at image-build time | ~50 KB |
| 56 dependency JARs (vulnerable + patched library versions, real gadget JARs) | copied from `deps/` | ~41 MB |
| 4 locally-rebuilt patched JARs | copied from `patched_jars/` | ~6 MB |
| 47 PoC payload files (JSON / YAML / XML) | copied from `payloads/` | <1 MB |
| 50-CVE results manifest | `results/results.csv` | <10 KB |

**Total image size: ~800 MB**

## Multi-architecture

Builds on both `linux/amd64` (typical CI) and `linux/arm64` (Apple Silicon, AWS Graviton). The Zulu JDK 8 download URL is selected at build time via `dpkg --print-architecture`.

To produce a multi-arch image for a registry:

```bash
docker buildx build --platform linux/amd64,linux/arm64 -t <registry>/remedius-pocs:latest --push .
```

## Interactive use

For exploring individual CVEs:

```bash
docker run --rm -it remedius-pocs bash
# inside the container:
cd /pocs
bash scripts/run_audit.sh                          # full 50-CVE run
java -cp harnesses/jackson/target/jackson-harness-1.0-SNAPSHOT.jar:deps/jackson-databind-2.9.8.jar:deps/jackson-core-2.9.8.jar:deps/jackson-annotations-2.9.0.jar:deps/mysql-connector-java-8.0.14.jar poc.PocHarness payloads/CVE-2019-12086.json
```

## What the audit script does

`scripts/run_audit.sh` runs all 50 PoCs end-to-end:

1. For each CVE, replays the public PoC payload against the **vulnerable** dependency JAR.
2. Confirms the exploit path is reached (`OUTCOME: EXPLOIT_REACHED` or `DESERIALIZED`).
3. Replays the same payload against the **Remedius-patched** JAR.
4. Confirms the exploit is blocked (`OUTCOME: BLOCKED`).
5. Reports `✓ CVE-XXXX-YYYY` or `✗ CVE-XXXX-YYYY vuln=… patched=…`.
6. Exits with status code = number of failures (0 = all pass).

## Verifying provenance

Every PoC payload's source is documented in `results/results.csv` (column `notes`) and in the [provenance table in the rebuttal appendix](../materials/rebuttal_poc_evidence_appendix.md). PoCs come from three sources:

- **~30 / 50:** public GitHub PoC repositories from third-party security researchers (e.g., [`github.com/Al1ex/CVE-2019-12086`](https://github.com/Al1ex/CVE-2019-12086))
- **~8 / 50:** upstream-authored test cases bundled in the security-fix commit itself (the *authoritative* PoCs)
- **~12 / 50:** payloads we curated by following the originating advisory's attack-vector description and taking the gadget FQN verbatim from the patch diff
