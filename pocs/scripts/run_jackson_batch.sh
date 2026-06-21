#!/usr/bin/env bash
# Runs the jackson PoC harness against vulnerable vs patched JARs for each
# jackson Type I CVE we are validating.
#
# Usage:  bash pocs/scripts/run_jackson_batch.sh
#
# Outputs:  one block per CVE with (VULN outcome, PATCHED outcome).
# Also appends per-CVE rows to pocs/results/results.csv (one shot at end).

set -eu

export JAVA_HOME="/opt/homebrew/opt/openjdk@17"
export PATH="$JAVA_HOME/bin:/opt/homebrew/bin:/usr/bin:/bin:$PATH"

POCS=$(dirname "$0")/..
JARS=$(dirname "$0")/../deps

JACKSON_DB_VULN=$POCS/jackson-databind-2.9.8.jar
JACKSON_DB_PATCHED=$POCS/patched_jars/jackson-databind-2.9.8-PATCHED-TYPE1-ALL.jar
JACKSON_CORE=$JARS/jackson-core-2.9.8.jar
JACKSON_ANN=$JARS/jackson-annotations-2.9.0.jar
MYSQL=$POCS/mysql-connector-java-8.0.14.jar
STUBS=$POCS/gadgets/gadget-stubs.jar
HARNESS=$POCS/harnesses/jackson/target/jackson-harness-1.0-SNAPSHOT.jar

CP_BASE="$HARNESS:$JACKSON_CORE:$JACKSON_ANN:$MYSQL:$STUBS"

declare -a CVES=(
  CVE-2019-12086
  CVE-2019-14379
  CVE-2019-16942
  CVE-2019-17267
  CVE-2020-9547
  CVE-2020-10672
  CVE-2020-14060
  CVE-2020-24616
)

run_one () {
  local cve=$1 db=$2 label=$3
  local payload=$POCS/payloads/$cve.json
  local out
  out=$(java -cp "$CP_BASE:$db" poc.PocHarness "$payload" 2>&1 | head -8)
  echo "$label : $(echo "$out" | grep '^OUTCOME' | head -1)"
}

for cve in "${CVES[@]}"; do
  echo ""
  echo "===== $cve ====="
  run_one "$cve" "$JACKSON_DB_VULN"    "VULN   "
  run_one "$cve" "$JACKSON_DB_PATCHED" "PATCHED"
done
