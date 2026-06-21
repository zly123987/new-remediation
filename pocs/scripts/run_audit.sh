#!/usr/bin/env bash
# PoC audit script — runs all 50 CVE validations and reports pass/fail.
# Intended to be the Docker container ENTRYPOINT, but also runnable locally
# with JDK 17 + Zulu/Temurin JDK 8 on PATH and JAVA8_HOME set.
#
# Exit code: 0 if all 50 pass; non-zero = number of failures.

set -u
cd "$(dirname "$0")/.." || exit 1
ROOT=$(pwd)
DEPS=${ROOT}/deps
HARNESS_J=${ROOT}/harnesses/jackson/target/jackson-harness-1.0-SNAPSHOT.jar
HARNESS_SY=${ROOT}/harnesses/snakeyaml/target/snakeyaml-harness-1.0-SNAPSHOT.jar
HARNESS_SP=${ROOT}/harnesses/snappy/target/snappy-harness-1.0-SNAPSHOT.jar
HARNESS_XS=${ROOT}/harnesses/xstream/target/xstream-harness-1.0-SNAPSHOT.jar
HARNESS_CB=${ROOT}/harnesses/commons_beanutils/target/commons-beanutils-harness-1.0-SNAPSHOT.jar
HARNESS_FJ=${ROOT}/harnesses/fastjson/target/fastjson-harness-1.0-SNAPSHOT.jar
HARNESS_SH=${ROOT}/harnesses/shiro/target/shiro-harness-1.0-SNAPSHOT.jar
HARNESS_SE=${ROOT}/harnesses/spel/target/spel-harness-1.0-SNAPSHOT.jar
STUBS=${ROOT}/gadgets/gadget-stubs.jar

# JDK 8 path for CVE-2014-0114 + XStream legacy tests
JAVA8=${JAVA8_HOME:-/opt/zulu-jdk8}/bin/java
JAVA17=$(command -v java)

PASS=0; FAIL=0
say_ok()  { echo "✓ $1"; PASS=$((PASS+1)); }
say_bad() { echo "✗ $1 vuln=$2 patched=$3"; FAIL=$((FAIL+1)); }

run() {
  local cve=$1 vuln_out=$2 patch_out=$3
  local v_match=$4 p_match=$5   # regex patterns
  if [[ "$vuln_out" =~ $v_match && "$patch_out" =~ $p_match ]]; then say_ok "$cve"
  else say_bad "$cve" "$vuln_out" "$patch_out"; fi
}

DB_VULN=${DEPS}/jackson-databind-2.9.8.jar
DB_OLD=${DEPS}/jackson-databind-2.9.0.jar
DB_PATCH=${ROOT}/patched_jars/jackson-databind-2.9.8-PATCHED-TYPE1-ALL.jar
JC=${DEPS}/jackson-core-2.9.8.jar
JCO=${DEPS}/jackson-core-2.9.0.jar
JA=${DEPS}/jackson-annotations-2.9.0.jar

echo "PoC Audit — 50 CVEs — $(date -Iseconds)"
echo "================================================================"

# Jackson Type I — REAL gadgets (4)
for entry in \
  "CVE-2019-12086:${DEPS}/mysql-connector-java-8.0.14.jar" \
  "CVE-2019-14379:${DEPS}/ehcache-2.10.6.jar:${DEPS}/slf4j-api-1.7.30.jar:${DEPS}/slf4j-nop-1.7.30.jar" \
  "CVE-2019-16942:${DEPS}/commons-dbcp-1.4.jar:${DEPS}/commons-pool-1.6.jar" \
  "CVE-2020-10672:${DEPS}/spring-aop-5.3.0.jar:${DEPS}/spring-beans-5.3.0.jar:${DEPS}/spring-core-5.3.0.jar:${DEPS}/spring-jcl-5.3.0.jar"; do
  cve=${entry%%:*}; gadg=${entry#*:}
  CP="${HARNESS_J}:${JC}:${JA}:${gadg}"
  v=$(${JAVA17} -cp "${CP}:${DB_VULN}" poc.PocHarness ${ROOT}/payloads/${cve}.json 2>&1 | grep '^OUTCOME' | head -1)
  p=$(${JAVA17} -cp "${CP}:${DB_PATCH}" poc.PocHarness ${ROOT}/payloads/${cve}.json 2>&1 | grep '^OUTCOME' | head -1)
  run "$cve" "$v" "$p" "EXPLOIT_REACHED|DESERIALIZED" "BLOCKED"
done

# Jackson Type I — stub gadgets vs 2.9.8 baseline (24)
CP="${HARNESS_J}:${JC}:${JA}:${STUBS}"
for cve in CVE-2019-12384 CVE-2019-12814 CVE-2019-14439 CVE-2019-14540 CVE-2019-14892 \
           CVE-2019-14893 CVE-2019-17267 CVE-2019-17531 CVE-2019-20330 \
           CVE-2020-9547 CVE-2020-10650 CVE-2020-10673 CVE-2020-10968 \
           CVE-2020-14060 CVE-2020-14061 CVE-2020-14062 CVE-2020-24616 \
           CVE-2020-24750 CVE-2020-35490 CVE-2020-35728 CVE-2020-36183 \
           CVE-2020-36184 CVE-2020-36186 CVE-2020-36188; do
  v=$(${JAVA17} -cp "${CP}:${DB_VULN}"  poc.PocHarness ${ROOT}/payloads/${cve}.json 2>&1 | grep '^OUTCOME' | head -1)
  p=$(${JAVA17} -cp "${CP}:${DB_PATCH}" poc.PocHarness ${ROOT}/payloads/${cve}.json 2>&1 | grep '^OUTCOME' | head -1)
  run "$cve" "$v" "$p" "EXPLOIT_REACHED|DESERIALIZED" "BLOCKED"
done

# Pre-2.9.8 CVEs vs jackson 2.9.0 (6)
CP="${HARNESS_J}:${JCO}:${JA}:${STUBS}"
for cve in CVE-2017-17485 CVE-2018-11307 CVE-2018-12022 CVE-2018-19360 CVE-2018-5968 CVE-2018-7489; do
  v=$(${JAVA17} -cp "${CP}:${DB_OLD}"   poc.PocHarness ${ROOT}/payloads/${cve}.json 2>&1 | grep '^OUTCOME' | head -1)
  p=$(${JAVA17} -cp "${CP}:${DB_PATCH}" poc.PocHarness ${ROOT}/payloads/${cve}.json 2>&1 | grep '^OUTCOME' | head -1)
  run "$cve" "$v" "$p" "EXPLOIT_REACHED|DESERIALIZED" "BLOCKED"
done

# Jackson Type II (2)
JC12=${DEPS}/jackson-core-2.12.6.jar; JA12=${DEPS}/jackson-annotations-2.12.6.jar
JC13=${DEPS}/jackson-core-2.13.4.jar; JA13=${DEPS}/jackson-annotations-2.13.4.jar
v=$(${JAVA17} -Xss512k -cp "${HARNESS_J}:${DEPS}/jackson-databind-2.12.6.jar:${JC12}:${JA12}" poc.PocHarness ${ROOT}/payloads/CVE-2020-36518.json --mode plain 2>&1 | grep '^OUTCOME' | head -1)
p=$(${JAVA17} -Xss512k -cp "${HARNESS_J}:${ROOT}/patched_jars/jackson-databind-2.12.6-PATCHED-CVE-2020-36518-LOCAL.jar:${JC12}:${JA12}" poc.PocHarness ${ROOT}/payloads/CVE-2020-36518.json --mode plain 2>&1 | grep '^OUTCOME' | head -1)
run "CVE-2020-36518" "$v" "$p" "EXPLOIT_REACHED" "BLOCKED"

v=$(${JAVA17} -cp "${HARNESS_J}:${DEPS}/jackson-databind-2.13.3.jar:${JC13}:${JA13}" poc.PocHarness ${ROOT}/payloads/CVE-2022-42004.json --mode bean-array 2>&1 | grep '^OUTCOME' | head -1)
p=$(${JAVA17} -cp "${HARNESS_J}:${DEPS}/jackson-databind-2.13.4.jar:${JC13}:${JA13}" poc.PocHarness ${ROOT}/payloads/CVE-2022-42004.json --mode bean-array 2>&1 | grep '^OUTCOME' | head -1)
run "CVE-2022-42004" "$v" "$p" "DESERIALIZED|EXPLOIT_REACHED" "BLOCKED"

# SnakeYAML (2)
v=$(${JAVA17} -Xss512k -cp "${HARNESS_SY}:${DEPS}/snakeyaml-1.30.jar" poc.SnakeYamlHarness ${ROOT}/payloads/CVE-2022-25857.yaml 2>&1 | grep '^OUTCOME' | head -1)
p=$(${JAVA17} -Xss512k -cp "${HARNESS_SY}:${DEPS}/snakeyaml-1.32.jar" poc.SnakeYamlHarness ${ROOT}/payloads/CVE-2022-25857.yaml 2>&1 | grep '^OUTCOME' | head -1)
run "CVE-2022-25857" "$v" "$p" "EXPLOIT_REACHED" "BLOCKED"

v=$(${JAVA17} -Xss512k -cp "${HARNESS_SY}:${DEPS}/snakeyaml-1.33.jar" poc.SnakeYamlHarness ${ROOT}/payloads/CVE-2022-1471.yaml 2>&1 | grep '^OUTCOME' | head -1)
p=$(${JAVA17} -Xss512k -cp "${HARNESS_SY}:${DEPS}/snakeyaml-2.0.jar" poc.SnakeYamlHarness ${ROOT}/payloads/CVE-2022-1471.yaml 2>&1 | grep '^OUTCOME' | head -1)
run "CVE-2022-1471" "$v" "$p" "DESERIALIZED|EXPLOIT_REACHED" "BLOCKED"

# Snappy (1)
v=$(${JAVA17} -Xmx256m -cp "${HARNESS_SP}:${DEPS}/snappy-java-1.1.10.0.jar" poc.SnappyHarness 2>&1 | grep '^OUTCOME' | head -1)
p=$(${JAVA17} -Xmx256m -cp "${HARNESS_SP}:${DEPS}/snappy-java-1.1.10.1.jar" poc.SnappyHarness 2>&1 | grep '^OUTCOME' | head -1)
run "CVE-2023-34455" "$v" "$p" "EXPLOIT_REACHED" "BLOCKED"

# fastjson (1)
v=$(${JAVA17} -cp "${HARNESS_FJ}:${DEPS}/fastjson-1.2.24.jar" poc.FastjsonHarness ${ROOT}/payloads/CVE-2022-25845.json 2>&1 | grep '^OUTCOME' | head -1)
p=$(${JAVA17} -cp "${HARNESS_FJ}:${DEPS}/fastjson-1.2.83.jar" poc.FastjsonHarness ${ROOT}/payloads/CVE-2022-25845.json 2>&1 | grep '^OUTCOME' | head -1)
run "CVE-2022-25845" "$v" "$p" "EXPLOIT_REACHED" "BLOCKED"

# XStream (5) — JDK 8
XS_DEPS="${DEPS}/xpp3-min-1.1.4c.jar:${DEPS}/xmlpull-1.1.3.1.jar"
for cve in CVE-2020-26217 CVE-2021-29505 CVE-2021-21344 CVE-2021-21347 CVE-2021-21351; do
  v=$(${JAVA8} -cp "${HARNESS_XS}:${DEPS}/xstream-1.4.13.jar:${XS_DEPS}" poc.XStreamHarness ${ROOT}/payloads/${cve}.xml 2>&1 | grep '^OUTCOME' | head -1)
  p=$(${JAVA8} -cp "${HARNESS_XS}:${DEPS}/xstream-1.4.17.jar:${XS_DEPS}" poc.XStreamHarness ${ROOT}/payloads/${cve}.xml 2>&1 | grep '^OUTCOME' | head -1)
  run "$cve" "$v" "$p" "EXPLOIT_REACHED" "BLOCKED"
done

# commons-beanutils (JDK 8)
v=$(${JAVA8} -cp "${HARNESS_CB}:${DEPS}/commons-beanutils-1.9.1.jar:${DEPS}/commons-logging-1.2.jar:${DEPS}/commons-collections-3.2.2.jar" poc.BeanUtilsHarness 2>&1 | grep '^OUTCOME' | head -1)
p=$(${JAVA8} -cp "${HARNESS_CB}:${DEPS}/commons-beanutils-1.9.4.jar:${DEPS}/commons-logging-1.2.jar:${DEPS}/commons-collections-3.2.2.jar" poc.BeanUtilsHarness 2>&1 | grep '^OUTCOME' | head -1)
run "CVE-2014-0114" "$v" "$p" "EXPLOIT_REACHED" "BLOCKED"

# Apache Shiro (1)
SHIRO_DEPS="${DEPS}/slf4j-api-1.7.30.jar:${DEPS}/slf4j-nop-1.7.30.jar:${DEPS}/servlet-api-3.1.0.jar"
v=$(${JAVA17} -cp "${HARNESS_SH}:${DEPS}/shiro-web-1.12.0.jar:${DEPS}/shiro-core-1.12.0.jar:${SHIRO_DEPS}" poc.ShiroHarness 2>&1 | grep '^OUTCOME' | head -1)
p=$(${JAVA17} -cp "${HARNESS_SH}:${DEPS}/shiro-web-1.13.0.jar:${DEPS}/shiro-core-1.13.0.jar:${SHIRO_DEPS}" poc.ShiroHarness 2>&1 | grep '^OUTCOME' | head -1)
run "CVE-2023-46750" "$v" "$p" "EXPLOIT_REACHED" "BLOCKED"

# Spring SpEL (3)
SC=${DEPS}/spring-core-5.3.0.jar; SJ=${DEPS}/spring-jcl-5.3.0.jar
v=$(${JAVA17} -Xmx128m -cp "${HARNESS_SE}:${DEPS}/spring-expression-5.3.16.jar:${SC}:${SJ}" poc.SpelHarness 2>&1 | grep '^OUTCOME' | head -1)
p=$(${JAVA17} -Xmx128m -cp "${HARNESS_SE}:${DEPS}/spring-expression-5.3.17.jar:${SC}:${SJ}" poc.SpelHarness 2>&1 | grep '^OUTCOME' | head -1)
run "CVE-2022-22950" "$v" "$p" "EXPLOIT_REACHED" "BLOCKED"

v=$(${JAVA17} -Xmx128m -cp "${HARNESS_SE}:${DEPS}/spring-expression-5.3.23.jar:${SC}:${SJ}" poc.SpelDosHarness --kind expr-length 2>&1 | grep '^OUTCOME' | head -1)
p=$(${JAVA17} -Xmx128m -cp "${HARNESS_SE}:${DEPS}/spring-expression-5.3.27.jar:${SC}:${SJ}" poc.SpelDosHarness --kind expr-length 2>&1 | grep '^OUTCOME' | head -1)
run "CVE-2023-20863" "$v" "$p" "EXPLOIT_REACHED" "BLOCKED"

v=$(${JAVA17} -Xmx128m -cp "${HARNESS_SE}:${DEPS}/spring-expression-5.3.23.jar:${SC}:${SJ}" poc.SpelDosHarness --kind regex-length 2>&1 | grep '^OUTCOME' | head -1)
p=$(${JAVA17} -Xmx128m -cp "${HARNESS_SE}:${DEPS}/spring-expression-5.3.27.jar:${SC}:${SJ}" poc.SpelDosHarness --kind regex-length 2>&1 | grep '^OUTCOME' | head -1)
run "CVE-2023-20861" "$v" "$p" "DESERIALIZED|EXPLOIT_REACHED" "BLOCKED"

echo "================================================================"
echo "Final: ${PASS} pass, ${FAIL} fail (target: 50/50)"
exit $FAIL
