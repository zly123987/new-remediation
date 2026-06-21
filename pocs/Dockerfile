# PoC validation container — reproduces the Remedius rebuttal's 50-CVE PoC sub-study end-to-end.
#
# Usage:
#   docker build -t remedius-pocs .
#   docker run --rm remedius-pocs               # runs the audit, prints 50/50 pass
#   docker run --rm -it remedius-pocs bash      # interactive shell to poke individual harnesses
#
# Multi-arch: builds on linux/amd64 and linux/arm64 (Apple Silicon). For aarch64 hosts we use
# Azul Zulu JDK 8 (Adoptium does not ship JDK 8 aarch64 macOS/Linux).

FROM eclipse-temurin:17-jdk AS base

# ── 1. Toolchain: JDK 8 (Zulu, multi-arch) + Maven ─────────────────────────
ARG ZULU_VERSION=zulu8.86.0.25-ca-jdk8.0.462
RUN apt-get update && apt-get install -y --no-install-recommends \
      curl ca-certificates maven \
    && rm -rf /var/lib/apt/lists/*

# Install Azul Zulu JDK 8 for both amd64 and arm64
RUN ARCH="$(dpkg --print-architecture)" && case "$ARCH" in \
        amd64)  ZURL="https://cdn.azul.com/zulu/bin/${ZULU_VERSION}-linux_x64.tar.gz" ;; \
        arm64)  ZURL="https://cdn.azul.com/zulu/bin/${ZULU_VERSION}-linux_aarch64.tar.gz" ;; \
        *) echo "unsupported arch: $ARCH" >&2 ; exit 1 ;; \
    esac \
    && curl -sLf -o /tmp/zulu8.tar.gz "$ZURL" \
    && mkdir -p /opt && tar xzf /tmp/zulu8.tar.gz -C /opt \
    && mv /opt/${ZULU_VERSION}-* /opt/zulu-jdk8 \
    && rm /tmp/zulu8.tar.gz \
    && /opt/zulu-jdk8/bin/java -version

ENV JAVA8_HOME=/opt/zulu-jdk8

# ── 2. Workspace ──────────────────────────────────────────────────────────
WORKDIR /pocs

# Copy harness source and Maven projects first to maximize layer cache
COPY harnesses/ ./harnesses/
COPY gadgets/   ./gadgets/

# Build all 8 harness jars (JDK 17 is on PATH by default)
RUN set -e; \
    for h in jackson snakeyaml snappy xstream commons_beanutils fastjson spel shiro; do \
      echo "== building harness: $h ==" ; \
      (cd harnesses/$h && mvn -q clean package -DskipTests) ; \
    done

# Rebuild gadget-stubs jar from source (in case the on-disk jar is stale)
RUN cd gadgets && rm -rf classes && mkdir -p classes \
    && find src -name '*.java' | xargs javac -d classes -source 1.8 -target 1.8 \
    && (cd classes && jar cf ../gadget-stubs.jar .)

# Copy the rest of the artifact: payloads, dep jars, pre-built patched jars, scripts, results, README
COPY payloads/      ./payloads/
COPY deps/          ./deps/
COPY patched_jars/  ./patched_jars/
COPY scripts/       ./scripts/
COPY results/       ./results/
COPY README.md      ./README.md

RUN chmod +x scripts/*.sh

# ── 3. Entry point ────────────────────────────────────────────────────────
ENV JAVA_HOME=/opt/java/openjdk
ENV PATH=${JAVA_HOME}/bin:${PATH}
ENTRYPOINT ["/pocs/scripts/run_audit.sh"]
