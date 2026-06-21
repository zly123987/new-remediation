#!/usr/bin/env bash
# Source this before running any Java / Maven command in this validation workspace.
# Usage:  source poc_validation/scripts/env.sh

export JAVA_HOME="/opt/homebrew/opt/openjdk@17"
export PATH="$JAVA_HOME/bin:/opt/homebrew/bin:$PATH"

# Quick check
echo "JAVA: $(java -version 2>&1 | head -1)"
echo "MVN : $(mvn -version 2>&1 | head -1)"
