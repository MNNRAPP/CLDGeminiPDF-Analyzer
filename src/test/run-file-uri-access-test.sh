#!/usr/bin/env bash
# Runs FileUriAccessTest against the current sources.
# The tests fail while unsanitized file URIs are still read and uploaded.
set -euo pipefail
unset LD_PRELOAD

root="$(cd "$(dirname "$0")/../.." && pwd)"
classes="$root/target/test-classes"
jar="$root/target/CLDGeminiPDF-1.0.0.jar"
shim_src="$root/src/test/native/fs_access_log.c"
shim="$root/target/fs_access_log.so"

if [[ ! -f "$jar" ]]; then
  echo "Missing $jar. Build the shaded jar before running this script." >&2
  exit 1
fi

mkdir -p "$classes" "$root/target"
gcc -shared -fPIC -O2 -o "$shim" "$shim_src" -ldl

javac --release 21 -cp "$jar" -d "$classes" \
  "$root/src/main/java/com/example/mcp/GeminiPdfAnalyzerServer.java" \
  "$root/src/test/java/com/example/mcp/FileUriAccessTest.java"

export PDF_DOCUMENT_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/pdf-document-root.XXXXXX")"
export FILE_URI_ACCESS_LOG="$(mktemp "${TMPDIR:-/tmp}/file-uri-access.XXXXXX")"
export GEMINI_API_KEY="placeholder"
export LD_PRELOAD="$shim"

exec java \
  -Dhttp.proxyHost=127.0.0.1 -Dhttp.proxyPort=9 \
  -Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort=9 \
  -cp "$classes:$jar" com.example.mcp.FileUriAccessTest
