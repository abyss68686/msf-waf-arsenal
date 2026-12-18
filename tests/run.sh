#!/usr/bin/env bash
# Run the msf-waf-arsenal smoke tests.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE/.."
PY="$(command -v python3 || command -v python)"
echo "[*] Using: $PY"
"$PY" -m unittest -v tests.test_waf_arsenal
