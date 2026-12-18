#!/usr/bin/env bash
#
# msf-waf-arsenal - Linux/macOS convenience wrapper.
# Forwards all arguments to the cross-platform Python installer.
#
#   ./install.sh                      # install with auto-detected target
#   ./install.sh --target user        # per-user install
#   sudo ./install.sh --target system # system-wide / Metasploit Pro
#   ./install.sh detect               # just show detected MSF installs
#   ./install.sh --dry-run            # preview
#
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Locate a Python 3 interpreter.
PY=""
for cand in python3 python; do
  if command -v "$cand" >/dev/null 2>&1; then
    if "$cand" -c 'import sys; raise SystemExit(0 if sys.version_info[0]==3 else 1)' 2>/dev/null; then
      PY="$cand"
      break
    fi
  fi
done

if [[ -z "$PY" ]]; then
  echo "[-] Python 3 is required but was not found on PATH." >&2
  echo "    Install Python 3 (e.g. 'sudo apt install python3') and re-run." >&2
  exit 1
fi

# If the first argument is a known subcommand, pass through as-is; otherwise
# default to 'install' so './install.sh --target user' just works.
case "${1:-}" in
  install|uninstall|status|detect|list|doctor|sync|-h|--help|"")
    exec "$PY" "$HERE/waf_arsenal.py" "$@"
    ;;
  *)
    exec "$PY" "$HERE/waf_arsenal.py" install "$@"
    ;;
esac
