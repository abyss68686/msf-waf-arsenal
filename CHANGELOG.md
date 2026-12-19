# Changelog

All notable changes to **msf-waf-arsenal** are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/).

## [1.1.0] - 2026-12-19

### Added
- **`mad-metasploit-archive` component** — bundles the full mad-metasploit
  `archive/` set: 2,330 Exploit-DB entries tagged "(Metasploit)" that are not
  shipped with mainline Metasploit (2,242 Ruby modules + Perl/Python/text
  reference files). Deployed under the `exploits/mad_archive/` namespace.
  - **Opt-in** (not installed by default): add it with
    `--components mad-metasploit-archive`. This keeps the standard install lean,
    since many archive modules are legacy and may emit load warnings.
  - Only the loadable `.rb` files are deployed into the modules tree; the
    complete set (incl. `.pm`/`.py`/`.txt`) is kept in `vendor/`.
  - Also vendored: `auto_archive.rb` and `files_exploits.csv` (the Exploit-DB
    index) so the archive can be regenerated.
- **Installer `only_ext` deployment filter** — a deployment can restrict which
  file extensions it copies (used by the archive component for `.rb`).
- **`sync --archive`** — cross-platform (stdlib) refresh of the Exploit-DB
  archive: fetches only the missing Metasploit-tagged entries. Options
  `--csv`, `--limit`, `--dry-run`. A port of mad-metasploit's `auto_archive.rb`
  that works on Windows too.
- `waf_status` now also reports a `mad_archive` module count.
- New guide: [docs/ARCHIVE.md](docs/ARCHIVE.md).

## [1.0.0] - 2026-12-18

### Added
- Cross-platform installer `waf_arsenal.py` (pure Python 3 standard library),
  working natively on **Linux** and **Windows (no WSL required)**.
  - Auto-detection of Metasploit **Framework** and **Metasploit Pro** install
    paths on both platforms.
  - Subcommands: `install`, `uninstall`, `status`, `list`, `sync`, `detect`,
    `doctor`.
  - `user` / `system` / `auto` install targets, backup of overwritten files,
    optional symlink mode, and `--dry-run`.
  - Convenience wrappers `install.sh` (bash) and `install.ps1` (PowerShell).
- **WAF Arsenal** component:
  - msfconsole plugin `waf_arsenal` adding in-console commands
    (`waf_detect`, `waf_list`, `waf_bypass`, `waf_search`, `waf_status`,
    `waf_help`).
  - Auxiliary modules:
    - `auxiliary/scanner/http/waf_detect` — WAF/CDN fingerprinting.
    - `auxiliary/scanner/http/waf_bypass_probe` — tests which evasion
      techniques are blocked vs. passed by the target WAF.
    - `auxiliary/scanner/http/waf_origin_finder` — hunts for the origin
      server hidden behind a WAF/CDN.
  - Signature database `waf_signatures.json` covering 30+ WAF/CDN products.
  - Documented evasion-technique catalog `evasion_profiles.json`.
  - Resource script `waf_recon.rc`.
- Bundled (vendored) upstream collections, deployed by the same installer:
  - `mad-metasploit` custom modules, plugins and resource scripts.
  - `msf-exploit-collection` modules and documentation.
- Documentation set: install, Windows, Metasploit Pro, WAF and usage guides.
- Smoke-test suite under `tests/`.
