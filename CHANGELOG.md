# Changelog

All notable changes to **msf-waf-arsenal** are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/).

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
