# msf-waf-arsenal

> A WAF-focused Metasploit **arsenal + installer**. It bundles a new Web
> Application Firewall toolkit (detection, evasion probing, origin discovery)
> together with the [`mad-metasploit`](https://github.com/hahwul/mad-metasploit)
> and [`msf-exploit-collection`](https://github.com/abyss68686/msf-exploit-collection)
> module sets, and ships a single cross-platform installer that deploys all of
> it into **Metasploit Framework or Metasploit Pro** and wires up an in-console
> interface.
>
> Runs natively on **Linux** and on **Windows without WSL** using the same code.

```
          ┌──────────────────────────────────────────────┐
          │  waf_arsenal.py  (Python 3, stdlib-only)       │
          │   detect → install → status → uninstall        │
          └───────────────┬───────────────┬────────────────┘
                          │               │
                  ~/.msf4 (user)     <MSF>/… (system / Pro)
                          │               │
      ┌───────────────────┴───────────────┴────────────────┐
      │ modules/   plugins/   data/                          │
      │  • WAF Arsenal (waf_detect / waf_bypass / origin)    │
      │  • mad-metasploit  (namespaced mad_metasploit/)      │
      │  • msf-exploit-collection (namespaced collection/)   │
      └──────────────────────────────────────────────────────┘
                          │
                   msfconsole:  load waf_arsenal  →  waf_help
```

---

## ⚠️ Authorized use only

This project is for **authorized** security testing (your own systems, or an
engagement with written permission), security research, and education. The WAF
evasion/bypass probing sends payloads that are deliberately designed to trip WAF
rules. Running it against systems you are not permitted to test may be illegal.
You are responsible for how you use it.

---

## What's inside

### 1. WAF Arsenal (new)

| Piece | What it does |
|-------|--------------|
| `auxiliary/scanner/http/waf_detect` | Fingerprints the WAF/CDN in front of a host (30+ products: Cloudflare, AWS WAF, Akamai, Imperva, F5 BIG-IP ASM, ModSecurity, Fortinet, Citrix, Azure, Sucuri, Wordfence, …), plus generic WAF-behaviour heuristics. |
| `auxiliary/scanner/http/waf_bypass_probe` | Measures **which evasion techniques a WAF blocks vs. lets through** for a given attack class (SQLi/XSS/LFI/RCE) — pure recon, nothing is executed on the target. |
| `auxiliary/scanner/http/waf_origin_finder` | Hunts for the **origin server hidden behind a WAF/CDN** by testing candidate IPs with the protected Host header. |
| `plugins/waf_arsenal` | msfconsole plugin adding the `waf_*` commands (the "interface"). |
| `data/waf_arsenal/*.json` | The signature database and the evasion-technique catalog. |
| `resource/waf_recon.rc` | One-shot WAF recon workflow. |

### 2. Bundled collections

* **mad-metasploit** — 161 custom modules, plugins (`db_autopwn`, `arachni`,
  `meta_ssh`, …) and resource scripts, deployed under the `mad_metasploit/`
  namespace.
* **msf-exploit-collection** — 68 modern exploit/auxiliary modules with their
  documentation, deployed under the `collection/` namespace.
* **mad-metasploit archive** *(opt-in)* — 2,242 Metasploit modules harvested
  from Exploit-DB that aren't in mainline MSF, under the `mad_archive/`
  namespace. Not installed by default (many are legacy); add it with
  `--components mad-metasploit-archive`. See [docs/ARCHIVE.md](docs/ARCHIVE.md).

See [`NOTICE`](NOTICE) for upstream authorship and licenses.

---

## Quick start

### Linux

```bash
git clone https://github.com/abyss68686/msf-waf-arsenal.git
cd msf-waf-arsenal

# See what would be installed and where
python3 waf_arsenal.py detect
python3 waf_arsenal.py install --dry-run

# Install (auto target: system when Pro is detected & writable, else per-user)
sudo ./install.sh              # system-wide / Metasploit Pro
#   or, no root needed:
./install.sh --target user     # into ~/.msf4
```

### Windows (no WSL)

```powershell
git clone https://github.com/abyss68686/msf-waf-arsenal.git
cd msf-waf-arsenal

# If you hit an execution-policy error, prefix with:  powershell -ExecutionPolicy Bypass -File
.\install.ps1 detect
.\install.ps1 --target user          # into %USERPROFILE%\.msf4
#   for the Pro service/web UI, run PowerShell as Administrator:
.\install.ps1 --target system
```

> Requires Python 3 on PATH. Everything else (Ruby, module loading) is provided
> by your existing Metasploit install. See [docs/WINDOWS.md](docs/WINDOWS.md).

### Then, in msfconsole / msfpro

```
msf6 > reload_all                 # pick up the freshly installed modules
msf6 > load waf_arsenal           # load the console plugin
msf6 > waf_help
msf6 > waf_detect https://target.example.com/
msf6 > waf_bypass https://target.example.com/search sqli
msf6 > waf_origin https://target.example.com/ 198.51.100.0/24 "Welcome"
msf6 > waf_mutate "' OR 1=1-- -"   # offline payload-mutation preview
```

---

## Installer at a glance

```
python3 waf_arsenal.py <command> [options]

  install     Deploy components into Metasploit
  uninstall   Remove previously installed files (tracked precisely)
  status      Show install status for the resolved target
  detect      Detect Metasploit Framework / Pro installations
  list        List bundled components and file counts
  doctor      Environment + integrity checks
  sync        Refresh vendored content from upstream checkouts

Common options:
  --target {user,system,auto}   Where to deploy (default: auto)
  --msf-path <dir>              Point at a specific framework root
  --components waf mad-metasploit msf-exploit-collection
  --dry-run                     Preview, change nothing
  --symlink                     Link instead of copy (Linux/macOS)
  --no-backup                   Don't back up overwritten files
  -y / --yes                    Non-interactive
```

Full details: **[docs/INSTALL.md](docs/INSTALL.md)** ·
**[docs/USAGE.md](docs/USAGE.md)** · **[docs/WAF.md](docs/WAF.md)** ·
**[docs/ARCHIVE.md](docs/ARCHIVE.md)** ·
**[docs/METASPLOIT-PRO.md](docs/METASPLOIT-PRO.md)** ·
**[docs/WINDOWS.md](docs/WINDOWS.md)**

---

## Install targets

| Target | Location | Best for |
|--------|----------|----------|
| `user` | `~/.msf4/{modules,plugins,data}` (`%USERPROFILE%\.msf4` on Windows) | Quick, upgrade-safe, no admin rights. Picked up by `msfconsole`/`msfpro` run as that user. |
| `system` | `<MSF_ROOT>/{modules,plugins,data}` | The **Metasploit Pro service / web UI**, or any setup where the console runs as a different user. Needs write access (root / Administrator). |
| `auto` | system if Pro is detected & writable, else user | Default. |

Why it matters for Pro: the Pro background service often runs as a different
user than you, so its `~/.msf4` is not yours. A **system** install puts the
modules where the Pro engine always looks. See
[docs/METASPLOIT-PRO.md](docs/METASPLOIT-PRO.md).

---

## Uninstall

```bash
python3 waf_arsenal.py uninstall            # uses the recorded install state
```

The installer records every file it writes in
`<data>/waf_arsenal/install_state.json` and removes exactly those on uninstall
(overwritten originals are kept under `…/backups/<timestamp>/`).

---

## Repository layout

```
msf-waf-arsenal/
├── waf_arsenal.py            # cross-platform installer / manager
├── install.sh  install.ps1   # thin wrappers (Linux / Windows)
├── config/config.example.json
├── arsenal/                  # the new WAF toolkit (deployed by the installer)
│   ├── manifest.json         #   deployment catalog
│   ├── modules/auxiliary/scanner/http/{waf_detect,waf_bypass_probe,waf_origin_finder}.rb
│   ├── plugins/waf_arsenal.rb  + waf_arsenal/{version,signatures,evasions}.rb
│   ├── data/waf_arsenal/{waf_signatures.json,evasion_profiles.json}
│   └── resource/waf_recon.rc
├── vendor/                   # bundled upstream collections (deployed too)
│   ├── mad-metasploit/       #   incl. archive/ (Exploit-DB), auto_archive.rb, CSV
│   └── msf-exploit-collection/
├── docs/                     # install / windows / pro / waf / usage guides
└── tests/                    # smoke tests
```

---

## Credits & license

New code (installer, WAF Arsenal, signatures, docs) is MIT —
see [`LICENSE`](LICENSE). Bundled collections retain their upstream licenses and
authorship; see [`NOTICE`](NOTICE). "Metasploit" is a trademark of Rapid7; this
is an independent community add-on, not affiliated with Rapid7.
