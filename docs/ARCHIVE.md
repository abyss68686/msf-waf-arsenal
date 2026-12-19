# The mad-metasploit archive

The `mad-metasploit-archive` component bundles **mad-metasploit's `archive/`
set** — Metasploit modules harvested from the [Exploit Database](https://www.exploit-db.com)
that are **not** shipped with mainline Metasploit. mad-metasploit builds it with
`auto_archive.rb`, which pulls every Exploit-DB entry tagged `(Metasploit)` from
`files_exploits.csv`.

| | |
|---|---|
| Total files vendored | **2,330** |
| Loadable Ruby modules (`.rb`) | **2,242** (deployed) |
| Reference files (`.pm`, `.py`, `.txt`, `.msf`) | 88 (kept in `vendor/`, not deployed) |
| Deploy namespace | `exploits/mad_archive/<platform>/<type>/<edb-id>.rb` |
| Installed by default | **No — opt-in** |

## ⚠️ Read this first

These are **legacy** modules of widely varying age (some a decade+ old). They
come straight from Exploit-DB, so:

* Many use old Metasploit APIs (`require 'msf/core'`, `Metasploit3/4` class
  names). On a current framework some will load with deprecation warnings, and
  a minority (~1–2%) won't load at all. **Metasploit simply skips modules it
  can't load** — nothing breaks — but a full `reload_all` gets slower and the
  log gets noisier.
* That is exactly why this component is **opt-in**: the default install stays
  lean. Install it when you specifically want this historical corpus to search
  through.

Everything is namespaced under `exploits/mad_archive/`, so you can enable,
search, or delete it as one unit without touching the rest.

## Installing it

```bash
# Add the archive alongside the default components
python3 waf_arsenal.py install --components waf mad-metasploit msf-exploit-collection mad-metasploit-archive -y

# ...or just the archive on its own
python3 waf_arsenal.py install --components mad-metasploit-archive -y
```

```powershell
# Windows
.\install.ps1 --components mad-metasploit-archive
```

Then in msfconsole:

```
msf6 > reload_all
msf6 > search mad_archive
msf6 > search type:exploit mad_archive/windows
msf6 > use exploits/mad_archive/windows_x86/remote/16783
```

> `reload_all` will take noticeably longer the first time — it is indexing
> ~2,200 extra modules.

Remove it again (precise, tracked) with:

```bash
python3 waf_arsenal.py uninstall      # removes everything this tool installed
```

or just delete the namespace directory `…/modules/exploits/mad_archive/`.

## Refreshing the archive

The vendored archive is a snapshot. To pull newly-added Exploit-DB Metasploit
modules, use the built-in refresh (a cross-platform, stdlib port of
`auto_archive.rb` — works on Windows without Ruby):

```bash
# See how many new entries exist (no downloads)
python3 waf_arsenal.py sync --archive --dry-run

# Fetch only the missing entries into vendor/mad-metasploit/archive/
python3 waf_arsenal.py sync --archive

# Fetch at most 100, or use a local CSV instead of downloading the index
python3 waf_arsenal.py sync --archive --limit 100
python3 waf_arsenal.py sync --archive --csv /path/to/files_exploits.csv
```

It downloads the current `files_exploits.csv` from Exploit-DB, selects the rows
tagged `(Metasploit)`, and fetches any that aren't already in `vendor/` (from
GitLab, falling back to the GitHub mirror). Re-run it any time; it only fetches
the delta. After refreshing, re-run `install --components mad-metasploit-archive`
to deploy the new modules.

The original Ruby generator is also vendored at
`vendor/mad-metasploit/auto_archive.rb` if you prefer to run it directly.

## Provenance & licensing

Each module keeps its original Exploit-DB entry id (the filename), author and
header. Exploit-DB content is distributed under its own terms — see
<https://gitlab.com/exploit-database/exploitdb>. See the repository
[`NOTICE`](../NOTICE) for the full attribution chain.

**Use only against systems you are authorized to test.**
