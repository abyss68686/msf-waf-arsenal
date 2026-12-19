# Installation

`waf_arsenal.py` is a single-file, standard-library-only Python 3 program. The
same file runs on Linux and on Windows (no WSL). The `install.sh` and
`install.ps1` wrappers just locate Python and call it.

## Prerequisites

| Requirement | Notes |
|-------------|-------|
| An existing Metasploit install | Framework **or** Pro. The installer does **not** install Metasploit itself. |
| Python 3.6+ on PATH | `python3`/`python` on Linux, `py`/`python` on Windows. Only the installer needs Python; the modules/plugin run under Metasploit's own Ruby. |
| Write access to the target | Per-user target needs none; a system/Pro target needs root (Linux) or Administrator (Windows). |

Check your environment at any time:

```bash
python3 waf_arsenal.py doctor
```

## Choosing a target

| `--target` | Deploys to | Use when |
|------------|-----------|----------|
| `user`   | `~/.msf4/{modules,plugins,data}` | You run `msfconsole`/`msfpro` as yourself and just want it to work. Upgrade-safe, no admin. |
| `system` | `<MSF_ROOT>/{modules,plugins,data}` | You need the **Pro service / web UI** to see the modules, or the console runs as a different user. Requires elevation. |
| `auto`   | system if Pro is detected and writable, otherwise user | Default. |

## Commands

```
install     Deploy components
uninstall   Remove installed files (uses the recorded state)
status      Show what is installed for the resolved target
detect      Show detected Metasploit installations
list        List components and file counts
doctor      Environment + JSON integrity checks
sync        Refresh vendored content from upstream checkouts
```

### install options

```
--target {user,system,auto}       default: auto
--msf-path <dir>                   explicit framework root (overrides detection)
--components waf mad-metasploit msf-exploit-collection [mad-metasploit-archive]
--dry-run                          preview only
--symlink                          symlink instead of copy (Linux/macOS)
--no-backup                        don't back up overwritten files
-y / --yes                         non-interactive
--config <file>                    JSON config (default: config/config.json)
```

### Components

| id | default | what |
|----|---------|------|
| `waf` | yes | the WAF toolkit (modules, plugin, data, resource script) |
| `mad-metasploit` | yes | mad-metasploit custom modules, plugins, resource scripts |
| `msf-exploit-collection` | yes | msf-exploit-collection modules + docs |
| `mad-metasploit-archive` | **no (opt-in)** | 2,242 Exploit-DB Metasploit modules (legacy). See [ARCHIVE.md](ARCHIVE.md). |

A plain `install` deploys the three defaults. Add the archive explicitly:
`--components waf mad-metasploit msf-exploit-collection mad-metasploit-archive`.

## Examples

```bash
# Preview a full install, auto target
python3 waf_arsenal.py install --dry-run

# Per-user install of only the WAF toolkit
python3 waf_arsenal.py install --target user --components waf -y

# System install into a specific framework root
sudo python3 waf_arsenal.py install --target system --msf-path /opt/metasploit-framework/embedded/framework -y

# Developer workflow: symlink so edits in the repo reflect live
python3 waf_arsenal.py install --target user --symlink -y
```

## Configuration file (optional)

Copy `config/config.example.json` to `config/config.json` to set defaults
instead of passing flags each time. Command-line flags always win over the file.

```json
{
  "msf_path": null,
  "target": "auto",
  "components": ["waf", "mad-metasploit", "msf-exploit-collection"],
  "symlink": false,
  "backup": true
}
```

## Where auto-detection looks

**Linux**
```
$MSF_ROOT / $METASPLOIT_ROOT / $MSF_PATH   (if set)
/opt/metasploit-framework/embedded/framework
/usr/share/metasploit-framework
/usr/local/share/metasploit-framework
/opt/metasploit-framework
/opt/metasploit/apps/pro/msf3              (Pro)
/opt/metasploit-pro/apps/pro/msf3          (Pro)
/opt/metasploit                            (Pro)
+ the realpath of `msfconsole`/`msfpro` on PATH
```

**Windows**
```
%MSF_ROOT% / %METASPLOIT_ROOT% / %MSF_PATH%  (if set)
C:\metasploit-framework\embedded\framework
C:\metasploit-framework
C:\metasploit\apps\pro\msf3                  (Pro)
C:\metasploit
%ProgramFiles%\Metasploit\...
```

If your install lives elsewhere, pass `--msf-path`.

## After installing

Open msfconsole (or the Pro console) and:

```
reload_all          # load the new module files
load waf_arsenal    # load the console plugin
waf_help
```

`reload_all` is needed once because Metasploit caches its module list at start.

## Uninstalling

```bash
python3 waf_arsenal.py uninstall            # same target you installed to
python3 waf_arsenal.py uninstall --msf-path /opt/metasploit-framework/embedded/framework
```

It reads `<data>/waf_arsenal/install_state.json` and removes exactly the files
it installed, then prunes empty directories. Backups of any overwritten files
remain under `<data>/waf_arsenal/backups/<timestamp>/`.

## Troubleshooting

| Symptom | Fix |
|---------|-----|
| `No Metasploit installation detected` | Pass `--msf-path`, or use `--target user`. |
| `Target is not writable` | Re-run with `sudo` (Linux) or an Administrator shell (Windows), or switch to `--target user`. |
| Modules don't show in `search` | Run `reload_all` in msfconsole; confirm `status` shows them installed. |
| Pro web UI doesn't see modules | Use `--target system` (see [METASPLOIT-PRO.md](METASPLOIT-PRO.md)); the Pro service runs as its own user. |
| `waf_detect: Module not installed` | Install first, then `reload_all` before `load waf_arsenal`. |
