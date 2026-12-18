# Windows (without WSL)

`msf-waf-arsenal` runs on native Windows. There is **no WSL requirement** — the
installer is plain Python 3 and the modules/plugin run inside the Ruby that
ships with your Metasploit for Windows.

## 1. Install Python 3 (once)

Download from <https://www.python.org/downloads/> and, in the installer, tick
**"Add python.exe to PATH"**. Verify in a new PowerShell window:

```powershell
python --version
# or
py -3 --version
```

Metasploit's own Ruby is used for the modules; you do **not** need to install
Ruby separately.

## 2. Get the package

```powershell
git clone https://github.com/abyss68686/msf-waf-arsenal.git
cd msf-waf-arsenal
```

(Or download the ZIP from GitHub and extract it — the installer works from a
plain folder, no git needed.)

## 3. Run the installer

```powershell
# Show detected Metasploit installs
.\install.ps1 detect

# Per-user install (no admin needed) -> %USERPROFILE%\.msf4
.\install.ps1 --target user

# System / Metasploit Pro install -> run PowerShell "as Administrator"
.\install.ps1 --target system
```

### Execution-policy error?

If PowerShell refuses to run the script (`running scripts is disabled on this
system`), use either:

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1 --target user
```

or call Python directly (this always works and skips PowerShell policy
entirely):

```powershell
python waf_arsenal.py install --target user
py -3 waf_arsenal.py detect
```

## 4. Load it in the Metasploit console

Open the **Metasploit Console** shortcut (or `msfconsole.bat`) and:

```
reload_all
load waf_arsenal
waf_help
```

## Windows specifics

* **Paths** — the per-user target is `%USERPROFILE%\.msf4`, matching where
  Metasploit for Windows reads user modules/plugins. The installer handles
  backslash paths and drive letters natively.
* **Copy, not symlink** — `--symlink` is ignored on Windows (symlinks need
  elevation/developer mode); files are always copied.
* **Where is my framework root?** Common locations:
  * `C:\metasploit-framework\embedded\framework` (Framework installer)
  * `C:\metasploit\apps\pro\msf3` (older Pro)
  * `C:\metasploit-framework` / `C:\metasploit`
  If detection misses it, pass `--msf-path "C:\path\to\framework"`.
* **Admin for system installs** — writing into `C:\metasploit*` requires an
  elevated (Administrator) shell, same as any change under `C:\Program Files`.
* **ANSI colours** — enabled automatically on Windows 10/11 terminals; set
  `NO_COLOR=1` to disable.

## Quick smoke test on Windows

```powershell
py -3 waf_arsenal.py doctor
py -3 waf_arsenal.py install --target user --dry-run
```

Both should complete without errors before you do the real install.
