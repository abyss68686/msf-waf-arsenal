# Integrating with Metasploit Pro

Metasploit Pro is built on the Metasploit Framework and loads modules from the
same places, so everything here installs into Pro too. The one thing to get
right is **which user the Pro engine runs as**, because that decides where it
looks for per-user modules.

## The key point

* `msfconsole`/`msfpro` run **interactively as you** → they read **your**
  `~/.msf4/modules`. A `--target user` install is enough.
* The Pro **background service** (which powers the **web UI** at
  `https://localhost:3790`) runs as its **own** service account. Its "home" is
  not yours, so your `~/.msf4` is invisible to it.

**Therefore: for the Pro web UI, install into the framework tree
(`--target system`).** That path is shared by both the console and the service.

```bash
# Linux (run as root so the Pro-owned tree is writable)
sudo python3 waf_arsenal.py detect
sudo python3 waf_arsenal.py install --target system -y
```

```powershell
# Windows: run PowerShell as Administrator
.\install.ps1 --target system
```

With `--target auto` (the default), the installer detects Pro and automatically
chooses a **system** install when the tree is writable — so usually you can just
run it elevated and let it decide.

## Typical Pro framework roots

| Platform | Path |
|----------|------|
| Linux (classic Pro) | `/opt/metasploit/apps/pro/msf3` |
| Linux (newer Pro)   | `/opt/metasploit-pro/apps/pro/msf3` or `/opt/metasploit` |
| Windows             | `C:\metasploit\apps\pro\msf3` |

If `detect` doesn't find yours, locate it and pass `--msf-path`:

```bash
# Linux: find the tree that contains a modules/ dir
sudo find /opt -maxdepth 6 -type d -name modules 2>/dev/null | grep -i metasploit
```

## Making Pro pick up the modules

1. Install with `--target system` (elevated).
2. Restart the Pro service so it rescans modules, or run `reload_all` in a Pro
   console:
   * **Linux:** `sudo systemctl restart metasploit` *(service name varies:
     `metasploit`, `metasploitpro`, or via
     `sudo /opt/metasploit/ctl.sh restart`)*.
   * **Windows:** restart the **Metasploit** / **metasploitProSvc** service from
     `services.msc`, or reboot.
3. In the web UI, the new modules appear in **Modules → Search** under their
   namespaces: `waf_detect`, `mad_metasploit/…`, `collection/…`.

## Using the console helpers under Pro

The console plugin works the same in the Pro console:

```
msf-pro > load waf_arsenal
msf-pro > waf_detect https://target/
msf-pro > waf_bypass https://target/search sqli
```

Findings are stored as host notes (types `http.waf`, `http.waf.bypass`,
`http.waf.origin`), which show up in the Pro project's **Notes** and against the
relevant hosts — handy for reporting.

## Verifying

```bash
sudo python3 waf_arsenal.py status --target system
```

shows the recorded install (version, component list, file count) and whether the
signature data files are present under the Pro `data/` directory.

## Uninstalling from Pro

```bash
sudo python3 waf_arsenal.py uninstall --target system
```

Removes exactly the files it installed and prunes empty directories; restart the
service afterwards.
