# Usage — the in-console interface

After installing, load the plugin in msfconsole / the Pro console:

```
msf6 > reload_all
msf6 > load waf_arsenal
[*] WAF Arsenal v1.0.0 loaded. Type waf_help for commands.
msf6 > waf_help
```

> Auto-load it every time by adding `load waf_arsenal` to
> `~/.msf4/msfconsole.rc`.

## Commands

| Command | Purpose |
|---------|---------|
| `waf_help` | Show help and examples |
| `waf_detect <url\|host> [TARGETURI]` | Fingerprint the WAF/CDN (runs `waf_detect`) |
| `waf_bypass <url\|host> [sqli\|xss\|lfi\|rce] [techniques]` | Evasion probe (runs `waf_bypass_probe`) |
| `waf_origin <url\|host> <candidate-RHOSTS> [match]` | Origin discovery (runs `waf_origin_finder`) |
| `waf_list [filter]` | List WAF products in the signature DB |
| `waf_techniques` | List evasion techniques |
| `waf_mutate "<payload>"` | **Offline** preview of every mutation of a payload |
| `waf_search <term>` | Search installed arsenal modules |
| `waf_status` | Show signature/evasion DB status and loaded module counts |

The `waf_detect` / `waf_bypass` / `waf_origin` commands are friendly wrappers:
they parse the URL, configure the matching module and run it, so you get the
module's full output and its stored notes without typing `use`/`set`/`run`.

## Examples

```
# Fingerprint
msf6 > waf_detect https://target.example.com/
msf6 > waf_detect target.example.com:8443 /app

# Evasion probing
msf6 > waf_bypass https://target.example.com/search sqli
msf6 > waf_bypass https://target.example.com/q xss url_encode,xss_html_entities

# Origin discovery
msf6 > waf_origin https://www.example.com/ 198.51.100.0/24 "Welcome to Example"

# Knowledge base
msf6 > waf_list cloud
msf6 > waf_techniques
msf6 > waf_mutate "<script>alert(1)</script>"

# Inventory
msf6 > waf_search waf
msf6 > waf_status
```

`waf_mutate` needs no target and sends nothing — it just shows how each
technique rewrites a payload (useful for pasting into another tool):

```
msf6 > waf_mutate "' OR 1=1-- -"
  Technique               Mutation
  ---------               --------
  baseline                '%20OR%201=1--%20-
  url_encode              %27%20OR%201%3D1--%20-
  sql_inline_comment      '/**/OR/**/1=1--/**/-
  whitespace_alt          '%09OR%091=1--%09-
  ...
```

## A typical WAF workflow

```
msf6 > load waf_arsenal
msf6 > waf_detect https://target.example.com/          # 1. what is in front?
msf6 > waf_bypass  https://target.example.com/s sqli    # 2. how strong is it?
msf6 > waf_origin  https://target.example.com/ <IPs>    # 3. can I skip it?
msf6 > notes -t http.waf,http.waf.bypass,http.waf.origin  # review findings
```

Or non-interactively with the resource script:

```bash
RHOSTS=target.example.com RPORT=443 VERBOSE=true \
  msfconsole -r arsenal/resource/waf_recon.rc
```
(After installation, the script is also at
`<data>/waf_arsenal/resource/waf_recon.rc`.)

## The bundled collections

Installed modules are namespaced so they're easy to find and remove:

```
msf6 > search mad_metasploit         # mad-metasploit modules
msf6 > search collection/            # msf-exploit-collection modules
msf6 > search mad_archive            # Exploit-DB archive (if installed; opt-in)
msf6 > waf_search mad_metasploit     # same, via the plugin

# mad-metasploit plugins:
msf6 > load mad-metasploit/db_autopwn
msf6 > load mad-metasploit/arachni
```

> **Note on the mad-metasploit set:** these are community modules of varying
> age. All parse cleanly, but some older ones use deprecated Metasploit APIs and
> may emit load warnings on current Framework versions. They live under the
> `mad_metasploit/` namespace, so you can ignore or remove them independently of
> the WAF toolkit (install with `--components waf` to skip them entirely).
>
> The much larger **Exploit-DB archive** (`mad_archive/`, ~2,200 legacy modules)
> is a separate **opt-in** component — see [ARCHIVE.md](ARCHIVE.md).

## Where findings go

| Note type | From | Contains |
|-----------|------|----------|
| `http.waf` | `waf_detect` | detected product, vendor, confidence, evidence |
| `http.waf.behaviour` | `waf_detect` | generic WAF-behaviour observations |
| `http.waf.bypass` | `waf_bypass_probe` | attack class, canary, techniques that passed |
| `http.waf.origin` | `waf_origin_finder` | candidate verdict, edge headers, server |

List them with `notes` or, in Pro, see the project's **Notes** tab.
