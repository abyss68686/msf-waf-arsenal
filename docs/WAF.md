# WAF Arsenal

The WAF-focused toolkit is the headline addition in this package. It covers the
three things you actually do with a WAF during an authorized assessment:

1. **Identify** it (`waf_detect`)
2. **Probe** how strong it is (`waf_bypass_probe`)
3. **Go around** it (`waf_origin_finder`)

plus a console plugin and an offline payload-mutation preview.

> Only test systems you are authorized to assess. The bypass probe sends
> payloads designed to trigger WAF rules.

---

## Module: `auxiliary/scanner/http/waf_detect`

Fingerprints the WAF/CDN in front of an HTTP(S) service.

**How it works.** It sends a benign baseline request and (unless
`ACTIVE_PROBE=false`) a few canary requests that commonly trip WAF rules. It
matches the `Server` header, other headers, `Set-Cookie`, body and status code
against the signature database (`data/waf_arsenal/waf_signatures.json`,
30+ products). Header/cookie matches are treated as high confidence; body-only
matches as "likely". If nothing matches but the canary is handled differently
from the baseline (block status, dropped connection, very different body size),
it reports **generic WAF behaviour**.

**Options**

| Option | Default | Meaning |
|--------|---------|---------|
| `RHOSTS` | — | Target host(s)/range |
| `RPORT` | 443 | Port |
| `SSL` | true | TLS |
| `TARGETURI` | `/` | Path to probe |
| `ACTIVE_PROBE` | true | Send canaries (set false for passive-only) |
| `PROBE_PARAM` | `q` | GET parameter carrying the canary |
| `PROBE_DELAY` | 0 | ms between requests |

**Example**

```
use auxiliary/scanner/http/waf_detect
set RHOSTS target.example.com
run
```
```
[+] target.example.com:443 - WAF detected: Cloudflare (Cloudflare Inc.)
[*] http.waf note stored
```

Findings are stored as `http.waf` / `http.waf.behaviour` notes.

---

## Module: `auxiliary/scanner/http/waf_bypass_probe`

Measures **which evasion techniques the WAF blocks vs. lets through** for a
chosen attack class. It sends a baseline canary, then one request per technique,
and classifies each result as `BLOCKED` or `PASS` by comparing status codes,
connection behaviour and block-page markers against the baseline. **Nothing is
executed on the target** — the module only observes how the WAF reacts.

**Options**

| Option | Default | Meaning |
|--------|---------|---------|
| `ATTACK` | `sqli` | `sqli` / `xss` / `lfi` / `rce` / `custom` |
| `CANARY` | — | Custom payload (required when `ATTACK=custom`, else overrides the built-in) |
| `TECHNIQUES` | `all` | Comma-separated technique ids, or `all` |
| `PROBE_PARAM` | `q` | GET parameter carrying the payload |
| `PROBE_DELAY` | 150 | ms between requests |
| `TARGETURI` | `/` | Path to probe |

**Example**

```
use auxiliary/scanner/http/waf_bypass_probe
set RHOSTS target.example.com
set TARGETURI /search
set ATTACK sqli
run
```
```
  WAF evasion probe (sqli)
  ========================
  Technique               Result   Status  Body
  ---------               ------   ------  ----
  baseline                BLOCKED  403     1180
  case_random             BLOCKED  403     1180
  url_encode              PASS     200     540
  sql_inline_comment      PASS     200     540
  whitespace_alt          BLOCKED  403     1180
  ...
[+] 2 technique(s) bypassed the WAF: url_encode, sql_inline_comment
```

Findings are stored as `http.waf.bypass` notes (including the list of passing
techniques), which feeds directly into an assessment report.

### Evasion techniques

Defined in `data/waf_arsenal/evasion_profiles.json` and implemented in
`arsenal/plugins/waf_arsenal/evasions.rb`:

| id | category | idea |
|----|----------|------|
| `baseline` | generic | raw canary (reference) |
| `case_random` | generic | randomize keyword casing |
| `url_encode` | encoding | percent-encode everything |
| `double_url_encode` | encoding | encode the `%` again (`%2527`) |
| `sql_inline_comment` | sqli | `UNION/**/SELECT` |
| `sql_versioned_comment` | sqli | `/*!50000SELECT*/` |
| `whitespace_alt` | generic | space → tab/newline (`%09`) |
| `sql_comment_terminators` | sqli | swap `-- -` ↔ `#` |
| `xss_html_entities` | xss | `<` → `&#60;` |
| `xss_tag_breaking` | xss | mixed case / separators in tags |
| `null_byte` | generic | append `%00` |
| `path_dot_obfuscation` | traversal | `../` → `....//` |
| `param_padding` | generic | pad past the inspection window |
| `best_fit_unicode` | encoding | full-width look-alikes |

---

## Module: `auxiliary/scanner/http/waf_origin_finder`

Finds the **origin server behind a WAF/CDN**. If the origin accepts direct
connections, you can often bypass the WAF entirely by talking to it.

Feed `RHOSTS` with candidate IPs gathered from passive sources (historical DNS,
certificate transparency, SPF/MX records, Shodan/Censys). The module connects
directly to each candidate, sends the protected hostname as the `Host` header
(`VHOST`), and flags any candidate that serves the expected content **without**
the CDN/WAF edge headers (`cf-ray`, `x-amz-cf-id`, `x-iinfo`, …).

**Options**

| Option | Default | Meaning |
|--------|---------|---------|
| `RHOSTS` | — | Candidate origin IPs / CIDR |
| `VHOST` | — | Protected hostname (sent as Host) — **required** |
| `TARGETURI` | `/` | Path to request |
| `MATCH_STRING` | — | Unique string expected in the origin body (strongly recommended) |
| `MATCH_CODE` | 200 | Expected status from the origin |

**Example**

```
use auxiliary/scanner/http/waf_origin_finder
set RHOSTS 198.51.100.0/24
set VHOST www.example.com
set MATCH_STRING "Welcome to Example"
run
```
```
[+] 198.51.100.37:443 - LIKELY ORIGIN for www.example.com (status 200, no edge headers)
```

Findings are stored as `http.waf.origin` notes; a likely origin is also recorded
as a service.

---

## Signature database

`data/waf_arsenal/waf_signatures.json` — one entry per product:

```json
{
  "name": "Cloudflare",
  "vendor": "Cloudflare Inc.",
  "type": "cloud",
  "headers": [["server", "cloudflare"], ["cf-ray", ".+"]],
  "cookies": ["__cf_bm=", "cf_clearance="],
  "body": ["attention required!\\s*\\|\\s*cloudflare"],
  "block_status": [403, 503]
}
```

Patterns are case-insensitive regular expressions. Add your own product by
appending an entry — `waf_detect`, the plugin and `waf_list` pick it up
immediately (re-run the installer, or point at a repo checkout). Keep it valid
JSON; the installer's `doctor` command validates it.

The modules carry a small **built-in fallback** signature set, so `waf_detect`
still identifies the most common WAFs even if the JSON file was not installed to
the data directory.
