#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
msf-waf-arsenal installer / manager.

A single-file, standard-library-only tool that deploys the WAF Arsenal and the
bundled mad-metasploit / msf-exploit-collection module sets into a Metasploit
Framework or Metasploit Pro installation. It runs natively on Linux and on
Windows (no WSL required) using the same code path.

Run `python3 waf_arsenal.py --help` or `python waf_arsenal.py --help`.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import platform
import shutil
import sys

REPO_ROOT = os.path.dirname(os.path.abspath(__file__))
MANIFEST = os.path.join(REPO_ROOT, "arsenal", "manifest.json")
IS_WINDOWS = os.name == "nt" or platform.system().lower().startswith("win")
STATE_RELPATH = os.path.join("waf_arsenal", "install_state.json")

# ---------------------------------------------------------------------------
# Pretty output
# ---------------------------------------------------------------------------


def _supports_color() -> bool:
    if os.environ.get("NO_COLOR") is not None:
        return False
    if not sys.stdout.isatty():
        return False
    if IS_WINDOWS:
        # Enable ANSI on modern Windows 10+ consoles; fall back to no color.
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            kernel32.SetConsoleMode(kernel32.GetStdHandle(-11), 7)
            return True
        except Exception:
            return False
    return True


_COLOR = _supports_color()


def _c(code: str, text: str) -> str:
    return "\033[%sm%s\033[0m" % (code, text) if _COLOR else text


def info(msg: str) -> None:
    print("%s %s" % (_c("34;1", "[*]"), msg))


def good(msg: str) -> None:
    print("%s %s" % (_c("32;1", "[+]"), msg))


def warn(msg: str) -> None:
    print("%s %s" % (_c("33;1", "[!]"), msg))


def err(msg: str) -> None:
    print("%s %s" % (_c("31;1", "[-]"), msg), file=sys.stderr)


def die(msg: str, code: int = 1) -> "None":
    err(msg)
    sys.exit(code)


# ---------------------------------------------------------------------------
# Manifest
# ---------------------------------------------------------------------------


def load_manifest() -> dict:
    if not os.path.isfile(MANIFEST):
        die("Manifest not found at %s (run from a complete checkout)" % MANIFEST)
    with open(MANIFEST, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    return data


def manifest_components(data: dict) -> list:
    return data.get("components", [])


# ---------------------------------------------------------------------------
# Metasploit detection
# ---------------------------------------------------------------------------


class MsfInstall(object):
    def __init__(self, root: str, kind: str):
        self.root = os.path.abspath(root)
        self.kind = kind  # 'framework' or 'pro'
        self.modules = os.path.join(self.root, "modules")
        self.plugins = os.path.join(self.root, "plugins")
        self.data = os.path.join(self.root, "data")

    def is_valid(self) -> bool:
        # A real MSF tree always ships a modules/ directory.
        return os.path.isdir(self.modules)

    def writable(self) -> bool:
        probe = self.modules if os.path.isdir(self.modules) else self.root
        return os.access(probe, os.W_OK)

    def __eq__(self, other):
        return isinstance(other, MsfInstall) and self.root == other.root

    def __hash__(self):
        return hash(self.root)


def _candidate_roots() -> list:
    roots = []

    # Explicit environment overrides first.
    for env in ("MSF_ROOT", "METASPLOIT_ROOT", "MSF_PATH"):
        v = os.environ.get(env)
        if v:
            roots.append(v)

    if IS_WINDOWS:
        drives = [os.environ.get("SystemDrive", "C:") + os.sep]
        prog = [
            os.environ.get("ProgramFiles", r"C:\Program Files"),
            os.environ.get("ProgramW6432", r"C:\Program Files"),
            os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
        ]
        for d in drives:
            roots.append(os.path.join(d, "metasploit-framework", "embedded", "framework"))
            roots.append(os.path.join(d, "metasploit-framework"))
            roots.append(os.path.join(d, "metasploit", "apps", "pro", "msf3"))
            roots.append(os.path.join(d, "metasploit"))
        for p in prog:
            roots.append(os.path.join(p, "Metasploit", "embedded", "framework"))
            roots.append(os.path.join(p, "Metasploit", "apps", "pro", "msf3"))
    else:
        roots += [
            "/opt/metasploit-framework/embedded/framework",
            "/usr/share/metasploit-framework",
            "/usr/local/share/metasploit-framework",
            "/opt/metasploit-framework",
            "/opt/metasploit/apps/pro/msf3",
            "/opt/metasploit-pro/apps/pro/msf3",
            "/opt/metasploit",
        ]
        # Derive from msfconsole on PATH.
        which = shutil.which("msfconsole") or shutil.which("msfpro")
        if which:
            real = os.path.realpath(which)
            base = os.path.dirname(os.path.dirname(real))
            roots.append(os.path.join(base, "embedded", "framework"))
            roots.append(base)

    # De-duplicate preserving order.
    seen, uniq = set(), []
    for r in roots:
        rr = os.path.abspath(r)
        if rr not in seen:
            seen.add(rr)
            uniq.append(r)
    return uniq


def _classify(root: str) -> str:
    low = root.replace("\\", "/").lower()
    if "pro" in low or "/opt/metasploit/" in low or low.endswith("/opt/metasploit"):
        if "metasploit-framework" not in low:
            return "pro"
    return "framework"


def detect_installs(extra_path: "str|None" = None) -> list:
    found = []
    candidates = []
    if extra_path:
        candidates.append(extra_path)
    candidates += _candidate_roots()
    for root in candidates:
        if not os.path.isdir(root):
            continue
        inst = MsfInstall(root, _classify(root))
        if inst.is_valid() and inst not in found:
            found.append(inst)
    return found


# ---------------------------------------------------------------------------
# Target resolution
# ---------------------------------------------------------------------------


def user_config_dir() -> str:
    # Mirrors Metasploit's ~/.msf4 on both platforms.
    return os.path.join(os.path.expanduser("~"), ".msf4")


class Target(object):
    """Where files are deployed. Holds the three base dirs (modules/plugins/data)."""

    def __init__(self, label: str, kind: str, modules: str, plugins: str, data: str, root: "str|None" = None):
        self.label = label
        self.kind = kind  # 'user' or 'system'
        self.modules = modules
        self.plugins = plugins
        self.data = data
        self.root = root

    def base_for(self, kind: str) -> str:
        return {"modules": self.modules, "plugins": self.plugins, "data": self.data}[kind]

    def state_file(self) -> str:
        return os.path.join(self.data, STATE_RELPATH)


def user_target() -> Target:
    base = user_config_dir()
    return Target(
        label="user (%s)" % base,
        kind="user",
        modules=os.path.join(base, "modules"),
        plugins=os.path.join(base, "plugins"),
        data=os.path.join(base, "data"),
        root=base,
    )


def system_target(inst: MsfInstall) -> Target:
    return Target(
        label="system %s (%s)" % (inst.kind, inst.root),
        kind="system",
        modules=inst.modules,
        plugins=inst.plugins,
        data=inst.data,
        root=inst.root,
    )


def resolve_target(args) -> Target:
    want = (args.target or "auto").lower()
    installs = detect_installs(args.msf_path)

    if want == "user":
        return user_target()

    if want == "system":
        if args.msf_path:
            inst = MsfInstall(args.msf_path, _classify(args.msf_path))
            if not inst.is_valid():
                die("--msf-path %s does not look like a Metasploit tree (no modules/ dir)" % args.msf_path)
            return system_target(inst)
        if not installs:
            die("No Metasploit installation detected for a system install. Use --msf-path, or --target user.")
        return system_target(_best_install(installs))

    # auto: prefer a writable system install when Pro is present; else user.
    if want == "auto":
        if args.msf_path:
            inst = MsfInstall(args.msf_path, _classify(args.msf_path))
            if inst.is_valid():
                return system_target(inst)
        pro = [i for i in installs if i.kind == "pro" and i.writable()]
        if pro:
            info("Metasploit Pro detected and writable -> using a system install so the Pro service/web UI sees the modules.")
            return system_target(pro[0])
        return user_target()

    die("Unknown target '%s' (use user | system | auto)" % want)
    return user_target()  # unreachable


def _best_install(installs: list) -> MsfInstall:
    writable_pro = [i for i in installs if i.kind == "pro" and i.writable()]
    if writable_pro:
        return writable_pro[0]
    writable = [i for i in installs if i.writable()]
    if writable:
        return writable[0]
    return installs[0]


# ---------------------------------------------------------------------------
# Deployment engine
# ---------------------------------------------------------------------------


def _split_into(into: str):
    parts = into.split("/", 1)
    kind = parts[0]
    sub = parts[1] if len(parts) > 1 else ""
    return kind, sub


def _iter_files(src_dir: str):
    for dirpath, _dirs, files in os.walk(src_dir):
        for f in files:
            full = os.path.join(dirpath, f)
            rel = os.path.relpath(full, src_dir)
            yield full, rel


def _timestamp() -> str:
    return datetime.datetime.now().strftime("%Y%m%d-%H%M%S")


class Deployer(object):
    def __init__(self, target: Target, dry_run: bool, backup: bool, symlink: bool):
        self.target = target
        self.dry_run = dry_run
        self.backup = backup
        self.symlink = symlink and not IS_WINDOWS
        self.installed = []  # list of dest file paths
        self.backups = []    # list of [dest, backup_path]
        self.backup_dir = os.path.join(target.data, "waf_arsenal", "backups", _timestamp())
        self.count_new = 0
        self.count_over = 0

    def ensure_dir(self, path: str) -> None:
        if self.dry_run:
            return
        if not os.path.isdir(path):
            os.makedirs(path)

    def deploy_component(self, comp: dict) -> int:
        n = 0
        for dep in comp.get("deployments", []):
            src = os.path.join(REPO_ROOT, dep["from"].replace("/", os.sep))
            if not os.path.isdir(src):
                warn("skip %s: source not found (%s)" % (comp["id"], dep["from"]))
                continue
            kind, sub = _split_into(dep["into"])
            dest_base = os.path.join(self.target.base_for(kind), *(sub.split("/") if sub else []))
            only_ext = tuple(e.lower() for e in dep.get("only_ext", []))
            for full, rel in _iter_files(src):
                if only_ext and os.path.splitext(full)[1].lower() not in only_ext:
                    continue
                dest = os.path.join(dest_base, rel)
                self._place(full, dest)
                n += 1
        return n

    def _place(self, src: str, dest: str) -> None:
        exists = os.path.exists(dest) or os.path.islink(dest)
        if exists:
            self.count_over += 1
        else:
            self.count_new += 1

        if self.dry_run:
            self.installed.append(dest)
            return

        self.ensure_dir(os.path.dirname(dest))

        if exists and self.backup:
            rel = os.path.relpath(dest, self.target.root or os.sep)
            bpath = os.path.join(self.backup_dir, rel)
            self.ensure_dir(os.path.dirname(bpath))
            try:
                shutil.copy2(dest, bpath)
                self.backups.append([dest, bpath])
            except OSError:
                pass

        if exists:
            try:
                if os.path.islink(dest) or os.path.isfile(dest):
                    os.remove(dest)
            except OSError:
                pass

        if self.symlink:
            os.symlink(os.path.abspath(src), dest)
        else:
            shutil.copy2(src, dest)
        self.installed.append(dest)

    def write_state(self, components: list) -> None:
        state = {
            "version": load_manifest().get("version"),
            "installed_at": datetime.datetime.now().isoformat(timespec="seconds"),
            "target": {"kind": self.target.kind, "label": self.target.label,
                       "modules": self.target.modules, "plugins": self.target.plugins,
                       "data": self.target.data},
            "components": components,
            "symlink": self.symlink,
            "files": self.installed,
            "backups": self.backups,
            "backup_dir": self.backup_dir if self.backups else None,
        }
        if self.dry_run:
            return
        sf = self.target.state_file()
        self.ensure_dir(os.path.dirname(sf))
        with open(sf, "w", encoding="utf-8") as fh:
            json.dump(state, fh, indent=2)


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


def select_components(manifest: dict, requested: "list|None") -> list:
    comps = manifest_components(manifest)
    by_id = {c["id"]: c for c in comps}
    if not requested:
        return [c for c in comps if c.get("default", True)]
    chosen = []
    for rid in requested:
        if rid not in by_id:
            die("Unknown component '%s'. Available: %s" % (rid, ", ".join(by_id)))
        chosen.append(by_id[rid])
    return chosen


def cmd_install(args) -> int:
    manifest = load_manifest()
    target = resolve_target(args)
    comps = select_components(manifest, args.components)

    info("msf-waf-arsenal %s" % manifest.get("version"))
    info("Target : %s" % target.label)
    info("Mode   : %s%s%s" % (
        "DRY-RUN " if args.dry_run else "",
        "symlink " if (args.symlink and not IS_WINDOWS) else "copy ",
        "no-backup" if not args.backup else "backup-on-overwrite"))
    info("Components: %s" % ", ".join(c["id"] for c in comps))

    if target.kind == "system" and not args.dry_run:
        probe = target.modules
        if not os.access(probe if os.path.isdir(probe) else os.path.dirname(probe), os.W_OK):
            warn("Target is not writable by the current user.")
            warn("Re-run elevated: Linux -> sudo python3 waf_arsenal.py install ... ; Windows -> run the shell as Administrator.")
            if not args.yes and not _confirm("Continue anyway?"):
                return 1

    if not args.yes and not args.dry_run:
        if not _confirm("Proceed with installation?"):
            info("Aborted.")
            return 1

    dep = Deployer(target, args.dry_run, args.backup, args.symlink)
    total = 0
    for c in comps:
        n = dep.deploy_component(c)
        total += n
        good("%-26s %4d files -> %s" % (c["id"], n, "(dry-run)" if args.dry_run else "deployed"))

    dep.write_state([c["id"] for c in comps])

    print()
    good("%s %d files (%d new, %d overwritten)." % (
        "Would deploy" if args.dry_run else "Deployed", total, dep.count_new, dep.count_over))
    if dep.backups and not args.dry_run:
        info("Backups of overwritten files: %s" % dep.backup_dir)
    if not args.dry_run:
        _post_install_hint(target)
    return 0


def _post_install_hint(target: Target) -> None:
    print()
    info("Next steps in msfconsole:")
    print("    msfconsole")
    print("    reload_all                 # pick up the new modules")
    print("    load waf_arsenal           # load the console plugin")
    print("    waf_help")
    print("    waf_detect https://target/")
    if target.kind == "user":
        print()
        info("Modules were installed to your per-user path (%s)." % target.modules)
        info("For the Metasploit Pro web UI, consider: --target system (needs write access).")


def cmd_uninstall(args) -> int:
    target = resolve_target(args)
    sf = target.state_file()
    if not os.path.isfile(sf):
        # Try the user target as a fallback location.
        alt = user_target().state_file()
        if os.path.isfile(alt):
            sf = alt
            target = user_target()
        else:
            die("No install state found (looked in %s). Nothing to uninstall, or use --msf-path." % sf)
    with open(sf, "r", encoding="utf-8") as fh:
        state = json.load(fh)

    files = state.get("files", [])
    info("Uninstalling %d files recorded at %s" % (len(files), sf))
    if not args.yes and not _confirm("Remove these files?"):
        return 1

    removed, missing = 0, 0
    for f in files:
        try:
            if os.path.islink(f) or os.path.isfile(f):
                if not args.dry_run:
                    os.remove(f)
                removed += 1
            else:
                missing += 1
        except OSError as e:
            warn("could not remove %s: %s" % (f, e))

    if not args.dry_run:
        _prune_empty_dirs([target.modules, target.plugins, target.data])
        try:
            os.remove(sf)
        except OSError:
            pass

    good("%s %d files (%d already missing)." % ("Would remove" if args.dry_run else "Removed", removed, missing))
    if state.get("backup_dir"):
        info("Overwritten originals (if any) remain at: %s" % state["backup_dir"])
    return 0


def _prune_empty_dirs(bases: list) -> None:
    for base in bases:
        if not os.path.isdir(base):
            continue
        for dirpath, dirs, files in os.walk(base, topdown=False):
            if dirpath == base:
                continue
            if not os.listdir(dirpath):
                try:
                    os.rmdir(dirpath)
                except OSError:
                    pass


def cmd_detect(args) -> int:
    installs = detect_installs(args.msf_path)
    if not installs:
        warn("No Metasploit installation auto-detected.")
        info("Use --msf-path <framework-root>, or install to your user path with: install --target user")
        return 1
    good("Detected %d Metasploit installation(s):" % len(installs))
    for i in installs:
        print("    %-9s %s" % ("[%s]" % i.kind, i.root))
        print("        modules=%s  writable=%s" % (os.path.isdir(i.modules), i.writable()))
    print()
    info("User path (always available): %s" % user_config_dir())
    return 0


def _count_files(src: str, only_ext=()) -> int:
    if not os.path.isdir(src):
        return 0
    only = tuple(e.lower() for e in only_ext)
    n = 0
    for full, _rel in _iter_files(src):
        if only and os.path.splitext(full)[1].lower() not in only:
            continue
        n += 1
    return n


def cmd_list(args) -> int:
    manifest = load_manifest()
    good("msf-waf-arsenal %s components:" % manifest.get("version"))
    for c in manifest_components(manifest):
        tag = " (default)" if c.get("default") else " (opt-in; add with --components %s)" % c["id"]
        print("  %s%s" % (_c("1", c["id"]), tag))
        print("      %s" % c.get("summary", ""))
        for d in c.get("deployments", []):
            src = os.path.join(REPO_ROOT, d["from"])
            only_ext = d.get("only_ext", [])
            n = _count_files(src, only_ext)
            note = (" [only %s]" % ",".join(only_ext)) if only_ext else ""
            print("        - %-52s -> %-26s (%d files)%s" % (d["from"], d["into"], n, note))
    return 0


def cmd_status(args) -> int:
    target = resolve_target(args)
    info("Resolved target: %s" % target.label)
    sf = target.state_file()
    if os.path.isfile(sf):
        with open(sf, "r", encoding="utf-8") as fh:
            state = json.load(fh)
        good("Installed: version %s at %s" % (state.get("version"), state.get("installed_at")))
        print("    components: %s" % ", ".join(state.get("components", [])))
        print("    files:      %d" % len(state.get("files", [])))
        print("    mode:       %s" % ("symlink" if state.get("symlink") else "copy"))
    else:
        warn("No install state at %s (not installed to this target yet)." % sf)
    for name in ("waf_signatures.json", "evasion_profiles.json"):
        p = os.path.join(target.data, "waf_arsenal", name)
        print("    data %-22s %s" % (name, "present" if os.path.isfile(p) else "absent"))
    return 0


def cmd_doctor(args) -> int:
    ok = True
    good("msf-waf-arsenal doctor")
    print("    platform         : %s %s" % (platform.system(), platform.release()))
    print("    python           : %s" % platform.python_version())
    if sys.version_info < (3, 6):
        warn("Python 3.6+ recommended."); ok = False
    rb = shutil.which("ruby")
    print("    ruby on PATH     : %s" % (rb or "NOT FOUND"))
    print("    msfconsole       : %s" % (shutil.which("msfconsole") or shutil.which("msfpro") or "NOT FOUND (ok if only Pro web UI / custom path)"))

    try:
        manifest = load_manifest()
        print("    manifest         : OK (%d components)" % len(manifest_components(manifest)))
    except SystemExit:
        ok = False

    for rel in ("arsenal/data/waf_arsenal/waf_signatures.json", "arsenal/data/waf_arsenal/evasion_profiles.json"):
        p = os.path.join(REPO_ROOT, rel)
        try:
            with open(p, "r", encoding="utf-8") as fh:
                json.load(fh)
            print("    %-18s: valid JSON" % os.path.basename(rel))
        except Exception as e:
            err("    %s: %s" % (rel, e)); ok = False

    installs = detect_installs(args.msf_path)
    print("    msf installs     : %d detected" % len(installs))
    for i in installs:
        print("        [%s] %s (writable=%s)" % (i.kind, i.root, i.writable()))

    print()
    (good if ok else warn)("doctor finished: %s" % ("all good" if ok else "issues found (see above)"))
    return 0 if ok else 1


ARCHIVE_RAW_SOURCES = (
    "https://gitlab.com/exploit-database/exploitdb/-/raw/main/",
    "https://raw.githubusercontent.com/offensive-security/exploitdb/master/",
)
ARCHIVE_CSV_URL = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"


def refresh_archive(args) -> int:
    """Port of mad-metasploit's auto_archive.rb: fetch Exploit-DB entries tagged
    '(Metasploit)' into vendor/mad-metasploit/archive/, cross-platform (stdlib)."""
    import csv as _csv
    import tempfile
    import urllib.request

    archive_root = os.path.join(REPO_ROOT, "vendor", "mad-metasploit", "archive")
    vendored_csv = os.path.join(REPO_ROOT, "vendor", "mad-metasploit", "files_exploits.csv")

    csv_path, tmp = args.csv, None
    if not csv_path:
        try:
            info("Downloading Exploit-DB index: %s" % ARCHIVE_CSV_URL)
            tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".csv")
            with urllib.request.urlopen(ARCHIVE_CSV_URL, timeout=120) as r:
                shutil.copyfileobj(r, tmp)
            tmp.close()
            csv_path = tmp.name
        except Exception as e:  # noqa: BLE001
            warn("Index download failed (%s); using vendored snapshot." % e)
            csv_path = vendored_csv
    if not os.path.isfile(csv_path):
        die("No Exploit-DB index CSV available (looked for %s)" % csv_path)

    wanted = []
    with open(csv_path, newline="", encoding="utf-8", errors="replace") as fh:
        rd = _csv.reader(fh)
        next(rd, None)  # header
        for row in rd:
            if len(row) > 2 and "(Metasploit)" in row[2] and row[1]:
                wanted.append(row[1])
    info("%d Metasploit-tagged entries in the index." % len(wanted))

    present = [rel for rel in wanted if os.path.isfile(os.path.join(archive_root, *rel.split("/")))]
    missing = [rel for rel in wanted if rel not in present]
    info("Already present: %d   Missing: %d" % (len(present), len(missing)))

    if args.dry_run:
        for rel in missing[:20]:
            print("    would fetch: %s" % rel)
        if len(missing) > 20:
            print("    ... and %d more" % (len(missing) - 20))
        good("Dry-run: %d file(s) would be fetched." % len(missing))
        if tmp:
            os.unlink(tmp.name)
        return 0

    limit = args.limit or 0
    fetched = failed = 0
    for i, rel in enumerate(missing, 1):
        if limit and fetched >= limit:
            info("Reached --limit %d; stopping." % limit)
            break
        dest = os.path.join(archive_root, *rel.split("/"))
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        data = None
        for base in ARCHIVE_RAW_SOURCES:
            try:
                with urllib.request.urlopen(base + rel, timeout=60) as r:
                    data = r.read()
                break
            except Exception:  # noqa: BLE001
                continue
        if data is None:
            failed += 1
            continue
        with open(dest, "wb") as out:
            out.write(data)
        fetched += 1
        if fetched % 50 == 0:
            info("  fetched %d/%d ..." % (fetched, len(missing)))

    good("Archive refresh: %d fetched, %d failed, %d already present." % (fetched, failed, len(present)))
    if failed:
        warn("Some files failed to download (network/path). Re-run to retry just the missing ones.")
    if tmp:
        os.unlink(tmp.name)
    return 0 if failed == 0 else 1


def cmd_sync(args) -> int:
    """Refresh vendored content from sibling source repo checkouts, or (with
    --archive) refresh the Exploit-DB archive."""
    if getattr(args, "archive", False):
        return refresh_archive(args)
    pairs = [
        (args.from_mad or _sibling("mad-metasploit"), os.path.join(REPO_ROOT, "vendor", "mad-metasploit")),
        (args.from_collection or _sibling("msf-exploit-collection"), os.path.join(REPO_ROOT, "vendor", "msf-exploit-collection")),
    ]
    any_done = False
    for src, dst in pairs:
        if not src or not os.path.isdir(src):
            continue
        info("sync %s -> %s" % (src, dst))
        if not args.dry_run:
            _sync_vendor(src, dst)
        any_done = True
    if not any_done:
        warn("No source checkouts found. Pass --from-mad / --from-collection with paths to the upstream repos.")
        return 1
    good("Vendor refresh %s." % ("simulated" if args.dry_run else "complete"))
    return 0


def _sibling(name: str) -> "str|None":
    cand = os.path.join(os.path.dirname(REPO_ROOT), name)
    return cand if os.path.isdir(cand) else None


def _sync_vendor(src: str, dst: str) -> None:
    # Copy only the deployable subset, skipping VCS and heavy reference blobs.
    skip_dirs = {".git", "archive", "__pycache__"}
    skip_files = {"files_exploits.csv"}
    for dirpath, dirs, files in os.walk(src):
        dirs[:] = [d for d in dirs if d not in skip_dirs]
        for f in files:
            if f in skip_files:
                continue
            full = os.path.join(dirpath, f)
            rel = os.path.relpath(full, src)
            out = os.path.join(dst, rel)
            os.makedirs(os.path.dirname(out), exist_ok=True)
            shutil.copy2(full, out)


# ---------------------------------------------------------------------------
# Helpers / CLI
# ---------------------------------------------------------------------------


def _confirm(prompt: str) -> bool:
    try:
        ans = input("%s [y/N] " % prompt).strip().lower()
    except EOFError:
        return False
    return ans in ("y", "yes")


def _apply_config_file(args) -> None:
    """Merge values from config/config.json (CLI flags still win)."""
    cfg_path = args.config or os.path.join(REPO_ROOT, "config", "config.json")
    if not os.path.isfile(cfg_path):
        return
    try:
        with open(cfg_path, "r", encoding="utf-8") as fh:
            cfg = json.load(fh)
    except Exception as e:
        warn("ignoring config %s: %s" % (cfg_path, e))
        return
    if getattr(args, "msf_path", None) is None and cfg.get("msf_path"):
        args.msf_path = cfg["msf_path"]
    if (getattr(args, "target", None) in (None, "auto")) and cfg.get("target"):
        args.target = cfg["target"]
    if getattr(args, "components", None) is None and cfg.get("components"):
        args.components = cfg["components"]
    if cfg.get("symlink") and not getattr(args, "symlink", False):
        args.symlink = True
    if cfg.get("backup") is False and getattr(args, "backup", True):
        args.backup = False


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="waf_arsenal.py",
        description="Install and manage msf-waf-arsenal inside Metasploit Framework / Pro (Linux & Windows).",
    )
    sub = p.add_subparsers(dest="cmd")

    def add_common(sp):
        sp.add_argument("--msf-path", help="Metasploit Framework root (overrides auto-detection)")
        sp.add_argument("--target", choices=["user", "system", "auto"], help="Install target (default: auto)")
        sp.add_argument("--config", help="Path to a JSON config file")

    sp = sub.add_parser("install", help="Deploy components into Metasploit")
    add_common(sp)
    sp.add_argument("--components", nargs="+", help="Components to install (default: all defaults)")
    sp.add_argument("--dry-run", action="store_true", help="Show what would happen, change nothing")
    sp.add_argument("--symlink", action="store_true", help="Symlink instead of copy (Linux/macOS only)")
    sp.add_argument("--no-backup", dest="backup", action="store_false", help="Do not back up overwritten files")
    sp.add_argument("-y", "--yes", action="store_true", help="Do not prompt for confirmation")
    sp.set_defaults(func=cmd_install, backup=True)

    sp = sub.add_parser("uninstall", help="Remove previously installed files")
    add_common(sp)
    sp.add_argument("--dry-run", action="store_true")
    sp.add_argument("-y", "--yes", action="store_true")
    sp.set_defaults(func=cmd_uninstall)

    sp = sub.add_parser("status", help="Show install status for the resolved target")
    add_common(sp)
    sp.set_defaults(func=cmd_status)

    sp = sub.add_parser("detect", help="Detect Metasploit installations")
    sp.add_argument("--msf-path", help="Additional path to probe")
    sp.set_defaults(func=cmd_detect)

    sp = sub.add_parser("list", help="List bundled components and file counts")
    sp.set_defaults(func=cmd_list)

    sp = sub.add_parser("doctor", help="Environment and integrity checks")
    sp.add_argument("--msf-path", help="Additional path to probe")
    sp.set_defaults(func=cmd_doctor)

    sp = sub.add_parser("sync", help="Refresh vendored content from upstream checkouts, or the Exploit-DB archive")
    sp.add_argument("--from-mad", help="Path to a mad-metasploit checkout")
    sp.add_argument("--from-collection", help="Path to an msf-exploit-collection checkout")
    sp.add_argument("--archive", action="store_true", help="Refresh vendor/mad-metasploit/archive from Exploit-DB (fetches only missing Metasploit-tagged entries)")
    sp.add_argument("--csv", help="Use this Exploit-DB files_exploits.csv instead of downloading it")
    sp.add_argument("--limit", type=int, help="Fetch at most N files (with --archive)")
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_sync)

    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "cmd", None):
        parser.print_help()
        return 0
    # Normalise optional attributes and merge config for commands that use them.
    for attr, default in (("msf_path", None), ("target", None), ("components", None),
                          ("symlink", False), ("backup", True), ("config", None)):
        if not hasattr(args, attr):
            setattr(args, attr, default)
    if args.cmd in ("install", "uninstall", "status"):
        _apply_config_file(args)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        err("interrupted")
        return 130


if __name__ == "__main__":
    sys.exit(main())
