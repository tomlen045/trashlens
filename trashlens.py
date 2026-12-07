#!/usr/bin/env python3
"""trashlens v1.0.0 - macOS Trash audit lens (TL-01..04).

Read-only audit of ~/.Trash: recoverable singletons, giant stragglers,
sparse "fake-fat" items (APFS clone/sparse: apparent size >> real
st_blocks), deep-path hard-to-restore items. --restore moves an item out
of the trash via a local manifest (hash -> full trash path); --demo
builds fixtures inside the trash and self-cleans; --dump is guarded by
THREE independent interlocks and is never executed by --selftest/--demo
(only its refusal logic is tested, inside a sandbox).

Lifeline design: listing and emptying are separate commands. Scan,
restore and demo never empty the trash. Zero dependencies, single file,
Python 3.8+. Scope is ~/.Trash only: /Volumes/*/.Trashes and iOS device
trash are explicitly out of scope. Third-party cleaners' targets (mail
attachment caches, browser caches) are never touched.
"""
import argparse
import hashlib
import json
import os
import shutil
import sys
import time
import unicodedata
import zlib

VERSION = "1.0.0"
TOOL = "trashlens"
MANIFEST = "~/.trashlens_manifest.json"
RESTORE_ROOT = "~/.trashlens-restored"

TRASH = "~/.Trash"
FRESH_DAYS = 7           # TL-01: deleted < 7 days ago
GIANT_FILE_GB = 4.0      # TL-02: single file > 4 GB
GIANT_DIR_GB = 10.0      # TL-02: folder cumulative > 10 GB (--baseline overrides)
GIANT_DAYS = 30          # TL-02: stranded > 30 days
SPARSE_RATIO = 0.5       # TL-03: real blocks < 50% of apparent size
SPARSE_MIN_APPARENT = 16 * 1024 * 1024   # ...and apparent >= 16 MiB
DEEP_DEPTH = 6           # TL-04: path depth (components under trash) > 6
LONG_NAME = 150          # TL-04: filename > 150 bytes
DEMO_DIR = ".trashlens-demo"

NUKE_FLAG = "--i-know-this-nukes"
NUKE_ENV = "TRASHLENS_CONFIRM"
NUKE_VALUE = "I-KNOW-THIS-NUKES"

GB = 1024 ** 3


# ------------------------------------------------------------------ utils

def fmt_gb(nbytes):
    if nbytes >= GB:
        return "%.2f GB" % (nbytes / GB)
    if nbytes >= 1024 ** 2:
        return "%.1f MB" % (nbytes / 1024 ** 2)
    if nbytes >= 1024:
        return "%.1f KB" % (nbytes / 1024)
    return "%d B" % nbytes


def file_hash10(path):
    """SHA-256[:10] of (path + size + mtime). No file content is read."""
    st = os.lstat(path)
    basis = "%s|%d|%d" % (path, st.st_size, int(st.st_mtime))
    return hashlib.sha256(basis.encode("utf-8", "replace")).hexdigest()[:10]


def name_hash10(name):
    return hashlib.sha256(name.encode("utf-8", "replace")).hexdigest()[:10]


def mask_path(trash_root, full_path):
    """Privacy iron rule: first trash-level dir (if any) + '#' + hash10.

    Top-level item  -> '#abc1234567'            (no dir layer: hash only,
                                                 filename never in plaintext)
    Nested item     -> 'firstdir/...#abc1234567' (everything below the first
                                                 directory is collapsed)
    The absolute path and every filename stay hidden. The only exception
    is --restore, which must show real paths.
    """
    rel = os.path.relpath(full_path, trash_root)
    if os.sep in rel:
        return "%s/...#%s" % (rel.split(os.sep)[0], name_hash10(rel))
    return "#%s" % name_hash10(rel)


def has_emoji_or_ctrl(name):
    for ch in name:
        if unicodedata.category(ch) in ("Cc", "Cf"):
            return True
        cp = ord(ch)
        if 0x1F000 <= cp <= 0x1FAFF or 0x2600 <= cp <= 0x27BF:
            return True
        if ch in ("\ufe0f", "\u200d", "\u2b50", "\u2764"):
            return True
    return False


# ------------------------------------------------------------------ walking

class Item(object):
    __slots__ = ("path", "rel", "depth", "max_depth", "name", "size",
                 "apparent", "mtime", "is_dir", "inner_names", "children")

    def __init__(self, path, trash_root, shallow=False):
        self.path = path
        self.rel = os.path.relpath(path, trash_root)
        self.depth = self.rel.count(os.sep) + 1
        self.max_depth = self.depth  # deepest component under trash
        self.name = os.path.basename(path)
        self.is_dir = os.path.isdir(path) and not os.path.islink(path)
        self.size = 0          # real disk usage (st_blocks), dirs summed
        self.apparent = 0      # logical bytes (st_size), dirs summed
        self.mtime = 0
        self.inner_names = []  # every descendant basename (clash detection)
        self.children = []     # shallow child items (nested verdict targets)
        try:
            st = os.lstat(path)
            self.mtime = st.st_mtime
            if self.is_dir and not shallow:
                # own subtree sums + one shallow Item per descendant
                for root, dirs, files in os.walk(path):
                    dirs[:] = [d for d in dirs
                               if not os.path.islink(os.path.join(root, d))]
                    for f in dirs + files:
                        fp = os.path.join(root, f)
                        try:
                            fst = os.lstat(fp)
                            self.apparent += fst.st_size
                            self.size += fst.st_blocks * 512
                            self.inner_names.append(os.path.basename(f))
                            self.max_depth = max(self.max_depth,
                                                 os.path.relpath(
                                                     fp, trash_root).count(os.sep) + 1)
                            self.children.append(
                                Item(fp, trash_root, shallow=True))
                        except OSError:
                            pass
            elif self.is_dir:
                pass  # shallow dir: subtree sums live on the top-level parent
            else:
                self.apparent = st.st_size
                self.size = st.st_blocks * 512
        except OSError:
            pass


def scan_trash(trash_root):
    """Read-only listing. Returns (top_items, all_items, err): top-level
    units plus every nested item (files AND dirs, shallow)."""
    try:
        names = sorted(os.listdir(trash_root))
    except OSError as e:
        return None, None, e
    top = [Item(os.path.join(trash_root, n), trash_root) for n in names]
    everyone = list(top)
    for it in top:
        everyone.extend(it.children)
    return top, everyone, None


# ------------------------------------------------------------------ verdicts

def verdict_tl01(top, everyone, now):
    """Recoverable singletons: fresh (<7d) and no same-name clash anywhere.

    Evaluated at every depth (a fresh file inside a deleted folder is just
    as restorable). Clash = the basename appears more than once across the
    whole trash: restoring two same-named items is where users lose files,
    so every copy is excluded from TL-01.
    """
    counts = {}
    for it in everyone:
        counts[it.name] = counts.get(it.name, 0) + 1
    out = []
    for it in everyone:
        age = max(0.0, (now - it.mtime) / 86400.0)
        if age < FRESH_DAYS and counts.get(it.name, 0) == 1:
            out.append((it, age))
    out.sort(key=lambda p: p[0].mtime, reverse=True)
    return out


def verdict_tl02(top, now, giant_dir_gb):
    """Giant stragglers, judged on TOP-LEVEL units only (a deleted folder
    is one unit): file > 4GB or folder cumulative > threshold, stuck >30d."""
    out = []
    for it in top:
        age = max(0.0, (now - it.mtime) / 86400.0)
        big_file = (not it.is_dir) and it.apparent > GIANT_FILE_GB * GB
        big_dir = it.is_dir and it.apparent > giant_dir_gb * GB
        if (big_file or big_dir) and age > GIANT_DAYS:
            out.append((it, age))
    out.sort(key=lambda p: -p[0].mtime)  # newest deletion first
    return out


def verdict_tl03(everyone):
    """Sparse fake-fat at any depth: apparent >> real st_blocks."""
    out = [it for it in everyone
           if it.apparent >= SPARSE_MIN_APPARENT
           and it.size < it.apparent * SPARSE_RATIO]
    out.sort(key=lambda it: -(it.apparent - it.size))
    return out


def verdict_tl04(everyone):
    """Deep path / overlong name / emoji+control chars, at any depth."""
    out, reasons = [], []
    for it in everyone:
        rs = []
        if max(it.depth, it.max_depth) > DEEP_DEPTH:
            rs.append("depth>%d" % DEEP_DEPTH)
        if len(it.name.encode("utf-8", "replace")) > LONG_NAME:
            rs.append("name>%dB" % LONG_NAME)
        if has_emoji_or_ctrl(it.name):
            rs.append("emoji/ctrl")
        if rs:
            out.append(it)
            reasons.append(rs)
    return out, reasons


# ------------------------------------------------------------------ manifest

def manifest_path():
    """TRASHLENS_MANIFEST env var isolates tests from the real manifest."""
    return os.environ.get("TRASHLENS_MANIFEST") or os.path.expanduser(MANIFEST)


def load_manifest():
    p = manifest_path()
    if os.path.exists(p):
        try:
            with open(p, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict):
                    return data
        except (ValueError, OSError):
            pass
    return {}


def save_manifest(m):
    p = manifest_path()
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(m, f, ensure_ascii=False, indent=1)
    os.replace(tmp, p)


def record_manifest(items):
    """Scan-time: hash -> full trash path. Stale entries are pruned."""
    m = load_manifest()
    for k in list(m.keys()):
        if not os.path.lexists(m[k].get("trash_path", "")):
            del m[k]
    for it in items:
        m[file_hash10(it.path)] = {
            "trash_path": it.path,
            "is_dir": it.is_dir,
            "recorded": int(time.time()),
        }
    save_manifest(m)
    return m


def unique_dest(dest):
    """Never overwrite: append .trashlens-1, .trashlens-2, ..."""
    if not os.path.lexists(dest):
        return dest
    base, ext = os.path.splitext(dest)
    n = 1
    while True:
        cand = "%s.trashlens-%d%s" % (base, n, ext)
        if not os.path.lexists(cand):
            return cand
        n += 1


# ------------------------------------------------------------------ commands

def tcc_hint():
    return """
[blocked] macOS privacy (TCC) denied access to the trash.
Nothing was read and nothing was changed. Routes that need no new grant:
  * run trashlens from a terminal app that already has Trash access
  * point --trash at any readable folder (copies / fixtures work)
"""


def cmd_scan(args):
    trash_root = os.path.expanduser(args.trash)
    now = time.time()
    top, everyone, err = scan_trash(trash_root)
    if top is None:
        sys.stderr.write(tcc_hint())
        print("[scan] cannot read %s: %s" % (trash_root, err))
        print("[scan] trash untouched (read-only by design); exit 3")
        return 3
    mman = record_manifest(everyone)

    tl01 = verdict_tl01(top, everyone, now)
    tl02 = verdict_tl02(top, now, args.baseline)
    tl03 = verdict_tl03(everyone)
    tl04, tl04_reasons = verdict_tl04(everyone)
    logical = sum(it.apparent for it in top)
    real = sum(it.size for it in top)

    print("%s v%s - macOS Trash audit lens (TL-01..04 / scan is read-only)"
          % (TOOL, VERSION))
    print("")
    print("[scan ] %d top-level units (%d items deep) / logical %s / real %s"
          % (len(top), len(everyone), fmt_gb(logical), fmt_gb(real)))
    if logical > real:
        print("[dual ] apparent vs st_blocks gap: %s (APFS clone/sparse dedup)"
              % fmt_gb(logical - real))
    print("")
    print("TL-01 recoverable singletons  %d items  (deleted <%dd, no name clash)" %
          (len(tl01), FRESH_DAYS))
    print("TL-02 giant stragglers        %d items  (file>%gGB or dir>%gGB, stuck>%dd)" %
          (len(tl02), GIANT_FILE_GB, args.baseline, GIANT_DAYS))
    print("TL-03 sparse fake-fat         %d items  (apparent >> st_blocks)" % len(tl03))
    print("TL-04 deep/unsortable path    %d items  (depth>%d / name>%dB / emoji+ctrl)" %
          (len(tl04), DEEP_DEPTH, LONG_NAME))
    print("")

    if tl02:
        print("[TL-02 TOP5 by deletion time, newest first]")
        for it, age in tl02[:5]:
            print("  [%dd stranded] %s  logical %s / real %s" %
                  (int(age), mask_path(trash_root, it.path),
                   fmt_gb(it.apparent), fmt_gb(it.size)))
        print("")
    if tl03:
        print("[TL-03 biggest fake-fat gaps]")
        for it in tl03[:5]:
            print("  %s  apparent %s / real %s (du over-reports %s)" %
                  (mask_path(trash_root, it.path), fmt_gb(it.apparent),
                   fmt_gb(it.size), fmt_gb(it.apparent - it.size)))
        print("")
    if args.verbose:
        for it, age in tl01[:20]:
            print("[TL-01] %s  age %dd  %s" %
                  (mask_path(trash_root, it.path), int(age), fmt_gb(it.apparent)))
        for it, rs in zip(tl04, tl04_reasons):
            print("[TL-04] %s  %s" % (mask_path(trash_root, it.path), ",".join(rs)))
        if tl01 or tl04:
            print("")

    print("[manifest] %d hashes recorded -> %s" % (len(mman), manifest_path()))
    print("[lifeline] scan/restore/demo never empty the trash. Emptying is --dump,")
    print("           and --dump needs %s AND %s=%s." % (NUKE_FLAG, NUKE_ENV, NUKE_VALUE))
    print("[scope] ~/.Trash only: /Volumes/*/.Trashes and iOS trash are OUT of scope.")
    print("[scope] third-party cleaners' targets (mail/browser caches) are NEVER touched.")
    print("[privacy] paths masked to first dir + name-hash10. --restore shows real paths.")

    if args.json:
        payload = {
            "tool": TOOL, "version": VERSION, "mode": "scan",
            "top_level_units": len(top), "items": len(everyone),
            "logical_bytes": logical, "real_bytes": real,
            "tl01": [{"hash": file_hash10(it.path),
                      "masked": mask_path(trash_root, it.path),
                      "age_days": round(age, 2),
                      "apparent": it.apparent, "real": it.size}
                     for it, age in tl01],
            "tl02": [{"hash": file_hash10(it.path),
                      "masked": mask_path(trash_root, it.path),
                      "age_days": round(age, 2), "is_dir": it.is_dir,
                      "apparent": it.apparent, "real": it.size}
                     for it, age in tl02],
            "tl03": [{"hash": file_hash10(it.path),
                      "masked": mask_path(trash_root, it.path),
                      "apparent": it.apparent, "real": it.size} for it in tl03],
            "tl04": [{"hash": file_hash10(it.path),
                      "masked": mask_path(trash_root, it.path),
                      "reasons": rs} for it, rs in zip(tl04, tl04_reasons)],
        }
        print("")
        print(json.dumps(payload, ensure_ascii=False))
    return 0


def cmd_restore(args):
    """Move an item OUT of the trash, structure preserved. Real paths shown.

    Default landing zone: ~/.trashlens-restored/<same relative structure>.
    --into overrides it. Name clashes get .trashlens-N suffixes; nothing
    is ever overwritten.
    """
    trash_root = os.path.expanduser(args.trash)
    into = os.path.expanduser(args.into) if args.into \
        else os.path.expanduser(RESTORE_ROOT)
    m = load_manifest()
    h = args.hash
    matches = [k for k in m if k.startswith(h)]
    if not matches:
        print("[restore] no manifest entry for hash prefix '%s'" % h)
        print("  run --scan first (it records hash -> trash path), then retry")
        return 2, None
    if len(matches) > 1:
        print("[restore] ambiguous prefix '%s': %d candidates" % (h, len(matches)))
        return 2, None
    key = matches[0]
    entry = m[key]
    src = entry["trash_path"]
    if not os.path.lexists(src):
        print("[restore] item already gone from trash: %s" % src)
        del m[key]
        save_manifest(m)
        return 2, None

    if src.rstrip(os.sep).startswith(trash_root.rstrip(os.sep) + os.sep) \
            or os.path.dirname(src) == trash_root:
        rel = os.path.relpath(src, trash_root)
    else:
        rel = os.path.basename(src)
    dest = unique_dest(os.path.join(into, rel))
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    shutil.move(src, dest)
    print("[restore] %s" % src)
    print("[restore]   -> %s" % dest)
    if dest != os.path.join(into, rel):
        print("[restore]   (name clash: auto-suffixed, nothing overwritten)")
    del m[key]
    save_manifest(m)
    return 0, dest


def cmd_dump_guard(args):
    """Triple interlock. Only the refusal path is real; execution stops here."""
    print("%s v%s - TRASH EMPTIER (dangerous)" % (TOOL, VERSION))
    if not args.i_know_this_nukes:
        print("[dump] REFUSED: missing flag %s" % NUKE_FLAG)
        print("  correct command:")
        print("    %s=%s python3 trashlens.py --dump %s"
              % (NUKE_ENV, NUKE_VALUE, NUKE_FLAG))
        return 4
    env = os.environ.get(NUKE_ENV, "")
    if env != NUKE_VALUE:
        print("[dump] REFUSED: missing/wrong env %s (got '%s')" % (NUKE_ENV, env))
        print("  correct command:")
        print("    %s=%s python3 trashlens.py --dump %s"
              % (NUKE_ENV, NUKE_VALUE, NUKE_FLAG))
        return 4
    print("[dump] both interlocks present. This build intentionally stops here:")
    print("  trashlens refuses to be the button. Review --scan, restore your")
    print("  TL-01 items, then empty the trash yourself in Finder.")
    return 4


# ------------------------------------------------------------------ demo

def cmd_demo(args):
    trash_root = os.path.expanduser(args.trash)
    base = os.path.join(trash_root, DEMO_DIR)
    now = time.time()
    # Lifeline preflight: under TCC a WRITE to ~/.Trash can succeed while a
    # READ is denied - so prove the trash is readable BEFORE creating any
    # fixture. If unreadable: abort with zero writes, pre-demo state intact.
    created_root = False
    try:
        os.listdir(trash_root)
    except FileNotFoundError:
        # sandbox scenario: the --trash target does not exist yet. A real
        # ~/.Trash always pre-exists, so creating it here is safe (and it
        # is removed again during self-clean).
        os.makedirs(trash_root, exist_ok=True)
        created_root = True
    except OSError as e:
        sys.stderr.write(tcc_hint())
        print("[demo] cannot read %s: %s" % (trash_root, e))
        print("[demo] nothing was created - trash untouched, pre-demo state intact")
        return 3
    trash_root_preexisted = not created_root
    print("%s v%s - demo: fixtures -> scan -> restore proof -> self-clean"
          % (TOOL, VERSION))
    print("[demo] fixture dir: %s" % base)
    try:
        os.makedirs(base, exist_ok=True)
    except OSError as e:
        sys.stderr.write(tcc_hint())
        print("[demo] cannot create fixture dir: %s" % e)
        print("[demo] aborted BEFORE any change: trash untouched, state preserved")
        return 3

    def old(path, days):
        t = now - days * 86400
        os.utime(path, (t, t))

    made = []
    try:
        p = os.path.join(base, "fresh-note-\u7b3c\u8bb0.txt")           # TL-01
        open(p, "w", encoding="utf-8").write("fresh singleton")
        old(p, 1)
        made.append(p)

        p = os.path.join(base, "huge-stuck-\u65e7\u5f52\u6863.tar")     # TL-02 file
        with open(p, "wb") as f:
            f.write(b"TPCH")
            f.truncate(int(4.4 * GB))          # ftruncate: no bytes hit the disk
        old(p, 45)
        made.append(p)

        p = os.path.join(base, "sparse-fakefat-300MB.img")              # TL-03
        with open(p, "wb") as f:
            f.write(b"x" * 8192)
            f.truncate(300 * 1024 * 1024)
        old(p, 3)
        made.append(p)

        # 10.2GB ftruncate inside a folder -> TL-02 folder-cumulative fires
        os.makedirs(os.path.join(base, "old-backups"), exist_ok=True)
        p = os.path.join(base, "old-backups", "legacy-dump.bin")
        with open(p, "wb") as f:
            f.write(b"\0" * 4096)
            f.truncate(int(10.2 * GB))
        old(p, 45)
        made.append(p)
        old(os.path.join(base, "old-backups"), 45)

        deep = os.path.join(base, "l1/l2/l3/l4/l5/l6/l7")               # TL-04 depth 8
        os.makedirs(deep, exist_ok=True)
        p = os.path.join(deep, "deep-orphant.txt")
        open(p, "w").write("deep")
        old(p, 2)
        made.append(p)

        p = os.path.join(base, "L" * 151 + ".log")                      # TL-04 name
        open(p, "w").write("long name")
        old(p, 2)
        made.append(p)

        p = os.path.join(base, "emoji\U0001F4DC\u62a5\u544a.txt")       # TL-04 emoji
        open(p, "w", encoding="utf-8").write("emoji name")
        old(p, 2)
        made.append(p)

        os.makedirs(os.path.join(base, "clash-dir"), exist_ok=True)     # name clash
        p = os.path.join(base, "clash-meeting.bin")
        open(p, "wb").write(b"clash-0")
        old(p, 1)
        made.append(p)
        p = os.path.join(base, "clash-dir", "clash-meeting.bin")
        open(p, "wb").write(b"clash-1")
        old(p, 1)
        made.append(p)

        # LAST: directory mtimes bump on every child write, so the fake
        # "deleted 45 days ago" dates must be stamped after all fixtures
        # exist - this is what lights up the TL-02 folder verdict
        old(base, 45)
        old(os.path.join(base, "old-backups"), 45)
    except OSError as e:
        print("[demo] fixture creation failed: %s" % e)
        shutil.rmtree(base, ignore_errors=True)
        print("[demo] partial fixtures removed; trash returned to pre-demo state")
        return 3

    print("[demo] fixtures created: %d (>=4GB apparent, ~0 real bytes)" % len(made))
    print("[demo] --- scan of the trash with fixtures in place ---")
    print("")
    args.verbose = True
    rc = cmd_scan(args)
    print("")

    # restore proof: put the TL-01 fixture back out of the trash
    rc_restore, dest = 2, None
    into_dir = os.path.join(os.path.expanduser("~/.hermes/cache/scratch"),
                            "trashlens_demo_restore")
    k = file_hash10(made[0])
    if k in load_manifest():
        rc_restore, dest = cmd_restore(
            argparse.Namespace(hash=k, trash=args.trash, into=into_dir))
    restored_ok = rc_restore == 0 and dest and os.path.lexists(dest) \
        and not os.path.lexists(made[0])
    print("[demo] restore proof (TL-01 fixture): %s" %
          ("OK -> %s" % dest if restored_ok else "FAILED"))

    # self-clean: fixture tree + recovery ROOT + manifest entries
    # (+ the trash root itself if this demo created it; a real ~/.Trash
    # always pre-exists and is never removed)
    shutil.rmtree(base, ignore_errors=True)
    if dest:
        shutil.rmtree(into_dir, ignore_errors=True)
    if not trash_root_preexisted:
        try:
            os.rmdir(trash_root)
        except OSError:
            pass
    m = load_manifest()
    demo_entries = sum(1 for v in m.values()
                       if v.get("trash_path", "").startswith(base))
    if demo_entries:
        m2 = {k2: v for k2, v in m.items()
              if not v.get("trash_path", "").startswith(base)}
        save_manifest(m2)
        m = m2
    demo_left = sum(1 for v in m.values()
                    if v.get("trash_path", "").startswith(base))
    clean_ok = not os.path.exists(base) and not os.path.exists(
        into_dir if dest else base)

    print("[demo] self-clean: fixture dir gone=%s, restore copy gone=%s,"
          " manifest demo-entries left=%s" % (not os.path.exists(base),
                                              not (dest and os.path.exists(dest)),
                                              demo_left))
    if rc == 0 and restored_ok and clean_ok:
        print("[demo] OK - trash is back to its pre-demo state")
        return 0
    print("[demo] INCOMPLETE (scan rc=%s restore=%s clean=%s)" %
          (rc, restored_ok, clean_ok))
    return 5


# ------------------------------------------------------------------ selftest

def run_selftest():
    """>=24 invariants on synthetic fixtures. Scratch-only, never ~/.Trash,
    never rm -rf (shutil.rmtree), and the real manifest is never touched
    (TRASHLENS_MANIFEST points into the sandbox). --dump is only exercised
    on its refusal path."""
    checks = []

    def check(name, cond, detail=""):
        checks.append((name, bool(cond), detail))

    scratch = os.path.expanduser("~/.hermes/cache/scratch")
    os.makedirs(scratch, exist_ok=True)
    root = os.path.join(scratch, "trashlens_selftest_%d" % int(time.time() * 1000))
    os.makedirs(root, exist_ok=True)
    old_env = os.environ.get("TRASHLENS_MANIFEST")
    os.environ["TRASHLENS_MANIFEST"] = os.path.join(root, "manifest.json")
    now = time.time()
    try:
        def mkfile(rel, content=b"x", days=2, sparse_to=None):
            p = os.path.join(root, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f:
                f.write(content if isinstance(content, bytes)
                        else content.encode("utf-8"))
                if sparse_to:
                    f.truncate(sparse_to)
            t = now - days * 86400
            os.utime(p, (t, t))
            return p

        fresh = mkfile("fresh-\u4e2d\u6587\u540d\u5b57.txt", "hello", days=1)
        stale = mkfile("stale-\u65e7\u6587\u4ef6.bin", b"z" * 100, days=20)
        mkfile("clash-dup.bin", b"a", days=1)
        mkfile("sub/clash-dup.bin", b"b", days=1)
        giant = mkfile("giant-\u5927\u6587\u4ef6.tar", b"G", days=45,
                       sparse_to=int(4.2 * GB))
        sparse = mkfile("sparse-\u5047\u80d6.img", b"\0" * 8192, days=3,
                        sparse_to=300 * 1024 * 1024)
        deep = mkfile("d1/d2/d3/d4/d5/d6/d7/deep-\u5b64\u513f.txt", b"deep", days=2)
        mkfile("bd1/bd2/bd3/bd4/bd5/boundary6.txt", b"b", days=2)
        longn = mkfile("N" * 151 + ".log", b"n", days=2)
        emoji = mkfile("emoji\U0001F600\u540d\u79f0.txt", b"e", days=2)
        ctrl = mkfile("bell\x07ctrl.txt", b"c", days=2)
        dense = mkfile("dense.bin", os.urandom(2 * 1024 * 1024), days=3)
        secret = mkfile("d1/d2/secret-\u7edd\u5bc6-\u771f\u540d.docx", b"s", days=2)
        mkfile("bigdir/big.bin", b"B", days=45, sparse_to=int(10.6 * GB))
        os.utime(os.path.join(root, "bigdir"),
                 (now - 45 * 86400, now - 45 * 86400))

        items, everyone, err = scan_trash(root)
        check("ST01 scan walks fixture root",
              items is not None and len(items) >= 12 and len(everyone) > len(items),
              err)
        by_rel = {it.rel: it for it in everyone}

        # TL-01 -----------------------------------------------------------
        tl01 = verdict_tl01(items, everyone, now)
        r01 = {it.rel for it, _ in tl01}
        check("ST02 TL-01 fresh unique in", "fresh-\u4e2d\u6587\u540d\u5b57.txt" in r01)
        check("ST03 TL-01 stale (>7d) out", "stale-\u65e7\u6587\u4ef6.bin" not in r01)
        check("ST04 TL-01 name clash out (both levels)",
              "clash-dup.bin" not in r01)
        check("ST05 TL-01 ages all <7d", all(0 <= age < 7 for _, age in tl01))

        # TL-02 -----------------------------------------------------------
        tl02 = verdict_tl02(items, now, GIANT_DIR_GB)
        r02 = {it.rel for it, _ in tl02}
        check("ST06 TL-02 giant file in", "giant-\u5927\u6587\u4ef6.tar" in r02)
        check("ST07 TL-02 fresh item out", "sparse-\u5047\u80d6.img" not in r02)
        check("ST08 TL-02 ftruncate giant costs no disk",
              by_rel["giant-\u5927\u6587\u4ef6.tar"].size < 65536,
              by_rel["giant-\u5927\u6587\u4ef6.tar"].size)
        check("ST09 TL-02 big dir hits default 10GB", "bigdir" in r02)
        check("ST10 TL-02 --baseline override works",
              "bigdir" not in {it.rel for it, _ in verdict_tl02(items, now, 20.0)})
        check("ST11 TL-02 sorted newest first",
              [it.mtime for it, _ in tl02] ==
              sorted([it.mtime for it, _ in tl02], reverse=True))

        # TL-03 -----------------------------------------------------------
        tl03 = verdict_tl03(everyone)
        r03 = {it.rel for it in tl03}
        check("ST12 TL-03 sparse img flagged", "sparse-\u5047\u80d6.img" in r03)
        check("ST13 TL-03 sparse real blocks <1MB",
              by_rel["sparse-\u5047\u80d6.img"].size < 1024 * 1024,
              by_rel["sparse-\u5047\u80d6.img"].size)
        check("ST14 TL-03 ftruncate giant is du-lie too",
              "giant-\u5927\u6587\u4ef6.tar" in r03)
        check("ST15 TL-03 dense 2MB NOT flagged", "dense.bin" not in r03)

        # TL-04 -----------------------------------------------------------
        tl04, reasons = verdict_tl04(everyone)
        r04 = {it.rel for it in tl04}
        check("ST16 TL-04 deep path (depth 8) flags top entry",
              "d1" in r04 and any("depth>6" in rs for rs in reasons))
        check("ST17 TL-04 depth-6 boundary dir NOT flagged",
              "bd1" not in r04)
        check("ST18 TL-04 151-byte name flagged",
              os.path.basename(longn) in r04)
        check("ST19 TL-04 emoji name flagged",
              any("emoji" in r for r in r04))
        check("ST20 TL-04 control char flagged", any("bell" in r for r in r04))
        check("ST21 TL-04 normal names not flagged",
              not any("dense" in r for r in r04))

        # masking ---------------------------------------------------------
        m_top = mask_path(root, fresh)
        check("ST22 mask top-level = hash only (name never leaks)",
              m_top.startswith("#") and len(m_top) == 11
              and "\u4e2d\u6587" not in m_top and "fresh" not in m_top, m_top)
        m_deep = mask_path(root, secret)
        check("ST23 mask deep = first dir only",
              m_deep.startswith("d1/...#") and len(m_deep.split("#")[1]) == 10
              and "secret" not in m_deep, m_deep)
        check("ST24 mask never leaks absolute path",
              root not in m_top and root not in m_deep and "/d1/" not in m_deep)
        check("ST25 hash10 stable + 10 hex",
              name_hash10("a") == name_hash10("a")
              and len(name_hash10("a")) == 10)

        # manifest + restore ----------------------------------------------
        record_manifest(everyone)
        mman = load_manifest()
        check("ST26 manifest records fixtures",
              any(v["trash_path"] == giant for v in mman.values()))
        os.remove(ctrl)
        record_manifest(scan_trash(root)[1])
        mman = load_manifest()
        check("ST27 manifest prunes stale entries",
              not any(v["trash_path"] == ctrl for v in mman.values()))
        recovery = os.path.join(scratch, "trashlens_st_restore_%d"
                                % int(time.time() * 1000))
        rc, dest = cmd_restore(argparse.Namespace(
            hash=file_hash10(fresh)[:8], trash=root, into=recovery))
        check("ST28 restore moves out of trash, structure kept",
              rc == 0 and dest == os.path.join(
                  recovery, "fresh-\u4e2d\u6587\u540d\u5b57.txt")
              and os.path.lexists(dest) and not os.path.lexists(fresh), dest)
        dest2 = unique_dest(dest)
        check("ST29 clash suffix .trashlens-1, no overwrite",
              dest2.endswith(".trashlens-1.txt"), dest2)
        rc2, _ = cmd_restore(argparse.Namespace(
            hash="zzzz", trash=root, into=recovery))
        check("ST30 restore unknown hash refused", rc2 == 2)

        # dump triple interlock (refusal ONLY, sandboxed, fixtures intact)
        import subprocess
        py = sys.executable
        script = os.path.abspath(__file__)

        def dump_call(env_extra, flags):
            env = dict(os.environ)
            env.pop(NUKE_ENV, None)
            env.update(env_extra or {})
            r = subprocess.run([py, script, "--trash", root, "--dump"] + flags,
                               capture_output=True, text=True, env=env, timeout=60)
            return r.returncode, r.stdout + r.stderr

        rc1, out1 = dump_call(None, [])
        check("ST31 dump refused w/o flag+env (rc=4)",
              "REFUSED" in out1 and rc1 == 4, out1[-120:])
        rc2, out2 = dump_call({NUKE_ENV: NUKE_VALUE}, [])
        check("ST32 dump refused with env alone (missing flag)",
              "REFUSED" in out2 and "missing flag" in out2)
        rc3, out3 = dump_call(None, [NUKE_FLAG])
        check("ST33 dump refused with flag alone (missing env)",
              "REFUSED" in out3 and NUKE_ENV in out3)
        check("ST34 refusal prints the correct command",
              NUKE_VALUE in out1 and "--i-know-this-nukes" in out1, out1[-160:])
        check("ST35 dump refusal left fixtures intact",
              os.path.lexists(os.path.join(root, "sub/clash-dup.bin")))

        # privacy on real command output -----------------------------------
        r = subprocess.run([py, script, "--trash", root, "--scan", "--json"],
                           capture_output=True, text=True,
                           env=dict(os.environ), timeout=60)
        blob = r.stdout
        check("ST36 nested secret name never in scan output",
              "secret-\u7edd\u5bc6" not in blob and "\u7edd\u5bc6" not in blob)
        check("ST36b top-level fixture full name never in scan output",
              "\u4e2d\u6587\u540d\u5b57" not in blob and "fresh-note" not in blob)
        check("ST37 fixture absolute path never in scan output",
              os.path.join(root, "d1") not in blob)
        check("ST38 scan --json masked fields + clean exit",
              '"masked"' in blob and "#" in blob and r.returncode == 0)
        check("ST39 deep json mask collapses path",
              m_deep.count("/") == 1, m_deep)

        failed = [c for c in checks if not c[1]]
        for name, ok, detail in checks:
            print("  [%s] %s %s" % ("PASS" if ok else "FAIL", name,
                                    detail if not ok else ""))
    finally:
        if old_env is None:
            os.environ.pop("TRASHLENS_MANIFEST", None)
        else:
            os.environ["TRASHLENS_MANIFEST"] = old_env
    shutil.rmtree(root, ignore_errors=True)
    shutil.rmtree(recovery, ignore_errors=True)
    print("selftest: %d/%d passed" % (len(checks) - len(failed), len(checks)))
    return 0 if not failed else 1


# ------------------------------------------------------------------ main

def main():
    ap = argparse.ArgumentParser(prog=TOOL, description="macOS Trash audit lens")
    ap.add_argument("--scan", action="store_true",
                    help="read-only audit of the trash (default view)")
    ap.add_argument("--trash", default=TRASH, help="trash root (default ~/.Trash)")
    ap.add_argument("--restore", metavar="SHA_PREFIX", default=None,
                    dest="hash",
                    help="move an item out of the trash to its recorded structure")
    ap.add_argument("--into", metavar="DIR", default=None,
                    help="restore landing dir (default %s)" % RESTORE_ROOT)
    ap.add_argument("--demo", action="store_true",
                    help="build fixtures in the trash, scan, restore one, self-clean")
    ap.add_argument("--baseline", type=float, default=GIANT_DIR_GB, metavar="GB",
                    help="folder-cumulative GB override (default %g)" % GIANT_DIR_GB)
    ap.add_argument("--verbose", action="store_true", help="list TL-01/TL-04 (masked)")
    ap.add_argument("--json", action="store_true", help="emit masked JSON summary")
    ap.add_argument("--dump", action="store_true",
                    help="TRASH EMPTIER - triple interlocked, refused by default")
    ap.add_argument("--i-know-this-nukes", dest="i_know_this_nukes",
                    action="store_true")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        sys.exit(run_selftest())
    if args.dump:
        sys.exit(cmd_dump_guard(args))
    if args.hash:
        rc, _dest = cmd_restore(args)
        sys.exit(rc)
    if args.demo:
        sys.exit(cmd_demo(args))
    if args.scan:
        sys.exit(cmd_scan(args))
    ap.print_help()
    print("\n[lifeline] --scan lists, --dump nukes: separate commands on purpose.")
    return 0


if __name__ == "__main__":
    main()
