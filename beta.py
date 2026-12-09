#!/usr/bin/env python3
"""
fwcheck2 beta scanner.

For every tracked CSC/model pair the Samsung FOTA test server publishes
version.test.xml: a list of MD5 hashes of firmware strings that are being
tested. We guess candidate firmware strings around the current release,
hash them and look them up. Matches that are not yet public (not in
version.xml) are written to current.test.<CSC>.<MODEL> and committed; the
GitHub push webhook makes the Telegram bot post them.

Efficiency / robustness:
  * network: thread pool, keep-alive sessions, retries with backoff,
    conditional requests (ETag / If-Modified-Since): an unchanged pair costs
    one tiny 304 request
  * hashing: process pool over all cores, but the whole run is niced to 19
    (other programs always win the CPU)
  * git: only the main process touches git (no index.lock races), dirty
    files from crashed runs are committed on the next start, pushes go in
    chunks of <= 20 commits (GitHub's webhook lists at most 20 per push)
  * a lock file prevents overlapping runs
  * new devices: every run probes the next model numbers of every tracked
    series (e.g. S93x -> S94x/S95x); --discover does a full sweep of all
    model numbers and all CSCs (run it monthly)
"""
import argparse
import fcntl
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

ROOT = Path(__file__).resolve().parent
COMBO_FILE = ROOT / "ALLvalid_combinations.pruned.json"
CACHE_FILE = ROOT / ".beta_cache.json"
LOCK_FILE = ROOT / ".beta.lock"
BASE_URL = "http://fota-cloud-dn.ospserver.net/firmware"
GIT_REMOTE = "origin"
GIT_BRANCH = "betas"
PUSH_CHUNK = 20  # GitHub push webhooks list at most 20 commits
NET_THREADS = 48
SWEEP_VERSION = 2  # bump when candidate generation changes -> cache is ignored once
PROBE_NEGATIVE_TTL = 24 * 3600  # re-probe unknown model numbers once a day
DISCOVER_LETTERS = "SFAMX"
DISCOVER_SUFFIXES = ("B", "E", "F")
DISCOVER_REF_CSCS = ("EUX", "INS", "XSA", "TUR")

ALNUM = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
MONTHS = "ABCDEFGHIJKL"
INCS = "123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
MODEL_RE = re.compile(r"^SM-([A-Z])(\d{3})([A-Z]{0,2})$")
LATEST_RE = re.compile(r"<latest([^>]*)>([^<]*)</latest>")
FW_RE = re.compile(r"[A-Z0-9]{8,}/[A-Z0-9]*/[A-Z0-9]*")
HASH_RE = re.compile(r"\b[0-9a-f]{32}\b")


def log(msg: str) -> None:
    print(f"[{datetime.now():%Y-%m-%d %H:%M:%S}] {msg}", file=sys.stderr, flush=True)


# ---------------------------------------------------------------- HTTP
_tls = threading.local()


def session() -> requests.Session:
    s = getattr(_tls, "s", None)
    if s is None:
        s = requests.Session()
        retry = Retry(total=3, backoff_factor=1.5, status_forcelist=(429, 500, 502, 503, 504),
                      allowed_methods=("GET",), respect_retry_after_header=True)
        adapter = HTTPAdapter(max_retries=retry, pool_connections=2, pool_maxsize=2)
        s.mount("http://", adapter)
        s.mount("https://", adapter)
        _tls.s = s
    return s


def get(csc: str, model: str, name: str, headers: Optional[dict] = None, timeout: int = 25) -> requests.Response:
    h = {"User-Agent": f"samsung {model} SyncML DM Client"}
    if headers:
        h.update(headers)
    return session().get(f"{BASE_URL}/{csc}/{model}/{name}", headers=h, timeout=timeout)


# ---------------------------------------------------------------- firmware strings
def year_letter(year: int) -> str:
    return LETTERS[(year - 2001) % 26]  # 2026 = Z, 2027 = A


def nxt(ch: str, alphabet: str, wrap: bool = False) -> Optional[str]:
    i = alphabet.find(ch)
    if i < 0:
        return None
    if i + 1 < len(alphabet):
        return alphabet[i + 1]
    return alphabet[0] if wrap else None


def parse_version_xml(text: str) -> Tuple[Optional[str], Optional[str], Set[str]]:
    """-> (latest 'PDA/CSC/MODEM', android major from o="..", set of public PDAs)"""
    latest = android = None
    m = LATEST_RE.search(text)
    if m:
        latest = m.group(2).strip() or None
        a = re.search(r'o="(\d+)"', m.group(1))
        android = a.group(1) if a else None
    known = {fw.split("/")[0] for fw in FW_RE.findall(text)}
    return latest, android, known


def split_seg(seg: str) -> Tuple[str, str]:
    """'S906BXXSPGZK3' -> ('S906BXXS', 'PGZK3'): head + boot/os/year/month/increment"""
    return (seg[:-5], seg[-5:]) if len(seg) > 5 else (seg, "")


def sweep(latest: str, hashes: frozenset) -> List[Tuple[tuple, str, str]]:
    """Generate candidates around `latest`, return matches as (sort key, firmware, os letter).

    Varied: update type S/U, bootloader +0/+1, OS letter +0/+1/'Z' (beta builds),
    year +0/+1, every month and increment. ~10k MD5s per pair.
    """
    segs = latest.split("/")
    if len(segs) != 3 or len(segs[0]) < 10:
        return []
    pda_head, tail = split_seg(segs[0])
    boot0, os0, year0 = tail[0], tail[1], tail[2]
    csc_head = split_seg(segs[1])[0] if segs[1] else ""
    if segs[2] == segs[0]:
        modem_mode, modem_head = "same", ""
    elif not segs[2]:
        modem_mode, modem_head = "empty", ""
    else:
        modem_mode, modem_head = "own", split_seg(segs[2])[0]

    types = ["S", "U"] if pda_head[-1] in "SU" else [pda_head[-1]]
    boots = [b for b in (boot0, nxt(boot0, ALNUM)) if b]
    oses = list(dict.fromkeys(o for o in (os0, nxt(os0, LETTERS), "Z") if o))
    years = [year0, nxt(year0, LETTERS, wrap=True)]

    out = []
    md5 = hashlib.md5
    for typ in types:
        ph = pda_head[:-1] + typ if len(types) > 1 else pda_head
        mh = modem_head[:-1] + typ if modem_mode == "own" and modem_head[-1:] in ("S", "U") else modem_head
        for bi, boot in enumerate(boots):
            for os_l in oses:
                for yi, yr in enumerate(years):
                    for mi, mo in enumerate(MONTHS):
                        for ii, inc in enumerate(INCS):
                            t = f"{boot}{os_l}{yr}{mo}{inc}"
                            p = ph + t
                            c = csc_head + t if csc_head else ""
                            mdm = p if modem_mode == "same" else ("" if modem_mode == "empty" else mh + t)
                            full = f"{p}/{c}/{mdm}"
                            if md5(full.encode()).hexdigest() in hashes:
                                out.append(((yi, mi, ii, bi), full, os_l))
    return out


def synthetic_latest(model_code: str, sibling: Optional[str], sibling_code: Optional[str]) -> str:
    """Base string for a model without public firmware (pre-release)."""
    yr = year_letter(datetime.now().year)
    tail = f"1A{yr}A1"
    if sibling and sibling_code:
        segs = [s.replace(sibling_code, model_code) for s in sibling.split("/")]
        if len(segs) == 3:
            segs = [split_seg(s)[0] + tail if s else "" for s in segs]
            segs[0] = segs[0][:len(segs[0]) - 6] + "U" + segs[0][-5:] if segs[0][-6:-5] in ("S", "U") else segs[0]
            if segs[2] and split_seg(segs[2])[0][-1:] in ("S", "U"):
                segs[2] = segs[2][:len(segs[2]) - 6] + "U" + segs[2][-5:]
            return "/".join(segs)
    return f"{model_code}XXU{tail}/{model_code}OXM{tail}/{model_code}XXU{tail}"


MAX_AGE_MONTHS = 6  # ignore test builds older than this (stale CSCs)


def build_age_and_key(fw: str) -> Optional[Tuple[int, tuple]]:
    """-> (age in months, chronological sort key) from the PDA's boot/os/year/month/inc"""
    tail = split_seg(fw.split("/")[0])[1]
    if len(tail) != 5 or tail[2] not in LETTERS or tail[3] not in MONTHS or tail[4] not in INCS:
        return None
    now = datetime.now()
    d = (LETTERS.index(tail[2]) - LETTERS.index(year_letter(now.year)) + 13) % 26 - 13  # signed years from now
    month_abs = (now.year + d) * 12 + MONTHS.index(tail[3])
    age = now.year * 12 + now.month - 1 - month_abs
    return age, (month_abs, INCS.index(tail[4]), ALNUM.find(tail[0]), LETTERS.find(tail[1]))


def android_label(beta_os: str, latest: Optional[str], android: Optional[str]) -> str:
    if not android:
        return ""
    if latest and len(latest.split("/")[0]) > 5 and split_seg(latest.split("/")[0])[1][1:2] == beta_os:
        return f" (Android {android})"
    return f" (OS upgrade, now Android {android})"


# ---------------------------------------------------------------- state
def load_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def save_json_atomic(path: Path, data, indent=None) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=indent, ensure_ascii=False) + ("\n" if indent else ""), encoding="utf-8")
    tmp.replace(path)


def load_pairs(combos: dict) -> List[Tuple[str, str]]:
    pairs = []
    for csc, models in combos.get("CSC", {}).items():
        if isinstance(models, dict):
            pairs += [(csc.upper(), m.upper()) for m, ok in models.items() if ok and MODEL_RE.match(m.upper())]
    return pairs


# ---------------------------------------------------------------- git
def git(*args, check=False) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=check)


def git_sync() -> None:
    r = git("pull", "--rebase", "--autostash", "-q", GIT_REMOTE, GIT_BRANCH)
    if r.returncode:
        log(f"[!] git pull failed (continuing): {r.stderr.strip()[:300]}")


def commit(paths: List[str], msg: str) -> bool:
    git("add", "--", *paths)
    r = git("commit", "-q", "-m", msg, "--", *paths)
    if r.returncode:
        log(f"[!] commit failed for {msg!r}: {(r.stderr or r.stdout).strip()[:300]}")
        return False
    return True


def recover_dirty() -> int:
    """Reset current.test.* files left uncommitted by crashed runs; the scan
    re-detects whatever is still newer than the public release."""
    r = git("status", "--porcelain", "--", "current.test.*")
    tracked, untracked = [], []
    for line in r.stdout.splitlines():
        path = line[3:].strip()
        if re.match(r"current\.test\.[A-Z0-9]+\.[A-Z0-9]+$", path):
            (untracked if line.startswith("??") else tracked).append(path)
    if tracked:
        git("checkout", "--", *tracked)
    for path in untracked:
        (ROOT / path).unlink(missing_ok=True)
    return len(tracked) + len(untracked)


def push_in_chunks(n_new: int) -> None:
    """Push the last n_new commits so that no push carries more than PUSH_CHUNK commits."""
    if n_new <= 0:
        return
    shas = git("rev-list", "--reverse", f"-{n_new}", "HEAD").stdout.split()
    points = shas[PUSH_CHUNK - 1::PUSH_CHUNK]
    if not points or points[-1] != shas[-1]:
        points.append(shas[-1])
    for sha in points:
        for attempt in range(3):
            r = git("push", "-q", GIT_REMOTE, f"{sha}:refs/heads/{GIT_BRANCH}")
            if r.returncode == 0:
                break
            log(f"[!] push failed (try {attempt + 1}): {r.stderr.strip()[:300]}")
            time.sleep(5 * (attempt + 1))
        else:
            return
        time.sleep(2)  # let the bot handle one webhook at a time


# ---------------------------------------------------------------- scanning
def fetch_pair(csc: str, model: str, entry: dict):
    """Network part (thread). Returns (status, payload)."""
    hdr = {}
    if entry.get("v") == SWEEP_VERSION:
        if entry.get("etag"):
            hdr["If-None-Match"] = entry["etag"]
        if entry.get("lm"):
            hdr["If-Modified-Since"] = entry["lm"]
    r = get(csc, model, "version.test.xml", hdr)
    if r.status_code == 304:
        return "unchanged", None
    if r.status_code == 403:
        return "gone", None
    r.raise_for_status()
    validators = {"etag": r.headers.get("ETag"), "lm": r.headers.get("Last-Modified"), "v": SWEEP_VERSION}
    hashes = frozenset(HASH_RE.findall(r.text.lower()))
    if not hashes:
        return "nohash", validators
    r2 = get(csc, model, "version.xml")
    if r2.status_code == 403:
        return "gone", None
    r2.raise_for_status()
    latest, android, known = parse_version_xml(r2.text)
    return "ok", (validators, hashes, latest, android, known)


def model_exists(csc: str, model: str) -> bool:
    try:
        r = get(csc, model, "version.test.xml", timeout=15)
        return r.status_code == 200 and "<versioninfo" in r.text
    except requests.RequestException:
        return False


def is_released(csc: str, model: str) -> bool:
    try:
        r = get(csc, model, "version.xml", timeout=15)
        return r.status_code == 200 and bool(parse_version_xml(r.text)[0])
    except requests.RequestException:
        return True  # unknown -> do not announce


def family(model: str) -> Optional[Tuple[str, int, str]]:
    m = MODEL_RE.match(model)
    return (m.group(1), int(m.group(2)), m.group(3)) if m else None


def probe_new_models(pairs, combos, cache, full: bool) -> List[str]:
    """Find model numbers not tracked yet. Quick mode: next two 'decades' of every
    tracked series (S93x -> S94x, S95x). Full mode: every number 000-999."""
    tracked = {m for _, m in pairs}
    csc_of = {}
    for csc, m in pairs:
        csc_of.setdefault(m, set()).add(csc)
    probe_cache = cache.setdefault("_probe", {})
    now = time.time()

    cands: Dict[str, str] = {}  # model -> reference CSC
    if full:
        for letter in DISCOVER_LETTERS:
            for num in range(1000):
                for suf in DISCOVER_SUFFIXES:
                    for ref in DISCOVER_REF_CSCS:
                        cands.setdefault(f"SM-{letter}{num:03d}{suf}", ref)
    else:
        for m in tracked:
            f = family(m)
            if not f:
                continue
            letter, num, suf = f
            ref = "EUX" if "EUX" in csc_of[m] else sorted(csc_of[m])[0]
            for dec in (num // 10 + 1, num // 10 + 2):
                if dec > 99:
                    continue
                for last in range(10):
                    cands.setdefault(f"SM-{letter}{dec * 10 + last:03d}{suf}", ref)
    todo = []
    for m, ref in cands.items():
        if m in tracked:
            continue
        last = probe_cache.get(m, 0)
        if not full and now - last < PROBE_NEGATIVE_TTL:
            continue
        todo.append((m, ref))
    if full:  # several reference CSCs per model
        todo = [(m, ref) for m in {m for m, _ in todo} for ref in DISCOVER_REF_CSCS]
    log(f"[+] Probing {len(todo)} untracked model numbers ({'full' if full else 'quick'})")

    found = set()
    with ThreadPoolExecutor(NET_THREADS) as ex:
        futs = {ex.submit(model_exists, ref, m): m for m, ref in todo}
        for fut in as_completed(futs):
            m = futs[fut]
            if fut.result():
                found.add(m)
            else:
                probe_cache[m] = now
    for m in found:
        probe_cache.pop(m, None)
    return sorted(found)


def add_models(models: List[str], combos: dict, tracked: Set[str]) -> Tuple[List[str], List[str]]:
    """Check every known CSC for the given models, add hits to the combos file.
    Returns commit messages for newly found devices."""
    cscs = [c for c, v in combos.get("CSC", {}).items() if isinstance(v, dict)]
    hits: Dict[str, List[str]] = {}
    with ThreadPoolExecutor(NET_THREADS) as ex:
        futs = {ex.submit(model_exists, c, m): (c, m) for m in models for c in cscs
                if not combos["CSC"][c].get(m)}
        for fut in as_completed(futs):
            c, m = futs[fut]
            if fut.result():
                hits.setdefault(m, []).append(c)
    # announce only devices without public firmware (pre-release, e.g. next Galaxy S);
    # released devices and new CSCs are added quietly (commit text without ':')
    new = [m for m in hits if m not in tracked]
    with ThreadPoolExecutor(NET_THREADS) as ex:
        released = dict(zip(new, ex.map(lambda m: any(is_released(c, m) for c in sorted(hits[m])[:5]), new)))
    announce, quiet = [], []
    for m, cs in sorted(hits.items()):
        for c in cs:
            combos["CSC"][c][m] = True
        where = f"{', '.join(sorted(cs)[:12])}{', ...' if len(cs) > 12 else ''}"
        if m not in tracked and not released[m]:
            announce.append(f"NEW DEVICE {m} (not released yet): test firmware on {len(cs)} CSCs ({where})")
        else:
            quiet.append(f"{m} on {len(cs)} more CSC(s)" if m in tracked else f"{m} ({len(cs)} CSCs)")
    return announce, quiet


def main() -> None:
    ap = argparse.ArgumentParser(description="Samsung FOTA test-server beta scanner")
    ap.add_argument("--only-model", help="only this model, e.g. S908B or SM-S908B")
    ap.add_argument("--only-csc", help="only this CSC, e.g. EUX")
    ap.add_argument("--workers", type=int, default=None, help="hash processes (default: all cores, niced)")
    ap.add_argument("--push", action="store_true", help="push commits (in chunks of 20) at the end")
    ap.add_argument("--force", action="store_true", help="ignore the 304 cache, re-sweep everything")
    ap.add_argument("--discover", action="store_true", help="full model/CSC discovery (slow, run monthly)")
    ap.add_argument("--no-probe", action="store_true", help="skip the quick new-model probe")
    ap.add_argument("--dry-run", action="store_true", help="no file writes, no git")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    os.chdir(ROOT)
    try:
        os.nice(19)
    except OSError:
        pass

    lock = open(LOCK_FILE, "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        log("[-] Another run is active, exiting")
        return

    start = time.time()
    commits = 0
    if not args.dry_run:
        git_sync()
        n = recover_dirty()
        if n:
            log(f"[+] Reset {n} uncommitted file(s) from earlier runs")

    combos = load_json(COMBO_FILE, None)
    if not isinstance(combos, dict) or not isinstance(combos.get("CSC"), dict):
        log(f"[-] Cannot read {COMBO_FILE}")
        sys.exit(1)
    cache = load_json(CACHE_FILE, {})
    if args.force:
        cache = {"_probe": cache.get("_probe", {})}

    pairs = load_pairs(combos)

    # --- new devices
    if not args.no_probe and not args.only_model and not args.only_csc:
        new_models = probe_new_models(pairs, combos, cache, full=args.discover)
        if args.discover:  # also look for tracked models on CSCs not enabled yet
            new_models = sorted(set(new_models) | {m for _, m in pairs})
        if new_models:
            announce, quiet = add_models(new_models, combos, {m for _, m in pairs})
            for msg in announce + quiet:
                log(f"[+] {msg}")
            if (announce or quiet) and not args.dry_run:
                save_json_atomic(COMBO_FILE, combos, indent=2)
                # quiet: no ':' in the first line -> the bot does not post it
                first = announce[0] if announce else f"Tracking {len(quiet)} more device(s)/CSC(s)"
                body = "\n".join(announce[1:] + quiet)
                if commit([COMBO_FILE.name], first + ("\n\n" + body if body else "")):
                    commits += 1
                    for msg in announce[1:]:  # one commit per announced device -> one Telegram line each
                        if git("commit", "-q", "--allow-empty", "-m", msg).returncode == 0:
                            commits += 1
            pairs = load_pairs(combos)

    if args.only_csc:
        pairs = [p for p in pairs if p[0] == args.only_csc.upper()]
    if args.only_model:
        want = args.only_model.upper()
        want = want if want.startswith("SM-") else "SM-" + want
        pairs = [p for p in pairs if p[1] == want]
    if not pairs:
        log("[-] No CSC/model pairs to process")
        sys.exit(1)

    # sibling public firmware per (csc, family-decade) for pre-release models
    latest_by_csc_model: Dict[Tuple[str, str], str] = {}

    workers = args.workers or os.cpu_count() or 1
    log(f"[+] {len(pairs)} pairs, {NET_THREADS} network threads, {workers} hash processes (nice 19)")

    stats = {"unchanged": 0, "nohash": 0, "ok": 0, "gone": 0, "error": 0}
    changes = []  # (csc, model, firmware, android label)
    prerelease = []
    pending = {}  # sweep future -> (csc, model, validators, latest, android, known)

    with ThreadPoolExecutor(NET_THREADS) as net, ProcessPoolExecutor(workers) as cpu:
        nfuts = {net.submit(fetch_pair, c, m, cache.get(f"{c}/{m}", {})): (c, m) for c, m in pairs}
        for fut in as_completed(nfuts):
            c, m = nfuts[fut]
            try:
                status, payload = fut.result()
            except Exception as e:
                stats["error"] += 1
                log(f"[!] {c}/{m}: {type(e).__name__}: {str(e)[:160]}")
                continue
            stats[status] += 1
            if status == "nohash":
                cache[f"{c}/{m}"] = payload
            if status != "ok":
                if args.verbose:
                    log(f"    {c}/{m}: {status}")
                continue
            validators, hashes, latest, android, known = payload
            if latest:
                latest_by_csc_model[(c, m)] = latest
                pending[cpu.submit(sweep, latest, hashes)] = (c, m, validators, latest, android, known)
            else:
                prerelease.append((c, m, validators, hashes, android, known))

        # not released yet: build the base string from the previous generation (S93x -> S94x)
        for c, m, validators, hashes, android, known in prerelease:
            f = family(m)
            sib = None
            for (sc, sm), sl in latest_by_csc_model.items():
                g = family(sm)
                if sc == c and f and g and g[0] == f[0] and g[2] == f[2] and g[1] // 10 < f[1] // 10:
                    if sib is None or g[1] > family(sib[0])[1]:
                        sib = (sm, sl)
            base = synthetic_latest(m[3:], sib[1] if sib else None, sib[0][3:] if sib else None)
            if args.verbose:
                log(f"    {c}/{m}: pre-release, base {base}")
            pending[cpu.submit(sweep, base, hashes)] = (c, m, validators, None, android, known)

        for fut in as_completed(pending):
            c, m, validators, latest, android, known = pending[fut]
            try:
                matches = fut.result()
            except Exception as e:
                stats["error"] += 1
                log(f"[!] {c}/{m}: sweep failed: {e}")
                continue
            cache[f"{c}/{m}"] = validators
            floor = build_age_and_key(latest)[1] if latest and build_age_and_key(latest) else None
            fresh = []
            for _, fw, os_l in matches:
                ak = build_age_and_key(fw)
                if not ak or fw.split("/")[0] in known or ak[0] > MAX_AGE_MONTHS:
                    continue
                if floor and ak[1] <= floor:  # older than (or same as) the public release
                    continue
                fresh.append((ak[1], fw, os_l))
            if args.verbose:
                log(f"    {c}/{m}: {len(matches)} matches, {len(fresh)} newer than public")
            if not fresh:
                continue
            _, fw, os_l = max(fresh)
            path = ROOT / f"current.test.{c}.{m[3:]}"
            old = path.read_text().strip() if path.is_file() else ""
            if old != fw:
                changes.append((c, m, fw, android_label(os_l, latest, android)))

    # --- write + commit (main process only). The same build usually shows up on many
    # CSCs at once: one commit (= one Telegram line) per model + PDA.
    groups: Dict[Tuple[str, str], list] = {}
    for c, m, fw, label in sorted(changes):
        log(f"[+] NEW {c}/{m}: {fw}{label}")
        groups.setdefault((m, fw.split("/")[0]), []).append((c, fw, label))
    for (m, pda), items in sorted(groups.items()):
        if len(items) == 1:
            c, fw, label = items[0]
            msg = f"{c}/{m}: {fw}{label}"
        else:
            cs = [c for c, _, _ in items]
            where = ", ".join(cs[:10]) + (f" +{len(cs) - 10}" if len(cs) > 10 else "")
            msg = f"{m}: {pda}{items[0][2]} on {len(cs)} CSCs ({where})"
        if args.dry_run:
            log(f"    commit: {msg}")
            continue
        paths = []
        for c, fw, _ in items:
            path = ROOT / f"current.test.{c}.{m[3:]}"
            tmp = path.with_name("." + path.name + ".tmp")
            tmp.write_text(fw + "\n")
            tmp.replace(path)
            paths.append(path.name)
        if commit(paths, msg):
            commits += 1

    if not args.dry_run:
        save_json_atomic(CACHE_FILE, cache)
        if args.push:
            push_in_chunks(commits)

    log(f"[+] Done in {time.time() - start:.0f}s: {stats}, new: {len(changes)}, commits: {commits}")


if __name__ == "__main__":
    main()
