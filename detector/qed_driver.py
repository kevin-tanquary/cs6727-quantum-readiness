#!/usr/bin/env python3
"""CS 6727 QED driver -- one qed.py run per manifest row, one results row out.

QED (the published baseline, tools/qed at 04c44fa) takes a folder of binaries and
runs three phases: file dependencies (ldd), imported crypto APIs, and an angr trace
from main to one of them. The driver stages one binary per folder, pins the row's
own libcrypto through LD_LIBRARY_PATH (ruling 48), caps memory and time (ruling 58),
runs every non-probe row (ruling 59), and records what QED found with one of three
outcomes (ruling 69). The row keeps QED's own labels (`reported`); mapping them to
families is the analysis script's job (ruling 60). Free under the detector freeze.
"""

import argparse                                               # command-line options
import hashlib                                                # sha256 of the binary
import json                                                   # manifest, results and QED's reports are JSON
import os                                                     # paths, environment
import resource                                               # the memory cap
import shutil                                                 # copy the binary, remove old staging
import subprocess                                             # run git, ldd and qed.py
import sys                                                    # sys.exit on a refusal
import time                                                   # wall time per row

DEFAULT_MANIFEST = "corpus/manifest.jsonl"                   # where the rows come from
DEFAULT_RESULTS  = "results/results.jsonl"                   # the shared results file; rows tell tools apart by `tool`
BIN_DIR          = "corpus/bin"                               # binaries live at corpus/bin/<library_build_id>/<binary_id>
LIB_DIR          = "corpus/lib"                               # libraries live at corpus/lib/openssl-<library_build_id>/
TOOL             = "qed"                                      # the results row's tool field
QED_COMMIT       = "04c44fa"                                  # the pinned QED checkout (versions.txt)
TOOL_VERSION     = f"qed:{QED_COMMIT}"                        # the row's tool_version
QED_DIR          = "tools/qed"                                # the checkout; qed.py runs from inside it
QED_PY           = os.path.abspath("tools/qed-venv/bin/python")   # the QED venv's Python 3.10
STAGE            = os.path.expanduser("~/cs6727-scratch/qed/rows")   # one folder per row, outside the repo (6(b))
MEM_BYTES        = 8 * 1024 ** 3                              # 8 GiB address-space cap per run (ruling 58)
TIMEOUT_S        = 1800                                       # 30 minutes per run (ruling 58)

ap = argparse.ArgumentParser(description="CS 6727 QED baseline driver")
ap.add_argument("binary_ids", nargs="*", metavar="BINARY_ID", help="non-probe rows")
ap.add_argument("--all", action="store_true", help="every manifest row with probe=false (ruling 59)")
ap.add_argument("--manifest", default=DEFAULT_MANIFEST)
ap.add_argument("--results",  default=DEFAULT_RESULTS)
a = ap.parse_args()

if not os.path.isfile(a.manifest):                            # every path is repo-relative
    sys.exit(f"{a.manifest} not found -- run from the repo root")
if not a.binary_ids and not a.all:                            # nothing selected
    sys.exit("give BINARY_IDs or --all")


def load_manifest(path):
    """One dict per binary_id, same as the harness."""
    rows = {}                                                 # binary_id -> manifest row
    with open(path) as f_hand:                                # the manifest is JSONL
        for line in f_hand:                                   # one row per line
            r = json.loads(line)                              # parse it
            rows[r["binary_id"]] = r                          # key on the id
    return rows                                               # the lookup table


def done_already(path, binary_id):
    """True if the results file already has a row for this id and this tool -- the resume rule."""
    if not os.path.isfile(path):                              # no results file yet
        return False                                          # nothing is done
    with open(path) as f_hand:                                # read the results
        for line in f_hand:                                   # one row per line
            r = json.loads(line)                              # parse it
            if r["binary_id"] == binary_id and r["tool"] == TOOL:   # this id, this tool
                return True                                   # already done
    return False                                              # not yet


def sha256_file(path):
    """Hash a file on disk."""
    h = hashlib.sha256()                                      # the hasher
    with open(path, "rb") as f_hand:                          # bytes, not text
        for chunk in iter(lambda: f_hand.read(1 << 20), b""):   # 1 MB at a time
            h.update(chunk)                                   # feed it
    return h.hexdigest()                                      # the hex digest


def rel(path):
    """A path under the repo made repo-relative, so no home path reaches results.jsonl (6(c))."""
    root = os.path.abspath(".")                               # the repo root (cwd)
    path = os.path.abspath(path)                              # absolute first
    return os.path.relpath(path, root) if path.startswith(root + os.sep) else os.path.basename(path)   # inside -> relative; outside -> basename


def cap_memory():
    """Runs in the child before qed.py starts: limit its address space (ruling 58)."""
    resource.setrlimit(resource.RLIMIT_AS, (MEM_BYTES, MEM_BYTES))   # soft and hard limit


# ---- Pre-flight: everything that can refuse, before any run ----------------------------------

head = subprocess.run(["git", "-C", QED_DIR, "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()   # QED's commit
if head != QED_COMMIT:                                        # the tool must be the pinned one
    sys.exit(f"{QED_DIR} is at {head!r}, expected {QED_COMMIT}")
if not os.path.isfile(QED_PY):                                # the venv must exist
    sys.exit(f"{QED_PY} not found -- the QED venv")

manifest = load_manifest(a.manifest)                          # every row by id

if a.all:                                                     # the whole corpus
    ids = sorted(bid for bid, r in manifest.items() if not r["probe"])   # 240 rows; probes are own-detector only
else:                                                         # named rows
    ids = a.binary_ids

todo = []                                                     # rows that passed pre-flight
for bid in ids:                                               # check each
    row = manifest.get(bid)                                   # its manifest row
    if row is None:                                           # unknown id
        sys.exit(f"{bid}: not in {a.manifest}")               # a typo stops the run
    if row["probe"]:                                          # probe rows are own-detector only
        sys.exit(f"{bid}: a probe row -- own detector only")
    if done_already(a.results, bid):                          # resume rule
        print(f"skip: {bid} already has a {TOOL} row in {a.results}")
        continue                                              # next id
    path = os.path.join(BIN_DIR, row["library_build_id"], bid)   # where the binary is
    if not os.path.isfile(path):                              # missing file
        sys.exit(f"{bid}: {path} not found")
    actual = sha256_file(path)                                # hash it
    if actual != row["sha256"]:                               # must be the frozen file
        sys.exit(f"{bid}: sha256 {actual[:12]}... != manifest {row['sha256'][:12]}...")
    libdir = os.path.abspath(os.path.join(LIB_DIR, "openssl-" + row["library_build_id"]))   # the row's own library build
    if not os.path.isdir(libdir):                             # the build must exist
        sys.exit(f"{bid}: library dir not found: {libdir}")
    todo.append((bid, row, path, libdir))                     # keep it

if not todo:                                                  # nothing left
    print("nothing to run")
    sys.exit(0)

os.makedirs(os.path.dirname(a.results) or ".", exist_ok=True)   # results/ on the first run
os.makedirs(STAGE, exist_ok=True)                             # the staging root
print(f"qed               : {QED_DIR} at {head}  python {QED_PY}  cap {MEM_BYTES >> 30} GiB  timeout {TIMEOUT_S}s")

# ---- One row at a time; a results row is appended the moment it is done ----------------------

for bid, row, path, libdir in todo:                           # each row
    print(f"\n{bid}")
    t0 = time.time()                                          # wall clock start
    status, error = "ok", None                                # until proven otherwise

    # Stage: a fresh folder holding only this binary; QED scans everything in the folder it is given
    stage  = os.path.join(STAGE, bid)                         # this row's folder
    in_dir, out_dir = os.path.join(stage, "in"), os.path.join(stage, "out")   # QED's two arguments
    shutil.rmtree(stage, ignore_errors=True)                  # remove any earlier staging
    os.makedirs(in_dir); os.makedirs(out_dir)                 # empty in/ and out/
    shutil.copy2(path, os.path.join(in_dir, bid))             # a plain copy, not a symlink

    # Pin: the row's own libcrypto, through the loader (ruling 48)
    env = dict(os.environ, LD_LIBRARY_PATH=libdir)            # the environment qed.py and its ldd will see
    ldd_lib = None                                            # what ldd resolved libcrypto to (None on rows with no NEEDED libcrypto)
    if row["linkage"] == "dynamic" and row["providers"]:      # dynamic OpenSSL rows must resolve under corpus/lib (writer rule 13)
        out = subprocess.run(["ldd", path], env=env, capture_output=True, text=True).stdout   # ldd under the pin
        line = next((l for l in out.splitlines() if "libcrypto.so.3 =>" in l), "")   # the libcrypto line
        ldd_lib = line.split("=>")[1].split("(")[0].strip() if "=>" in line else None   # the path it resolved to
        if not ldd_lib or not ldd_lib.startswith(libdir):     # resolved elsewhere (Kali's own) or not at all: stop
            sys.exit(f"{bid}: ldd resolved libcrypto to {ldd_lib!r}, expected under {libdir}")

    # Run: qed.py in its own checkout, memory-capped, time-limited, stdout+stderr to the row's log
    log_path = os.path.join(stage, "stdout.log")              # the row's log
    with open(log_path, "w") as log:                          # open it
        try:
            proc = subprocess.run([QED_PY, "qed.py", in_dir, out_dir], cwd=QED_DIR, env=env,
                                  stdout=log, stderr=subprocess.STDOUT, timeout=TIMEOUT_S, preexec_fn=cap_memory)   # the run
            rc = proc.returncode                              # its exit code
        except subprocess.TimeoutExpired:                     # over 30 minutes
            rc, status, error = None, "crashed", f"timeout {TIMEOUT_S}s"

    # Read: the log and the three reports
    text = open(log_path, errors="replace").read()            # the whole log
    rss  = [int(l.split()[-1]) for l in text.splitlines() if l.startswith("Max RAM Usage")]   # one KB figure per phase reached
    aborted  = "No more files to analyze. Aborting" in text   # QED stopped for lack of survivors
    finished = "Done. Exiting..." in text                     # QED ran all three phases
    reports = {}                                              # phase name -> parsed JSON
    for name in ("dependency", "api", "trace"):               # the three reports, in phase order
        p = os.path.join(out_dir, name + ".txt")              # each is one JSON object
        if os.path.isfile(p):                                 # present only for the phases reached
            with open(p) as f_hand:
                reports[name] = json.load(f_hand)
    phase = len(reports)                                      # how far QED got: 1, 2 or 3

    if status == "ok":                                        # not a timeout: judge the exit (ruling 69)
        if rc == 0 and finished:                              # ran to the end
            pass
        elif rc == 1 and aborted:                             # stopped for lack of survivors -- a run, not a crash
            pass
        elif rc is not None and rc >= 128:                    # killed (the memory cap, or a signal)
            status, error = "crashed", f"killed, exit {rc}"
        else:                                                 # a Python error or an unknown exit
            tb = next((l for l in reversed(text.splitlines()) if "Error" in l or "Exception" in l), "")   # the last error line
            status, error = "crashed", f"exit {rc}: {tb[:200]}"

    # Pull the fields out of the reports (only the phases that exist)
    leaf = next((e for e in reports.get("api", {}).get("report", []) if os.path.basename(e.get("elf", "")) == bid), {})   # phase 2's entry for this binary
    qed_apis = leaf.get("api", [])                            # the imported crypto API names (phase 2)
    tr = reports.get("trace", {}).get("report", [])           # phase 3's entries
    tr = tr[0] if tr else {}                                  # one binary per folder, so at most one
    qed_trace = [[rel(f), s] for f, s in tr.get("trace", [])]   # the path as [file, symbol] pairs, files made relative
    cryptolib = rel(tr["cryptolib"]) if tr.get("cryptolib") else None   # the library the trace ended in
    reported  = sorted({s for f, s in tr.get("trace", []) if s != "main" and f != tr.get("elf")})   # library symbols the trace reached

    wall = time.time() - t0                                   # wall clock, whole row

    result = {
        "binary_id":    bid,
        "tool":         TOOL,
        "tool_version": TOOL_VERSION,
        "ld_library_path": rel(libdir),                       # the pin, repo-relative
        "ldd_libcrypto":   rel(ldd_lib) if ldd_lib else None, # what ldd resolved (the rule-13 evidence)
        "cryptolib":    cryptolib,                            # trace.txt's cryptolib, repo-relative (v21 §9)
        "qed_phase":    phase,                                # 1, 2 or 3
        "qed_apis":     qed_apis,                             # phase 2
        "qed_trace":    qed_trace,                            # phase 3
        "reported":     reported,                             # the tool's own labels; the analysis script maps them
        "wall_s":       round(wall, 1),
        "status":       status,
    }
    for i, kb in enumerate(rss, start=1):                     # one peak per phase reached
        result[f"peak_rss_mb_phase{i}"] = kb // 1024          # KB -> MB
    if error:                                                 # only on a crash
        result["error"] = error
    with open(a.results, "a") as f_hand:                      # append the row
        f_hand.write(json.dumps(result) + "\n")
    print(f"wrote {TOOL} row     : {bid}  phase {phase}  apis {len(qed_apis)}  trace {'yes' if qed_trace else 'no'}  wall {wall:.1f}s  peak {max(rss) // 1024 if rss else 0} MB  status {status}")

    # Clean: keep the three reports and the log, drop the big pickles, profiles, pictures and the staged copy
    for name in os.listdir(out_dir):                          # each output file
        if not name.endswith(".txt"):                         # not a report
            os.remove(os.path.join(out_dir, name))            # drop it
    shutil.rmtree(in_dir, ignore_errors=True)                 # the staged copy is not needed again