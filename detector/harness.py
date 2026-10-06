#!/usr/bin/env python3
"""CS 6727 harness skeleton -- one Ghidra pass per manifest row, one results row out.

Grown from step4b/q4_fid_count.py (11 Sept log §1.1). New here: the manifest
reader keyed on binary_id, the held-out refusal, the resume check, the sha256
check on the file, the image_base assert, and the results.jsonl row in the
tables doc v13 §9 shape. `detected` is channels.run_all(prog, shift) -- the
channels live in detector/channels.py (5 Oct log); the harness never builds a claim.

Locations ruled 2 Oct [rec -> accepted]: this file at detector/harness.py (100755);
results at results/results.jsonl (committed); the freeze marker at
docs/DETECTOR_FREEZE.md (the twin of corpus/FREEZE.md); tool string "ours" until
the Window 8 tool-name box closes.
"""

import argparse
import hashlib
import json
import os
import resource
import struct
import subprocess
import sys
import time

DEFAULT_MANIFEST = "corpus/manifest.jsonl"
DEFAULT_RESULTS  = "results/results.jsonl"      # committed; the analysis script's second JSONL input
DEFAULT_MARKER   = "docs/DETECTOR_FREEZE.md"    # the detector-freeze marker; must NOT exist until Window 6 closes
BIN_DIR          = "corpus/bin"                 # files live at corpus/bin/<library_build_id>/<binary_id>
TOOL             = "ours"                       # the results row's tool field; renamed when the tool name is chosen

ap = argparse.ArgumentParser(description="CS 6727 detector harness (skeleton)")
ap.add_argument("binary_ids", nargs="+", metavar="BINARY_ID")
ap.add_argument("--manifest", default=DEFAULT_MANIFEST)
ap.add_argument("--results",  default=DEFAULT_RESULTS)
ap.add_argument("--marker",   default=DEFAULT_MARKER)
ap.add_argument("--fidb",     help="attach this .fidb before analysis (omit = expect no FIDB attached)")
ap.add_argument("--proj-dir", default=os.path.expanduser("~/cs6727-scratch/ghidra"))
ap.add_argument("--heap",     default="-Xmx4g")
a = ap.parse_args()

# Every path in the manifest is repo-relative, so the cwd must be the repo root.
if not os.path.isfile(a.manifest):
    sys.exit(f"{a.manifest} not found -- run from the repo root")


def load_manifest(path):
    """Load the manifest into a dict, one row per binary_id. The id is the only key
    ever used to find a row -- never the file's hash, because held-out C1/C5 have
    the same bytes as dev C1/C5."""
    rows = {}
    with open(path) as f_hand:
        for line in f_hand:
            r = json.loads(line)
            rows[r["binary_id"]] = r
    return rows


def done_already(path, binary_id):
    """If the binary has already been analyzed by this tool, the harness skips it.
    True if results.jsonl already holds a row for this binary_id and this tool.
    This is the whole resume mechanism: a finished row is never redone."""
    if not os.path.isfile(path):
        return False
    with open(path) as f_hand:
        for line in f_hand:
            r = json.loads(line)
            if r["binary_id"] == binary_id and r["tool"] == TOOL:
                return True
    return False


def sha256_file(path):
    """Compute the hash of the file on disk, for comparison with the hash in the manifest."""
    h = hashlib.sha256()
    with open(path, "rb") as f_hand:
        for chunk in iter(lambda: f_hand.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def elf_linked_base(path):
    """The address the linker gave the first loadable segment. 0 on every corpus
    binary (they are all PIE); 0x400000 would mean a non-PIE link, which the corpus
    never makes. Read straight from the ELF header so no extra package is needed."""
    with open(path, "rb") as f_hand:
        hdr = f_hand.read(64)
        if hdr[:4] != b"\x7fELF" or hdr[4] != 2:
            sys.exit(f"{path}: not a 64-bit ELF")
        phoff, = struct.unpack_from("<Q", hdr, 32)              # where the program-header table starts
        phentsize, phnum = struct.unpack_from("<HH", hdr, 54)   # size of each entry, and how many
        f_hand.seek(phoff)                                      # jump to the table
        phdrs = f_hand.read(phentsize * phnum)                  # read the whole table
    bases = []
    for i in range(phnum):
        p_type, = struct.unpack_from("<I", phdrs, i * phentsize)        # segment type
        p_vaddr, = struct.unpack_from("<Q", phdrs, i * phentsize + 16)  # virtual address the linker assigned
        if p_type == 1:                                                 # PT_LOAD: a segment that gets loaded
            bases.append(p_vaddr)
    return min(bases)                                                   # lowest linked address; shift = image_base - this


def tool_version():
    """The detector's own git commit, so every results row says which code made it.
    '-dirty' marks a row made from uncommitted code -- not reproducible from the repo."""
    head  = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
    dirty = subprocess.run(["git", "status", "--porcelain"], capture_output=True, text=True).stdout.strip()
    return f"git:{head}" + ("-dirty" if dirty else "")


# ---- Pre-flight: everything that can refuse, before the JVM starts ----------------------------

manifest = load_manifest(a.manifest)
marker_exists = os.path.isfile(a.marker)
todo = []

for bid in a.binary_ids:
    row = manifest.get(bid)
    if row is None:
        sys.exit(f"{bid}: not in {a.manifest}")        # a typo stops the run; it never shrinks it

    # The don't-look rule. Checked here, before Ghidra starts and before the file is opened.
    if row["split"] == "heldout" and not marker_exists:
        print(f"refused: {bid} is split=heldout and {a.marker} does not exist -- nothing written")
        continue

    if done_already(a.results, bid):
        print(f"skip: {bid} already has a {TOOL} row in {a.results}")
        continue

    # Checks that the binary exists where it should
    path = os.path.join(BIN_DIR, row["library_build_id"], bid)
    if not os.path.isfile(path):
        sys.exit(f"{bid}: {path} not found")

    # The file on disk must be the frozen one. The row was found by id; the hash only confirms the file.
    actual = sha256_file(path)
    if actual != row["sha256"]:
        sys.exit(f"{bid}: sha256 {actual[:12]}... != manifest {row['sha256'][:12]}...")

    # Fresh project per binary (named after it). Re-opening an analyzed program silently skips FID.
    for gpr in (os.path.join(a.proj_dir, bid + ".gpr"), os.path.join(a.proj_dir, bid, bid + ".gpr")):
        if os.path.exists(gpr):
            sys.exit(f"{bid}: project exists: {gpr} -- remove it or pick another --proj-dir")

    todo.append((bid, row, path))

if not todo:
    print("nothing to run")
    sys.exit(0)

os.makedirs(os.path.dirname(a.results) or ".", exist_ok=True)   # results/ on the first ever run

# ---- Ghidra starts once for the whole run ----------------------------------------------------

from pyghidra.launcher import HeadlessPyGhidraLauncher
launcher = HeadlessPyGhidraLauncher()
launcher.add_vmargs(a.heap)          # must come before start(); the heap cannot be changed afterwards
launcher.start()

import pyghidra
from java.lang import Runtime
print(f"JVM maxMemory     : {Runtime.getRuntime().maxMemory()/2**30:.2f} GiB (requested {a.heap})")

from ghidra.feature.fid.db import FidFileManager   # the .db package, not .service (11 Sept log §1.1)
mgr = FidFileManager.getInstance()

import channels


def user_fidbs():
    return [(str(ff.getPath()), bool(ff.isActive())) for ff in mgr.getUserAddedFiles()]


# Same rule as Q4: the FIDB state must be exactly what this run expects, or nothing runs.
if a.fidb:
    from java.io import File
    mgr.addUserFidFile(File(os.path.abspath(a.fidb)))
    hit = [x for x in user_fidbs() if os.path.basename(x[0]) == os.path.basename(a.fidb)]
    if not hit or not hit[0][1]:
        sys.exit(f"attach failed or FIDB inactive: user-added list = {user_fidbs()} -- Detach in GUI and re-run")
    print(f"attach mechanism  : FidFileManager.addUserFidFile(File); user-added list = {user_fidbs()}")
else:
    if user_fidbs():
        sys.exit(f"expected no user-added FIDBs, found {user_fidbs()} -- Tools > Function ID > Detach, then re-run")
    print("attach mechanism  : none (user-added list empty)")

version = tool_version()

# ---- One row at a time; a results row is appended the moment it is done ----------------------

for bid, row, path in todo:
    print(f"\n{bid}")
    t0 = time.time()
    detected, status, error = [], "ok", None
    try:
        with pyghidra.open_program(path, project_location=a.proj_dir, project_name=bid, analyze=True) as flat:
            prog = flat.getCurrentProgram()

            # Address rebase: where Ghidra put the file vs where the linker put it.
            # Every nm/map address meets a Ghidra address through `shift`, nowhere else.
            image_base  = prog.getImageBase().getOffset()
            linked_base = elf_linked_base(path)
            shift       = image_base - linked_base
            want        = int(row["image_base"], 16)
            if image_base != want:
                sys.exit(f"{bid}: Ghidra image base {image_base:#x} != manifest {want:#x}")
            print(f"image base        : {image_base:#x}  linked base {linked_base:#x}  shift {shift:#x}  (manifest agrees)")

            # Ask Ghidra how many functions it found in this binary.
            total = prog.getFunctionManager().getFunctionCount()

            # Diagnostics: of the functions Ghidra found, how many of them Function ID
            # bookmarked (a match, or a multi-candidate conflict). With no FIDB attached this
            # must be 0 and no "Function ID" category should appear -- Q4 showed Ghidra's
            # bundled FIDBs fire on nothing here, so once a corpus FIDB is attached every FID
            # bookmark is attributable to it, with no background to subtract. With one
            # attached, this count is the FID channel's input.
            cats = {}
            for bm in prog.getBookmarkManager().getBookmarksIterator("Analysis"):
                cats[str(bm.getCategory())] = cats.get(str(bm.getCategory()), 0) + 1
            fid_bm = sum(n for c, n in cats.items() if "Function ID" in c)
            print(f"functions total   : {total}")
            print(f"FID bookmarks     : {fid_bm}   (Analysis bookmark categories: {cats})")

            # Signal channels: channels.run_all runs them and returns the claim list
            # (tables doc v13 §9 shape -- family, params, signals). The harness records
            # what each channel claims; the analysis script decides what is correct.
            # Nothing here ever writes "correct": true.
            detected = channels.run_all(prog, shift)

    except SystemExit:
        raise                                        # an assert above is a stop, not a crash
    except Exception as e:                           # Ghidra fell over: record it, keep going
        status, error = "crashed", f"{type(e).__name__}: {e}"
        print(f"crashed           : {error}")

    wall    = time.time() - t0
    peak_mb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024   # KB -> MB; the process
    # high-water mark, so with several rows in one process it can only go up, never down.

    result = {
        "binary_id":    bid,
        "tool":         TOOL,
        "tool_version": version,
        "detected":     detected,
        "wall_s":       round(wall, 1),
        "peak_rss_mb":  peak_mb,
        "status":       status,
    }
    if error:
        result["error"] = error
    with open(a.results, "a") as f_hand:
        f_hand.write(json.dumps(result) + "\n")
    print(f"wrote {TOOL} row  : {bid}  wall {wall:.1f}s  peak {peak_mb} MB  status {status}")
