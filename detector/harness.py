#!/usr/bin/env python3
"""CS 6727 harness skeleton -- one Ghidra pass per manifest row, one results row out.

Grown from step4b/q4_fid_count.py (11 Sept log §1.1). New here: the manifest
reader keyed on binary_id, the held-out refusal, the resume check, the sha256
check on the file, the image_base assert, and the results.jsonl row in the
tables doc v14 §9 shape. `detected` is channels.run_all(prog, shift) -- the
channels live in detector/channels.py (5 Oct log); the harness never builds a claim.

Locations ruled 2 Oct [rec -> accepted]: this file at detector/harness.py (100755);
results at results/results.jsonl (committed); the freeze marker at
docs/DETECTOR_FREEZE.md (the twin of corpus/FREEZE.md); tool string "ours" until
the Window 8 tool-name box closes.

FIDBs (7 Oct): $HOME/cs6727-scratch/fid/openssl-3.5.8-<level>.fidb, chosen per row
from the manifest's lib_opt (probe rows -> O2, ruled 2 Oct), hashed against the
4 Oct values before use, attached per row and detached at row end so the
preference file never carries a FIDB between rows or runs. The results row
records which FIDB scored it (`fidb`, ruling 6 of the 7 Oct sitting).

Two modes (30 Oct, rulings 40-42): --mode fresh is the path above -- new project,
FIDB attached, full analysis, channels, row. --mode extract opens the cached
project instead: no import, no analysis, no attach; before it trusts the project
it asserts the program's recorded executable sha256 equals the manifest's, the
program carries the `Analyzed` mark the fresh path writes after analyzeAll
returns (FlatProgramAPI.analyzeAll leaves it unset), and `Always Apply FID
Labels` reads back as this run expects; the plate-comment attribution check
below is the fourth assert. A failed assert is a stop, not a crashed row.
tool_version's dirty check excludes results/results.jsonl: the results file
is this harness's output, not its code, so a half-written sweep never stamps
later rows -dirty.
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

FIDB_DIR    = os.path.expanduser("~/cs6727-scratch/fid")   # footnote 6(b): FIDBs live outside the repo
FIDB_RECORD  = "openssl:3.5.8:fidsrc:"                      # the record string as the 4 Oct log and tables doc v14
                                                             # write it; FIDB_RECORD + level is the row's `fidb` field
FIDB_LIBRARY = "openssl 3.5.8 fidsrc:"                      # the same record as Ghidra spells it in the plate comment
                                                             # of every FID-matched function -- the three
                                                             # CreateMultipleLibraries fields joined by spaces (run 3,
                                                             # 8 Oct); FIDB_LIBRARY + level is what the harness asserts
FIDB_SHA256 = {                                              # the three FIDBs as built 4 Oct (versions.txt, 943d53e);
    "O0":  "c5afe1cae65734d24a82c634d0cd9ce39a21c1bef76a417b6877a22149574840",         # the harness hashes the file before attaching it, so a
    "O2":  "efefc661a4bf19a3ce34beb5c4e11017dc154c550dba455a9f71a94838878bef",         # rebuilt or swapped FIDB stops the run -- writer rule 1's
    "LTO": "a84f75023bd30f2818db436c38339d0e7c317d5ffce3119c06009b425f6739cc",         # pattern on the detector's side
}

ap = argparse.ArgumentParser(description="CS 6727 detector harness (skeleton)")
ap.add_argument("binary_ids", nargs="+", metavar="BINARY_ID")
ap.add_argument("--manifest", default=DEFAULT_MANIFEST)
ap.add_argument("--results",  default=DEFAULT_RESULTS)
ap.add_argument("--marker",   default=DEFAULT_MARKER)
ap.add_argument("--proj-dir", default=os.path.expanduser("~/cs6727-scratch/ghidra"))
ap.add_argument("--heap",     default="-Xmx4g")
ap.add_argument("--fid-default", action="store_true", help="leave Always Apply FID Labels at Ghidra's default (false) -- the 7 Oct ruling-2 measurement")
ap.add_argument("--mode", choices=("fresh", "extract"), default="fresh", help="fresh: new project, FIDB attached, full analysis (today's path); extract: read the cached project -- no analysis, no attach")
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
    dirty = subprocess.run(["git", "status", "--porcelain", "--", ".", f":(exclude){DEFAULT_RESULTS}"], capture_output=True, text=True).stdout.strip()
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

    # Pre-flight: choose the FIDB level, build the path, stop if the file is missing or its hash is wrong
    # Level is "O2" if the binary is a probe, otherwise the level is lifted from "lib_opt"
    level = "O2" if row["probe"] else row["lib_opt"]
    fidb  = os.path.join(FIDB_DIR, f"openssl-3.5.8-{level}.fidb")
    if not os.path.isfile(fidb):
        sys.exit(f"{bid}: FIDB for level {level} not found: {fidb}")
    fidb_sha = sha256_file(fidb)
    if fidb_sha != FIDB_SHA256[level]:
        sys.exit(f"{bid}: {fidb} sha256 {fidb_sha[:12]}... != recorded {FIDB_SHA256[level][:12]}...")

    # The cached project, if any. fresh needs it absent (a re-opened program silently
    # skips FID); extract needs it present (there is nothing else to read).
    gprs = [os.path.join(a.proj_dir, bid + ".gpr"), os.path.join(a.proj_dir, bid, bid + ".gpr")]
    cached = [g for g in gprs if os.path.exists(g)]
    if a.mode == "fresh" and cached:
        sys.exit(f"{bid}: project exists: {cached[0]} -- remove it or pick another --proj-dir")
    if a.mode == "extract" and not cached:
        sys.exit(f"{bid}: no cached project under {a.proj_dir} -- run --mode fresh first")

    # Package the list of binaries that has passed every pre-flight check and necessary data elements
    # to pass to analysis
    todo.append((bid, row, path, level, fidb))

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
from java.io import File
print(f"JVM maxMemory     : {Runtime.getRuntime().maxMemory()/2**30:.2f} GiB (requested {a.heap})")

from ghidra.feature.fid.db import FidFileManager   # the .db package, not .service (11 Sept log §1.1)
from ghidra.framework.preferences import Preferences   # Ghidra's stored preferences: where FID.USER.ADDED lives (8 Oct)
from ghidra.program.util import GhidraProgramUtilities   # writes the Analyzed mark the extract path asserts (29 Oct)
mgr = FidFileManager.getInstance()

import channels

# Returns the user-added FIDB list as (path, active) tuples
def user_fidbs():
    return [(str(ff.getPath()), bool(ff.isActive())) for ff in mgr.getUserAddedFiles()]

# looks up the FIDB object Ghidra created when the harness attached that file, because detaching requires
# handing Ghidra that object back rather than the file path
def user_fidb_for(path):
    """The FidFile object the manager holds for this path, or None. removeUserFile wants
    the object, not the path (jvm_check, 7 Oct)."""
    for ff in mgr.getUserAddedFiles():
        if os.path.abspath(str(ff.getPath())) == os.path.abspath(path):
            return ff
    return None


# Same rule as Q4: the FIDB state must be exactly what this run expects, or nothing runs.
# Attachment is per row now (the row's level decides the file), so at start the user-added
# list must be empty -- a leftover from a crashed run, or a GUI attach, stops the run here.
if user_fidbs():
    sys.exit(f"expected no user-added FIDBs at start, found {user_fidbs()} -- Tools > Function ID > Detach, then re-run")
print("attach mechanism  : FidFileManager.addUserFidFile(File) per row; removeUserFile at row end; list empty at start")

version = tool_version()

# ---- One row at a time; a results row is appended the moment it is done ----------------------

for bid, row, path, level, fidb in todo:
    print(f"\n{bid}")
    t0 = time.time()
    detected, status, error = [], "ok", None
    record  = FIDB_RECORD + level                             # the row's `fidb` field (ruling 6, 7 Oct)
    library = FIDB_LIBRARY + level                            # what every FID plate comment on this row must name

    # Attach this row's FIDB before the program is opened, so the Function ID analyzer sees it;
    # assert the user-added list is exactly this one file, active. The detach is in the finally
    # below, so a crash or a stop in between never leaves it attached.
    if a.mode == "fresh":
        mgr.addUserFidFile(File(fidb))
        attached = user_fidbs()
        if len(attached) != 1 or os.path.basename(attached[0][0]) != os.path.basename(fidb) or not attached[0][1]:
            sys.exit(f"{bid}: attach failed or FIDB inactive: user-added list = {attached}")
        print(f"FIDB              : {os.path.basename(fidb)}  level {level}  record {record}")
    else:                                                                        # extract
        print(f"mode              : extract -- cached project, no FIDB attached, no analysis; record {record}")

    try:
        with pyghidra.open_program(path, project_location=a.proj_dir, project_name=bid, analyze=False) as flat:
            prog = flat.getCurrentProgram()                   # opened without analysis; analyzed below in fresh; read as cached in extract

            # Address rebase: where Ghidra put the file vs where the linker put it.
            # Every nm/map address meets a Ghidra address through `shift`, nowhere else.
            image_base  = prog.getImageBase().getOffset()
            linked_base = elf_linked_base(path)
            shift       = image_base - linked_base
            want        = int(row["image_base"], 16)
            if image_base != want:
                sys.exit(f"{bid}: Ghidra image base {image_base:#x} != manifest {want:#x}")
            print(f"image base        : {image_base:#x}  linked base {linked_base:#x}  shift {shift:#x}  (manifest agrees)")

            # By default, Ghidra FID analyzer only looks at functions that have no imported or user defined names (FUN...). This works well
            # with stripped binaries, but unstripped binaries whose function names are imported, those functions by default are ignored by
            # Ghidra FID analyzer. Setting `Always Apply FID Labels` tells FID to examine every function regardless if it already has a name
            # or not (ruled 7 Oct). Option string read from the JVM (jvm_check, 7 Oct). Measured once on sha256_digest
            # C3, default vs set, before the first committed row.
            # The option is set on the program's own "Analyzers" options inside a transaction: FlatProgramAPI has no
            # option setter (setAnalysisOption lives on GhidraScript, and a script already runs inside a transaction --
            # first run, 8 Oct). The value is read back before analysis so the run proves the option took. --fid-default
            # leaves the option at its default for the ruling-2 measurement; the print below records which way the run went.
            if a.mode == "fresh":
                opts = prog.getOptions("Analyzers")                   # the program's analysis options (Program.ANALYSIS_PROPERTIES)
                txid = prog.startTransaction("set FID option")        # program options cannot change outside a transaction
                opts.setBoolean("Function ID.Always Apply FID Labels", not a.fid_default)
                prog.endTransaction(txid, True)                       # True = commit
                applied = opts.getBoolean("Function ID.Always Apply FID Labels", False)
                if applied != (not a.fid_default):
                    sys.exit(f"{bid}: Always Apply FID Labels did not take (wanted {not a.fid_default}, read back {applied})")
                print(f"FID option        : Always Apply FID Labels = {applied}")
                flat.analyzeAll(prog)
                # The Analyzed mark. FlatProgramAPI.analyzeAll runs the analysis and leaves Ghidra's   # why this block exists
                # Analyzed mark unset (T, 29 Oct: a cached project with 11,966 functions and 7,950
                # FID bookmarks read False). The harness sets it here, after analyzeAll returns, so
                # the mark means "the fresh path finished analysis on this program"; a project killed
                # mid-analysis is never saved with it, which is what the extract assert relies on.
                txid = prog.startTransaction("mark analyzed")                                           # options cannot change outside a transaction
                GhidraProgramUtilities.markProgramAnalyzed(prog)                                        # Ghidra's own setter for the mark (T: name listed in the JVM)
                prog.endTransaction(txid, True)                                                         # True = commit
                marked = prog.getOptions("Program Information").getBoolean("Analyzed", False)           # read back through the key the extract assert reads
                if not marked:                                                                          # the mark did not take: stop, nothing written
                    sys.exit(f"{bid}: Analyzed mark did not take after analyzeAll")
                print("analyzed mark     : set")                                                        # the new header line; extract's cache line is its twin
            else:                                                                # extract -- ruling 41's three cache asserts
                have = str(prog.getExecutableSHA256())                           # the hash Ghidra recorded when it imported the file (T: a Java string)
                if have != row["sha256"]:                                        # must be the frozen file
                    sys.exit(f"{bid}: cached project sha256 {have[:12]}... != manifest {row['sha256'][:12]}...")   # stop, not a crashed row
                if not prog.getOptions("Program Information").getBoolean("Analyzed", False):   # the mark the fresh path writes after analyzeAll (T: option name 'Analyzed')
                    sys.exit(f"{bid}: cached project is not marked Analyzed -- a half-built project; remove it and run --mode fresh")
                applied = prog.getOptions("Analyzers").getBoolean("Function ID.Always Apply FID Labels", False)   # read back, never set
                if applied != (not a.fid_default):                               # the cache was built with the option this run expects
                    sys.exit(f"{bid}: cached project has Always Apply FID Labels = {applied}, this run expects {not a.fid_default}")
                print(f"cache             : sha256 ok, Analyzed, Always Apply FID Labels = {applied}")   # the one line that replaces FIDB/FID option in the header

            # Ask Ghidra how many functions it found in this binary.
            total = prog.getFunctionManager().getFunctionCount()

            # Diagnostics: of the functions Ghidra found, how many Function ID bookmarked (a
            # match, or a multi-candidate conflict). Every one is attributable to the attached
            # FIDB -- the background is 0 on seven corpus binaries with none attached (Q4;
            # 3-5 Oct). The count is the FID channel's input; the attribution check is below.
            cats = {}
            for bm in prog.getBookmarkManager().getBookmarksIterator("Analysis"):
                cats[str(bm.getCategory())] = cats.get(str(bm.getCategory()), 0) + 1
            fid_bm = sum(n for c, n in cats.items() if "Function ID" in c)
            print(f"functions total   : {total}")
            print(f"FID bookmarks     : {fid_bm}   (Analysis bookmark categories: {cats})")

            # Attribution: every FID bookmark (either category) sits at a function entry whose plate
            # comment -- written by FID, ending `Library: <library>` -- must name this row's FIDB; a
            # foreign library string means a foreign FIDB. The bookmark comment itself never carries
            # the library (run 3, 8 Oct), so the plate comment is what is checked. A FID bookmark whose
            # address no longer holds a function (Ghidra removed it after FID ran; 3 of 15,540 on C4,
            # run 5, 9 Oct) has no plate comment: counted as an orphan and skipped, not attributed.
            fm = prog.getFunctionManager()
            foreign = []                                          # (address, plate comment) of every bookmark that fails
            orphan  = 0                                           # FID bookmarks with no function under them
            for bm in prog.getBookmarkManager().getBookmarksIterator("Analysis"):
                if "Function ID" not in str(bm.getCategory()):
                    continue
                fn = fm.getFunctionAt(bm.getAddress())
                if fn is None:
                    orphan += 1
                    continue
                cmt = str(fn.getComment()) if fn.getComment() is not None else ""
                if ("Library: " + library) not in cmt:
                    foreign.append((bm.getAddress().getOffset(), cmt))
            print(f"FID orphan bookmarks: {orphan}")
            if foreign:
                sys.exit(f"{bid}: {len(foreign)} of {fid_bm} FID bookmarks do not name {library!r}, "
                         f"e.g. {foreign[0][0]:#x} {foreign[0][1]!r}")

            # Signal channels: channels.run_all runs them and returns the claim list
            # (tables doc v14 §9 shape -- family, params, signals). The harness records
            # what each channel claims; the analysis script decides what is correct.
            # Nothing here ever writes "correct": true.
            detected = channels.run_all(prog, shift)

    except SystemExit:
        raise                                        # an assert above is a stop, not a crash
    except Exception as e:                           # Ghidra fell over: record it, keep going
        status, error = "crashed", f"{type(e).__name__}: {e}"
        print(f"crashed           : {error}")
    finally:
        # Detach, whatever happened above. The user-added list is persisted in Ghidra's
        # preferences, so an attached FIDB would outlive this process and refuse the next run.
        ff = user_fidb_for(fidb)
        if ff is not None:
            mgr.removeUserFile(ff)
            Preferences.store()                      # removeUserFile updates the preference but never saves it;
                                                     # addUserFidFile does (first run, 8 Oct) -- so save it here
        if user_fidbs():
            sys.exit(f"{bid}: FIDB still attached after removeUserFile: {user_fidbs()}")
        # The stored preference now reads `FID.USER.ADDED=` with an empty value (run 3, 8 Oct);
        # the start-of-run assert reads it back on the next run, and footnote 6(j)'s grep is
        # `grep '^FID.USER.ADDED=.'` -- empty means detached.

    wall    = time.time() - t0
    peak_mb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024   # KB -> MB; the process
    # high-water mark, so with several rows in one process it can only go up, never down.

    result = {
        "binary_id":    bid,
        "tool":         TOOL,
        "tool_version": version,
        "fidb":         record,                      # which FIDB scored this row (7 Oct ruling 6; tables doc v14)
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
