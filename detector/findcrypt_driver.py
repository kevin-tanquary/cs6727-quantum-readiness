#!/usr/bin/env python3
"""CS 6727 findcrypt-yara driver -- one yara scan per static manifest row, one results row out.

The baseline's rule set is the pinned findcrypt-yara clone (044644b) under
$HOME/cs6727-scratch/; the driver hashes findcrypt3.rules before compiling it,
so a changed rule file stops the run (the harness's FIDB hash check, same idea).
A row records which rules fired (`reported`, by name) and how many string
instances each matched (`rule_counts`, diagnostic only). The driver never maps
a rule to a family: that map is a scoring rule and lives in the analysis script
(ruling 62). Free under the detector freeze (DETECTOR_FREEZE.md).
"""

import argparse
import hashlib
import json
import os
import resource
import sys
import time

import yara                                                   # yara-python 4.5.4 (requirements.txt)

DEFAULT_MANIFEST = "corpus/manifest.jsonl"
DEFAULT_RESULTS  = "results/results.jsonl"                   # the same file the harness writes; rows tell tools apart by `tool`
BIN_DIR          = "corpus/bin"                               # files live at corpus/bin/<library_build_id>/<binary_id>
TOOL             = "findcrypt-yara"                           # the results row's tool field
TOOL_VERSION     = "findcrypt-yara:044644b"                   # the clone's pinned commit (versions.txt)

RULES        = os.path.expanduser("~/cs6727-scratch/findcrypt-yara/findcrypt3.rules")   # footnote 6(b): outside the repo
RULES_SHA256 = "65c2315c3182d1ed8d7915c949a7c0d6e385399fe87dcb0b6bb4ef5aeb4ee886"        # measured 2 Nov; a different file stops the run

ap = argparse.ArgumentParser(description="CS 6727 findcrypt-yara baseline driver")
ap.add_argument("binary_ids", nargs="*", metavar="BINARY_ID", help="static, non-probe rows only")
ap.add_argument("--all-static", action="store_true", help="every manifest row with linkage=static and probe=false")
ap.add_argument("--manifest", default=DEFAULT_MANIFEST)
ap.add_argument("--results",  default=DEFAULT_RESULTS)
a = ap.parse_args()

if not os.path.isfile(a.manifest):
    sys.exit(f"{a.manifest} not found -- run from the repo root")
if not a.binary_ids and not a.all_static:
    sys.exit("give BINARY_IDs or --all-static")


def load_manifest(path):
    """One dict per binary_id, same as the harness."""
    rows = {}
    with open(path) as f_hand:
        for line in f_hand:
            r = json.loads(line)
            rows[r["binary_id"]] = r
    return rows


def done_already(path, binary_id):
    """True if the results file already has a row for this id and this tool -- the resume rule."""
    if not os.path.isfile(path):
        return False
    with open(path) as f_hand:
        for line in f_hand:
            r = json.loads(line)
            if r["binary_id"] == binary_id and r["tool"] == TOOL:
                return True
    return False


def sha256_file(path):
    """Hash a file on disk."""
    h = hashlib.sha256()
    with open(path, "rb") as f_hand:
        for chunk in iter(lambda: f_hand.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---- Pre-flight: everything that can refuse, before any scan ---------------------------------

manifest = load_manifest(a.manifest)

# Which rows: the selection comes from the manifest, never from a typed list
if a.all_static:
    ids = sorted(bid for bid, r in manifest.items() if r["linkage"] == "static" and not r["probe"])
else:
    ids = a.binary_ids

todo = []
for bid in ids:
    row = manifest.get(bid)
    if row is None:
        sys.exit(f"{bid}: not in {a.manifest}")             # a typo stops the run; it never shrinks it
    if row["linkage"] != "static":
        sys.exit(f"{bid}: not a static row -- findcrypt runs on static rows only (decision 10)")
    if row["probe"]:
        sys.exit(f"{bid}: a probe row -- own detector only")
    if done_already(a.results, bid):
        print(f"skip: {bid} already has a {TOOL} row in {a.results}")
        continue
    path = os.path.join(BIN_DIR, row["library_build_id"], bid)
    if not os.path.isfile(path):
        sys.exit(f"{bid}: {path} not found")
    actual = sha256_file(path)                                # the file must be the frozen one
    if actual != row["sha256"]:
        sys.exit(f"{bid}: sha256 {actual[:12]}... != manifest {row['sha256'][:12]}...")
    todo.append((bid, path))

if not todo:
    print("nothing to run")
    sys.exit(0)

# The rule file must be the one recorded; then compile it once for the whole run
if not os.path.isfile(RULES):
    sys.exit(f"rules not found: {RULES}")
rules_sha = sha256_file(RULES)
if rules_sha != RULES_SHA256:
    sys.exit(f"{RULES} sha256 {rules_sha[:12]}... != recorded {RULES_SHA256[:12]}...")
rules = yara.compile(filepath=RULES)
print(f"rules             : {os.path.basename(RULES)}  sha256 {rules_sha[:12]}...  {TOOL_VERSION}")

os.makedirs(os.path.dirname(a.results) or ".", exist_ok=True)

# ---- One row at a time; a results row is appended the moment it is done ----------------------

for bid, path in todo:
    print(f"\n{bid}")
    t0 = time.time()
    reported, counts, status, error = [], {}, "ok", None

    try:
        matches = rules.match(path)                           # every rule that fires on the file
        for m in matches:
            counts[m.rule] = len(m.strings)                   # how many places the rule's strings matched (diagnostic)
        reported = sorted(counts)                             # rule names only -- presence is what is scored
    except Exception as e:                                    # yara fell over: record it, keep going
        status, error = "crashed", f"{type(e).__name__}: {e}"
        print(f"crashed           : {error}")

    wall    = time.time() - t0
    peak_mb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024   # process high-water mark, as in the harness

    result = {
        "binary_id":    bid,
        "tool":         TOOL,
        "tool_version": TOOL_VERSION,
        "rules_sha256": rules_sha,
        "reported":     reported,                             # the tool's own labels; the analysis script maps them
        "rule_counts":  counts,
        "wall_s":       round(wall, 2),
        "peak_rss_mb":  peak_mb,
        "status":       status,
    }
    if error:
        result["error"] = error
    with open(a.results, "a") as f_hand:
        f_hand.write(json.dumps(result) + "\n")
    print(f"wrote {TOOL} row : {bid}  rules fired {len(reported)}  wall {wall:.2f}s  status {status}")