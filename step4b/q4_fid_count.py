#!/usr/bin/env python3

import argparse
import os
import sys
import time

ap = argparse.ArgumentParser()
ap.add_argument("binary")
ap.add_argument("project")
ap.add_argument("--fidb", help="attach this .fidb programmatically (else rely on the GUI attachment)")
ap.add_argument("--proj-dir", default=os.path.expanduser("~/cs6727-scratch/ghidra"))
ap.add_argument("--heap", default="-Xmx4g")
a = ap.parse_args()

from pyghidra.launcher import HeadlessPyGhidraLauncher
launcher = HeadlessPyGhidraLauncher()
launcher.add_vmargs(a.heap)
launcher.start()

import pyghidra
from java.lang import Runtime
print(f"JVM maxMemory   : {Runtime.getRuntime().maxMemory()/2**30:.2f} GiB (requested {a.heap})")

for gpr in (os.path.join(a.proj_dir, a.project + ".gpr"), os.path.join(a.proj_dir, a.project, a.project + ".gpr")):
    if os.path.exists(gpr):
        sys.exit(f"project exists: {gpr} -- use a fresh project name per run (existing programs are not re-analyzed)")

from ghidra.feature.fid.db import FidFileManager
mgr = FidFileManager.getInstance()

def user_fidbs():
    return [(str(ff.getPath()), bool(ff.isActive())) for ff in mgr.getUserAddedFiles()]

if a.fidb:
    from java.io import File
    mgr.addUserFidFile(File(os.path.abspath(a.fidb)))
    hit = [x for x in user_fidbs() if os.path.basename(x[0]) == os.path.basename(a.fidb)]
    if not hit or not hit[0][1]:
        sys.exit(f"attach failed or FIDB inactive: user-added list = {user_fidbs()} -- Detach in GUI and re-run")
    print(f"attach mechanism  : FidFileManager.addUserFidFile(File); user-added list = {user_fidbs()}")
else:
    if user_fidbs():
        sys.exit(f"baseline expects no user-added FIDBs, found {user_fidbs()} -- Tools > Function ID > Detach, then re-run")
    print("attach mechanism  : none (baseline; user-added list empty)")

t0 = time.time()
with pyghidra.open_program(a.binary, project_location=a.proj_dir, project_name=a.project, analyze=True) as flat:
    prog = flat.getCurrentProgram()
    fm = prog.getFunctionManager()
    total = fm.getFunctionCount()
    named, conflicts, thunks = [], 0, 0
    for f in fm.getFunctions(True):
        n = f.getName()
        if f.isThunk():
            thunks += 1
        if n.startswith("FID_conflict:"):
            conflicts += 1
        elif not n.startswith(("FUN_", "thunk_FUN_")):
            named.append((f.getEntryPoint().toString(), n, f.isThunk()))

    fid_bm = 0
    cats = {}
    for bm in prog.getBookmarkManager().getBookmarksIterator("Analysis"):
        cats[str(bm.getCategory())] = cats.get(str(bm.getCategory()), 0) + 1
        if "Function ID" in str(bm.getCategory()):
            fid_bm += 1
    nonthunk_named = [x for x in named if not x[2]]

    print(f"binary            : {a.binary}")
    print(f"functions total   : {total}")
    print(f"named (prep count): {len(named)}  -> {len(named)/total:.3f}   (incl. {sum(1 for x in named if x[2])} named thunks)")
    print(f"named, non-thunk  : {len(nonthunk_named)}  -> {len(nonthunk_named)/total:.3f}")
    print(f"FID_conflict:     : {conflicts}")
    print(f"FID bookmarks     : {fid_bm}   (Analysis bookmark categories: {cats})")
    print(f"analysis wall     : {time.time()-t0:.1f}s (JVM start excluded)")

    listfile = os.path.join(a.proj_dir, f"{a.project}-named.txt")
    with open(listfile, "w") as f_hand:
        for ep, n, th in sorted(named, key=lambda x: x[1]):
            tag = "\t[thunk]" if th else ""
            f_hand.write(f"{ep}\t{n}{tag}\n")

    print(f"named list        : {listfile}")
    for pat in ("ossl_rsa", "RSA_", "BN_mod_exp", "bn_mul_mont", "EVP_", "ossl_ec", "SHA256", "AES_"):
        hits = [n for _, n, _ in named if pat in n]
        print(f"  spot-check {pat:12s}: {len(hits):4d}   {hits[:4]}")
    


