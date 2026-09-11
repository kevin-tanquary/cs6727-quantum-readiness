"""usage: q4_truth_compare.py <unstripped> <named.txt> [objs_dir] [delta_hex]
Grades FID names against nm of the unstripped binary. objs_dir = the FIDB's source .o files;
if given, rows are also restricted to functions the FIDB could have known (in scope)."""
import glob, re, subprocess, sys
from collections import defaultdict
truth_bin, named_txt = sys.argv[1], sys.argv[2]
objs_dir = sys.argv[3] if len(sys.argv) > 3 and not sys.argv[3].startswith("0x") else None
DELTA = int(sys.argv[-1], 16) if sys.argv[-1].startswith("0x") else 0x100000
def nm_text(path):
    out = subprocess.run(["nm", "--defined-only", "-n", path], capture_output=True, text=True, check=True).stdout
    for l in out.splitlines():
        p = l.split()
        if len(p) == 3 and p[1] in "TtWw": yield int(p[0], 16), p[2]
truth = defaultdict(set)
for a, n in nm_text(truth_bin): truth[a + DELTA].add(n)
scope = None
if objs_dir:
    scope = {n for o in glob.glob(objs_dir + "/*.o") for _, n in nm_text(o)}
    print(f"scope: {len(scope)} text symbols in {objs_dir} (populate summary said 2535 visited)")
fid = {}
for l in open(named_txt):
    p = l.rstrip("\n").split("\t")
    if p[0] and "[thunk]" not in p: fid[int(p[0], 16)] = p[1]
base = lambda n: re.sub(r"(\.(cold|part|constprop|isra|lto_priv|localalias)(\.\d+)?)+$", "", n)
wrong_examples = []
def tally(sel):
    c = dict(truth=0, in_scope=0, exact=0, base=0, wrong=0, miss_in_scope=0, miss_no_record=0)
    for a, names in sorted(truth.items()):
        if not any(sel(n) for n in names): continue
        c["truth"] += 1
        in_scope = scope is None or bool(names & scope)
        c["in_scope"] += in_scope
        g = fid.get(a)
        if g is None: c["miss_in_scope" if in_scope else "miss_no_record"] += 1
        elif g in names: c["exact"] += 1
        elif base(g) in {base(n) for n in names}: c["base"] += 1
        else:
            c["wrong"] += 1
            if len(wrong_examples) < 10: wrong_examples.append((hex(a), sorted(names)[0], g))
    return c
print("all       ", tally(lambda n: True))
for p in ("ossl_rsa_", "BN_mod_exp", "EVP_", "ossl_ec_", "SHA256_", "AES_"):
    wrong_examples.clear() if p == "ossl_rsa_" else None
    print(f"{p:10s}", tally(lambda n, p=p: n.startswith(p)))
print("named at non-truth addresses:", sum(1 for a in fid if a not in truth))
print("wrong examples (addr, truth, fid):"); [print("  ", *w) for w in wrong_examples]
