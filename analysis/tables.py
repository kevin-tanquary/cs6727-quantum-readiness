#!/usr/bin/env python3
"""CS 6727 analysis script -- the two JSONL files in, results/tables.md out.

Reads five files and nothing else: corpus/manifest.jsonl, results/results.jsonl,
detector/signatures.toml, detector/profile.toml, corpus/generator.toml (ruling 66).
Never a log, a driver or a Ghidra project. Every cell is computed; none is typed.
In order: the loader, twelve asserts, the scoring functions with their guards, then
Tables 1-4, 7 and 8, each with its guard, and one write of the output.
The output's first line names this script's commit (-dirty unless only results/ differs)
and the results counts. Standard library only.
"""

import json                                                   # the two JSONL files
import re                                                     # placeholder host names
import subprocess                                             # git, for the output file's first line
import sys                                                    # sys.exit on a refusal
import tomllib                                                # the three TOML files (stdlib, Python 3.11+)
from collections import Counter                               # the host tally

MANIFEST   = "corpus/manifest.jsonl"                          # one row per binary: what it is and its truth
RESULTS    = "results/results.jsonl"                          # one row per (binary, tool) run
OUTPUT     = "results/tables.md"                              # the one file this script writes
GENERATOR  = "corpus/generator.toml"                          # the generator config: carries `families`
SIGNATURES = "detector/signatures.toml"                       # the constant-scan list: carries `families`
PROFILE    = "detector/profile.toml"                          # the library profile: `families` and the [[banners]] rows
TOOLS      = ("ours", "findcrypt-yara", "qed")                # the three `tool` values a results row may carry
STATUSES   = {"ok", "crashed", "not_attempted"}               # the three outcomes a results row may carry (ruling 69)
PREFIXES   = {"constants", "function_id", "banner", "reachability"}  # the four channels a signal may name (v13)
PLACEHOLDER = re.compile(r"^FUN_[0-9a-fA-F]+$")               # Ghidra's name for a function with no label
KNOWN_HOSTS = {"main",                                        # the program itself -- the only host that counts as use
               "ossl_namemap_stored", "evp_pkey_name2type", "evp_pkey_type2name",   # name-keyed lookup (v20 host list)
               "EVP_PKEY_CTX_ctrl",                           # parameter plumbing (v20 host list)
               "get_legacy_pkey_meth_names",                  # legacy name-map build; -O0 only
               "ossl_rand_crng_ctx_new"}                      # DRBG default-digest set-up; 3.3.1 only   
KNOWN_HOST_PREFIXES = ("ENGINE_register_",)                   # the three engine registrations (v20 host list)
KNOWN_TWIN_EXCEPTIONS = {                                     # (stripped binary_id, family) pairs whose label sets are allowed to differ (ruling 72)
    ("3.5.8-LTO__rsa_sign_pss__C12", "DES"),                  # D'(RSA) reaches the shared DES/TDEA evidence on C11 only: a Ghidra function-discovery gap on the stripped LTO image
    ("3.5.8-LTO__rsa_sign_pss__C12", "TDEA"),                 # same evidence, second family; incidental on this program under either label set
}
DYNAMIC_PREFIXES = {"banner", "reachability"}                 # the only channels that can fire where no library code is in the image (§1)

# Which dev row a held-out dynamic row is byte-identical to (tables doc §5): the same program at the
# same program optimisation. Held-out C1 is program -O0, so its twin is the 3.5.8-O0 build's C1;
# held-out C5 is program -O2, so its twin is the 3.5.8-O2 build's C5.
HELDOUT_DEV_BUILD = {"C1": "3.5.8-O0", "C5": "3.5.8-O2"}      # held-out config -> dev library_build_id of its twin

# findcrypt rule name -> families (ruling 62). Patterns on the rule name, applied with re.match; a name
# matching nothing is dropped and counted, never a false positive. 40 of the 126 names map; 86 are out of
# vocabulary; no rule names DH. Written against the 126 names of findcrypt3.rules at 65c2315c (3-5 Nov log §2.10).
FINDCRYPT_MAP = [                                             # (compiled pattern, families) -- union over every matching pattern
    (re.compile(r"^(RijnDael_|DCP_RIJNDAEL_)"),                                            {"AES"}),           # 8 rules: the AES tables, S-boxes and round constants
    (re.compile(r"^SHA(256|512)_Constants$"),                                              {"SHA-2"}),         # 2 rules; the $ and the alternation keep SHA1_Constants out
    (re.compile(r"^(DES_Long|DES_sbox|DES_pbox_long|DCP_DES_|FlyUtilsCnDES_)"),            {"DES", "TDEA"}),   # 7 rules; one shared table (SPtrans) both families run through
    (re.compile(r"^(FGint_R[Ss][Aa]|RsaRef2_|RsaEuro_|LockBox_.*Rsa|CryptoPP_RsaFunction)"), {"RSA"}),         # 18 rules; R[Ss][Aa] because FGint spells RSAEncrypt and RsaDecrypt
    (re.compile(r"^(FGint_EC|FGint_FindPrimeGoodCurveAndPoint$)"),                         {"ECC-P256"}),      # 5 rules; the curve-and-point routine admitted by judgment, fires on no OpenSSL binary
]
QV_FAMILIES = {"RSA", "ECC-P256", "DH"}                       # the Shor-broken families: QED's own definition of quantum-vulnerable (ruling 61; paper §VI-B)

CONFIGS = ["C1", "C2", "C3", "C4", "C5", "C6", "C7", "C8", "C9", "C10", "C11", "C12"]   # row order for every table; sorted() would put C10 before C2
CONFIG_LABELS = {                                             # config -> row heading, word for word from the tables doc
    "C1":  "C1 (-O0 dyn unstripped)",                         # typed text, like the doc's own headers; never a cell
    "C2":  "C2 (-O0 dyn stripped)",
    "C3":  "C3 (-O0 static unstripped)",
    "C4":  "C4 (-O0 static stripped)",
    "C5":  "C5 (-O2 dyn unstripped)",
    "C6":  "C6 (-O2 dyn stripped)",
    "C7":  "C7 (-O2 static unstripped)",
    "C8":  "C8 (-O2 static stripped)",
    "C9":  "C9 (LTO dyn unstripped)",
    "C10": "C10 (LTO dyn stripped)",
    "C11": "C11 (LTO static unstripped)",
    "C12": "C12 (LTO static stripped)",
}
DASH = "—"                                                    # the mark for not run, or no such row

def load_jsonl(path):
    """Every line of a JSONL file as a parsed dict, in file order."""
    rows = []                                                 # the parsed rows
    with open(path) as f_hand:                                # open the file
        for line in f_hand:                                   # one JSON object per line
            if line.strip():                                  # skip a blank line, if any
                rows.append(json.loads(line))                 # parse and keep it
    return rows                                               # file order kept

def load_toml(path):
    """A TOML file as a dict."""
    with open(path, "rb") as f_hand:                          # tomllib wants bytes
        return tomllib.load(f_hand)                           # parse it

# ---- Manifest: one dict per binary, keyed on binary_id -----------------------------------------

manifest_rows = load_jsonl(MANIFEST)                                 # every manifest line
manifest = {r["binary_id"]: r for r in manifest_rows}                # binary_id -> row
if len(manifest) != len(manifest_rows):                              # two rows with one id would hide a binary
    sys.exit(f"{MANIFEST}: duplicate binary_id")
n_probe_false = sum(1 for r in manifest.values() if not r["probe"])  # the 240 count
n_probe_true = sum(1 for r in manifest.values() if r["probe"])       # the 5 probe rows

# ---- Results: three lists, one per tool ---------------------------------------------------------

results_rows = load_jsonl(RESULTS)                                             # every results line
by_tool = {t: [] for t in TOOLS}                                               # create a dict that maps rows to tools used
for r in results_rows:                                                         # sort each row by its tool
    if r["tool"] not in by_tool:                                               # a tool the contract does not know
        sys.exit(f"{RESULTS}: unknown tool {r['tool']!r} on {r['binary_id']}")
    by_tool[r["tool"]].append(r)                                               # map the row to the tool used
ours      = by_tool["ours"]                                                    # own-detector rows: carry `detected`
findcrypt = by_tool["findcrypt-yara"]                                          # findcrypt rows: carry `reported`, `rule_counts`
qed       = by_tool["qed"]                                                     # QED rows: carry `reported`, `qed_phase`, `qed_apis`, `qed_trace`

# ---- The three TOML files -----------------------------------------------------------------------

generator  = load_toml(GENERATOR)              # read for `families` only; truth comes from the manifest
signatures = load_toml(SIGNATURES)             # read for `families` only
profile    = load_toml(PROFILE)                # `families` and the [[banners]] rows
families_lists = {                             # the three vocabularies, by file, for assert 1
    GENERATOR:  generator["families"],
    SIGNATURES: signatures["families"],
    PROFILE:    profile["families"],
}
families = profile["families"]                 # the working list (assert 1 proves the three are equal)
banners  = profile["banners"]                  # the request-name rows: pattern -> families (ruling 63 needs them)
BANNER_RULES = [(re.compile(b["pattern"], re.IGNORECASE), set(b["families"])) for b in banners] # compiled once: (pattern, families) per banner row, case-insensitive as OpenSSL compares

# ---- Twin lookups ------------------------------------------------------------------------------

# (a) stripped row -> its unstripped twin: same program, same library build, config == strip_of
twin = {}                                                                     # dict that maps stripped binary_id to it's unstripped twin
for bid, r in manifest.items():                                               # every manifest row
    if not r["stripped"]:                                                     # only stripped rows have an unstripped twin
        continue
    want = f"{r['library_build_id']}__{r['program']}__{r['strip_of']}"        # the unstripped twin's id by the id format
    if want not in manifest:                                                  # every stripped binary must have an unstripped twin, if not sys exit
        sys.exit(f"{bid}: twin {want} not in {MANIFEST}")
    twin[bid] = want                                                          # map the stripped row in id format to unstripped twin
n_stripped = sum(1 for r in manifest.values() if r["stripped"])               # how many stripped rows there are

# (b) held-out dynamic row -> the dev row it is byte-identical to
dev_twin = {}                                                                 # dict that maps held-out binary_id to it's dev twin
for bid, r in manifest.items():                                               # every manifest row
    if r["split"] != "heldout" or r["linkage"] != "dynamic":                  # dev twins exist for held-out dynamic rows only (C1, C5)
        continue
    want = f"{HELDOUT_DEV_BUILD[r['config']]}__{r['program']}__{r['config']}" # dev twins in id format
    if want not in manifest:                                                  # held-out dynamic rows must have dev twins, if not sys exit
        sys.exit(f"{bid}: dev twin {want} not in {MANIFEST}")
    dev_twin[bid] = want                                                      # map the held-out binary_id to it's dev row twin

# ---- The loader's receipt: the counts the log already holds -----------------------------------

print(f"manifest          : {len(manifest)} rows = {n_probe_false} probe=false + {n_probe_true} probe=true")
print(f"results           : {len(results_rows)} rows = {len(ours)} ours + {len(findcrypt)} findcrypt-yara + {len(qed)} qed")
print(f"banners           : {len(banners)} rows")
print(f"twins             : {len(twin)} of {n_stripped} stripped rows resolved")
print(f"held-out dev twins: {len(dev_twin)} held-out dynamic rows resolved")

def hosts_of(claim):
    """Every host named by a reachability:reachable:<host> signal on the claim."""
    return {s.split(":", 2)[2] for s in claim["signals"] if s.startswith("reachability:reachable:")}   # the text after the second colon

# ---- Twelve asserts, all before any table (ruling 66): 1-12 ---------------------------------------
# Each assert stops the run on failure (sys.exit naming the row)
# and prints one "ok:" line on success -- the run's receipt, quotable in the log.

def passed(name, detail):
    """One printed line per assert that passes."""
    print(f"ok: {name:<20} {detail}")                         # name padded so the receipt lines up

# 1. families_equal -- the three TOML files carry one vocabulary
first = families_lists[PROFILE]                               # the profile's list is the reference
for path, lst in families_lists.items():                      # each toml file's list
    if lst != first:                                          # order matters too
        sys.exit(f"families differ: {path} has {lst}, {PROFILE} has {first}")
passed("families_equal", f"{len(first)} families in 3 files")

# 2. probe_counts -- the 240 is exactly 240; the probe rows are at most 5
if n_probe_false != 240:                                      # the corpus count
    sys.exit(f"probe=false rows: {n_probe_false}, expected 240")
if n_probe_true > 5:                                          # the probe cap
    sys.exit(f"probe=true rows: {n_probe_true}, expected <= 5")
passed("probe_counts", f"{n_probe_false} / {n_probe_true}")

# 3. fidb_level -- every own row was scored against the FIDB of its own level
for r in ours:                                                # each own-detector row
    m = manifest.get(r["binary_id"])                          # its manifest row
    if m is None:                                             # a results row with no binary behind it
        sys.exit(f"{r['binary_id']}: own row not in {MANIFEST}")
    level = "O2" if m["probe"] or m["split"] == "heldout" else m["lib_opt"]   # probe and held-out -> O2 (v12, v14); else the row's level
    if not r["fidb"].endswith(":" + level):                   # the record string ends in the level
        sys.exit(f"{r['binary_id']}: fidb {r['fidb']!r} does not end in {level}")
passed("fidb_level", f"{len(ours)} own rows")

# 4. one_own_row_each -- one own row per binary, and no (binary_id, tool) pair twice
own_ids = [r["binary_id"] for r in ours]                      # the ids the own detector wrote
if set(own_ids) != set(manifest):                             # must be exactly the manifest's ids
    missing = sorted(set(manifest) - set(own_ids))            # binaries with no own row
    extra   = sorted(set(own_ids) - set(manifest))            # own rows with no binary
    sys.exit(f"own rows != manifest: missing {missing[:5]}, extra {extra[:5]}")
pairs = [(r["binary_id"], r["tool"]) for r in results_rows]   # every (binary, tool) pair in the results file
if len(set(pairs)) != len(pairs):                             # a repeated pair would double-count a cell
    sys.exit(f"duplicate (binary_id, tool) pair in {RESULTS}")
passed("one_own_row_each", f"{len(own_ids)} own ids; {len(pairs)} distinct pairs")

# 5. own_vocabulary -- every own row speaks only the contract's words
n_claims = 0                                                  # claims checked
for r in ours:                                                # each own-detector row
    if r["status"] not in STATUSES:                           # one of the three outcomes
        sys.exit(f"{r['binary_id']}: status {r['status']!r}")
    for c in r["detected"]:                                   # each claim on the row
        n_claims += 1                                         # count it
        if c["family"] not in families:                       # a family outside the vocabulary
            sys.exit(f"{r['binary_id']}: family {c['family']!r}")
        for s in c["signals"]:                                # each signal on the claim
            prefix = s.split(":", 1)[0]                       # the text before the first colon
            if prefix not in PREFIXES:                        # a channel the contract does not name
                sys.exit(f"{r['binary_id']}: signal prefix {prefix!r} in {s!r}")
passed("own_vocabulary", f"{n_claims} claims over {len(ours)} rows")

own_by_id = {r["binary_id"]: r for r in ours}                 # binary_id -> own row (assert 4 proved one each)
qed_by_id = {r["binary_id"]: r for r in qed}                  # binary_id -> QED row
fc_by_id  = {r["binary_id"]: r for r in findcrypt}            # binary_id -> findcrypt row
corpus    = [m for m in manifest.values() if not m["probe"]]  # the 240 rows every table is over

def reach_labels(claim):
    """The claim's reachability labels, with every reachable:<host> reduced to main / other."""
    out = set()                                               # the labels
    for s in claim["signals"]:                                # each signal on the claim
        if not s.startswith("reachability:"):                 # only the reachability channel
            continue                                          # next signal
        label = s.split(":", 1)[1]                            # drop the channel prefix: reachable:main, blocked_indirect, ...
        if label.startswith("reachable:"):                    # a hosted label
            host = label.split(":", 1)[1]                     # the host name
            label = "reachable:main" if host == "main" else "reachable:other"   # the scoring rule reads only this (ruling 47)
        out.add(label)                                        # keep it
    return out                                                # the class-reduced set

# 6. twin_host_classes -- a stripped static row and its twin carry the same reachability labels, read by class
# Collect-then-stop: every difference is printed; a listed exception is a finding, any other difference stops (ruling 72).
n_pairs = 0                                                   # pairs compared
mismatches = []                                               # unlisted differences -- these stop the run
known = []                                                    # listed exceptions -- printed, never a stop
for bid, tw in twin.items():                                  # each stripped row and its unstripped twin
    if manifest[bid]["linkage"] != "static":                  # the 60 static pairs; dynamic rows carry no library code
        continue                                              # next pair
    a = {c["family"]: reach_labels(c) for c in own_by_id[bid]["detected"]}   # stripped row: family -> labels
    b = {c["family"]: reach_labels(c) for c in own_by_id[tw]["detected"]}    # unstripped twin: family -> labels
    for fam in sorted(set(a) | set(b)):                       # every family either row claims
        if a.get(fam) == b.get(fam):                          # the class-reduced sets agree
            continue                                          # next family
        only_stripped   = sorted((a.get(fam) or set()) - (b.get(fam) or set()))   # labels the stripped row has and the twin lacks
        only_unstripped = sorted((b.get(fam) or set()) - (a.get(fam) or set()))   # labels the twin has and the stripped row lacks
        line = f"{bid} vs {tw} [{fam}]: stripped-only {only_stripped}, unstripped-only {only_unstripped}"
        (known if (bid, fam) in KNOWN_TWIN_EXCEPTIONS else mismatches).append(line)   # file it by whether ruling 72 lists it
    n_pairs += 1                                              # count the pair whether or not it matched
for line in known:                                            # each listed exception
    print(f"   finding: known twin exception (ruling 72): {line}")   # printed, never a stop
for line in mismatches:                                       # each unlisted difference
    print(f"   mismatch: {line}")
if mismatches:                                                # any unlisted difference is a stop
    sys.exit(f"twin_host_classes: {len(mismatches)} unlisted differences over {n_pairs} static pairs")
passed("twin_host_classes", f"{n_pairs} static pairs; {len(known)} known exceptions")

# 7. c1_c5_identity -- a held-out dynamic row's claims are its dev twin's claims, byte for byte
differing = []                                                # pairs whose detected lists differ
for bid, tw in dev_twin.items():                              # each held-out C1/C5 row and its dev twin
    if own_by_id[bid]["detected"] != own_by_id[tw]["detected"]:   # compared whole, in order
        differing.append(f"{bid} vs {tw}")                    # record it, keep going
for line in differing:                                        # print every one
    print(f"   mismatch: detected differs: {line}")
if differing:                                                 # any difference is a stop
    sys.exit(f"c1_c5_identity: {len(differing)} of {len(dev_twin)} pairs differ")
passed("c1_c5_identity", f"{len(dev_twin)} pairs")

# 8. host_list -- every reachable host is main, a measured class, or a placeholder resolved from the twin; never a stop
tally = Counter()                                             # host -> how many claims name it
findings = {}                                                 # (binary_id, host) -> one printed line each
for r in ours:                                                # each own-detector row
    for c in r["detected"]:                                   # each claim
        for h in hosts_of(c):                                 # each host the claim names
            tally[h] += 1                                     # count it
            if h in KNOWN_HOSTS or h.startswith(KNOWN_HOST_PREFIXES):   # a known class
                continue                                      # next host
            key = (r["binary_id"], h)                         # one line per row and host
            if key in findings:                               # already recorded
                continue                                      # next host
            if PLACEHOLDER.match(h) and r["binary_id"] in twin:   # a placeholder on a stripped row
                tw_row = own_by_id[twin[r["binary_id"]]]      # the unstripped twin's row
                tw_claim = next((d for d in tw_row["detected"] if d["family"] == c["family"]), None)   # the twin's claim for this family
                stand_in = sorted(hosts_of(tw_claim) - hosts_of(c)) if tw_claim else []   # the twin's hosts this row lacks
                findings[key] = f"placeholder {h} on {r['binary_id']} ({c['family']}): twin names {stand_in}"
            else:                                             # a host outside every class
                findings[key] = f"unknown host {h!r} on {r['binary_id']} ({c['family']})"
for h, n in sorted(tally.items(), key=lambda x: (-x[1], x[0])):   # the tally, most-named first
    print(f"   host {n:5d}  {h}")                             # printed so the log can quote it
for line in findings.values():                                # each finding
    print(f"   finding: {line}")                              # printed, never a stop (ruling 65)
passed("host_list", f"{len(tally)} distinct hosts; {len(findings)} findings")

# 9. qed_apis_twins -- a traced held-out row's imported APIs are its dev twin's
n_traced = 0                                                  # traced pairs compared
differing = []                                                # pairs whose qed_apis sets differ
for bid, tw in dev_twin.items():                              # each held-out C1/C5 row and its dev twin
    q, qt = qed_by_id.get(bid), qed_by_id.get(tw)             # the two QED rows
    if q is None or qt is None:                               # a dynamic row with no QED row
        sys.exit(f"{bid} or {tw}: no QED row")
    if q["qed_phase"] != 3:                                   # only the rows that reached the trace
        continue                                              # next pair
    n_traced += 1                                             # count it
    if set(q["qed_apis"]) != set(qt["qed_apis"]):             # the stable phase-2 set
        differing.append(f"{bid} {sorted(q['qed_apis'])} vs {tw} {sorted(qt['qed_apis'])}")   # record both sets
for line in differing:                                        # print every one
    print(f"   mismatch: qed_apis differ: {line}")
if differing:                                                 # any difference is a stop
    sys.exit(f"qed_apis_twins: {len(differing)} of {n_traced} traced pairs differ")
passed("qed_apis_twins", f"{n_traced} traced held-out pairs")

# 10. baseline_vocabulary -- every baseline row speaks the contract's words; every QED row's phase and trace agree
problems = []                                                 # one line per bad row
phase_counts = Counter()                                      # qed_phase -> rows
n_traces = 0                                                  # QED rows with a trace
for r in findcrypt + qed:                                     # every baseline row
    if r["status"] not in STATUSES:                           # one of the three outcomes
        problems.append(f"{r['binary_id']} ({r['tool']}): status {r['status']!r}")
for r in qed:                                                 # QED rows only
    ph = r.get("qed_phase")                                   # how far the run got
    if ph not in (1, 2, 3):                                   # the only phases that exist
        problems.append(f"{r['binary_id']}: qed_phase {ph!r}")
        continue                                              # next row
    phase_counts[ph] += 1                                     # tally it
    if r["qed_trace"]:                                        # a trace was written
        n_traces += 1                                         # count it
    if ph == 3 and not r["qed_trace"]:                        # reached phase 3 with nothing to show
        problems.append(f"{r['binary_id']}: qed_phase 3 but qed_trace empty")
    if ph < 3 and r["qed_trace"]:                             # a trace from a run that never reached phase 3
        problems.append(f"{r['binary_id']}: qed_phase {ph} but qed_trace non-empty")
for line in problems:                                         # print every one
    print(f"   mismatch: {line}")
if problems:                                                  # any is a stop
    sys.exit(f"baseline_vocabulary: {len(problems)} bad rows")
n_ok = sum(1 for r in findcrypt + qed if r["status"] == "ok")   # baseline rows that finished
passed("baseline_vocabulary", f"{n_ok} ok; phases {phase_counts[1]} / {phase_counts[2]} / {phase_counts[3]}; {n_traces} traces")

# 11. qed_library_pinned -- every QED row resolved its library under its own build path, or none at all
problems = []                                                 # one line per bad row
counts = Counter()                                            # field -> set / null tallies
for r in qed:                                                 # every QED row
    m = manifest[r["binary_id"]]                              # its manifest row
    expect = f"corpus/lib/openssl-{m['library_build_id']}/"   # the only prefix a resolved path may have
    must_be_null = m["linkage"] == "static" or m["program"] == "negative_nocrypto"   # no libcrypto is NEEDED on these
    for field in ("ldd_libcrypto", "cryptolib"):              # the two paths the driver recorded
        val = r.get(field)                                    # the path, or None
        if val is None:                                       # nothing resolved
            counts[field + " null"] += 1                      # tally it
            continue                                          # next field
        counts[field + " set"] += 1                           # tally it
        if must_be_null:                                      # a path where none should exist
            problems.append(f"{r['binary_id']}: {field} set on a row with no NEEDED libcrypto: {val}")
        elif not val.startswith(expect):                      # resolved somewhere else -- the pin failed
            problems.append(f"{r['binary_id']}: {field} {val!r} not under {expect}")
for line in problems:                                         # print every one
    print(f"   mismatch: {line}")
if problems:                                                  # any is a stop
    sys.exit(f"qed_library_pinned: {len(problems)} bad rows")
passed("qed_library_pinned", f"ldd_libcrypto {counts['ldd_libcrypto set']} set / {counts['ldd_libcrypto null']} null; "
                             f"cryptolib {counts['cryptolib set']} set / {counts['cryptolib null']} null")

# 12. dynamic_row_evidence -- on a dynamic row the detector's evidence is the program's own bytes: banner and reachability only
problems = []                                                 # one line per bad signal
n_dynamic = 0                                                 # dynamic own rows checked
n_with_claims = 0                                             # of those, rows carrying at least one claim
for r in ours:                                                # every own row
    if manifest[r["binary_id"]]["linkage"] != "dynamic":      # static rows carry the library and may fire anything
        continue                                              # next row
    n_dynamic += 1                                            # count it
    if r["detected"]:                                         # the negative's dynamic rows carry no claim
        n_with_claims += 1                                    # count it
    for c in r["detected"]:                                   # each claim
        for s in c["signals"]:                                # each signal
            prefix = s.split(":", 1)[0]                       # the channel
            if prefix not in DYNAMIC_PREFIXES:                # constants or function_id on a row with no library code
                problems.append(f"{r['binary_id']} ({c['family']}): {s}")
for line in problems:                                         # print every one
    print(f"   mismatch: {line}")
if problems:                                                  # any is a stop
    sys.exit(f"dynamic_row_evidence: {len(problems)} bad signals")
passed("dynamic_row_evidence", f"{n_dynamic} dynamic rows; {n_with_claims} with claims")

def claim_for(binary_id, family):
    """The one claim for a family on a binary's own row, or None if the row has no such claim."""
    row = own_by_id[binary_id]                                # the own-detector results row
    return next((d for d in row["detected"] if d["family"] == family), None)   # first claim with that family

def request_families(request):
    """The families a request string names under the profile's banner rows (case-insensitive, whole string)."""
    out = set()                                               # the families
    for pat, fams in BANNER_RULES:                            # each compiled banner row
        if pat.match(request):                                # the request is one of this row's names
            out.update(fams)                                  # its families count
    return out                                                # union over every matching row

def is_programs(claim):
    """Ruling 63: is this family the program's? Reached from main itself, or through its own request's implementation."""
    if "reachability:reachable:main" in claim["signals"]:     # an instruction in main uses the evidence
        return True                                           # the program's
    req = {s.split(":", 2)[2] for s in claim["signals"] if s.startswith("reachability:reachable_dispatch:")}   # every request this claim's evidence was reached through
    return any(claim["family"] in request_families(q) for q in req)   # one of them is this family's own name

# Known rows, one line each: verdict beside the expected value
tests = [                                                     # (binary_id, family, expected)
    ("3.5.8-O2__tdes_cbc__C8", "TDEA", True),                 # own request DES-EDE3-CBC -> TDEA
    ("3.5.8-O2__tdes_cbc__C8", "DES",  False),                # same evidence, DES-EDE3-CBC is not a DES name
    ("3.5.8-O2__dh_agree__C7", "RSA",  False),                # RSA reached only through the DH request (the RSAZ helpers, v20)
]
for bid, fam, want in tests:                                  # each known row
    c = claim_for(bid, fam)                                   # the claim under test
    got = is_programs(c) if c else None                       # its verdict, or None if the claim is absent
    if got != want:
        sys.exit(f"is_programs: {bid} [{fam}] got {got}, expected {want}")
passed("is_programs", f"{len(tests)} known rows")

# ---- Scoring (ruling 63): score_claim, score_row, guard ----------------------------------------

def score_claim(claim, truth, linked):
    """Ruling 63, steps 2-3: one claim -> tp / incidental / unattributed / fp."""
    programs = is_programs(claim)                             # does the program itself use this family?
    in_truth = claim["family"] in truth                       # does the manifest say the program uses it?
    in_linked = claim["family"] in linked                     # is it library code linked in but never reached?

    if programs and in_truth:                                 # the program's and used: a true positive
        score = "tp"
    elif not programs and in_linked:                          # not the program's, but linked in: correct about the file, not the program
        score = "incidental"
    elif not programs and in_truth:                           # used, but reachability could not tie it to the program: a miss at the row level
        score = "unattributed"
    else:                                                     # claimed as the program's and not used, or neither used nor linked: a false positive
        score = "fp"
    return score                                              # one of the four strings; also the key in score_row's dict

def score_row(r, m):
    """One own row -> six family lists: the four claim verdicts, plus fn and its unattributed subset."""
    out = {"tp": [], "incidental": [], "fp": [], "unattributed": [], "fn": [], "fn_unattributed": []}   # verdict -> families; fn filled in the second pass
    truth = {t["family"] for t in m["truth"]}                 # the families the program uses (manifest truth is a list of dicts)
    linked = set(m["linked_not_reachable"] or [])             # families linked in but never reached; None on dynamic rows -> empty (a list of strings)

    for claim in r["detected"]:                               # first pass: score each claim
        verdict = score_claim(claim, truth, linked)           # one of the four verdicts
        out[verdict].append(claim["family"])                  # file the family under it

    for family in sorted(truth):                              # second pass: every used family must have a tp (sorted: deterministic output)
        if family not in out["tp"]:                           # no tp claim covered it
            out["fn"].append(family)                          # a false negative (the doc's "miss")
            if family in out["unattributed"]:                 # evidence was found but could not be attributed
                out["fn_unattributed"].append(family)         # the fn whose cause is reachability, not a silent channel
    return out                                                # the row's scorecard

tests = [                                                     # (binary_id, expected lists); a key left out means "expect none"
    ("3.5.8-O2__rsa_sign_pss__C8", {"tp": {"RSA", "SHA-2"}, "incidental": {"ECC-P256", "DH", "AES", "DES", "TDEA"}}),   # static: RSA and SHA-2 used; the other five linked, never reached
    ("3.5.8-O2__negative_nocrypto__C8", { }),                 # the negative claims nothing and uses nothing
    ("3.5.8-O0__composite_tls__C1", { "tp": {"ECC-P256", "AES", "SHA-2"} }),   # dynamic: only the three used families can be claimed
]
for bid, want in tests:                                       # each known row
    got = score_row(own_by_id[bid], manifest[bid])            # score it
    for key in ("tp", "incidental", "fp", "unattributed", "fn", "fn_unattributed"):   # every list, listed or not
        if set(got[key]) != set(want.get(key, set())):        # compared as sets: claim order is the detector's, not the rule's
            sys.exit(f"score_row: {bid} [{key}] got {sorted(got[key])}, expected {sorted(want.get(key, set()))}")
passed("score_row", f"{len(tests)} known rows")

def map_findcrypt(reported):
    """Ruling 62: one findcrypt row's rule names -> (the families they mean, how many names meant nothing)."""
    families = set()                        # the families the row's rules name, as a union
    dropped = 0                             # names the map does not know: counted, never scored

    for name in reported:                   # the row's fired rule names, already sorted by the driver
        hit = False                         # did any pattern know this name?
        for pattern, fams in FINDCRYPT_MAP: # the five ruling-62 entries
            if pattern.match(name):         # the name starts the way this pattern says
                families.update(fams)       # union: a name may mean two families (DES_Long -> DES and TDEA)
                hit = True                  # known
        if not hit:                         # no pattern knew this name
            dropped += 1                    # out of vocabulary: counted, never a false positive
    return (families, dropped)              # the set and the count

def score_findcrypt_row(fc_row, m):
    """One findcrypt row -> four family lists plus the dropped count. Like score_row, but no is_programs test: findcrypt has no reachability (§2.2 step 3)."""
    out = {"tp": [], "incidental": [], "fp": [], "fn": [], "dropped": 0}   # verdict -> families; fn filled in the second pass; dropped is a number
    truth = {t["family"] for t in m["truth"]}                              # the families the program uses (manifest truth is a list of dicts)
    linked = set(m["linked_not_reachable"] or [])                          # families linked in but never reached; [] on the negative's static rows
    mapped, dropped = map_findcrypt(fc_row["reported"])                    # what findcrypt's rules mean, and how many meant nothing

    for family in sorted(mapped):             # first pass: score what findcrypt said (sorted: deterministic output)
        if family in truth:                   # used by the program
            out["tp"].append(family)          # a true positive
        elif family in linked:                # in the image, never reached
            out["incidental"].append(family)  # correct about the file, not the program
        else:                                 # not in the file at all
            out["fp"].append(family)          # a false positive

    for family in sorted(truth):              # second pass: every used family must have a tp
        if family not in out["tp"]:           # no rule covered it
            out["fn"].append(family)          # a false negative: no rule for it, or the rule was silent
    out["dropped"] = dropped                  # the out-of-vocabulary count, carried beside the cell
    return out                                # the row's scorecard

# Known rows, one line each (ruling 62): the scored lists and the dropped count beside the expected values
tests = [                                                                                                      # (binary_id, expected lists, expected drop)
    ("3.5.8-O2__rsa_sign_pss__C7", {"tp": {"SHA-2"}, "incidental": {"AES", "DES", "TDEA"}, "fn": {"RSA"}}, 9), # unstripped: OpenSSL_DSA reads .symtab and is the ninth drop
    ("3.5.8-O2__rsa_sign_pss__C8", {"tp": {"SHA-2"}, "incidental": {"AES", "DES", "TDEA"}, "fn": {"RSA"}}, 8), # stripped twin: OpenSSL_DSA silent, one fewer drop
    ("3.5.8-O2__negative_nocrypto__C7", { }, 1),                                                               # nothing maps; CRC32_poly_Constant is the one drop
]
for bid, want, want_dropped in tests:                                                                                        # each known row
    got = score_findcrypt_row(fc_by_id[bid], manifest[bid])                                                                  # score it
    for key in ("tp", "incidental", "fp", "fn"):                                                                             # every list, listed or not
        if set(got[key]) != want.get(key, set()):                                                                            # compared as sets; a key left out means "expect none"
            sys.exit(f"score_findcrypt_row: {bid} [{key}] got {sorted(got[key])}, expected {sorted(want.get(key, set()))}")
    if got["dropped"] != want_dropped:                                                                                       # the count must match exactly
        sys.exit(f"score_findcrypt_row: {bid} [dropped] got {got['dropped']}, expected {want_dropped}")
passed("score_findcrypt_row", f"{len(tests)} known rows")

def truth_any_qv(m):
    """Ruling 61: does this program use a Shor-broken family? QED's per-binary ground truth."""
    truth = {t["family"] for t in m["truth"]}   # manifest truth is a list of dicts
    return bool(truth & QV_FAMILIES)            # True when a QV family is in truth

# Guard (ruling 61): the eight asymmetric programs and no other
qv_programs = {m["program"] for m in manifest.values() if not m["probe"] and truth_any_qv(m)}   # the 240 rows; a program is in or out whatever its configuration
expected = {"rsa_sign_pss", "rsa_encrypt_oaep", "rsa_keygen", "ecdsa_sign", "ecdh_agree", "dh_agree", "dhparam_gen", "composite_tls"}   # typed here only: a guard's known answer
if qv_programs != expected:                                                                     # compared as sets
    sys.exit(f"truth_any_qv: programs {sorted(qv_programs)}, expected {sorted(expected)}")
n_qv_rows = sum(1 for m in manifest.values() if not m["probe"] and truth_any_qv(m))             # the QV rows over the 240: 8 programs x 16 configurations
n_programs = len({m["program"] for m in manifest.values() if not m["probe"]})                   # distinct programs over the 240: 15, derived
passed("truth_any_qv", f"{len(qv_programs)} of {n_programs} programs; {n_qv_rows} of {n_probe_false} rows")

def qed_outcome(row):
    """Ruling 69: one QED row -> trace / no_trace / crashed / not_attempted."""
    if row["status"] != "ok":   # a timeout, a kill, a Python error, or never run
        return row["status"]    # crashed or not_attempted, as the driver wrote it
    if row["qed_trace"]:        # phase 3 reached and a path from main written
        return "trace"          # the cell Table 1 reads: a trace exists
    return "no_trace"           # ran and found nothing: stopped at phase 1 or 2, a measured zero

# Guard (ruling 69): the four counts over the 240 non-probe QED rows
outcomes = Counter()                                                                             # outcome -> rows
for r in qed:                                                                                    # every QED row
    if manifest[r["binary_id"]]["probe"]:                                                        # none exist for QED; the habit is the point
        continue                                                                                 # next row
    outcomes[qed_outcome(r)] += 1                                                                # tally it
if outcomes["trace"] != n_traces or outcomes["crashed"] != 0 or outcomes["not_attempted"] != 0:  # the three pinned counts; no_trace is what remains
    sys.exit(f"qed_outcome: {dict(outcomes)}, expected trace {n_traces}, crashed 0, not_attempted 0")
passed("qed_outcome", f"{outcomes['trace']} trace / {outcomes['no_trace']} no_trace / {outcomes['crashed']} crashed / {outcomes['not_attempted']} not_attempted")

def denominator(split, config, family):
    """The d in n/d: how many programs in this split and configuration use this family."""
    count = 0                                                 # programs found so far
    for m in corpus:                                          # the 240 rows; probes already out
        if m["split"] == split and m["config"] == config and family in {t["family"] for t in m["truth"]}:   # right group, and the family is in truth
            count += 1                                        # one more program uses it
    return count                                              # the denominator

def qv_denominator(split, config):
    """QED's d: how many binaries in this split and configuration use any Shor-broken family."""
    count = 0                                                 # binaries found so far
    for m in corpus:                                          # the 240 rows; probes already out
        if m["split"] == split and m["config"] == config and truth_any_qv(m):   # right group, and RSA, ECC-P256 or DH is in truth
            count += 1                                        # one more QV binary
    return count                                              # the denominator

# Guard: the same fifteen programs sit in every configuration, so every configuration gives one answer
expected = {"SHA-2": 6, "RSA": 3, "ECC-P256": 3, "AES": 3, "DH": 2, "DES": 1, "TDEA": 1}   # typed here only: a guard's known answer
configs = sorted({(m["split"], m["config"]) for m in corpus})                              # the 16 (split, config) pairs, derived; sorted so a failure names the same one every run
for split, config in configs:                                 # each of the 16 pairs
    got = {fam: denominator(split, config, fam) for fam in families}   # family -> d for this pair
    if got != expected:                                       # any family off is a stop
        sys.exit(f"denominator: {split} {config} got {got}, expected {expected}")
    qv = qv_denominator(split, config)                        # QED's d for this pair
    if qv != 8:                                               # the eight asymmetric programs
        sys.exit(f"qv_denominator: {split} {config} got {qv}, expected 8")
passed("denominator", f"{len(configs)} configurations; {sum(expected.values())} pairs, 8 QV each")   # the receipt line

# ---- Score once, read many: every table reads these two dicts; no table calls a scorer ----------

scores = {}                                                   # binary_id -> own-detector scorecard
for m in sorted(corpus, key=lambda x: x["binary_id"]):        # the 240 rows, in id order
    scores[m["binary_id"]] = score_row(own_by_id[m["binary_id"]], m)   # score it once, keep it

fc_scores = {}                                                # binary_id -> findcrypt scorecard
for bid in sorted(fc_by_id):                                  # the findcrypt rows, in id order
    fc_scores[bid] = score_findcrypt_row(fc_by_id[bid], manifest[bid])   # score it once, keep it

# Guard 1: every corpus row is scored, and nothing else (no probe row)
corpus_ids = {m["binary_id"] for m in corpus}                 # the 240 ids
if set(scores) != corpus_ids:                                 # compared as sets
    sys.exit(f"scores: {len(scores)} rows scored, {len(corpus_ids)} in corpus")

# Guard 2: findcrypt ran on exactly the static corpus rows
static_ids = {m["binary_id"] for m in corpus if m["linkage"] == "static"}   # read from the manifest, never typed
if set(fc_scores) != static_ids:                              # compared as sets
    missing = sorted(static_ids - set(fc_scores))             # static rows with no findcrypt row
    extra   = sorted(set(fc_scores) - static_ids)             # findcrypt rows that are not static corpus rows
    sys.exit(f"fc_scores: missing {missing[:5]}, extra {extra[:5]}")

# Guard 3: the findcrypt totals equal the logged tally (6 Nov log §2.3)
fc_totals = Counter()                                         # verdict -> total over all findcrypt rows
for s in fc_scores.values():                                  # each findcrypt scorecard
    for key in ("tp", "incidental", "fp", "fn"):              # the four family lists
        fc_totals[key] += len(s[key])                         # count the families in it
    fc_totals["dropped"] += s["dropped"]                      # already a number: add it
expected = {"tp": 88, "incidental": 360, "fp": 0, "fn": 64, "dropped": 960}   # typed here only: a guard's known answer
got = {key: fc_totals[key] for key in expected}               # the same five keys, as measured
if got != expected:                                           # any total off is a stop
    sys.exit(f"fc_scores: totals {got}, expected {expected}")

# The own detector's totals: printed for the log, not yet a guard
own_totals = Counter()                                        # verdict -> total over the 240 rows
for s in scores.values():                                     # each own scorecard
    for key in ("tp", "incidental", "fp", "unattributed", "fn"):   # the five lists the tables read
        own_totals[key] += len(s[key])                        # count the families in it

passed("scores", f"{len(scores)} rows: tp {own_totals['tp']} incidental {own_totals['incidental']} fp {own_totals['fp']} "
                 f"unattributed {own_totals['unattributed']} fn {own_totals['fn']}")
passed("fc_scores", f"{len(fc_scores)} rows: tp {fc_totals['tp']} incidental {fc_totals['incidental']} fp {fc_totals['fp']} "
                    f"fn {fc_totals['fn']} dropped {fc_totals['dropped']}")

# ---- Table plumbing: one order, one way to pick rows, one way to write a cell ------------------

unknown = sorted({m["config"] for m in corpus} - set(CONFIGS))   # configs in the corpus that CONFIGS does not list
if unknown:                                                   # a new or misspelled config would vanish from a table
    sys.exit(f"CONFIGS: corpus has {unknown}, not in the list")
if set(CONFIGS) != set(CONFIG_LABELS):                        # every config needs a heading, and no heading is spare
    sys.exit("CONFIG_LABELS: keys differ from CONFIGS")

def rows_in(split, config):
    """The corpus rows of one split and configuration, in binary_id order."""
    rows = [m for m in corpus if m["split"] == split and m["config"] == config]   # the group's rows
    return sorted(rows, key=lambda x: x["binary_id"])         # fixed order: two runs give one file

def configs_of(split):
    """The configurations a split has, in table order."""
    return [c for c in CONFIGS if rows_in(split, c)]          # dev: all twelve; heldout: C1, C5, C7, C8

def linkage_of(split, config):
    """static or dynamic for one group, read from its rows."""
    kinds = sorted({m["linkage"] for m in rows_in(split, config)})   # the linkage values seen in the group
    if len(kinds) != 1:                                       # a group must be all static or all dynamic
        sys.exit(f"linkage_of: {split} {config} has {kinds}")
    return kinds[0]                                           # the one value

def cell(n, d):
    """One table cell as n/d."""
    if d == 0:                                                # no cell that reaches here may divide by nothing
        sys.exit(f"cell: zero denominator (n = {n})")
    return f"{n}/{d}"                                         # never a bare percentage

def empty_cell(n, d):
    """A cell with nothing to count, written 0/0. Stops unless both numbers are zero."""
    if n != 0 or d != 0:                                      # a real fraction must go through cell()
        sys.exit(f"empty_cell: got {n}/{d}, expected 0/0")
    return f"{n}/{d}"                                         # 0/0: measured, nothing to count

out_lines = []                                                # every table's markdown lines, in table order; written once at the end

# Guard: every group is the same size, and the groups are the whole corpus
group_sizes = {}                                              # (split, config) -> how many rows
linkages = Counter()                                          # static / dynamic -> how many groups
for s in sorted({m["split"] for m in corpus}):                # each split, in a fixed order
    for c in configs_of(s):                                   # each of its configurations
        group_sizes[(s, c)] = len(rows_in(s, c))              # count the group
        linkages[linkage_of(s, c)] += 1                       # and check it is one linkage
sizes = sorted(set(group_sizes.values()))                     # the distinct group sizes
if len(sizes) != 1 or sum(group_sizes.values()) != len(corpus):   # one size, and nothing missed or doubled
    sys.exit(f"groups: sizes {sizes}, total {sum(group_sizes.values())} of {len(corpus)}")
passed("groups", f"{len(group_sizes)} groups of {sizes[0]} rows; {sum(group_sizes.values())} rows; "
                 f"{linkages['static']} static / {linkages['dynamic']} dynamic")

# ---- Tables 1 and 7: recall by tool x configuration (one pair of functions serves both) --------

def recall_counts(split, config):
    """One configuration's numbers for the three tools, as numbers, before any text."""
    rows = rows_in(split, config)                             # the group's 15 binaries
    d_pairs = sum(denominator(split, config, fam) for fam in families)   # possible (binary, family) pairs: 19
    ours_n = sum(len(scores[m["binary_id"]]["tp"]) for m in rows)        # pairs the own detector found
    qv_rows = [m for m in rows if truth_any_qv(m)]            # the binaries QED is scored on: RSA, ECC-P256 or DH in truth
    qed_n = sum(1 for m in qv_rows if qed_outcome(qed_by_id[m["binary_id"]]) == "trace")   # of those, how many QED traced
    qed_apis = sum(1 for m in qv_rows if qed_by_id[m["binary_id"]]["qed_apis"])            # of those, how many import a crypto API (phase 2, the stable figure)
    if linkage_of(split, config) == "static":                 # findcrypt was run on static binaries only
        fc = (sum(len(fc_scores[m["binary_id"]]["tp"]) for m in rows), d_pairs)   # pairs findcrypt found, over the same 19
    else:                                                     # dynamic: not run
        fc = None                                             # no value at all -- not a zero
    return {"ours": (ours_n, d_pairs),                        # n and d, per pair
            "qed": (qed_n, qv_denominator(split, config)),    # n and d, per binary
            "qed_apis": qed_apis,                             # the figure shown beside the QED cell
            "fc": fc}                                         # n and d, or None

def recall_table(title, split):
    """The recall table for one split, as markdown lines."""
    lines = [title, "",                                       # the heading and a blank line
             "| Config | Ours | QED | findcrypt-yara |",      # the column headers
             "|---|---|---|---|"]                             # the markdown separator
    for c in configs_of(split):                               # one row per configuration, in table order
        k = recall_counts(split, c)                           # the row's numbers
        ours_cell = cell(*k["ours"])                          # n/d over pairs
        qed_cell = f"{cell(*k['qed'])} (apis {k['qed_apis']})"   # n/d over QV binaries, phase-2 figure beside it
        fc_cell = cell(*k["fc"]) if k["fc"] is not None else DASH   # n/d on static, a dash on dynamic
        lines.append(f"| {CONFIG_LABELS[c]} | {ours_cell} | {qed_cell} | {fc_cell} |")   # the finished row
    lines += ["",                                             # a blank line under the table
              f"Legend: {DASH} = not run. Ours and findcrypt-yara: (binary, family) pairs found over pairs in truth. "
              "QED: binaries with a trace over binaries whose truth has RSA, ECC-P256 or DH; apis = those binaries that import a crypto API.",
              ""]                                             # and one after the legend
    return lines                                              # the caller collects them

# Table 1: the development split
table1 = recall_table("### Table 1 — Headline: detection rate by tool × configuration (OpenSSL 3.5, development split)", "dev")   # the lines
out_lines += table1                                           # collected for the file write

# Guard: Table 1 against the logged numbers (6 Nov log §8)
t1 = {c: recall_counts("dev", c) for c in configs_of("dev")}  # config -> the row's numbers
ours_n = sum(k["ours"][0] for k in t1.values())               # own pairs found, whole table
ours_d = sum(k["ours"][1] for k in t1.values())               # own pairs possible, whole table
qed_n = sum(k["qed"][0] for k in t1.values())                 # QED traces, whole table
fc_n = sum(k["fc"][0] for k in t1.values() if k["fc"] is not None)   # findcrypt pairs found, static rows
fc_d = sum(k["fc"][1] for k in t1.values() if k["fc"] is not None)   # findcrypt pairs possible, static rows
if ours_n != 228 or ours_d != 228:                            # typed here only: a guard's known answer (12 x 19)
    sys.exit(f"table1: Ours {ours_n}/{ours_d}, expected 228/228")
for c, k in t1.items():                                       # each configuration's row
    static = k["fc"] is not None                              # findcrypt has a value only on static rows
    want_qed = 0 if static else k["qed"][1]                   # QED: nothing on static, every QV binary on dynamic
    if k["qed"][0] != want_qed:                               # a guard's known answer, by linkage
        sys.exit(f"table1: QED {c} got {k['qed'][0]}, expected {want_qed}")
    if static and k["fc"][0] != 11:                           # typed here only: a guard's known answer
        sys.exit(f"table1: findcrypt {c} got {k['fc'][0]}, expected 11")
passed("table1", f"Ours {ours_n}/{ours_d}; QED {qed_n} traces; findcrypt {fc_n}/{fc_d}")

# ---- Table 2: per-family survival (own detector) -------------------------------------------------

def family_counts(split, config, family):
    """One family in one configuration: programs credited with it, over programs that use it."""
    rows = rows_in(split, config)                             # the group's 15 binaries
    n = sum(1 for m in rows if family in scores[m["binary_id"]]["tp"])   # binaries where the family is a true positive
    return (n, denominator(split, config, family))            # n and d

def family_table(title, split):
    """The family x configuration table for one split, as markdown lines."""
    cfgs = configs_of(split)                                  # the columns, in table order
    lines = [title, "",                                       # the heading and a blank line
             "| Family | d | " + " | ".join(cfgs) + " |",     # the column headers: C1 ... C12
             "|---|---|" + "---|" * len(cfgs)]                # the markdown separator
    for fam in families:                                      # one row per family, in the vocabulary's order
        ds = sorted({denominator(split, c, fam) for c in cfgs})   # the family's d in every configuration
        if len(ds) != 1:                                      # the d column shows one number, so there must be one
            sys.exit(f"family_table: {fam} has denominators {ds}")
        cells = [cell(*family_counts(split, c, fam)) for c in cfgs]   # the row's cells, as n/d
        lines.append(f"| {fam} | {ds[0]} | " + " | ".join(cells) + " |")   # the finished row
    lines += ["",                                             # a blank line under the table
              "Cell: programs where the family is a true positive, over programs whose truth has the family (d).",
              ""]                                             # and one after the note
    return lines                                              # the caller collects them

# Table 2: the development split
table2 = family_table("### Table 2 — Per-family survival (own detector; OpenSSL 3.5, development split)", "dev")   # the lines
out_lines += table2                                           # collected for the file write

# Guard: each column of Table 2 adds up to Table 1's Ours n for that configuration
n_cells = 0                                                   # cells checked
n_full = 0                                                    # cells where n equals d
for c in configs_of("dev"):                                   # each configuration's column
    column = [family_counts("dev", c, fam) for fam in families]   # the column's (n, d) pairs
    col_n = sum(n for n, d in column)                         # the column's total
    if col_n != t1[c]["ours"][0]:                             # the same data cut two ways must agree
        sys.exit(f"table2: {c} column sums to {col_n}, Table 1 has {t1[c]['ours'][0]}")
    n_cells += len(column)                                    # count the cells
    n_full += sum(1 for n, d in column if n == d)             # count the full ones
passed("table2", f"{len(families)} families x {len(configs_of('dev'))} configurations; columns sum to Table 1; {n_full} of {n_cells} cells full")

# ---- Table 3a: false positives and precision ----------------------------------------------------

def fp_counts(split, config):
    """One configuration's false positives and true positives for the three tools, plus findcrypt's drops."""
    rows = rows_in(split, config)                             # the group's 15 binaries, the negative included
    ours_tp = sum(len(scores[m["binary_id"]]["tp"]) for m in rows)   # own claims that are right
    ours_fp = sum(len(scores[m["binary_id"]]["fp"]) for m in rows)   # own claims that are wrong; incidentals are neither
    traced = [m for m in rows if qed_outcome(qed_by_id[m["binary_id"]]) == "trace"]   # binaries QED flagged
    qed_tp = sum(1 for m in traced if truth_any_qv(m))        # flagged, and truly quantum-vulnerable
    qed_fp = len(traced) - qed_tp                             # flagged, but no RSA, ECC-P256 or DH in truth
    if linkage_of(split, config) == "static":                 # findcrypt was run on static binaries only
        fc = (sum(len(fc_scores[m["binary_id"]]["fp"]) for m in rows),   # findcrypt families that are wrong
              sum(len(fc_scores[m["binary_id"]]["tp"]) for m in rows),   # findcrypt families that are right
              sum(fc_scores[m["binary_id"]]["dropped"] for m in rows))   # labels outside the vocabulary: counted, never scored
    else:                                                     # dynamic: not run
        fc = None                                             # no value at all
    return {"ours": (ours_fp, ours_tp), "qed": (qed_fp, qed_tp), "fc": fc}   # (fp, tp) per tool; findcrypt adds dropped

def precision_cell(fp, tp):
    """A Table 3a cell: the FP count, with precision as n/d in parentheses."""
    if tp + fp == 0:                                          # the tool claimed nothing here
        return f"{fp} ({empty_cell(tp, tp + fp)})"            # 0/0: it ran and claimed nothing
    return f"{fp} ({cell(tp, tp + fp)})"                      # right claims over all scored claims

def fp_table(title, split):
    """The false-positive table for one split, as markdown lines."""
    lines = [title, "",                                       # the heading and a blank line
             "| Config | Ours | QED | findcrypt-yara | findcrypt dropped |",   # the column headers
             "|---|---|---|---|---|"]                         # the markdown separator
    for c in configs_of(split):                               # one row per configuration, in table order
        k = fp_counts(split, c)                               # the row's numbers
        if k["fc"] is not None:                               # static: findcrypt has a cell and a drop count
            fc_cell, drop_cell = precision_cell(k["fc"][0], k["fc"][1]), str(k["fc"][2])   # FP with precision, and the drop count
        else:                                                 # dynamic: not run
            fc_cell, drop_cell = DASH, DASH                   # two dashes
        lines.append(f"| {CONFIG_LABELS[c]} | {precision_cell(*k['ours'])} | {precision_cell(*k['qed'])} | {fc_cell} | {drop_cell} |")   # the finished row
    lines += ["",                                             # a blank line under the table
              f"Cell: false positives, with precision in parentheses as true positives over (true + false positives); {DASH} = not run; 0/0 = the tool ran and made no claim, so there is no precision to take. "
              "Incidental detections are not false positives and are in neither number (Table 3b). "
              "Dropped: findcrypt labels outside the seven families, counted beside the cell and never scored. QED is scored per binary.",
              ""]                                             # and one after the note
    return lines                                              # the caller collects them

# Table 3a: the development split
table3a = fp_table("### Table 3a — False positives and precision (OpenSSL 3.5, development split)", "dev")   # the lines
out_lines += table3a                                          # collected for the file write

# Guard: no tool has a false positive on the development split (the logged expectation)
t3a = {c: fp_counts("dev", c) for c in configs_of("dev")}     # config -> the row's numbers
fp_ours = sum(k["ours"][0] for k in t3a.values())             # own false positives, whole table
fp_qed = sum(k["qed"][0] for k in t3a.values())               # QED false positives, whole table
fp_fc = sum(k["fc"][0] for k in t3a.values() if k["fc"] is not None)       # findcrypt false positives, static rows
dropped_fc = sum(k["fc"][2] for k in t3a.values() if k["fc"] is not None)  # findcrypt drops, static rows
if (fp_ours, fp_qed, fp_fc) != (0, 0, 0):                     # typed here only: a guard's known answer
    sys.exit(f"table3a: FP ours {fp_ours}, QED {fp_qed}, findcrypt {fp_fc}; expected 0, 0, 0")
passed("table3a", f"FP ours {fp_ours} / QED {fp_qed} / findcrypt {fp_fc}; findcrypt dropped {dropped_fc}")

# ---- Table 3b: incidental detection (static configurations) -------------------------------------

def incidental_counts(split, config):
    """One static configuration: incidental families for the two tools, over the programs that link OpenSSL."""
    all_rows = rows_in(split, config)                         # the group's 15 binaries
    rows = [m for m in all_rows if m["providers"]]            # the negative loads no provider and links no library: out (ruling 71)
    ours_n = sum(len(scores[m["binary_id"]]["incidental"]) for m in rows)     # own claims that are linked in but not used
    fc_n = sum(len(fc_scores[m["binary_id"]]["incidental"]) for m in rows)    # findcrypt families that are linked in but not used
    return {"rows": len(rows),                                # the mean's denominator
            "excluded": len(all_rows) - len(rows),            # how many binaries were left out
            "ours": ours_n, "fc": fc_n}                       # the two numerators

def mean_cell(n, d):
    """A Table 3b cell: the mean to two decimals, with its n/d in parentheses."""
    return f"{n / d:.2f} ({cell(n, d)})"                      # cell() stops on a zero denominator

def incidental_table(title, split):
    """The incidental table for one split's static configurations, as markdown lines."""
    lines = [title, "",                                       # the heading and a blank line
             "| Config | Ours | findcrypt-yara |",            # the column headers
             "|---|---|---|"]                                 # the markdown separator
    for c in configs_of(split):                               # each configuration, in table order
        if linkage_of(split, c) != "static":                  # dynamic: no library code in the image, so nothing incidental
            continue                                          # next configuration
        k = incidental_counts(split, c)                       # the row's numbers
        lines.append(f"| {CONFIG_LABELS[c]} | {mean_cell(k['ours'], k['rows'])} | {mean_cell(k['fc'], k['rows'])} |")   # the finished row
    lines += ["",                                             # a blank line under the table
              "Cell: mean per binary of families the tool reported that are linked into the image but not used by the program, "
              "with the count over the number of binaries in parentheses. Over the programs that link OpenSSL; the negative links nothing and is left out.",
              ""]                                             # and one after the note
    return lines                                              # the caller collects them

# Table 3b: the development split
table3b = incidental_table("### Table 3b — Incidental detection (static configurations; OpenSSL 3.5, development split)", "dev")   # the lines
out_lines += table3b                                          # collected for the file write

# Guard: one binary left out per configuration, and findcrypt's count is the logged one
static_cfgs = [c for c in configs_of("dev") if linkage_of("dev", c) == "static"]   # the table's rows
t3b = {c: incidental_counts("dev", c) for c in static_cfgs}   # config -> the row's numbers
for c, k in t3b.items():                                      # each static configuration
    if k["excluded"] != 1:                                    # only the negative may be left out
        sys.exit(f"table3b: {c} left out {k['excluded']} binaries, expected 1")
    if k["fc"] != 45:                                         # typed here only: a guard's known answer (360 over 8 configurations)
        sys.exit(f"table3b: findcrypt {c} got {k['fc']}, expected 45")
ours_inc = sorted({k["ours"] for k in t3b.values()})          # the distinct own counts across the rows
n_rows = sorted({k["rows"] for k in t3b.values()})            # the distinct denominators across the rows
passed("table3b", f"{len(t3b)} static configurations; {n_rows} programs each; incidental ours {ours_inc} / findcrypt [45]")

# ---- Table 4: which signal carried each family (own detector) -----------------------------------

TABLE4_COLUMNS = [("RSA", {"RSA"}), ("ECC", {"ECC-P256"}), ("DH", {"DH"}),            # column heading -> the families under it
                  ("AES", {"AES"}), ("SHA-2", {"SHA-2"}), ("DES/TDEA", {"DES", "TDEA"})]   # DES and TDEA share one column, as in the tables doc
SIGNAL_ROWS = [("constants",    "Constant / table scan"),                             # signal prefix -> row heading, from the tables doc
               ("function_id",  "Ghidra Function ID match"),
               ("banner",       "Identifying strings (program request names)"),
               ("reachability", "Reachability from `main`")]
if set().union(*(fams for _, fams in TABLE4_COLUMNS)) != set(families):   # every family sits under exactly some column
    sys.exit("TABLE4_COLUMNS: families differ from the vocabulary")
if {p for p, _ in SIGNAL_ROWS} != PREFIXES:                   # every channel has a row, and no row is spare
    sys.exit("SIGNAL_ROWS: prefixes differ from PREFIXES")

def tp_claims(rows, cards):
    """Every true-positive claim on the given rows, as the detector wrote it."""
    out = []                                                  # the claims
    for m in rows:                                            # each binary
        for fam in cards[m["binary_id"]]["tp"]:               # each family scored a true positive on it
            out.append(claim_for(m["binary_id"], fam))        # the claim itself, with its signals
    return out                                                # one claim per (binary, family) pair found

def signal_counts(claims, prefix, fams):
    """Of the claims in these families, how many carry at least one signal from this channel."""
    mine = [c for c in claims if c["family"] in fams]         # the column's claims
    n = sum(1 for c in mine if any(s.startswith(prefix + ":") for s in c["signals"]))   # those the channel fired on
    return (n, len(mine))                                     # n and d

def signal_cells(claims, prefix):
    """One signal's cells across the family columns."""
    out = []                                                  # the cells, in column order
    for _, fams in TABLE4_COLUMNS:                            # each family column
        n, d = signal_counts(claims, prefix, fams)            # the cell's numbers
        out.append(cell(n, d) if d else empty_cell(n, d))     # no true positive in this column: 0/0
    return out                                                # six cells

def signal_table(title, split):
    """Table 4 for one split: signal x family, then the same by linkage and symbols class."""
    heads = " | ".join(name for name, _ in TABLE4_COLUMNS)    # the six family headings
    rows = [m for m in corpus if m["split"] == split]         # the split's binaries
    claims = tp_claims(rows, scores)                          # every true-positive claim on them
    lines = [title, "",                                       # the heading and a blank line
             f"| Signal | {heads} |",                         # part 1 column headers
             "|---|" + "---|" * len(TABLE4_COLUMNS)]          # the markdown separator
    for prefix, label in SIGNAL_ROWS:                         # one row per channel
        lines.append(f"| {label} | " + " | ".join(signal_cells(claims, prefix)) + " |")   # the finished row
    lines += ["",                                             # a blank line under part 1
              "Cell: of the family's true-positive claims, how many carry a signal from this channel. Signals overlap, so a column does not sum to its total. "
              "The reachability row is full by construction: a claim is a true positive only when it carries a reachable label.",
              "",                                             # a blank line before part 2
              f"| Class | Signal | {heads} |",                # part 2 column headers
              "|---|---|" + "---|" * len(TABLE4_COLUMNS)]     # the markdown separator
    classes = sorted({(m["linkage"], m["stripped"]) for m in rows})   # the linkage x symbols classes, read from the manifest
    for linkage, stripped in classes:                         # dynamic before static, unstripped before stripped
        name = f"{linkage}-{'stripped' if stripped else 'unstripped'}"   # the class label
        sub = tp_claims([m for m in rows if m["linkage"] == linkage and m["stripped"] == stripped], scores)   # the class's claims
        for prefix, label in SIGNAL_ROWS:                     # one row per channel
            lines.append(f"| {name} | {label} | " + " | ".join(signal_cells(sub, prefix)) + " |")   # the finished row
    lines += ["",                                             # a blank line under part 2
              "The same cell, within each linkage and symbols class.",
              ""]                                             # and one after the note
    return lines                                              # the caller collects them

# Table 4, parts 1 and 2: the development split
table4 = signal_table("### Table 4 — Signal source attribution (own detector; OpenSSL 3.5, development split)", "dev")   # the lines
out_lines += table4                                           # collected for the file write

# Guard: Table 4's claims are Table 1's true positives, and the reachability row is full
dev_claims = tp_claims([m for m in corpus if m["split"] == "dev"], scores)   # every dev true-positive claim
t1_tp = sum(k["ours"][0] for k in t1.values())                # Table 1's own true positives
if len(dev_claims) != t1_tp:                                  # the same pairs, counted two ways
    sys.exit(f"table4: {len(dev_claims)} tp claims, Table 1 has {t1_tp}")
col_d = []                                                    # each column's denominator, for the receipt
for name, fams in TABLE4_COLUMNS:                             # each family column
    n, d = signal_counts(dev_claims, "reachability", fams)    # the reachability cell
    if n != d:                                                # a true positive with no reachability signal cannot exist
        sys.exit(f"table4: reachability {name} is {n}/{d}, expected full")
    col_d.append(d)                                           # keep the denominator
passed("table4", f"{len(dev_claims)} tp claims; d per column {col_d}; reachability row full")

# ---- Table 4, part 3: the two no-asm probe rows, each beside its dev twin ----------------------

probe_rows = sorted((m for m in manifest.values() if m["probe"]), key=lambda x: x["binary_id"])   # the five probe binaries: the only place they are read
probe_cards = {m["binary_id"]: score_row(own_by_id[m["binary_id"]], m) for m in probe_rows}       # scored here, by the same rule as the corpus

def dev_row_like(row):
    """The dev row with the same program, configuration and library level as the given row."""
    hits = [m for m in corpus if m["split"] == "dev" and m["program"] == row["program"]
            and m["config"] == row["config"] and m["lib_opt"] == row["lib_opt"]]   # found by fields, never by a typed id
    if len(hits) != 1:                                        # there must be exactly one
        sys.exit(f"{row['binary_id']}: {len(hits)} dev rows like it")
    return hits[0]                                            # that dev row, from the manifest

probe_claims = tp_claims(probe_rows, probe_cards)             # the probe binaries' true-positive claims
twin_claims = tp_claims([dev_row_like(p) for p in probe_rows], scores)   # the same programs' claims on the asm build

PROBE_ROWS = [("constants",   "`no-asm` probe — constant / table scan (vs dev C3 twin)"),             # signal prefix -> row heading, from the tables doc
              ("function_id", "`no-asm` probe — Function ID vs the -O2 FIDB (vs dev C3 twin)")]

table4p = [f"| Signal | {' | '.join(name for name, _ in TABLE4_COLUMNS)} |",   # the same six family columns
           "|---|" + "---|" * len(TABLE4_COLUMNS)]            # the markdown separator
for prefix, label in PROBE_ROWS:                              # one row per channel under test
    cells = []                                                # the row's cells
    for _, fams in TABLE4_COLUMNS:                            # each family column
        n, d = signal_counts(probe_claims, prefix, fams)      # the probe's numbers
        tn, td = signal_counts(twin_claims, prefix, fams)     # the twin's numbers
        if d:                                                 # a probe program uses this family
            cells.append(f"{cell(n, d)} (twin {cell(tn, td)})")   # the probe's n/d beside the twin's
        else:                                                 # no probe program uses it
            cells.append(f"{empty_cell(n, d)} (twin {empty_cell(tn, td)})")   # 0/0 on both builds
    table4p.append(f"| {label} | " + " | ".join(cells) + " |")   # the finished row
table4p += ["",                                               # a blank line under the table
            "Probe rows: the same cell over the five binaries built without assembly code, each beside the same programs on the assembly build. 0/0 = no probe program uses the family. "
            "The probe binaries were scored against the -O2 Function ID database; their twins against the database of their own level.",
            ""]                                               # and one after the note
out_lines += table4p                                          # collected for the file write

# Guard: the probe carries the families the tables doc says, and Function ID is silent on all of them
probe_d = [signal_counts(probe_claims, "function_id", fams)[1] for _, fams in TABLE4_COLUMNS]   # true-positive claims per column
probe_fid = [signal_counts(probe_claims, "function_id", fams)[0] for _, fams in TABLE4_COLUMNS] # of those, with a Function ID signal
if probe_d != [2, 0, 0, 2, 1, 1]:                             # typed here only: a guard's known answer (RSA 2, AES 2, SHA-2 1, TDEA 1)
    sys.exit(f"table4 probe: d per column {probe_d}, expected [2, 0, 0, 2, 1, 1]")
if any(probe_fid):                                            # the pre-registered result: no cross-level match on any family
    sys.exit(f"table4 probe: Function ID fired, per column {probe_fid}")
passed("table4_probe", f"{len(probe_rows)} probe rows; d per column {probe_d}; Function ID 0 on every family")

# ---- Table 7: the held-out split (OpenSSL 3.3.1) -------------------------------------------------

table7 = recall_table("### Table 7 — Held-out (OpenSSL 3.3.1; run once, after the detector freeze)", "heldout")   # the same function as Table 1
table7 += ["C1 on this split is a program built -O0 against a library built -O2. The C1 and C5 files are byte-identical to the development split's, "
           "so those two rows repeat Table 1; the version test is C7 and C8.",
           ""]                                                # the sentence that explains the two dynamic rows
out_lines += table7                                           # collected for the file write

# Guard: the held-out dynamic rows equal Table 1's, tool by tool
t7 = {c: recall_counts("heldout", c) for c in configs_of("heldout")}   # config -> the row's numbers
n_same = 0                                                    # dynamic configurations compared
for c, k in t7.items():                                       # each held-out configuration
    if k["fc"] is not None:                                   # static: a real 3.3.1 result, nothing to equal
        continue                                              # next configuration
    if (k["ours"], k["qed"], k["qed_apis"]) != (t1[c]["ours"], t1[c]["qed"], t1[c]["qed_apis"]):   # same files, so the same numbers
        sys.exit(f"table7: {c} differs from Table 1: {k} vs {t1[c]}")
    n_same += 1                                               # count it
h_n = sum(k["ours"][0] for k in t7.values())                  # own pairs found, whole table
h_d = sum(k["ours"][1] for k in t7.values())                  # own pairs possible, whole table
h_qed = sum(k["qed"][0] for k in t7.values())                 # QED traces, whole table
h_fc_n = sum(k["fc"][0] for k in t7.values() if k["fc"] is not None)   # findcrypt pairs found, static rows
h_fc_d = sum(k["fc"][1] for k in t7.values() if k["fc"] is not None)   # findcrypt pairs possible, static rows
passed("table7", f"Ours {h_n}/{h_d}; QED {h_qed} traces; findcrypt {h_fc_n}/{h_fc_d}; {n_same} dynamic configurations equal Table 1's")

# ---- Table 7, second part: Function ID names kept across the version change --------------------

def fid_names(binary_id, family):
    """How many distinct Function ID function names the row's claim for this family carries."""
    claim = claim_for(binary_id, family)                      # the claim, true positive or incidental
    if claim is None:                                         # the row does not claim the family
        return 0                                              # no names
    return len({s for s in claim["signals"] if s.startswith("function_id:")})   # distinct matched function names

def fid_kept(config, family):
    """Names on a held-out static row over names on the same program's dev row: one answer for every OpenSSL program."""
    pairs = set()                                             # the (held-out, dev) counts seen across programs
    for m in rows_in("heldout", config):                      # each held-out binary of the configuration
        if not m["providers"]:                                # the negative links no library
            continue                                          # next binary
        tw = dev_row_like(m)                                  # the dev row with the same program, configuration and library level
        pairs.add((fid_names(m["binary_id"], family), fid_names(tw["binary_id"], family)))   # this program's counts
    if len(pairs) != 1:                                       # the counts are the library's, so every program must agree
        sys.exit(f"fid_kept: {config} {family} differs across programs: {sorted(pairs)}")
    return sorted(pairs)[0]                                   # n (3.3.1) and d (3.5.8)

fid_cfgs = [c for c in configs_of("heldout") if linkage_of("heldout", c) == "static"]   # the version-transfer rows: C7, C8
table7b = ["| Family | " + " | ".join(fid_cfgs) + " |",        # the column headers
           "|---|" + "---|" * len(fid_cfgs)]                  # the markdown separator
for fam in families:                                          # one row per family
    cells = []                                                # the row's cells
    for c in fid_cfgs:                                        # each static held-out configuration
        n, d = fid_kept(c, fam)                               # names kept, names on the dev row
        cells.append(f"{cell(n, d)} ({100 * n / d:.0f} %)")   # n/d first, the percentage beside it
    table7b.append(f"| {fam} | " + " | ".join(cells) + " |")  # the finished row
table7b += ["",                                               # a blank line under the table
            "Function ID across the version change: distinct matched function names in the family's claim on the 3.3.1 row, "
            "over the same program's 3.5.8 row at the same configuration, both against the 3.5.8 -O2 database. "
            "The same for every program that links OpenSSL. A count of names, not of bookmarks; DES and TDEA share one core and read alike.",
            ""]                                               # and one after the note
out_lines += table7b                                          # collected for the file write
passed("table7_fid", "; ".join(f"{fam} {cell(*fid_kept(fid_cfgs[0], fam))}" for fam in families) + f" on {fid_cfgs[0]}")

# ---- Table 8: analysis cost ----------------------------------------------------------------------

def median(values):
    """The middle value of a list of numbers, or None for an empty list."""
    s = sorted(values)                                        # in order
    if not s:                                                 # nothing to take a median of
        return None                                           # the caller writes a dash
    mid = len(s) // 2                                         # the middle position
    return s[mid] if len(s) % 2 else (s[mid - 1] + s[mid]) / 2   # odd: the middle one; even: the mean of the middle two

def is_dev(r):
    """Is this results row for a development-split corpus binary?"""
    m = manifest[r["binary_id"]]                              # the binary's manifest row
    return m["split"] == "dev" and not m["probe"]             # probes are dev too, but not in the corpus

def time_cell(values):
    """A Table 8 time cell: median seconds, with the number of rows in parentheses."""
    med = median(values)                                      # the median, or None
    return DASH if med is None else f"{med:.1f} (n={len(values)})"   # no rows: a dash

def cost_line(label, rows, peak_keys):
    """One Table 8 line: median seconds by linkage, and the largest memory figure."""
    by = {"dynamic": [], "static": []}                        # linkage -> the rows' wall times
    for r in rows:                                            # each results row
        by[manifest[r["binary_id"]]["linkage"]].append(r["wall_s"])   # file its time under its linkage
    peaks = [r[k] for r in rows for k in peak_keys if k in r] # every memory figure the rows carry; a phase not reached has no key
    peak_cell = f"{max(peaks)} MB" if peaks else DASH         # a high-water mark, so the maximum is the honest number
    return f"| {label} | {time_cell(by['dynamic'])} | {time_cell(by['static'])} | {peak_cell} |"   # the finished line

def versions(rows):
    """The distinct tool_version values on a set of rows, as text."""
    return ", ".join(sorted({r["tool_version"] for r in rows}))   # read from the rows, never typed

ours_dev = [r for r in ours if is_dev(r)]                     # own rows, development split
ours_held = [r for r in ours if manifest[r["binary_id"]]["split"] == "heldout"]   # own rows, held-out split
qed_dev = [r for r in qed if is_dev(r)]                       # QED rows, development split
fc_dev = [r for r in findcrypt if is_dev(r)]                  # findcrypt rows, development split
qed_early = [r for r in qed_dev if r["qed_phase"] <= 2]       # QED runs that stopped before the trace
qed_p3 = [r for r in qed_dev if r["qed_phase"] == 3]          # QED runs that reached the angr trace
p3_all = [r["peak_rss_mb_phase3"] for r in qed if r["qed_phase"] == 3 and "peak_rss_mb_phase3" in r]   # phase-3 memory over every traced row, both splits

table8 = ["### Table 8 — Analysis cost", "",                  # the heading and a blank line
          "| Tool | Median s/binary (dynamic) | Median s/binary (static) | Peak RSS |",   # the column headers
          "|---|---|---|---|",                                # the markdown separator
          cost_line(f"Ours — held-out split, first analysis ({versions(ours_held)})", ours_held, ["peak_rss_mb"]),   # includes Ghidra's analysis
          cost_line(f"Ours — development split, re-extract from cached projects ({versions(ours_dev)})", ours_dev, ["peak_rss_mb"]),   # the channels only
          cost_line("QED (phases 1–2) — development split", qed_early, ["peak_rss_mb_phase1", "peak_rss_mb_phase2"]),   # runs that stopped early
          cost_line("QED (phase 3, angr) — development split", qed_p3, ["peak_rss_mb_phase3"]),   # runs that traced
          cost_line("findcrypt-yara — development split", fc_dev, ["peak_rss_mb"]),   # static rows only
          "",                                                 # a blank line under the table
          f"Median wall-clock seconds per binary, with the number of rows in parentheses; {DASH} = no such row. Peak RSS is the largest figure over the rows, a process high-water mark. "
          "The two Ours lines are two kinds of run. The held-out rows are each binary's first analysis, Ghidra's own analysis included; one of them was later re-extracted and carries the second version shown. "
          "The development rows were re-extracted from cached Ghidra projects, so their time is the detector's channels alone. A results row does not record which kind of run wrote it; that rests on the progress logs. "
          "The QED and findcrypt-yara lines are over the development split, and the two QED lines are split by how far the run got, not by timing a phase. "
          f"Over all {len(p3_all)} traced rows of both splits the phase-3 peak is {max(p3_all)} MB.",
          ""]                                                 # and one after the note
out_lines += table8                                           # collected for the file write

# Guard: the phase-3 memory figure is the logged one (tables doc v22, Table 8 note)
if max(p3_all) != 201:                                        # typed here only: a guard's known answer
    sys.exit(f"table8: phase-3 peak {max(p3_all)} MB over {len(p3_all)} rows, expected 201")
passed("table8", f"rows ours {len(ours_held)} held-out + {len(ours_dev)} dev / QED early {len(qed_early)} / QED phase 3 {len(qed_p3)} / findcrypt {len(fc_dev)}; "
                 f"phase-3 peak {max(p3_all)} MB over {len(p3_all)} traced rows")

# ---- Alignment: pad the columns so the raw file lines up -----------------------------------------

def align_tables(lines):
    """Pad each markdown table so its columns line up in the raw file. Spacing only."""
    out = []                                                  # the finished lines
    block = []                                                # rows of the table being read
    n_tables = 0                                              # tables padded so far
    for line in lines + [None]:                               # None marks the end and closes the last table
        if line is not None and line.startswith("|"):         # a table row
            if not line.endswith("|"):                        # every row must close its last cell
                sys.exit(f"align_tables: row does not end in '|': {line}")
            block.append([c.strip() for c in line[1:-1].split("|")])   # the row's cells, trimmed
            continue                                          # keep reading the table
        if block:                                             # the table has just ended
            if len({len(row) for row in block}) != 1:         # a stray '|' in a cell would add a column
                sys.exit(f"align_tables: uneven column counts in table {n_tables + 1}")
            is_rule = [all(c and set(c) == {"-"} for c in row) for row in block]   # which rows are the |---|---| line
            text_rows = [row for row, rule in zip(block, is_rule) if not rule]     # the heading and data rows
            widths = [max(3, *(len(row[i]) for row in text_rows)) for i in range(len(block[0]))]   # widest cell in each column
            for row, rule in zip(block, is_rule):             # write each row back
                if rule:                                      # the separator row
                    out.append("|" + "|".join("-" * (w + 2) for w in widths) + "|")   # dashes to the full width
                else:                                         # a heading or data row
                    out.append("| " + " | ".join(c.ljust(w) for c, w in zip(row, widths)) + " |")   # cells padded with spaces
            n_tables += 1                                     # count the table
            block = []                                        # ready for the next table
        if line is not None:                                  # an ordinary line
            out.append(line)                                  # kept as it is
    return out, n_tables                                      # the lines, and how many tables were padded

def squash(text):
    """A line without its spaces and hyphens: the part alignment must not change."""
    return text.replace(" ", "").replace("-", "")             # padding and separator dashes removed

aligned, n_tables = align_tables(out_lines)                   # pad every table

# Guard: alignment changed spacing only
if len(aligned) != len(out_lines):                            # no line added or lost
    sys.exit(f"align: {len(out_lines)} lines in, {len(aligned)} out")
for before, after in zip(out_lines, aligned):                 # line by line
    if squash(before) != squash(after):                       # the text itself must be the same
        sys.exit(f"align: text changed: {before!r} -> {after!r}")
n_table_rows = sum(1 for line in aligned if line.startswith("|"))   # rows that were padded
passed("align", f"{n_tables} tables; {n_table_rows} rows padded; text unchanged")
out_lines = aligned                                           # the file is written from the padded lines

# ---- Output: one file, written once ---------------------------------------------------------------

def script_version():
    """This script's commit as git:<hash>, with -dirty when anything outside results/ is modified or untracked."""
    head = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()   # the commit the tree is at
    status = subprocess.run(["git", "status", "--porcelain"], capture_output=True, text=True).stdout.splitlines()  # one line per changed or untracked path
    dirty = [line for line in status if not line[3:].startswith("results/")]   # results/ is output, not code (the harness's rule)
    return f"git:{head}" + ("-dirty" if dirty else "")        # the provenance string

first_line = (f"Generated by analysis/tables.py at {script_version()}; {RESULTS}: {len(results_rows)} rows = "
              f"{len(ours)} ours + {len(findcrypt)} findcrypt-yara + {len(qed)} qed.")   # which code and which data made the tables
with open(OUTPUT, "w", encoding="utf-8") as f_hand:           # the file is replaced whole on every run
    f_hand.write("\n".join([first_line, ""] + out_lines) + "\n")   # the first line, a blank line, then every table in order
print(f"wrote {OUTPUT}: {len(out_lines) + 2} lines; {first_line}")   # the last receipt line
