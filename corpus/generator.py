#!/usr/bin/env python3

import os
import re
import sys
import json
import shutil
import tomllib
import hashlib
import argparse
import subprocess

DEFAULT_CONFIG   = "corpus/generator.toml"
DEFAULT_OUT_DIR  = "corpus/bin"                 # ignored; the sha256 manifest is what's committed
DEFAULT_MANIFEST = "corpus/bin/manifest.scratch.jsonl"   # corpus/manifest.jsonl is written in Window 5
HELDOUT_C1       = ("heldout", "C1")            # the one rule-2 waiver

LDD_SONAME       = "libcrypto.so.3"             # rule 13
RUN_TIMEOUT      = 120                          # hang guard only; no retry

def load_config(path):
    """parse the generator config file. Structure only — every rule check lives in validate_config."""

    with open(path, "rb") as f_hand:
        cfg = tomllib.load(f_hand)

    for key in ("image_base", "roles", "families", "member_families", "configs", "probes", "builds", "prog_opt", "linkage", "strip", "programs", "writer"):

        if key not in cfg:
            sys.exit(f"config {path}: missing top-level table or key '{key}'")

    return cfg

def fail(rule, msg):
    sys.exit(f"config: rule {rule}: {msg}")

def validate_config(cfg):
    """Rules 2, 4, 5, 6, 7 — the checks that need no binary. Rule 3 is by construction
    (the writer copies the [builds] fields), rule 1 is verify_builds, 8–13 need binaries."""

    builds, programs = cfg["builds"], cfg["programs"]
    families, roles = set(cfg["families"]), set(cfg["roles"])

    # Rule 6 — truth vocabulary; plus the source file exists.
    for p in programs:
        for t in p["truth"]:
            if t["family"] not in families:
                fail(6, f"{p['name']}: family {t['family']!r} not in families")
            if t["role"] not in roles:
                fail(6, f"{p['name']}: role {t['role']!r} not in roles")
        if not os.path.isfile(p["source"]):
            fail(6, f"{p['name']}: source {p['source']} not found")

    # Build lookup — its own check so a missing id names itself, not a KeyError later.
    rows = [(r, False) for r in cfg["configs"]] + [(r, True) for r in cfg["probes"]]
    for r, _ in rows:
        if r["library_build_id"] not in builds:
            fail(2, f"{r['split']}/{r['config']}: unknown library_build_id {r['library_build_id']!r}")

    # Rule 2 — prog_opt == lib_opt, from the LOOKUP, waived on (heldout, C1) only.
    for r, _ in rows:
        lib_opt = builds[r["library_build_id"]]["lib_opt"]
        if r["prog_opt"] != lib_opt and (r["split"], r["config"]) != HELDOUT_C1:
            fail(2, f"{r['split']}/{r['config']}: prog_opt {r['prog_opt']} != lib_opt {lib_opt}")
        if r["prog_opt"] not in cfg["prog_opt"] or r["linkage"] not in cfg["linkage"]:
            fail(2, f"{r['split']}/{r['config']}: prog_opt or linkage has no table")

    # Rule 4 — probe == (asm == false); probe is membership in the probes array.
    for r, is_probe in rows:
        asm = builds[r["library_build_id"]]["asm"]
        if is_probe == asm:
            fail(4, f"{r['split']}/{r['config']} {r.get('program','')}: probe={is_probe} but asm={asm}")

    # Rule 5 — strip_of names an unstripped twin in the same split, same build/prog_opt/linkage.
    by_key = {(r["split"], r["config"]): r for r in cfg["configs"]}
    for r in cfg["configs"]:
        if r["stripped"]:
            twin = by_key.get((r["split"], r.get("strip_of")))
            if twin is None or twin["stripped"]:
                fail(5, f"{r['split']}/{r['config']}: strip_of {r.get('strip_of')!r} is not an unstripped row")
            for k in ("library_build_id", "prog_opt", "linkage"):
                if twin[k] != r[k]:
                    fail(5, f"{r['split']}/{r['config']}: twin {r['strip_of']} differs on {k}")

        elif "strip_of" in r:
            fail(5, f"{r['split']}/{r['config']}: strip_of on an unstripped row")

    for r in cfg["probes"]:
        if r["stripped"] or "strip_of" in r:
            fail(5, f"probe {r['program']}: probe rows are unstripped")

    # Rule 7 — every binary_id unique across dev, heldout and probe rows; 245 of them.
    fmt, names = cfg["writer"]["binary_id_format"], [p["name"] for p in programs]
    for r in cfg["probes"]:
        if r["program"] not in names:
            fail(7, f"probe {r['program']!r} is not a [[programs]] entry")

    ids = [fmt.format(library_build_id=r["library_build_id"], program=n, config=r["config"]) for r in cfg["configs"] for n in names]
    ids += [fmt.format(library_build_id=r["library_build_id"], program=r["program"], config=r["config"]) for r in cfg["probes"]]

    expected = len(cfg["configs"]) * len(names) + len(cfg["probes"])
    if len(set(ids)) != len(ids):
        dup = next(i for i in ids if ids.count(i) > 1)
        fail(7, f"duplicate binary_id {dup}")

    if len(ids) != expected:
        fail(7, f"{len(ids)} binary_ids, expected {expected}")
    
    # Rule 14 — member_families: every pattern compiles, every family is in the vocabulary.
    for i, m in enumerate(cfg["member_families"]):
    	try:
    	    re.compile(m["match"])
    	except re.error as e:
    	    fail(14, f"member_families row {i}: pattern {m['match']!r} does not compile ({e})")
    	for fam in m["families"]:
    	    if fam not in families:
    	        fail(14, f"member_families row {i}: family {fam!r} not in families")

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):   # 1 MB at a time; the .a files are ~5 MB
            h.update(chunk)
    return h.hexdigest()

def verify_builds(cfg, build_ids):
    """Rule 1: sha256 of <path>/libcrypto.a and <path>/libcrypto.so.3 equal the [builds] fields,
    for every build this run uses. Runs before the first link; refuses on the first mismatch."""
    for bid in sorted(build_ids):
        b = cfg["builds"][bid]
        for fname, field in (("libcrypto.a", "libcrypto_sha256"), ("libcrypto.so.3", "libcrypto_so_sha256")):
            path = os.path.join(b["path"], fname)
            if not os.path.isfile(path):
                fail(1, f"{bid}: {path} not found")
            actual = sha256_file(path)
            if actual != b[field]:
                fail(1, f"{bid}: {fname} sha256 {actual[:12]}… != config {b[field][:12]}…")
        print(f"ok {bid:16} libcrypto.a libcrypto.so.3")

def parse_args():
    ap = argparse.ArgumentParser(description="CS 6727 corpus generator")
    ap.add_argument("--config",   default=DEFAULT_CONFIG)
    ap.add_argument("--out-dir",  default=DEFAULT_OUT_DIR)
    ap.add_argument("--manifest", default=DEFAULT_MANIFEST)
    ap.add_argument("--split",    choices=["dev", "heldout", "all"], default="dev")
    ap.add_argument("--programs", nargs="+", metavar="NAME")     # default: all 15
    ap.add_argument("--configs",  nargs="+", metavar="Cn")       # default: all in the split
    ap.add_argument("--probes",   action=argparse.BooleanOptionalAction, default=False)
    ap.add_argument("--dry-run",  action="store_true", help="select and count only; no gcc")
    return ap.parse_args()

def select_rows(cfg, args):
    """Flatten configs × programs plus probes into one row shape, then filter.
    Returns (rows, is_full): is_full is True only when nothing was filtered out —
    the only case rule 11's 240 / <=5 assertion applies to."""
    programs = {p["name"]: p for p in cfg["programs"]}
    fmt = cfg["writer"]["binary_id_format"]

    def make(c, program, probe):
        return {
            "program":          program,
            "config":           c["config"],
            "split":            c["split"],
            "library_build_id": c["library_build_id"],
            "prog_opt":         c["prog_opt"],
            "linkage":          c["linkage"],
            "stripped":         c["stripped"],
            "strip_of":         c.get("strip_of"),
            "probe":            probe,
            "binary_id":        fmt.format(library_build_id=c["library_build_id"], program=program, config=c["config"]),
        }

    # Config order is preserved: C1 before C2, so a stripped row's twin is always built first.
    rows = [make(c, name, False) for c in cfg["configs"] for name in programs]
    rows += [make(c, c["program"], True) for c in cfg["probes"]]
    total = len(rows)

    # Unknown names are refused, not silently ignored — a typo must not shrink the run.
    for name in args.programs or []:
        if name not in programs:
            sys.exit(f"--programs: {name!r} is not a [[programs]] entry")
    known_configs = {c["config"] for c in cfg["configs"]}
    for cname in args.configs or []:
        if cname not in known_configs:
            sys.exit(f"--configs: {cname!r} is not a config label")

    if args.split != "all":
        rows = [r for r in rows if r["split"] == args.split]
    if args.programs:
        rows = [r for r in rows if r["program"] in args.programs]
    if args.configs:
        rows = [r for r in rows if r["config"] in args.configs]
    if not args.probes:
        rows = [r for r in rows if not r["probe"]]

    # A stripped row needs its twin in the same run (§4 copies the twin's file).
    selected = {(r["split"], r["config"], r["program"]) for r in rows}
    for r in rows:
        if r["stripped"] and (r["split"], r["strip_of"], r["program"]) not in selected:
            sys.exit(f"{r['binary_id']}: stripped row selected without its twin {r['strip_of']}; "f"add {r['strip_of']} to --configs")

    return rows, len(rows) == total

def link_command(cfg, row, program, build, out):
    po, lk = cfg["prog_opt"][row["prog_opt"]], cfg["linkage"][row["linkage"]]
    libs = [os.path.join(build["path"], l) if l.startswith("lib") else l for l in lk["libs"]]
    return ["gcc", *po["cflags"], "-Wall", "-I", os.path.join(build["path"], "include"),
            *po["ldflags"], *[f.format(out=out) for f in lk["ldflags"]],
            "-o", out, program["source"], *libs]

def expected_line(program):
    pairs = [f" {k}={v}" for t in program["truth"] for k, v in t["params"].items()]
    return f"{program['name']} PASS" + "".join(pairs)      # no pairs, no trailing space

def libcrypto_target(ldd_out):
    for line in ldd_out.splitlines():
        if line.strip().startswith(LDD_SONAME):
            parts = line.split("=>")
            return parts[1].split("(")[0].strip() if len(parts) > 1 else None
    return None

def functional_check(cfg, row, program, build, out):
    env = dict(os.environ, LD_LIBRARY_PATH=os.path.realpath(build["path"]))   # rule 13, every row
    try:
        r = subprocess.run([os.path.abspath(out)], capture_output=True, text=True, env=env, cwd=os.path.dirname(out), timeout=RUN_TIMEOUT)
    except subprocess.TimeoutExpired:
        return False, f"functional check failed: timeout after {RUN_TIMEOUT}s\n"
    want = expected_line(program)
    if r.returncode != 0 or not r.stdout.endswith("\n") or r.stdout[:-1] != want or r.stderr:
        return False, (f"functional check failed: rc={r.returncode}\n"
                       f"expected: {want!r}\nstdout:   {r.stdout!r}\nstderr:   {r.stderr!r}")
    if row["linkage"] == "dynamic" and program["providers"]:                 # rule 13 assert
        ldd = subprocess.run(["ldd", os.path.abspath(out)], capture_output=True, text=True, env=env)
        target = libcrypto_target(ldd.stdout)          # the probe's function, verbatim
        under = target and os.path.realpath(target).startswith(os.path.realpath(build["path"]) + os.sep)
        if not under:
            return False, f"rule 13: libcrypto.so.3 resolved to {target}, not under {build['path']}"
        return True, f"pass\nldd libcrypto.so.3 => under {build['path']}\n"
    return True, "pass\n"

def linked_not_reachable(cfg, program, map_path):
    members = set()
    with open(map_path) as f_hand:
        for line in f_hand:
            i = line.find("libcrypto.a(")
            if i >= 0:
                members.add(line[i + len("libcrypto.a("):line.index(")", i)])
    table = [(re.compile(m["match"]), m["families"]) for m in cfg["member_families"]]
    by_family = {f: [] for f in cfg["families"]}
    unmapped = []
    for name in sorted(members):
        hit = False
        for pat, fams in table:
            if pat.search(name):
                hit = True
                for f in fams:
                    by_family[f].append(name)
        if not hit:
            unmapped.append(name)
    
    present = [key for key, value in by_family.items() if value]
    truth = {t["family"] for t in program["truth"]}
    result = [f for f in present if f not in truth]
    
    lines = [f"members {len(members)}"]
    lines += [f"{f} {len(by_family[f])}" for f in cfg["families"]]
    lines.append(f"truth {' '.join(sorted(truth)) or '-'}")
    lines.append(f"linked_not_reachable {' '.join(result) or '-'}")
    lines.append(f"unmapped {len(unmapped)}")
    lines += unmapped
    text = "\n".join(lines) + "\n"
    return result, text

def manifest_row(cfg, row, program, build, out, cmd, lnr):
    return {
        "binary_id":        row["binary_id"],
        "program":          row["program"],
        "split":            row["split"],
        "config":           row["config"],
        "library_build_id": row["library_build_id"],
        "library_version":  build["library_version"],     # rule 3: copied from the lookup
        "lib_opt":          build["lib_opt"],
        "prog_opt":         row["prog_opt"],
        "lto":              build["lto"],
        "asm":              build["asm"],
        "linkage":          row["linkage"],
        "stripped":         row["stripped"],
        "strip_of":         row["strip_of"],
        "probe":            row["probe"],
        "image_base":       cfg["image_base"],            # rule 10
        "sha256":           sha256_file(out),             # rule 9: the file as written
        "size_bytes":       os.path.getsize(out),
        "functional_check": "pass",                        # rule 8: the only value that gets a row
        "providers":        program["providers"],
        "truth":            program["truth"],
        "linked_not_reachable": lnr,
        "source_sha256":    sha256_file(program["source"]),
        "build_command":    " ".join(cmd),
    }

def build_row(cfg, row, args, built):
    """§3–§7 for one row. Returns the manifest row, or None if any step failed.
    `built` maps (split, config, program) -> binary path for rows that passed this run."""
    program = next(p for p in cfg["programs"] if p["name"] == row["program"])
    build   = cfg["builds"][row["library_build_id"]]
    out_dir = os.path.join(args.out_dir, row["library_build_id"])
    os.makedirs(out_dir, exist_ok=True)
    out     = os.path.join(out_dir, row["binary_id"])
    def log(name, text):
        with open(f"{out}.{name}.log", "w") as f_hand:
            f_hand.write(text)
            
    # §3 / §4 — produce the file.
    if row["stripped"]:
        twin = built.get((row["split"], row["strip_of"], row["program"]))
        if twin is None:
            print(f"  FAIL {row['binary_id']}: twin {row['strip_of']} did not pass"); return None
        shutil.copy2(twin, out)
        cmd = ["strip", *cfg["strip"]["flags"], out]
    else:
        cmd = link_command(cfg, row, program, build, out)
    r = subprocess.run(cmd, capture_output=True, text=True)
    log("build", " ".join(cmd) + "\n" + r.stderr)
    prog_diag = [l for l in r.stderr.splitlines() if program["source"] in l]   # -Wall bar is on the program, not on LTO'd library members
    if r.returncode != 0 or prog_diag:
        print(f"  FAIL {row['binary_id']}: build rc={r.returncode}, {len(prog_diag)} diagnostic(s) name {program['source']}"); return None

    # §5 — functional check, rules 12 and 13.
    ok, why = functional_check(cfg, row, program, build, out)
    log("run", why)
    if not ok:
        print(f"  FAIL {row['binary_id']}: {why.splitlines()[0]}"); return None

    # §7 — map, static rows only; the map belongs to the unstripped twin.
    lnr = None
    if row["linkage"] == "static":
        map_path = (out if not row["stripped"]
                    else built[(row["split"], row["strip_of"], row["program"])]) + ".map"
        lnr, text = linked_not_reachable(cfg, program, map_path)
        log("lnr", text)

    built[(row["split"], row["config"], row["program"])] = out
    return manifest_row(cfg, row, program, build, out, cmd, lnr)

def main():
    args = parse_args()

    # Repo-relative paths throughout the config, so the cwd must be the repo root.
    if not os.path.isfile(DEFAULT_CONFIG):
        sys.exit("run from the repo root (corpus/generator.toml not found)")

    # §1 — config, then the checks that need no binary.
    cfg = load_config(args.config)
    validate_config(cfg)

    # §2 — which rows this run builds.
    rows, is_full = select_rows(cfg, args)
    n_probe = sum(1 for r in rows if r["probe"])
    print(f"{len(rows)} rows selected ({len(rows) - n_probe} probe=false, {n_probe} probe=true); "
          f"full run: {is_full}")
    if not rows:
        sys.exit("nothing selected")

    # Rule 1 — only the builds these rows touch, before the first gcc.
    verify_builds(cfg, {r["library_build_id"] for r in rows})

    if args.dry_run:
        for r in rows[:5]:
            print(f"  {r['binary_id']}")
        if len(rows) > 5:
            print(f"  … {len(rows) - 5} more")
        return

    # §3–§7 — one row at a time, config order; a row is appended the moment it passes.
    os.makedirs(os.path.dirname(args.manifest) or ".", exist_ok=True)
    built, written = {}, 0
    with open(args.manifest, "a") as mf:
        for row in rows:
            print(row["binary_id"])
            m = build_row(cfg, row, args, built)
            if m is not None:
                mf.write(json.dumps(m) + "\n")
                mf.flush()
                written += 1

    # End of run: the count the run was asked for, and rule 11 on a full run only.
    print(f"{written}/{len(rows)} rows written -> {args.manifest}")
    if is_full:
        w = cfg["writer"]
        if not (written - n_probe == w["expected_probe_false"]
                and n_probe <= w["expected_probe_true_max"]):
            fail(11, f"{written - n_probe} probe=false rows, expected {w['expected_probe_false']}; "
                     f"{n_probe} probe=true, max {w['expected_probe_true_max']}")
        print(f"rule 11: {written - n_probe} probe=false, {n_probe} probe=true — ok")
    elif written != len(rows):
        sys.exit(f"{len(rows) - written} row(s) failed; see *.build.log / *.run.log under {args.out_dir}")

if __name__ == '__main__':
    main()
