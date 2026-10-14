#!/usr/bin/env python3
"""CS 6727 detector channels -- one function per signal, one run_all the harness calls.

Layout ruled 3 Oct (3 Oct log §1.4; restated 4 Oct log §6): constants, function_id,
banners, reachability, each taking the Ghidra program and `shift`, each returning a
list of claims in the tables doc v12 §9 shape; reachability runs last over the other
three's claims. Rulings 5 Oct (5 Oct log):
  - a `signals` entry is `<channel>:<evidence>`, e.g. `constants:AES fwd S-box`;
  - a claim carries its evidence addresses in an internal `where` key, stripped by
    run_all before the list goes back to the harness -- results.jsonl keeps the
    three-key §9 shape exactly;
  - `params` is {} on a constants claim; confidence is dropped from the §9 results contract
    (v13) -- a column nothing reads or writes.

This module reads detector/signatures.toml and profile.toml -- never the manifest,
never corpus/generator.toml. Hit counts are printed as diagnostics, never written into
a claim (Table 3b scores rule presence, not instance count -- v11).

No Ghidra import at module level: the TOML loading is checkable without a JVM.
"""

import os
import re
import tomllib

SIGNATURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "signatures.toml")
_SIGS = None     # cache: (families, rows) after the first load; the harness loops over
                 # many binaries in one process, and the file never changes mid-run

PROFILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "profile.toml")
_PROF = None     # cache: (families, excludes, rows); same reason as _SIGS

def load_signatures():
    """Read detector/signatures.toml once and return (families, rows).

    families -- the detector's output vocabulary, as listed in the file (the analysis
                script asserts it equals corpus/generator.toml's; this module never
                reads that file).
    rows     -- one dict per signature: name, families (a list), pattern (bytes).

    `hex` is already the on-disk byte order (the file's own header rule), so `form`
    is read and ignored here -- it records how the row was derived, nothing more.
    Nothing is byte-swapped. A bad row raises: a wrong signature file stops the run,
    it does not silently skip a table.
    """

    global _SIGS
    if _SIGS is not None:
        return _SIGS

    with open(SIGNATURES, "rb") as f_hand:
        data = tomllib.load(f_hand)

    families = data["families"]
    rows = []
    for s in data["signatures"]:
        name = s["name"]
        fams = s["families"]
        hx = s["hex"]

        # Every family a row claims must be in the vocabulary -- a typo here would
        # otherwise surface as an unknown family in results.jsonl.
        bad = [f for f in fams if f not in families]
        if bad:
            raise ValueError(f"signatures.toml row {name!r}: unknown families {bad}")

        # hex -> bytes exactly as stored; an odd length or a non-hex character is a
        # damaged row, not a scan miss.
        if not hx or len(hx) % 2:
            raise ValueError(f"signatures.toml row {name!r}: hex length {len(hx)} must be even and non-zero")
        pattern = bytes.fromhex(hx)                 # raises ValueError on a non-hex character

        rows.append({"name": name, "families": fams, "pattern": pattern})

    _SIGS = (families, rows)
    return _SIGS

def load_profile():
    """Read detector/profile.toml once and return (families, excludes, rows).

    FID hands the channel a function name (RSA_sign); the results row needs a
    family (RSA). This file is the translation between the two -- the six regex
    rows measured 7 Oct on the FIDBs' own name universes.

    families -- the output vocabulary; must equal signatures.toml's list, order
                included (vocabulary order is output order). Raises if not.
    excludes -- compiled regexes checked before the rows; a name matching one is
                never mapped (the LTO FIDB's run_* / main records, 7 Oct log §2.5).
    rows     -- one dict per [[function_names]] entry: name, families (a list; the
                DES row claims both DES and TDEA), pattern (compiled, applied with
                re.search -- the leading (^|_|2) boundary is part of the pattern).

    Each pattern is compiled once here, not once per name: six patterns against
    ~15,000 names per binary. `notes` is read and ignored, as `form` is in the
    signatures loader. A bad row raises: a wrong profile stops the run before it
    writes a nonsense family into results.jsonl.
    """

    global _PROF
    if _PROF is not None:
        return _PROF

    with open(PROFILE, "rb") as f_hand:
        data = tomllib.load(f_hand)

    families = data["families"]
    sig_fams = load_signatures()[0]
    if families != sig_fams:
        raise ValueError(f"profile.toml families {families} != signatures.toml families {sig_fams}")
    excludes = [re.compile(p) for p in data["exclude"]]
    rows = []
    for r in data["function_names"]:
        name = r["name"]
        fams = r["families"]

        # Every family a row claims must be in the vocabulary -- a typo here would
        # otherwise surface as an unknown family in results.jsonl.
        bad = [f for f in fams if f not in families]
        if bad:
            raise ValueError(f"profile.toml row {name!r}: unknown families {bad}")

        pattern = re.compile(r["pattern"])
        rows.append({"name": name, "families": fams, "pattern": pattern})

    _PROF = (families, excludes, rows)
    return _PROF

def scan(prog, pattern):
    """Every address in the program's memory where `pattern` occurs, as a list of ints.

    Uses Ghidra's own search (Memory.findBytes) rather than reading memory into Python:
    it searches initialized blocks only (.bss skips itself), copies nothing, and hands
    back Ghidra addresses -- which is what reachability needs from `where`, with no
    rebase. The ELF loader applied relocations when it imported the file, but every
    signatures.toml row is pure constant data, so a hit here equals a hit on disk.
    """
    from ghidra.util.task import TaskMonitor         # Ghidra import kept inside the
                                                     # function: the module loads without a JVM
    mem   = prog.getMemory()
    start = prog.getMinAddress()
    hits  = []
    while start is not None:
        # findBytes(start, bytes, masks, forward, monitor): first match at or after
        # `start`, or None. masks=None means no mask (exact match); forward=True.
        hit = mem.findBytes(start, pattern, None, True, TaskMonitor.DUMMY)
        if hit is None:
            break
        hits.append(hit.getOffset())                 # the address as an int
        start = hit.add(1)                           # resume one byte past this hit
    return hits

def constants(prog, shift):
    """Constant / table scan: one claim per family whose signature bytes are in memory.

    Reads signatures.toml only. `shift` is accepted for the uniform channel signature
    and unused -- every address here comes from Ghidra, so there is nothing to rebase
    (reachability is the first channel that brings an outside address in).

    On a static row this fires on every family in the library whatever the program
    calls (spec §3.15): a hit identifies the library; reachability turns it into a
    claim about the program. Per-row counts go to stdout; the claim records presence.
    """
    families, rows = load_signatures()
    hits_by_family = {f: [] for f in families}                      # family -> list of hit addresses; built in vocabulary order
    sigs_by_family = {f: [] for f in families}                      # family -> list of "constants:<row name>" signals

    for r in rows:                                                  # one pass per signature row, in file order
        hits = scan(prog, r["pattern"])                             # every address where this row's bytes occur
        print(f"  {r['name']:32} {len(hits)}")
        if not hits:                                                # row absent from this binary
            continue
        for fam in r["families"]:
            sigs_by_family[fam].append(f"constants:{r['name']}")    # this row is evidence for that family
            hits_by_family[fam].extend(hits)                        # and these are the addresses of that evidence

    claims = []
    for fam in families:                                            # walk in vocabulary order, so output order is fixed
        if not sigs_by_family[fam]:                                 # no row hit for this family (always true of RSA here)
            continue
        claims.append({                                             # one claim per family that had any hit
            "family":  fam,                                         # the family name from the vocabulary
            "params":  {},                                          # 5 Oct ruling: no row recovers a parameter
            "signals": sigs_by_family[fam],                         # the rows that hit, in file order
            "where":   [f"{a:#x}" for a in hits_by_family[fam]],    # addresses as hex strings; internal, run_all strips it
        })
    return claims

def function_id(prog, shift):
    """Function ID channel: one claim per family whose code Ghidra's FID analyzer recognised.

    The harness attached this row's FIDB and ran the analyzer; this channel reads what it
    left behind. Evidence is the FID *plate comment* on the function at each FID bookmark
    (categories `Function ID Analyzer` and `Function ID Conflict`, 8 Oct rulings 10 and
    12) -- never the function's name, which on an unstripped row is .symtab's and on a
    conflict is FID's own `FID_conflict:<name>` (7 Oct ruling 1). The comment is

        Library Function - <kind>
         <name>                 one per line; several on a multiple match
        <blank>
        Library: <library>

    Two kind strings are written by Ghidra 12.1: `Single Match` and `Multiple Matches With
    Different Base Names` (one body, several names). `Same Base Name` was not seen on
    15,537 bookmarks (run 6, 9 Oct) -- identical records are either folded into a Single
    Match or hidden behind a count. A body matching more records than Ghidra will list
    gets `N names - too many to list` in place of the names: counted as *truncated*, never
    mapped (ruling 14). Nothing is lost by that: the 25 names defined in ten or more -O0
    members carry no family word (measured 10 Oct), and many distinct names sharing one
    body fail unanimity by construction. Every readable bookmark goes through one rule
    (7 Oct ruling 3, 8 Oct ruling 7): each name is run through profile.toml's rows; the
    bookmark counts for a family set only if every name gives the same non-empty set.
    Otherwise it is unmapped (no name has a family word) or dropped (the names disagree)
    -- an identical body across families is evidence for none.

    Before the rows, the exclude list: a name matching ^run_ or ^main$ is the generic
    program's own body in the LTO FIDB (7 Oct log §2.5); matching it would be the
    detector recognising the test program. Printed every time, never mapped.

    `signals` carries function_id:<name> once per distinct name per family; `where`
    carries one address per bookmark (ruling 8). `shift` is accepted and unused, as in
    constants(). Reads profile.toml only. Counts go to stdout; the claim records presence.
    """

    families, excludes, rows = load_profile()
    fm = prog.getFunctionManager()
    sigs_by_family = {f: set() for f in families}
    hits_by_family = {f: [] for f in families}
    # kinds = dict that captures the kinds of matches
    # single matches: function hash matches a single entry in the FIDB (name, hash)
    # multiple matches different base names: function hash matches multiple entries in the FIDB with different base names but same hash (name, hash) (i.e. rsa_dead and rsa_beef)
    kinds = {}
    libraries = set()
    excluded = [] # names matching ^run_/^main$: the generic program's own bodies in the LTO FIDB (7 Oct §2.5)
    unmapped = [] # bookmarks whose names carry no family word (one entry per bookmark; examples flatten the names)
    dropped = [] # multiple matches, different base names - base names do not agree on a single family set (i.e. rsa_dead and sha_beef map to same FID hash)
    seen = 0 # FID bookmarks the loop read; the five bins plus counted sum to this
    truncated = 0 # bookmarks whose names Ghidra withheld (N names - too many to list; ruling 14)
    orphans = 0 # bookmarks with no function under them (ruling 13)

    for bm in prog.getBookmarkManager().getBookmarksIterator("Analysis"):                       # walk every bookmark Ghidra wrote of type `Analysis`
        if str(bm.getCategory()) not in ("Function ID Analyzer", "Function ID Conflict"):       # keep only the two categories
            continue
        seen += 1
        addr = bm.getAddress()          # take the bookmark address
        fn = fm.getFunctionAt(addr)     # ask Ghidra for the function that starts there
        if fn is None:                  # if no function at bookmark address
            orphans += 1
            continue

        lines = [l.strip() for l in str(fn.getComment() or "").split("\n")]                 # get the function plate comment
        kind = lines[0].replace("Library Function - ", "")                                  # the kind of match, with the Library Function - prefix removed
        names = [l for l in lines[1:] if l and not l.startswith("Library:")]                # every non-blank line after the first that isn't `Library:` is a candidate function name
        lib = next((l[len("Library: "):] for l in lines if l.startswith("Library:")), None) # find the library used
        kinds[kind] = kinds.get(kind, 0) + 1                                                # tally the kind
        libraries.add(lib)                                                                  # remember the library

        if any(re.fullmatch(r"\d+ names\s+-\s+too many to list", n) for n in names):        # Ghidra withheld the names (run 6, 9 Oct; ruling 14)
            truncated += 1
            continue

        if any(e.search(n) for n in names for e in excludes):                               # if any name matches the excluded list (^run_ or ^main$), print it, bin it, and move on
            print(f"  {'FID excluded match':32} {names} at {addr}")
            excluded.append(names)
            continue

        famsets = [frozenset(f for r in rows if r["pattern"].search(n) for f in r["families"]) for n in names]  # For each candidate name, the set of families from every profile row whose pattern matches it (a name can hit two rows → two families)
        if all(not s for s in famsets):                             # if famsets is a collection of empty sets, then no family was mapped to the function
            unmapped.append(names)
            continue
        if len(set(famsets)) != 1:                                  # more than one distinct set: the names disagree (or one is empty beside a non-empty)
            dropped.append(names)
            continue

        for f in famsets[0]:                                        # exactly one set and it's non-empty, count it
            sigs_by_family[f].update(f"function_id:{n}" for n in names)
            hits_by_family[f].append(f"{addr.getOffset():#x}")

    print(f"  {'FID bookmarks seen':32} {seen}  {kinds}")                                                       # how many bookmarks seen split by kind
    print(f"  {'FID excluded':32} {len(excluded)}")                                                             # how many hit the exclude list (expect 0)
    print(f"  {'FID truncated (names withheld)':32} {truncated}")
    print(f"  {'FID orphan':32} {orphans}")
    for f in families:                                                                                          # one line per family, how many bookmarks hit it
        print(f"  {'FID ' + f:32} {len(hits_by_family[f])}")
    print(f"  {'FID unmapped':32} {len(unmapped)}  e.g. {sorted(set(n for ns in unmapped for n in ns))[:8]}")   # how many functions had no family, with the first 8 as examples
    print(f"  {'FID dropped (disagree)':32} {len(dropped)}  e.g. {dropped[:5]}")                                # how many functions couldn't agree on a family, with the first 5 as examples
    print(f"  {'FID libraries seen':32} {sorted(libraries, key=str)}")                                          # the libraries seen
    
    claims = []
    for fam in families:                                            # vocabulary order, as constants()
        if not sigs_by_family[fam]:                                 # no names for this family, no claim
            continue
        claims.append({
            "family":  fam,
            "params":  {},                                          # no name recovers a key size yet
            "signals": sorted(sigs_by_family[fam]),                 # sorted so the row is deterministic
            "where":   hits_by_family[fam],                         # internal; run_all strips it
        })
    return claims

def banners(prog, shift):
    """Version-banner channel -- not yet written. Will use scan() on the banner string
    and attach to every family claim (the §9 example's `version_banner`); how a
    no-family marker attaches is the ruling for that sitting."""
    return []


def reachability(prog, shift, claims):
    """Reachability channel -- not yet written. Runs last over the merged claims: for
    each `where` address, the containing function if it is inside one, else every
    function referencing it; tests for a path from main; appends
    reachability:<reachable|not_reachable|blocked_indirect> to `signals`. First
    consumer of `shift` (the open rebase box). Pass-through until then."""
    return claims

def run_all(prog, shift):
    """The one entry point the harness calls. Runs the three presence channels, merges
    their claims by family, hands the merged list to reachability, strips the internal
    `where` key, and returns the list the harness writes as `detected`.

    Merge rule (5 Oct): same family -> one claim; `signals` and `where` concatenated in
    channel order (constants, function_id, banners); `params` merged, a later channel
    never overwriting a key an earlier one set. Output in `families` order.
    """
    families, _ = load_signatures()                  # the vocabulary fixes the output order
    merged = {}                                      # family -> the one claim for it

    for channel in (constants, function_id, banners):           # channel order is signal order
        for c in channel(prog, shift):                          # each returns a list of claims
            fam = c["family"]
            if fam not in merged:                               # first channel to claim this family
                merged[fam] = {"family": fam, "params": {}, "signals": [], "where": []}
            m = merged[fam]
            m["signals"].extend(c["signals"])                   # keep every signal: Table 4's input
            m["where"].extend(c.get("where", []))               # keep every address: reachability's input
            for k, v in c.get("params", {}).items():            # merge params; first writer wins
                m["params"].setdefault(k, v)

    claims = [merged[f] for f in families if f in merged]       # vocabulary order
    claims = reachability(prog, shift, claims)                  # appends its own signal per claim

    for c in claims:                                            # strip the internal key:
        c.pop("where", None)                                    # results.jsonl keeps the §9 shape
    return claims
