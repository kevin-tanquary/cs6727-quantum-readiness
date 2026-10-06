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

This module reads detector/signatures.toml and nothing else -- never the manifest,
never corpus/generator.toml. Hit counts are printed as diagnostics, never written into
a claim (Table 3b scores rule presence, not instance count -- v11).

No Ghidra import at module level: the TOML loading is checkable without a JVM.
"""

import os
import tomllib

SIGNATURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "signatures.toml")
_SIGS = None     # cache: (families, rows) after the first load; the harness loops over
                 # many binaries in one process, and the file never changes mid-run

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
    """Function ID channel -- not yet written. Design ruled when the per-level FIDB is
    attached by the harness (4 Oct log §6 item 3): walk the function table and the FID
    bookmarks, map names to families with the per-library name -> family table."""
    return []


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
