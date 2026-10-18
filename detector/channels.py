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
import struct
import tomllib

SIGNATURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "signatures.toml")
_SIGS = None     # cache: (families, rows) after the first load; the harness loops over
                 # many binaries in one process, and the file never changes mid-run

PROFILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "profile.toml")
_PROF = None     # cache: (families, excludes, rows, banners); same reason as _SIGS

BACK_WINDOW = 2048   # ruling 29: how far back (bytes) to look for a table's start when a
                     # constant was matched mid-table; the largest signature table is 2 KiB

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
    """Read detector/profile.toml once and return (families, excludes, rows, banners).

    Two lookups live in this file. FID hands the channel a function name (RSA_sign);
    the results row needs a family (RSA): `rows` is that translation -- the six regex
    rows measured 7 Oct on the FIDBs' own name universes. A program asks OpenSSL for
    an algorithm by name ("RSA", "SHA2-256", "AES-128-CBC"): `banners` is the list of
    those request names -- the ten rows measured 14 Oct on the fifteen C2 binaries.

    families -- the output vocabulary; must equal signatures.toml's list, order
                included (vocabulary order is output order). Raises if not.
    excludes -- compiled regexes checked before the FID rows; a name matching one is
                never mapped (the LTO FIDB's run_* / main records, 7 Oct log §2.5).
                Never applied to banner rows.
    rows     -- one dict per [[function_names]] entry: name, families (a list; the
                DES row claims both DES and TDEA), pattern (compiled, applied with
                re.search -- the leading (^|_|2) boundary is part of the pattern).
    banners  -- one dict per [[banners]] entry: name, families (a non-empty list),
                anchor (bytes -- what Memory.findBytes searches for), pattern
                (compiled, applied with re.match to the NUL-terminated text found at
                an anchor hit; the `$` is what rejects the provider's alias strings).

    Each pattern is compiled once here, not once per name or per hit. `notes` is
    read and ignored, as `form` is in the signatures loader. A bad row raises -- an
    unknown family, an empty family list on a banner row (there are no marker rows),
    a non-ASCII anchor -- because a wrong profile must stop the run before it writes
    a nonsense family into results.jsonl.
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

    banners = []
    for b in data["banners"]:
        name = b["name"]
        fams = b["families"]

        # Every family a row claims must be in the vocabulary -- a typo here would
        # otherwise surface as an unknown family in results.jsonl.
        bad = [f for f in fams if f not in families]
        if bad:
            raise ValueError(f"profile.toml banner row {name!r}: unknown families {bad}")

        # A banner row always names a family: there are no marker rows (ruling 22,
        # 14 Oct). An empty list is a damaged row, not a print-only row.
        if not fams:
            raise ValueError(f"profile.toml banner row {name!r}: families is empty")

        # The anchor is what Memory.findBytes searches for, so it must be bytes.
        # ASCII on purpose: a non-ASCII anchor raises UnicodeEncodeError here, which
        # is the stop we want -- no request name OpenSSL accepts is outside ASCII.
        anchor = b["anchor"].encode("ascii")

        pattern = re.compile(b["pattern"])
        banners.append({"name": name, "families": fams, "anchor": anchor, "pattern": pattern})

    _PROF = (families, excludes, rows, banners)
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

    families, excludes, rows, _ = load_profile()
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
    """Banner channel: one claim per family whose algorithm-request string is in memory.

    A program asks OpenSSL for an algorithm by name: EVP_MD_fetch(NULL, "SHA2-256", NULL),
    EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL). That name is a string in the program's
    own .rodata. It survives strip and optimization, and it is there on dynamic rows too,
    where the library is not. The rows are profile.toml's [[banners]]: an anchor to search
    for and a regex to confirm the match (rulings 21-23, 14 Oct).

    A hit counts only if:
      1. it is in a loaded block -- never the symbol table (same rule as FID ruling 1);
      2. it starts a string -- the byte before it is NUL, or something references the
         address (the fetch call does; the NUL test alone misses aes128_cbc, where a
         binary array ends in a printable byte right before the literal);
      3. the text from the hit to the NUL matches the row's regex -- the `$` rejects
         the provider's alias strings and the tails of longer strings.

    On a static row the library has its own copies of these names, so this channel claims
    every family the library has strings for, like constants() does. It does not try to
    tell the program's copy from the library's: every hit goes into `where`, and
    reachability labels each one. The per-hit print shows the referring function so the
    log can see the split by eye until then.

    Silent, by design, on code that picks algorithms by function (EVP_sha256()) or by
    integer constant (mbedTLS, PSA); the other channels carry those. Matches the canonical
    spelling only (OpenSSL itself is case-insensitive). The library's own marker strings
    (OpenSSL Default Provider, the ERR names) are not rows (ruling 22).

    `signals`: banner:<matched text>, once per distinct text per family. `where`: one
    address per hit. `shift` accepted and unused; `excludes` never applied here. Reads
    profile.toml only. Counts go to stdout; the claim records presence.
    """
    from ghidra.program.model.mem import MemoryAccessException
    _, _, _, rows = load_profile()                                  # only the banner rows
    families = load_signatures()[0]                                 # the vocabulary fixes the output order
    mem = prog.getMemory()
    rm = prog.getReferenceManager()                                 # who references an address: the string-start test, and the print
    fm = prog.getFunctionManager()                                  # which function a reference comes from, for the print
    sigs_by_family = {f: set() for f in families}                   # family -> {"banner:<text>"}; a set dedups repeated literals
    hits_by_family = {f: [] for f in families}                      # family -> list of hit addresses; built in vocabulary order
    base = mem.getMinAddress()                                      # scan() returns ints; base.getNewAddress(int) makes them Addresses

    for r in rows:                                                  # one pass per banner row, in file order
        raw = scan(prog, r["anchor"])                               # every address where the anchor bytes occur
        kept = []                                                   # (addr, text, gate, referrer) for hits that pass all three rules
        for off in raw:
            addr = base.getNewAddress(off)                          # int -> Address in the same space
            block = mem.getBlock(addr)                              # the memory block holding this address
            if block is None or not block.isLoaded():               # rule 1: never the symbol table
                continue

            # rule 2: the hit must start a string
            if off == block.getStart().getOffset():                 # first byte of the block counts as a start
                gate = "block"
            elif (mem.getByte(addr.subtract(1)) & 0xff) == 0:       # the byte before it is NUL
                gate = "nul"
            elif rm.getReferencesTo(addr).hasNext():                # or something points at this exact address (the fetch call's lea)
                gate = "ref"
            else:
                continue                                            # mid-string: ECDH's "DH", RSA-SHA2-256's "SHA2-256"

            # read the string from the hit to its NUL (cap 128)
            buf = []
            try:
                for i in range(128):
                    bval = mem.getByte(addr.add(i)) & 0xff       # Java bytes are signed; mask to 0..255
                    if bval == 0:
                        break
                    buf.append(bval)
            except MemoryAccessException:                        # ran off the end of the block: treat as end of string
                pass
            text = bytes(buf).decode("ascii", "replace")

            # rule 3: the whole string must match the row's regex
            m = r["pattern"].match(text)
            if m is None:                                        # anchor found, but not a request name (e.g. RSA:rsaEncryption:...)
                continue

            # who references this address -- for the print only; reachability does the real work later
            refs = rm.getReferencesTo(addr)
            if refs.hasNext():
                fn = fm.getFunctionContaining(refs.next().getFromAddress())
                who = fn.getName() if fn is not None else "data"
            else:
                who = "none"

            kept.append((addr, m.group(0), gate, who))

        # referrer tally: how many kept hits are pointed at by code, by a data table, or by nothing.
        # On a static row this is the number that matters (the library's copies are mostly data/none);
        # the per-hit lines below are for dynamic rows and spot checks, so they are capped.
        tally = {"function": 0, "data": 0, "none": 0}
        for _, _, _, who in kept:
            tally["function" if who not in ("data", "none") else who] += 1
        print(f"  {r['name']:32} {len(raw)} anchor hits, {len(kept)} kept {tally}, texts {sorted(set(k[1] for k in kept))}")
        for addr, text, gate, who in kept[:16]:                  # one line per kept hit, first 16: the by-eye preview of reachability
            print(f"    {addr.getOffset():#x} {text!r:16} via {gate:5} ref from {who}")
        if len(kept) > 16:
            print(f"    ... and {len(kept) - 16} more")

        for fam in r["families"]:                                # record the evidence for the row's family
            for addr, text, _, _ in kept:
                sigs_by_family[fam].add(f"banner:{text}")        # once per distinct text
                hits_by_family[fam].append(f"{addr.getOffset():#x}")   # every address, for reachability

    claims = []
    for fam in families:                                         # vocabulary order, as constants()
        if not sigs_by_family[fam]:                              # no request string for this family, no claim
            continue
        claims.append({
            "family":  fam,
            "params":  {},                                       # the key size in a name is Table 5's question, not this channel's
            "signals": sorted(sigs_by_family[fam]),              # sorted so the row is deterministic
            "where":   hits_by_family[fam],                      # internal; run_all strips it
        })
    return claims

def find_main(prog, shift):
    """Piece 1 (ruling 28): the function every walk starts from.

    A stripped row has no `main` symbol, so main is found from the ELF header: e_entry
    is _start, and _start loads exactly one code pointer -- main -- before its one call
    (measured 15 Oct, sha256_digest C2). e_entry is a linked address, so this is the
    first use of `shift`; the rebased value must be in Ghidra's own entry set, or the
    run stops. Returns the Function at main. Stops on a wrong shift, an entry shape
    with other than one code pointer, or no function starting at main.
    """
    fm = prog.getFunctionManager()              # Ghidra's list of functions in this binary
    mem = prog.getMemory()                      # Ghidra's view of the binary's memory
    base = mem.getMinAddress()                  # any Ghidra address; used to turn a plain int into an Address

    # Step 1: read the entry point from the file itself, not from Ghidra
    path = str(prog.getExecutablePath())                    # where the binary came from on disk
    with open(path, "rb") as f_hand:                        # open it as raw bytes
        hdr = f_hand.read(64)                               # the ELF header is the first 64 bytes
    if hdr[:4] != b"\x7fELF" or hdr[4] != 2:                # magic bytes, then "2" = 64-bit
        raise RuntimeError(f"{path}: not a 64-bit ELF")     # wrong kind of file: stop
    e_entry, = struct.unpack_from("<Q", hdr, 24)            # the entry address: 8 bytes, little-endian, at offset 24

    # Step 2: convert the file's address into Ghidra's address
    # The file says "entry is at 0x10d0"; Ghidra loaded the file at 0x100000, so Ghidra
    # calls that same spot 0x1010d0. `shift` is that difference, computed by the harness.
    entry_off = e_entry + shift            # file address -> Ghidra address (as an int)
    entry = base.getNewAddress(entry_off)  # the same thing as a Ghidra Address object

    # Step 3: check the conversion against Ghidra's own list of entry points
    entries = [a.getOffset() for a in prog.getSymbolTable().getExternalEntryPointIterator()]                                            # Ghidra's entry points, as ints
    print(f"  {'entry e_entry':32} {e_entry:#x} + shift {shift:#x} = {entry_off:#x}  ghidra entry set {len(entries)} members, contains entry: {entry_off in entries}")
    if entry_off not in entries:                                                                                                        # our converted address must be one of them
        raise RuntimeError(f"rebased e_entry {entry_off:#x} not in Ghidra's entry set {entries} -- shift is wrong")

    # Step 4: look inside the entry function (_start) for the one pointer to code it loads
    start_fn = fm.getFunctionAt(entry)                                          # the function that begins exactly at the entry address
    if start_fn is None:                                                        # Ghidra made no function there
        raise RuntimeError(f"no function at entry {entry_off:#x}")
    candidates = []                                                             # code addresses _start points at before its first call
    for instr in prog.getListing().getInstructions(start_fn.getBody(), True):   # each instruction of _start, in order
        if instr.getFlowType().isCall():                                        # reached the call to __libc_start_main
            break                                                               # main is loaded before it, so stop here
        for ref in instr.getReferencesFrom():                                   # every address this instruction points at
            to = ref.getToAddress()                                             # the target address
            blk = mem.getBlock(to)                                              # the memory region holding that target
            if blk is not None and blk.isExecute():                             # keep it only if the target is code, not data
                candidates.append(to)
    print(f"  {'entry code pointers':32} {[f'{c.getOffset():#x}' for c in candidates]}  from {start_fn.getName()}")
    if len(candidates) != 1:                                                    # glibc's _start loads exactly one: main
        raise RuntimeError(f"expected one code pointer in _start, found {len(candidates)} -- not the glibc entry shape")

    # Step 5: the function at that pointer is main
    main_fn = fm.getFunctionAt(candidates[0])             # the function that begins exactly at the pointer
    if main_fn is None:                                   # Ghidra has no function starting there
        holder = fm.getFunctionContaining(candidates[0])  # see which function, if any, covers that address
        raise RuntimeError(f"no function starts at {candidates[0]}; containing function is "
                           f"{holder.getName() if holder else None} -- Ghidra mis-started main")

    # Step 6: if the binary still has a `main` symbol (unstripped), say whether it agrees
    syms = list(prog.getSymbolTable().getSymbols("main"))   # symbols named main; none on a stripped binary
    if syms:                                                # unstripped: compare
        agree = syms[0].getAddress().equals(candidates[0])  # same address as the one we computed?
        print(f"  {'main':32} {main_fn.getName()} at {candidates[0]}  symbol main at {syms[0].getAddress()}  {'agree' if agree else 'DISAGREE'}")
    else:                                                   # stripped: nothing to compare against
        print(f"  {'main':32} {main_fn.getName()} at {candidates[0]}  (no main symbol on this row)")
    return main_fn                                          # the starting point for every reachability walk

def direct_closure(prog, main_fn):
    """Piece 2 (ruling 26): the lower bound D -- every function reachable from main by
    following ordinary calls only. A call whose target is only known at run time
    (`call *reg`, `call *[mem]`) cannot be followed; those are counted, not followed,
    and the count is the measurement. Thunks (PLT stubs, the loader's EXTERNAL-block
    slots) are walked through but never counted: their one instruction is the loader's
    indirection, not the program's. Returns (D, direct_calls, computed_calls, parent):
    D a set of entry-point offsets, parent the who-reached-whom map the chain print
    follows back to main.
    """
    from ghidra.util.task import TaskMonitor        # Ghidra import inside the function, as scan() does
    listing = prog.getListing()                     # Ghidra's instruction-by-instruction view of the code

    seen = {main_fn.getEntryPoint().getOffset()}    # functions already reached, keyed on their start address (an int)
    parent = {}                                     # callee start -> start of the function that first reached it; main has no entry (the chain print's breadcrumbs)
    names = [main_fn.getName()]                     # the same functions by name, for the print
    work = [main_fn]                                # functions still to look inside
    direct = 0                                      # call instructions whose target Ghidra knows
    computed = 0                                    # call instructions whose target is only known at run time

    while work:                                     # breadth-first search: take one function at a time, add what it calls
        fn = work.pop(0)
        if not fn.isThunk():
            for instr in listing.getInstructions(fn.getBody(), True):    # each instruction in this function, in order
                ft = instr.getFlowType()                                 # get flow type of the instruction (i.e. call)
                if not ft.isCall():                                      # if not a call, continue
                    continue
                if ft.isComputed():                                      # if a call, is it a call through a register or pointer
                    computed += 1                                        # counted -- there is nowhere to follow it to (only known at run time)
                else:                                                    # a call to a fixed address
                    direct += 1

        for callee in fn.getCalledFunctions(TaskMonitor.DUMMY):                                                   # iterate through the list of functions called by fn
            off = callee.getEntryPoint().getOffset()                                                              # the callee's start address
            if off in seen:                                                                                       # already in D (set of functions the program can reach from `main`)
                continue
            seen.add(off)                                                                                         # add off to D
            parent[off] = fn.getEntryPoint().getOffset()                                                          # remember who got here first: the path back to main
            names.append(callee.getName() + ("@" if callee.isThunk() else "!" if callee.isExternal() else ""))    # @ = PLT stub, ! = external
            work.append(callee)                                                                                   # look inside the added function later

    print(f"  {'D direct closure from main':32} {len(seen)} functions, {direct} direct call sites, {computed} computed call sites")
    print(f"    {names[:25]}{' ...' if len(names) > 25 else ''}")   # the first 25 names: all of them on a dynamic row
    return seen, direct, computed, parent

def hosts(prog, addr):
    """Piece 3 (rulings 24, 25): which functions use the bytes at `addr`.

    The walk in piece 2 is a list of functions; evidence is an address. This turns
    the address into the function(s) whose code touches it. Only an instruction
    counts as a user -- a pointer sitting in a data table does not (ruling 24). A
    constant matched in the middle of a table has no pointer at it, because code
    points at the table's first byte, so the search walks back to find that byte
    (ruling 25). Returns (set of host entry-point offsets, note); note is one of
    "in", "ref", "back:<bytes>", "none".
    """
    fm = prog.getFunctionManager()                         # Ghidra's list of functions
    rm = prog.getReferenceManager()                        # Ghidra's record of "what points at what"
    listing = prog.getListing()                            # Ghidra's instruction-by-instruction view
    mem = prog.getMemory()                                 # Ghidra's view of memory, for block bounds

    # Step 1: is the address inside a function? (a FID match: the address is the function itself)
    fn = fm.getFunctionContaining(addr)                  # the function covering this address, or None
    if fn is not None:                                   # the address exists inside a function in prog
        return {fn.getEntryPoint().getOffset()}, "in"    # return the entry point to the function that addr is in

    def code_hosts(at):
        """Functions with an instruction that points at `at`. Pointers from data are ignored."""
        found = set()                                           # host entry points, as ints
        for ref in rm.getReferencesTo(at):                      # iterate through references Ghidra recorded as pointing to `at`
            frm = ref.getFromAddress()                          # location of the reference
            if listing.getInstructionContaining(frm) is None:   # if the reference is not inside an instruction: a data pointer, skip
                continue
            holder = fm.getFunctionContaining(frm)              # the function that the instruction belongs to
            if holder is not None:                              # instruction outside any function: nothing to credit
                found.add(holder.getEntryPoint().getOffset())
        return found

    # Step 2: does an instruction point straight at it? (a request string: the fetch call's lea)
    direct = code_hosts(addr)
    if direct:
        return direct, "ref"

    # Step 3: nothing points at it -- maybe it is mid-table. Walk back to the nearest
    #         earlier address an instruction does point at, within the window and the block.
    block = mem.getBlock(addr)                                                      # retrieve the memory block containing the address
    if block is not None and addr.getOffset() > block.getStart().getOffset():       # if the address exists within the block
        lo_off = max(block.getStart().getOffset(), addr.getOffset() - BACK_WINDOW)  # floor: block start or 2 KiB back
        for earlier in rm.getReferenceDestinationIterator(addr.subtract(1), False): # referenced addresses, starting one byte before the hit, going backward
            if earlier.getOffset() < lo_off:                                        # walked past the window: give up
                break
            back = code_hosts(earlier)                                              # does an instruction point to this address
            if back:                                                                # an instruction points to this address -> treat as table start
                return back, f"back:{addr.getOffset() - earlier.getOffset()}"       # the note records how far back
            # no: a data-only reference between the hit and the table start; keep walking

    # Step 4: no instruction anywhere uses these bytes
    return set(), "none"

def label_address(host_set, D):
    """Piece 4 (ruling 26): one of three answers for one address.

    reachable        -- a function that uses these bytes is in D (main gets there by
                        ordinary calls)
    blocked_indirect -- some function uses these bytes, but none of them is in D: the
                        only way there runs through a call Ghidra could not follow
    not_reachable    -- no instruction anywhere uses these bytes
    """
    if host_set & D:               # at least one user is in D
        label = "reachable"
    elif host_set:                 # users exist, but none in D
        label = "blocked_indirect"
    else:                          # no users at all
        label = "not_reachable"
    assert label != "reachable" or (host_set & D), "reachable without a host in D"
    return label

def reachability(prog, shift, claims):
    """Reachability channel (rulings 24-28): can main reach the code that uses each
    piece of evidence? Finds main from the ELF entry point (the first use of `shift`),
    walks every ordinary call from it to build D, resolves each `where` address to the
    functions whose instructions use it, and labels each address reachable (a host is
    in D), blocked_indirect (hosted, but only behind a call Ghidra could not follow) or
    not_reachable (no instruction uses it). Appends reachability:<label> to `signals`:
    `reachable` once per distinct host as reachability:reachable:<host> (ruling 31;
    `main` spelled literally), the other two bare, once per claim. Runs last, over the
    merged claims.
    """
    main_fn = find_main(prog, shift)
    D, n_direct, n_computed, parent = direct_closure(prog, main_fn)
    main_off = main_fn.getEntryPoint().getOffset()          # where every chain ends
    chained = set()                                         # hosts whose chain has already been printed
    fm = prog.getFunctionManager()                          # to turn a host's address back into a name, for the print
    base = prog.getMemory().getMinAddress()                 # any Ghidra address; turns an int into an Address
    labels = {}                                             # family -> list of labels, one per address (piece 5 reads this)

    def chain(off):
        """Names from a function in D back up to main, following who-reached-whom."""
        out = []                                                            # the chain of names, host first
        while off != main_off:                                              # walk until main
            out.append(fm.getFunctionAt(base.getNewAddress(off)).getName()) # the functions name
            off = parent[off]                                               # step to the function's parent function (the function that reached it)
        out.append(main_fn.getName())                                       # append main last
        return out

    for c in claims:                                        # one claim per family
        fam = c["family"]                                   # the family this claim is about
        labels[fam] = []                                    # its labels start empty
        reach_hosts = set()                                 # the functions in D that earned a `reachable` for this claim
        shown = 0                                           # how many addresses printed so far for this claim
        for hx in c["where"]:                               # every evidence address, as a hex string
            addr = base.getNewAddress(int(hx, 16))          # hex string -> int -> Ghidra Address
            host_set, note = hosts(prog, addr)              # piece 3: who uses these bytes, and how that was found
            lab = label_address(host_set, D)                # piece 4: the answer for this address
            labels[fam].append(lab)                         # kept for piece 5
            if lab == "reachable":
                reach_hosts |= host_set & D                 # remember who reached it
            if lab == "reachable" or shown < 4:             # print every reachable address, and the first few of the rest
                who = [fm.getFunctionAt(base.getNewAddress(h)).getName() for h in sorted(host_set)][:3]   # up to three host names
                print(f"    {fam:10} {hx:>10} {note:12} {lab:16} {who}")
                if lab == "reachable":                                                                    # show how main gets to the host
                    for h in sorted(host_set & D):                                                        # the host(s) that are in D
                        if h != main_off and h not in chained:                                            # main itself needs no chain; each host printed once
                            chained.add(h)
                            print(f"      {' <- '.join(chain(h))}")
                shown += 1
        tally = {k: labels[fam].count(k) for k in ("reachable", "blocked_indirect", "not_reachable")}   # how many of each
        print(f"  {'reach ' + fam:32} {tally}")
        for h in sorted(reach_hosts):                                                                   # one entry per host, in address order
            host = "main" if h == main_off else fm.getFunctionAt(base.getNewAddress(h)).getName()       # main spelled literally: on a stripped row its Ghidra name is FUN_...
            c["signals"].append(f"reachability:reachable:{host}")
        for k in ("blocked_indirect", "not_reachable"):
            if tally[k]:
                c["signals"].append(f"reachability:{k}")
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
