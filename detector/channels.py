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
_PROF = None     # cache: (families, excludes, rows, banners, api_ops); same reason as _SIGS

BACK_WINDOW = 2048   # ruling 29: how far back (bytes) to look for a table's start when a
                     # constant was matched mid-table; the largest signature table is 2 KiB

OPERATIONS = {1, 2, 3, 4, 5, 10, 11, 12, 13, 14, 15, 20, 21, 22}   # the operation numbers core_dispatch.h defines (C1): digest 1 ... store 22; a profile row naming any other number is a typo
ROLES = ("digest", "encrypt", "mac", "keygen", "sign", "agree")    # the role words the tables doc §9 allows; printed by piece 12, never written to a row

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
    """Read detector/profile.toml once and return (families, excludes, rows, banners,
    api_ops).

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
    api_ops  -- one dict per [[api_operations]] entry (piece 12, ruling 36): name,
                pattern (compiled, applied with re.search to the name of a function
                main calls -- the anchors are part of the pattern), operations (a
                non-empty list of ints from OPERATIONS), role (one of ROLES). The ten
                rows measured 21 Oct on the fifteen sources: what each API call means
                in the provider's numbering, so routing can keep only the tables the
                program asks for.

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

    api_ops = []                        # the [[api_operations]] rows, one dict each
    for a in data["api_operations"]:    # each row as written in profile.toml
        name = a["name"]                # the row's short name, for error messages
        operations = a["operations"]    # the operation numbers this API call implies
        role = a["role"]                # the role word for the print

        # Every operation number must be one core_dispatch.h defines (C1). A number
        # outside the set would make routing drop every table, silently.
        bad = [o for o in operations if o not in OPERATIONS]                                         # numbers not in the allowed set
        if bad:                                                                                      # at least one
            raise ValueError(f"profile.toml api_operations row {name!r}: unknown operations {bad}")

        # A row with no operations routes nothing: a damaged row, not a print-only row.
        if not operations:                                                                           # empty list
            raise ValueError(f"profile.toml api_operations row {name!r}: operations is empty")

        # The role is a §9 word; anything else is a typo that would reach the log.
        if role not in ROLES:                                                                        # not one of the six
            raise ValueError(f"profile.toml api_operations row {name!r}: unknown role {role!r}")

        pattern = re.compile(a["pattern"])                                                          # compiled once here; a bad regex raises here, not per callee
        api_ops.append({"name": name, "pattern": pattern, "operations": operations, "role": role})   # notes is read and ignored, as elsewhere

    _PROF = (families, excludes, rows, banners, api_ops)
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

    print("=" * 32 + "CONSTANT TABLES" + "=" * 32)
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

    families, excludes, rows, _, _ = load_profile()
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

    print("=" * 32 + "FUNCTION ID" + "=" * 32)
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
    print(f"  {'FID unmapped':32} {len(unmapped)}  (library functions FID recognised whose names carry no family word -- memory, error and I/O code; not evidence)")   # how many functions had no family
    print(f"  {'FID dropped (disagree)':32} {len(dropped)}  (one body FID matched to several names that point to different families -- evidence for none)")            # how many functions couldn't agree on a family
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
    _, _, _, rows, _ = load_profile()                                  # only the banner rows
    families = load_signatures()[0]                                 # the vocabulary fixes the output order
    mem = prog.getMemory()
    rm = prog.getReferenceManager()                                 # who references an address: the string-start test, and the print
    fm = prog.getFunctionManager()                                  # which function a reference comes from, for the print
    sigs_by_family = {f: set() for f in families}                   # family -> {"banner:<text>"}; a set dedups repeated literals
    hits_by_family = {f: [] for f in families}                      # family -> list of hit addresses; built in vocabulary order
    base = mem.getMinAddress()                                      # scan() returns ints; base.getNewAddress(int) makes them Addresses

    print("=" * 32 + "BANNERS" + "=" * 32)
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
        # the per-hit lines were cut 27 Oct (D7a): the tally and the texts carry what the log cites
        tally = {"function": 0, "data": 0, "none": 0}
        for _, _, _, who in kept:
            tally["function" if who not in ("data", "none") else who] += 1
        print(f"  {r['name']:32} {len(raw)} anchor hits, {len(kept)} kept {tally}, texts {sorted(set(k[1] for k in kept))}")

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

def direct_closure(prog, seeds, label=None):
    """Piece 2, changed by piece 9 (rulings 26, 37): the direct-call closure from a set
    of starting functions. With seeds=[main_fn] and no label this is D, the lower
    bound from main, exactly as before. With the functions of a request's dispatch
    table as seeds and the request text as label it is D'(request): everything the
    implementation reaches by ordinary calls. Walk, counts and thunk rule unchanged.
    A call whose target is only known at run time is counted, never followed -- inside
    D' that count is the implementation's own indirect calls, a stated limit.
    `parent` maps callee start -> start of the function that first reached it; a seed
    of a D' walk maps to `label` (a string, never an int), the marker piece 11's chain
    print reads as "end of chain: the dispatch table for <label>". main has no entry.
    Returns (closure, direct_calls, computed_calls, parent); closure is a set of
    entry-point offsets.
    """
    from ghidra.util.task import TaskMonitor        # Ghidra import inside the function, as scan() does
    listing = prog.getListing()                     # Ghidra's instruction-by-instruction view of the code

    seen = {s.getEntryPoint().getOffset() for s in seeds}    # seed functions already reached, keyed on start address; seed functions can be from main alone for D or the dispatch-table functions for D'
    parent = {}                                              # callee start -> start of the function that first reached it; main has no entry (the chain print's breadcrumbs)
    if label is not None:                                    # a D' walk: mark each seed as the end of a chain
        for s in seeds:                                      # each dispatch-table function
            parent[s.getEntryPoint().getOffset()] = label    # its "parent" is the request text -- piece 11 prints it as <= "SHA2-256"
    work = list(seeds)                                       # functions still to look inside
    direct = 0                                               # call instructions whose target Ghidra knows
    computed = 0                                             # call instructions whose target is only known at run time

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
            work.append(callee)                                                                                   # look inside the added function later

    what = "D direct closure from main" if label is None else f"D'({label}) from {len(seeds)} seeds"          # the print's first column: which walk this was
    print(f"  {what:32} {len(seen)} functions, {direct} direct call sites, {computed} computed call sites")   # same numbers as before, under the new heading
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

def cstring(mem, addr, cap=256):
    """Read the text at `addr` up to its NUL (or `cap` bytes)"""
    from ghidra.program.model.mem import MemoryAccessException    # Ghidra import inside the function, as elsewhere
    buf = []                                                      # bytes read so far
    try:
        for i in range(cap):                                      # at most `cap` bytes
            bval = mem.getByte(addr.add(i)) & 0xff                # one byte; Java bytes are signed, so mask 0..255
            if bval == 0:                                         # NUL = end of C string
                break
            buf.append(bval)                                      # keep the byte
    except MemoryAccessException:                                 # ran off the end of memory; treat as end of string
        pass
    return bytes(buf).decode("ascii","replace")                   # bytes -> text; a non-ASCII byte becomes U+FFFD

def resolve_request(prog, text):
    """Piece 7 (rulings 33, 34, 35 first half): the lookup OpenSSL does at run time, done
    on the file. Given a request string the program holds ("SHA2-256"), find every
    algorithm entry -- the 32-byte record {names, property, dispatch, description} in a
    provider table -- whose names string lists the request as one of its colon-separated
    names, case-insensitively (ruling 34). Returns the entries as Addresses, sorted.

    Six steps: scan for the text; find the whole string each hit sits in (the request may
    be the second name in "SHA2-256:SHA-256:..."); keep strings where a name equals the
    request; find every 8-byte word in memory holding the string's address -- read from
    the file's own data, so identical on a stripped row and its unstripped twin, where
    Ghidra's data references are not (ruling 24; measured on sha256_digest C3/C4, 21
    Oct); keep only words that sit in a record whose second word points at a
    "provider=..." string (the shape of an algorithm entry -- the name-to-type table
    holds pointers to bare names too, and is not one); dedup. The scan is byte-exact and
    the compare is case-folded: on this corpus both spellings are canonical, a stated
    limit. Called by piece 11, once per seed.
    """
    from ghidra.program.model.mem import MemoryAccessException   # Ghidra import inside the function
    mem = prog.getMemory()                                       # Ghidra's view of the binary's memory
    base = mem.getMinAddress()                                   # any Ghidra address; turns a plain int into an address
    want = text.casefold()                                       # the request, lower-cased once, for the compare
    CAP = 256                                                    # the longest string we will walk, either direction

    def string_start(addr, block):
        """Walk back from `addr` to the first byte after the previous NUL (or the block start)."""
        lo = block.getStart().getOffset()                        # cannot walk past the start of the memory block
        cur = addr                                               # where we are now
        for _ in range(CAP):                                     # never more than CAP bytes back
            if cur.getOffset() <= lo:                            # reached the beginning of the block
                return cur
            if (mem.getByte(cur.subtract(1)) & 0xff) == 0:       # the byte before is NUL: `cur` starts the string
                return cur
            cur = cur.subtract(1)                                # step one byte back
        return None                                              # no NUL within CAP: not a string we recognize

    # Steps 1-3: every string in memory that lists `text` as one of its names
    strings = {}                                                 # string start (int) -> its text; one per string
    for off in scan(prog, text.encode("ascii")):                 # step 1: every address where the request's bytes occur
        addr = base.getNewAddress(off)                           # int -> address
        block = mem.getBlock(addr)                               # the memory block containing the hit
        if block is None or not block.isLoaded():                # not loaded memory: skip
            continue
        start = string_start(addr, block)                        # step 2: the start of the string the hit sits in
        if start is None or start.getOffset() in strings:        # no start found, or string already seen
            continue
        s = cstring(mem, start, CAP)                             # the whole string start to NUL
        names = [p.casefold() for p in s.split(":")]             # step 3: names = list of lowercase names in the whole string
        if want not in names:                                    # the requested string is not in names
            continue
        strings[start.getOffset()] = s                           # if the requested string is in s, keep it and add it to the dict

    # Steps 4-5: every pointer word to a kept string that sits inside an algorithm entry
    entries = set()                                             # entry addresses (ints); a set dedups
    rejected = 0                                                # pointer word that failed the "provider=" shape test
    for soff in sorted(strings):                                # each kept string, in address order
        for poff in scan(prog, struct.pack("<Q", soff)):        # step 4: every place the string's address appears as a little-endian 8-byte value -- a pointer to it, read from the file's bytes, not from Ghidra's notes
            frm = base.getNewAddress(poff)                      # that place, as an Address: a candidate entry's first word
            try:
                prop = mem.getLong(frm.add(8))                     # step 5: the entry's second word, 8 bytes on, relocated by Ghidra
            except MemoryAccessException:                          # no readable word: not an entry
                rejected += 1
                continue
            if not cstring(mem, base.getNewAddress(prop), CAP).startswith("provider="):   # second word must name a property string
                rejected += 1                                                             # a name table, not an algorithm entry
                continue
            entries.add(frm.getOffset())                                                  # step 6: it is an entry; keep its address

    # Report
    if entries:
        print(f"  {'resolve ' + repr(text):32} {len(strings)} strings, {len(entries)} entries "
              f"{[f'{e:#x}' for e in sorted(entries)]}  ({rejected} pointer words rejected by the provider= test)")   # "data pointers" -> "pointer words"
    else:
        print(f"  {'resolve ' + repr(text):32} no provider tables in image  ({len(strings)} strings, {rejected} rejected)")
    return [base.getNewAddress(e) for e in sorted(entries)]       # Addresses, sorted; piece 8 reads at entry + 16

def dispatch_functions(prog, entry, shift):
    """Piece 8: from an algorithm entry to the functions that implement the algorithm.

    An entry's third word (entry + 16) points at its dispatch table: 16-byte pairs of
    {function id, function pointer}, ending at {0, 0} (C2: the SHA-256 table at
    0x5ccc40 has nine pairs). This reads the pointer, walks the pairs, and returns
    [(id, Function), ...] in table order. The pointer is read twice and must agree:
    once from Ghidra (relocated) and once from the file on disk (the linked address,
    i.e. the relocation addend) rebased by `shift` -- the second and last place a
    linked address meets a Ghidra address. A pointer with no function under it, or a
    table with no terminator, stops the run.
    """
    mem = prog.getMemory()                                        # Ghidra's view of the binary's memory
    fm = prog.getFunctionManager()                                # Ghidra's list of functions
    base = mem.getMinAddress()                                    # any Ghidra address; turns a plain int into an Address
    PAIR = 16                                                     # one dispatch pair: 8-byte id + 8-byte pointer
    MAX_PAIRS = 64                                                # no OpenSSL dispatch table is this long; past it the pointer was wrong

    # Step 1: the dispatch pointer -- the entry's third word, as Ghidra holds it (relocated)
    word_at = entry.add(16)                                       # where the third word lives
    tbl_off = mem.getLong(word_at)                                # dispatch pointer's value per Ghidra, as an int
    table = base.getNewAddress(tbl_off)                           # the dispatch pointer as an address

    # Step 2: cross-check -- read the same word from the file on disk. The file holds the
    # linked address (C2: data word and relocation agree); + shift must give Ghidra's value.
    # This is the second meeting point of a linked address and a Ghidra address (find_main is the first)
    src = mem.getAddressSourceInfo(word_at)                       # where in the file these bytes came from
    foff = src.getFileOffset() if src is not None else -1         # the file offset or -1 if Ghidra does not know
    if foff < 0:                                                  # bytes not backed by the file: stop
        raise RuntimeError(f"entry {entry}: third word has no file offset -- not file-backed data")
    with open(str(prog.getExecutablePath()), "rb") as f_hand:     # the binary is on disk
        f_hand.seek(foff)                                         # jump to the word
        raw, = struct.unpack("<Q", f_hand.read(8))                # 8 bytes, little endian: the linked address
    print(f"  {'dispatch cross-check':32} raw {raw:#x} + shift {shift:#x} = {raw + shift:#x}  ghidra {tbl_off:#x}  {'agree' if raw + shift == tbl_off else 'DISAGREE'}")
    if raw + shift != tbl_off:                                    # file and Ghidra disagree: the shift or the word is wrong
        raise RuntimeError(f"entry {entry}: raw {raw:#x} + shift {shift:#x} != ghidra {tbl_off:#x}")

    # Steps 3-4: walk the pairs to the {0, 0} terminator; every pointer must be a function
    pairs = []                                                    # (id, Function), in table order
    for k in range(MAX_PAIRS):                                    # pair k starts at table + 16k
        at = table.add(k * PAIR)                                  # this pair's address
        did = mem.getLong(at)                                     # first word: the function id (1 = newctx, 3 = update, ...)
        ptr = mem.getLong(at.add(8))                              # second word: the function pointer (address)
        if did == 0 and ptr == 0:                                 # {0, 0} end of table
            break
        fn = fm.getFunctionAt(base.getNewAddress(ptr))            # the function that starts at exactly this pointer
        if fn is None:                                            # no function there: a stop not a skip
            raise RuntimeError(f"dispatch {table}: id {did} points at {ptr:#x}, no function starts there")
        pairs.append((did, fn))                                   # keep it
    else:                                                         # the loop ran MAX_PAIRS times with no {0, 0}
        raise RuntimeError(f"dispatch {table}: no terminator within {MAX_PAIRS} pairs -- wrong table")

    # Step 5: report
    print(f"  {'dispatch ' + f'{tbl_off:#x}':32} {len(pairs)} entries {[(d, f.getName()) for d, f in pairs]}")
    return pairs                                                  # piece 9 seeds a walk from these functions

def operation_of_table(prog, entry):
    """Piece 12, table side (ruling 35 as revised; the three steps measured in C3): which
    operation number the provider's query function hands this entry's table out for.

    Entries sit in one algorithm table per operation (digests 1, key management 10, ...),
    and deflt_query is a chain of "compare the operation number; jump to a lea of that
    table". So: walk back over the 32-byte entries to the table's first row -- the first
    row an instruction points at; find the conditional jump whose target is that instruction
    and read the cmp just before it -- or, when no jump lands there, the jne just above the
    lea and the cmp above that -- or, when the switch is dense (-O2 and LTO, piece 13), the
    index of the position-independent jump-table slot that lands on the lea; the immediate
    or the index is the operation number. Returns
    (table start offset, operation number). The number is None ("unknown") when the walk
    meets an all-zero row first (the previous table's terminator: this table is handed
    out some other way), when no shape is found, or when the instruction before
    the jump is not a cmp with an immediate. Unknown is a kept answer -- routing never
    drops what it cannot read. Called by piece 12's filter in reachability(), per entry.
    """
    from ghidra.program.model.mem import MemoryAccessException    # Ghidra import inside the function, as elsewhere
    mem = prog.getMemory()                                        # Ghidra's view of the binary's memory
    rm = prog.getReferenceManager()                               # Ghidra's record of "what points at what"
    fm = prog.getFunctionManager()                                # Ghidra's list of functions
    listing = prog.getListing()                                   # Ghidra's instruction-by-instruction view
    ENTRY = 32                                                    # one algorithm entry: four 8-byte words
    MAX_ENTRIES = 512                                             # no algorithm table is this long; past it the entry was wrong
    block = mem.getBlock(entry)                                   # the memory block the entry sits in
    lo = block.getStart().getOffset()                             # the walk back may not leave that block

    def code_refs(at):
        """Addresses of instructions that point at `at`; pointers from data are ignored."""
        out = []                                                  # instruction addresses found
        for ref in rm.getReferencesTo(at):                        # everything Ghidra recorded as pointing at `at`
            frm = ref.getFromAddress()                            # where the pointer sits
            if listing.getInstructionContaining(frm) is not None: # inside an instruction: code, keep it
                out.append(frm)
        return out

    # Step 1: walk back one entry at a time until a row that code points at -- the table's first row
    start, leas = None, []                                        # the first row, and the instructions pointing at it
    for k in range(MAX_ENTRIES):                                  # row k is k entries before the one we were given
        at = entry.subtract(k * ENTRY)                            # that row's address
        if at.getOffset() < lo:                                   # walked out of the block: no table start found
            return None, None
        try:
            first = mem.getLong(at)                               # the row's first word (an entry's names pointer)
        except MemoryAccessException:                             # unreadable: no table start found
            return None, None
        if first == 0:                                            # an all-zero row: the previous table's terminator, so no code points at ours
            return None, None
        leas = code_refs(at)                                      # does an instruction point at this row?
        if leas:                                                  # yes: this row starts the table
            start = at
            break
    else:                                                         # MAX_ENTRIES rows back and nothing pointed at any of them
        return None, None

    def cmp_immediate(instr):
        """The number a cmp instruction compares against, or None if `instr` is not that."""
        if instr is None or not instr.getMnemonicString().upper().startswith("CMP"):    # not a cmp at all
            return None
        for i in range(instr.getNumOperands()):                                         # the cmp's operands: a register or memory slot, and a number
            sc = instr.getScalar(i)                                                     # the operand as a number, or None if it is not one
            if sc is not None:                                                          # found the immediate
                return int(sc.getUnsignedValue())
        return None                                                                     # a cmp of two registers: no number to read

    # Step 2: the conditional jump whose target is the lea; Step 3: the cmp just before it
    for lea in leas:                                                                          # usually one: the lea inside the query function
        for ref in rm.getReferencesTo(lea):                                                   # everything pointing at the lea's address
            if not ref.getReferenceType().isConditional():                                    # only a conditional jump counts (the je of the compare chain)
                continue
            op = cmp_immediate(listing.getInstructionBefore(ref.getFromAddress()))            # the cmp just before the jump, read by the helper (was five lines inline)
            if op is not None:                                                                # a readable compare: the operation number
                return start.getOffset(), op

    # Step 4: the other shape the compiler emits -- "compare; jump if NOT equal; lea". No
    # jump lands on the lea; the jump just above it leaves, and the cmp above that holds
    # the same number. Measured on rsa_keygen C4, 22 Oct: one of eight tables (0x6bc420).
    for lea in leas:                                                                 # the same instruction(s) as step 2
        prev = listing.getInstructionBefore(lea)                                     # the instruction just above the lea
        if prev is None or prev.getMnemonicString().upper() not in ("JNZ", "JNE"):   # only "jump if not equal" means the lea is the equal case
            continue
        op = cmp_immediate(listing.getInstructionBefore(prev.getAddress()))          # the cmp above the jne
        if op is not None:                                                           # readable: the operation number
            return start.getOffset(), op

    # Step 5: the dense-switch shape the compiler emits at -O2 and LTO -- "cmp N; ja default;
    # lea table; movslq (table, op, 4); add table; jmp *". No compare names the case: the
    # operation is the index of the jump-table slot that lands on the lea. A slot is a signed
    # 32-bit offset from the table's own address, so Ghidra addresses meet Ghidra addresses
    # and no shift is involved. Measured on sha256_digest C7 (deflt_query), 28 Oct.
    MAX_SLOTS = 64                                                               # no query switch has this many cases; past it the cmp was wrong
    for lea in leas:                                                             # the same instruction(s) as steps 2 and 4
        fn = fm.getFunctionContaining(lea)                                       # the query function the lea sits in
        if fn is None:                                                           # no function there: not this shape
            continue
        ja = None                                                                # the "jump if above" that guards the switch
        for instr in listing.getInstructions(fn.getBody(), True):                # the function's instructions, lowest address first
            if instr.getMnemonicString().upper() == "JA":                        # the guard found
                ja = instr
                break
        if ja is None:                                                           # no guard: not this shape
            continue
        bound = cmp_immediate(listing.getInstructionBefore(ja.getAddress()))     # the cmp above the ja: the highest case number
        if bound is None or bound + 1 > MAX_SLOTS:                               # unreadable, or too many cases: not this shape
            continue
        nxt = listing.getInstructionAfter(ja.getAddress())                       # the instruction after the ja: the lea of the jump table
        if nxt is None or nxt.getMnemonicString().upper() != "LEA":              # not a lea: not this shape
            continue
        tbl = None                                                               # the jump table's address
        for ref in rm.getReferencesFrom(nxt.getAddress()):                       # what that lea points at
            if mem.getBlock(ref.getToAddress()) is not None:                     # a loaded address: the table
                tbl = ref.getToAddress()
                break
        if tbl is None:                                                          # the lea points at nothing loaded: not this shape
            continue
        for i in range(bound + 1):                                               # slot i is case i: the switch starts at 0
            try:
                slot = mem.getInt(tbl.add(4 * i))                                # signed 32-bit offset from the table to the case
            except MemoryAccessException:                                        # ran off the block: stop reading slots
                break
            if tbl.getOffset() + slot == lea.getOffset():                        # this slot lands on our lea: i is the operation
                return start.getOffset(), i
    # Step 6: the compare-tree shape the compiler emits for a small switch at -O2 and LTO --
    # "cmp N; mov $0,%edx; lea table; cmovne %rdx,%rax; ret". No jump lands on the lea and
    # nothing conditional sits above it; the lea runs unconditionally and the *selection* is
    # the cmov after it, so the operation is the immediate of the nearest cmp above the lea,
    # past any mov. Measured on dhparam_gen C7 (base_query -> base_encoder, op 20), 30 Oct.
    for lea in leas:                                                                # the same instruction(s) as steps 2, 4 and 5
        nxt = listing.getInstructionAfter(lea)                                      # the instruction just after the lea
        if nxt is None or not nxt.getMnemonicString().upper().startswith("CMOV"):   # not followed by a conditional move: not this shape
            continue
        instr = listing.getInstructionBefore(lea)                                   # start walking back from the lea
        for _ in range(3):                                                          # at most three instructions back: cmp, mov, maybe one more
            if instr is None:                                                       # ran off the start of the block
                break
            if instr.getMnemonicString().upper().startswith("MOV"):                 # a mov (the cmov's alternate value): skip it
                instr = listing.getInstructionBefore(instr.getAddress())            # step back one more
                continue
            op = cmp_immediate(instr)                                               # anything else must be the cmp: read its number
            if op is not None:                                                      # readable: the operation number
                return start.getOffset(), op
            break                                                                   # not a cmp either: not this shape
    return start.getOffset(), None                                                  # a table start, but no shape read: unknown

def operations_called(prog, main_fn, api_ops):
    """Piece 12, program side (ruling 36 as revised; C5, C6): which operations the program
    asks the library for, read from the API functions main calls directly.

    The program never says "operation 10"; it calls EVP_PKEY_keygen, and that name means
    operation 10. `api_ops` is the [[api_operations]] table from profile.toml: ten rows,
    each a compiled pattern on a callee's name, the operations that name implies, and a
    role. For every function main calls by a fixed address, take its name (the FID label
    on a static row, the import name on a dynamic row; a "FID_conflict:" prefix and a
    trailing "@" are stripped), match it against every row, and collect. Returns
    (operations, roles, calls): two sets, and a sorted list of (name, operations, role)
    for the print. An empty `operations` set means there is nothing to route by; the
    caller prints "routing: off" with that reason. Called once per row by piece 12's
    filter in reachability().
    """
    from ghidra.util.task import TaskMonitor                      # Ghidra import inside the function, as elsewhere
    ops = set()                                                   # operation numbers the program asks for
    roles = set()                                                 # the roles those rows carry (printed, never written to the row)
    calls = []                                                    # (callee name, operations, role) per matched callee, for the print
    seen = set()                                                  # callee names already handled; an API called from two places counts once

    for callee in main_fn.getCalledFunctions(TaskMonitor.DUMMY):      # every function main calls by a fixed address (never a computed call)
        name = callee.getName()                                       # its name: FID label, .symtab name, or import name
        if name.startswith("FID_conflict:"):                          # FID could not pick between near-identical bodies: keep the name after the marker
            name = name[len("FID_conflict:"):]
        name = name.rstrip("@")                                       # a dynamic row's import marker, if the name carries one
        if name in seen:                                              # same API already matched
            continue
        seen.add(name)                                                # remember it
        for row in api_ops:                                           # each row of the profile table
            if row["pattern"].search(name):                           # the row's pattern matches this callee's name
                ops.update(row["operations"])                         # add the operations that name implies
                roles.add(row["role"])                                # and the role
                calls.append((name, row["operations"], row["role"]))  # keep the match for the print

    calls.sort()                                                                                # getCalledFunctions is unordered; sort by name so two runs print alike
    shown = [f"{n} -> ({', '.join(str(o) for o in o_list)}, {r})" for n, o_list, r in calls]    # example: "EVP_PKEY_keygen -> (10, keygen)"
    print(f"  {'main calls':32} {shown if shown else 'no API in the profile table'}")           # one line: what main asks for
    return ops, roles, calls                                                                    # the filter reads ops; roles and calls are for the print

def label_address(host_set, D, Dprime):
    """Piece 4, changed by piece 10 (rulings 26, 32, 37): one of four answers for one
    address, plus the requests that earned the fourth. `host_set` is the functions
    whose code uses the bytes at the address; D is the walk from main; Dprime is
    {request text: the walk from that request's dispatch-table functions}. Tested in
    this order, so a host in both D and a D' reads reachable (ruling 37):

    reachable          -- a host is in D (main gets there by ordinary calls)
    reachable_dispatch -- no host in D, but a host is in some D'(req): the code that
                          uses these bytes belongs to the implementation the program's
                          request resolves to; the list names every such request
    blocked_indirect   -- hosted, in no set: only behind a call the walk cannot follow
    not_reachable      -- no instruction anywhere uses these bytes

    Returns (label, requests); requests is non-empty only for reachable_dispatch.
    """
    if host_set & D:                                                   # at least one user is in D
        label, reqs = "reachable", []                                  # the answer, and no request list for this label
    else:                                                              # no user in D: try the dispatch walks
        reqs = sorted(r for r, s in Dprime.items() if host_set & s)    # every request whose walk holds a user of these bytes; sorted so the print is stable
        if reqs:                                                       # at least one such request
            label = "reachable_dispatch"                               # the fourth answer
        elif host_set:                                                 # users exist, but none in D or Dprime
            label = "blocked_indirect"
        else:                                                          # no users at all
            label = "not_reachable"
    assert label != "reachable" or (host_set & D), "reachable without a host in D"
    assert (label == "reachable_dispatch") == bool(reqs), "reachable_dispatch and the request list disagree"   # the fourth label and its request list come together or not at all
    return label, reqs

def reachability(prog, shift, claims):
    """Reachability channel (rulings 24-28, 32-33, 37): can main reach the code that
    uses each piece of evidence -- directly, or through the algorithm it asked for?

    Pass 1 finds main from the ELF entry point (the first use of `shift`), walks every
    ordinary call from it to build D, and resolves every `where` address to the
    functions whose instructions use it (hosts). The strings an instruction in main
    points at are the program's requests (ruling 33, relaxed 28 Oct: main among the
    hosts, not the only host -- from -O1 up the compiler emits literals as mergeable
    strings and the linker folds the program's copy with the library's identical ones,
    so the string gains library co-hosts; a library-only string still never seeds,
    because main never points at one). Resolution then does the provider's lookup on
    the file for each request: record (piece 7), dispatch table (piece 8), and a second
    walk D'(request) from the dispatch functions (piece 9). Between the two, routing
    (piece 12, rulings 35-36): each entry's table is read for the operation number the
    provider hands it out under, main's direct callees are read for the operations the
    program asks for ([[api_operations]]), and an entry is dropped only when its
    table's operation is known and not among them. Unknown is kept. With no API in the
    table, routing is off and every entry is kept, as before. Pass 2 labels every address
    (piece 10): reachable (a host in D), reachable_dispatch (a host in some D'),
    blocked_indirect (hosted, in no walk), not_reachable (no instruction uses it).

    Appends to `signals`: reachability:reachable:<host> once per host (ruling 31, main
    spelled literally); reachability:reachable_dispatch:<request> once per request
    whose D' holds a host of this claim's evidence (ruling 32); the other two bare,
    once per claim. Two passes because the seeds are only known after the banner
    addresses are hosted, and those follow the constants and FID addresses in `where`.
    Runs last, over the merged claims.
    """
    print("=" * 32 + "REACHABILITY" + "=" * 32)
    main_fn = find_main(prog, shift)
    D, n_direct, n_computed, parent = direct_closure(prog, [main_fn])
    main_off = main_fn.getEntryPoint().getOffset()                                      # where every chain ends
    chained = set()                                                                     # (host, request-or-None) pairs whose chain has been printed
    fm = prog.getFunctionManager()                                                      # to turn a host's address back into a name, for the print
    mem = prog.getMemory()                                                              # Ghidra's view of memory, for reading the request strings
    base = mem.getMinAddress()                                                          # any Ghidra address; turns an int into an Address
    labels = {}                                                                         # family -> list of labels, one per address (piece 5 reads this)
    LABELS = ("reachable", "reachable_dispatch", "blocked_indirect", "not_reachable")   # the four answers, in print order

    def chain(off, par):
        """Names from a host back to main, following the who-reached-whom map `par`.
        A D chain ends at main (no parent entry). A D' chain ends at a seed, whose
        parent is the request text: printed as <= "SHA2-256", then main."""
        out = []                                                                   # the chain of names, host first
        while True:                                                                # step back until the walk's start
            out.append(fm.getFunctionAt(base.getNewAddress(off)).getName())        # this function's name
            nxt = par.get(off)                                                     # who reached it, or None for main
            if nxt is None:                                                        # main: the chain is complete
                break
            if isinstance(nxt, str):                                               # a D' seed: its "parent" is the request text
                out[-1] += f' <= "{nxt}"'                                          # the dispatch table the request resolved to
                out.append(main_fn.getName())                                      # and main, which held the request
                break
            off = nxt                                                              # ordinary step: the function that reached this one
        return out

    # ---- Pass 1: host every address; collect the seeds ---------------------------------
    hosted = {}                                                          # family -> list of (hex address, host set, note); labelled in pass 2
    seeds = []                                                           # request texts main points at, in first-seen order, each once
    for c in claims:                                                     # one claim per family
        fam = c["family"]                                                # the family this claim is about
        hosted[fam] = []                                                 # its hosted addresses start empty
        for hx in c["where"]:                                            # every evidence address, as a hex string
            addr = base.getNewAddress(int(hx, 16))                       # hex string -> int -> Ghidra Address
            host_set, note = hosts(prog, addr)                           # piece 3: who uses these bytes, and how that was found
            hosted[fam].append((hx, host_set, note))                     # kept for pass 2
            if note == "ref" and main_off in host_set:                   # an instruction in main points at it, whatever else does: a request (ruling 33 as relaxed 28 Oct)
                req = cstring(mem, addr)                                 # the request text
                if req and req not in seeds:                             # keep each text once
                    seeds.append(req)
    print(f"  {'seeds from main':32} {seeds}")                           # what the program asked OpenSSL for

    # ---- Routing, program side: what the program asks for (piece 12) ------------------
    _, _, _, _, api_ops = load_profile()                                 # the [[api_operations]] rows: API name -> operation numbers
    called, roles, _ = operations_called(prog, main_fn, api_ops)         # the operations main's direct calls imply; prints "main calls"
    tables = {}                                                          # table start -> operation number, every table any entry sat in (for the print)
    unroutable = 0                                                       # entries kept because their table's operation could not be read

    # ---- Resolve: one D' per request ----------------------------------------------------
    Dprime = {}                                                          # request text -> its closure set (ruling 37: one per request, kept apart)
    parents = {}                                                         # request text -> that walk's parent map, for the chain print
    for req in seeds:                                                    # each request main holds
        entries = resolve_request(prog, req)                             # piece 7: every algorithm entry naming this request (46 for "RSA")
        kept = []                                                        # the entries routing lets through
        dropped = {}                                                     # operation number -> how many entries it cost, for the print
        for e in entries:                                                # each entry, in address order
            start, op = operation_of_table(prog, e)                      # piece 12, table side: which table it sits in, and that table's operation
            tables[start if start is not None else e.getOffset()] = op   # record it; a table with no readable start is listed under the entry itself
            if not called:                                               # routing off: nothing to compare against, keep everything (piece 11's behaviour)
                kept.append(e)
            elif op is None:                                             # the table's operation could not be read: keep, and say so
                unroutable += 1
                kept.append(e)
            elif op in called:                                           # the program asks for this operation: keep
                kept.append(e)
            else:                                                        # the program never asks for this operation: drop
                dropped[op] = dropped.get(op, 0) + 1
        print(f"  {'routing ' + repr(req):32} {len(entries)} entries -> {len(kept)} kept, "
              f"{sum(dropped.values())} dropped {dict(sorted(dropped.items()))}")   # e.g. routing 'RSA'  46 entries -> 1 kept, 45 dropped {12: 1, 13: 1, 14: 1, 20: 21, 21: 21}
        fns = {}                                                         # entry offset -> Function: every dispatch function of every kept entry
        for e in kept:                                                   # only the kept entries reach piece 8
            for _, fn in dispatch_functions(prog, e, shift):             # piece 8: the record's dispatch table
                fns[fn.getEntryPoint().getOffset()] = fn                 # dedup by address
        if not fns:                                                      # no record in this image (a dynamic row): no D', no fourth label
            continue
        Dprime[req], _, _, parents[req] = direct_closure(prog, list(fns.values()), label=req)   # piece 9: the walk from the dispatch functions

    # ---- Routing summary: one line the log can grep -------------------------------------
    print(f"  {'tables':32} {{{', '.join(f'{k:#x}: {v if v is not None else chr(63)}' for k, v in sorted(tables.items()))}}}")   # table start -> operation, "?" for unknown
    if not called:                                                       # nothing to route by
        print(f"  {'routing':32} off (main calls no API in the profile table)")
    elif unroutable:                                                     # on, but some tables could not be read
        print(f"  {'routing':32} on ({unroutable} unroutable entries kept)")
    else:                                                                # on, every table read
        print(f"  {'routing':32} on")

    # ---- Pass 2: label every address; write the signals --------------------------------
    for c in claims:                                                     # one claim per family
        fam = c["family"]                                                # the family this claim is about
        labels[fam] = []                                                 # its labels start empty
        reach_hosts = set()                                              # the functions in D that earned a `reachable` for this claim
        disp_reqs = set()                                                # the requests whose D' earned a `reachable_dispatch` for this claim
        shown_disp = 0                                                   # reachable_dispatch addresses printed so far; capped at 8 per claim
        for hx, host_set, note in hosted[fam]:                           # every evidence address, hosted in pass 1
            lab, reqs = label_address(host_set, D, Dprime)               # piece 4/10: the answer, and the requests behind a fourth-label answer
            labels[fam].append(lab)                                      # kept for the tally
            if lab == "reachable":                                       # as before
                reach_hosts |= host_set & D                              # remember who reached it
            if lab == "reachable_dispatch":                              # the fourth answer
                disp_reqs.update(reqs)                                   # remember which requests led there
            show = (lab == "reachable"                                   # print every reachable address with its chain,
                    or (lab == "reachable_dispatch" and shown_disp < 8)) # and the first 8 reachable_dispatch ones; the two lower labels are counted in the tally only
            if not show:
                continue
            who = [fm.getFunctionAt(base.getNewAddress(h)).getName() for h in sorted(host_set)][:3]
            print(f"    {fam:10} {hx:>10} {note:12} {lab:18} {who}")     # one line per shown address (label column widened to fit the fourth)
            if lab == "reachable":                                       # show how main gets to the host
                for h in sorted(host_set & D):                           # the host(s) that are in D
                    if h != main_off and (h, None) not in chained:       # main itself needs no chain; each host printed once
                        chained.add((h, None))
                        print(f"      {' <- '.join(chain(h, parent))}")  # the D chain: host <- ... <- main
            else:                                                        # reachable_dispatch -- the only other label that gets here
                for r in reqs:                                           # each request whose walk holds a host
                    for h in sorted(host_set & Dprime[r]):               # the host(s) in that walk
                        if (h, r) not in chained:                        # each host printed once per request
                            chained.add((h, r))
                            print(f"      {' <- '.join(chain(h, parents[r]))}")   # the D' chain: host <- ... <= "req" <- main
                shown_disp += 1
        tally = {k: labels[fam].count(k) for k in LABELS}                # how many of each of the four
        print(f"  {'reach ' + fam:32} {tally}")
        for h in sorted(reach_hosts):                                                                   # one entry per host, in address order
            host = "main" if h == main_off else fm.getFunctionAt(base.getNewAddress(h)).getName()       # main spelled literally: on a stripped row its Ghidra name is FUN_...
            c["signals"].append(f"reachability:reachable:{host}")
        for r in sorted(disp_reqs):                                      # one entry per request, sorted so the row is deterministic
            c["signals"].append(f"reachability:reachable_dispatch:{r}")  # the fourth label names the request (ruling 32)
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
    for m in merged.values():                                   # per family: an address listed twice (two FID bookmarks on one function) counts once
        m["where"] = list(dict.fromkeys(m["where"]))            # dedup, first occurrence kept, order preserved

    claims = [merged[f] for f in families if f in merged]       # vocabulary order
    claims = reachability(prog, shift, claims)                  # appends its own signal per claim

    for c in claims:                                            # strip the internal key:
        c.pop("where", None)                                    # results.jsonl keeps the §9 shape
    return claims
