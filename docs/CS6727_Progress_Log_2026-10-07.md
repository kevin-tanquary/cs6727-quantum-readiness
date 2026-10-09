# CS 6727 Progress Log — 7 October 2026 (FID channel: six rulings, name map measured, harness side built; tables doc v14; 36 open)

Covers one chat, Tue 7 Oct 19:24 – Thu 8 Oct ~21:30 local (two evenings; the rulings and the measurement on the 7th, the harness read-back and the hand-off on the 8th), continuing from the 5 Oct log's resume line ("Continue Window 6: `detector/channels.py`, FID channel"). The sitting's rule, set by the author at the start: Claude walks, the author writes; no code is shown until authorized, and a shell command does not count as code. Six rulings on what the FID channel's claim shape leaves open, every one taken before a line of anything (§1). The name → family table the channel needs was measured against the three FIDBs' own record names before it was written down — `nm` over the frozen archives and the LTO generic program, six regex rows refined in five passes, three universes (§2) — and committed as the library profile `detector/profile.toml` (§4). Two Ghidra API details the plan rested on were read from the running JVM instead of recollection (§3). The harness gained the FIDB side of the channel — chosen per row, hashed, attached and detached in code, the `Always Apply FID Labels` option, a bookmark-attribution assert and a `fidb` results field (§5) — and is syntax-checked, **not run**; `function_id()` itself is the next sitting. One results-contract change, tables doc v14, before any row could carry it (§1 ruling 6). Kali activity: shell (`nm`, `grep`, `diff`) under ignored `test/`; one JVM-free `python3 -c` (tomllib); one JVM session, `test/jvm_check.py`, prints only, its `/tmp` project removed; no harness run, no `apt`, no `pip`, nothing under `corpus/` (timetable footnote 3), no snapshot. No box closed: **36 open**. **Provenance:** every count in §2–§3 is pasted terminal output (T). `detector/harness.py` was, for the first time, produced whole by Claude at the author's request ("rewrite harness.py with the recommended changes and present to me") after eight steps had been walked through; the author filled the three FIDB hashes from `versions.txt`, rewrote several comments in plainer terms, and had the result diffed against Claude's copy (three lines differ — the hashes). `detector/profile.toml` was shown by Claude as data and typed by the author. Tables doc v14 and the timetable edit were drafted by Claude and applied by Claude to copies of the committed files at the author's request; this log is Claude's draft. Rulings 2–5 were each accepted only after the author asked for a plain-terms restatement, twice for ruling 3 (§1). Prepared with Claude (Anthropic), claude.ai chat interface.

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (V) = web-verified. (sbx) = executed in Claude's sandbox container. **[rec → accepted]** / **[rec → reversed]** / **[rec → declined]** / **[rec → revised]** = ruled on in the chat.

**To resume in a new chat:** upload this log, the repo copies of `CS6727_Timetable.md` (`41b4893`), `docs/CS6727_QuantumReadiness_Empty_Results_Tables.md` (v14, `ce18853`), `detector/harness.py` (`4226116`), `detector/channels.py` (`4e7e53d`, unchanged this sitting) and `detector/profile.toml` (`95197e3`), then state **"Continue Window 6: `detector/channels.py`, `load_profile()` and `function_id()`"** (§7). Not needed: the 5 Oct log (its §6 item 2 is superseded by §7 here), the 4 Oct log, `signatures.toml`, `versions.txt`. Repo state at hand-off: `origin/master` at `2858569` (the 5 Oct hand-off's commit 4, which that log could not cite for itself) when this chat began; this chat adds the five commits in §9, pushed together.

---

## 0. What the sitting was

The FID channel has two halves: the harness attaches a FIDB and runs Ghidra's Function ID analyzer; the channel reads what the analyzer left behind and turns function names into family claims. The 5 Oct plan named the open questions on both halves and said every row of the name map would be measured before it was trusted. This sitting ruled the questions, did the measurement, settled two (V) API details in the JVM, and built the harness half. It stopped short of the channel function on purpose — the author chose to take `channels.py` into a fresh chat with a committed harness and a committed profile behind it, and a backup in `origin`.

## 1. Rulings — all before the first line

| # | Question | Ruled | Grounds |
|---|---|---|---|
| 1 | Where FID evidence comes from | **The `Function ID Analyzer` bookmark only**, never the function's name **[rec → accepted]** | On an unstripped row the names are `.symtab`'s and carry `FID_conflict:` prefixes; the bookmark is written by FID alone, at the entry point, naming the matched function and the library record string. Counting bookmarks is what Table 4's FID row must count on every row, and bookmarks persist in the project, which is what the later re-extract-from-cached-projects mode needs |
| 2 | FID on unstripped rows | **`Always Apply FID Labels` set**; default-vs-set measured once on `sha256_digest` C3 before the first committed row **[rec → accepted]** after a plain-terms restatement | FID's default skips any function that already carries an imported or user name (Ghidra's word for a `.symtab` name), so with the default C3/C7/C11's FID cells would read 0 by construction. The author asked how our C3 runs had not shown this: they were all made with no FIDB attached, so FID had nothing to match on any row — unstripped-with-FIDB is unmeasured. The option string was read from the JVM (§3), default `false` |
| 3 | Conflicts (`Multiple Matches With Different Base Names`) | **Unanimous or drop**: a multi-name hash counts when every candidate name maps to one family; otherwise dropped, and the drop counted **[rec → accepted]** after two restatements | The author's question that settled it: what does the FIDB *contain*? One record per function per member — name, library string, two body hashes, call references; 17,940 (name, hash) pairs with no notion of a family. So a conflict is one hash matching several names; two RSA names conflicting is evidence for RSA; two RSA and one SHA-2 is a body identical across families — almost always a trivial wrapper — and evidence for nothing. Same-base-name multiples are not conflicts (Ghidra applies the one name) |
| 4 | Where the name → family table lives | **A per-library profile file, `detector/profile.toml`** **[rec → accepted]** after a restatement | The author's question: why does the channel need a table at all, if FID hashes and compares? Because FID's output is a *name* (`RSA_sign`), never a family; the table is the translation into the results vocabulary — `member_families`' job over function names instead of archive members. Tables doc §9 has said "constant signatures in a data file and banner regexes in a library profile" since v4; the banner regex joins this file next. `fid_profile.toml` was chosen and reverted within the hour for that reason. `signatures.toml` stays bytes-only |
| 5 | Which FIDB the harness attaches | **Chosen by the harness from the row**: `lib_opt` → level; `probe: true` → `O2` (the 2 Oct ruling, the one override); `--fidb <path>` removed **[rec → accepted]** after a restatement | Held-out C7/C8 (`lib_opt: O2`) get the 3.5.8-O2 FIDB — that is the version-transfer test, not a special case; dynamic rows get their level's FIDB and match nothing — one path. The author's reading, confirmed: the harness tells Ghidra which FIDB to use; Ghidra's analyzer does the matching; the channel reads bookmarks and never sees a FIDB |
| 6 | Recording which FIDB scored the row | **`fidb` on every results row** — the record string `openssl:3.5.8:fidsrc:<level>`, after `tool_version` **[rec → accepted]** | The 2 Oct ruling says the probe row "states which FIDB it was scored against" and the §9 contract had no field for it. The record string rather than a path because every bookmark carries the same string, so the two are cross-checkable (§5 step 7). Tables doc v14 (`ce18853`) before the first row |

Design note, not a ruling: the channel stays ignorant of the FIDB. It reads bookmarks and prints the library string(s) it saw; the harness, which knows what it attached, asserts every bookmark names it. That keeps "reads the program and the lookup data, nothing else."

A seventh finding became a rule during §2 and is recorded there: the LTO FIDB holds the generic program's own entry points, and the profile excludes them (§2.5).

## 2. The name map, measured — (T), shell only, under ignored `test/`

The FIDB's record names are the archive members' defined code symbols, so the universe for each level is `nm --defined-only` over the frozen archive (text/weak symbols, `T t W w`), or over `test/fid_generic/fid_generic` for LTO. Five passes on the -O0 universe, then the other two.

### 2.1 Universe

`nm --defined-only corpus/lib/openssl-3.5.8-O0/libcrypto.a | awk '$2 ~ /^[TtWw]$/ {print $3}'`: **17,975** defined code symbols over the 1,045 members, **15,680** unique (`sort -u`), against **17,940** FIDB records. The 35-function gap is FID's instruction-count skip on header-defined inline helpers; the 2,295 duplicates are names reused across members — `lh_MEM_hfn_thunk` / `lh_MEM_cfn_thunk` in 590 members each, `ossl_param_is_empty` 65, `CRYPTO_UP_REF` 37, `constant_time_msb` 18 — all out of any family and the names FID will report as "multiple matches with the same base name." The unique list is the table's input.

### 2.2 Prefix rows (the 5 Oct draft, plus `rsaz_`, `ecp_nistz256_`, `bsaes_`)

RSA 453 · ECC-P256 578 · DH 232 · AES 309 · SHA-2 77 · DES+TDEA 73; 13,958 unmapped, of which 522 lines carry a family word. The first 80 showed four shapes: provider and mode wrappers with the family word mid-name (`cipher_hw_aes_initkey`, `aes128gcm_newctx`); the perlasm internals with leading underscores (`_aesni_decrypt8`, `asm_AES_encrypt` — the bodies FID is most likely to fingerprint across levels, Q4's asm-only survival); key encode/decode (`d2i_RSAPrivateKey`, `bn_rsa_fips186_*`); and one false hit, `ASN1_UNIVERSALSTRING` (`rsa` inside "univeRSAl"). **Rule change: match the family word as a token** — at the start of the name or after `_` — not as a prefix.

### 2.3 Token rows, three refinements

Token rule, first cut: 699 · 653 · 375 · 458 · 402 · 177. The SHA-2 jump (77 → 402) was inspected: the added names are the per-digest signature wrappers (`rsa_sha256_sign_init`, `ecdsa_sha256_verify_init`, `dsa_sha224_*`), the HMAC-composite ciphers (`aesni_cbc_hmac_sha256_*`), `EVP_sha256`, `padlock_sha256_*` — all right, and the two-family names (`rsa_sha256_sign_init` → RSA and SHA-2) are §2.1's hash contamination at function level, union semantics as in `member_families` — and `PrivateKeyInfo_der2slh_dsa_sha2_128f_*`: a `sha2_` alternative added on the guess of an `ossl_sha2_` spelling had caught the whole SLH-DSA provider. Removed: SHA-2 **402 → 198** (204 names, PQC, out of scope).

The EC row was rebuilt from the rejection list (291 names with an `ec`/`EC` token the draft row rejected): the row had been right to reject `ecx_`/`ecd_`/`ecxkem` (X25519, X448, Ed25519, Ed448), every `*_ecb_*` (a mode on fourteen ciphers), `echo_console`, `econtent` — and wrong to reject `eckey_*`, `eckem_*`, `ecpubkey_todata`, `ec2blob_*`/`ec2text_*`, `ECParameters`/`ECPKParameters`/`ECPrivateKey`/`ECPublicKey` in their `d2i_`/`i2d_`/`i2o_`/`o2i_`/`PEM_` forms, `ENGINE_*_EC`, `pkey_get_eckey`, and a trailing `_ec` (`cms_env_clear_ec`, `get_payload_public_key_ec`). Revised: uppercase `EC` followed by anything but `X`; lowercase `ec` only in the spellings that are EC-family code. ECC-P256 653 → 728 → **730**; the rejection check then returns the two coincidences only. All curves map to the one family (tables doc §2.4).

The residue over all six (13,113 unmapped) had three real findings: `2` is a token boundary in the decoders (`der2rsa`, `der2dhx`, `pvk2rsa`, `msblob2rsa`, `der2ec`) — boundary widened to `(^|_|2)` on every row; `vaes_gcm_*` / `ossl_vaes_vpclmulqdq_capable` are the VAES/AVX-512 AES-GCM implementation — added to the AES group; and one camel-case miss, `ossl_DER_w_algorithmIdentifier_MDWithRSAEncryption`, left unmapped and noted. Everything else was `destroy`/`description`/`destruct`/`deserialize`, `UNIVERSALSTRING`, `curve448`, test scaffolding, and — dragged in by a `der2` grep term — the DSA, Ed25519/Ed448, X25519/X448, SM2, ML-DSA, ML-KEM and SLH-DSA decoders, all correctly unmapped.

### 2.4 Final rows, three universes

| | -O0 archive | -O2 archive | LTO (`fid_generic`) |
|---|---|---|---|
| names (unique) | 15,680 | 13,312 | 6,016 |
| FIDB records | 17,940 | 10,200 | 5,206 |
| RSA `(^\|_\|2)(rsa\|RSA)` | 711 | 671 | 456 |
| ECC-P256 `(^\|_\|2)(EC([_A-WYZ]\|$)\|ec(_\|$\|dsa\|dh\|p_\|p[0-9]\|key\|kem\|pubkey\|2blob\|2text))` | 736 | 678 | 444 |
| DH `(^\|_\|2)(dh\|DH)(_\|$\|params\|x\|X)` | 387 | 367 | 243 |
| AES `(^\|_\|2)(aes\|AES\|vpaes\|bsaes\|vaes)` | 464 | 431 | 361 |
| SHA-2 `(^\|_\|2)(sha\|SHA)(224\|256\|384\|512)` | 198 | 198 | 180 |
| DES+TDEA `(^\|_\|2)(des\|DES\|tdes\|TDES)(_\|$\|x\|X\|3)` | 177 | 170 | 112 |

-O0: 2,603 names mapped (the row sum 2,673 counts ~70 two-family names twice), 13,077 unmapped. Deliberately no row: `bn_`/`BN_` (RSA, DH and EC at once), `ffc_` (DH-and-DSA parameter code), the GCM/CCM/XTS mode helpers that name no cipher.

Two things the -O2 diff showed, for the record: the -O2 names are a subset of the -O0 names with ~2,400 statics inlined away (2,650 diff lines), and the `.isra.N` / `.constprop.N` suffixes are already present at -O2 — a `-O2` phenomenon, not an LTO one, which the rows' leading boundary is indifferent to on C7/C8 as on C11/C12. And the -O2 FIDB's 10,200 records against 13,312 distinct names is the opposite gap from -O0: FID's populate-time instruction threshold skips what -O2 makes tiny (a getter is two instructions), where at -O0 nothing falls under it. The analyzer's own `Instruction Count Threshold` (14.6, §3) skips the same functions at match time. Small library functions are unmatched at both ends, whatever their family — a property of Ghidra's FID, for the report's FID-honesty paragraph; tables doc v14 Table 4 note.

Per-family LTO shrinkage is the first family-resolved view of the 4 Oct bulk number (5,206 vs 10,200): DES/TDEA lost a third of its functions to whole-program inlining, SHA-2 almost none — the asm block functions are opaque to the inliner, Q4's split in one more form.

### 2.5 The `run_*` records — a leak closed before it could open

`fid_generic` was built by compiling the fourteen corpus sources with `-Dmain=run_<name>` and a dispatcher `main` (4 Oct log §1), so the LTO FIDB holds records for the program's own functions beside the library's. Those `run_*` bodies are the corpus programs' `main` functions, compiled from the same sources as the C11/C12 rows; if FID ever hashed a C11/C12 `main` to its `run_*` twin, the channel would claim the program's family from the program's own code — a true positive the detector did not earn (leakage, not a false positive; the author's question, answered). Measured: only **5** of the 14 `run_*` names survive in the LTO universe — `run_composite_tls`, `run_dh_agree`, `run_ecdsa_sign`, `run_rsa_encrypt_oaep`, `run_rsa_sign_pss`, the five largest bodies; the other nine were inlined into the dispatcher, where no corpus binary can match them — and 4 of the 5 carry a family token. Whether the five would ever match is open (LTO may shape a one-program `main` differently from a fourteen-callee one); the profile does not let it matter: `exclude = ['^run_', '^main$']`, checked before the rows, and the channel is to print every match on an excluded name so the C11/C12 sweep records whether it occurred. **[rec → accepted]**

## 3. Two (V) items settled in the JVM — (T), `test/jvm_check.py`

Prints only, attaches nothing, project under `/tmp/optcheck` removed after. Output:

```
fid methods : ['addUserFidFile', 'removeChangeListener', 'removeUserFile']
user-added  : []
option      : 'Function ID' = true
option      : 'Function ID.Always Apply FID Labels' = false
option      : 'Function ID.Create Analysis Bookmarks' = true
option      : 'Function ID.Instruction Count Threshold' = 14.6
option      : 'Function ID.Multiple Match Threshold' = 30.0
flat analyze: ['analyze', 'analyzeAll', 'analyzeChanges']
```

Detach is **`removeUserFile`**, taking the `FidFile` object from `getUserAddedFiles()` (the harness's `user_fidb_for()` finds it by path). The option string is exactly **`Function ID.Always Apply FID Labels`**, default `false` — the recollection held, and the default is the one that skips named functions. The user-added list was empty: the 4 Oct detach confirmed by code for the third time. The script's `DeprecationWarning` names `open_program()` with the path `$HOME/cs6727/test/jvm_check.py` (footnote 6(c)); the deprecation stays an open item. The profile loaded JVM-free: `6 ['^run_', '^main$'] ['RSA', 'ECC-P256', 'DH', 'AES', 'SHA-2', 'DES', 'TDEA']`.

## 4. `detector/profile.toml` — `95197e3`, `100644`, 74 lines

`library`, `version`, `families` (the vocabulary, identical to `signatures.toml`'s and asserted so by the loader to come), `exclude`, and six `[[function_names]]` rows of `name`, `families` (a list; the DES row `["DES", "TDEA"]`), `pattern` (the ERE of §2.4 in a literal TOML string, to be applied with `re.search`) and `notes` (free text for the reader — the three counts, what the boundaries reject, the one known miss; the loader ignores it, as `signatures.toml`'s `notes` is ignored). The header records the read-only boundary — the detector reads this file and `signatures.toml`, nothing else — and that the banner regex joins it next sitting.

## 5. `detector/harness.py` — `4226116`, `100755`; +94 −25; syntax-checked (`ast.parse`), not run

Walked in eight steps, then produced whole at the author's request and read back line by line. By line in the committed file:

| Lines | Change | Why |
|---|---|---|
| 7, 15–19 | docstring: v14; FIDBs paragraph | the row gains a field; the header names every location the file touches |
| 38–46 | `FIDB_DIR`, `FIDB_RECORD = "openssl:3.5.8:fidsrc:"`, `FIDB_SHA256` (the three 4 Oct hashes, from `versions.txt`) | the harness carries its own expectations; writer rule 1's pattern on the detector's side |
| (old 37) | `--fidb` removed | ruling 5 |
| 156–164 | pre-flight: `level = "O2" if row["probe"] else row["lib_opt"]`; path; stop if missing or hash differs | before the JVM, like every other refusal |
| 173 | `todo` tuple carries `level`, `fidb` | the loop needs the pre-flight choice |
| 190 | `from java.io import File` at top level | used per row now |
| 204–210 | `user_fidb_for(path)` | `removeUserFile` wants the object, not the path (§3) |
| 213–218 | one unconditional "user-added list empty at start" assert | the only correct startup state |
| 224–237 | loop over the 5-tuple; `record`; attach, assert exactly one entry active, print level | attach outside the `try`: nothing to detach if it fails |
| 240, 258–259 | `analyze=False`; `setAnalysisOption(... "Function ID.Always Apply FID Labels", "true")`; `analyzeAll` | the option must precede the analysis `analyze=True` would have run at once |
| 264–267 | diagnostics comment rewritten | "with no FIDB attached this must be 0" is no longer the situation |
| 275–284 | attribution: every FID bookmark comment must contain `record`; first comment printed | the harness proves what it attached; the print shows Ghidra's real spelling, since `record not in c` is a guess at it |
| 297–304 | `finally`: detach, assert empty | the list is persisted in Ghidra's preferences and would outlive the process |
| 314 | `"fidb": record` | ruling 6 |

Two design notes from the read-back, no code change: the bookmark count/category tally (268–273) is 3 Oct scaffolding that `function_id()` will duplicate — the author's observation; keep `functions total`, let the FID count move to the channel after the ruling-2 measurement has used the harness line once. The attribution assert stays in the harness: the channel must not know which FIDB was attached, and a refusal is the harness's job. The `FID first comment` print is one-run scaffolding. `open_program()` stays deprecated-but-pinned (5 Oct open item). `sha256_file` on the FIDB runs per row, not per level — milliseconds, flat code.

The author's comment edits were diffed against Claude's copy with comments stripped: three lines differ, the hashes. Two trailing-whitespace lines and one stray `#` found and fixed before commit.

## 6. Incidents and corrections

- **An `ls`-less `cd test`** in an earlier shell left the author in the repo root for a later command written with bare paths: `grep` found no input, and the redirect created an empty `fid_unmapped_O0.txt` in the repo root — an untracked stray. Removed; every later command used `test/` paths from the root. Two pastes before that had come through with no output for the same reason.
- **Claude's draft rows carried two guesses that measurement corrected**: the `sha2_` alternative (§2.3; 204 SLH-DSA names) and an EC row that rejected a third of the EC-family code (§2.3). This is what "measured before trusted" was for; both corrections are in the profile's `notes`.
- **One Claude message was cut off mid-sentence** (the EC row revision) and restated in the next.
- **`fid_profile.toml`** was adopted as the filename and reverted within the hour — the banner regex belongs in the same file (§1 ruling 4).
- **Scratch files under ignored `test/`** at hand-off: `fid_names_O0.txt`, `fid_names_O2.txt`, `fid_names_LTO.txt`, `fid_unmapped_O0.txt`, `fid_token_added_O0.txt`, `jvm_check.py`. Not committed; the counts above are the record.

## 7. Next

1. **`channels.py`: `load_profile()` and `function_id(prog, shift)`** — the next sitting, in a fresh chat. Loader: a second cached loader beside `load_signatures`, compiling each `pattern` once, asserting every `families` entry is in the vocabulary and that `families` equals `signatures.toml`'s, raising on a bad row. Channel: iterate the `Analysis` bookmarks, keep category `Function ID Analyzer`; the containing function (the bookmark is at the entry); the name from the comment — single match, same-base-name, or conflict; the `exclude` list first (print every excluded match); ruling 3; the rows, union semantics; one claim per family in vocabulary order, `function_id:<name>` signals, entry addresses in `where`; print bookmarks seen, names mapped, unmapped (count, examples), conflicts dropped, library strings seen. `shift` unused, as in `constants`. (V) The comment format recalled is `Library Function - Single Match, Name: <fn>, Library: <record>, …` — **read one real comment from the first run before writing the parser** (the harness prints it), or reuse `step4b/q4_fid_count.py`'s form if it already parses one.
2. **First dev run — pre-registered** (scratch results, `-dirty`): `3.5.8-O0__sha256_digest__C4` against the -O0 FIDB — `FID bookmarks` > 0 for the first time, every library string `openssl:3.5.8:fidsrc:O0`, no attribution stop; seven claims — the six constants families plus **RSA, the detector's first RSA claim**; AES and SHA-2 claims carrying both `constants:` and `function_id:` signals (the `run_all` merge for real); `fidb: openssl:3.5.8:fidsrc:O0` on the row; `grep FID.USER.ADDED $HOME/.config/ghidra/ghidra_12.1_PUBLIC/preferences` empty afterwards. Then `…__C3` twice (ruling 2): default option → bookmark count near zero; option set → a count of C4's order (unstripped function discovery differs, so not necessarily equal). Then one C11 row for the `run_*` print. Committed rows into `results/results.jsonl` only after the commit. **[rec, unchanged: snapshot 7 after the first FID-channel run]**
3. **After the first run:** drop the harness's FID count line and the `FID first comment` print (§5 design notes); if Ghidra's comment spelling differs from the guess, fix the `record not in c` test to match.
4. **Then banners** (into `profile.toml`), **then reachability** — 5 Oct log §6 item 3, unchanged.
5. **Open, yours to rule, no box:** the `open_program()` deprecation; `peak_rss_mb` per process vs per run; Table 4's `.dynsym` row; keep or delete `fidsrc/`; the pipeline figure; analysis script refusing `-dirty` rows; `test/manifest_check.py` promotion; kionactf's standing. **Carried reads** unchanged.

## 8. Timetable — commit 4

No box closed. Header: **As of Wednesday 7 October 2026 (FID channel: six rulings, name map measured, harness side built; no box closed, 36 open).** One box extended in italics — "All four signal channels emit…" — with the six rulings, the harness commit, the profile commit, the measured table and the `run_*` finding. Footnote 6(j) extended: the harness now attaches and detaches per row in code, so a non-empty `FID.USER.ADDED` grep after a harness run is a harness bug, not a GUI leftover. Three insertions, three deletions.

## 9. Commit list for this hand-off

1. `ce18853` — `docs: CS6727_QuantumReadiness_Empty_Results_Tables.md — v14: results row carries fidb (the FIDB record string the row was scored against); §9 bullet and example; §10 v14 rows` — 18 insertions.
2. `95197e3` — `detector: profile.toml — FID name → family table, measured 7 Oct on the three FIDB name universes; run_/main exclusion` — new, `100644`, 74 lines.
3. `4226116` — `detector: harness.py — FIDB chosen per row from lib_opt (probe → O2), hashed, attached per row and detached in finally; Always Apply FID Labels; bookmark attribution assert; fidb in the results row (v14)` — `100755`, +94 −25.
4. `41b4893` — `docs: CS6727_Timetable.md — FID channel rulings and harness side (one box extended); footnote 6(j); header 7 Oct` — 3 insertions, 3 deletions.
5. `docs: 7 Oct log — FID channel: six rulings, name map measured on three universes, harness FIDB per row; tables doc v14` — this file.
6. `git push`.

Before each: `git status --short` before and after staging (expect only the file named; `test/` ignored; `ls docs detector | grep Zone` empty — the tables doc, profile and harness all arrived from the Windows side); `git grep --cached -n -E '/home/[A-Za-z]'` → the two accepted lines only (checked at commit 3: `2026-09-09.md:26`, `qed_smoke.log:100`); `git ls-files -s` → `100644` on every file but the three scripts; `git show --stat HEAD` after.
