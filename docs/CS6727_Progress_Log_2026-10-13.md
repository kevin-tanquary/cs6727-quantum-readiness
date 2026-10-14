# CS 6727 Progress Log — 8–13 October 2026 (FID channel emitting: nine rulings, eleven scratch runs, the ruling-2 pair, first LTO row, first committed rows; tables doc v15; 36 open)

Covers one chat over four evenings — Thu 8 Oct 21:46 to Sat 11 Oct 00:20, a side question Sun 11 Oct, and Tue 13 Oct 19:28 – 22:30 local — continuing from the 7 Oct log's resume line ("Continue Window 6: `detector/channels.py`, `load_profile()` and `function_id()`"). The sitting's rule, unchanged: Claude walks, the author writes; code is shown only when authorized; a shell command is not code. The FID channel went from a stub to the second of the four signal channels writing into `results.jsonl`. On the way the harness's FIDB side — syntax-checked on 7 Oct, never run — was run for the first time and needed three corrections, each found by a run rather than by reading (§2). Nine rulings were taken (§1), eight scratch runs on one row shook the channel out (§5), the 7 Oct ruling-2 measurement was made (0 → 13,353 bookmarks, §6), the first LTO row was scored (70 % of functions recognised, well above the anticipated limitation, §6), and three rows went into `results/results.jsonl` against committed code (§6). **Kali activity:** fourteen harness rows (eleven scratch under ignored `test/`, three committed); one `sed` on `$HOME/.config/ghidra/ghidra_12.1_PUBLIC/preferences` to clear a line the harness had failed to clear (§7); `nm | uniq -c` over the frozen -O0 archive (§6.4); JVM-free `python3 -c` checks; no `apt`, no `pip`, nothing under `corpus/`. Snapshot 7 taken. **No box closed: 36 open.** **Provenance:** every number in §5–§6 is pasted terminal output (T). `detector/harness.py` was rewritten whole by Claude twice at the author's request (8 Oct, after each run's finding) and the author moved it into place after a comment-stripped diff; the `--fid-default` flag the author typed from a four-line description. `load_profile()` was typed by the author from a seven-step description and reviewed by Claude line by line (three review passes). `function_id()` was shown whole by Claude after the author said "show me the code", typed in by the author with his own comments, and reviewed in three passes. Two job aids (the sitting checklist; `function_id()` annotated line by line) were drafted by Claude and are not in the repo. Tables doc v15 and the timetable edit were applied by Claude to copies of the committed files at the author's request; this log is Claude's draft, in the register the author set on 9 Oct: for each change, what it is, which run showed it was needed, and what the fix does — before any line numbers. Prepared with Claude (Anthropic), claude.ai chat interface.

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (V) = web-verified or recalled, untested. **[rec → accepted]** / **[rec → reversed]** / **[rec → declined]** / **[rec → revised]** = ruled on in the chat.

**To resume in a new chat:** upload this log, the repo copies of `CS6727_Timetable.md` (`dbbed81`), `docs/CS6727_QuantumReadiness_Empty_Results_Tables.md` (v15, `92260b8`), `detector/harness.py` (`1732128`), `detector/channels.py` (`a8a6520`) and `detector/profile.toml` (`95197e3`, unchanged), then state **"Continue Window 6: banner channel into `profile.toml` and `channels.py`"** (§8). Not needed: the 7 Oct log (its §7 is superseded here), `signatures.toml`, the job aids. Repo at hand-off: six commits this sitting (§10), pushed together.

---

## 0. What the sitting was

The 7 Oct sitting built the harness's side of the FID channel — choose a FIDB per row, attach it, run Ghidra's analyzer, detach — and measured the name → family table. It stopped before the channel function itself and before the first run with a FIDB attached. This sitting ran that harness, found that three of its (V) items were wrong, fixed them, wrote the channel, ran it until its accounting closed, and made the two measurements the 7 Oct rulings had asked for. The stage ends with the FID channel committed and three rows in the results file that reproduce from the repo.

## 1. Rulings — nine, all before or between runs

Numbered on from the 7 Oct sitting's six.

| # | Question | Ruled | Grounds |
|---|---|---|---|
| 7 | A multi-name hash where one name maps to no family | **Drop it, count it** **[rec → accepted]** | "Unanimous" means every name gives the *same non-empty* family set. Two names on one hash means two byte-identical bodies; if one is a nameless helper the body is not family-specific, and the family name is a coincidence. An abstention is not agreement |
| 8 | What `signals` carries | **`function_id:<name>` once per distinct name per family; `where` one address per bookmark** **[rec → accepted]** after a worked example | A kept multi-match contributes every candidate name (both are evidence; picking one is arbitrary loss). The same name at many addresses — a function defined in several archive members — is listed once, because `signals` answers "which names were recognised" and `where` already keeps every address |
| 9 | How the channel recognises a FID bookmark | **Exact category strings, read from a run** **[rec → accepted]** | The harness's `"Function ID" in category` was a guess because no FID bookmark had ever been seen. Same reasoning as reading the option string from the JVM: one fact, read once, pinned. Made concrete by ruling 12 |
| 10 | Where the evidence is read from | **The plate comment of the function at the bookmark's address** **[rec → accepted]** | Run 3 (§5) showed the bookmark comment carries no library string and, on a conflict, no names at all (`'Multiple likely matching functions'`); the plate comment carries kind, every candidate name and the library. Refines 7 Oct ruling 1 without reversing it: the function's *name* is still never evidence — FID renames conflicts `FID_conflict:<name>` — the function's *comment*, written by FID, is |
| 11 | The `fidb` field vs Ghidra's spelling | **Keep the colon form as the identifier; a second constant carries Ghidra's spelling for the assert** **[rec → accepted]** | Ghidra writes `openssl 3.5.8 fidsrc:O0` — the three `CreateMultipleLibraries` fields joined by spaces — where the 4 Oct log and tables doc v14 wrote colons. Spaces inside an identifier in a JSONL field invite the kind of mismatch this sitting had just suffered; the tables doc's one false sentence is corrected in v15 |
| 12 | Category literals | **Two: `Function ID Analyzer` and `Function ID Conflict`, both read** **[rec → accepted]** | Run 2 showed both; the conflict category is ruling 3's input, pre-sorted by Ghidra |
| 13 | A FID bookmark with no function under it | **Orphan: counted and skipped, never attributed, never mapped** **[rec → accepted]** | Run 4–5: 3 of 15,540 bookmarks sat at addresses where Ghidra had later removed the function (`ossl_check_*_freefunc_type` one-instruction stubs). No function, no plate comment, nothing to read. Both the harness assert and the channel treat it the way `Non-Returning Function` bookmarks are treated: not FID evidence |
| 14 | A plate comment whose names Ghidra withheld | **Truncated: its own bin, counted, never mapped and never dropped** **[rec → accepted]** | When a body matches more records than Ghidra will list, the plate comment says `N names - too many to list` instead of the names. The channel had read that line as a name and binned it as unmapped — the right outcome for the wrong reason. Justified by measurement (§6.4): the 25 names defined in ten or more -O0 members carry no family word, so a repeated-name truncation could never have mapped; and many *distinct* names on one body fail unanimity by construction (ruling 3) |
| 15 | Keep every FID name in `signals`, or a count | **Every name** **[rec → accepted]** | Measured first (§6.3): RSA on C4 carries 447 names, the row ~1,900 strings, ~60 KB; 240 rows is ~15 MB of text. The tables doc calls `signals` "per-signal attribution — Table 4's input"; dropping names would make FID the one channel whose evidence is not in the row. A sidecar file remains available later without changing the contract |

Noted open, no result depends on it: whether Ghidra's `Multiple Matches With Same Base Name` kind is folded into `Single Match` or hidden behind a count (§8).

## 2. The harness — three changes, each found by a run

The 7 Oct harness was syntax-checked but had never run with a FIDB attached. Three of the things it did were recollection, and the first three runs turned each into a measurement.

**1. How the FID option is switched on.** The committed line called `setAnalysisOption` on the object pyghidra hands us. That method exists on Ghidra's *script* class, not on `FlatProgramAPI`; run 1 crashed on it four seconds in. The fix sets the option the way the script method does underneath: take the program's `Analyzers` options, open a transaction (Ghidra refuses to change a program's settings outside one), `setBoolean(..., True)`, commit. The harness then reads the value back and stops the run if it is not `True`, and prints it — so the option being set is proven on every row rather than assumed.

**2. Where the attribution check looks.** The committed check searched each bookmark's *comment* for our record string and would have stopped the run if any lacked it. Run 2 showed it would have stopped on all 15,540: Ghidra writes the library into the function's *plate comment*, not the bookmark, and spells it `openssl 3.5.8 fidsrc:O0`. The check now reads the plate comment of the function at each FID bookmark (both categories) and looks for `Library: ` + Ghidra's spelling, kept in a second constant `FIDB_LIBRARY`; `FIDB_RECORD` keeps the colon form for the `fidb` field (ruling 11). It still stops the run on any failure, naming the count and the first failing address — which is how run 4 found the orphans. A bookmark whose address holds no function is counted as an orphan and skipped (ruling 13); the count is printed.

**3. Making the detach reach disk.** The committed `finally` removed the FIDB from Ghidra's in-memory list and asserted the list empty — and that assert passed. But after run 1 the preference file on disk still named the FIDB, and the next run would have refused to start. A one-run diagnostic (run 2) printed the in-memory preference as `''` while the file still held the path: Ghidra's `addUserFidFile` saves the preference to disk; its `removeUserFile` updates it in memory and does not save. One line, `Preferences.store()` after the remove, closes the gap; run 3 and every run since left the file reading `FID.USER.ADDED=` with an empty value, which is the healthy state. Footnote 6(j)'s grep is corrected to `grep '^FID.USER.ADDED=.'` — no output means detached.

**Also added:** `--fid-default`, a flag that leaves the option at Ghidra's default for one run. It exists for one measurement — the ruling-2 pair (§6.2) — and for no real row; a flag rather than a one-run edit so the "default" row is reproducible from committed code. Four lines.

Committed as `1732128`, `100755`, +40 −14 against `4226116`, then +5 −2 for the flag.

## 3. `load_profile()` — the name → family table, loaded

Ghidra's FID hands the channel a function *name* (`RSA_sign`); the results row needs a *family* (`RSA`). The six regex rows measured on 7 Oct, in `profile.toml`, are the translation. `load_profile()` reads that file into memory so `function_id()` can use it. It does four things:

- **Reads the file once and caches it.** The harness analyses many binaries in one process; the file never changes mid-run. Same pattern as `load_signatures()`.
- **Compiles each regex once.** Six patterns against up to ~15,000 names per binary; compiling per name would be seconds per row instead of milliseconds.
- **Checks the file against the vocabulary.** `families` in `profile.toml` must equal `signatures.toml`'s list, order included, and every family a row names must be in it. A typo would otherwise surface weeks later as a nonsense family in `results.jsonl`; raising here stops the run before it writes anything. Checked by a deliberate break: `DH` → `DHX` in a scratch copy raised `ValueError` with both lists in the message (T).
- **Leaves the channel ignorant of the file format.** `function_id()` gets `(families, excludes, rows)` as Python objects and never touches TOML or regex strings.

It is a separate function because it is checkable without a JVM: `python3 -c "... load_profile()"` takes a tenth of a second where Ghidra takes a minute. First check printed the seven families, the two excludes `['^run_', '^main$']`, six rows with DES carrying `['DES', 'TDEA']` (T).

## 4. `function_id(prog, shift)` — the channel

**What it does, in one paragraph.** For every bookmark in either FID category, take the function at the bookmark's address and read its plate comment. The comment has a fixed shape: line 1 `Library Function - <kind>`, then one candidate name per line, a blank, then `Library: <library>`. Run each name through the six profile rows to get a family set per name. If every name gives the same non-empty set, the bookmark counts for those families: each name goes into the family's signal set, the one address into its `where` list. Otherwise the bookmark goes into one of four diagnostic bins and is printed. One claim per family with a non-empty signal set, in vocabulary order; `signals` sorted so the row is deterministic.

**The bins, and why each exists.**
- *Orphan* — no function at the bookmark's address (ruling 13). Nothing to read.
- *Truncated* — the only name line is `N names - too many to list` (ruling 14). Ghidra withheld the names.
- *Excluded* — a name matched `^run_` or `^main$`: the generic program's own body in the LTO FIDB (7 Oct §2.5). Printed every time it fires; checked *before* the rows, because the `rsa` inside `run_rsa_sign_pss` would otherwise score.
- *Unmapped* — no name carries a family word. Library plumbing (`ASN1_*`, `BN_*`, `CRYPTO_*`); the largest bin, and normal.
- *Dropped* — the names disagree on a family set (ruling 3 + 7): `DSA_set_ex_data` + `RSA_set_ex_data`, or `aes_256_ecb_get_params` + `aria_256_ecb_get_params` + `camellia_256_ecb_get_params` — one body, three ciphers, evidence for none.

Every bookmark lands in exactly one bin or is counted, so `orphan + truncated + excluded + unmapped + dropped + counted = seen`; the diagnostics print the pieces and the sum closes (§6.1). Unmapped is tallied per bookmark like the others so the sum holds; the examples print flattens the names.

**Two things the runs taught the parser.** First, the truncation line: the regex that recognises it uses `\s+` around the dash and is tested against every name line, not only a lone one — run 7 showed Ghidra sometimes lists a few names *and then* the count line, and 2,174 bookmarks of that shape had been passing through to the rows with the placeholder as a "name" that disagreed with everything. Second, `kinds`: the plate comments on 15,537 bookmarks carried exactly two kind strings, `Single Match` and `Multiple Matches With Different Base Names`; `Same Base Name` never appeared (§8).

The harness's `run_all` needed no change — it already looped `(constants, function_id, banners)` and merged by family. Committed as `a8a6520`, `100644`, +158 −6 against `4e7e53d`.

## 5. The runs — eight on one row, then three more

All on `3.5.8-O0__sha256_digest__C4` (stripped, static, -O0) against the -O0 FIDB, scratch results under `test/`, project removed between runs, `-dirty`. What each one showed:

| Run | What happened | What it changed |
|---|---|---|
| 1 | Crashed at 3.8 s: `FlatProgramAPI` has no `setAnalysisOption`. Afterwards `FID.USER.ADDED` on disk still named the FIDB though the in-memory assert had passed | Harness change 1; diagnostic print for change 3 |
| 2 | Option set and read back `True`. **15,540 of 15,725 functions bookmarked**, categories `Function ID Analyzer` 12,820 + `Function ID Conflict` 2,720 — the first FID result ever on a corpus row. Bookmark comment `'Library Function - Single Match,  ERR_GET_LIB'`: no record string, so the old assert fired on all 15,540. In-memory preference `''`, file still had the path | Harness change 2 (where to look); change 3 confirmed (`Preferences.store()`) |
| 3 | Preference file reads `FID.USER.ADDED=` afterwards. Plate comments read for the first time: match `'Library Function - Single Match\n ERR_GET_LIB\n\nLibrary: openssl 3.5.8 fidsrc:O0'`; conflict `'Library Function - Multiple Matches With Different Base Names\n print_bio\n write_bio\n\nLibrary: openssl 3.5.8 fidsrc:O0'`. Record string in bookmark comments 0 of 15,540. Row `ok` with the six constants claims (stub channel); 177 s, 2,282 MB | Rulings 10–12; parser format fixed |
| 4 | New assert stopped the run: 3 of 15,540 bookmarks at an address with an empty plate comment | Diagnostic for run 5 |
| 5 | The three have `fn=None` — no function at `0x4b22fe` and `0x50d105` (two bookmarks on the second); `ossl_check_*_freefunc_type` names in the bookmark comment. Channel ran for the first time and raised on the same address | Ruling 13; orphan handling in both files |
| 6 | **First complete channel run.** RSA 476 / ECC 591 / DH 232 / AES 357 / SHA-2 152 / DES+TDEA 139 — **the detector's first RSA claim**, seven claims, `status ok`. Unmapped 20,116 with examples `'10 names - too many to list'`…; dropped 2,453; one library string; 164 s, 2,188 MB | Ruling 14; unmapped per bookmark |
| 7 | Truncated **0** — the regex missed (single space where Ghidra may write two); unmapped 11,160 per bookmark; same family counts | `\s+` and test-every-line |
| 8 | Truncated 3,948; unmapped 9,386 with real examples (`ACCESS_DESCRIPTION_new`, `ASIdOrRange_free`); **dropped 279** (down from 2,453 — the rest had been placeholder lines read as disagreeing names); orphan 3; sum closes at 15,540; family counts unchanged; 177 s, 2,322 MB | Channel final |

Then on committed code `a8a6520`: C3 at Ghidra's default (`--fid-default`), C3 with the option set, C11 against the LTO FIDB — §6.2 — and the three committed rows (§6.5).

## 6. The measurements

### 6.1 C4, the oracle row — run 8, final

15,540 bookmarks on 15,725 functions (98.8 %). By plate comment: 9,960 `Single Match`, 5,577 `Different Base Names`. Bins: 3,948 truncated, 3 orphan, 9,386 unmapped, 279 dropped, 0 excluded; 1,924 counted, of which 23 counted for two families (the `rsa_sha256_*` kind). Per family: RSA 476, ECC-P256 591, DH 232, AES 357, SHA-2 152, DES 139, TDEA 139. One library string. 176.7 s, 2,322 MB. Against the 7 Oct profile counts on the -O0 name universe (RSA 711 names), 476 RSA bookmarks is in proportion; the gap is names on conflict bookmarks with an out-of-family twin, plus the small functions FID's threshold skips.

### 6.2 The ruling-2 pair, and the first LTO row

| | C4 stripped -O0 | C3 unstripped -O0, **default** | C3 unstripped -O0, **set** | C11 unstripped LTO |
|---|---|---|---|---|
| functions | 15,725 | 15,733 | 15,733 | 6,317 |
| FID bookmarks | 15,540 | **0** | 13,353 | 4,419 |
| Analyzer / Conflict categories | 12,820 / 2,720 | 0 / 0 | 12,826 / 527 | 4,419 / 0 |
| single / different-base (plate) | 9,960 / 5,577 | — | 9,966 / 3,387 | 3,707 / 712 |
| truncated / unmapped / dropped | 3,948 / 9,386 / 279 | — | 2,501 / 8,877 / 142 | 419 / 2,789 / 72 |
| excluded (`run_*`) | 0 | — | 0 | 0 |
| RSA / ECC / DH / AES / SHA-2 / DES | 476 / 591 / 232 / 357 / 152 / 139 | — | 467 / 567 / 228 / 345 / 124 / 123 | 244 / 304 / 114 / 302 / 93 / 102 |
| claims | 7 | 6 (constants only) | 7 | 7 |
| wall / peak | 177 s / 2,322 MB | 174 s / 2,351 MB | 215 s / 2,381 MB | 125 s / 2,181 MB |

**The ruling-2 pair.** Same binary, same FIDB, one option: **0 → 13,353**. With `Always Apply FID Labels` at its default, FID examined none of 15,733 named functions. The 7 Oct ruling's premise is (T), and the number is unambiguous.

**Stripped vs unstripped, option on.** Singles are the same to within six (9,960 / 9,966); the gap is all on the multi-match side (5,577 → 3,387, conflicts 2,720 → 527). The likely reading: when a body matches several records and the function already has a symbol, FID uses the symbol to resolve the conflict — picks that record, or leaves no bookmark — where with no symbols every multi-match is bookmarked. Family counts drop 2–18 % (SHA-2 most). A property of Ghidra, not a bug in either direction; C3/C7/C11 and C4/C8/C12 will differ this way systematically and the writeup should state it once.

**LTO.** 4,419 of 6,317 functions bookmarked (70 %), 85 % of the LTO FIDB's 5,206 records found, all seven families claimed, RSA 244. The expected drop is real but modest, and most of it is LTO having inlined the functions away (6,317 functions vs 15,733) rather than FID failing on what remains. Zero `Function ID Conflict` bookmarks yet 712 different-base-name plate comments — the symbol-resolution effect again, C11 being unstripped. `.lto_priv.0` / `.part.0` suffixes present, as the 7 Oct §2.4 note said; the leading token boundary was indifferent to them. `run_*` excluded 0: the §2.5 leak did not open on this row. The tables doc v12 Table 4 note's "anticipated limitation" is softer than written; the measured line for the report is **98.8 % / 85 % / 70 %** of functions bookmarked across stripped -O0, unstripped -O0, unstripped LTO — the oracle degrading with the symbol table and with LTO, both measured.

### 6.3 The size of `signals` — ruling 15's input

Read off the run-8 row: RSA 447 signals, all `function_id:` (no constants row exists for RSA — the reason the channel exists); ECC-P256 568 (2 constants + 566 FID), DH 228 (1 + 227), AES 341 (3 + 338), SHA-2 120 (2 + 118), DES and TDEA 122 (1 + 121). The first row with two channels contributing to one claim — the `run_all` merge working for real. 447 names vs 476 RSA bookmarks: 29 bookmarks share a name with another, the dedup of ruling 8.

### 6.4 The 25 high-duplication names — ruling 14's justification

`nm --defined-only corpus/lib/openssl-3.5.8-O0/libcrypto.a | awk '$2 ~ /^[TtWw]$/ {print $3}' | sort | uniq -c | sort -rn | awk '$1 >= 10'` → 25 names defined in ten or more members: `lh_MEM_hfn_thunk` 590, `lh_MEM_cfn_thunk` 590, `ossl_param_is_empty` 65, `CRYPTO_UP_REF` 37, `ossl_check_const_CONF_VALUE_sk_type` 34, … The six profile regexes over the 25: **0, 0, 0, 0, 0, 0.** (A first attempt over `test/fid_names_O0.txt` returned 0 lines because that file is already `sort -u`; the archive was re-read.) The list is in `test/fid_dup10_O0.txt`, ignored.

### 6.5 The committed rows

After `1732128` and `a8a6520`, with the tree clean, the three rows run in one invocation into `results/results.jsonl`: `tool_version` `git:a8a6520` on all three, no `-dirty`; `fidb` `…:O0`, `…:O0`, `…:LTO`; `status ok`; seven claims each. The multi-row path of the harness (attach/detach per row, three rows in one JVM) exercised for the first time. Committed as `a8828c0`, +3. The file had been empty at `HEAD`: the 3 Oct C8 row was removed at `4e7e53d` as a pre-channel row (that commit's message says so); these are the first rows under the detector as it stands.

## 7. Incidents and corrections

- **Three (V) items in the committed harness were wrong** (§2) and were found only by running it. The 7 Oct log's "syntax-checked, not run" was the honest state; the lesson for the record is that the FIDB side had never been exercised and should have been run with the stub before anything was built on it — which is what this sitting did first.
- **Claude's recollection of the FID comment format** — `Name: <fn>, Library: <record>` on the bookmark — was wrong in place (plate comment), labels (none), and spelling (spaces). The 7 Oct log flagged it (V) and said to read one real comment first; that instruction held and the parser was written from run 3's output.
- **Claude's early claim that the truncated bookmarks "are the header inlines"** was an inference presented too firmly; the author asked how we knew with certainty, and §6.4 is the measurement that answers it. The 25-name check is now the justification, not the guess.
- **Run 6 and run 7 numbers reported in the chat were wrong** in the same way: a placeholder line read as a name inflated `unmapped` (20,116 names; 11,160 bookmarks) and `dropped` (2,453). Run 8's 9,386 / 279 are the figures; the family counts never moved, so no claim was affected.
- **A `sed` on Ghidra's preference file** was needed twice to clear the `FID.USER.ADDED` line the harness had left (change 3). The GUI Detach would have done the same; the file was backed up to `test/preferences.bak` first. `FID.INACTIVE=` on line 4 is a different key, empty, untouched.
- **Scratch projects accumulate** under `~/cs6727-scratch/ghidra/` — Q4 (Sept), the three FIDB-build projects (4 Oct), C8 (3 Oct), four 5 Oct rows, and this sitting's. The harness refuses an existing project, so each rerun needed an `rm -r`. None are needed (the FIDBs are hashed files; every result is in a log or `results.jsonl`), but the timetable's cached-projects box will want projects *kept*, so the per-row project directory needs a policy when that box comes up (§8). Not swept this sitting.
- **The author raised the tables doc drifting into a second log.** Looking at v11–v14, it had: dates, run numbers and measurement narrative in §3.3, the Table 4 note and §10. Ruled 13 Oct: the tables doc is the contract, the log is the record; doc edits carry no dates, run numbers or provenance; §10 is a version index. Footnote 6(k). Applied to v15, which is one corrected sentence.
- **Scratch files under ignored `test/`** at hand-off: `fid_scratch1.jsonl`, `fid_scratch4.jsonl`, `fid_c3_default.jsonl`, `fid_c3_set.jsonl`, `fid_c11.jsonl`, the matching `.log` files, `fid_committed_rows.log`, `preferences.bak`, `fid_dup10_O0.txt`, `profile_bad.toml` (to remove). Not committed; the pasted output is the record.

## 8. Next

1. **Banner channel** — the version-banner regex into `profile.toml` (ruling 4 said it joins the FID rows there), `banners()` using `scan()`, and the ruling on how a no-family marker attaches to claims (the 5 Oct open question). Then **reachability** — three values, indirect-call gap documented; the author's 11 Oct question and the design answer: OpenSSL's provider dispatch is indirect, so most claims will land in `blocked_indirect`; that count is the measurement, not a failure.
2. **Open, from this sitting:** whether `Same Base Name` is folded into `Single Match` or hidden behind counts (one diagnostic print would settle it; changes no result); the `sk_RSA_PRIME_INFO_pop_free` hair-trigger in the RSA row (a `notes` line in the profile, not a rule change); the scratch-project directory policy for the cached-projects box; the harness's `FID bookmarks` and `FID orphan bookmarks` lines duplicate the channel's — drop after the sweep's first rows.
3. **Carried open, no box:** `open_program()` deprecation; `peak_rss_mb` per process vs per run; Table 4's `.dynsym` row; `fidsrc/`; the pipeline figure; analysis script refusing `-dirty`; `test/manifest_check.py` promotion; kionactf's standing.

## 9. Timetable — commit 5

No box closed. Header **13 October**. The "All four signal channels emit…" box extended with the 13 Oct block (two of four, bookmark totals only). The `add_vmargs` box notes the 3 Oct row's removal at `4e7e53d`. Footnote 6(j): the grep corrected and `Preferences.store()` named. Footnote 6(k): contract vs record. Four insertions, four deletions.

## 10. Commit list for this hand-off

1. `1732128` — `detector: harness.py — FID option set via Analyzers options in a transaction, read back; attribution assert reads the plate comment (Ghidra spells the record openssl 3.5.8 fidsrc:<level>); Preferences.store() on detach; orphan FID bookmarks counted and skipped; --fid-default for the ruling-2 measurement` — `100755`.
2. `a8a6520` — `detector: channels.py — load_profile() and the FID channel: plate-comment evidence, unanimity over candidate names, exclude-first, truncated/orphan/unmapped/dropped bins; signals carry every recognised name, where one address per bookmark` — `100644`.
3. `a8828c0` — `results: first rows — 3.5.8-O0 sha256_digest C4 and C3, 3.5.8-LTO sha256_digest C11 against a8a6520; constants and FID channels, seven claims each, RSA claimed for the first time` — +3.
4. Snapshot 7: `kali-07-fid-channel.tar`, 16,229,949,440 bytes, 13 Oct 21:24 (not hashed, as the earlier snapshots were not).
5. `92260b8` — `docs: CS6727_QuantumReadiness_Empty_Results_Tables.md — v15: §9 the fidb record string is written by FID into the matched function's plate comment, space-separated; §10 v15 row` — +9 −1.
6. `dbbed81` — `docs: CS6727_Timetable.md — FID channel emitting (two of four); footnote 6(j) detach grep; footnote 6(k) tables doc carries contract only, provenance in the log; header 13 Oct` — +4 −4.
7. `docs: 8–13 Oct log — FID channel emitting: rulings 7–15, eleven scratch runs, the ruling-2 pair (0 → 13,353), first LTO row (70 %), first committed rows; tables doc v15` — this file.
8. `git push`.

Before each: `git status --short` before and after staging (only the file named; `test/` ignored); `git grep --cached -n -E '/home/[A-Za-z]'` → the two accepted lines only; `git ls-files -s` → `100644` on every file but the four scripts; `git show --stat HEAD` after.
