# CS 6727 Progress Log — 10–11 September 2026 (Q4 closed: FID survival O2→O0 is asm-only)

Continues `CS6727_Progress_Log_2026-09-10.md`. Covers one chat, Thu 10 Sept evening into Fri 11 Sept: Q4 steps 5–6 (10 Sept log §3). The count script was written, the three runs executed, a ground-truth comparison added, and the Q4 number recorded. Prepared with Claude (Anthropic), claude.ai chat interface.

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (V) = web-verified. **[rec]** = Claude recommendation not yet ruled on.

**To resume in a new chat:** upload this log, `CS6727_Progress_Log_2026-09-10.md`, `CS6727_Step4B_Prep.md`, the repo copy of `CS6727_QuantumReadiness_Empty_Results_Tables.md`, and the repo copy of `CS6727_Timetable.md` (the 11 Sept second-edit version — §5.2), then state **"Snapshot 4, then the Window 2 `setup.sh` box, from §7."** Repo state at hand-off: **`b481a8b`** on `origin/master` plus the commits in §8; the timetable second edit is **`4bbbe98`**, and this log's commit follows it.

---

## 1. Step 5 — counting, (T)

### 1.1 Tooling written this chat
- **`step4b/q4_fid_count.py`** (the file the 10 Sept log §2 found never existed). One process per run: `HeadlessPyGhidraLauncher.add_vmargs("-Xmx4g")` before `start()`, then `Runtime.maxMemory()` printed — **4.00 GiB on all three runs** (item 15 exercised in practice). Refuses an existing `.gpr` (fresh project per run; re-opening an analyzed program silently skips FID). Prints the `FidFileManager` user-added list as `(path, active)` before analysis; the baseline refuses to run if that list is non-empty, control/cross refuse if the FIDB is absent or inactive (the "Choose active" trap, 10 Sept log §4). `pyghidra.open_program(…, analyze=True)`; counts functions, `FUN_`-based `named/total` (prep §5.3), `FID_conflict:` names, and every Analysis bookmark category; writes `<project>-named.txt` (`addr<TAB>name[<TAB>[thunk]]`). Arguments: `<binary> <project> [--fidb] [--proj-dir] [--heap]`; `--fidb` omitted ⇒ baseline.
- **Correction (T):** the class is **`ghidra.feature.fid.db.FidFileManager`**, not `…fid.service.FidFileManager` as first written (`unzip -l FunctionID.jar` → `ghidra/feature/fid/db/FidFileManager.class`; `jpype.JClass` on the `.service` name → not found while `ghidra.app.decompiler.DecompInterface` loads). The first baseline attempt died on that import at 3 s wall; no project was created. Attach mechanism, as used: `ghidra.feature.fid.db.FidFileManager.getInstance().addUserFidFile(java.io.File)` — the 9 Sept log §6 untested call, now (T).
- **`step4b/q4_truth_compare.py`**: grades the named list against `nm --defined-only -n` of the unstripped original (types `T t W w`), rebased by `0x100000` (§1.2), with scope = text symbols of the 208 objects. Verdicts per truth address: `exact` / `base` (equal after stripping gcc clone suffixes `.cold`, `.part.N`, `.constprop.N`, `.isra.N`) / `wrong` / `miss_in_scope` / `miss_no_record`; whole binary and per family; thunks excluded from the FID side; counts names FID placed at non-function addresses. Usage: `q4_truth_compare.py <unstripped> <named.txt> <objs_dir>`.
- Environment: harness venv (Python 3.13, pyghidra 3.1.0), `GHIDRA_INSTALL_DIR=$HOME/tools/ghidra_12.1_PUBLIC`, Ghidra GUI closed during runs.

### 1.2 Findings that change downstream work
- **The Q1 link command produces static-PIE.** `readelf -h step4b/prov_b1-o2-asm` → `Type: DYN (Position-Independent Executable file)`; Ghidra loads it at image base `0x100000` (`nm` `_start` `0x90b30` ↔ Ghidra `entry` `00190b30`). Kali gcc's default `-pie` survives `-static`. FID hashing is position-independent, so Q4 is unaffected, but every address-based comparison against `nm` needs the delta, and every future corpus static binary will be DYN unless the generator adds `-no-pie` → item 54.
- **Item 49 closed (T):** the FID analyzer's bookmark category is **`Function ID Analyzer`** (as the 10 Sept log §4 read from source); multi-candidate matches get a second category, **`Function ID Conflict`**, and a `FID_conflict:`-prefixed name.
- **Baseline noise is entirely ELF metadata and analysis artifacts.** 310 named thunks = relocation-named ifunc/PLT stubs (`__ctype_b_loc`, `_ITM_registerTMCloneTable`, …; strip leaves those relocation symbols); 16 non-thunk = `entry`, `_DT_INIT`, `_DT_FINI`, `_FINI_0`, `caseD_0`–`caseD_9`, `default` ×2 (switch-table targets promoted to functions by the Address Table pass). **Zero FID bookmarks, no `Function ID` category at all** — Ghidra's bundled FIDBs fired on nothing, so every FID bookmark in control and cross is attributable to `openssl35-O2asm.fidb`.

### 1.3 Runs

| run | binary | project | attach (as printed) | functions | named (thunks) | non-thunk named | FID bookmarks | conflicts | analysis wall | `time -v` wall | peak RSS |
|---|---|---|---|---|---|---|---|---|---|---|---|
| baseline | `prov_b1-o2-asm_stripped` | `q4-baseline` | none; list empty | 11,976 | 326 (310) | 16 | **0** | 0 | 137.4 s | 2:21.00 | 1,969,928 KB (1.88 GiB) |
| control | `prov_b1-o2-asm_stripped` | `q4-control` | `addUserFidFile`; `(…/openssl35-O2asm.fidb, True)` | 11,972 | 2,037 (367) | 1,670 | **1,795** = 1,729 + 66 conflict | 66 | 139.9 s | 2:24.11 | 2,026,576 KB (1.93 GiB) |
| cross | `prov_b3-o0-asm_stripped` | `q4-cross` | pre-existing entry, `True` | 15,748 | 493 (311) | 182 | **178** | 0 | 140.2 s | 2:24.32 | 1,897,528 KB (1.81 GiB) |

Analysis bookmark categories: baseline `{Non-Returning Function: 4, Address Table: 3679}`; control adds `{Function ID Analyzer: 1729, Function ID Conflict: 66}`; cross `{Non-Returning Function: 3, Function ID Analyzer: 178, Address Table: 3717}`. Control minus baseline: **1,711 names, 1,654 non-thunk**, from the library. Control's four-function drop in total (11,976 → 11,972) is FID-driven boundary repair; noted, not chased. FID's cost is +2.5 s and +57 MB over baseline — the ~2:20 per binary is Ghidra's own analysis.

### 1.4 Ground truth (`q4_truth_compare.py`)
Scope: **2,521** text symbols in the 208 objects vs **2,535** "visited" in the populate summary — the 14 are perlasm entry points without symbols. Denominator trusted.

| family | control: truth / in-scope | exact | wrong | miss in-scope | miss no record | cross: in-scope | exact | wrong | miss in-scope |
|---|---|---|---|---|---|---|---|---|---|
| all | 11,510 / 2,440 | 1,545 | 125 | 885 | 8,955 | 2,414 | **178** | 4 | 2,236 |
| `ossl_rsa_` | 74 / 72 | 64 | 2 | 6 | 2 | 72 | 0 | 0 | 72 |
| `BN_mod_exp` | 8 / 8 | 8 | 0 | 0 | 0 | 8 | 0 | 0 | 8 |
| `EVP_` | 909 / 314 | 141 | 17 | 173 | 578 | 314 | 0 | 0 | 314 |
| `ossl_ec_` | 123 / 121 | 102 | 1 | 18 | 2 | 121 | 0 | 0 | 121 |
| `SHA256_` | 4 / 4 | 3 | 0 | 1 | 0 | 4 | 0 | 0 | 4 |
| `AES_` | 5 / 5 | 5 | 0 | 0 | 0 | 5 | 5 | 0 | 0 |

`base` was 0 everywhere; names at non-truth addresses 0 on both runs. B3 truth counts differ by one or two from B1 (75 `ossl_rsa_`, 124 `ossl_ec_`) — -O0 keeps functions -O2 inlined away.

**Control interpretation (same-opt ceiling).** In-scope exact **1,545 / 2,440 = 63.3 %**; FID produced some name on 68.4 %. The 885 in-scope misses decompose as the FIDB's own 572 exclusions (10 Sept log §1.4 — those functions never had a record), the 66 conflicts (the count script keeps `FID_conflict:` names out of the named list, so the compare files them as misses), and a remainder of roughly 250 (~10 %) true same-opt misses — not chased. The 125 "wrong" are not misidentification in any useful sense: eight of ten listed examples are byte-identical `EVP_*` wrappers (`EVP_MD_fetch`→`EVP_CIPHER_fetch`, `EVP_MD_CTX_free`→`EVP_CIPHER_CTX_free`, four `*_fetch`→`EVP_RAND_fetch`) that differ only in a constant FID's hash masks; the other two (`ossl_rsa_pkey_method`→`caseD_0`) are two-instruction accessors below the hash floor that the Address Table pass relabelled — the baseline artifact, not FID. The `EVP_` 578 "no record" is the step-1 grep selecting objects by *file name*: most `EVP_*` functions live in `p_lib.o`, `digest.o`, `pmeth_lib.o`, `exchange.o`, `signature.o`, none of which carry `evp` in the member name.

**Reading the ceiling.** The 63.3 % is dragged down by design: FID refuses to fingerprint functions below its short-hash floor (two-instruction accessors have no identifying content, and fingerprinting them would produce false crypto hits), and that floor is a constant in FID, not an option. Among the ~1,890 in-scope functions that actually had a record, the control recovered on the order of 80–90 % (exact + sibling-named + conflict) — arithmetic on the numbers above, not a tested figure. Report framing: "by design, and correct for our purpose"; a reader must not take 63 % as FID working poorly on matched builds.

**Cross interpretation (the Q4 number).** In-scope exact **178 / 2,414 = 7.4 %** against the 63.3 % ceiling. **All 178 are assembler-sourced** (T): mapping the cross run's names back to their defining objects gives 24 objects, every one perlasm, summing to exactly 178 — `ecp_nistz256-x86_64` 37, `aesni-x86_64` 29, `x86_64-mont5` 13, `rsaz-x86_64` 11, `aes-x86_64` 10, `aes-gcm-avx512` 7, `rsaz-avx2` 6, `sha256-x86_64` 5, `sha1-x86_64` 5, `aesni-sha256-x86_64` 5, `x86_64-mont` 4, `sha512-x86_64` 4, `sha256-mb-x86_64` 4, `sha1-mb-x86_64` 4, `aesni-xts-avx512` 4, `aesni-sha1-x86_64` 4, `aesni-mb-x86_64` 4, `aesni-gcm-x86_64` 4, and the six `rsaz-{2k,3k,4k}-{avx512,avxifma}` at 3 each. Assembler output does not change with the C `-O` flag, so those hashes are identical in both builds. **C-compiled functions: 0 of ≈2,236 in scope.** `BN_mod_exp` 0/8, `ossl_rsa_` 0/72, `EVP_` 0/314, `ossl_ec_` 0/121 — all C. `AES_` 5/5 because all five are asm. The 10 Sept log §1.4 short-hash note applies to the control's misses; at cross the C miss is total regardless. The cross's 4 "wrong" are not listed (item 55) and are expected to be the baseline's `entry`/`caseD_*` artifacts.

### 1.5 Q4 answer, for the Window 1 criterion and Table 4
- **Same-opt control:** 1,795 FID bookmarks / 11,972 functions; in-scope exact 63.3 %.
- **Cross-opt (-O2 FIDB vs -O0 binary):** 178 / 15,748; in-scope 7.4 %; **entirely perlasm; C survival 0 %.**
- **Consequence:** across optimization levels, Function ID is an assembler-kernel detector, not a library-function detector. On asm builds it still yields real RSA/AES evidence at -O0 (`ossl_rsaz_amm52x*`, `bn_mul_mont*`, `AES_encrypt`); on a `no-asm` build it would contribute nothing at any opt level other than the FIDB's own → **direct input to decision 9**, and Table 4's FID rows for -O0 configurations must be read as asm-only.
- **Corpus calibration (first tested point):** 2:21–2:24 wall and ≤1.93 GiB peak per 5–6 MB static binary at `-Xmx4g`, FID cost negligible. 240 binaries ≈ 9.6 h of analysis alone; the ~11 h estimate holds with margin.

## 2. Step 6 — record and commit
- **Detach after the last run (item 51, second half):** Tools → Function ID → Detach attached FidDb… → `openssl35-O2asm.fidb`, GUI — **done 11 Sept (T).** The file stays on disk; the entry is a single user-preference line, not per project.
- **Item 29 grep:** still undefined (item 52) — no definition surfaced in this chat either. Not done; the Q4 commit does not wait on it **[rec]**.
- Commits in §8. Home-path check before staging: `git grep --cached -n '/home/'` must still return only `qed_smoke.log:100` — neither script contains a home path; this log uses `$HOME`.

## 3. Files on disk at hand-off

| Path | State |
|---|---|
| `step4b/q4_fid_count.py` | **untracked — Q4 commit** |
| `step4b/q4_truth_compare.py` | **untracked — Q4 commit** |
| `step4b/q4-objects.txt` | untracked — Q4 commit (from 10 Sept) |
| `step4b/q4-results/` (5 files) | **staged — Q4 commit** |
| `~/cs6727-scratch/ghidra/q4-{baseline,control,cross}.gpr` + `.rep/` | outside repo, three analyzed programs |
| `~/cs6727-scratch/ghidra/q4-{baseline,control,cross}-named.txt` | outside repo; 326 / 2,037 / 493 lines |
| `~/cs6727-scratch/logs/q4-{baseline,control,cross}.log` | outside repo; script summary + `time -v` |
| `~/cs6727-scratch/fid/openssl35-O2asm.fidb` | unchanged (208,031 bytes, sha256 in 10 Sept §1.4); detach per §2 |

**Done (item 56):** the three run logs (home path sed-scrubbed to `$HOME`) and the two compare outputs are in `step4b/q4-results/` — `q4-{baseline,control,cross}.log`, `q4-{control,cross}-compare.txt` — staged for the Q4 commit; the evidence a third party can check without the scratch tree. The named lists (60 KB) stay outside.

## 4. Corrections (this log)
- `FidFileManager` package: `ghidra.feature.fid.service` (this chat's draft, and by implication the 9 Sept log §6 phrasing) → **`ghidra.feature.fid.db`** (T).
- 10 Sept log §3 step 5 "spot-check … against the unstripped originals" was executed as a full per-address grade (`q4_truth_compare.py`), not a spot-check; the count script's substring spot-check is retained as a presence check only.
- A shell `join`-based comparison recommended mid-chat was withdrawn before use: it mishandled symbol aliases at one address and the static-PIE rebase.
- **The open-items register ends with this log (second chat, 11 Sept).** §5 and §5.1 are its last delta; the "Unchanged" line in §5 is the last place those numbers mean anything. Every item that survived a reconciliation against past scoping decisions is now an exit criterion in `CS6727_Timetable.md` or a standing rule in its footnote 6, without item numbers; from here on, logs cite timetable boxes (closed, with evidence; or worked on without closing), and new work is added to the timetable as a box in the same commit as the log that found it. Two items were **retired, not moved**: the prep doc §1.2 grep replacement (the 31 Aug log §5 records the sectioned form; the sectioned check is the Window 2 `setup.sh` box) and the prep §2.2–2.4 / 1 Sept log §4.3 patches for the inverted `no-asm` finding (the 1 Sept log is the record; the prep doc governs throwaway builds only, footnote 1). One item was **not moved**: "related-work structure" (introduced in the 1 Sept addendum, not re-read) — check that addendum once and extend the Window 8 related-work box if it says more than the box does.

## 5. Open items (delta from the 10 Sept log)
- **Closed:** (49) bookmark category and attach call, both (T). (7) Q4 — done; snapshot 4 remains. (51) both halves — detached 11 Sept. (56) `step4b/q4-results/` committed with Q4.
- **New:** (54) static-PIE — Q1's link command yields `DYN`; decide `-no-pie` in the generator or record the image base in the manifest; either way document the `0x100000` delta wherever `nm` addresses meet Ghidra addresses. (55) `q4_truth_compare.py` clears the wrong-examples list before the family rows, so the "all" row's examples are those of the last family; fix if the cross's 4 wrong ever need listing. (56) → closed, see above. (57) decision 9 now has a tested input: FID cross-opt is asm-only, so `no-asm` builds get no FID signal at -O0.
- **Updated:** (15) heap via `add_vmargs` — 4.00 GiB on three runs (T); formal close stays in Window 6 per the timetable. (38) Windows sync — still owed both directions; this log and two scripts now on the Kali side only. (50) `apt-mark showhold` box — ticked in the timetable edit of §6.
- **Unchanged:** (9)–(11) · (16)–(22), (24) · (19) · (23) · (25) Kestrel · (26) · (27) · (28) · (29) · (36) · (39) · (40) · (41) · (42)–(44) · (47) · (48) · (52) · (53).

### 5.1 Added after the first commit of this log (same chat, 11 Sept)
- **(58) FID channel design for Window 6** — three options: one FIDB (the realistic, unknown-build case Q4 measured: asm-only across opt levels); one FIDB per optimization level of the 3.5 corpus (O0 / O2 / LTO, whole archive, minutes each — the oracle case, ~63 % ceiling per config); or both, reported as a pair per config so Q4's finding becomes a Table 4 column rather than a caveat. **Rule regardless of choice: no FIDB is ever built from the 3.3.1 held-out set** — it exists to measure what a 3.5-built detector recovers on an unseen version; a 3.3.1 FIDB in the detector would be training on the test set. Decide before the detector freeze; leaning "both" **[rec]**.
- **(59) Size-bucket / true-miss check** (optional) — bucket in-scope B1 functions by `nm -S` size against the control's named list; the sharp transition is the short-hash floor, and the misses *above* it (~250) are the true same-opt misses. Confirm nothing large and load-bearing sits there. Definitive list if ever needed: walk the 208 `q4-fid` programs calling `FidService.hashFunction()`; a null return is FID's own exclusion verdict. Window 6 side task.
- **(60) Future work, for the report** — Q4 shows byte-hash matching cannot cross optimization levels (only the perlasm kernels survive). Structure-based matching (normalized instruction sequences, CFG shape, constant anchoring — the Kestrel / Where's Crypto direction already in the reading list) is the answer, and is out of scope for this project's timeline; cite the §1.5 numbers as its motivation.
- **Repo bookkeeping:** a third commit, `gitignore: __pycache__/` (`py_compile` cache from §1.1's check), followed the two in §8 — hash `fe8a461`; this §5.1 edit is a fourth, `docs: 11 Sept log — items 58–60, ceiling note`.

### 5.2 Register retired (second chat, 11 Sept)
Reconciliation of items 7–60 against the timetable, using the 4, 5 (+2 addenda), 8, 9, 10 and 11 Sept logs. Findings: the schedule-driving items and all decisions except the FID-channel design already had boxes; the gaps were documentation debt (prep-doc patches, the `DecompInterface` grep, Windows sync), two design decisions surfaced after the timetable was last restructured (static-PIE; FID channel design with the never-from-3.3.1 rule), three QED-configuration items (P3 mode, cryptolib JSON pin, `truth_any_qv`), the Addendum 2 §3 design notes that had been assigned to windows without becoming boxes, and a Window 8 cluster (split-term definition, table numbering, QED-column sentence, future work, reference completion, disclosure update). Item 48 confirmed complete by ruling: the 5 Sept §2 wording edits 2 and 3 were deliberately not applied; Window 4's instructor line closes by a log entry recording silence on or after 26 Sept. Item 52 closed on the 4 Sept log §5, which defines the item-29 grep. Timetable edit list in §6.

## 6. Timetable
Edits applied in the accompanying `CS6727_Timetable.md`: Window 1's Q4 box ticked with the §1.5 numbers and "closed 11 Sept in Window 2"; Window 2's `apt-mark showhold` box ticked with the 9 Sept hold list (item 50); header "updated Friday 11 September 2026". Snapshot 4 and Kestrel boxes unchanged.

**Second edit, 11 Sept (register retirement):** header paragraph "This file and the progress log" added; item numbers and course-deadline references removed throughout (Window 0 heading, Window 1 instructor box now names the three comments, Window 8 no longer says "Deliverable 4"); boxes added — Window 2: cryptolib JSON pin; Window 3: static-PIE decision, `prog_opt`/`lib_opt`, DH-prime check; Window 5: new schema fields named; Window 6: FID channel design, FIDB procedure note, QED P3 mode, harness rerun modes, three-valued reachability, `DecompInterface` grep (moved from pre-freeze); Window 7: `truth_any_qv`; Window 8: QED-column and held-out-C1 sentences, future work, split terms, table numbering, reference completion, disclosure + transcript export, home-path check folded into make-public. Footnote 2 gains the dpkg-hold clarification; footnote 5 points Mosca [4] at Window 8; footnote 6 (standing rules: repo-is-master sync, scratch location, `$HOME` convention, Quantum Insider do-not-cite, read-closes-on-extraction) added. Slack note rewritten without item numbers.

## 7. Next
Snapshot 4 (export after the §8 commits, before any frozen build; filename and size to the next log), then the Window 2 `setup.sh` box and the first frozen build. A `setup.sh` draft carrying the three patch elements exists from the second 11 Sept chat but is **uncommitted and untested**; a separate-build-script shape (`corpus/build_openssl.sh`, `setup.sh` left environment-only) was drafted in a parallel chat the same evening — pick one before committing. Decision 9 should be revisited with the Q4 asm-only finding in hand before Window 4.

## 8. Commit list for this hand-off
1. `step4b: Q4 — FID survival O2→O0 (asm-only at cross-opt)` — `step4b/q4_fid_count.py`, `step4b/q4_truth_compare.py`, `step4b/q4-objects.txt`, `step4b/q4-results/` (5 files). `git status --short` before and after; `git grep --cached -n '/home/'` check.
2. `docs: 11 Sept log; timetable (Q4 closed, showhold ticked)` — `docs/CS6727_Progress_Log_2026-09-11.md`, `docs/CS6727_Timetable.md`.
Push after both. Then snapshot 4.

**Added, second chat:** 5. `docs: timetable second edit — open-items register retired; surviving items moved in as exit criteria; item numbers and course-deadline references removed` — `docs/CS6727_Timetable.md` alone; hash **`4bbbe98`**. 6. `docs: 11 Sept log — register retired (§4, §5.2); records timetable commit` — this log, recording 5. Both follow `fe8a461` and the §5.1 commit. Home-path check now `git grep --cached -n -E '/home/[A-Za-z]'` (the plain `/home/` form matches its own command string in every log); expect only the 9 Sept log line 26 and, if still present, `qed_smoke.log:100`. Then footnote 6(a): sync both docs to the Windows side.
