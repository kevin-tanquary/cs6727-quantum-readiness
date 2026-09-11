# CS 6727 Progress Log — 9–10 September 2026 (Q4 steps 1–4 closed; FIDB built; counting next)

Continues `CS6727_Progress_Log_2026-09-09.md`. Covers two chats, Wed 9 Sept evening into Thu 10 Sept: Q4 procedure (9 Sept log §5) steps 1–3 executed on the real environment (first chat); step 4, the GUI FIDB build, executed and closed (second chat, 10 Sept evening). Nothing from either chat is committed except, once added, this log. Prepared with Claude (Anthropic), claude.ai chat interface.

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (V) = web-verified; in this log, (V) on Ghidra behaviour means read directly from the `Ghidra_12.1_build` tag of the NSA source (`Ghidra/Features/FunctionID/…`). **[rec]** = Claude recommendation not yet ruled on.

**To resume in a new chat:** upload this log, `CS6727_Progress_Log_2026-09-09.md`, `CS6727_Step4B_Prep.md`, the repo copy of `CS6727_QuantumReadiness_Empty_Results_Tables.md`, and the repo copy of `CS6727_Timetable.md`, then state **"Q4 step 5 from §3."** Repo state at hand-off: **`aa447d7`** on `origin/master` (the 9 Sept log commit) plus this log once committed; working tree clean apart from ignored scratch and `step4b/q4-objects.txt` (untracked, rides with the Q4 commit).

---

## 1. Q4 steps 1–4 — (T), closed

### 1.1 Step 1 — object subset
- `step4b/fid-objs/openssl/3.5.8/O2asm/` populated from `step4b/b1-o2-asm/libcrypto.a` with `ar t | grep -E '[-_](rsa|rsaz|bn|ec|sha|aes|des|evp|mont)' | xargs ar x`. **208 objects.** Member list saved to `step4b/q4-objects.txt` (provenance for the FIDB; not yet committed — rides with the Q4 commit).
- RSA/BN coverage confirmed by inspection: `bn_mont.o`, `bn_rsa_fips186_4.o`, the full `rsaz-*` perlasm set (`rsaz-x86_64`, `rsaz-avx2`, `rsaz-{2k,3k,4k}-{avx512,avxifma}`), and the `crypto/rsa/` objects present.
- `git check-ignore -v step4b/fid-objs` → `.gitignore:22`. `nm *rsa_gen.o | grep -c ' T '` → 3 (symbols intact).
- **Not captured in the chat:** the archive's total member count (`ar t … | wc -l`) and `du -sh` of the extracted set. Fill from the terminal if wanted; neither is load-bearing.

### 1.2 Step 2 — Ghidra import + analyze
- Command: `/usr/bin/time -v analyzeHeadless ~/cs6727-scratch/ghidra q4-fid -import step4b/fid-objs -recursive`, log at `~/cs6727-scratch/q4-import.log`.
- **208/208 `Import succeeded`, 208/208 `Analysis succeeded`, exit 0. Wall 2:44.97. Peak RSS 2,254,496 KB (~2.15 GiB).** User 128.28 s, sys 31.55 s, 96 % CPU.
- Project tree: `q4-fid:/fid-objs/openssl/3.5.8/O2asm/libcrypto-lib-*.o` (headless mirrors the directory names; the `CreateMultipleLibraries` root is therefore **`/fid-objs`**).
- Four `ERROR VarnodeContext: out of address spaces … ZMM31` lines (two addresses, each twice). Benign: the constant-propagation pass giving up on AVX-512 registers, almost certainly inside the `rsaz-*-avx512` objects; analysis still reported success for every object and FID needs only function boundaries. Expect the same lines on the frozen builds; do not re-investigate. (§1.4: the FIDB's `MEMORY_ACCESS_EXCEPTION: 0` confirms they did not reach the hash stage.)
- **Calibration note.** Far under the prep's "hours-scale" expectation — a full-archive (~1,000-object) FIDB is now a lunch-break job. This number calibrates FIDB *generation*, not the ~11 h corpus pass (240 × ~5 MB static binaries is a different workload); the corpus estimate is still untested.

### 1.3 Step 3 — test binaries
- `prov_test.c` compiled at `-O2` and linked statically against B1 and B3 with the Q1 command (`-Wl,-Map=prov_<b>.map`); both run and print the fetch matrix; both report `library: OpenSSL 3.5.8 25 Aug 2026`. Stripped copies via `strip -o`.
- Sizes (unstripped / stripped): **B1** 6,013,656 / 5,273,056; **B3** 7,053,432 / 6,174,880 bytes.
- sha256 of the test subjects:
  - `prov_b1-o2-asm_stripped` `43a3437f55d4fdcdff16df365cfa73c8250094a772f7130764dc3908d8f03c01`
  - `prov_b3-o0-asm_stripped` `75bb07bcddc572eaa912adc88fef838d6926e8f5d64f1edb8853ec779c978ba5`
- All outputs ignored (`.gitignore:23 step4b/prov_b*`), including the `.map` files.

### 1.4 Step 4 — FIDB (Ghidra 12.1 GUI), 10 Sept evening
- **Setup.** `ghidraRun`; File → Open Project → `$HOME/cs6727-scratch/ghidra/q4-fid.gpr` (closes the Q3 project `smoke-cli`, which is retained, not deleted). Tree confirmed: `fid-objs/openssl/3.5.8/O2asm`, 208 entries. One object opened in CodeBrowser for Script Manager.
- **Scripts.** Script Manager, category FunctionID: `CreateEmptyFidDatabase` → `$HOME/cs6727-scratch/fid/openssl35-O2asm.fidb` (extension typed by hand — the script does not append `.fidb`; only the Tools → Function ID → "Create new empty FidDb…" menu action does, V). Then `CreateMultipleLibraries`.
- **Prompt sequence as actually issued** (V, `CreateMultipleLibraries.java` `run()`; supersedes §3's draft, which had the order and the dialog types wrong):
  1. File chooser **"Duplicate Results File"** — despite the name, the sink for the *entire* summary (`outputLine` → file if chosen, console if cancelled). Answered: `$HOME/cs6727-scratch/fid/openssl35-O2asm.populate.txt`, filename typed.
  2. Yes/No **"Do you want to detect duplicates"** → No.
  3. Choice **"Choose destination FidDB"** — list is `FidFileManager.getUserAddedFiles()`; throws `FileNotFoundException` if empty → `openssl35-O2asm.fidb`.
  4. Project-folder picker **"Select root folder containing all libraries (at a depth of 3):"** → `/fid-objs`.
  5. File chooser **"Common symbols file (optional):"** (not a Yes/No) → Cancel.
  6. Text field **"Enter LanguageID To Process"** → `x86:LE:64:default`.
  Population runs under `TaskMonitor.DUMMY`; the progress bar does not move. Completed in low single-digit minutes (not timed).
- **Incident — first run failed, (T).** `java.io.EOFException` at `CreateMultipleLibraries.run` line 375 (`fidFile.getFidDB(true)`) reading the packed-database header: the `.fidb` was zero bytes. Cause: at prompt 1 the chooser opened in `fid/`, the `.fidb` was the only file listed and was selected; the script's `new FileOutputStream(askFile)` truncated it. Recovery: Detach attached FidDb, `rm` the `.fidb`, re-run `CreateEmptyFidDatabase`, `ls -l` to confirm non-zero size, re-run `CreateMultipleLibraries` with the results filename typed. Second run clean. → item 53.
- **Library record:** `openssl:3.5.8:fid-objs:O2asm`. The script builds variant = `<root name>:<leaf>` (its comment calls the root slot "compiler"); the folder was **not** renamed, so `fid-objs` is baked into the variant string. Cosmetic; recorded so the FIDB's contents can be matched to this log.
- **Summary** (`openssl35-O2asm.populate.txt`, 604 lines, outside repo):
  - **2,535 total functions visited · 1,963 total functions added · 572 excluded.**
  - Exclusions: `FAILS_MINIMUM_SHORTHASH_LENGTH` 521 · `IS_THUNK` 39 · `NO_DEFINED_SYMBOL` 10 · `DUPLICATE_INFO` 2 · `MEMORY_ACCESS_EXCEPTION` 0 · `FAILED_FUNCTION_FILTER` 0.
  - Unresolved symbols: **592** (`sed -n '/^List of unresolved symbols:/,$p' … | tail -n +2 | grep -c .`; cross-check 604 − 12 header lines = 592). A first count of 1,196 came from the same pipeline without `-n` (range printed twice) and was discarded.
- **File:** `-rw-r----- 208,031 bytes, 10 Sept 19:31`. sha256 **`89f791c03e80a5e60cafdeef72fa3e303053db83fb3a0cd0a35aec8b47f0da98`**. Ignored (`*.fidb`).
- **Detached** after hashing: Tools → Function ID → Detach attached FidDb… → `openssl35-O2asm.fidb` (item 51, first half). File remains on disk; only the `USER_ADDED_FILES` preference entry is removed (V).
- **Interpretation notes for step 6.**
  - 521 short-hash exclusions are the `-O2` signature: small helpers inline away or shrink below FID's minimum hashable length. Those functions are longer at `-O0`, so a cross-opt miss on them is "no reference record," not "hash failed to match." Say so when the B3 fraction is reported, or the survival number reads worse than it is.
  - 592 unresolved symbols is structural for relocatable `.o` input — every cross-object and libc call is unresolved at this stage — so the FIDB's inter-function relation data is thin. Irrelevant to per-function hash matching (Q4's measure); note once, do not chase.
  - `MEMORY_ACCESS_EXCEPTION: 0` closes the §1.2 ZMM31 question for this FIDB.

## 2. Files on disk at hand-off (all ignored unless noted)

| Path | State |
|---|---|
| `step4b/fid-objs/openssl/3.5.8/O2asm/*.o` (208) | ignored |
| `step4b/q4-objects.txt` | **untracked — commit with Q4** |
| `step4b/q4_fid_count.py` | **does not exist** — the 9 Sept log's "not committed, rides with Q4" was wrong; it was drafted in that chat but never written to disk (`ls`, `git check-ignore`, `git ls-files` all negative, T). Write it in step 5. |
| `step4b/prov_b{1-o2,3-o0}-asm{,_stripped,.map}` | ignored |
| `~/cs6727-scratch/ghidra/q4-fid.gpr` + `.rep/` | outside repo, 208 analyzed programs |
| `~/cs6727-scratch/ghidra/smoke-cli.gpr` + `.rep/` | outside repo, Q3 project, retained |
| `~/cs6727-scratch/q4-import.log` | outside repo |
| `~/cs6727-scratch/fid/openssl35-O2asm.fidb` | outside repo, **1,963 records, 208,031 bytes, sha256 in §1.4; detached** |
| `~/cs6727-scratch/fid/openssl35-O2asm.populate.txt` | outside repo, 604 lines, the `CreateMultipleLibraries` summary |

## 3. Remaining steps (5–6), as walked but not executed

**Step 4 — done, see §1.4.** (The step-4 walkthrough that stood here was superseded by §1.4's verified prompt sequence.)

**Step 5 — counting** (9 Sept log §5.5, unchanged in substance): write `step4b/q4_fid_count.py` (harness venv, `add_vmargs("-Xmx4g")`, fresh project per run, dump all Analysis bookmark categories on first run); **baseline** on `prov_b1-o2-asm_stripped` with the FIDB detached (it is, as of §1.4); then **control** (B1) and **cross-opt** (B3) with it attached via `FidFileManager.addUserFidFile(File)`; primary number = FID-attributed matches, `named/total` as cross-check, spot-check `ossl_rsa_*`, `BN_mod_exp*`, `EVP_*` against the unstripped originals; wall + RSS per apply. Detach again after the last run (item 51, second half). State the attach mechanism used per run.

**Step 6 — record and commit** (9 Sept log §5.6): numbers to the log with the §1.4 interpretation notes; item 29 grep (definition still owed, item 52); commit `step4b: Q4 — FID survival O2→O0` including the newly written `q4_fid_count.py` and `q4-objects.txt`; snapshot 4; then `setup.sh` patch and the first frozen build.

## 4. Attach/detach mechanics — now (V) against 12.1 source

- **`CreateEmptyFidDatabase` registers the new file at creation** — confirmed: the script calls `createNewFidDatabase()` then `addUserFidFile()`, and both persist to the `USER_ADDED_FILES` preference (user level; survives process restarts and is what PyGhidra will see). Consequence confirmed from the other side too: `CreateMultipleLibraries` **requires** the FIDB to be in that list (prompt 3 above) — so the FIDB must stay attached through step 4 and be detached only afterwards, before the baseline. Done in §1.4.
- **Detach, not "Choose active FidDbs…".** Unchecking in "Choose active" writes an `INACTIVE_FID_FILES` preference instead of removing the entry, and `FidFileManager.addUserFidFile()` returns early for any already-known path without touching the active flag — so a script-side re-attach after an "inactive" baseline would leave the FIDB silently inactive for control and cross-opt. "Detach attached FidDb…" removes the entry outright; `addUserFidFile` then adds it fresh and active. → item 51 wording.
- **Bookmark category string:** the FID analyzer's bookmarks are believed to use category **`"Function ID Analyzer"`** (the constant in `FidProgramSeeker`), not `"Function ID"` as the 9 Sept log's draft assumed. Still unverified on 12.1 — the count script dumps all Analysis bookmark categories on its first run. → item 49.

## 5. Corrections (this log)

- 9 Sept log §2.3 / §8 "`step4b/q4_fid_count.py` not committed (rides with the Q4 commit)" → **struck**; the file was never written. No repo impact.
- This log's earlier §3 step-4 walkthrough ("duplicates No → FidDb → root → common-symbols No → language") → **superseded** by §1.4: the first prompt is a results-file chooser, common-symbols is a file chooser to cancel, and the language is a typed string. Kept only as the note above so the 9 Sept log §5.4 is read with §1.4 in hand.
- A [rec] made in the second chat to give prompt 1 a results file is **downgraded** to "either; never browse in `fid/` for it" after the truncation incident (§1.4).

## 6. Open items (delta from the 9 Sept log)

- **Closed:** none formally (Q4 partial); §1.2's ZMM31 concern resolved for this FIDB.
- **New:** (51) FIDB auto-attach on creation — detach only after step 4; detach before baseline **(done)**; detach again after Q4 **(pending)**; use Detach, never "Choose active" (§4). (52) Item 29's grep is not defined in any of the five uploaded docs — bring its definition into the next chat (or into this log) before step 6. (53) `CreateMultipleLibraries` prompt 1 will truncate whatever file it is pointed at, including the destination FIDB; type the filename or Cancel. Note for the corpus-time FIDB procedure (Window 6).
- **Updated:** (7) 4B remainder — Q4 steps 1–4 done, 5–6 pending; snapshot 4 pending. (49) `q4_fid_count.py` does not exist (§2); write it in step 5 per the 9 Sept log §5.5 spec with the §4 mechanics applied. (38) Windows sync — still owed both directions; nothing new from these chats needs syncing except this log. (46) `smoke-cli` confirmed under `~/cs6727-scratch/ghidra/` — check the path once from the terminal and close.
- **Unchanged:** (9)–(11) · (15)–(22), (24) · (19) · (23) · (25) Kestrel · (26) · (27) · (28) · (29) · (36) · (39) · (40) · (41) · (42)–(44) · (47) · (48) · (50).

## 7. Timetable

No box changes. Q4 remains *carried into Window 2*; item 50 (tick the `apt-mark showhold` box) still owed at the next timetable commit.

## 8. Commit list for this hand-off

`docs/CS6727_Progress_Log_2026-09-10.md` (this file), by name; `git status --short` before and after (expect only `?? step4b/q4-objects.txt` to remain); push. Do **not** add `q4-objects.txt` yet — it belongs in the Q4 commit. Home-path check before staging: `git grep --cached -n '/home/'` must still return only `qed_smoke.log:100`.
