# CS 6727 Progress Log — 9–10 September 2026 (Q4 steps 1–3 closed; FIDB not built)

Continues `CS6727_Progress_Log_2026-09-09.md`. Covers one chat, Wed 9 Sept evening into Thu 10 Sept: Q4 procedure (9 Sept log §5) steps 1–3 executed on the real environment; stopped deliberately before step 4 (the GUI FIDB build). Nothing from this chat is committed except, once added, this log. Prepared with Claude (Anthropic), claude.ai chat interface.

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (V) = web-verified. **[rec]** = Claude recommendation not yet ruled on.

**To resume in a new chat:** upload this log, `CS6727_Progress_Log_2026-09-09.md`, `CS6727_Step4B_Prep.md`, the repo copy of `CS6727_QuantumReadiness_Empty_Results_Tables.md`, and the repo copy of `CS6727_Timetable.md`, then state **"Q4 step 4 from §3."** Repo state at hand-off: **`aa447d7`** on `origin/master` (the 9 Sept log commit) plus this log once committed; working tree clean apart from ignored scratch and `step4b/q4-objects.txt` (untracked, rides with the Q4 commit).

---

## 1. Q4 steps 1–3 — (T), closed

### 1.1 Step 1 — object subset
- `step4b/fid-objs/openssl/3.5.8/O2asm/` populated from `step4b/b1-o2-asm/libcrypto.a` with `ar t | grep -E '[-_](rsa|rsaz|bn|ec|sha|aes|des|evp|mont)' | xargs ar x`. **208 objects.** Member list saved to `step4b/q4-objects.txt` (provenance for the FIDB; not yet committed — rides with the Q4 commit).
- RSA/BN coverage confirmed by inspection: `bn_mont.o`, `bn_rsa_fips186_4.o`, the full `rsaz-*` perlasm set (`rsaz-x86_64`, `rsaz-avx2`, `rsaz-{2k,3k,4k}-{avx512,avxifma}`), and the `crypto/rsa/` objects present.
- `git check-ignore -v step4b/fid-objs` → `.gitignore:22`. `nm *rsa_gen.o | grep -c ' T '` → 3 (symbols intact).
- **Not captured in the chat:** the archive's total member count (`ar t … | wc -l`) and `du -sh` of the extracted set. Fill from the terminal if wanted; neither is load-bearing.

### 1.2 Step 2 — Ghidra import + analyze
- Command: `/usr/bin/time -v analyzeHeadless ~/cs6727-scratch/ghidra q4-fid -import step4b/fid-objs -recursive`, log at `~/cs6727-scratch/q4-import.log`.
- **208/208 `Import succeeded`, 208/208 `Analysis succeeded`, exit 0. Wall 2:44.97. Peak RSS 2,254,496 KB (~2.15 GiB).** User 128.28 s, sys 31.55 s, 96 % CPU.
- Project tree: `q4-fid:/fid-objs/openssl/3.5.8/O2asm/libcrypto-lib-*.o` (headless mirrors the directory names; the `CreateMultipleLibraries` root is therefore **`/fid-objs`**).
- Four `ERROR VarnodeContext: out of address spaces … ZMM31` lines (two addresses, each twice). Benign: the constant-propagation pass giving up on AVX-512 registers, almost certainly inside the `rsaz-*-avx512` objects; analysis still reported success for every object and FID needs only function boundaries. Expect the same lines on the frozen builds; do not re-investigate.
- **Calibration note.** Far under the prep's "hours-scale" expectation — a full-archive (~1,000-object) FIDB is now a lunch-break job. This number calibrates FIDB *generation*, not the ~11 h corpus pass (240 × ~5 MB static binaries is a different workload); the corpus estimate is still untested.

### 1.3 Step 3 — test binaries
- `prov_test.c` compiled at `-O2` and linked statically against B1 and B3 with the Q1 command (`-Wl,-Map=prov_<b>.map`); both run and print the fetch matrix; both report `library: OpenSSL 3.5.8 25 Aug 2026`. Stripped copies via `strip -o`.
- Sizes (unstripped / stripped): **B1** 6,013,656 / 5,273,056; **B3** 7,053,432 / 6,174,880 bytes.
- sha256 of the test subjects:
  - `prov_b1-o2-asm_stripped` `43a3437f55d4fdcdff16df365cfa73c8250094a772f7130764dc3908d8f03c01`
  - `prov_b3-o0-asm_stripped` `75bb07bcddc572eaa912adc88fef838d6926e8f5d64f1edb8853ec779c978ba5`
- All outputs ignored (`.gitignore:23 step4b/prov_b*`), including the `.map` files.

## 2. Files on disk at hand-off (all ignored unless noted)

| Path | State |
|---|---|
| `step4b/fid-objs/openssl/3.5.8/O2asm/*.o` (208) | ignored |
| `step4b/q4-objects.txt` | **untracked — commit with Q4** |
| `step4b/q4_fid_count.py` | **does not exist** — the 9 Sept log's "not committed, rides with Q4" was wrong; it was drafted in that chat but never written to disk (`ls`, `git check-ignore`, `git ls-files` all negative, T). Write it in step 5. |
| `step4b/prov_b{1-o2,3-o0}-asm{,_stripped,.map}` | ignored |
| `~/cs6727-scratch/ghidra/q4-fid.gpr` + `.rep/` | outside repo, 208 analyzed programs |
| `~/cs6727-scratch/q4-import.log` | outside repo |
| `~/cs6727-scratch/fid/` | created, **empty** — no `.fidb` yet |

## 3. Remaining steps (4–6), as walked but not executed

**Step 4 — FIDB (Ghidra GUI).** `ghidraRun` → open `~/cs6727-scratch/ghidra/q4-fid.gpr` → confirm the tree shows `fid-objs/openssl/3.5.8/O2asm` with 208 entries → open any one object in CodeBrowser → Window → Script Manager. Run `CreateEmptyFidDatabase` → save as `~/cs6727-scratch/fid/openssl35-O2asm.fidb`. Run `CreateMultipleLibraries`: duplicates **No** → FidDb `openssl35-O2asm.fidb` → root folder **`/fid-objs`** → common-symbols **No** → language `x86:LE:64:default`. Copy the console summary (record count). Then `ls -l` and `sha256sum` the `.fidb`. If a prompt differs from this list, record its wording before answering.

**Step 5 — counting** (9 Sept log §5.5, unchanged): fresh project per run; **baseline** on `prov_b1-o2-asm_stripped` with no FIDB attached; then **control** (B1) and **cross-opt** (B3) with it attached; primary number = FID-attributed matches, `named/total` as cross-check, spot-check `ossl_rsa_*`, `BN_mod_exp*`, `EVP_*` against the unstripped originals; wall + RSS per apply.

**Step 6 — record and commit** (9 Sept log §5.6): numbers to the log; item 29 grep; commit `step4b: Q4 — FID survival O2→O0` including the newly written `q4_fid_count.py` and `q4-objects.txt`; snapshot 4; then `setup.sh` patch and the first frozen build.

## 4. Two things learned about step 5's ordering (not yet verified on 12.1)

- **`CreateEmptyFidDatabase` registers the new file with the Function ID plugin at creation** (user-preference level, so it persists across processes and into PyGhidra). Consequence: after step 4 the FIDB is already attached, and the baseline run would see it. **Detach before the baseline** (Tools → Function ID → Detach attached FidDb) and re-attach — GUI or `FidFileManager.addUserFidFile(File)` — for control and cross-opt. Detach again after Q4 so it does not ride silently into Window 6 runs. → item 51.
- **Bookmark category string:** the FID analyzer's bookmarks are believed to use category **`"Function ID Analyzer"`** (the constant in `FidProgramSeeker`), not `"Function ID"` as the 9 Sept log's draft assumed. When the count script is written (step 5), have it dump all Analysis bookmark categories so the string is confirmed on the first run. → item 49.

## 5. Corrections (this chat)

- 9 Sept log §2.3 / §8 "`step4b/q4_fid_count.py` not committed (rides with the Q4 commit)" → **struck**; the file was never written. No repo impact.

## 6. Open items (delta from the 9 Sept log)

- **Closed:** none (Q4 partial).
- **New:** (51) FIDB auto-attach on creation — detach before baseline, detach after Q4; state the attach mechanism used per run in the log. (52) Item 29's grep is not defined in any of the five uploaded docs — bring its definition into the next chat (or into this log) before step 6.
- **Updated:** (7) 4B remainder — Q4 steps 1–3 done, 4–6 pending; snapshot 4 pending. (49) reframed: `q4_fid_count.py` does not exist (§2); write it in step 5 per the 9 Sept log §5.5 spec (`add_vmargs("-Xmx4g")`, fresh project per run, category dump), with the §4 predictions applied. (38) Windows sync — still owed both directions; nothing new from this chat needs syncing except this log.
- **Unchanged:** (9)–(11) · (15)–(22), (24) · (19) · (23) · (25) Kestrel · (26) · (27) · (28) · (29) · (36) · (39) · (40) · (41) · (42)–(44) · (47) · (48) · (50).

## 7. Timetable

No box changes this chat. Q4 remains *carried into Window 2*; item 50 (tick the `apt-mark showhold` box) still owed at the next timetable commit.

## 8. Commit list for this hand-off

`docs/CS6727_Progress_Log_2026-09-10.md` (this file), by name; `git status --short` before and after (expect only `?? step4b/q4-objects.txt` to remain); push. Do **not** add `q4-objects.txt` yet — it belongs in the Q4 commit.
