# CS 6727 Progress Log — 9 September 2026 (repo scrub closed; item 45 closed; hold provenance; Q4 preconditions confirmed)

Continues `CS6727_Progress_Log_2026-09-08.md`. Covers one chat, Wed 9 Sept: the §8 repo scrub from the 8 Sept log executed and committed; `versions.txt` hand-fills (item 45); provenance of the `apt-mark` holds recovered from the 27 Aug setup session; Q4 inputs confirmed on disk. Q4 itself **not started** — handed to the next chat. Prepared with Claude (Anthropic), claude.ai chat interface.

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (V) = web-verified. (P) = recovered from a prior chat transcript, not from the repo. **[rec]** = Claude recommendation not yet ruled on.

**To resume in a new chat:** upload this log, `CS6727_Progress_Log_2026-09-08.md`, `CS6727_Step4B_Prep.md`, the repo copy of `CS6727_QuantumReadiness_Empty_Results_Tables.md`, and the repo copy of `CS6727_Timetable.md`, then state **"Q4 from §5."** Repo state at hand-off: **`626ebf0`** on `origin/master`; working tree clean apart from ignored scratch.

---

## 1. Status at session start

HEAD was `5945859` (the Q3 state). The Addendum 2 §7 commit had **not** been made, and the files it named were not in the working tree at all — `docs/` held only the tables doc. The 5 Sept log, both addenda, the submitted Progress Report 1, and the timetable existed only as Windows-side exports. Nothing from 8–9 Sept was committed.

## 2. Repo scrub — (T), closed (8 Sept log §8, steps 1–6)

### 2.1 Findings that changed the plan
- **The timetable had never been in history.** `cf81418` is its first commit. Addendum 2 §6's "apply the 5 Sept §2 edits when the timetable is next committed" resolved here — **whether those wording edits are present in the committed copy was not verified in this chat** (the 5 Sept addendum was not uploaded); check once (item 48).
- **`qed-requirements.txt`** existed as `step4b/qed-venv-freeze.txt`, then `step4b/qed-requirements.txt`; moved to the root beside `requirements.txt` so the 8 Sept log §2.4 and §8 tree stay true.
- **`versions.txt:21` read `ghidra_12.1_public`** (lowercase); the tested path is `ghidra_12.1_PUBLIC`. Caught by the home-path grep before it reached history — as written it would have sent the November clean-image rebuild to a nonexistent directory.
- **QED's `.prof` files are text** (`print_stats` redirected), not cProfile marshal; each carried 1,200–3,000 venv/clone paths. Not committed (`*.prof` ignored); prefix-stripped copies committed as `out/*.prof.txt` (`site-packages/…`, `qed/…`). **Line 1 of each `.prof.txt` is the per-phase Table 8 number.**
- **B3 already existed** (`step4b/b3-o0-asm`, built 30 Aug, provenance in `c3961f7`). This chat's first Q4 plan wrongly listed a B3 build as a prerequisite — struck. `step4b-provenance.txt` is unchanged, as the 8 Sept log said.
- File modes: docs copied from `/mnt/c` were `chmod 644` before staging (the `5945859` fix pre-empted).

### 2.2 Conventions adopted
- **Home paths:** `$HOME/…` in committed text; `/home/kevin` nowhere in the repo except `qed_smoke.log:100` (the `time -v` command echo, accepted). `git grep --cached -n '/home/'` is the check; no exception list needed.
- **`.gitignore` additions:** `tools/`, `step4b/qed-smoke/in/`, `step4b/fid-objs/`, `step4b/prov_b*`, `step4b/aes_b*`, `*.pickle`, `*.prof`, `*.gpr`, `*.rep/`, `*.lock`, `*.fidb`. 4B FIDBs are throwaway probes (footnote 1): record path, record count and sha256 in the log; corpus-time FIDB handling is a Window 6 decision.
- **Ghidra projects** (item 46): `~/cs6727-scratch/ghidra/`, outside the repo; FIDBs in `~/cs6727-scratch/fid/`. `smoke-cli` to be moved there if not already.

### 2.3 Commits
- **`cf81418`** `docs: 5 Sept log + addenda; Progress Report 1 as submitted; timetable (Window 1 closed, Window 2 status)` — 5 files, 624 lines.
- **`626ebf0`** `step4b: QED install + smoke run; openssl P3 FN mechanism verified; env record` — 14 files, 130 KB; `.gitignore`, `versions.txt`, `qed-requirements.txt`, 8 Sept log, `qed-smoke/{hello.c, qed_smoke.log, out/*.txt, out/*.png, out/*.prof.txt}`.
- Not committed: `step4b/q4_fid_count.py` (rides with the Q4 commit); step 7 (Windows sync, item 38) still owed — **both directions** this time, since the docs came in from Windows.

## 3. Item 45 — `versions.txt` hand-fills, closed

- Times on the post-upgrade header: `full-upgrade 13:00, install deps 13:00` — recovered from `/var/log/apt/history.log` and confirmed by the student.
- `ghidra 12.1_PUBLIC` filled on both dated blocks; `GHIDRA_INSTALL_DIR=$HOME/tools/ghidra_12.1_PUBLIC` (path verified to exist as written, T).
- **Hold decision:** `gcc-15` and `libc6-dev` held 9 Sept (T); `apt-mark showhold` → `binutils clang gcc gcc-15 libc6-dev openjdk-21-jdk`. Rationale: `gcc` is a metapackage, so holding it did not hold the compiler that actually changes; the timetable's Window 2 criterion (`gcc binutils libc6-dev`) is now satisfied — **tick the box.** `apt-mark unhold` after Window 5 closes if a later upgrade complains.
- **Hold provenance (P):** the original four (`gcc clang binutils openjdk-21-jdk`) were set **27 Aug** in the environment-setup session, immediately after the initial `apt install`, so the compiler could not move between September and November builds. `clang` was held because the plan then was a **two-compiler corpus** (gcc + clang); that axis was dropped when the configuration space was fixed to gcc-only (tables doc §3). The hold is retained as harmless. Recorded as a comment line above the hold line in `versions.txt`.

## 4. Q4 preconditions confirmed (T)

- `step4b/b1-o2-asm/libcrypto.a` (11.8 MB, 30 Aug) and `step4b/b3-o0-asm/libcrypto.a` (12.8 MB, 30 Aug) present; B3's `CFLAGS=-Wall -O3 -O0` (`-O0` last).
- Version **3.5.8** (tarball sha256 in `step4b-provenance.txt` line 2) — the prep §5.2 path `fid-objs/openssl/3.5.8/O2asm` applies unchanged.
- `prov_test.c` (Q2/Q3 fixture) is the Q4 test program: its `probe_pkey("RSA"/"EC"/"DH")` pulls the RSA/BN/EC code the Table 4 RSA row depends on; `aes_test.c` pulls almost none of it. Link with the Q1 command (program `-O2` for both; the library's `-O` is the variable).
- Ghidra 12.1 at `$HOME/tools/ghidra_12.1_PUBLIC`; pyghidra 3.1.0 in the harness venv.

## 5. Q4 procedure (adapted from prep §5; the next chat executes this)

1. **Objects:** crypto-family subset of B1's archive into `step4b/fid-objs/openssl/3.5.8/O2asm/` — `ar t … | grep -E '[-_](rsa|rsaz|bn|ec|sha|aes|des|evp|mont)' | xargs ar x …` (`mont`/`rsaz` catch the BN/RSA perlasm objects the family names miss; check `ar t | head -3` for the `libcrypto-lib-` prefix first). Expect a few hundred.
2. **Import + analyze**, backgrounded, timed: `/usr/bin/time -v analyzeHeadless ~/cs6727-scratch/ghidra q4-fid -import step4b/fid-objs -recursive | tee ~/cs6727-scratch/q4-import.log`. Wall + peak RSS → log (calibrates the ~11 h full-pass estimate). Headless `MAXMEM=2G` default is fine for `.o` files.
3. **Test binaries:** `prov_b1-o2-asm`, `prov_b3-o0-asm` + `_stripped` copies (ignored). Optional third point: `prov_test` against B2 (`no-asm`).
4. **FIDB (GUI, per prep §5.2):** `CreateEmptyFidDatabase` → `~/cs6727-scratch/fid/openssl35-O2asm.fidb`; `CreateMultipleLibraries` (duplicates no → that FidDb → root = folder whose children are `openssl/3.5.8/O2asm` → no common-symbols file → `x86:LE:64:default`). Record the console's record count and the file's sha256.
5. **Counting** with `step4b/q4_fid_count.py` (harness venv; `add_vmargs("-Xmx4g")`, closing item 15 in practice). **Fresh project name per run.** Order: **baseline** on B1's stripped binary *before* attaching the FIDB (PLT thunks, `entry`, bundled-FIDB spurious hits); then **control** (B1) and **cross-opt** (B3) with it attached. Primary number = FID-attributed matches (Function ID analyzer bookmarks); `named/total` as the prep's cross-check; spot-check list written per run.
6. **Record** (prep §5.4/§7 item 5): FIDB path + count + sha256; baseline / control / cross fractions; spot-check hits (`ossl_rsa_*`, `BN_mod_exp*`, `EVP_*`); wall + RSS for import and each apply. Item 29 grep in the same sitting. Commit `step4b: Q4 — FID survival O2→O0` incl. `q4_fid_count.py`; **snapshot 4**; then `setup.sh` patch and first frozen build.

## 6. Corrections (this chat)

- "B3 must be built for Q4" → **struck**; B3 exists since 30 Aug.
- A `git add` with a literal `<path>` placeholder aborted as a whole (pathspec error); the resulting commit and push were no-ops. No damage; recorded because the push output looked like success.
- `q4_fid_count.py`: two API calls are untested against 12.1 — `FidFileManager.addUserFidFile(File)` (the `--fidb` path) and the `"Function ID"` bookmark-category string. The script prints all Analysis bookmark categories so a mismatch is visible; the GUI attachment is the fallback (item 49).

## 7. Timetable edits (already in `cf81418`)

Window 1 closed (heading struck; Q3, QED install, instructor-email boxes checked with notes; Q4 / snapshot 4 / Kestrel marked carried). Window 2: apt criterion checked. **Owed:** tick the `apt-mark showhold` box (§3) — next timetable commit.

## 8. Open items (delta from the 8 Sept log)

- **Closed:** (45) `versions.txt` hand-fills; (46) Ghidra project location decided (`~/cs6727-scratch/ghidra/`; confirm `smoke-cli` moved); 8 Sept §8 steps 1–6.
- **New:** (48) verify the 5 Sept §2 timetable wording edits are in the committed copy. (49) `q4_fid_count.py` untested calls — verify on first run, fix in the Q4 commit. (50) `apt-mark showhold` timetable box — tick at next timetable commit.
- **Updated:** (7) 4B remainder — Q4 and snapshot 4 pending, preconditions confirmed. (38) Windows sync — owed in both directions after `626ebf0`. (15) heap via `add_vmargs` — exercised by the count script; formally closes in Window 6.
- **Unchanged:** (9)–(11) · (16)–(22), (24) · (19) · (23) · (25) Kestrel · (26) · (27) · (28) · (29) · (36) · (39) · (40) · (41) · (42)–(44) · (47).

## 9. Commit list for this hand-off

`docs/CS6727_Progress_Log_2026-09-09.md` (this file), by name; `git status --short` before and after; push. Everything else from this chat is already in `626ebf0`.
