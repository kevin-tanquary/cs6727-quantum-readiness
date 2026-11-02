# CS 6727 Progress Log — 2 November 2026 (Window 7 opened: the held-out run done once and its one crash fixed claim-neutrally, the findcrypt and QED drivers written and run over the corpus; rulings 53–60 and 69; detector re-frozen at `fde7b99`; timetable 2 Nov; three boxes closed, 16 open)

Covers two sittings — Sat 31 Oct 19:15–21:03 and Mon 2 Nov 07:21–13:45 — continuing from the 31 Oct log's resume line ("Begin Window 7: the held-out run (once), then the QED and findcrypt drivers, then the analysis script"). The sitting's rule, unchanged: Claude walks the design, the author writes; a piece is shown whole on request and reviewed on the pasted diff before its first run; a shell command is not code. **Three pieces were shown whole at the author's request** — the `dispatch_functions` change (§2.8), the findcrypt driver (§2.9) and the QED driver (§2.11); the author wrote each and every piece was reviewed on its diff. **Detector code changed once** (`fde7b99`, one function, claim-neutral by the freeze file's own test; §2.8). **Kali activity:** the held-out run (60 rows, `--mode fresh`, 75 min); one `chmod u+rx` on the sealed directory; a 185-row re-extract and one single-row re-extract; 120 yara scans; 240 `qed.py` runs plus five by hand; `sed` on two drivers' line endings; `git` throughout; no `apt`, no `pip`, nothing under `corpus/` but the directory mode. **Three boxes closed: 19 → 16 open.** **Provenance:** every number here is pasted terminal output (T); the (V) items are marked. The timetable and the freeze addendum were written by Claude as exact copies of the committed files with anchored replacements, reviewed as diffs before commit; this log is Claude's draft in the register the author set on 9 Oct. Prepared with Claude (Anthropic), claude.ai chat interface.

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (V) = web-verified or recalled, untested. **[rec → accepted]** / **[rec → reversed]** / **[rec → declined]** / **[rec → revised]** = ruled on in the chat.

**To resume in a new chat:** upload this log, the repo copies of `CS6727_Timetable.md` (`4e781ca`), `docs/CS6727_QuantumReadiness_Empty_Results_Tables.md` (v21, `0f1456b`), `docs/DETECTOR_FREEZE.md` (`c27c887`), `detector/profile.toml` (`74874bc`), `detector/qed_driver.py` and `detector/findcrypt_driver.py` (for the row shapes), then state **"Continue Window 7: tables doc v22 first, then the analysis script"** (§8). Not needed: `channels.py`, `harness.py` (frozen; nothing to discuss), the 31 Oct log, the appendix. Paste `grep`'d lines, not whole logs. Repo at hand-off: ten commits since `50501e8` (§9), pushed.

---

## 0. What the sitting was

The one step the freeze constrains went first. The sixty held-out rows ran exactly once under the frozen detector on the evening of 31 Oct — 59 `ok`, one `crashed` — and were committed as run (§2.5–§2.7). The C1/C5 rows came back byte-identical in `detected` to their development twins, as pre-registered; the C7/C8 rows showed what a version change costs byte-hash matching at one optimisation level: 3.3.1 code keeps 70–90 % of its Function ID labels per family against the 3.5.8-O2 FIDB, where the optimisation-level change had kept 7 % (§2.6). The crash was read before it was ruled on: on the stripped `tdes_cbc` row Ghidra had created no function at one of fourteen dispatch-table pointers, and the channel's "a pointer with no function means a wrong table" assertion stopped the row — table right, Ghidra incomplete. The fix turned the stop into a counted, printed skip; the freeze file's own test (the 185 development rows re-extracted, 0 differing) proved it claim-neutral; the row was re-extracted from its cached project and the detector re-frozen at `fde7b99` (§2.8, ruling 57).

Then the two baselines, each a driver in the harness's shape with its own pinned-tool check, each proven on known rows before its sweep. findcrypt over 120 static rows gave exactly three distinct rule lists across the whole corpus — unstripped, stripped, negative — the same list on 3.3.1 as on 3.5.8, on `-O0` as on LTO: a byte-constant scanner sees the library, never the program (§2.9). QED, after three reconnaissance runs that fixed its output format and the meaning of its exit codes (§2.10), ran over all 240 rows at the author's amendment of the coverage plan — static rows cost 1.5 s, so there was no reason to leave 102 cells unattempted — and its phase counts fell exactly on the truth: 64 traced (the eight asymmetric programs on every dynamic configuration), 48 stopped at phase 2 (the symmetric programs import none of QED's 342 names), 128 stopped at phase 1 (every static row and the negative); peak RSS 201 MB (§2.12). One finding on the way: QED's own trace is not reproducible run to run — four runs on one binary gave three different "shortest paths", all length two — so Table 1's QED cell is trace-present, never which API (§2.11).

## 1. Rulings — nine new

| # | Question | Ruled | Grounds |
|---|---|---|---|
| 53 | How Window 7's rows enter `results/results.jsonl` | **Each driver (harness, QED driver, findcrypt driver) appends its rows as each finishes; the finished run is committed once, the message naming the tool, its pinned commit, the row count and the status tally. Nothing is removed, because nothing is superseded; 6(l)'s remove-then-rerun shape applies only when rows are replaced. A run interrupted and resumed is still one commit. kionactf writes no rows (a related-work comparison, not a tool column; v11).** **[rec → accepted]**, with the author's clarification of "driver" and "appending" | Four results commits over the window: `2773535`, `5d9e2ed`, `2832f17`, and the 6(l) pair for the fixed row |
| 54 | The sealed directory | **`corpus/bin/3.3.1-O2/` unsealed once with `chmod u+rx` (read and traverse, no write), its sixty files verified by `sha256sum -c` against `corpus/SHA256SUMS`, left readable for the drivers.** **[rec → accepted]** | §2.2. The seal was a signal; the harness refusal was the mechanism, lifted by the freeze marker |
| 55 | Pre-registration | **Written into the log before the first row (§2.4).** **[rec → accepted]** | A prediction written after the result is not a prediction |
| 56 | A crash on a held-out row | **Recorded as a `crashed` row and left — a reported cell. A fix only under the freeze file's claim-neutral rule; otherwise the cell stands and the fix is future work.** **[rec → accepted]** | `DETECTOR_FREEZE.md`, made the step-level instruction |
| 57 | The `tdes_cbc` C8 crash | **Fixed, claim-neutral: `dispatch_functions` skips a dispatch pointer with no function under it, printed and counted, instead of stopping the row. The run committed as frozen first (`2773535`), the fix as its own step (`fde7b99`), the row removed and re-extracted (`04a6947`, `522e599`), the freeze file given a dated addendum (`c27c887`); detector frozen at `fde7b99`.** **[rec → accepted]** | §2.8: the `raise` never fired on a development row, so no development claim could change; 185 rows re-extracted, 0 differing; the C7/C8 twin holds on the pair |
| 58 | The QED driver's shape | **One `qed.py` run per binary in its own staging folder; `LD_LIBRARY_PATH` set to the row's build path; `RLIMIT_AS` 8 GiB and a 30-minute timeout per run; stdout kept as the row's log; the big pickles, profiles and PNGs deleted after the three text reports are read.** **[rec → accepted]** | §2.10: QED scans every file in the folder it is given, so one binary per folder gives one library path, one RSS figure and one timeout per row; `trace.pickle` was 76 MB on the September smoke test |
| 59 | QED coverage | **All 240 non-probe rows — every dynamic row and every static row — not the tables doc's plan of 120 dynamic plus an 18-row static spot-check.** **[rec → revised]**, the author's amendment: "unless there is a considerable cost, let every row get a QED run to show the tool's limitations" | §2.10 Run C: a static row costs 1.5 s and 165 MB because QED stops at phase 1; 120 measured zeros say more than 102 "not attempted" cells. `not_attempted` stays in the vocabulary as a definition and never occurs in the data |
| 60 | The baseline row shape | **Same skeleton as an own-detector row — `binary_id`, `tool`, `tool_version` (the tool's pinned commit), `status`, `wall_s`, `peak_rss_mb` — with `reported` (the tool's own raw labels) in place of `detected`; the analysis script maps labels to families per tool. findcrypt adds `rules_sha256` and `rule_counts` (diagnostic); QED adds `ld_library_path`, `ldd_libcrypto`, `cryptolib`, `qed_phase`, `qed_apis`, `qed_trace` and one `peak_rss_mb_phase<n>` per phase reached. Every path repo-relative (6(c)).** **[rec → accepted]**, "as long as it lets the three tools be compared without too much explaining" | One scoring function reads all three tools: a row is an id, a tool, a status and a list of labels; the extras are footnote material, never cells |
| 69 | QED's three outcomes | **`ok`: QED finished (`Done. Exiting...`, exit 0) or stopped for lack of survivors (`No more files to analyze. Aborting`, exit 1, `dependency.txt` written) — both are runs; `reported` empty means found nothing, and `qed_phase` (1, 2, 3) says how far it got. `crashed`: timeout, a kill, or a Python error. `not_attempted`: outside the plan (never, under 59). The Table 1 cell is trace-present, not which API (§2.11).** **[rec → accepted]** | §2.10 Runs B and C: exit 1 is QED's "nothing to look at", not a failure; without the rule every static row and the negative would read as a crash |

Pending, numbered 61–68 in the working notes and to be ruled at the tables-doc step: `truth_any_qv` (61), the out-of-vocabulary rule — Window 7's first box — with the findcrypt name map (62), one "program's family" rule for every row and tool (63), Table 5 from the banner text (64), the host-list finding rule (65), the analysis script's location and output (66), Table 8's reading (67), sequencing — QED never beside Ghidra; one snapshot at the window's close, not one per sitting (68).

## 2. The measurements

### 2.1 Pre-flight (T; 31 Oct 19:25)

Tree clean at `50501e8` (the 31 Oct log's commit), pushed; `docs/DETECTOR_FREEZE.md` present; the four detector hashes equal to the freeze file's line for line (`aa22688a…`, `ddc791e2…`, `05def39f…`, `b15581f0…`); `grep '^FID.USER.ADDED=.'` silent; no cached project for any held-out row (`ls … | grep -c '^3\.3\.1-O2__'` → 0); 933 GB free. Every held-out row's `tool_version` would therefore be `git:50501e8`.

### 2.2 The sealed directory (T; ruling 54)

```
d--------- 2 kevin kevin 20480 Oct  1 19:58 corpus/bin/3.3.1-O2      (before)
dr-x------ 2 kevin kevin 20480 Oct  1 19:58 corpus/bin/3.3.1-O2      (after chmod u+rx)
60   lines in corpus/SHA256SUMS for the directory
60   OK from sha256sum -c; the failure grep silent
```

The mtime is still 1 Oct 19:58: untouched since the corpus freeze.

### 2.3 The refusal is gone (T)

`harness.py 3.3.1-O2__negative_nocrypto__C1 --mode extract` → `no cached project under $HOME/cs6727-scratch/ghidra -- run --mode fresh first`. The held-out check precedes the cache check in the pre-flight, so this line prints only once the marker has admitted the row; `--mode extract` stops before the JVM starts and writes nothing.

### 2.4 Pre-registration — written before the first row (ruling 55)

**Scope.** Sixty rows, `3.3.1-O2__<program>__{C1,C5,C7,C8}`, fifteen programs, `--mode fresh`, one invocation per program (ruling 44), tree clean at `50501e8`, detector `0468c3a`, every row scored against the `3.5.8-O2` FIDB (`lib_opt: O2` on all sixty; no FIDB is built from 3.3.1).

**C1 and C5 (30 rows, dynamic).** The files are byte-identical to the dev twins `3.5.8-O0__X__C1` and `3.5.8-O2__X__C5` (1 Oct, 34 duplicate-hash groups). Predicted: `detected` byte-identical to the twin's; FID bookmarks 0. The one field that differs is `fidb` on C1 (`…:O2` against the twin's `…:O0` — held-out C1 is program `-O0` / library `-O2`).

**C7 and C8 (30 rows, static — the version-transfer test).** Constants: the same rule presence as dev C7/C8. Banners: every OpenSSL program's request strings present and seeding. **Function ID: lower than dev C7/C8, and not zero** — a 3.3.1 body unchanged since 3.5.8 still hash-matches, a changed body does not; the RSA cell is the one the split exists for; no number predicted. Reachability: expected to resolve; a table shape outside the four query shapes would surface as a `raise` in `resolve_request`, `dispatch_functions` or `operation_of_table`, and so as a `crashed` row. The C7/C8 twin assert expected to hold.

**Crash rule.** Ruling 56. **Cost.** Dynamic rows seconds; static rows ~135 s; 75–90 minutes.

### 2.5 The run (T; 31 Oct 19:45–20:57)

Under `tmux -u`, one invocation per program into `test/heldout_logs/heldout_<p>.log`, `set -e -o pipefail`, `sha256_digest` and `rsa_keygen` first **[rec → accepted]**. **`date` at the loop's end: `Sat Oct 31 08:57:09 PM MST 2026` — the run date.** First look, `sha256_digest`: C1 4.9 s, C5 1.9 s, FID bookmarks 0 on both; C7 127.4 s, C8 121.3 s; seeds `['SHA2-256', 'SHA-256']` on all four; all `ok`. Sixty rows written; 59 `ok`, one `crashed` (`tdes_cbc` C8, §2.8); one `tool_version`, `git:50501e8`. The loop did not stop on the crash, correctly: a crashed row is an exception the harness records (exit 0); only an assert halts it.

### 2.6 The checks (T; 2 Nov 08:20–09:12)

**The C1/C5 twin check** — thirty pairs, held-out `detected` against the dev twin's, by `binary_id`: **`30 same`**, no `DIFF`. Table 7's C1/C5 own-detector cells are the dev cells by construction, as pre-registered; the analysis script's assert will restate it.

**The per-family FID read-out, C7/C8.** All fourteen OpenSSL programs print the same seven counts on C7 and the same seven on C8 — the counts are the library's, not the program's, as on the development sweep — and the negative prints zeros. Against the dev twin's lines (`extract_sha256_digest.log`, any program being alike):

| Family | dev C7 | 3.3.1 C7 | kept | dev C8 | 3.3.1 C8 | kept |
|---|---|---|---|---|---|---|
| RSA | 355 | 250 | 70 % | 361 | 256 | 71 % |
| ECC-P256 | 427 | 351 | 82 % | 435 | 359 | 83 % |
| DH | 175 | 121 | 69 % | 178 | 123 | 69 % |
| AES | 300 | 239 | 80 % | 312 | 243 | 78 % |
| SHA-2 | 102 | 93 | 91 % | 116 | 103 | 89 % |
| DES / TDEA | 111 | 86 | 77 % | 127 | 97 | 76 % |

The raw bookmark totals on `sha256_digest`: C7 7,950 → 6,256 (78.7 %), C8 8,691 → 6,832 (78.6 %). The perlasm-heavy families transfer best, the C-heavy ones (big-number and provider code that changed between 3.3 and 3.5) least; nothing near zero. For Window 8: a version change at one optimisation level costs 10–30 % of FID labels per family; the optimisation-level change (Q4, 11 Sept) cost 92.6 %. Byte-hash matching is version-tolerant and level-fragile, both numbers now measured.

The detach grep silent after the run.

### 2.7 Commit (ruling 53; `2773535`)

The sixty rows as run, one commit, 60 insertions: `results: held-out split run once under the frozen detector 0468c3a -- sixty 3.3.1 rows (C1, C5, C7, C8 x 15), run 31 Oct 2026 20:57 MST, tool_version git:50501e8, 59 ok / 1 crashed (…)`. Pushed before the fix was begun, so the as-frozen result is in the public history whatever followed. **The box "Held-out 3.3.1 run exactly once, after detector freeze; run date in log" closes on it.**

### 2.8 The crash and the claim-neutral fix (T; ruling 57; `fde7b99`, `04a6947`, `522e599`, `c27c887`)

**Read first.** `heldout_tdes_cbc.log`: C7 (lines 181–184) and C8 (272–274) resolve `DES-EDE3-CBC` to the same entry `0x547330` and the same dispatch table `0x54fac0`, cross-check agreeing on both. C7 walks all fourteen entries, id 7 being `ossl_tdes_freectx`. C8 stops at the same table: `dispatch 0054fac0: id 7 points at 0x1acfd0, no function starts there` — on the stripped image Ghidra's auto-analysis created no function at that address (no symbol names it, no code references it; only the data table points there), and `dispatch_functions` treated a pointer with no function as a wrong table. The dev `tdes_cbc` C8 (3.5.8) passed, so the difference is in what Ghidra found on 3.3.1's stripped layout, not in an OpenSSL shape the channel misreads. The stop was raised after the three presence channels had run, so the row's `detected` was `[]` — their claims lost with it. Pre-registered shape (§2.4).

**The two options, ruled.** (a) The cell stands: 29 of 30 C8 rows, one sentence. (b) The fix, allowed by the freeze file only if claim-neutral on the development split. The author chose (b), on the recommendation that (a) be committed first.

**The edit** (shown whole at the author's request, written by the author, reviewed on the diff; `py_compile` and `pyflakes` clean): in `dispatch_functions`, the `raise` on `fn is None` becomes a `print` in the channel's format — `dispatch gap  <table> id <n> points at <addr>, no function starts there (skipped)` — plus `continue`; a `skipped` list; the report line gains ` (n skipped: id …)` only when non-empty, so it is byte-identical to the old line wherever nothing was skipped; the docstring sentence. +4 −2 against `0468c3a`. The `MAX_PAIRS` stop and the cross-check `raise` stay: those still mean a wrong table. Committed to `master` as `fde7b99` and then validated — the test-branch shape of 31 Oct was not used; the acceptance test ran on the committed code at `git:fde7b99`, no `-dirty`.

**The acceptance test** (T, 14 min). All 185 cached projects re-extracted into `test/validate_fix.jsonl`, the selection by manifest pattern per program (the five probe rows match their program's pattern and ran there; the `probe` iteration got no ids and printed argparse usage — harmless, §7). **Diff 1, the claims:** `tool_version`, `wall_s`, `peak_rss_mb` masked, both files sorted — **185 / 185 / 0 differing.** **Diff 2, the prints:** the sixteen 30 Oct reference logs against the sixteen new ones as one sorted set, header, `wrote` and chain lines excluded — **14,327 lines each side, 0 differing** but the five argparse lines from the empty probe invocation. The chain lines had to be excluded because the reference logs are dated 30 Oct 20:45, before ruling 51's sort landed; every chain difference seen in a first per-program diff was a route, never a host (e.g. `… <- ERR_new <- EVP_PKEY_pairwise_check <- main` against `… <- get_error_values <- ERR_peek_error <- main`), the 31 Oct finding again. No `dispatch gap` line anywhere in the 185 rows: the skip never fires on development code, as argued.

**The row on the fixed code** (T): first into `test/tdes_fix.jsonl` — cache asserts pass, cross-check `agree`, `dispatch gap 0x54fac0 id 7 points at 0x1acfd0 … (skipped)`, `dispatch 0x54fac0  13 entries (1 skipped: id 7) […]`, routing on, `status ok`, 6.1 s. Against C7's block: every `reach` tally and label line identical but for the stripped image's names (`main` as `FUN_0016e020`, `rand_new_drbg` as `FUN_0018ec20`, the `FID_conflict:` prefix on `tdes_ede3_cbc_newctx`) and SHA-2's `blocked_indirect` 109 vs 105 (a count, not a label). The row's signals: `reachable_dispatch:DES-EDE3-CBC` (the program's own request — use), `reachable:main`, the three `ENGINE_register_*` and `ossl_namemap_stored` warm-ups, and one `reachable:FUN_001dddd0` — a stripped-image host with no FID name, for the analysis script's host-list check to print. The channel writes `reachable:main` on stripped rows (it names the function `find_main` located, whatever Ghidra calls it), so ruling 63 needs no special case. Then 6(l): the crashed row removed (`04a6947`), the rerun in `--mode extract` on the clean tree (`522e599`, `tool_version git:04a6947`, 6.5 s, `status ok`). **Held-out split: 60 `ok`.**

**The freeze addendum** (`c27c887`): `docs/DETECTOR_FREEZE.md` lines 1–31 unchanged; an addendum dated 2 Nov with the ruling, the cause, the evidence counts, the four commits, `channels.py` sha256 `9686b460e2c1ae653e64ccc28349d4d48867f9320d4f8057c41bc8dfe0383e60` (`fde7b99`), and "frozen at `fde7b99` from this addendum; the other files, the FIDBs and the harness set-up unchanged from `0468c3a`; the claim-neutral rule applies to any later fix".

### 2.9 The findcrypt driver (T; `5d9e2ed`, `eb952b1`)

**Pins** (T): the clone `$HOME/cs6727-scratch/findcrypt-yara/` at `044644b`; `yara-python` 4.5.4; `findcrypt3.rules` 76,026 bytes, **126 rules**, sha256 `65c2315c3182d1ed8d7915c949a7c0d6e385399fe87dcb0b6bb4ef5aeb4ee886`. The rule names, read whole, settle ruling 62's map by what each rule claims (for the tables doc): `RijnDael_*`, `DCP_RIJNDAEL_*` → AES; `SHA256_Constants`, `SHA512_Constants` → SHA-2; `DES_Long`, `DES_sbox`, `DES_pbox_long`, `DCP_DES_*`, `FlyUtilsCnDES_*` → DES and TDEA; `FGint_RSA*`, `FGint_RsaSign`, `RsaRef2_*`, `RsaEuro_*`, `LockBox_*Rsa*`, `CryptoPP_RsaFunction` → RSA; `FGint_EC*` → ECC-P256; no rule names DH; everything else — `Big_Numbers*`, `Prime_Constants_*`, `OpenSSL_BN_mod_exp_*` (modular exponentiation serves RSA, DH and DSA alike), `OpenSSL_DSA`, MD5, SHA-1, CRC, RIPEMD, Whirlpool, Blowfish, TEA, salsa20, Base64, the Delphi/VC/Miracl rows — out of vocabulary.

**The driver** (`detector/findcrypt_driver.py`, 155 lines, shown whole at the author's request, written by the author): the harness's skeleton — manifest by id, resume on `binary_id + tool`, file sha256 against the manifest — with the selection `linkage == static and not probe` under `--all-static`; a refusal on a dynamic or probe id; the rules file hashed against the recorded value before `yara.compile`, once per run; per row `rules.match(path)`, `reported` the sorted rule names, `rule_counts` the string-instance counts; `wall_s`, `peak_rss_mb` as the harness measures them; `tool_version` the clone's commit. No family, no `detected`.

**Known-answer probe** (T): `3.5.8-O0__sha256_digest__C3` fifteen rules, C4 the same fourteen without `OpenSSL_DSA` (the `.symtab` string rule), `negative_nocrypto` C3 exactly `["CRC32_poly_Constant"]` — the 1 Oct measurements reproduced.

**The sweep** (T, ~3 min): **120 rows, 120 `ok`**, and three distinct `reported` lists over the whole static corpus —

- 56 unstripped OpenSSL rows (C3, C7, C11 × 14 programs, held-out C7): `BASE64_table, BLOWFISH_Constants, DES_Long, MD5_Constants, OpenSSL_DSA, RIPEMD160_Constants, RijnDael_AES_CHAR, RijnDael_AES_LONG, RijnDael_AES_LONG_inv, SHA1_Constants, SHA256_Constants, SHA512_Constants, TEA_DELTA, WHIRLPOOL_Constants, salsa20`;
- 56 stripped OpenSSL rows (C4, C8, C12, held-out C8): the same fourteen without `OpenSSL_DSA`;
- 8 negative rows: `CRC32_poly_Constant`.

findcrypt's answer is a function of linkage and strip alone — not the program, the optimisation level, LTO, or the library version (3.3.1 and 3.5.8 identical). Under the map: every OpenSSL static row fires AES, SHA-2, DES and TDEA (one or two of them truth, the rest incidental through `linked_not_reachable`), covers no RSA/ECC/DH, and drops nine (unstripped) or eight (stripped) out-of-vocabulary rules; the negative drops one and has no in-vocabulary false positive. Committed `5d9e2ed` (120 rows + the driver, `100755`). **The box "findcrypt runs complete on its planned static rows" closes on it.** The driver's CRLF endings, found later, fixed in `eb952b1` (§7).

### 2.10 QED reconnaissance (T; three hand runs)

Pre-flight: no harness or Ghidra process; `tools/qed` at `04c44fa`, `tools/qed-venv` angr 9.2.20; five library directories under `corpus/lib/`; the September smoke test's invocation `python qed.py in out` run from inside the checkout, its `in/` folder carrying a stray Ghidra project — QED scans every file in the folder it is given. Its stdout between angr's warnings is seven parseable lines: `Running File-dependency Analysis`, `Folder: … ; # elf files: N`, `Max RAM Usage <KB>` after each phase, `… is complete. Running …`, `CFG for <file> takes <s>`, `Done. Exiting...`; its outputs `dependency.txt`, `api.txt`, `trace.txt` (each one JSON object) beside pickles, profiles and PNGs (`trace.pickle` 76 MB on three files). The smoke test's phase 3 walked `/usr/lib/x86_64-linux-gnu/libssl.so.3` — the system library the pin prevents.

**Run A — `rsa_keygen` C1, the positive case.** `ldd` under `LD_LIBRARY_PATH=corpus/lib/openssl-3.5.8-O0` resolves `libcrypto.so.3` under `corpus/lib`; exit 0; 3.1 s; peak 180 MB; `lib_cfg_time: {}` — angr never built libcrypto's CFG, because the shortest path ends at the first imported crypto API, `main → EVP_PKEY_is_a → libcrypto`. `api.txt`'s leaf entry lists ten `EVP_PKEY_*` names; `trace.txt`'s `cryptolib` is the pinned path. Every path QED writes is absolute under the home directory — so the driver stores paths repo-relative (6(c)).

**Run B — `negative_nocrypto` C1.** Exit 1, `No more files to analyze. Aborting`, `dependency.txt` with `num_apps_after: 0`, no `api.txt`, no `trace.txt`; 1.5 s, 165 MB. **Run C — `sha256_digest` C7, a static row.** Identical in every respect to B: no libcrypto in `NEEDED`, phase 1, exit 1. The measured mechanism behind Table 7's `~`: QED cannot see a statically linked library, and a static row costs nothing to run — the ground of ruling 59's amendment and of ruling 69's "exit 1 is a run, not a crash".

### 2.11 The QED driver, and QED's trace instability (T; `2832f17`)

**The driver** (`detector/qed_driver.py`, 231 lines, every line commented, shown whole at the author's request, written by the author): the pinned-tool check (`git -C tools/qed rev-parse` must read `04c44fa`); selection `not probe` under `--all` (240 rows); per row a fresh staging folder `$HOME/cs6727-scratch/qed/rows/<binary_id>/{in,out}` with a copy of the sha256-checked binary; `LD_LIBRARY_PATH` set to `corpus/lib/openssl-<library_build_id>` and, on dynamic rows with `providers` non-empty, `ldd` asserted to resolve `libcrypto.so.3` under it (writer rule 13); `subprocess.run` of `qed.py` from inside the checkout with `RLIMIT_AS` 8 GiB via `preexec_fn` and `timeout=1800`; the log read for the `Max RAM Usage` lines, `Aborting` and `Done`; the three reports parsed as JSON; `status` by ruling 69; the row by ruling 60; pickles, profiles, PNGs and the staged copy deleted, the three `.txt` and `stdout.log` kept.

**Known-answer probe** (T): `rsa_keygen` C1 — `phase 3, apis 10, trace yes, cryptolib corpus/lib/openssl-3.5.8-O0/libcrypto.so.3`, peaks 167/167/175 MB, `ok`; `negative_nocrypto` C1 and `sha256_digest` C7 — `phase 1, apis 0, trace no, cryptolib null`, `ok`; no home path in any row.

**The trace is not stable.** The probe's trace ended at `EVP_PKEY_free`; Run A's, on the same binary under the same pin, at `EVP_PKEY_is_a`. The author asked whether the driver's logic was at fault. Tested (T): (1) the `trace.txt` the driver kept reads `EVP_PKEY_free` — the driver copied what QED wrote; (2) Run A's `trace.txt` reads `EVP_PKEY_is_a`; (3) two further hand runs with no driver, back to back, gave `EVP_PKEY_free` and `EVP_PKEY_keygen`. Four runs of QED on one binary, three different shortest paths, all of length two (`main → PLT → libcrypto`): QED chooses among equal-length paths from an unordered set of imported APIs — the class of non-determinism ruling 51 removed from this detector's chain prints, in QED's own code, which is not touched. Consequence (ruling 69): the Table 1 cell is `qed_trace` non-empty; `reported` is one of several equivalent answers, never compared between runs or between dev and held-out twins; ruling 48's export-list check compares `qed_apis`, the phase-2 set, which is stable. A sentence for the report's related-work paragraph: QED's output is not reproducible run to run, which the paper does not say.

### 2.12 The QED sweep (T; ~10 min; `2832f17`)

**240 rows, 240 `ok`.** `qed_phase`: **128 at phase 1** — the 120 static rows (libcrypto inside the file, not in `NEEDED`) and the negative's 8 dynamic rows; **48 at phase 2** — the six symmetric programs × 8 dynamic configurations (C1, C2, C5, C6, C9, C10, held-out C1, C5): they link libcrypto but import none of QED's 342 names, so no trace is attempted — **zero false positives for QED**, the generous-looking `EVP_PKEY_*` list being exactly the asymmetric key-management API; **64 at phase 3** — the eight asymmetric programs × 8 dynamic configurations, every one traced (`qed_trace` non-empty on all 64). That is `truth_any_qv` to the row: 8/8 on every dynamic configuration, 0/8 on every static one. Peak phase-3 RSS **201 MB** (three highest 200, 201, 201): the 10 GB budget question answered — angr never leaves the binary on these rows. The sixteen held-out traces (8 programs × C1, C5) bound `corpus/lib/openssl-3.3.1-O2/libcrypto.so.3`: the pin held on every 3.3.1 row. Committed `2832f17` (240 rows + the driver, `100755`, no CR). **The box "QED runs complete per Table 1 coverage plan; every cell's outcome recorded" closes on it** — with the record that, under ruling 59 as amended, the not-attempted outcome never occurs.

## 3. The committed rows

`results/results.jsonl` at `2832f17`: **605 rows** — 245 own-detector (185 development at `git:6c923d1`, valid against `fde7b99` by rulings 50 and 57; 59 held-out at `git:50501e8`; one at `git:04a6947`), 120 `findcrypt-yara:044644b`, 240 `qed:04c44fa`. No `-dirty`, no home path.

## 4. The code commits

- `fde7b99` — `channels.py`: `dispatch_functions` skips a pointer with no function under it, printed and counted (ruling 57). +4 −2. The one detector change; validated as in §2.8.
- `5d9e2ed` — `detector/findcrypt_driver.py` added (with the 120 rows); `eb952b1` — its CRLF → LF, 154/154, no content change.
- `2832f17` — `detector/qed_driver.py` added (with the 240 rows).

`profile.toml`, `signatures.toml`, `harness.py` unchanged. Detector frozen at `fde7b99` (`c27c887`).

## 5. Tables doc — unchanged at v21; v22 is next

Nothing generated this sitting reads the tables doc and no cell has been produced, so the contract lags the data by one sitting without breaking 6(k). v22 must land before `analysis/tables.py` writes a cell (§8).

## 6. Timetable — `4e781ca`

Header **2 November**. Three Window 7 boxes closed with their commits (§2.7, §2.9, §2.12); the QED box carries the ruling-59 amendment. Footnote **6(o)**: files from the Windows side carry CRLF as well as mode 777; `grep -c $'\r'` beside the mode check before a file's first commit; a CRLF-only fix is its own commit naming no content change. 19 → **16 open**: Window 7 four (the out-of-vocabulary rule in the tables doc; `truth_any_qv` in the analysis script; Tables 1–5, 7, 8 generated; Table 8 populated), Window 8 twelve.

## 7. Incidents and corrections

- **`tmux new -s heldout -u` printed `no server running`:** `-u` is a server option and goes before the command (`tmux -u new -s heldout`), the 29–30 Oct form. **`set -e` without `pipefail`** would have let `tee` mask a harness stop; `set -e -o pipefail` used.
- **`jq` is not installed;** every check was rewritten as `grep`/`sed`. No `apt`.
- **A comment-only working-tree edit to `channels.py`** (the Step 3–4 heading comment and a review tag), made after `fde7b99`, carried a pasted `”` and CRLF endings; found by `git status` after the findcrypt sweep, discarded with `git checkout --`, hash back to `9686b460…`. The findcrypt sweep ran while it was present; the driver does not read `channels.py` and its `tool_version` is the clone's commit, so no row is affected.
- **Both drivers arrived from the Windows side with CRLF endings** (shebang `python3\r`); `qed_driver.py` fixed before its first run, `findcrypt_driver.py` after its sweep and commit (`eb952b1`). Footnote 6(o).
- **The acceptance test's `probe` iteration** matched no manifest id (`__probe__` is not a name); the probe rows ran under their programs' patterns, and the empty invocation printed argparse usage — the five extra lines in Diff 2.
- **The 30 Oct reference logs predate ruling 51's sort,** so a per-program log diff showed 4–105 differing lines per program, every one a chain route; the sorted-set comparison with chains excluded is the valid test (0 differing).
- **The fix was committed to `master` before validation,** not on a test branch as on 31 Oct; the acceptance test then ran on the committed code, which is the stronger order, and the log says so rather than the branch.
- **QED's trace varies run to run** (§2.11) — a property of the baseline, recorded, not a driver fault; tested at the author's request before being written down.
- **Claude's `git show --stat HEAD` habit** replaced by `git log -1 --oneline` at the author's request.

## 8. Next — Window 7, two sittings

1. **Tables doc v22, first, before any cell:** rulings 59 (as amended), 60, 62 (Window 7's first box — the map, drop and count-beside rule; the CRC32 sentence; the shared-core sentence), 61, 63, 64, 67, 69 (the three outcomes; the cell is trace-present; QED's trace not reproducible); Table 7 note (the run date, the ruling-57 fix, the C1/C5 identity measured 30/30, the FID transfer figures); Table 8 note (QED phase-3 peak 201 MB — the 10 GB sentence becomes a measurement); §6 (`fde7b99`); §9 (the baseline row shapes); §10. No dates in the body (6(k)).
2. **The analysis script** (`analysis/tables.py` → `results/tables.md`): the ten asserts (families equal across three files; 240/5; `fidb` by level; one own row per manifest row; vocabulary; the C7/C8 twin on host classes; the C1/C5 identity; the host list, printing `FUN_001dddd0` and its like as findings; `qed_apis` dev vs held-out; every QED status in the vocabulary), then the scoring functions by ruling, then Tables 1–5, 7, 8 — built in stages, each checked against a number already in a log.
3. **Window 7 close-out:** the timetable moves Window 7 to the appendix in the closing log's commit (6(i)); **snapshot 10** then, once — the 60 held-out projects, the fix, the drivers' outputs, the tables.
4. **Carried, unchanged:** the tighter upper bound; one data hop through a relocation-backed pointer; per-row table lengths; the `.dynsym` channel; the role into `params`; the second name-keyed hop; the non-zero-lower-bound switch; the LTO resolve's 4-not-46 entries; and now the dispatch-pointer gap as a Ghidra-completeness note for the report.

## 9. Commit list for this hand-off

1. `2773535` — `results: held-out split run once under the frozen detector 0468c3a -- sixty 3.3.1 rows (C1, C5, C7, C8 x 15), run 31 Oct 2026 20:57 MST, tool_version git:50501e8, 59 ok / 1 crashed (tdes_cbc C8: dispatch pointer with no function on the stripped image)`.
2. `fde7b99` — `detector: dispatch_functions skips a pointer with no function under it, printed and counted, instead of stopping the row (ruling 57); the raise never fired on a development row`.
3. `04a6947` — `results: remove the crashed 3.3.1-O2__tdes_cbc__C8 row -- superseded by its extract rerun under ruling 57 (next commit)`.
4. `522e599` — `results: 3.3.1-O2__tdes_cbc__C8 re-extracted from its cached project under ruling 57 -- 13 dispatch entries, id 7 skipped; held-out split 60 ok`.
5. `c27c887` — `docs: DETECTOR_FREEZE.md addendum -- claim-neutral fix fde7b99 (ruling 57), detector frozen at fde7b99; channels.py hash`.
6. `5d9e2ed` — `results: findcrypt-yara 044644b over the 120 static rows (90 dev + 30 held-out C7/C8), rules sha256 65c2315c, three distinct rule lists (unstripped 15 / stripped 14 / negative 1); driver detector/findcrypt_driver.py added`.
7. `2832f17` — `results: QED 04c44fa over all 240 non-probe rows (ruling 59) -- 240 ok, 64 traced (8 asymmetric programs x 8 dynamic configs), 48 stopped at phase 2 (symmetric programs import no QED API), 128 at phase 1 (static + negative); peak phase-3 RSS 201 MB; driver detector/qed_driver.py added`.
8. `eb952b1` — `detector: findcrypt_driver.py CRLF -> LF, no content change (arrived from the Windows side)`.
9. `4e781ca` — `docs: timetable -- Window 7 held-out, QED and findcrypt boxes closed (2773535/522e599, 2832f17, 5d9e2ed); footnote 6(o) CRLF; 16 open`.
10. `docs: 2 Nov log -- Window 7 opened: held-out run once (ruling 57 fix), findcrypt and QED drivers over the corpus, 360 baseline rows; rulings 53-60, 69; detector re-frozen at fde7b99` — this file.
11. `git push`.

Before each commit: `git status --short` before and after staging (only the files named; `test/` ignored); `git grep --cached -n -E '/home/[A-Za-z]'` → the two accepted lines only; `git ls-files -s` → `100644` on every file but the five scripts (`findcrypt_driver.py` and `qed_driver.py` now among them); `grep -c $'\r'` on any file that crossed from Windows (6(o)); `git log -1 --oneline` after.

**Scratch at hand-off** (ignored `test/` and `$HOME/cs6727-scratch/`): `heldout_logs/` (sixteen logs and the rerun), `validate_fix.jsonl` and sixteen `validate_fix_*.log`, the masked and sorted diff inputs, `tdes_fix.{jsonl,log}`, `twin_check.txt`, `findcrypt_probe.jsonl`, `findcrypt_sweep.log`, `qed_probe.jsonl`, `qed_sweep.log`; under scratch, `qed/{A,B,C,D,E}/` (the hand runs) and `qed/rows/<binary_id>/` (240 folders, each the three reports and `stdout.log`); 245 cached Ghidra projects.
