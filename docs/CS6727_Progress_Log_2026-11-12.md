# CS 6727 Progress Log — 12 November 2026 (Window 7 closed: the tables — plumbing, Tables 1–4, 7 and 8, `results/tables.md`; tables doc v23; own detector 19/19 on all sixteen configurations, 0 FP; three boxes closed; fourteen commits; 12 open)

Covers one sitting — Thu 12 Nov 21:38 – Fri 13 Nov 01:15 — continuing from the 6 Nov log's resume line ("Continue Window 7: the analysis script, at Table 1"); written up at the sitting's close. It is also Window 7's closing log: the 6 Nov log planned the tables and the close-out as two sittings, and the author took both in one. **The sitting's rule for code changed, and is recorded as it was, not as planned:** the first edit (comments on the denominator block) and every block from the plumbing on were **supplied by Claude at the author's instruction, the sitting being short on time; the author placed, ran and committed each one, and each was checked against a logged or pre-stated number before the next.** The tables doc v23 edits, the timetable edits and the appendix addition were likewise drafted by Claude as files and placed by the author. Every line of `analysis/tables.py` carries a comment; every function a docstring. **Kali activity:** `python3 analysis/tables.py` (reads five files; from `e8318e3` writes `results/tables.md`), `git` throughout, two one-time `python3` looks at `results/results.jsonl` (§2.7, §2.8), `grep` / `sed` over two earlier logs; no `apt`, no `pip`, no Ghidra, no QED run. Snapshot 10 exported from the Windows side (§6). **Three boxes closed; Window 7 closed; 12 open.** **Provenance:** every number here is pasted terminal output (T) unless marked (D). Prepared with Claude (Anthropic).

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (D) = derived from (T) numbers. **[rec → accepted]** / **[rec → revised]** / **[rec → declined]** = ruled on in the chat.

**To resume in a new chat:** upload this log, the repo copies of `CS6727_Timetable.md` (`48baef1`), `docs/CS6727_QuantumReadiness_Empty_Results_Tables.md` (v23, `0ecc1e1`) and `results/tables.md` (`85eebb9`), then state **"Begin Window 8: the final report"** (§8). Not needed: the earlier Window 7 logs (what the report rests on is restated here or in v23), `analysis/tables.py` unless a table is to change, the appendix.

---

## 0. What the sitting was

The script went from every scoring rule and no table to every table and one output file. Five small tools first (the two scorecards computed once, a fixed configuration order, one way to pick a group's rows, one way to write a cell, one list of output lines), then Tables 1, 2, 3a, 3b, 4, 7 and 8 in order, each committed with a guard and each read against a number already in a log before the next was started.

What the tables say, in one paragraph: **the own detector finds every truth pair on every configuration — 19/19 on all twelve development configurations and on all four held-out ones, 304 of 304 over the 240 rows — with no false positive.** QED traces all eight quantum-vulnerable binaries on every dynamic configuration and none on any static one. findcrypt-yara finds 11 of 19 pairs on every static configuration, the four table-based families and nothing else. Table 2 is full in all 84 cells: the hypothesis it was built around, that RSA falls away once symbols go, is not what the data shows (v23).

Three things the sitting found that were not in the plan, none a data error: Table 8's development rows carry re-extract times, so the table has two lines for the own detector (§2.8); Table 4's cell saturates and shows no degradation of any channel (§2.6); and the Function ID transfer figures of the 2 Nov log are bookmark counts that never reach a results row, so the script generates a count of names instead (§2.7).

## 1. Rulings — none; decisions taken in the sitting

No ruling was taken (the last is 72). The following were decided in the sitting. Items 1–6 were proposed by Claude and built without a separate ruling, the author placing and committing each; they stand as committed and are open to revision in Window 8. Items 7–8 are the author's.

| # | Decision | Where |
|---|---|---|
| 1 | Table 3a: findcrypt's dropped count in its own column, beside the cell | `801dbfa`; v23 Table 3a note |
| 2 | Table 8: two Ours lines, held-out first analysis and development re-extract | `298a319`; v23 Table 8 note |
| 3 | Table 8: the QED and findcrypt lines over the development split, the phase-3 peak over all 64 traced rows stated beside | `298a319` |
| 4 | `cell(n, d)` stops on a zero denominator; the two legitimate zeros (QED precision on static rows, ECC and DH under the probe rows) write the dash themselves | `29a3e51` |
| 5 | A legend or note sentence under each generated table, typed text with the standing of the doc's own headers | each table's commit |
| 6 | The version-transfer figure generated as distinct Function ID names from the rows, labelled as names; the logged bookmark figures stay a cited measurement | `e8318e3`; v23 Table 7 note |
| 7 | Script and output committed in two steps, so the output's first line names a clean commit | `e8318e3`, `85eebb9` |
| 8 | **The timetable and appendix committed ahead of this log** (`48baef1`), so the log could cite the commit — a departure from footnote 6(i), which puts a window's move in the closing log's commit. The appendix heading says so in its own words | §5 |

## 2. The sitting's measurements and checks

### 2.0 Pre-flight (T; 21:58)

`git log -1 --oneline` → `e3d561b (HEAD -> master, origin/master, origin/HEAD)` — the 6 Nov log and its four script commits pushed. Tree clean; the full `3e6e30a` receipt ending `ok: denominator 16 configurations; 19 pairs, 8 QV each`; `pgrep -f ghidra` empty; the eight `100755` scripts and no other. Lines 528–554 (`denominator`, `qv_denominator`, their guard) carried no per-line comments; added before any new code, receipt unchanged.

### 2.1 Plumbing (T; 22:59–23:03; `29a3e51`)

`scores` and `fc_scores`: every corpus row and every findcrypt row scored once; no table calls a scorer. Three guards: the keys of `scores` are the 240 corpus ids; the keys of `fc_scores` are exactly the static corpus rows; the findcrypt totals equal the 6 Nov tally. `CONFIGS` and `CONFIG_LABELS` in the constants block; `rows_in`, `configs_of`, `linkage_of`, `cell`, `DASH`, `out_lines`.

```
ok: scores               240 rows: tp 304 incidental 632 fp 0 unattributed 0 fn 0
ok: fc_scores            120 rows: tp 88 incidental 360 fp 0 fn 64 dropped 960
ok: groups               16 groups of 15 rows; 240 rows; 8 static / 8 dynamic
```

The own totals were a one-time tally on 5 Nov (3–5 Nov log §2.9) and are now printed on every run. The findcrypt totals, deleted after their one-time tally on 6 Nov, are now a guard.

### 2.2 Table 1 (T; 23:11; `9c7c66c`)

`recall_counts(split, config)` returns numbers; `recall_table(title, split)` formats them; the same pair serves Table 7.

| Rows | Ours | QED | findcrypt-yara |
|---|---|---|---|
| Dynamic — C1, C2, C5, C6, C9, C10 | 19/19 | 8/8 (apis 8) | — |
| Static — C3, C4, C7, C8, C11, C12 | 19/19 | 0/8 (apis 0) | 11/19 |

Receipt `ok: table1 Ours 228/228; QED 48 traces; findcrypt 66/114`. Against the logs: 228 = 304 − 4 × 19 (6 Nov log §8); 48 dev traces + 16 held-out (§2.7) = assert 10's 64; 66 + 22 held-out = the tally's 88.

### 2.3 Table 2 (T; 23:13; `7615cab`)

Every cell full on all twelve configurations: RSA 3/3, ECC-P256 3/3, DH 2/2, AES 3/3, SHA-2 6/6, DES 1/1, TDEA 1/1. Receipt `ok: table2 7 families x 12 configurations; columns sum to Table 1; 84 of 84 cells full`. The guard compares each column with Table 1's count for that configuration, no typed number.

### 2.4 Table 3a (T; 23:18; `801dbfa`)

| Rows | Ours | QED | findcrypt-yara | findcrypt dropped |
|---|---|---|---|---|
| Dynamic | 0 (19/19) | 0 (8/8) | — | — |
| Static unstripped — C3, C7, C11 | 0 (19/19) | 0 (—) | 0 (11/11) | 127 |
| Static stripped — C4, C8, C12 | 0 (19/19) | 0 (—) | 0 (11/11) | 113 |

Receipt `ok: table3a FP ours 0 / QED 0 / findcrypt 0; findcrypt dropped 720`. 127 = 9 × 14 + 1 and 113 = 8 × 14 + 1 (6 Nov log §2.3); 720 + the held-out 240 = the tally's 960. Precision is true positives over true plus false positives; incidentals are in neither number; QED has no claim on a static configuration and so no precision.

The rule tally the 6 Nov log §2.2 said belongs beside this table — every rule that fired over the 120 findcrypt rows, with the map's answer (T, 6 Nov; the print was deleted before `a57d784`):

```
   rule   112  BASE64_table  -> DROPPED
   rule   112  BLOWFISH_Constants  -> DROPPED
   rule     8  CRC32_poly_Constant  -> DROPPED
   rule   112  DES_Long  -> DES,TDEA
   rule   112  MD5_Constants  -> DROPPED
   rule    56  OpenSSL_DSA  -> DROPPED
   rule   112  RIPEMD160_Constants  -> DROPPED
   rule   112  RijnDael_AES_CHAR  -> AES
   rule   112  RijnDael_AES_LONG  -> AES
   rule   112  RijnDael_AES_LONG_inv  -> AES
   rule   112  SHA1_Constants  -> DROPPED
   rule   112  SHA256_Constants  -> SHA-2
   rule   112  SHA512_Constants  -> SHA-2
   rule   112  TEA_DELTA  -> DROPPED
   rule   112  WHIRLPOOL_Constants  -> DROPPED
   rule   112  salsa20  -> DROPPED
   16 distinct rules fired over 120 rows; 10 dropped
```

### 2.5 Table 3b (T; 23:21; `cedd5ff`)

All six static development configurations read the same: **Ours 5.64 (79/14), findcrypt-yara 3.21 (45/14)**. Receipt `ok: table3b 6 static configurations; [14] programs each; incidental ours [79] / findcrypt [45]`. The negative is left out by a manifest fact, an empty `providers` list, and the guard confirms exactly one row is left out per configuration. 5.64 was (D) in the 6 Nov log §5 and is now measured; 3.21 is ruling 71's figure. The own detector's mean is the higher of the two: it sees seven families and labels the unused ones itself, findcrypt reaches four (v23 Table 3b).

### 2.6 Table 4 (T; 23:27 and 23:32; `a8861e2`, `e9006d6`)

Signal × family over the 228 development true-positive claims; the cell is "of the family's true-positive claims, how many carry a signal from this channel".

| Signal | RSA | ECC | DH | AES | SHA-2 | DES/TDEA |
|---|---|---|---|---|---|---|
| Constant / table scan | 0/36 | 18/36 | 12/24 | 18/36 | 36/72 | 12/24 |
| Ghidra Function ID match | 18/36 | 18/36 | 12/24 | 18/36 | 36/72 | 12/24 |
| Identifying strings | 36/36 | 36/36 | 24/24 | 36/36 | 72/72 | 24/24 |
| Reachability from `main` | 36/36 | 36/36 | 24/24 | 36/36 | 72/72 | 24/24 |

By class (denominators 9, 9, 6, 9, 18, 6): on both dynamic classes constants and Function ID are 0 in every column and strings and reachability full; on both static classes every channel is full in every column except constants under RSA, 0/9. Function ID carries RSA 9/9 on static-stripped, LTO included. Receipt `ok: table4 228 tp claims; d per column [36, 36, 24, 36, 72, 24]; reachability row full`.

**The class table shows no degradation of anything.** The cell asks whether a channel fired at least once, which saturates; it cannot show how many functions matched. The 3–5 Nov log §0 expected Table 4 to show Function ID's degradation; at this grain it does not. Where it shows is §2.7's name counts and the cross-level figure of 11 Sept.

The two probe rows, each beside its dev C3 twin:

| Signal | RSA | ECC | DH | AES | SHA-2 | DES/TDEA |
|---|---|---|---|---|---|---|
| `no-asm` probe — constants | 0/2 (twin 0/2) | — | — | 2/2 (twin 2/2) | 1/1 (twin 1/1) | 1/1 (twin 1/1) |
| `no-asm` probe — Function ID vs the -O2 FIDB | 0/2 (twin 2/2) | — | — | 0/2 (twin 2/2) | 0/1 (twin 1/1) | 0/1 (twin 1/1) |

Receipt `ok: table4_probe 5 probe rows; d per column [2, 0, 0, 2, 1, 1]; Function ID 0 on every family`. As pre-registered. The pair differs in two things, not one: the build, and the FIDB level — the twin is scored against the -O0 FIDB of its own level (v23).

### 2.7 Table 7 and the Function ID names (T; 23:36 and 00:12; `d766d2a`, `e8318e3`)

| Config | Ours | QED | findcrypt-yara |
|---|---|---|---|
| C1 (-O0 dyn unstripped) | 19/19 | 8/8 (apis 8) | — |
| C5 (-O2 dyn unstripped) | 19/19 | 8/8 (apis 8) | — |
| C7 (-O2 static unstripped) | 19/19 | 0/8 (apis 0) | 11/19 |
| C8 (-O2 static stripped) | 19/19 | 0/8 (apis 0) | 11/19 |

Receipt `ok: table7 Ours 76/76; QED 16 traces; findcrypt 22/38; 2 dynamic configurations equal Table 1's`. The guard holds C1 and C5 equal to Table 1's, tool by tool.

**The transfer figures.** The 2 Nov log §2.6 was re-read (lines 68–84): its per-family percentages are Function ID bookmark counts printed by the harness — RSA 355 on a dev C7 image against 250 on 3.3.1, 70 % — and its 78.7 % is the raw bookmark total of one image, `sha256_digest` C7 (7,950 → 6,256). Neither reaches a results row. A one-time look at what a row does hold, the `function_id:` signals per claim:

```
3.5.8-O2__sha256_digest__C7 {'RSA': 350, 'ECC-P256': 427, 'DH': 175, 'AES': 293, 'SHA-2': 94, 'DES': 111, 'TDEA': 111}
3.3.1-O2__sha256_digest__C7 {'RSA': 250, 'ECC-P256': 351, 'DH': 120, 'AES': 233, 'SHA-2': 85, 'DES': 86, 'TDEA': 86}
3.5.8-O2__sha256_digest__C8 {'RSA': 350, 'ECC-P256': 427, 'DH': 174, 'AES': 293, 'SHA-2': 91, 'DES': 111, 'TDEA': 111}
3.3.1-O2__sha256_digest__C8 {'RSA': 250, 'ECC-P256': 351, 'DH': 120, 'AES': 233, 'SHA-2': 82, 'DES': 86, 'TDEA': 86}
```

These are distinct matched function names, not bookmarks: 350 against the log's 355 for RSA. The script generates the names figure, 3.3.1 row over the same program's 3.5.8 row, and stops if the programs disagree; they do not. Receipt `ok: table7_fid RSA 250/350; ECC-P256 351/427; DH 120/175; AES 233/293; SHA-2 85/94; DES 86/111; TDEA 86/111 on C7`. As percentages, 71 / 82 / 69 / 80 / 90 / 77 against the bookmark read-out's 70 / 82 / 69 / 80 / 91 / 77 — within a point, the same reading.

### 2.8 Table 8 (T; 23:38–23:44; `298a319`)

The first form, one Ours line over the development split, read 0.3 s dynamic and 6.4 s static, where tables doc v22 expected static medians near 161 / 135 / 109 s. A one-time look by `tool_version` and linkage (the median printed is the upper middle value):

```
('git:04a6947', 'static') n 1 min 6.5 median 6.5 max 6.5
('git:50501e8', 'dynamic') n 30 min 1.9 median 4.9 max 7.2
('git:50501e8', 'static') n 29 min 1.5 median 126.4 max 147.7
('git:e3abb98', 'dynamic') n 90 min 0.2 median 0.3 max 3.8
('git:e3abb98', 'static') n 95 min 0.2 median 6.5 max 19.3
```

and `git show -s --oneline 6c923d1` → "development split re-extracted against 74874bc from the cached projects -- 185 rows". **The committed development rows are the re-extract; their `wall_s` is the channels alone.** An own row has no field recording its mode (`binary_id`, `detected`, `fidb`, `peak_rss_mb`, `status`, `tool`, `tool_version`, `wall_s`). The table as committed:

| Tool | Median s (dynamic) | Median s (static) | Peak RSS |
|---|---|---|---|
| Ours — held-out split, first analysis (`git:04a6947`, `git:50501e8`) | 3.8 (n=30) | 126.1 (n=30) | 2586 MB |
| Ours — development split, re-extract from cached projects (`git:e3abb98`) | 0.3 (n=90) | 6.4 (n=90) | 1215 MB |
| QED (phases 1–2) | 1.6 (n=42) | 1.5 (n=90) | 167 MB |
| QED (phase 3, angr) | 2.0 (n=48) | — | 201 MB |
| findcrypt-yara | — | 1.3 (n=90) | 35 MB |

Receipt `ok: table8 rows ours 60 held-out + 180 dev / QED early 132 / QED phase 3 48 / findcrypt 90; phase-3 peak 201 MB over 64 traced rows`. The held-out static thirty are one library level and include the negative's two rows and the one row re-extracted under ruling 57. The 201 MB matches the 2 Nov figure and is a guard.

### 2.9 Output (T; 00:13–00:15; `e8318e3`, `85eebb9`)

Two runs on one tree: `diff` empty (`IDENTICAL`), 143 lines. On the dirty tree the first line read `git:298a319-dirty`; after the script commit, on the clean tree:

```
Generated by analysis/tables.py at git:e8318e3; results/results.jsonl: 605 rows = 245 ours + 120 findcrypt-yara + 240 qed.
```

`results/tables.md` committed `100644`, read top to bottom by the author before the close.

## 3. The script as it stands — `analysis/tables.py` at `e8318e3`, about 1,130 lines (D)

Run from the repo root as `python3 analysis/tables.py` (mode `100755`). Standard library only: `json`, `re`, `subprocess`, `sys`, `tomllib`, `collections.Counter`. Reads the five files of ruling 66, asks `git` for its own commit, writes `results/tables.md`.

| Block | What it holds |
|---|---|
| constants | As at `3e6e30a`, plus `OUTPUT`, `CONFIGS`, `CONFIG_LABELS`, `DASH` |
| loader, asserts 1–12, scoring functions and their guards | Unchanged but for comments on the denominator block |
| score once | `scores`, `fc_scores`; three guards |
| table plumbing | `rows_in`, `configs_of`, `linkage_of`, `cell`, `out_lines`; the groups guard |
| Tables 1 and 7 | `recall_counts`, `recall_table`; guards |
| Table 2 | `family_counts`, `family_table`; guard against Table 1 |
| Table 3a | `fp_counts`, `precision_cell`, `fp_table`; guard |
| Table 3b | `incidental_counts`, `mean_cell`, `incidental_table`; guard |
| Table 4 | `TABLE4_COLUMNS`, `SIGNAL_ROWS`, `tp_claims`, `signal_counts`, `signal_cells`, `signal_table`; the probe rows with `dev_twin_of_probe`; two guards |
| Table 7, names | `fid_names`, `fid_kept`; stops if programs disagree |
| Table 8 | `median`, `is_dev`, `time_cell`, `cost_line`, `versions`; guard on 201 MB |
| output | `script_version`; one write |

**The receipt as of `e8318e3`** (every line (T)): the five loader lines; `ok:` for the twelve asserts; the two ruling-72 findings; the host tally; sixteen placeholder findings; then eighteen guard lines and the `wrote` line.

```
manifest          : 245 rows = 240 probe=false + 5 probe=true
results           : 605 rows = 245 ours + 120 findcrypt-yara + 240 qed
banners           : 10 rows
twins             : 105 of 105 stripped rows resolved
held-out dev twins: 30 held-out dynamic rows resolved
ok: families_equal       7 families in 3 files
ok: probe_counts         240 / 5
ok: fidb_level           245 own rows
ok: one_own_row_each     245 own ids; 605 distinct pairs
ok: own_vocabulary       971 claims over 245 rows
   finding: known twin exception (ruling 72): 3.5.8-LTO__rsa_sign_pss__C12 vs 3.5.8-LTO__rsa_sign_pss__C11 [DES]: stripped-only [], unstripped-only ['reachable_dispatch:RSA']
   finding: known twin exception (ruling 72): 3.5.8-LTO__rsa_sign_pss__C12 vs 3.5.8-LTO__rsa_sign_pss__C11 [TDEA]: stripped-only [], unstripped-only ['reachable_dispatch:RSA']
ok: twin_host_classes    60 static pairs; 2 known exceptions
ok: c1_c5_identity       30 pairs
   host   310  main
   host   112  ossl_namemap_stored
   host    84  ENGINE_register_DH
   host    84  ENGINE_register_EC
   host    84  ENGINE_register_RSA
   host    54  evp_pkey_name2type
   host    36  evp_pkey_type2name
   host    33  get_legacy_pkey_meth_names
   host    16  EVP_PKEY_CTX_ctrl
   host    14  ossl_rand_crng_ctx_new
   host     2  FUN_001dddd0
   host     2  FUN_003ca290
   host     1  FUN_00188800
   host     1  FUN_0018f2a0
   host     1  FUN_001de0d0
   host     1  FUN_001e0910
   host     1  FUN_001ec850
   host     1  FUN_001ed8d0
   host     1  FUN_001ef710
   host     1  FUN_001ef850
   host     1  FUN_001f2110
   host     1  FUN_001f6a10
   host     1  FUN_003c9e90
   host     1  FUN_003c9f90
   finding: placeholder FUN_0018f2a0 on 3.5.8-LTO__dh_agree__C12 (RSA): twin names ['EVP_PKEY_CTX_ctrl']
   finding: placeholder FUN_00188800 on 3.5.8-LTO__dhparam_gen__C12 (RSA): twin names ['EVP_PKEY_CTX_ctrl']
   finding: placeholder FUN_001ec850 on 3.3.1-O2__sha256_digest__C8 (SHA-2): twin names ['ossl_rand_crng_ctx_new']
   finding: placeholder FUN_003c9e90 on 3.3.1-O2__rsa_keygen__C8 (SHA-2): twin names ['ossl_rand_crng_ctx_new']
   finding: placeholder FUN_001ef850 on 3.3.1-O2__rsa_sign_pss__C8 (SHA-2): twin names ['ossl_rand_crng_ctx_new']
   finding: placeholder FUN_001f2110 on 3.3.1-O2__rsa_encrypt_oaep__C8 (SHA-2): twin names ['ossl_rand_crng_ctx_new']
   finding: placeholder FUN_001ef710 on 3.3.1-O2__ecdsa_sign__C8 (SHA-2): twin names ['ossl_rand_crng_ctx_new']
   finding: placeholder FUN_003ca290 on 3.3.1-O2__ecdh_agree__C8 (SHA-2): twin names ['ossl_rand_crng_ctx_new']
   finding: placeholder FUN_003ca290 on 3.3.1-O2__dh_agree__C8 (SHA-2): twin names ['ossl_rand_crng_ctx_new']
   finding: placeholder FUN_003c9f90 on 3.3.1-O2__dhparam_gen__C8 (SHA-2): twin names ['ossl_rand_crng_ctx_new']
   finding: placeholder FUN_001dddd0 on 3.3.1-O2__aes128_cbc__C8 (SHA-2): twin names ['ossl_rand_crng_ctx_new']
   finding: placeholder FUN_001e0910 on 3.3.1-O2__aes256_gcm__C8 (SHA-2): twin names ['ossl_rand_crng_ctx_new']
   finding: placeholder FUN_001ed8d0 on 3.3.1-O2__hmac_sha512__C8 (SHA-2): twin names ['ossl_rand_crng_ctx_new']
   finding: placeholder FUN_001de0d0 on 3.3.1-O2__des_ecb__C8 (SHA-2): twin names ['ossl_rand_crng_ctx_new']
   finding: placeholder FUN_001f6a10 on 3.3.1-O2__composite_tls__C8 (SHA-2): twin names ['ossl_rand_crng_ctx_new']
   finding: placeholder FUN_001dddd0 on 3.3.1-O2__tdes_cbc__C8 (SHA-2): twin names ['ossl_rand_crng_ctx_new']
ok: host_list            24 distinct hosts; 16 findings
ok: qed_apis_twins       16 traced held-out pairs
ok: baseline_vocabulary  360 ok; phases 128 / 48 / 64; 64 traces
ok: qed_library_pinned   ldd_libcrypto 112 set / 128 null; cryptolib 64 set / 176 null
ok: dynamic_row_evidence 120 dynamic rows; 112 with claims
ok: is_programs          3 known rows
ok: score_row            3 known rows
ok: score_findcrypt_row  3 known rows
ok: truth_any_qv         8 of 15 programs; 128 of 240 rows
ok: qed_outcome          64 trace / 176 no_trace / 0 crashed / 0 not_attempted
ok: denominator          16 configurations; 19 pairs, 8 QV each
ok: scores               240 rows: tp 304 incidental 632 fp 0 unattributed 0 fn 0
ok: fc_scores            120 rows: tp 88 incidental 360 fp 0 fn 64 dropped 960
ok: groups               16 groups of 15 rows; 240 rows; 8 static / 8 dynamic
ok: table1               Ours 228/228; QED 48 traces; findcrypt 66/114
ok: table2               7 families x 12 configurations; columns sum to Table 1; 84 of 84 cells full
ok: table3a              FP ours 0 / QED 0 / findcrypt 0; findcrypt dropped 720
ok: table3b              6 static configurations; [14] programs each; incidental ours [79] / findcrypt [45]
ok: table4               228 tp claims; d per column [36, 36, 24, 36, 72, 24]; reachability row full
ok: table4_probe         5 probe rows; d per column [2, 0, 0, 2, 1, 1]; Function ID 0 on every family
ok: table7               Ours 76/76; QED 16 traces; findcrypt 22/38; 2 dynamic configurations equal Table 1's
ok: table7_fid           RSA 250/350; ECC-P256 351/427; DH 120/175; AES 233/293; SHA-2 85/94; DES 86/111; TDEA 86/111 on C7
ok: table8               rows ours 60 held-out + 180 dev / QED early 132 / QED phase 3 48 / findcrypt 90; phase-3 peak 201 MB over 64 traced rows
wrote results/tables.md: 143 lines; Generated by analysis/tables.py at git:e8318e3; results/results.jsonl: 605 rows = 245 ours + 120 findcrypt-yara + 240 qed.
```

The loader lines through `ok: denominator` are as pasted at 21:58, unchanged since; the lines from `ok: scores` are as pasted when each landed; the last three are from the final runs. The host tally is the one the 3–5 Nov log said belongs in the closing log beside Table 4.

## 4. The commits

Thirteen before this file, all on `master`, pushed together at the hand-off (§9).

| Commit | What |
|---|---|
| `29a3e51` | plumbing: `scores` / `fc_scores`, `CONFIGS`, `rows_in`, `cell`; comments on the denominator block |
| `9c7c66c` | Table 1 |
| `7615cab` | Table 2 |
| `801dbfa` | Table 3a |
| `cedd5ff` | Table 3b |
| `a8861e2` | Table 4, parts 1–2 |
| `e9006d6` | Table 4, part 3 — the probe rows |
| `d766d2a` | Table 7 |
| `298a319` | Table 8 |
| `e8318e3` | output; Table 7 Function ID names; temporary prints removed; docstring rewritten |
| `85eebb9` | `results/tables.md`, generated at `e8318e3` |
| `0ecc1e1` | tables doc v23 |
| `48baef1` | timetable and appendix — Window 7 closed |

No results row, no manifest change, no detector change.

## 5. Tables doc v23 (`0ecc1e1`) and the timetable (`48baef1`)

**Tables doc v23.** One file, 39 insertions and 19 deletions, twenty anchored edits. It carries the whole queue: (a) the twin invariant narrowed per ruling 72; (b) `tool_version` names the tree the harness ran from; (c) fourteen held-out placeholders and the two initialisation hosts; (d) the miss named a false negative with its two causes; (e) Table 2's hypothesis not borne out; (f) Table 3b reads the other way and is restated; (g) §2.2 step 3 reworded; (h) §3.3's findcrypt AES sentence qualified. And from this sitting: Table 3a's drop column and generated form; what Table 4's cell can and cannot show, and that the probe pair differs in two things; Table 7's bookmark figures against the generated name counts; Table 8's second Ours line and the corrected note; §8's stale "Tables 2, 4, 5"; §9's account of the script as built; §10's v23 rows. Two table shapes change (3a and 8); no scoring rule changes.

**Timetable.** Three boxes ticked with their evidence — `truth_any_qv` derived; Tables 1–4, 7 and 8 generated; Table 8 populated. All eight Window 7 boxes are closed, **Window 7 closed 13 November 2026**, and its text moved in full to `docs/CS6727_Timetable_Closed.md` (text as of `2b40b97` plus the 13 Nov ticks), a one-paragraph summary left behind. Footnote 6(h) names the eight executable scripts. The Window 6 summary line now reads `git:e3abb98`, committed in `6c923d1`. **12 open**, all in Window 8.

**Departure from footnote 6(i), recorded.** The footnote puts a closing window's move in the same commit as the log that closes it. Here the timetable and appendix were committed first, as `48baef1`, by the author's decision, so that this log could cite the commit by hash. The appendix heading for Window 7 reads "moved 13 Nov in its own commit, ahead of the 12 Nov log".

## 6. Snapshot 10

`C:\wsl-snapshots\kali-10-tables.tar` — sha256 `b39c4a070b8dcf31f1b938e0aa65ce194bd9fa16c485bfa20ed415f0f624edb9`, 4,311,572,480 bytes, written 13 Nov 2026 01:11:12 local (`Get-FileHash`, `Get-Item`, pasted). Taken once, at the window's close (ruling 68), with the repo at `48baef1` — before the push and before this log existed, which could not be otherwise, since the log records the archive's hash. The export command was run by the author outside the chat and what the archive holds was not pasted; the plan for it is the 6 Nov log §8 (the sixty held-out projects, the `fde7b99` fix, both drivers' staging outputs, `results/tables.md`).

## 7. Incidents and corrections

- **Table 8's development rows are re-extract times.** Caught because the first form's numbers (0.3 s / 6.4 s) did not sit near the figure the tables doc expected; the table was not committed in that form. The 3–5 Nov and 6 Nov plans for Table 8 ("Ours: median `wall_s` by linkage over the dev split") would have reported a cached re-extract as the detector's analysis cost. §2.8.
- **Footnote 6(h): eight executable files, by decision.** The 3–5 Nov log called `tables.py` "the sixth"; the 6 Nov log §7 left two unexplained. `git log --summary -- corpus/generator.py detector/harness.py` shows `create mode 100755` on 28 Sept (`ef0863a`) and 3 Oct (`16e5b4e`), both after `core.fileMode` was set to `false` on 24 Sept, so each bit was given deliberately. No modes commit; the footnote names all eight.
- **The transfer figures in tables doc v22 are of two kinds, and neither was what the plan assumed.** The 3–5 Nov and 6 Nov logs said they would be "recomputed from the rows"; the per-family figures are harness-printed bookmark counts and "78.7 % of all bookmarks" is one image's total. §2.7; v23.
- **Table 4 does not show Function ID's degradation**, as the 3–5 Nov log §0 said it would. §2.6.
- **`d766d2a`'s message says the Function ID transfer figures were "not yet generated".** True at that commit; superseded by `e8318e3`. A pushed message is not rewritten; this line is the correction.
- **The plumbing commit was first made as `bad4cbc` without the `analysis:` prefix** and amended before any push to `29a3e51`. `bad4cbc` exists nowhere.
- **Claude presented the `e3abb98` / `6c923d1` point as a new find during §2.8.** It was already the 3–5 Nov log §2.6 and v23 queue item (b). Nothing was lost; it was not new.
- **Two lines of `fp_table` reached a review copy without comments** and were commented before `e8318e3`.
- **The rule for code was not the plan's.** Stated in the header; repeated here because the AI-assistance disclosure for the reporting period (a Window 8 box) rests on it: the analysis script's blocks from `29a3e51` on, and the v23, timetable and appendix edits, were written by Claude and placed, run and committed by the author.

## 8. Next — Window 8, the final report

Twelve boxes, all in `docs/CS6727_Timetable.md`. Nothing is carried from Window 7.

**Open from this sitting, small, for the first Window 8 sitting:**

1. **Rule on §1's items 1–6**, or let them stand.
2. **v23 §3.3, the findcrypt AES sentence.** It says which linked member carries the word tables "is not established here". Read it against the 1 Oct log's rule-by-rule list and replace the sentence if that log answers it.
3. **`dev_twin_of_probe` is misnamed** — it finds a dev row by program, configuration and library level, and Table 7's name counts use it for held-out rows. A rename is a claim-neutral script change; if made, `results/tables.md` is regenerated and its first line and the two hashes cited in v23 §9 move.
4. **Sync the Windows-side copies** of the timetable, appendix, tables doc and this log (footnote 6(a)).

**Hand-off sentences for Window 8**, added to the earlier logs' lists:

- Own-detector recall is 19/19 on all twelve development configurations and all four held-out ones, with no false positive on any; Table 2 is full in 84 of 84 cells. RSA detection does not depend on the channel that degrades.
- The limit of that result is the corpus's: every program names its algorithm in a request string, and the identifying-strings channel reads it. A 1.1-style program names nothing (tables doc §1).
- QED: 8/8 on every dynamic configuration, 0/8 on every static one, no false positive — a scope boundary its authors named, verified.
- findcrypt-yara: 11/19 on every static configuration, {AES, SHA-2, DES, TDEA} and nothing else; no false positive; 127 or 113 out-of-vocabulary labels dropped per configuration.
- Static-linking noise: the own detector reports 5.64 incidental families per binary and labels them incidental itself; findcrypt 3.21, which only the scorer can call incidental.
- Function ID across a version change at one level keeps 69–90 % of its matched names per family (250/350 for RSA); across an optimisation level, 7 % (11 Sept). Version-tolerant, level-fragile.
- The constant channel does not depend on the Function ID channel: on the no-assembly probe, constants are unchanged and Function ID goes from full to zero — with the caveat that the probe pair differs in FIDB level as well as build.
- Cost: a first analysis is about 126 s per static binary and 4 s per dynamic one, peak 2.6 GB; a re-extract from a cached project 6 s and under 1 s. QED and findcrypt one to two seconds; QED's angr phase peaked at 201 MB, so the 10 GB budget was never approached.
- A results row does not record the harness mode that wrote it; a limitation of the results contract, one sentence.

## 9. Commit list for this hand-off

1. The thirteen commits of §4, local.
2. `docs: 12 Nov log -- Window 7 closing log: plumbing and Tables 1-4, 7, 8 generated into results/tables.md (85eebb9, by tables.py e8318e3); own detector 19/19 on all sixteen configurations, 0 FP; Table 8 two Ours lines (dev rows are re-extract times); Function ID names 250/350 RSA; tables doc v23 0ecc1e1; timetable 48baef1 ahead of the log (6(i) departure); snapshot 10 b39c4a07; three boxes closed, Window 7 closed; 12 open` — this file.
3. **`git push`** — `git log -1 --oneline` should then show `HEAD -> master, origin/master` together.

Before the commit: `git status --short` before and after staging (this file only; `test/` ignored); `grep -c $'\r'` on this file if it crossed from Windows (6(o)), as its own line; `git grep --cached -n -E '/home/[A-Za-z]'` → the two accepted lines only; `git ls-files -s | grep -v 100644` → the eight scripts of footnote 6(h) and no other; `git log -1 --oneline` after.

**Scratch at hand-off:** `/tmp/tables_run1.md` (the first of the two determinism runs; disposable). Nothing new under `test/`; nothing under `$HOME/cs6727-scratch/` changed.
