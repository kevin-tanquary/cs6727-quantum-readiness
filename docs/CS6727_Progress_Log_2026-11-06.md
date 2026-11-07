# CS 6727 Progress Log — 6 November 2026 (Window 7 continued: the analysis script — findcrypt map and scoring, `truth_any_qv`, `qed_outcome`, the denominators; four commits; the findcrypt column known before any table: 88 TP, 0 FP, 64 FN, 960 dropped over 120 rows; 15 open)

Covers one sitting — Fri 6 Nov 20:43 – Sat 7 Nov 00:55 — continuing from the 3–5 Nov log's resume line ("Continue Window 7: the analysis script, at `map_findcrypt`"); written up at the sitting's close. The sitting's rule for code, held throughout: **the author writes, Claude describes each function's inputs, outputs and rule, as pseudocode where asked; where the author explicitly authorised it, Claude supplied a block as a file and the author placed, reviewed and ran it** (one block this sitting: the `FINDCRYPT_MAP` constant, §2.1). Every line of `analysis/tables.py` carries a comment; every function a docstring. **Kali activity:** `python3 analysis/tables.py` (reads five files, writes nothing yet), `git` throughout, `sha256sum` on the pinned rule file; no `apt`, no `pip`, no Ghidra, no QED run. **No box closed: 15 open** (the script box closes with the tables). **Provenance:** every number here is pasted terminal output (T) unless marked (D) — derived by arithmetic from (T) numbers and not yet measured by the script. Prepared with Claude (Anthropic), claude.ai chat interface.

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (D) = derived from (T) numbers, awaiting the script's own measurement. **[rec → accepted]** / **[rec → revised]** / **[rec → declined]** = ruled on in the chat.

**To resume in a new chat:** upload this log, `analysis/tables.py` (at `3e6e30a`), the repo copies of `CS6727_Timetable.md`, `docs/CS6727_QuantumReadiness_Empty_Results_Tables.md` (v22, `e4699fb`), `detector/profile.toml` (`74874bc`), `detector/qed_driver.py` and `detector/findcrypt_driver.py` (for the row shapes Table 8 reads), then state **"Continue Window 7: the analysis script, at Table 1"** (§8). Not needed: the 2 Nov and 3–5 Nov logs (everything the tables rest on is restated here or in §3), `channels.py`, `harness.py`, the appendix. Paste `grep`'d lines, not whole logs.

---

## 0. What the sitting was

Four functions and their guards, each landing on a number already derived in the 3–5 Nov log §8, so every (D) of that plan is now (T). The findcrypt map (ruling 62) was written into the script as five patterns, scored on three known rows, and tallied once over the 120 findcrypt rows: **tp 88, incidental 360, fp 0, fn 64, dropped 960** — the five numbers the 3–5 Nov log predicted by arithmetic, each confirmed (§2.3). The one-time rule-name print that explains them is in §2.2 and goes beside Table 3a in the closing log. `truth_any_qv` (ruling 61) gives exactly the eight asymmetric programs and 128 of the 240 rows; `qed_outcome` (ruling 69) gives 64 / 176 / 0 / 0 against assert 10's trace count; the denominators, derived from the manifest, give 19 pairs and 8 QV binaries in every one of the sixteen (split, configuration) pairs. The script now holds every scoring rule the tables need and no table; the next sitting writes the tables.

Three things surfaced for the record, none a cell: the index carries **eight** `100755` files where the 3–5 Nov log counted six and footnote 6(h) names three (§7); findcrypt's `RijnDael_AES_LONG` and `_LONG_inv` fire on every OpenSSL static row, where the tables doc's Table 1 note expects a stock asm build to show AES through the S-boxes alone (§2.2); and Table 3b's own-detector cell will read **higher** than findcrypt's by arithmetic — 5.64 against 3.21 — the opposite of the doc's framing sentence, for a reason the table should say (§5).

## 1. Rulings — none; one convention recorded

No ruling was taken. Every rule coded this sitting is one the 3–5 Nov log or the tables doc v22 already states (rulings 61, 62, 69; the denominators as §4 and §9 of the doc define them).

**Convention, settled 6 Nov:** the output of a one-time tally or print, pasted into the chat, is carried into the sitting's log by Claude at the sitting's close; no separate notes file is kept for it. The code is deleted before the commit as before; the log is the only record.

## 2. The sitting's measurements and checks

### 2.0 Pre-flight (T; 20:57)

`git log -1 --oneline` → `1c239c4 (HEAD -> master, origin/master)` — the 3–5 Nov log committed and pushed, `be1ef55` with it. Tree clean; the full `be1ef55` receipt ending `ok: is_programs 3 known rows` / `ok: score_row 3 known rows`; `pgrep -f ghidra` empty; `findcrypt3.rules` at `65c2315c…`, unchanged.

### 2.1 The findcrypt map and scorer (T; 21:00–23:08)

`FINDCRYPT_MAP` in the constants block: five `(re.compile(...), families)` pairs, exactly the 3–5 Nov log §2.10 table, applied with `re.match`. `map_findcrypt(reported)` → `(families, dropped)`: union over every matching pattern (a name may mean two families — `DES_Long` → DES and TDEA); a name matching no pattern adds one to `dropped`. `fc_by_id` beside `own_by_id` / `qed_by_id`. `score_findcrypt_row(fc_row, m)` → `{tp, incidental, fp, fn, dropped}`: a mapped family in truth → `tp`; else in `linked_not_reachable` → `incidental`; else → `fp`; a truth family not among the `tp` → `fn`; no `unattributed`, because findcrypt has no reachability to attribute with (§2.2 step 3 of the doc). Both passes iterate `sorted()`.

Three guard rows, compared as sets with `dropped` compared exactly:

| Row | `tp` | `incidental` | `fn` | `dropped` |
|---|---|---|---|---|
| `3.5.8-O2__rsa_sign_pss__C7` | {SHA-2} | {AES, DES, TDEA} | {RSA} | 9 |
| `3.5.8-O2__rsa_sign_pss__C8` | {SHA-2} | {AES, DES, TDEA} | {RSA} | 8 |
| `3.5.8-O2__negative_nocrypto__C7` | {} | {} | {} | 1 |

Receipt `ok: score_findcrypt_row 3 known rows`. The 9-vs-8 is `OpenSSL_DSA`, the string rule that reads `.symtab`; the negative's one drop is `CRC32_poly_Constant`.

### 2.2 One-time print: every rule that fired, with its families (T; 22:43; deleted before `a57d784`)

Every distinct key of `rule_counts` across the 120 rows, alphabetical, with the map's answer:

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

Read: six in-vocabulary rules, each on all 112 OpenSSL static rows (14 programs × 8 static configurations), giving {AES, SHA-2, DES, TDEA} on every one; ten dropped names — nine on every OpenSSL row (eight at 112, `OpenSSL_DSA` at **56** = the four unstripped configurations × 14) and `CRC32_poly_Constant` at **8**, the negative once per static configuration. The 9 / 8 / 1 of §2.1 rule by rule. No `FGint_*`, `Rsa*`, `DCP_*`, `DES_sbox` or `DES_pbox_long` fires on OpenSSL — the RSA and ECC patterns and four of the five DES alternatives are in the map because the map is written against the rule file, not the corpus.

**For v23 (Table 1 note), a wording check, no cell:** the note (v11) says a stock asm build shows findcrypt AES "only through the S-boxes"; here the two word-table rules `RijnDael_AES_LONG` and `_LONG_inv` fire on all 112 rows beside the forward S-box rule `RijnDael_AES_CHAR`, and `_CHAR_inv` does not. All four map to AES; to be read against the 1 Oct log's rule-by-rule list when the note is edited.

### 2.3 One-time tally over the 120 findcrypt rows (T; 22:43; deleted before `a57d784`)

```
   findcrypt totals over 120 rows: tp 88 incidental 360 fp 0 fn 64 dropped 960
```

All five equal the 3–5 Nov log §8's (D): 88 = 11 per static configuration × 8 (AES 3 + SHA-2 6 + DES 1 + TDEA 1 — the four families findcrypt has OpenSSL-firing rules for); 360 = 45 × 8 (14 programs × 4 mapped families − 11); 64 = 8 × 8 (RSA 3 + ECC-P256 3 + DH 2, no rule); 960 = (9 × 14 + 1) × 4 + (8 × 14 + 1) × 4. Committed `a57d784`.

### 2.4 `truth_any_qv` (T; 23:43)

`QV_FAMILIES = {"RSA", "ECC-P256", "DH"}` in the constants block (ruling 61; QED's own definition, paper §VI-B). `truth_any_qv(m)` → `bool(truth & QV_FAMILIES)`. Guard: the set of programs True over the non-probe rows equals exactly {`rsa_sign_pss`, `rsa_encrypt_oaep`, `rsa_keygen`, `ecdsa_sign`, `ecdh_agree`, `dh_agree`, `dhparam_gen`, `composite_tls`}. Receipt **`ok: truth_any_qv 8 of 15 programs; 128 of 240 rows`** — 128 = 8 × 16 configurations, of which 64 are dynamic, which is assert 10's trace count: QED traced exactly the QV dynamic binaries and nothing else. Committed `a89f811`.

### 2.5 `qed_outcome` (T; 00:12)

`qed_outcome(row)`: `status != "ok"` → the status as written (`crashed` / `not_attempted`); `ok` with `qed_trace` non-empty → `trace`; `ok` and empty → `no_trace` (stopped at phase 1 or 2, a measured zero). Status is tested first, so a crashed row with a partial trace could never read `trace`. Guard against assert 10's `n_traces` and two typed zeros. Receipt **`ok: qed_outcome 64 trace / 176 no_trace / 0 crashed / 0 not_attempted`**. Committed `aa34e5c`.

### 2.6 The denominators and the probe filter (T; 00:44)

`corpus = [m for m in manifest.values() if not m["probe"]]` beside the three `*_by_id` indexes — the probe filter applied once; every table loops over `corpus`, and the probe rows re-enter only in Table 4's two probe rows, by name. `denominator(split, config, family)`: non-probe rows in that split and configuration whose truth contains the family. `qv_denominator(split, config)`: the same with `truth_any_qv`. Guard over every (split, configuration) pair derived from `corpus` — sixteen, 12 dev + 4 held-out — each must give SHA-2 6, RSA 3, ECC-P256 3, AES 3, DH 2, DES 1, TDEA 1 and QV 8. Receipt **`ok: denominator 16 configurations; 19 pairs, 8 QV each`**. Committed `3e6e30a`.

One note carried to §8: `sorted()` over configuration labels orders them as strings (`C10`, `C11`, `C12` before `C2`) — harmless in the guard, but the tables need an explicit C1–C12 order.

## 3. The script as it stands — `analysis/tables.py` at `3e6e30a`, 554 lines

Run from the repo root as `python3 analysis/tables.py` (mode `100755`). Standard library only: `json`, `re`, `sys`, `tomllib`, `collections.Counter`. Reads the five files of ruling 66 and nothing else; writes nothing yet.

| Lines | Block | What it holds |
|---|---|---|
| 1–8 | docstring | Still reads "This is the loader; … follow" — rewritten when the file is complete |
| 16–52 | constants | As at `be1ef55`, plus `FINDCRYPT_MAP` (42–51; ruling 62) and `QV_FAMILIES` (52; ruling 61) |
| 54–132 | loader | Unchanged |
| 134–199 | `hosts_of`, `passed`, asserts 1–5, the indexes | `fc_by_id` (198) and `corpus` (199) added beside `own_by_id` / `qed_by_id` |
| 200–363 | asserts 6–12 | Unchanged |
| 365–443 | `claim_for`, `request_families`, `is_programs`, `score_claim`, `score_row`; their guards | Unchanged |
| 445–494 | `map_findcrypt`, `score_findcrypt_row`; guard | §2.1 |
| 496–508 | `truth_any_qv`; guard | §2.4 |
| 510–526 | `qed_outcome`; guard | §2.5 |
| 528–554 | `denominator`, `qv_denominator`; guard | §2.6 |

**The receipt as of `3e6e30a`** (every line (T)): the five loader lines; `ok:` for all twelve asserts with the values in the 3–5 Nov log §2.3–§2.7; the two ruling-72 findings; the 24-line host tally; 16 placeholder findings; then six guard lines — `ok: is_programs 3 known rows`, `ok: score_row 3 known rows`, `ok: score_findcrypt_row 3 known rows`, `ok: truth_any_qv 8 of 15 programs; 128 of 240 rows`, `ok: qed_outcome 64 trace / 176 no_trace / 0 crashed / 0 not_attempted`, `ok: denominator 16 configurations; 19 pairs, 8 QV each`.

## 4. The commits

- `a57d784` — `analysis: tables.py -- map_findcrypt / score_findcrypt_row (ruling 62), three known rows as a guard; one-time totals over 120 rows: tp 88, incidental 360, fp 0, fn 64, dropped 960; 16 rules fire, 10 dropped`. 1 file.
- `a89f811` — `analysis: tables.py -- truth_any_qv (ruling 61) with the eight-program guard; 128 of 240 rows QV`. +15.
- `aa34e5c` — `analysis: tables.py -- qed_outcome (ruling 69) with the four-count guard; 64 trace / 176 no_trace / 0 / 0 over 240 rows`. +18.
- `3e6e30a` — `analysis: tables.py -- denominator / qv_denominator derived from the manifest, corpus filter once; guard over 16 configurations: 19 pairs, 8 QV each`. +29. **All four local, not yet pushed at the time of writing** (§9).

No results row, no manifest change, no detector change.

## 5. Tables doc — v22 at `e4699fb`, unchanged; the v23 queue

Not edited this sitting; one v23 after Tables 1–4 are generated. The 3–5 Nov log §5 queue (a)–(e) stands; three items added, all wording, no cell:

- (f) **Table 3b's framing sentence.** By arithmetic from the 5 Nov totals the own detector's incidental mean is **79 / 14 = 5.64** per dev static configuration against findcrypt's **45 / 14 = 3.21** — every OpenSSL static row carries 7 own claims, 19 of the 98 per configuration are truth, the other 79 incidental; findcrypt reaches only four families, so it has fewer to be incidental about. The doc's "findcrypt looks worst here, high where the own detector's is low" reads the other way. The table's point survives in a different sentence: the own detector *labels* its 79 as incidental itself (reachability), with 0 FP and 19/19 TP; findcrypt's 45 are "incidental" only because the scorer handed it the `linked_not_reachable` list — on its own it cannot tell a used table from a linked one. (D) until Table 3b is generated.
- (g) **§2.2 step 3 wording.** "findcrypt's families are taken as the program's and scored by step 2" would, read literally, make every linked-but-unused family an FP; the Table 3a/3b notes and the code say linked → incidental. One clause.
- (h) **Table 1 note, the S-box sentence** (§2.2 above).

## 6. Timetable — unchanged; 15 open

No window, box or date moves. Two items for Window 7's closing edit, both footnote 6(h): `analysis/tables.py` as an executable file (3–5 Nov log §1), and the count — see §7, the eight files.

## 7. Incidents and corrections

- **The index carries eight `100755` files, not six.** `git ls-files -s | grep -v 100644` (T, 23:07): `analysis/tables.py`, `corpus/build_openssl.sh`, `corpus/generator.py`, `detector/findcrypt_driver.py`, `detector/harness.py`, `detector/qed_driver.py`, `setup.sh`, `step4b/scan_sigs.py`. Footnote 6(h) names three; the 3–5 Nov log §1 called `tables.py` "the sixth"; `corpus/generator.py` and `detector/harness.py` are the two neither counted. Either both were given the bit by a decision in a log not at hand (likely — both run by invocation), or they are `7c20446`-era leftovers. To settle at the closing edit: `git log --format='%h %s' -- corpus/generator.py detector/harness.py`, read for the chmod; then footnote 6(h) names all eight, or a modes-only commit fixes two. No commit this sitting touched a mode.
- **Six slips caught on the read or by a guard, none reaching a commit** — recorded because each is the same class as the 5 Nov `programs` deletion, legal to the parser and wrong at run time: `out["incidental"],append(...)` (a comma for a dot: a tuple, `NameError` on the first incidental); `if not hit:` indented inside the pattern loop (`dropped` counted patterns, not names — the negative's guard would have read 5); a counter incremented before it was initialised (`NameError`); an `f` missing from a guard's `sys.exit` string (visible only on failure); `manifest["values"]` for `manifest.values()` (`KeyError` before the receipt); `family is in {...}` (`SyntaxError`); a function compared to 8 without being called (always unequal). The guards exist for the one that would have passed the parser and the read.
- **`240` typed in a receipt line** was replaced by `n_probe_false` before the commit: the receipt is output, and the no-typed-number rule applies to it.

## 8. Next — Window 7, two sittings

**Sitting 1 — the tables** (the author writes; Claude describes inputs, outputs and rule; each table checked against a logged number before the next; guards, not prints; every line commented). The plumbing first, then Table 1; everything below is the 3–5 Nov log §8 items 5–6 with tonight's decisions folded in.

1. **Plumbing, before any table.** (a) Score once, read many: `scores = {bid: score_row(...)}` over `corpus` and `fc_scores` over the 120 findcrypt rows; no table calls a scorer. (b) `CONFIGS = ["C1", …, "C12"]` in the constants block — a typed presentation order, not a cell — with a check that every configuration seen in `corpus` is in it; `CONFIG_LABELS` beside it (`C1 (-O0 dyn unstripped)` …), typed text with the same standing as the doc's own headers. (c) `rows_in(split, config)` → the `corpus` rows for that pair, sorted by `binary_id`. (d) `cell(n, d)` → `n/d`; a `DASH = "—"` constant. (e) A table function returns a list of markdown lines; a module-level `out_lines` collects them in order; Step 6 writes the file once. Until then each table's lines are also printed, so they can be read against the log; that print goes when the file write lands.
2. **Table 1 as `recall_table(split, configs)`**, serving Table 7 unchanged over the held-out split: per configuration, **Ours** n = Σ `len(scores[bid]["tp"])` over `rows_in`, d = Σ `denominator` over `families` (expected 19/19 × 12); **QED** n = rows with `truth_any_qv` and `qed_outcome == "trace"`, d = `qv_denominator`, the phase-2 figure (QV rows with non-empty `qed_apis`) beside it in the cell as `8/8 (apis 8)` (expected 8/8 dynamic, 0/8 static); **findcrypt-yara** static configurations only, n = Σ `len(fc_scores[bid]["tp"])`, d as Ours, `—` on dynamic (expected 11/19 on C3, C4, C7, C8, C11, C12). Check: the Ours column's twelve n sum to 228 (= 304 − 4 × 19).
3. **Table 2** (family × C1–C12, `n/d`; d from `denominator`; columns sum to Table 1's n; every cell full by the 5 Nov totals — the v23 (e) sentence). **Table 3a** (C1–C12 × three tools; FP count and precision; findcrypt's `dropped` summed per configuration and printed beside the cell, `0 FP (127 dropped)` unstripped / `(113 dropped)` stripped; QED FP = a trace on a `truth_any_qv`-false binary, 0; own 0; probe rows out). **Table 3b** (six static configurations; mean incidentals over the fourteen OpenSSL programs — the negative out, ruling 71; findcrypt 3.21 everywhere; own 5.64 (D), the v23 (f) sentence). **Table 4** (signal prefix × family over `tp` claims, `n/d` with d the family's `tp` claim count; DES and TDEA one column as the doc's header; a second table collapsed by the four linkage × symbols classes; the two probe rows `n/d (twin n/d)` against the dev C3 rows of the same five programs, cells in RSA, AES, SHA-2, TDEA only, `—` under ECC and DH; no `.dynsym` row). **Table 7** (`recall_table("heldout", …)` over C1, C5, C7, C8; Ours C1/C5 equal Table 1's by assert 7, printed anyway; QED 8/8 dynamic, 0/8 static; findcrypt 11/19; the Function ID transfer figures beside it, recomputed from the `function_id:` signals on the held-out C7/C8 rows against the same programs' `3.5.8-O2` rows — the exact numerator and denominator per the 2 Nov log §2.6, to be re-read before coding: RSA 70, ECC-P256 82, DH 69, AES 80, SHA-2 91, DES/TDEA 77 % on C7, 78.7 % overall, within two points on C8). **Table 8** (Ours: median `wall_s` by linkage over the dev split, peak = max `peak_rss_mb`; QED phases 1–2 = `qed_phase` ≤ 2, peak = max over `peak_rss_mb_phase1/2`; QED phase 3 = `qed_phase` == 3, dynamic only, static `—`, peak = max `peak_rss_mb_phase3`, 201 MB; findcrypt static only; **one open choice, decide and write beside the table:** the two baseline lines over the dev split or all 240 rows — the doc fixes the dev split for Ours only).
4. **Output and close** as the 3–5 Nov log §8 item 6: first line of `results/tables.md` = the script's own commit (`git rev-parse --short HEAD`, `-dirty` when anything other than `results/results.jsonl` is modified or untracked — `subprocess`, a sixth stdlib import; `git status --porcelain` with the one path ignored, not a regex over a diff) and the results counts; every cell `n/d`; means to two decimals; every list sorted before output; run twice, `diff` empty; read as a reader would; rewrite the docstring; commit script and file together — `analysis: tables.py -- twelve asserts, scoring by rulings 61-72, Tables 1-4, 7, 8 from the two JSONL files; results/tables.md generated at <results commit>`. Closes the three Window 7 boxes.

**Things that bite, carried forward** (3–5 Nov log §8, plus tonight's): `linked_not_reachable` is `None` on dynamic rows and `[]` on the negative's static rows. Probe rows are out of everything but Table 4's two probe rows — `corpus` is the filter; never loop `manifest.values()` in a table. The negative is out of Table 3b's mean (14) but in Table 3a and every count. `grep -c` exits 1 on zero; `git diff --stat`, not a regex, counts changed lines. QED rows carry `peak_rss_mb_phase<n>`, no plain `peak_rss_mb`; `qed_trace` is a list of `[file, symbol]` pairs. `truth` is dicts, `linked_not_reachable` is strings. A set is never iterated unsorted on the way to output. `sorted()` on configuration labels is string order — C1–C12 needs the explicit list. A one-time block's final `print` is the part most easily left out; a `Counter` prints 0 for a key never seen, a plain dict raises. `dict(outcomes)` in a message prints as a dict, not `Counter({…})`.

**Sitting 2 — close-out**, unchanged from the 3–5 Nov log §8: the closing log (the full receipt; each table's check number beside the log number it matched; the 24-line host tally; the 16-line rule tally of §2.2 beside Table 3a; the commit list); tables doc v23 (§5); the timetable moves Window 7 to the appendix in that log's commit (6(i)) with footnote 6(h)'s executable-file count settled (§7); **snapshot 10, once** — the 60 held-out projects, the `fde7b99` fix, both drivers' staging outputs, `results/tables.md`; sha256 in the log.

**Hand-off sentences for Window 8**, added to the 3–5 Nov log's list: findcrypt's column is a function of linkage alone — the same six rules on every OpenSSL static row at every level, 3.5.8 and 3.3.1 alike, {AES, SHA-2, DES, TDEA} and nothing else, 11/19 everywhere; its ten dropped rules are the hashes and ciphers the library carries and a CBOM does not ask about, plus `OpenSSL_DSA`, the one rule that reads the symbol table; the own detector's higher Table 3b figure is the detector seeing seven families where findcrypt sees four, and labelling them itself.

## 9. Commit list for this hand-off

1. `a57d784`, `a89f811`, `aa34e5c`, `3e6e30a` — the script (§4), local only.
2. `docs: 6 Nov log -- analysis script: findcrypt map and scoring (ruling 62), truth_any_qv (61), qed_outcome (69), denominators; four commits; totals over 120 findcrypt rows tp 88 fp 0 fn 64 dropped 960; eight 100755 files in the index; 15 open` — this file.
3. **`git push`** — `git log -1 --oneline` should then show `HEAD -> master, origin/master` together.

Before each commit: `git status --short` before and after staging (only the files named; `test/` ignored); `git grep --cached -n -E '/home/[A-Za-z]'` → the two accepted lines only; `git ls-files -s | grep -v 100644` → the eight scripts of §7 and no other; `grep -n 'import pdb' analysis/tables.py` → nothing; `grep -c $'\r'` on any file that crossed from Windows (6(o)) — as its own line; `git log -1 --oneline` after.

**Scratch at hand-off:** nothing new under `test/`; nothing under `$HOME/cs6727-scratch/` changed. `findcrypt3.rules` read, not modified; its hash still `65c2315c…`.
