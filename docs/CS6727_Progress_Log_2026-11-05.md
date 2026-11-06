# CS 6727 Progress Log — 3, 4 and 5 November 2026 (Window 7 continued: the analysis script — loader, twelve asserts, the ruling-63 scoring functions; ruling 72; three commits; the central measurement known before any table: 304 TP, 0 FP, 0 FN over 240 rows; 15 open)

Covers three sittings — Tue 3 Nov 13:00–21:40, Wed 4 Nov 20:05–23:00, Thu 5 Nov 18:50–23:10 — continuing from the 2 Nov evening log's resume line ("Continue Window 7: the analysis script, starting at the loader"); written up 5 Nov. The sitting's rule for code, held throughout: **the author writes, Claude describes each function's inputs, outputs and rule; where the author explicitly authorised it, Claude supplied a block as a file and the author placed, reviewed and ran it.** Every line of `analysis/tables.py` carries a comment; every function a docstring. **Kali activity:** `python3 analysis/tables.py` (reads five files, writes nothing yet), `grep` over `results/results.jsonl`, the pinned findcrypt rule file and `corpus/manifest.jsonl`, `git` throughout; no `apt`, no `pip`, no Ghidra, no QED run. **No box closed: 15 open** (the script box closes with the tables). **Provenance:** every number here is pasted terminal output (T) unless marked (D) — derived by arithmetic from (T) numbers and not yet measured by the script. Prepared with Claude (Anthropic), claude.ai chat interface.

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (D) = derived from (T) numbers, awaiting the script's own measurement. **[rec → accepted]** / **[rec → revised]** / **[rec → declined]** = ruled on in the chat.

**To resume in a new chat:** upload this log, `analysis/tables.py` (at `be1ef55`), the repo copies of `CS6727_Timetable.md`, `docs/CS6727_QuantumReadiness_Empty_Results_Tables.md` (v22, `e4699fb`), `detector/profile.toml` (`74874bc`), `detector/qed_driver.py` and `detector/findcrypt_driver.py` (for the row shapes), then state **"Continue Window 7: the analysis script, at `map_findcrypt`"** (§8). Not needed: the 2 Nov logs (everything the script rests on is restated here), `channels.py`, `harness.py`, the appendix. Paste `grep`'d lines, not whole logs.

---

## 0. What the sittings were

The script was built bottom-up and each stage landed on a number already in a log, so a wrong number would have been caught at the stage that produced it. The loader's five counts, the twelve asserts' receipt lines and the two scoring functions' guard rows all matched — with three exceptions, each of which turned out to be a correction of a *document*, not of the data: one stripped LTO pair differs from its twin by one reachability label (ruling 72, §1); the development rows' `tool_version` is `e3abb98`, not the `6c923d1` the tables doc says (§2.6); and the "one placeholder host" of v22 is fourteen (§2.5). The asserts also surfaced two hosts the v20 tally never showed, both library initialisation and both explained (§2.5).

Then the measurement that the whole project was built to make, taken as a one-time tally before any table exists (§2.9): **over the 240 non-probe rows, every truth pair is a true positive — 304 of 304 — with zero false positives and zero false negatives.** Own-detector recall is 19/19 on all twelve development configurations and on held-out C7/C8. The hypothesis Table 2 was built around — that table-based families survive while RSA falls off once symbols go — is not what the data shows: RSA survived stripping and LTO on every row. The reason is already in the host tally and the dynamic-row assert: the `banner` and `reachability` channels carry every family on every row, so the Function ID channel's degradation (which Table 4 will still show, and the 70–91 % held-out transfer figures confirm) never costs a cell. The report's sentence changes from "RSA degrades" to "RSA detection does not depend on the channel that degrades" (§7).

## 1. Rulings — one, 72; two refinements recorded

| # | Question | Ruled | Grounds |
|---|---|---|---|
| 72 | The twin invariant on reachability labels fails on one pair | **A known-exception list in assert 6: `(stripped binary_id, family)` pairs whose class-reduced label sets may differ. A listed difference is printed as a finding and counted; any other difference stops the run. One entry: `3.5.8-LTO__rsa_sign_pss__C12`, DES and TDEA. The Table 4 note's "invariant by construction" is narrowed in v23 to: by construction for the lookup and the first three labels; measured on 59 of 60 static pairs for the fourth, the exception named.** **[rec → accepted]** — after the author proposed unfreezing the detector and was talked out of it (§7) | On C11 the shared DES/TDEA evidence carries `reachable_dispatch:RSA`; on C12 it does not (§2.4). The *D′(RSA)* walk follows Ghidra's call graph from the RSA dispatch functions, and Ghidra's function discovery on the stripped LTO image stops one step short — the same Ghidra-completeness gap as ruling 57, one step inside *D′*. No cell moves: DES and TDEA are not in `rsa_sign_pss`'s truth and are in its `linked_not_reachable`, so both are incidental under either label set. Same shape as rulings 57 and 65: a Ghidra gap is recorded as a counted, printed finding, not a redesign |

**Refinement of ruling 63 (scoring), accepted 3 Nov.** The doc's "miss" is named a **false negative (FN)** — one outcome, two words. The outcome has two levels. *Per claim:* `tp`, `incidental`, `fp`, or **`unattributed`** — a claim that is not the program's but whose family *is* in truth; it lands in no table column by itself. *Per family on a row:* `tp` if a `tp` claim covers it, else `fn`. Each `fn` is tagged by cause: **unattributed** (an `unattributed` claim for it exists — evidence found, reachability could not tie it to the program) or **no claim** (every channel silent). Both sit in the same recall cell; the split is a printed diagnostic. No cell changes; one word for §2.2 in v23.

**Convention for the script's self-checks, settled 4 Nov.** A known-row check is a *guard*, not a print: a wrong verdict is a `sys.exit` naming the row, a right one adds one `ok: <name>` line to the receipt, in the same shape as the twelve asserts. A whole-corpus tally is run once to put its number in the log, then deleted. Every assert that compares pairs is *collect-then-stop*: all differences are printed before the run stops, so one run shows the scope.

**Decision, 3 Nov:** `analysis/tables.py` is executable by decision — the sixth `100755` file beside `setup.sh`, `corpus/build_openssl.sh`, `step4b/scan_sigs.py` and the two drivers. Timetable footnote 6(h) gains the name at its next edit.

## 2. The sittings' measurements and checks

### 2.1 Pre-flight (T; 3 Nov 13:00)

Tree clean at `0d23ee2`, pushed. `results/results.jsonl`: 605 lines; 245 `ours`, 120 `findcrypt-yara`, 240 `qed`; 605 `ok`; 0 `-dirty`. No Ghidra JVM, no `qed.py`. The `&&` chain stopped at the `0` — `grep -c` exits 1 on a zero count (2 Nov evening log §7) — and `pgrep -f ghidra` was run on its own line.

### 2.2 The loader (T; 3 Nov 13:30–19:55)

Five files in, five lines out, every one matching: `manifest 245 rows = 240 probe=false + 5 probe=true`; `results 605 rows = 245 ours + 120 findcrypt-yara + 240 qed`; `banners 10 rows`; `twins 105 of 105 stripped rows resolved`; `held-out dev twins 30 held-out dynamic rows resolved`. The twin lookups are built from the id format, not by scanning — a stripped row's twin is `<library_build_id>__<program>__<strip_of>`; a held-out dynamic row's dev twin is `3.5.8-O0__<program>__C1` or `3.5.8-O2__<program>__C5` — and the loader refuses on a duplicate `binary_id`, an unknown `tool`, or a twin id not in the manifest. The twin count is 105, not 60: every stripped row resolves (90 dev + 15 held-out); assert 6 later uses the 60 static pairs.

### 2.3 Asserts 1–5 (T; 3 Nov 20:17–20:27)

`families_equal 7 families in 3 files`; `probe_counts 240 / 5`; `fidb_level 245 own rows`; `one_own_row_each 245 own ids; 605 distinct pairs`; `own_vocabulary 971 claims over 245 rows`. The 971 is new and closes by arithmetic (D): 117 static rows carrying the library (112 OpenSSL static + 5 probe) × 7 claims = 819, plus 112 dynamic OpenSSL rows claiming only their truth families, 19 pairs × 8 dynamic configurations = 152; the negative's 16 rows claim nothing. 819 + 152 = 971.

### 2.4 Assert 6, the twin invariant, and ruling 72 (T; 3 Nov 20:41–21:16)

First run, stop-on-first: `3.5.8-LTO__rsa_sign_pss__C12 vs 3.5.8-LTO__rsa_sign_pss__C11: reachability classes differ on ['DES', 'TDEA']`. The two rows `grep`'d out and read side by side:

| | C11 (unstripped) | C12 (stripped) |
|---|---|---|
| DES | `reachable_dispatch:RSA`, `blocked_indirect`, `not_reachable` | `blocked_indirect`, `not_reachable` |
| TDEA | `reachable_dispatch:RSA`, `blocked_indirect` | `blocked_indirect` |

The other five families match class for class; RSA's own labels (`reachable:main`, the three library hosts, `reachable_dispatch:RSA`) are identical on both rows, so the RSA request resolved on both. Rewritten collect-then-stop and rerun over all 60 static pairs: **exactly two differing (pair, family) entries, both this pair** — `stripped-only [], unstripped-only ['reachable_dispatch:RSA']` on DES and on TDEA. One difference, two families, because the two share one evidence set. Ruling 72 taken; after it: `twin_host_classes 60 static pairs; 2 known exceptions`. Why it was never seen: the twin check was measured on one committed pair (v18) and then defined as an analysis-script assert (v20); the 185-row re-extracts compared `detected` across code changes, never across twins. 3 Nov was the first run over all sixty.

### 2.5 Asserts 7–9 and the host tally (T; 3 Nov 21:16–21:22)

`c1_c5_identity 30 pairs`; `qed_apis_twins 16 traced held-out pairs`. Assert 8's first run: **24 distinct hosts; 63 findings** = 33 + 14 + 14 + 2:

- **`get_legacy_pkey_meth_names`, 33 claims, all DH, every -O0 static row including the five probes** (14 × C3/C4 = 28, + 5). This is "the legacy name-map build" of the v20 host list under its real name; it appears only at -O0 because -O2 and LTO inline it into its caller — the host tally measuring the compiler, as the doc predicted. Initialisation class; added to `KNOWN_HOSTS`.
- **`ossl_rand_crng_ctx_new`, 14 claims, all SHA-2, every 3.3.1 C7 row.** A host the development split never produced: 3.3.1's DRBG set-up references the default digest's name directly, so a SHA-2 string gets this host on every 3.3.1 static image. The library configuring its random generator, not the program using SHA-2. Initialisation class; added to `KNOWN_HOSTS`. That 3.5.8 never surfaces it is a version difference in library initialisation — one sentence for the log, nothing for a cell.
- **14 placeholders, one per 3.3.1 C8 row** (12 distinct `FUN_` addresses; `FUN_001dddd0` and `FUN_003ca290` recur because programs of the same size lay the library out identically), **every one resolving to `ossl_rand_crng_ctx_new` on its C7 twin** by the ruling-65 resolution. v22's "one placeholder" counted addresses, not rows; v23 says fourteen.
- **The two LTO placeholders of v20**, `dh_agree` C12 and `dhparam_gen` C12, both RSA, both resolving to `EVP_PKEY_CTX_ctrl`.

After the two names were added: `host_list 24 distinct hosts; 16 findings`, all placeholders, all resolved, no unknown host. The 24 decompose (D) as 10 named hosts — `main`, the three `ENGINE_register_*`, `ossl_namemap_stored`, `evp_pkey_name2type`, `evp_pkey_type2name`, `EVP_PKEY_CTX_ctrl`, `get_legacy_pkey_meth_names`, `ossl_rand_crng_ctx_new` — plus 14 placeholder addresses (12 held-out, 2 LTO). The full tally with counts is in the run's output and belongs in the closing log beside Table 4.

**Cell impact of all of the above: none.** Neither new host is `main`, so under §2.2 every claim they appear on scores as before.

### 2.6 `tool_version` (T; 3 Nov 21:22–21:26)

`grep -o '"tool_version": "git:[0-9a-f-]*"' results/results.jsonl | sort | uniq -c` → **185 `e3abb98`, 59 `50501e8`, 1 `04a6947`.** The tables doc §9 and the timetable's Window 6 line say the 185 carry `6c923d1`. `git log --oneline | grep -E 'e3abb98|6c923d1'` settles it: footnote 6(l) works in two commits — `e3abb98` *removed* the old 185 rows, the re-extract then ran on that clean tree, so the harness stamped the tree it ran from, and the new rows were *committed* as `6c923d1`. A `tool_version` names the tree the harness ran from, which under 6(l) is always the commit before the one that holds the rows; the same holds for `50501e8` (held by `2773535`) and `04a6947` (held by `522e599`). The rows are right; the doc wrote the holders where it meant the stamps. v23 corrects the §9 sentence; the script prints the three stamps as read, never from the doc.

### 2.7 Asserts 10–12 (T; 3 Nov 21:31)

`baseline_vocabulary 360 ok; phases 128 / 48 / 64; 64 traces`; `qed_library_pinned ldd_libcrypto 112 set / 128 null; cryptolib 64 set / 176 null`; `dynamic_row_evidence 120 dynamic rows; 112 with claims`. Assert 10 also checks the reverse — a trace on a row whose `qed_phase` is below 3 is as wrong as no trace on a phase-3 row; none found. Twelve of twelve. Committed `a08b9af`.

### 2.8 `is_programs` (T; 4 Nov 22:55)

The ruling-63 step-1 test, built on two helpers: `claim_for(binary_id, family)` (the one claim for a family on a binary's own row, or `None`) and `request_families(request)` (the families a request string names under the `[[banners]]` rows — `re.match`, `re.IGNORECASE`, against `BANNER_RULES`, the ten rows compiled once in the loader as `(pattern, families)` pairs). `is_programs(claim)`: True if `reachability:reachable:main` is among the signals; else True if `claim["family"]` is in `request_families(q)` for any request `q` taken off a `reachability:reachable_dispatch:<q>` signal (the text after the second colon — `RSA`, `SHA2-256`, `DES-EDE3-CBC`, `DH`); else False. Three guard rows: `3.5.8-O2__tdes_cbc__C8` TDEA → True, DES → False; `3.5.8-O2__dh_agree__C7` RSA → False. All three pass; receipt `is_programs 3 known rows`. One-time tally, then deleted: **dynamic rows True 152 / False 0; static rows True 158 / False 661.** 158 equals the static truth-pair count (D: 114 dev + 38 held-out + 6 probe) — consistent with every static truth family being the program's, but a count cannot tell "158 TP" from "157 TP + 1 FP with 1 FN elsewhere"; §2.9 settles it. Committed `89c955b`.

### 2.9 `score_claim`, `score_row`, and the totals (T; 5 Nov 21:51–22:29)

Two shape facts found on the way, both now in the code's comments: the manifest's `truth` is a **list of dicts** `{family, role, params}` (the parameters Table 5 would have scored), so the family set is `{t["family"] for t in m["truth"]}`; `linked_not_reachable` is a **list of strings**, `None` on every dynamic row, so `set(m["linked_not_reachable"] or [])` — the passing `rsa_sign_pss` guard is what proved the second shape. `score_claim(claim, truth, linked)` takes the two sets, derived once per row by `score_row`; four verdicts in a fixed order — `programs and in_truth` → `tp`; `not programs and in_linked` → `incidental`; `not programs and in_truth` → `unattributed`; else `fp` — the third test must precede the fallthrough or every unattributed claim becomes a false positive. `score_row(r, m)` returns six family lists: `tp`, `incidental`, `fp`, `unattributed`, `fn`, `fn_unattributed`; the second pass iterates `sorted(truth)`, because a Python string-set iterates in a different order each run and the `fn` list must come out identical for the determinism `diff`. Three guard rows, compared as sets with an omitted key meaning "expect none": `3.5.8-O2__rsa_sign_pss__C8` → `tp` {RSA, SHA-2}, `incidental` {ECC-P256, DH, AES, DES, TDEA}; `3.5.8-O2__negative_nocrypto__C8` → all empty; `3.5.8-O0__composite_tls__C1` → `tp` {ECC-P256, AES, SHA-2}. Receipt `score_row 3 known rows`.

One-time tally over the 240 non-probe rows, then deleted: **`tp 304, fp 0, incidental 632, unattributed 0, fn 0, fn_unattributed 0`.** 632 closes by arithmetic (D): 112 OpenSSL static rows × 7 claims = 784, minus 152 static truth pairs; with the 35 probe-row claims (5 × 7), all 971 of §2.3 are accounted for: 304 + 632 + 35. Committed `be1ef55`.

### 2.10 The findcrypt rule file, for `map_findcrypt` (T; 5 Nov 22:54)

`sha256sum ~/cs6727-scratch/findcrypt-yara/findcrypt3.rules` → `65c2315c…`, the hash pinned in `findcrypt_driver.py` and carried on every findcrypt row as `rules_sha256`. `grep -oE '^rule +[A-Za-z0-9_]+' … | sed 's/rule *//' | sort` → the 126 names. The map (ruling 62) written as patterns on the rule name, each checked against the list:

| Pattern | Families | Rules hit |
|---|---|---|
| `^(RijnDael_\|DCP_RIJNDAEL_)` | AES | 8 (`RijnDael_AES`, `_CHAR`, `_CHAR_inv`, `_LONG`, `_LONG_inv`, `_RCON`; `DCP_RIJNDAEL_EncryptECB`, `_Init`) |
| `^SHA(256\|512)_Constants$` | SHA-2 | 2; `SHA1_Constants` excluded by the anchor |
| `^(DES_Long\|DES_sbox\|DES_pbox_long\|DCP_DES_\|FlyUtilsCnDES_)` | DES, TDEA | 7 |
| `^(FGint_R[Ss][Aa]\|RsaRef2_\|RsaEuro_\|LockBox_.*Rsa\|CryptoPP_RsaFunction)` | RSA | 18 — the `R[Ss][Aa]` because FGint spells it both ways: `FGint_RSAEncrypt`, `FGint_RSAVerify`, `FGint_RsaSign`, **`FGint_RsaDecrypt`** (the last missed by the first draft's `FGint_RSA\|FGint_RsaSign`) |
| `^(FGint_EC\|FGint_FindPrimeGoodCurveAndPoint$)` | ECC-P256 | 5 — `FGint_FindPrimeGoodCurveAndPoint` added by judgment: an elliptic-curve routine not spelled `EC`; fires on no OpenSSL binary, so no cell moves either way |

**40 rules map; 86 are out of vocabulary and are dropped and counted; no rule names DH.** Correctly outside: `BigDig_*`, `CryptoPP_*` (bar `RsaFunction`), `OpenSSL_BN_mod_exp_*`, `Miracl_*`, `Big_Numbers*`, `Prime_Constants_*` — generic big-number arithmetic, not an RSA claim; `FGint_DSA*`, `OpenSSL_DSA` — DSA, not in the vocabulary and not DH; the hashes (`MD5`, `SHA1`, `RIPEMD160`, `WHIRLPOOL`), the ciphers (`BLOWFISH`, `RC6`, `TEA*`, `salsa20`, `Sosemanuk`), `CRC*`, `BASE64`, the Delphi / VC / `WellRNG` / API rows, the two ASN.1 structure rules. Not yet in the code (§8).

## 3. The script as it stands — `analysis/tables.py` at `be1ef55`, ~431 lines

Run from the repo root as `python3 analysis/tables.py` (or `./analysis/tables.py`; mode `100755`). Standard library only: `json`, `re`, `sys`, `tomllib`, `collections.Counter`. Reads the five files of ruling 66 and nothing else; writes nothing yet.

| Lines (approx.) | Block | What it holds |
|---|---|---|
| 1–8 | docstring | Still reads "This is the loader; … follow" — rewritten when the file is complete |
| 16–40 | constants | File paths; `TOOLS`; `STATUSES`; `PREFIXES` (four channels); `PLACEHOLDER` (`^FUN_[0-9a-fA-F]+$`); `KNOWN_HOSTS` (ten names, §2.5); `KNOWN_HOST_PREFIXES` (`ENGINE_register_`); `KNOWN_TWIN_EXCEPTIONS` (ruling 72, two entries); `DYNAMIC_PREFIXES` (`banner`, `reachability`); `HELDOUT_DEV_BUILD` (`C1` → `3.5.8-O0`, `C5` → `3.5.8-O2`) |
| 43–56 | `load_jsonl`, `load_toml` | |
| 59–121 | loader | `manifest` (by id), `ours` / `findcrypt` / `qed`, the three TOML dicts, `families_lists`, `families`, `banners`, `BANNER_RULES`, `twin`, `dev_twin`; the five receipt lines |
| 123–133 | `hosts_of(claim)`, `passed(name, detail)` | |
| 135–350 | asserts 1–12 | Each a block headed `# N. name -- one line`; §2.3–2.7 give the receipt lines |
| 185–199 | `own_by_id`, `qed_by_id`, `reach_labels(claim)` | Placed after assert 4, which proves one own row per id |
| 352–383 | `claim_for`, `request_families`, `is_programs`; its guard | §2.8 |
| 385–430 | `score_claim`, `score_row`; its guard | §2.9 |

**The receipt as of `be1ef55`** (every line (T)): the five loader lines; `ok:` for all twelve asserts with the values in §2.3–2.7; the two ruling-72 findings; the 24-line host tally; 16 placeholder findings; `ok: is_programs 3 known rows`; `ok: score_row 3 known rows`.

## 4. The commits

- `a08b9af` — `analysis: tables.py -- loader and the twelve asserts, all passing on 605 rows; ruling 72 (one known twin exception, rsa_sign_pss C11/C12 DES/TDEA); host tally 24 hosts, 16 placeholders resolved; no table yet`. 1 file, +350. Mode `100755` by decision (§1).
- `89c955b` — `analysis: tables.py -- is_programs (ruling 63) with banner-row request lookup, claim_for; three known rows as a printed guard; static True 158 = truth pairs, dynamic 152/0`. +33.
- `be1ef55` — `analysis: tables.py -- score_claim / score_row (ruling 63 steps 2-3, FN split by cause), three known rows as a guard; one-time totals over 240 rows: tp 304, fp 0, incidental 632, unattributed 0, fn 0`. +47. **Committed, not yet pushed at the time of writing** (§9).

No results row, no manifest change, no detector change.

## 5. Tables doc — v22 at `e4699fb`, unchanged; the v23 queue

Not edited this window and not needed before the next sitting; one v23 after Tables 1–4 are generated, so the corrections and the measured sentences land in one edit. Queued, all wording, no cell: (a) Table 4 note — the twin invariant narrowed per ruling 72; (b) §9 — `tool_version` names the tree the harness ran from, `e3abb98` / `50501e8` / `04a6947` (§2.6); (c) Table 4 note and §9 — "one placeholder" → fourteen, one per 3.3.1 C8 row, all `ossl_rand_crng_ctx_new`; the two new host classes; (d) §2.2 — "miss" named FN, the two-cause split as a printed diagnostic; (e) Table 2's framing sentence, once the per-configuration cells confirm what §2.9's totals already say.

## 6. Timetable — unchanged; 15 open

No window, box or date moves. One cosmetic item for Window 7's closing edit: footnote 6(h) gains `analysis/tables.py` as the sixth executable file (§1). Window 7's three boxes (`truth_any_qv` derived; Tables 1–4, 7, 8 generated; Table 8 populated) remain open and on schedule.

## 7. Incidents and corrections

- **The author proposed unfreezing the detector** (3 Nov, after ruling 72's finding joined the Table 5 and `.dynsym` findings of 2 Nov: "they are starting to add up"). Declined on the record, by the one test that justifies an unfreeze — would a detector change move a measurement? Table 5: a code change makes the table exist, not worth reading. `.dynsym`: a channel that reads nothing on this corpus (68 imports, none family-named). Ruling 72: the gap is Ghidra's function discovery, not the channel's logic; no code fix removes it. Cost side: a second freeze, a held-out rerun the timetable forbids, a fourth `tool_version`, and Table 7 reported against a detector altered after it saw 3.3.1. All three findings are one mistake — the freeze review walked the four code files, not the tables doc's cells against the results contract (2 Nov evening log §7) — and the asserts are doing, after the fact, the walk the freeze review should have done. The author withdrew the proposal: "This is a research project as well and this is research." Two report sentences come out of it: a limitations paragraph naming what the frozen detector does not recover (parameters, import names), and a Ghidra-completeness note naming the two places its call graph fell short of the file (rulings 57, 72).
- **The twin invariant was a design claim, tested over all sixty pairs for the first time on 3 Nov.** It held on fifty-nine. The sentence "invariant by construction" was true of the lookup and stronger than the evidence for the *D′* walk. §2.4.
- **Two document numbers corrected by the data:** `tool_version` (§2.6) and the placeholder count (§2.5). Neither is a data error.
- **A paste dropped assert 7** when assert 6 was replaced (3 Nov); caught on the next read, restored before the run. A reminder that a replaced block is diffed against the block it replaces, not only read.
- **`programs` was deleted with the flag lines it sat among** in `score_claim` (5 Nov); caught on read before the run (`NameError` on first call). Same reminder.
- **`import pdb` reached two review copies** and was removed before each commit; a debugger import in the committed script would draw the wrong question from a reader.
- **The map's first draft missed `FGint_RsaDecrypt`** (§2.10): written from the Table 1 note's memory of the rule file, not from the file. The rule, again: write the map against the 126 names, then check both directions.

## 8. Next — Window 7, two sittings

**Sitting 1 — finish the script** (the author writes; Claude describes inputs, outputs and rule; each stage ends on a logged number; guards, not prints; one-time tallies logged then deleted; every line commented):

1. **`map_findcrypt(reported)`** (ruling 62; §2.10). `FINDCRYPT_MAP` into the constants block as five `(re.compile(...), families)` pairs as tabled in §2.10. The function: for each name in a findcrypt row's `reported`, union the families of every matching pattern; a name matching nothing adds one to `dropped`. Returns `(families, dropped)`. Then **`score_findcrypt_row(fc_row, m)`** — no `is_programs` test (§2.2 step 3): a mapped family in truth → `tp`; not in truth and in `linked` → `incidental`; else `fp`; a truth family not fired → `fn`; `dropped` carried as a number. Index `fc_by_id`. Guard rows: `3.5.8-O2__rsa_sign_pss__C7` → {AES, SHA-2, DES, TDEA}, 9 dropped; `3.5.8-O2__rsa_sign_pss__C8` → same set, 8 dropped (the `OpenSSL_DSA` string rule reads `.symtab` and goes silent on strip); `3.5.8-O2__negative_nocrypto__C7` → {}, 1 dropped (`CRC32_poly_Constant`). One-time print, logged then deleted: every distinct name in `rule_counts` across the 120 rows with its families — the table that makes 9 / 8 / 1 explainable. One-time tally over the 120 rows (D): `tp 88` (11 per static configuration × 8), `incidental 360` (45 × 8), `fp 0`, `fn 64` (the RSA/ECC/DH truth pairs findcrypt has no rule for, 8 × 8), `dropped 960` ((9 × 14 + 1) × 4 + (8 × 14 + 1) × 4).
2. **`truth_any_qv(m)`** (ruling 61): True when the truth family set meets {RSA, ECC-P256, DH}. Guard: exactly eight programs true — `rsa_sign_pss`, `rsa_encrypt_oaep`, `rsa_keygen`, `ecdsa_sign`, `ecdh_agree`, `dh_agree`, `dhparam_gen`, `composite_tls`; the other seven false, the negative included. The own detector is scored against the full truth set, never this flag.
3. **`qed_outcome(row)`** (ruling 69): `trace` (`status == "ok"` and `qed_trace` non-empty), `no_trace` (`ok`, empty trace — phase 1 or 2, a measured zero), `crashed`, `not_attempted`. Guard over 240 rows: 64 / 176 / 0 / 0. The cell is trace-*present*, never which API, because QED's choice among equal-length paths is not reproducible.
4. **`denominator(split, config, family)`**: non-probe manifest rows in that split and configuration whose truth contains the family — derived, never typed. Guard, any dev configuration: SHA-2 6, RSA 3, ECC-P256 3, AES 3, DH 2, DES 1, TDEA 1; total 19; QV (`truth_any_qv`) 8.
5. **Tables, in order, each checked against a logged number before the next:** Table 1 (Ours `tp` pairs / 19 per configuration — §2.9 says 19/19 on all twelve; QED trace-present / 8 — 8/8 on the six dynamic, 0/8 on the six static, the phase-2 `qed_apis` count beside; findcrypt static only, 11/19 everywhere, `—` on dynamic). Table 2 (family × C1–C12, `n/d`; columns sum to Table 1's `n`; by §2.9 every cell is full — the sentence for v23 (e)). Table 3a (FP and precision per tool per configuration; findcrypt negative `0 FP (1 dropped)` on all eight static negative rows, OpenSSL rows 9 / 8 dropped; QED FP = a trace on a `truth_any_qv`-false binary, 0; own 0; probe rows excluded). Table 3b (mean incidentals per binary over the **fourteen** OpenSSL programs, static configurations; findcrypt 45 / 14 = 3.21 everywhere; own from `score_row`'s `incidental` lists — 632 over the 240 gives the dev/held-out split to be computed). Table 4 (signal × family over `tp` claims, fraction carrying each prefix; collapsed by configuration class as a second table; the two probe rows as `n/d (twin n/d)` against dev C3 — probe FID 0 everywhere, probe constants on AES, SHA-2, TDEA and silent on RSA; `function_id:` never on a dynamic row; `banner:` on every OpenSSL row; **no `.dynsym` row**). Table 7 (C1, C5, C7, C8 × three tools over the held-out split; Ours C1/C5 equal Table 1's, printed; QED 8/8 dynamic, 0/8 static; findcrypt 11/19; the FID transfer figures of the 2 Nov log §2.6 — RSA 70, ECC-P256 82, DH 69, AES 80, SHA-2 91, DES/TDEA 77 %, 78.7 % overall on C7, within two points on C8 — recomputed from the rows). Table 8 (Ours: median `wall_s` by linkage over the dev split, peak = max `peak_rss_mb`; QED phases 1–2 and phase 3 split on `qed_phase`, peak from `peak_rss_mb_phase<n>`, phase-3 static `—`, peak 201 MB; findcrypt static only; **one open choice, decide and write beside the table:** whether the two baseline lines are over the dev split or all 240 rows — the doc fixes the dev split for the Ours line only).
6. **Output and close:** first line of `results/tables.md` = the script's own commit (`git rev-parse --short HEAD`, `-dirty` when anything other than `results/results.jsonl` is modified or untracked) and the results counts; every cell `n/d`; means to two decimals; every list sorted before use; run twice, `diff` empty; read as a reader would; rewrite the docstring; commit script and file together — `analysis: tables.py -- twelve asserts, scoring by rulings 61-72, Tables 1-4, 7, 8 from the two JSONL files; results/tables.md generated at <results commit>`. Closes the three Window 7 boxes.

**Things that bite, carried forward:** `linked_not_reachable` is `None` on dynamic rows and `[]` on the negative's static rows — both mean nothing linked. Probe rows are out of everything but Table 4's two probe rows; filter once. The negative is out of Table 3b's mean (14) but in Table 3a and every count. `grep -c` exits 1 on zero; `git diff --stat`, not a regex, counts changed lines. QED rows carry `peak_rss_mb_phase<n>`, no plain `peak_rss_mb`; `qed_trace` is a list of `[file, symbol]` pairs. `truth` is dicts, `linked_not_reachable` is strings. A set is never iterated unsorted on the way to output.

**Sitting 2 — close-out**, unchanged from the 2 Nov evening log §8: the closing log (the full receipt; each table's check number beside the log number it matched; the 24-line host tally; the commit list); tables doc v23 (§5); the timetable moves Window 7 to the appendix in that log's commit (6(i)) with footnote 6(h)'s sixth name; **snapshot 10, once** — the 60 held-out projects, the `fde7b99` fix, both drivers' staging outputs, `results/tables.md`; sha256 in the log.

**Hand-off sentences for Window 8**, added to the 2 Nov evening log's list: the own detector's recall is 19/19 on every configuration including held-out C7/C8 with zero false positives over 240 rows, and the reason is that `banner` + `reachability` carry every family on every row — Function ID's level-fragility (7 % across levels) and its 70–91 % version transfer are measured in Table 4 and never cost a cell; the twin invariant held on 59 of 60 pairs and the exception is a Ghidra function-discovery gap one step inside *D′* (ruling 72), the second such gap after the dispatch-pointer skip (ruling 57); 3.3.1's DRBG set-up names the default digest where 3.5.8's does not (`ossl_rand_crng_ctx_new`), a library-version difference visible only through the host tally; the proposal to unfreeze was made and withdrawn on the record (§7).

## 9. Commit list for this hand-off

1. `a08b9af`, `89c955b`, `be1ef55` — the script (§4). **`git push`** — `be1ef55` is local only; `git log -1 --oneline` should then show `HEAD -> master, origin/master` together.
2. `docs: 3-5 Nov log -- analysis script: loader, twelve asserts (ruling 72: one known twin exception), is_programs and score_claim/score_row with guards; totals over 240 rows tp 304 fp 0 fn 0; tool_version e3abb98 not 6c923d1; fourteen placeholders not one; findcrypt map checked against the 126 rule names; 15 open` — this file.
3. `git push`.

Before each commit: `git status --short` before and after staging (only the files named; `test/` ignored); `git grep --cached -n -E '/home/[A-Za-z]'` → the two accepted lines only; `git ls-files -s` → `100644` on every file but the six scripts; `grep -c $'\r'` on any file that crossed from Windows (6(o)) — as its own line; `git log -1 --oneline` after.

**Scratch at hand-off:** nothing new under `test/`; nothing under `$HOME/cs6727-scratch/` changed. `findcrypt3.rules` read, not modified; its hash still `65c2315c…`.
