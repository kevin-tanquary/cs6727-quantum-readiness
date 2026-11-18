# CS 6727 Progress Log — 17 November 2026 (Window 8 begun: the six 12 Nov decisions ruled, rulings 73–75; `results/tables.md` regenerated at `32253f7` by `tables.py` `ebfd335` — `0/0` cells, Table 8 labels, columns padded, no number moved; tables doc v24 `6fb3e44`; the v23 findcrypt sentence withdrawn; detector named Ithildin; no box closed; 12 open)

Covers one sitting — Tue 17 Nov 22:23 – Wed 18 Nov ~01:00 — continuing from the 12 Nov log's resume line ("Begin Window 8: the final report"); written up at the sitting's close. **The sitting's rule for code and documents, stated at its start:** Claude drafts; the author places, runs and commits; each step is checked against a logged or pre-stated number before the next. The edits to `analysis/tables.py`, the tables doc v24, the timetable edits and this log were drafted by Claude as files and placed by the author. Every new line of code carries a short comment; every new function a docstring. **Kali activity:** `python3 analysis/tables.py`, `git` throughout, one read-only `python3` look at `corpus/manifest.jsonl` and `results/results.jsonl` (§2.1), one `grep` over the pinned findcrypt rule file (§2.2); no `apt`, no `pip`, no Ghidra, no QED run. No snapshot (one per window, at its close). **No box closed; 12 open.** **Provenance:** every number here is pasted terminal output (T) unless marked otherwise. Prepared with Claude (Anthropic).

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (D) = derived from (T) numbers. (V) = web-verified by Claude in the sitting. (sbx) = computed in Claude's sandbox from files the author uploaded. **[rec → accepted]** / **[rec → revised]** = ruled on in the chat.

**To resume in a new chat:** upload this log, the repo copies of `CS6727_Timetable.md` (this log's commit), `docs/CS6727_QuantumReadiness_Empty_Results_Tables.md` (v24, `6fb3e44`) and `results/tables.md` (`32253f7`), and for the next work `setup.sh`, `versions.txt`, `requirements.txt`, `qed-requirements.txt`, `corpus/FREEZE.md`, `docs/DETECTOR_FREEZE.md` and `.gitignore`. Then state **"Continue Window 8: the QED install script and the clean-image rebuild"** (§8). `analysis/tables.py` only if a table is to change.

---

## 0. What the sitting was

The first Window 8 sitting did the four small items the 12 Nov log §8 left, and settled three naming questions before any report text is written.

The six decisions built into the tables on 12 Nov without a ruling were ruled on, one at a time. Four stand; two were changed in form. The changes, with a rename and the author's two proposals — `0/0` for an empty count, and padded columns — went into `analysis/tables.py` as one batch, and `results/tables.md` was regenerated once. **No number in any table moved.** Ten cells changed text, three row labels changed, and 95 table rows were padded.

One sentence added to the tables doc in v23 was found to be wrong and is withdrawn in v24 (§2.2). The detector has a name, Ithildin. The report will use the repo's table numbers.

## 1. Rulings 73–75, and the decisions of the sitting

The 12 Nov log §1 items 1–6, in order:

| # | 12 Nov decision | Outcome |
|---|---|---|
| 1 | Table 3a: findcrypt's dropped count in its own column | **Stands**, on a condition the author set: the report explains the table's numbers — what `11/11` is beside Table 1's `11/19`, and what "dropped" counts. Timetable evaluation box extended |
| 2 | Table 8: two Ours lines | **Stands** |
| 3 | Table 8: QED and findcrypt lines over the development split | **Revised — ruling 73** |
| 4 | `cell(n, d)` stops on a zero denominator; the legitimate zeros write the dash themselves | **Stands, with ruling 74** |
| 5 | A legend under each generated table | **Stands**; two legends gain a sentence on `0/0` |
| 6 | Version transfer generated as distinct Function ID names | **Stands** |

**Ruling 73 — Table 8's QED and findcrypt rows name their split. [rec → accepted]** The first Ours line is over the held-out split and every other line over the development split. The numbers stay; the three row labels gain "development split". Computing those lines over both splits was the alternative and was declined: the medians would barely move and a checked table would reopen.

**Ruling 74 — `0/0` where both numbers are zero. The author's proposal.** In Table 3a the dash meant two things: not run (findcrypt on dynamic rows) and ran with nothing to judge (QED on static rows). `0/0` takes the second meaning. One rule for every generated table: `—` = not run, or in Table 8 no such row; `0/0` = measured, nothing to count. Written by a routine of its own, `empty_cell`, which stops unless both numbers are zero; `cell` still stops on a zero denominator. Confirmed on the data before it was built (§2.1). Table 8's dashes stay — a median of no rows is not a fraction.

**Ruling 75 — table columns padded. The author's proposal.** Every generated table's cells are padded to the column's widest, in one pass before the file is written. Rendered output is unchanged; the raw file lines up. A guard proves the padding changed spacing and the separator's dashes and nothing else.

Decided without a ruling number:

| Decision | Where |
|---|---|
| `dev_twin_of_probe` renamed `dev_row_like` (12 Nov log §8 item 3), in the same batch | `ebfd335` |
| The detector is named **Ithildin**. The generated tables keep "Ours"; the repository keeps its name | tables doc v24, Table 1 note; §7 |
| One table-numbering scheme: the repo's. The report uses 1, 2, 3a, 3b, 4, 7 and 8 **[rec → accepted]** | tables doc v24, Table 5 note; §7 |
| The two split definitions and the use of "sealed" | §7 |
| Four additions to the timetable | §5 |

## 2. The sitting's measurements and checks

### 2.0 Pre-flight (T; 22:41)

`git log -1 --oneline` → `0af87e3 (HEAD -> master, origin/master, origin/HEAD)` — the 12 Nov log, pushed; so the 12 Nov hand-off landed. Tree clean before the run; `pgrep -f ghidra` empty; the eight `100755` scripts and no other. The receipt was the 12 Nov log §3's line for line, ending

```
wrote results/tables.md: 143 lines; Generated by analysis/tables.py at git:0af87e3; results/results.jsonl: 605 rows = 245 ours + 120 findcrypt-yara + 240 qed.
```

**The run left `results/tables.md` modified.** The file's first line names the commit the tree is at, so a run on `0af87e3` rewrote `git:e8318e3` as `git:0af87e3` and nothing else:

```
-Generated by analysis/tables.py at git:e8318e3; results/results.jsonl: 605 rows = 245 ours + 120 findcrypt-yara + 240 qed.
+Generated by analysis/tables.py at git:0af87e3; results/results.jsonl: 605 rows = 245 ours + 120 findcrypt-yara + 240 qed.
```

`git restore results/tables.md`; `git status --short` empty. A pre-flight run on any commit after the generating one does this; the rule is now timetable footnote 6(q).

### 2.1 The two zero-denominator cells are 0/0 (T; 23:28)

A one-time read-only look, before ruling 74 was built:

```
tools: {'ours': 245, 'findcrypt-yara': 120, 'qed': 240}
QED static rows: 120 | with a trace: 0
probe rows: 5 | truth families: {'AES': 2, 'RSA': 2, 'SHA-2': 1, 'TDEA': 1}
```

No static QED row carries a trace, so QED's true positives and false positives there are both zero: precision is 0 over 0. No probe binary has ECC-P256 or DH in truth, so those two families have no true-positive claim on the probe rows: 0 over 0. The 120 is both splits; Table 3a's six cells cover the 90 development rows.

### 2.2 The findcrypt AES rules, read from the rule file (T; 23:56)

The tables doc v23 §3.3 said that on the corpus's static rows "the two word-table rules `RijnDael_AES_LONG` and `RijnDael_AES_LONG_inv` also fire" and that which member carries the word tables "is not established here". Read against the 1 Oct log §2.1 and §6, and then against the pinned rule file (`044644b`):

```
1059:rule RijnDael_AES_CHAR
1065-           $c0 = { 63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76 CA 82 C9 7D FA 59 47 F0 AD D4 A2 AF 9C A4 72 C0 }
1067-           $c0
1082:rule RijnDael_AES_LONG
1088-           $c0 = { 63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76 CA 82 C9 7D FA 59 47 F0 AD D4 A2 AF 9C A4 72 C0 }
1090-           $c0
1093:rule RijnDael_AES_LONG_inv
1099-           $c0 = { 52 09 6A D5 30 36 A5 38 BF 40 A3 9E 81 F3 D7 FB 7C E3 39 82 9B 2F FF 87 34 8E 43 44 C4 DE E9 CB }
1101-           $c0
```

`RijnDael_AES_CHAR` and `RijnDael_AES_LONG` are one rule under two names: the same forward S-box bytes, the same condition. `RijnDael_AES_LONG_inv` is the inverse S-box. Neither `_LONG` rule is a word-table rule. The same three rules fired on the step 4B assembly build on 1 Oct (4 / 4 / 4), so the corpus rows show nothing the 4B pair did not, and v11's "only through the S-boxes" stands. **The v23 qualification is withdrawn (v24); no cell moves.** This also closes the 1 Oct log §6 entry that the `_CHAR` / `_LONG` comparison was "not checked".

### 2.3 The script batch, tested on the uncommitted tree (T; 00:38)

Stated before the run: `git diff --shortstat` of 73 insertions and 18 deletions; every guard line unchanged; one new line `ok: align 10 tables; 95 rows padded; text unchanged`; 143 lines; and a file, built in Claude's sandbox from the committed `results/tables.md` with the batch's text changes applied (sbx), that the generated file must equal from its second line on.

```
0
 1 file changed, 73 insertions(+), 18 deletions(-)
ok: table7_fid           RSA 250/350; ECC-P256 351/427; DH 120/175; AES 233/293; SHA-2 85/94; DES 86/111; TDEA 86/111 on C7
ok: table8               rows ours 60 held-out + 180 dev / QED early 132 / QED phase 3 48 / findcrypt 90; phase-3 peak 201 MB over 64 traced rows
ok: align                10 tables; 95 rows padded; text unchanged
wrote results/tables.md: 143 lines; Generated by analysis/tables.py at git:0af87e3-dirty; results/results.jsonl: 605 rows = 245 ours + 120 findcrypt-yara + 240 qed.
```

The `0` is the CRLF count. The comparison command as given carried a placeholder the shell read as a redirection, so `diff` printed the generated file whole; Claude compared that pasted output with the pre-stated file: 142 of 142 lines identical (sbx, on (T) output). §6.

### 2.4 Script committed, two runs on the clean tree (T; 00:40; `ebfd335`)

Before staging ` M analysis/tables.py` and ` M results/tables.md`; staged, the script alone. `git grep --cached -n -E '/home/[A-Za-z]'` → two lines, `docs/CS6727_Progress_Log_2026-09-09.md:26` and `step4b/qed-smoke/qed_smoke.log:100` (§6). The eight scripts and no other.

```
ok: align                10 tables; 95 rows padded; text unchanged
wrote results/tables.md: 143 lines; Generated by analysis/tables.py at git:ebfd335; results/results.jsonl: 605 rows = 245 ours + 120 findcrypt-yara + 240 qed.
wrote results/tables.md: 143 lines; Generated by analysis/tables.py at git:ebfd335; results/results.jsonl: 605 rows = 245 ours + 120 findcrypt-yara + 240 qed.
IDENTICAL
```

Two runs on one tree, `diff` empty; the first line names a clean commit.

### 2.5 Output committed (T; 00:41; `32253f7`)

Stated before the commit: the file's sha256 with `git:ebfd335` on its first line (sbx), and a commit of 98 insertions and 98 deletions — 95 table rows, the first line, two legends.

```
a069c947c542d55f699844ebfab4387f39e749076c2d51a83967c19f423e93f4  results/tables.md
100644 99e3e678b0ebc612c4937cebe04923b93c0cd6bc 0       results/tables.md
 1 file changed, 98 insertions(+), 98 deletions(-)
```

The hash is the pre-stated one, so the whole committed file, first line included, is the file predicted.

### 2.6 Tables doc v24 (T; 00:51; `6fb3e44`)

Stated before: 28 insertions and 13 deletions. The commit: `1 file changed, 28 insertions(+), 13 deletions(-)`, blob `778563ae6d65a03c6135284c60dd214b344ca81a`, mode `100644`. The CRLF count and the sha256 asked for before the commit were not pasted; the blob id equals `git hash-object` of Claude's draft (sbx), which settles both. The same holds for the script (`4928f467…`) and the output (`99e3e678…`). `git status --short` after the commit printed nothing (the author's statement).

## 3. What changed in `analysis/tables.py` (`ebfd335`; about 1,185 lines (D))

| Change | Where |
|---|---|
| `empty_cell(n, d)`: writes `0/0`, stops unless both numbers are zero | new, after `cell` |
| `0/0` at the three places a table can meet an empty count | `precision_cell` (Table 3a); `signal_cells` (Table 4, parts 1 and 2); the probe loop (Table 4, part 3) |
| Legends say what `0/0` means | Table 3a; the probe rows |
| Three row labels name the development split | Table 8 |
| `dev_twin_of_probe` → `dev_row_like`, docstring corrected | definition and two calls |
| `align_tables`, `squash`, and the `align` guard | new section before the output |

The third `0/0` site, `signal_cells`, does not fire on the committed data — every column of Table 4's first two parts has true positives — and the legend under that part is unchanged, since it would describe a mark the reader cannot see. No scoring function, assert or existing guard changed. The receipt is the 12 Nov log §3's with one line added before the `wrote` line and the new hash in it.

**What a reader of `results/tables.md` sees changed:** Table 3a, QED on the six static configurations, `0 (—)` → `0 (0/0)`; the probe rows, ECC and DH, `—` → `0/0 (twin 0/0)`; Table 8, `QED (phases 1–2) — development split`, `QED (phase 3, angr) — development split`, `findcrypt-yara — development split`; every table padded.

## 4. The commits

Three before this file, all on `master`, pushed with it (§9).

| Commit | What |
|---|---|
| `ebfd335` | `analysis/tables.py` — the batch of §3 |
| `32253f7` | `results/tables.md`, generated at `ebfd335` |
| `6fb3e44` | tables doc v24 |

No results row, no manifest change, no detector change.

## 5. Tables doc v24 (`6fb3e44`) and the timetable (this log's commit)

**Tables doc v24.** One file, 28 insertions and 13 deletions, fifteen anchored edits: the version entry; §3.3's v23 qualification replaced; "Ours" is Ithildin (Table 1 note); the `0/0` rule (Table 3a note); the probe skeleton cells, legend and paragraph (Table 4); the report uses the doc's numbers (Table 5 note); three row labels and a sentence (Table 8); the two hashes, the routine, the padding and the rename (§9); a v24 group of eight rows (§10). No table shape, scoring rule or number changes.

**Timetable.** No box ticked. The header date; three boxes extended or corrected; one footnote rule added:

1. *Related work box, extended:* a paragraph on commercial platforms, Binarly first, and the pinned claim sentence checked against it (§7).
2. *Evaluation chapter box, extended:* Table 3a's numbers explained in plain words — the condition on decision 1.
3. *Make-public box, corrected:* the accepted `/home/` lines are two, and each carries the user name (§6).
4. *Footnote 6(q), new:* restore `results/tables.md` after a pre-flight run (§2.0).

**12 open**, all in Window 8.

## 6. Incidents and corrections

- **Tables doc v23 §3.3, "the two word-table rules … also fire".** Wrong; withdrawn in v24 (§2.2). The v23 sentence was drafted by Claude on 12–13 Nov from the rule tally's names, without the rule bodies; the 1 Oct log already held them.
- **12 Nov log §1 item 4, "the two legitimate zeros".** The script had three places that wrote a dash on a zero denominator, not two: `precision_cell`, the probe loop, and `signal_cells`. The third never fires on the committed data. All three now go through `empty_cell`.
- **Timetable make-public box, "the accepted `qed_smoke.log` line".** The accepted lines are two (§2.4); every log since 1 Oct has said "the two accepted lines" without naming them. The second is the 9 Sept log line that states the rule. Each carries the user name in a home path — a decision for the make-public step, now in the box.
- **A pre-flight run dirties the tree.** §2.0. The 12 Nov log's pre-flight did not meet it because its run was made before `results/tables.md` existed.
- **Claude said the pre-flight run would "rewrite the same content".** It rewrites the first line. Said before the run, corrected on its output.
- **Claude's comparison command carried a placeholder in angle brackets,** which the shell read as an input redirection; the `diff` compared the generated file with nothing. The comparison was made from the pasted output instead (§2.3). The two later comparisons used a hash and needed no path.
- **Claude listed a legend edit under Table 4's first part and did not make it.** Stated when the draft was handed over, with the reason (§3); open to the author (§8).
- **Three check outputs were not pasted** (§2.6). The blob ids cover them.
- **Claude raised the Binarly page from a search made for another purpose** (the name check), and first reported it from a search excerpt; the comparison in §7 rests on a tool summary of the page, which is why §7 asks for a full read.
- **The rule for code.** Stated in the header; repeated here because the AI-assistance disclosure for the reporting period rests on it: the script batch of `ebfd335`, the tables doc v24 edits, the timetable edits and this log were written by Claude and placed, run and committed by the author. The `0/0` cell and the padded columns were the author's ideas; the split of decision 3 into "labels only" was Claude's recommendation.

## 7. Window 8 boxes worked on without closing

**Tool name — chosen, not yet applied.** Ithildin. The tables doc carries it from v24; the report and the README do not exist in that form yet. (V) An unrelated tool has the name: a semantic analyser for EVM bytecode built on Mythril, published on PyPI as `ithildin`; nothing of the name was found in binary analysis or cryptography detection in the two searches made. A clause at first use in the report can say so. The box closes on a search of the report, the README and the tables doc.

**One table-numbering scheme — decided, not yet applied.** The repo's: 1, 2, 3a, 3b, 4, 7 and 8. Table 6 (primitive availability) is left out of the report with a one-sentence pointer to the tables doc. Sub-tables are named as parts of their parent: Table 4 (by class), Table 4 (probe rows), Table 7 (Function ID names). One sentence at the opening of the evaluation chapter says why there is no Table 5 or 6. The box closes on the report's captions.

**Split terms — written, not yet applied.** For first use in the report, word for word:

> **Development split.** The 180 binaries built against OpenSSL 3.5 (version 3.5.8): fifteen programs in each of twelve build configurations. The detector was built and tuned on these.
>
> **Held-out split.** The 60 binaries built against OpenSSL 3.3.1: the same fifteen programs in four build configurations. They were not analysed until the detector was frozen, and were then run once.

"Sealed" is the mechanism verb only: the held-out files were sealed — directory permissions, and the harness's refusal — until the detector freeze. The split is always "held-out". The box closes on a search of the report.

**Related work — one finding.** (V) Binarly's documentation for its Transparency Platform (`docs.binarly.io/resource-center/cryptographic-detection`, fetched 18 Nov; Claude worked from its fetch tool's summary of the page and from search excerpts, not from the full text) describes static detection of cryptography in native binaries: algorithm constants matched in code and data, cross-references followed, partial emulation for some indirect calls; no reliance on symbols; stripped binaries supported; a reachability field on findings; a CBOM and a PQC compliance report. Its algorithm list includes AES, DES, SHA-2, RSA and the post-quantum schemes; Diffie-Hellman and general ECC are not on that page's list of native algorithm classes, which is a statement about the page, not the product. The page gives no accuracy figure. The product is commercial and was not run. What this project has beside it: an open detector, and a measured result on a corpus with ground truth — recall per configuration, the incidental category counted, the version and level behaviour of function fingerprinting. Consequence: the pinned claim sentence's "binaries that existing tools cannot process" was written against QED and the open rule sets and is too broad against this; "existing open tools", or "no published, measured detector", would hold. The page is to be read in full by the author before the paragraph is written. Timetable box extended.

**Evaluation chapter — one condition.** Table 3a's numbers explained (§1 item 1): `11/11` is findcrypt's precision — eleven scored claims, all correct, the four families it can see being AES 3, SHA-2 6, DES 1 and TDEA 1 per configuration; `11/19` in Table 1 is its recall over the nineteen pairs; "dropped" is its labels outside the seven families, 14 × 9 + 1 = 127 on an unstripped static configuration and 14 × 8 + 1 = 113 on a stripped one.

## 8. Next

Twelve boxes, all in `docs/CS6727_Timetable.md`. Suggested order: the two reproducibility boxes, then the report.

**Open from this sitting, for the next:**

1. **The QED install script and the clean-image rebuild.** Before the rebuild is started, four things are decided and written down: what "clean image" means; what the repo does not hold and how each item reaches the clean image — the binaries under `corpus/bin/`, the three FIDBs, the two rule-set clones, QED, Ghidra, and the five library builds if they are ignored — rebuilt from source or copied and checked by hash; how many rows are re-analysed; and that the re-analysis writes to a scratch results file and is compared on `detected` only. A rebuilt library or FIDB may not come out byte-identical, and the generator's own hash check would then refuse to run.
2. **`test/manifest_check.py`** — whether it is promoted into `corpus/` for the rebuild (1 Oct freeze log §7 item 5, still open).
3. **The author-e-mail rewrite changes every commit hash.** The logs, the tables doc, the timetable, the first line of `results/tables.md` and every `tool_version` cite hashes that will not exist afterwards. How that is handled is decided before the rewrite; the 19–20 Oct log §4 is read first.
4. **The report's template, required sections, length and due date,** and the course's form for the AI-assistance disclosure — not in any file read this sitting.
5. **The legend under Table 4's first part** — whether it also explains `0/0` (§3).

**Hand-off sentences for the report**, added to the earlier logs' lists:

- "Ours" in every table is Ithildin.
- The tables run 1, 2, 3a, 3b, 4, 7, 8: Table 5 (parameter recovery) was retired and Table 6 (primitive availability) is in the tables doc; the numbering was kept so the repository's records still match.
- In the generated tables `—` means not run and `0/0` means measured with nothing to count.
- findcrypt sees AES in a stock OpenSSL build only through the S-boxes; two of its three firing AES rules are one rule under two names.

## 9. Commit list for this hand-off

1. The three commits of §4, local.
2. `docs: 17 Nov log -- Window 8 begun: the six 12 Nov decisions ruled, rulings 73-75; results/tables.md 32253f7 by tables.py ebfd335 (0/0 cells, Table 8 labels, columns padded; no number moved); tables doc v24 6fb3e44; v23 findcrypt sentence withdrawn; detector named Ithildin; timetable: three boxes extended, footnote 6(q); no box closed; 12 open` — this file and `docs/CS6727_Timetable.md`, one commit.
3. **`git push`** — `git log -1 --oneline` should then show `HEAD -> master, origin/master` together.

Before the commit: `git status --short` before and after staging (these two files only); `grep -c $'\r'` on each (6(o)); `git grep --cached -n -E '/home/[A-Za-z]'` → the two accepted lines only; `git ls-files -s | grep -v 100644` → the eight scripts of footnote 6(h) and no other; `git log -1 --oneline` after. Then the Windows-side copies of the timetable, the tables doc and this log are synced (6(a)).

**Scratch at hand-off:** none. `/tmp/tables_run1.md` removed. Nothing new under `test/`; nothing under `$HOME/cs6727-scratch/` changed.
