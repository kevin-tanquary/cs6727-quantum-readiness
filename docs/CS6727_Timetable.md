# CS 6727 Quantum Readiness — Project Timetable

**As of Saturday 26 September 2026.** Compiled from the 27 Aug tables doc (v4), the 4B prep doc, and the progress logs from 29 Aug onward. Change history: `git log --follow docs/CS6727_Timetable.md` — each commit's progress log is cited in the box it changed; the per-edit header entries kept up to `ab60368` are preserved in `docs/CS6727_Timetable_Closed.md` §A (footnote 6(i)). Dates in **bold** are hard; others are targets.

**Exit criteria (MOPs).** Each window closes when every box in its criteria list is checked. "MOP" is used in the systems-engineering sense — *measure of performance*: a binary, task-level completion test, verifiable by a third party from the repo, the log, or the filesystem without asking. (The results tables are the project's measures of *effectiveness*.) Reading criteria follow the same rule: a read closes when its extraction is recorded in the log or a committed notes file, not when the PDF is merely opened. Sequencing rules that constrain a window without being completable tasks appear as footnotes. Update checkboxes here as they close; the progress log records the evidence.

**This file and the progress log.** There is no separate open-items list. Each progress log states which boxes here it closed, with the evidence, and which it worked on without closing. Work discovered mid-window is added here as a new box in the window it belongs to, in the same commit as the log that discovered it; a rule that constrains work without being a task goes into footnote 6. A box is retired only by a correction entry in a log naming the superseding record.

---

## Windows 0–2 — closed

Full criteria, ticks and evidence notes in `docs/CS6727_Timetable_Closed.md` §B, text as of `ab60368` (footnote 6(i)).

- **Window 0 — Proposal.** Closed 1 Sept 2026; five boxes.
- **Window 1 — Step 4B.** Closed 6 Sept 2026; seven boxes, four carried into Window 2 and closed there (5 Sept Addendum 2 §6; 8–9, 11 and 17 Sept logs).
- **Window 2 — Frozen corpus library builds.** Closed 15 Sept 2026, two days late on the builds; twelve boxes, three carried into Window 3 (15 Sept log) — Table 6's 3.3.1 column closed 15 Sept; the two still open are re-listed in Window 3 below.

## Window 3 — Generator (week of 14 Sept)

The 15 corpus programs, config-driven, with manifest and annotations.

**Exit criteria:**
- [x] Tables doc v5 committed before the first corpus binary: §3.1 five builds; §3.3, §8, §10 decision 9 resolved as the subset probe (v4 premise inverted per the 1 Sept Q1 result); §4.2 both Table 6 columns; §9 schema carries `prog_opt`, `lib_opt`, `probe`, `library_build_id` as the build id, `image_base` noted as pending — *15 Sept, commit `f855dc5`*
- [x] Tables doc v6: §4.1 future work paragraph corrected for Kestrel; §10 v6 row - *17 Sept, commit `063f1d4`*
- [x] Tables doc v7: §9 `image_base` and `config` fields added; `prog_opt`/`lib_opt` and label bullets rewritten; §10 v7 rows — *18 Sept, commit `7945efd`*
- [x] Tables doc v8: §3.3 probe subset named (five programs, unstripped, C3) with per-family pre-registered result and the dev-split C3 pairing; §5 and §9 probe rows in `manifest.jsonl` under `probe: true`, separate-manifest clause removed, count assertions; §9 `binary_id` uniqueness constraint; §10 v8 rows — *18 Sept (second edit), commit `3718b24`*
- [x] Tables doc v9: §4 and Table 2 denominators corrected (RSA 5 → 3, ECC 4 → 3); Table 5 TDEA row marked single-valued, RSA 3072 rationale; §9 `binary_id` format fixed, `roles` vocabulary, writer rules 1–11, `corpus/generator.toml` named as the config file; §10 v9 rows — *18 Sept (third edit), commit `f1332fb`*
- [x] Tables doc v10: §3.2 "static" defined as static `libcrypto.a` with dynamic libc; §4 programs hand-written to the spec, not ported from `demos/`; §4.2 Table 6 DES note verified; §9 `functional_check` made mechanical (exit 0 + exact PASS line), writer rule 12 (PASS-line params vs config), config-file bullet records the `[linkage.static]` change; §10 v10 rows — *21 Sept, commit `814b5d1`*
- [x] Static-PIE decision recorded before the first corpus binary: generator passes `-no-pie`, **or** the manifest carries an `image_base` field; the `0x100000` rebase documented wherever `nm` addresses meet Ghidra addresses (Q1's link command yields `DYN`, 11 Sept log §1.2) — *18 Sept: keep PIE, `image_base` chosen; measured `0x100000` on `aes_331` (static, `DYN`, linked base `0x0`; `main` `0x6e020` → `0x16e020`), 18 Sept log §1; schema in tables doc v7 §9. The "documented at each meeting point" clause is harness/detector work and is now the Window 6 rebase box*
- [ ] Manifest schema carries `prog_opt`, `lib_opt` and `config` as separate fields (3.3.1 C1 rows are program -O0 / library -O2; 3.5 C1 rows are both -O0; the label is written from the generator config, not derived — held-out C1 and C5 differ only in `prog_opt`) — *contract in tables doc v7 §9; the config rows exist in `corpus/generator.toml` (`10a124b`, 18 Sept log §11.4) with the held-out C1 row commented as the labelled exception; closes on the generator's first manifest row, pasted into the log; the first held-out C1 row is pasted when built (Window 5) as confirmation of the divergence*
- [x] `no-asm` probe subset in the committed generator config: five rows — `aes128_cbc`, `aes256_gcm`, `rsa_keygen`, `rsa_sign_pss`, `tdes_cbc` — each static, unstripped, program and library at -O0 against `corpus/lib/openssl-3.5.8-O0-noasm` (`library_build_id: 3.5.8-O0-noasm`, `config: C3`, `asm: false`, `probe: true`, `split: dev`); rows carried in `manifest.jsonl` under the `probe` flag, no separate manifest, so the 240 `probe: false` count is untouched — *decided 18 Sept (program set, unstripped, flag route; tables doc v8 §3.3, §9; 18 Sept log §10); closed 18 Sept (third edit): the five rows are the `probes` array of `corpus/generator.toml`, commit `10a124b` (18 Sept log §11.5); `asm`, `lib_opt`, `lto`, `library_version` come from the `[builds]` lookup, `probe = true` from membership in the array*
- [x] 15/15 program sources committed, each with truth set in the config file — *truth-set half done 18 Sept (third edit): 15 `[[programs]]` entries in `corpus/generator.toml` with family, role and parameters (18 Sept log §11.6, §11.8). Sources: 14 written by hand to `corpus/programs/CS6727_Program_Sources_Spec.md` (first committed `f89f05a`, 21 Sept log §3), not ported from `demos/`; per-program dates, commits and pasted output are in the spec header and the per-day logs (the list as it stood at `ab60368` is in `docs/CS6727_Timetable_Closed.md` §C). Closed 26 Sept: `negative_nocrypto` (T) against `3.5.8-O2` — drafted by Claude at the author's request (the one exception to the hand-written convention; a program with no OpenSSL and no template), pinned constant `0x3abfcba18e3299ed` reproduced on Kali, five passes, 1 ms, all eight `nm` prefix counts 0, map with zero `libcrypto.a(` members (26 Sept log §3; spec `f3e8655` row and §3.14)*
- [x] Three spec rulings recorded in the log before their programs are written (spec §3.1–3.3): `dhparam_gen` — default safe-prime paramgen (tens of seconds to minutes per run, ×16) with a generator timeout, **or** `DH_PARAMGEN_TYPE_FIPS_186_4`; `composite_tls` — libcrypto-only composition (ECDH → SHA-256 → AES-128-GCM + ECDSA) as specified, **or** a libssl handshake with `libssl` added to `[linkage]`; `negative_nocrypto` — CRC32 table as a deliberate tempter in or out — *§3.1 ruled 25 Sept: FIPS 186-4 on the `DHX` key type, no generator timeout; the option list had missed that `fips186_4` is DHX-only and that the method hashes its seed (treated like the DRBG, truth row unchanged); sbx safe-prime timing 0.7–59 s over 21 runs vs 0.17–0.65 s (spec §3.1; 25 Sept log §1). §3.2 ruled 25 Sept (second sitting): libcrypto-only as specified — a libssl handshake would put `libssl` into `[linkage]` for one program, need a second archive hash per tree, and (on 3.5.8) reach a hybrid ML-KEM key share and `TLS_AES_256_GCM_SHA384` by default unless pinned, with 3.3.1's defaults differing; the composite is three committed blocks plus a second `EVP_MD_CTX` for the verify (spec §3.2, §3.9; 25 Sept second-sitting log §1). §3.3 ruled 26 Sept: CRC32 **in**, as a literal table with a runtime-rebuild check — (V) `findcrypt3.rules` has three CRC32 rules and none for FNV, the LCG or a generic permutation, so without it the negative fires nothing in the baseline; the tempter's Table 3a value depends on an out-of-vocabulary scoring rule, now a Window 7 box (spec §3.3; 26 Sept log §1)*
- [ ] Generator handles the library-free program: map extraction accepts zero `libcrypto.a(` members (the `negative_nocrypto` static rows get `linked_not_reachable: []`, not an error), and no dynamic-row check requires `NEEDED libcrypto.so.3` (its dynamic rows have only `libc.so.6` — `--as-needed` is in Kali's default link spec, T 26 Sept); both exercised on the negative's C1 and C3 rows in the first end-to-end run — *discovered 25–26 Sept: an unreferenced archive contributes nothing, and a `printf`-only program plus one `OPENSSL_version_major()` call goes from 16 KB to 5 MB with the full provider (spec §3.14; 26 Sept log §2). Corrects the 25 Sept second-sitting log §6 item 1*
- [ ] Signature data file committed: both AES byte orders, inverse S-box, SHA-2/DES/P-256 entries — *DH entry specified 24 Sept: the ffdhe2048 prime's low 64-bit words in OpenSSL's storage form (least-significant word first, each little-endian), never the RFC's big-endian bytes; carries the "present in every static binary" caveat (spec §3.13)*
- [x] DH probe binary checked (`strings`/hex) for the ffdhe2048 prime as static data; signature-file entry added, or the "no fixed DH constants" assumption confirmed in log — *24 Sept (T): hex search on `test/dh_agree/dh_agree` → 1 hit, and on `test/ecdsa_sign/ecdsa_sign` (a binary that never touches DH) → 1 hit; `strings | grep -c ffdhe2048` → 5, the group name in the name table, not the prime. The constant exists, in LE-word form, and is library-wide — it comes in with the default provider, like the `DH_` 41 / `ECDSA_` 14 / `SHA256_` 4 symbol counts that are identical across every static binary measured. The "no fixed DH constants" assumption is refuted; the entry goes in the signature file with the caveat above (24 Sept log, `dh_agree` section; spec §3.13)*
- [x] `des_ecb` loads `default` and `legacy` explicitly; verified by running it against the frozen 3.5 O2 build — *21 Sept (T): `corpus/programs/des_ecb.c` linked with the step 4B line against `corpus/lib/openssl-3.5.8-O2/libcrypto.a`; stdout `des_ecb PASS mode=ECB`, exit 0, compiler silent under `-Wall`; `file` → `pie executable, dynamically linked`; `nm | grep -c ' T DES_'` → 23; no `OPENSSL_MODULES` path; DES-ECB KAT `133457799BBCDFF1` / `0123456789ABCDEF` → `85E813540F0AB405` matched (21 Sept log §1, pasted output)*
- [ ] Generator produces a full 12-configuration run for at least one program end-to-end (build → functional check → manifest row)
- [ ] `linked_not_reachable` annotation populated from linker maps for every static binary generated so far
- [ ] 15/15 functional checks pass at C1 and C8 (the two extremes) before the full sweep
- [ ] *(carried from Window 2)* QED cryptolib description JSON located in the clone; filename, entry count, and sha256 recorded in `versions.txt` beside the QED commit and angr version
- [ ] *(carried from Window 2)* **Read:** QED-Lite (ePrint 2026/660) + ML-QED-Lite (ePrint 2026/1419) abstracts/intros/conclusions skimmed; lineage-direction confirmation recorded in log — QED-Lite half closed 17 Sept, 17 Sept log §1.3; ML-QED-Lite skim outstanding
- [ ] **Read:** Näther SLR (IEEE Access 12) skimmed; inclusion criteria/search scope and the no-primary-study-measures-the-vendor-gap confirmation recorded in log (defends the "nowhere measured" claim, ref [14])
- [ ] **Read:** Hasan et al. (IEEE Access 11, 23427–23450) skimmed; motivation passages page-anchored in log (ref [13])

## Window 4 — Pre-freeze decisions (complete before **Sat 26 Sept**)

Decisions 9–11 on Kali evidence; optional probe; instructor answer.³

**Exit criteria:**
- [ ] findcrypt-yara and kionactf rules run against `aes_b1_stripped` and `aes_b2_stripped`; per-rule-set byte-order coverage recorded; kionactf README + rule files reviewed in the same sitting, FLIRT-critique note recorded (feeds FID-channel honesty in the report) — *extended 26 Sept: the same run against `test/negative_nocrypto/negative_nocrypto` (the hand-built probe, ignored `test/`, footnote 6(g)); pre-registered: `CRC32_table` and `CRC32_poly_Constant` fire, no other rule does — the (V) reading of the rule file made into a measurement (spec §3.3)*
- [x] Decision 9 (`no-asm` subset probe in/out) recorded in log, citing the Q4 finding that FID cross-opt survival is asm-only (a `no-asm` build gets no FID signal at -O0) — *taken 14 Sept, ahead of the rule-set run: **in**, as a subset probe at -O0 (a handful of programs and one analysis row, not an `asm` column over 240 rows). The rule-set box above now confirms the probe's expected FID/constant-rule split rather than deciding it (14 Sept log §4)*
- [ ] Decision 10 (findcrypt rows C3/C4/C7/C8 vs C11/C12 swap) recorded
- [ ] Decision 11 (LibreSSL probe in/out) recorded
- [ ] `-DOPENSSL_AES_CONST_TIME` probe build done **or** explicitly declined in log
- [ ] Instructor answer to the single-library scope question received, or escalation noted in log if silent
- [ ] **Read:** CCC/NSF workshop report (arXiv 1909.07353) skimmed; third-party-dependency-chain passage located and recorded in log (motivation lead source, ref [12])

## Window 5 — Corpus freeze (**Sat 26 Sept** target, **Fri 3 Oct** hard limit)

The 240 binaries, hashed and frozen; held-out set sealed.

**Exit criteria:**
- [ ] 240/240 corpus binaries built; 240/240 functional checks pass; the 5 `no-asm` probe binaries built and their functional checks pass (reported separately, never folded into the 240)
- [ ] `manifest.jsonl` has 240 rows with `probe: false` plus 5 with `probe: true` (245 lines; the generator's end-of-run assertion `count(probe == false) == 240`, `count(probe == true) <= 5` passes — output pasted, footnote 6(f)); every `binary_id` unique; every static row has `linked_not_reachable` populated; schema fields (incl. `asm`, `prog_opt`, `lib_opt`, `config` and `image_base`) present; held-out C1 rows show `prog_opt: O0` / `lib_opt: O2` and one is pasted into the log; probe rows are `split: dev`, `config: C3`, `library_build_id: 3.5.8-O0-noasm`
- [ ] sha256 manifest of all corpus binaries committed — the 240 plus the 5 probe binaries, stated as 240 + 5
- [ ] Held-out 3.3.1 directory sealed (access-restricted or equivalent don't-look mechanism recorded)
- [ ] Freeze date recorded in the repo
- [ ] Post-freeze snapshot exported; filename and size in log

## Window 6 — Detector + harness (October)

Constants + Function ID + banners + reachability; resumable harness.⁴

**Exit criteria:**
- [ ] FID channel design recorded before the detector freeze: one FIDB (unknown-build case) / one FIDB per 3.5 optimization level (oracle case) / both reported as a pair per configuration; if a per optimization FIDB is chosen, the LTO FIDB cannot be built from ar x of the LTO archive (GIMPLE, no machine code) — it must come from an unstripped linked program; record the method. In the per-level case an asm -O0 FIDB would match most of the `no-asm` probe's C functions (same source, same flags), so the probe's FID result is a claim about the unknown-build FIDB only; the probe row states which FIDB it was scored against. **No FIDB is ever built from the 3.3.1 held-out set.**
- [ ] Corpus FIDB build procedure written down, including that `CreateMultipleLibraries`' first prompt (the results-file chooser) truncates whatever file it is pointed at — type the filename or cancel; never browse the FIDB directory
- [ ] QED P3 mode for the Table 1 baseline recorded (normal / conservative / both, with the normal column derived from traced entries if both) and stored in harness metadata
- [ ] Harness runs resumably over the ~20-binary dev subset with cached Ghidra projects; interrupted run resumes without rework
- [ ] Harness distinguishes re-extract-signals-from-cached-projects from rerun-FID-analyzer-then-re-extract; both modes exercised once and their wall times logged
- [ ] All four signal channels emit into `results.jsonl` with per-signal attribution (Table 4's input)
- [ ] `no-asm` probe rows (`probe: true`, five) run through the same harness, all channels, no special path; expected result recorded before the run, per family: FID no cross-opt matches on RSA, AES, SHA-2 or TDEA; constant rules fire on AES, SHA-2 and TDEA and are silent on RSA as on every build; scored against the dev-split C3 rows of the same five programs (tables doc v8 §3.3)
- [ ] Reachability filter implemented over Ghidra's call graph; emits three values (reachable / not reachable / blocked at an indirect call), the third never collapsed into either of the others; indirect-call gap documented
- [ ] PyGhidra heap set via `add_vmargs`
- [ ] Address rebase: detector computes `shift = program.getImageBase() − elf_linked_base` after import and applies it at every point a map/`nm` address meets a Ghidra address, each with a comment; harness asserts the computed base equals the manifest's `image_base` per row before analysis; both exercised once on a dev-subset binary and logged (18 Sept log §1)
- [ ] `grep -rn "DecompInterface\|decompile"` run over the frozen detector; result logged (backs the proposal's "disassemble" wording; a class-loading probe is not a hit)
- [ ] Full development-split sweep (180 binaries) completes; `results.jsonl` row count matches expected run count
- [ ] Detector freeze date recorded in repo
- [ ] **Read:** Where's Crypto? (USENIX Security 2021) read; cost-model and known-vs-unknown-boundary notes recorded (feeds design chapter and Assumption 4's contrast, ref [16])
- [ ] **Read:** Hidden Ciphers (arXiv 2608.04857) read; artifact-coverage contrast note recorded (CBOM-literature boundary, ref [7])

## Window 7 — Held-out, baselines, tables (late Oct / early Nov)

One pass over the sealed set; baseline spot-checks; table generation.

**Exit criteria:**
- [ ] Out-of-vocabulary scoring rule in the tables doc before any Table 3a cell is generated: a report whose label is outside `families` (findcrypt's CRC32 on the negative row) is either a false positive whatever its label, or mapped onto `families` and dropped when unmapped; the chosen rule stated once, with the sentence that findcrypt reporting CRC32 is correct for its scope and wrong for a CBOM's — *added 26 Sept with the §3.3 ruling; the CRC32 tempter is a Table 3a cell only under the first rule (spec §3.3; 26 Sept log §1)*
- [ ] Held-out 3.3.1 run exactly once, after detector freeze; run date in log
- [ ] QED runs complete per Table 1 coverage plan; every cell's outcome recorded as one of ran-and-found-nothing / crashed / not-attempted
- [ ] findcrypt runs complete on its planned static rows
- [ ] Analysis script derives `truth_any_qv` (boolean) from the manifest's per-program algorithm list for QED cells, and scores the own detector against the full list
- [ ] Tables 1–5, 7, 8 generated by the analysis script from the two JSONL files — zero hand-edited cells; the script asserts `count(probe == false) == 240` and `count(probe == true) <= 5` before Table 1 and excludes `probe: true` rows from every table but the probe row; the `no-asm` probe row generated the same way (with Table 4 or as 4a), paired with the dev-split C3 cells of the same five programs, and replaces the "FID rows are asm-only" footnote
- [ ] Table 8 populated, including QED phase-3 RSS (the 10 GB budget evidence)

## Window 8 — Final report (November)

**Exit criteria:**
- [ ] Clean-image rebuild re-analyzes hash-verified corpus files; hashes match the freeze manifest; result in log — `git config core.fileMode false` set in the fresh clone before its first `git add` (footnote 6(h)), and `git ls-files -s | grep 100755` pasted to show only the scripts
- [ ] QED install reproducible from the repo: Python 3.10 venv creation, angr pin and qed-requirements.txt scripted (in setup.sh or a sibling), verified on the clean-image rebuild
- [ ] Related work includes Kestrel contrast, QED §VIII quote, rule-set gap (findcrypt/kionactf) - *sources: 17 Sept log §1 (Kestrel §I/§XII/Table I; QED §III/§VIII; QED-Lite §1/§2.4)*
- [ ] Evaluation chapter states why Tables 2 and 5 carry no QED column, states once that held-out C1 rows are program -O0 / library -O2, and reports the `no-asm` probe row as the FID / constant-rule contrast
- [ ] Future work names structure-based matching (normalized instruction sequences, CFG shape, constant anchoring) as the answer to byte-hash matching's failure across optimization levels, citing the Q4 numbers
- [ ] "Development split" (180, OpenSSL 3.5) and "held-out split" (60, OpenSSL 3.3.1) defined at first use; "sealed" used as the mechanism verb only
- [ ] One table-numbering scheme applied throughout (repo's 1–8 with 3a/3b, or the report body's 1–9); tables doc and report agree
- [ ] References complete: Mosca [4] edition confirmed; [9]/[10] titles carry their colons
- [ ] AI-assistance disclosure updated for the reporting period; chat transcripts exported and stored outside the repo
- [ ] Repo make-public step done: history reviewed (`git grep --cached -n '/home/'` clean apart from the accepted `qed_smoke.log` line), published
- [ ] Tool name chosen and applied
- [ ] Report submitted; confirmation saved

---

**Footnotes (sequencing rules, not tasks):**
1. 4B builds are throwaway probes; never promote one into the corpus.
2. No `apt` activity between the frozen builds and corpus freeze. (A `dpkg` hold is a selection, not package activity, and may be added at any time.)
3. Nothing about the corpus changes after Window 5 closes; a late instructor "no" on scope means unfreezing — hence its placement here.
4. Held-out results are not examined during Window 6 under any circumstances; `-O1`/`-O3` add-back only if ahead of schedule.
5. Reading order within Windows 1–2: Kestrel before the proposal revision is submitted (its ref [11] claims ride on it); the QED full read before or alongside the frozen builds — the Window 1 QED *install* needs only working dependencies, not the completed read. Tier-3 items on the reading list (Lestringant, LFwC, Mosca edition check, policy documents) are consult-as-needed by design and are deliberately **not** exit criteria; the Mosca [4] edition check appears in Window 8 as reference housekeeping only.
6. Standing rules. (a) The repo copy of every planning document (timetable, tables doc, logs, reading list) is the master; Windows-side copies are exports, synced from `\\wsl$` at each hand-off in both directions. (b) Scratch Ghidra projects and FIDBs live in `~/cs6727-scratch/` (`ghidra/`, `fid/`), never under the repo; `*.gpr`, `*.rep/`, `*.fidb` are ignored regardless. (c) Committed text uses `$HOME`, never a literal home path; `git grep --cached -n '/home/'` before every commit. (d) Quantum Insider is not cited. (e) A read closes on its recorded extraction, not on opening the PDF. (f) A box whose text names a command's output closes on that output, pasted into the log — never on a file or log entry that would produce it (the 11 Sept `showhold` tick; 14 Sept log §3). (g) "Static" means `libcrypto.a` linked into the image with libc dynamic — the step 4B link shape, a PIE `DYN` at linked base 0, which is what `image_base = 0x100000` was measured on. `-static` is never used for a corpus link (it forces a non-PIE `ET_EXEC` at `0x400000` and breaks the single `image_base` constant); a fully static binary, if ever wanted, is `-static-pie` and needs its own `image_base` measurement first (tables doc v10 §3.2; 21 Sept log §2). Hand-built probe binaries go under the ignored `test/`; the pasted output is the evidence, per (f). (h) Files that arrive from the Windows side carry mode `777`, and git copied the executable bit into the index for every file committed from 12 Sept to 24 Sept (23 files, corrected in `7c20446`, modes only). `core.fileMode` is `false` in the repo (set 24 Sept; repo-local and unversioned, so it is set again in any fresh clone — Window 8 rebuild box). Sources and documents are `100644`; only `setup.sh`, `corpus/build_openssl.sh` and `step4b/scan_sigs.py` are `100755`. A new script gets its bit with `git update-index --chmod=+x`, not from the filesystem. (i) This file carries no change log and no closed windows. Change history is `git log --follow docs/CS6727_Timetable.md`; a window that closes moves in full — criteria, ticks, evidence notes — to `docs/CS6727_Timetable_Closed.md` in the same commit as the log that closes it, leaving a one-line summary here, and any box still open in it is re-listed in the window it moves to *before* the closed text leaves this file. Text in the appendix is never edited after it arrives; a correction goes in a progress log. The appendix is not uploaded to chats.

**Slack:** the only named buffer is 26 Sept → 3 Oct. Windows 3–4 share two weeks with no buffer of their own; the mitigation is that every input they need already exists — reading criteria in those windows are skims (≤1 hr each), not evenings. Window 5 deliberately carries no reading. Most likely to slip harmlessly: the `-DOPENSSL_AES_CONST_TIME` probe, and any Tier-2 skim (a slipped skim moves to the next window; it never blocks a freeze). Must not slip: the scope-confirmation criterion in Window 4.
