# CS 6727 Quantum Readiness — Project Timetable

**As of Tuesday 1 September 2026; updated Friday 4 September 2026** (reading criteria integrated from `CS6727_Reading_List.md`; see the 4 Sept progress log); **updated Wednesday 9 September 2026** (Window 1 closed 6 Sept with four criteria carried into Window 2; QED install closed 8 Sept — see the 8–9 Sept progress log §9); **updated Friday 11 September 2026** (Q4 closed; `apt-mark showhold` box ticked — see the 11 Sept progress log §6); **updated Friday 11 September 2026, second edit** (open-items register retired; every surviving item is now an exit criterion in its window or a standing rule in footnote 6; item numbers and course-deadline references removed — see the 11 Sept progress log). Compiled from the 27 Aug tables doc (v4), the 4B prep doc, and the progress logs from 29 Aug onward; **updated Saturday 12 September 2026 second edit** (Window 2 build box split; Window 6 LTO-FIDB note; Window 8 QED-install box — see the 12 Sept progress log §§5–6); **updated Monday 14 September 2026** (five frozen builds committed; Window 2 build boxes ticked; decision 9 taken early — `no-asm` subset probe in; probe boxes added in Windows 3, 5, 6, 7 and 8; hold-state correction; footnote 6(f) — see the 14 Sept progress log §§6–7); **updated Tuesday 15 September 2026** (Table 6's 3.3.1 column closed; Window 2 closed with three boxes carried into Window 3; tables doc v5 box added to Window 3 and ticked — see the 15 Sept progress log); **updated Thursday 17 September 2026** (Kestrel and QED read boxes closed; QED-Lite half of the Lite skim closed; tables doc v6 — see the 17 Sept progress log); **updated Friday 18 September 2026** (static-PIE box closed — keep PIE, `image_base`; `config` label made an explicit manifest field; tables doc v7 box added and ticked; Window 6 rebase box added — see the 18 Sept progress log §1); **updated Friday 18 September 2026, second edit** (`no-asm` probe box: five programs named, unstripped, rows in `manifest.jsonl` under `probe: true`; tables doc v8 box added; Window 5 count wording clarified — 240 `probe: false` plus 5 `probe: true`; Window 6 probe expectation made per-family; Window 7 analysis-script count assertion — see the 18 Sept progress log §10); **updated Friday 18 September 2026, third edit** (`corpus/generator.toml` committed — `no-asm` probe box closed; `prog_opt`/`lib_opt` box and program-sources box reworded to name the file; tables doc v9 box added — see the 18 Sept progress log §11); **updated Monday 21 September 2026** (`des_ecb` box closed (T); first of 15 program sources committed, written to the new `corpus/programs/CS6727_Program_Sources_Spec.md`; linkage shape ruled — "static" is static `libcrypto.a` with dynamic libc, footnote 6(g); spec-rulings box added; tables doc v10 box added and ticked — see the 21 Sept progress log); **updated Tuesday 22 September 2026** (`aes128_cbc` and `tdes_cbc` committed (T), sources 3/15; TDES-CBC vector computed (sbx)/(V) then confirmed (T); spec §1 item 2 assert-then-literal clause — see the 22 Sept progress log); **updated Tuesday 22 September 2026, second edit** (`aes256_gcm` committed (T), sources 4/15; GCM Test Case 14 vector computed (sbx)/(V) then confirmed (T); spec `aes128_cbc` row repaired, `aes256_gcm` row and §3.5 GCM padding exception — see the 22 Sept progress log, Addendum 1, `90d00f7`); **updated Tuesday 22 September 2026, third edit** (`sha256_digest` and `hmac_sha512` committed (T), sources 6/15 — all six KAT programs done; both vectors computed (sbx)/(V) then confirmed (T); spec §1 item 2 `variant` made assert-then-literal, new §3.7 — see the 22 Sept progress log, Addendum 2, `6f7d7ac`); **updated Wednesday 24 September 2026** (`rsa_keygen`, `rsa_sign_pss` and `rsa_encrypt_oaep` committed (T), sources 9/15 — RSA family complete; spec §1 item 3 empty-stack fallback, new §3.8–3.10, §4 item 3 ordered; file modes corrected to `100644` on 23 sources and documents, `core.fileMode false` — footnote 6(h); see `<LOG3>`); **updated Thursday 24 September 2026, second edit** (`ecdsa_sign` committed (T), sources 10/15 — first ECC program; spec §3.7 ruled on a sandbox probe and confirmed on the frozen build (`curve` assert-then-literal on the group name, 3.5.8 returns `prime256v1`), spec §3.11 (DER length), spec `4f3ddb1`; footnote 6(h) held on its first live test — see `<L>`). Dates in **bold** are hard; others are targets.

**Exit criteria (MOPs).** Each window closes when every box in its criteria list is checked. "MOP" is used in the systems-engineering sense — *measure of performance*: a binary, task-level completion test, verifiable by a third party from the repo, the log, or the filesystem without asking. (The results tables are the project's measures of *effectiveness*.) Reading criteria follow the same rule: a read closes when its extraction is recorded in the log or a committed notes file, not when the PDF is merely opened. Sequencing rules that constrain a window without being completable tasks appear as footnotes. Update checkboxes here as they close; the progress log records the evidence.

**This file and the progress log.** There is no separate open-items list. Each progress log states which boxes here it closed, with the evidence, and which it worked on without closing. Work discovered mid-window is added here as a new box in the window it belongs to, in the same commit as the log that discovered it; a rule that constrains work without being a task goes into footnote 6. A box is retired only by a correction entry in a log naming the superseding record.

---

## Window 0 — Proposal

Submission of the finalized proposal.

**Exit criteria:** *(window closed 1 Sept 2026)*
- [x] NIST IR 8547 dates corrected in proposal text
- [x] Employer naming resolved and employer policy check done
- [x] Title block / comment block complete
- [x] Proposal submitted; submission confirmation saved
- [x] Submission status recorded in a progress log

## Window 1 — Step 4B ~~(Aug 31 – Sun 6 Sept)~~

The four environment questions on throwaway probe builds.¹

**Exit criteria:** *(window closed 6 Sept 2026; the unchecked boxes below were carried into Window 2 — see the 5 Sept Addendum 2 §6)*
- [x] Q2 recorded (T) in the 1 Sept log: both fetch outputs committed (`q2_fetch_matrix.txt`, `q2_legacy_first.txt`)
- [x] Q1 recorded (T) in the 1 Sept log: 4×9 matrix, per-object attribution, both linker maps, hashes, banners committed
- [x] Q3: Table 6's 3.5 column complete — all 7 cells ✓/✗/⚠-with-flag, committed in the tables doc (commit `5945859`)
- [x] Q4: same-opt FID control number and cross-opt (-O2 FIDB vs -O0 binary) number recorded in log, with wall time and peak RSS — *closed 11 Sept in Window 2 (11 Sept log §1): control 1,795 FID matches / 63.3 % in-scope; cross 178 / 7.4 % in-scope, all perlasm, C survival 0 %; 2:24 wall, 1.93 GiB peak per binary*
- [x] QED installed in Python 3.10 venv; one end-to-end run on any binary completed under `ulimit -v` + `timeout`; outcome logged — *closed 8 Sept in Window 2 (8–9 Sept log §§2–3)*
- [x] Instructor's three proposal comments (QED-line qualification; single-library scope; held-out / fallback / tool-name framing) addressed — *satisfied by the instructor-comment responses in the revised proposal (Addendum 2 §1)*
- [x] **Read:** Kestrel (arXiv 2608.25122) read; complement-claim confirmation (verified against the full paper; erratum to instructor if the problem statement's complement clause is wrong) and transformation-set comparison recorded in log — validates proposal ref [11]⁵ — closed 17 Sept, 17 Sept log §1.1; complement claim {confirmed / erratum sent __}; transformation-set comparison recorded.

## Window 2 — Frozen corpus library builds ~~(Mon 7 – Sun 13 Sept)~~

OpenSSL 3.5 at O0 / O2 / LTO + 3.3.1 at O2 + the 3.5 `no-asm` -O0 subset probe (decision 9, taken 14 Sept), all via `corpus/build_openssl.sh`.²

**Exit criteria:** *(window closed 15 Sept 2026, two days late on the builds; the three unchecked boxes below were carried into Window 3 — see the 15 Sept progress log)*
- [x] Snapshot 4 exported; filename kali-04-qed.tar and size 10,634,158,080 bytes
- [x] `setup.sh` environment-only and committed: `MAXMEM` sed removed, hold list matched to the 9 Sept holds (`binutils clang gcc gcc-15 libc6-dev openjdk-21-jdk`), shebang fixed; no library build in the file — *committed 12 Sept, `c50bc4f`*
- [x] `corpus/build_openssl.sh` committed and proven by one clean run: configure lines (`no-module enable-legacy`; shared kept so each build yields `.a` and `.so`), sectioned configdata check (features read from their own sections, never a flat grep; `asm` asserted per id), `-O` flag last in CFLAGS, `ossl_legacy_provider_init` count ≥ 1, per-build provenance appended to `corpus/lib-provenance.txt` — *first passing run `3.5.8-O2` 14 Sept; four fixes and the fifth id in `2ceea56` and `7fd9edb` (14 Sept log §2)*
- [x] QED apt dependencies installed; last deliberate `apt` upgrade run; both dated in log — **before** any frozen build starts *(both 8 Sept, 8–9 Sept log §2.1; clock times filled in `versions.txt` 9 Sept)*
- [ ] QED cryptolib description JSON located in the clone; filename, entry count, and sha256 recorded in `versions.txt` beside the QED commit and angr version — *carried into Window 3*
- [x] 5 library builds complete; per-build pre-checks pass (CFLAGS `-O` flag last; sectioned feature check; `ossl_legacy_provider_init` count ≥ 1) and outputs in `corpus/lib-provenance.txt` — *14 Sept, `libcrypto.a` sha256 (full values in the provenance file): `3.5.8-O2` `02bcdd4eeb80878d…`, `3.5.8-O0` `b4ad71dcd5f6f6d2…`, `3.5.8-LTO` `94aa0e32ff485db0…`, `3.3.1-O2` `56b241eeefbbd184…`, `3.5.8-O0-noasm` `1f63ada9d421c366…`; blocks committed `2ceea56` (four) and `7fd9edb` (fifth)*
- [x] `3.5.8-O0-noasm` id in `build_openssl.sh` (`no-asm` on the configure line; sectioned check asserts `disabled asm` for this id and `enabled asm` for the other four); block appended — *built 14 Sept, 1,013 archive members vs 1,045; `7fd9edb`*
- [x] Table 6's 3.3.1 column complete (both probe binaries rerun against the 3.3.1 build) — *15 Sept, `prov_331` and `aes_331` at -O2 against the frozen `3.3.1-O2` archive; all seven cells match the 3.5 column; outputs in `step4b/results/t6_331/`; tables doc commit `2870ec4`*
- [x] `apt-mark showhold` lists `gcc binutils libc6-dev` (or the decision not to hold is recorded) — *the 11 Sept tick cited the intended list, not `showhold` output; the machine held only `binutils clang gcc openjdk-21-jdk` until 15 Sept UTC, when `gcc-15 libc6-dev` were held after `dpkg.log` showed no change to any of the five packages since their 26 Aug install. `showhold` now returns the six (14 Sept log §3, pasted output)*
- [x] Post-build snapshot exported; filename and size in log — *`kali-05-libs.tar`, 11,739,299,840 bytes, 14 Sept 2026 22:47 local, repo at `0f4d6bd` (14 Sept log §5)*
- [x] **Read:** QED paper read in full; §VIII quote extracted verbatim and §IV–V P3-precondition confirmation (what P3 reads from a binary; what breaks without it) recorded in notes/log⁵ — closed 17 Sept, 17 Sept log §1.2; §VIII quote verbatim; P3 preconditions recorded; main lookup when stripped recorded as unspecified in the paper.
- [ ] **Read:** QED-Lite (ePrint 2026/660) + ML-QED-Lite (ePrint 2026/1419) abstracts/intros/conclusions skimmed; lineage-direction confirmation recorded in log — QED-Lite half closed 17 Sept, 17 Sept log §1.3; ML-QED-Lite skim outstanding — carried into Window 3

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
- [ ] 15/15 program sources committed, each with truth set in the config file — *truth-set half done 18 Sept (third edit): 15 `[[programs]]` entries in `corpus/generator.toml` with family, role and parameters (18 Sept log §11.6, §11.8). Sources: **10/15** — `des_ecb.c` 21 Sept (`877a253`); `aes128_cbc.c` and `tdes_cbc.c` 22 Sept (`904e46f`, `79c7320`; 22 Sept log §§1–2, pasted output); `aes256_gcm.c` 22 Sept (`bbd47a6`; 22 Sept log Addendum 1 §2, `90d00f7`, pasted output); `sha256_digest.c` and `hmac_sha512.c` 22 Sept (`9a62150`, `8a3d4f1`; 22 Sept log Addendum 2 §§2–3, `6f7d7ac`, pasted output); `rsa_keygen.c` and `rsa_sign_pss.c` 23 Sept and `rsa_encrypt_oaep.c` 24 Sept (`db45643`, `874cf61`, `69ea30b`; `<LOG3>`, pasted output); `ecdsa_sign.c` 24 Sept (`22ccbb0`; `<L>` §2, pasted output), written by hand to `corpus/programs/CS6727_Program_Sources_Spec.md` (`4f3ddb1`; first committed `f89f05a`, 21 Sept log §3), not ported from `demos/`; each remaining source is written to its spec row and its config entry, self-verifies, and prints exactly one `<name> PASS <params>` line*
- [ ] Three spec rulings recorded in the log before their programs are written (spec §3.1–3.3): `dhparam_gen` — default safe-prime paramgen (tens of seconds to minutes per run, ×16) with a generator timeout, **or** `DH_PARAMGEN_TYPE_FIPS_186_4`; `composite_tls` — libcrypto-only composition (ECDH → SHA-256 → AES-128-GCM + ECDSA) as specified, **or** a libssl handshake with `libssl` added to `[linkage]`; `negative_nocrypto` — CRC32 table as a deliberate tempter in or out
- [ ] Signature data file committed: both AES byte orders, inverse S-box, SHA-2/DES/P-256 entries
- [ ] DH probe binary checked (`strings`/hex) for the ffdhe2048 prime as static data; signature-file entry added, or the "no fixed DH constants" assumption confirmed in log
- [x] `des_ecb` loads `default` and `legacy` explicitly; verified by running it against the frozen 3.5 O2 build — *21 Sept (T): `corpus/programs/des_ecb.c` linked with the step 4B line against `corpus/lib/openssl-3.5.8-O2/libcrypto.a`; stdout `des_ecb PASS mode=ECB`, exit 0, compiler silent under `-Wall`; `file` → `pie executable, dynamically linked`; `nm | grep -c ' T DES_'` → 23; no `OPENSSL_MODULES` path; DES-ECB KAT `133457799BBCDFF1` / `0123456789ABCDEF` → `85E813540F0AB405` matched (21 Sept log §1, pasted output)*
- [ ] Generator produces a full 12-configuration run for at least one program end-to-end (build → functional check → manifest row)
- [ ] `linked_not_reachable` annotation populated from linker maps for every static binary generated so far
- [ ] 15/15 functional checks pass at C1 and C8 (the two extremes) before the full sweep
- [ ] **Read:** Näther SLR (IEEE Access 12) skimmed; inclusion criteria/search scope and the no-primary-study-measures-the-vendor-gap confirmation recorded in log (defends the "nowhere measured" claim, ref [14])
- [ ] **Read:** Hasan et al. (IEEE Access 11, 23427–23450) skimmed; motivation passages page-anchored in log (ref [13])

## Window 4 — Pre-freeze decisions (complete before **Sat 26 Sept**)

Decisions 9–11 on Kali evidence; optional probe; instructor answer.³

**Exit criteria:**
- [ ] findcrypt-yara and kionactf rules run against `aes_b1_stripped` and `aes_b2_stripped`; per-rule-set byte-order coverage recorded; kionactf README + rule files reviewed in the same sitting, FLIRT-critique note recorded (feeds FID-channel honesty in the report)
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
6. Standing rules. (a) The repo copy of every planning document (timetable, tables doc, logs, reading list) is the master; Windows-side copies are exports, synced from `\\wsl$` at each hand-off in both directions. (b) Scratch Ghidra projects and FIDBs live in `~/cs6727-scratch/` (`ghidra/`, `fid/`), never under the repo; `*.gpr`, `*.rep/`, `*.fidb` are ignored regardless. (c) Committed text uses `$HOME`, never a literal home path; `git grep --cached -n '/home/'` before every commit. (d) Quantum Insider is not cited. (e) A read closes on its recorded extraction, not on opening the PDF. (f) A box whose text names a command's output closes on that output, pasted into the log — never on a file or log entry that would produce it (the 11 Sept `showhold` tick; 14 Sept log §3). (g) "Static" means `libcrypto.a` linked into the image with libc dynamic — the step 4B link shape, a PIE `DYN` at linked base 0, which is what `image_base = 0x100000` was measured on. `-static` is never used for a corpus link (it forces a non-PIE `ET_EXEC` at `0x400000` and breaks the single `image_base` constant); a fully static binary, if ever wanted, is `-static-pie` and needs its own `image_base` measurement first (tables doc v10 §3.2; 21 Sept log §2). Hand-built probe binaries go under the ignored `test/`; the pasted output is the evidence, per (f). (h) Files that arrive from the Windows side carry mode `777`, and git copied the executable bit into the index for every file committed from 12 Sept to 24 Sept (23 files, corrected in `7c20446`, modes only). `core.fileMode` is `false` in the repo (set 24 Sept; repo-local and unversioned, so it is set again in any fresh clone — Window 8 rebuild box). Sources and documents are `100644`; only `setup.sh`, `corpus/build_openssl.sh` and `step4b/scan_sigs.py` are `100755`. A new script gets its bit with `git update-index --chmod=+x`, not from the filesystem.

**Slack:** the only named buffer is 26 Sept → 3 Oct. Windows 3–4 share two weeks with no buffer of their own; the mitigation is that every input they need already exists — reading criteria in those windows are skims (≤1 hr each), not evenings. Window 5 deliberately carries no reading. Most likely to slip harmlessly: the `-DOPENSSL_AES_CONST_TIME` probe, and any Tier-2 skim (a slipped skim moves to the next window; it never blocks a freeze). Must not slip: the scope-confirmation criterion in Window 4.
