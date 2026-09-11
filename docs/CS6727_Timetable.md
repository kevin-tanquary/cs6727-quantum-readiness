# CS 6727 Quantum Readiness — Project Timetable

**As of Tuesday 1 September 2026; updated Friday 4 September 2026** (reading criteria integrated from `CS6727_Reading_List.md`; see the 4 Sept progress log); **updated Wednesday 9 September 2026** (Window 1 closed 6 Sept with four criteria carried into Window 2; QED install closed 8 Sept — see the 8–9 Sept progress log §9); **updated Friday 11 September 2026** (Q4 closed; `apt-mark showhold` box ticked — see the 11 Sept progress log §6). Compiled from the 27 Aug tables doc (v4), the 4B prep doc, the 29–31 Aug and 1 Sept progress logs. Dates in **bold** are hard; others are targets.

**Exit criteria (MOPs).** Each window closes when every box in its criteria list is checked. "MOP" is used in the systems-engineering sense — *measure of performance*: a binary, task-level completion test, verifiable by a third party from the repo, the log, or the filesystem without asking. (The results tables are the project's measures of *effectiveness*.) Reading criteria follow the same rule: a read closes when its extraction is recorded in the log or a committed notes file, not when the PDF is merely opened. Sequencing rules that constrain a window without being completable tasks appear as footnotes. Update checkboxes here as they close; the progress log records the evidence.

---

## Window 0 — Proposal ~~(due Sat 30 Aug)~~

Submission of the finalized proposal (open items 1–5).

**Exit criteria:** *(window closed 1 Sept 2026)*
- [x] NIST IR 8547 dates corrected in proposal text
- [x] Employer naming resolved and employer policy check done
- [x] Title block / comment block complete
- [x] Proposal submitted; submission confirmation saved
- [x] Submission status recorded in a progress log

## Window 1 — Step 4B ~~(Aug 31 – Sun 6 Sept)~~

The four environment questions on throwaway probe builds; instructor email.¹

**Exit criteria:** *(window closed 6 Sept 2026; the unchecked boxes below were carried into Window 2 — see the 5 Sept Addendum 2 §6)*
- [x] Q2 recorded (T) in the 1 Sept log: both fetch outputs committed (`q2_fetch_matrix.txt`, `q2_legacy_first.txt`)
- [x] Q1 recorded (T) in the 1 Sept log: 4×9 matrix, per-object attribution, both linker maps, hashes, banners committed
- [x] Q3: Table 6's 3.5 column complete — all 7 cells ✓/✗/⚠-with-flag, committed in the tables doc (commit `5945859`)
- [x] Q4: same-opt FID control number and cross-opt (-O2 FIDB vs -O0 binary) number recorded in log, with wall time and peak RSS — *closed 11 Sept in Window 2 (11 Sept log §1): control 1,795 FID matches / 63.3 % in-scope; cross 178 / 7.4 % in-scope, all perlasm, C survival 0 %; 2:24 wall, 1.93 GiB peak per binary*
- [x] QED installed in Python 3.10 venv; one end-to-end run on any binary completed under `ulimit -v` + `timeout`; outcome logged — *closed 8 Sept in Window 2 (8–9 Sept log §§2–3)*
- [x] Instructor email sent with items 12–14; send date in log — *satisfied by the instructor-comment responses in Progress Report 1's Appendix, submitted 6 Sept (Addendum 2 §1)*
- [ ] Snapshot 4 exported; filename and size recorded in log — *carried into Window 2; export after Q4 is committed, before the first frozen build*
- [ ] **Read:** Kestrel (arXiv 2608.25122) read; complement-claim confirmation and transformation-set comparison recorded in log — closes item 25, validates proposal ref [11]⁵ — *carried into Window 2*

## Window 2 — Frozen corpus library builds (Mon 7 – Sun 13 Sept)

OpenSSL 3.5 at O0 / O2 / LTO + 3.3.1 at O2 via patched `setup.sh` (+ one no-asm build only if decision 9 keeps the subset probe).²

**Exit criteria:**
- [ ] `setup.sh` patched and committed: sectioned configdata check (item 16), `MAXMEM` sed removed (item 17), `no-module enable-legacy` line (item 18)
- [x] QED apt dependencies installed; last deliberate `apt` upgrade run; both dated in log — **before** any frozen build starts *(both 8 Sept, 8–9 Sept log §2.1; clock times owed in `versions.txt`, item 45)*
- [ ] 4 (or 5) library builds complete; per-build pre-checks pass (CFLAGS `-O` flag last; enabled/disabled feature grep; `ossl_legacy_provider_init` count ≥ 1) and outputs pasted into provenance file
- [ ] Table 6's 3.3.1 column complete (both probe binaries rerun against the 3.3.1 build)
- [x] `apt-mark showhold` lists `gcc binutils libc6-dev` (or the decision not to hold is recorded) — *held 9 Sept: `binutils clang gcc gcc-15 libc6-dev openjdk-21-jdk` (9 Sept log §3; box ticked 11 Sept, item 50)*
- [ ] Post-build snapshot exported; filename and size in log
- [ ] **Read:** QED paper read in full; §VIII quote extracted verbatim and §IV–V P3-precondition confirmation (what P3 reads from a binary; what breaks without it) recorded in notes/log⁵
- [ ] **Read:** QED-Lite (ePrint 2026/660) + ML-QED-Lite (ePrint 2026/1419) abstracts/intros/conclusions skimmed; lineage-direction confirmation recorded in log

## Window 3 — Generator (week of 14 Sept)

The 15 corpus programs, config-driven, with manifest and annotations.

**Exit criteria:**
- [ ] 15/15 program sources committed, each with truth set in the config file
- [ ] Signature data file committed: both AES byte orders, inverse S-box, SHA-2/DES/P-256 entries
- [ ] `des_ecb` loads `default` and `legacy` explicitly; verified by running it against the frozen 3.5 O2 build
- [ ] Generator produces a full 12-configuration run for at least one program end-to-end (build → functional check → manifest row)
- [ ] `linked_not_reachable` annotation populated from linker maps for every static binary generated so far
- [ ] 15/15 functional checks pass at C1 and C8 (the two extremes) before the full sweep
- [ ] **Read:** Näther SLR (IEEE Access 12) skimmed; inclusion criteria/search scope and the no-primary-study-measures-the-vendor-gap confirmation recorded in log (defends the "nowhere measured" claim, ref [14])
- [ ] **Read:** Hasan et al. (IEEE Access 11, 23427–23450) skimmed; motivation passages page-anchored in log (ref [13])

## Window 4 — Pre-freeze decisions (complete before **Sat 26 Sept**)

Decisions 9–11 on Kali evidence; optional probe; instructor answer.³

**Exit criteria:**
- [ ] Item 21 run: findcrypt-yara and kionactf rules against `aes_b1_stripped` and `aes_b2_stripped`; per-rule-set byte-order coverage recorded; kionactf README + rule files reviewed in the same sitting, FLIRT-critique note recorded (feeds FID-channel honesty in the report)
- [ ] Decision 9 (`no-asm` subset probe in/out) recorded in log with item-21 evidence cited
- [ ] Decision 10 (findcrypt rows C3/C4/C7/C8 vs C11/C12 swap) recorded
- [ ] Decision 11 (LibreSSL probe in/out) recorded
- [ ] Item 22 (`-DOPENSSL_AES_CONST_TIME` probe build) done **or** explicitly declined in log
- [ ] Instructor answer to (13) received, or escalation noted in log if silent
- [ ] **Read:** CCC/NSF workshop report (arXiv 1909.07353) skimmed; third-party-dependency-chain passage located and recorded in log (motivation lead source, ref [12])

## Window 5 — Corpus freeze (**Sat 26 Sept** target, **Fri 3 Oct** hard limit)

The 240 binaries, hashed and frozen; held-out set sealed.

**Exit criteria:**
- [ ] 240/240 binaries built; 240/240 functional checks pass
- [ ] `manifest.jsonl` has 240 rows; every static row has `linked_not_reachable` populated; schema fields (incl. `asm`) present
- [ ] sha256 manifest of all 240 binaries committed
- [ ] Held-out 3.3.1 directory sealed (access-restricted or equivalent don't-look mechanism recorded)
- [ ] Freeze date recorded in the repo
- [ ] Post-freeze snapshot exported; filename and size in log

## Window 6 — Detector + harness (October)

Constants + Function ID + banners + reachability; resumable harness.⁴

**Exit criteria:**
- [ ] Harness runs resumably over the ~20-binary dev subset with cached Ghidra projects; interrupted run resumes without rework
- [ ] All four signal channels emit into `results.jsonl` with per-signal attribution (Table 4's input)
- [ ] Reachability filter implemented over Ghidra's call graph; indirect-call gap documented
- [ ] PyGhidra heap set via `add_vmargs` (closes item 15)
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
- [ ] Tables 1–5, 7, 8 generated by the analysis script from the two JSONL files — zero hand-edited cells
- [ ] Table 8 populated, including QED phase-3 RSS (the 10 GB budget evidence)

## Window 8 — Final report (November)

Deliverable 4.

**Exit criteria:**
- [ ] Clean-image rebuild re-analyzes hash-verified corpus files; hashes match the freeze manifest; result in log
- [ ] Related work includes Kestrel contrast, QED §VIII quote, rule-set gap (findcrypt/kionactf)
- [ ] Repo make-public step done (item 19): history reviewed, published
- [ ] Tool name chosen and applied (item 14)
- [ ] Report submitted; confirmation saved

---

**Footnotes (sequencing rules, not tasks):**
1. 4B builds are throwaway probes; never promote one into the corpus.
2. No `apt` activity between the frozen builds and corpus freeze.
3. Nothing about the corpus changes after Window 5 closes; a late instructor "no" on (13) means unfreezing — hence its placement here.
4. Held-out results are not examined during Window 6 under any circumstances; `-O1`/`-O3` add-back only if ahead of schedule.
5. Reading order within Windows 1–2: Kestrel before the proposal revision is submitted (its ref [11] claims ride on it); the QED full read before or alongside the frozen builds — the Window 1 QED *install* needs only working dependencies, not the completed read. Tier-3 items on the reading list (Lestringant, LFwC, Mosca edition check, policy documents) are consult-as-needed by design and are deliberately **not** exit criteria; the Mosca [4] edition check belongs to item 28 (reference completion), not to a window.

**Slack:** the only named buffer is 26 Sept → 3 Oct. Windows 3–4 share two weeks with no buffer of their own; the mitigation is that every input they need already exists — reading criteria in those windows are skims (≤1 hr each), not evenings. Window 5 deliberately carries no reading. Most likely to slip harmlessly: item 22, and any Tier-2 skim (a slipped skim moves to the next window; it never blocks a freeze). Must not slip: (13).
