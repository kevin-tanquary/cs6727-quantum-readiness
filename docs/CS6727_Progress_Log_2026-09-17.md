# CS 6727 Progress Log — 17 September 2026 (Kestrel and QED reads closed; QED-Lite half; tables doc v6)

Continues `CS6727_Progress_Log_2026-09-15.md`. Covers one chat, Thu 17 Sept: a review of unclosed exit criteria from Windows 1–2 before resuming Window 3, the three paper reads that closed two of them, and the tables-doc correction the Kestrel read forced. No builds, no compiles, no apt activity. Prepared with Claude (Anthropic), claude.ai chat interface.

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (V) = web-verified. **(sbx)** = executed in Claude's sandbox container — a syntax or format check, not a result. **(R)** = extracted from the cited paper's text; anchor is section + PDF page. **[rec]** = Claude recommendation not yet ruled on.

**To resume in a new chat:** upload this log, the repo copies of `CS6727_Timetable.md` (17 Sept version) and `CS6727_QuantumReadiness_Empty_Results_Tables.md` (v6), then state **"Start Window 3: static-PIE decision and `prog_opt`/`lib_opt`."** The 15 Sept log is needed only for the Table 6 details; the 14 Sept log only for the build details; the 1 Sept log only for the Q1 signature matrix and link shape. Repo state at hand-off: **`<E>`** on `origin/master` (this log), on top of `efb8e17` (timetable) and `063f1d4` (tables doc v6).

---

## 1. Reads (R)

Three of the four carried read boxes worked from the full papers, uploaded as markdown conversions of the PDFs. Section anchors are from the text; PDF page numbers added by hand. ML-QED-Lite (ePrint 2026/1419) not yet read; its half of the Window 2 skim box stays open.

### 1.1 Kestrel — arXiv 2608.25122 (Window 1 read box)

**Complement claim.** Kestrel states the one-direction framing itself. §I para 2 (p.1): existing discovery scanners identify RSA/EC/DH only; asked whether a binary contains ML-KEM or ML-DSA they return no answer. §XII (p.20): discovery to date has been oriented in a single direction, toward what a migration must remove. §III.B (p.5): the method is complementary to, not competing with, the QED line. Scope boundary, §IV para 4 and §X (p.7,19): lattice schemes with a stored NTT table only (ML-KEM, ML-DSA); SLH-DSA, FN-DSA and code-based schemes excluded; runtime-generated tables defeat it.

Ruling against the proposal's complement clause: **confirmed — the clause describes the two works as complements on the same stripped/static regime**.

**Transformation-set comparison** (§VII.C, Table I, p.12). Kestrel's C column: -O0 baseline with symbols / optimised (-O2, -O3, -Os as a single cell) / `strip` / `-static` / LLVM instruction-substitution obfuscation. Against C1–C12: the same three axes (opt × strip × static/dynamic); Kestrel adds obfuscation, has **no LTO cell**, and treats optimisation as one cell rather than measuring degradation between levels. Its headline result (128/128 recall, 0 FP over 6,224 binaries, §VIII.A–B) is a claim about constant-table survival, not function-body matching. The tables-doc §3.3 statement that no one has published FID degradation from -O0 to -O2 is **not** touched by Kestrel.

**Supports:**
- Thesis framing (tables doc §3.3 heading): Kestrel Fig. 2 (p.6) marks QED ✗ on "survives strip and static link"; §III.B quotes QED's own scope statement.
- Constants channel: §I para 5 and §XI (p.2,19) — constant matching is a general technique, AES S-box named as the classic case; evasion is cheap but unpracticed because there is no incentive. Same defence our findcrypt-class channel needs.
- Window 4 kionactf note: §III.A (p.5) characterises kionactf as constant-and-instruction YARA rules for stripped/static binaries covering ChaCha20, RC4, AES, DES, MD5, SHA-1/2/3, Base64 — no asymmetric primitive. Our RSA/EC/DH rows sit in that gap.
- FIDB version-specificity (tables doc §2): §IX (p.19) — constants are a property of the standard, not of a codebase; independent implementations converge on identical tables. The exact contrast with function-body hashes.

**Refutes:** tables doc v5 §4.1 line 171, "PQC detection in stripped static binaries is genuinely unpublished" — Kestrel is that paper. Corrected in v6 (§3 below).

**Nuance not to inherit:** §III.B says QED "reads a name that stripping removes." QED P1/P2 read `.dynsym`, which `strip` leaves; only `.symtab` goes. Kestrel overstates the dynamic-stripped case; our C2/C6/C10 open question (tables doc §7) stands and Kestrel does not settle it.

**ML-QED-Lite via Kestrel's references** (§III.B and refs [26], [27], p.5): Kestrel describes the QED line continuing through 2026 with lighter, machine-learning-based successors and cites QED-Lite (Kim et al., ePrint 2026/660) and ML-QED-Lite (Lee and Seo, ePrint 2026/1419). Lineage direction QED → QED-Lite → ML-QED-Lite confirmed from a third party; same group (Seo) on both Lite papers. Kestrel also gives QED's archival citation — IEEE Access vol. 12, pp. 189271–189289, doi 10.1109/ACCESS.2024.3516716, arXiv 2409.07852 — for the reference list.

### 1.2 QED — Rattanavipanon, Suaboot, Werapun, IEEE Access 12 (2024) (Window 2 full-read box)

**§VIII quote, verbatim** (§VIII para 2, second limitation, p.11): "Second, QED currently assumes executables are dynamically linked with quantum-vulnerable cryptography libraries."

Companion design-premise statement, §III para 2 (p.3): executables that implement cryptography themselves or statically link a library are considered out of scope. §III is the premise; §VIII is the admitted limitation. Both anchored for the related-work chapter.

**P3 preconditions** (§IV R3, §V.C, Algorithm 3, §VI.A; p.3,6,7,8):
- Inputs: the P2 file path; the QV API edge set from `.dynsym` intersection (P2, §V.B); the `main` address (`GetMainAddress`, Alg. 3 line 4); a static call graph per file on the path, built with angr (§VI.A).
- Reads from the binary: `DT_NEEDED` (P1); `.dynsym` imports/exports (P2); `main` symbol plus code for call-graph construction (P3).
- What breaks without each: no `DT_NEEDED` → P1 never fires (static link); no QV import in `.dynsym` → P2 never fires (static link; symbols resolved at link time); no `.symtab` → `main` lookup unspecified — the paper never states how `main` is found when `.symtab` is absent. **This is the C2/C6/C10 open question; recorded as "unspecified in the paper, to be measured," not as a known failure.**
- Named failure mode: indirect calls / function pointers → false negatives (§V.C accuracy paragraph; §VI.E, curl; §VIII limitation one). Conservative mode (§V.C) falls back to P2 evidence rather than returning nothing. The Window 6 "QED P3 mode for the Table 1 baseline" box cites §V.C for the two modes.

**Supports:**
- Held-out 3.3.1 like-for-like (tables doc §2): §VI.B footnote 5 (p.8) — synthetic set built on the `openssl-3.3.1` tag. Confirmed.
- "Port OpenSSL's own example programs — the approach QED took" (tables doc §5): §VI.B (p.8) — ported example programs, five primitives per library (SHA-512, AES-256, DH, RSA, ECDSA; three QV). Confirmed.
- Static linking as a category absent from QED's world (tables doc §3): §III para 2. Confirmed.
- Window 6 reachability third value ("blocked at an indirect call"): §VIII limitation one and §VI.E curl. Our three-way output is the honest form of what QED collapses into a false negative.
- §II.A (p.2) is the source of the claim that look-up tables may be disturbed by aggressive optimisation. The Q1 result (1 Sept log §4, §7: stock asm carries the tables; `no-asm` changes byte order, not presence) is direct evidence on that sentence; the report may say so.

**Refutes:** nothing in the tables doc.

### 1.3 QED-Lite — Kim et al., ePrint 2026/660 (Window 2 skim box, QED-Lite half)

**Lineage direction.** §1 para 3 and §2.4 (p.2,5): QED-Lite inherits P1 from QED, is not intended to replace QED, and is a lightweight approximation for first-pass screening. Descends from QED; a filter in front of it, not a successor to P3. With Kestrel [27] (§1.1): QED → QED-Lite → ML-QED-Lite. **Box half-closed;** ML-QED-Lite abstract/intro/conclusion still to skim.

**Method in one line:** `DT_NEEDED` (two hops) → library version from `.comment`/`.rodata` prefix strings, then SONAME, then bare version string → tier by version DB (Table 2: OpenSSL < 3.0 `QUANTUM_VULNERABLE`, 3.0–3.4 `HYBRID`, ≥ 3.5 `PQC_READY`). No P2, no P3, no angr. 0.84 s / 22.9 MB versus QED's minutes / ~5 GB (abstract, §4.2).

**Supports:**
- Dynamic-only boundary holds across the whole QED lineage: §3.5 `NO_CRYPTO_DEP` explicitly covers statically linked libraries; §5.2; §5.3 future-work item one (p.15).
- The 10 GB / `ulimit -v` note (tables doc §7): abstract and §2.4 put QED P3 at up to 5 GB RAM and over ten minutes per dataset — confirmation from the follow-on group.
- Banner channel: §3.3 STEP 3 version fingerprinting is the same signal as the `OpenSSL 3.3.1` string `strings` showed in `prov_331` (15 Sept log §1).

**Sharpens:** the version-as-proxy method classifies our corpus backwards — every 3.5.8 dev-split binary `PQC_READY` (Table 2) while calling only RSA/EC/DH; every 3.3.1 held-out binary `HYBRID`. A one-sentence, citable example for the evaluation chapter that "library version supports PQC" ≠ "binary uses PQC"; strengthens the Table 3b incidental category. [rec] Add to the Window 8 evaluation-chapter box text when Window 8 opens.

**Reference housekeeping:** the copy read is titled "QED-Lite: Lightweight Detection of Quantum-Vulnerable ELF Binaries via Cryptographic Library Version Fingerprinting"; Kestrel [26] cites 2026/660 as "QED-Lite: a lightweight tool for post-quantum cryptography migration screening of executables." ePrint versions differ; pin the version and date in the reference. version/date of the copy read: 2026/660

## 2. Findings

- **Windows 0–2 exit-criteria review.** Before the reads: four boxes open from prior windows — Window 1 Kestrel read (carried into Window 2 on 6 Sept, never re-annotated for Window 3, so it fell out of the 15 Sept closure note), and the three Window 2 boxes the 15 Sept log named. After today: Window 1 fully closed; Window 2 has the QED description-JSON box and the ML-QED-Lite half of the skim box open.
- **The complement framing is Kestrel's own words, not our gloss.** The proposal's [11] claims ride on §I, §III.B and §XII directly.
- **QED's stripped-dynamic behaviour is unspecified in the paper.** P1/P2 read `.dynsym` and survive `strip`; P3's `main` lookup is described only via `GetMainAddress` with no fallback stated. C2/C6/C10 measure it; nothing in any of the three papers pre-empts the result.
- **QED-Lite classifies by library version, which inverts on our corpus.** Worth one sentence in the report; no change to any table.
- **No tables-doc claim other than §4.1 line 171 was contradicted** by the three papers. The FID-degradation claim (§3.3), the held-out rationale (§2), the example-program approach (§5), and the QED scope statement (§3, §7) all confirmed.

## 3. Tables doc v6 (commit `063f1d4`)

Three edits, no table, schema or corpus change:
- **Header:** v6 line above the v5 line; v5 and v4 lines retained.
- **§4.1 line 171:** future-work paragraph rewritten — PQC detection in stripped static binaries is now published (Kestrel [11]); Kestrel is the complement; the open future-work item becomes hybrid pairing recognition; still one paragraph in the paper, not two programs in the corpus.
- **§10:** new subsection "17 September — v6" with one row.

## 4. Corrections (this log)

- Tables doc v5 §4.1 line 171 ("PQC detection in stripped static binaries is genuinely unpublished and looks tractable") — true on 27 Aug; superseded by Kestrel (arXiv 2608.25122, Aug 2026). Corrected in v6 (§3).
- 15 Sept timetable, Window 3 v5 box: "commit `<hash>`" placeholder was never filled; should have read `f855dc5`. Filled in `efb8e17`.
- 15 Sept timetable, Window 2 closure note: "three unchecked boxes carried into Window 3" omitted the Window 1 Kestrel box, carried into Window 2 on 6 Sept and never re-annotated. Closed today directly from Window 1; no re-annotation needed.
- 15 Sept log §7: footnote 6(a) sync recorded as *done / pending* with neither struck. State: **done 2330 local on 15 Sept**.
- 17 Sept chat: the §4.1 line was first cited as "tables doc §5"; correct location is §4.1, line 171. Recorded here so the log matches the doc.

## 5. Timetable

Edits in `CS6727_Timetable.md`, committed `efb8e17` ahead of this log:
- Header: "**updated Thursday 17 September 2026** (Kestrel and QED read boxes closed; QED-Lite half of the Lite skim closed; tables doc v6 — see the 17 Sept progress log)".
- Window 1: Kestrel read box ticked, citing this log §1.1.
- Window 2: QED full-read box ticked, citing §1.2; Lite skim box left open, annotated "QED-Lite half closed 17 Sept (§1.3); ML-QED-Lite skim outstanding — carried into Window 3".
- Window 3: v5 box placeholder replaced with `f855dc5`; new ticked box for tables doc v6, commit `063f1d4`.
- Window 8: related-work box annotated with source pointer to this log §1.

## 6. Files on disk at hand-off

| Path | State |
|---|---|
| `docs/CS6727_QuantumReadiness_Empty_Results_Tables.md` | v6, committed `063f1d4` |
| `docs/CS6727_Timetable.md` | 17 Sept edit, committed `efb8e17` |
| `docs/CS6727_Progress_Log_2026-09-17.md` | this file, committed `<E>` |
| `step4b/results/t6_331/` | unchanged since `2870ec4` |
| `$HOME/cs6727-scratch/t6-331/{prov_331,aes_331}` | throwaway probes (footnote 1); not in the repo; untouched |
| `corpus/lib/openssl-*/` | five frozen trees; untouched |
| `apt-mark showhold` | six holds, unchanged since 15 Sept UTC (14 Sept log §3); no apt activity this session |
| Paper copies (Kestrel, QED, QED-Lite markdown) | not in the repo; location: host machine |

## 7. Commit list for this hand-off

- `063f1d4` — `docs: tables doc v6 — §4.1 future-work paragraph corrected for Kestrel (arXiv 2608.25122); §10 v6 row`.
- `efb8e17` — `docs: timetable — Kestrel and QED read boxes closed 17 Sept, Lite skim half, v5 box hash filled, v6 box added`.
- `<E>` — `docs: 17 Sept log — Kestrel, QED, QED-Lite reads (R); tables doc v6 and timetable corrections recorded` (this file).

Before each: `git status --short` before and after staging; `git grep --cached -n -E '/home/[A-Za-z]'` — the two accepted lines only. Push; then footnote 6(a) sync of this log, the timetable and the tables doc to the Windows side — *done <time> local* / *pending*.

## 8. Next

1. **Window 3 opens on the generator** — unchanged from the 15 Sept log §8 item 1. In order: the static-PIE decision (`-no-pie` or `image_base`; the `0x100000` rebase note), `prog_opt`/`lib_opt` in the generator's manifest writer (closes the box), the `no-asm` probe subset in the generator config. All three are design decisions to take before the first corpus binary; none needs a build.
2. **Carried from Window 2:** QED description JSON into `versions.txt` (one command); ML-QED-Lite (ePrint 2026/1419) abstract/intro/conclusion skim — closes the second half of the Lite box; record under (R) with the same anchors.
3. `des_ecb` verification against the frozen `3.5.8-O2` tree once the program exists.
4. Footnote 6(a) sync after `<E>` is pushed, if not already recorded in §7.
5. Reference list (Window 8, not urgent): pin QED to the IEEE Access citation from Kestrel [9]; pin the QED-Lite ePrint version read (§1.3).
