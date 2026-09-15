# CS 6727 Progress Log — 15 September 2026 (Table 6's 3.3.1 column closed; Window 2 closed; tables doc v5)

Continues `CS6727_Progress_Log_2026-09-14.md`. Covers one chat, Tue 15 Sept: the §5 step 1 rerun of the Q1/Q2 fixtures against the frozen 3.3.1 build, the first edit to the tables doc since 27 Aug, and the closure of Window 2. Prepared with Claude (Anthropic), claude.ai chat interface.

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (V) = web-verified. **(sbx)** = executed in Claude's sandbox container — a syntax or format check, not a result. **[rec]** = Claude recommendation not yet ruled on.

**To resume in a new chat:** upload this log, the repo copies of `CS6727_Timetable.md` (15 Sept version) and `CS6727_QuantumReadiness_Empty_Results_Tables.md` (v5), then state **"Start Window 3: static-PIE decision and `prog_opt`/`lib_opt`."** The 14 Sept log is needed only for the build details (§1 there); the 1 Sept log only for the Q1 signature matrix. Repo state at hand-off: **`<D>`** on `origin/master` (this log and the timetable), on top of `f855dc5` (tables doc v5) and `2870ec4` (Table 6 evidence).

---

## 1. Table 6 — 3.3.1 column (T)

`step4b/prov_test.c` and `step4b/aes_test.c` (the 1 Sept sources, unchanged) compiled 15 Sept in `$HOME/cs6727-scratch/t6-331/` at `-O2` with `-I$TREE/include` first on the command line, linked by archive path against the frozen `corpus/lib/openssl-3.3.1-O2/libcrypto.a` (sha256 `56b241ee…52cc`, provenance block 4), glibc dynamic, `-Wl,-Map` on the AES fixture — the same shape as the 1 Sept Q1/Q2 links. `ldd` shows no libcrypto; `prov_331` banner `OpenSSL 3.3.1 4 Jun 2024`; bare `3.3.1` in `aes_331` via `strings -n 4`. Binaries `prov_331` `e53a6547a829735dfa18b19ab7ecc4df7797820aec1378db1b99ee9cead191fc`, `aes_331` `987a2b25225e539e4f1d18e99bc1ff072da2d8ffd9fc6f3b4059e82180a04980`, kept in scratch, not committed.

The include order is a new constraint since 1 Sept: `libssl-dev 3.6.2-1` has been on the machine since the 8 Sept apt run (14 Sept log §3), so a fixture compiled without the tree's headers first would silently mix 3.6.2 headers with 3.3.1 objects. Neither fixture was affected; the banner check above is the evidence.

Output, verbatim (T):

```
$ ./prov_331
library: OpenSSL 3.3.1 4 Jun 2024
-- default provider only --
AES-128-CBC    : FETCHED
AES-256-GCM    : FETCHED
DES-EDE3-CBC   : FETCHED
DES-EDE-CBC    : FETCHED
DES-ECB        : not available
DES-CBC        : not available
-- asymmetric test --
RSA          : FETCHED
EC           : FETCHED (group OK)
DH           : FETCHED (group OK)
-- digests --
SHA2-256     : FETCHED
SHA2-512     : FETCHED
-- after OSSL_PROVIDER_load(NULL, "legacy") --
legacy provider load: OK
DES-ECB        : FETCHED
DES-CBC        : FETCHED

$ ./prov_331 legacy-first
library: OpenSSL 3.3.1 4 Jun 2024
-- legacy loaded before any fetch ==
legacy provider load: OK
AES-128-CBC    : not available
DES-ECB        : FETCHED
-- after explicit OSSL_PROVIDER_load(NULL, "default") --
default provider load: OK
AES-128-CBC    : FETCHED

$ ./aes_331
ct bytes: 48, first: cd40
```

Every cell equals the 3.5 column: AES, TDEA (both keying options), RSA, EC P-256, DH ffdhe2048, SHA2-256/512 from the default provider; single DES only after `OSSL_PROVIDER_load(NULL, "legacy")`; loading legacy first suppresses default auto-activation until `default` is loaded explicitly, so the `des_ecb` generator rule (1 Sept log §3.2) holds for the held-out rows too. `aes_331`: 48 bytes, first `cd40` — same as `aes_b1` (3.5.8, `step4b/results/q1q2/`), and the same value as an independent recomputation of the fixed inputs with `openssl enc` (sbx), so the match is a correct answer twice, not the same wrong answer twice.

Nothing here is new; the column is a confirmation, which is what the held-out design wants.

Results and the tables-doc §4.2 edit committed `2870ec4`: `step4b/results/t6_331/prov_331_default.txt`, `prov_331_legacy_first.txt`, `aes_331.txt`, `aes_331.map`, `t6_331_hashes.txt`. `aes_331.map` and `t6_331_hashes.txt` had the literal home path replaced with `$HOME` by `sed` before staging (footnote 6(c)); no other edit to any output file. Window 2 box ticked (§5).

## 2. Tables doc v5 (commit `f855dc5`)

First edit since v4 (27 Aug). The doc is the contract the generator is written against, and Window 3 starts this week, so the contract had to say what the manifest actually carries before the code reads it. Edits, all recorded in §10 v5 of the doc:

- **Header:** v5 line above the v4 line; v4 text retained.
- **§3.1:** "4 library builds total" → five, with the `build_openssl.sh` ids and the provenance file named; never rebuilt in place.
- **§3.3:** rewritten from "pending axis decision" to decision 9 as taken. States up front that the v4 premise (stock asm ⇒ no AES table) was inverted by Q1 on 1 Sept — stock asm carries the tables; `no-asm` changes their byte order, not their presence — then the Q4 FID cross-opt result, then the decision: subset probe, one build, ≤5 programs, static, -O0, `asm=false`, rows outside the 240 and the held-out split, one Table 4 row, expected result recorded before the run, per-level-FIDB caveat.
- **§4.2:** heading marked resolved; 3.3.1 column and footnote (`2870ec4`); one-evening rule retired — no cell needed it.
- **§5 / §6:** probe binaries outside the 240 count and never in the held-out set; "no FIDB is ever built from 3.3.1" repeated here.
- **Table 4:** probe-row paragraph — generated by the analysis script with Table 4 or as 4a, states which FIDB it was scored against, replaces the would-be "FID rows are asm-only" footnote.
- **§8:** `no-asm` (probe only) row added to the dimension table; "the one live scope question" paragraph resolved.
- **§9 schema:** `opt` → `prog_opt` + `lib_opt`; `probe` flag added; `library_build_id` is now the `build_openssl.sh` id so a row resolves to one provenance block; notes for each; `image_base` (or generator-side `-no-pie`) noted as pending the static-PIE box.
- **§10:** v5 decision table; net-impact table annotated (library builds 5 from v5); open items 1, 3, 5 marked closed (decision 9 on 14 Sept; Table 6 on 15 Sept; proposal submitted 1 Sept with the pinned claim sentence), 2 and 4 remain as Window 4 boxes.

Two Window 3 decisions were taken ahead of their boxes and are marked reversible in the §9 notes: `probe` as a manifest flag rather than a separate manifest, and the configuration label (C1–C12) defined by `lib_opt`, with `prog_opt` recorded but not scored. Reversing either is a one-line edit to §9, not a v6.

## 3. Findings

- **3.3.1 provider placement matches 3.5.8 exactly (T).** TDEA in `default`, single DES in `legacy`, auto-load suppression rule identical. The held-out rows need no special handling beyond the `des_ecb` explicit loads already in the Window 3 box.
- **The Q1/Q2 fixtures are reusable as-is across versions.** No source change was needed for 3.3.1; the same two files can serve as the 3.5.8 vs 3.3.1 functional check for the generator's fixtures if wanted.
- **`-Wl,-Map` for 3.3.1 now exists** (`aes_331.map`, home path sanitised). Not read this session; it is the 3.3.1 counterpart of the 1 Sept §4.1 member lists and the first input for `linked_not_reachable` on held-out static rows when the generator reaches them.
- **Window 2 closed 15 Sept**, two days after its dated end. The builds — the thing Window 3 depends on — closed 14 Sept; Table 6 closed 15 Sept. Three boxes carried into Window 3 under the Window 1 precedent: the QED description-JSON box and the two reads (the reads were already slipping per the 14 Sept log §5 item 3 and the slack note).

## 4. Corrections (this log)

- 14 Sept log §5 item 1 said the 3.3.1 rerun "needs the tables doc and the fixture sources uploaded — a fresh chat"; it also needed the 1 Sept log, which is where the Q1 link shape (`-O2`, `-Wl,-Map`, libcrypto static / glibc dynamic) is recorded. The first draft of this session's compile line used `-O0` on the wrong rationale (the 3.3.1 *corpus* rows' program-opt rule, which does not apply to Table 6); corrected to `-O2` before anything was compiled. Resume lines should name the 1 Sept log whenever a 4B fixture is rerun.
- Tables doc v4 §3.3 (stock asm ⇒ no AES table) — superseded by the 1 Sept Q1 result and now corrected in the doc itself (§2 above). The 1 Sept log §7 recorded the inversion; the doc had carried the stale statement since.
- Tables doc v4 §3.1 "4 library builds total" and §8/§10 "pending `no-asm` axis" — stale since 14 Sept; corrected in v5.

## 5. Timetable

Edits in the accompanying `CS6727_Timetable.md` (commit `<D>`):
- Header: "updated Tuesday 15 September 2026 (…see the 15 Sept progress log)".
- Window 2: dates struck through; "window closed 15 Sept 2026" note; Table 6 box ticked citing `2870ec4`; QED-JSON box and both read boxes annotated *carried into Window 3*, left in place per the Window 1 precedent.
- Window 3: new first box — tables doc v5 committed before the first corpus binary — ticked, commit `f855dc5`; `prog_opt`/`lib_opt` box annotated "contract written in tables doc v5 §9; closes on the generator's first manifest row".

## 6. Files on disk at hand-off

| Path | State |
|---|---|
| `step4b/results/t6_331/` | committed `2870ec4`; five files; home path sanitised in the map and hash file |
| `$HOME/cs6727-scratch/t6-331/{prov_331,aes_331}` | throwaway probes (footnote 1); not in the repo |
| `docs/CS6727_QuantumReadiness_Empty_Results_Tables.md` | v5, committed `f855dc5` |
| `docs/CS6727_Timetable.md` | 15 Sept edit, committed `<D>` |
| `corpus/lib/openssl-*/` | five frozen trees; untouched this session |
| `apt-mark showhold` | six holds, unchanged since 15 Sept UTC (14 Sept log §3); no apt activity this session (footnote 2) |

## 7. Commit list for this hand-off

- `2870ec4` — `step4b: Table 6 3.3.1 column (T) — prov_331/aes_331 against frozen 3.3.1-O2, all cells match 3.5; results in step4b/results/t6_331` (five result files + tables doc §4.2).
- `f855dc5` — `docs: tables doc v5 — decision 9 resolved as subset probe, five builds, Table 6 complete, §9 schema prog_opt/lib_opt/probe`.
- `<D>` — `docs: 15 Sept log — Table 6 3.3.1 column, tables doc v5; timetable: Window 2 closed (three boxes carried), v5 box in Window 3` (this file and the timetable).

Before each: `git status --short` before and after staging; `git grep --cached -n -E '/home/[A-Za-z]'` — the two accepted lines only. Push; then footnote 6(a) sync of this log, the timetable and the tables doc to the Windows side — *done <time> local* / *pending*.

## 8. Next

1. **Window 3 opens on the generator.** In order: the static-PIE decision (`-no-pie` or `image_base`; the `0x100000` rebase note), `prog_opt`/`lib_opt` in the generator's manifest writer (closes the box), the `no-asm` probe subset in the generator config. All three are design decisions to take before the first corpus binary; none needs a build.
2. **Carried from Window 2:** QED description JSON into `versions.txt` (one command); QED full read; QED-Lite / ML-QED-Lite skim. Skims, not evenings, per the slack note.
3. `des_ecb` verification against the frozen `3.5.8-O2` tree once the program exists.
4. Footnote 6(a) sync after `<D>` is pushed, if not already recorded in §7.
