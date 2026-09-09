# CS 6727 Progress Log — 8–9 September 2026 (QED install (T); smoke run (T); openssl-CLI P3 false negative verified in Ghidra (T); QED paper partial read; observations; repo-scrub checklist)

Continues `CS6727_Progress_Log_2026-09-05_Addendum2.md`. Covers one chat, Tue 8 – Wed 9 Sept: the Window 1 **QED install** criterion (carried into Window 2) executed and closed; the end-to-end smoke run; verification of the smoke run's phase-3 miss in Ghidra; a partial read of the QED paper from a markdown copy; and the state of the repo at hand-off, **which has not yet been committed**. Prepared with Claude (Anthropic), claude.ai chat interface.

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (V) = web-verified. Recommendations by Claude that the student has not yet ruled on are marked **[rec]** and are not decisions.

**To resume in a new chat:** upload this log, `CS6727_Progress_Log_2026-09-05_Addendum2.md`, `CS6727_Step4B_Prep.md`, the **repo copy** of `CS6727_QuantumReadiness_Empty_Results_Tables.md`, and `CS6727_Timetable.md`, then state **"repo scrub (§8), then Q4."**

---

## 1. Status at session start (Tue 8 Sept)

Window 1 closed 6 Sept with four criteria carried into Window 2: QED install, Q4, snapshot 4, Kestrel read. Window 2 (Mon 7 – Sun 13 Sept) unstarted. Ruling for the evening: QED install first, because its `apt` work gates the frozen builds (footnote 2); Q4 after. Whether the Addendum 2 §7 commit list (both 5 Sept addenda, the submitted report `.md`, the edited timetable) was committed was **not confirmed in this chat** — verify in §8.

## 2. QED install — (T), closed

### 2.1 Last deliberate `apt` (8 Sept)
`apt update && apt full-upgrade`, then `apt install python3-dev build-essential cmake autoconf libtool libssl-dev graphviz graphviz-dev time` (`time` added to the prep §6 list: `/usr/bin/time -v` supplies peak RSS for QED and Q4). **Times of both commands still owed in `versions.txt` line 9** (item 45). Holds set: `apt-mark showhold` → `binutils clang gcc openjdk-21-jdk`. `libc6-dev` not held and `gcc-15` (the real package behind the `gcc` metapackage) not held — decision owed (item 45); a hold is a dpkg selection, not `apt` package activity, so adding one does not breach footnote 2.

**Toolchain unchanged post-upgrade (T):** gcc 15.2.0-17, GNU ld 2.46, glibc 2.42-16, clang 21.1.8, OpenJDK 21.0.11, kernel 6.18.33.2-microsoft-standard-WSL2 — identical to the pre-upgrade block. Consequence: Q1–Q3 probe builds and the Window 2 frozen builds share a compiler; the "which toolchain built the corpus" caveat evaporates. perl 5.40.1 (Configure) recorded for the first time.

### 2.2 Interpreter and tool
`uv 0.12.10` via `astral.sh/uv/install.sh` (not `apt`); uv-managed CPython **3.10.21**. QED clone at `~/cs6727/tools/qed`, commit **`04c44fa` (2 Apr 2025)** — the repo has not moved since the 29 Aug (V), so prep §6 stands. `install.sh` not executed (uses bare `pip3`); its pip lines replicated in `~/cs6727/tools/qed-venv` (`uv venv --python 3.10`).

### 2.3 Dependency drift and pins
`angr==9.2.20` **pin held**. Import failed with `AttributeError: module 'pycparser' has no attribute 'ply'` — the pycparser that resolved today no longer bundles PLY, which angr 9.2.20's `sim_type.py` reaches into. **Transitive pin added: `pycparser==2.22`** (the failing version number was not captured in the chat — record from `qed-requirements.txt` history if wanted). This is not a deviation from the paper's angr version. The first smoke attempt crashed at import because the pin was not in effect in the venv at run time (cause not established: never applied, or overwritten by a later `uv pip install`); re-pinned, verified with `python -c "import pycparser.ply; import angr; print(angr.__version__)"` → `9.2.20`, then rerun.

**Trap recorded:** `uv venv` creates venvs without `pip`; a bare `pip show` resolves to the system pip and reports the venv package "not found." Use `uv pip …` inside uv venvs. Same trap produced a wrong `Python 3.10.21` system line in `versions.txt` when `python3 -V` ran with the venv active (fixed).

### 2.4 Files
- `versions.txt` (persistent environment; terse one-fact-per-line style retained): original block + `# 2026-09-08 post-upgrade …` block. **Hand-fills owed:** the two `<HH:MM>`; bare `ghidra` line → `ghidra 12.1_PUBLIC` plus the line `GHIDRA_INSTALL_DIR=$HOME/tools/ghidra_12.1_PUBLIC`; dated comment above the original block; hold line re-pasted after the item-45 decision.
- `requirements.txt` (root) = harness venv freeze (pyghidra 3.1.0, jpype1 1.5.2, pandas 3.0.5, numpy 2.5.2, pyelftools 0.33, jsonschema 4.26.0; Python 3.13.12). **`qed-requirements.txt`** (root, beside it) = `uv pip freeze` of the working QED venv. Two venvs, two freeze files; never merge.
- Ghidra install path (T): **`$HOME/tools/ghidra_12.1_PUBLIC`** — outside the repo, alongside nothing else that is versioned. Goes into `versions.txt` as `GHIDRA_INSTALL_DIR=$HOME/tools/ghidra_12.1_PUBLIC`; a fact that is obvious now and unrecoverable from a clean-image rebuild in November.

## 3. Smoke run — (T), pass

`step4b/qed-smoke/`: `in/` = `qv_openssl_cli` (copy of `/usr/bin/openssl`, dynamic, Debian-stripped), `neg_hello` (from `hello.c`, negative control), `dyn_prov` (`prov_test.c` linked dynamically against system libcrypto via the new `libssl-dev`). Run: `ulimit -v 10485760` + `/usr/bin/time -v timeout 30m python qed.py in out`, from the `qed-smoke/` directory (relative paths). QED's synthetic dataset **not used** (its `openssl-install.sh` builds 3.3.1; deferred).

**Numbers:** exit 0; wall **1:50.82**; peak RSS **1,401,292 KB (~1.34 GiB)** on a 1.1 MB dynamic binary. `app_cfg_time`: openssl 39.04 s, dyn_prov 0.15 s; `lib_cfg_time`: `libssl.so.3` 56.54 s (`libcrypto` is not CFG'd — the trace stops at the library's export boundary). ≈96 s of 111 s wall was angr CFG construction, two-thirds of it on `libssl`, which contributed to no verdict.

**Verdicts by phase:**
| Binary | P1 (file dep) | P2 (API names) | P3 (trace, normal mode) | Truth |
|---|---|---|---|---|
| `neg_hello` | dropped (no libcrypto) | — | — | non-QV ✓ |
| `dyn_prov` | kept | kept: 4 APIs (`EVP_PKEY_CTX_new_from_name`, `_set_group_name`, `_keygen_init`, `_CTX_free`) | kept: `main → probe_asymmetric → EVP_PKEY_CTX_new_from_name → libcrypto` | QV ✓ |
| `qv_openssl_cli` | kept | kept: ~90 `EVP_PKEY_*` / `OSSL_STORE_*_PKEY` names | **dropped — no trace** | QV → **P3 false negative** |

**Outputs:** `out/{dependency,api,trace}.txt` (EV₁/EV₂/EV₃ as JSON), `{dependency,api}.png` (byte-identical — P2 removed no nodes after P1), `*.prof` (cProfile per phase; Table 8 input), `*.pickle` (P1/P2 NetworkX graphs; `trace.pickle` 76 MB = angr state — **gitignored**). `api.txt`'s `api` list = imports ∩ libcrypto exports ∩ QED's QV description list; it is a set from `.dynsym`, not call sites. `dependency.txt` lists only root + shortest paths, so `libssl` (in the graph, hence CFG'd) is absent from the report.

## 4. Openssl-CLI P3 false negative — mechanism verified in Ghidra (T), 9 Sept

Scratch Ghidra project `smoke-cli` (not repo material; see item 46), binary `qv_openssl_cli`, default analysis. Chain, with addresses:

- `main` (recovered from `entry` → first arg to `__libc_start_main`) → `FUN_00173940` = **`do_cmd`** (not inlined; `FUN_00173b70` = `prog_init`, builds the `LHASH`).
- In `do_cmd`: `OPENSSL_LH_retrieve` by command name, then **`00173a15  CALL qword ptr [RBX + 0x10]`** — indirect through the `func` field of the selected `FUNCTION` row. Unresolvable statically; Ghidra creates no call edge.
- Dispatch table: 40-byte rows in 3.x (`type` @0 + pad, `name` @8, `func` @0x10, `help` @0x18, `deprecated_alternative` @0x20). `pkeyutl` row at **`002087c8`** → **`FUN_0017ab40` = `pkeyutl_main`** (renamed) → `PTR_DAT_001fd9e0` (options). Second string XREF `00208900` explained: it is the `rsautl` row's `deprecated_alternative` field ("use pkeyutl"); `rsautl_main` = `FUN_00182db0` (not tested — single-witness result).
- `pkeyutl_main` contains a call to `EVP_PKEY_encapsulate_init` (on QED's P2 list in `api.txt`); source-path string `../apps/pkeyutl.c` present (Debian kept `__FILE__`), independent confirmation of identity.
- **References to `pkeyutl_main`: 1 DATA (`002087d0`, the table), 2 unwind metadata (`.eh_frame` FDE `001e8b1c`, `.eh_frame_hdr` index `001eddb4`), 0 CALL. Function Call Trees → Incoming Calls: empty.**

**Reading:** a reproduction, on a distribution-packaged binary, of the limitation the QED authors report themselves (§VI-E-1, `curl`; §VIII limitation 1: indirect calls / function pointers), with the mechanism traced to one instruction. Not a discovery; write it as the related-work contrast in the tables doc's register (scope boundary chosen by the authors, verified). It does **not** yet show the three-valued outcome is better (Window 6–7), and says nothing about static binaries — the actual comparison site, which the paper places out of scope.

## 5. QED paper — partial read from markdown (Claude; student's full read still owed)

Read for this chat: §III, §V-B/C, Algorithms 2–3, §VI-A/C/E-1, §VIII. **The Window 2 read criterion is not closed by this** — the §VIII verbatim extraction and the §IV–V P3-precondition confirmation are the student's to record.

- **Accuracy is cumulative and monotone.** Table 2 columns are P1, P1+P2, P1+P2+P3; each phase runs only on the previous phase's survivors, so later phases can only remove executables: TNR non-decreasing (0 → 50 → 100 %), TPR non-increasing. The 100 %/100 % headline is P1+P2+P3 on the synthetic set. Real-world: one P3 FN (`curl`), attributed to function-pointer indirection.
- **P3 has two modes** (§V-C): *normal* — no trace ⇒ non-QV; *conservative* — no trace ⇒ QV with EV₂ returned for manual review. The smoke run was normal mode. → item 42.
- **Unit of classification is the executable** (§III: QV = at least one path from `main` to a QV API). P2 works on the `.dynsym` set (cannot count call sites); Algorithm 3 returns the **first** trace found and stops (one trace per executable, not per API or algorithm). QED never claims a per-algorithm inventory.
- **The QV API list is analyst input** ("Cryptolib Desc." JSON, §V), compiled manually or by keyword filter. The description file shipped in the clone produced the smoke verdicts and must be pinned like the angr version. → item 43.
- Paper target: OpenSSL 1.1 (`RSA_sign`, `EC_KEY_*`, `DH_compute_key` — algorithm-specific names). §VIII limitation 2: static linking out of scope.

## 6. Observations parked under item 23 (not tasks)

- **API-name channel identifies the interface, not the algorithm, on 3.x.** Correction of an earlier inference in this chat: `EVP_PKEY_encapsulate` in the openssl-CLI import list was read as ML-KEM evidence — **wrong**; the 3.x KEM interface is generic (RSA as RSASVE since 3.0, EC/X25519/X448 via DHKEM since 3.2, ML-KEM/hybrids in 3.5). The durable point: `dyn_prov` uses RSA, EC and DH through one API name at three call sites; the algorithm exists only as the runtime string argument. Name-level detection could identify the algorithm against the paper's 1.1 target; the 3.x generic EVP interface widened that gap. Recovering "which algorithm" from names needs reachability + argument recovery — the fifth-channel idea, still out of scope.
- **Granularity consequence for the tables.** Table 1 (executable-level detection) is the only fair QED comparison surface; Tables 2 and 5 correctly have no QED column because they ask questions QED does not define (§III). One sentence in the evaluation chapter should say so. Framing line for the design chapter: the detector emits CBOM-shaped output (per-binary, per-algorithm, parameters where recoverable); QED emits a triage list. Ties to the CBOM-literature boundary note on ref [7].
- **Cost.** QED's P3 spends its time on CFGs for every library in the dependency graph, not just those on a verdict path (`libssl`, 56 s, no effect). On static images the whole of libcrypto is inside the executable with no export boundary to stop at — the mechanism behind the paper's ~5 GB figure and the reason for the `ulimit` habit.

## 7. Corrections and supersessions (this chat)

- "ML-KEM behind `EVP_PKEY_encapsulate`" → **struck** (§6).
- "QED never reached that code" → clarified: **P2** saw the *names* (from `.dynsym`, no code read); **P3** could not reach the *code*; in normal mode P3's answer wins.
- Dispatch-table row "32 bytes" → **40 bytes** in 3.x (fifth field `deprecated_alternative`).
- Ghidra function renamed `pkeyutl_main` (the chat's `pkeyutil_main` spelling is a typo).
- `rsautl_main` second-witness check → **not run**; struck from the §4 log line.

## 8. Repo scrub — first task of the next chat (nothing from this chat is committed)

Expected delta versus the Q3 state (`5945859`, plus the Addendum 2 §7 commit if it was made):

```
cs6727/
├── .gitignore                 M  + tools/  + step4b/qed-smoke/in/  + *.pickle  (+ *.gpr, *.rep/ if the Ghidra project lives under the repo)
├── versions.txt               M  (item-45 hand-fills applied)
├── requirements.txt           —  unchanged
├── qed-requirements.txt       A
├── docs/CS6727_Progress_Log_2026-09-08.md   A  (this file)
├── docs/CS6727_Timetable.md   M  (§9 edits)
├── step4b/step4b-provenance.txt   —  unchanged (no new probe build)
└── step4b/qed-smoke/
    ├── hello.c  qed_smoke.log                   A
    ├── in/                                      ignored
    └── out/  {dependency,api,trace}.txt  {dependency,api}.png  *.prof   A;  *.pickle ignored
```

Checklist: (1) `git status --short` and `git log --oneline -6` — confirm whether the Addendum 2 §7 files are already in history. (2) `git check-ignore -v tools/qed step4b/qed-smoke/in/neg_hello step4b/qed-smoke/out/trace.pickle` — all three must match an entry. (3) `du -sh` on anything about to be added; nothing over a few MB. (4) Confirm no home-directory paths in committed text other than the venv lines in `versions.txt` (repo goes public, item 19). (5) Ghidra project location — if under `~/cs6727`, ignore or move (item 46). (6) Commit by name (one commit: `step4b: QED install + smoke run; openssl P3 FN mechanism verified; env record`, or two, environment vs results); `git status --short` after; push. (7) Sync the Windows exports from `\\wsl$` (item 38).

## 9. Timetable status and edits (Wed 9 Sept)

**Closed:** the Window 1 QED-install criterion (carried into Window 2). **Check in Window 2:** "QED apt dependencies installed; last deliberate `apt` upgrade run; both dated in log" (dates: 8 Sept; times owed); the `apt-mark showhold` box — check once item 45 is decided, or record the decision on the line. Still open from Window 1's carry-over: **Q4, snapshot 4, Kestrel read.** Frozen builds **not started**; Window 2 closes Sun 13 Sept with the `setup.sh` patch, four builds, Table 6's 3.3.1 column, the QED full read and two skims still ahead. Q4's Ghidra import is an hours-scale background job that can run alongside the builds (nothing in Windows 2–5 consumes its answer); snapshot 4 goes after Q4 is committed and before the first frozen build. The 5 Sept §2 timetable wording edits should be applied in the same timetable commit if still pending.

## 10. Open items (delta from Addendum 2)

- **Closed:** QED install (part of item 7).
- **New:** (42) **QED P3 mode** for the Table 1 baseline — normal vs conservative; **[rec]** run conservative once, derive the normal-mode column from entries that carry a trace, report both; find the mode switch in `qed.py`; record in harness metadata. (43) **QED cryptolib description file** — locate in the clone (`.json`), record filename and entry count, pin alongside the angr version; it is the input that produced the smoke verdicts. (44) **Window 7 analysis script** — derive `truth_any_qv` (boolean) from the manifest's per-program algorithm list for QED cells; score the own detector against the full list. (45) **`versions.txt` hand-fills** — two `<HH:MM>`, `ghidra 12.1_PUBLIC` + `GHIDRA_INSTALL_DIR=$HOME/tools/ghidra_12.1_PUBLIC` line, dated header on the original block, `libc6-dev`/`gcc-15` hold decision and re-pasted hold line. (46) **Ghidra project hygiene** — keep scratch projects (`smoke-cli`) and the Q4 project outside the repo or ignore `*.gpr`/`*.rep/`; state the location in the log. (47) **Evaluation-chapter sentence** — why Tables 2 and 5 carry no QED column (§6).
- **Updated:** (7) 4B remainder — QED install done; Q4, snapshot 4 pending. (23) detector-phase notes — three additions per §6. (25) Kestrel read — still open. (39) Q4 disposition — now in Window 2 by default; no ruling needed beyond doing it.
- **Unchanged:** (9)–(11) · (15)–(22), (24) · (19) November · (26) Quantum Insider (do-not-cite) · (27) related-work structure · (28) reference completion ([4] Mosca; [9]/[10] colons) · (29) DecompInterface grep · (36) Kestrel complement-clause verification · (38) Windows-copy sync · (40) transcript export (repeat at each report deadline) · (41) table-numbering scheme **[rec]** keep the repo's.

## 11. Next steps (order proposed)

1. §8 repo scrub and commit; push.
2. Item 45 hand-fills (fold into step 1's commit).
3. **Q4** — against prep §5: crypto-family object subset for the evening FIDB, import command, PyGhidra count script; record same-opt and cross-opt numbers with wall time and peak RSS (`/usr/bin/time -v`); item 29 grep in the same sitting.
4. Snapshot 4 after Q4 is committed; then the `setup.sh` patch and the first frozen build.
5. Kestrel read in build-wait time; QED full read (§VIII verbatim, §IV–V precondition) closes the Window 2 read criterion — §5 above is not a substitute.
