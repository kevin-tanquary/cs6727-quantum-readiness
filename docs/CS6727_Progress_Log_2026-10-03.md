# CS 6727 Progress Log — 3 October 2026 (harness skeleton run; refusal and `add_vmargs` boxes closed; 39 → 37)

Covers two chats, Fri 2 Oct 19:27 – Sat 3 Oct ~21:50 local, continuing from the 2 Oct log's resume line ("Continue Window 6: harness skeleton with the heldout refusal, then the FIDB build procedure"). The first item is done: `detector/harness.py` written from `step4b/q4_fid_count.py`, reviewed line by line, run once on a dev binary and once on a held-out id, committed with its first results row (§1). The FIDB build procedure is not started (§3). Kali activity: the two harness runs and three commits; no library build, no `apt`, nothing under `corpus/` (timetable footnote 3), no snapshot — the Ghidra scratch tree gained one project, `3.5.8-O2__sha256_digest__C8.gpr`. Two Window 6 boxes closed, one half-closed: **39 → 37**. **Provenance:** both runs (T). The harness was drafted by Claude from the Q4 script and the 2 Oct log §7 item 2 spec, then edited by you (comments, docstrings, one signature) and reviewed by Claude twice against the previous version; the four location rulings are yours **[rec → accepted]**; the timetable edits and this log were produced by Claude from your repo copies and reviewed by you before commit. Prepared with Claude (Anthropic), claude.ai chat interface.

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (V) = web-verified. (sbx) = executed in Claude's sandbox container. **[rec]** = Claude recommendation not yet ruled on. **[rec → accepted]** / **[rec → reversed]** / **[rec → declined]** / **[rec → revised]** = ruled on in the chat.

**To resume in a new chat:** upload this log, the repo copies of `CS6727_Timetable.md` (`dcf2519`), `docs/CS6727_QuantumReadiness_Empty_Results_Tables.md` (v12, `26161e9`), `detector/harness.py` (`16e5b4e`; the file the FID channel will be written into), and **`docs/CS6727_Progress_Log_2026-09-10.md`** (§1, §4 — the FIDB build end to end; the next box is written from it with the 2 Oct log §7 item 3's five changes). Also upload `corpus/generator.toml` (`264fd62`) this time: the FIDB procedure's step 1 checks each archive's `sha256sum` against its `[builds]` `libcrypto_sha256`, and the LTO generic program's link line is `[prog_opt.LTO]` + `[linkage.static]` from the same file. Then state **"Continue Window 6: the FIDB build procedure, -O2 first"** (§3). Not needed: `generator.py`, the 11 Sept log and `q4_fid_count.py` (their material is now in the harness), `manifest.jsonl` (the reader is written and run), `versions.txt` (Ghidra 12.1 and `GHIDRA_INSTALL_DIR` are in the 10 Sept log; the file is uploaded when a sitting will *edit* it, which the FIDB box does only at its close, appending the three FIDB sha256s). Repo state at hand-off: `origin/master` at `30d972a` when this sitting began; this sitting adds `16e5b4e`, `dcf2519` and this log's commit (§5), pushed together.

---

## 0. What the sitting was

A reading sitting on top of a one-evening coding task. The skeleton was drafted in one pass on 2 Oct, then walked function by function at your request — `done_already`, `sha256_file`, `elf_linked_base` down to the `struct.unpack_from` format strings, `tool_version` and the meaning of `-dirty`, the `todo` tuple, the diagnostics block — with the comments rewritten in your words as each one was understood. Two drafts of yours were reviewed; the first had one crash bug (§2), the second none. The four unruled names were ruled (§1.3). Then the two runs, in the harness venv with the Ghidra GUI closed, and three commits.

## 1. Harness skeleton — (T), `16e5b4e`

### 1.1 What `detector/harness.py` is

`step4b/q4_fid_count.py` turned from a one-off into a loop over manifest rows. Kept from Q4, verbatim or nearly: `HeadlessPyGhidraLauncher.add_vmargs(heap)` before `start()` with `Runtime.maxMemory()` printed; `ghidra.feature.fid.db.FidFileManager` (the `.db` package, 11 Sept log §1.1) and the user-FIDB list printed as `(path, active)` with the Q4 refusal rules (`--fidb` given → must appear active; omitted → list must be empty); refuse an existing `.gpr`; `pyghidra.open_program(…, analyze=True)`; function count and the Analysis bookmark-category tally with the `Function ID` sum. New:

- **Manifest reader keyed on `binary_id`** — `corpus/manifest.jsonl` loaded into a dict by id; the file is then located by convention at `corpus/bin/<library_build_id>/<binary_id>`. Never by hash (held-out C1/C5 are the dev bytes).
- **Pre-flight before the JVM**, per id, in order: not in manifest → stop (a typo never shrinks a run); `split == heldout` with no marker → print refusal, write nothing, continue; already has a row for this tool → skip; file missing → stop; `sha256` ≠ row's → stop; `.gpr` exists → stop. Ids that survive go into `todo` as `(binary_id, row, path)`. If nothing survives: `nothing to run`, exit 0, Ghidra never starts.
- **Resume** — `done_already` reads `results/results.jsonl` for a row with this `binary_id` and `tool`; one `if`. A finished row is never redone; to redo, delete the row.
- **`image_base` assert** — `elf_linked_base` reads the ELF's lowest `PT_LOAD` `p_vaddr` from the program headers with `struct` (no `pyelftools`); `program.getImageBase().getOffset()` after import; `shift = image_base − linked_base`; stop if `image_base ≠ int(row["image_base"], 16)`. `shift` is printed and not yet consumed (§1.4).
- **`tool_version`** — `git rev-parse --short HEAD`, with `-dirty` appended if `git status --porcelain` prints anything (tracked-modified, staged, or untracked-not-ignored). Called once per invocation, before the first `open_program`; the harness writes only `results/results.jsonl`, append-only, so the label cannot go stale mid-run.
- **Results row** in the v12 §9 shape, appended the moment each binary finishes: `binary_id`, `tool`, `tool_version`, `detected` (always `[]` — no channel exists), `wall_s`, `peak_rss_mb` (`ru_maxrss`, the process high-water mark — in a multi-id run it can only rise), `status` (`ok` / `crashed`, with `error`). `sys.exit` asserts are re-raised, not caught as crashes.
- **`os.makedirs` for `results/`** on the first run.

Arguments: `BINARY_ID…`, `--manifest`, `--results`, `--marker`, `--fidb`, `--proj-dir`, `--heap`. 253 lines; `100755`; shebang.

### 1.2 The two runs (T)

Harness venv, `GHIDRA_INSTALL_DIR=$HOME/tools/ghidra_12.1_PUBLIC`, cwd `$HOME/cs6727`, Ghidra GUI closed, no user FIDB attached (Q4's `openssl35-O2asm.fidb` has been detached since 11 Sept).

**Dev:**
```
$ python3 detector/harness.py 3.5.8-O2__sha256_digest__C8
JVM maxMemory     : 4.00 GiB (requested -Xmx4g)
attach mechanism  : none (user-added list empty)

3.5.8-O2__sha256_digest__C8
$HOME/cs6727/detector/harness.py:195: DeprecationWarning: open_program() is deprecated, use open_project() and program_context() or program_loader() instead.
  with pyghidra.open_program(path, project_location=a.proj_dir, project_name=bid, analyze=True) as flat:
image base        : 0x100000  linked base 0x0  shift 0x100000  (manifest agrees)
functions total   : 11960
FID bookmarks     : 0   (Analysis bookmark categories: {'Non-Returning Function': 4, 'Address Table': 3679})
wrote ours row  : 3.5.8-O2__sha256_digest__C8  wall 138.5s  peak 1833 MB  status ok
```

**Held-out:**
```
$ python detector/harness.py 3.3.1-O2__rsa_sign_pss__C1
refused: 3.3.1-O2__rsa_sign_pss__C1 is split=heldout and docs/DETECTOR_FREEZE.md does not exist -- nothing written
nothing to run
```

**`results/results.jsonl` after both** (one line):
```
{"binary_id": "3.5.8-O2__sha256_digest__C8", "tool": "ours", "tool_version": "git:30d972a-dirty", "detected": [], "wall_s": 138.5, "peak_rss_mb": 1833, "status": "ok"}
```

**Against Q4's baseline** (11 Sept log §1.3, `prov_b1-o2-asm_stripped`, a 4B throwaway at -O2):

| | Q4 baseline | 3 Oct, `sha256_digest` C8 (frozen) |
|---|---|---|
| functions | 11,976 | 11,960 |
| Analysis categories | `{Non-Returning Function: 4, Address Table: 3679}` | identical |
| FID bookmarks | 0 | 0 |
| analysis wall | 137.4 s | 138.5 s |
| peak RSS | 1.88 GiB (`time -v`) | 1,833 MB (`ru_maxrss`) |

Sixteen functions apart on two different programs against two different -O2 archives; the same 3,679 address-table bookmarks; a second of wall. The skeleton reproduces Q4's baseline on a corpus binary — the strongest check available before a channel exists — and `FID bookmarks : 0` with no `Function ID` category confirms Ghidra's bundled FIDBs fire on nothing here, so every FID bookmark once a corpus FIDB is attached is attributable to it. First Table 8 point: 138.5 s / 1,833 MB at `-Xmx4g` on a 5 MB static -O2 binary; 180 × ~140 s ≈ 7 h for the dev sweep.

**Reading the held-out run.** The refusal is the success. It fired on a real frozen row, before any JVM line, before the file was located or hashed — the sealed `d---------` directory was never reached — and the results file did not grow. After `docs/DETECTOR_FREEZE.md` exists the same command runs the binary; that is the Window 7 held-out pass, once.

**`git:30d972a-dirty`** — expected and kept. The tree was dirty because `detector/harness.py` and `results/` were untracked when the run happened: the first-run exception. The row is not rerun for a clean label; the commit that follows (`16e5b4e`) contains the exact code that produced it, so the row is reproducible by way of this log. From here the rule is: `git status --short` prints nothing before any run whose rows are to be kept. The analysis script can refuse `-dirty` rows mechanically; decide when it is written.

### 1.3 Rulings — four names [rec → accepted]

The skeleton needed four names that no document had fixed. Ruled 3 Oct, grounds in the chat:

| Name | Ruling | Grounds |
|---|---|---|
| harness script | `detector/harness.py`, `100755` | `detector/` already holds `signatures.toml`, the detector's data; the channels go beside it; `step4b/` is closed, `corpus/` frozen |
| results file | `results/results.jsonl`, committed | the tables doc's "two JSONL files"; a third party checking a table needs the rows; a directory because the baselines' rows join it |
| freeze marker | `docs/DETECTOR_FREEZE.md` | twin of `corpus/FREEZE.md`; the "detector freeze date recorded in repo" box's file, so one commit closes that box and opens the lock |
| tool string | `"ours"` | v12 §9's placeholder; renamed by one constant and a `sed` when the Window 8 tool-name box closes |

Recorded in the harness docstring, the timetable's refusal box (`dcf2519`), and here.

### 1.4 What the skeleton does not do yet

- **Use `shift`.** Computed and printed; nothing consumes it. The rebase box's apply half ("at every point a map/`nm` address meets a Ghidra address, each with a comment") waits for the reachability channel, the first code to bring an outside address in.
- **Record which FID records hit.** The diagnostics block counts FID bookmarks to the terminal; nothing about FID reaches the row. The FID channel will walk the function table as `q4_fid_count.py` did (non-`FUN_` names, `FID_conflict:` prefixes, the bookmark comment naming the library record) and emit `detected` claims with the matched names as `signals` and a name → family map doing `member_families`' job.
- **The findcrypt baseline path** (`--tool findcrypt-yara`, `test/yara_run.py`'s logic). Not in the skeleton; the 2 Oct log §7 item 2 listed it, and it is deferred to the channels box with the others.
- **`peak_rss_mb` per binary.** `ru_maxrss` is the process high-water mark; in a multi-id invocation the second row's figure can only be ≥ the first's. For Table 8, either one id per process or read the column as "peak so far". Not yet ruled **[rec: one id per process for the sweep, as Q4 did with `/usr/bin/time -v` outside]**.
- **Where the channels live — ruled 3 Oct [rec → accepted, with your refinement].** Not in `harness.py`. A separate `detector/channels.py` with one function per signal — `constants`, `function_id`, `banners`, `reachability` — all taking the Ghidra program and `shift`, all returning claims in the §9 shape, each claim's `signals` naming its channel; `reachability` runs last, takes the other three's claims and tags each reachable / not / blocked, and is the first consumer of `shift`. One `run_all` the harness calls where the comment block now sits. Grounds: the harness stays bookkeeping and does not grow monolithic; "the detector reads only the binary and its own data" becomes checkable by `grep` over one file; the `DecompInterface` grep box runs over exactly the detector; Table 4's per-signal attribution is the file layout, not a field. One file to start; a `channels/` package only if size demands it. The first channel written (constants, after the FIDBs) fixes the signature.
- **`open_program` is deprecated** in PyGhidra 3.x (`open_project()` + `program_context()` / `program_loader()`). Works; the warning is noise. Change it when the FID channel touches that call site; not a box.

## 2. Corrections

- **Your draft 1 (3 Oct), `load_manifest(path, binary_id)`** — a second parameter added that the body never used; the call site passed one argument → `TypeError` on the first line of pre-flight. Confirmed (sbx) against a stub manifest; reverted to `load_manifest(path)`. The dict-of-all-rows shape is right: the per-id lookup is the pre-flight's `manifest.get(bid)`.
- **Your draft 1 — shebang dropped.** Restored; a `100755` file without one runs under `/bin/sh` and fails on `import`.
- **Your commit sequence (3 Oct) — `chmod +x` for the git bit.** `core.fileMode` is `false` (footnote 6(h)), so the filesystem bit is invisible to git; the index would have recorded `100644`. Replaced with `git update-index --chmod=+x` after `git add`; `ls-files -s` then showed `100755` / `100644`. The `chmod` itself is harmless and only matters for `./detector/harness.py` from a shell.
- **Your commit sequence — one `-m` for subject and body**, producing a 280-character first line. Amended before push with two `-m` flags; `6517482` → `16e5b4e`. The old hash appears nowhere.
- **Claude, this chat — "Q4 showed … implying we must use Ghidra to build custom FIDBs"** (your proposed comment wording). Wrong lesson: Q4's zero does not motivate building FIDBs (that was always the plan); it gives a clean baseline — every FID bookmark after attach is attributable, with no background to subtract. Comment rewritten to say that.
- **Claude, this chat — "Ghidra adds 0x100000 to the addresses."** Loose; Ghidra chooses an image base and lays the file out from it, and the assert compares *bases*, not offsets. The two numbers coincide only because the PIE's linked base is 0; a non-PIE would give image base `0x400000`, shift 0, and fail the assert — correctly.

## 3. Next

1. ~~Push `16e5b4e`, `dcf2519`, this log.~~ *(one push after this log's commit, §5)*
2. **The FIDB build procedure** — the extended Window 6 box; 10 Sept log §1 and §4 with the 2 Oct log §7 item 3's five changes. Order -O2, -O0, LTO. Per level: `sha256sum` the frozen `libcrypto.a` against `generator.toml` by hand (writer rule 1); extract the **whole archive** into `$HOME/cs6727-scratch/fidsrc/openssl/3.5.8/<level>/` (depth 3; the root name `fidsrc` is baked into the record as `openssl:3.5.8:fidsrc:<level>`); one Ghidra project per level (`fid-O2`, `fid-O0`, `fid-LTO`); `analyzeHeadless … -import $HOME/cs6727-scratch/fidsrc -recursive`; GUI: `CreateEmptyFidDatabase` → `$HOME/cs6727-scratch/fid/openssl-3.5.8-<level>.fidb` with `.fidb` typed, `ls -l` non-zero; `CreateMultipleLibraries` with the six prompts in verified order — results file **typed** (never browse `fid/`: item 53), duplicates No, destination the new FIDB, root `/fidsrc`, common symbols Cancel, `x86:LE:64:default`; record visited/added/excluded, the record string, size, sha256; **Detach**, never "Choose active". LTO: a generic unstripped program under ignored `test/fid_generic/` calling every family through the EVP calls the corpus programs use, linked with `[prog_opt.LTO]` + `[linkage.static]` against `corpus/lib/openssl-3.5.8-LTO`, imported alone under `/fidsrc/openssl/3.5.8/LTO/`; its source and link line in the log; expect fewer unresolved symbols, fewer functions, `.constprop.N` / `.lto_priv.N` names. Close the Ghidra GUI before any harness run; the FIDB build auto-attaches each file until detached, and the harness's no-FIDB check will refuse while one is.
3. **Then the first channels, in `detector/channels.py`** (§1.4) — constants first (it needs no FIDB and fixes the channel signature), then FID: attach per row by `lib_opt` → file (`addUserFidFile`, already in the harness), walk the renamed functions, emit claims.
4. **Before the first QED run on a held-out row:** the QED-mode box (1 Oct log §4; 2 Oct log §7 item 4).
5. **Carried reads:** CCC/NSF skim (Window 4); QED cryptolib JSON lookup, ML-QED-Lite skim, Näther, Hasan (Window 3). None blocks the above.
6. **Open, yours to rule, no box:** `peak_rss_mb` per process vs per run (§1.4); whether the pipeline figure (`cs6727_pipeline.svg`, drawn this sitting: generator → corpus → harness → detector → results → analysis, truth routed around the harness and detector) goes into the repo under `docs/` for the design chapter — no paths or hashes in it, so it will not go stale; analysis script refusing `-dirty` rows; `test/manifest_check.py` promotion (1 Oct log §7 item 5); kionactf's standing (30 Sept – 1 Oct log §7 item 5).

## 4. Files on disk at hand-off

| Path | State |
|---|---|
| `detector/harness.py` | new, `16e5b4e`, `100755`, 253 lines. **Next upload:** with the resume — the FID channel is written into it |
| `results/results.jsonl` | new, `16e5b4e`, `100644`, one row (§1.2). Append-only from here; `-dirty` rows are scratch |
| `docs/CS6727_Timetable.md` | `dcf2519`; 37 open |
| `docs/CS6727_Progress_Log_2026-10-03.md` | this file |
| `docs/CS6727_QuantumReadiness_Empty_Results_Tables.md` | v12, `26161e9`, unchanged |
| `versions.txt` | `a7c50cc`, unchanged. **Next upload:** when it is to be edited — the FIDB box's close appends the three FIDB sha256s; not before |
| `docs/DETECTOR_FREEZE.md` | **does not exist** and must not until Window 6 closes; its absence is the lock (§1.2) |
| `corpus/` | unchanged, frozen; footnote 3 |
| `$HOME/cs6727-scratch/ghidra/3.5.8-O2__sha256_digest__C8.gpr` + `.rep/` | new, the dev run's analyzed program; the harness refuses to reuse it (fresh project per binary) |
| `$HOME/cs6727-scratch/fid/` | Q4's `openssl35-O2asm.fidb` and populate file only; no FIDB from a frozen build yet; nothing attached |
| Snapshot | `kali-06-corpus.tar` at `e9afef5` remains the rollback point |

## 5. Commit list for this hand-off

- `16e5b4e` — `detector: harness skeleton (manifest reader, heldout refusal, resume, sha256/image_base asserts); first results row` (amended from `6517482` before push, §2)
- `dcf2519` — `docs: CS6727_Timetable.md — Window 6 refusal and add_vmargs boxes closed 16e5b4e, rebase box's assert half closed; 39 → 37`
- `docs: 3 Oct log — harness skeleton run; refusal and add_vmargs boxes closed; four locations ruled` (this file)
- then `git push` (`30d972a..`)

Before each: `git status --short` before and after staging; `git grep --cached -n -E '/home/[A-Za-z]'` — the two accepted lines only (9 Sept log line 26, `qed_smoke.log:100`); `git ls-files -s <file>` → `100644` for documents; `git show --stat HEAD` after.
