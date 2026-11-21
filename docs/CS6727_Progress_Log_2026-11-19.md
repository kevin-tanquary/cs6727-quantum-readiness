# CS 6727 Progress Log — 19–20 November 2026 (Window 8: the clean-image rebuild and the QED install script — two boxes closed; every one of the 605 result rows reproduced on a clean image at `3e7a1cd`; `setup_qed.sh` new, `setup.sh` corrected, `qed-requirements.txt` replaced; rulings 76–82; one clean image discarded and remade; 10 open)

Covers one sitting — Thu 19 Nov 21:54 – Fri 20 Nov ~07:20, the last seven hours an unattended run — continuing from the 17 Nov log's resume line ("Continue Window 8: the QED install script and the clean-image rebuild"); written up at the sitting's close. **The sitting's rule for code and documents, unchanged:** Claude drafts; the author places, runs and commits; each step is checked against a logged or pre-stated number before the next. `setup_qed.sh`, both drafts of `setup.sh`, the five `versions.txt` lines, the timetable edits and this log were drafted by Claude and placed by the author. Every new line of code carries a short comment. **Kali activity, working box:** read-only commands, `git`, `uv pip freeze` (which reads), `tar` and `git bundle` writing to the Windows side; no `apt`, no `pip install`, no Ghidra, no QED run. **Kali activity, clean image:** everything in §2.4–§2.9. No snapshot (one per window, at its close). **Two boxes closed; 10 open.** **Provenance:** every number here is pasted terminal output (T) unless marked otherwise. Clock times are the times the output reached the chat. Prepared with Claude (Anthropic).

**Provenance convention.** (T) = tested on a real WSL2 Kali environment — the working box, or the clean image where the section says so. (D) = derived from (T) numbers. (sbx) = computed in Claude's sandbox. **[rec → accepted]** = ruled on in the chat.

**To resume in a new chat:** upload this log and the repo copies of `CS6727_Timetable.md` (this log's commit) and `docs/CS6727_QuantumReadiness_Empty_Results_Tables.md` (v24, `6fb3e44`), with `results/tables.md` (`32253f7`) and whatever the course gives for the report — template, required sections, length, due date, and the form of the AI-assistance disclosure. Then state **"Continue Window 8: the final report"** (§8).

---

## 0. What the sitting was

The two reproducibility boxes, done together. A second Kali was installed beside the working one and given three things only: the repo, what the repo's two setup scripts download, and one hash-checked bundle of the files the repo does not hold. On it the 245 corpus files matched the freeze list, the tables regenerated from the committed results, and all three tools were run again over every row into a scratch file. **Every one of the 605 rows is identical to the committed row in the fields the tables are computed from.**

Before any of that could run, three faults in the committed setup files were found by reading them, and corrected: the QED package list was not the QED venv's, and `setup.sh` would have overwritten both `requirements.txt` and `versions.txt`. A fourth fault, found by running, cost one clean image (§6).

## 1. Rulings 76–82

The four decisions the 17 Nov log §8 item 1 required before the rebuild, and three the files forced. All ruled before any script was drafted.

| Ruling | Decision | Outcome |
|---|---|---|
| 76 | What "clean image" means | A second WSL2 Kali, newly installed under its own name (`kali-rebuild`), that receives the repo, what the repo's scripts download, and one hash-checked bundle. Nothing installed by hand. **[rec → accepted]** |
| 77 | What is copied and what is re-fetched | Copied and hash-checked: `corpus/bin/`, `libcrypto.so.3` and `libcrypto.a` of the five builds, the three FIDBs. Re-fetched from pinned sources: Ghidra, QED, uv, Python 3.10, the two rule sets. Not brought: OpenSSL sources, `test/`, cached Ghidra projects. **[rec → accepted]** |
| 78 | How many rows are re-analysed | A 22-row own-detector set first; if it matches, all 245. findcrypt on all 120 static rows, QED on all 240. **[rec → accepted]** |
| 79 | How the re-analysis is compared | Written to a scratch file, never `results/results.jsonl`. Own detector: `status` and `detected`. findcrypt: `status`, the set of rule names in `reported`, `rules_sha256`. QED: `status`, `qed_phase`, `qed_apis`, whether `qed_trace` is non-empty, `ldd_libcrypto`, `cryptolib`. A difference is recorded, never fixed. **[rec → accepted]** |
| 80 | If the clean image's Python or Java differs | Recorded. If `python3` is not 3.13, the harness venv is built with uv's Python 3.13.12. A different Java 21 build is recorded and the run proceeds. **[rec → accepted]** |
| 81 | Held-out rows and "run exactly once" | `docs/DETECTOR_FREEZE.md`'s rule protects the scored result from being tuned against. A post-freeze re-analysis into a scratch file, compared and discarded, is a reproducibility check and not a second scored run. **[rec → accepted]** |
| 82 | Where the QED install lives | A sibling, `setup_qed.sh`: no `sudo`, re-runnable alone. The executable scripts become nine. **[rec → accepted]** |

Decided without a ruling number: the clean image clones from a `git bundle` made on the working box, not from `origin`, whose address is SSH — no GitHub key is placed on the clean image, and the clone is checked to sit at the same commit.

**Why copied, not rebuilt (ruling 77).** `versions.txt` records that FIDB bytes are not reproducible across rebuilds, and the harness checks a FIDB's sha256 before attaching it; `setup.sh`'s header says the rebuild "must not rebuild" the corpus; a rebuilt library may differ by a byte, and the generator's hash check would refuse it. The claim that follows is "the environment and the analysis are reproducible from the repo plus hash-pinned files", not "the corpus can be rebuilt byte for byte".

## 2. The sitting's measurements and checks

### 2.0 Pre-flight, working box (T; 22:28)

`git status --short` empty; `git log -1 --oneline` → `98913e8 (HEAD -> master, origin/master, origin/HEAD)`, the 17 Nov log, pushed; `pgrep -f ghidra` empty.

### 2.1 Facts collected, working box, read-only (T; 22:30–22:38)

| Fact | Output |
|---|---|
| QED venv | `tools/qed-venv` — one `pyvenv.cfg` under `tools/` |
| uv | `uv 0.12.10 (x86_64-unknown-linux-gnu)` |
| QED venv packages | 52; `angr==9.2.20`, `pycparser==2.22`, `pyelftools==0.33`; `Python 3.10.21` |
| QED origin | `https://github.com/norrathep/qed.git` |
| QED commit | `04c44fa Wed Apr 2 04:24:23 2025 -0400`; `status --short` → `?? __pycache__/` only |
| `tools/qed/crypto_desc.py` | sha256 `8da8a3fd…b3a747` — the `versions.txt` value |
| Ghidra zip | sha256 `aa5cbcbbf48f41ca185fce900e19592f1ade4cd5994eb6e0ede468dac8a6f302` |
| Harness venv | `.venv/bin/pip freeze \| diff - requirements.txt` → no output |
| Corpus | `sha256sum -c corpus/SHA256SUMS` → 245 `OK` |
| Held-out folder | `dr-x------`, readable |
| FIDBs | the three hashes of `docs/DETECTOR_FREEZE.md` |
| Sizes | `corpus/bin` 706M; `corpus/lib` 1.1G; FIDBs 3.9M |
| Rule-set clones | `https://github.com/polymorf/findcrypt-yara.git`, `https://github.com/kionactf/crypto-detection.git`; `findcrypt3.rules` at the clone's root, `yararules/rules.yar` |

No tracked QED file is modified, so a fresh clone at `04c44fa` gives back the same QED, `crypto_desc.py` included.

### 2.2 The setup files corrected (T; 22:44–22:53; `48df921`)

`qed-requirements.txt` regenerated by `uv pip freeze --python tools/qed-venv/bin/python`: 52 lines; `grep -n -E '(@|^-e|/home/)'` empty, so every package comes from the public index; `52 insertions(+), 27 deletions(-)`.

Stated before placing: CRLF counts 0 and 0; blob ids `0c0a0343886aeb3d66f1b23b49b4a1a4b7f417be` (`setup.sh`) and `01bb29c424b854aab96f3ca187fa4229d2ab5265` (`setup_qed.sh`) (sbx); `setup.sh` `61 insertions(+), 13 deletions(-)`; `bash -n` clean on both. All as stated. Five lines appended to `versions.txt` (`5 insertions(+)`).

Before the commit: the four files and no other, before and after staging; `git grep --cached -n -E '/home/[A-Za-z]'` → the two accepted lines; `git ls-files -s | grep -v 100644` → nine scripts, `setup_qed.sh` with its bit from `git update-index --chmod=+x`.

```
[master 48df921] setup: QED install scripted (setup_qed.sh); qed-requirements.txt corrected to the qed venv's 52 packages; setup.sh installs from requirements.txt and no longer rewrites it or versions.txt; versions.txt: new pins
 4 files changed, 166 insertions(+), 40 deletions(-)
 create mode 100755 setup_qed.sh
```

166 and 40 are the four files' sums (D). Neither script was run on the working box.

### 2.3 The bundle (T; 22:56, repo bundle remade 23:14)

Four files in a folder on the Windows side. `corpus-lib.tar` lists exactly ten files. The repo bundle was remade after the second `setup.sh` commit (§6); the other three were not touched and kept their hashes.

```
379403a286d6b0bed66622550e0889c694a28bb93bb3862125613e1a7d6cdca2  corpus-bin.tar
5363575b73b18497514a5e4e5fd68f3bea8e7ed30b145a891c0816fae955b401  corpus-lib.tar
06d415d7d9883e43836c85f667dd8e3029b82e03911ee6fe357b16352398f273  fid.tar
1a3995a4247a64cd2691c5f1c483e8f8fab054757d485f202d008535773c22f6  repo.bundle
```

`git bundle verify` → `3e7a1cd5fc456974cde37f4fbec846efca83b750 refs/heads/master`, complete history, okay.

### 2.4 The clean image and the clone (T, clean image; 23:17–23:32)

`wsl --install kali-linux --name kali-rebuild`; `$WSL_DISTRO_NAME` → `kali-rebuild`. Read back after the setup scripts:

```
3e7a1cd (HEAD -> master, origin/master) setup.sh: apt installs run non-interactive, so no package dialog can stop the script
100755 4928f467d0b2cfed326aa54dfb95a5739f25e923 0       analysis/tables.py
100755 dd6f1808d0cfb07bc1df19dfdce7b85d6d94e267 0       corpus/build_openssl.sh
100755 8e2376d74c3bc9daa099416d7b64ec6f723ed7f2 0       corpus/generator.py
100755 b318156cf3d86b8edc151e5478e9ac1825adb81e 0       detector/findcrypt_driver.py
100755 9e6dba3b306680b76fd8489ee159bb772603e742 0       detector/harness.py
100755 7e996b46b5a49ce96641a1efb878101d9f9b49db 0       detector/qed_driver.py
100755 c57da8926072ab692c90654205cf08568f9e996c 0       setup.sh
100755 01bb29c424b854aab96f3ca187fa4229d2ab5265 0       setup_qed.sh
100755 ca84ee9949c8592ace8d70f7c916a2e99b97e2a6 0       step4b/scan_sigs.py
```

`git config core.fileMode false` was in the command block run straight after the clone, before either setup script; nothing was ever added or committed on the clean image. `git status --short` printed nothing after both scripts — neither writes a tracked file. The second image's own bundle check and first `python3 --version` were not pasted (§6); the first image's were, at `48df921`: four `OK`, `Python 3.13.12`.

### 2.5 The two setup scripts on the clean image (T, clean image; 23:28–23:32)

`./setup.sh` ran through the package installs — no dialog was reported — and the Ghidra zip hash check (its `OK` line was above the paste; the script cannot pass that line otherwise), cloned both rule sets (`findcrypt3.rules: OK`, `yararules/rules.yar: OK`, pasted), then stopped by design:

```
STOP: python3 is 3.14, not 3.13. Run ./setup_qed.sh (it installs uv), then run ./setup.sh again.
```

The image starts with Python 3.13.12; `setup.sh`'s own `apt install` brings in Kali's current `python3`, 3.14. Ruling 80 applied. `./setup_qed.sh` then ended

```
setup_qed.sh finished: uv 0.12.10, Python 3.10.21, qed 04c44fa, venv equal to qed-requirements.txt
```

a line the script reaches only if its three self-checks pass — the venv's Python, the installed list equal to the pin file line for line, and `import angr`. `./setup.sh` run again ended `setup.sh finished; versions read-out in …/versions.rebuild.txt`, which it reaches only if the harness venv equals `requirements.txt`. Checked again by hand: `.venv/bin/python --version` → `Python 3.13.12`; `.venv/bin/pip freeze | diff - requirements.txt` → no output; `$GHIDRA_INSTALL_DIR` ends `tools/ghidra_12.1_PUBLIC`.

The clean image against `versions.txt`:

| Item | Working box (`versions.txt`) | Clean image |
|---|---|---|
| Kernel | 6.18.33.2-microsoft-standard-WSL2 | the same |
| gcc | 15.2.0-17 | 16.2.0-1 |
| clang | 21.1.8 (7+b1) | 21.1.8 (10) |
| OpenJDK | 21.0.11 | 21.0.11-ea |
| glibc | 2.42-16 | 2.43-4 |
| System `python3` | 3.13.12 | 3.14 |
| Harness venv Python | 3.13.12, the system's | 3.13.12, uv-managed |
| Ghidra | 12.1_PUBLIC | the same file, by hash |

The compilers build nothing on the clean image. Java is the one difference that sits under Ghidra; §2.8 is its test.

### 2.6 The copied files proven (T, clean image; 23:34)

Unpacked; `git status --short` empty.

```
245
```

from `sha256sum -c corpus/SHA256SUMS | … | grep -c ': OK$'`, and no line that is not `OK`. The three FIDB hashes equal `docs/DETECTOR_FREEZE.md`. Each of the ten library files' hashes is found once in `corpus/generator.toml`, and the pairs fall build by build in the order of its `[builds]` entries.

### 2.7 The tables regenerate (T, clean image; 23:35)

```
ok: table8               rows ours 60 held-out + 180 dev / QED early 132 / QED phase 3 48 / findcrypt 90; phase-3 peak 201 MB over 64 traced rows
ok: align                10 tables; 95 rows padded; text unchanged
wrote results/tables.md: 143 lines; Generated by analysis/tables.py at git:3e7a1cd; results/results.jsonl: 605 rows = 245 ours + 120 findcrypt-yara + 240 qed.
 1 file changed, 1 insertion(+), 1 deletion(-)
```

The diff is line 1 alone, `git:ebfd335` → `git:3e7a1cd` (footnote 6(q)); restored, tree clean. Run under the system's Python 3.14.

### 2.8 The re-analysis (T, clean image; 23:40 – 07:15)

One scratch file under `$HOME/cs6727-scratch/`, compared after each run by a read-only script on the ruling-79 fields; a list's order never counts as a difference. The script's file was checked by hash against the copy tested in Claude's sandbox (`97d41372…`).

| Run | Rows | Scratch file after | Compared |
|---|---|---|---|
| findcrypt-yara, `--all-static` | 120 | 120 lines | `120 identical, 0 differing, 0 not in committed` |
| Own detector, the 22-row set | 22 | 142 | `142 identical, 0 differing, 0 not in committed` |
| QED, `--all` | 240 | 382 | `382 identical, 0 differing, 0 not in committed` |
| Own detector, the remaining rows, one call per program | 223 | 605 | `605 identical, 0 differing, 0 not in committed` |

The 22-row set: `rsa_sign_pss` on all sixteen configurations, `3.3.1-O2__tdes_cbc__C8` (the ruling-57 row), and the five probe rows; it includes `3.5.8-LTO__rsa_sign_pss__C12` (the ruling-72 exception). Every own-detector row was a first analysis, `--mode fresh`; the clean image had no cached project. After each own-detector run `grep '^FID.USER.ADDED=.'` on the preferences file printed nothing. `pgrep -f ghidra` was empty before the first own-detector run; the QED sweep and the two own-detector sweeps ran one after another (6(p)). `git status --short` printed nothing after each own-detector run; after the findcrypt and QED runs the paste ended at the comparison line with nothing following it. The committed results file was never touched.

**Result: 245 own-detector rows, 120 findcrypt rows and 240 QED rows, all identical to the committed rows — 605 of 605 (D).** For QED that includes the resolved library: every dynamic row found its own `libcrypto.so.3` under `corpus/lib/` on the clean image.

### 2.9 What the comparison does not cover

`tool_version` (the scratch rows carry `git:3e7a1cd`), `wall_s` and the memory figures, by ruling 79; findcrypt's `rule_counts`; QED's `qed_trace` contents and `reported`, which are not reproducible run to run (tables doc, Table 1 note). The run times of the overnight sweep were not recorded.

## 3. What changed in the setup files

| File | Change | Commit |
|---|---|---|
| `qed-requirements.txt` | Replaced with the QED venv's own 52 packages | `48df921` |
| `setup_qed.sh` | New. uv 0.12.10; uv-managed Python 3.10.21; QED cloned and moved to `04c44fa`, `crypto_desc.py` checked by hash; `tools/qed-venv` installed from `qed-requirements.txt`; three self-checks | `48df921` |
| `setup.sh` | Harness venv installed **from** `requirements.txt` and checked against it; `pip freeze > requirements.txt` removed; uv's Python 3.13.12 when `python3` is not 3.13 | `48df921` |
| `setup.sh` | Version read-out to `$HOME/cs6727-scratch/versions.rebuild.txt`, not `versions.txt` | `48df921` |
| `setup.sh` | Ghidra zip checked by sha256 before unpacking; scratch folders made; the two rule sets cloned at `044644b` and `1b1c7bf`, each rule file checked by hash; the `apt-mark hold` line no longer fatal | `48df921` |
| `setup.sh` | Both `apt install` lines run with `DEBIAN_FRONTEND=noninteractive` | `3e7a1cd` |
| `versions.txt` | Five lines: the Ghidra zip hash, QED's origin, the regenerated list, what each script builds | `48df921` |

`setup.sh`'s header still holds: environment only; the corpus library builds are never run from it.

## 4. The commits

Two before this file, both on `master`, pushed.

| Commit | What |
|---|---|
| `48df921` | `setup_qed.sh`, `setup.sh`, `qed-requirements.txt`, `versions.txt` — §2.2 |
| `3e7a1cd` | `setup.sh` — non-interactive installs (`5 insertions(+), 2 deletions(-)`, blob `c57da8926072ab692c90654205cf08568f9e996c`, as stated before placing) |

No results row, no manifest change, no detector change, no tables-doc change.

## 5. The timetable (this log's commit)

**Two boxes ticked**, each with its evidence note: the clean-image rebuild, and the QED install. The header date. Three other edits:

1. *Make-public box, extended:* the repo does not hold the corpus binaries, the library builds or the FIDBs; whether and how a public reader is given them is decided before publication (§8).
2. *Footnote 6(h), corrected:* nine scripts at `100755`, `setup_qed.sh` added.
3. *Footnote 6(r), new:* the pin files are installed from and never written by a script; how each list is regenerated; the installs are non-interactive.

**10 open**, all in Window 8.

## 6. Incidents and corrections

- **`qed-requirements.txt` was not the QED venv's list.** As committed it held 27 packages of Kali's system Python (`kali-tweaks`, `python-apt`, `PyGObject` …) and no `angr`. Most likely taken with a plain `pip freeze`, which answers for the system Python because a uv-made venv has no `pip` of its own; when it was taken was not looked up. Found by reading the file at the sitting's start; replaced in `48df921`. No result depended on it — the working box's venv was always the right one (§2.1) — but the clean image could not have installed QED from it. Now footnote 6(r).
- **`setup.sh` would have overwritten `requirements.txt` and `versions.txt`.** It installed three packages with no version, never installed `yara-python`, and ran `pip freeze > requirements.txt`; its last block wrote `versions.txt` with `>`. Found by reading; corrected in `48df921`.
- **The first clean image was discarded.** `setup.sh` at `48df921` stopped at a `keyboard-configuration` dialog during its first `apt install`. Two causes, both Claude's: the draft did not make the installs non-interactive, and the run command Claude gave piped the output through `tee`, which kept the dialog from the keyboard; the run was interrupted mid-install. Under ruling 76 a half-configured image repaired by hand is not a clean image, so it was unregistered and a new one made after `3e7a1cd`. The `tee` pipe was dropped. Everything in §2.4–§2.8 is the second image.
- **The bootstrap `apt install git` line was dropped for the second image.** The first image showed `git` is already there (`git is already the newest version`); the second image received nothing by hand before `setup.sh`.
- **The first image's package source read `kali-last-snapshot`**, seen in its `apt update` output. The second image's was not looked at.
- **`wsl: Failed to start the systemd user session`** was printed at both images' first launch. Nothing in the rebuild uses a systemd user session; not investigated.
- **Outputs not pasted, second image:** the bundle check, the pre-setup `python3 --version`, and all but the last line of `setup_qed.sh` and of the second `setup.sh` run. The read-back (§2.4, §2.5) covers the commit, the modes and both venvs; each script's last line is reached only when its self-checks pass.
- **Claude stated a line count of 45 for the comparison script without counting.** The file has 47. Settled by the file's sha256 against the tested copy before it was used.
- **Claude's pre-stated diff for `qed-requirements.txt` was hedged** ("or close to it"), since the two lists could have shared a line. They shared none: 52 and 27.
- **A recommendation Claude changed mid-sitting:** one commit for the four setup files, where the plan had said one per file — committing a new file alone by path could have dropped the executable bit just set.
- **The rule for code.** The AI-assistance disclosure for the reporting period rests on it: `setup_qed.sh`, both `setup.sh` drafts, the comparison script, the `versions.txt` lines, the timetable edits and this log were written by Claude and placed, run and committed by the author. The three faults in the setup files were found by Claude reading the uploads. All seven rulings were Claude's recommendations, accepted as given.

## 7. Window 8 boxes worked on without closing

None. The make-public box gained a question (§5, §8).

## 8. Next

Ten boxes, all in `docs/CS6727_Timetable.md`: related work, evaluation chapter, future work, split terms, table numbering, references, AI-assistance disclosure, make-public, tool name, submission.

**Open from this sitting, for the next:**

1. **The clean image and the Windows-side bundle folder still exist.** Removing `kali-rebuild` (`wsl --unregister`, which deletes it for good) and the folder is the author's call; nothing later needs either, unless the bundle becomes what a public reader is given (item 2).
2. **How a public reader gets the files the repo does not hold** — 706M of corpus binaries, the ten library files, the three FIDBs. The FIDBs cannot be rebuilt to the same bytes. In the make-public box.
3. **The Windows sleep setting,** if it was changed for the overnight run, is put back.
4. **Carried from the 17 Nov log §8, unchanged:** `test/manifest_check.py`; the author-e-mail rewrite and the hashes it changes — this log adds `48df921` and `3e7a1cd` to them; the report's template, sections, length and due date; the legend under Table 4's first part.

**Hand-off sentences for the report**, added to the earlier logs' lists:

- On a newly installed system given the repository, its two setup scripts and a hash-checked copy of the corpus, the libraries and the three Function ID databases, all 245 corpus files matched the freeze list and all 605 result rows — 245 Ithildin, 120 findcrypt-yara, 240 QED — were reproduced.
- The rebuild ran on a different compiler, C library and Java build than the original analysis (gcc 16.2 for 15.2, glibc 2.43 for 2.42, OpenJDK 21.0.11-ea for 21.0.11), with Ghidra, PyGhidra and every Python package at the same version; no claim moved.
- The corpus and the Function ID databases are distributed as files checked by hash, not rebuilt: Ghidra does not write a Function ID database to the same bytes twice.
- QED's rows were compared on how far its pipeline got, its import list, whether a trace exists and which library it resolved — not on the trace itself, which differs between runs of QED on one binary.

## 9. Commit list for this hand-off

1. The two commits of §4, pushed.
2. `docs: 19-20 Nov log -- clean-image rebuild and QED install boxes closed: 605 of 605 result rows reproduced on a clean image at 3e7a1cd; rulings 76-82; timetable: two boxes ticked, make-public box extended, footnote 6(h) nine scripts, footnote 6(r); 10 open` — this file and `docs/CS6727_Timetable.md`, one commit, on the working box.
3. **`git push`** — `git log -1 --oneline` should then show `HEAD -> master, origin/master` together.

Before the commit: `echo $WSL_DISTRO_NAME` → the working install, not `kali-rebuild`; `git status --short` before and after staging (these two files only); `grep -c $'\r'` on each (6(o)); `git grep --cached -n -E '/home/[A-Za-z]'` → the two accepted lines only; `git ls-files -s | grep -v 100644` → the nine scripts of footnote 6(h) and no other; `git log -1 --oneline` after. Then the Windows-side copies of the timetable and this log are synced (6(a)).

**Scratch at hand-off:** on the working box, none. On the clean image, the scratch results file, the Ghidra projects of the 245 rows analysed and the version read-out, all under `$HOME/cs6727-scratch/`, and gone with the image. On the Windows side, the bundle folder (item 1).

## Addendum — 20 November 2026, after the hand-off commit (`14c57b1`)

Three things done after this log was committed and pushed (`14c57b1`, `HEAD -> master, origin/master`). No repo file but this one changes.

1. **The clean image was removed (T; 20:27).** `wsl --unregister kali-rebuild` → `The operation completed successfully.`; `wsl --list --verbose` then lists `kali-linux` alone. §8 item 1's first half is done.
2. **A copy of two scratch files was kept — a correction to §9.** §9 says the scratch results file and the version read-out are "gone with the image". Before the image was removed both were copied to the bundle folder on the Windows side (T; 20:24, run inside `kali-rebuild`):

   ```
   5f10e8208246e1a9c83229e926cc2f3f11f6f46e128b429adfdf6040d9ecc876  rebuild_results.jsonl
   750817b5c84b78b4cb5234845abc8911b27996f599d84ea9af3f441130f40465  versions.rebuild.txt
   ```

   `rebuild_results.jsonl` is the 605 rows of §2.8, the file the comparison was made on. Neither file is in the repo. The Ghidra projects went with the image.
3. **The repo bundle in that folder is one commit behind.** `repo.bundle` holds `master` at `3e7a1cd` (§2.3), the commit the clean image ran; `master` is now at `14c57b1`, which adds this log and the timetable edits and changes no script. If the folder becomes what a public reader is given (§8 item 2), the bundle is remade or left out.

**The bundle folder as it stands:** `corpus-bin.tar`, `corpus-lib.tar`, `fid.tar`, `repo.bundle`, `BUNDLE.sha256` (§2.3), `rebuild_results.jsonl` and `versions.rebuild.txt`. It is kept until the make-public box is decided.
