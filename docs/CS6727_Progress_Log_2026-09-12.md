# CS 6727 Progress Log — 12 September 2026 (Snapshot 4 closed; environment/build split committed; `build_openssl.sh` drafted, not yet run)

Continues `CS6727_Progress_Log_2026-09-11.md`. Covers one chat, Sat 12 Sept: the snapshot 4 record, the shape decision for the Window 2 `setup.sh` box, the two scripts, and their commit. No library build was run in this chat; the builds move to a fresh chat so debugging has room. Prepared with Claude (Anthropic), claude.ai chat interface.

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (V) = web-verified. **(sbx)** = executed in Claude's sandbox container — a syntax or format check, not a result. **[rec]** = Claude recommendation not yet ruled on.

**To resume in a new chat:** upload this log, `CS6727_Progress_Log_2026-09-11.md`, the repo copy of `corpus/build_openssl.sh`, and the repo copy of `CS6727_Timetable.md` (12 Sept version), then state **"Run `3.5.8-O2` from §4."** The prep doc and the tables doc are not needed for the build chat. Repo state at hand-off: **`c50bc4f`** on `origin/master` (the scripts + timetable commit, §2.4) plus this log and the §6 timetable edits once committed.

---

## 1. Snapshot 4 — closed (T)

`C:\wsl-snapshots\kali-04-qed.tar`, **10,634,158,080 bytes**, exported 11 Sept 2026 23:27:11. Contains `~/cs6727` at `d84be30` (`origin/master`, clean tree). Image state: QED installed (Python 3.10 venv, angr pinned per `qed-requirements.txt`); apt frozen 8 Sept with holds `binutils clang gcc gcc-15 libc6-dev openjdk-21-jdk`; probe builds B1–B3 and the Q4 FIDB present under ignored paths; no corpus library builds. Last snapshot before any frozen build (footnote 2). Window 1 box ticked in the timetable (§2.4). Window 1 now closes on the Kestrel read alone.

## 2. Window 2 `setup.sh` box — shape decided, scripts committed

### 2.1 Shape decision
The 11 Sept log §7 left two drafts open: patch the builds into `setup.sh`, or split them into a separate build script. **Chosen: separate script.** `setup.sh` stays environment-only; the four frozen builds live in `corpus/build_openssl.sh`. Reasoning recorded: `setup.sh` is what the Window 8 clean-image rebuild executes, and that box re-analyzes hash-verified corpus files — it must not rebuild the libraries, since any toolchain drift would silently produce different objects under the same names. A one-shot build script that refuses to run over an existing tree keeps the frozen builds frozen, and is the natural thing for the Window 3 generator config to reference per `lib_opt`. Neither 11 Sept draft was used; both files were derived fresh in this chat from the committed `setup.sh`.

### 2.2 `setup.sh` (three edits, environment-only)
- Shebang: the uploaded copy read `##!/usr/bin/env bash` (no shebang; the file only ran under an explicit `bash setup.sh`). Fixed to `#!/usr/bin/env bash`. Whether the repo copy had the double hash or it was a paste artifact in the upload was not confirmed — the 12 Sept diff shows which.
- Hold list: was `gcc clang binutils openjdk-21-jdk`; now `binutils clang gcc gcc-15 libc6-dev openjdk-21-jdk`, matching the 9 Sept holds. The old line left `gcc-15` and `libc6-dev` floating on a clean-image rebuild.
- `MAXMEM` sed on `support/analyzeHeadless` removed (dead since the PyGhidra pipeline sets heap via `add_vmargs`, 11 Sept log §1.1); a comment stands in its place.

### 2.3 `corpus/build_openssl.sh` — design
- **Ids:** `3.5.8-O0`, `3.5.8-O2`, `3.5.8-LTO`, `3.3.1-O2`, or `all`. All ids are validated before any build starts.
- **Configure line:** `perl ./Configure linux-x86_64 no-module enable-legacy no-docs no-tests <optflags>`, optflags `-O0` / `-O2` / `-O2 -flto`. **Differs from the 4B probe lines in one respect: no `no-shared`.** Each frozen build must yield both `libcrypto.a` and `libcrypto.so.3` (tables doc §3.1; dynamic configurations C1/C2/C5/C6/C9/C10). Confirmed by ruling this chat.
- **Freeze guard:** dies if `corpus/lib/openssl-<id>/` exists. Never runs apt.
- **Tarball:** `wget -nc` from the GitHub release URL plus its `.sha256` sidecar; sha256 checked against the sidecar if present (same host — corruption check, not independent; the provenance block says which case applied).
- **Pre-check 1 (after Configure):** last `-O` flag in the Makefile's `CFLAGS=` line equals the requested one (Configure's own `-O3` is appended first; gcc honours the last). LTO additionally requires `-flto` in CFLAGS and `AR=gcc-ar` in the Makefile.
- **Pre-check 2, sectioned:** `perl configdata.pm --options` piped through awk that tags each feature name with the section it appears under; asserts `enabled shared asm legacy`, `disabled module docs tests` as whole-line matches. Output format (V): the print block in `configdata.pm.in` is byte-identical on the `openssl-3.3.1` tag and master — `Enabled features:` / `Disabled features:` headers, four-space-indented names, `[reason]` after disabled ones, and `--options` prints nothing else.
- **Build:** `make -j$(nproc) build_libs`, log to `$HOME/cs6727-scratch/logs/build-<id>.make.log`. Requires `libcrypto.a`, `libssl.a`, `libcrypto.so.3`, `libssl.so.3` non-empty.
- **Pre-check 3 (after make):** `nm libcrypto.a | grep -c ossl_legacy_provider_init` ≥ 1 (`gcc-nm` for LTO).
- **LTO only:** exports `AR=gcc-ar RANLIB=gcc-ranlib` before Configure; after make, extracts one archive member and requires `.gnu.lto_*` sections in it, and requires `-flto` on the `libcrypto.so.3` link line in the make log.
- **Provenance:** appends one block per build to `corpus/lib-provenance.txt` (committed): id, UTC date, tree, version, tarball path/sha256/check, effective configure line (with the `AR=`/`RANLIB=` prefix for LTO), CFLAGS line, the three pre-check results, archive member count, size + sha256 of the four outputs, gcc/ld/ar/strip/glibc/perl versions, `dpkg-query` versions of `gcc gcc-15 binutils libc6 libc6-dev`, `apt-mark showhold`, wall seconds. Home path scrubbed to `$HOME` (rule 6(c)). Written only after every check has passed.
- **Verification status:** `bash -n` clean on both scripts (sbx); the sectioned parser and the `-O`-last extraction exercised on synthetic input (sbx). **Not run on the real environment.** The first `3.5.8-O2` run is the test.
- A line-by-line walkthrough of the script (every non-comment line, bash constructs explained on first appearance) was given in this chat and not saved to the repo; it lives in the chat transcript (Window 8 transcript export).

### 2.4 Commit (T)
**`c50bc4f`** on `origin/master`: `setup.sh`, `corpus/build_openssl.sh` (mode 100755), `.gitignore` (`corpus/lib/`, `corpus/src/`), `docs/CS6727_Timetable.md` (Window 1 snapshot 4 box ticked; header dated 12 Sept). The Window 2 `setup.sh` box was **dated, not reworded**, in this commit — its text still describes the single-file shape; it is replaced by two boxes in this log's commit (§6). Home-path check run at staging. Windows-side sync of the three files owed under footnote 6(a) — done or pending, state in the next log.

## 3. Findings and notes from this chat

- **3.3.1 tarball hash, independently confirmed (V).** `openssl-3.3.1.tar.gz` sha256 `777cd596284c883375a2a7a11bf5d2786fc5413255efab20c50d6ffe6d020b7e`, size 18,055,752 bytes: the GitHub release sidecar and the PGP-signed release announcement on the openssl-announce list (openssl.org mailing-list archive, June 2024) agree across hosts. The script's sidecar check will pass or fail on exactly that value. For 3.5.8 no cross-check yet; the matching announcement is the independent source when wanted.
- **LTO archive and FID — Window 6 consequence.** The Q4 FIDB was built by `ar x` of `libcrypto.a` and analyzing the objects. For the LTO build those objects carry GIMPLE, not machine code, so Ghidra cannot hash them: an oracle "one FIDB per optimization level" cannot produce the LTO FIDB the way the O2 one was made. `-ffat-lto-objects` would not help — the fat half is non-LTO code that never reaches the linked binary. If the FID-channel decision is "both", the LTO FIDB has to come from an unstripped program linked against the LTO library. → timetable Window 6 box, §6.
- **LTO mechanics are the untested part [rec].** Passing `-flto` as a Configure option (lands in CFLAGS), `AR=gcc-ar RANLIB=gcc-ranlib` via the environment, and `-flto` reaching the `.so` link through OpenSSL's `$(CC) $(LIB_CFLAGS) $(LIB_LDFLAGS)` link recipe are each asserted by the script rather than assumed; if one is wrong the build fails with a named message. Expect this to be the build that needs debugging.
- **QED install is not scripted.** The Python 3.10 venv, angr pin and `qed-requirements.txt` exist only in the image and the 8–9 Sept log; the Window 8 clean-image rebuild would not reproduce them from `setup.sh`. Documentation debt, not a Window 2 task. → Window 8 box, §6.

## 4. Next — the build chat

1. `corpus/build_openssl.sh 3.5.8-O2` first (the configuration every probe calibrated against). Paste back: the terminal lines, the appended provenance block, and on failure the `die` message plus the tail of the named log. Times: B1 `build_libs` from 4B is the reference; the LTO build will be slower at link.
2. Then `3.5.8-O0`, `3.5.8-LTO`, `3.3.1-O2` (or `all` once `3.5.8-O2` has passed clean — `all` validates ids first and stops at the first failure with earlier trees intact). A failed tree must be removed by hand before retrying; the guard refuses otherwise.
3. Post-build commit: `corpus/lib-provenance.txt` (four blocks); tick the Window 2 builds box with the four output hashes cited from the provenance file; if the script needed a fix, the fix in the same commit with a correction entry here.
4. Table 6's 3.3.1 column: rerun `aes_test` and `prov_test` (Q1/Q2 fixtures) statically against `corpus/lib/openssl-3.3.1-O2/libcrypto.a`; fill the column in the tables doc.
5. Post-build snapshot (Window 2 box); filename and size to the log.
6. Window 2 ends Sun 13 Sept. The two QED reads are the boxes most likely to slip into Window 3 (slack note: a slipped skim never blocks a freeze).

## 5. Corrections (this log)

- 11 Sept log §7 "a `setup.sh` draft carrying the three patch elements exists … a separate-build-script shape was drafted in a parallel chat … pick one" → **resolved**: separate-script shape chosen (§2.1); neither draft was used as source.
- Timetable Window 2 box "`setup.sh` patched and committed: sectioned configdata check …, `MAXMEM` sed removed, `no-module enable-legacy` configure line" → **retired** by this entry; it described the single-file shape rejected in §2.1. Superseded by the two boxes in §6 (this log's commit). The `setup.sh` box closes on `c50bc4f`; the `build_openssl.sh` box closes on the first passing build — so committing the script before running it (done at `c50bc4f`) certifies nothing prematurely.

## 6. Timetable

Edits already in `c50bc4f`: Window 1 snapshot 4 box ticked (§1); header "updated Saturday 12 September 2026"; the Window 2 `setup.sh` box dated but not reworded (§2.4, §5).

**Edits to make in this log's commit** (new work found mid-window goes in as a box in the same commit as the log that found it; a box is retired by the correction entry in §5):
- Window 2, **replace** the `setup.sh` box with two:
  - `[x]` `setup.sh` environment-only and committed: `MAXMEM` sed removed, hold list matched to the 9 Sept holds (`binutils clang gcc gcc-15 libc6-dev openjdk-21-jdk`), shebang fixed; no library build in the file — *committed 12 Sept, `c50bc4f`*
  - `[ ]` `corpus/build_openssl.sh` committed and proven by one clean run: four configure lines (`no-module enable-legacy`; shared kept so each build yields `.a` and `.so`), sectioned configdata check (features read from their own sections, never a flat grep), `-O` flag last in CFLAGS, `ossl_legacy_provider_init` count ≥ 1, per-build provenance appended to `corpus/lib-provenance.txt` — *script committed 12 Sept, `c50bc4f`; closes on the first passing build*
- Window 6, extend the FID channel design box: "…if a per-level FIDB is chosen, the LTO FIDB cannot be built from `ar x` of the LTO archive (GIMPLE, no machine code) — it must come from an unstripped linked program; record the method."
- Window 8, new box: "QED install reproducible from the repo: Python 3.10 venv creation, angr pin and `qed-requirements.txt` scripted (in `setup.sh` or a sibling), verified on the clean-image rebuild."
- Header: "updated Saturday 12 September 2026, second edit (Window 2 build box split; Window 6 LTO-FIDB note; Window 8 QED-install box — see the 12 Sept progress log §§5–6)".

## 7. Files on disk at hand-off

| Path | State |
|---|---|
| `setup.sh` | committed `c50bc4f` |
| `corpus/build_openssl.sh` | committed `c50bc4f`, mode 100755, **never run** |
| `.gitignore` (`corpus/lib/`, `corpus/src/`) | committed `c50bc4f` |
| `docs/CS6727_Timetable.md` | committed `c50bc4f`; §6 second edit pending |
| `corpus/lib-provenance.txt`, `corpus/lib/`, `corpus/src/` | do not exist yet — created by the first build |
| `$HOME/cs6727-scratch/logs/build-*.log` | do not exist yet |
| `C:\wsl-snapshots\kali-04-qed.tar` | snapshot 4, §1 |

## 8. Commit list for this hand-off

`docs/CS6727_Progress_Log_2026-09-12.md` (this file) and `docs/CS6727_Timetable.md` (§6 second edit), one commit: `docs: 12 Sept log — snapshot 4, build/env split; timetable: Window 2 box split, LTO-FIDB note, QED-install box`. `git status --short` before and after; `git grep --cached -n -E '/home/[A-Za-z]'` — expect only the two accepted lines. Push; then footnote 6(a) sync of this log and the timetable to the Windows side.
