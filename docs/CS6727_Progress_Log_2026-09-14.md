# CS 6727 Progress Log — 14 September 2026 (Window 2: five frozen OpenSSL builds committed; `build_openssl.sh` fixed four times and extended once; decision 9 taken)

Continues `CS6727_Progress_Log_2026-09-12.md`. Covers one chat, Mon 14 Sept evening (provenance timestamps are 15 Sept UTC): the first run of `corpus/build_openssl.sh`, the four fixes it needed, the hold-state discrepancy it exposed, the four planned builds, decision 9, and the fifth build. Prepared with Claude (Anthropic), claude.ai chat interface.

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (V) = web-verified. **(sbx)** = executed in Claude's sandbox container — a syntax or format check, not a result. **[rec]** = Claude recommendation not yet ruled on.

**To resume in a new chat:** upload this log, the repo copy of `CS6727_Timetable.md` (14 Sept version), the tables doc, and the Q1/Q2 fixture sources (`aes_test`, `prov_test`), then state **"Run §5 step 1."** The 11 and 12 Sept logs are not needed. Repo state at hand-off: **`0f4d6bd`** on `origin/master` (this log and the §7 timetable edit) plus the snapshot-5 edit (§5 item 2, §8) once committed.

---

## 1. Builds (T)

All five ids in `corpus/build_openssl.sh` built clean, every pre-check passing, one provenance block each in `corpus/lib-provenance.txt` (committed: four blocks in `2ceea56`, the fifth in `7fd9edb`). Toolchain in every block: gcc 15.2.0-17, binutils 2.46-3, glibc 2.42-16, perl 5.40.1.

| id | configure (after the common `linux-x86_64 no-module enable-legacy no-docs no-tests`) | CFLAGS line | members | `libcrypto.a` | wall |
|---|---|---|---|---|---|
| `3.5.8-O2` | `-O2` | `-Wall -O3 -O2` | 1,045 | 11,762,040 B `02bcdd4e…88f1` | 80 s |
| `3.5.8-O0` | `-O0` | `-Wall -O3 -O0` | 1,045 | 12,819,992 B `b4ad71dc…0b11` | 57 s |
| `3.5.8-LTO` | `-O2 -flto`, env `AR=gcc-ar RANLIB=gcc-ranlib` | `-Wall -O3 -O2 -flto` | 1,045 | 30,073,896 B `94aa0e32…b236` | 72 s |
| `3.3.1-O2` | `-O2` | `-Wall -O3 -O2` | 981 | 10,403,336 B `56b241ee…52cc` | 81 s |
| `3.5.8-O0-noasm` | `no-asm -O0` | `-Wall -O3 -O0` | 1,013 | 11,337,968 B `1f63ada9…a8b2` | 48 s |

Full sha256 of all twenty outputs are in the provenance file. Every block records `ossl_legacy_provider_init` count 2 and the sectioned feature check passed (`enabled shared legacy`, `disabled module docs tests`; `asm` enabled on four, disabled on the probe). The LTO block additionally records 22 `.gnu.lto_*` sections in `libcrypto-lib-cversion.o` and `-flto` on the `libcrypto.so.3` link line. Block 1 (`3.5.8-O2`) records four `apt_holds`; blocks 2–5 record six — see §3.

The (sbx) pre-flight before the first real run: the exact fetch, Configure, sectioned check, `build_libs`, output and legacy-init steps of the `3.5.8-O2` path were executed in the sandbox against the real 3.5.8 tarball (1 core, 240 s wall, gcc 13 — a different toolchain, no corpus result). It found fix 2.1 before any real run and confirmed that the release sidecar exists for 3.5.8. It stopped short of the provenance block, which is why fix 2.2 was found on the real run.

## 2. Script fixes (corrections to the 12 Sept `c50bc4f` script)

All in `corpus/build_openssl.sh`; 2.1–2.4 committed with the first four blocks in `2ceea56`, 2.5 in `7fd9edb`. `bash -n` clean after each (sbx and T).

- **2.1 LTO `AR` grep.** `grep -q '^AR=gcc-ar' Makefile` would have died on a correct LTO Makefile: with `AR=gcc-ar` exported, Configure writes `AR=$(CROSS_COMPILE)gcc-ar`. Now `grep -qE '^AR=(\$\(CROSS_COMPILE\))?gcc-ar$'`. Found (sbx) before any run; verified against both an LTO and a non-LTO Makefile.
- **2.2 perl version line.** `perl -v | grep -m1 -o 'v[0-9.]*'` matched the bare `v` of "version" and "subversion" on the same line, giving three lines (`perl v`, `perl v`, `perl v5.40.1`) in block 1. Now `grep -m1 -oE 'v[0-9]+\.[0-9]+\.[0-9]+'`. Block 1's two stray lines were removed by `sed` before the commit, so all five blocks share one format (this edit to an already-written block is recorded here; nothing else in any block has been touched by hand).
- **2.3 Silent exit in the LTO checks (`pipefail` + `head`).** The first LTO run completed `make` (both `.so` files linked, `make[1]: Leaving directory`) and then exited with no message: `m=$(ar t libcrypto.a | head -1)` — `head` closes the pipe after one line, `ar` takes SIGPIPE writing the other 1,044, the pipeline returns 141 under `pipefail`, the assignment fails, `set -e` exits. Reproduced (sbx) on a 1,045-member archive: exit 141 on every attempt. The `.so` link-line check two lines down had the same `grep | grep -q` shape and was fixed in the same edit (`grep -q -- '-flto' <<<"$(grep … make.log)"`; a command substitution consumes all output, no pipe). The O0 build that ran before the fix is unaffected: both lines are inside the LTO-only branch. The LTO tree was removed by hand (the guard's "deliberately") and rebuilt.
- **2.4 LTO probe member.** The second LTO run died correctly but on the wrong member: `ar t` lists `libcrypto-lib-aes-x86_64.o` first, which is assembled from perlasm output and is machine code by construction — it can never carry `.gnu.lto_*` sections. Now the probe names `libcrypto-lib-cversion.o` (`crypto/cversion.c`, plain C, present in every 3.x archive) and, because `ar p` exits 0 on a missing member, tests the extracted file's size rather than `ar`'s status. Tree removed and rebuilt a third time; the third run passed. §3 records the consequence for Window 6.
- **2.5 Fifth id (`7fd9edb`).** `spec()` gained a third field for extra Configure options; the `asm` assertion is per id (`disabled` for `3.5.8-O0-noasm`, `enabled` for the other four, so the first four ids are checked exactly as before); the `features` provenance line reports which; `all` lists five ids. Configure output for `no-asm -O0` checked (sbx): `disabled asm` in its section, `-O0` last, no perlasm sources in the Makefile.

## 3. Findings

- **Hold state did not match the record (T).** Block 1's `apt_holds` showed `binutils clang gcc openjdk-21-jdk` — the old `setup.sh` line — not the six-package list the 9 Sept log §3 and the 11 Sept timetable tick claim. Cause (ruled this chat): the six-package list was written into `setup.sh` and the log but the command never ran; the 11 Sept box was ticked from the written list, not from `showhold` output. Consequence check before anything else: `/var/log/dpkg.log` shows `binutils 2.46-3`, `libc6-dev 2.42-16`, `gcc-15 15.2.0-17`, `gcc 4:15.2.0-5` installed 26 Aug and untouched since; the only apt run after that (8 Sept, the QED dependencies) touched none of them. So the 8 Sept freeze held in practice and the missing holds were a guard gap, not drift; nothing built on this toolchain is invalidated. `sudo apt-mark hold gcc-15 libc6-dev` run 15 Sept UTC (footnote 2 permits a hold at any time); `showhold` now returns the six. Blocks 2–5 record six holds, block 1 four; both are true statements about their moment. → timetable box reworded (§7) and footnote 6(f) added: a box naming a command's output closes on pasted output. Note for later: the 8 Sept apt run installed `libssl-dev 3.6.2-1` (system OpenSSL headers); irrelevant to the in-tree builds, relevant if any test program is ever compiled outside a corpus tree.
- **`setup.sh` has never run against this image since the 12 Sept split.** Confirms §2.1 of the 12 Sept log by the back door: the Window 8 clean-image rebuild will be its first real execution.
- **LTO archive probe must name a C-compiled member — and the Window 6 consequence.** `libcrypto.a` holds 1,045 members, of which ~31 (`aes-x86_64.o`, `sha256-x86_64.o`, …) are assembled from perlasm output; assembly never passes through gcc's optimizer, so `-flto` has nothing to act on and those members are machine code whether or not the build is LTO. The probe now names `cversion.o` (§2.4). Consequence, sharpening the 12 Sept Window 6 note: those same ~31 asm members are the only ones Ghidra *can* hash from an `ar x` of the LTO archive — everything else is GIMPLE — so a per-level LTO FIDB built from the archive would cover only the assembler kernels. The unstripped-linked-program route stands as the only complete one.
- **LTO link is reproducible.** `libcrypto.so.3` from the killed first LTO run and the passing third run are both 6,905,936 bytes (hash of the first not recorded; the tree was removed).
- **3.3.1 tarball check is independent after all (V).** The block's `tarball_sha256` `777cd596…20b7e` equals the value the 12 Sept log §3 confirmed against the PGP-signed openssl-announce message; the block's `tarball_check` text still says "same host" because the script cannot know. For 3.5.8 (`a8f84a39…f5b2`) two searches this chat found no announcement carrying a checksum; the cross-check stays open, low priority.
- **`no-asm` at -O0 is the cheapest and smallest 3.5.8 build**: 48 s, 1,013 members (the ~31 perlasm objects and the cpuid shim gone), `libcrypto.a` 1.5 MB smaller than asm -O0 — the AVX-512 and multi-buffer kernels are large.
- **Per-level FIDB caveat for the probe.** In the oracle (per-level) case an asm -O0 FIDB would match most of the probe's C functions, since the same source at the same flags compiles identically; the probe's "FID finds nothing" result is a claim about the unknown-build (cross-opt) FIDB only. → Window 6 box (§7).
- **LibreSSL (decision 11) [rec]:** out, unless the instructor's scope answer says otherwise — a different build system multiplying work without sharpening a claim the OpenSSL probe doesn't already make. Not ruled; box unchanged.

## 4. Decision 9 — taken: `no-asm` subset probe **in**, at -O0

Taken 14 Sept, ahead of the Window 4 rule-set run, on the Q4 evidence: FID cross-optimization survival is asm-only, so a `no-asm` binary at -O0 gives FID nothing to match against the -O2 FIDB, while the constant-signature rules (findcrypt-yara, kionactf) look for tables that are present in C and assembly alike and should keep firing. Skipping the build would leave that split inferred rather than measured. Scope of "in": one build (`3.5.8-O0-noasm`, done), a handful of programs (≤5, AES and RSA fixtures first), static link only, one analysis row placed with Table 4 — not an `asm` column across the 240 manifest rows, which is the version that would cost something and whose FID column the Q4 numbers already predict. Why -O0: against the -O2 FIDB, a `no-asm` -O2 probe would match its own C functions trivially. The Window 4 rule-set box stays as written; it now confirms the expected result rather than deciding the build. Boxes added in Windows 3, 5, 6, 7, 8 (§7).

## 5. Next

1. **Table 6's 3.3.1 column** (Window 2 box, open): rerun `aes_test` and `prov_test` statically against `corpus/lib/openssl-3.3.1-O2/libcrypto.a`; fill the column in the tables doc; commit. Needs the tables doc and the fixture sources uploaded — a fresh chat.
2. **Post-build snapshot** (Window 2 box): `C:\wsl-snapshots\kali-05-libs.tar`, **11,739,299,840 bytes**, exported 14 Sept 2026 22:47:05 (local) with the distro terminated; contains `~/cs6727` at `0f4d6bd` (this log before this edit) and the five frozen trees. Box ticked (T). Last snapshot before any corpus binary.
3. **QED reads** (two Window 2 boxes): unchanged, slipping into Window 3 per the slack note.
4. **Window 3** starts on the generator; the first two boxes (static-PIE decision, `prog_opt`/`lib_opt`) and the new probe-subset box are design decisions to take before the first corpus binary. `des_ecb` verification uses the frozen `3.5.8-O2` tree, which now exists.
5. Window 2's dated end (Sun 13 Sept) has passed: the builds — the thing Window 3 depends on — closed one day late; the three open boxes are the 3.3.1 column and the two reads.
6. Footnote 6(a) Windows sync of this log and the timetable after the commit.

## 6. Corrections (this log)

- 12 Sept log §2.3 and §4: the script as committed at `c50bc4f` needed four fixes before all four builds passed (§2.1–2.4); the 12 Sept "[rec] LTO mechanics are the untested part" was right about which build would need debugging but not about why — the LTO mechanics (`-flto` in CFLAGS, `gcc-ar` via the environment, `-flto` on the `.so` link) all worked first time; the failures were in the script's own checks.
- 9 Sept log §3 / 11 Sept timetable tick of the `apt-mark showhold` box → **corrected**: recorded the intended hold list, not `showhold` output; four holds on the machine until 15 Sept UTC; toolchain unchanged since 26 Aug (§3). Box reworded in the timetable (§7); the tick stands on the pasted 15 Sept output.
- 12 Sept log §2.3 "Verification status: … The first `3.5.8-O2` run is the test" → the (sbx) pre-flight (§1) ran everything up to the provenance block before the real run; "sbx" here means more than a syntax check but still not a result.
- Timetable Window 2 description "via patched `setup.sh`" → stale since the 12 Sept split; reworded (§7).
- Provenance block 1 edited by hand once (§2.2, two lines removed); no other block has been hand-edited.

## 7. Timetable

Edits in this log's commit (all in the accompanying `CS6727_Timetable.md`):
- Header: "updated Monday 14 September 2026 (…see the 14 Sept progress log §§6–7)".
- Window 2: description reworded (five builds via `build_openssl.sh`; decision 9 taken); `build_openssl.sh` box ticked (first passing run 14 Sept; fixes in `2ceea56`, `7fd9edb`); "4 (or 5) library builds" → "5 library builds", ticked with the five `libcrypto.a` hashes; new box `3.5.8-O0-noasm`, ticked; `showhold` box reworded to the 15 Sept pasted state; snapshot, 3.3.1 column and the two reads unchanged (open).
- Window 3: new box — `no-asm` probe subset defined in the generator config (programs, static only, `lib_opt` -O0, `asm=false`, rows outside the 240 count).
- Window 4: decision 9 ticked (in, subset probe at -O0; the rule-set box now confirms rather than decides).
- Window 5: schema box gains "probe rows excluded from the 240 count and from the held-out split".
- Window 6: FID channel design box gains the per-level-FIDB caveat for the probe (§3); new box — probe rows through the same harness, expected result recorded before the run.
- Window 7: tables box gains the probe row, generated by the script, replacing the "FID rows are asm-only" footnote.
- Window 8: evaluation-chapter box gains the probe row as the FID / constant-rule contrast.
- Footnote 6(f): a box naming a command's output closes on that output, pasted.

## 8. Files on disk at hand-off

| Path | State |
|---|---|
| `corpus/build_openssl.sh` | committed `7fd9edb`; five ids; run five times clean (plus two failed LTO runs under earlier versions) |
| `corpus/lib-provenance.txt` | committed `7fd9edb`; five blocks |
| `corpus/lib/openssl-{3.5.8-O0,3.5.8-O2,3.5.8-LTO,3.3.1-O2,3.5.8-O0-noasm}/` | frozen; ignored; never rebuild in place |
| `corpus/src/openssl-{3.5.8,3.3.1}.tar.gz` + `.sha256` | ignored |
| `$HOME/cs6727-scratch/logs/build-*.{configure,make}.log`, `build-*.console.log` | outside repo; console logs contain the literal home path (scratch only) |
| `docs/CS6727_Timetable.md` | §7 edit pending in this commit |
| `C:\wsl-snapshots\kali-05-libs.tar` | snapshot 5, 11,739,299,840 bytes, 14 Sept 22:47:05 local; repo at `0f4d6bd` |
| `apt-mark showhold` | `binutils clang gcc gcc-15 libc6-dev openjdk-21-jdk` (T, 15 Sept UTC) |

## 9. Commit list for this hand-off

Committed `0f4d6bd`: `docs/CS6727_Progress_Log_2026-09-14.md` (this file) and `docs/CS6727_Timetable.md` (§7), one commit: `docs: 14 Sept log — five frozen builds, script fixes, hold-state correction, decision 9; timetable: Window 2 boxes ticked, probe boxes in Windows 3–8, footnote 6(f)`. Before staging: `grep -c '^build_id' corpus/lib-provenance.txt` → 5 and `grep -c 'perl v' corpus/lib-provenance.txt` → 5 (confirms §2.2's tidy). `git status --short` before and after; `git grep --cached -n -E '/home/[A-Za-z]'` — expect only the two accepted lines. Push; then footnote 6(a) sync of this log and the timetable to the Windows side.

Second commit, after the snapshot export: this file (§5 item 2, §8, resume line, this section) and the timetable (Window 2 snapshot box ticked): `docs: snapshot 5 recorded (kali-05-libs.tar); Window 2 snapshot box ticked`. Same home-path grep before pushing.
