# CS 6727 Progress Log — 27–28 September 2026 (loader pin; generator written and run end to end; three Window 3 boxes closed)

Covers the chat of Sun 27 Sept 20:49 – Mon 28 Sept ~22:30 local, continuing from the 26 Sept log's resume line ("Continue Window 3: generator — first end-to-end run"). One measurement before any code (the dynamic-row loader probe, §1), one config commit (§2), the generator script written by you to a walkthrough and reviewed line by line by Claude over six drafts (§3), the first manifest rows (§4), two programs through all twelve configurations with one finding on the LTO static row (§5). Three boxes closed, none added — open boxes **56 → 53**. No library builds, no apt activity. **Provenance:** the generator was written by hand to Claude's walkthrough; Claude analysed each draft for errors by line number and ran the config-only functions against the real config in its sandbox, but wrote none of the committed script. The loader probe script (`test/loader_probe/probe_loader.py`, ignored) was written by Claude. The config, spec, timetable and this log were drafted by Claude and committed by you after `git diff --word-diff` review, as before. Prepared with Claude (Anthropic), claude.ai chat interface.

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (V) = web-verified. (sbx) = executed in Claude's sandbox container. **[rec]** = Claude recommendation not yet ruled on. **[rec → accepted]** / **[rec → reversed]** / **[rec → declined]** = ruled on in the chat.

**To resume in a new chat:** upload this log, the repo copies of `CS6727_Timetable.md` (`2caba61`), `corpus/generator.toml` (`8231109`), `corpus/generator.py` (`ef0863a`) and `corpus/programs/CS6727_Program_Sources_Spec.md` (`e9ea672`). Then state **"Continue Window 3: `linked_not_reachable` family map"** (§7 item 1): the writer's stub records member counts; the box closes when member names are mapped onto `families` and the row's truth families subtracted. Repo state at hand-off: **`edf3cff`** (this log) on top of `2caba61` (timetable), `e9ea672` (spec), `ef0863a` (generator), `8231109` (config), `1b890c8` (`.gitignore`). `origin/master` is at `2ab0600`; the 26 Sept four and today's six are unpushed (§7 item 6).

---

## 1. The loader probe (T 27 Sept) — rule 13

**Question.** Every dynamic row links `libcrypto.so.3` by path, but the link records only the SONAME. Which library does the binary load at run time?

**Hand probe** (`sha256_digest`, C1 shape, `test/loader_probe/`):

```
$ gcc -O0 -Wall -I corpus/lib/openssl-3.5.8-O0/include -o test/loader_probe/sha256_c1 corpus/programs/sha256_digest.c corpus/lib/openssl-3.5.8-O0/libcrypto.so.3 -lpthread -ldl
$ readelf -d test/loader_probe/sha256_c1 | grep -E 'NEEDED|RUNPATH|RPATH'
 0x0000000000000001 (NEEDED)             Shared library: [libcrypto.so.3]
 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]
$ ldd test/loader_probe/sha256_c1 | grep crypto
        libcrypto.so.3 => /usr/lib/x86_64-linux-gnu/libcrypto.so.3 (0x00007ae667c00000)
$ ./test/loader_probe/sha256_c1; echo "exit=$?"
sha256_digest PASS variant=SHA-256
exit=0
$ LD_LIBRARY_PATH=corpus/lib/openssl-3.5.8-O0 ldd test/loader_probe/sha256_c1 | grep crypto
        libcrypto.so.3 => corpus/lib/openssl-3.5.8-O0/libcrypto.so.3 (0x0000769f80600000)
$ LD_LIBRARY_PATH=corpus/lib/openssl-3.5.8-O0 ./test/loader_probe/sha256_c1; echo "exit=$?"
sha256_digest PASS variant=SHA-256
exit=0
$ ls -l /usr/lib/x86_64-linux-gnu/libcrypto.so.3; openssl version
-rw-r--r-- 1 root root 6475120 Apr 11 07:27 /usr/lib/x86_64-linux-gnu/libcrypto.so.3
OpenSSL 3.6.2 7 Apr 2026 (Library: OpenSSL 3.6.2 7 Apr 2026)
```

**Finding.** No `RUNPATH`; by default the loader resolves `libcrypto.so.3` to Kali's system OpenSSL **3.6.2** — a version no frozen tree has — and the PASS line is identical. A dynamic-row functional check therefore carries no evidence of which library ran unless the writer controls the loader. Nothing previously logged is affected: every (T) run to 26 Sept was static, and the one dynamic binary (`negative_nocrypto_dyn`) has no `libcrypto` `NEEDED`.

**Script probe** (`probe_loader.py`, Claude-written, stdlib only; same link, then run + `ldd` in a bare env and in `dict(os.environ, LD_LIBRARY_PATH=realpath(build))`):

```
[bare]                    ldd libcrypto.so.3 => /usr/lib/x86_64-linux-gnu/libcrypto.so.3   run rc=0 stdout='sha256_digest PASS variant=SHA-256' stderr_bytes=0   functional check: pass   resolved under frozen build: False
[LD_LIBRARY_PATH=<build>] ldd libcrypto.so.3 => /home/…/corpus/lib/openssl-3.5.8-O0/libcrypto.so.3                      run rc=0 stdout='sha256_digest PASS variant=SHA-256' stderr_bytes=0   functional check: pass   resolved under frozen build: True
rule 13 assert (pinned run resolves under build path): PASS
```

Compiler silent under `-Wall` at `-O0` (the first (T) run at that level); stderr 0 bytes on both runs.

**Ruling — writer rule 13** [rec → accepted]. Every functional check runs with `LD_LIBRARY_PATH = realpath(<builds[id].path>)`; on rows with `linkage == "dynamic"` and `providers != []`, `ldd` under that env must resolve `libcrypto.so.3` to a file under `realpath(path)` (compared `realpath` to `realpath`, since `ldd` echoes back whatever the env held). Static rows and `providers == []` rows are exempt from the `ldd` assert — the negative's dynamic rows have no `libcrypto` `NEEDED` at all, the exemption the 26 Sept box called for, now measured. An `-rpath` baked into the binary was declined [rec → declined]: it writes a home path into every dynamic image (footnote 6(c)) and adds a `RUNPATH` a detector could see. The absolute path lives only in the subprocess env and the ignored `.run.log`.

**Consequence — pin the `.so.3`** [rec → accepted]. Rule 1 hashed `libcrypto.a` only; the dynamic rows linked the one unpinned file in each tree. `libcrypto_so_sha256` added per `[builds]` entry; rule 1 now checks both files. Values pasted from Kali (`libcrypto.so` is a symlink to `libcrypto.so.3` in all five trees; the `.so.3` hashes were re-run and matched):

```
c5456667331b632d7562f56aeec63758cc2cfde81208e7c4785881a73adfa4ea  corpus/lib/openssl-3.3.1-O2/libcrypto.so.3
7660999ed7436a18a6f1a8f561cfa8f177bdaaf89554a266f5965a6203cbb164  corpus/lib/openssl-3.5.8-LTO/libcrypto.so.3
1ce21de3d0d5d8730cbc56e81f1780122de61d4ee9a02d0534a8511ca647ad57  corpus/lib/openssl-3.5.8-O0/libcrypto.so.3
1b019dda8eaa36a5b75ad7c2ed4d175c9340aec41864a3fe326f43f95d538ae9  corpus/lib/openssl-3.5.8-O0-noasm/libcrypto.so.3
642de014e3c8e713bf5e1036646b1d4df8022d515acc1e652a15d61e08a15217  corpus/lib/openssl-3.5.8-O2/libcrypto.so.3
```

Window 8 note: the clean-image rebuild's functional checks must run through the generator (or with the same env); a bare `./binary` reproduces nothing.

## 2. Config (commit `8231109`, on `5a81c82`)

First config edit since 18 Sept. Drafted by Claude, reviewed by you. Non-comment changes: five `libcrypto_so_sha256` lines (§1) and the `negative_nocrypto` comment (now describes the committed program, spec §3.14/§3.3 — the 26 Sept §7 item 5 touch). Comment changes: rule 1 extended to both hashes; **rule 12** (PASS-line comparison, tables doc v10 §9 — the config block had been behind since 21 Sept); **rule 13** (§1); the `[builds]` header; a four-line pointer under `[linkage.dynamic]` (the link records the SONAME only); and, after §5, **rule 8's build half**: rc == 0 and no diagnostic naming the program's source; LTO link-time diagnostics from archive members are logged, not fatal. Parses under `tomllib`; no `TBD`; the two accepted `/home/` lines only.

## 3. `corpus/generator.py` (commit `ef0863a`, `100755`)

**Environment.** System `python3` 3.13.12 (the QED venv is 3.10 and is never used for this); `tomllib` in the stdlib, no third-party import — the Window 8 rebuild is "clone and run". Repo-relative paths throughout, cwd asserted to be the repo root; the only absolutised path is the `LD_LIBRARY_PATH` value.

**Shape.** Walked through in seven pieces before a line was written, then written by you: `load_config` (structure only) → `validate_config` (rules 2, 4, 5, 6, 7 — the checks that need no binary; rule 3 by construction, the writer copies the `[builds]` fields) → `select_rows` (configs × programs plus probes flattened to one row shape; `--split/--programs/--configs/--probes` filters that refuse unknown names; a stripped row selected without its twin is refused naming the twin; `is_full` true only when nothing was filtered) → `verify_builds` (rule 1, both files, only the builds the run touches, before the first `gcc`) → per row `build_row`: `link_command` assembled from the config (`-Wall` added by the writer) or `strip` on a copy of the twin; `functional_check` (rules 12–13: exit 0, `stdout[:-1] ==` the line derived from `name` + truth params in config order with no trailing space, stderr empty, the `ldd` assert); `linked_not_reachable` (map parse, stub `{members, families: []}`, static rows only); `manifest_row` (23 fields; `sha256` and `size_bytes` from the file as written, rule 9; `image_base` from the constant, rule 10; `source_sha256`; `build_command`). `main` appends each passing row to the manifest with a flush, applies rule 11 on a full run only, and exits non-zero on a subset run with failures. Per-row `.build.log` and `.run.log` beside the binary under `corpus/bin/<build_id>/` (ignored, `1b890c8`).

**Review.** Six drafts. Errors caught by line: a comprehension that parsed but raised `NameError` at run time (`[… for r in a + (r, True) for r in b]`); a misspelt key with mis-nested brackets (three attempts on one line: `librry`, then `id["lib_opt"]` on the string, then an unmatched `]`); `libcrypo.so.3`; `actual - sha256_file(path)`; `libcrypto_target` called and never defined; a `with … as f_hand` whose loop read `f`. Each draft's config-only functions were run (sbx) against the real config: `validate_config` silent on the file, and loud on eight deliberate breaks (bad role, unknown build, dev C1 → O2, probe on an asm build, `strip_of` twin differing on linkage, `strip_of` naming a stripped row, a duplicated config row); `expected_line` for all 15 programs equal to the spec table's stdout column, `negative_nocrypto PASS` with nothing after it; `linked_not_reachable` on a 0-member and a 2-member synthetic map; `select_rows` 180 / 2 / 245 for default / first-run / full filters, `--configs C2` alone refused.

**Dry run (T 28 Sept, 01:12):**

```
$ python3 corpus/generator.py --dry-run --programs negative_nocrypto --configs C1 C3
2 rows selected (2 probe=false, 0 probe=true); full run: False
ok 3.5.8-O0         libcrypto.a libcrypto.so.3
  3.5.8-O0__negative_nocrypto__C1
  3.5.8-O0__negative_nocrypto__C3
$ python3 corpus/generator.py --dry-run --split all --probes
245 rows selected (240 probe=false, 5 probe=true); full run: True
ok 3.3.1-O2         libcrypto.a libcrypto.so.3
ok 3.5.8-LTO        libcrypto.a libcrypto.so.3
ok 3.5.8-O0         libcrypto.a libcrypto.so.3
ok 3.5.8-O0-noasm   libcrypto.a libcrypto.so.3
ok 3.5.8-O2         libcrypto.a libcrypto.so.3
  3.5.8-O0__rsa_sign_pss__C1
  …
  … 240 more
$ sed 's/1ce21de3d0d5/1ce21de3d0d4/' corpus/generator.toml > test/scratch.toml
$ python3 corpus/generator.py --dry-run --config test/scratch.toml; echo "exit=$?"
180 rows selected (180 probe=false, 0 probe=true); full run: False
ok 3.5.8-LTO        libcrypto.a libcrypto.so.3
config: rule 1: 3.5.8-O0: libcrypto.so.3 sha256 1ce21de3d0d5… != config 1ce21de3d0d4…
exit=1
```

Rule 1 hashes only the builds in use (one `ok` on the subset, five on the full set, all ten files); 245 = 240 + 5 with `is_full` true; the deliberate mismatch refused at rule 1 naming build and file, exit 1, no row printed — the generator's own draft-1-`EXPECTED = 0` moment.

## 4. First manifest rows (T 28 Sept, 01:15) — two boxes closed

```
$ python3 corpus/generator.py --programs negative_nocrypto --configs C1 C3 --manifest test/first_run.jsonl; echo "exit=$?"
2 rows selected (2 probe=false, 0 probe=true); full run: False
ok 3.5.8-O0         libcrypto.a libcrypto.so.3
3.5.8-O0__negative_nocrypto__C1
3.5.8-O0__negative_nocrypto__C3
2/2 rows written -> test/first_run.jsonl
exit=0
$ cat test/first_run.jsonl
{"binary_id": "3.5.8-O0__negative_nocrypto__C1", "program": "negative_nocrypto", "split": "dev", "config": "C1", "library_build_id": "3.5.8-O0", "library_version": "3.5.8", "lib_opt": "O0", "prog_opt": "O0", "lto": false, "asm": true, "linkage": "dynamic", "stripped": false, "strip_of": null, "probe": false, "image_base": "0x100000", "sha256": "d5f62991faae8d34fdc5bfe24fcaf05acbf7fe240fd3119d3092b0a460441c09", "size_bytes": 16168, "functional_check": "pass", "providers": [], "truth": [], "linked_not_reachable": null, "source_sha256": "eab775adf3a6ac701b55c8bcdc2ea4baf667b920e5559423ef4108d1b9feefb9", "build_command": "gcc -O0 -Wall -I corpus/lib/openssl-3.5.8-O0/include -o corpus/bin/3.5.8-O0/3.5.8-O0__negative_nocrypto__C1 corpus/programs/negative_nocrypto.c corpus/lib/openssl-3.5.8-O0/libcrypto.so.3 -lpthread -ldl"}
{"binary_id": "3.5.8-O0__negative_nocrypto__C3", "program": "negative_nocrypto", "split": "dev", "config": "C3", "library_build_id": "3.5.8-O0", "library_version": "3.5.8", "lib_opt": "O0", "prog_opt": "O0", "lto": false, "asm": true, "linkage": "static", "stripped": false, "strip_of": null, "probe": false, "image_base": "0x100000", "sha256": "d5f62991faae8d34fdc5bfe24fcaf05acbf7fe240fd3119d3092b0a460441c09", "size_bytes": 16168, "functional_check": "pass", "providers": [], "truth": [], "linked_not_reachable": {"members": 0, "families": []}, "source_sha256": "eab775adf3a6ac701b55c8bcdc2ea4baf667b920e5559423ef4108d1b9feefb9", "build_command": "gcc -O0 -Wall -I corpus/lib/openssl-3.5.8-O0/include -Wl,-Map=corpus/bin/3.5.8-O0/3.5.8-O0__negative_nocrypto__C3.map -o corpus/bin/3.5.8-O0/3.5.8-O0__negative_nocrypto__C3 corpus/programs/negative_nocrypto.c corpus/lib/openssl-3.5.8-O0/libcrypto.a -lpthread -ldl"}
$ readelf -d corpus/bin/3.5.8-O0/3.5.8-O0__negative_nocrypto__C1 | grep NEEDED
 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]
$ grep -c 'libcrypto.a(' corpus/bin/3.5.8-O0/3.5.8-O0__negative_nocrypto__C3.map
0
$ cat corpus/bin/3.5.8-O0/3.5.8-O0__negative_nocrypto__C1.run.log
pass
```

- **`prog_opt` / `lib_opt` / `config` box — closed.** All three present as separate fields; `lib_opt`, `library_version`, `lto`, `asm` copied from the `[builds]` lookup (rule 3). `source_sha256` is `65d2db9`'s hash. `build_command` is the step 4B line, repo-relative. The held-out C1 confirmation stays with the Window 5 manifest box.
- **Library-free box — closed.** C3: map 0 members, row written with the empty annotation. C1: `libc.so.6` alone, functional check pass, run log `pass` with no `ldd` line — the rule-13 assert skipped on `providers = []`.
- **Finding: C1 and C3 are the same file.** Same sha256 `d5f62991…`, same 16,168 B. Identical link inputs (zero archive members; `--as-needed` drops the unreferenced `.so.3`) give identical outputs, BuildID included; `-Wl,-Map` does not touch the image. Measured over all twelve rows in §5: six distinct binaries, pairs C1 = C3, C2 = C4, C5 = C7, C6 = C8, C9 = C11, C10 = C12. Rule 7 unaffected; no "240 distinct hashes" assertion may be made; the Window 5 manifest box and spec §3.14 (`e9ea672`) now say so.

## 5. Twelve configurations, two programs (T 28 Sept, 01:18–07:14) — the generator box closed

**`negative_nocrypto`, 12/12** into `test/run12.jsonl`, exit 0, three `ok` lines (the three dev trees). First C2:

```
$ nm corpus/bin/3.5.8-O0/3.5.8-O0__negative_nocrypto__C2 | wc -l
nm: corpus/bin/3.5.8-O0/3.5.8-O0__negative_nocrypto__C2: no symbols
0
$ nm -D corpus/bin/3.5.8-O0/3.5.8-O0__negative_nocrypto__C2 | grep -c .
8
```

`.symtab` gone, `.dynsym` kept — the `[strip]` comment's C2/C6/C10 precondition, measured.

**`sha256_digest`, 10/12 then 12/12.** First pass: C1–C10 passed; C11 `FAIL … build rc=0, stderr 938 bytes`; C12 `twin C11 did not pass`; exit 1 (subset run with failures). The C11 build log — link succeeded, and every diagnostic names library code:

```
lto-wrapper: warning: Extra option to '-Xassembler': --noexecstack, dropping all '-Xassembler' and '-Wa' options.
lto-wrapper: warning: using serial compilation of 41 LTRANS jobs
lto-wrapper: note: see the '-flto' option documentation for more information
In function 'CRYPTO_free',
    inlined from 'BN_RECP_CTX_free' at corpus/lib/openssl-3.5.8-LTO/crypto/bn/bn_recp.c:40:9,
    inlined from 'BN_RECP_CTX_free' at corpus/lib/openssl-3.5.8-LTO/crypto/bn/bn_recp.c:33:6,
    inlined from 'BN_mod_exp_recp' at corpus/lib/openssl-3.5.8-LTO/crypto/bn/bn_exp.c:306:5:
corpus/lib/openssl-3.5.8-LTO/crypto/mem.c:355:5: warning: 'free' called on unallocated object 'recp' [-Wfree-nonheap-object]
corpus/lib/openssl-3.5.8-LTO/crypto/bn/bn_exp.c:177:17: note: declared here
```

**Reading.** The `-Wall`-silence rule (Claude's [rec], accepted in the walkthrough: "any compiler stderr fails the row, the bar every source met") was stated too broadly. On C1–C10 the compiler sees only the program; the O2 archive's members are machine code the linker copies. C11 links the slim-GIMPLE archive, so `lto-wrapper` *compiles* the 852 extracted members at link time, together with the program, and OpenSSL's own code passes through the optimizer: `BN_mod_exp_recp` has a stack `BN_RECP_CTX` and `BN_RECP_CTX_free` frees only under `BN_FLG_MALLOCED`; inlined three levels, GCC cannot see the guard and warns — a known false positive. The `-Xassembler` notice is OpenSSL's assembler flag carried in the GIMPLE and rejected by the link-time driver. The negative's C11 passed only because zero members means nothing recompiled. `-Wall` on the link line changes no codegen. **Ruling** [rec → revised]: rule 8's build half is rc == 0 and no diagnostic naming the program's source; library-side link-time diagnostics go to `.build.log` and the row passes. Three-line change at the build check; config comment updated (§2). Retry:

```
$ python3 corpus/generator.py --programs sha256_digest --configs C11 C12 --manifest test/run12.jsonl; echo "exit=$?"
2 rows selected (2 probe=false, 0 probe=true); full run: False
ok 3.5.8-LTO        libcrypto.a libcrypto.so.3
3.5.8-LTO__sha256_digest__C11
3.5.8-LTO__sha256_digest__C12
2/2 rows written -> test/run12.jsonl
exit=0
$ wc -l test/run12.jsonl
24 test/run12.jsonl
```

**Other measurements on the 24 rows.**

```
$ cat corpus/bin/3.5.8-O0/3.5.8-O0__sha256_digest__C1.run.log
pass
ldd libcrypto.so.3 => under corpus/lib/openssl-3.5.8-O0
$ grep -o '"linked_not_reachable": {[^}]*}' test/run12.jsonl | sort | uniq -c
      6 "linked_not_reachable": {"members": 0, "families": []}
      4 "linked_not_reachable": {"members": 852, "families": []}
```

Rule 13 asserted for real on `sha256_digest`'s C1 (and C5, C9). **852 members** on every `sha256_digest` static row — O0, O2 and LTO alike, since extraction is symbol-driven — against 0 on the negative's; `null` on all twelve dynamic rows. The 852 are the provider chain: the default provider's registration table names every algorithm implementation, so one `EVP_Digest` call pulls RSA, EC, DH, AES, DES and bignum into the image. Hash distinctness (Claude's script, T 22:19):

```
sha256_digest: 12 rows, 12 distinct
negative_nocrypto: 12 rows, 6 distinct
  d5f62991faae…  C1 = C3
  26372eaa8599…  C2 = C4
  2a584da75cc4…  C5 = C7
  0d394ad5b739…  C6 = C8
  9db6ce0ba6d6…  C9 = C11
  d0faa76910f3…  C10 = C12
```

**Generator box — closed** on the 24 rows. The `linked_not_reachable` box stays open with the stub in place; the 15/15-at-C1-and-C8 box is untouched.

## 6. Corrections

- **Claude, this chat — the `-Wall` rule.** Recommended in the walkthrough as "any stderr fails the row"; (T) showed it fails every LTO static row with library code. Revised to the program's source only (§5). The functional-check half — stderr empty on success — held on all 24 rows and stays.
- **Claude, this chat — script name.** The walkthrough said `generate.py` throughout; the file is `corpus/generator.py`. No document carried the wrong name.
- **Claude, this chat — `SHA256_Update` as the example.** Used as a familiar name when explaining LTO; the program calls the EVP layer only (`EVP_MD_fetch`, `EVP_Digest`, …) and never `SHA256_*`. The point stands for any library function; the `nm` comparison of C7 against C11 that would show the `.lto_priv.N` / `.constprop.N` renames is (T)-pending (§7 item 4).
- **26 Sept log §7 item 5 — the `ldd` check on `des_ecb`, `aes128_cbc`, `tdes_cbc`.** Subsumed: rule 13 performs it on every dynamic row with providers; the 15/15 run at C1 will do all three.
- **26 Sept timetable box wording.** The library-free box said the negative's static rows get `linked_not_reachable: []`; the stub writes `{"members": 0, "families": []}`. The claim the box makes — zero members is a result, not an error — is what closed it; the list form arrives when the stub is replaced.

## 7. Next

1. **Window 3: `linked_not_reachable` family map** — member names (`rsa_*.o`, `ec_*.o`, `dh_*.o`, `aes_*.o`, `des_*.o`, `sha256.o`, …) onto `families`, minus the row's truth families; the C11 map with its `.lto_priv.N` names is the test case. Replaces the stub's dict with the list.
2. **Window 3: 15/15 at C1 and C8** — `python3 corpus/generator.py --configs C1 C8 --manifest test/c1c8.jsonl`; 30 rows; rule 13 exercised on fourteen dynamic rows; `dhparam_gen` is the slowest (0.19 s).
3. **Window 4 is two days past its date** (Sat 26 Sept): decisions 10 and 11, the findcrypt/kionactf run including the negative probe, the `-DOPENSSL_AES_CONST_TIME` probe or its declination, the instructor answer or escalation, the CCC/NSF skim. Window 5's freeze target has passed; the 3 Oct hard limit stands.
4. **[rec] (T) one-liner** for the LTO explanation: `nm corpus/bin/3.5.8-O2/3.5.8-O2__sha256_digest__C7 | grep -ci sha256` against the C11 binary, and `grep -c 'lto_priv' corpus/bin/3.5.8-LTO/3.5.8-LTO__sha256_digest__C11.map`.
5. **[rec] `AES_` cross-check** (26 Sept §7 item 3) — now available on a generator-built binary: `nm corpus/bin/3.5.8-O0/3.5.8-O0__sha256_digest__C3 | grep -c ' T AES_'` → expect 5.
6. **Push** the 26 Sept four (`65d2db9`, `f3e8655`, `e178e01`, `4c819bf`) and today's six to `origin/master`. Footnote 6(a) sync.
7. Open from earlier logs, unchanged: `step4b/scan_sigs.py` shebang; 21 Sept §7 items 4–6; the optional `composite_tls.c` touch. Reads: ML-QED-Lite; Näther; Hasan; the QED cryptolib JSON box.
8. **Tables doc v10 §9** — reconcile `manifest_row`'s 23 keys against the schema before Window 5's `corpus/manifest.jsonl` is written; `source_sha256`, `build_command` and the stub's shape are additions to check.

## 8. Files on disk at hand-off

| Path | State |
|---|---|
| `.gitignore` | `1b890c8`; `corpus/bin/` added (line 35) |
| `corpus/generator.toml` | `8231109`; rules 12–13, `libcrypto_so_sha256` ×5, rule 8 note |
| `corpus/generator.py` | `ef0863a`, `100755`; 365 lines |
| `corpus/programs/CS6727_Program_Sources_Spec.md` | `e9ea672`; §3.14 identical-binary paragraph |
| `corpus/programs/*.c` (15) | unchanged |
| `docs/CS6727_Timetable.md` | `2caba61`; 53 open |
| `docs/CS6727_Progress_Log_2026-09-27.md` | this file, `edf3cff` |
| `docs/CS6727_QuantumReadiness_Empty_Results_Tables.md` | v10, `814b5d1`; unchanged — §7 item 8 |
| `corpus/bin/3.5.8-{O0,O2,LTO}/` | 24 binaries + maps + logs; ignored |
| `test/loader_probe/` | `sha256_c1`, `sha256_c1_py`, `probe_loader.py`; ignored |
| `test/run12.jsonl`, `test/scratch.toml` | 24-row scratch manifest; the rule-1 mismatch config; ignored |
| `corpus/lib/openssl-*/` | five frozen trees; all ten hashes verified by the generator (§3) |
| `.git/config` | `core.fileMode = false` |
| `apt-mark showhold` | six holds; no apt activity |

## 9. Commit list for this hand-off

- `1b890c8` — `gitignore: corpus/bin/`
- `8231109` — `corpus: generator.toml — rules 12–13, libcrypto_so_sha256, rule 8 LTO note`
- `ef0863a` — `corpus: generator.py — first end-to-end run` (`create mode 100755`; fourth script with the bit)
- `e9ea672` — `corpus: programs/CS6727_Program_Sources_Spec.md — §3.14 identical-binary finding`
- `2caba61` — `docs: CS6727_Timetable.md`
- `edf3cff` — `docs: 27–28 Sept progress log` (this file)

Before each: `git status --short` before and after staging; `git grep --cached -n -E '/home/[A-Za-z]'` — the two accepted lines only; `git ls-files -s <file>` → `100644` (`100755` for the script, set with `git update-index --chmod=+x`).
