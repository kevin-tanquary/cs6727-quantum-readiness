# CS 6727 Progress Log — 3–4 October 2026 (three corpus FIDBs built; FIDB-procedure box closed; 37 → 36)

Covers one chat in two sittings, Sat 3 Oct 22:26 – Sun 4 Oct 00:16 and Sun 4 Oct 19:53 – ~21:20 local, continuing from the 3 Oct log's resume line ("Continue Window 6: the FIDB build procedure, -O2 first"). The three per-level FIDBs ruled 1–2 Oct (tables doc v12 Table 4 note) are built: `-O2` and `-O0` from the whole frozen archive each, LTO from a generic unstripped program linked static at LTO (§3). The procedure was run three times with one shape (§1); the levels differ only where §2 says. Kali activity: three `analyzeHeadless` passes, three GUI FIDB builds plus one rebuild, one gcc build under ignored `test/`; no `apt`, no `pip`, nothing under `corpus/` (timetable footnote 3), no snapshot. Repo unchanged apart from this log and `versions.txt` (§8). One Window 6 box closed: **37 → 36**. **Provenance:** every number below is pasted terminal or populate-file output (T); the procedure was walked step by step with Claude, who also drafted the `-Dmain` composition of the generic program (§3) and this log; `fid_generic.c` and the compile loop are the author's; two procedure errors in this chat are Claude's and are recorded in §4. Prepared with Claude (Anthropic), claude.ai chat interface.

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (V) = web-verified. (sbx) = executed in Claude's sandbox container. **[rec]** = Claude recommendation not yet ruled on. **[rec → accepted]** / **[rec → reversed]** / **[rec → declined]** / **[rec → revised]** = ruled on in the chat.

**To resume in a new chat:** upload this log, the repo copies of `CS6727_Timetable.md` (`344748e`), `docs/CS6727_QuantumReadiness_Empty_Results_Tables.md` (v12, `26161e9`), `detector/harness.py` (`16e5b4e`) and `detector/signatures.toml` (`b672d88`; the constants channel's data), then state **"Continue Window 6: `detector/channels.py`, constants channel first"** (§6). Not needed: the 3 Oct log (its §1.4 channel layout is restated in §6), the 10 Sept log (superseded by §1 here for the FIDB procedure), `generator.toml`, `versions.txt`. Repo state at hand-off: `origin/master` at the 3 Oct log's commit when this chat began; this chat adds the three commits in §8, pushed together.

---

## 0. What the sitting was

The last Window 6 box before the detector itself: three FIDBs, one per 3.5 optimization level, from the frozen builds. The -O2 and -O0 levels are Q4's method (10 Sept log §1, §4) over the whole archive instead of a 208-object subset. The LTO level needed a linked image because the `3.5.8-LTO` archive is slim GIMPLE; the program for it was composed from the fourteen frozen corpus sources without editing any of them (§3). Every level ended detached and proven so from Ghidra's preference file. One incident (a populate file truncated by a cancelled script run, §4.2) cost nothing but a rebuild of the -O0 FIDB, which reproduced every count.

## 1. The procedure, as run — (T), supersedes the 10 Sept log §1.4 and §4 for the FIDB build

Seven steps per level. Everything lives in `$HOME/cs6727-scratch/` (footnote 6(b)); the repo is never touched. Ghidra 12.1, `GHIDRA_INSTALL_DIR=$HOME/tools/ghidra_12.1_PUBLIC`; the harness venv is not involved (`analyzeHeadless` is a Java launcher). Ghidra GUI closed and `git status --short` empty at the start of each level.

1. **Archive provenance (writer rule 1, by hand).** `sha256sum corpus/lib/openssl-3.5.8-<level>/libcrypto.a` against `generator.toml` `[builds."3.5.8-<level>"].libcrypto_sha256`. Both archive levels matched (§2).
2. **Source tree.** `$HOME/cs6727-scratch/fidsrc/openssl/3.5.8/<level>/` — root `fidsrc`, depth 3 = library / version / variant, the shape `CreateMultipleLibraries` reads; the root name is baked into every record string as `openssl:3.5.8:fidsrc:<level>`. Archive levels: `ar t … | sort | uniq -d` (empty — no member-name collision, so `ar x` overwrites nothing), `ar t … | wc -l`, `ar x` from inside the leaf directory, `ls *.o | wc -l` equal to the member count, `du -sh`. LTO level: the linked program copied into the leaf (§3).
3. **Headless import + analysis, one project per level.** `/usr/bin/time -v $HOME/tools/ghidra_12.1_PUBLIC/support/analyzeHeadless $HOME/cs6727-scratch/ghidra fid-<level>/fidsrc/openssl/3.5.8 -import $HOME/cs6727-scratch/fidsrc/openssl/3.5.8/<level> -recursive 2>&1 | tee $HOME/cs6727-scratch/fid-<level>-import.log`. Two things about the form, both learned this chat (§4.1): the script's **full path** is required under `time -v` (the bare name Q4 recorded resolves only in an interactive shell); and the destination folder inside the project rides on the **project-name argument** (`fid-<level>/fidsrc/openssl/3.5.8`), with `-import` pointed at the leaf directory and `-recursive` last — the imported directory's own name becomes the leaf folder, giving `/fidsrc/openssl/3.5.8/<level>` in every project. Pointing `-import` at `fidsrc` itself, as Q4 did, would import every level into every project once the tree holds more than one. Checks: `grep -c 'Import succeeded'` and `grep -c 'Analysis succeeded'` equal the file count; `Exit status: 0` read from `time -v`'s own summary (after `tee`, `$?` is `tee`'s); wall and peak RSS from the same summary; `grep -c ZMM31`.
4. **Empty FIDB (GUI).** `ghidraRun` → File → Open Project → `fid-<level>.gpr` (tree checked: `fidsrc/openssl/3.5.8/<level>`, expected entry count, nothing else) → one program open in CodeBrowser → Script Manager → FunctionID → `CreateEmptyFidDatabase` → dialog "Create new FidDb file" → `$HOME/cs6727-scratch/fid/openssl-3.5.8-<level>.fidb`, extension typed. `ls -l` from the terminal: 673–678 bytes (a header, not zero). The script attaches the new file; step 5 requires that.
5. **Populate (`CreateMultipleLibraries`), six prompts in the order verified 10 Sept.** (1) file chooser "Duplicate Results File" — opened in `$HOME`, not `fid/`, every time; navigated to `fid/`, `openssl-3.5.8-<level>.populate.txt` **typed**, nothing clicked; (2) detect duplicates → No; (3) destination FidDB → `openssl-3.5.8-<level>.fidb`, which was the only entry every time; (4) root folder → `fidsrc` (the picker lists the project root `fid-<level>` above it; `fidsrc` is the depth-3 root); (5) common symbols file → Cancel; (6) LanguageID → `x86:LE:64:default`. No progress bar; the archive levels took under three minutes each by file timestamps, the LTO level about a minute.
6. **Record.** `head -n 12` of the populate file (record string, visited / added / excluded, the six exclusion reasons); unresolved symbols by `sed -n '/^List of unresolved symbols:/,$p' … | tail -n +2 | grep -c .`, cross-checked as `wc -l` − 12 header lines (held on all three); `ls -l` and `sha256sum` of the `.fidb`.
7. **Detach, prove, lock.** Tools → Function ID → Detach attached FidDb… (never "Choose active FidDbs…", 10 Sept log §4) → `grep -i fidb $HOME/.config/ghidra/ghidra_12.1_PUBLIC/preferences` must print nothing (§4.3: the key is `FID.USER.ADDED`, written to disk immediately on attach and detach, so the check is valid with Ghidra open) → `chmod a-w` on the `.fidb` and `.populate.txt` (§4.2). Ghidra closed after the last level.

The ZMM31 lines (`ERROR VarnodeContext: out of address spaces … ZMM31`) appeared **4 times in every pass** — 1,045 objects, 1,045 objects, one linked image alike — so they are the same two addresses twice regardless of container, inside the AVX-512 perlasm code, and `MEMORY_ACCESS_EXCEPTION: 0` on all three FIDBs says they never reach the hash stage. Closed for good; not to be re-investigated at any level.

## 2. The three levels — (T)

| | `-O2` (3 Oct) | `-O0` (3–4 Oct; rebuilt 4 Oct) | `LTO` (4 Oct) |
|---|---|---|---|
| archive sha256 | `02bcdd4e…988f1` ✓ | `b4ad71dc…0b11` ✓ | n/a — image from §3 |
| source | 1,045 members, 13M | 1,045 members, 14M | `fid_generic`, 5,064,992 B |
| headless wall · peak RSS | **14:21.94** · 3,133,964 KB ≈ 2.99 GiB | **13:36.89** · 3,307,648 KB ≈ 3.15 GiB | **2:01.44** · 1,874,040 KB ≈ 1.79 GiB |
| import / analysis succeeded | 1045 / 1045 | 1045 / 1045 | 1 / 1 |
| visited / added / excluded | **13,378 / 10,200 / 3,178** | **20,157 / 17,940 / 2,217** | **6,125 / 5,206 / 919** |
| `FAILS_MINIMUM_SHORTHASH_LENGTH` | 2,883 (21.5 % of visited) | 3 | 714 (11.7 %) |
| `IS_THUNK` | 270 | 0 | 72 |
| `NO_DEFINED_SYMBOL` | 20 | 16 | 133 |
| `DUPLICATE_INFO` | 5 | 2,198 | 0 |
| `MEMORY_ACCESS_EXCEPTION` / `FAILED_FUNCTION_FILTER` | 0 / 0 | 0 / 0 | 0 / 0 |
| unresolved symbols (`wc -l` − 12) | 1,162 (1,174) | 164 (176) | 120 (132) |
| added ratio | 76.2 % | 89.0 % | 85.0 % |
| record string | `openssl:3.5.8:fidsrc:O2` | `openssl:3.5.8:fidsrc:O0` | `openssl:3.5.8:fidsrc:LTO` |
| `.fidb` bytes | **1,239,493** | **1,971,523** (first build 1,954,886) | **605,812** |
| `.fidb` sha256 | **`efefc661a4bf19a3ce34beb5c4e11017dc154c550dba455a9f71a94838878bef`** | **`c5afe1cae65734d24a82c634d0cd9ce39a21c1bef76a417b6877a22149574840`** (first build `342b579986bf488c9ff665227057327365bdfa8905d476ebc0c8170f1eca688e`) | **`a84f75023bd30f2818db436c38339d0e7c317d5ffce3119c06009b425f6739cc`** |
| populate file | 1,174 lines, 27,204 B | 176 lines, 2,699 B | 132 lines, 2,203 B |

Against Q4's 208-object -O2 subset (10 Sept log §1.4: 2,535 / 1,963 / 572; short-hash 521 = 20.6 %; added 77.4 %; 592 unresolved; 0.79 s per object headless): the whole-archive -O2 FIDB has the same shape at 5× the objects — 76.2 % added, 21.5 % short-hash, 0.82 s per object — so Q4 calibrated FIDB generation correctly and the "lunch-break job" estimate held (§1.2 there).

**Interpretation notes for the FID channel and the report.**

- **Short-hash 2,883 → 3 across -O2 → -O0** is the pre-registered -O2 signature (10 Sept log §1.4) confirmed from the other side: at -O0 nothing is inlined, so every small helper is a full function with a hashable body. A cross-level miss on such a function is "no reference record", not "hash failed to match"; the per-level design (v12) makes this moot for the reported cells, and it stays the reading of Q4's 7.4 %.
- **Thunks 270 → 0 → 72.** Tail-call `jmp`s are an -O2 transformation (none at -O0); in the linked LTO image the 72 are libc PLT entries — a thing an object file has none of.
- **`DUPLICATE_INFO` 5 → 2,198 at -O0** — reasoning, not (V) against `FidPopulateResult.Disposition`: a duplicate is a function whose name *and* hash already exist in the library. At -O0 every `static inline` helper defined in a header is emitted as an out-of-line function in every object that includes the header, byte-identical each time, so the script sees the same (name, hash) hundreds of times and keeps one record. At -O2 those helpers are inlined and never exist as functions. The ~6,800 extra functions visited at -O0 are mostly those copies; nothing is lost and nothing is to be chased. Zero on LTO because one image holds one copy of everything.
- **Unresolved 1,162 → 164 → 120.** Most of -O2's unresolved calls are to functions excluded for short hash; at -O0 those have records. Irrelevant to per-function matching either way (10 Sept log §1.4).
- **`NO_DEFINED_SYMBOL` 133 on LTO** — reasoning, not (V): 6,125 functions visited against 6,022 text symbols in `nm` (§3.3); Ghidra found the same population plus ~100 unnamed pieces (PLT stubs, code it split off without a symbol), which is what an unstripped linked image carries that an object does not.
- **The LTO FIDB holds half the records of the -O2 one — 5,206 against 10,200 — from the same library source.** Not a build fault: whole-program optimization inlined and discarded roughly half the functions the per-file `-O2` archive carries, so there are only ~5,200 bodies to fingerprint, and those carry `.lto_priv.N` / `.constprop.N` / `.isra.N` names (5,102 such symbols in the image, §3.3). This is the first measurement under the tables doc's "LTO is anticipated to expose a limitation in the function-fingerprinting signal" (v12, Table 4 note), and it arrives before any binary is scored: a per-level LTO FIDB is structurally the smallest of the three. The report's Table 4 FID row for C11/C12 reads with this number beside it.
- **The generic program's own functions are in the LTO FIDB** — `main` and the fourteen `run_<name>` (§3) — as records named after themselves. Harmless and identifiable; the FID channel treats a `run_*` / `main` match as not-a-library-function if one ever appears (it cannot on a corpus binary, whose `main` is a different body).
- **The packed FIDB is deterministic in content, not in bytes.** The -O0 rebuild (§4.2) reproduced every count and the populate file to the byte (2,699 B / 176 lines) but produced a 16,637-byte-longer `.fidb` with a different sha256. `versions.txt` records the hash of the file in use; a rebuild from the same project will not reproduce that hash, and the counts are the reproducibility check.

## 3. The LTO generic program — `test/fid_generic/`, (T) 4 Oct

### 3.1 Composition [rec → accepted]

The tables doc v12 asks for "a generic unstripped program outside the corpus, calling every family through the EVP calls the corpus programs use, linked static at LTO". Rather than new crypto code, the program is **the fourteen frozen corpus sources themselves**: each `corpus/programs/<name>.c` compiled separately with `-Dmain=run_<name>` — the preprocessor renames its `main` to an ordinary external function, nothing else in the file changes — plus one 988-byte `fid_generic.c` whose `main` calls the fourteen `run_*` functions and exits non-zero at the first failure. Grounds: the call bodies are byte-for-byte the corpus's own sources (each with its `source_sha256` already in the manifest), so "the same EVP calls" is exact rather than approximate; every family and every role — keygen / sign / encrypt, CBC / GCM, SHA-256 / SHA-512, DES and TDEA — is covered without choosing a subset; each program's own known-answer / round-trip verify still runs; and no corpus file is edited, so footnote 3 is untouched (the sources are read as inputs to an ignored build). Pre-checks: `grep -h 'int main' corpus/programs/*.c | sort | uniq -c` → `int main(void)` on all fifteen (two `uniq` lines differing only after the signature), so every declaration is `int run_<name>(void);`; `git check-ignore -v test/fid_generic/` → `.gitignore:5:test/`.

One ordering rule, with a reason: **`des_ecb` runs last.** It loads `default` and `legacy` explicitly, and an explicit provider activation disables the default auto-load fallback for the process (Q2, T, 5 Sept), so any block fetching after it would depend on what `des_ecb`'s cleanup leaves loaded. Nothing else about the order matters.

The risk the route carried — two programs sharing a non-`static` helper of the same name, which would fail the link with a duplicate symbol — did not materialise; the link was clean apart from the two known LTO member diagnostics.

### 3.2 Source, build, run

**`detector/fid_generic.c`**, 1,936 bytes, sha256 **`6b1f53167f459266b4287300fb0bde9b7c82675c06f81a316514331fb0016619`** (`100644`, commit 3 of §8, with this log), so the LTO FIDB is reproducible from a fresh clone. Written and first built under ignored `test/fid_generic/` as a 988-byte file (sha256 `cbe350b4…e7720`), then given a header comment and moved into the repo; recompiled and relinked from the committed file at 21:42, the binary came out **byte-identical** (`9e6808e3…72303`), so the committed source and the FIDB's image are bound exactly, and the LTO link is byte-reproducible on this toolchain. Ruled 4 Oct **[rec → accepted]**: `detector/`, not `corpus/programs/` — the FIDBs are the FID channel's data and this is the one source that data needs, the same grounds that put the harness there (3 Oct log §1.3); `corpus/programs/` is one-to-one with the spec's fifteen rows and the generator's `[[programs]]`, and `corpus/` is the frozen area (footnote 3). Shape: `#include <stdio.h>`; fourteen `int run_<name>(void);` declarations; `int main(void)` calling each as `if (run_<name>()) return 1;` with `run_des_ecb()` last; `puts("fid_generic PASS"); return 0;`. The compile and link lines below are its build instructions; they are not in the file.

Compile, fourteen times (the author's `for n in …` loop over the `[[programs]]` names minus `negative_nocrypto`, this line inside it with `$n` in its three places; `|| break` on failure), then `fid_generic.c` with the same line and no `-D`:

```
gcc -O2 -flto -Wall -I corpus/lib/openssl-3.5.8-LTO/include -Dmain=run_<name> -c corpus/programs/<name>.c -o test/fid_generic/<name>.o
```

Verified on the first: `nm test/fid_generic/rsa_sign_pss.o | grep -E ' T (main|run_)'` → `T run_rsa_sign_pss`, no `main`. All fifteen compiled silently under `-Wall`.

Link, from the repo root — the flags of `[prog_opt.LTO]` + `[linkage.static]`, checked against `3.5.8-LTO__composite_tls__C11`'s `build_command` in the manifest (`gcc -O2 -flto -Wall -I … -flto -Wl,-Map=… -o … <src>.c libcrypto.a -lpthread -ldl`): identical flag set, two steps instead of one because of the `-Dmain` renames:

```
gcc -O2 -flto -Wall -Wl,-Map=test/fid_generic/fid_generic.map -o test/fid_generic/fid_generic test/fid_generic/*.o corpus/lib/openssl-3.5.8-LTO/libcrypto.a -lpthread -ldl
```

Diagnostics: `lto-wrapper: warning: Extra option to '-Xassembler': --noexecstack …`, `lto-wrapper: warning: using serial compilation of 41 LTRANS jobs`, and `-Wfree-nonheap-object` from `bn_exp.c:306` via `bn_recp.c` / `mem.c:355` — exactly the two writer rule 8 logs and ignores (28 Sept, C11). Nothing from the fifteen sources.

Run: `./test/fid_generic/fid_generic; echo "exit $?"` →

```
aes128_cbc PASS key_bits=128 mode=CBC
aes256_gcm PASS key_bits=256 mode=GCM
composite_tls PASS curve=P-256 key_bits=128 mode=GCM variant=SHA-256
dh_agree PASS group=ffdhe2048
dhparam_gen PASS prime_bits=2048
ecdh_agree PASS curve=P-256
ecdsa_sign PASS curve=P-256 variant=SHA-256
hmac_sha512 PASS variant=SHA-512
rsa_encrypt_oaep PASS modulus_bits=3072 variant=SHA-256
rsa_keygen PASS modulus_bits=2048
rsa_sign_pss PASS modulus_bits=2048 variant=SHA-256
sha256_digest PASS variant=SHA-256
tdes_cbc PASS keying_option=3 mode=CBC
des_ecb PASS mode=ECB
fid_generic PASS
exit 0
```

Fourteen PASS lines with every parameter read back from the live OpenSSL objects, `des_ecb` last, exit 0.

### 3.3 Characterization against a corpus C11 image

`test/fid_generic/fid_generic`: 5,064,992 B, sha256 **`9e6808e3c0ff663111e4b54e7887cbc373ee0871598b4bb728d3d29dc7972303`**; `file` → `ELF 64-bit LSB pie executable, x86-64, … dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, … not stripped` (libc dynamic, the corpus's static shape, footnote 6(g)). Twin: `corpus/bin/3.5.8-LTO/3.5.8-LTO__composite_tls__C11`, 5,034,144 B (a dev-split row; `nm` and the map are build facts, not detection results).

| | `fid_generic` | `composite_tls` C11 |
|---|---|---|
| distinct `libcrypto.a(` members in the map | **852** | **852** |
| `nm` text symbols, `[Tt]` | 6,022 | 5,994 |
| `nm` global text, ` T ` | 3,798 | 3,732 |
| `lto_priv` / `constprop` / `isra` / `part.` symbols | 5,102 | 5,046 |
| ` T ` by prefix — `RSA_` / `EC_` / `ECDSA_` / `ECDH_` / `DH_` / `AES_` / `SHA256_` / `SHA512_` / `DES_` | 3 / 3 / 0 / 0 / 2 / 5 / 2 / 1 / 0 | **identical** |

Same 852 members, 28 more text symbols (the fourteen `run_*` bodies, `main`, and a few helpers that did not fold), the same renamed population to within 1 %, and the same nine prefix counts — the low global counts and the zeros being LTO making most library functions file-local (`t`), which is also why the renames outnumber the globals. The generic image is, to within the program code it carries, the same population as a corpus C11 image. That is the sentence the tables doc's "the report states that the LTO FIDB's function bodies were shaped by a different program than the one scored" gets, with these numbers under it. (The member count is distinct `libcrypto.a(…)` strings — `grep -o … | sort -u | wc -l` — not lines mentioning the archive, which came to 1,158 on the generic map and counts each member several times.)

Then `cp test/fid_generic/fid_generic $HOME/cs6727-scratch/fidsrc/openssl/3.5.8/LTO/` and §1 from step 3: 2:01.44 wall, 1.79 GiB peak (in line with the 3 Oct harness run on a C8 binary: 138.5 s, 1,833 MB), 1 / 1, exit 0.

## 4. Incidents and corrections

### 4.1 `analyzeHeadless` invocation — two failed forms, both Claude's

- `analyzeHeadless …` by bare name under `/usr/bin/time -v` → exit 127, "cannot run analyzeHeadless": `time` executes a real program and sees no shell alias or function. Q4's recorded command (10 Sept log §1.2) therefore only works from an interactive shell; the full path `$HOME/tools/ghidra_12.1_PUBLIC/support/analyzeHeadless` is the reproducible form.
- For -O0, Claude proposed a `-folder /fidsrc/openssl/3.5.8` option to keep the `O2/` tree out of the `fid-O0` project. **No such option exists.** With `-recursive -folder …` the parser reported `Invalid recursion depth: null` (`-recursive` takes an optional depth and read the next token); with `-folder … -recursive` it reported `/home/kevin/cs6727/-folder is not a valid directory or file` (`-import` consumed it as a path). Both failed in argument parsing (~2.5 s, exit 1) before any project was created. The project folder is given as `<project_name>/<folder_path>` — the form in §1 step 3, which produced `fid-O0:/fidsrc/openssl/3.5.8/O0/…` and `fid-LTO:/fidsrc/openssl/3.5.8/LTO/…` as intended.

### 4.2 Item 53's second half: a cancelled `CreateMultipleLibraries` run truncated the -O0 populate file; -O0 FIDB rebuilt

At ~00:13 on 4 Oct, after the -O0 build was complete and detached, the author started `CreateMultipleLibraries` again to look at prompt 3's list — to confirm the -O2 FIDB was no longer attached — and cancelled there. The results-file chooser is prompt 1, and the script opens that file for writing (`new FileOutputStream`) the moment it is confirmed, before prompts 2 and 3; cancelling later stops the script from writing anything new but does not restore the old contents. `openssl-3.5.8-O0.populate.txt` (2,699 B at 00:11) was found at 0 bytes, 00:13, at 20:44 when the LTO level began. The FIDB was untouched: 1,954,886 B, 00:11 timestamp unchanged, `sha256sum` re-run at 20:59 → `342b5799…a688e`, equal to the 00:12 record. Nothing in the project's evidence was lost — every number from that build had been pasted at 00:12 (footnote 6(f): the pasted output is the record) — only the list of 164 unresolved names.

**Ruled:** rebuild the -O0 FIDB after the LTO level, for a populate file on disk and as a reproducibility check [rec → accepted]. Steps 4–7 on the existing `fid-O0` project (`rm` the pair, new empty FIDB 673 B at 21:10, populate 21:10–21:12): every count identical (§2), populate file 2,699 B / 176 lines again, `.fidb` 1,971,523 B, sha256 `c5afe1ca…4840` — the file now in use. Both hashes are in §2; `versions.txt` carries the current one.

**Item 53, restated:** *any* start of `CreateMultipleLibraries` truncates the file named at prompt 1, including a run cancelled at a later prompt; the script is never run "just to look". The question that prompted it is answered without the script by the preference-file grep (§4.3). **New standing rule (footnote 6, proposed §7):** once a level's FIDB is detached and recorded, `chmod a-w` the `.fidb` and `.populate.txt` — the script's plain `FileOutputStream` then fails loudly instead of truncating. Applied to all six files at 21:18 (`-r--r-----`).

### 4.3 The attach check: `FID.USER.ADDED`, not `USER_ADDED_FILES`

The 10 Sept log §4 named the preference `USER_ADDED_FILES` — that is the Java constant's *name*; the key written to `$HOME/.config/ghidra/ghidra_12.1_PUBLIC/preferences` is **`FID.USER.ADDED=…`** (seen at 21:05 with the LTO FIDB attached: `FID.USER.ADDED=$USER_HOME/cs6727-scratch/fid/openssl-3.5.8-LTO.fidb`). A `grep USER_ADDED_FILES` on that file (run 00:16) proves nothing; `grep -i fidb` or `grep FID.USER.ADDED` is the check, and it was the one that returned empty at 00:16 (after -O2 and -O0), 21:07 (after LTO) and 21:18 (after the -O0 rebuild). The entry is written on attach and removed on detach immediately — the 21:05 line was present only because the grep ran before the GUI detach — so the check is valid with Ghidra open. The preference directory is the one the headless log names (`Loading user preferences: …/.config/ghidra/ghidra_12.1_PUBLIC/preferences`).

### 4.4 Minor

- Claude, this chat: `grep -c 'libcrypto.a('` on a map counts lines, not members (1,158 vs 852); corrected in §3.3.
- The `CreateMultipleLibraries` prompt-1 chooser opened in `$HOME` on all four runs, not in `fid/` as on 10 Sept; the "type the name, click nothing" rule is unchanged by where it opens.

## 5. Files on disk at hand-off (all outside the repo unless noted)

| Path | State |
|---|---|
| `$HOME/cs6727-scratch/fidsrc/openssl/3.5.8/{O2,O0}/*.o` | 1,045 objects each, 13M / 14M |
| `$HOME/cs6727-scratch/fidsrc/openssl/3.5.8/LTO/fid_generic` | copy of the linked program, sha256 `9e6808e3…72303` |
| `$HOME/cs6727-scratch/ghidra/fid-{O2,O0,LTO}.gpr` + `.rep/` | 1,045 / 1,045 / 1 analyzed programs; retained |
| `$HOME/cs6727-scratch/fid-{O2,O0,LTO}-import.log` | headless logs with `time -v` summaries |
| `$HOME/cs6727-scratch/fid/openssl-3.5.8-{O2,O0,LTO}.fidb` + `.populate.txt` | §2; **detached, `-r--r-----`** |
| `$HOME/cs6727-scratch/fid/openssl35-O2asm.*` | Q4's, untouched, still `-rw-r-----` |
| `test/fid_generic/` (ignored, `.gitignore:5`) | 15 `.o`, `fid_generic` (`9e6808e3…`, relinked 21:42 from the committed source, unchanged), `fid_generic.map`; no source — moved to `detector/` |
| `detector/fid_generic.c` | **new, committed this hand-off** (§8 commit 3, with this log), `100644`, 1,936 B, sha256 `6b1f5316…6619` |
| `docs/CS6727_Timetable.md` | **`344748e`**; 36 open — FIDB-procedure box closed, footnote 6(j) added (§7) |
| `versions.txt` | **`943d53e`**, this hand-off: the three FIDB hashes and the generic program's |
| `docs/CS6727_Progress_Log_2026-10-04.md` | this file |
| `docs/DETECTOR_FREEZE.md` | still does not exist; its absence is the lock |
| Snapshot | `kali-06-corpus.tar` at `e9afef5` remains the rollback point; no snapshot taken — the three FIDBs rebuild from the frozen archives and §3 in ~35 minutes by this log, and the counts are the check **[rec: snapshot 7 after the first FID-channel run, not now]** |

## 6. Next

1. ~~Commit `versions.txt` and this log; timetable box (§7).~~ *(§8)*
2. **`detector/channels.py`, constants channel first** — the layout ruled 3 Oct (3 Oct log §1.4, restated so that log need not be uploaded): one file, one function per signal — `constants`, `function_id`, `banners`, `reachability` — each taking the Ghidra program and `shift`, each returning claims in the v12 §9 shape with `signals` naming the channel; `reachability` runs last over the other three's claims and is the first consumer of `shift`; one `run_all` the harness calls where its comment block sits. Constants reads `detector/signatures.toml` only (rows: `families`, `name`, `form`, `hex`), scans the program's memory for each row's bytes, emits one claim per family hit with the row names as signals. No FIDB needed; it fixes the channel signature.
3. **Then the FID channel.** Harness side: `--fidb` becomes a lookup `lib_opt → $HOME/cs6727-scratch/fid/openssl-3.5.8-<lib_opt>.fidb` (O0 / O2 / LTO) from the row, attached per invocation by `addUserFidFile` (already in the harness; the Q4 refusal rules stay), detached by `removeUserFidFile` at exit so the preference file is left empty — or, since the harness runs headless and the preference persists, assert the list is empty at start and remove at end, and `grep -i fidb` the preference file after the first run to confirm. Channel side: walk the function table as `q4_fid_count.py` did — non-`FUN_` names, `FID_conflict:` prefixes, the `Function ID Analyzer` bookmark naming the library record — and emit claims with matched names as `signals` and a name → family map doing `member_families`' job over function names (a per-library table, like the rest of the detector's data). Expected on the first dev run: `FID bookmarks` > 0 for the first time, attributable entirely to the attached FIDB (3 Oct log §1.2).
4. **Before the first QED run on a held-out row:** the QED-mode box (unchanged).
5. **Carried reads:** CCC/NSF (Window 4); QED cryptolib JSON, ML-QED-Lite, Näther, Hasan (Window 3); Where's Crypto?, Hidden Ciphers (Window 6). None blocks the above.
6. **Open, yours to rule, no box:** keep or delete `fidsrc/` (**[rec: keep until the FID channel's first dev run has read all three FIDBs, then delete the two archive trees; the LTO leaf is one 5 MB file]**); `peak_rss_mb` per process vs per run (3 Oct log §1.4); the pipeline figure under `docs/`; analysis script refusing `-dirty` rows; `test/manifest_check.py` promotion; kionactf's standing. Ruled this chat, no box: `fid_generic.c` is committed at `detector/fid_generic.c` (§3.2) — the LTO FIDB cannot be regenerated from the frozen archives alone, so its source has to be in the repo; the built objects, binary and map stay under ignored `test/fid_generic/`.

## 7. Timetable — `344748e`

**Box closed** — Window 6, "Corpus FIDB build procedure written down …" → `[x]`, with this appended to its text:

> — *closed 4 Oct (T): three FIDBs under `$HOME/cs6727-scratch/fid/` — `openssl-3.5.8-O2.fidb` (10,200 records, 1,239,493 B, sha256 `efefc661…`) and `openssl-3.5.8-O0.fidb` (17,940, 1,971,523 B, `c5afe1ca…`) from the whole frozen archive each (1,045 members; `uniq -d` empty; headless 14:22 / 13:37, ≤ 3.15 GiB); `openssl-3.5.8-LTO.fidb` (5,206, 605,812 B, `a84f7502…`) from `test/fid_generic/fid_generic` (`9e6808e3…`), the fourteen frozen corpus sources compiled `-Dmain=run_<name>` and linked with the corpus's own `-O2 -flto` static line — 852 members, 6,022 vs 5,994 text symbols and identical family-prefix counts against the `composite_tls` C11 twin; 14 PASS lines, exit 0; source committed at `detector/fid_generic.c` (`6b1f5316…`), relink from it byte-identical. Procedure written once in that log §1 (seven steps; `analyzeHeadless` by full path, project folder on the project-name argument, prompt 1 typed, Detach, `grep FID.USER.ADDED` empty, `chmod a-w`). Record strings `openssl:3.5.8:fidsrc:<level>`; every level detached and proven so; `versions.txt` carries the four hashes (`943d53e`). First LTO measurement: the LTO FIDB holds half the -O2 FIDB's records (5,206 vs 10,200) — the limitation anticipated in tables doc v12 Table 4, before any binary is scored. Item 53 extended: a cancelled `CreateMultipleLibraries` run still truncates its prompt-1 file (the -O0 populate file, 4 Oct; FIDB unharmed, rebuilt to identical counts). 37 → 36*

**Footnote 6, new sub-rule (j), as committed:** *A FIDB and its populate file are made read-only (`chmod a-w`) once the level is detached and recorded; `CreateMultipleLibraries` is never started except to populate an empty FIDB, because its first prompt truncates the file it names even if the run is cancelled (item 53; 4 Oct log §4.2). The attach check is `grep FID.USER.ADDED $HOME/.config/ghidra/ghidra_12.1_PUBLIC/preferences`, empty means detached.*

Header line: **As of Sunday 4 October 2026 (three corpus FIDBs built; FIDB-procedure box closed).** Three insertions, three deletions.

## 8. Commit list for this hand-off

1. `943d53e` — `versions: three corpus FIDBs (O2, O0, LTO) and the LTO generic program — sha256s` — `versions.txt`, the block appended at the end.
2. `344748e` — `docs: CS6727_Timetable.md — Window 6 FIDB-procedure box closed; footnote 6(j); 37 → 36` — committed before the log so the log carries its hash (§5, §7).
3. `detector: fid_generic.c (LTO FIDB source program); docs: 4 Oct log — three corpus FIDBs built, procedure recorded once` — `detector/fid_generic.c` (`git status` shows it `??`) and this file, together: the source the log records travels with it.
4. `git push`.

Before each: `git status --short` before and after staging (expect only the files named — `test/fid_generic/` is ignored); `git grep --cached -n -E '/home/[A-Za-z]'` → the two accepted lines only; `git ls-files -s` → `100644` on every file (`fid_generic.c` is a source, not a script — footnote 6(h)); `git show --stat HEAD` after.
