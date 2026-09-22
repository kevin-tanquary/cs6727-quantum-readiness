# CS 6727 Progress Log — 21 September 2026 (first program source `des_ecb` passes (T); linkage shape ruled; program-sources spec committed; tables doc v10; timetable)

Covers the chat of Mon 21 Sept, ~19:35–23:40 local, continuing from the 18 Sept addendum's resume line ("Continue Window 3: program sources"). One measurement — `des_ecb` built and run against the frozen `3.5.8-O2` tree (T) — and the design work around it: the decision to hand-write the fifteen programs to a specification rather than port OpenSSL's demos, the specification itself, the stdout contract that makes the functional check mechanical, and a linkage ruling that surfaced when the corpus link line was compared with step 4B's. No library builds, no compiles beyond the one probe, no apt activity. Prepared with Claude (Anthropic), claude.ai chat interface.

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (V) = web-verified. **(sbx)** = executed in Claude's sandbox container — a syntax or format check, not a result. **(R)** = extracted from the cited paper's text. **[rec]** = Claude recommendation not yet ruled on. **[rec → accepted]** = Claude recommendation ruled on in the chat; a design decision, not a measurement.

**To resume in a new chat:** upload this log, the repo copies of `CS6727_Timetable.md` (21 Sept, `0e2cc6a`), `CS6727_QuantumReadiness_Empty_Results_Tables.md` (v10, `814b5d1`), `corpus/generator.toml` (`5a81c82`) and `corpus/programs/CS6727_Program_Sources_Spec.md` (`f89f05a`), then state **"Continue Window 3: program sources — `aes128_cbc`"** (§7 item 1). The 18 Sept addendum is needed only for the config's design rationale; `des_ecb.c` (`877a253`) is the template the next five symmetric programs copy, so upload it too if the session will write them. Repo state at hand-off: **`<K>`** on `origin/master` (this log), on top of `0e2cc6a` (timetable), `814b5d1` (tables doc v10), `f89f05a` (spec), `877a253` (`des_ecb.c`), `5a81c82` (`generator.toml` linkage).

---

## 1. `des_ecb` (T) — Window 3 box closed

**Source:** `corpus/programs/des_ecb.c`, written by hand to the spec (§3), 60 lines. File-scope `static const unsigned char` key / plaintext / known-answer arrays; loads `default` then `legacy` with `libctx = NULL`; fetches `DES-ECB`; asserts `EVP_CIPHER_get_mode == EVP_CIPH_ECB_MODE` and key length 8 on the fetched object; padding off; encrypts one block; `memcmp` against the known answer; re-inits for decrypt (padding set off again — `DecryptInit_ex2` resets it); round-trip `memcmp`; single `fail:` exit that prints the error stack only when `ret != 0`.

**Build and run** (repo root; outputs under the ignored `test/`, §2.3):

```
gcc -O2 -Wall -I corpus/lib/openssl-3.5.8-O2/include -Wl,-Map=test/des_ecb/des_ecb.map -o test/des_ecb/des_ecb corpus/programs/des_ecb.c corpus/lib/openssl-3.5.8-O2/libcrypto.a -lpthread -ldl

./test/des_ecb/des_ecb; echo "exit=$?"
des_ecb PASS mode=ECB
exit=0

$ file test/des_ecb/des_ecb
test/des_ecb/des_ecb: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=07071a9bd1ce36aaa55510d0843131dbc92d8933, for GNU/Linux 3.2.0, not stripped

nm test/des_ecb/des_ecb | grep -c ' T DES_'
23
```

Compiler stderr empty under `-Wall`. Three facts this establishes beyond the box:

1. **The legacy provider works from a static `libcrypto.a` with no `OPENSSL_MODULES` path** — the `no-module enable-legacy` configure line links it in, and the 23 `DES_` text symbols are the legacy cipher code inside the image. This is the precondition Table 6's ⚠ row relies on for the static configurations; it had been shown for the probe binaries (Q2, T) but not for a corpus-shaped program.
2. **The known answer is now (T):** `DES-ECB(133457799BBCDFF1, 0123456789ABCDEF) = 85E813540F0AB405`. The other five KAT vectors in the spec remain memory-sourced until their programs run.
3. **The 4B linkage shape gives the ELF the `image_base` decision assumed** — `pie executable, dynamically linked` — see §2.

**Draft errors caught before the run**, recorded because each is the kind a hand edit reintroduces: `default` used as a variable name (C keyword); two declarations written `EVP_CIPHER = *cipher;`; a missing `;` after the `printf`; `:` for `;` on the two `unload` lines; and the four resource pointers not initialised to `NULL` — which would have made the cleanup label dereference garbage on the very first failure path. After the fix, the provider *name* was mistyped `"deflt"` along with the variable rename; caught on read-through, not by the compiler, and it would have failed at step 1 with an unknown-provider error rather than compiling wrong.

Timetable: the "`des_ecb` loads `default` and `legacy` explicitly; verified by running it" box is ticked citing this section (`0e2cc6a`). Tables doc v10 §4.2 marks the Table 6 DES note verified.

## 2. Linkage shape ruled: "static" = static `libcrypto.a`, dynamic libc [rec → accepted]

Surfaced when you pasted the step 4B link line for `aes_test`:

```
gcc -O2 -I b1-o2-asm/include -Wl,-Map=results/q1q2/aes_b1.map -o aes_b1 aes_test.c b1-o2-asm/libcrypto.a -lpthread -ldl
```

No `-static`. The config as committed on 18 Sept had `[linkage.static].ldflags = ["-static", "-Wl,-Map={out}.map"]` — a fully static link, libc included. The two shapes differ in a way that matters:

- **ELF type.** On Kali's PIE-default gcc, `-static` forces a non-PIE `ET_EXEC` at linked base `0x400000`. The 4B shape gives a PIE `DYN` at linked base 0 — which is what the timetable's static-PIE box recorded on 11 Sept ("Q1's link command yields `DYN`") and what `aes_331` was when `image_base = 0x100000` was measured on 18 Sept. Under `-static`, Ghidra would load every static row at `0x400000`, the single `image_base` constant would fail writer rule 10 on 120 rows, and the 18 Sept decision would need reopening.
- **Evidence base.** Every (T) result so far — Q1's per-object attribution and both maps, Q4's FID numbers, Table 6's 3.3.1 column, the Ghidra timings behind §5.1, the `image_base` measurement — was taken on 4B-shaped binaries. A different shape for the corpus would make the corpus a different population from the one the evidence describes.
- **What the thesis needs.** The regime is *the crypto library statically linked*: no `libcrypto.so` import for QED's phase 1 to read. A 4B-shaped static row has a `.dynsym` of libc imports only, which is exactly that regime. Libc's own linkage is irrelevant to the claim.

**Ruling:** match 4B. `[linkage.static]` loses `-static`; `-lpthread -ldl` added to `libs` on both linkages (no-ops on this glibc — both merged into libc since 2.34 — but they record what `libcrypto.a` needs and leave the static and dynamic link lines differing only in the deliberate way). Comment block in the config states the rule and why. Fully static, if ever wanted, is `-static-pie`, which stays `DYN` and keeps the constant, but would need its own measurement first. You edited the file and re-parsed it with `tomllib` (T; prints cleanly); committed `5a81c82`.

Recorded as tables doc v10 §3.2 (definition) and §9 (`image_base` and config-file bullets), timetable footnote 6(g), and a correction against the 18 Sept addendum §4 (§6 below).

### 2.1 `tomllib` in the venv (T)

The 18 Sept addendum's §13 item 2 — `import tomllib` in `$HOME/cs6727/.venv` — confirmed by you in chat at the start of the session; output not pasted. The config's format assumption is therefore (T), and the JSON-with-`_comment`-keys fallback in the addendum §2 is not needed. Recorded here rather than as a box because it was never a timetable criterion.

### 2.2 The hand-build line for (T) probe runs

The corpus generator will do its own links; for hand-built single programs the line is the 4B line with `-Wall` added and the frozen-tree paths (spec §5). `file` reporting `pie executable, dynamically linked` is the correct result for this shape, not a sign the libcrypto link failed; `nm | grep -c ' T <FAMILY>_'` being non-zero is the check that the library went in.

### 2.3 Where hand-built outputs go

`test/` (in `.gitignore`), one subdirectory per program. A hand-built binary is a throwaway probe (footnote 1); the pasted output is the evidence (footnote 6(f)); nothing from a probe run is committed except the source. If a probe output ever does become evidence a log cites, it is copied to `step4b/results/` and committed there, not un-ignored in place. Added to footnote 6(g).

## 3. Program sources: hand-written to a specification, not ported [rec → accepted]

You read the `demos/` tree in the frozen `3.5.8-O2` source (listing pasted: `bio/ certs/ cipher/ cms/ digest/ encode/ encrypt/ guide/ http3/ kdf/ keyexch/ mac/ pkcs12/ pkey/ quic/ signature/ smime/ sslecho/`; `cipher/` holds `aesccm.c aesgcm.c aeskeywrap.c ariacbc.c`) and judged the demos carry more than the corpus needs — libctx/propq plumbing, error-handling boilerplate, command-line handling — with multiple changes per file. Decision: write the fifteen programs by hand to a per-program input/output specification. The tables doc's v4 "port OpenSSL's own examples … the approach QED took" sentence is replaced (v10 §4).

**The spec** — `corpus/programs/CS6727_Program_Sources_Spec.md`, `f89f05a`. One row per `[[programs]]` entry: embedded input, operation and internal checks, exact expected stdout, KAT vector with a confidence mark. Plus the shared contract, a five-step skeleton, the hand-build line, and the open rulings. The decisions it encodes, all ruled in chat:

1. **No input.** No `argv`, stdin, files or environment; every key, IV, message and vector embedded as file-scope `static const unsigned char[]` (in `.rodata`, where a real program's constants live). The generator runs each binary 16 times (17 for the probe programs) and must see identical behaviour.
2. **One line on stdout, only on success:** `<name> PASS <param>=<value> ...`. `<name>` is the config's program name. The pairs are the program's `params` — the same names as the config entry (`modulus_bits`, `curve`, `key_bits`, `mode`, `variant`, `group`, `prime_bits`, `keying_option`) — with values read back from the live OpenSSL object (`EVP_PKEY_get_bits`, `EVP_PKEY_get_group_name`, …) or, for the symmetric programs, asserted on the fetched cipher (`EVP_CIPHER_get_mode`, `EVP_CIPHER_get_key_length`) before a literal is printed. Nothing else is printed: ciphertext, digests, signatures and secrets are verified in-program and never emitted; key material never reaches stdout. The extras in the first draft (`siglen=`, `ctlen=`, `hash=`) were dropped so the rule is clean: the line carries exactly the config's `params`. `negative_nocrypto` prints `negative_nocrypto PASS`.
3. **Exit 0 only on full pass; 1 otherwise**, stdout empty on failure, OpenSSL error stack to stderr (`ERR_print_errors_fp`) or a one-line own message for `memcmp` failures, which leave nothing on the stack.
4. **Every operation verified in-program** — KAT compare where the output is deterministic (six programs), round-trip otherwise, and one negative verify (flip a message byte; verify must fail) on every signature program so a verify that always returns 1 cannot pass.
5. **Only `des_ecb` touches `OSSL_PROVIDER_load`** — Q2 (T): any explicit load suppresses default auto-load — so the other fourteen match their `providers = ["default"]` entries by making no provider calls.
6. **Functional check = exit 0 AND stdout equals the expected line exactly.** The writer compares each PASS-line pair with the config entry's `params` — **writer rule 12** (tables doc v10 §9). This replaces the 18 Sept addendum's [rec] "where a value is visible at build time, assert it against the row": the value is now visible at *run* time, from the object, which is stronger than a compile-time literal.
7. **Skeleton:** SETUP / MAKE / OPERATE / VERIFY / REPORT with a single `fail:` label reached on success too (only `ret` differs); all resource pointers `= NULL` at the top; every OpenSSL call `if (!x) goto fail;`; free in reverse order of creation. Three shapes cover the fifteen: symmetric KAT, sign/encrypt round-trip, two-party agreement; `rsa_keygen` and `dhparam_gen` verify by `EVP_PKEY_pairwise_check`; `negative_nocrypto` has no OpenSSL at all.
8. **Headers:** the five-header core (`stdio.h`, `string.h`, `stdlib.h`, `openssl/evp.h`, `openssl/err.h`) everywhere; `provider.h` only in `des_ecb`; `params.h` + `core_names.h` in `hmac_sha512`; `rsa.h` in the two RSA sign/encrypt programs; `dh.h` in `dhparam_gen`. No deprecated low-level headers. Per-program additions kept rather than one uniform list, so a source does not carry headers suggesting APIs it does not use.
9. **KAT vectors** (spec §2): SHA-256(`"abc"`) and HMAC-SHA512 RFC 4231 TC1 (confident); AES-128-CBC SP 800-38A F.2.1 block 1 (confident); AES-256-GCM NIST TC14 (fairly confident — confirm before pinning); DES-ECB now (T); TDES-CBC — no trusted vector from memory; pin the ciphertext after the program's first run. You declined a sandbox-computed TDES vector; the (T) run will be the source.

**Three rulings left open [rec], now a Window 3 box** (`0e2cc6a`) to be recorded before the programs are written:

- **`dhparam_gen`** — OpenSSL's default DH paramgen searches for a 2048-bit safe prime (tens of seconds to minutes per run, and the check runs it 16 times). Either a generous per-program timeout in the generator, or `EVP_PKEY_CTX_set_dh_paramgen_type(ctx, DH_PARAMGEN_TYPE_FIPS_186_4)`. Truth unaffected either way.
- **`composite_tls`** — the config links only `libcrypto`, so the spec gives a libcrypto-only composition (two ephemeral P-256 keys → ECDH → SHA-256 of the secret → AES-128-GCM record; a third "certificate" key ECDSA-signs an ephemeral public key). A real libssl handshake over a memory BIO pair needs `libssl` in `[linkage]` and a footnote on the single-library framing. Either is a ruling, not an accident.
- **`negative_nocrypto`** — spec has FNV-1a-64 + a non-crypto permutation table + rotate/xor. A real CRC32 table would be a stronger tempter: findcrypt-yara carries a CRC32 rule, and CRC32 is not in `families`, so a detector reporting it scores an FP in Table 3a. Constants to avoid regardless: `0x9e3779b9` (TEA/XTEA), MD5/SHA initial values, any real S-box.

Also parked in the spec (§3.4), not a box: runtime keygen everywhere versus embedded PEM keys for the sign/encrypt/agree programs. Runtime keygen assumed — simpler to hand-write, no key material in source; no scoring impact either way.

## 4. Tables doc v10 (commit `814b5d1`)

Supersedes v9 only in §§3.2, 4, 4.2 (Table 6 note), 9, 10. No table cell, count or schema field moved.
- **Header:** v10 line.
- **§3.2:** italic paragraph after "Static/dynamic requires separate links" — "static" defined as static `libcrypto.a` with dynamic libc; the `image_base` reasoning; every (T) result to date on that shape; `-static-pie` note; `5a81c82` cited.
- **§4:** the v4 "port OpenSSL's own example programs" sentence replaced by the hand-written-to-spec paragraph — embedded inputs, self-verification, the PASS line, the provider-load rule, `des_ecb` done (T).
- **§4.2:** Table 6's closing DES sentence records the 21 Sept verification (23 `DES_` symbols, no `OPENSSL_MODULES` path).
- **§9:** `image_base` bullet gains one sentence tying the measurement to the linkage shape; `functional_check` bullet gains the mechanical definition (exit 0 + exact PASS line; pairs compared with the config); **rule 12** added, "1, 3 and 8–12 need a build"; config-file bullet records the `[linkage.static]` change and the `-lpthread -ldl` rationale.
- **§10:** "21 September - v10", four rows, including the correction against the 18 Sept addendum §4.

## 5. Timetable (commit `0e2cc6a`)

- **Header:** 21 Sept clause.
- **Window 3:** tables doc v10 box added and ticked (`814b5d1`); `des_ecb` box ticked (T) citing §1 with the pasted outputs summarised; "15/15 program sources" box reads **1/15**, cites `877a253` and the spec `f89f05a`, and states the hand-written-to-spec rule; **new box** — the three spec rulings (§3) to be recorded before their programs are written.
- **Footnote 6(g):** the linkage rule as a standing constraint; `test/` for hand-built probes.
- Windows 0–2 and 4–8 unchanged. The new box went in one commit ahead of this log rather than in the same commit (the rule in the timetable's preamble); recorded here, harmless.

## 6. Corrections (this log)

- **18 Sept addendum §4** ("`[linkage.static]` adds `-static` and `-Wl,-Map={out}.map`") — `-static` removed 21 Sept; superseded by `5a81c82` (§2). The `-Wl,-Map` half stands.
- **18 Sept addendum §6 impact (2) and §13 item 1** ("where a value is visible at build time, assert it against the row [rec]") — superseded by the run-time PASS-line comparison, writer rule 12 (§3 item 6).
- **18 Sept addendum §13 item 2** (`tomllib` in the venv, (T)-pending) — done (§2.1).
- **Tables doc v4–v9 §4** ("Port OpenSSL's own example programs … the approach QED took") — replaced in v10 by the hand-written-to-spec paragraph (§3).
- **Tables doc v9 §9 writer rules** ("1, 3 and 8–11 need a build") — now 8–12 (rule 12 added).
- **Spec, first delivered draft (this chat)** — PASS lines carried `siglen=` / `ctlen=` / `hash=` extras; removed before commit so the line carries exactly the config's `params` (§3 item 2). The committed `f89f05a` is the corrected version.
- **Spec, first delivered draft** — `des_ecb` row lacked the mode / key-length assert on the fetched cipher; added in the committed version, matching the source as run.
- **`des_ecb.c`, first two drafts (this chat)** — the errors listed in §1, all fixed before the run; the committed `877a253` is the version that ran.
- **This log's §3** — the demos-directory mapping I gave before you read the files (`cipher/ariacbc.c` as the skeleton, etc.) is withdrawn as the plan; it survives only as the observation that no DES demo exists and that `demos/signature/EVP_EC_Signature_demo.c` may use SHA3-256, which is why the spec pins `SHA2-256` explicitly on `ecdsa_sign`.

## 7. Next

1. **Window 3: program sources — `aes128_cbc`** next, then `tdes_cbc`, `aes256_gcm`, `sha256_digest`, `hmac_sha512` (spec §6 order: least change from `des_ecb` first). Each: written to its spec row and config entry, hand-built with the §2.2 line into `test/<name>/`, output pasted into the log, source committed. `tdes_cbc`'s ciphertext pinned from its first run; `aes256_gcm`'s TC14 vector confirmed on its first run before being called (T).
2. **Three spec rulings** (§3; timetable box) before `dhparam_gen`, `composite_tls`, `negative_nocrypto` are written.
3. **Public-key programs** — `rsa_keygen`, `rsa_sign_pss`, `rsa_encrypt_oaep`, `ecdsa_sign`, `ecdh_agree`, `dh_agree`, `dhparam_gen`; then `composite_tls`, `negative_nocrypto`.
4. **Manifest writer** — implements rules 1–12 from the config's comment block and tables doc v10 §9 (the config's comment block still lists 1–11; add rule 12 when the writer is written — one-line config edit, re-parse, commit). The `prog_opt`/`lib_opt` box closes on its first row, pasted into the log.
5. **`linked_not_reachable` extraction** — prefix matching for LTO maps (18 Sept addendum §3). The `des_ecb.map` under `test/` is a first sample of a 4B-shaped map if the extraction is prototyped before the generator exists.
6. **Carried from Window 2:** QED description JSON into `versions.txt` (add the two venvs at the same time); ML-QED-Lite (ePrint 2026/1419) skim under (R).
7. Footnote 6(a) sync of this log, the timetable, the tables doc, `corpus/generator.toml`, the spec and `des_ecb.c` to the Windows side after `<K>` is pushed — *done <time> local* / *pending*.

## 8. Files on disk at hand-off

| Path | State |
|---|---|
| `corpus/generator.toml` | `5a81c82` — `[linkage.static]` no `-static`; `-lpthread -ldl` both linkages; re-parsed under `tomllib` (T) |
| `corpus/programs/des_ecb.c` | `877a253`; passes against `3.5.8-O2` (T, §1) |
| `corpus/programs/CS6727_Program_Sources_Spec.md` | `f89f05a`; `des_ecb` row (T), five KAT rows memory-sourced |
| `corpus/programs/` (other 14 sources) | do not exist yet |
| `docs/CS6727_QuantumReadiness_Empty_Results_Tables.md` | v10, `814b5d1` |
| `docs/CS6727_Timetable.md` | 21 Sept edit, `0e2cc6a` |
| `docs/CS6727_Progress_Log_2026-09-21.md` | this file, `<K>` |
| `test/des_ecb/` | `des_ecb`, `des_ecb.map` — hand-built probe outputs, ignored, not committed |
| `corpus/lib/openssl-*/` | five frozen trees; untouched |
| `apt-mark showhold` | six holds, unchanged since 15 Sept UTC; no apt activity this session |

## 9. Commit list for this hand-off

- `5a81c82` — `corpus: generator.toml` — static linkage matches the step 4B shape (`libcrypto.a` into the image, libc dynamic; no `-static`); `-lpthread -ldl` on both linkages; `image_base 0x100000` holds only for a PIE `DYN`.
- `877a253` — `corpus: programs/des_ecb.c` — first program source; DES-ECB KAT plus round-trip; loads `default` then `legacy`; mode/key-length asserted on the fetched cipher; PASS against frozen `3.5.8-O2` (T).
- `f89f05a` — `corpus: programs/CS6727_Program_Sources_Spec.md` — input/output spec for the 15 sources; stdout contract; KAT vectors by confidence; skeleton; hand-build line; open rulings.
- `814b5d1` — `docs: tables doc v10` — linkage shape; programs hand-written to the spec; functional check mechanical, rule 12; `des_ecb` (T); §10 v10 rows.
- `0e2cc6a` — `docs: timetable` — `des_ecb` box closed; program sources 1/15; spec-rulings box; tables doc v10 box; footnote 6(g).
- `<K>` — `docs: 21 Sept progress log — des_ecb (T); linkage shape ruled; program-sources spec; tables doc v10 and timetable recorded` (this file).

Before each: `git status --short` before and after staging; `git grep --cached -n -E '/home/[A-Za-z]'` — the two accepted lines only.
