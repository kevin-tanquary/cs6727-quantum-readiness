# CS 6727 Progress Log — 23 September 2026 (`rsa_keygen`, `rsa_sign_pss` and `rsa_encrypt_oaep` pass (T); sources 9/15; RSA family complete; file modes corrected; `core.fileMode false`)

Covers the chat of Tue 22 Sept 23:57 – Wed 24 Sept ~09:25 local, continuing from the 22 Sept log's Addendum 2 resume line ("Continue Window 3: program sources — `rsa_keygen`"). Three measurements — `rsa_keygen`, `rsa_sign_pss` and `rsa_encrypt_oaep` built and run against the frozen `3.5.8-O2` tree (T), the first three programs with no KAT — and one repo repair: every file committed since 12 Sept carried mode `100755`; corrected to `100644` in one modes-only commit and `core.fileMode` set `false` (§5). No library builds, no apt activity. You wrote all three sources by hand; Claude walked the differences from the previous source before each, reviewed the drafts, and compiled and mutation-tested each in the sandbox. Sandbox checks are GCC 13.3 / OpenSSL 3.0.13 throughout, as in every previous log; you declined attaching the `3.5.8-O2` archive for like-for-like sandbox links, so (sbx) stays 3.0.13 and (T) is the Kali run. Prepared with Claude (Anthropic), claude.ai chat interface.

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (V) = web-verified. **(sbx)** = executed in Claude's sandbox container. **[rec]** = Claude recommendation not yet ruled on. **[rec → accepted]** = Claude recommendation ruled on in the chat.

**To resume in a new chat:** upload this log, the repo copies of `CS6727_Timetable.md` (`d854820`), `corpus/generator.toml` (`5a81c82`), `corpus/programs/CS6727_Program_Sources_Spec.md` (`9df0635`) and `corpus/programs/rsa_sign_pss.c` (`874cf61` — the template for `ecdsa_sign`: its sign/verify block is reused with only the keygen swapped). Then state **"Continue Window 3: program sources — `ecdsa_sign`"** (§9 item 1). The spec §3.7 [rec] on `curve=P-256` must be ruled before that source is written; the sandbox probe for it is the first step. The tables doc (v10, `814b5d1`) has not changed. Repo state at hand-off: **`<L>`** (this log) on top of `d854820` (timetable), `9df0635` (spec), `7c20446` (file modes), `69ea30b` (`rsa_encrypt_oaep.c`), `874cf61` (`rsa_sign_pss.c`), `db45643` (`rsa_keygen.c`) and `6f7d7ac` (22 Sept log with Addendum 2). `origin/master` is at `6f7d7ac` until the push (§9 item 6).

---

## 1. Public-key order [rec → accepted]

Before `rsa_keygen` was written, the remaining nine programs were put in an order where each adds one API block to one already (T): `rsa_keygen` (keygen block) → `rsa_sign_pss` (+ sign/verify) → `rsa_encrypt_oaep` (+ encrypt/decrypt) → `ecdsa_sign` (sign/verify with EC keygen) → `ecdh_agree` (+ derive) → `dh_agree` (derive with DH keygen) → `dhparam_gen` → `composite_tls` → `negative_nocrypto`. The three open rulings land at the step that first needs them (§3.7 before `ecdsa_sign`, §3.1 before `dhparam_gen`, §3.2–3.3 before the last two). Now spec §4 item 3 (`9df0635`). Two changes from the KAT programs apply to all nine: the sbx step is compile + mutation rather than vector-first, and every mutation set includes at least one "the check passes without checking anything" row — the `memcmp`-for-`memcpy` class, the only error class that reached a PASS in the first six programs.

## 2. `rsa_keygen` (T) — seventh program source

**Sandbox probes before the walkthrough** (sbx, OpenSSL 3.0.13):

- `EVP_PKEY_pairwise_check` on the **keygen** context returns 0 with `no key set`, both before and after `EVP_PKEY_generate`; on a context built from the key (`EVP_PKEY_CTX_new_from_pkey`) it returns 1. So the wrong-context mistake fails loudly — it is not the vacuous pass Claude's roadmap note claimed (§8).
- `OSSL_PKEY_PARAM_RSA_BITS` expands to `"bits"`; `OSSL_PARAM_construct_size_t` and `construct_uint` are both accepted and both take effect (3072 and 1024 tested). With **no** params the key is 2048 — the provider default. A **misspelt string key** (`"bitz"`) is silently accepted: `set_params` returns 1, the key is 2048. A misspelt **macro** is a compile error. Spec §3.10.
- `EVP_PKEY_is_a(pkey, "RSA")` is 1 on an RSA key and 0 on an RSA-PSS key, which has the same bit count; `EVP_PKEY_get_bits` = 2048; `EVP_PKEY_get_size` = 256.
- EC keygen with no group set returns 0 and leaves the error stack **empty** — a failure with nothing on stderr. This is what the empty-stack fallback in §2's `fail:` block is for (spec §1 item 3); it cannot arise in `rsa_keygen` itself.

**Source:** `corpus/programs/rsa_keygen.c`, `db45643`, 2,282 bytes, sha256 `94cf19086937ad617f073db772d2704290e5a39d31bf6e868585358854f9a736` — byte-identical to the copy the mutation set below was run on. Template: `hmac_sha512.c` (seven headers, `OSSL_PARAM` array, three-object `fail:`). Structure:

- No file-scope arrays: no input, no KAT. `size_t bits = 2048` lives in `main` because `OSSL_PARAM_construct_size_t` stores its address.
- SETUP fills `params` (`OSSL_PKEY_PARAM_RSA_BITS`, `construct_end`) before any fetch — the value is a plain integer, unlike `hmac_sha512`'s digest name.
- MAKE: `EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL)`, `EVP_PKEY_keygen_init`, `EVP_PKEY_CTX_set_params` (after init, the reverse of `EVP_MAC_init` taking params). OPERATE: `EVP_PKEY_keygen(kctx, &pkey)`.
- VERIFY: assert `EVP_PKEY_is_a(pkey, "RSA")` and `EVP_PKEY_get_bits(pkey) == 2048`; `cctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL)`; `EVP_PKEY_pairwise_check(cctx) != 1` fails (returns 1/0/−1).
- REPORT: `modulus_bits` is a read-back, `EVP_PKEY_get_bits(pkey)`, behind the assert — `aes128_cbc`'s `key_bits` pattern.
- **New to the template [rec → accepted]:** an `int reported` flag, set to 1 beside each program-own `fprintf`, and in `fail:` — `if (!reported && ERR_peek_error() == 0) fprintf(stderr, "rsa_keygen: failed with empty OpenSSL error stack\n");` before `ERR_print_errors_fp`. Exactly one thing reaches stderr on any failure. The six KAT programs are not reopened.
- `fail:` frees `cctx`, `pkey`, `kctx`. No `<openssl/rsa.h>`.

**Build and run** (your compile template — `mkdir -p test/<name>`, archive hash, the Addendum 1 §2 build line, run with `exit=$?`, `time`, `file`, `ldd`, `nm`; outputs under the ignored `test/rsa_keygen/`):

```
$ sha256sum corpus/lib/openssl-3.5.8-O2/libcrypto.a
02bcdd4eeb80878d865a952197eac03c9d934b0b98b27754b8e99194952988f1  corpus/lib/openssl-3.5.8-O2/libcrypto.a

$ gcc -O2 -Wall -I corpus/lib/openssl-3.5.8-O2/include -Wl,-Map=test/rsa_keygen/rsa_keygen.map -o test/rsa_keygen/rsa_keygen corpus/programs/rsa_keygen.c corpus/lib/openssl-3.5.8-O2/libcrypto.a -lpthread -ldl

$ ./test/rsa_keygen/rsa_keygen; echo "exit=$?"
rsa_keygen PASS modulus_bits=2048
exit=0

$ file test/rsa_keygen/rsa_keygen
test/rsa_keygen/rsa_keygen: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=f5caf38084cb4ef909a46e63e09992680164ab36, for GNU/Linux 3.2.0, not stripped

$ ldd test/rsa_keygen/rsa_keygen | grep -i crypto; echo "grep_exit=$?"
grep_exit=1

$ nm test/rsa_keygen/rsa_keygen | grep -c ' T RSA_'
81

$ sha256sum corpus/programs/rsa_keygen.c
94cf19086937ad617f073db772d2704290e5a39d31bf6e868585358854f9a736  corpus/programs/rsa_keygen.c

$ time ./test/rsa_keygen/rsa_keygen
rsa_keygen PASS modulus_bits=2048

real    0m0.049s
user    0m0.049s
sys     0m0.000s
```

The compiler printed nothing under `-Wall` (confirmed by you). Archive hash matches `[builds."3.5.8-O2"].libcrypto_sha256` in full. `ldd` clean. The 81 `RSA_` text symbols are the classic-API entry points from `crypto/rsa/` (`RSA_generate_key_ex`, `RSA_check_key_ex`, `RSA_new`, the padding functions, …), linked in because the provider's RSA key manager sits on the classic `RSA` struct; **81 on the sandbox's 3.0.13 as well** — the classic `RSA_*` API is frozen since 3.0, so this joins the `AES_` 5 / `DES_` 23 / `SHA256_` 4 invariant counts, and it is per-family: all three RSA programs give 81 (§§3–4). As always the count says nothing about dispatch.

**Draft errors caught before the run** (each confirmed by compiling in the sandbox, `-Wall`):

- *Draft 1* (2,128 bytes): `EVP_PKEY_CTX *kctx NULL;` — missing `=` (hard error, and it cascaded into "`params` undeclared", "`kctx` undeclared"); `EVP_PKEY_CTX *cctx = NULL` — missing `;` before the comment (hard).
- *Fallback snippet, Claude's:* the empty-stack fallback as first proposed fired **after** the program's own message too (both leave the stack empty), printing two lines on a program-own failure and breaking spec §1 item 3's "one-line message". Fixed with the `reported` flag. **This error originated in Claude's snippet**, the same class as the `OSSL_PARAM_END` item in the 22 Sept log Addendum 2 §3 (§8).
- *Draft 3* (2,281 bytes, sha256 `eaf03e48…`): clean at -O0 and -O2; differed from the committed file in one comment (`oncethe` → `once the`). The mutation set was re-run on the committed bytes.

**Mutation check (sbx, -O2, on `94cf1908…`):**

| Mutation | stdout | stderr | exit |
|---|---|---|---|
| `bits = 3072` | — | `rsa_keygen: generated key is not RSA / 2048 bits` | 1 |
| `new_from_name("RSA-PSS")` | — | same | 1 |
| `is_a` half bypassed + `RSA-PSS` | `PASS modulus_bits=2048` | — | 0 (expected: shows the name half is load-bearing — the `SHA2-512/256` row again) |
| `pairwise_check` on `kctx` | — | `rsa_keygen: pairwise check failed` + stack `no key set` | 1 |
| `!= 1` → `== -1` | `PASS modulus_bits=2048` | — | 0 (expected: shows `!= 1` is load-bearing) |
| `new_from_name("EC")` | — | `rsa_keygen: failed with empty OpenSSL error stack` | 1 |
| param key as literal `"bitz"` | `PASS modulus_bits=2048` | — | 0 (expected: spec §3.10 — the key really is 2048, from the default) |
| `set_params` call removed | `PASS modulus_bits=2048` | `-Wunused-but-set-variable` at compile | 0 (expected: spec §3.10) |
| macro `OSSL_PKEY_PARAM_RSA_BITZ` | — | compile error: `did you mean 'OSSL_PKEY_PARAM_RSA_BITS'` | — |

Five fail rows, each on its own named check; four expected passes with their reasons. The two §3.10 rows are the hazard for this program: the parameter cannot be proven load-bearing where the requested size equals the default. It is proven in §4.

**Same sitting, at commit time:** `git ls-files -s` on the three RSA sources showed `100755` — §5.

## 3. `rsa_sign_pss` (T) — eighth program source

**Sandbox probes before the walkthrough** (sbx):

- PSS padding and salt length go in as an `OSSL_PARAM` array on `EVP_DigestSignInit_ex` — `OSSL_SIGNATURE_PARAM_PAD_MODE` = `OSSL_PKEY_RSA_PAD_MODE_PSS` (`"pad-mode"` = `"pss"`), `OSSL_SIGNATURE_PARAM_PSS_SALTLEN` = `OSSL_PKEY_RSA_PSS_SALT_LEN_DIGEST` (`"saltlen"` = `"digest"`). All three of `pad-mode`, `saltlen` and `digest` are **gettable** from the `pctx` the init hands out (`EVP_PKEY_CTX_get_params`): `"pss"`, `"digest"`, `"SHA2-256"`. Spec §3.8. No `<openssl/rsa.h>`.
- `EVP_DigestSign(ctx, NULL, &len, …)` returns 256 for a 2048-bit key; the second call writes 256 bytes.
- `EVP_DigestVerify` on a message with one byte flipped returns **0 with two entries on the error stack** (`RSA_verify_PKCS1_PSS_mgf1:bad signature`, `rsa_verify:RSA lib`). `ERR_clear_error()` after the negative is therefore required, not defensive as it was for GCM.
- **A one-shot `EVP_DigestVerify` consumes its context:** a second call on the same `EVP_MD_CTX` without a new `Init_ex` returns 0 **for the good message too**. A negative check on a reused context passes without testing anything — this program's vacuous-pass hazard. Re-initialising the same context with `EVP_DigestVerifyInit_ex` resets it. Spec §3.9.
- A PSS signature verified with the default (PKCS#1 v1.5) params fails, so the params are load-bearing on both sides.

**Source:** `corpus/programs/rsa_sign_pss.c`, `874cf61`, 5,322 bytes, sha256 `c55f6dc46684f23403a4f61926bc0d363bcc5e0ab64afd12542f87b0e6061622`. Template: `rsa_keygen.c`. Structure:

- File-scope `msg[16]` — the ASCII of `rsa_sign_pss msg`, typed as a hex array. No KAT.
- Keygen moves to MAKE (the key is an ingredient here, not the operation): `rsa_keygen`'s `new_from_name` / `keygen_init` / `set_params` / `keygen` / `is_a`+`get_bits` assert, without `cctx` and `pairwise_check` (sign→verify is the pair check). Then `EVP_MD_fetch("SHA2-256")`, assert `is_a("SHA-256")` and size 32, then `mctx = EVP_MD_CTX_new()`. `sp[3]` (the two PSS settings) and `gp[4]` (read-back keys pointing at `char pad[16] = ""`, `slen[16] = ""`, `dig[32] = ""`) are filled in SETUP — nothing in them depends on an object.
- OPERATE: `EVP_DigestSignInit_ex(mctx, &pctx, EVP_MD_get0_name(md), NULL, NULL, pkey, sp)`; `EVP_PKEY_CTX_get_params(pctx, gp)`; assert `pad == "pss"`, `slen == "digest"`, `dig == EVP_MD_get0_name(md)` — the third ties the signing context to the `is_a`-asserted digest object (the `get_mac_size` idea); two-call `EVP_DigestSign`, `siglen <= sizeof(sig)` then `siglen == 256`.
- VERIFY: `EVP_DigestVerifyInit_ex(mctx, NULL, …, sp)`; `EVP_DigestVerify(...) != 1` fails (returns 1/0/−1 — `!` would let −1 through); negative: `memcpy(bad, msg, …)`, `bad[0] ^= 0x01`, **re-init** `mctx`, `EVP_DigestVerify` on `bad` must return 0 (tested with `if (…)`, i.e. `!= 0`); `ERR_clear_error()`.
- REPORT: `modulus_bits` read-back, `variant=SHA-256` literal behind `is_a` and the `dig` read-back. `fail:` frees `mctx` (which frees `pctx`), `md`, `pkey`, `kctx` — **`pctx` is never freed by the program**: it is owned by the MD context, and freeing it is a double free (ASan, sbx).

**Build and run** (outputs under the ignored `test/rsa_sign_pss/`):

```
$ sha256sum corpus/lib/openssl-3.5.8-O2/libcrypto.a
02bcdd4eeb80878d865a952197eac03c9d934b0b98b27754b8e99194952988f1  corpus/lib/openssl-3.5.8-O2/libcrypto.a

$ sha256sum corpus/programs/rsa_sign_pss.c
c55f6dc46684f23403a4f61926bc0d363bcc5e0ab64afd12542f87b0e6061622  corpus/programs/rsa_sign_pss.c

$ gcc -O2 -Wall -I corpus/lib/openssl-3.5.8-O2/include -Wl,-Map=test/rsa_sign_pss/rsa_sign_pss.map -o test/rsa_sign_pss/rsa_sign_pss corpus/programs/rsa_sign_pss.c corpus/lib/openssl-3.5.8-O2/libcrypto.a -lpthread -ldl

$ ./test/rsa_sign_pss/rsa_sign_pss; echo "exit=$?"
rsa_sign_pss PASS modulus_bits=2048 variant=SHA-256
exit=0

$ time test/rsa_sign_pss/rsa_sign_pss
rsa_sign_pss PASS modulus_bits=2048 variant=SHA-256

real    0m0.030s
user    0m0.030s
sys     0m0.000s

$ file test/rsa_sign_pss/rsa_sign_pss
test/rsa_sign_pss/rsa_sign_pss: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=c8867941eb5b2faabcba5d6755632de64a9c3e5e, for GNU/Linux 3.2.0, not stripped

$ ldd test/rsa_sign_pss/rsa_sign_pss | grep -i crypto; echo "grep_exit=$?"
grep_exit=1

$ nm test/rsa_sign_pss/rsa_sign_pss | grep -c ' T RSA_'
81
$ nm test/rsa_sign_pss/rsa_sign_pss | grep -c ' T SHA256_'
4
```

Compiler silent under `-Wall` (confirmed by you). Both hashes match in full — the sandbox mutation table is evidence for the committed bytes. `ldd` clean. `RSA_` 81 as in §2; **`SHA256_` 4** is the evidence for the program's second truth row (`SHA-2` / `internal`) — `rsa_keygen` links no digest, this one does via the PSS signature. The run was faster than `rsa_keygen`'s despite strictly more work: RSA keygen's prime search is random, so single runs are noisy below ~0.1 s (§9 item 3).

**Draft errors caught before the run** (each confirmed by compiling in the sandbox, `-Wall`):

- *Draft 1*: `msg` used but never declared — no file-scope array, and the comment still read "no embedded input" (hard); `fprintf("…")` without `stderr` in two length-check messages (hard: too few arguments); positive verify tested with `!EVP_DigestVerify(…)` — `!(-1)` is false, so an error return would have passed (logic; changed to `!= 1`); the empty-stack fallback message read `rsa_keygen:` (copy-paste, the `aes128_cbc:`-in-`tdes_cbc` class).
- *Draft 2* (5,322 bytes, `c55f6dc4…`): clean at -O0 and -O2; code-identical (whitespace and comments aside) to the copy the mutation set was run on, which carried a 16-byte placeholder message; committed unchanged.

**Mutation check (sbx, -O2):**

| Mutation | stdout | stderr | exit |
|---|---|---|---|
| flip removed (`bad[0] ^= 0x01` deleted) | — | `rsa_sign_pss: negative verify unexpectedly succeeded` | 1 |
| **re-init before the negative removed** | `PASS …` | — | **0 (expected: spec §3.9 — a stale context returns 0 for anything; the row above is the guard)** |
| `sp` dropped on sign | — | `rsa_sign_pss: signing context is not PSS / digest-length salt / SHA-256` | 1 |
| `sp` dropped on both verifies | — | stack: `RSA_padding_check_PKCS1_type_1:invalid padding` | 1 |
| `"pss"` → `"pkcs1"` | — | stack: `rsa_set_ctx_params` (provider refuses a saltlen with PKCS#1) | 1 |
| `"digest"` → `"max"` | — | `signing context is not PSS…` | 1 |
| fetch `SHA2-384` | — | `rsa_sign_pss: fetched digest is not SHA-256 / 32 bytes` | 1 |
| `sig[256]` → `sig[255]` | — | `rsa_sign_pss: signature length buffer error` | 1 |
| `siglen != 256` → `!= 255` | — | `rsa_sign_pss: signature length error` | 1 |
| `bits = 3072` | — | `rsa_sign_pss: generated key is not RSA / 2048 bits` | 1 |
| verify over `msg` minus one byte | — | stack: `bad signature` | 1 |
| `ERR_clear_error()` removed | `PASS …` | — | 0 (expected: hygiene, not a check) |
| `pctx` freed in `fail:` | — | ASan: **double-free** | — |

Eleven fail rows on their own named checks; two explained passes; one ownership hazard confirmed.

## 4. `rsa_encrypt_oaep` (T) — ninth program source; RSA family complete

**Sandbox probe before the walkthrough** (sbx, 3072-bit key):

| Encrypt/decrypt params | `pad-mode` / `digest` / `mgf1-digest` read back | ct length | round trip |
|---|---|---|---|
| `oaep`, `SHA2-256`, `SHA2-256` | `oaep` / `SHA2-256` / `SHA2-256` | 384 | 32 bytes, `memcmp` = 0 |
| `oaep` only | `oaep` / **`SHA1`** / **`SHA1`** | 384 | 32 bytes, `memcmp` = 0 |
| none (default) | **`pkcs1`** / `` / `` | 384 | 32 bytes, `memcmp` = 0 |

All three round-trip at the same length, so the `memcmp` and the length-384 assert cannot distinguish OAEP/SHA-256 from OAEP/SHA-1 or from PKCS#1 v1.5. **The read-back assert is the only evidence in the program for the padding and digest claims**, and the OAEP digest defaults to SHA-1, so both digest names are set explicitly. When only the OAEP digest is set, MGF1 inherits it. Keys are `OSSL_ASYM_CIPHER_PARAM_PAD_MODE` / `_OAEP_DIGEST` / `_MGF1_DIGEST` (`"pad-mode"`, `"digest"`, `"mgf1-digest"`), value `OSSL_PKEY_RSA_PAD_MODE_OAEP` (`"oaep"`). The decrypt size query returns 384 (the modulus size), the actual output is 32. Spec §3.8.

**Source:** `corpus/programs/rsa_encrypt_oaep.c`, `69ea30b`, 5,334 bytes, sha256 `6d11b01f52d5c0fb21f99f0bcca25c126f3e64e07dfb2d36070ee51d3719cb5c`. Template: `rsa_sign_pss.c`. Structure:

- File-scope `msg[32]` = `01 02 … 20`. No KAT, no negative check (not in the row).
- MAKE: keygen block at **3072** (`bits = 3072`, `get_bits == 3072`); MD fetch and assert as before; `sp[4]` filled **after** the MD fetch (two of its three values are `EVP_MD_get0_name(md)`, so it cannot be filled in SETUP — the `hmac_sha512` situation); `gp[4]` in SETUP pointing at `pad`, `dig`, `mgf`; `ectx` and `dctx` both from `EVP_PKEY_CTX_new_from_pkey` — **owned by the program and freed by it**, the reverse of `rsa_sign_pss`'s handed-out `pctx`. No `EVP_MD_CTX`: OAEP runs SHA-256 inside the padding, so the digest object is needed (to name and assert) but no digest context.
- OPERATE: `EVP_PKEY_encrypt_init_ex(ectx, sp)`; `EVP_PKEY_CTX_get_params(ectx, gp)`; assert `pad == "oaep"`, `dig` and `mgf` both `== EVP_MD_get0_name(md)`; two-call `EVP_PKEY_encrypt`, `ctlen <= sizeof(ct)` then `ctlen == 384` (the spec row's assert).
- VERIFY: `EVP_PKEY_decrypt_init_ex(dctx, sp)`; two-call `EVP_PKEY_decrypt` with `ptlen <= sizeof(pt)` (384) between; `ptlen == sizeof(msg)` then `memcmp` — the `sha256_digest` length-before-compare guard.
- REPORT and `fail:` as in §3, five frees (`dctx`, `ectx`, `kctx`, `md`, `pkey`).

**Build and run** (outputs under the ignored `test/rsa_encrypt_oaep/`):

```
$ sha256sum corpus/lib/openssl-3.5.8-O2/libcrypto.a
02bcdd4eeb80878d865a952197eac03c9d934b0b98b27754b8e99194952988f1  corpus/lib/openssl-3.5.8-O2/libcrypto.a

$ sha256sum corpus/programs/rsa_encrypt_oaep.c
6d11b01f52d5c0fb21f99f0bcca25c126f3e64e07dfb2d36070ee51d3719cb5c  corpus/programs/rsa_encrypt_oaep.c

$ gcc -O2 -Wall -I corpus/lib/openssl-3.5.8-O2/include -Wl,-Map=test/rsa_encrypt_oaep/rsa_encrypt_oaep.map -o test/rsa_encrypt_oaep/rsa_encrypt_oaep corpus/programs/rsa_encrypt_oaep.c corpus/lib/openssl-3.5.8-O2/libcrypto.a -lpthread -ldl

$ ./test/rsa_encrypt_oaep/rsa_encrypt_oaep; echo "exit=$?"
rsa_encrypt_oaep PASS modulus_bits=3072 variant=SHA-256
exit=0

$ time test/rsa_encrypt_oaep/rsa_encrypt_oaep
rsa_encrypt_oaep PASS modulus_bits=3072 variant=SHA-256

real    0m0.236s
user    0m0.236s
sys     0m0.000s

$ file test/rsa_encrypt_oaep/rsa_encrypt_oaep
test/rsa_encrypt_oaep/rsa_encrypt_oaep: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=84d940a5616f786b339db17964b7ceb026ff243e, for GNU/Linux 3.2.0, not stripped

$ ldd test/rsa_encrypt_oaep/rsa_encrypt_oaep | grep -i crypto; echo "grep_exit=$?"
grep_exit=1

$ nm test/rsa_encrypt_oaep/rsa_encrypt_oaep | grep -c ' T RSA_'
81
$ nm test/rsa_encrypt_oaep/rsa_encrypt_oaep | grep -c ' T SHA256_'
4
```

Compiler silent under `-Wall` (confirmed by you). Both hashes match in full. `ldd` clean. `RSA_` 81, `SHA256_` 4. 0.236 s — the first timing sample that separates from noise, roughly 5× the 2048-bit runs (§9 item 3).

**Draft errors caught before the run:** *Draft 1* (5,458 bytes, sha256 `8276ec93…`) compiled clean at -O0 and -O2 — the first public-key source with a clean first compile. Two message strings still began `rsa_sign_pss:` (the digest assert and the empty-stack fallback; copy-paste), and line 79's `strcmp(dig, …)` lacked the `!= 0` of its neighbours (identical in a boolean context). All three changed for the committed file; the mutation set was run on draft 1 and the one row whose output changed (`fetch SHA2-384`) was re-run on the committed bytes.

**Mutation check (sbx, -O2, on `8276ec93…`; `fetch SHA2-384` re-run on `6d11b01f…`):**

| Mutation | stdout | stderr | exit |
|---|---|---|---|
| `sp` dropped on both inits | — | `rsa_encrypt_oaep: padding scheme is not OAEP / OAEP hash is not SHA-256 / MGF1 hash is not SHA-256` | 1 |
| **read-back assert bypassed + `sp` dropped** | `PASS modulus_bits=3072 variant=SHA-256` | — | **0 (expected: the probe's finding — PKCS#1 v1.5 round-trips; only the assert catches it)** |
| `"oaep"` → `"pkcs1"` | — | `padding scheme is not OAEP…` | 1 |
| OAEP digest entry dropped (→ SHA-1) | — | `padding scheme is not OAEP…` | 1 |
| MGF1 digest entry dropped | `PASS …` | — | 0 (expected: MGF1 inherits the OAEP digest, so it really was SHA-256) |
| MGF1 digest → `SHA2-384` | — | `padding scheme is not OAEP…` | 1 |
| fetch `SHA2-384` | — | `rsa_encrypt_oaep: fetched digest is not SHA-256 / 32 bytes` | 1 |
| **`bits` param dropped** (→ 2048) | — | `rsa_encrypt_oaep: generated key is not RSA / 3072 bits` | **1 — the `bits` parameter proven load-bearing (spec §3.10)** |
| `bits = 2048` | — | same | 1 |
| `ct[384]` → `ct[383]` | — | `rsa_encrypt_oaep: ciphertext buffer length error` | 1 |
| `ctlen != 384` → `!= 383` | — | `rsa_encrypt_oaep: ciphertext length error` | 1 |
| `sp` dropped on decrypt only | — | `rsa_encrypt_oaep: round trip error` | 1 |
| `ct[0]` flipped before decrypt | — | stack: `RSA_padding_check_PKCS1_OAEP_mgf1` | 1 |

Eleven fail rows; two explained passes. The two bold rows are the two facts this program was placed third in the order to establish.

**Timing series for the §3.1 ruling** (all `3.5.8-O2`, program -O2, asm, WSL2 Kali): RSA-2048 keygen 0.049 s (`rsa_keygen`) and 0.030 s (`rsa_sign_pss`, keygen + sign + two verifies); RSA-3072 keygen + encrypt + decrypt 0.236 s. Sandbox at -O0 with asm: 2048 ≈ 0.1 s, 3072 ≈ 0.4–1.0 s. Keygen wall time is dominated by the random prime search; differences under ~0.1 s are noise.

## 5. File modes: `100755` → `100644` (commit `7c20446`); `core.fileMode false` [rec → accepted]

Found at commit time (§2): `git ls-files -s` on the three RSA sources showed `100755`. A full listing (`git ls-files -s | grep 100755`) showed **26 files** — every source and document committed from 12 Sept onward (the nine `.c` sources, the spec, `generator.toml`, ten progress logs, the tables doc, the timetable, `step4b/aes_test.c`, `step4b/prov_test.c`) plus the three that should be executable (`setup.sh`, `corpus/build_openssl.sh`, `step4b/scan_sigs.py`). Files arrive from the Windows side as `777` and git had been copying the bit into the index on every `add`. Functionally nothing reads the bit on a source or document (gcc, the generator, `sha256sum` and GitHub are all indifferent), so no hash or result in any log is affected; the cost is appearance on the public repo and the fact that the 22 Sept log Addendum 1 §6 item 3 claims `100644` (§8).

Fix, one commit, modes only:

```
$ git ls-files -s | grep 100755 | awk '{print $4}' | grep -v -E '\.sh$|scan_sigs\.py$' > /tmp/modefix.txt     # 23 paths
$ xargs chmod 644 < /tmp/modefix.txt
$ xargs git update-index --chmod=-x < /tmp/modefix.txt
$ git ls-files -s | grep 100755
100755 dd6f1808d0cfb07bc1df19dfdce7b85d6d94e267 0       corpus/build_openssl.sh
100755 8dd7b4f48d60b1b0c03ee0017996f1f23c9e0f02 0       setup.sh
100755 ca84ee9949c8592ace8d70f7c916a2e99b97e2a6 0       step4b/scan_sigs.py
$ git diff --cached | head -8
diff --git a/corpus/generator.toml b/corpus/generator.toml
old mode 100755
new mode 100644
…
$ git diff --cached --stat | tail -1
 23 files changed, 0 insertions(+), 0 deletions(-)
$ git commit -m "repo: file modes — 100644 on sources and documents, 100755 on scripts only"
[master 7c20446] repo: file modes — 100644 on sources and documents, 100755 on scripts only
 23 files changed, 0 insertions(+), 0 deletions(-)
 mode change 100755 => 100644 corpus/generator.toml
 … (23 mode-change lines)
$ git config core.fileMode false
$ git config core.fileMode
false
```

`0 insertions, 0 deletions` is the evidence that the commit changed nothing but modes. `git grep --cached -n -E '/home/[A-Za-z]'` before it: the two accepted lines. **Ruling:** `core.fileMode = false` (repo-local, unversioned) so the bit is never read from the filesystem again; a future script gets its bit with `git update-index --chmod=+x`. It must be set again in any fresh clone — timetable footnote 6(h) and the Window 8 clean-image rebuild box (§7). `scan_sigs.py` was left executable without checking for a shebang; if `head -1` shows none, it goes to `644` with the next commit.

## 6. Spec (commit `9df0635`)

16 insertions, 7 deletions, 80 → 89 lines; reviewed by you via `git diff --word-diff`.

- **Header status:** 9/15; three RSA (T) with dates; six remaining, no KAT.
- **§1 item 3:** the empty-error-stack fallback and the `reported` flag as the `fail:` shape from `rsa_keygen` on; the six KAT programs not reopened.
- **`rsa_keygen` row:** `OSSL_PARAM` bits via the macro, `pairwise_check` on a context from the key, `!= 1`, seven headers; (T) 23 Sept.
- **`rsa_sign_pss` row:** the message; PSS as `OSSL_PARAM`s with the read-back assert; exactly-1 positive verify; re-init before the negative; `ERR_clear_error()` required; `pctx` never freed; (T) 23 Sept.
- **`rsa_encrypt_oaep` row:** 3072; OAEP as `OSSL_PARAM`s; two owned contexts; read-back assert as the only evidence; the three-variants finding; (T) 24 Sept.
- **New §3.8** (operation-context settings set and read back as `OSSL_PARAM`s), **§3.9** (a one-shot `EVP_DigestVerify` consumes its context), **§3.10** (`bits = 2048` is the provider default; proven in `rsa_encrypt_oaep`).
- **§4 item 3:** the §1 order, with the §3.7 and §3.1 rulings at their steps; RSA three (T); compile + mutation as the sbx step, one vacuous-pass row per set.

## 7. Timetable (commit `d854820`)

4 insertions, 4 deletions, 162 lines before and after.

- Header: the third-edit entry's `<LOG2>` resolved to "22 Sept progress log, Addendum 2, `6f7d7ac`"; new "**updated Wednesday 24 September 2026**" entry under `<LOG3>`.
- Program-sources box: **9/15**; `<LOG2>` → `6f7d7ac`; `rsa_keygen.c`, `rsa_sign_pss.c` (23 Sept) and `rsa_encrypt_oaep.c` (24 Sept) with `db45643`, `874cf61`, `69ea30b` under `<LOG3>`; spec cited as `9df0635`.
- Window 8 clean-image rebuild box: `core.fileMode false` in the fresh clone before its first `git add`, and the `ls-files` paste showing only the scripts.
- Footnote 6(h): the mode rule (§5).

## 8. Corrections (this log)

- **22 Sept log, Addendum 2 (`6f7d7ac`):** `<B>` in its resume line, §8 and §9 is **`6f7d7ac`** (commit message `docs: 22 Sept progress log, addendum 2`). Its §7 item 5 push is done — `origin/master` was at `6f7d7ac` at the start of this chat; time not recorded.
- **22 Sept log, Addendum 1 §6 item 3** ("committed mode … is `100644`, the same as the other sources"): wrong. On 24 Sept `git ls-files -s` showed `100755` on `aes256_gcm.c` and on every file committed since 12 Sept; the 22 Sept reading was misread. Corrected in `7c20446` (§5).
- **Timetable `2179b9b` and `d854820`:** `<LOG2>` resolved to `6f7d7ac` in `d854820`; `<LOG3>` in `d854820`'s header entry is **this log, `<L>`**; `<LOG3>` in the program-sources box is **this log §§2–4, `<L>`**.
- **Claude, this chat — roadmap note on `rsa_keygen`:** claimed `EVP_PKEY_pairwise_check` on the keygen context "checks nothing" (a vacuous pass). It returns 0 with `no key set` (sbx) — a loud failure, not a hazard. The vacuous-pass hazard for this program is the one in spec §3.10.
- **Claude, this chat — `RSA_` count:** predicted the 3.5.8 count would differ from the sandbox's 81 because `crypto/rsa/` "has gained functions between 3.0 and 3.5". It is 81 on both; the classic `RSA_*` prefix is frozen and the additions are `ossl_rsa_*`. Also predicted the count per program rather than once per family.
- **Claude, this chat — fallback snippet:** the empty-stack fallback as first proposed double-printed on program-own failures (§2). Fixed with the `reported` flag before any file was committed.
- **`rsa_keygen.c` draft 1, `rsa_sign_pss.c` draft 1, `rsa_encrypt_oaep.c` draft 1 (this chat):** errors listed in §§2–4, all fixed before the run; `db45643`, `874cf61`, `69ea30b` are the versions that ran.

## 9. Next

1. **Window 3: program sources — `ecdsa_sign`** next (spec §4 item 3). **Rule spec §3.7 first:** probe (sbx) what `EVP_PKEY_get_group_name` / `OSSL_PKEY_PARAM_GROUP_NAME` return on a P-256 key generated with `set_group_name(kctx, "P-256")`; if `prime256v1`, `curve=P-256` becomes assert-then-literal (`EVP_PKEY_is_a` / group-name compare against the accepted aliases) and the row's "normalise" note is replaced. Then the source is `rsa_sign_pss.c` with the keygen block swapped for `new_from_name("EC")` + `set_group_name`; ECDSA signatures are DER and variable-length (70–72 bytes), so the first `DigestSign` call returns a maximum and the second the actual length — verify with the second. The EC-keygen-with-no-group silent failure (§2) is what the empty-stack fallback catches there.
2. **[rec] `ldd` check on `des_ecb`, `aes128_cbc`, `tdes_cbc`** (22 Sept log Addendum 1 §6 item 2) — still open; one command each if the `test/` binaries are still on disk.
3. **§3.1 timing series:** three samples recorded (§4). Nothing yet argues for `FIPS_186_4` over a timeout; `dh_agree` and the `no-asm` -O0 probe rows (`rsa_keygen`, `rsa_sign_pss` are in the `probes` array) will add the samples that matter.
4. **Spec rulings before their programs:** §3.7 (item 1), §3.1 (`dhparam_gen`), §3.2 (`composite_tls`), §3.3 (`negative_nocrypto`).
5. `step4b/scan_sigs.py` shebang check (§5). Items 4–6 of the 21 Sept log §7 unchanged.
6. **Push** `db45643`, `874cf61`, `69ea30b`, `7c20446`, `9df0635`, `d854820`, `<L>` to `origin/master`. Then the footnote 6(a) sync of this log, the timetable, the spec and the three sources to the Windows side: *done <time> local* / *pending*.

## 10. Files on disk at hand-off

| Path | State |
|---|---|
| `corpus/programs/rsa_keygen.c` | `db45643`; passes against `3.5.8-O2` (T, §2) |
| `corpus/programs/rsa_sign_pss.c` | `874cf61`; passes against `3.5.8-O2` (T, §3) |
| `corpus/programs/rsa_encrypt_oaep.c` | `69ea30b`; passes against `3.5.8-O2` (T, §4) |
| `corpus/programs/` other six sources | `877a253`, `904e46f`, `79c7320`, `bbd47a6`, `9a62150`, `8a3d4f1`; content unchanged, mode `100644` since `7c20446` |
| `corpus/programs/CS6727_Program_Sources_Spec.md` | `9df0635` |
| `corpus/programs/` (other 6 sources) | do not exist yet |
| `corpus/generator.toml` | `5a81c82`; content unchanged, mode `100644` since `7c20446` |
| `docs/CS6727_Timetable.md` | `d854820` |
| `docs/CS6727_QuantumReadiness_Empty_Results_Tables.md` | v10, `814b5d1`; content unchanged |
| `docs/CS6727_Progress_Log_2026-09-23.md` | this file, `<L>` |
| `test/rsa_keygen/`, `test/rsa_sign_pss/`, `test/rsa_encrypt_oaep/` | hand-built probe outputs (binary + `.map`), ignored, not committed |
| `corpus/lib/openssl-*/` | five frozen trees; untouched (`3.5.8-O2` hash re-checked three times, §§2–4) |
| `.git/config` | `core.fileMode = false` (§5; unversioned) |
| `apt-mark showhold` | six holds, unchanged; no apt activity this session |

## 11. Commit list for this hand-off

- `db45643` — `corpus: programs/rsa_keygen.c`
- `874cf61` — `corpus: programs/rsa_sign_pss.c`
- `69ea30b` — `corpus: programs/rsa_encrypt_oaep.c`
- `7c20446` — `repo: file modes — 100644 on sources and documents, 100755 on scripts only`
- `9df0635` — `corpus: programs/CS6727_Program_Sources_Spec.md`
- `d854820` — `docs: CS6727_Timetable.md`
- `<L>` — `docs: 23 Sept progress log` (this file)

Before each: `git status --short` before and after staging; `git grep --cached -n -E '/home/[A-Za-z]'` — the two accepted lines only; `git ls-files -s <file>` → `100644`.
