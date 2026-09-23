# CS 6727 — Corpus Program Sources: Input / Output Specification

**21 September 2026.** Companion to `corpus/generator.toml` and the 18 Sept addendum §13 item 1. One row per `[[programs]]` entry. The C sources under `corpus/programs/` are written *to* this table and to their config entry; the functional check confirms they agree. Status: `des_ecb` (21 Sept), `aes128_cbc`, `tdes_cbc`, `aes256_gcm`, `sha256_digest` and `hmac_sha512` (22 Sept) written by hand to this spec and passed against the frozen `3.5.8-O2` tree (T) — all six KAT programs are done and their KATs are (T); no memory-sourced vector remains. The nine remaining programs (public-key, `composite_tls`, `negative_nocrypto`) have no KAT. Prepared with Claude (Anthropic).

**Provenance convention (as in the progress logs).** (T) = tested on the real WSL2 Kali environment. (sbx) = executed in Claude's sandbox. [rec] = Claude recommendation not yet ruled on.

---

## 1. Contract shared by all fifteen programs

1. **No input.** No `argv`, no stdin, no files, no environment variables. Every key, IV, message and test vector is embedded in the source. The generator runs each binary once per configuration and must observe identical behaviour every time.
2. **One line on stdout, only on success:**

   ```
   <name> PASS <param>=<value> [<param>=<value> ...]
   ```

   - `<name>` is the program's `name` in `generator.toml`.
   - The `<param>=<value>` pairs are the program's **parameters** — the same names as the `params` table in its `[[programs]]` entry (`modulus_bits`, `curve`, `key_bits`, `mode`, `variant`, `group`, `prime_bits`, `keying_option`). Each value is **read back from the live OpenSSL object** (`EVP_PKEY_get_bits`, `EVP_PKEY_get_group_name`, `EVP_CIPHER_get_key_length`, …) — or, where no read-back yields the config's string (`mode`, `variant`), **asserted on the fetched object** (`EVP_CIPHER_get_mode`, `EVP_MD_is_a`) before a literal is printed. A bare literal with no assert behind it is never acceptable. As written: `key_bits` and `keying_option` are read-backs (`get_key_length * 8`, `/ 8`); `mode` and `variant` are assert-then-literal. `variant` cannot be a read-back: `EVP_MD_get0_name` returns the algorithm's first name (`SHA2-256`, `SHA2-512`), not the config's `SHA-256` / `SHA-512`, and an HMAC context exposes no gettable `digest` parameter at all (§3.7). The generator compares each pair with the config entry; a mismatch fails the row.
   - Nothing else is printed. Ciphertext, digests, signatures and shared secrets are verified *inside* the program and never emitted. Cryptographic key material never goes to stdout.
3. **Exit 0 only on full pass; exit 1 otherwise.** On failure, nothing goes to stdout; the OpenSSL error stack goes to stderr via `ERR_print_errors_fp(stderr)`, or a one-line message if the failing check is the program's own (KAT mismatch, round-trip mismatch, negative verify unexpectedly succeeded).
4. **Every operation is verified in-program.** Encrypt → decrypt → `memcmp`; sign → verify; derive on both sides → `memcmp`. Where a known-answer test (KAT) exists, the produced bytes are also compared with the embedded vector. Sign/verify programs additionally perform one **negative** verify (flip one message byte; verify must return 0) so a verify that always succeeds cannot pass. `aes256_gcm` likewise performs one **negative** tag check (flip one bit of a copy of the tag; `EVP_DecryptFinal_ex` must return 0) so a decrypt that accepts any tag cannot pass.
5. **Only `des_ecb` touches `OSSL_PROVIDER_load`.** An explicit load of any provider suppresses default auto-load (Q2, T), so the other fourteen — all `providers = ["default"]` — make no provider calls.
6. **Keep the crypto reachable and its result used.** Every computed value feeds a comparison whose outcome decides the exit code, so `-O2` / LTO cannot dead-strip the work. The truth set is the *reachable* set (tables doc §2.2).
7. **Functional check = exit 0 AND stdout equals the expected PASS line exactly.**

---

## 2. Per-program specification

| Program | Embedded input | Operation and internal checks | Expected stdout (exact) | KAT confidence |
|---|---|---|---|---|
| `sha256_digest` | message `"abc"` (3 bytes, typed as a hex array) | fetch `SHA2-256`; assert `EVP_MD_is_a(md, "SHA-256")` and `EVP_MD_get_size == 32`; `EVP_Digest` one-shot (no CTX); assert output length == 32; compare digest to vector. No round trip — a digest is not invertible, so the KAT is the verification | `sha256_digest PASS variant=SHA-256` | Digest `ba7816bf 8f01cfea 414140de 5dae2223 b00361a3 96177a9c b410ff61 f20015ad` — FIPS 180-4 "abc" example; computed (sbx) 22 Sept, OpenSSL 3.0.13 `dgst -sha256` and Python `hashlib`; matched NIST CSRC `SHA256.pdf` example values (V); **(T) 22 Sept**, passed against `3.5.8-O2` |
| `hmac_sha512` | RFC 4231 test case 1: key = `0x0b` × 20, data `"Hi There"` (8 bytes, capital T, typed as a hex array) | fetch `SHA2-512`; assert `EVP_MD_is_a(md, "SHA-512")` and `EVP_MD_get_size == 64`; `EVP_MAC_fetch("HMAC")`, `EVP_MAC_CTX_new`; digest passed as `OSSL_MAC_PARAM_DIGEST` (from `EVP_MD_get0_name(md)`) in the `OSSL_PARAM` array given to `EVP_MAC_init`; assert `EVP_MAC_CTX_get_mac_size == 64` after init; `EVP_MAC_update`, `EVP_MAC_final`; assert output length == 64; compare MAC to vector. No round trip. Adds `<openssl/core_names.h>` and `<openssl/params.h>` to the five-header core | `hmac_sha512 PASS variant=SHA-512` | MAC `87aa7cde a5ef619d 4ff0b424 1a1d6cb0 2379f4e2 ce4ec278 7ad0b305 45e17cde daa833b7 d6b8a702 038b274e aea3f4e4 be9d914e eb61f170 2e696c20 3a126854` — computed (sbx) 22 Sept, OpenSSL 3.0.13 `dgst -sha512 -mac HMAC`, Python `hmac` and an `EVP_MAC` C probe; matched RFC 4231 §4.2 test case 1 (V); **(T) 22 Sept**, passed against `3.5.8-O2` |
| `aes128_cbc` | SP 800-38A F.2.1: key `2b7e1516 28aed2a6 abf71588 09cf4f3c`, IV `00010203 04050607 08090a0b 0c0d0e0f`, plaintext block 1 `6bc1bee2 2e409f96 e93d7e11 7393172a` | fetch `AES-128-CBC`, assert EVP_CIPHER_get_mode == EVP_CIPH_CBC_MODE, key length 16, IV length 16; padding **off**; encrypt one block; compare to vector; decrypt; `memcmp` with plaintext | `aes128_cbc PASS key_bits=128 mode=CBC` | CT `7649abac 8119b246 cee98e9b 12e9197d` — **(T) 22 Sept**, passed against `3.5.8-O2` |
| `aes256_gcm` | NIST GCM test case 14: key = 32 × `00`, IV = 12 × `00`, plaintext = 16 × `00`, no AAD | fetch `AES-256-GCM`; assert `EVP_CIPHER_get_mode == EVP_CIPH_GCM_MODE`, key length 32, IV length 12; no padding call (GCM block size 1, §3.5); encrypt; `EVP_CTRL_AEAD_GET_TAG` (16 bytes) after `EVP_EncryptFinal_ex`; compare CT and tag to vectors; decrypt with `EVP_CTRL_AEAD_SET_TAG` before `EVP_DecryptFinal_ex` → `memcmp`; negative: copy the tag, flip one bit, decrypt into a scratch buffer — `EVP_DecryptFinal_ex` must return 0 — then `ERR_clear_error()` | `aes256_gcm PASS key_bits=256 mode=GCM` | CT `cea7403d 4d606b6e 074ec5d3 baf39d18`, tag `d0d1c8a7 99996bf0 265b98b5 d48ab919` — GCM spec (McGrew & Viega) Test Case 14; computed (sbx) 22 Sept, Python `cryptography` 46.0.7 AESGCM and OpenSSL 3.0.13 `EVP_aes_256_gcm`; matched published TC14 (V); **(T) 22 Sept**, passed against `3.5.8-O2` |
| `des_ecb` | key `13345779 9BBCDFF1`, plaintext `01234567 89ABCDEF` (one block) | `OSSL_PROVIDER_load(NULL, "default")` **then** `OSSL_PROVIDER_load(NULL, "legacy")`; fetch `DES-ECB`; assert `EVP_CIPHER_get_mode == EVP_CIPH_ECB_MODE` and key length 8; padding off; encrypt; compare to vector; decrypt; `memcmp` | `des_ecb PASS mode=ECB` | CT `85E81354 0F0AB405` — **(T) 21 Sept**, passed against `3.5.8-O2` |
| `tdes_cbc` | 24-byte key `01234567 89ABCDEF  23456789 ABCDEF01  456789AB CDEF0123`, IV `00000000 00000000`, 24-byte plaintext `"The qufck brown fox jump"` (SP 800-67's own text, typo included) | fetch `DES-EDE3-CBC` (default provider — no legacy load); assert mode CBC, key length 24, IV length 8; padding off; encrypt three blocks; compare to vector; decrypt; memcmp | `tdes_cbc PASS keying_option=3 mode=CBC` | CT `A826FD8C E53B855F 854B649A 0A3903C9 70D56382 0AFE8B35` — computed (sbx) 22 Sept, OpenSSL 3.0.13 `enc -des-ede3-cbc -nopad`; cross-checked Python `cryptography` (sbx) and paymentcardtools.com DES calculator (V); block 1 equals SP 800-67's ECB block 1 (zero IV); **(T) 22 Sept**, passed against `3.5.8-O2` |
| `rsa_keygen` | none (RNG) | `EVP_PKEY_keygen` RSA, `bits = 2048`; `EVP_PKEY_pairwise_check` must pass | `rsa_keygen PASS modulus_bits=2048` | n/a (randomised) |
| `rsa_sign_pss` | fixed message string | keygen RSA 2048; `EVP_DigestSign` with `RSA_PKCS1_PSS_PADDING`, digest `SHA2-256`, salt length = digest length; `EVP_DigestVerify` must succeed; negative verify must fail | `rsa_sign_pss PASS modulus_bits=2048 variant=SHA-256` | n/a (randomised salt) |
| `rsa_encrypt_oaep` | fixed 32-byte message | keygen RSA **3072**; `EVP_PKEY_encrypt` with OAEP, `SHA2-256` as both OAEP digest and MGF1 digest; `EVP_PKEY_decrypt`; `memcmp`; assert ciphertext length == 384 | `rsa_encrypt_oaep PASS modulus_bits=3072 variant=SHA-256` | n/a (randomised padding) |
| `ecdsa_sign` | fixed message string | keygen EC, group `P-256`; `EVP_DigestSign` with `SHA2-256`; `EVP_DigestVerify` must succeed; negative verify must fail | `ecdsa_sign PASS curve=P-256 variant=SHA-256` | n/a (randomised nonce). `EVP_PKEY_get_group_name` may return `prime256v1`; normalise to `P-256` for the PASS line |
| `ecdh_agree` | none (RNG) | two EC keygens on `P-256`; `EVP_PKEY_derive` A→B and B→A; both 32 bytes; `memcmp` | `ecdh_agree PASS curve=P-256` | n/a |
| `dh_agree` | none (RNG) | two DH keygens with group `ffdhe2048`; derive both directions; both 256 bytes; `memcmp` | `dh_agree PASS group=ffdhe2048` | n/a |
| `dhparam_gen` | none (RNG) | `EVP_PKEY_paramgen` DH with `pbits = 2048`; one keygen from the parameters; `EVP_PKEY_pairwise_check`; `prime_bits` read back from the parameter object | `dhparam_gen PASS prime_bits=2048` | n/a. **Runtime note §3.1** |
| `composite_tls` | fixed "record" plaintext (e.g. 64 bytes); fixed 12-byte IV | two EC keygens on `P-256` (ephemeral); ECDH both directions, `memcmp`; `SHA2-256` of the secret, first 16 bytes = AES key; `AES-128-GCM` encrypt record, decrypt with tag, `memcmp`; third EC key (the "certificate" key) `EVP_DigestSign`s one ephemeral public key with `SHA2-256`, other side verifies; negative verify must fail | `composite_tls PASS curve=P-256 key_bits=128 mode=GCM variant=SHA-256` | n/a. **libcrypto-only version — ruling pending §3.2** |
| `negative_nocrypto` | 4096-byte buffer filled by an LCG from a fixed seed | FNV-1a-64 over the buffer; 256-entry substitution table `T[i] = (i*167 + 13) & 0xff` (a permutation, not a known constant) applied to the buffer; rotate/xor mixing of the two results into one 64-bit value; compare with a pinned constant | `negative_nocrypto PASS` | Pin the 64-bit result after the first run. **Constants to avoid §3.3** |

---

## 3. Notes and open rulings

### 3.1 `dhparam_gen` runtime
OpenSSL's default DH parameter generation searches for a 2048-bit safe prime: tens of seconds to minutes per run, and the functional check runs it once per configuration. Options: (a) give this program a generous timeout in the generator; (b) `EVP_PKEY_CTX_set_dh_paramgen_type(ctx, DH_PARAMGEN_TYPE_FIPS_186_4)` (X9.42-style parameters, seconds). The truth row is unaffected either way — `prime_bits = 2048` still holds. [rec] rule before writing.

### 3.2 `composite_tls` linkage
The config's `[linkage]` lists only `libcrypto.a` / `libcrypto.so.3`, so the table specifies a libcrypto-only composition (ECDH → SHA-256 → AES-128-GCM, plus an ECDSA signature standing in for the certificate signature). A genuine TLS handshake over a memory BIO pair would need `libssl` added to `[linkage]` and a footnote on the single-library framing. [rec] rule before writing.

### 3.3 `negative_nocrypto` constants
Do **not** use `0x9e3779b9` (TEA/XTEA golden-ratio constant, present in findcrypt rules), MD5 or SHA initial-value words, or any S-box-shaped 256-entry table drawn from a real cipher. FNV-1a constants (`0xcbf29ce484222325`, `0x100000001b3`) are safe. [rec] Optional stronger tempter: include a real CRC32 table. findcrypt-yara carries a CRC32 rule and CRC32 is not in `families`, so a detector that reports it scores a false positive in Table 3a — exactly the noise a CBOM must not carry.

### 3.4 Keygen at runtime vs embedded keys
The table assumes runtime keygen everywhere: fewer lines, no key material in source. The alternative — fixed PEM keys embedded in the sign/encrypt/agree programs — makes each program single-role and looks more like deployed code, at the cost of PEM-decoding code in every image. Either is defensible; runtime keygen is simpler to hand-write. No scoring impact (truth is per family).

### 3.5 Writing the KATs
Type vectors as `unsigned char[]` hex byte arrays and compare with `memcmp`. Do not use string literals (a `\0` terminator or an escaped byte will bite) or `uint32_t` arrays (endianness). Set padding off (`EVP_CIPHER_CTX_set_padding(ctx, 0)`) on every block-cipher KAT so the ciphertext is exactly one block — except GCM (block size 1), where no padding call is made.

### 3.6 Provider loads in `des_ecb`
Load `default` first, then `legacy`, both with `libctx = NULL`. With the frozen builds' `no-module enable-legacy`, the legacy provider is linked into `libcrypto` and needs no `OPENSSL_MODULES` path — which is what lets the static rows work (Table 6 ⚠, Q2 T).

### 3.7 `variant` is assert-then-literal, not a read-back
Found 22 Sept while writing `sha256_digest` (sbx, OpenSSL 3.0.13; the name lists are unchanged in 3.5). `EVP_MD_get0_name` on a fetched `SHA2-256` returns `SHA2-256` — the first entry of the algorithm's name list — not the config's `SHA-256`, so printing it would fail the writer's PASS-line comparison. `EVP_MD_is_a(md, "SHA-256")` returns 1 (as do `"SHA2-256"` and `"SHA256"`; `"SHA2-512"` returns 0), so the literal is printed behind that assert, exactly as `mode` is printed behind `EVP_CIPHER_get_mode`. For `hmac_sha512` the HMAC context's gettable parameters are `size` and `block-size` only — `digest` is settable, not gettable — so the assert is made on a separately fetched `EVP_MD` whose name is then passed to `EVP_MAC_init`, and `EVP_MAC_CTX_get_mac_size == 64` after init ties the context to that digest. The same rule applies to the `variant=SHA-256` pairs in the `rsa_sign_pss`, `rsa_encrypt_oaep`, `ecdsa_sign` and `composite_tls` rows when they are written. [rec] The `ecdsa_sign` row's "normalise `prime256v1` to `P-256`" is the same problem in a third form; prefer an assert on the fetched group (e.g. `EVP_PKEY_is_a` / `OSSL_PKEY_PARAM_GROUP_NAME` compared against the accepted aliases) followed by the literal, rather than string rewriting — rule before writing.

---

## 4. Sequencing
1. `des_ecb` first, against the frozen `3.5.8-O2` tree (carried Window 3 box: both providers loaded explicitly, verified by running it).
2. Remaining KAT programs (`sha256_digest`, `hmac_sha512`, `aes128_cbc`, `aes256_gcm`, `tdes_cbc`) — each is a small variation on the same skeleton. *All five (T) 22 Sept; each vector computed (sbx) and web-verified (V) before the program's first run, so that run was a real KAT.*
3. Public-key programs.
4. `composite_tls` and `negative_nocrypto` last, after the rulings in §3.1–3.3.
