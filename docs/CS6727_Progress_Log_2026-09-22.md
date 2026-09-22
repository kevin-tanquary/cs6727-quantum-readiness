# CS 6727 Progress Log — 22 September 2026 (`aes128_cbc` and `tdes_cbc` pass (T); sources 3/15; TDES-CBC vector computed then confirmed)

Covers the chat of Mon 21 Sept 23:46 – Tue 22 Sept ~02:30 local, continuing from the 21 Sept log's resume line ("Continue Window 3: program sources — `aes128_cbc`"). Two measurements — `aes128_cbc` and `tdes_cbc` built and run against the frozen `3.5.8-O2` tree (T) — and one reversal of a 21 Sept ruling: the TDES-CBC known answer was computed in the sandbox and web-verified *before* the program ran, so its first run was a real KAT rather than a pin-from-output. No library builds, no apt activity. Both sources written by you; Claude reviewed drafts against the spec row and `des_ecb.c`. Prepared with Claude (Anthropic), claude.ai chat interface.

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (V) = web-verified. **(sbx)** = executed in Claude's sandbox container. **(R)** = extracted from the cited paper's text. **[rec]** = Claude recommendation not yet ruled on. **[rec → accepted]** = Claude recommendation ruled on in the chat.

**To resume in a new chat:** upload this log, the repo copies of `CS6727_Timetable.md` (`1b7a9f8`), `corpus/generator.toml` (`5a81c82`), `corpus/programs/CS6727_Program_Sources_Spec.md` (`8e99306`) and `corpus/programs/aes128_cbc.c` (`904e46f` — the template for the remaining symmetric programs: no provider calls), then state **"Continue Window 3: program sources — `aes256_gcm`"** (§5 item 1). The tables doc (v10, `814b5d1`) is unchanged this session and is needed only if a table or schema question comes up. Repo state at hand-off: **`<L>`** on `origin/master` (this log), on top of `1b7a9f8` (timetable), `8e99306` (spec), `79c7320` (`tdes_cbc.c`), `904e46f` (`aes128_cbc.c`).

---

## 1. `aes128_cbc` (T) — second program source

**Source:** `corpus/programs/aes128_cbc.c`, `904e46f`, written by hand to the spec row. File-scope `static const unsigned char` key / IV / plaintext / known-answer arrays (SP 800-38A F.2.1); **no provider calls** (`providers = ["default"]`; spec §1 item 5 — the structural change from `des_ecb`); fetches `AES-128-CBC`; asserts `EVP_CIPHER_get_mode == EVP_CIPH_CBC_MODE`, key length 16 and IV length 16 on the fetched object; padding off before encrypt and again after `DecryptInit_ex2`; one block; `memcmp` against the known answer; round-trip `memcmp`; single `fail:` exit. `key_bits` on the PASS line is a read-back — `EVP_CIPHER_get_key_length(cipher) * 8` — rather than a literal behind the assert [rec → accepted]; `mode=CBC` stays a literal behind its assert (`EVP_CIPHER_get_mode` returns an enum, not a name). Five-header core only.

**Build and run** (21 Sept log §2.2 line, outputs under the ignored `test/aes128_cbc/`):

```
./test/aes128_cbc/aes128_cbc; echo "exit=$?"
aes128_cbc PASS key_bits=128 mode=CBC
exit=0

$ file test/aes128_cbc/aes128_cbc
test/aes128_cbc/aes128_cbc: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=39979ac7eaaecc07940e2018a0010c05f9966d79, for GNU/Linux 3.2.0, not stripped

nm test/aes128_cbc/aes128_cbc | grep -c ' T AES_'
5
```

Compiler stderr empty under `-Wall`. The 5 `AES_` text symbols are the classic-API entry points from `aes-x86_64.o` (`AES_set_encrypt_key`, `AES_set_decrypt_key`, `AES_encrypt`, `AES_decrypt`, `AES_cbc_encrypt`); they confirm the archive linked in and say nothing about which AES implementation the provider dispatched to at run time (`aesni_*` on this CPU) — that is Q1's attribution, not this check.

**Known answer now (T):** `AES-128-CBC(2b7e151628aed2a6abf7158809cf4f3c, IV 000102…0f, 6bc1bee22e409f96e93d7e117393172a) = 7649abac8119b246cee98e9b12e9197d`.

**Draft error caught before the run:** `EVP_CIPHER_get_iv_length(iv)` — the IV byte array passed where the function takes `const EVP_CIPHER *`. GCC 14+ treats incompatible pointer types as an error, so it would have stopped the build; on an older compiler it would have built with a warning and read the array as a cipher struct. Caught on read-through.

**Spec inconsistency surfaced:** `f89f05a` §1 item 2 read "never typed as a literal", while the 21 Sept log §3 item 2 and tables doc v10 §4/§9 allow assert-then-literal on the fetched cipher — which is what `des_ecb` does for `mode=ECB` and this file does for `mode=CBC`. Spec §1 item 2 now carries the clause (`8e99306`, §3 below).

## 2. `tdes_cbc` (T) — third program source; TDES-CBC vector (T)

**Vector, before the run [rec → accepted].** The 21 Sept plan (21 Sept log §3 item 9; spec row) was to pin the ciphertext from the program's first run. Reversed 22 Sept: computed in the sandbox first —

- (sbx) OpenSSL 3.0.13 `enc -des-ede3-cbc -K 0123456789ABCDEF23456789ABCDEF01456789ABCDEF0123 -iv 0000000000000000 -nopad` over the 24-byte plaintext (`wc -c` = 24): `a826fd8c e53b855f 854b649a 0a3903c9 70d56382 0afe8b35`.
- (sbx) Python `cryptography`'s own TripleDES-CBC: identical 24 bytes.
- (V) paymentcardtools.com `basic-calculators/des-calculator`: identical.
- Internal check: the same sandbox `enc -des-ede3 -nopad` (ECB) gives `a826fd8ce53b855f cce21c8112256fe6 68d5c05dd9b6b900`, the spec's SP 800-67 ECB vector byte for byte — which confirms the key and plaintext bytes and confirms CBC block 1 = ECB block 1 under a zero IV.

The program was therefore written with the full 24-byte compare from the start. One run closes both the program and the vector; a wrong vector would have failed on the KAT line rather than been pinned.

**Source:** `corpus/programs/tdes_cbc.c`, `79c7320`. Same shape as `aes128_cbc`: SP 800-67 key K1|K2|K3, zero IV, 24-byte plaintext typed as a hex array (a string literal would carry a 25th byte; spec §3.5), 24-byte known answer with its provenance in a comment; no provider calls (`providers = ["default"]`; Table 6 ✓ in both versions); fetches `DES-EDE3-CBC`; asserts mode CBC, key length 24, IV length 8; padding off after both inits; three blocks in one `Update`; `memcmp` against the known answer; round-trip `memcmp`. `keying_option` read back as `EVP_CIPHER_get_key_length(cipher) / 8` (24/8 = 3; DES-EDE would give 2); `mode=CBC` literal behind its assert.

**Build and run** (outputs under the ignored `test/tdes_cbc/`):

```
./test/tdes_cbc/tdes_cbc; echo "exit=$?"
tdes_cbc PASS keying_option=3 mode=CBC
exit=0

$ file test/tdes_cbc/tdes_cbc
test/tdes_cbc/tdes_cbc: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=a3a099e277b633e5b2d99a36b36b153b7cc7d06d, for GNU/Linux 3.2.0, not stripped

nm test/tdes_cbc/tdes_cbc | grep -c ' T DES_'
23
```

Compiler stderr empty under `-Wall`. The 23 `DES_` text symbols equal `des_ecb`'s count: the default provider's TDEA and the legacy provider's DES call the same `crypto/des` core, so the count confirms the archive linked in and says nothing about which provider dispatched.

**Draft errors caught before the run:** the KAT-mismatch message read `aes128_cbc:` (copy-paste from the previous file); the run-1 form dumped the ciphertext to stderr and had no `kat` array — both removed once the vector was in hand, so the committed file never printed ciphertext anywhere.

**KAT status:** (T) for `des_ecb`, `aes128_cbc`, `tdes_cbc`. Memory-sourced: `sha256_digest`, `hmac_sha512`, `aes256_gcm` (TC14 — confirm on its first run before calling it (T)).

## 3. Spec (commit `8e99306`)

- Header status line: three programs (T); three KAT rows memory-sourced.
- §1 item 2: read-back rule gains "— or, where no read-back yields the config's string (`mode`), asserted on the fetched object before a literal is printed; a bare literal with no assert behind it is never acceptable"; records that `key_bits` and `keying_option` are read-backs and `mode` is assert-then-literal, as the three sources stand.
- `aes128_cbc` row: asserts named; KAT (T) 22 Sept.
- `tdes_cbc` row: asserts named; "encrypt three blocks; compare to vector"; KAT column now carries the vector with the sbx → V → T chain.

## 4. Corrections (this log)

- **21 Sept log §3 item 9** ("You declined a sandbox-computed TDES vector; the (T) run will be the source") — ruling reversed 22 Sept: vector computed (sbx) and verified (V) first, confirmed (T) on the program's first run (§2).
- **Spec `f89f05a` §1 item 2** ("never typed as a literal") — overstated the rule for `mode`; clause added in `8e99306` (§3). `des_ecb.c` (`877a253`) was already compliant with the clause as written.
- **Timetable "15/15 program sources" box** now cites the spec as `8e99306` (first committed `f89f05a`).
- **`tdes_cbc.c`, first draft (this chat)** — errors listed in §2, fixed before the run; `79c7320` is the version that ran.
- **`aes128_cbc.c`, first draft (this chat)** — the `get_iv_length(iv)` error (§1), fixed before the run; `904e46f` is the version that ran.

## 5. Next

1. **Window 3: program sources — `aes256_gcm`** next (spec §4 order), then `sha256_digest`, `hmac_sha512`. `aes256_gcm` adds the tag (`EVP_CTRL_AEAD_GET_TAG` / `SET_TAG`) and the negative check (corrupt one tag byte; `DecryptFinal_ex` must fail); its TC14 vector is "fairly confident" — confirm on the first run, or compute (sbx)/(V) first as with TDES.
2. **Three spec rulings** (21 Sept log §3; timetable box) before `dhparam_gen`, `composite_tls`, `negative_nocrypto`.
3. **Public-key programs** — `rsa_keygen`, `rsa_sign_pss`, `rsa_encrypt_oaep`, `ecdsa_sign`, `ecdh_agree`, `dh_agree`, `dhparam_gen`; then `composite_tls`, `negative_nocrypto`.
4. Items 4–6 of the 21 Sept log §7 (manifest writer; `linked_not_reachable` extraction; Window 2 carry-overs) unchanged.
5. Footnote 6(a) sync of this log, the timetable, the spec and the two sources to the Windows side after `<L>` is pushed — *done <time> local* / *pending*.

## 6. Files on disk at hand-off

| Path | State |
|---|---|
| `corpus/programs/aes128_cbc.c` | `904e46f`; passes against `3.5.8-O2` (T, §1) |
| `corpus/programs/tdes_cbc.c` | `79c7320`; passes against `3.5.8-O2` (T, §2) |
| `corpus/programs/des_ecb.c` | `877a253`; unchanged |
| `corpus/programs/CS6727_Program_Sources_Spec.md` | `8e99306` |
| `corpus/programs/` (other 12 sources) | do not exist yet |
| `corpus/generator.toml` | `5a81c82`; unchanged |
| `docs/CS6727_Timetable.md` | `1b7a9f8` |
| `docs/CS6727_QuantumReadiness_Empty_Results_Tables.md` | v10, `814b5d1`; unchanged |
| `docs/CS6727_Progress_Log_2026-09-22.md` | this file, `<L>` |
| `test/aes128_cbc/`, `test/tdes_cbc/` | hand-built probe outputs, ignored, not committed |
| `corpus/lib/openssl-*/` | five frozen trees; untouched |
| `apt-mark showhold` | six holds, unchanged; no apt activity this session |

## 7. Commit list for this hand-off

- `904e46f` — `corpus: programs/aes128_cbc.c`
- `79c7320` — `corpus: programs/tdes_cbc.c`
- `8e99306` — `corpus: program-sources spec`
- `1b7a9f8` — `docs: timetable`
- `<L>` — `docs: 22 Sept progress log` (this file)

Before each: `git status --short` before and after staging; `git grep --cached -n -E '/home/[A-Za-z]'` — the two accepted lines only.
