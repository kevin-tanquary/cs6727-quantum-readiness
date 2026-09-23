# CS 6727 Progress Log — 22 September 2026 (`aes128_cbc` and `tdes_cbc` pass (T); sources 3/15; TDES-CBC vector computed then confirmed)

Covers the chat of Mon 21 Sept 23:46 – Tue 22 Sept ~02:30 local, continuing from the 21 Sept log's resume line ("Continue Window 3: program sources — `aes128_cbc`"). Two measurements — `aes128_cbc` and `tdes_cbc` built and run against the frozen `3.5.8-O2` tree (T) — and one reversal of a 21 Sept ruling: the TDES-CBC known answer was computed in the sandbox and web-verified *before* the program ran, so its first run was a real KAT rather than a pin-from-output. No library builds, no apt activity. Both sources written by you; Claude reviewed drafts against the spec row and `des_ecb.c`. Prepared with Claude (Anthropic), claude.ai chat interface.

> **Addendum 1 (22 Sept, 14:29–20:30 local) is appended at the end of this file. Its resume line supersedes the one below.** `<L>` below is `84c6d08` (Addendum 1 §5).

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

---

# Addendum 1 — 22 September 2026, 14:29–20:30 local (`aes256_gcm` passes (T); sources 4/15; GCM TC14 vector computed and verified, then confirmed)

Covers the chat of Tue 22 Sept 14:29–20:30 local, continuing from this log's resume line ("Continue Window 3: program sources — `aes256_gcm`"). One measurement: `aes256_gcm` built and run against the frozen `3.5.8-O2` tree (T). As with `tdes_cbc`, the known answer was computed (sbx) and web-verified (V) *before* the program ran, so its first run was a real KAT. One addition to the per-program run checks: `ldd`, to confirm that no shared `libcrypto` is loaded (§2). One repair to a committed spec row (§3). No library builds, no apt activity. You wrote the source by hand. Claude reviewed two drafts and a negative-check fragment against the spec row and `aes128_cbc.c`, and compiled each in the sandbox. Prepared with Claude (Anthropic), claude.ai chat interface. Section references below are "Addendum 1 §n"; bare "§n" means §n of the 22 Sept log above.

**To resume in a new chat:** upload this log (`<A>`, with this addendum), the repo copies of `CS6727_Timetable.md` (`6052d83`), `corpus/generator.toml` (`5a81c82`), `corpus/programs/CS6727_Program_Sources_Spec.md` (`2699980`) and `corpus/programs/aes256_gcm.c` (`bbd47a6`, the most recent source). Then state **"Continue Window 3: program sources — `sha256_digest`"** (Addendum 1 §6 item 1). The tables doc (v10, `814b5d1`) has not changed. Repo state at hand-off: **`<A>`** on top of `6052d83` (timetable), `2699980` (spec), `bbd47a6` (`aes256_gcm.c`) and `84c6d08` (this log, before the addendum). `origin/master` is at `84c6d08` until the push (Addendum 1 §6 item 6).

## Addendum 1 §1 — GCM Test Case 14 vector — before the run [rec → accepted]

The spec row's CT and tag (§2 "KAT status": memory-sourced, marked "fairly confident; confirm before pinning") were checked before any code was written:

- **(sbx)** Python `cryptography` 46.0.7, `AESGCM(32 × 00).encrypt(12 × 00, 16 × 00, no AAD)`: CT `cea7403d4d606b6e074ec5d3baf39d18`, tag `d0d1c8a799996bf0265b98b5d48ab919`.
- **(sbx)** A small C program against the sandbox's OpenSSL 3.0.13, using `EVP_aes_256_gcm` and `EVP_CTRL_AEAD_GET_TAG`: identical 32 bytes.
- **(V)** "Test Case 14" in `mc2soft/aesgcm` `aesgcm_test.go` (GitHub): identical 32 bytes. That file transcribes the test vectors from McGrew & Viega's *The Galois/Counter Mode of Operation (GCM)*. The GCM spec PDF itself was not opened.

The memory-sourced values in the spec row matched byte for byte, so no correction was needed. The program was written with both compares from the start.

## Addendum 1 §2 — `aes256_gcm` (T) — fourth program source

**Source:** `corpus/programs/aes256_gcm.c`, `bbd47a6`, 3,910 bytes, sha256 `14fa1d39c32477bf838f341b2c484da2cc4510fc86b7fc1d9eb909df1449f2b4`. It is the same file byte for byte as the final draft reviewed and tested in the sandbox, which the hash above confirms (T). Its structure:

- File-scope `static const unsigned char` arrays: key 32 × `00`, IV 12 × `00`, plaintext 16 × `00`, `kat_ct[16]`, `kat_tag[16]`.
- No provider calls. Fetches `AES-256-GCM`, then asserts `EVP_CIPH_GCM_MODE`, key length 32 and IV length 12 on the fetched object.
- **No padding call** [rec → accepted]: GCM has block size 1, so `set_padding` would do nothing. Spec §3.5 now carries this exception (Addendum 1 §3).
- Encrypt, then `EVP_CTRL_AEAD_GET_TAG` (16 bytes) after `EncryptFinal_ex`. The ciphertext and tag are checked against the vectors with separate `memcmp`s and separate stderr messages.
- Decrypt with `EVP_CTRL_AEAD_SET_TAG` before `DecryptFinal_ex`, then the round-trip `memcmp`. The positive decrypt passes the computed, non-`const` `tag`, which avoids a discarded-qualifiers warning from passing `kat_tag` to `ctrl`'s `void *`.
- **Negative tag check** (spec row; new to the symmetric programs): `memcpy` the tag, flip bit 0 of byte 0, and decrypt into a separate `scratch[16]`. `DecryptFinal_ex` must return 0; otherwise the program prints `aes256_gcm: negative tag check unexpectedly succeeded` to stderr and fails. `ERR_clear_error()` follows [rec → accepted]. On sandbox 3.0.13 the error queue was empty after the expected tag failure (sbx). On 3.5.8 this was not checked; the clear is defensive.
- PASS line: `key_bits` is a read-back (`get_key_length * 8`); `mode=GCM` is a literal behind its assert (spec §1 item 2). Five-header core only.

**Build and run** (build line = history 1691 for `aes128_cbc` with the name changed; outputs under the ignored `test/aes256_gcm/`):

```
$ sha256sum corpus/lib/openssl-3.5.8-O2/libcrypto.a
02bcdd4eeb80878d865a952197eac03c9d934b0b98b27754b8e99194952988f1  corpus/lib/openssl-3.5.8-O2/libcrypto.a

$ gcc -O2 -Wall -I corpus/lib/openssl-3.5.8-O2/include -Wl,-Map=test/aes256_gcm/aes256_gcm.map -o test/aes256_gcm/aes256_gcm corpus/programs/aes256_gcm.c corpus/lib/openssl-3.5.8-O2/libcrypto.a -lpthread -ldl

$ ./test/aes256_gcm/aes256_gcm; echo "exit=$?"
aes256_gcm PASS key_bits=256 mode=GCM
exit=0

$ file test/aes256_gcm/aes256_gcm
test/aes256_gcm/aes256_gcm: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=09acbee6e5a656fb57eb0ccaff43d3bb9c412c69, for GNU/Linux 3.2.0, not stripped

$ ldd test/aes256_gcm/aes256_gcm | grep -i crypto; echo "grep_exit=$?"
grep_exit=1

$ nm test/aes256_gcm/aes256_gcm | grep -c ' T CRYPTO_gcm128_'
11
$ nm test/aes256_gcm/aes256_gcm | grep -c ' T AES_'
5

$ sha256sum corpus/programs/aes256_gcm.c
14fa1d39c32477bf838f341b2c484da2cc4510fc86b7fc1d9eb909df1449f2b4  corpus/programs/aes256_gcm.c
```

The compiler printed nothing under `-Wall` (confirmed by you, not only inferred from the paste). The `libcrypto.a` hash matches `[builds."3.5.8-O2"].libcrypto_sha256` in full (writer rule 1, checked by hand).

**What the checks show:**
- **`ldd` (new this session).** No `libcrypto.so` is loaded at run time, so the run exercised the frozen archive and not Kali's system OpenSSL. This closes a gap the first three programs left open: a wrong `-I`/`-L` could otherwise have picked up the system copy unnoticed. [rec] Run the same check on `des_ecb`, `tdes_cbc` and `aes128_cbc` (Addendum 1 §6 item 2).
- **`nm` counts.** The 11 `CRYPTO_gcm128_` text symbols confirm that the GCM mode code linked in. The 5 `AES_` symbols equal `aes128_cbc`'s count (§1). As in §1, neither count says which AES or GHASH implementation the provider dispatched to at run time; that is Q1's attribution.

**Known answer now (T):** `AES-256-GCM(key 32 × 00, IV 12 × 00, 16 × 00, no AAD)` = CT `cea7403d 4d606b6e 074ec5d3 baf39d18`, tag `d0d1c8a7 99996bf0 265b98b5 d48ab919`.

**Draft errors caught before the run** (each confirmed by compiling in the sandbox, GCC 13.3 / OpenSSL 3.0.13, `-Wall`):

- *Draft 1* (3,343 bytes):
  - `tag` undeclared: hard error.
  - `EVP_CIPHER_CTX_ctrl(EVP_CTRL_AEAD_SET_TAG, 16, tag)` with `ctx` missing: hard error (too few arguments), plus an int-to-pointer warning.
  - No negative check, although the spec row requires one.
- *Negative-check fragment:*
  - `memcmp(bad_tag, tag, …)` where `memcpy` was meant. **This is the one that would have survived.** It compiled with only a `-Wunused-value` warning. Once the next error was fixed, the program **printed PASS with exit 0 at both -O0 and -O2** (sbx). `bad_tag` was uninitialized stack, so `DecryptFinal_ex` rejected whatever garbage happened to be there, and the negative check passed without ever testing a tampered copy of the real tag. It is the same class of hazard as the `get_iv_length(iv)` error in §1: it compiles, and it is wrong.
  - `bad[0]` for `bad_tag[0]`: hard error.
  - `DecryptFinal_ex(ctx, pt2 + len, …)`: one past the end of `pt2[16]` after a 16-byte Update. It is harmless only because GCM's Final writes 0 bytes. Changed to `scratch + len`.
  - Failure message sent with `printf` to stdout, with no `\n`, which breaks spec §1 items 2–3. Changed to `fprintf(stderr, …\n)`.
- *Final draft* (3,910 bytes, sha256 `14fa1d39…`): clean at -O0 and -O2, PASS, exit 0, empty run stderr (sbx).

**Mutation check (sbx, -O2):** three deliberately broken copies of the final draft, each failing on its own named check:

| Mutation | stderr | exit |
|---|---|---|
| `kat_tag` byte 0 `d0` → `d1` | `aes256_gcm: KAT-TAG mismatch` | 1 |
| tag flip removed | `aes256_gcm: negative tag check unexpectedly succeeded` | 1 |
| fetch `AES-128-GCM` | `aes256_gcm: fetched cipher is not 32-byte-key / 12-byte-IV GCM` | 1 |

The second row is the counterpart to the `memcmp` error: with the tampering removed, the negative check now fails, so it really does depend on the flipped tag.

**KAT status:** (T) for `des_ecb`, `aes128_cbc`, `tdes_cbc`, `aes256_gcm`. Memory-sourced: `sha256_digest`, `hmac_sha512`.

## Addendum 1 §3 — Spec (commit `2699980`)

- **`aes128_cbc` row, repaired by you.** In `8e99306` the Operation cell contained a pasted editing instruction (`…IV length 16;". KAT column: replace "— confident" with "— (T) 22 Sept…`) and the KAT column still read "**confident**". The instruction was removed and the KAT column now reads (T). Your repair dated the pass "21 Sept"; Claude changed it to **22 Sept** to agree with the spec header, §§1 and 3 of this log, and the timetable box.
- **`aes256_gcm` row.** The Operation cell names the asserts (GCM / 32 / 12), the absence of a padding call, the GET_TAG-after-Final and SET_TAG-before-Final ordering, and the scratch buffer plus `ERR_clear_error()`. The KAT column carries the sbx → V → T chain (Addendum 1 §1).
- **§1 item 4.** One sentence adds `aes256_gcm`'s negative tag check alongside the sign/verify programs' negative verify. It names `aes256_gcm` only: `composite_tls`'s negative check is on its signature, so the tag check is not made a rule for AEAD programs in general.
- **§3.5.** "— except GCM (block size 1), where no padding call is made."
- **Header status.** Four programs (T); two KATs memory-sourced.
- The commit message reads `corpus: programs/CS6727_Program_Sources_Spec.md`, not `8e99306`'s `corpus: program-sources spec`. It was left as committed.

## Addendum 1 §4 — Timetable (commit `6052d83`)

- Header: "**updated Tuesday 22 September 2026, second edit**" entry.
- Program-sources box: **4/15**, `aes256_gcm.c` 22 Sept (`bbd47a6`); spec cited as `2699980` (first committed `f89f05a`).
- Window 3 tables doc v6 box: `commit063f1d4` → `` commit `063f1d4` `` (typo carried since the 17 Sept edit).
- Both references to this log were committed as the placeholder `<LOG>` (Addendum 1 §5).

## Addendum 1 §5 — Corrections (this addendum)

- **22 Sept log (`84c6d08`):** `<L>` in the resume line, §6 and §7 is **`84c6d08`**. A file cannot contain the hash of the commit that adds it. The note added under this log's title points here.
- **22 Sept log §3** ("`aes128_cbc` row: asserts named; KAT (T) 22 Sept") described the intended edit, not the file as committed in `8e99306`. That row was corrupted (Addendum 1 §3) until `2699980`.
- **22 Sept log §2, "KAT status"** listed `aes256_gcm` as memory-sourced. It is now (T) (Addendum 1 §2).
- **Timetable `6052d83`:** `<LOG>` in the header entry is **22 Sept log, Addendum 1**; `<LOG>` in the program-sources box is **22 Sept log, Addendum 1 §2**.
- **Timetable `1b7a9f8` and earlier:** `commit063f1d4` typo in the tables doc v6 box, fixed in `6052d83`.
- **`aes256_gcm.c`, draft 1 and the negative-check fragment (this chat):** errors listed in Addendum 1 §2, fixed before the run. `bbd47a6` is the version that ran.

## Addendum 1 §6 — Next

1. **Window 3: program sources — `sha256_digest`** next, then `hmac_sha512` (spec §4 order). Compute each vector (sbx)/(V) before the first run, as for `tdes_cbc` and `aes256_gcm`. Add the `ldd` check to each run.
2. **[rec] `ldd` check on the first three programs.** Run `ldd test/<name>/<name> | grep -i crypto; echo "grep_exit=$?"` for `des_ecb`, `aes128_cbc` and `tdes_cbc`. It is one command each, and the evidence goes in the next log.
3. ~~**File mode of `aes256_gcm.c`.**~~ *Closed 22 Sept.* On disk the file was `-rwxrwxrwx`. You checked the committed mode with `git ls-files -s` before this addendum was committed: it is `100644`, the same as the other sources, and `bbd47a6` is unchanged.
4. **Three spec rulings** (21 Sept log §3; timetable box) before `dhparam_gen`, `composite_tls`, `negative_nocrypto`.
5. **Public-key programs**, then `composite_tls` and `negative_nocrypto`. Items 4–6 of the 21 Sept log §7 are unchanged.
6. **Push** `bbd47a6`, `2699980`, `6052d83`, `<A>` to `origin/master`. Then do the footnote 6(a) sync of this log, the timetable, the spec and `aes256_gcm.c` to the Windows side: *done <time> local* / *pending*.

## Addendum 1 §7 — Files on disk at hand-off

| Path | State |
|---|---|
| `corpus/programs/aes256_gcm.c` | `bbd47a6`; passes against `3.5.8-O2` (T, Addendum 1 §2) |
| `corpus/programs/aes128_cbc.c`, `tdes_cbc.c`, `des_ecb.c` | `904e46f`, `79c7320`, `877a253`; unchanged |
| `corpus/programs/CS6727_Program_Sources_Spec.md` | `2699980` |
| `corpus/programs/` (other 11 sources) | do not exist yet |
| `corpus/generator.toml` | `5a81c82`; unchanged |
| `docs/CS6727_Timetable.md` | `6052d83` |
| `docs/CS6727_QuantumReadiness_Empty_Results_Tables.md` | v10, `814b5d1`; unchanged |
| `docs/CS6727_Progress_Log_2026-09-22.md` | this file with Addendum 1, `<A>` |
| `test/aes256_gcm/` | hand-built probe output (binary + `.map`), ignored, not committed |
| `corpus/lib/openssl-*/` | five frozen trees; untouched (`3.5.8-O2` hash re-checked, Addendum 1 §2) |
| `apt-mark showhold` | six holds, unchanged; no apt activity this session |

## Addendum 1 §8 — Commit list for this hand-off

- `bbd47a6` — `corpus: programs/aes256_gcm.c`
- `2699980` — `corpus: programs/CS6727_Program_Sources_Spec.md`
- `6052d83` — `docs: CS6727_Timetable.md`
- `<A>` — `docs: 22 Sept progress log, addendum 1` (this file)

Before each: `git status --short` before and after staging; `git grep --cached -n -E '/home/[A-Za-z]'` — the two accepted lines only.
