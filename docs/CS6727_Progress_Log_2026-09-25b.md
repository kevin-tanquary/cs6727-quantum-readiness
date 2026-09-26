# CS 6727 Progress Log — 25 September 2026, second sitting (spec §3.2 ruled; `composite_tls` passes (T); sources 14/15)

Covers the chat of Fri 25 Sept 08:34 – ~23:20 local, continuing from the first 25 Sept log's resume line ("Continue Window 3: program sources — `composite_tls`"). One ruling (spec §3.2, taken before anything was written), one measurement — `composite_tls` built and run against the frozen `3.5.8-O2` tree (T) — and no box closed: the sources box moves 13/15 → 14/15 and the three-rulings box is two-thirds done. No library builds, no apt activity. You wrote the source by hand; Claude ran the sandbox probes first, walked the changes from the `ecdh_agree.c` template line by line (with the `sha256_digest`, `aes256_gcm` and `ecdsa_sign` blocks described from their spec rows — those three files were not uploaded), reviewed five drafts, and compiled and mutation-tested each in the sandbox. The spec, timetable and this log were drafted by Claude from the chat and committed by you after review via `git diff --word-diff`, as on 24–25 Sept. Sandbox checks are GCC 13.3 / OpenSSL 3.0.13 as in every previous log. Prepared with Claude (Anthropic), claude.ai chat interface.

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (V) = web-verified. **(sbx)** = executed in Claude's sandbox container. **[rec]** = Claude recommendation not yet ruled on. **[rec → accepted]** / **[rec → reversed]** / **[rec → declined]** = Claude recommendation ruled on in the chat.

**To resume in a new chat:** upload this log, the repo copies of `CS6727_Timetable.md` (`4e91a40`), `corpus/generator.toml` (`5a81c82`, unchanged) and `corpus/programs/CS6727_Program_Sources_Spec.md` (`3dd791f`). No template is needed for the last program: `negative_nocrypto` shares nothing with the fourteen but the `main` skeleton (`ret`, `fail:`, the one PASS line), and it has no OpenSSL calls, no `reported` flag and no error stack. Then state **"Continue Window 3: program sources — `negative_nocrypto`"** (§6 item 1) — **spec §3.3 must be ruled first** (CRC32 table in or out). The tables doc (v10, `814b5d1`) has not changed. Repo state at hand-off: **`TBD-log`** (this log) on top of `4e91a40` (timetable), `3dd791f` (spec) and `087a145` (`composite_tls.c`). `origin/master` is at `cd159c5` — the first sitting's four commits are pushed; this sitting's four are not until the push (§6 item 4).

---

## 1. Spec §3.2 ruling — libcrypto-only [rec → accepted]

**Ruling.** The composition the 21 Sept row specifies — ECDH → SHA-256 → AES-128-GCM, plus an ECDSA signature standing in for the certificate signature — against `libcrypto` alone; no `libssl`, no `[linkage]` change, no generator or config change. Three reasons, in weight order:

1. **A libssl handshake changes the corpus, not just the program.** `[linkage]` would carry `libssl.a` / `libssl.so.3` for one program, `[builds]` a second archive hash per tree, `linked_not_reachable` a second map input, and every "identical across every static binary" fact — the `DH_` 41 / `ECDSA_` 14 / `SHA256_` 4 counts, the ffdhe2048 prime — would have one exception. The Window 4 single-library scope question to the instructor is still open; a libssl row pre-empts it.
2. **The reachable set would not be under the program's control, and would differ between splits.** A TLS 1.3 handshake on 3.5.8 sends a hybrid ML-KEM key share by default and prefers `TLS_AES_256_GCM_SHA384`; 3.3.1's defaults differ (X25519, no ML-KEM). The program would have to pin groups, ciphersuites and signature algorithms to land on P-256 / AES-128 / SHA-256, and any pin it missed would put a family outside `families` into one split's reachable set and not the other's — the one thing a per-program truth row cannot tolerate. It would also need a self-signed X.509 certificate built in-program (`X509_*`, ASN.1): plumbing, not truth. (The 3.5 default-key-share claim is from Claude's knowledge, not (V) in this chat; the ruling does not depend on it — reason 1 is sufficient.)
3. **The functional-check value is the same either way.** Truth is per family; both versions give `ECC-P256 agree + AES-128-GCM + SHA-2 internal`. What `composite_tls` buys the corpus is a three-family image whose SHA-256 is inside other operations — the multi-family scoring case — and the libcrypto composition gives exactly that.

Cost: the name over-promises. The report carries one sentence — the composition mirrors a TLS 1.3 `ECDHE-ECDSA` / `AES_128_GCM_SHA256` exchange (authenticate the key share, agree, derive, protect) without libssl, certificate parsing or a network.

**Two smaller rulings taken with it**, same shape as §3.1: (a) the KDF stays the row's one-shot `EVP_Digest` (the committed `sha256_digest` block) — the probe found that the ECDH derive context accepts `kdf-type = "X963KDF"` / `kdf-digest = "SHA2-256"` / `kdf-outlen = 16` and reads all three back (a form under which the config's `internal` role is literally true and the KDF digest gets a §3.8 read-back); declined for now as more new lines for no scoring difference, recorded in spec §3.2 in case the role labelling is revisited; (b) all three negatives (derive, tag, verify), not only the verify the row named — each guards a different "passes without checking anything" hole and each arrives with its block. Spec §3.2 rewritten as the ruling (§3).

## 2. `composite_tls` (T) — fourteenth program source

**Sandbox probes** (sbx, OpenSSL 3.0.13), run before anything was written:

| Question | Result |
|---|---|
| Third `EVP_PKEY_keygen` on the same `kctx` | works; `is_a("EC")` 1 on all three, `EVP_PKEY_eq` 0 on all three pairs, key C `prime256v1` / 256 bits |
| Exporting the key share for C to sign | `EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, buf, 65, &len)` → 1, **65 bytes, `buf[0] == 0x04`** (SEC 1 uncompressed; `point-format` reads back `uncompressed`); `OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY` gives the same bytes; size query with a `NULL` buffer → 65; a 64- or 32-byte buffer returns **0 with an empty stack** |
| `EVP_Digest` one-shot over the 32-byte secret | 1, `dlen` 32 |
| `AES-128-GCM` read-backs | `get_key_length` **16**, `get_iv_length` 12, block size 1, `get_mode == EVP_CIPH_GCM_MODE`; ctx `key_length` 16 after init |
| Encrypt 64 bytes / 12-byte IV | `Update` 64, `Final` 0, `GET_TAG` 16; decrypt on a fresh ctx **or** the re-initialised encrypt ctx: `Final` 1, `memcmp` 0 |
| Negative tag (one bit) / wrong key | `DecryptFinal_ex` 0 both; **stack empty** for the bad tag — `ERR_clear_error()` is hygiene, as for ECDSA |
| Key C signs the 65 key-share bytes | size query 72 (= `get_size`), signature 71 this run, `sig[0] 0x30`, `sig[1]+2 == siglen`; verify 1; flip of byte 0 **or** byte 1 → 0, empty stack; B's share against the signature over A's → 0 |
| **Re-init on the same `EVP_MD_CTX` ignores a new key** | `EVP_DigestVerifyInit_ex(mctx, …, pkey_b, …)` on a context that already holds a `pctx` returns 1 and **keeps the earlier key** (`get0_pkey` still C; verify still 1). `EVP_MD_CTX_reset` first, or a fresh context, switches keys (verify 0). Spec §3.9 addition; it decided the program's shape (below) |
| `kdf-type = "X963KDF"` on the derive context | accepted; `kdf-type` / `kdf-digest` / `kdf-outlen` all **gettable** afterwards (`X963KDF` / `SHA2-256` / 16); output ≠ `SHA256(secret)[0..16]` as expected (X9.63 hashes `secret ‖ counter`). The declined alternative, §1 |
| Gettables | cipher ctx: `keylen ivlen taglen iv updated-iv tag tlsaadpad tlsivgen`; derive ctx (with KDF): `ecdh-cofactor-mode kdf-type kdf-digest kdf-outlen kdf-ukm`; EC key: `bits security-bits max-size default-digest encoded-pub-key … pub qx qy priv …` |

Whole probe 0.005 s.

**Template walkthrough.** `ecdh_agree.c` (`c309619`) line by line, per the 25 Sept convention. Headers 1–7 unchanged (all seven; `<string.h>` stays). Declarations 12–26 kept, plus: `pkey_c`; `pub_a[65]`, `pub_a_len`, `tampered[65]`; `md`, `key_a[32]`, `key_b[32]`, `klen`; `cipher`, `cctx`, `iv[12]` and `record[64]` as `static const` hex arrays (the row's two embedded inputs), `ct`, `pt`, `scratch` (64 each), `tag`, `badtag` (16), `int len` (the `aes256_gcm` single output-count variable); `mctx`, `vctx`, `pctx`, `rparams[2]`, `dname[32]`, `sig[72]`, `siglen`. SETUP 28–30 unchanged. MAKE 32–52: third `keygen`; the key assert three times; `EVP_PKEY_eq` on three pairs; then the two fetches with their asserts (`SHA2-256`: `is_a`/size 32; `AES-128-GCM`: mode/key length **16**/IV length 12) and `EVP_CIPHER_CTX_new`. OPERATE 54–85: both derives unchanged apart from the message prefix; then the share export with the 65/`0x04` check; two `EVP_Digest` one-shots (`sec_ab → key_a`, `sec_ba → key_b`); the encrypt block with `key_a`; the sign block on `mctx` with `pkey_c` over `pub_a, pub_a_len`. VERIFY 87–110: secret `memcmp` and negative derive unchanged; decrypt with `key_b` and `memcmp`; negative tag; verify on `vctx`; negative verify on `vctx`. REPORT: `key_bits=%d` from `EVP_CIPHER_get_key_length(cipher) * 8`. `fail:` frees `mctx`, `vctx`, `cctx`, `cipher`, `md`, then the template's five; never `pctx`. The three pasted blocks' output-affecting leftovers, named before the paste: `"AES-256-GCM"` and the `== 32` key-length assert; the 16-byte `msg` in both `EVP_DigestSign` calls; the `"abc"` input and KAT `memcmp` of the digest block. Greps: the four template names, `AES-256`, `msg` and (from draft 2) `\n\n`.

**Source:** `corpus/programs/composite_tls.c`, `087a145`, 14,793 bytes, 334 lines by `wc -l` (335 by git — no trailing newline on the last line; cosmetic), sha256 `16cf4533614659d00dee78f582bbade5b38c9e35c4a8dff679b5706d76979818` — git blob `c16bc85d…`, reproduced byte-for-byte in the sandbox from the draft-5 upload. Seven headers. Three program-own negatives; nineteen program-own messages; `pctx` owned by `mctx`; `vctx` holds `pkey_c` only.

**Build and run** (T, outputs under the ignored `test/composite_tls/`):

```
$ sha256sum corpus/lib/openssl-3.5.8-O2/libcrypto.a
02bcdd4eeb80878d865a952197eac03c9d934b0b98b27754b8e99194952988f1  corpus/lib/openssl-3.5.8-O2/libcrypto.a
$ sha256sum corpus/programs/composite_tls.c
16cf4533614659d00dee78f582bbade5b38c9e35c4a8dff679b5706d76979818  corpus/programs/composite_tls.c
$ gcc -O2 -Wall -I corpus/lib/openssl-3.5.8-O2/include -Wl,-Map=test/composite_tls/composite_tls.map -o test/composite_tls/composite_tls corpus/programs/composite_tls.c corpus/lib/openssl-3.5.8-O2/libcrypto.a -lpthread -ldl
$ for i in 1 2 3 4 5; do ./test/composite_tls/composite_tls; echo "exit=$?"; done
composite_tls PASS curve=P-256 key_bits=128 mode=GCM variant=SHA-256
exit=0
composite_tls PASS curve=P-256 key_bits=128 mode=GCM variant=SHA-256
exit=0
composite_tls PASS curve=P-256 key_bits=128 mode=GCM variant=SHA-256
exit=0
composite_tls PASS curve=P-256 key_bits=128 mode=GCM variant=SHA-256
exit=0
composite_tls PASS curve=P-256 key_bits=128 mode=GCM variant=SHA-256
exit=0
$ time test/composite_tls/composite_tls
composite_tls PASS curve=P-256 key_bits=128 mode=GCM variant=SHA-256

real    0m0.003s
user    0m0.003s
sys     0m0.000s
$ file test/composite_tls/composite_tls
test/composite_tls/composite_tls: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=ad884280428f5baf8240f908bfb56ea601e95641, for GNU/Linux 3.2.0, not stripped
$ ldd test/composite_tls/composite_tls | grep -i crypto; echo "grep_exit=$?"
grep_exit=1
$ for p in DH_ ECDH_ ECDSA_ EC_ SHA256_ AES_ ossl_ffc_; do printf "%-10s %s\n" "$p" "$(nm test/composite_tls/composite_tls | grep -c " T $p")"; done
DH_        41
ECDH_      2
ECDSA_     14
EC_        153
SHA256_    4
AES_       5
ossl_ffc_  40
```

Compiler silent under `-Wall`. Both hashes match in full. `ldd` clean. Five passes; **3 ms** (sbx 7 ms) — the fastest program in the set, and the first with three families. **Counts 41 / 2 / 14 / 153 / 4 / 40 — identical to `dh_agree`, `ecdh_agree`, `ecdsa_sign` and `dhparam_gen`**: the seventh binary on this archive with the library-wide numbers, now including one that reaches ECC, AES and SHA-2 together. **`AES_` 5 is that prefix's first measurement**; on the same reasoning it is library-wide (the `AES_*` C entry points come in with the default provider; the asm paths are `aesni_*`), and a `grep -c ' T AES_'` on any earlier `test/` binary should also say 5 — not run this sitting ([rec], §6 item 3).

**Draft errors caught before the run** (sbx, `-Wall`):

- *Draft 1* (13,998 B, `c7e1669…`): greps clean, headers and free order right, every block in its section — but **five compile errors** (the two `{...}` placeholders left in the `iv`/`record` arrays; `EVP_MD_CTX *mctx - NULL` — a minus for an equals; `OSL_PARAM` for `OSSL_PARAM`, which cascaded into three more diagnostics; `bad_tag` for `badtag`), and with those fixed on a sandbox copy, **one inverted test**: line 271 `if (EVP_CIPHER_CTX_ctrl(…SET_TAG…, badtag)) goto fail;` jumped on success — run: `failed with empty OpenSSL error stack`, exit 1, on a correct program (the `dhparam_gen` draft-1 class). Four program-own messages lacked `reported = 1` (two lines on stderr, reproduced by forcing the digest assert); one message ended `\n\n`.
- *Draft 2* (14,645 B, `83695c3a…`): all of the above fixed except the `\n\n`; compiled clean, five passes, valgrind clean — and the **mutation set exposed the shared-context verify**: "sign with `pkey_a`, verify with `pkey_c`" **passed**, because both ran on `mctx` and the re-init kept the signing key (spec §3.9). [rec] a second `EVP_MD_CTX` for the verifier.
- *Draft 3* (14,627 B, `e59dc5a2…`): `\n\n` and three brace placements — the `vctx` change not yet in (the finding had been stated in mechanism-first form and was not clear; restated as problem-then-edits, §5).
- *Draft 4* (14,793 B, `28f84aeb…`): `vctx` declared, created, used by the positive verify and freed; the row now fails at `did not verify` — but the **negative** verify still on `mctx` (works, contradicts the two new comments).
- *Draft 5* = committed (14,793 B, `16cf4533…`): lines 300–301 `mctx → vctx`; `-Wall` silent at -O2 and -O0; five passes; valgrind clean; one line on stdout and none on stderr; full mutation set.

**Mutation check (sbx, -O2, on `16cf4533…`):**

| Mutation | stdout | stderr | exit |
|---|---|---|---|
| sign with `pkey_a`, verify with `pkey_c` (the draft-2 hole) | — | `signature over key share A did not verify` | 1 (on draft 2: **PASS, 0**) |
| verify with `pkey_b` on `vctx` (wrong certificate) | — | same | 1 |
| verify with `pkey_b` on `mctx` (the old shape, kept for the record) | `PASS …` | — | 0 (expected: the re-init ignores `pkey_b`; this row is what `vctx` exists for) |
| share tampered at byte 64 before the positive verify | — | same | 1 (the signature covers all 65 bytes) |
| tag flip removed / tampered flip removed | — | `negative tag check unexpectedly succeeded` / `negative verify unexpectedly succeeded` | 1 / 1 |
| re-init before the negative verify removed | `PASS …` | — | 0 (expected vacuous pass, §3.9 — the mutation row is the guard) |
| negative re-peer removed / both sides peer `pkey_a` | — | `derive ignores the peer` / `different shared secrets error` | 1 / 1 |
| decrypt with `key_a` / `key_b` derived from `sec_ab` | `PASS …` | — | 0 / 0 (expected: identical bytes once the secrets agree; the secret `memcmp` is the guard) |
| `"AES-256-GCM"` alone / key-length assert `32` alone / mode assert CBC | — | `fetched cipher is not GCM / 128-bit key / 96-bit IV` | 1 ×3 (each leftover alone is loud) |
| **`"AES-256-GCM"` and assert `32` together** | `PASS … key_bits=256 …` | — | 0 (expected: consistent leftovers; the **read-back** prints 256 and the generator's PASS-line compare rejects it — the `dh_agree` `modp_2048` layer) |
| `is_a "SHA-512"` / fetch `SHA2-512` | — | `fetched digest is not SHA-256 / 32 bytes` | 1 / 1 |
| group `P-384` / `secp256k1` | — | `generated key pair A is not EC / 256 bits / P-256` | 1 / 1 |
| `SET_TAG` removed on the positive decrypt / `pub_a[64]` | — | `failed with empty OpenSSL error stack` | 1 / 1 (the fallback line, as the probe predicted) |
| `sig[71]` | — | `signature size query error` | 1 |
| keygen C removed (`pkey_c` NULL) | — | `generated key pair C is not EC / 256 bits / P-256` | 1 (`is_a(NULL)` is 0) |
| size query `>` / round-trip `memcmp` removed / PASS prints the literal `128` | `PASS …` | — | 0 ×3 (expected) |
| `pctx` freed | `PASS …` | valgrind: invalid reads and writes | 0 (the never-free rule; exit 0 hides it without valgrind) |
| `mctx` not freed / `vctx` not freed | `PASS …` | valgrind: 72 direct + 3,891 indirect bytes definitely lost, each | 0 / 0 |

Thirty-one rows: nineteen fail on their own named checks or the fallback, nine explained passes, three valgrind rows. The "passes without checking anything" rows this program owns are the wrong-signer (closed by `vctx`), the wrong-decrypt-key (closed by the secret `memcmp`) and the two removed flips (closed by their negatives).

**Commit:**

```
$ git status --short
?? corpus/programs/composite_tls.c
$ git grep --cached -n -E '/home/[A-Za-z]'
docs/CS6727_Progress_Log_2026-09-09.md:26:…
step4b/qed-smoke/qed_smoke.log:100:…
$ git add corpus/programs/composite_tls.c
$ git ls-files -s corpus/programs/composite_tls.c
100644 c16bc85dc2e3c6e637c03b22c608b15fa57e0e1f 0       corpus/programs/composite_tls.c
$ git commit -m "corpus: programs/composite_tls.c"
[master 087a145] corpus: programs/composite_tls.c
 1 file changed, 335 insertions(+)
 create mode 100644 corpus/programs/composite_tls.c
```

The two accepted `/home/` lines only; `100644`.

## 3. Spec (commit `3dd791f`)

Drafted by Claude from the chat on a copy of the `27f8238` text, reviewed by you via `git diff --word-diff`. Header 14/15, "the one remaining program"; §1 item 4 one sentence (the composite performs all three negatives); `composite_tls` row rewritten from the committed file (three keygens and three `eq` clauses, the two fetches, the share export and its check, the per-side KDF, encrypt with `key_a` / decrypt with `key_b`, sign on `mctx` / verify on `vctx`, the read-back layer for `key_bits`, (T) 25 Sept, 3 ms); **§3.2 rewritten as the ruling** — the three reasons, the two smaller rulings, the sbx consequences; §3.7 "(`composite_tls`: all three, T 25 Sept)"; **§3.9 gains the re-init paragraph** (keeps the first key; `vctx`; the reset form declined; rule for future two-key programs); §4 item 4.

## 4. Timetable (commit `4e91a40`)

Drafted by Claude, reviewed and committed by you. Date line 24 → 25 Sept. Open boxes unchanged at 56 (no box closed; two edited).

- Program-sources box: **14/15**; spec `3dd791f`; "the one remaining source (`negative_nocrypto`) … prints exactly one `<name> PASS` line" (no parameters — its config row has an empty truth set).
- Three-rulings box: §3.2 ruled 25 Sept (second sitting), one sentence of reasons; §3.3 open.

## 5. Corrections

- **Spec §3.2 as committed in `27f8238`** was the open option list; ruled and rewritten (§1, §3). The row's "negative verify must fail" understated what was built: all three negatives.
- **25 Sept first-sitting log §6 item 1** predicted "three committed blocks joined" and "the PASS line carries four pairs" — both held, with one addition the blocks did not have: the second `EVP_MD_CTX`. It also asked for `aes256_gcm.c` and `ecdsa_sign.c` to be uploaded with the template; they were not, and the walkthrough described their blocks from the spec rows instead. That worked — the rows are precise enough — but three questions in the chat ("where in `sha256_digest.c`", the `len` variable, the buffer names) were about lines Claude could not see. Convention from here: upload every file named in the resume line.
- **Claude, this chat — the first leftover grep** was `grep -n 'AES-256\|32'`; `32` is legitimately in the file five times (`sec_*[32]`, `key_*[32]`, `gname[32]`, `klen != 32`, `get_size != 32`), so that half is a review list, not a zero-expected check. The tighter form: `grep -n 'get_key_length.*32'` → 0.
- **Claude, this chat — the declaration list** named the buffers `record`/`pt`/`outl`/`tmpl` before the committed `aes256_gcm.c` names were known; you kept `record`, `pt` and the single `len`. The draft-1 review then wrote the length check as one combined `outl != 64 || tmpl != 0`, which cannot be done with a single `len` (it holds the `Update` count, then the `Final` count) — corrected to two asserts before draft 1 was written.
- **Claude, this chat — the draft-2 finding was stated mechanism-first** ("re-init on the same `EVP_MD_CTX` ignores a new key … the verify is bound to the signer") and was not clear; you asked twice for plain terms. Restated as *problem → five edits*, which was what got draft 4 written. Convention from here: a finding that changes the program is stated as "what is wrong / what to change" first, mechanism second — the same order as the mutation table (result, then reading).
- **Claude, this chat — the mutation harness lagged the file twice**: its "round-trip `memcmp` removed" pattern still matched draft 2's brace style when run on draft 4, and its "re-init removed" pattern still named `mctx` when run on draft 5. Both rows were re-run by hand and passed as expected; the table above is the corrected one. Harness patterns are re-checked against each new draft's diff before the run.
- **Claude, this chat — the `\n\n` at line 140** was listed under "should fix" in the draft-1 review and survived into draft 2; it is a §1 item 3 violation (two things on stderr), so it belonged under "must fix", and `\\n\\n` is now in the leftover grep.
- **The 25 Sept first-sitting log** cites its own commit as `cd4b845`; `git log` shows it as `cd159c5` (`origin/master`) — the hash was amended in after the text was written, as its §8 procedure describes, and the text kept the earlier value. Harmless (the commit message identifies it), noted so the two hashes are not read as two commits. Its §7 lists `test/ecdh_agree/`, `test/dh_agree/`, `test/ecdsa_sign/` as on disk; `test/composite_tls/` joins them (§7).

## 6. Next

1. **Window 3: program sources — `negative_nocrypto`** last (spec §4 item 4; row: 4096-byte LCG buffer, FNV-1a-64, the `(i*167 + 13) & 0xff` permutation table, rotate/xor mix, one pinned 64-bit constant; `negative_nocrypto PASS` with no parameters). **§3.3 ruling first:** CRC32 table in (a deliberate findcrypt-yara tempter — CRC32 is not in `families`, so a detector that reports it scores a Table 3a false positive) or out (the FNV/LCG/permutation set alone). The program has no OpenSSL dependency: no headers beyond `<stdio.h>`/`<stdint.h>`/`<string.h>`, no `reported` flag, no error stack, no `fail:` frees — and it still links against the archive per the config (`[linkage]` is per configuration, not per program), which is the point: a static `negative_nocrypto` binary carries every library-wide constant and symbol count measured this week with an empty truth set. Sbx step: compile, run, pin the constant, then the mutation set (each mixing stage removed must change the constant; the pinned constant is the only check).
2. **[rec] `AES_` cross-check**: `nm test/<any earlier binary> | grep -c ' T AES_'` — if 5, the log's "library-wide" sentence for `AES_` stands on a measurement rather than the analogy; one command.
3. **[rec] `ldd` check on `des_ecb`, `aes128_cbc`, `tdes_cbc`** (22 Sept log Addendum 1 §6 item 2) — still open. `step4b/scan_sigs.py` shebang check (23 Sept log §5) — still open. Items 4–6 of the 21 Sept log §7 unchanged.
4. **Push** `087a145`, `3dd791f`, `4e91a40`, `TBD-log` to `origin/master` (the first sitting's four are already there — `origin/master` was at `cd159c5` when this sitting's first commit landed). Footnote 6(a) sync of this log, the timetable, the spec and `composite_tls.c` to the Windows side (the first sitting's files if not yet synced).
5. Leftover greps before every compile, now four: `grep -n <template name(s)>`, `grep -n '"<old algorithm-name string>"'`, `grep -n '\\n\\n'`, and for a pasted block its fixed-message array name (`msg`) — the wrong-message leftover lets a sign/verify program sign the wrong bytes and pass.
6. Optional, next touch of `composite_tls.c`: trailing newline; literal `16` → `sizeof(tag)` at 213/271; a `len != sizeof(record)` after the `DecryptUpdate`; the comment typos at 35/45/65/68. None affects behaviour; a touch re-tests the file (T), so bundle them with any later real change or leave them.
7. Optional, next config commit: the `dhparam_gen` comment gains `(FIPS 186-4, DHX key type)` (first-sitting log §6 item 6); the `composite_tls` comment could gain `(libcrypto-only; ECDHE-ECDSA / AES_128_GCM_SHA256 shape)`.

## 7. Files on disk at hand-off

| Path | State |
|---|---|
| `corpus/programs/composite_tls.c` | `087a145`; passes against `3.5.8-O2` (T, §2) |
| `corpus/programs/dhparam_gen.c` | `94f42bc`; unchanged |
| `corpus/programs/` other twelve sources | unchanged |
| `corpus/programs/CS6727_Program_Sources_Spec.md` | `3dd791f` |
| `corpus/programs/negative_nocrypto.c` | does not exist yet |
| `corpus/generator.toml` | `5a81c82`; unchanged |
| `docs/CS6727_Timetable.md` | `4e91a40` |
| `docs/CS6727_Timetable_Closed.md` | `48023da`; unchanged; not uploaded to chats |
| `docs/CS6727_QuantumReadiness_Empty_Results_Tables.md` | v10, `814b5d1`; unchanged |
| `docs/CS6727_Progress_Log_2026-09-25.md` | `cd159c5`; unchanged (first sitting — its own text cites `cd4b845`, the pre-amend hash; §5) |
| `docs/CS6727_Progress_Log_2026-09-25b.md` | this file, `TBD-log` |
| `test/composite_tls/` | binary + `.map`; ignored, not committed |
| `test/dhparam_gen/`, `test/ecdh_agree/`, `test/dh_agree/`, `test/ecdsa_sign/` | unchanged |
| `corpus/lib/openssl-*/` | five frozen trees; untouched (`3.5.8-O2` hash re-checked, §2) |
| `.git/config` | `core.fileMode = false` (unversioned) |
| `apt-mark showhold` | six holds, unchanged; no apt activity this session |

## 8. Commit list for this hand-off

- `087a145` — `corpus: programs/composite_tls.c`
- `3dd791f` — `corpus: CS6727_Program_Sources_Spec.md` (14/15; §3.2 ruled; §3.9 re-init paragraph; message lacks the `programs/`, as `27f8238` did)
- `4e91a40` — `docs: CS6727_Timetable.md`
- `TBD-log` — `docs: 25 Sept second-sitting progress log` (this file)

Before each: `git status --short` before and after staging; `git grep --cached -n -E '/home/[A-Za-z]'` — the two accepted lines only; `git ls-files -s <file>` → `100644`. The four `TBD-*` placeholders in this file, the spec and the timetable are filled in as each commit lands (spec first, then timetable, then this log with its own hash amended in, as on 25 Sept).
