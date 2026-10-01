# CS 6727 Progress Log — 29–30 September 2026 (15/15 at the extremes; the probe rows; decisions 10 and 11; the signature data file)

Covers the chat of Tue 29 Sept 23:19 – Wed 30 Sept ~22:20 local, continuing from the 28–29 Sept log's resume line ("Continue Window 3: 15/15 at C1 and C8"). The 45-row run at C1/C7/C8 and its greps (§1); the five `no-asm` probe rows and the 852 → 822 member difference, named object by object (§2); decisions 10 and 11 ruled (§3); `detector/signatures.toml` built row by row from the frozen binaries and counted in six of them (§4); the future-work direction that replaces LibreSSL (§5). Four boxes closed — two in Window 3, two in Window 4 — none added: open boxes **52 → 48**. No library builds. One `apt` slip, recorded in §6. **Provenance:** every command in this log was run by you on Kali and pasted; Claude proposed each command and read the output. `detector/signatures.toml` was written by you — header, rows, the hex taken from your own `objdump`/`od` dumps — through three review passes by Claude (line-by-line, no rewrites); the final pass (22:13) was produced by Claude as a file from your 22:09 copy, changing only the eleven `found_in` values, three `notes` and one header line, and you reviewed it. `test/sig_grid.py` is yours, written after Claude showed a draft at your request; Claude's review caught one missing parenthesis. The timetable edits are in `7b57f0f`; the spec and tables-doc edits listed in §7 are not yet made. Prepared with Claude (Anthropic), claude.ai chat interface.

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (V) = web-verified. (sbx) = executed in Claude's sandbox container. **[rec]** = Claude recommendation not yet ruled on. **[rec → accepted]** / **[rec → reversed]** / **[rec → declined]** / **[rec → revised]** = ruled on in the chat.

**To resume in a new chat:** upload this log, the repo copies of `CS6727_Timetable.md` (`7b57f0f`), `corpus/generator.toml` (`264fd62`), `corpus/generator.py` (`1645200`), `corpus/programs/CS6727_Program_Sources_Spec.md`, `docs/CS6727_QuantumReadiness_Empty_Results_Tables.md` and `detector/signatures.toml`. Then state **"Continue Window 4: findcrypt-yara / kionactf run"** (§7 item 1). Repo state at hand-off: `origin/master` was at `4e6fefe` ("docs: 28–29 Sept progress log") when this sitting began — everything through the 28–29 Sept log is pushed (the correction in §6); this sitting adds `detector/signatures.toml` (`eaabe75`), the timetable (`7b57f0f`), this log, and the spec/tables-doc edits of §7 items 7–8.

---

## 1. 15/15 at C1, C7 and C8 (T 29 Sept, 23:25–23:31) — the box closed

C8 cannot be built without C7 in the same run (`select_rows` refuses a stripped row without its twin; `build_row` copies the twin's file), so the box's "C1 and C8" is the run `--configs C1 C7 C8`: 15 × 3 = 45 rows, thirteen programs through the generator's own link line for the first time (only `sha256_digest` and `negative_nocrypto` had been through it before). Fresh scratch manifest; the generator appends.

```
$ python3 corpus/generator.py --configs C1 C7 C8 --manifest test/c1c8.jsonl; echo "exit=$?"
45 rows selected (45 probe=false, 0 probe=true); full run: False
ok 3.5.8-O0         libcrypto.a libcrypto.so.3
ok 3.5.8-O2         libcrypto.a libcrypto.so.3
3.5.8-O0__rsa_sign_pss__C1
  … 15 C1 rows, 15 C7 rows, 15 C8 rows, config order, no FAIL line …
3.5.8-O2__negative_nocrypto__C8
45/45 rows written -> test/c1c8.jsonl
exit=0
```

First run, no failures; C7's `-Wall` bar at -O2 (rule 8, build half) was silent on all fifteen sources. The greps that close the box (footnote 6(f)):

```
$ grep -o '"config": "C[0-9]*"' test/c1c8.jsonl | sort | uniq -c
     15 "config": "C1"
     15 "config": "C7"
     15 "config": "C8"
$ grep -l 'ldd libcrypto.so.3 => under' corpus/bin/3.5.8-O0/*__C1.run.log | wc -l
14
$ grep -H '^members' corpus/bin/3.5.8-O2/*__C7.lnr.log | sed 's/.*__//; s/\.lnr\.log:members//' | sort -k2 -n | uniq -c -f1
      1 C7 0
     14 C7 852
$ for f in corpus/bin/3.5.8-O2/*__C7.lnr.log; do head -8 "$f" | md5sum; done | sort | uniq -c
      1 18c05c5de15081074159b0250efa9cc4  -
     14 981a2702548b23f5a05d6828ce0e4cd2  -
$ grep -o '"program": "[a-z_0-9]*".*"linked_not_reachable": \(null\|\[[^]]*\]\)' test/c1c8.jsonl | sed 's/", "split.*"linked_not_reachable"/ → /' | sort | uniq -c
      1 aes128_cbc → null          2 aes128_cbc → ["RSA", "ECC-P256", "DH", "SHA-2", "DES", "TDEA"]
      1 aes256_gcm → null          2 aes256_gcm → ["RSA", "ECC-P256", "DH", "SHA-2", "DES", "TDEA"]
      1 composite_tls → null       2 composite_tls → ["RSA", "DH", "DES", "TDEA"]
      1 des_ecb → null             2 des_ecb → ["RSA", "ECC-P256", "DH", "AES", "SHA-2", "TDEA"]
      1 dh_agree → null            2 dh_agree → ["RSA", "ECC-P256", "AES", "SHA-2", "DES", "TDEA"]
      1 dhparam_gen → null         2 dhparam_gen → ["RSA", "ECC-P256", "AES", "SHA-2", "DES", "TDEA"]
      1 ecdh_agree → null          2 ecdh_agree → ["RSA", "DH", "AES", "SHA-2", "DES", "TDEA"]
      1 ecdsa_sign → null          2 ecdsa_sign → ["RSA", "DH", "AES", "DES", "TDEA"]
      1 hmac_sha512 → null         2 hmac_sha512 → ["RSA", "ECC-P256", "DH", "AES", "DES", "TDEA"]
      1 negative_nocrypto → null   2 negative_nocrypto → []
      1 rsa_encrypt_oaep → null    2 rsa_encrypt_oaep → ["ECC-P256", "DH", "AES", "DES", "TDEA"]
      1 rsa_keygen → null          2 rsa_keygen → ["ECC-P256", "DH", "AES", "SHA-2", "DES", "TDEA"]
      1 rsa_sign_pss → null        2 rsa_sign_pss → ["ECC-P256", "DH", "AES", "DES", "TDEA"]
      1 sha256_digest → null       2 sha256_digest → ["RSA", "ECC-P256", "DH", "AES", "DES", "TDEA"]
      1 tdes_cbc → null            2 tdes_cbc → ["RSA", "ECC-P256", "DH", "AES", "SHA-2", "DES"]
```

(The last grep's output is reflowed two-per-line here; the pasted original is one line per entry with the `"program": "` prefix.) Every value as pre-registered: fifteen per config; rule 13's `ldd` assert on all fourteen dynamic rows with `providers != []`, the negative's bare `pass`; the member count 852 on fourteen C7 rows and 0 on the negative's; the eight-line `.lnr.log` header (852 / 41 / 35 / 24 / 34 / 9 / 13 / 13) **byte-identical** on all fourteen — the same per-family partition, not just the same count, which is the strongest form of spec §3.15's claim and turns its "expected to show the same 852" sentence into a measurement (§7 item 7); thirty static lists each exactly the six other families minus the program's truth, in `families` order, each appearing twice because C8 reads C7's map; `null` on all fifteen C1 rows; the DES/TDEA cross-carry on `tdes_cbc` and `des_ecb`.

**15/15 functional checks pass at C1 and C8 — closed.** Side effects: the 28 Sept `sha256_digest` and `negative_nocrypto` C1/C7/C8 binaries under `corpus/bin/` are overwritten (ignored, harmless); the Window 5 manifest box's "every static row has `linked_not_reachable` populated" has fourteen more rows of evidence.

## 2. The five probe rows (T 29 Sept, 23:32–23:35)

The second half of the 28–29 Sept log's §7 item 1:

```
$ python3 corpus/generator.py --probes --programs aes128_cbc aes256_gcm rsa_keygen rsa_sign_pss tdes_cbc --configs C3 --manifest test/probes.jsonl; echo "exit=$?"
10 rows selected (5 probe=false, 5 probe=true); full run: False
ok 3.5.8-O0         libcrypto.a libcrypto.so.3
ok 3.5.8-O0-noasm   libcrypto.a libcrypto.so.3
3.5.8-O0__rsa_sign_pss__C3
  … the five dev C3 twins, then the five 3.5.8-O0-noasm__…__C3 rows …
10/10 rows written -> test/probes.jsonl
exit=0
```

The five probe binaries exist for the first time, rule 1 hashed the `no-asm` tree on the way in, and their functional checks pass with their twins — early evidence for the Window 5 box "the 5 `no-asm` probe binaries built and their functional checks pass", ticked at the freeze run, not here.

**852 → 822.** Pre-registered: a different member count, the same family lists. Both held:

```
$ grep -H '^members' corpus/bin/3.5.8-O0/*__C3.lnr.log corpus/bin/3.5.8-O0-noasm/*.lnr.log | sed 's|corpus/bin/||; s/\.lnr\.log:members//'
3.5.8-O0/3.5.8-O0__{aes128_cbc,aes256_gcm,des_ecb,rsa_keygen,rsa_sign_pss,sha256_digest,tdes_cbc}__C3 852   (negative 0)
3.5.8-O0-noasm/3.5.8-O0-noasm__{aes128_cbc,aes256_gcm,rsa_keygen,rsa_sign_pss,tdes_cbc}__C3 822
$ for f in corpus/bin/3.5.8-O0-noasm/*.lnr.log; do head -8 "$f" | md5sum; done | sort | uniq -c
      5 0149d87af806da894b28c31176111cb4  -
$ head -8 corpus/bin/3.5.8-O0-noasm/3.5.8-O0-noasm__aes128_cbc__C3.lnr.log
members 822
RSA 31
ECC-P256 34
DH 24
AES 26
SHA-2 5
DES 13
TDEA 13
$ sed -n 11p corpus/bin/3.5.8-O0-noasm/3.5.8-O0-noasm__aes128_cbc__C3.lnr.log
unmapped 680
$ grep -o 'libcrypto\.a([^)]*)' corpus/bin/3.5.8-O0-noasm/3.5.8-O0-noasm__aes128_cbc__C3.map | sed 's/^.*(//; s/)$//' | sort -u > test/members_noasm_c3.txt
$ wc -l test/members_noasm_c3.txt
822 test/members_noasm_c3.txt
$ comm -3 test/members_c3.txt test/members_noasm_c3.txt
```

`comm -3` printed 56 names: **43 asm-only** (left column — `aes-x86_64`, `aesni-x86_64`, `aesni-gcm-x86_64`, `aesni-mb-x86_64`, `aesni-sha1-x86_64`, `aesni-sha256-x86_64`, `aesni-xts-avx512`, `aes-gcm-avx512`, `bsaes-x86_64`, `vpaes-x86_64`, `ghash-x86_64`; the ten `rsaz*` (`rsaz-2k/3k/4k-avx512`, `rsaz-2k/3k/4k-avxifma`, `rsaz-avx2`, `rsaz-x86_64`, `rsaz_exp`, `rsaz_exp_x2`); `ecp_nistz256`, `ecp_nistz256-x86_64`; `sha1-x86_64`, `sha1-mb-x86_64`, `sha256-x86_64`, `sha256-mb-x86_64`, `sha512-x86_64`; `x86_64cpuid`, `x86_64-gcc`, `x86_64-gf2m`, `x86_64-mont`, `x86_64-mont5`; `chacha-x86_64`, `cmll-x86_64`, `e_padlock-x86_64`, `keccak1600-x86_64`, `md5-x86_64`, `poly1305-x86_64`, `rc4-x86_64`, `rc4-md5-x86_64`, `wp-x86_64`, `x25519-x86_64`) and **13 C-only** (right column — `aes_core`, `aes_cbc`, `bn_asm`, `bn_nist`, `ecp_nist`, `mem_clr`, `camellia`, `cmll_cbc`, `chacha_enc`, `keccak1600`, `rc4_enc`, `rc4_skey`, `wp_block`). 852 − 43 + 13 = 822. The whole difference is asm ↔ C substitution; no member-set semantics changed. Per family against the asm header (41 / 35 / 24 / 34 / 9 / 13 / 13 / 688):

- **RSA 41 → 31** — the ten `rsaz*` objects out; the `rsa` prefix had claimed them.
- **ECC-P256 35 → 34** — `ecp_nistz256` and its asm out, generic `ecp_nist` in. On the probe build the ECC-P256 rule matches *no* P-256-specific member: the approximation spec §3.15 already records is, on `no-asm`, entirely generic EC code.
- **DH 24, DES 13, TDEA 13** — unchanged; no asm in any of them.
- **AES 34 → 26** — ten asm objects out, `aes_core` and `aes_cbc` in. Only those two: `aes_ecb.o` and `aes_misc.o` are in the archive but nothing in the provider references them (correction to the 28–29 Sept log §3 AES row and to spec §3.15, §6).
- **SHA-2 9 → 5** — `aesni-sha256-x86_64`, `sha256-x86_64`, `sha256-mb-x86_64`, `sha512-x86_64` out; `sha256`, `sha512`, `sha2_prov` and the two remaining AES/SHA-256 hybrids stay.
- **unmapped 680** = 822 − 142 (146 family entries − 2 hybrid double counts − 2 shared-DES-core double counts), as predicted from the counts before the line was read.

The other swaps (`x86_64cpuid` ↔ `mem_clr`, the `x86_64-mont*`/`-gf2m`/`-gcc` ↔ `bn_asm`/`bn_nist` pairs, and the ChaCha, Camellia, RC4, Keccak, MD5, Poly1305, Whirlpool, X25519 pairs) are out of vocabulary or plumbing and stay unmapped either way.

```
$ grep -o '"program": "[a-z_0-9]*".*"linked_not_reachable": \[[^]]*\]' test/probes.jsonl | sed 's/", "split.*"linked_not_reachable"/ → /' | sort | uniq -c
      2 aes128_cbc → ["RSA", "ECC-P256", "DH", "SHA-2", "DES", "TDEA"]
      2 aes256_gcm → ["RSA", "ECC-P256", "DH", "SHA-2", "DES", "TDEA"]
      2 rsa_keygen → ["ECC-P256", "DH", "AES", "SHA-2", "DES", "TDEA"]
      2 rsa_sign_pss → ["ECC-P256", "DH", "AES", "DES", "TDEA"]
      2 tdes_cbc → ["RSA", "ECC-P256", "DH", "AES", "SHA-2", "DES"]
```

Five lists at count 2 — each probe row's family list equals its dev C3 twin's while the member sets differ by 30. The 28–29 Sept log's §7 item 1 is done in full.

## 3. Decisions 10 and 11 (30 Sept, 08:34 and 08:46)

**Decision 10 — findcrypt-yara rows. Ruled: all six static rows (C3, C4, C7, C8, C11, C12); the C3/C4 ↔ C11/C12 swap is moot [rec → accepted].** The August options (tables doc Table 1 note, §10 open item 2) were keep-four or swap-four; the doc's own cost note ("full coverage would cost ~2 minutes … revisit if the gaps become annoying") named the restriction as bookkeeping, and findcrypt-yara is a sub-second byte scan outside Ghidra (tables doc §5.1), so a third option the list had not written down costs nothing: run all six. Evidence it rests on: the C3, C7 and C11 images of a program carry the identical 852 members (28–29 Sept log §1; this log §1 extends it to fourteen programs), and findcrypt reads neither symbols nor linkage, so the only way its output can differ across the six static rows is LTO's whole-program dead-code elimination dropping a table that per-file `-O2` keeps. The ruling is taken on the member-set evidence; the six-file scan in the first Window 4 box becomes the *confirmation*, pre-registered: identical rule hits on all six static rows of `sha256_digest`. A rule going quiet at C11 would not reverse "all six" — it would make C11/C12 the rows that earn the column. Consequences: Table 1's findcrypt column loses its `—` on C11/C12; Table 3b's findcrypt column is complete (six of six) instead of four of six; the Window 7 "findcrypt runs complete on its planned static rows" box means six rows (§7 items 6, 8).

**Decision 11 — LibreSSL probe. Ruled: out; no probe of any kind; LibreSSL leaves the future-work list [rec → declined].** Claude's **[rec]** had been the middle option — no program, no manifest row, but a LibreSSL `libcrypto.a` built from a tarball and scanned archive-only in Window 7 (constant scan over the members; the Window 6 FIDB run over them for the unpublished "how much of an OpenSSL FID database survives the fork" number). Declined on three grounds, in the order they weigh: (i) the calendar — Windows 3 and 4 open against Friday's **3 Oct** hard limit, and footnote 3 means any corpus addition after Window 5 is an unfreeze; (ii) the August 4-hour estimate (tables doc §1, "the corpus programs largely compile unchanged") rests on a premise the programs as written 21–26 Sept no longer satisfy — all fourteen OpenSSL programs use the OpenSSL 3 provider-era API (`OSSL_PARAM`, `EVP_PKEY_CTX_new_from_name`, `EVP_MAC_*`, `EVP_DigestSignInit_ex`, `OSSL_PROVIDER_load`), which LibreSSL does not implement *(Claude's recollection, not (V); the ruling does not rest on it)*, so an "in" would mean at least one program rewritten to the 1.1-style API with its own spec row, PASS line and mutation set, plus a generator change (rule 4, `probe == (asm == false)`, and the `probes` array know one kind of probe); (iii) the instructor's answer on single-library scope is still pending. The single-library limitation is already stated in the proposal; nothing in the tables is left with a hole. Closes tables doc §10 open item 4; the §1 "cheap generalization probe" paragraph gets a superseded note in v11 (§7 item 8). What replaces it in future work is §5.

Both boxes close with this log's commit (their text is "recorded in log").

## 4. `detector/signatures.toml` (T 30 Sept, 10:37–22:17) — the signature data file

### 4.1 Shape

New directory `detector/`, file `detector/signatures.toml` — TOML, `tomllib`, inline tables one per physical line as `member_families` is, since TOML 1.0 forbids a newline inside an inline table (found the hard way, §6). Header: the one rule every row obeys (bytes recorded *as they appear in the file on disk* — OpenSSL's storage form, never the textbook big-endian form — and every row found by hex search in a frozen corpus binary before commit); the spec §3.15 caveat (on a static row every table is present regardless of program, so a hit identifies the library and reachability is what turns it into a claim about the program); the `form` vocabulary (`le32` / `le64` = little-endian words as stored; `bytes` = a byte string as stored, for the `ec_curve.c` table); the two deliberate absences — RSA (no fixed constants; FID's channel) and CRC-32 (out of vocabulary; the negative's tempter is aimed at findcrypt, not this list); the commit the nine inherited anchors came from; and where the `found_in` counts were measured. Row shape: `families` (a list — the `DES_SPtrans` row is `["DES", "TDEA"]`, the same shared-core shape as `member_families`), `name`, `form`, `hex` (unspaced, file byte order), `source` (where the bytes were *measured* — a log section — and whether the row was confirmed unchanged or lengthened today), `found_in` (`<binary_id> (<count>)` — the corpus binary the full `hex` was counted in), `notes` (how much of the table the anchor is, layout, build-specific presence, caveats).

**`families` is duplicated from `generator.toml` on purpose**, uncommented after a discussion worth recording: the detector must never be told what a binary contains — truth lives in `manifest.jsonl`, the detector reads the binary and its own lookup data, and only the analysis script sees both sides (tables doc §9, "the harness records claims, never verdicts"; unknown inputs need no manifest). The list in this file is the detector's *output vocabulary* — the strings it may write into `detected[].family` — and the row check `families ⊆ families` is the typo guard that keeps a misspelt family from silently never scoring; the analysis script asserts the two copies are equal before Table 1.

### 4.2 The inherited anchors

`step4b/scan_sigs.py` carries nine patterns, all from one commit:

```
$ git log --follow -p step4b/scan_sigs.py    → a19f394, Tue Sep 1 01:24:07 2026, "step4b Q1 (T): aes_test fixture, 9-signature scan, …"
"AES fwd S-box": "637c777bf26b6fc53001672bfed7ab76"   "AES inv S-box": "52096ad53036a538bf40a39e81f3d7fb"
"AES Te (LE Word)": "c66363a5"   "AES Te0 (C order)": "a56363c6"   "AES Td0 (C order)": "50a7f451"
"SHA-256 K[0..1]": "982f8a4291443771"   "SHA-512 K[0]": "22ae28d7982f8a42"
"DES SPtrans[0]": "00080802"   "P-256 order frag": "bce6faada7179e84"
```

Already in file byte order (`bytes.fromhex` + `data.count`). Three copied unchanged (the two S-boxes, the order fragment); six lengthened from dumps of the frozen binaries, because a 4-byte anchor on a 5 MB file is not trustworthy and `00080802` is half zeros; two rows new (P-256 `b`, DH).

### 4.3 The measurements

Method: `nm` for the symbol's link address, `objdump -s` for the bytes as stored, no rebase (both speak link addresses; `0x100000` enters only when Ghidra is in the room). Where the table is under a `.L` label `nm` cannot see it, and the content route is `LC_ALL=C grep -obUaP` on the 4-byte anchor for a decimal file offset, then `od -A d -t x1 -j <offset> -N 32` — `-t x1`, never `x4`, which would print source-form words. `xxd` is not installed (§6).

**AES, asm order** (`3.5.8-O0__sha256_digest__C3` — any static row; the AES tables are in a program that never touches AES, §3.15 made visible). `nm | grep AES_Te` → nothing: the perlasm label is `.LAES_Te`. Content route:

```
$ LC_ALL=C grep -obUaP '\xc6\x63\x63\xa5' corpus/bin/3.5.8-O0/3.5.8-O0__sha256_digest__C3
4624256:…
4624260:…
$ od -A d -t x1 -j 4624256 -N 32 corpus/bin/3.5.8-O0/3.5.8-O0__sha256_digest__C3
4624256 c6 63 63 a5 c6 63 63 a5 f8 7c 7c 84 f8 7c 7c 84
4624272 ee 77 77 99 ee 77 77 99 f6 7b 7b 8d f6 7b 7b 8d
```

Two hits four bytes apart: the perlasm table stores **each entry twice**. Row `AES Te asm-order`, 32 bytes as dumped.

**AES, C order** (`3.5.8-O0-noasm__aes128_cbc__C3` — `aes_core.o` is one of the 13 members that exist only on the probe build, §2):

```
$ nm corpus/bin/3.5.8-O0-noasm/3.5.8-O0-noasm__aes128_cbc__C3 | grep -E ' r (Te0|Td0)$'
0000000000369c60 r Td0
0000000000368c60 r Te0
$ objdump -s --start-address=0x368c60 --stop-address=0x368c70 …
 368c60 a56363c6 847c7cf8 997777ee 8d7b7bf6
$ objdump -s --start-address=0x369c60 --stop-address=0x369c70 …
 369c60 50a7f451 5365417e c3a4171a 965e273a
```

`Te0` and `Td0` are `0x1000` apart — four 256-entry 32-bit tables `Te0..Te3` back to back, then `Td0`, as `aes_core.c` lays them out. Rows `AES Te0 C-order` and `AES Td0 C-order`. The Q1 finding (1 Sept log §4), now recorded from the corpus's own files, entry by entry:

| entry | C build (`Te0`) | asm build (each stored twice) |
|---|---|---|
| 0 | `a5 63 63 c6` | `c6 63 63 a5` `c6 63 63 a5` |
| 1 | `84 7c 7c f8` | `f8 7c 7c 84` `f8 7c 7c 84` |
| 2 | `99 77 77 ee` | `ee 77 77 99` `ee 77 77 99` |
| 3 | `8d 7b 7b f6` | `f6 7b 7b 8d` `f6 7b 7b 8d` |

Same table, every entry byte-reversed, the asm side doubled. A scanner with one pattern sees one build — the reason the box says "both AES byte orders", and the reason the two orders are two rows.

**DES** (`3.5.8-O0__tdes_cbc__C3`; `DES_SPtrans` is exported, so `nm` type `R` — the first grep's `[rd]` filter missed it):

```
$ nm corpus/bin/3.5.8-O0/3.5.8-O0__tdes_cbc__C3 | grep -i sptrans
0000000000470da0 R DES_SPtrans
$ objdump -s --start-address=0x470da0 --stop-address=0x470dc0 …
 470da0 00080802 00000800 02000002 02080802
 470db0 00000002 02080800 02000800 02000002
```

Row `DES SPtrans[0..7]`, `families = ["DES", "TDEA"]` — the shared core in `des_enc.o`, the bytes findcrypt's `DES_sbox` rule fires on, the Window 7 scoring question.

**P-256** (`3.5.8-O2__ecdsa_sign__C7` — no `ecdsa_sign` C3 exists yet; local data symbols survive -O2 and `.rodata` tables do not depend on optimization). OpenSSL files the curve under its X9.62 name, not "NIST":

```
$ nm corpus/bin/3.5.8-O2/3.5.8-O2__ecdsa_sign__C7 | grep -iE 'nist.*256|prime_?256|p_?256'
00000000003d0860 r _EC_X9_62_PRIME_256V1
  (also: 3d01c0 r _EC_SECG_PRIME_256K1, 3cda40/3cd960 r _EC_brainpoolP256r1/t1, 3cd0c0 r _EC_sm2p256v1,
   3e1000 R ecp_nistz256_precomputed, and ~50 ecp_nistz256_* functions)
$ objdump -s --start-address=0x3d0860 --stop-address=0x3d0960 …
 3d0860 96010000 14000000 20000000 01000000    struct header: field_type NID 406 (X9.62 prime field), seed_len 20, param_len 32, cofactor 1
 3d0870 c49d3608 86e70493 6a6678e1 139d26b7    seed (20 bytes) …
 3d0880 819f7e90 ffffffff 00000001 00000000    … then p
 …
 3d08c0 fffffffc 5ac635d8 aa3a93e7 b3ebbd55    a ends (p − 3); b at 3d08c4
 3d08d0 769886bc 651d06b0 cc53b0f6 3bce3c3e
 3d08e0 27d2604b 6b17d1f2 e12c4247 f8bce6e5    x at 3d08e4
 …
 3d0900 d898c296 4fe342e2 fe1a7f9b 8ee7eb4a    y at 3d0904
 …
 3d0920 37bf51f5 ffffffff 00000000 ffffffff    n at 3d0924
 3d0930 ffffffff bce6faad a7179e84 f3b9cac2    ← the 1 Sept fragment, bytes 16–23 of n
 3d0940 fc632551 …
```

Six 32-byte big-endian parameters in order `p, a, b, x, y, n`. The order fragment confirmed in place; new row `P-256 b` anchored on the first 16 bytes of `b` (`p` and `a` are mostly `ff`/`00` and would false-hit). Two things seen, not rows: `ecp_nistz256_precomputed` (asm builds only, LE words) is the one P-256-only table and could pair with the `ec_curve.c` row the way the AES rows pair — optional; and `secp256k1`, the two brainpool curves and `sm2p256v1` sit beside P-256 in every static image, the concrete form of the spec §3.7 point that a curve is identified by its bytes, never by "a 256-bit curve is present".

**SHA-2** (`3.5.8-O0__sha256_digest__C3`):

```
$ nm … | grep -E ' [rR] K(256|512)$'
000000000046a940 r K256
0000000000495500 r K256
0000000000495e80 r K256
00000000004ca340 r K512
 46a940 982f8a42 91443771 cffbc0b5 a5dbb5e9    single-copy layout
 495500 982f8a42 982f8a42 982f8a42 982f8a42    sha256-mb-x86_64: each constant ×4 (one per lane) — not matched by the row
 495e80 982f8a42 91443771 cffbc0b5 a5dbb5e9    single-copy layout
 4ca340 22ae28d7 982f8a42 cd65ef23 91443771    K512[0..1]
```

Both rows confirmed and lengthened: `SHA-256 K[0..3]` (16 bytes) and `SHA-512 K[0..1]` (16 bytes). The `K512` line shows the overlap the SHA-256 row's note records — SHA-256's `K[0]` and `K[1]` are the high halves of SHA-512's `K[0]` and `K[1]`, with `cd65ef23` between them, so SHA-256's contiguous run cannot match inside the SHA-512 table.

**DH** (`3.5.8-O2__dh_agree__C7`; the 24 Sept measurement was on a 4B probe):

```
$ LC_ALL=C grep -obUaP '\x97\x5c\x28\x61\x38\x42\x6b\x88\xfa\xef\xb2\xc1\x26\x4a\xf3\xc6' corpus/bin/3.5.8-O2/3.5.8-O2__dh_agree__C7
4052264:…
$ od -A d -t x1 -j 4052256 -N 32 corpus/bin/3.5.8-O2/3.5.8-O2__dh_agree__C7
4052256 ff ff ff ff ff ff ff ff 97 5c 28 61 38 42 6b 88
4052272 fa ef b2 c1 26 4a f3 c6 b2 83 16 7d 83 f1 8e c5
```

The 24-byte anchor (spec §3.13) byte for byte in a corpus binary. Row `DH ffdhe2048 prime low words`, caveat carried in `notes`. (`grep -ob` offsets are decimal; two `od` attempts with a `0x` prefix and with hex arithmetic failed before the decimal subtraction — noted so the next person does not repeat it.)

### 4.4 The grid

Every row's full `hex` counted in corpus binaries with `test/sig_grid.py` (yours; `tomllib` load, `bytes.fromhex`, `bytes.count`, markdown out; under the ignored `test/`). First three columns, then three more so each row's `found_in` cites a program of its own family:

| row | A `3.5.8-O0__sha256_digest__C3` | B `3.5.8-O0-noasm__aes128_cbc__C3` | N `3.5.8-O0__negative_nocrypto__C3` | `tdes_cbc` C3 | `ecdsa_sign` C7 | `dh_agree` C7 |
|---|---|---|---|---|---|---|
| AES fwd S-box | 4 | **0** | 0 | 4 | 4 | 4 |
| AES inv S-box | 4 | 1 | 0 | 4 | 4 | 4 |
| AES Te0 C-order | 0 | 1 | 0 | 0 | 0 | 0 |
| AES Td0 C-order | 0 | 1 | 0 | 0 | 0 | 0 |
| AES Te asm-order | 1 | 0 | 0 | 1 | 1 | 1 |
| SHA-256 K[0..3] | **5** | 1 | 0 | 5 | 5 | 5 |
| SHA-512 K[0..1] | 2 | 1 | 0 | 2 | 2 | 2 |
| P-256 order frag | 1 | 1 | 0 | 1 | 1 | 1 |
| P-256 b | 1 | 1 | 0 | 1 | 1 | 1 |
| DES SPtrans[0..7] | 1 | 1 | 0 | 1 | 1 | 1 |
| DH ffdhe2048 prime low words | 1 | 1 | 0 | 1 | 1 | 1 |

Pre-registered and met: the three AES-order rows split *exactly* by build (1/0, 0/1, 0/1); the negative 0 on every row — the one static file the library-wide caveat does not apply to, because there is no library in it; the three added columns identical to A on every row — the library-wide claim measured on four programs at two optimization levels. Two cells differed from the pre-registration, both resolved to findings:

- **`AES fwd S-box` = 0 on the `no-asm` build.** `aes_core.c` packs `S[x]` into two of the four byte lanes of each `Te` entry (`2·S, S, S, 3·S`) and masks the final round's S-box out of `Te`; no separate forward S-box table is stored. `Td` entries (`0e·IS, 09·IS, 0d·IS, 0b·IS`) have no plain-`InvS` lane, so a separate 256-byte `Td4` *is* stored — the inverse row's one hit. **Consequence for the detector:** on a `no-asm` build, AES is caught by the inverse S-box or the C-order `Te0`/`Td0` rows, never by the forward S-box. The asm build stores the forward box as bytes outright, four copies.
- **`SHA-256 K[0..3]` = 5 on the asm build, pre-registered 2.** Not false positives — 16 specific bytes do not recur by chance in 5 MB — but five real copies in three tables, each followed by the correct `K[4..7]` (`5b c2 56 39 f1 11 f1 59 a4 82 3f 92 d5 5e 1c ab`):

```
$ LC_ALL=C grep -obUaP '\x98\x2f\x8a\x42\x91\x44\x37\x71\xcf\xfb\xc0\xb5\xa5\xdb\xb5\xe9' corpus/bin/3.5.8-O0/3.5.8-O0__sha256_digest__C3
4630848:…  4630864:…  4807968:…  4808320:…  4808336:…
$ od -A d -t x1 -j 4630848 -N 48 …     anchor, anchor again, then K[4..7], K[4..7] again  → one table, each 4-word group stored twice (2 hits)
$ od -A d -t x1 -j 4807968 -N 48 …     anchor, K[4..7], K[8..11] (98 aa 07 d8 …)          → one single-copy table (1 hit)
$ od -A d -t x1 -j 4808320 -N 48 …     doubled-group layout again                          → one table (2 hits)
```

  5 = 2 + 1 + 2. For this binary file offsets equal link addresses (4630848 = `0x46a940`, 4808320 = `0x495e80` — two of the three `nm`-named `K256`s), so the doubled-group tables are two of the named ones, the single-copy table at `0x495d20` is a `.L`-labelled perlasm table 352 bytes before the third, and the ×4 multi-buffer copy at `0x495500` is unmatched as pre-registered. The pre-registration counted `nm` symbols and assumed one hit each; perlasm tables repeat groups, and `.L` tables do not appear in `nm`.

### 4.5 The file and its commit

Eleven rows: AES 5, SHA-2 2, ECC-P256 2, DES/TDEA 1, DH 1. Three review passes caught, in order: a name/hex mismatch after lengthening (K[0..1] with 16 bytes), a stale note (SHA-512 "K[0] of 80"), `form = "le64"` on a `le32` row, a date typo ("11 Sept" for the 1 Sept Q1), two `found_in` placeholders that could already be filled, uneven `source` shapes, and the cross-reference names (the spec and tables doc by repo path). The parse that failed:

```
tomllib.TOMLDecodeError: Invalid initial character for a key part (at line 22, column 106)
```

— the rows had been written as multi-line inline tables, which TOML 1.0 does not allow and `tomllib` (1.0) rejects at the first newline inside `{ … }`; one row per physical line, as `member_families`, fixed it. Final checks (22:13): `tomllib` → 11 rows; every `families` value in the vocabulary; hex lengths 16 / 16 / 16 / 16 / 32 / 16 / 16 / 8 / 16 / 32 / 24 bytes, each matching its name and `form`. `found_in` on every row is the count from the grid's column for the cited binary. `source` on the `P-256 b` row cites this section (§4.3).

Commit: `git add detector/signatures.toml`; `git ls-files -s` → `100644` (data, footnote 6(h)); `git grep --cached -n -E '/home/[A-Za-z]'` → the two accepted lines only; message names the eleven rows. **Signature data file committed — closed** on that commit, citing §4 (the hash goes in the timetable tick, §7 item 6).

## 5. Future work: wolfSSL and mbedTLS, not LibreSSL (30 Sept, 08:46)

Your direction, recorded for the report's future-work paragraph and the tables doc v11. The libraries the target population (tables doc §4.1: terminal firmware, HSM middleware, legacy vendor binaries) actually ships are mbedTLS and wolfSSL, and transfer to an independent implementation is the generalization claim a reviewer wants — stronger than transfer across a fork, and the doc's ~30 h per library is honest about the cost. The generator was built for it: a new `[builds]` and `[linkage]` entry, fifteen programs written to spec rows against the new API, and a per-library `member_families` table (the rules match OpenSSL's object-file names) — config plus corpus, not a refactor (tables doc §9). Three things the paragraph should say, Claude's **[rec]**, all with (V) items still to verify: (i) the constant channel may behave differently — mbedTLS, as Claude recalls it, computes its AES tables at start-up unless `MBEDTLS_AES_ROM_TABLES` is defined, so on a default build the S-box lives in RAM and a byte scanner finds no AES table at all, while SHA-256's round constants are still static data; wolfSSL keeps its `Te`/`Td` tables as static `const` — if the mbedTLS half holds, it is a sharper version of the `no-asm` question (not "which byte order" but "is there a table in the file"); (ii) embedded is a second axis, not just a second library — ARM/Thumb-2, often `-Os`, often bare-metal images with no ELF header, no `.dynsym`, no known load address, which breaks two of the four channels and the `image_base` convention outright, so the paragraph should say "and ARM, and raw images"; (iii) in that population static linking is the only configuration — there is no dynamic loader on a Cortex-M — so the regime this project targets (static, stripped, optimized) is the *default* for the libraries you would go to next; that sentence belongs in the motivation, not only in future work.

## 6. Corrections

- **28–29 Sept log, resume line — "today's five are not [pushed]".** They were: `origin/master` was at `4e6fefe` ("docs: 28–29 Sept progress log") when this sitting began, on top of `eb09702`, `dd25b3f`, `1645200`, `264fd62`. The log could not know its own hash; the hand-off line should have said "to be pushed after this commit". Same shape as that log's §6 last item.
- **28–29 Sept log §3 AES row, and spec §3.15 last sentence** — "the C implementation (`aes_core`, `aes_cbc`, `aes_ecb`, `aes_misc`) … exists only in the `no-asm` tree" / "`aes_core.o`, `aes_cbc.o` and the other C implementations". Only `aes_core.o` and `aes_cbc.o` are linked from the `no-asm` tree (§2, `comm -3`); `aes_ecb.o` and `aes_misc.o` are in the archive, unreferenced. Spec fix in §7 item 7.
- **`sudo apt install xxd` invoked 30 Sept 13:14, against footnote 2.** Reflex on `xxd: command not found`. It failed at the fetch step (`404 Not Found` for `xxd_9.2.0524-1_amd64.deb`); nothing was unpacked or configured, the package state is unchanged, and `apt update` was *not* run to repair the 404 — `od` replaced `xxd` for every dump. `apt-mark showhold` to be re-run and pasted with the next log entry (expected: six holds) — §7 item 2.
- **Claude, this chat — `tomllib` and multi-line inline tables.** Claude's first review pass said the multi-line-inline-table draft "parses fine as TOML"; TOML 1.0 forbids a newline inside `{ … }` and `tomllib` refused it (§4.5). The relaxation is TOML 1.1, which `tomllib` does not implement.
- **Claude, this chat — the SHA-256 pre-registration.** "2 of 3 `K256` tables" counted `nm` symbols and assumed one hit each; the measured 5 is three tables with two in a doubled-group layout and one `.L`-labelled table `nm` never showed (§4.4). The row's note carried the "2 of 3" text through two drafts before the grid replaced it.
- **Claude, this chat — the `DES_SPtrans` source.** A review pass flagged the row's `source = "1 Sept log §4 (Q1)"` as wrong ("Q1 was the AES question"); `git log` showed all nine anchors arrived in `a19f394` on 1 Sept, so the row was right as written. Withdrawn before it reached the file.
- **Claude, this chat — the `_EC_X9_62_PRIME_256V1` header.** Claude read the struct's first word `0x196` = 406 as "NID 406 (`prime256v1`)". 406 is `NID_X9_62_prime_field` — the struct's `field_type`; `prime256v1` is NID 415 and is not in the struct. The parameter reading (seed 20, `p a b x y n` at the stated offsets) is unaffected.
- **Claude, this chat — the single-copy `K256` offset.** Said in chat to be "224 bytes in front of the third" (`0x495da0`); 4808320 − 4807968 = 352, so `0x495d20`. §4.4 has the correct value.
- **Claude, this chat — minor.** Pre-registered the probe's AES count "may land near 34"; it is 26 (§2). Said `Te0` would be findable by `nm` "if local symbols survive" after a first empty `grep`; a second run of the same command found `Te0` and `Td0` — the first result was not reproduced and is most likely a mistyped path.

## 7. Next

1. **Window 4: the rule-set run** — findcrypt-yara and kionactf against `aes_b1_stripped`, `aes_b2_stripped`, `test/negative_nocrypto/negative_nocrypto` (pre-registered: `CRC32_table` and `CRC32_poly_Constant` only), *and* the six static rows of `sha256_digest` (C3, C4, C7, C8, C11, C12 — all on disk; pre-registered: identical hits, decision 10's confirmation). First: `which yara`, `python3 -c "import yara"`; a `pip` install into the existing venv is not `apt`, but say so in the log. kionactf README and rule files reviewed in the same sitting; FLIRT-critique note.
2. **`apt-mark showhold`** re-run and pasted (six holds) — closes the §6 `apt` entry.
3. **Window 4, remaining:** the `-DOPENSSL_AES_CONST_TIME` probe or its declination; the instructor answer or the escalation note; the CCC/NSF skim. Friday 3 Oct is the hard limit; the 240-row sweep (Window 5) is unblocked by §1.
4. **Window 3, remaining:** QED cryptolib JSON lookup; ML-QED-Lite skim; Näther; Hasan. None gates the freeze (slack rule).
5. **Push**: `detector/signatures.toml`, this log, and the edits in items 6–8.
6. **Timetable** — done, `7b57f0f` (7 lines): header date; tick 15/15 (§1), signature file (§4, with the commit hash), decision 10 (§3), decision 11 (§3); Window 7 "findcrypt runs complete on its planned static rows" gains "(all six static rows, decision 10)"; Window 8 future-work box gains "embedded libraries (mbedTLS, wolfSSL) and the ARM / raw-image axis as the next slice; LibreSSL dropped (decision 11)". 52 → 48 open.
7. **Spec §3.15**: "expected to show the same 852" → measured, fourteen programs, one header (§1); the last sentence → "`aes_core.o` and `aes_cbc.o` in place of the asm objects; 822 members, 43 asm-only out and 13 C-only in" (§2); the ECC-P256 approximation note gains the `no-asm` case (no P-256-specific member at all).
8. **Tables doc v11**: Table 1 findcrypt coverage → all six static rows, the C11/C12 `—` removed, the "alternative before freeze" paragraph closed; Table 3a "C3/C4/C7/C8 only" → "all static rows"; Table 3b findcrypt column complete; §1 "cheap generalization probe" paragraph superseded (decision 11) and §4.1's future-work paragraph pointed at mbedTLS/wolfSSL per §5; §9 schema bullet for `detector/signatures.toml` as the detector's lookup data (vocabulary assert); §10 items 2 and 4 closed, v11 row. Also carries the 28–29 Sept log's §7 item 4 (`linked_not_reachable` list shape).
9. **Optional, no box:** `scan_sigs.py --objects` over an extracted archive in `~/cs6727-scratch/` to name the `.o` files behind the four forward-S-box copies and the five `K256` hits; an `ecp_nistz256_precomputed` row (asm-only P-256) if a second P-256 form is wanted; `"confirmed 30 Sept"` on the DH, S-box and order-fragment rows could cite §4.3 the way the `P-256 b` row does.
10. Carried unchanged: 27–28 Sept §7 items 4, 5, 7.

## 8. Files on disk at hand-off

| Path | State |
|---|---|
| `detector/signatures.toml` | `eaabe75`, `100644`; 11 rows; §4 |
| `docs/CS6727_Progress_Log_2026-09-30.md` | this file |
| `corpus/generator.toml`, `corpus/generator.py` | unchanged, `264fd62` / `1645200` |
| `corpus/programs/CS6727_Program_Sources_Spec.md` | `dd25b3f`; §3.15 edits pending (§7 item 7) |
| `docs/CS6727_Timetable.md` | `7b57f0f`; 48 open |
| `docs/CS6727_QuantumReadiness_Empty_Results_Tables.md` | v10; v11 pending (§7 item 8) |
| `corpus/bin/3.5.8-O0/`, `3.5.8-O2/` | + 45 (`c1c8`) + 5 (`probes` dev twins) binaries, maps and logs; the 28 Sept `sha256_digest`/negative C1/C7/C8 and the five dev C3 rows overwritten; ignored |
| `corpus/bin/3.5.8-O0-noasm/` | new; the 5 probe binaries, maps, `.lnr.log`s; ignored |
| `test/c1c8.jsonl` (45), `test/probes.jsonl` (10) | scratch manifests; ignored |
| `test/members_noasm_c3.txt` | the 822; ignored |
| `test/sig_grid.py` | the grid script; ignored |
| `corpus/lib/openssl-*/` | five frozen trees; hashes verified on every run (`3.5.8-O0-noasm` for the first time by the generator) |
| `apt-mark showhold` | six holds expected; one failed `apt install` (§6), to re-check |

## 9. Commit list for this hand-off

- `eaabe75` — `detector: signatures.toml — 11 constant-scan rows (AES ×5, SHA-2 ×2, P-256 ×2, DES/TDEA, DH), both AES byte orders, found_in from the six-binary grid` (first made as `73bac25` with a short message and amended before any push; `73bac25` is not an ancestor of anything)
- `docs: 29–30 Sept progress log` (this file)
- `7b57f0f` — `docs: CS6727_Timetable.md` (7 lines: header date; the four ticks — 15/15, signature file, decisions 10 and 11; the Window 7 findcrypt note; the Window 8 future-work note)
- `corpus: programs/CS6727_Program_Sources_Spec.md — §3.15 measured on fourteen programs; no-asm 822; aes_core/aes_cbc only` (§7 item 7)
- `docs: tables doc v11 — decisions 10 and 11; findcrypt all six static rows; future work mbedTLS/wolfSSL` (§7 item 8)

Before each: `git status --short` before and after staging; `git grep --cached -n -E '/home/[A-Za-z]'` — the two accepted lines only; `git ls-files -s <file>` → `100644`.
