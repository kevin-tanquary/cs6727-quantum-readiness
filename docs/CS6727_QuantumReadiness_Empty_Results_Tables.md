# CS 6727 — Quantum Readiness: Empty Results Tables

**Version 21 - 31 October 2026.** The detector is frozen and the QED baseline's run conditions are settled. (1) **QED column defined** (Table 1 note): QED has no mode; its three phases are a pipeline, and "normal" and "conservative" are two readings of one run — an import of a crypto API (phase 2) and a call-graph path from `main` to one (phase 3). Table 1's QED cell is phase 3, the paper's method; the phase-2 figure is given beside it. (2) **QED's library resolution** (§6, Table 7 note): angr loads the binary alone; phase 1 resolves `NEEDED` through `ldd`, which follows `LD_LIBRARY_PATH`, so every QED run is pinned to the row's build path and the resolved library path from QED's own report is the row's metadata; the C1/C5 cells equal Table 1's unless the two versions' export lists differ in an imported name, which the analysis script checks. (3) **Detector frozen** (§6): the marker exists; the harness admits the held-out rows. (4) **Chain prints reproducible** (Table 4 note): the walk visits callees in address order, so a quoted chain is the same on every run. No table cell, corpus, manifest or contract-shape change. Supersedes v20 in §§6, 7 (Table 1, Table 4 and Table 7 notes), 9 and 10.

**Version 20 - 30 October 2026.** The development sweep is run and the harness has its two modes. (1) **Harness modes and the cache** (§5.1, §9): `fresh` imports, analyses with the level's FIDB attached and writes the `Analyzed` mark; `extract` opens the cached project and runs the channels only, after four asserts on the cache; `tool_version`'s dirty check excludes the results file, so a sweep written in batches carries one version; resume is three steps. (2) **LTO callees** (Table 4 note, §9): under LTO the public API call is often inlined and `main` calls the layer beneath it or a specialised copy, so the `[[api_operations]]` rows name those functions too and tolerate the LTO suffix — without them six LTO programs routed nothing and two dropped their own entries. (3) **Fourth query-switch shape** (Table 4 note): a compare tree ending in a conditional move; the operation is the immediate of the compare above the `lea`. (4) **Twin assert on host classes** (Table 4 note): a stripped LTO row's host may be a placeholder where the LTO FIDB holds no fingerprint for that program's build of the function; the assert compares `main` against every other host as one class, which is all the scoring rule distinguishes. (5) **Findings recorded** (Table 4 and 8 notes): the LTO FIDB carries the C-runtime start-up bodies and marks them on every LTO row, mapping to no family; the RSAZ helpers give RSA `reachable_dispatch:DH` on the DH programs; the host list measured over the split; `peak_rss_mb` is a process high-water mark. No table cell, corpus, manifest or contract-shape change. Supersedes v19 in §§5.1, 7 (Table 4 and Table 8 notes), 9 and 10.

**Version 19 - 29 October 2026.** Two rulings revised on the first optimised static rows through the finished channel, and the `no-asm` probe rows run. (1) **Seeds rule relaxed** (Table 4 note): a request is a string an instruction in `main` references — `main` among its hosts, not its only host. From `-O1` up the compiler emits literals as mergeable strings and the linker folds the program's copy with the library's identical ones, on `-O2` as on LTO, so under the first form no optimised static row seeded; a library-only string still never seeds. (2) **Third query-switch shape** (Table 4 note): at `-O2` and LTO the provider's query function is a dense switch through a position-independent jump table, and a table's operation is the index of the slot that lands on its `lea`; without it every optimised table read *unknown* and routing kept every entry. (3) **Limits refined** (Table 4 note): a request's own literal that follows non-string data is not counted among its strings, with no entry lost; a cipher's core sits behind the hardware-dispatch pointers inside *D′*, so a cipher's tables read `blocked_indirect` and the family is carried by `reachable:main`, while a digest's constants earn the fourth label; every provider implementation reaches the DRBG, which names its cipher, so an AES `reachable_dispatch:<another family's request>` is the expected incidental on most static rows. No table cell, corpus, manifest or contract-shape change. Supersedes v18 in §7 (Table 4 note) and §10.

**Version 18 - 27 October 2026.** Dispatch resolution and operation routing are built (19–27 Oct logs); the reachability signal gains a fourth value. (1) **`reachable_dispatch` defined** (Table 4 note): the walk from `main` stops at the provider's indirect calls, but their target is data the program itself selects — the request string names an algorithm entry in the library's own tables, the entry names a dispatch table, the dispatch table names the implementation — so the channel performs that lookup on the file and starts a second walk *D′(request)* from the implementation's functions; evidence hosted in *D′* and not in *D* is `reachable_dispatch`. Routing keeps only the entries whose table serves an operation the program's own API calls ask for, read from the provider's query switch and from `main`'s callees through the library profile. (2) **Evidence spelling** (§9): `reachability:reachable_dispatch:<request>`, once per request whose implementation hosts the claim's evidence — the request is named so a scorer can tell a family reached through its own request from one reached through another family's. (3) **Seeds rule and limits stated** (Table 4 note): the requests are the strings `main` alone references; requests built at run time are never found; the implementation's own indirect calls remain a counted gap; a second name-keyed hop inside the library is not taken; routing off keeps every entry; resolution reads the file's data, never Ghidra's reference records, so the stripped/unstripped invariant extends to the fourth label; LTO's literal merging defeats the seeds rule as written. (4) **Scoring rule** (Table 3b note, Table 4 note): a family is the program's on a static row when its claim carries `reachable:main` or `reachable_dispatch:<one of its own request names>`; `reachable:<library host>` is separated by the host tally. (5) §9 library-profile paragraph gains `[[api_operations]]`; Table 5's ECDSA-vs-ECDH role comes from the routing operation. No table cell, corpus, manifest or contract-shape change. Supersedes v17 in §§2.2, 7 (Tables 3b, 4 and 5 notes), 9 and 10.

**Version 17 - 17 October 2026.** The reachability channel is built (15–17 Oct log); the fourth signal is defined. (1) **Reachability defined** (Table 4 note): `main` is found from the ELF entry point rebased by `shift`; a lower bound *D* is walked over direct calls; every evidence address is resolved to the functions whose instructions use it; three values per address — `reachable`, `blocked_indirect`, `not_reachable` — a lower bound, a gap and an absence, the gap never folded into the others. (2) **`reachability:` evidence spelling** (§9): `reachability:reachable:<host>` once per host that earned it, `main` spelled literally; the other two bare. (3) **Limits stated** (Table 4 note): constants reached only through a data pointer are unhosted; a mid-table hit is credited to its nearest referencer; the library's initialisation and name-keyed dispatch give true `reachable` entries on every static row, which the row records with their host and the Window 7 scoring rule separates from `reachable:main`; LTO merges string literals across program and library. (4) §2.2 and Table 3b name the signal as the incidental mechanism. No table cell, corpus, manifest or contract-shape change. Supersedes v16 in §§2.2, 7 (Tables 3b and 4 notes), 9 and 10.

**Version 16 - 15 October 2026.** The banner channel is built (14–15 Oct log); its meaning is redefined. (1) **`banner:` redefined** (§9): the evidence is an algorithm-request name the program's own code carries (`banner:RSA`, `banner:SHA2-256`), not a library version string — no static corpus image carries `OpenSSL <version>` text, and the request names are the first evidence the detector has on a dynamic row. (2) **Table 4 row relabelled** "Identifying strings (program request names)", with the channel's rules and limits in the Table 4 note. (3) §4.1 names the embedded limit; §9 library-profile paragraph carries the `[[banners]]` rows. No table cell, corpus, manifest or contract-shape change. Supersedes v15 in §§4.1, 7 (Table 4), 9 and 10.

**Version 15 - 13 October 2026.** One correction to the `fidb` bullet of §9: the record string is written by the Function ID analyzer into the matched function's plate comment, space-separated, not into the bookmark. No table cell, corpus, manifest or contract change. Supersedes v14 in §9 and §10.

**Version 14 - 7 October 2026.** The FID channel's harness side is built and its name map measured (7 Oct log); one results-contract change. (1) **`fidb` added to the results row:** the record string of the FIDB the row was scored against — `openssl:3.5.8:fidsrc:<level>`, `level` from the row's `lib_opt`, probe rows `O2` (the v12 ruling) — written by the harness beside `tool_version` on every row, dynamic rows included. The v12 Table 4 note's "the probe row states which FIDB it was scored against" is this field; so is Table 7's reading of the held-out C7/C8 cells, which carry `…:O2` because no 3.3.1 FIDB exists. (2) **FID evidence rules recorded** (Table 4 note): the FID row counts Function ID *bookmarks*, never symbol-table names, on stripped and unstripped rows alike (`Always Apply FID Labels` on; default-vs-set measured once on C3 before the first committed row); a hash matching names in more than one family is dropped; names translate to families through `detector/profile.toml`, the library profile §9 already named, measured against the three FIDBs' own name universes; the LTO FIDB's five surviving generic-program entry points are excluded by name so a C11/C12 `main` can never be recognized as itself. No table cell, corpus or manifest change. Supersedes v13 in §7 (Table 4 note), §9 and §10.

**Version 13 - 5 October 2026.** Two results-contract rulings taken with the first detector channel (constants; 5 Oct log). (1) **`confidence` dropped** from the §9 results contract: the example carried `"confidence": 0.8` and nothing in this document defined, computed or scored it, so it would have been a constant column in every row of `results.jsonl`; the harness records claims, never verdicts, and any weighting Table 4 ever wants is an analysis-script rule over `signals`. A claim is three keys — `family`, `params`, `signals`. Dropped before the first row reached `results/results.jsonl`. (2) **`signals` spelling fixed:** an entry is `<channel>:<evidence>` with the prefix set `constants`, `function_id`, `banner`, `reachability`, so Table 4 groups on the prefix and the evidence — a `signatures.toml` row name, a matched function name — survives for the writeup. No table cell, corpus or manifest change. Supersedes v12 in §9 and §10.

**Version 12 - 2 October 2026.** The corpus is frozen (Window 5, 1 Oct freeze log) and the first Window 6 ruling is taken (1–2 Oct sitting). (1) **Freeze facts recorded:** `corpus/manifest.jsonl` 245 rows (240 + 5) and `corpus/SHA256SUMS` at `9144053`, `corpus/FREEZE.md` at `06d4c93`; the duplicate-hash set is **34 groups**, not the six negative pairs predicted — every held-out dynamic row (C1, C5) is byte-identical to its dev twin, because a dynamic binary records `NEEDED libcrypto.so.3` and never a version (§5, §6, Table 7); 3.3.1 links **790** members at C7 beside 3.5.8's 852 (§9); the §9 example row is the writer's actual shape (`strip_of`, `providers`, `source_sha256`, `build_command` in; `target`, `build_flags`, `path` out). (2) **FID channel design ruled:** one FIDB per 3.5 optimization level (-O0, -O2, LTO), each scored against its own level; the LTO FIDB is built from an unstripped generic program linked static at LTO outside the corpus, because the slim archive holds no machine code; based upon the nature of LTO optimization, LTO is anticipated to expose a limitation in the function-fingerprinting signal, which is a finding of the project, not a defect of the design (Table 4 note, §3.3). (3) **Probe rows:** two rows inside Table 4 — constant scan, and FID against the -O2 FIDB — each paired with the dev C3 twins; no Table 4a (§3.3, §7, §8). (4) **Held-out don't-look mechanism:** the harness refuses every `split == heldout` row until the detector-freeze marker exists, keyed on `binary_id` and never on content hash (§5.1, §6). (5) **Scope:** no instructor answer by the freeze; single-library stands under the escalation clause (§1). No corpus change — none is possible from here (timetable footnote 3). Supersedes v11 in §§1, 3.3, 5, 5.1, 6, 7 (Tables 4 and 7), 8, 9 and 10.

**Version 11 - 1 October 2026.** Two decisions ruled on Kali evidence and the baseline rule sets measured (Windows 3–4; 29–30 Sept and 1 Oct progress logs). (1) **Decision 10:** findcrypt-yara runs on **all six** static rows — the C3/C4 ↔ C11/C12 swap is moot. The C3, C7 and C11 images of every OpenSSL-calling program link the identical 852 archive members (29–30 Sept log §1), so a byte scanner's output can differ across them only if LTO drops a table; confirmed 1 Oct on the six `sha256_digest` rows for the constant rules. Tables 1, 3a and 3b lose their C11/C12 findcrypt dashes. (2) **Decision 11:** the LibreSSL probe is **out**; the §1 paragraph is superseded and future work points at mbedTLS and wolfSSL with the ARM / raw-image axis (§4.1). (3) **The rule-set run** (findcrypt-yara `044644b`, kionactf `1b1c7bf`, 1 Oct log): neither baseline carries the perlasm `Te` byte order (§3.3); findcrypt is symbol-sensitive through its string rules, so Table 1's "stripped and unstripped identical" expectation is qualified to the constant rules; instance counts move with optimization level and stripping, so Table 3b scores rule presence per family, not counts; the negative draws `CRC32_poly_Constant` from findcrypt and `rc4_ksa` from kionactf, both out of vocabulary (Table 3a). (4) **§9:** `linked_not_reachable` recorded as written (writer rule 14), rules 13–14 added, `detector/signatures.toml` recorded as the detector's lookup data (`eaabe75`, `b672d88`). §10 open items 2 and 4 closed. No corpus-count or schema-consumer change. Supersedes v10 in §§1, 3.3, 4.1, 7 (Tables 1, 3a, 3b), 8, 9 and 10.

**Version 10 - 21 September 2026.** First program source written and run (Window 3): `corpus/programs/des_ecb.c` passes against the frozen `3.5.8-O2` tree (T). Two consequences recorded. (1) Linkage shape ruled: "static" means `libcrypto.a` linked into the image with libc left dynamic — the step 4B shape, a PIE `DYN` at linked base 0, which is what `image_base = 0x100000` was measured on; `-static` would force a non-PIE `ET_EXEC` at `0x400000` and break the single `image_base` constant. `[linkage.static]` in `corpus/generator.toml` changed accordingly (`5a81c82`). (2) Programs are hand-written to a per-program input/output specification, `corpus/programs/CS6727_Program_Sources_Spec.md` (`f89f05a`), not ported from OpenSSL's demos; each program self-verifies (known-answer test and/or round-trip; negative verify on every signature program) and prints one line, `<name> PASS <params read back>`, so the functional check is exit 0 plus an exact stdout match, and the printed parameters are compared with the program's config entry — writer rule 12. No table cell, corpus-count or schema-consumer change. Supersedes v9 only in §§3.2, 4, 4.2 (Table 6 note), 9 and 10; see the 21 Sept progress log.

**Version 9 - 18 September 2026 (third edit).** Generator config table written and committed as `corpus/generator.toml` (Window 3). Two denominator corrections: §4 "Thin rows" and Table 2's `d` column read RSA 5 / ECC 4, which were the §4 *Pairs* column summed per family rather than a count of programs; correct values 3 / 3, and the doc's own 19-pair total only holds with those. Table 5: TDEA row marked single-valued (one program, 3-key); RSA row carries one 3072-bit program so that "always answer 2048" cannot score 100 %. §9: `binary_id` format fixed at `{library_build_id}__{program}__{config}`; `role` vocabulary fixed; ground-truth parameter values and `mode` recorded; the manifest writer's eleven rules listed; the config-file bullet names the file. No table cell, schema-consumer, or corpus change beyond the corrected denominators. Supersedes v8 only in §§4, 7 (Tables 2 and 5), 9 and 10; see the 18 Sept progress log §11.

**Version 8 - 18 September 2026 (second edit).** `no-asm` probe subset settled (Window 3): five programs named (`aes128_cbc`, `aes256_gcm`, `rsa_keygen`, `rsa_sign_pss`, `tdes_cbc`), unstripped (`config: C3`), carried in `manifest.jsonl` under `probe: true` — no separate probe manifest; per-family pre-registered result recorded, including that constant rules are silent on RSA on every build; probe row read against the dev-split C3 rows of the same five programs. No table or corpus change. Supersedes v7 only in §§3.3, 5, 5.1, 7 (Table 4 note), 9 and 10; see the 18 Sept progress log §10.

**Version 7 - 18 September 2026.** Static-PIE decision taken: keep PIE; `image_base` added to the §9 manifest schema. `config` label added to §9 as an explicit generator-written field (held-out C1 cannot be derived from `lib_opt`). No table or corpus change. Supersedes v6 only in §9 and §10; see the 18 Sept progress log §1.

**Version 6 - 17 September 2026.** §4.1 future-work paragraph superseded by the Kestrel read (arXiv 2608.25122; 17 Sept log). No table, schema, or corpus change. Supersedes v5 only in §4.1; see §10.

**Version 5 — 15 September 2026.** Decision 9 resolved (`no-asm` is a subset probe, not an axis); five library builds frozen; Table 6 complete in both columns; §9 schema aligned with the Window 3 manifest fields. Edits confined to §§3.1, 3.3, 4.2, 5, 6, 7 (Table 4 note), 8, 9, 10; see §10 v5 and the 1, 14 and 15 Sept progress logs. Supersedes v4.

**Version 4 — 27 August 2026.** Project renamed **Quantum Readiness** (formerly Project B). Single crypto library; PQC detection out of scope. Supersedes v1–v3 (same date) throughout; see §10 for the decision log.

Written *before* the corpus generator, per the guardrail carried over from the Project A plan (24 Aug handoff §6.4).

**Purpose.** Every dimension in the corpus must map to a cell in a table below. A dimension with no cell is scope creep and gets cut. A cell with no dimension feeding it is a table that cannot be filled and gets cut. This document is the contract the generator is written against.

**Two-file architecture.** Every table below is a `groupby` over two JSONL files: `manifest.jsonl` (one row per binary, written by the generator) and `results.jsonl` (one row per tool-run, written by the harness). No table is ever hand-maintained. The harness records only what happened; the analysis script decides what counts as correct.

---

## 1. Scope

**One library: OpenSSL.** Two versions:

| Version | Role | Coverage |
|---|---|---|
| **3.5 LTS** | Primary target | Full corpus, all 12 configurations |
| **3.3.1** | Held-out + QED comparability | 4 configurations only (§5) |

3.5 LTS is the right primary target: supported to April 2030, first LTS with full PQC (ML-KEM, ML-DSA, SLH-DSA), and what real payment-estate migrations will actually land on. **Not 4.0** — non-LTS, supported only to May 2027, removes the engine API and several deprecated interfaces, and detects crypto in a version nobody is running.

3.3.1 matches QED's synthetic dataset, so the baseline row is like-for-like. The version axis is justified on its own terms: Function ID databases are hashes of specific compiled function bodies and are therefore version-specific by construction, which makes library version the axis most likely to be overfit.

*Qualified 1 Oct (v12): on the dynamic rows "like-for-like" means the same file — held-out C1/C5 are byte-identical to dev C1/C5, because a dynamic binary records no library version (§5, §6) — so that comparison is against whichever `libcrypto.so.3` the analysis resolves, not against anything in the binary. The version axis is carried by the static rows, C7/C8 (Table 7).*

**Out of scope, named as future work:** mbedTLS, wolfSSL, BoringSSL, Go stdlib, Rust, self-implemented crypto, **PQC detection** (§4.1).

**What the tool answers.** *Which quantum-vulnerable crypto does this binary contain, and what would need migrating.* It does not assess whether migration has already occurred.

**"Quantum readiness" is the correct term for this, and it is a term of art.** The joint CISA/NSA/NIST factsheet *Quantum-Readiness: Migration to Post-Quantum Cryptography* (Aug 2023) defines the readiness activity as preparing a cryptographic inventory and assessing reliance on quantum-vulnerable cryptography in systems and assets, then feeding that inventory into risk assessment. Detecting vulnerable crypto **is** the readiness assessment; PQC detection is not required for the name to be accurate.

**Precision on the claim sentence.** "Assess the quantum readiness of a binary" slightly overreaches — readiness-of-a-thing implies a yes/no that would require PQC knowledge. Use: *supports quantum-readiness assessment by inventorying quantum-vulnerable cryptography in binaries that existing tools cannot process.*

**The limitation to write into the proposal rather than wait to be asked about:** this is a single-library proof of concept. The contribution is the *regime* — static, stripped, optimized — not breadth across libraries. State it plainly; a reviewer will notice either way, and it is only a problem if the proposal overclaims.

*Scope ruled 1 Oct (v12): no instructor answer by the freeze; single-library stands under the escalation clause, the escalation being the 1 Oct freeze log §0. A second library (§4.1) is attempted only if the project runs ahead of schedule. The four detector channels are library-agnostic; the data each reads — `signatures.toml` rows, `member_families`, the banner regex, the FIDBs — is per-library, which is why a second library is config plus corpus (§4.1). Nothing in detector logic hardcodes OpenSSL: a Window 6 watch item.*

**Cheap generalization probe, if time allows.** LibreSSL is an OpenSSL fork, so the corpus programs largely compile unchanged and even the Function ID databases will partially match. Roughly four hours rather than the ~30 an independent library costs. Weaker claim (transfer across a fork, not across an independent implementation) but an excellent cost-to-evidence ratio, and *how much of an OpenSSL FID database survives the fork* is itself an unpublished number.

*Superseded 30 Sept (decision 11; v11): **out**, no probe of any kind. The four-hour estimate assumed the corpus programs compile against LibreSSL; the programs as written 21–26 Sept use the OpenSSL 3 provider-era API throughout (`OSSL_PARAM`, `EVP_PKEY_CTX_new_from_name`, `EVP_MAC_*`, `EVP_DigestSignInit_ex`, `OSSL_PROVIDER_load`), which LibreSSL does not implement (recollection, not verified; the ruling does not rest on it), so "in" meant at least one program rewritten to the 1.1-style API with its own spec row, PASS line and mutation set, plus a generator change (rule 4 and the `probes` array know one kind of probe) — against the 3 Oct freeze limit and timetable footnote 3. The archive-only middle option (build `libcrypto.a`, scan the members in Window 7, no program and no row) was declined on the same calendar. Future work points at independent implementations instead (§4.1); the single-library limitation above is already stated and nothing in the tables is left with a hole. 29–30 Sept log §3, §5.*

---

## 2. Unit of measurement

The scoring unit is the **(binary, algorithm) pair**, not the binary.

Ground truth is the set of algorithm families the program actually invokes. Truth is a **set**, not a multiset: SHA-256 called from four places is one pair.

### 2.1 Hash contamination is real and must be recorded

**A trap that will silently corrupt scoring if missed.** RSA-PSS signing calls SHA-256 internally. So does OAEP encryption. So does ECDSA. If the manifest records `truth: ["RSA"]` for `rsa_sign_pss` and the detector correctly reports SHA-256, that correct detection is scored as a **false positive**.

Ground truth must record everything the program actually invokes, including hashes pulled in by padding schemes and signature constructions. This is realistic — real binaries look like this — but it means the SHA-2 row carries a much larger denominator than the others, and Table 2 must show per-row denominators rather than assume they match.

### 2.2 Three detection outcomes, not two

Static linking creates a category that does not exist in QED's dynamic-only world:

| Outcome | Definition | Scored as |
|---|---|---|
| **True positive** | Tool names an algorithm in the reachable-truth set | TP |
| **Incidental** | Tool names an algorithm whose code is linked into the image but never reachable from `main` | Reported separately (Table 3b) — **not** a false positive |
| **False positive** | Tool names an algorithm whose code is not in the image at all | FP |

Requires a per-binary `linked_not_reachable` annotation, obtained at build time from a linker map (`-Wl,-Map=...`) or `nm` over the static image. Roughly fifteen lines in the generator, and impossible to retrofit after the freeze.

This is also a contribution in its own right: nobody has measured how much crypto noise static linking injects into a CBOM.

*The detector's side of this outcome is the reachability signal (v17, v18; Table 4 note): on a static row a claim whose evidence `main` reaches directly, or through the implementation its own request string resolves to (`reachable:main`, `reachable_dispatch:<its own request>`), is the program's algorithm; a claim whose evidence is reachable only behind an indirect call the file does not resolve, only through another family's request, or only through the library's own initialisation, is the incidental case. The linker-map annotation remains the ground truth the signal is scored against; the Window 7 scoring rule states once how the two meet.*

### 2.3 Matching granularity

- **Tables 1–4** score at **algorithm-family** level: RSA, ECC, DH, AES, SHA-2, DES-family.
- **Parameters** — RSA modulus size, curve identity, AES key length, TDEA keying option — are scored **only** in Table 5, and only over pairs already counted TP in Table 1. Keeping them out of the headline table is what makes the best-effort declaration credible.
- A detection naming only "asymmetric crypto present" without the family scores as a **miss**. The CBOM requires a named algorithm.

### 2.4 The ECDSA/ECDH aliasing rule

ECDSA and ECDH share curve arithmetic and curve constants. A constant scanner that finds P-256 parameters **cannot** distinguish them, and neither can findcrypt-yara.

**Rule:** both map to the scoring family `ECC-<curve>`. Tables 1–4 score at that level; the ECDSA-vs-ECDH disambiguation attempt is scored in Table 5. This is an accurate statement of what constant evidence supports, and it makes the disambiguation an explicit contribution rather than an assumed capability.

### 2.5 What needs no table

The CBOM emits a migration status per algorithm (broken by Shor / weakened by Grover / already deprecated / no action). Given a correct algorithm and parameters, status is a deterministic lookup. Measuring it would be measuring a dictionary. One sentence in the paper, no table.

---

## 3. Build configurations

### 3.1 The optimization axis applies to the library build

The optimization level that affects detectability is the one **OpenSSL** was compiled with, not the test program. A test program at `-O0` linked against an `-O2` libcrypto still contains `-O2` crypto code.

Consequence: OpenSSL 3.5 is built **once per optimization level** — 3 builds, each yielding both `.a` and `.so`. Plus 3.3.1 at `-O2` only, plus the 3.5 `no-asm` -O0 probe build (§3.3). **5 library builds total** — *frozen 14 Sept 2026 via `corpus/build_openssl.sh` as `3.5.8-O0`, `3.5.8-O2`, `3.5.8-LTO`, `3.3.1-O2`, `3.5.8-O0-noasm`; one provenance block each in `corpus/lib-provenance.txt` (14 Sept log §1). Never rebuilt in place.*

**Verify you got the build you asked for.** OpenSSL's Perl `Configure` appends its own optimization flags; setting `CFLAGS` does not reliably override them.

### 3.2 Configuration labels

{`-O0`, `-O2`, `-O2 -flto`} × {dynamic, static} × {unstripped, stripped} = **12 configurations**.

| ID | Opt | Linkage | Symbols |
|---|---|---|---|
| C1 | -O0 | dynamic | unstripped |
| C2 | -O0 | dynamic | stripped |
| C3 | -O0 | static | unstripped |
| C4 | -O0 | static | stripped |
| C5 | -O2 | dynamic | unstripped |
| C6 | -O2 | dynamic | stripped |
| C7 | -O2 | static | unstripped |
| C8 | -O2 | static | stripped |
| C9 | LTO | dynamic | unstripped |
| C10 | LTO | dynamic | stripped |
| C11 | LTO | static | unstripped |
| C12 | LTO | static | stripped |

`-O1` and `-O3` are **deliberately excluded** — they sit inside the `-O0`→`-O2`→LTO span and add 8 configurations for little discriminating power. Add back only if ahead in October.

Stripping is post-hoc (`strip` a copy), so it doubles cells at near-zero build cost. Static/dynamic requires separate links.

***"Static" throughout means `libcrypto.a` linked into the image with libc left dynamic*** *(ruled 21 Sept; v10) — the step 4B shape (`aes_b1`, `aes_331`): a PIE `DYN` at linked base 0, which is what `image_base = 0x100000` was measured on (§9). `-static` is not used: on the PIE-default toolchain it forces a non-PIE `ET_EXEC` at `0x400000`, so the single `image_base` constant would fail on every static row (writer rule 10), and every (T) result to date — Q1's attribution and maps, Table 6's 3.3.1 column, the §5.1 timings — was taken on the 4B shape. A static row therefore has a `.dynsym` of libc imports only and no `libcrypto.so` import, which is the regime QED cannot read; libc's own linkage is irrelevant to that claim. Fully static, if ever wanted, is `-static-pie` (stays `DYN`) and needs its own `image_base` measurement first. `corpus/generator.toml` `[linkage.static]` changed to match (`5a81c82`).*

**The static/dynamic and stripped/unstripped axes are not optional.** They *are* the thesis. QED works on dynamic unstripped binaries; the entire claim is that this work operates outside that. Both sides of both axes must exist or the claim cannot be made. The optimization axis is the genuinely open research question — nobody has published how badly function fingerprinting degrades from `-O0` to `-O2`.

### 3.3 `no-asm` — resolved 14 Sept 2026 as a subset probe, not an axis (decision 9)

**The v4 premise was wrong.** Step 4B Q1 (1 Sept log §4, T) showed that a stock asm build *does* carry the AES tables — perlasm layout in `aes-x86_64.o` (byte S-boxes both directions, Te words in `0xa56363c6` order) — and that `no-asm` does not remove them but changes their **form**: classic table-based C (`aes_core.c` line 692) with Te/Td words in C byte order and the inverse S-box as bytes. A genuinely table-free AES needs an explicit `-DOPENSSL_AES_CONST_TIME` build, which Configure never sets. So the "constant scanner finds nothing on a stock build" argument for a `no-asm` axis is withdrawn; a single-byte-order scanner sees exactly one of the two builds, and the signature data file therefore carries both orders (§9).

*Measured 1 Oct on the step 4B pair (`aes_b1`, asm; `aes_b2`, `no-asm`; v11): both baseline rule sets carry the C-order `Te0` (`A5 63 63 C6 …`) and the two S-boxes; kionactf also `Te1`–`Te3`, `Td0`–`Td3` and the 32-bit `rcon`. **Neither carries the perlasm order.** On a stock asm build findcrypt therefore sees AES only through the S-boxes, and kionactf through the S-boxes plus three instruction-pattern rules written against OpenSSL's own assembly (`AES_bytecode_openssl_x64`, `AES_openssl_vpaes_x64`, `AES_bytecode_AESNI_x64`); on the `no-asm` build the forward S-box rules are silent in both sets, because `aes_core.c` stores no forward box as bytes (29–30 Sept log §4.4). `detector/signatures.toml` is the only one of the three lists with all three forms (1 Oct log).*

**What `no-asm` still changes:** every FID function body, and every CRYPTOGAMS banner. Q4 (11 Sept log §1) then showed that FID cross-optimization survival is asm-only — 178 / 7.4 % in-scope for -O2 FIDB vs -O0 binary, all perlasm, C survival 0 %. A `no-asm` binary at -O0 therefore gives FID nothing to match against an -O2 FIDB, while constant-signature rules (own detector, findcrypt-yara, kionactf) look for tables present in C and assembly alike and should keep firing.

**Decision 9 (14 Sept log §4): in, as a subset probe.** One build (`3.5.8-O0-noasm`), ≤5 programs (AES and RSA fixtures first), static link only, program and library at -O0, `asm=false`; rows carried outside the 240 count and outside the held-out split (§5, §6); one analysis row placed with Table 4 or as Table 4a (§7). Not an `asm` column over 240 rows — that version would double the corpus for a FID column the Q4 numbers already predict. Why -O0: against the -O2 FIDB, a `no-asm` -O2 probe would match its own C functions trivially. Caveat for the per-level-FIDB design (Window 6): an asm -O0 FIDB would match most of the probe's C functions, so the probe's FID result is a claim about the unknown-build FIDB only; the row states which FIDB it was scored against. *Ruled 1–2 Oct (v12): the FID channel is one FIDB per 3.5 optimization level (Table 4 note); the probe is scored against the **-O2 FIDB** — the cross-level case this pre-registration was written for — and is reported as two rows inside Table 4, constant scan and FID, each paired with the dev C3 twins; no Table 4a. The rows exist to show the independence of the constant-table signal from the function-fingerprinting signal, nothing more.*

**Probe subset (settled 18 Sept, Window 3; v8).** Five programs, all five slots used: `aes128_cbc`, `aes256_gcm`, `rsa_keygen`, `rsa_sign_pss`, `tdes_cbc`. Every probe row is static, unstripped, program and library at -O0 against `3.5.8-O0-noasm`: `library_build_id: 3.5.8-O0-noasm`, `lib_opt: O0` (lookup), `prog_opt: O0`, `linkage: static`, `stripped: false`, `config: C3`, `asm: false`, `probe: true`, `split: dev`. Unstripped because neither channel under test reads symbols, so stripping adds nothing to the contrast, and keeping symbols lets a FID miss be named function by function. The rows live in `manifest.jsonl` under the `probe` flag; there is no separate probe manifest (§5, §9).

*Why these five.* `aes128_cbc` tests the byte-order fix end-to-end on a corpus binary rather than a throwaway probe; `aes256_gcm` gives AES d=2 and pulls a different asm object (`ghash-x86_64`) on the stock build; `rsa_keygen` is the clean FID row — RSA truth alone, no hash contamination; `rsa_sign_pss` puts one FID-dependent family and one constant-caught family in the same image and carries SHA-2 as `role: internal`; `tdes_cbc` is a third table-based family in the default provider, so the probe does not inherit `des_ecb`'s legacy-provider dependency. `composite_tls` is excluded because three families in one binary blur per-signal attribution in the one table where attribution is the point; `negative_nocrypto` because the false-positive question lives in Table 3a, which excludes probe rows. Per-family probe denominators: AES 2, RSA 2, SHA-2 1 (internal), TDEA 1.

*Pre-registered result, per family.* FID: no cross-opt matches on any of the four families. Constant rules: fire on AES, SHA-2 and TDEA; **silent on RSA, as on every build** — RSA has no tables, so that cell is not a probe-specific failure and must not be read as one. The probe row is read against the dev-split C3 rows of the same five programs (same programs, same opt, same linkage, same symbols; only `asm` differs), so it is a paired contrast rather than a standalone number.

---

## 4. Corpus programs

Organised by **detection problem**, not by algorithm name. Several algorithms that look distinct are the same detection problem — AES-128 and AES-256 share an S-box and differ only in key schedule length; the DES variants share tables and code. Program variety within a family is worth more than near-duplicate families, because varied call paths stress a fingerprinting detector in ways a key-length change does not.

| Program | Family | Truth set | Pairs |
|---|---|---|---|
| `rsa_sign_pss` | RSA | RSA, SHA-2 | 2 |
| `rsa_encrypt_oaep` | RSA | RSA, SHA-2 | 2 |
| `rsa_keygen` | RSA | RSA | 1 |
| `ecdsa_sign` | ECC | ECC-P256, SHA-2 | 2 |
| `ecdh_agree` | ECC | ECC-P256 | 1 |
| `dh_agree` | DH | DH | 1 |
| `dhparam_gen` | DH | DH | 1 |
| `aes128_cbc` | AES | AES | 1 |
| `aes256_gcm` | AES | AES | 1 |
| `sha256_digest` | SHA-2 | SHA-2 | 1 |
| `hmac_sha512` | SHA-2 | SHA-2 | 1 |
| `des_ecb` | DES-family | DES | 1 |
| `tdes_cbc` | DES-family | TDEA | 1 |
| `composite_tls` | mixed | ECC-P256, AES, SHA-2 | 3 |
| `negative_nocrypto` | — | (empty) | 0 |

**15 programs, 19 positive pairs per configuration.**

**The programs are hand-written to a per-program input/output specification** (v10; `corpus/programs/CS6727_Program_Sources_Spec.md`, `f89f05a`), not ported from OpenSSL's `demos/` as v4 planned and as QED did: the demos carry libctx/propq plumbing, error-handling boilerplate and command-line handling the corpus does not need, and fifteen files written to one five-step skeleton are easier to audit against the config. Every program embeds its inputs (no `argv`, stdin, files or environment); verifies its own operation — known-answer test where the output is deterministic, round-trip otherwise, plus one negative verify on every signature program; and prints exactly one line on success, `<name> PASS <param>=<value> ...`, with the parameters read back from the live OpenSSL object (or asserted on it before a literal is printed). That line is what makes the functional check trivial (§9). Only `des_ecb` touches `OSSL_PROVIDER_load`; the other fourteen rely on default auto-load, matching their `providers = ["default"]` entries (Q2, T: an explicit load suppresses auto-load). First program written and run: `des_ecb`, 21 Sept (T).

`negative_nocrypto` must be non-trivial. A `hello world` cannot produce a false positive and therefore measures nothing. Give it a hash-like loop, a lookup table, and bit-twiddling — the things that *should* tempt a constant scanner.

**Thin rows to watch.** Per-configuration denominators by family — the number of programs whose truth set contains the family, i.e. the number of rows above it appears in: SHA-2 = 6, RSA = 3, ECC = 3, AES = 3, DES-family = 2, DH = 2. *(v9 correction: v4–v8 read RSA = 5, ECC = 4, which is the Pairs column summed over each family's own rows — 2 + 2 + 1 and 2 + 1 + 1 — rather than a row count. The two methods agree wherever every row has Pairs = 1, which is why only RSA and ECC were off; the 19-pair total above only holds with 3 and 3. The analysis script derives `d` from the manifest and never types it, so no scoring was affected.)* At d = 3, one RSA miss moves that cell 33 points, not 20 — RSA is now at least as strong a candidate as DH for an extra program before freeze. DH is least important to the payment motivation; if its cells look unstable after first results, add a third DH program rather than reinterpreting the row. **Programs are the cheap axis** — adding one costs an hour and thickens every cell it touches. Configurations and libraries are the expensive axes.

**Ground-truth parameters** (fixed 18 Sept, `corpus/generator.toml`; 18 Sept log §11.6): RSA 2048 on `rsa_sign_pss` and `rsa_keygen`, **3072** on `rsa_encrypt_oaep`; P-256 on every ECC entry; `dh_agree` uses the named group `ffdhe2048`, `dhparam_gen` generates a 2048-bit prime at runtime (no named group); AES-128-CBC, AES-256-GCM, AES-128-GCM in `composite_tls`; TDEA 3-key (DES-EDE3-CBC); SHA-256 wherever a padding scheme or signature pulls a hash in, SHA-256 for `sha256_digest`, SHA-512 for `hmac_sha512`. Rule: the most-deployed value everywhere, varied only where a Table 5 row would otherwise be single-valued. The C sources are written *to* these values; the functional check confirms each program does what its entry says; a change to a value after Window 5 is an unfreeze.

### 4.1 PQC detection — out of scope

**Cut 27 Aug.** The tool looks for quantum-*vulnerable* primitives and modes. A binary using only ML-KEM produces "no quantum-vulnerable crypto found," which is a **correct** report — detecting the ML-KEM would confirm why the answer is nothing but would not change it. PQC detection is not required to answer the question this tool asks.

**The one case where it would matter — hybrid key exchange.** A binary performing X25519 alongside ML-KEM-768 gets flagged for the X25519, but in a hybrid construction the classical half being broken does not break the session. That flag is a false alarm avoidable only by detecting both components *and* recognising the pairing.

That case is out of scope here for two reasons. The target population — terminal firmware, HSM middleware, legacy vendor binaries — is pre-migration by definition; hybrids live in modern TLS stacks, which is a different corpus. And recognising a pairing is a step beyond detecting either component.

**Reporting consequence to handle honestly.** "No findings" is ambiguous between *already migrated* and *detector failed*. The CBOM must not imply the former. Report absence of findings alongside the detector's coverage claim, so a consumer can distinguish a clean binary from a binary the tool could not read.

**Future work paragraph (revised 17 Sept; v4 text superceded by Kestrel read).** PQC detection in stripped static binaries is now published: Kestrel [11] identifies ML-KEM and ML-DSA from their NTT zeta tables (q = 3329, q = 8380417), which survive -O2, strip and static linking — the same regime this work targets from the quantum-vulnerable side. Kestrel is the complement, not a competitor: it confirms the presence of quantum safe algorithms ML-KEM and ML-DSA. The tool we are building confirms the presence of quantum vulnerable primitives. The report's future-work paragraph therefore changes from "PQC detection looks tractable" to "pairing recognition for hybrids" (the case in this section that neither tool addresses), and cites Kestrel as the reason the PQC half needs no work here. Still one paragraph in the paper, not two programs in the corpus.

**Next library slice (30 Sept; v11).** LibreSSL is out (decision 11, §1). The future-work paragraph names **mbedTLS and wolfSSL** — the libraries the target population above (terminal firmware, HSM middleware, legacy vendor binaries) actually ships — because transfer to an independent implementation is the generalization claim a reviewer wants, at the ~30 h per library this document has always been honest about. The generator was built for it: a `[builds]` and `[linkage]` entry, fifteen programs written to spec rows against the new API, and a per-library `member_families` table (§9) — config plus corpus, not a refactor. Three things the paragraph should say, each with a (V) item still open: (i) the constant channel may behave differently — mbedTLS computes its AES tables at start-up unless `MBEDTLS_AES_ROM_TABLES` is defined, so on a default build a byte scanner finds no AES table at all while SHA-256's round constants are still static data; wolfSSL keeps `Te`/`Td` as static `const`. If the mbedTLS half holds it is a sharper form of the `no-asm` question: not which byte order, but whether there is a table in the file. (ii) Embedded is a second axis, not just a second library — ARM/Thumb-2, often `-Os`, often bare-metal images with no ELF header, no `.dynsym` and no known load address, which breaks two of the four channels and the `image_base` convention outright; the paragraph says "and ARM, and raw images". (iii) In that population static linking is the only configuration — there is no dynamic loader on a Cortex-M — so the regime this project targets (static, stripped, optimized) is the *default* for the libraries it would go to next; that sentence belongs in the motivation, not only in future work. (iv) The identifying-strings channel has nothing to find there: mbedTLS, wolfSSL and the PSA API select algorithms by integer constant, not by name, so on that slice the detector's program-level evidence comes from reachability over the other channels alone (Table 4 note, v16). 29–30 Sept log §5.

### 4.2 Table 6 — Primitive availability (resolved: 3.5 column 5 Sept, 3.3.1 column 15 Sept)

Not a results table, but it must be settled before the generator loop is written.

| Primitive | OpenSSL 3.5 | OpenSSL 3.3.1 | Notes |
|---|---|---|---|
| RSA | ✓ | ✓ (T) | keymgmt + RSA-SHA2-* signatures fetched from static libcrypto (Q3, T) |
| ECDSA / ECDH (P-256) | ✓ | ✓ group OK (T) | keymgmt fetched; `EVP_PKEY_CTX_set_group_name("P-256")` accepted (Q3, T) |
| DH (finite field) | ✓ | ✓ group OK (T) | keymgmt fetched; `EVP_PKEY_CTX_set_group_name("ffdhe2048")` accepted (Q3, T) |
| AES-128 / AES-256 | ✓ | ✓ default provider (T) | AES-128-CBC, AES-256-GCM fetched, default provider (Q1/Q2, T) |
| SHA-256 / SHA-512 | ✓ | ✓ default provider (T) | SHA2-256, SHA2-512 fetched, default provider (Q3, T) |
| DES | ⚠ | ⚠ same flag (T) | legacy provider only. Configure `no-module enable-legacy`; program must `OSSL_PROVIDER_load` **both** `default` and `legacy` (explicit load of any provider suppresses default auto-load — Q2, T) |
| TDEA | ✓ | ✓ default provider, both keying options (T) | **default** provider in 3.5 (3-key DES-EDE3-CBC and 2-key DES-EDE-CBC), no legacy needed — Q2, T; cheaper than the 26 Aug log assumed |

Legend: ✓ available · ✗ not available · ⚠ behind a non-default build flag (record the flag).
*3.5 column resolved 5 Sept 2026 (step 4B Q2/Q3): `step4b/results/q1q2/q2_fetch_matrix.txt`, `step4b/results/q3/q3_fetch_matrix.txt`, `step4b/results/q3/q3_cli_list.txt`. 3.3.1 column resolved 15 Sept 2026 against the frozen `corpus/lib/openssl-3.3.1-O2/libcrypto.a` (sha256 `56b241ee…`): `step4b/results/t6_331/prov_331_default.txt`, `prov_331_legacy_first.txt`, `aes_331.txt`, `aes_331.map`, `t6_331_hashes.txt`. Identical to the 3.5 column in every cell.*

The one-evening rule per stubborn cell was not needed: no cell fought back in either version. DES stays in the corpus under the ⚠ flag; `des_ecb` loads `default` and `legacy` explicitly — *verified 21 Sept (T): `corpus/programs/des_ecb.c` linked against the frozen `3.5.8-O2` `libcrypto.a` passes its DES-ECB known-answer test, with 23 `DES_` text symbols in the image and no `OPENSSL_MODULES` path; the Window 3 box is closed (21 Sept log).*

---

## 5. Corpus size

| Target | Programs | Configs | Binaries |
|---|---|---|---|
| OpenSSL 3.5 | 15 | 12 | 180 |
| OpenSSL 3.3.1 (held-out) | 15 | 4 | 60 |
| **Total** | | | **240** |

Roughly **120 static / 120 dynamic**, 19 positive pairs per configuration. Both versions now run the same 15 programs, so the corpus is uniform.

The `no-asm` probe binaries (§3.3, five) are **not** in the 240. They are rows of the same `manifest.jsonl` carrying `probe: true` (settled 18 Sept; no separate probe manifest), are excluded from every table above except the Table 4 probe row, and are excluded from the held-out split. `manifest.jsonl` therefore holds 240 rows with `probe: false` plus 5 with `probe: true`; the sha256 freeze manifest covers all of them. The generator asserts `count(probe == false) == 240` and `count(probe == true) <= 5` at the end of a full run, and the analysis script asserts the same before generating Table 1, so a probe row can never be counted in the 240 silently.

*Frozen 1 October 2026 (v12; 1 Oct freeze log §2–§5). `python3 corpus/generator.py --split all --probes` — the one invocation that yields a full run — wrote 245/245 rows in about seven minutes, every functional check passing on the first pass and rule 11 satisfied. `corpus/manifest.jsonl` and `corpus/SHA256SUMS` (245 lines, manifest order; an independent `sha256sum` agrees with the writer's rule-9 field on all 245) are committed at `9144053`; `corpus/FREEZE.md` (date, generator commit `2f2399c`, invocation, counts, both manifests, the seal) at `06d4c93`. `corpus/bin/` itself is ignored; the Window 8 rebuild check is `sha256sum -c corpus/SHA256SUMS` from the repo root. Nothing under `corpus/` changes from here (timetable footnote 3).*

*The duplicate-hash set is **34 groups**, not the six negative pairs the freeze box predicted. Two kinds. (i) **Every held-out dynamic row is byte-identical to its dev twin** — all fourteen OpenSSL programs at C1 (`3.3.1-O2__X__C1` = `3.5.8-O0__X__C1`) and at C5 (= `3.5.8-O2__X__C5`), 28 pairs. A dynamic link records `NEEDED libcrypto.so.3` — never the path, never the version — and the same source at the same `-O` under the same gcc compiles to the same bytes against 3.3.1's and 3.5.8's headers for these fifteen programs; nothing in a dynamic binary says which libcrypto was on the link line. (ii) The negative's groups are 2–4 wide, its 3.3.1 rows joining its 3.5.8 ones: no libcrypto in the image, so the version was never in play; the six predicted pairs are inside these groups, and the negative has six distinct files across its sixteen rows. No static OpenSSL row repeats, 3.3.1 C7/C8 included (790 ≠ 852 members, §9). Over the whole manifest that is 245 rows and 207 distinct files — arithmetic over the log's group list, not a pasted count. **Ruled: freeze as built.** The generator did what the config says; the collision is a property of dynamic linking, not a build fault; dropping held-out C1/C5 would have moved every 240-count assertion for thirty binaries that cost nothing and now carry a result (§6, Table 7).*

**Report every cell as `n/d`, not a bare percentage.** With denominators around 19–21, one miss moves a cell five points.

### 5.1 Runtime

| Binary class | Count | Ghidra each | Subtotal |
|---|---|---|---|
| Dynamic (small) | ~120 | ~30 s | ~1 h |
| Static (3–8 MB) | ~120 | ~5 min | ~10 h |
| | | **Total** | **~11 h** |

Down from ~22 h in v1 — the single-library rescope roughly halved it (the five static `no-asm` probe binaries add ~25 min and do not change the shape). **A full pass is now one overnight run rather than three.** That is the strongest practical argument for the rescope: it buys back iteration speed on the hard problem, which is RSA detection under stripping.

Still true regardless:

1. **Analyze once, cache the Ghidra project.** Detector iterations then run against saved projects in minutes. Without this, every detector tweak costs an overnight. *Built (v20): the harness has two modes. `fresh` imports the binary into a new project, analyses it with the level's FIDB attached, writes the project's `Analyzed` mark after analysis returns (the flat API's analysis call leaves it unset) and writes the row. `extract` opens the cached project and runs the channels only, after four asserts on the cache — the program's recorded executable hash equals the manifest's; the `Analyzed` mark is present, so a project a kill left half-built is refused; `Always Apply FID Labels` reads back as the run expects; every Function ID plate comment names the row's FIDB, without attaching one. A failed assert is a stop, never a crashed row. Measured on one `-O2` static row: 166.5 s fresh, 7.5 s extract, every signal identical; the whole development split re-extracted in under fourteen minutes against three and a half hours fresh. A fix in the channels or the profile is therefore a re-extract; a change to the analysis set-up is a rebuild.*
2. **Only one tool touches Ghidra** — the custom detector. findcrypt-yara reads raw bytes in under a second; QED uses pyelftools and angr. The harness needs no coordination between Ghidra consumers.
3. **Keep a ~20-binary development subset.** Full passes at milestones only. *The subset is the first two program batches of the sweep, 24 rows, not a maintained list (v20); the cache and `extract` made a standing subset unnecessary.*
4. **Resumable and idempotent harness**, keyed on `binary_id + tool` — and never on content hash (v12): held-out C1/C5 are byte-identical to dev C1/C5 (§5), so a hash-keyed cache would let a dev result answer a held-out row silently. A 12-hour job that cannot resume from an interruption never finishes on a machine that is also a daily driver. *Resume measured (v20): a sweep runs as one invocation per program; an interruption during analysis is a hard kill from the JVM's side — the per-row detach does not run — so resume is three steps: detach the FIDB the preferences still name, remove the one partial project, rerun the same command; finished rows are skipped by `binary_id + tool`. `tool_version` is computed once per invocation with the results file excluded from the dirty check — the file is the harness's output, not its code — so a sweep written in batches, or resumed, carries one version (§9).*

---

## 6. Held-out split

**Develop against OpenSSL 3.5. Hold back 3.3.1 until the detector is frozen.**

Version, not library, is the axis most likely to be overfit in this project: Function ID databases are hashes of specific compiled function bodies, so they are version-specific by construction. A library-level split was v1's plan; with a single library, the version split tests the same failure mode at a fraction of the cost.

3.3.1 held-out coverage: **C1, C5, C7, C8** — two dynamic unstripped cells for QED comparability, plus static unstripped and stripped at `-O2` for the transfer test.

Build the held-out corpus at the same time as the rest; simply do not look at its detection results until the detector is frozen. Record the freeze date in the repo. The `no-asm` probe rows are development-split only and never enter the held-out set; **no FIDB is ever built from 3.3.1.**

*Built and sealed 1 Oct (v12; 1 Oct freeze log §1, §5). The sixty rows went through a scratch pass first (60/60, `test/heldout_scratch.jsonl`) and then the full run; the corpus freeze date is `corpus/FREEZE.md` (`06d4c93`), the detector freeze is `docs/DETECTOR_FREEZE.md` (v21), which names the frozen commit, the four detector files' and three FIDBs' hashes, what is frozen and what stays free, and the claim-neutral-fix rule for the held-out run; from that commit the harness admits the held-out rows. The seal is `corpus/bin/3.3.1-O2/` at `d---------` — directory permissions on a single-user box, which stop nothing by themselves. The mechanism that stops a detector run is in the harness: before analysing any row it reads the manifest entry, and a `split == "heldout"` row is refused, with nothing written to `results.jsonl`, until the detector-freeze marker file exists in the repo (the freeze-date file or a sibling). The harness keys on `binary_id`, never on content hash (§5.1). Exercised once on a held-out `binary_id` and the refusal logged before any dev-subset run (Window 6 box). The functional checks and `.lnr.log` headers taken at build time are build evidence, not detection results, and are the only thing anyone has seen of these rows.*

*What the split can and cannot test (v12; 1 Oct freeze log §4). The held-out dynamic rows are the dev files: C1 is byte-identical to `3.5.8-O0` C1 and C5 to `3.5.8-O2` C5, all fourteen OpenSSL programs (§5). A dynamically linked binary carries no evidence of its library version — only `NEEDED libcrypto.so.3` — so for every tool that reads the file (QED, findcrypt, the own detector) Table 7's C1/C5 cells equal Table 1's by construction. The test this split exists for, FID version-specificity, lives in **C7/C8**, where the library's pages are in the image; that was always the rationale and it is unchanged. The C1/C5 rows' other purpose, QED comparability, now rests on which library the loader finds at analysis time, which matters only if QED (or angr under it) loads the shared object. Settled (v21): angr does not — QED opens the binary alone (`auto_load_libs` off) — but phase 1 resolves each `NEEDED` name by running `ldd`, which answers with whatever the system loader would pick, Kali's own OpenSSL unless told otherwise; `ldd` follows `LD_LIBRARY_PATH`, so every QED run is made with it set to the row's build path, as writer rule 13 does for the functional checks, and the resolved library path QED writes into its own trace report (`cryptolib`) is copied into the QED row's metadata. The C1/C5 cells then depend on the version only through the export list: they equal Table 1's unless 3.3.1 and 3.5.8 differ in a name a program imports, which the analysis script checks from the two dependency reports before Table 7 and states either way. Report sentence either way: a dynamically linked binary carries no evidence of its library version — part of why the dynamic regime is the easy one.*

---

## 7. The results tables

### Table 1 — Headline: detection rate by tool × configuration

Cell = recall over positive pairs in that configuration, as `n/d`. OpenSSL 3.5, development split.

| Config | Ours | QED | findcrypt-yara |
|---|---|---|---|
| C1 (-O0 dyn unstripped) | | | — |
| C2 (-O0 dyn stripped) | | | — |
| C3 (-O0 static unstripped) | | ~ | |
| C4 (-O0 static stripped) | | ~ | |
| C5 (-O2 dyn unstripped) | | | — |
| C6 (-O2 dyn stripped) | | | — |
| C7 (-O2 static unstripped) | | ~ | |
| C8 (-O2 static stripped) | | ~ | |
| C9 (LTO dyn unstripped) | | | — |
| C10 (LTO dyn stripped) | | | — |
| C11 (LTO static unstripped) | | ~ | |
| C12 (LTO static stripped) | | ~ | |

Legend: — = not run · ~ = spot-checked only (see coverage notes).

**Three tools.** Stock Ghidra Function ID was dropped as a baseline column: it closed only the "did you just enable a feature Ghidra already had" objection, and its bundled databases target Windows runtimes rather than Linux crypto libraries, so the answer was never in doubt. **Handle that objection in one sentence of prose** — state that Ghidra's bundled FID databases contain no crypto-library coverage and that every database used here was generated as part of this work.

**Function ID remains a detector signal channel** (Table 4) and is the primary mechanism for RSA, which has no constants to scan for. The tool column is gone; the technique is load-bearing.

**findcrypt-yara coverage: all six static rows — C3, C4, C7, C8, C11, C12 (decision 10, ruled 30 Sept; v11).** v4–v10 restricted the column to C3/C4/C7/C8, with a C11/C12 swap as the alternative before freeze and a cost note conceding that full coverage would cost ~2 minutes. findcrypt-yara is a sub-second byte scan outside Ghidra (§5.1), so the restriction was bookkeeping; and the C3, C7 and C11 images of every OpenSSL-calling program link the identical 852 archive members (28–29 Sept log §1; fourteen programs, 29–30 Sept log §1), so the six scans can differ only if LTO's whole-program dead-code elimination drops a table that per-file `-O2` keeps. Pre-registered confirmation: identical rule hits on the six `sha256_digest` rows. Dynamic rows stay `—`: a constant scanner is indifferent to linkage.

*Measured 1 Oct (findcrypt-yara `044644b`, run through `yara-python` 4.5.4; 1 Oct log). Every constant rule fires identically on all six rows, so the column is sound. The one rule that differs, `OpenSSL_DSA`, is a **string** rule (`$a…`, ASCII) matching symbol names in `.symtab`: it fires on C3, C7 and C11 and not on their stripped twins. So findcrypt is not symbol-blind, and the v4 sentence "findcrypt does not read symbols, so its stripped and unstripped scores should be identical" holds for the constant rules — which are the rules that carry in-vocabulary families; DSA is out of vocabulary, so no Table 1 cell moves. Confirming that non-effect on the constant rules is still the cleanest way to show findcrypt and QED fail for entirely different reasons. The rule-name → family map the analysis script applies (`RijnDael_*` → AES; `SHA256_Constants`, `SHA512_Constants` → SHA-2; `DES_Long` → the DES/TDEA shared core — `DES_sbox` is a textbook layout OpenSSL does not use and never fires; `OpenSSL_DSA`, `CRC32_*`, MD5, SHA-1, RIPEMD-160, Whirlpool, Blowfish, TEA, Salsa20, Base64 out of vocabulary) is part of the Window 7 scoring rule. findcrypt has no RSA, ECC or DH rule, so those cells are structurally empty on every row — a fact about the rule set, stated once in prose.*

*kionactf (`1b1c7bf`) was run on the same nine files for the related-work comparison (Window 8 rule-set-gap box), not as a tool column. It has no RSA, ECC or DH rules either; its constant rules behave as findcrypt's do; its instruction-pattern rules — the README's answer to FLIRT — are themselves optimization-dependent: its DES rules fire on the -O2 and LTO `sha256_digest` rows and on neither -O0 row, over an identical member set, while its perlasm-targeted AES and SHA-2 rules fire identically on all six. That is the Q4 asm-survives / C-doesn't split (§3.3) in a second tool, from an author who claims the opposite. 1 Oct log.*

**QED coverage.** Full runs including angr phase 3 on C1/C5/C9 (inside the authors' stated scope) and on C2/C6/C10 (dynamic stripped — the open question is whether losing `.symtab` while keeping `.dynsym` degrades it). *What the QED cell is (v21).* QED has no mode switch: `qed.py` runs three phases as a pipeline — file dependency (the binary's `NEEDED` names against each library's `elfname` pattern), API (its imported symbols against that library's `APIs` list, 342 names for OpenSSL 3), then the angr trace (a path in the binary's own call graph from `main` to the PLT stub of an imported crypto API) — each phase handing its survivors to the next. "Normal" and "conservative" are two readings of one run: a binary that imports a crypto API, and a binary from whose `main` one is reachable; the second is a subset of the first. **Table 1's QED cell is phase 3**, the paper's method and the one that mirrors this detector's reachability question on a dynamic row; the phase-2 count is given in the note beside it as the wider reading. Both come from one run of `qed.py`, from `api.txt` and `trace.txt`. On a static row phase 1 finds no `NEEDED libcrypto` and the pipeline stops there, which is the mechanism behind the static cells, not a crash.

Static rows: **spot-check, do not sweep.** Run QED on the static unstripped binaries at one optimization level — a statically linked but unstripped binary still has a `.symtab`, so QED may produce something, crash, or return empty, none of which is predictable from the paper — plus two or three static stripped binaries to confirm the expected zero. Report remaining static cells as not run, with a footnote recording the spot-check. Cap runs with `ulimit -v` and a timeout: angr on a fused static call graph at 3.5–5 GB against a 10 GB budget will otherwise swap the WSL2 instance into the ground and take the desktop with it.

**Record three outcomes distinctly** in `results.jsonl`: ran-and-found-nothing, crashed, not-attempted. Different facts; never collapse into a shared zero.

**Framing.** Present QED's static performance as a scope boundary the authors named and this work verified — not as a defeat. "QED gets 0%, we get 74%" against a tool that never claimed to compete reads as padding.

### Table 2 — Per-family survival (own detector)

Where the real finding lives. The central hypothesis: table-based primitives (AES, SHA-2, DES) survive everything; RSA has no magic constants and falls off a cliff once symbols are gone.

Denominators differ per row (§4) — show them. `d` is derived by the analysis script from the manifest (programs whose truth set contains the family); the values below are what the §4 program table gives and were corrected in v9 (RSA 5 → 3, ECC 4 → 3).

| Family | d | C1 | C2 | C3 | C4 | C5 | C6 | C7 | C8 | C9 | C10 | C11 | C12 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| RSA | 3 | | | | | | | | | | | | |
| ECC-P256 | 3 | | | | | | | | | | | | |
| DH | 2 | | | | | | | | | | | | |
| AES | 3 | | | | | | | | | | | | |
| SHA-2 | 6 | | | | | | | | | | | | |
| DES | 1 | | | | | | | | | | | | |
| TDEA | 1 | | | | | | | | | | | | |

### Table 3a — False positives and precision

Requires `negative_nocrypto` and the linked-but-unused annotation. Cell = FP count (precision in parentheses).

| Config | Ours | QED | findcrypt-yara |
|---|---|---|---|
| C1–C12 | | | all static rows (C3, C4, C7, C8, C11, C12 — decision 10) |

*(Expand to full rows in the generated version.)*

*Negative row, measured 1 Oct (v11). findcrypt fires `CRC32_poly_Constant` (2 instances: the polynomial as an immediate in the rebuild loop, and `C[128]`, which in a reflected table is the polynomial) and **not** `CRC32_table`: that rule's bytes are the textbook big-endian form (`00 00 00 00 77 07 30 96 …`) and can never match a `uint32_t[256]` on x86 (`00 00 00 00 96 30 07 77 …`) — the AES byte-order lesson (§3.3) in a third rule; the spec §3.3 "both fire" pre-registration is corrected in the 1 Oct log §6. kionactf, which has no CRC32 rule, reports `rc4_ksa` on the permutation self-check: four `cmp reg, 256` patterns under `any of them`, i.e. any 256-entry table loop. Both are out-of-vocabulary reports on a crypto-free binary and are scored under the Window 7 rule; the kionactf one was not planted, which makes it the cleaner cell.*

### Table 3b — Incidental detection (static configurations)

The static-linking noise result. Cell = mean count per binary of algorithms present in the image but unreachable from `main`.

| Config | Ours | findcrypt-yara |
|---|---|---|
| C3 (-O0 static unstripped) | | |
| C4 (-O0 static stripped) | | |
| C7 (-O2 static unstripped) | | |
| C8 (-O2 static stripped) | | |
| C11 (LTO static unstripped) | | |
| C12 (LTO static stripped) | | |

Dynamic configurations N/A by construction. QED N/A — reachability from `main` is its design, so it cannot produce this category. findcrypt column complete, six of six (decision 10; v11).

**The findcrypt rows carry unusual weight here.** This is the table where a constant scanner looks *worst*: it reports every table in the image with no notion of reachability, so its incidental count should be high exactly where the custom detector's is low. This is one of the clearest demonstrations that constant scanning is not a substitute for what is being built.

*Scoring unit (v11): a family counts once per binary when any rule mapped to it fires — **rule presence, not instance count**. Measured 1 Oct on the six `sha256_digest` rows: findcrypt's rule set is identical across them but its counts are not — the MD5/SHA-1/RIPEMD-160 initial-value strings hit 4× at -O0 and 1× at -O2/LTO (immediates emitted per `*_Init` at -O0, folded at -O2; hypothesis, not measured), one string hits 2× at -O0/-O2 and 22× under LTO (inlining), and kionactf's one- and two-byte patterns also match inside `.symtab`, so stripped and unstripped counts differ. Counts measure the compiler, not the image's contents. What a `sha256_digest` static row carries incidentally is the whole library: AES and DES/TDEA in vocabulary, and MD5, SHA-1, RIPEMD-160, Whirlpool, Blowfish, TEA, Salsa20 and Base64 outside it — the spec §3.15 caveat seen from the baseline's side, and the expected size of this table's findcrypt cells.*

*Own-detector cell (v17, v18): the reachability signal is the mechanism. A family is incidental on a static row when its claim carries neither `reachability:reachable:main` nor `reachability:reachable_dispatch:<one of its own request names>` — its evidence is in the image and either reachable only behind an indirect call the file does not resolve (`blocked_indirect`), unused by any instruction (`not_reachable`), reached only through the library's own initialisation (a `reachable:<host>` whose host is library setup; Table 4 note), or reached only through another family's request (a `reachable_dispatch:<request>` naming a request that is not this family's — RSA key generation draws on the DRBG and the bignum prime routines, so AES and DH evidence sits inside the RSA implementation's walk). The Window 7 scoring rule states this once, beside the findcrypt rule map.*

### Table 4 — Signal source attribution (own detector, ablation)

**The most operationally useful table** — it tells you what to build and what to abandon. Cell = fraction of that family's true positives in which this signal fired. Signals overlap; rows do not sum to 1.

| Signal | RSA | ECC | DH | AES | SHA-2 | DES/TDEA |
|---|---|---|---|---|---|---|
| Dynamic symbol (`.dynsym`) | | | | | | |
| Constant / table scan | | | | | | |
| Ghidra Function ID match | | | | | | |
| Identifying strings (program request names) | | | | | | |
| Reachability from `main` | | | | | | |
| `no-asm` probe — constant / table scan *(vs dev C3 twin)* | | — | — | | | |
| `no-asm` probe — Function ID vs the -O2 FIDB *(vs dev C3 twin)* | | — | — | | | |

Legend: — = family not in the probe subset (the two probe rows, v12; §3.3).

Repeat collapsed by configuration class (dynamic-unstripped / static-stripped / etc.) to show which signals degrade. A signal that never fires anywhere is a result *and* permission to delete that code.

The Function ID row for RSA is the one to watch: RSA has no constants, so if FID does not carry that row, nothing will.

**FID channel design (ruled 1–2 Oct; v12).** One FIDB per 3.5 optimization level — `-O0`, `-O2`, LTO — each with the same standing; a binary is scored against the FIDB of its own level, and the per-configuration FID cells read as such. Grounds: a detector built for use could ship a FIDB per optimization level, and the project committed to the instructors to build one per level. The `-O0` and `-O2` FIDBs are built from the archive members (`ar x libcrypto.a`, `CreateMultipleLibraries` — Q4's method, 11 Sept). The LTO FIDB cannot be: the `3.5.8-LTO` archive holds slim GIMPLE objects with no machine code (§9), and LTO-produced code exists only inside a linked program. It is built instead from a generic unstripped program outside the corpus, calling into every family, linked static at LTO — the position a production detector would be in, since static linking pulls the same members into every image whatever the level (§9: 852 at C3, C7 and C11 alike), and the constant tables already hit identically on C11 (Table 1 note). The method is written down when the FIDB is built (Window 6 FIDB-procedure box), and the report states that the LTO FIDB's function bodies were shaped by a different program than the one scored. Anticipated, based upon the nature of LTO optimization: LTO will expose a limitation in the function-fingerprinting signal — whole-program optimization inlines, specializes (`.constprop.N`, `.lto_priv.N`) and drops library functions per program — so the C11/C12 FID cells, RSA above all, are the open result, and a weak cell there is a legitimate finding of the project, not a defect of the design. The unknown-build case (one FIDB scored against every level) is not a reported column; Q4's cross-level number (7.4 %, asm-only, §3.3) stands as its measurement. **No FIDB is ever built from 3.3.1** (§6).

**FID channel evidence (ruled 7 Oct; v14).** The Function ID row counts Function ID *bookmarks* — the analyzer's own record of a hash match, written at the function's entry and naming the matched function and the FIDB record string — never a function's name: on an unstripped row (C3, C7, C11) the names are `.symtab`'s, not FID's, and a cell that counted them would be scoring the symbol table. For the same reason the analyzer runs with `Always Apply FID Labels` on: its default skips any function that already carries a name, so with the default the unstripped FID cells would read zero by construction; the default-vs-set pair is measured once on `sha256_digest` C3 before the first committed row and recorded in the log. A hash that matches several records with different base names (a conflict) counts only if every candidate maps to one family, and is dropped — and counted as dropped — otherwise; a two-RSA-one-SHA-2 conflict is not evidence for either. Names become families through `detector/profile.toml` (§9), measured against each FIDB's own record names. Two honesty notes for this row, both properties of Ghidra's FID rather than of the corpus: the `-O2` FIDB holds 10,200 records against 13,312 distinct archive names because `CreateMultipleLibraries` skips functions below its instruction threshold, and the analyzer's `Instruction Count Threshold` (14.6) skips the same small functions at match time — the smallest library functions are unmatched at both ends, whatever their family; and the LTO FIDB, built from a linked program, carries that program's own entry points — the five `run_*` bodies LTO did not inline (`run_composite_tls`, `run_dh_agree`, `run_ecdsa_sign`, `run_rsa_encrypt_oaep`, `run_rsa_sign_pss`) and its dispatcher `main` — which are compiled from the same sources as the C11/C12 rows' `main`. A match on one would be the detector recognizing the test program, not the library; the profile excludes those names before any row is consulted, and the channel prints every such match so the sweep records whether it ever occurred (none, over the development split). The same provenance gives the LTO FIDB the C-runtime start-up bodies every gcc-linked binary carries — `register_tm_clones`, `deregister_tm_clones`, `__do_global_dtors_aux` — which it marks on every LTO row, two or three bookmarks on rows with no libcrypto code at all; their names carry no family word and they land in the row's unmapped count, never in a claim (v20). The `-O0` and `-O2` FIDBs, built from archive members, hold no such bodies, and their rows without libcrypto code read zero. The row's `fidb` field (§9) is the harness's statement of which FIDB produced the bookmarks, asserted per row against the bookmarks themselves.

**Identifying strings (v16).** The row counts the strings a program passes to OpenSSL when it asks for an algorithm — `EVP_MD_fetch(NULL, "SHA2-256", NULL)`, `EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL)`, a `"P-256"` group-name parameter — found in loaded memory and confirmed against the per-family rows of `detector/profile.toml` (§9). A hit counts only at a string start (the byte before it is NUL, or the address is referenced — the fetch call references the literal's first byte) and only when the text from the hit to its NUL matches the row's regex, so the provider's alias strings and the tails of longer strings are rejected. These strings sit in the program's own `.rodata`, survive `strip` and every optimization level, and are present on dynamic rows, where the library is not: they are the first evidence of use the detector carries and the first evidence of any kind on a dynamic row. On a static row libcrypto carries its own copies of most request names, so the channel claims every family the library has strings for, as the constants channel does; the claim lists each distinct text once, every address goes to reachability, and separating the program's copy from the library's is reachability's job, not this channel's — *and under LTO the two are not separate at all: identical literals are merged across program and library, so a request string is one address with several referrers, the program's `main` among them (v17)*. The channel reads loaded blocks only — never `.symtab` — so a stripped row and its unstripped twin yield the same banner signals by construction, and the analysis script may assert it. Two limits, stated once: the signal fires only when a program names its algorithms in source — the dominant style in provider-era OpenSSL C and the style the corpus programs were written in — and is silent under the 1.1-style function-per-algorithm API (`EVP_sha256()`), under names that arrive at run time, and on libraries that select by integer constant (§4.1); and the rows match OpenSSL's canonical spelling only, where OpenSSL itself is case-insensitive. The library's own marker strings (`OpenSSL Default Provider`, the ERR library names) are not evidence: present in every static image and used only by generic code, they name no family. No static corpus image carries `OpenSSL <version>` text — `cversion.o` is linked by no corpus program — so the version-transfer test (Table 7, C7/C8) rests on FID alone.

**Reachability (v17; four values and resolution v18).** The row counts claims whose evidence `main` can reach — directly, or through the implementation the program's own request resolves to. The channel runs last, over the merged claims, and labels every evidence address the other three channels left: a function entry from FID, a string from the identifying-strings channel, a table position from the constant scan. `main` is found without a symbol: the ELF header's `e_entry`, rebased by `shift` — the one place a linked address enters Ghidra, asserted against Ghidra's own entry-point set — is `_start`, which loads exactly one code pointer before its call to `__libc_start_main`; that pointer is `main`, and on an unstripped row the result is compared with the `main` symbol. From `main` a breadth-first walk over Ghidra's resolved call edges builds the lower bound *D*: every function reachable by ordinary calls. A call whose target is known only at run time is counted, never followed, and that count is the row's measure of how much of the call graph the walk cannot see. PLT stubs and the loader's synthetic external slots are walked through but never counted; their one instruction is the dynamic loader's indirection, not the program's. Each evidence address is then resolved to the functions whose *instructions* use it — its hosts: the containing function for a code address; otherwise every function with an instruction referencing the address; otherwise — a constant matched inside a table, where the pointer aims at the table's first byte — the nearest earlier instruction-referenced address within 2 KiB, the length of the longest signature table. A reference from a data table counts as no reference, because such references differ between a stripped row and its unstripped twin and instruction references do not.

*Resolution (v18).* On a static row every provider path crosses a computed call, and *D* ends there. But the target of that call is not computed from anything: it is read out of tables in the file, and the table is selected by a string the program carries. OpenSSL's provider holds one table of 32-byte algorithm entries per operation — digests, ciphers, key management, signatures, and so on — each entry four words: a pointer to a colon-separated names string (`SHA2-256:SHA-256:SHA256:…`), a pointer to a property string (`provider=default`), a pointer to a dispatch table of `{function id, function pointer}` pairs, and a description. The fetch, at run time, asks the provider for the table of its operation, walks the entries comparing names to the request, and takes the matching entry's dispatch table; every later call into the algorithm goes through those pointers. The channel performs the same lookup on the file, skipping the hops before the table: the program's requests are the strings an instruction in `main` references — `main` among the hosts, not necessarily the only one (the seeds rule; limit iv); for each, the channel finds every string in loaded memory that lists the request as one of its colon-separated names (case-insensitively, as OpenSSL compares), then every 8-byte word in the file holding that string's address, and keeps a word only when the word eight bytes after it points at a `provider=` string — the shape of an algorithm entry, which separates the entries from the name-to-type pair tables that also point at bare names. The entry's third word is read twice, from Ghidra's relocated image and from the file on disk rebased by `shift`, and the two must agree; the dispatch table is walked to its `{0, 0}` terminator and every pointer must start a function. Those functions seed a second walk, *D′(request)*, by the same rule as *D* — one walk per request over all of its entries, so the request and its implementation stay paired. Resolution reads the file's own data at every step and never Ghidra's record of data references, which differ between a stripped row and its unstripped twin; the fourth label is therefore invariant across the pair as the first three are.

*Routing (v18).* A short request names more than one job: `RSA` is an entry in the key-management, signature, asymmetric-cipher and key-encapsulation tables, and in the encoder and decoder tables of two providers. Resolution alone would seed *D′(RSA)* from every one of them. Routing reads two more facts from the file and drops the entries the program never asked for. Which operation a table serves: the provider's query function branches on the operation number — a chain of compares when unoptimised, a dense switch through a jump table at `-O2` and LTO, or for a switch of few cases a compare tree ending in a conditional move — each branch handing out one table by address; from an entry the channel walks back over the 32-byte rows to the first row an instruction references — the table's start — and reads the number that selects the branch to that instruction: the immediate of the compare guarding it, in either of the two compare shapes (`cmp; je → lea` and `cmp; jne elsewhere; lea`), or, under the dense switch, the index of the jump-table slot whose signed 32-bit offset from the table's own address lands on that instruction (both addresses are Ghidra's; no rebase is involved), or, when the instruction after the `lea` is a conditional move, the immediate of the nearest compare above it (the base provider's three-case query at `-O2` and LTO; v20); a table whose shape cannot be read, or whose walk back meets another table's terminator first, reads *unknown*. Which operations the program asks for: `main`'s direct callees, named by FID label or import name, run through the `[[api_operations]]` rows of the library profile (§9) — `EVP_PKEY_keygen` means key management, `EVP_DigestSignInit_ex` means signature and digest, `EVP_MD_fetch` means digest. *Under LTO the public call is often not there to be named (v20): the compiler inlines it into `main`, and `main` calls the layer beneath — `evp_cipher_init_internal` for the cipher inits, `int_ctx_new` for the key-type fetch, `evp_pkey_asym_cipher_init` and the one-shot `EVP_PKEY_encrypt` / `decrypt` for the asymmetric cipher, `EVP_PKEY_generate` for the key-generation wrappers, the one-shot `EVP_DigestSign` / `Verify` for the signature inits — or a specialised copy under a suffix (`EVP_PKEY_derive_init_ex.constprop.0`). The rows name those functions too and every pattern tolerates the suffix; `inner_evp_generic_fetch`, through which every algorithm type is fetched, is deliberately not a row, since its name carries no operation. Without this, on the LTO static rows six programs' callees named no operation and routing kept everything, and two programs whose digest fetch survived routed on the digest alone and dropped their own entries — an empty D′ for the program's own family, the one case routing must not produce. The sweep's callee lists are the measurement the rows rest on.* An entry is dropped only when its table's operation is known *and* not among the program's; *unknown* is kept, and a program whose callees name no operation keeps every entry — routing never discards what it cannot read, and it says in the output which case applied. On a key-generation program the `RSA` request's entries reduce to the key-management one, and *D′(RSA)* to that table's implementation and what it calls by ordinary calls — prime generation, parameter import and export, the pairwise check — which is what the label claims.

Four values per address, tested in this order and never fewer: **`reachable`** — a host is in *D*; **`reachable_dispatch`** — no host in *D*, but a host is in some *D′(request)*: the code that uses these bytes belongs to the implementation the program's request resolves to; **`blocked_indirect`** — hosted, in no walk, so the only route runs through a call neither walk could follow; **`not_reachable`** — no instruction uses the bytes. The third is a gap between a lower bound and an upper bound, not a verdict, and is never folded into the others; the second is a weaker claim than the first — a path exists through the file's own tables, selected by the program's own request, not that this is the path taken, since configuration at run time can redirect a fetch to another provider — and is kept a separate label for that reason. Per claim, `signals` carries every distinct label once (§9): `reachability:reachable:<host>` for each host that earned it, with `main` spelled literally because on a stripped row its Ghidra name is a placeholder; `reachability:reachable_dispatch:<request>` once per request whose *D′* hosts any of the claim's evidence, the request named because an implementation's walk crosses families (RSA key generation reaches the DRBG, which names AES, and the bignum prime routines, which carry DH code; every provider implementation reaches the DRBG by some ordinary-call path — a cipher's padding or IV code, a signature's salt, a key generator — so an AES `reachable_dispatch:<another family's request>` is the expected incidental on most static rows; and the bignum exponentiation's RSAZ helpers are RSA-named and reached from DH and DHX key generation, so RSA earns `reachable_dispatch:DH` on the DH programs (v20)); and the other two bare. The expected shape on a static row: the program's own request string — referenced by a `lea` in `main` — is `reachable:main`; the requested algorithm's bodies and tables are `reachable_dispatch:<request>`; the rest of the library is `blocked_indirect`. **Scoring rule** (Window 7 states it once, beside the findcrypt rule map): a family is the program's when its claim carries `reachable:main` or `reachable_dispatch:<r>` with `r` one of that family's own request names under the library profile's banner rows; a `reachable:<host>` whose host is library setup or dispatch, and a `reachable_dispatch:<r>` naming another family's request, are incidental, with the host list measured over the sweep. *Measured over the development split (v20), the hosts other than `main` are exactly the three `ENGINE_register_*` registrations and the legacy name-map build (initialisation), `ossl_namemap_stored`, `evp_pkey_name2type`, `evp_pkey_type2name` and `EVP_PKEY_CTX_ctrl` (name-keyed lookup and parameter plumbing), and two placeholder names on stripped LTO rows where the LTO FIDB holds no fingerprint for that program's build of `EVP_PKEY_CTX_ctrl`; nothing outside those classes.*

Limits, stated once. (i) Constants OpenSSL reaches only through a data pointer — the ffdhe primes behind a static `BIGNUM`, the curve-parameter structs behind `curve_list[]` — have no instruction referencing them or their table's start and read `not_reachable`; following one data hop where a relocation backs it is the refinement, not taken. (ii) A mid-table hit is credited to its nearest referencer, not to every function that touches the table. (iii) The library's initialisation registers every family by name — engine tables, the legacy name map — and its name-keyed dispatch tables compare against every request name, and both are reachable by direct call from any program's first fetch; so a static row carries true `reachable` entries whose hosts are library setup or dispatch (`ENGINE_register_*`, the legacy name-map build, name-to-type lookups), on every static row of every program. The row records them with their host; the scoring rule separates `reachable:main` from them. (iv) From `-O1` up the compiler emits string literals as mergeable and the linker folds identical literals across program and library, so on every optimised static row — `-O2` as much as LTO — a request string is one address with several hosts, `main` among them. The seeds rule therefore asks that `main` be *among* a string's hosts, not its only host; a library-only string still never seeds, because no instruction in `main` references one, and on an unoptimised row the two readings coincide. The rule's first form required `main` alone, and on an LTO row nothing seeded and the row fell back to three values — kept here as the record of why the rule reads as it does. (v) A request assembled at run time — read from a file, built by `sprintf` — is never a string in the image and is never found. (vi) The implementation's own computed calls inside *D′* — a cipher's hardware-dispatch selector, a hash's block-function pointer — are counted and not followed, the same gap as in *D*. On the cipher side that gap is the whole core: a cipher entry's dispatch functions are the provider's generic layer, and every step from it into the key schedule and the block function is a pointer, so a cipher's own tables read `blocked_indirect` whatever the program requested and the cipher family is carried by `reachable:main` alone; a digest's block function is called directly, so a digest's round constants earn the fourth label. (vii) A second name-keyed hop inside the library — an implementation that itself fetches another algorithm by a name the *library* holds, as a signature scheme fetches its default digest — is not resolved; only `main`'s strings seed. (viii) With routing off, or a table *unknown*, *D′* over-approximates within the request's family; the output states which. (ix) `main` stands for the whole program side only because the corpus programs are single-function by spec; a real binary's helper functions would host evidence under placeholder names. (x) A request's own strings are counted at string starts only — the byte before is NUL — and the first literal of a merged run can follow non-string data, so such a program literal is not counted among the request's strings; no entry is lost, because entries are found through the library's colon-separated names strings, which always follow a NUL, and the seed text itself is read forward from the address `main` references. The labels are invariant across a stripped row and its unstripped twin by construction — instruction references only, file data only, `main` from the entry point — and the analysis script may assert it over all four, comparing host *classes*: `main` against every other host as one class (v20). The stripped twin's host names are FID's labels, the unstripped twin's are `.symtab`'s, and on a stripped LTO row a host can be Ghidra's placeholder where the LTO FIDB holds no fingerprint for that program's build of the function — whole-program optimisation compiles the same library function differently in every link; the scoring rule distinguishes only `main` from the rest, so a host's spelling never changes a cell, and the assert tests what the rule reads. Nothing in the channel executes the binary or reads the decompiler: every input is the file's bytes, Ghidra's disassembly and call graph, and the two profile tables.

**Probe rows (decision 9, §3.3; two rows, v12).** The `no-asm` subset — `aes128_cbc`, `aes256_gcm`, `rsa_keygen`, `rsa_sign_pss`, `tdes_cbc`, all C3 against `3.5.8-O0-noasm` — is reported as the two rows above, not as a Table 4a: the constant / table scan on the probe binaries, and Function ID on the probe binaries **against the -O2 FIDB** — the cross-level case the pre-registered result was written for; against the -O0 FIDB the probe would match its own C functions (same source, same flags) and show nothing. Generated by the analysis script from the rows with `probe: true`, never hand-edited. Cells only in the four families the probe carries (RSA 2, AES 2, SHA-2 1 internal, TDEA 1); ECC and DH read `—`. Each cell is paired with the dev-split C3 cells of the same five programs, which differ from the probe only in `asm` — one form is `n/d (twin n/d)`, so the asm result reads beside it on the same line. Pre-registered: FID no cross-opt matches on any family; constant rules fire on AES, SHA-2 and TDEA and are silent on RSA, as on every build (RSA has no tables; that cell is not a probe effect). The rows' purpose is the **independence of the constant-table signal from the function-fingerprinting signal**: one variable moves (`asm`) that only one of the two signals depends on, and the constant channel should not flinch while FID drops to zero. They replace what would otherwise be a footnote reading "FID rows are asm-only", and they say nothing about the per-level FIDBs above.

### Table 5 — Parameter recovery (best-effort)

Scored **only over pairs already TP in Table 1**. Cell = accuracy as `n/d`.

| Parameter | Dyn unstripped | Dyn stripped | Static unstripped | Static stripped |
|---|---|---|---|---|
| RSA modulus size (2048 ×2, 3072 ×1) | | | | |
| EC curve identity | | | | |
| ECDSA vs ECDH disambiguation | | | | |
| AES key length (128 vs 256) | | | | |
| TDEA keying option (2 vs 3 key) — *single-valued* | | | | |

Collapsing the optimization axis is deliberate: parameter recovery should hinge on stripping and linkage, not optimization level. Expand if early data contradicts that.

**Single-valued rows (v9).** A row whose programs all carry one value cannot tell parameter *recovery* from parameter *assumption*: a detector that always answers the one value scores 100 %. The RSA row carries one 3072-bit program (`rsa_encrypt_oaep`) for exactly this reason. The TDEA row has one program and is 3-key only; the analysis script marks it single-valued, and its cell is read as "did not contradict", not "recovered". The fix is a 2-key TDEA program, which is a 16th program and moves every 240-count assertion — deferred, same standing as the third DH program in §4. The ECDSA-vs-ECDH row scores from `role` (`sign` on `ecdsa_sign`, `agree` on `ecdh_agree`); *the detector's `role` is the one the routing operation carries (v18; Table 4 note) — `main`'s callees name the operation (`EVP_DigestSignInit_ex` → signature → `sign`; `EVP_PKEY_derive_init_ex` → key exchange → `agree`) through the library profile's `[[api_operations]]` rows, and the channel prints it; writing it into `params` is taken when this table is built*; `composite_tls` is excluded from that row because it uses ECC for both ECDHE and the certificate signature and truth is a set keyed on family. The EC curve row is single-valued by design (§2.4: one curve, so the family name already fixes it) and is reported the same way as TDEA.

### Table 7 — Held-out (OpenSSL 3.3.1)

Reported after detector freeze. Never merged with Table 1.

| Config | Ours | QED | findcrypt-yara |
|---|---|---|---|
| C1 (-O0 dyn unstripped) | | | — |
| C5 (-O2 dyn unstripped) | | | — |
| C7 (-O2 static unstripped) | | ~ | |
| C8 (-O2 static stripped) | | ~ | |

Report development-split and held-out numbers side by side with the freeze date stated. The C1/C5 rows double as the like-for-like QED comparison against their own dataset version.

*The C1/C5 files are the dev C1/C5 files (v12; §5, §6): a dynamic binary records no library version, so those two rows' cells equal Table 1's for every tool that reads only the file, and the analysis script may assert it. They are kept — dropping them would have moved every 240-count assertion for thirty binaries that cost nothing — and reported with the sentence that explains them. The version transfer test is **C7/C8**, the two rows where 3.3.1's 790 members (§9) are in the image. The "like-for-like QED comparison" is QED against the same program sources as its own dataset version, resolved at analysis time against the `libcrypto.so.3` the harness pins with `LD_LIBRARY_PATH` (v21; §6); the results metadata records the path QED resolved. Sealed 1 Oct; the detector-freeze marker now exists and the harness admits these sixty rows, to be run exactly once (§6).*

### Table 8 — Analysis cost

| Tool | Median s/binary (dynamic) | Median s/binary (static) | Peak RSS |
|---|---|---|---|
| Ours | | | |
| QED (phases 1–2) | | | |
| QED (phase 3, angr) | | | |
| findcrypt-yara | | | |

The QED phase-3 row doubles as documented evidence for the 10 GB RAM decision, whichever way it falls.

*The own detector's `peak_rss_mb` is the process high-water mark — one JVM runs a batch of rows, so the figure can only climb within a batch — and its Peak RSS cell is the maximum over the sweep's rows, not a per-row median (v20). Its medians come from `wall_s`, which is per row; the static-row means by level over the development split were 161 s at `-O0`, 135 s at `-O2`, 109 s at LTO, dynamic rows one to four seconds.*

---

## 8. Reverse check: every dimension maps to a cell

| Dimension | Consumed by |
|---|---|
| Optimization level (O0/O2/LTO) | Tables 1, 2, 4 |
| Linkage (static/dynamic) | Tables 1, 2, 3b, 5, 8 |
| Symbols (stripped/unstripped) | Tables 1, 2, 5 |
| Library version (3.5 / 3.3.1) | Table 7 — carried by C7/C8; the C1/C5 cells are the dev files and carry no version evidence (§6, v12) |
| Algorithm family | Tables 2, 4, 5 |
| Key parameters | Table 5 |
| Negative programs | Table 3a |
| Linked-but-unreachable annotation | Table 3b |
| Composite program | Tables 1, 2 |
| Runtime / RSS | Table 8 |
| `no-asm` (probe subset only, not an axis) | Table 4 probe rows (two: constant scan, FID vs the -O2 FIDB — v12) |
| FIDB per optimization level (detector design, not a corpus dimension) | Table 4 Function ID row, read per configuration class; the LTO FIDB's generic source program is outside the corpus (v12) |

**Cut by this check:**

- `-O1` / `-O3` — 8 configurations no table distinguishes from the O0/O2/LTO span.
- **mbedTLS, wolfSSL, Go stdlib, Rust** — with a single-library scope, no table needs a second target. Go was pulling a ragged 2-cell configuration shape into the design for one column. *(mbedTLS and wolfSSL named as the next slice in §4.1, v11; still cut here.)*
- **BoringSSL** — already dropped 26 Aug. **LibreSSL** — dropped 30 Sept (decision 11, §1).
- **Self-implemented crypto** — no table consumes it; QED scopes it out without this proposal promising to cover it.
- **Migration status accuracy** — deterministic lookup (§2.5).
- **Stock Ghidra FID as a baseline column** — objection handled in prose.

**Resolved 14 Sept (was: the one live scope question).** The `no-asm` *axis* is cut — it would have doubled the corpus for a FID column the Q4 numbers already predict — but the `no-asm` *probe* keeps the one cell that was waiting for it, the Table 4 row (§3.3). Tables 1 and 2 gain no `asm` dimension.

---

## 9. Manifest schema (the generator's output contract)

As written — one row of the frozen `corpus/manifest.jsonl` (`9144053`), verbatim, fields in the writer's order (v12; 1 Oct freeze log §3). It is the held-out C1 waiver row, chosen because it is the one row where `prog_opt` and `lib_opt` differ:

```json
{
  "binary_id": "3.3.1-O2__rsa_sign_pss__C1",
  "program": "rsa_sign_pss",
  "split": "heldout",
  "config": "C1",
  "library_build_id": "3.3.1-O2",
  "library_version": "3.3.1",
  "lib_opt": "O2",
  "prog_opt": "O0",
  "lto": false,
  "asm": true,
  "linkage": "dynamic",
  "stripped": false,
  "strip_of": null,
  "probe": false,
  "image_base": "0x100000",
  "sha256": "f20c0b971bf45bbcb91c9e9ed9aa235477366f1bad4a7928d57e5a3e45cca5a2",
  "size_bytes": 17824,
  "functional_check": "pass",
  "providers": ["default"],
  "truth": [
    {"family": "RSA", "role": "sign", "params": {"modulus_bits": 2048}},
    {"family": "SHA-2", "role": "internal", "params": {"variant": "SHA-256"}}
  ],
  "linked_not_reachable": null,
  "source_sha256": "c55f6dc46684f23403a4f61926bc0d363bcc5e0ab64afd12542f87b0e6061622",
  "build_command": "gcc -O0 -Wall -I corpus/lib/openssl-3.3.1-O2/include -o corpus/bin/3.3.1-O2/3.3.1-O2__rsa_sign_pss__C1 corpus/programs/rsa_sign_pss.c corpus/lib/openssl-3.3.1-O2/libcrypto.so.3 -lpthread -ldl"
}
```

A static stripped row — `3.5.8-O2__rsa_sign_pss__C8`, the example v4–v11 carried — differs in `linkage: "static"`, `stripped: true`, `strip_of: "C7"`, `linked_not_reachable: ["ECC-P256", "DH", "AES", "DES", "TDEA"]` (the measured value, v11), and `build_command`, which on a stripped row is the strip line (`strip --strip-all corpus/bin/3.5.8-O2/3.5.8-O2__rsa_sign_pss__C8`; the link line is on the C7 twin's row, with its `-Wl,-Map=` map beside the binary). Three fields the v4–v11 example carried are not emitted: `target` (implied by `library_build_id`, which resolves to one provenance block), `build_flags` (superseded by `build_command`, the whole gcc or strip line), and `path` (by convention `corpus/bin/<library_build_id>/<binary_id>`; `corpus/bin/` is ignored and `corpus/SHA256SUMS` is the committed record of the files). Four fields it did not carry are: `strip_of` (the unstripped twin's `config`, `null` otherwise — writer rule 5), `providers` (the `[[programs]]` entry's list; `[]` on the negative; what exempts a dynamic row from rule 13's `ldd` assert), `source_sha256` (the program's `.c` as linked) and `build_command`.

Results contract:

```json
{
  "binary_id": "3.5.8-O2__rsa_sign_pss__C8",
  "tool": "ours",
  "tool_version": "git:abc1234",
  "fidb": "openssl:3.5.8:fidsrc:O2",
  "detected": [
    {"family": "RSA", "params": {"modulus_bits": 2048},
     "signals": ["function_id:RSA_padding_add_PKCS1_PSS_mgf1", "banner:RSA",
                 "reachability:reachable:main", "reachability:reachable_dispatch:RSA",
                 "reachability:blocked_indirect"]}
  ],
  "wall_s": 284.1,
  "peak_rss_mb": 1840,
  "status": "ok"
}
```

Notes:

- **The harness records claims, never verdicts.** Do not write `"correct": true`. Scoring rules will change — the incidental-vs-FP question and the ECC aliasing rule are both live — and if correctness is baked into the results file, changing a rule means a 12-hour rerun instead of a one-line edit.
- **A claim is three keys** (v13): `family`, `params`, `signals`. There is no `confidence` — the field the v4–v12 example carried was never defined or scored, and a constant column in a results file is noise. A `signals` entry is `<channel>:<evidence>`: prefixes `constants`, `function_id`, `banner`, `reachability`; the suffix is the evidence that fired — a `detector/signatures.toml` row name on the constants channel, a matched function name on FID, the program's algorithm-request name as found in loaded memory on the banner channel (`banner:RSA`, `banner:SHA2-256`; Table 4 note), and on the reachability channel the label the claim's evidence earned (v17, v18; Table 4 note): `reachability:reachable:<host>` once per host whose instructions use reachable evidence, `main` spelled literally; `reachability:reachable_dispatch:<request>` once per request whose resolved implementation hosts any of the claim's evidence, the request spelled as the program's string (`reachable_dispatch:SHA2-256`, `reachable_dispatch:RSA`) so the scorer can tell a family's own request from another family's; and `reachability:blocked_indirect` / `reachability:not_reachable` bare — every distinct label a claim's addresses received, never a single best one, so the scoring rule stays in the analysis script. Table 4 is generated by grouping on the prefix; the suffix is kept so the writeup can say which AES form fired on which build. When two channels claim one family the detector merges them into one claim with the union of `signals` in channel order; reachability's entries come last, over the merged claim; the example above is such a merged claim. `params` is `{}` from the constants channel (no table separates key size, keying option or modulus bits; the curve is in the family name, §2.4) and is filled by later channels only where Table 5's best-effort allows.
- **QED rows** (v21): a row from the QED baseline carries, beside `tool` and `tool_version` (QED's pinned commit), the library path phase 1 resolved (`cryptolib`, copied from `trace.txt`), and its `status` is one of the three Table 1 outcomes — ran-and-found-nothing, crashed, not-attempted — never a shared zero. Field names are fixed when the QED driver is written; this bullet fixes what they carry.
- **`tool_version`** (v20): `git:<short hash>` of the tree the row was made from, with `-dirty` appended when anything other than `results/results.jsonl` is modified or untracked — the results file is the harness's output, and its state says nothing about whether the code is reproducible from that hash. Computed once per invocation, so a sweep written in batches carries one version. **`peak_rss_mb`** is the process high-water mark at the row's end (Table 8 note); **`wall_s`** is the row's own.
- **`fidb`** (v14, corrected v15): the record string of the FIDB the row was scored against — `openssl:3.5.8:fidsrc:<level>`, the string typed into `CreateMultipleLibraries`. Ghidra writes the same record into the plate comment of every function the Function ID analyzer matches, as `Library: openssl 3.5.8 fidsrc:<level>` (space-separated); the bookmark itself carries no record string. The harness chooses the file from the row (`lib_opt` → level; `probe: true` → `O2`, the v12 ruling; nothing is typed per invocation), checks its sha256 against the recorded values before attaching, attaches it for that row only and detaches it at row end, and stops the run if the plate comment at any FID bookmark names a different record. Every row carries the field, dynamic rows included — one path through the harness, and a dynamic row's `…:O0` beside its empty `function_id:` evidence is the record that the library's code was not in the image, not that nothing was attached. Held-out C7/C8 rows carry `…:O2`: no FIDB is ever built from 3.3.1 (§6), and scoring them against the 3.5.8-O2 FIDB *is* the version-transfer test, not a special case. The analysis script asserts `fidb` ends in the row's expected level before Table 4 and reads the probe rows' `…:O2` as the Table 4 probe-row condition.
- `role` is drawn from a fixed vocabulary — `sign`, `encrypt`, `keygen`, `agree`, `digest`, `mac`, `internal` — declared in `corpus/generator.toml` and validated by the writer (v9). `internal` marks hash usage pulled in by a padding scheme (§2.1) rather than called directly; keep it in truth, the distinction may be worth reporting. `sign` / `agree` on ECC entries are Table 5's ground truth for the ECDSA-vs-ECDH row. Neither the harness nor the detector reads `role`; only the analysis script does. `params` carries the values fixed in §4, plus `mode` on symmetric entries (CBC / GCM / ECB) — recorded because it is what the source does and a CBOM would want it, scored nowhere.
- `library_build_id` is the `build_openssl.sh` id, so a row resolves to one provenance block in `corpus/lib-provenance.txt`.
- `prog_opt` and `lib_opt` are separate because they differ on the held-out rows: 3.3.1 C1 rows are program -O0 / library -O2, while 3.5 C1 rows are both -O0. `lib_opt` comes from a lookup keyed on `library_build_id` (`3.5.8-O0-noasm` → `O0`, `3.5.8-LTO` → `LTO`), never from parsing the id string; `prog_opt` comes from the generator config row. `prog_opt` is recorded, not scored (§3.1).
- The configuration label (`config`, C1–C12) is assigned by the generator config, never derived. On dev and probe rows it coincides with `lib_opt` + `linkage` + `stripped`; on the held-out C1 row it does not (`prog_opt: O0`, `lib_opt: O2`), because that row exists for QED comparability (Table 7) and there is no 3.3.1 `-O0` build. The writer asserts `prog_opt == lib_opt` on every row except held-out C1, and fails the run on any other divergence. (v7; the v5 sentence defining the label by `lib_opt`, `linkage` and `stripped` would have merged held-out C1 and C5 into one cell.)
- `asm` is `false` only on probe rows; `probe: true` marks the `no-asm` subset (§3.3) and is the analysis script's exclusion key for every table except the Table 4 probe row. Probe rows live in this same `manifest.jsonl` (settled 18 Sept, Window 3; v8) — one exclusion mechanism, a field filter, the same way `split: heldout` excludes the held-out rows; a separate probe manifest was rejected because it would give the harness two inputs and move the flag into a filename. Guard: the generator asserts `count(probe == false) == 240` and `count(probe == true) <= 5` at the end of a full run; the analysis script asserts the same before Table 1. Probe rows are `split: dev`, `config: C3`, `library_build_id: 3.5.8-O0-noasm`.
- `binary_id` is the primary key of `results.jsonl` and of the resumable harness (§5.1 rule 4), so it must be distinct for every binary in the manifest. Two pairs the example format above does not separate: held-out C1 vs C5 (same `lib_opt`, `linkage`, `stripped`; differ only in `prog_opt`), and a probe row vs its dev-split C3 twin (same `program`, `config`, `prog_opt`, `linkage`, `stripped`; differ only in `library_build_id` / `asm` / `probe`). `config` in the id resolves the first; the second needs `library_build_id` or a `noasm` token. A collision is silent — the harness either overwrites a result or, on resume, skips the second binary — so the convention is fixed, and asserted unique by the writer, before the first row is written. **Format (v9, fixed 18 Sept): `{library_build_id}__{program}__{config}`**, e.g. `3.5.8-O2__rsa_sign_pss__C8`. The separator is `__` because build ids contain `.` and `-` and program names contain `_`, so a double underscore is the one token none of the three parts uses and the id splits back into its parts. `split` is not in the id because `library_build_id` implies it (`3.3.1-*` is held-out, nothing else is). Checked over the full config: 245 ids, 245 unique; held-out C1/C5 separate on the third part (`3.3.1-O2__rsa_sign_pss__C1` / `…__C5`), a probe and its C3 twin on the first (`3.5.8-O0__aes128_cbc__C3` / `3.5.8-O0-noasm__aes128_cbc__C3`).
- `image_base` is the address Ghidra loads the binary at. Link-time addresses from the linker map or `nm` convert by `ghidra = map + (image_base − elf_linked_base)`; a non-PIE binary is the shift-0 case, so one code path handles both ELF types. Decided 18 Sept (Window 3): keep PIE, `-no-pie` not used. The generator writes the value from one config constant — measured `0x100000` on `aes_331` (static, `DYN`, linked base `0x0`; `main` `0x6e020` in `nm`, `0x16e020` in Ghidra; 18 Sept log §1). The detector computes its own value from the ELF header and `program.getImageBase()` so unknown inputs need no manifest, and the harness asserts the two agree per row before analysing (Window 6 box). *The measurement holds because every corpus link, static or dynamic, is a PIE `DYN` at linked base 0 (§3.2, v10).* *The first consumer of the computed shift is the reachability channel, which rebases the ELF header's `e_entry` to find `main` and asserts the rebased address against Ghidra's own entry-point set (v17; Table 4 note) — the apply half of the rebase rule, in one place.*
- `linked_not_reachable` (v11; writer rule 14, 28–29 Sept log; `corpus/generator.toml` `264fd62`, `corpus/generator.py` `1645200`): on a static row, a list of family strings in `families` order — the union of families matched by the `member_families` table in `corpus/generator.toml` (eight regex → family rows, union semantics, no exclusion rows; `des_enc.o` and `set_key.o` map to both DES and TDEA) over the linker map's `libcrypto.a(…)` members, minus the row's truth families. `[]` on the negative's static rows (zero members); `null` on every dynamic row. Extraction is by archive member name, so LTO's `.lto_priv.N` / `.constprop.N` renames never touch it. Measured: every OpenSSL-calling program links the same 852 members at C3, C7 and C11 — the per-family header (41 RSA / 35 ECC-P256 / 24 DH / 34 AES / 9 SHA-2 / 13 DES / 13 TDEA / 688 unmapped) byte-identical on fourteen programs (29–30 Sept log §1) — so on a static row the list is exactly the six other families minus the program's truth, with DES and TDEA cross-carried (`tdes_cbc` carries `DES`, `des_ecb` carries `TDEA`: the shared core; Window 7 scoring rule). The `no-asm` probe rows link 822 (43 asm-only out, 13 C-only in) with the same family lists. *3.3.1 (held-out C7/C8; v12, 1 Oct freeze log §1): **790** members — RSA 38 / ECC-P256 35 / DH 24 / AES 32 / SHA-2 9 / DES 13 / TDEA 13 — against 3.5.8's 41 and 34 for RSA and AES and identical counts elsewhere: a version difference in the archive, same family-list shape; the 852 → 790 drop is not a regression, and it is why no 3.3.1 static row is byte-identical to any 3.5.8 row (§5).* Unmapped members go to the row's `.lnr.log` and never fail the row. This list is Table 3b's denominator: on a static row every table in the library is present whatever the program calls, so an incidental is a correct statement about the image, and the reachability signal is what turns a detection into a claim about the program.
- `functional_check` is the Quantum Readiness analogue of Project A's equivalence checker, and far simpler: does the program still sign and verify. Failures are excluded from the corpus, not scored as misses — and excluded *at write time* (v9): a binary that fails gets no manifest row at all, so the 240-count assertion doubles as a build-health check instead of counting a row marked `fail`. The failed binary and its build log stay on disk. *The check is mechanical (v10): the generator runs the binary with no arguments and no input and requires exit status 0 **and** stdout equal to the program's expected line from the spec, `<name> PASS <param>=<value> ...`. Each program verifies its own operation before printing that line (known-answer test and/or round-trip; negative verify on signatures), so the line is a claim the binary has already checked. The `<param>=<value>` pairs are the program's `params` read back from the live OpenSSL object, and the writer compares each with the `[[programs]]` entry's `params` for that family (rule 12) — the enforcement of "the sources are written to the config" (§4).*
- **Manifest writer rules (v9; rule 12 v10; rules 13–14 v11).** The writer refuses a row, or fails the run, when any of these does not hold: (1) `sha256(<build path>/libcrypto.a)` **and** `sha256(<build path>/libcrypto.so.3)` match the config's recorded values for every build the run touches, checked before the first link — the enforcement of "never rebuilt in place" (§3.1); the `.so.3` half was added 27 Sept when the loader probe showed the dynamic rows linked the one unpinned file in the tree; (2) `prog_opt == lib_opt` on every row except held-out C1; (3) `library_version`, `lib_opt`, `lto`, `asm` equal the `library_build_id` lookup; (4) `probe == (asm == false)`; (5) a stripped row's `strip_of` names an unstripped row in the same split matching on `library_build_id`, `prog_opt`, `linkage` — stripped rows are `strip --strip-all` (`.symtab` and debug gone, `.dynsym` kept) on that twin, never a separate link; (6) every truth `role` and `family` in the declared vocabularies; (7) every `binary_id` unique; (8) `functional_check == "pass"` — build half: link exit 0 and no `-Wall` diagnostic naming the program's source; link-time diagnostics from LTO archive members (`-Wfree-nonheap-object` in `bn_exp.c`, the lto-wrapper notice — T 28 Sept, C11) are logged, not fatal; (9) `sha256` and `size_bytes` computed by the writer from the file as written — one source for the freeze manifest; (10) `image_base` equals the config constant (cross-check; Window 6 does the real one); (11) end of run: `count(probe == false) == 240`, `count(probe == true) <= 5`; (12) every `<param>=<value>` pair on the binary's PASS line equals the config entry's `params` for that family, and every family with `params` in the entry appears on the line; (13) every functional check runs with `LD_LIBRARY_PATH` set to the row's build path, and on dynamic rows with `providers != []` `ldd` under that environment must resolve `libcrypto.so.3` to a file under that path — without it the loader picks the system library (Kali's 3.6.2, T 27 Sept) and the check still passes; static rows and the negative's dynamic rows (no libcrypto `NEEDED` at all) are exempt from the `ldd` assert; (14) `linked_not_reachable` as defined above — `null` on dynamic rows, unmapped members logged, never fatal. Rules 2–7 and 14's pattern/vocabulary half hold statically over the committed config (18 Sept log §11); 1, 3 and 8–14 need a build.
- **Drive the generator from a per-target config file**, never a nested hardcoded loop. Keep constant signatures in a data file and banner regexes in a library profile. This is what makes a later mbedTLS slice a config-plus-corpus job rather than a refactor. *The file is `corpus/generator.toml` (v9; 18 Sept log §11): a `[builds]` lookup for the five frozen builds (source of every derived field), `prog_opt` / `linkage` / `strip` flag lookups, 16 config rows (12 dev, 4 held-out), 5 probe rows, 15 program entries with truth sets, and the writer's parameters. The LTO rows compile and link the program with `-flto` because the `3.5.8-LTO` archive holds slim GIMPLE objects (no `-ffat-lto-objects`) and cannot be linked without the gcc plugin. `[linkage.static]` links `libcrypto.a` with libc dynamic — no `-static` (§3.2, v10; `5a81c82`); both linkages carry `-lpthread -ldl`, no-ops on this glibc, recorded because `libcrypto.a` needs them and because they make the static and dynamic link lines differ only in the deliberate way.*
  *Constant signatures: `detector/signatures.toml` (v11; `eaabe75`, DES note `b672d88`; 29–30 Sept log §4). Eleven rows, each `families` (a list — the `DES_SPtrans` row is `["DES", "TDEA"]`, the shared-core shape `member_families` uses), `name`, `form` (`le32` / `le64` / `bytes`), `hex` as the bytes appear on disk — OpenSSL's storage form, never the textbook big-endian form — `source`, `found_in` (the frozen corpus binary and count the full `hex` was measured in) and `notes`. Both AES byte orders are rows (`Te0`/`Td0` in C order from the `no-asm` probe binary; `Te` in perlasm order from an asm-build binary — the same entries byte-reversed, each stored twice on the asm side), plus both S-boxes, `K256[0..3]`, `K512[0..1]`, two P-256 anchors in `_EC_X9_62_PRIME_256V1`, `DES_SPtrans[0..7]` and the ffdhe2048 prime's low words. Two deliberate absences: RSA (no fixed constants; FID's channel) and CRC-32 (out of vocabulary). `families` is duplicated from `generator.toml` on purpose — it is the detector's **output vocabulary**: the detector never reads the manifest (truth lives there, lookup data lives here, and only the analysis script sees both, so unknown inputs need no manifest), and the analysis script asserts the two lists equal before Table 1.*
  *Library profile: `detector/profile.toml` (v14; banner rows v16; API-operation rows v18) — the second lookup file the "constant signatures in a data file and banner regexes in a library profile" sentence above names, extended by one table. It holds three tables. The banner channel's `[[banners]]` rows: one `anchor` (the literal bytes searched for), one `pattern` (a regex applied to the NUL-terminated text at the hit) and one family per row — RSA (`RSA`, `RSA-PSS`); ECC-P256 (`EC`, `P-256`, `prime256v1`); DH (`DH`, `DHX`, `ffdhe<n>`); AES (`AES-<n>-<mode>`); SHA-2 (`SHA2-<n>` and the `SHA-<n>` / `SHA<n>` spellings); TDEA (`DES-EDE*`, both keying options); DES (the other `DES-*` names) — every row measured on the corpus's dynamic binaries before it was trusted; `exclude` does not apply to them. And the FID channel's name → family translation: six `[[function_names]]` rows, each `families` (a list; the DES row is `["DES", "TDEA"]`, the shared-core shape again), a `pattern` applied to the function name Ghidra's Function ID analyzer wrote (a family word counts as a token at the start of the name or after `_` or `2` — `der2rsa`), union semantics (`rsa_sha256_sign_init` → RSA and SHA-2, §2.1 at function level), and an `exclude` list checked first (`^run_`, `^main$`). Every row was measured before it was trusted, against the FIDBs' own name universes — the defined code symbols of the frozen -O0 and -O2 archives (15,680 / 13,312 unique names against 17,940 / 10,200 records) and of the LTO FIDB's source program (6,016 against 5,206): RSA 711 / 671 / 456, ECC-P256 736 / 678 / 444, DH 387 / 367 / 243, AES 464 / 431 / 361, SHA-2 198 / 198 / 180, DES+TDEA 177 / 170 / 112; boundaries reject `ecx_`/`ecd_` (X25519, Ed25519), every `*_ecb_*` mode helper, the SLH-DSA provider's `sha2_`, `bn_`/`BN_` and `ffc_` (shared across families, deliberately no row). The same `families` list as `signatures.toml`, asserted equal. And the routing table (v18; v20): fourteen `[[api_operations]]` rows, each a `pattern` on the name of a function `main` calls (`EVP_MD_fetch`, `EVP_PKEY_(keygen_init|keygen|paramgen_init|paramgen|pairwise_check|generate)`, `EVP_Digest(Sign|Verify)Init_ex`, …, every pattern tolerating the LTO suffix `.constprop.N` / `.lto_priv.N` / `.isra.N`, and four rows for the internal functions LTO leaves `main` calling when it inlines the public one — `int_ctx_new`, `evp_cipher_init_internal`, the one-shot `EVP_DigestSign` / `Verify`, `evp_pkey_asym_cipher_init` with the one-shot `EVP_PKEY_encrypt` / `decrypt`; Table 4 note), the `operations` that call implies in the provider's own numbering (digest 1, cipher 2, MAC 3, key management 10, key exchange 11, signature 12, asymmetric cipher 13; `EVP_DigestSignInit_ex` carries 12 and 1 because it fetches the digest by the name the program passes), and a `role` from the §9 vocabulary; the loader rejects an operation outside the header's set, an empty list, or a role outside the vocabulary. Measured on the fifteen program sources: every asymmetric program carries operation 10, so the second call is what discriminates. The reachability channel reads this table and nothing else from either file; its other inputs are the merged claims' evidence addresses, the ELF header, the file's own bytes and Ghidra's disassembly and call graph (v17, v18).*

---

## 10. Decision log

### Carried in from 26 August

Quantum Readiness (formerly Quantum Readiness) selected · TDEA in scope · BoringSSL dropped · Rust a stretch goal · held-out split, empty-table-first, and corpus freeze retained from the Project A plan · `.wslconfig` fixed at 10 GB / 4 proc / 8 GB swap · Ghidra `MAXMEM=4G`.

### 27 August — v1 (initial table draft)

| Decision | Effect |
|---|---|
| Optimization axis = O0 / O2 / LTO | `-O1`, `-O3` cut; 20 → 12 configurations |
| Incidental detection as a third outcome | Scope **addition**; requires linker-map annotation |
| ECC aliasing rule (`ECC-<curve>`) | Removes a class of post-hoc argument |
| Migration-status accuracy needs no table | One table saved |
| Self-implemented crypto → future work | Cut |
| Held-out = libraries, not programs | Later superseded |

### 27 August — v2

| Decision | Effect |
|---|---|
| **Single library: OpenSSL** | mbedTLS, wolfSSL, Go stdlib, Rust → future work |
| **OpenSSL 3.5 LTS as primary target** | Not 4.0 (non-LTS, EOL May 2027, engine API removed) |
| **OpenSSL 3.3.1 as second version** | QED comparability + held-out; FID databases are version-specific |
| **Held-out = version, not library** | 3.3.1 at C1/C5/C7/C8; FID databases are version-specific, so this tests the same overfit mode at lower cost |
| **Programs restructured to 6 families** | 11 near-duplicate primitives → 15 varied programs; AES-128/256 and the DES variants become parameter questions, not separate families |
| **Hash contamination recorded in truth** | Prevents correct SHA detections scoring as false positives |
| **Stock Ghidra FID dropped as baseline** | 4 → 3 tool columns; objection moves to prose; FID stays as a detector signal |
| **findcrypt-yara restricted to C3/C4/C7/C8** | Static configurations only |
| **QED spot-checks static rows** | With `ulimit -v`, timeouts, and three distinct non-result outcomes |
| **LibreSSL as optional generalization probe** | ~4 h vs ~30 h for an independent library |

### 27 August — v3

| Decision | Effect |
|---|---|
| **PQC detection cut** | `mlkem_encap` / `mldsa_sign` removed; corpus uniform at 15 programs across both versions |
| **Held-out rationale restated** | Version axis justified solely by FID version-specificity, not by the PQC boundary |
| **Framing narrowed** | Claim scoped to inventorying vulnerable crypto; see v4 for the terminology correction |
| **"No findings" reporting rule** | CBOM must not imply *already migrated*; report coverage alongside absence |

### 27 August — v4

| Decision | Effect |
|---|---|
| **Project renamed Quantum Readiness** | Replaces the "Project B" placeholder throughout |
| **v3 framing advice corrected** | "Quantum readiness" is a CISA/NSA/NIST term of art meaning cryptographic inventory of quantum-vulnerable crypto — precisely this tool's job. The v3 recommendation to say "vulnerability assessment" instead was wrong and is withdrawn. |
| **Claim sentence pinned** | *Supports quantum-readiness assessment by inventorying quantum-vulnerable cryptography in binaries existing tools cannot process* |
| **New citation for motivation** | CISA/NSA/NIST *Quantum-Readiness* factsheet, alongside PCI DSS 4.0 Req. 12.3.3 and NIST IR 8547 |

### Net impact

| Metric | v1 | v2 | Δ |
|---|---|---|---|
| Libraries | 4 + Rust stretch | 1 (2 versions) | −75% |
| Binaries | ≤494 | 240 | −51% |
| Tool columns | 4 | 3 | −25% |
| Programs | 13 | 15 | +15% |
| Positive pairs / config | ~14 | 19 | +36% |
| Ghidra time per full pass | ~22 h | ~11 h | −50% |
| Library builds | 9 | 4 (5 from v5: the probe build) | −56% |

Fewer binaries, **more evidence per binary**. The program count rose while the corpus shrank, because the cuts came from the expensive axis (libraries) and the additions went to the cheap one (programs).

### 14–15 September — v5

| Decision | Effect |
|---|---|
| **§3.3 premise inverted (T)** | Stock asm builds carry the AES tables; `no-asm` changes their byte order, not their presence (1 Sept log §4, §7). Signature file carries both orders and the inverse S-box. |
| **Decision 9: `no-asm` is a subset probe, not an axis** | One build, ≤5 programs, static, -O0, `asm=false`; rows outside the 240 and the held-out split; one Table 4 row (14 Sept log §4). Library builds 4 → 5. |
| **Table 6 complete** | 3.5 column 5 Sept (Q2/Q3), 3.3.1 column 15 Sept (`step4b/results/t6_331/`); identical. DES ⚠ in both; TDEA ✓ default in both. |
| **§9 schema** | `opt` → `prog_opt` + `lib_opt`; `probe` added; `library_build_id` = `build_openssl.sh` id; `image_base` pending the Window 3 static-PIE decision. |
| **One-evening rule retired** | No Table 6 cell needed it. |

### 17 September - v6

| Decision | Effect |
|---|---|
| **§4.1 future work premise superceded** | "PQC detection in stripped static binaries is unpublished" was an assumption made on on 27 Aug which has been proven invalid; Kestrel (arXiv 2608.25122, Aug 2026, ref [11]) does it from NTT constant tables. §4.1 paragraph rewritten: Kestrel is the complement; the open future-work item becomes hybrid pairing recognition. No table, schema, or corpus change.

### 18 September - v7

| Decision | Effect |
|---|---|
| **Static-PIE: keep PIE, add `image_base`** | Measured on `aes_331` (static, `DYN`, linked base 0): Ghidra base `0x100000`, shift `0x100000` (18 Sept log §1). Field added to §9; detector computes the shift from the ELF header, so non-PIE inputs are the shift-0 case. `-no-pie` rejected: equal cost, less general. |
| **`config` label written explicitly** | Held-out C1 and C5 share `lib_opt`, `linkage` and `stripped` and differ only in `prog_opt`, so the v5 rule deriving the label from those three fields could not tell them apart. §9 gains a `config` field set by the generator config; rule sentence rewritten. No table, schema-consumer, or corpus change beyond the two fields. |

### 18 September - v8 (second edit)

| Decision | Effect |
|---|---|
| **`no-asm` probe programs named** | `aes128_cbc`, `aes256_gcm`, `rsa_keygen`, `rsa_sign_pss`, `tdes_cbc` — all five slots of decision 9's ≤5 used; AES and RSA at d=2, SHA-2 (internal via PSS) and TDEA at d=1. `composite_tls` and `negative_nocrypto` deliberately excluded (§3.3). `sha256_digest`-for-`tdes_cbc` was the one coin-flip slot; `tdes_cbc` taken to keep the probe clear of the `des_ecb` legacy-provider dependency. |
| **Probe rows unstripped (`config: C3`)** | Decision 9 fixed static and -O0 but not the symbol state; the ≤5 cap implies one state. Neither channel under test reads symbols, so stripping adds nothing to the contrast; unstripped lets a FID miss be named per function. |
| **Probe rows in `manifest.jsonl` under `probe: true`** | No separate probe manifest. Same exclusion mechanism as `split: heldout`; the Window 6 "same harness, no special path" box already assumed one input. §5 and §9 reworded; the §9 "dropped if a separate manifest is chosen" clause removed. File holds 240 `probe: false` + 5 `probe: true`; generator and analysis script assert both counts. |
| **Pre-registered probe result made per-family** | FID no cross-opt matches on any family; constant rules fire on AES, SHA-2, TDEA; silent on RSA *as on every build*. The RSA clause is stated so the cell cannot later be read as a probe-specific failure. Probe row paired with the dev-split C3 rows of the same five programs (§3.3, Table 4 note). |
| **`binary_id` uniqueness constraint recorded** | The flag route puts a probe binary and its C3 twin in one file with identical `program` + `config`; the id must carry `library_build_id` (or a `noasm` token) as well as whatever separates held-out C1 from C5. Constraint in §9; format itself still decided when the writer is written (18 Sept log §2). |

### 18 September - v9 (third edit)

| Decision | Effect |
|---|---|
| **Generator config committed** | `corpus/generator.toml` (commit `10a124b`): TOML, stdlib `tomllib`; `[builds]` lookup with a `libcrypto.a` sha256 guard; `prog_opt` / `linkage` / `strip` lookups; 16 config rows with explicit `strip_of`; 5 probe rows; 15 program entries. Closes the Window 3 probe box. Writing it out is what surfaced the two corrections below. |
| **§4 / Table 2 denominators corrected** | RSA 5 → 3, ECC 4 → 3. The v4 figures were the Pairs column summed per family, not a program count; the doc's own 19-pair total only holds with 3 and 3. No scoring impact — the analysis script derives `d` from the manifest — but the doc is what the tables are checked against. |
| **Ground-truth parameters fixed** | Most-deployed value everywhere (2048, P-256, ffdhe2048, AES-128/256, 3-key TDEA, SHA-256), varied only where a Table 5 row would otherwise be single-valued: `rsa_encrypt_oaep` at 3072. `dhparam_gen` records `prime_bits`, not a group — it generates one. Sources are written *to* the config; a value change after freeze is an unfreeze. |
| **Table 5 single-valued rows named** | TDEA (one program, 3-key) and EC curve (one curve by design) cannot distinguish recovery from assumption; the script marks them and their cells read as "did not contradict". A 2-key TDEA program is the fix, deferred on the same standing as the third DH program. ECDSA-vs-ECDH scores from `role`; `composite_tls` excluded from that row. |
| **`role` vocabulary and `mode`** | `sign`, `encrypt`, `keygen`, `agree`, `digest`, `mac`, `internal`, validated by the writer. `mode` recorded on symmetric entries, scored nowhere. No harness or detector impact — neither reads truth. |
| **`binary_id` format fixed** | `{library_build_id}__{program}__{config}`; `__` because the three parts use `.`, `-` and `_` between them. 245/245 unique over the committed config; both §10.5 collision pairs verified. Primary key of `results.jsonl`, fixed before the first result exists. |
| **Writer rules 1–11 listed in §9** | Includes two new ones: a failing functional check yields no row (the 240 assertion then catches a failed build), and the writer hashes the file it wrote (one source for the freeze manifest). |
| **Slim LTO archive** | `3.5.8-LTO` was built without `-ffat-lto-objects`; C11/C12 programs compile and link `-flto` (config `[prog_opt.LTO]`). Linker maps from those links carry `.lto_priv.N` / `.constprop.N` renames — the `linked_not_reachable` extraction matches by prefix (Window 3 annotation box). |

### 21 September - v10

| Decision | Effect |
|---|---|
| **Linkage shape: "static" = static `libcrypto.a`, dynamic libc** | The step 4B link line (`aes_b1`, `aes_331`) had no `-static`; the 18 Sept `image_base = 0x100000` measurement was taken on that shape (PIE `DYN`, linked base 0). `-static` on the PIE-default toolchain yields a non-PIE `ET_EXEC` at `0x400000`, which would fail writer rule 10 on every static row and put the corpus on a different shape from every (T) result to date. `[linkage.static]` in `corpus/generator.toml` changed: `-static` removed, `-lpthread -ldl` added to both linkages (`5a81c82`). §3.2 defines the term; §9 `image_base` and config-file bullets updated. Fully static, if ever wanted, is `-static-pie`. **Correction:** the 18 Sept addendum §4 ("`[linkage.static]` adds `-static`") is superseded by `5a81c82`. |
| **Programs hand-written to a spec, not ported from `demos/`** | `corpus/programs/CS6727_Program_Sources_Spec.md` (`f89f05a`): one row per program with embedded inputs, operation, internal checks and exact expected stdout; a shared five-step skeleton (SETUP / MAKE / OPERATE / VERIFY / REPORT, single `fail:` exit); known-answer vectors marked by confidence until each program's first (T) run. The v4 "port OpenSSL's own examples" sentence in §4 is replaced. No table, schema-consumer or corpus change. |
| **Functional check made mechanical; writer rule 12** | Pass = exit 0 **and** stdout equal to the program's expected `<name> PASS <param>=<value> ...` line. The pairs are the program's `params` read back from the OpenSSL object (or asserted on it before a literal is printed); the writer compares them with the config entry (rule 12) — the enforcement of "sources are written to the config", replacing the 18 Sept [rec] "assert visible values at build time". §9 `functional_check` bullet and rules list updated. |
| **First program source: `des_ecb` (T)** | `corpus/programs/des_ecb.c` (`877a253`): DES-ECB known-answer test (`133457799BBCDFF1` / `0123456789ABCDEF` → `85E813540F0AB405`) plus round-trip; loads `default` then `legacy` explicitly; asserts ECB mode and 8-byte key on the fetched cipher. Linked against frozen `3.5.8-O2` `libcrypto.a` with the 4B line: `des_ecb PASS mode=ECB`, exit 0, `pie executable, dynamically linked`, 23 `DES_` text symbols, no `OPENSSL_MODULES` path. Table 6 DES note marked verified; Window 3 `des_ecb` box closed. |

### 30 September – 1 October - v11

| Decision | Effect |
|---|---|
| **Decision 10: findcrypt-yara on all six static rows** | The August options were keep C3/C4/C7/C8 or swap to C7/C8/C11/C12; the doc's own cost note named the restriction as bookkeeping, and findcrypt is a sub-second scan outside Ghidra, so the third option costs nothing. Taken on the member-set evidence — C3, C7 and C11 images of a program carry the identical 852 members (fourteen programs, 29–30 Sept log §1) and findcrypt reads neither symbols nor linkage — with the six-file `sha256_digest` scan pre-registered as the *confirmation*, not the decision. Measured 1 Oct: identical constant-rule hits on all six. Table 1 and Table 3b lose their C11/C12 dashes; Table 3a reads "all static rows"; the Window 7 findcrypt box means six rows. **[rec → accepted]**; 29–30 Sept log §3. |
| **Decision 11: LibreSSL probe out** | No probe of any kind; the archive-only middle option (build `libcrypto.a`, scan the members in Window 7) declined with it. Grounds in order: the 3 Oct freeze limit and footnote 3; the four-hour estimate rests on the corpus programs compiling against LibreSSL, and they use the OpenSSL 3 provider-era API throughout (recollection, not verified; the ruling does not rest on it); the scope answer still pending. §1 paragraph superseded; LibreSSL leaves future work. **[rec → declined]**; 29–30 Sept log §3. |
| **Future work: mbedTLS / wolfSSL and the embedded axis** | Replaces LibreSSL in §4.1: independent implementations the target population ships; config plus corpus on the generator as built; three (V)-pending points — mbedTLS's RAM-computed AES tables (`MBEDTLS_AES_ROM_TABLES`), ARM/Thumb-2/`-Os`/raw images breaking two channels and `image_base`, static-only as the population's default (a motivation sentence). 29–30 Sept log §5. |
| **Rule-set run measured: neither baseline has the perlasm `Te` order** | findcrypt-yara `044644b` and kionactf `1b1c7bf` over `aes_b1`/`aes_b2`, the negative and the six `sha256_digest` rows (1 Oct log). Both sets carry C-order `Te0` and the S-boxes (kionactf also `Te1`–`Te3`, `Td0`–`Td3`, `rcon`); neither the perlasm order; on a stock asm build findcrypt sees AES through the S-boxes alone, kionactf adds three instruction rules written against OpenSSL's assembly. Neither set has any RSA, ECC or DH rule. §3.3 note; `detector/signatures.toml` is the only list with all three AES forms. |
| **findcrypt is symbol-sensitive through its string rules** | `OpenSSL_DSA` (ASCII `$a…` strings) fires on C3/C7/C11 and not on C4/C8/C12 — it matches `.symtab`. The v4 "stripped and unstripped identical" expectation is qualified to the constant rules in the Table 1 note; DSA is out of vocabulary, no cell moves. Decision 10's "the only way the six can differ is LTO" is likewise qualified to constant rules. |
| **Table 3b scores rule presence, not instance counts** | findcrypt's counts move with optimization level (initial-value immediates 4× at -O0, 1× at -O2/LTO; one string 2× → 22× under LTO) and kionactf's short patterns match inside `.symtab`; the rule *set* is what is invariant. A family counts once per binary when any rule mapped to it fires. The rule-name → family map is part of the Window 7 scoring rule; `DES_Long` (`SPtrans[1]`) is the DES/TDEA rule, `DES_sbox` never fires on OpenSSL (correction to the 28–29 Sept log §3 and `signatures.toml`, `b672d88`). |
| **Negative: out-of-vocabulary reports from both baselines** | findcrypt: `CRC32_poly_Constant` only — `CRC32_table`'s pattern is big-endian and cannot match an x86 word table (spec §3.3 pre-registration corrected, 1 Oct log §6). kionactf: `rc4_ksa`, a `cmp reg, 256` loop-bound rule under `any of them`, on the permutation self-check — unplanned. Both Table 3a cells under the Window 7 rule. |
| **kionactf's instruction rules are optimization-dependent** | Its DES rules fire on the -O2 and LTO `sha256_digest` rows and on neither -O0 row, over an identical member set; its perlasm-targeted AES and SHA-2 rules fire on all six. The README's "more robust than FLIRT" claim (register renaming, reordering, outlining, junk insertion — ordinary compiler behaviour across levels) measured against itself: the Q4 asm-survives / C-doesn't split in a second tool. Feeds the Window 8 FID-honesty and rule-set-gap paragraphs; kionactf stays a related-work comparison, not a tool column. |
| **§9: `linked_not_reachable` shape; writer rules 13–14; `signatures.toml`** | List of family strings in `families` order from `member_families` over the map's members minus truth; `[]` on the negative, `null` on dynamic rows; example row corrected to the measured `rsa_sign_pss` value. Rule 1 covers `libcrypto.so.3` (27 Sept); rule 8's build half excludes LTO member diagnostics (28 Sept); rule 13 the `LD_LIBRARY_PATH` pin and `ldd` assert (27 Sept); rule 14 the annotation (29 Sept). `detector/signatures.toml` recorded as the detector's lookup data with the duplicated-vocabulary assert. Carries the 28–29 Sept log §7 item 4. |

### 1–2 October - v12

| Decision | Effect |
|---|---|
| **Corpus frozen 1 Oct, as built** | `--split all --probes`, 245/245 first pass, ~7 min; `corpus/manifest.jsonl` + `corpus/SHA256SUMS` (`9144053`), `corpus/FREEZE.md` (`06d4c93`), `corpus/bin/3.3.1-O2/` sealed, snapshot 6 at `e9afef5`. Footnote 3 applies from here. §5 records it; §6 the seal. 1 Oct freeze log §2–§5. |
| **Duplicate-hash set: 34 groups, held-out dynamic rows = dev rows** | The freeze box predicted the negative's six pairs; the independent `sha256sum` pass found 28 cross-version pairs besides — every OpenSSL program's held-out C1 and C5 is byte-identical to its dev C1 / C5, because a dynamic link records `NEEDED libcrypto.so.3` and no version. Ruled freeze-as-built: a property of dynamic linking, not a build fault. Consequences recorded where they land: §1 (like-for-like qualified), §5 (the set), §5.1 (harness keyed on `binary_id`, never content hash), §6 (the version test is C7/C8; QED-loading question), Table 7 note, §8. **[rec → accepted]**; 1 Oct freeze log §4. |
| **Harness refuses `split == heldout` until the detector-freeze marker exists** | The `d---------` seal is permissions on a single-user box; the mechanism that stops a run is the harness reading the manifest entry and refusing, writing nothing, before the marker file exists; exercised once on a held-out `binary_id`, refusal logged (Window 6 box). §6. **[rec → accepted]**. |
| **3.3.1 links 790 members** | RSA 38 / AES 32 vs 3.5.8's 41 / 34, the other five families identical — a version difference in the archive, same family-list shape; stated so the 852 → 790 drop is never read as a regression. §9. 1 Oct freeze log §1. |
| **§9 example row replaced with a written row** | Verbatim held-out C1 row from `9144053`, writer field order; `strip_of`, `providers`, `source_sha256`, `build_command` in; `target`, `build_flags`, `path` out, each with its reason. Carries the 30 Sept – 1 Oct log §7 item 5. |
| **FID channel design: one FIDB per 3.5 optimization level** | Ruled against the one-FIDB (unknown-build) and both-reported options. Grounds: a production detector could ship a FIDB per level, and the per-level build was committed to the instructors. `-O0` and `-O2` FIDBs from the archive members as in Q4; the LTO FIDB from a generic unstripped program outside the corpus, linked static at LTO, because the slim archive is GIMPLE (a fat-LTO rebuild would fingerprint the per-file `-O2` fallback, not LTO code); method recorded when built. Anticipated, based upon the nature of LTO optimization, and acceptable: LTO will expose a limitation in the function-fingerprinting signal — the C11/C12 FID cells, RSA first, are the open result. No FIDB from 3.3.1. Table 4 note, §3.3, §8. **[rec → revised]** — Claude's lean was "both"; per-level chosen. |
| **Probe: two rows in Table 4, scored against the -O2 FIDB; no Table 4a** | Constant scan on the probe binaries and FID on the probe binaries against the -O2 FIDB, each paired with the dev C3 twins (`n/d (twin n/d)` as one form), ECC and DH `—`. Against the -O0 FIDB the probe would match its own C functions and show nothing. Purpose stated once: the independence of the constant-table signal from the function-fingerprinting signal. §3.3, Table 4, §8. **[rec → accepted]** (rows, not a table — the author's clarification). |
| **Scope: single-library, escalation noted** | No instructor answer by the freeze; proceeding single-library, the limitation §1 already states; second library only if ahead. Channels agnostic, data per-library; "nothing hardcodes OpenSSL" a Window 6 watch item. §1. 1 Oct freeze log §0. |

### 5 October - v13

| Decision | Effect |
|---|---|
| **`confidence` removed from the results contract** | The §9 example carried `"confidence": 0.8`; nothing in the doc defined, computed or scored it, and every channel would have written the same constant. A constant column in a results file is noise a reviewer asks about. A claim is three keys — `family`, `params`, `signals`; any weighting Table 4 ever wants is an analysis-script rule over `signals`. Dropped before the first row reached `results/results.jsonl`, so no row ever carried it. **[rec → revised]** — Claude's first lean was a `1.0` constant carried for the contract; the author took the drop. 5 Oct log. |
| **`signals` entry spelling** | `<channel>:<evidence>`; prefixes `constants`, `function_id`, `banner`, `reachability`. Table 4's rows are built by grouping on the prefix; the suffix keeps the row-level evidence (the `signatures.toml` row name on the constants channel). Merge rule when two channels claim one family: one claim, `signals` concatenated in channel order. §9 example rewritten in the ruled spelling. **[rec → accepted]**. 5 Oct log. |

### 7 October - v14

| Decision | Effect |
|---|---|
| **`fidb` on every results row** | The record string of the FIDB the row was scored against, `openssl:3.5.8:fidsrc:<level>`, written by the harness beside `tool_version`. The v12 Table 4 note required the probe row to "state which FIDB it was scored against" and gave the contract no field for it; now every row states it, and the harness proves it per row by asserting every Function ID bookmark names the same string. §9 example and bullet. **[rec → accepted]**. 7 Oct log. |
| **FIDB chosen by the harness from the row** | `--fidb <path>` removed. `lib_opt` → level, `probe: true` → `O2` (the one override, the 2 Oct ruling), file hashed against the 4 Oct values before attach, attached per row and detached in a `finally` so a crash never leaves the preference file populated. Held-out C7/C8 → the 3.5.8-O2 FIDB without a special case. **[rec → accepted]**. 7 Oct log. |
| **FID evidence is the bookmark, not the name** | Table 4's FID row counts Function ID bookmarks on every row; `.symtab` names on unstripped rows are never FID evidence. `Always Apply FID Labels` set so FID examines named functions; the default would zero C3/C7/C11 by construction. Default-vs-set measured once on C3 before the first committed row. Table 4 note. **[rec → accepted]**. 7 Oct log. |
| **Conflicts: unanimous or dropped** | A multi-name hash counts when every candidate maps to one family; across families it is dropped and the drop counted. Table 4 note. **[rec → accepted]** after a plain-terms restatement. 7 Oct log. |
| **Name → family table is a library profile** | `detector/profile.toml`, the "library profile" §9 named since v4; the banner regex joins it next. Six rows, token-boundary patterns, union semantics, an `exclude` list; every row measured on the three FIDB name universes before it was trusted (§9 italic paragraph). **[rec → accepted]**. 7 Oct log. |
| **LTO FIDB self-recognition excluded** | The LTO FIDB holds the generic program's own five surviving `run_*` bodies and dispatcher `main`, compiled from the corpus sources; a match on a C11/C12 `main` would be leakage, not detection. Excluded by name in the profile; every such match printed so the sweep measures whether it happened. Table 4 note. **[rec → accepted]**. 7 Oct log. |

### 13 October - v15

| Decision | Effect |
|---|---|
| **`fidb` record string: where Ghidra writes it** | §9 `fidb` bullet corrected: the Function ID analyzer writes the record into the matched function's plate comment, as `Library: openssl 3.5.8 fidsrc:<level>` (space-separated), not into the bookmark; the harness asserts against the plate comment. The row's `fidb` field keeps the colon form as the identifier. **[rec → accepted]**. |

### 15 October - v16

| Decision | Effect |
|---|---|
| **`banner:` is the program's algorithm-request name** | The §9 example's `banner:OpenSSL 3.5.8` cannot occur: no static corpus image carries the version text, and the library's marker strings name no family. The channel's rows are the request names, one family per row, measured on every dynamic corpus binary; Table 4 row relabelled "Identifying strings (program request names)", rules and limits in its note. **[rec → accepted]**. |
| **Loaded blocks only; the stripped/unstripped invariant** | A string channel that read `.symtab` would score the symbol table (FID ruling 1; findcrypt's `OpenSSL_DSA`). Banner signals on a stripped row equal its twin's by construction; the analysis script may assert it. **[rec → accepted]**. |
| **Every banner address goes to reachability** | The program's request string is referenced from the code that makes the request — the one reachability input with no provider dispatch in the way. The channel does not separate program copies from library copies; reachability labels each. **[rec → accepted]**, reversing an earlier lean to keep banner addresses out of `where`. |

### 17 October - v17

| Decision | Effect |
|---|---|
| **Reachability: three values over Ghidra's call graph** | `main` from the ELF entry point rebased by `shift` and asserted against Ghidra's entry set; *D* by direct calls, computed calls counted not followed, thunks walked not counted; each evidence address resolved to the functions whose instructions use it, a data-table reference counting as none; `reachable` / `blocked_indirect` / `not_reachable` as lower bound, gap and absence, the gap never folded. Table 4 note; §2.2 and Table 3b name the signal as the incidental mechanism. **[rec → accepted]** (rulings 24, 26, 28 of the 15–17 Oct log). |
| **Mid-table constants: nearest earlier instruction-referenced address, within 2 KiB** | A constant matched inside a table has no pointer at it; the walk back finds the table's start. The window is the longest signature table's length, because a wider walk lands on neighbouring objects — OpenSSL's `.rodata` is full of `__func__` strings referenced by their functions' error paths. Table 4 note. **[rec → accepted]** (rulings 25 and 29). |
| **`reachable` names its host** | `reachability:reachable:<host>` once per host, `main` spelled literally; the other two labels bare; every distinct label a claim's addresses earned, never one best label. Grounds: the library's initialisation and name-keyed dispatch give true `reachable` entries on every static row, and a row that names the host lets the Window 7 scoring rule separate `reachable:main` from them without the channel judging. §9; Table 4 note. **[rec → accepted]** (ruling 31). |
| **No profile exclusion for engine-registration names** | Excluding `ENGINE_register_*` from the FID name map would hide three of the four warm-up hosts rather than label them; the row records what was reached and the analysis script decides. **[rec → declined]** (ruling 30). |
| **Limits recorded** | Data-pointer-reached constants unhosted; nearest referencer only; LTO literal merging; `main` as the program side only on this corpus; the C3/C4 host-name difference under `FID_conflict:` labels. Table 4 note. |

### 27 October - v18

| Decision | Effect |
|---|---|
| **A fourth reachability value: `reachable_dispatch`** | The walk from `main` ends at the provider's computed calls, whose targets are data the program selects. The channel performs the provider's lookup on the file — request string → algorithm entry → dispatch table → implementation — and walks *D′(request)* from there; evidence hosted in *D′* and not in *D* is `reachable_dispatch`. Tested after `reachable`, before the gap; a weaker claim than `reachable` and kept separate. Table 4 note; §2.2 and Table 3b. **[rec → accepted]** (ruling 32). |
| **Seeds: the strings `main` alone references** | A request is a string an instruction in `main`, and only `main`, points at; the library's own copies of request names are hosted by library code or by nothing and never seed. Known only after every banner address is hosted, hence two passes. **[rec → accepted]** (ruling 33); its failure under literal merging recorded as a limit, below. |
| **Name match: colon-separated, case-insensitive** | An entry's names string lists several spellings; a request matches when it equals one of them, compared case-folded as OpenSSL compares. Both corpus spellings (`SHA2-256`, `SHA-256`) resolve to the one SHA-256 entry; `RSA` does not match `RSA-PSS`. **[rec → accepted]** (ruling 34). |
| **Entry recognition by shape, from file data** | An entry is a pointer word to a matched names string whose next word points at a `provider=` string; the name-to-type pair tables, which also point at bare names, fail the test. The pointer words are found by scanning the file's bytes for the string's address, not through Ghidra's data references, which exist on the stripped twin and not on the unstripped one — the four-label twin invariant caught the difference before any row was committed. The dispatch pointer is read from Ghidra and from the file and must agree. **[rec → revised]**: the first form used Ghidra's references; the byte scan replaced it on the twin measurement (ruling 35, first half). |
| **Operation of a table: from the provider's query switch** | Walk back from an entry over 32-byte rows to the first row an instruction references; read the compare guarding the branch to that instruction. Two branch shapes read (`cmp; je → lea` and `cmp; jne elsewhere; lea`); *unknown* when the walk meets another table's terminator, or no readable compare guards the branch. **[rec → revised on the C3 measurement]**: the design first expected the table order to carry the operation; the switch does (ruling 35, second half). |
| **Operations the program asks for: `main`'s callees through the profile** | `[[api_operations]]`: API-name pattern → operation numbers and a role; `main`'s direct callees, named by FID label or import name, give the set. `EVP_PKEY_CTX_new_from_name` counts as key management; `EVP_DigestSignInit_ex` carries signature and digest. Routing drops an entry only when its table's operation is known and not in the set; *unknown* kept; no operations → routing off, every entry kept, printed. **[rec → revised]**: the first form read the operation from the fetch call's own argument; the callee table replaced it when the argument proved not to be a constant at the call (ruling 36). |
| **One *D′* per request, over all of its entries** | A request's entries, after routing, seed one walk; the request and its implementation stay paired, and the label names the request. Several requests to one program give several walks, kept apart. **[rec → accepted]** (ruling 37). |
| **Twin invariant extended to four labels** | The reachability signals of a stripped row and its unstripped twin are compared per family, host names with `FID_conflict:` stripped; the analysis script asserts it. Holds on the committed pair with the fourth label. **[rec → accepted]** (ruling 38). |
| **Scoring rule: own request or `main`** | A family is the program's when its claim carries `reachable:main` or `reachable_dispatch:<r>` with `r` one of its own request names (the banner rows map names to families). A `reachable_dispatch` naming another family's request is incidental — an implementation's walk crosses families (RSA key generation reaches the DRBG's AES and the bignum prime routines' DH code). `reachable:<library host>` separated by the host tally over the sweep. *The chain prints the tally is read from are reproducible (v21): the walk visits each function's callees in address order, so the parent recorded for a function reached by two callers is always the lower-addressed one; before that, Ghidra's unordered set decided, and two runs of identical code printed different routes to the same host — the labels and counts never moved, being set membership, but a quoted chain could not be re-run line for line.* Table 3b note, Table 4 note; stated once in Window 7. **[rec → accepted; the own-request qualifier added on the key-generation row's measurement]** (ruling 39). |
| **Dynamic analysis declined** | Running a binary under a tracer would show which provider actually answers a fetch and settle `reachable_dispatch` into `reachable`; it would also make the detector a dynamic tool, which is the design the project set out to compare against. Declined; the fourth label states the weaker claim and says so. **[rec → declined]**. |
| **Limits recorded** | Requests built at run time never found; the implementation's own computed calls a counted gap; a second name-keyed hop inside the library not taken; routing off or a table *unknown* over-approximates within the family, printed; literal merging under optimisation puts library co-hosts on the program's request strings, so the seeds rule as written seeds nothing on such rows and the row falls back to three values — the relaxation (`main` among the hosts) is the candidate revision, decided on an optimised static row before the sweep. Table 4 note. |

### 29 October - v19

| Decision | Effect |
|---|---|
| **Seeds: `main` among the hosts** | The first optimised static row through the channel seeded nothing, as the LTO row had: string literals are emitted as mergeable from `-O1` and the linker folds the program's request literals with the library's, so `main` is one host of several on every optimised static row — two-thirds of the development split. One comparison changes: an instruction in `main` references the string, whatever else does. Every unoptimised row seeds identically (each seed there had `main` alone), a library-only string still never seeds, and the one new admission is the merged literal the rule exists for. The LTO row now resolves and carries the fourth label. Table 4 note, limit (iv). **[rec → revised]** (ruling 33). |
| **Operation of a table: the dense-switch shape** | At `-O2` and LTO the provider's query function is a jump table, not a compare chain — a range check, a table of signed 32-bit offsets indexed by operation number, a computed jump — so neither compare shape read it, every optimised table was *unknown*, and routing kept every entry. The third shape reads the index of the slot whose offset lands on the table's `lea`; file data and disassembly only, no rebase. Read on the `-O2` and LTO digest tables; the compare shapes stay first, so unoptimised rows are untouched. Table 4 note. **[rec → revised]** (ruling 35, third shape). |
| **Limits refined** | A request's own literal that follows non-string data is not counted among its strings (a string start needs a NUL before it); no entry is lost, since entries come through the library's colon names strings. A cipher's core is behind the hardware-dispatch pointers inside *D′*, so a cipher's tables read `blocked_indirect` and the family is carried by `reachable:main`; a digest's constants earn the fourth label — the correction to the pre-registration that expected `DES_SPtrans` to read `reachable_dispatch` on the TDEA probe row. Every provider implementation reaches the DRBG, which names its cipher: an AES `reachable_dispatch:<another family's request>` is the expected incidental on most static rows. Table 4 note, limits (vi) and (x); the scoring-rule sentence. |
| **Probe rows measured** | Five rows through the committed detector, no special path: zero Function ID bookmarks on every row against the `-O2` FIDB; the constant rows as pre-registered (C-order `Te0`/`Td0` and the inverse S-box fire, the forward S-box and the perlasm order silent; `K256` and `DES_SPtrans` present; RSA never claimed); every program's request seeded and routed. The Table 4 probe rows are generated from these rows and their dev C3 twins by the analysis script; nothing in the contract changes. |

### 30 October - v20

| Decision | Effect |
|---|---|
| **Two harness modes** | `fresh`: new project, FIDB attached, full analysis, channels, row — the path as built. `extract`: the cached project opened, no import, no analysis, no attach, channels, row. "Rerun FID" is a rebuild, since FID runs inside the one analysis pass and its result is proven by the attach discipline, the FIDB hash and the plate comments; a third path that re-runs only the FID analyzer inside a cached project was declined as unmeasured and unneeded while the FIDBs are frozen. §5.1. **[rec → accepted]** (ruling 40). |
| **A sound cache: four asserts, one written by the harness** | Before `extract` trusts a project: the program's recorded executable hash equals the manifest's; the `Analyzed` mark is present; `Always Apply FID Labels` reads back as expected; every FID plate comment names the row's FIDB. **[rec → revised on the first run]**: the flat API's analysis call does not set Ghidra's `Analyzed` mark — a fully analysed cache read *not analysed* — so the fresh path sets it itself after analysis returns and reads it back; the mark now means "the fresh path finished analysis here", which is what the second assert wanted (ruling 41). §5.1. |
| **`tool_version` excludes the results file** | The dirty check that stamps `-dirty` ignores `results/results.jsonl`: the file is the harness's output, and a sweep that writes it in batches would otherwise stamp every batch after the first as unreproducible. The sequencing rule that counted a modified results file as a dirty tree is revised to match. §9. **[rec → accepted]** (ruling 42). |
| **`peak_rss_mb` is a high-water mark** | One process runs a batch; the figure climbs. Table 8's Peak RSS for the own detector is the maximum over the sweep; no harness change. Table 8 note. **[rec → accepted]** (ruling 43). |
| **Sweep in batches; the subset is the first two** | One invocation per program, logs per batch, known programs first; an interruption costs one row. The "~20-binary development subset" is the first two batches, 24 rows, not a maintained list. §5.1. **[rec → accepted]** (rulings 44, 45). |
| **LTO callees in `[[api_operations]]`** | Under LTO the public API call is inlined and `main` calls the internal function beneath it or a specialised copy; six LTO programs' callees named no operation and two dropped their own family's entries. Every pattern tolerates the suffix, `EVP_PKEY_generate` joins the key-generation row, and four rows name the internal functions measured as `main`'s direct callees on the LTO rows; `inner_evp_generic_fetch` deliberately not a row. Table 4 note; §9. **[rec → accepted]** (ruling 46). |
| **Twin assert on host classes** | A stripped LTO row's host can be Ghidra's placeholder where the LTO FIDB has no fingerprint for that program's build of the function (`EVP_PKEY_CTX_ctrl` on two rows); the assert compares `main` against every other host as one class, which is all the scoring rule reads. Replaces the `FID_conflict:`-stripping form. Table 4 note. **[rec → accepted]** (ruling 47). |
| **Operation of a table: the conditional-move shape** | The base provider's three-case query at `-O2` and LTO loads the table unconditionally and selects it with a `cmov` after the `lea`; the operation is the immediate of the compare above the `lea`, past any `mov`. Read on `base_encoder`; the three earlier shapes are tried first. Table 4 note. **[rec → accepted]** (ruling 35, fourth shape). |
| **Findings over the development split** | 185 rows, all `ok`, one `tool_version`; the LTO FIDB marks the C-runtime start-up bodies on every LTO row (unmapped, never a claim); RSA earns `reachable_dispatch:DH` on the DH programs through the RSAZ helpers; the host list measured and within ruling 39's classes; the five probe rows reproduced byte for byte across a code change; the cipher tables' *unknown* is limit (vi) exactly — 27 rows, 27 kept entries. Table 4 and 8 notes. |

### 31 October - v21

| Decision | Effect |
|---|---|
| **QED has no mode; the cell is phase 3** | The three phases are a pipeline; "normal" and "conservative" are phase 2 and phase 3 read as columns, the second a subset of the first. Table 1's QED cell is the trace from `main` (the paper's method); the import count is given beside it. One run, two reports. Table 1 note. **[rec → accepted]** (ruling 48). |
| **QED's library is `ldd`'s** | angr loads the binary alone; phase 1 resolves `NEEDED` through `ldd`, which follows `LD_LIBRARY_PATH`. Every QED run pinned to the row's build path; the resolved path from QED's report is the row's metadata; C1/C5 equal Table 1's unless an imported name's export differs between versions, checked by the analysis script. §6, Table 7 note, §9. **[rec → accepted]** (ruling 48). |
| **PyGhidra stays at 3.1.0** | `open_program` is deprecated, not removed; the pin makes the measured behaviour (re-open of a cached program, save at exit, the `Analyzed` mark) reproducible; replacing it would move the save/close discipline into the harness days before the freeze for no change in any result. Recorded in `versions.txt` and the report. **[rec → accepted]** (ruling 49). |
| **A claim-identical refactor needs no results rerun** | The committed rows stay valid against the promoted commit when the development split re-extracted under the new code is byte-identical in `detected` and every printed line but the chain paths is identical; the evidence is the two diffs. The channels file was so refactored before the freeze. **[rec → accepted]** (ruling 50). |
| **Chain prints made deterministic** | Callees visited in address order; two runs of identical code now print identical logs. No label or count can move. Table 4 note. **[rec → accepted]** (ruling 51). |
| **Detector frozen** | `docs/DETECTOR_FREEZE.md`: the commit, the hashes, the pins, what is frozen and what stays free, the claim-neutral-fix rule, and that a later library slice is a new corpus and a new freeze. The harness admits the held-out rows from this commit. §6. **[rec → accepted]** (ruling 52). |

### Open, decide before corpus freeze

*(v5: items 1, 3 and 5 closed — decision 9 on 14 Sept, Table 6 on 15 Sept, proposal submitted 1 Sept with the pinned claim sentence. v11: items 2 and 4 closed — decisions 10 and 11 on 30 Sept. All five closed; the list is kept as the record.)*

1. **`no-asm` axis** (§3.3) — the one live scope question. Would double library builds and corpus. Check at step 4B.
2. **findcrypt coverage**: keep C3/C4/C7/C8 or swap to C7/C8/C11/C12.
3. **Table 6 resolution** at step 4B, DES/TDEA especially. One-evening rule per cell.
4. **LibreSSL probe** in or out.
5. **Proposal language** — adopt the pinned claim sentence from §1; "readiness" is correct and should stay.
