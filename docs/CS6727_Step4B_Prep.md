# CS 6727 — Step 4B Prep

**Prepared:** 29 August 2026, with Claude (claude.ai). Scheduled window: week of Aug 31 – Sept 6 (open item 7).
**Resolves when done:** open item 7 (the four questions), item 15 (PyGhidra JVM heap), and the evidence inputs for freeze decisions 9–11. Export **snapshot 4** at the end.

**Provenance convention for this document:** **(T-sbx)** = executed this session in Claude's sandbox container (Ubuntu 24.04, gcc 13.3.0, binutils 2.42, single vCPU) against a freshly downloaded **OpenSSL 3.5.8** source tree. These are previews, not results — the mechanisms are source-level and should transfer, but every (T-sbx) claim must be re-run on the Kali/WSL2 environment before it goes in a log as (T). **(V)** = web-verified this session.

**Standing rule:** 4B builds are throwaway probes. The four *frozen* corpus library builds (3.5 at O0/O2/LTO + 3.3.1 at O2) happen in the Sept 7–13 window via `setup.sh`, after 4B's answers land. Do not promote a 4B build directory into the corpus.

---

## 0. The four questions, restated with their downstream consumers

| # | Question | Feeds |
|---|---|---|
| Q1 | Does the `no-asm` axis matter — are AES tables absent from stock asm builds? | Decision 9 (the one live scope question); Tables 1, 2, 4 |
| Q2 | Is 3DES in the **default** provider while single DES needs **legacy**? | Table 6 rows DES/TDEA; cost of `des_ecb` / `tdes_cbc` programs |
| Q3 | Table 6 — primitive availability, with flags recorded | Gates the generator loop |
| Q4 | Do FID databases survive an optimization-level change? | Detector architecture (per-build FIDBs?); the Table 4 RSA row's viability |

Q1–Q3 share the same two library builds. Q4 needs a third. All three configure lines are below.

---

## 1. Library builds (shared fixture for Q1–Q4)

### 1.1 Source

```bash
mkdir -p ~/cs6727/step4b && cd ~/cs6727/step4b
wget -nc https://github.com/openssl/openssl/releases/download/openssl-3.5.8/openssl-3.5.8.tar.gz
# 3.5.8 is the latest 3.5.x as of late Aug 2026 (V) — if a newer 3.5.x exists at
# download time, take it and record the exact version; it becomes library_version
# in the manifest.
tar xzf openssl-3.5.8.tar.gz
```

Build each variant in a **separate copy** of the tree (`cp -r openssl-3.5.8 b1-o2-asm` etc.) so the three builds coexist and nothing is reconfigured in place.

### 1.2 The three probe builds

| ID | Configure line (run as `perl ./Configure …`) | Purpose |
|---|---|---|
| **B1** | `linux-x86_64 no-shared no-module enable-legacy no-docs no-tests -O2` | default asm, static — Q1 (asm side), Q2, Q3, Q4 (FIDB source) |
| **B2** | `linux-x86_64 no-shared no-module enable-legacy no-asm no-docs no-tests -O2` | no-asm — Q1 (comparison side) |
| **B3** | `linux-x86_64 no-shared no-module enable-legacy no-docs no-tests -O0` | default asm at `-O0` — Q4 (cross-opt target) |

Then in each: `make -j$(nproc) build_libs` (probes need only `libcrypto.a`; add `make apps/openssl` in B1 if you want the CLI for Q3's list probes). Keep `apps` enabled — the built `apps/openssl` binary is the fastest Table 6 probe.

**Two configure facts, both verified (T-sbx) — these settle trap §9.3 and one new trap:**

1. **Flag ordering.** Configure's own default for `linux-x86_64` is `-O3`, and a user flag is **appended after it**: passing `-O0` yields `CFLAGS=-Wall -O3 -O0`. Because gcc honors the last `-O`, the appended flag wins — so the mechanism works, but the Makefile visibly carries both. **Verification command, run after every Configure:**
   ```bash
   grep -m1 '^CFLAGS' Makefile          # expect your -O flag LAST
   perl configdata.pm --options | less   # confirm no-shared/no-module/enable-legacy/no-asm as intended
   ```
   Corollary: the corpus "-O2" library builds must pass `-O2` explicitly; a bare Configure gives `-O3`, which is not on the axis.

2. **`no-module` is load-bearing, not optional (T-sbx).** First sandbox attempt used `no-shared enable-legacy` *without* `no-module`: legacy stayed enabled *as a module*, `make build_libs` never builds modules, and `OSSL_PROVIDER_load(NULL, "legacy")` **failed at runtime** in the static binary. Rebuilding with `no-module` compiled the legacy provider into `libcrypto.a` and the load succeeded. **Post-build check:**
   ```bash
   nm libcrypto.a | grep -c ossl_legacy_provider_init   # expect >= 1
   ```
   This is exactly the Table 6 footnote ("static build needs it enabled at configure time *and* loaded explicitly") made concrete — record the full working configure line as the answer. It must go into `setup.sh` / the generator config for the corpus builds.

### 1.3 Provenance to record per build

Append to `versions.txt` (or a `step4b-provenance.txt`): OpenSSL exact version + tarball sha256, full Configure line, `grep '^CFLAGS' Makefile` output, gcc/ld/strip versions, glibc (`ldd --version`), date. Everything below is meaningless without this block.

---

## 2. Q1 — the `no-asm` axis

### 2.1 Fixture

One minimal EVP AES program, linked statically against B1 and B2, plus a stripped copy of each. Save as `step4b/aes_test.c`:

```c
#include <stdio.h>
#include <openssl/evp.h>
int main(void){
    unsigned char key[16]={0}, iv[16]={0}, in[32]="attack at dawn", out[64];
    int len, total=0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex2(ctx, EVP_CIPHER_fetch(NULL,"AES-128-CBC",NULL), key, iv, NULL);
    EVP_EncryptUpdate(ctx, out, &len, in, 32); total+=len;
    EVP_EncryptFinal_ex(ctx, out+len, &len); total+=len;
    printf("ct bytes: %d, first: %02x%02x\n", total, out[0], out[1]);
    return 0;
}
```

```bash
gcc -O2 -I <build>/include -Wl,-Map=aes_<build>.map \
    -o aes_<build> aes_test.c <build>/libcrypto.a -lpthread -ldl
./aes_<build>                       # functional check: prints 48 ciphertext bytes
strip -o aes_<build>_stripped aes_<build>
```

### 2.2 Constant scan

Scan the **linked, stripped binaries** (not just the `.a` — presence in the archive is not presence in a program; the linker decides). Signature bytes, all little-endian where word-sized:

| Signature | Hex |
|---|---|
| AES forward S-box (first 16) | `637c777bf26b6fc53001672bfed7ab76` |
| AES inverse S-box (first 16) | `52096ad53036a538bf40a39e81f3d7fb` |
| AES Te word-table (0xa56363c6 LE) | `c66363a5` |
| SHA-256 K (first two words LE) | `982f8a4291443771` |
| SHA-512 K (first word LE) | `22ae28d7982f8a42` |
| DES SPtrans[0] (0x02080800 LE) | `00080802` |
| P-256 order fragment | `bce6faada7179e84` |

```python
import sys
sigs = {  # name: bytes.fromhex(...) per the table above
}
data = open(sys.argv[1],'rb').read()
for n,s in sigs.items():
    print(f"{n:22s}: {'PRESENT' if s in data else 'absent'}")
```

Run it on all four binaries (B1/B2 × unstripped/stripped). For attribution, also run it per-object on each `libcrypto.a` after `ar x` into a scratch dir — knowing *which object* carries a table tells you what the linker's pull decision depends on.

### 2.3 Sandbox preview — **the hypothesis appears to run backwards** (T-sbx)

§9.2's fear was: stock asm builds use AES-NI, so the S-box was never there, and `no-asm` is needed to make constant scanning meaningful. The sandbox run found the **inverse**:

| Stripped static AES binary | AES S-box | AES Te | SHA-256 K | DES SPtrans | P-256 |
|---|---|---|---|---|---|
| **B1 (default asm)** | **PRESENT** | **PRESENT** | PRESENT | PRESENT | PRESENT |
| **B2 (no-asm)** | **absent** | **absent** | PRESENT | PRESENT | PRESENT |

Mechanism, confirmed at source level: in the default build the tables live inside the **perlasm object** `aes-x86_64.o` (the generated assembly embeds its own Te/Td/S-box data, and the linker pulls that object alongside the AES-NI path because EVP's runtime dispatch references both). With `no-asm`, OpenSSL 3.5.8 compiles `crypto/aes/aes_core.c` under `OPENSSL_AES_CONST_TIME && !AES_ASM` — the **constant-time, table-free** software AES — so no S-box exists anywhere in the archive (verified by scanning all 1,021 objects: zero hits).

Two side observations from the same binaries, both detector-relevant:

- **Incidental-noise preview:** the trivial AES-only program's stripped static binary (5.3 MB) contained SHA-256 K, DES SPtrans, *and* P-256 constants — the EVP fetch machinery drags most of the default provider in. Table 3b's incidental counts will be substantial, and the linker-map annotation is doing real work.
- **Banner signal is asm-dependent too:** the CRYPTOGAMS attribution strings (`"… for x86_64, CRYPTOGAMS by <appro@openssl.org>"`) and a bare `3.5.8` string survive stripping in B1; the CRYPTOGAMS strings live in asm objects and vanish under `no-asm`. The version-banner detector channel partially rides on the asm axis.

### 2.4 Pass conditions and decision guidance

- **Smoke pass:** both binaries build, run, and emit ciphertext; scan script runs; per-object attribution reproduces (S-box only in `aes-x86_64.o` for B1, nowhere for B2).
- **Environment confirmation:** the Kali/WSL2 presence matrix matches the (T-sbx) matrix. If it doesn't, that divergence is itself the finding — record both toolchains and diff the linker maps.
- **Decision 9 input (do not decide during 4B; decide before freeze):** if confirmed, the stock-asm corpus already gives constant scanners their best case for AES, so `no-asm` is **not required to rescue the headline tables**. The axis survives as an optional *failure-mode generator* — "constant scanning silently fails on table-free builds (no-asm / constant-time C), a configuration real embedded vendors ship" — which argues for a **one-extra-build subset probe** (B2 + the 3 AES-family programs at C7/C8) rather than doubling the corpus. Also note `no-asm` moves two other signal channels: CRYPTOGAMS banners disappear, and every FID function body changes (asm vs C are entirely different functions).

### 2.5 Record

Presence matrix (4 binaries × 7 signatures) · per-object attribution for both `.a` files · binary sizes · the two linker maps · the `aes_core.c` `#if` line numbers as the mechanism citation · toolchain block from §1.3 · explicit note that 25–27 Aug §9.2 hypothesis is superseded in direction.

---

## 3. Q2 — 3DES provider placement

### 3.1 Fixture

`step4b/prov_test.c`, linked statically against **B1**:

```c
#include <stdio.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
static void probe(const char *name){
    EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, name, NULL);
    printf("%-14s : %s\n", name, c ? "FETCHED" : "not available");
    if (c) EVP_CIPHER_free(c);
}
int main(void){
    printf("-- default provider only --\n");
    probe("AES-128-CBC"); probe("AES-256-GCM");
    probe("DES-EDE3-CBC"); probe("DES-EDE-CBC"); probe("DES-ECB"); probe("DES-CBC");
    printf("-- after OSSL_PROVIDER_load(NULL, \"legacy\") --\n");
    OSSL_PROVIDER *legacy = OSSL_PROVIDER_load(NULL, "legacy");
    printf("legacy provider load: %s\n", legacy ? "OK" : "FAILED");
    probe("DES-ECB"); probe("DES-CBC");
    return 0;
}
```

### 3.2 Sandbox preview (T-sbx) — the §6 belief is confirmed

Against the B1-equivalent build:

```
DES-EDE3-CBC : FETCHED        (default provider — no legacy needed)
DES-EDE-CBC  : FETCHED        (2-key TDEA also default)
DES-ECB      : not available  (until legacy loaded)
legacy provider load: OK      (only with no-module — see §1.2 trap)
DES-ECB      : FETCHED
```

**3DES (both 3-key and 2-key) is in the default provider in 3.5.x; single DES is legacy-only.** The `tdes_cbc` program is as cheap as the AES ones. `des_ecb` needs one extra line (`OSSL_PROVIDER_load(NULL, "legacy")`) and the `no-module enable-legacy` configure flags.

### 3.3 Pass conditions

- Probe binary links **fully statically** against B1 and reproduces the matrix above on the real environment.
- Negative control: build the same probe against a `no-module` build *without* `enable-legacy` (or simply note the §1.2 first-attempt failure) so the ⚠ flag in Table 6 has a witnessed failure mode, not just a doc citation.

### 3.4 Record

The fetch matrix verbatim · the exact configure line that makes it work · a note for the generator: `des_ecb`'s source must contain the provider-load call, and the legacy provider's *other* algorithms (MD4, RC4, Blowfish…) get compiled into every `no-module enable-legacy` static image — check whether their constants land in binaries that never load legacy (feeds the incidental annotation, and possibly argues for enabling legacy only in the DES programs' link… except the library build is shared, so it lands everywhere; record and move on).

---

## 4. Q3 — Table 6 resolution

### 4.1 Probes

Two layers, both against B1:

**CLI layer** (fast, needs `apps` built):
```bash
./apps/openssl list -providers
./apps/openssl list -cipher-algorithms      # AES modes, DES-EDE3; add -provider legacy for single DES
./apps/openssl list -signature-algorithms   # RSA, ECDSA, ML-DSA…
./apps/openssl list -key-exchange-algorithms
./apps/openssl list -digest-algorithms      # SHA2-256, SHA2-512
```

**Fetch layer** (authoritative — proves the *static* link path, which is what the corpus uses). Extend `prov_test.c` with:
```c
#include <openssl/core_names.h>
static void probe_pkey(const char *name){
    EVP_PKEY_CTX *p = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);
    printf("%-8s : %s\n", name, p ? "FETCHED" : "not available");
    EVP_PKEY_CTX_free(p);
}
/* in main: */ probe_pkey("RSA"); probe_pkey("EC"); probe_pkey("DH");
static void probe_md(const char *n){
    EVP_MD *m = EVP_MD_fetch(NULL, n, NULL);
    printf("%-8s : %s\n", n, m ? "FETCHED" : "not available");
    if (m) EVP_MD_free(m);
}
/* SHA2-256, SHA2-512 */
```

### 4.2 Filling the table

| Primitive | 3.5.8 expected | Probe |
|---|---|---|
| RSA | ✓ | `probe_pkey("RSA")` |
| ECDSA/ECDH (P-256) | ✓ | `probe_pkey("EC")` + a P-256 keygen in the real program later |
| DH (ffdhe) | ✓ | `probe_pkey("DH")` |
| AES-128/256 | ✓ | Q1 fixture |
| SHA-256/512 | ✓ | `probe_md` |
| DES | ⚠ `no-module enable-legacy` + `OSSL_PROVIDER_load` | Q2 fixture — **already answered (T-sbx)** |
| TDEA | ✓ default provider | Q2 fixture — **already answered (T-sbx)** |

**3.3.1 column:** out of 4B's scope if the evening runs long. Two acceptable paths: (a) fill it the night the held-out library build runs (Sept 7–13 — still before the generator loop is written, so the gate holds); (b) if B1 finished fast, `wget` openssl-3.3.1, same configure line, `build_libs`, rerun both probe binaries — ~30 min of babysitting. Note (V): QED's own `openssl-install.sh` downloads **openssl-3.3.1** — direct confirmation the held-out version is like-for-like with their dataset.

### 4.3 Pass condition

Every Table 6 cell holds ✓/✗/⚠, and every ⚠ names its flag and its load call. One-evening rule per stubborn cell stands: a cell that fights past one evening becomes ✗ + cut program.

---

## 5. Q4 — FID survival across optimization levels

### 5.1 Shape of the test

Build a Function ID database from **B1's** (`-O2` asm) `libcrypto.a` objects, then apply it to stripped static binaries from (a) B1 itself — the **same-opt control** — and (b) **B3** (`-O0`) — the cross-opt measurement. If B2 exists anyway, an asm↔no-asm cross-application is a free third data point (expect ≈0; confirming that cheaply is worth one run).

### 5.2 FIDB generation

```bash
mkdir -p ~/cs6727/step4b/fid-objs/openssl/3.5.8/O2asm
cd       ~/cs6727/step4b/fid-objs/openssl/3.5.8/O2asm
ar x <B1>/libcrypto.a          # ~1,000 small .o files, full symbol names
```

The three-level directory (`openssl/3.5.8/O2asm`) is not cosmetic: Ghidra's `CreateMultipleLibraries` script derives **Library / Version / Variant** from path elements at a fixed depth under the chosen project root, so import the objects preserving this structure.

Pipeline (Ghidra 12.1; script names verified against the Ghidra source tree this session):

1. **Batch-import** the `.o` files into a Ghidra project under a folder mirroring the path above. PyGhidra loop or `analyzeHeadless <proj> -import <dir> -recursive`. Analyze with defaults.
2. **`CreateEmptyFidDatabase.java`** → e.g. `openssl35-O2asm.fidb`.
3. **`CreateMultipleLibraries.java`** against the imported root. Its prompts, in order (from the script source): duplicate-detection yes/no (+ results file if yes) → destination FidDb choice → project root folder → optional common-symbols file → LanguageID (`x86:LE:64:default`). Headless, these `ask*` calls read from a `CreateMultipleLibraries.properties` file; **for a smoke test the Ghidra GUI route (Tools → Function ID) is explicitly acceptable under the one-evening rule** — automate at harness time, not now.
4. **Apply:** import B3's stripped test binary into a scratch project, attach the `.fidb` (`AttachFidDatabase.java` or the Function ID plugin), enable the **Function ID analyzer** in the analysis options, analyze.

**Smoke-scale note:** analyzing ~1,000 objects is an hours-scale background job. For the evening, a subset FIDB from the crypto-relevant object families (`rsa*`, `bn*`, `ec*`, `sha*`, `aes*`, `des*`, `evp*` — a few hundred objects) answers Q4; the full-archive FIDB is a corpus-time overnight.

### 5.3 Counting matches

After analysis of a **stripped** binary, any function bearing a real name got it from FID (nothing else can name functions there). PyGhidra count:

```python
named = sum(1 for f in program.getFunctionManager().getFunctions(True)
            if not f.getName().startswith(("FUN_", "thunk_FUN_")))
total = program.getFunctionManager().getFunctionCount()
```

Report `named/total`, and separately spot-check that headline crypto entry points (`RSA_sign`-adjacent, `ossl_rsa_*`, `EVP_*`, `BN_mod_exp*`) are among the named set — the Table 4 RSA row lives or dies here.

### 5.4 Pass conditions

- **Pipeline pass:** a `.fidb` exists with a plausible record count, and the **same-opt control** (O2 FIDB → O2 stripped static binary) names a substantial fraction of functions including recognizable RSA/BN names. If the control fails, the pipeline is broken — fix before interpreting anything.
- **Measurement (no threshold):** cross-opt `named/total` for O2 FIDB → O0 binary. Whatever the number, it's the answer: near-zero ⇒ per-build FIDBs are mandatory (already the plan — 4 builds ⇒ 4 FIDBs) and the detector must try all of them per binary; partial survival ⇒ FIDB count can potentially be reduced and the degradation curve is a reportable result.
- Record wall time and RSS for the import+analyze of the object set — this calibrates the ~11 h full-pass estimate.

### 5.5 Item 15 closed here — PyGhidra JVM heap (verified against pyghidra 3.1.0 source this session)

PyGhidra ignores `analyzeHeadless`'s `MAXMEM` entirely (confirming the 27 Aug-evening note). It builds JVM args from `support/launch.properties` `VMARGS=` lines plus anything added via the launcher. Two working options:

```python
# per-run (must happen BEFORE any pyghidra.start()/open_program in the process):
from pyghidra.launcher import HeadlessPyGhidraLauncher
launcher = HeadlessPyGhidraLauncher()
launcher.add_vmargs("-Xmx4g")
launcher.start()
```
or persistently: add `VMARGS=-Xmx4g` to `<GHIDRA_INSTALL_DIR>/support/launch.properties` (PyGhidra parses `VMARGS` lines from that file). The per-run form belongs in the harness; the properties edit would be baked into snapshots — prefer the code path, and note the now-dead `MAXMEM` sed can come out of `setup.sh`.

---

## 6. QED install (same window, one-evening rule)

**Repository located and verified this session (V):** `https://github.com/norrathep/qed` (Rattanavipanon's account; README, `install.sh`, `qed.py` all match the paper — the paper states the implementation is public, and this is it).

- `install.sh`: apt deps (`python3-dev build-essential cmake autoconf libtool libssl-dev graphviz graphviz-dev`) then **`pip3 install angr==9.2.20`**, `matplotlib`, `pygraphviz`.
- Invocation: `python3 qed.py <binary_folder> <output_folder>`.
- `openssl-install.sh` in the repo pins **openssl-3.3.1** for its synthetic dataset (V) — the held-out version choice is exactly like-for-like.

**Trap to plan around:** `angr==9.2.20` is a 2022-era pin; it will almost certainly refuse to install under rolling Kali's current Python. Use a dedicated venv on an older interpreter (`uv venv --python 3.10` or pyenv) *inside* the one evening. Fallback if the pin fights past the evening: newest angr in the venv, record the deviation (results may differ from the paper's — note it in the harness metadata, since QED's phase-3 behavior is the thing being spot-checked).

**Pass condition:** QED runs end-to-end on either its own synthetic dataset or two local dynamically linked test binaries and emits a report. Record: repo commit hash, venv Python and angr versions (→ `versions.txt`), wall time, peak RSS. Run under `ulimit -v` + `timeout` from the first invocation — establish the habit before the angr phase meets a static binary.

---

## 7. Consolidated recording checklist (end of 4B)

1. `step4b-provenance.txt` — §1.3 block per build, QED commit + venv versions.
2. Q1 presence matrix + per-object attribution + linker maps + supersession note against §9.2's direction.
3. Q2 fetch matrix + the working static-legacy configure line (→ destined for `setup.sh` and the generator config).
4. Table 6, 3.5 column complete with flags; 3.3.1 column filled or explicitly deferred to the library-build night.
5. Q4: FIDB path + record count, same-opt control fraction, cross-opt fraction, spot-check name list, wall/RSS.
6. Item 15: heap mechanism chosen (add_vmargs in harness), `MAXMEM` sed slated for removal.
7. Dispositions: what this implies for decisions 9 (`no-asm` — likely subset-probe, not axis-doubling), 10 (findcrypt coverage — Q1's result makes the C7/C8 cells more interesting than feared), 11 (LibreSSL probe unaffected).
8. **Snapshot 4** exported after everything above is committed.

---

## 8. Corrections this document introduces (carry into the next log)

- **25–27 Aug §9.2 / tables §3.3 hypothesis** ("stock asm ⇒ no AES table; `no-asm` restores it") → **direction inverted** per (T-sbx): stock asm builds *carry* the tables (inside the perlasm object); `no-asm` *removes* them (constant-time C). Pending re-verification on the real environment.
- **26–27 Aug §6 belief** (3DES in default provider, single DES legacy-only) → **confirmed** (T-sbx), with the added `no-module` requirement for static legacy loading.
- **New trap:** `no-shared` alone does **not** make the legacy provider statically loadable — `no-module` is required; `make build_libs` never builds provider modules, so a module-configured legacy silently doesn't exist.
- **Configure default is `-O3`** for `linux-x86_64`; the corpus's "-O2" builds exist only because `-O2` is passed and appended last. Verification is one grep; make it unconditional in `setup.sh`.
