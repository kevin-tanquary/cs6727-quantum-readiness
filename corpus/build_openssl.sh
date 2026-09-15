#!/usr/bin/env bash
# corpus/build_openssl.sh — frozen corpus library builds (Window 2).
#
# One shot per build: refuses to touch an existing build directory, so a
# frozen build can never be silently rebuilt. Never runs apt (footnote 2).
# The environment comes from setup.sh.
#
# Usage:   corpus/build_openssl.sh <build-id> [<build-id> ...]
#          corpus/build_openssl.sh all
# Ids:     3.5.8-O0   3.5.8-O2   3.5.8-LTO   3.3.1-O2   3.5.8-O0-noasm
#          (3.5.8-O0-noasm is the decision-9 subset probe: C kernels only,
#           so FID has nothing to match at -O0; constant rules unaffected)
#
# Each build appends one provenance block to corpus/lib-provenance.txt
# (committed) and leaves its tree under corpus/lib/<id>/ (ignored).
# Per-build pre-checks (timetable Window 2):
#   - CFLAGS: the requested -O flag is the LAST -O flag (Configure's own -O3
#     is appended first; gcc honours the last one) — prep doc §1.2 fact 1
#   - features: read from the Enabled / Disabled sections of
#     `perl configdata.pm --options`, never a flat grep
#   - `ossl_legacy_provider_init` present in libcrypto.a (no-module is
#     load-bearing for static legacy loading) — prep doc §1.2 fact 2
set -euo pipefail

ROOT="${CS6727_ROOT:-$HOME/cs6727}"
SRC="$ROOT/corpus/src"                    # tarballs + .sha256 sidecars (ignored)
LIB="$ROOT/corpus/lib"                    # build trees (ignored)
PROV="$ROOT/corpus/lib-provenance.txt"    # committed, append-only
LOGS="$HOME/cs6727-scratch/logs"          # make logs (outside repo)

# Differs from the 4B probe lines in one respect: no `no-shared`. The corpus
# needs libcrypto.so.3 for the dynamic configurations (C1/C2/C5/C6/C9/C10),
# so shared stays enabled and each build yields both .a and .so.
COMMON="linux-x86_64 no-module enable-legacy no-docs no-tests"

die() { echo "build_openssl: $*" >&2; exit 1; }
scrub() { sed "s#$HOME#\$HOME#g"; }       # standing rule 6(c): no literal home path

spec() {                                  # id -> "version|optflags|extra-configure-opts"
  case "$1" in
    3.5.8-O0)       echo "3.5.8|-O0|" ;;
    3.5.8-O2)       echo "3.5.8|-O2|" ;;
    3.5.8-LTO)      echo "3.5.8|-O2 -flto|" ;;
    3.3.1-O2)       echo "3.3.1|-O2|" ;;
    3.5.8-O0-noasm) echo "3.5.8|-O0|no-asm" ;;
    *) die "unknown build id '$1' (3.5.8-O0 | 3.5.8-O2 | 3.5.8-LTO | 3.3.1-O2 | 3.5.8-O0-noasm)" ;;
  esac
}

fetch() {                                 # version -> tarball verified against its sidecar
  local ver=$1 tgz="openssl-$1.tar.gz"
  local url="https://github.com/openssl/openssl/releases/download/openssl-$ver/$tgz"
  mkdir -p "$SRC"
  ( cd "$SRC" && wget -nc "$url" && { wget -nc "$url.sha256" || true; } )
  TGZ="$SRC/$tgz"
  TGZ_SHA=$(sha256sum "$TGZ" | cut -d' ' -f1)
  if [ -s "$TGZ.sha256" ]; then
    local want; want=$(awk '{print $1; exit}' "$TGZ.sha256")
    [ "$TGZ_SHA" = "$want" ] || die "$tgz sha256 $TGZ_SHA != sidecar $want"
    TGZ_CHECK="matches release sidecar $tgz.sha256 (same host — corruption check, not independent)"
  else
    TGZ_CHECK="no sidecar available — record and cross-check against openssl.org by hand"
  fi
}

features_of() {                           # sectioned read of configdata.pm --options
  perl configdata.pm --options | awk '
    /^Enabled features:/  { sec = "enabled";  next }
    /^Disabled features:/ { sec = "disabled"; next }
    sec != "" && NF > 0   { print sec, $1 }'
}

require_feature() {                       # <enabled|disabled> <feature>
  grep -qx "$1 $2" <<<"$FEATURES" || die "feature '$2' is not $1 (sectioned configdata check)"
}

build() {
  local id=$1 ver optflags extra
  IFS='|' read -r ver optflags extra <<<"$(spec "$id")"
  local dir="$LIB/openssl-$id"
  [ -e "$dir" ] && die "$dir exists — frozen builds are never rebuilt in place; remove it deliberately first"
  mkdir -p "$LIB" "$LOGS"
  fetch "$ver"

  local start=$SECONDS
  echo "== $id: openssl-$ver $extra $optflags"
  mkdir -p "$dir" && tar xzf "$TGZ" -C "$dir" --strip-components=1
  cd "$dir"

  # LTO: archive members are slim GIMPLE objects; gcc-ar/gcc-ranlib carry the
  # plugin so the archive index sees their symbols. Verified on Makefile below.
  local nm=nm ar_env=""
  if [ "$id" = "3.5.8-LTO" ]; then
    export AR=gcc-ar RANLIB=gcc-ranlib
    ar_env="AR=gcc-ar RANLIB=gcc-ranlib "
    nm=gcc-nm
  fi

  local configure_line="perl ./Configure $COMMON${extra:+ $extra} $optflags"
  # shellcheck disable=SC2086
  perl ./Configure $COMMON $extra $optflags > "$LOGS/build-$id.configure.log" 2>&1
  unset AR RANLIB

  # -- pre-check 1: -O flag last (and -flto present for LTO) --
  local cflags_line last_o want_o
  cflags_line=$(grep -m1 '^CFLAGS=' Makefile)
  last_o=$(grep -o -- '-O[0-3sg]' <<<"$cflags_line" | tail -1)
  want_o=$(grep -o -- '-O[0-3sg]' <<<"$optflags"    | tail -1)
  [ "$last_o" = "$want_o" ] || die "CFLAGS last -O is '$last_o', wanted '$want_o': $cflags_line"
  if [ "$id" = "3.5.8-LTO" ]; then
    grep -q -- '-flto' <<<"$cflags_line" || die "-flto missing from CFLAGS: $cflags_line"
    grep -qE '^AR=(\$\(CROSS_COMPILE\))?gcc-ar$' Makefile || die "Makefile AR is not gcc-ar"
  fi

  # -- pre-check 2: features, sectioned --
  FEATURES=$(features_of)
  local asm_state=enabled
  case " $extra " in *" no-asm "*) asm_state=disabled ;; esac
  require_feature enabled  shared      # .so needed for dynamic configurations
  require_feature "$asm_state" asm     # disabled only for the no-asm probe
  require_feature enabled  legacy
  require_feature disabled module
  require_feature disabled docs
  require_feature disabled tests

  # -- build --
  make -j"$(nproc)" build_libs > "$LOGS/build-$id.make.log" 2>&1 \
    || die "make failed — see $LOGS/build-$id.make.log"
  for f in libcrypto.a libssl.a libcrypto.so.3 libssl.so.3; do
    [ -s "$f" ] || die "$f not produced"
  done

  # -- pre-check 3: legacy provider compiled into libcrypto.a --
  local legacy_n
  legacy_n=$($nm libcrypto.a 2>/dev/null | grep -c ossl_legacy_provider_init || true)
  [ "$legacy_n" -ge 1 ] || die "ossl_legacy_provider_init not in libcrypto.a (legacy not static)"

  # -- LTO-specific: members really are LTO objects; the .so link saw -flto --
  local lto_note="n/a"
  if [ "$id" = "3.5.8-LTO" ]; then
    # Probe a C-compiled member: ~30 members are perlasm output (aes-x86_64.o
    # etc.) and are machine code by construction, never GIMPLE.
    local m=libcrypto-lib-cversion.o
    ar p libcrypto.a "$m" > /tmp/lto-probe.o 2>/dev/null
    [ -s /tmp/lto-probe.o ] || die "$m not found in libcrypto.a"
    local lto_secs; lto_secs=$(readelf -S /tmp/lto-probe.o | grep -c '\.gnu\.lto_' || true)
    [ "$lto_secs" -ge 1 ] || die "$m has no .gnu.lto_* sections — archive is not LTO"
    grep -q -- '-flto' <<<"$(grep -- 'libcrypto\.so\.3' "$LOGS/build-$id.make.log")" \
      || die "libcrypto.so.3 link line does not carry -flto"
    lto_note="$m: $lto_secs .gnu.lto_* sections; .so link line carries -flto"
    rm -f /tmp/lto-probe.o
  fi

  local wall=$((SECONDS - start))

  # -- provenance block (committed) --
  {
    echo "=================================================================="
    echo "build_id        : $id"
    echo "date            : $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
    echo "tree            : $dir"
    echo "openssl         : $ver"
    echo "tarball         : $TGZ"
    echo "tarball_sha256  : $TGZ_SHA"
    echo "tarball_check   : $TGZ_CHECK"
    echo "configure       : ${ar_env}${configure_line}"
    echo "CFLAGS          : $cflags_line"
    echo "features        : enabled shared legacy; $asm_state asm; disabled module docs tests (sectioned check passed)"
    echo "legacy_init     : $nm libcrypto.a | grep -c ossl_legacy_provider_init -> $legacy_n"
    echo "lto             : $lto_note"
    echo "archive_members : $(ar t libcrypto.a | wc -l)"
    echo "outputs         :"
    for f in libcrypto.a libssl.a libcrypto.so.3 libssl.so.3; do
      printf '  %-16s %12d bytes  %s\n' "$f" "$(stat -c %s "$f")" "$(sha256sum "$f" | cut -d' ' -f1)"
    done
    echo "toolchain       :"
    echo "  $(gcc --version | head -1)"
    echo "  $(ld --version | head -1)"
    echo "  $(ar --version | head -1)"
    echo "  $(strip --version | head -1)"
    echo "  $(ldd --version | head -1)"
    echo "  $(perl -v | grep -m1 -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | sed 's/^/perl /')"
    echo "dpkg            : $(dpkg-query -W -f='${Package}=${Version} ' gcc gcc-15 binutils libc6 libc6-dev 2>/dev/null)"
    echo "apt_holds       : $(apt-mark showhold | tr '\n' ' ')"
    echo "wall_seconds    : $wall"
    echo
  } | scrub >> "$PROV"

  echo "== $id done in ${wall}s; provenance appended to $PROV"
  cd "$ROOT"
}

[ $# -ge 1 ] || die "usage: $0 <build-id>... | all"
if [ "$1" = "all" ]; then set -- 3.5.8-O0 3.5.8-O2 3.5.8-LTO 3.3.1-O2 3.5.8-O0-noasm; fi
for id in "$@"; do spec "$id" > /dev/null; done   # validate all ids before starting any build
for id in "$@"; do build "$id"; done
