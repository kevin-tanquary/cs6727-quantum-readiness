#!/usr/bin/env bash
# CS 6727 QED baseline install -- the QED venv that versions.txt records, built by script.
#
# Installs uv, a uv-managed Python 3.10, QED at its pinned commit under tools/qed, and
# the packages of qed-requirements.txt into tools/qed-venv. No sudo and no apt: it needs
# only git and curl, which setup.sh installs. Run from the repo root, after setup.sh.
# Safe to run again: each step is skipped when its result is already there.
set -e

UV_VERSION="0.12.10"                               # versions.txt
PY_VERSION="3.10.21"                               # versions.txt; angr 9.2.20 needs Python 3.10
QED_URL="https://github.com/norrathep/qed.git"     # where tools/qed was cloned from
QED_COMMIT="04c44fa"                               # versions.txt
QED_DESC_SHA256="8da8a3fd8ad5f8e7cb737c62c8271080cbc5a9edf5587fbdfd0d80e101b3a747"  # crypto_desc.py, versions.txt

cd "$(dirname "$0")"                               # the repo root, wherever it was called from
export PATH="$HOME/.local/bin:$PATH"               # where the uv installer puts uv

# --- uv, at the pinned version ---
if ! uv --version 2>/dev/null | grep -q "^uv $UV_VERSION "; then
  curl -LsSf "https://astral.sh/uv/$UV_VERSION/install.sh" | sh   # uv's own installer for that version
fi
uv --version | grep -q "^uv $UV_VERSION " || { echo "STOP: uv is not $UV_VERSION"; exit 1; }

# --- Python 3.10, managed by uv (Kali's own python3 is newer) ---
uv python install "$PY_VERSION"

# --- QED at the pinned commit ---
mkdir -p tools                                     # tools/ is ignored by git
[ -d tools/qed/.git ] || git clone "$QED_URL" tools/qed          # clone only when absent
git -C tools/qed checkout --quiet "$QED_COMMIT"                  # move to the pinned commit
[ "$(git -C tools/qed rev-parse --short=7 HEAD)" = "$QED_COMMIT" ] || { echo "STOP: tools/qed is not at $QED_COMMIT"; exit 1; }
# QED's library description is the file its phases 1 and 2 read; it must be the recorded one.
echo "$QED_DESC_SHA256  tools/qed/crypto_desc.py" | sha256sum -c -

# --- the QED venv, from the pin file ---
[ -x tools/qed-venv/bin/python ] || uv venv --python "$PY_VERSION" tools/qed-venv   # make it once
uv pip install --python tools/qed-venv/bin/python -r qed-requirements.txt           # exact versions only

# --- the script proves its own result ---
# 1. the venv's Python is the pinned one
tools/qed-venv/bin/python --version | grep -qx "Python $PY_VERSION" || { echo "STOP: the QED venv is not Python $PY_VERSION"; exit 1; }
# 2. what is installed equals the pin file, line for line (angr 9.2.20 and pycparser 2.22 are among the lines)
uv pip freeze --python tools/qed-venv/bin/python | diff - qed-requirements.txt || { echo "STOP: the QED venv differs from qed-requirements.txt (lines above)"; exit 1; }
# 3. angr loads -- the import that failed before pycparser was pinned
tools/qed-venv/bin/python -c "import angr" || { echo "STOP: angr does not import"; exit 1; }

echo "setup_qed.sh finished: uv $UV_VERSION, Python $PY_VERSION, qed $QED_COMMIT, venv equal to qed-requirements.txt"
