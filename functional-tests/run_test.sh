#!/bin/bash
set -euo pipefail

cd "$(dirname "$(realpath "$0")")"
source env.bash

# Set finite fd limit so subprocesses inherit a sane value.
ulimit -n 10240

# Which proof backend the runner is built against.
#   native (default): debug build, no extra features. Fast iteration.
#   sp1:              release build with --features sp1. SP1 proving is
#                     unusably slow in debug.
ASM_PROVER_BACKEND="${ASM_PROVER_BACKEND:-native}"
export ASM_PROVER_BACKEND

case "$ASM_PROVER_BACKEND" in
  native)
    CARGO_ARGS=()
    TARGET_DIR="debug"
    ;;
  sp1)
    CARGO_ARGS=(--release --features sp1)
    TARGET_DIR="release"
    ;;
  *)
    echo "Unknown ASM_PROVER_BACKEND: $ASM_PROVER_BACKEND (expected: native|sp1)" >&2
    exit 1
    ;;
esac

pushd .. > /dev/null
cargo build --bin strata-asm-runner ${CARGO_ARGS[@]+"${CARGO_ARGS[@]}"}
# dbtool inspects the runner's storage DB in fn_asm_dbtool_test; it does no
# proving, so a debug build is enough regardless of the prover backend.
cargo build --bin dbtool
# asm-admin signs and broadcasts admin transactions for the tests that submit them.
cargo build --bin asm-admin
if [[ "$ASM_PROVER_BACKEND" == "sp1" ]]; then
  # Produces guest-builder/sp1/generated/{asm,moho}.elf and asm-predicate.txt. Every prover env
  # reads moho.elf, and the batch env proves with the local ASM guest. That build is opt-in, so
  # ask for it here; it compiles the newest spec
  # with the spec_v2 section of $ASM_PARAMS_PATH baked in. BUILD_VKEY also builds the ELF. The Moho
  # guest comes from a moho release. Guests for older specs come from ASM releases, and the prover
  # envs download them themselves.
  BUILD_VKEY=1 cargo build -p strata-asm-sp1-guest-builder --release
  ./contrib/fetch_moho_artifacts.sh
fi
TARGET_ROOT="${CARGO_TARGET_DIR:-target}"
if [[ "$TARGET_ROOT" != /* ]]; then
  TARGET_ROOT="$PWD/$TARGET_ROOT"
fi

BIN_PATH="$TARGET_ROOT/$TARGET_DIR"
RUNNER_BIN="$BIN_PATH/strata-asm-runner"
if [ ! -x "$RUNNER_BIN" ]; then
  echo "Expected runner binary not found: $RUNNER_BIN" >&2
  exit 1
fi

export STRATA_ASM_RUNNER_BIN="$RUNNER_BIN"
export PATH="$BIN_PATH:$PATH"
popd > /dev/null

uv run python entry.py "$@"
