#!/usr/bin/env bash
# Quick, non-reproducible rebuild of the snip-36-prover-wasm executor with the Cairo 2.22
# crates, as used for the Sepolia run. Superseded by the change proposed upstream in
# starknet-innovation/snip-36-prover-wasm#29, which goes through the repository's own
# build script.
#
# WASM_REPO: a COPY of a prepared snip-36-prover-wasm checkout with
#            executor-rebuild.patch applied to build/sequencer.
# COMPILER_VENV: that repository's build/compiler-venv (for cairo-compile).
set -euo pipefail
cd "${WASM_REPO:?set WASM_REPO to the patched copy of snip-36-prover-wasm}"
unset STARKNET_PRIVATE_KEY RUSTFLAGS
export PYTHONDONTWRITEBYTECODE=1
export PATH="${COMPILER_VENV:?set COMPILER_VENV to build/compiler-venv}/bin:$PATH"
LLVM="${LLVM:-/opt/homebrew/opt/llvm@23/bin}"
export CC_wasm32_unknown_unknown="$LLVM/clang" AR_wasm32_unknown_unknown="$LLVM/llvm-ar"
export CARGO_ENCODED_RUSTFLAGS='--cfg'$'\x1f''getrandom_backend="wasm_js"'
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-10}"
start=$(date +%s)
CARGO_TARGET_DIR="$PWD/build/target-executor" RUSTC_WRAPPER= cargo +1.97.1 rustc --locked --release \
  --manifest-path build/sequencer/Cargo.toml -p browser_virtual_os --target wasm32-unknown-unknown \
  -- -C link-arg=-zstack-size=8388608
build/tools/bin/wasm-bindgen --target web --out-dir web/auth \
  build/target-executor/wasm32-unknown-unknown/release/browser_virtual_os.wasm
echo "BUILD_OK seconds=$(( $(date +%s) - start ))"
