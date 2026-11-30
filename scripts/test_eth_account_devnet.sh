#!/bin/bash

# Runs the `EthSigner` integration test on a fresh local `starknet-devnet`: an OpenZeppelin
# `EthAccountUpgradeable` account deploys itself with `DEPLOY_ACCOUNT`, then sends a transfer.
#
# Uses `starknet-devnet` from `PATH` when it matches the pinned version, and otherwise downloads
# that version. Supports Linux and macOS, on x86_64 and arm64.

set -euo pipefail

DEVNET_VERSION="0.12.0"
DEVNET_PORT="${DEVNET_PORT:-5000}"
DEVNET_URL="http://127.0.0.1:${DEVNET_PORT}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK_DIR="$(mktemp -d)"

cleanup() {
  if [ -n "${devnet_pid:-}" ]; then
    kill "$devnet_pid" 2>/dev/null || true
    wait "$devnet_pid" 2>/dev/null || true
  fi
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

case "$(uname -s)/$(uname -m)" in
  Linux/x86_64)  target="x86_64-unknown-linux-musl" ;;
  Linux/aarch64) target="aarch64-unknown-linux-gnu" ;;
  Darwin/x86_64) target="x86_64-apple-darwin" ;;
  Darwin/arm64)  target="aarch64-apple-darwin" ;;
  *) echo "no starknet-devnet build for $(uname -s)/$(uname -m)" >&2; exit 1 ;;
esac

# Reuse an installed devnet only when it is the pinned version, so a local run tests what CI tests.
installed=""
if command -v starknet-devnet >/dev/null; then
  installed="$(starknet-devnet --version 2>/dev/null | awk '{print $2}')"
fi

if [ "$installed" = "$DEVNET_VERSION" ]; then
  devnet="starknet-devnet"
else
  curl --fail --silent --show-error --location --output "$WORK_DIR/devnet.tar.gz" \
    "https://github.com/starknet-io/starknet-devnet/releases/download/v${DEVNET_VERSION}/starknet-devnet-${target}.tar.gz"
  tar -xzf "$WORK_DIR/devnet.tar.gz" -C "$WORK_DIR" starknet-devnet
  devnet="$WORK_DIR/starknet-devnet"
fi

"$devnet" --port "$DEVNET_PORT" --accounts 1 >"$WORK_DIR/devnet.log" 2>&1 &
devnet_pid=$!

curl --fail --silent --show-error --output /dev/null \
  --retry 10 --retry-all-errors --retry-delay 1 "$DEVNET_URL/is_alive"

# The predeployed account declares, deploys and funds the Ethereum account under test.
funder="$(curl --fail --silent --show-error "$DEVNET_URL/rpc" \
  --header "Content-Type: application/json" \
  --data '{"jsonrpc":"2.0","id":1,"method":"devnet_getPredeployedAccounts"}')"

export DEVNET_RPC_URL="$DEVNET_URL/rpc"
DEVNET_ACCOUNT_ADDRESS="$(echo "$funder" | jq --exit-status --raw-output '.result[0].address')"
DEVNET_ACCOUNT_PRIVATE_KEY="$(echo "$funder" | jq --exit-status --raw-output '.result[0].private_key')"
export DEVNET_ACCOUNT_ADDRESS DEVNET_ACCOUNT_PRIVATE_KEY

cd "$REPO_ROOT"
cargo test --locked -p starknet-rust-accounts --test eth_account -- --ignored
