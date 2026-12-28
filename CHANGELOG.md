# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- **Breaking:** `AnyProvider` in `starknet-rust-providers` is now `#[non_exhaustive]`, so matches on it from outside the crate need a wildcard arm ([#220]).

### Fixed

- `ExecutionV3`, `DeclarationV3`, `AccountDeploymentV3` and `DeploymentV3` now always use gas amounts and gas prices that were set explicitly. Previously, with all three gas amounts set, explicit prices were replaced by block-derived ones unless all three prices were also set; otherwise every explicit value was replaced by an estimate ([#208]).

### Removed

- **Breaking:** Removed the deprecated `SequencerGatewayProvider` from `starknet-rust-providers`, together with the `sequencer` module, the `SequencerGatewayProviderError` re-export and the `AnyProvider::SequencerGateway` variant. Use `JsonRpcClient` instead ([#220]).

## [0.21.0] - 2026-12-22

### Added

- Add support for SNIP-9 outside execution in `starknet_rust::accounts::outside_execution` module ([#188]).
- Add Merkle tree construction and membership proofs ([#185]).
- `AccountSigner` trait in `starknet-rust-signers` for signers that serialize signatures in an account-defined layout. It is implemented for `LocalWallet` and `LedgerSigner`, and for `&T`, `Box<T>` and `Arc<T>` ([#190]).
- `EthSigner`, a secp256k1 signer producing five-felt Cairo `EthSignature` values, and `EthVerifyingKey` to verify them, behind the new `eth` feature ([#190]).
- `EncodedAccount`, an `Account` implementation that works with any `AccountSigner`, such as `EthSigner` with an Ethereum account contract ([#190]).
- `EncodedAccountFactory`, an `AccountFactory` implementation that deploys an account with `DEPLOY_ACCOUNT` signed by any `AccountSigner` ([#190]).
- `starknet_rust::accounts::account_verification` module with `verify_message_hash` and `verify_typed_data`, which verify a signature by calling the account's `is_valid_signature`, and `supports_interface` for SRC-5 interface checks ([#189]).

### Changed

- **Breaking:** Ledger integration is now compatible with `coins-ledger` 0.17. `LedgerSigner::new` is synchronous, and custom transports must implement `LedgerTransport` instead of the removed `LedgerAsync` ([#184]).
- **Breaking:** Ledger APDU status errors now surface through `LedgerError::TransportError`; the `UnknownResponseCode` and `UnsuccessfulRequest` variants were removed ([#184]).
- Building with the `ledger` feature on Linux now requires the `libudev` development package, such as `libudev-dev` on Debian and Ubuntu ([#184]).
- **Breaking:** `LocalWallet` and `LedgerSigner` now implement `AccountSigner` in addition to `Signer`, so an unqualified `signer.is_interactive(..)` call no longer resolves. Call it through `Signer::is_interactive(&signer, ..)` ([#190]).

## [0.20.1] - 2026-10-22

### Added

- `TryFrom<CompressedLegacyContractClass>` implementation for `LegacyContractClass` ([#176]).
- `From<LegacyEntryPointsByType>` implementation for `RawLegacyEntryPoints` ([#176]).
- `From<LegacyContractEntryPoint>` implementation for `RawLegacyEntryPoint` ([#176]).

## [0.20.0] - 2026-10-07

### Changed

- **Breaking:** Removed the redundant sequencer-specific `BlockId` in `starknet-rust-providers`. The sequencer gateway provider now uses the canonical `starknet_rust_core::types::BlockId` throughout ([#154]).
- **Breaking:** `LegacyContractClass.abi` type changed from `Vec<RawLegacyAbiEntry>` to `Option<Vec<RawLegacyAbiEntry>>` to preserve the `abi: null` vs `abi: []` distinction when computing Cairo 0 hinted class hashes ([#148]).
- `StarknetError` display messages now use the JSON-RPC error message instead of the Rust variant name, and string error data is formatted without debug quotes ([#160]).
- **Breaking:** `JsonRpcResponse`'s response `id` changed from `u64` to `Option<u64>`. A `null` or string `id`, which some servers return for errors raised before the request id is read, now deserializes to `None` and surfaces the server's error message instead of failing with a generic deserialization error ([#159]).
- **Breaking:** `JsonRpcClient::batch_requests` now surfaces the server's error when a batch is rejected as a whole (returned as a single JSON-RPC error object per the spec, e.g. exceeding the server's batch-size limit) instead of failing with a generic deserialization error; adds a `BatchError` variant to the transport error enums ([#163]).
- **Breaking:** `SubscribeError`, `UnsubscribeError`, `SubscriptionReceiveError` enums received new variant `MalformedMessage(Arc<SerdeJsonError>)` indicating that server's message couldn't be decoded. ([#169])
- **Breaking:** `eth-keystore` is now an optional dependency of `starknet-rust-signers`, behind a new `keystore` feature that is enabled by default. `SigningKey::from_keystore`, `SigningKey::save_as_keystore`, and `KeystoreError` require this feature. Crates that disable default features must enable `keystore` to use the keystore API. Crates that do not use keystores can now drop `eth-keystore` ([#170]).

### Fixed

- Cairo 0 hinted class hash computation for pre-0.10 artifacts: `patch_legacy_cairo_type` is now idempotent (previously double-spaced strings already containing `" : "`), legacy spacing is applied to `references[*].value` entries, and `abi: null` is preserved through the hinted-hash payload ([#148]).
- `NoTraceAvailableErrorData::status` is now of type `NoTraceAvailableStatus` instead of `SequencerTransactionStatus` ([#157]).

## [0.19.1] - 2026-05-18

### Added

- Generics support for derive macros `Encode` and `Decode` ([#45])

## [0.19.0] - 2026-04-14

### Added

- Support Starknet JSON-RPC `v0.10.2`
- New `StorageResponseFlag` enum and `StorageResult` type for `starknet_getStorageAt` with optional `INCLUDE_LAST_UPDATE_BLOCK` metadata.
- New `GetStorageAtResult` enum that handles both plain `Felt` and `StorageResult` response shapes.
- `contract_addresses` filter parameter on `starknet_getStateUpdate` requests.
- `InvalidProof` variant (error code 69) to `StarknetError`.

### Changed

- **Breaking:** `Provider::get_storage_at` now accepts an optional `response_flags` parameter and returns `GetStorageAtResult` instead of `Felt`.
- **Breaking:** `BroadcastedInvokeTransaction::proof` type changed from `Option<Vec<u64>>` to `Option<String>` (base-64 encoded big-endian packed u32 values).
- `SimulateTransactionsResult` and `TraceBlockTransactionsResult` wrapper structs removed from codegen; manually implemented enum variants in `types/mod.rs` are now the canonical types.

### Fixed

- `SigningKey::from_random` uses now a correct value for [Stark curve's order](https://docs.starknet.io/learn/protocol/cryptography#the-stark-curve) ([#98])
- `StarknetError::InvalidProof` error is now correctly mapped ([#125]).

### Removed

- Removed `event_count` and `transaction_count` from `sequencer::models::Block` in `starknet-rust-providers`, as these fields are not part of sequencer gateway block responses ([#101])

## [0.19.0-rc.2] - 2026-03-23

#### Fixed

- `StarknetError::InvalidProof` error is now correctly mapped ([#125]).

## [0.19.0-rc.1] - 2026-03-16

### Added

- Support Starknet JSON-RPC `v0.10.1` ([#120]).
- New `StorageResponseFlag` enum and `StorageResult` type for `starknet_getStorageAt` with optional `INCLUDE_LAST_UPDATE_BLOCK` metadata.
- New `GetStorageAtResult` enum that handles both plain `Felt` and `StorageResult` response shapes.
- `contract_addresses` filter parameter on `starknet_getStateUpdate` requests.
- `InvalidProof` variant (error code 69) to `StarknetError`.

### Changed

- **Breaking:** `Provider::get_storage_at` now accepts an optional `response_flags` parameter and returns `GetStorageAtResult` instead of `Felt`.
- **Breaking:** `BroadcastedInvokeTransaction::proof` type changed from `Option<Vec<u64>>` to `Option<String>` (base-64 encoded big-endian packed u32 values).
- `SimulateTransactionsResult` and `TraceBlockTransactionsResult` wrapper structs removed from codegen; manually implemented enum variants in `types/mod.rs` are now the canonical types.

## [0.19.0-rc.0] - 2026-02-24

### Added

- Support Starknet JSON-RPC `v0.10.1-rc.2` ([#103]).

### Fixed

- `SigningKey::from_random` uses now a correct value for [Stark curve's order](https://docs.starknet.io/learn/protocol/cryptography#the-stark-curve) ([#98])

### Removed

- Removed `event_count` and `transaction_count` from `sequencer::models::Block` in `starknet-rust-providers`, as these fields are not part of sequencer gateway block responses ([#101])

[#45]: https://github.com/software-mansion/starknet-rust/pull/45
[#98]: https://github.com/software-mansion/starknet-rust/pull/98
[#101]: https://github.com/software-mansion/starknet-rust/pull/101
[#103]: https://github.com/software-mansion/starknet-rust/pull/103
[#120]: https://github.com/software-mansion/starknet-rust/pull/120
[#125]: https://github.com/software-mansion/starknet-rust/pull/125
[#148]: https://github.com/software-mansion/starknet-rust/pull/148
[#154]: https://github.com/software-mansion/starknet-rust/pull/154
[#159]: https://github.com/software-mansion/starknet-rust/pull/159
[#163]: https://github.com/software-mansion/starknet-rust/pull/163
[#169]: https://github.com/software-mansion/starknet-rust/pull/169
[#170]: https://github.com/software-mansion/starknet-rust/pull/170
[#176]: https://github.com/software-mansion/starknet-rust/pull/176
[#184]: https://github.com/software-mansion/starknet-rust/pull/184
[#185]: https://github.com/software-mansion/starknet-rust/pull/185
[#188]: https://github.com/software-mansion/starknet-rust/pull/188
[#189]: https://github.com/software-mansion/starknet-rust/pull/189
[#190]: https://github.com/software-mansion/starknet-rust/pull/190
[#208]: https://github.com/software-mansion/starknet-rust/pull/208
[#220]: https://github.com/software-mansion/starknet-rust/pull/220
