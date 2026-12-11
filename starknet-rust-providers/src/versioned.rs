use std::any::Any;

use async_trait::async_trait;
use semver::{Version, VersionReq};
use starknet_rust_core::types::{
    BlockHashAndNumber, BlockId, BroadcastedDeclareTransaction,
    BroadcastedDeployAccountTransaction, BroadcastedInvokeTransaction, BroadcastedTransaction,
    ConfirmedBlockId, ContractClass, ContractStorageKeys, DeclareTransactionResult,
    DeployAccountTransactionResult, EventFilter, EventsPage, FeeEstimate, Felt, FunctionCall,
    GetStorageAtResult, Hash256, InvokeTransactionResult, MaybePreConfirmedBlockWithReceipts,
    MaybePreConfirmedBlockWithTxHashes, MaybePreConfirmedBlockWithTxs,
    MaybePreConfirmedStateUpdate, MessageFeeEstimate, MessageStatus, MsgFromL1,
    SimulateTransactionsResult, SimulationFlag, SimulationFlagForEstimateFee, StorageProof,
    StorageResponseFlag, SyncStatusType, TraceBlockTransactionsResult, TraceFlag, Transaction,
    TransactionReceiptWithBlockInfo, TransactionResponseFlag, TransactionStatus, TransactionTrace,
};

use crate::{
    Provider, ProviderError, ProviderImplError, ProviderRequestData, ProviderResponseData,
};

const STARKNET_0_9_0: Version = Version::new(0, 9, 0);
const STARKNET_0_10_0: Version = Version::new(0, 10, 0);
const STARKNET_0_10_1: Version = Version::new(0, 10, 1);
const STARKNET_0_10_2: Version = Version::new(0, 10, 2);

/// A wrapper for a provider and its reported version.
#[derive(Debug)]
pub struct VersionedProvider<T> {
    inner: T,
    node_version: Version,
}

impl<T> VersionedProvider<T>
where
    T: Provider,
{
    /// Creates a versioned provider with the wildcard version requirement.
    pub async fn new(inner: T) -> Result<Self, ProviderError> {
        Self::from_req(inner, VersionReq::STAR).await
    }

    /// Creates a versioned provider from a semantic version requirement string.
    pub async fn from_requirements(inner: T, req: &str) -> Result<Self, ProviderError> {
        let req = VersionReq::parse(req).map_err(VersionedProviderError::InvalidRequirements)?;

        Self::from_req(inner, req).await
    }

    async fn from_req(inner: T, req: VersionReq) -> Result<Self, ProviderError> {
        let node_version: Version = inner
            .spec_version()
            .await?
            .parse()
            .map_err(VersionedProviderError::InvalidRequirements)?;

        req.matches(&node_version)
            .ok_or(VersionedProviderError::RequirementsNotMet(
                node_version.clone(),
            ))?;

        Ok(Self {
            inner,
            node_version,
        })
    }

    fn assert_version(&self, version: Version) -> Result<(), ProviderError> {
        self.node_version
            .ge(&version)
            .ok_or_else(|| VersionedProviderError::IncompatibleVersion(version).into())
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl<T> Provider for VersionedProvider<T>
where
    T: Provider + Sync + Send,
{
    /// Returns the version of the Starknet JSON-RPC specification being used
    ///
    /// Requires Starknet JSON-RPC `0.9.0` or later.
    /// [Starknet RPC 0.9.0 changelog](https://github.com/starkware-libs/starknet-specs/releases/tag/v0.9.0#whats-changed)
    async fn spec_version(&self) -> Result<String, ProviderError> {
        self.assert_version(STARKNET_0_9_0)?;
        Ok(self.node_version.to_string())
    }

    /// Returns the version of the Starknet being used.
    ///
    /// Requires Starknet JSON-RPC `0.10.0` or later.
    /// The JSON-RPC client reads the protocol version from the current block header.
    /// [Starknet RPC 0.10.0 changelog](https://github.com/starkware-libs/starknet-specs/releases/tag/v0.10.0#whats-changed)
    async fn starknet_version<B>(&self, block_id: B) -> Result<String, ProviderError>
    where
        B: AsRef<BlockId> + Send + Sync,
    {
        self.assert_version(STARKNET_0_10_0)?;
        self.inner.starknet_version(block_id).await
    }

    /// Get block information with transaction hashes given the block id
    ///
    /// Requires Starknet JSON-RPC `0.10.0` or later.
    /// The current block header includes the commitments and counts added in `0.10.0`.
    /// [Starknet RPC 0.10.0 changelog](https://github.com/starkware-libs/starknet-specs/releases/tag/v0.10.0#whats-changed)
    async fn get_block_with_tx_hashes<B>(
        &self,
        block_id: B,
    ) -> Result<MaybePreConfirmedBlockWithTxHashes, ProviderError>
    where
        B: AsRef<BlockId> + Send + Sync,
    {
        self.assert_version(STARKNET_0_10_0)?;
        self.inner.get_block_with_tx_hashes(block_id).await
    }

    /// Get block information with full transactions given the block id
    ///
    /// Requires Starknet JSON-RPC `0.10.1` or later.
    /// This version introduced transaction response flags.
    /// [Starknet RPC 0.10.1 changelog](https://github.com/starkware-libs/starknet-specs/releases/tag/v0.10.1#new-features)
    async fn get_block_with_txs<B>(
        &self,
        block_id: B,
        response_flags: Option<&[TransactionResponseFlag]>,
    ) -> Result<MaybePreConfirmedBlockWithTxs, ProviderError>
    where
        B: AsRef<BlockId> + Send + Sync,
    {
        self.assert_version(STARKNET_0_10_1)?;
        self.inner
            .get_block_with_txs(block_id, response_flags)
            .await
    }

    /// Get block information with full transactions and receipts given the block id
    ///
    /// Requires Starknet JSON-RPC `0.10.1` or later.
    /// This version introduced transaction response flags.
    /// [Starknet RPC 0.10.1 changelog](https://github.com/starkware-libs/starknet-specs/releases/tag/v0.10.1#new-features)
    async fn get_block_with_receipts<B>(
        &self,
        block_id: B,
        response_flags: Option<&[TransactionResponseFlag]>,
    ) -> Result<MaybePreConfirmedBlockWithReceipts, ProviderError>
    where
        B: AsRef<BlockId> + Send + Sync,
    {
        self.assert_version(STARKNET_0_10_1)?;
        self.inner
            .get_block_with_receipts(block_id, response_flags)
            .await
    }

    /// Get the information about the result of executing the requested block
    ///
    /// Requires Starknet JSON-RPC `0.9.0` or later.
    /// [Starknet RPC 0.9.0 changelog](https://github.com/starkware-libs/starknet-specs/releases/tag/v0.9.0#whats-changed)
    async fn get_state_update<B>(
        &self,
        block_id: B,
    ) -> Result<MaybePreConfirmedStateUpdate, ProviderError>
    where
        B: AsRef<BlockId> + Send + Sync,
    {
        self.assert_version(STARKNET_0_9_0)?;
        self.inner.get_state_update(block_id).await
    }

    /// Get the value of the storage at the given address and key
    ///
    /// Requires Starknet JSON-RPC `0.10.1` or later.
    /// This version introduced storage response flags and update-block metadata.
    /// [Starknet RPC 0.10.1 changelog](https://github.com/starkware-libs/starknet-specs/releases/tag/v0.10.1#new-features)
    async fn get_storage_at<A, K, B>(
        &self,
        contract_address: A,
        key: K,
        block_id: B,
        response_flags: Option<&[StorageResponseFlag]>,
    ) -> Result<GetStorageAtResult, ProviderError>
    where
        A: AsRef<Felt> + Send + Sync,
        K: AsRef<Felt> + Send + Sync,
        B: AsRef<BlockId> + Send + Sync,
    {
        self.assert_version(STARKNET_0_10_1)?;
        self.inner
            .get_storage_at(contract_address, key, block_id, response_flags)
            .await
    }

    /// Given an l1 tx hash, returns the associated `l1_handler` tx hashes and statuses for all L1 ->
    /// L2 messages sent by the l1 transaction, ordered by the l1 tx sending order
    ///
    /// Requires Starknet JSON-RPC `0.9.0` or later.
    /// [Starknet RPC 0.9.0 changelog](https://github.com/starkware-libs/starknet-specs/releases/tag/v0.9.0#whats-changed)
    async fn get_messages_status(
        &self,
        transaction_hash: Hash256,
    ) -> Result<Vec<MessageStatus>, ProviderError> {
        self.assert_version(STARKNET_0_9_0)?;
        self.inner.get_messages_status(transaction_hash).await
    }

    /// Gets the transaction status (possibly reflecting that the tx is still in
    /// the mempool, or dropped from it)
    ///
    /// Requires Starknet JSON-RPC `0.9.0` or later.
    /// [Starknet RPC 0.9.0 changelog](https://github.com/starkware-libs/starknet-specs/releases/tag/v0.9.0#whats-changed)
    async fn get_transaction_status<H>(
        &self,
        transaction_hash: H,
    ) -> Result<TransactionStatus, ProviderError>
    where
        H: AsRef<Felt> + Send + Sync,
    {
        self.assert_version(STARKNET_0_9_0)?;
        self.inner.get_transaction_status(transaction_hash).await
    }

    /// Get the details and status of a submitted transaction
    ///
    /// Requires Starknet JSON-RPC `0.10.1` or later.
    /// This version introduced transaction response flags.
    /// [Starknet RPC 0.10.1 changelog](https://github.com/starkware-libs/starknet-specs/releases/tag/v0.10.1#new-features)
    async fn get_transaction_by_hash<H>(
        &self,
        transaction_hash: H,
        response_flags: Option<&[TransactionResponseFlag]>,
    ) -> Result<Transaction, ProviderError>
    where
        H: AsRef<Felt> + Send + Sync,
    {
        self.assert_version(STARKNET_0_10_1)?;
        self.inner
            .get_transaction_by_hash(transaction_hash, response_flags)
            .await
    }

    /// Get the details of a transaction by a given block id and index
    ///
    /// Requires Starknet JSON-RPC `0.10.1` or later.
    /// This version introduced transaction response flags.
    /// [Starknet RPC 0.10.1 changelog](https://github.com/starkware-libs/starknet-specs/releases/tag/v0.10.1#new-features)
    async fn get_transaction_by_block_id_and_index<B>(
        &self,
        block_id: B,
        index: u64,
        response_flags: Option<&[TransactionResponseFlag]>,
    ) -> Result<Transaction, ProviderError>
    where
        B: AsRef<BlockId> + Send + Sync,
    {
        self.assert_version(STARKNET_0_10_1)?;
        self.inner
            .get_transaction_by_block_id_and_index(block_id, index, response_flags)
            .await
    }

    /// Get the details of a transaction by a given block number and index
    ///
    /// Requires Starknet JSON-RPC `0.9.0` or later.
    /// [Starknet RPC 0.9.0 changelog](https://github.com/starkware-libs/starknet-specs/releases/tag/v0.9.0#whats-changed)
    async fn get_transaction_receipt<H>(
        &self,
        transaction_hash: H,
    ) -> Result<TransactionReceiptWithBlockInfo, ProviderError>
    where
        H: AsRef<Felt> + Send + Sync,
    {
        self.assert_version(STARKNET_0_9_0)?;
        self.inner.get_transaction_receipt(transaction_hash).await
    }

    /// Get the contract class definition in the given block associated with the given hash
    ///
    /// Requires Starknet JSON-RPC `0.9.0` or later.
    /// [Starknet RPC 0.9.0 changelog](https://github.com/starkware-libs/starknet-specs/releases/tag/v0.9.0#whats-changed)
    async fn get_class<B, H>(
        &self,
        block_id: B,
        class_hash: H,
    ) -> Result<ContractClass, ProviderError>
    where
        B: AsRef<BlockId> + Send + Sync,
        H: AsRef<Felt> + Send + Sync,
    {
        self.assert_version(STARKNET_0_9_0)?;
        self.inner.get_class(block_id, class_hash).await
    }

    /// Get the contract class hash in the given block for the contract deployed at the given address
    ///
    /// Requires Starknet JSON-RPC `0.9.0` or later.
    /// [Starknet RPC 0.9.0 changelog](https://github.com/starkware-libs/starknet-specs/releases/tag/v0.9.0#whats-changed)
    async fn get_class_hash_at<B, A>(
        &self,
        block_id: B,
        contract_address: A,
    ) -> Result<Felt, ProviderError>
    where
        B: AsRef<BlockId> + Send + Sync,
        A: AsRef<Felt> + Send + Sync,
    {
        self.assert_version(STARKNET_0_9_0)?;
        self.inner
            .get_class_hash_at(block_id, contract_address)
            .await
    }

    /// Get the contract class definition in the given block at the given address
    ///
    /// Requires Starknet JSON-RPC `0.9.0` or later.
    /// [Starknet RPC 0.9.0 changelog](https://github.com/starkware-libs/starknet-specs/releases/tag/v0.9.0#whats-changed)
    async fn get_class_at<B, A>(
        &self,
        block_id: B,
        contract_address: A,
    ) -> Result<ContractClass, ProviderError>
    where
        B: AsRef<BlockId> + Send + Sync,
        A: AsRef<Felt> + Send + Sync,
    {
        self.assert_version(STARKNET_0_9_0)?;
        self.inner.get_class_at(block_id, contract_address).await
    }

    /// Get the number of transactions in a block given a block id
    ///
    /// Requires Starknet JSON-RPC `0.9.0` or later.
    /// [Starknet RPC 0.9.0 changelog](https://github.com/starkware-libs/starknet-specs/releases/tag/v0.9.0#whats-changed)
    async fn get_block_transaction_count<B>(&self, block_id: B) -> Result<u64, ProviderError>
    where
        B: AsRef<BlockId> + Send + Sync,
    {
        self.assert_version(STARKNET_0_9_0)?;
        self.inner.get_block_transaction_count(block_id).await
    }

    /// Call a starknet function without creating a Starknet transaction
    ///
    /// Requires Starknet JSON-RPC `0.9.0` or later.
    /// [Starknet RPC 0.9.0 changelog](https://github.com/starkware-libs/starknet-specs/releases/tag/v0.9.0#whats-changed)
    async fn call<R, B>(&self, request: R, block_id: B) -> Result<Vec<Felt>, ProviderError>
    where
        R: AsRef<FunctionCall> + Send + Sync,
        B: AsRef<BlockId> + Send + Sync,
    {
        self.assert_version(STARKNET_0_9_0)?;
        self.inner.call(request, block_id).await
    }

    /// Estimate the fee for a given Starknet transaction
    ///
    /// Requires Starknet JSON-RPC `0.10.2` or later.
    /// The current request types use this version's invoke proof encoding.
    /// [Starknet RPC 0.10.2 changelog](https://github.com/starkware-libs/starknet-specs/releases/tag/v0.10.2#whats-changed)
    async fn estimate_fee<R, S, B>(
        &self,
        request: R,
        simulation_flags: S,
        block_id: B,
    ) -> Result<Vec<FeeEstimate>, ProviderError>
    where
        R: AsRef<[BroadcastedTransaction]> + Send + Sync,
        S: AsRef<[SimulationFlagForEstimateFee]> + Send + Sync,
        B: AsRef<BlockId> + Send + Sync,
    {
        self.assert_version(STARKNET_0_10_2)?;
        self.inner
            .estimate_fee(request, simulation_flags, block_id)
            .await
    }

    /// Estimate the L2 fee of a message sent on L1
    ///
    /// Requires Starknet JSON-RPC `0.9.0` or later.
    /// [Starknet RPC 0.9.0 changelog](https://github.com/starkware-libs/starknet-specs/releases/tag/v0.9.0#whats-changed)
    async fn estimate_message_fee<M, B>(
        &self,
        message: M,
        block_id: B,
    ) -> Result<MessageFeeEstimate, ProviderError>
    where
        M: AsRef<MsgFromL1> + Send + Sync,
        B: AsRef<BlockId> + Send + Sync,
    {
        self.assert_version(STARKNET_0_9_0)?;
        self.inner.estimate_message_fee(message, block_id).await
    }

    /// Get the most recent accepted block number
    ///
    /// Requires Starknet JSON-RPC `0.9.0` or later.
    /// [Starknet RPC 0.9.0 changelog](https://github.com/starkware-libs/starknet-specs/releases/tag/v0.9.0#whats-changed)
    async fn block_number(&self) -> Result<u64, ProviderError> {
        self.assert_version(STARKNET_0_9_0)?;
        self.inner.block_number().await
    }

    /// Get the most recent accepted block hash and number
    ///
    /// Requires Starknet JSON-RPC `0.9.0` or later.
    /// [Starknet RPC 0.9.0 changelog](https://github.com/starkware-libs/starknet-specs/releases/tag/v0.9.0#whats-changed)
    async fn block_hash_and_number(&self) -> Result<BlockHashAndNumber, ProviderError> {
        self.assert_version(STARKNET_0_9_0)?;
        self.inner.block_hash_and_number().await
    }

    /// Return the currently configured Starknet chain id
    ///
    /// Requires Starknet JSON-RPC `0.9.0` or later.
    /// [Starknet RPC 0.9.0 changelog](https://github.com/starkware-libs/starknet-specs/releases/tag/v0.9.0#whats-changed)
    async fn chain_id(&self) -> Result<Felt, ProviderError> {
        self.assert_version(STARKNET_0_9_0)?;
        self.inner.chain_id().await
    }

    /// Returns an object about the sync status, or false if the node is not synching
    ///
    /// Requires Starknet JSON-RPC `0.9.0` or later.
    /// [Starknet RPC 0.9.0 changelog](https://github.com/starkware-libs/starknet-specs/releases/tag/v0.9.0#whats-changed)
    async fn syncing(&self) -> Result<SyncStatusType, ProviderError> {
        self.assert_version(STARKNET_0_9_0)?;
        self.inner.syncing().await
    }

    /// Returns all events matching the given filter
    ///
    /// Requires Starknet JSON-RPC `0.10.1` or later.
    /// This version introduced address lists in event filters.
    /// [Starknet RPC 0.10.1 changelog](https://github.com/starkware-libs/starknet-specs/releases/tag/v0.10.1#new-features)
    async fn get_events(
        &self,
        filter: EventFilter,
        continuation_token: Option<String>,
        chunk_size: u64,
    ) -> Result<EventsPage, ProviderError> {
        self.assert_version(STARKNET_0_10_1)?;
        self.inner
            .get_events(filter, continuation_token, chunk_size)
            .await
    }

    /// Get the nonce associated with the given address in the given block
    ///
    /// Requires Starknet JSON-RPC `0.9.0` or later.
    /// [Starknet RPC 0.9.0 changelog](https://github.com/starkware-libs/starknet-specs/releases/tag/v0.9.0#whats-changed)
    async fn get_nonce<B, A>(&self, block_id: B, contract_address: A) -> Result<Felt, ProviderError>
    where
        B: AsRef<BlockId> + Send + Sync,
        A: AsRef<Felt> + Send + Sync,
    {
        self.assert_version(STARKNET_0_9_0)?;
        self.inner.get_nonce(block_id, contract_address).await
    }

    /// Get merkle paths in one of the state tries: global state, classes, individual contract.
    /// A single request can query for any mix of the three types of storage proofs (classes,
    /// contracts, and storage).
    ///
    /// Requires Starknet JSON-RPC `0.9.0` or later.
    /// [Starknet RPC 0.9.0 changelog](https://github.com/starkware-libs/starknet-specs/releases/tag/v0.9.0#whats-changed)
    async fn get_storage_proof<B, H, A, K>(
        &self,
        block_id: B,
        class_hashes: H,
        contract_addresses: A,
        contracts_storage_keys: K,
    ) -> Result<StorageProof, ProviderError>
    where
        B: AsRef<ConfirmedBlockId> + Send + Sync,
        H: AsRef<[Felt]> + Send + Sync,
        A: AsRef<[Felt]> + Send + Sync,
        K: AsRef<[ContractStorageKeys]> + Send + Sync,
    {
        self.assert_version(STARKNET_0_9_0)?;
        self.inner
            .get_storage_proof(
                block_id,
                class_hashes,
                contract_addresses,
                contracts_storage_keys,
            )
            .await
    }

    /// Submit a new transaction to be added to the chain
    ///
    /// Requires Starknet JSON-RPC `0.10.2` or later.
    /// The current request type uses this version's invoke proof encoding.
    /// [Starknet RPC 0.10.2 changelog](https://github.com/starkware-libs/starknet-specs/releases/tag/v0.10.2#whats-changed)
    async fn add_invoke_transaction<I>(
        &self,
        invoke_transaction: I,
    ) -> Result<InvokeTransactionResult, ProviderError>
    where
        I: AsRef<BroadcastedInvokeTransaction> + Send + Sync,
    {
        self.assert_version(STARKNET_0_10_2)?;
        self.inner.add_invoke_transaction(invoke_transaction).await
    }

    /// Submit a new transaction to be added to the chain
    ///
    /// Requires Starknet JSON-RPC `0.9.0` or later.
    /// [Starknet RPC 0.9.0 changelog](https://github.com/starkware-libs/starknet-specs/releases/tag/v0.9.0#whats-changed)
    async fn add_declare_transaction<D>(
        &self,
        declare_transaction: D,
    ) -> Result<DeclareTransactionResult, ProviderError>
    where
        D: AsRef<BroadcastedDeclareTransaction> + Send + Sync,
    {
        self.assert_version(STARKNET_0_9_0)?;
        self.inner
            .add_declare_transaction(declare_transaction)
            .await
    }

    /// Submit a new deploy account transaction
    ///
    /// Requires Starknet JSON-RPC `0.9.0` or later.
    /// [Starknet RPC 0.9.0 changelog](https://github.com/starkware-libs/starknet-specs/releases/tag/v0.9.0#whats-changed)
    async fn add_deploy_account_transaction<D>(
        &self,
        deploy_account_transaction: D,
    ) -> Result<DeployAccountTransactionResult, ProviderError>
    where
        D: AsRef<BroadcastedDeployAccountTransaction> + Send + Sync,
    {
        self.assert_version(STARKNET_0_9_0)?;
        self.inner
            .add_deploy_account_transaction(deploy_account_transaction)
            .await
    }

    /// For a given executed transaction, return the trace of its execution, including internal
    /// calls
    ///
    /// Requires Starknet JSON-RPC `0.9.0` or later.
    /// [Starknet RPC 0.9.0 changelog](https://github.com/starkware-libs/starknet-specs/releases/tag/v0.9.0#whats-changed)
    async fn trace_transaction<H>(
        &self,
        transaction_hash: H,
    ) -> Result<TransactionTrace, ProviderError>
    where
        H: AsRef<Felt> + Send + Sync,
    {
        self.assert_version(STARKNET_0_9_0)?;
        self.inner.trace_transaction(transaction_hash).await
    }

    /// Simulate a given sequence of transactions on the requested state, and generate the execution
    /// traces. Note that some of the transactions may revert, in which case no error is thrown, but
    /// revert details can be seen on the returned trace object. . Note that some of the
    /// transactions may revert, this will be reflected by the `revert_error` property in the trace.
    /// Other types of failures (e.g. unexpected error or failure in the validation phase) will
    /// result in `TRANSACTION_EXECUTION_ERROR`.
    ///
    /// Requires Starknet JSON-RPC `0.10.2` or later.
    /// The current request types use this version's invoke proof encoding.
    /// [Starknet RPC 0.10.2 changelog](https://github.com/starkware-libs/starknet-specs/releases/tag/v0.10.2#whats-changed)
    async fn simulate_transactions<B, TX, S>(
        &self,
        block_id: B,
        transactions: TX,
        simulation_flags: S,
    ) -> Result<SimulateTransactionsResult, ProviderError>
    where
        B: AsRef<BlockId> + Send + Sync,
        TX: AsRef<[BroadcastedTransaction]> + Send + Sync,
        S: AsRef<[SimulationFlag]> + Send + Sync,
    {
        self.assert_version(STARKNET_0_10_2)?;
        self.inner
            .simulate_transactions(block_id, transactions, simulation_flags)
            .await
    }

    /// Retrieve traces for all transactions in the given block.
    ///
    /// Requires Starknet JSON-RPC `0.10.1` or later.
    /// This version introduced trace flags and initial reads.
    /// [Starknet RPC 0.10.1 changelog](https://github.com/starkware-libs/starknet-specs/releases/tag/v0.10.1#new-features)
    async fn trace_block_transactions<B>(
        &self,
        block_id: B,
        trace_flags: Option<&[TraceFlag]>,
    ) -> Result<TraceBlockTransactionsResult, ProviderError>
    where
        B: AsRef<ConfirmedBlockId> + Send + Sync,
    {
        self.assert_version(STARKNET_0_10_1)?;
        self.inner
            .trace_block_transactions(block_id, trace_flags)
            .await
    }

    /// Sends a batch of requests to the inner provider.
    ///
    /// Requires Starknet JSON-RPC `0.9.0` or later. Each request must be compatible
    /// with the node's RPC version.
    /// [JSON-RPC 2.0 batch specification](https://www.jsonrpc.org/specification#batch)
    async fn batch_requests<R>(
        &self,
        requests: R,
    ) -> Result<Vec<ProviderResponseData>, ProviderError>
    where
        R: AsRef<[ProviderRequestData]> + Send + Sync,
    {
        self.assert_version(STARKNET_0_9_0)?;
        self.inner.batch_requests(requests).await
    }
}

#[derive(Debug, thiserror::Error)]
pub enum VersionedProviderError {
    #[error("todo")]
    InvalidRequirements(semver::Error),
    #[error("Starknet JSON-RPC {0} or later is required")]
    IncompatibleVersion(semver::Version),
    #[error("todo")]
    RequirementsNotMet(semver::Version),
}

impl From<VersionedProviderError> for ProviderError {
    fn from(value: VersionedProviderError) -> Self {
        Self::Other(Box::new(value))
    }
}

// impl<T> Provider for VersionedProvider<T> where T: Provider {}
impl ProviderImplError for VersionedProviderError {
    fn as_any(&self) -> &dyn Any {
        self
    }
}
