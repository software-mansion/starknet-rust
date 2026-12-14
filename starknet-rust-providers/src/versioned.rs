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
use std::any::Any;

use crate::{
    Provider, ProviderError, ProviderImplError, ProviderRequestData, ProviderResponseData,
};

const STARKNET_0_9_0: Version = Version::new(0, 9, 0);
const STARKNET_0_10_0: Version = Version::new(0, 10, 0);
const STARKNET_0_10_1: Version = Version::new(0, 10, 1);
const STARKNET_0_10_2: Version = Version::new(0, 10, 2);

/// TODO: docs
#[derive(Debug)]
pub struct VersionedProvider<T> {
    inner: T,
    node_version: Version,
}

impl<T> VersionedProvider<T>
where
    T: Provider,
{
    /// TODO: docs
    pub async fn new(inner: T) -> Result<Self, ProviderError> {
        Self::from_req(inner, VersionReq::STAR).await
    }

    /// TODO: docs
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
            .ok_or(VersionedProviderError::IncompatibleVersion(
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

macro_rules! versioned_call {
    ($provider:ident, $version:ident, $method:ident($($arg:expr),*)) => {{
        $provider.assert_version($version)?;
        $provider.inner.$method($($arg),*).await
    }};
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl<T> Provider for VersionedProvider<T>
where
    T: Provider + Sync + Send,
{
    /// TODO: docs
    async fn spec_version(&self) -> Result<String, ProviderError> {
        self.assert_version(STARKNET_0_9_0)?;
        Ok(self.node_version.to_string())
    }

    /// TODO: docs
    async fn starknet_version<B>(&self, block_id: B) -> Result<String, ProviderError>
    where
        B: AsRef<BlockId> + Send + Sync,
    {
        versioned_call!(self, STARKNET_0_10_0, starknet_version(block_id))
    }

    /// TODO: docs
    async fn get_block_with_tx_hashes<B>(
        &self,
        block_id: B,
    ) -> Result<MaybePreConfirmedBlockWithTxHashes, ProviderError>
    where
        B: AsRef<BlockId> + Send + Sync,
    {
        versioned_call!(self, STARKNET_0_10_0, get_block_with_tx_hashes(block_id))
    }

    /// TODO: docs
    async fn get_block_with_txs<B>(
        &self,
        block_id: B,
        response_flags: Option<&[TransactionResponseFlag]>,
    ) -> Result<MaybePreConfirmedBlockWithTxs, ProviderError>
    where
        B: AsRef<BlockId> + Send + Sync,
    {
        versioned_call!(
            self,
            STARKNET_0_10_1,
            get_block_with_txs(block_id, response_flags)
        )
    }

    /// TODO: docs
    async fn get_block_with_receipts<B>(
        &self,
        block_id: B,
        response_flags: Option<&[TransactionResponseFlag]>,
    ) -> Result<MaybePreConfirmedBlockWithReceipts, ProviderError>
    where
        B: AsRef<BlockId> + Send + Sync,
    {
        versioned_call!(
            self,
            STARKNET_0_10_1,
            get_block_with_receipts(block_id, response_flags)
        )
    }

    /// TODO: docs
    async fn get_state_update<B>(
        &self,
        block_id: B,
    ) -> Result<MaybePreConfirmedStateUpdate, ProviderError>
    where
        B: AsRef<BlockId> + Send + Sync,
    {
        versioned_call!(self, STARKNET_0_9_0, get_state_update(block_id))
    }

    /// TODO: docs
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
        versioned_call!(
            self,
            STARKNET_0_10_1,
            get_storage_at(contract_address, key, block_id, response_flags)
        )
    }

    /// TODO: docs
    async fn get_messages_status(
        &self,
        transaction_hash: Hash256,
    ) -> Result<Vec<MessageStatus>, ProviderError> {
        versioned_call!(self, STARKNET_0_9_0, get_messages_status(transaction_hash))
    }

    /// TODO: docs
    async fn get_transaction_status<H>(
        &self,
        transaction_hash: H,
    ) -> Result<TransactionStatus, ProviderError>
    where
        H: AsRef<Felt> + Send + Sync,
    {
        versioned_call!(
            self,
            STARKNET_0_9_0,
            get_transaction_status(transaction_hash)
        )
    }

    /// TODO: docs
    async fn get_transaction_by_hash<H>(
        &self,
        transaction_hash: H,
        response_flags: Option<&[TransactionResponseFlag]>,
    ) -> Result<Transaction, ProviderError>
    where
        H: AsRef<Felt> + Send + Sync,
    {
        versioned_call!(
            self,
            STARKNET_0_10_1,
            get_transaction_by_hash(transaction_hash, response_flags)
        )
    }

    /// TODO: docs
    async fn get_transaction_by_block_id_and_index<B>(
        &self,
        block_id: B,
        index: u64,
        response_flags: Option<&[TransactionResponseFlag]>,
    ) -> Result<Transaction, ProviderError>
    where
        B: AsRef<BlockId> + Send + Sync,
    {
        versioned_call!(
            self,
            STARKNET_0_10_1,
            get_transaction_by_block_id_and_index(block_id, index, response_flags)
        )
    }

    /// TODO: docs
    async fn get_transaction_receipt<H>(
        &self,
        transaction_hash: H,
    ) -> Result<TransactionReceiptWithBlockInfo, ProviderError>
    where
        H: AsRef<Felt> + Send + Sync,
    {
        versioned_call!(
            self,
            STARKNET_0_9_0,
            get_transaction_receipt(transaction_hash)
        )
    }

    /// TODO: docs
    async fn get_class<B, H>(
        &self,
        block_id: B,
        class_hash: H,
    ) -> Result<ContractClass, ProviderError>
    where
        B: AsRef<BlockId> + Send + Sync,
        H: AsRef<Felt> + Send + Sync,
    {
        versioned_call!(self, STARKNET_0_9_0, get_class(block_id, class_hash))
    }

    /// TODO: docs
    async fn get_class_hash_at<B, A>(
        &self,
        block_id: B,
        contract_address: A,
    ) -> Result<Felt, ProviderError>
    where
        B: AsRef<BlockId> + Send + Sync,
        A: AsRef<Felt> + Send + Sync,
    {
        versioned_call!(
            self,
            STARKNET_0_9_0,
            get_class_hash_at(block_id, contract_address)
        )
    }

    /// TODO: docs
    async fn get_class_at<B, A>(
        &self,
        block_id: B,
        contract_address: A,
    ) -> Result<ContractClass, ProviderError>
    where
        B: AsRef<BlockId> + Send + Sync,
        A: AsRef<Felt> + Send + Sync,
    {
        versioned_call!(
            self,
            STARKNET_0_9_0,
            get_class_at(block_id, contract_address)
        )
    }

    /// TODO: docs
    async fn get_block_transaction_count<B>(&self, block_id: B) -> Result<u64, ProviderError>
    where
        B: AsRef<BlockId> + Send + Sync,
    {
        versioned_call!(self, STARKNET_0_9_0, get_block_transaction_count(block_id))
    }

    /// TODO: docs
    async fn call<R, B>(&self, request: R, block_id: B) -> Result<Vec<Felt>, ProviderError>
    where
        R: AsRef<FunctionCall> + Send + Sync,
        B: AsRef<BlockId> + Send + Sync,
    {
        versioned_call!(self, STARKNET_0_9_0, call(request, block_id))
    }

    /// TODO: docs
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
        versioned_call!(
            self,
            STARKNET_0_10_2,
            estimate_fee(request, simulation_flags, block_id)
        )
    }

    /// TODO: docs
    async fn estimate_message_fee<M, B>(
        &self,
        message: M,
        block_id: B,
    ) -> Result<MessageFeeEstimate, ProviderError>
    where
        M: AsRef<MsgFromL1> + Send + Sync,
        B: AsRef<BlockId> + Send + Sync,
    {
        versioned_call!(
            self,
            STARKNET_0_9_0,
            estimate_message_fee(message, block_id)
        )
    }

    /// TODO: docs
    async fn block_number(&self) -> Result<u64, ProviderError> {
        versioned_call!(self, STARKNET_0_9_0, block_number())
    }

    /// TODO: docs
    async fn block_hash_and_number(&self) -> Result<BlockHashAndNumber, ProviderError> {
        versioned_call!(self, STARKNET_0_9_0, block_hash_and_number())
    }

    /// TODO: docs
    async fn chain_id(&self) -> Result<Felt, ProviderError> {
        versioned_call!(self, STARKNET_0_9_0, chain_id())
    }

    /// TODO: docs
    async fn syncing(&self) -> Result<SyncStatusType, ProviderError> {
        versioned_call!(self, STARKNET_0_9_0, syncing())
    }

    /// TODO: docs
    async fn get_events(
        &self,
        filter: EventFilter,
        continuation_token: Option<String>,
        chunk_size: u64,
    ) -> Result<EventsPage, ProviderError> {
        versioned_call!(
            self,
            STARKNET_0_10_1,
            get_events(filter, continuation_token, chunk_size)
        )
    }

    /// TODO: docs
    async fn get_nonce<B, A>(&self, block_id: B, contract_address: A) -> Result<Felt, ProviderError>
    where
        B: AsRef<BlockId> + Send + Sync,
        A: AsRef<Felt> + Send + Sync,
    {
        versioned_call!(self, STARKNET_0_9_0, get_nonce(block_id, contract_address))
    }

    /// TODO: docs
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
        versioned_call!(
            self,
            STARKNET_0_9_0,
            get_storage_proof(
                block_id,
                class_hashes,
                contract_addresses,
                contracts_storage_keys
            )
        )
    }

    /// TODO: docs
    async fn add_invoke_transaction<I>(
        &self,
        invoke_transaction: I,
    ) -> Result<InvokeTransactionResult, ProviderError>
    where
        I: AsRef<BroadcastedInvokeTransaction> + Send + Sync,
    {
        versioned_call!(
            self,
            STARKNET_0_10_2,
            add_invoke_transaction(invoke_transaction)
        )
    }

    /// TODO: docs
    async fn add_declare_transaction<D>(
        &self,
        declare_transaction: D,
    ) -> Result<DeclareTransactionResult, ProviderError>
    where
        D: AsRef<BroadcastedDeclareTransaction> + Send + Sync,
    {
        versioned_call!(
            self,
            STARKNET_0_9_0,
            add_declare_transaction(declare_transaction)
        )
    }

    /// TODO: docs
    async fn add_deploy_account_transaction<D>(
        &self,
        deploy_account_transaction: D,
    ) -> Result<DeployAccountTransactionResult, ProviderError>
    where
        D: AsRef<BroadcastedDeployAccountTransaction> + Send + Sync,
    {
        versioned_call!(
            self,
            STARKNET_0_9_0,
            add_deploy_account_transaction(deploy_account_transaction)
        )
    }

    /// TODO: docs
    async fn trace_transaction<H>(
        &self,
        transaction_hash: H,
    ) -> Result<TransactionTrace, ProviderError>
    where
        H: AsRef<Felt> + Send + Sync,
    {
        versioned_call!(self, STARKNET_0_9_0, trace_transaction(transaction_hash))
    }

    /// TODO: docs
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
        versioned_call!(
            self,
            STARKNET_0_10_2,
            simulate_transactions(block_id, transactions, simulation_flags)
        )
    }

    /// TODO: docs
    async fn trace_block_transactions<B>(
        &self,
        block_id: B,
        trace_flags: Option<&[TraceFlag]>,
    ) -> Result<TraceBlockTransactionsResult, ProviderError>
    where
        B: AsRef<ConfirmedBlockId> + Send + Sync,
    {
        versioned_call!(
            self,
            STARKNET_0_10_1,
            trace_block_transactions(block_id, trace_flags)
        )
    }

    /// TODO: docs
    async fn batch_requests<R>(
        &self,
        requests: R,
    ) -> Result<Vec<ProviderResponseData>, ProviderError>
    where
        R: AsRef<[ProviderRequestData]> + Send + Sync,
    {
        versioned_call!(self, STARKNET_0_9_0, batch_requests(requests))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum VersionedProviderError {
    #[error("Could not parse requirements")]
    InvalidRequirements(semver::Error),
    #[error("Starknet JSON-RPC {0} or later is required")]
    IncompatibleVersion(semver::Version),
}

impl From<VersionedProviderError> for ProviderError {
    fn from(value: VersionedProviderError) -> Self {
        Self::Other(Box::new(value))
    }
}

impl ProviderImplError for VersionedProviderError {
    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::VecDeque, sync::Mutex};

    use semver::Version;
    use serde::{Serialize, de::DeserializeOwned};
    use serde_json::{Value, json};
    use starknet_rust_core::types::{BlockId, BlockTag};

    use super::{VersionedProvider, VersionedProviderError};
    use crate::{
        JsonRpcClient, Provider, ProviderError, ProviderRequestData,
        jsonrpc::{JsonRpcMethod, JsonRpcResponse, JsonRpcTransport},
    };

    #[derive(Debug)]
    struct MockTransport(Mutex<VecDeque<Value>>);

    #[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
    #[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
    impl JsonRpcTransport for MockTransport {
        type Error = serde_json::Error;

        async fn send_request<P, R>(
            &self,
            method: JsonRpcMethod,
            _: P,
        ) -> Result<JsonRpcResponse<R>, Self::Error>
        where
            P: Serialize + Send + Sync,
            R: DeserializeOwned + Send,
        {
            let response = self
                .0
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| panic!("unexpected RPC request: {method:?}"));

            serde_json::from_value(response)
        }

        async fn send_requests<R>(&self, _: R) -> Result<Vec<JsonRpcResponse<Value>>, Self::Error>
        where
            R: AsRef<[ProviderRequestData]> + Send + Sync,
        {
            panic!("unexpected batch request");
        }
    }

    fn client(responses: impl Into<VecDeque<Value>>) -> JsonRpcClient<MockTransport> {
        JsonRpcClient::new(MockTransport(Mutex::new(responses.into())))
    }

    fn assert_incompatible_version(error: &ProviderError, expected: &Version) {
        let ProviderError::Other(inner) = error else {
            panic!("expected a versioned provider error, got {error:?}");
        };
        let Some(VersionedProviderError::IncompatibleVersion(version)) =
            inner.as_any().downcast_ref()
        else {
            panic!("expected an incompatible version error, got {error:?}");
        };
        assert_eq!(version, expected);
    }

    #[tokio::test]
    async fn checks_node_version_against_user_requirements() {
        let requirements = ">=0.10.1, <0.11.0";
        let provider = VersionedProvider::from_requirements(
            client([json!({"id": 1, "result": "0.10.2"})]),
            requirements,
        )
        .await
        .unwrap();
        assert_eq!(provider.spec_version().await.unwrap(), "0.10.2");

        let error = VersionedProvider::from_requirements(
            client([json!({"id": 1, "result": "0.11.0"})]),
            requirements,
        )
        .await
        .unwrap_err();
        assert_incompatible_version(&error, &Version::new(0, 11, 0));
    }

    #[tokio::test]
    async fn allows_method_when_node_version_supports_it() {
        let provider = VersionedProvider::new(client([
            json!({"id": 1, "result": "0.10.2"}),
            json!({"id": 1, "result": []}),
        ]))
        .await
        .unwrap();
        let block_id = BlockId::Tag(BlockTag::Latest);
        let fees = provider.estimate_fee([], [], block_id).await.unwrap();
        assert_eq!(fees, []);
    }

    #[tokio::test]
    async fn rejects_method_when_node_version_is_too_old() {
        let provider = VersionedProvider::new(client([json!({"id": 1, "result": "0.10.1"})]))
            .await
            .unwrap();
        let block_id = BlockId::Tag(BlockTag::Latest);
        let error = provider.estimate_fee([], [], block_id).await.unwrap_err();
        assert_incompatible_version(&error, &Version::new(0, 10, 2));
    }
}
