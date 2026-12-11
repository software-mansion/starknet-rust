//! Library for deploying and using Starknet account contracts.

#![deny(missing_docs)]

mod account;
pub use account::{
    Account, AccountError, ConnectedAccount, DeclarationV3, ExecutionEncoder, ExecutionV3,
    PreparedDeclarationV3, PreparedExecutionV3, RawDeclarationV3, RawExecutionV3,
};

mod factory;
pub use factory::{
    AccountDeploymentV3, AccountFactory, AccountFactoryError, PreparedAccountDeploymentV3,
    RawAccountDeploymentV3, argent::ArgentAccountFactory, encoded::EncodedAccountFactory,
    open_zeppelin::OpenZeppelinAccountFactory,
};

/// Module containing types for using an account contract with only one signer.
pub mod single_owner;
pub use single_owner::{ExecutionEncoding, SingleOwnerAccount};

/// Error when calling `prepared()` on a type when not all fields are populated.
#[derive(Debug, thiserror::Error)]
#[error("Not all fields are prepared")]
pub struct NotPreparedError;

mod encoded;
pub use encoded::EncodedAccount;
pub mod outside_execution;

/// Account signature verification and SRC-5 interface discovery.
pub mod account_verification;
