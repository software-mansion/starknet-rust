use std::any::Any;

use semver::{Version, VersionReq};

use crate::{Provider, ProviderError, ProviderImplError};

const STARKNET_0_9_0: Version = Version::new(0, 9, 0);
const STARKNET_0_10_2: Version = Version::new(0, 10, 2);
const STARKNET_0_10_3: Version = Version::new(0, 10, 3);
const STARKNET_0_10_4: Version = Version::new(0, 10, 4);
const STARKNET_0_10_5: Version = Version::new(0, 10, 5);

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
        let req = VersionReq::parse(req).map_err(VersionedProviderError::from)?;

        Self::from_req(inner, req).await
    }

    async fn from_req(inner: T, req: VersionReq) -> Result<Self, ProviderError> {
        let node_version: Version = inner
            .spec_version()
            .await?
            .parse()
            .map_err(VersionedProviderError::from)?;

        Ok(Self {
            inner,
            node_version,
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum VersionedProviderError {
    #[error("")]
    InvalidRequirements(#[from] semver::Error),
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
