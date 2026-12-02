//! In-memory `StorePaymentMethod` repositories for `InMemoryDataService`.
//!
//! Kept in its own file so the main `test_utils` module stays readable.

use async_trait::async_trait;
use chrono::Utc;
use types::{
    ChainId, DerivationAllocation, RepositoryError, RepositoryResult, StorePaymentMethod,
    StorePaymentMethodReader, StorePaymentMethodWriter,
};
use uuid::Uuid;

use super::InMemoryDataService;

impl InMemoryDataService {
    /// Register an enabled payment method for a store (for testing).
    ///
    /// Returns the generated payment method ID. Methods are returned by the
    /// reader in insertion order. `chain_id` is the EIP-155 number; the method
    /// is pinned to a fresh wallet id of its own, so unlike Postgres no two
    /// methods share a derivation counter. Methods given the same `xpub` therefore
    /// derive the same addresses; pass distinct xpubs where that matters.
    pub fn add_payment_method(
        &self,
        store_id: Uuid,
        chain_id: u64,
        asset_symbol: &str,
        decimals: u8,
        xpub: &str,
    ) -> Uuid {
        let id = Uuid::new_v4();
        let chain_id = ChainId::new("eip155", &chain_id.to_string()).expect("valid chain id");
        self.payment_methods
            .write()
            .unwrap()
            .push(StorePaymentMethod {
                id,
                store_id,
                chain_id,
                token_address: None,
                asset_symbol: asset_symbol.to_string(),
                decimals,
                wallet_id: Some(Uuid::new_v4()),
                xpub: Some(xpub.to_string()),
                derivation_index: Some(0),
                enabled: true,
                created_at: Utc::now(),
            });
        id
    }

    /// Read back a payment method's current derivation index (for testing).
    pub fn derivation_index(&self, id: Uuid) -> Option<i32> {
        self.payment_methods
            .read()
            .unwrap()
            .iter()
            .find(|pm| pm.id == id)
            .and_then(|pm| pm.derivation_index)
    }
}

/// What a non-deriving read hands back. Postgres' `row_to_payment_method`
/// never selects the xpub, so neither may the double; the stored copy stays
/// for `allocate_derivation`, the one path that returns it.
fn read_projection(pm: &StorePaymentMethod) -> StorePaymentMethod {
    StorePaymentMethod {
        xpub: None,
        ..pm.clone()
    }
}

#[async_trait]
impl StorePaymentMethodReader for InMemoryDataService {
    async fn get_payment_methods(
        &self,
        store_id: Uuid,
    ) -> RepositoryResult<Vec<StorePaymentMethod>> {
        Ok(self
            .payment_methods
            .read()
            .unwrap()
            .iter()
            .filter(|pm| pm.store_id == store_id)
            .map(read_projection)
            .collect())
    }

    async fn get_enabled_payment_methods(
        &self,
        store_id: Uuid,
    ) -> RepositoryResult<Vec<StorePaymentMethod>> {
        Ok(self
            .payment_methods
            .read()
            .unwrap()
            .iter()
            .filter(|pm| pm.store_id == store_id && pm.enabled)
            .map(read_projection)
            .collect())
    }

    async fn get_payment_method(&self, id: Uuid) -> RepositoryResult<Option<StorePaymentMethod>> {
        Ok(self
            .payment_methods
            .read()
            .unwrap()
            .iter()
            .find(|pm| pm.id == id)
            .map(read_projection))
    }

    async fn get_payment_method_by_chain(
        &self,
        store_id: Uuid,
        chain_id: &ChainId,
        token_address: Option<&str>,
    ) -> RepositoryResult<Option<StorePaymentMethod>> {
        Ok(self
            .payment_methods
            .read()
            .unwrap()
            .iter()
            .find(|pm| {
                pm.store_id == store_id
                    && pm.chain_id == *chain_id
                    && pm.token_address.as_deref() == token_address
            })
            .map(read_projection))
    }

    async fn find_by_asset_symbol(
        &self,
        store_id: Uuid,
        asset_symbol: &str,
    ) -> RepositoryResult<Vec<StorePaymentMethod>> {
        Ok(self
            .payment_methods
            .read()
            .unwrap()
            .iter()
            .filter(|pm| pm.store_id == store_id && pm.asset_symbol == asset_symbol)
            .map(read_projection)
            .collect())
    }
}

#[async_trait]
impl StorePaymentMethodWriter for InMemoryDataService {
    async fn create_payment_method(
        &self,
        store_id: Uuid,
        chain_id: &ChainId,
        token_address: Option<&str>,
        asset_symbol: &str,
        decimals: u8,
        xpub: Option<&str>,
    ) -> RepositoryResult<StorePaymentMethod> {
        // No wallet resolution here: Postgres falls back to the store's or
        // account's wallet for `None`; this double has none to fall back to.
        let xpub = xpub.ok_or_else(|| {
            RepositoryError::Conflict("no wallet to resolve an unpinned method to".into())
        })?;
        let method = StorePaymentMethod {
            id: Uuid::new_v4(),
            store_id,
            chain_id: chain_id.clone(),
            token_address: token_address.map(str::to_string),
            asset_symbol: asset_symbol.to_string(),
            decimals,
            wallet_id: Some(Uuid::new_v4()),
            xpub: Some(xpub.to_string()),
            derivation_index: Some(0),
            enabled: true,
            created_at: Utc::now(),
        };
        let projected = read_projection(&method);
        self.payment_methods.write().unwrap().push(method);
        Ok(projected)
    }

    async fn update_payment_method(
        &self,
        id: Uuid,
        enabled: Option<bool>,
        xpub: Option<&str>,
    ) -> RepositoryResult<StorePaymentMethod> {
        let mut methods = self.payment_methods.write().unwrap();
        let method = methods
            .iter_mut()
            .find(|pm| pm.id == id)
            .ok_or_else(|| RepositoryError::NotFound(format!("payment method {id}")))?;
        if let Some(enabled) = enabled {
            method.enabled = enabled;
        }
        if let Some(xpub) = xpub {
            method.xpub = Some(xpub.to_string());
        }
        Ok(read_projection(method))
    }

    async fn delete_payment_method(&self, id: Uuid) -> RepositoryResult<()> {
        let mut methods = self.payment_methods.write().unwrap();
        let before = methods.len();
        methods.retain(|pm| pm.id != id);
        if methods.len() == before {
            return Err(RepositoryError::NotFound("payment method not found".into()));
        }
        Ok(())
    }

    async fn allocate_derivation(&self, id: Uuid) -> RepositoryResult<DerivationAllocation> {
        let mut methods = self.payment_methods.write().unwrap();
        let method = methods
            .iter_mut()
            .find(|pm| pm.id == id)
            .ok_or_else(|| RepositoryError::NotFound(format!("payment method {id}")))?;
        let (Some(wallet_id), Some(xpub), Some(index)) = (
            method.wallet_id,
            method.xpub.clone(),
            method.derivation_index,
        ) else {
            return Err(RepositoryError::Conflict(format!(
                "payment method {id} has no wallet"
            )));
        };
        method.derivation_index = Some(index + 1);
        Ok(DerivationAllocation {
            wallet_id,
            namespace: method.chain_id.namespace().to_string(),
            xpub,
            index,
        })
    }
}
