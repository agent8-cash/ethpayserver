#![allow(clippy::unwrap_used, clippy::expect_used)]

use chrono::Utc;
use data_service::{InMemoryDataService, UnrecognisedDepositReader};
use evm::monitor::bridge::MemoryBridge;
use evm::monitor::events::UnrecognisedDeposit;
use evm::{Address, B256, U256};
use std::sync::Arc;
use types::{InvoiceId, InvoiceReader, InvoiceStatus, PaymentReader, StoreId};

use super::helpers::{create_test_consumer, create_test_invoice};

fn deposit(invoice_id: &InvoiceId, tx_hash: B256, log_index: u32) -> UnrecognisedDeposit {
    UnrecognisedDeposit {
        chain_id: 1,
        invoice_id: uuid::Uuid::parse_str(invoice_id.as_str()).unwrap(),
        to_address: Address::repeat_byte(0x01),
        token_address: Address::repeat_byte(0x02),
        amount: U256::from(1_000_000u64),
        tx_hash,
        log_index,
        block_number: 12345678,
        from_address: Address::repeat_byte(0x03),
        detected_at: Utc::now(),
    }
}

/// Recorded, surfaced by the reader - and never touches `payments` or the
/// invoice's own status.
#[tokio::test]
async fn test_handle_unrecognised_deposit_records_without_crediting() {
    let ds = Arc::new(InMemoryDataService::new());
    let bridge = Arc::new(MemoryBridge::new());
    let consumer = create_test_consumer(ds.clone(), bridge.clone());

    let invoice_id = InvoiceId::new();
    let store_id = StoreId::new();
    create_test_invoice(&ds, &invoice_id, store_id).await;

    let event = deposit(&invoice_id, B256::repeat_byte(0xaa), 0);
    consumer.handle_unrecognised_deposit(event).await.unwrap();

    let rows = ds
        .unrecognised_deposits_for_invoice(&invoice_id)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].amount, "1000000");

    let payments = PaymentReader::get_for_invoice(&*ds, &invoice_id)
        .await
        .unwrap();
    assert!(
        payments.is_empty(),
        "an unrecognised deposit must never become a payment row"
    );

    let invoice = InvoiceReader::get(&*ds, &invoice_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        invoice.status,
        InvoiceStatus::Pending,
        "detecting a wrong-token deposit must not change the invoice's status"
    );
    assert_eq!(invoice.amount_received, "0");
}

/// A redelivered event (delivery is at-least-once) must not duplicate the
/// row - the same guarantee `PaymentTxIndexWriter` gives a real payment.
#[tokio::test]
async fn test_handle_unrecognised_deposit_redelivery_does_not_duplicate() {
    let ds = Arc::new(InMemoryDataService::new());
    let bridge = Arc::new(MemoryBridge::new());
    let consumer = create_test_consumer(ds.clone(), bridge.clone());

    let invoice_id = InvoiceId::new();
    let store_id = StoreId::new();
    create_test_invoice(&ds, &invoice_id, store_id).await;

    let tx_hash = B256::repeat_byte(0xbb);
    consumer
        .handle_unrecognised_deposit(deposit(&invoice_id, tx_hash, 0))
        .await
        .unwrap();
    consumer
        .handle_unrecognised_deposit(deposit(&invoice_id, tx_hash, 0))
        .await
        .unwrap();

    let rows = ds
        .unrecognised_deposits_for_invoice(&invoice_id)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1, "a redelivered event must not duplicate");
}

/// Two distinct transfers (different log indexes in the same tx, the
/// multi-transfer-per-tx shape this codebase already handles for real
/// payments) both survive.
#[tokio::test]
async fn test_handle_unrecognised_deposit_distinct_transfers_both_recorded() {
    let ds = Arc::new(InMemoryDataService::new());
    let bridge = Arc::new(MemoryBridge::new());
    let consumer = create_test_consumer(ds.clone(), bridge.clone());

    let invoice_id = InvoiceId::new();
    let store_id = StoreId::new();
    create_test_invoice(&ds, &invoice_id, store_id).await;

    let tx_hash = B256::repeat_byte(0xcc);
    consumer
        .handle_unrecognised_deposit(deposit(&invoice_id, tx_hash, 0))
        .await
        .unwrap();
    consumer
        .handle_unrecognised_deposit(deposit(&invoice_id, tx_hash, 1))
        .await
        .unwrap();

    let rows = ds
        .unrecognised_deposits_for_invoice(&invoice_id)
        .await
        .unwrap();
    assert_eq!(rows.len(), 2);
}
