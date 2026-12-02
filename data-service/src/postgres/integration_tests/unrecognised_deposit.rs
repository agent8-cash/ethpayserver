//! Wrong-token deposits recorded against a real invoice: dedupe across a
//! replayed log, and the per-invoice cap dropping the oldest row rather than
//! growing without bound.

use chrono::Utc;
use types::{InvoiceId, InvoiceWriter};

use crate::unrecognised_deposit::{
    MAX_UNRECOGNISED_DEPOSITS_PER_INVOICE, UnrecognisedDeposit, UnrecognisedDepositReader,
    UnrecognisedDepositWriter,
};

use super::{create_test_service, seeded_test_invoice};

fn deposit(invoice_id: &InvoiceId, tx_hash: &str) -> UnrecognisedDeposit {
    UnrecognisedDeposit {
        invoice_id: invoice_id.clone(),
        chain_id: "eip155:11155111".to_string(),
        to_address: "0x1111111111111111111111111111111111111111".to_string(),
        token_address: "0x2222222222222222222222222222222222222222".to_string(),
        amount: "1000".to_string(),
        tx_hash: tx_hash.to_string(),
        log_index: 0,
        from_address: "0x3333333333333333333333333333333333333333".to_string(),
        detected_at: Utc::now(),
    }
}

#[tokio::test]
#[ignore]
async fn replaying_the_same_log_does_not_duplicate() {
    let service = create_test_service().await;
    let invoice = seeded_test_invoice(&service).await;
    InvoiceWriter::upsert(&service, &invoice).await.unwrap();

    let d = deposit(&invoice.id, "0xaaaa");
    service.record_unrecognised_deposit(&d).await.unwrap();
    service.record_unrecognised_deposit(&d).await.unwrap();

    let rows = service
        .unrecognised_deposits_for_invoice(&invoice.id)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1, "a replayed log must not duplicate");
    assert_eq!(rows[0].chain_id, "eip155:11155111");
    assert_eq!(rows[0].amount, "1000");
}

#[tokio::test]
#[ignore]
async fn a_second_invoice_does_not_see_the_first_ones_deposit() {
    let service = create_test_service().await;
    let mine = seeded_test_invoice(&service).await;
    let theirs = seeded_test_invoice(&service).await;
    InvoiceWriter::upsert(&service, &mine).await.unwrap();
    InvoiceWriter::upsert(&service, &theirs).await.unwrap();

    service
        .record_unrecognised_deposit(&deposit(&mine.id, "0xbbbb"))
        .await
        .unwrap();

    let rows = service
        .unrecognised_deposits_for_invoice(&theirs.id)
        .await
        .unwrap();
    assert!(rows.is_empty());
}

#[tokio::test]
#[ignore]
async fn the_cap_drops_the_oldest_row_not_the_newest() {
    let service = create_test_service().await;
    let invoice = seeded_test_invoice(&service).await;
    InvoiceWriter::upsert(&service, &invoice).await.unwrap();

    let total = MAX_UNRECOGNISED_DEPOSITS_PER_INVOICE + 5;
    for i in 0..total {
        service
            .record_unrecognised_deposit(&deposit(&invoice.id, &format!("0x{i:064x}")))
            .await
            .unwrap();
    }

    let rows = service
        .unrecognised_deposits_for_invoice(&invoice.id)
        .await
        .unwrap();
    assert_eq!(
        rows.len() as i64,
        MAX_UNRECOGNISED_DEPOSITS_PER_INVOICE,
        "storage must be bounded, not grow without limit"
    );

    let newest_tx = format!("0x{:064x}", total - 1);
    let oldest_tx = format!("0x{:064x}", 0);
    assert!(
        rows.iter().any(|r| r.tx_hash == newest_tx),
        "the newest row must survive the cap"
    );
    assert!(
        !rows.iter().any(|r| r.tx_hash == oldest_tx),
        "the oldest row must have been dropped to make room"
    );
}
