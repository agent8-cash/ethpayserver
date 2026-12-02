#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::broadcast::*;
use super::handler::*;
use super::types::*;
use axum::{extract::WebSocketUpgrade, response::IntoResponse};
use tokio::sync::broadcast;

use auth::repository::UserStoreRepository;
use axum::routing;
use futures::StreamExt;
use types::StoreId;

fn store() -> StoreId {
    StoreId(uuid::Uuid::from_bytes([7; 16]))
}

#[test]
fn test_status_update_serde_invoice_status() {
    let update = StatusUpdate::InvoiceStatus {
        invoice_id: "inv_1".to_string(),
        status: "paid".to_string(),
    };
    let json = serde_json::to_value(&update).unwrap();
    assert_eq!(json["type"], "invoice_status");
    assert_eq!(json["invoice_id"], "inv_1");
    assert_eq!(json["status"], "paid");

    let parsed: StatusUpdate = serde_json::from_value(json).unwrap();
    assert!(
        matches!(parsed, StatusUpdate::InvoiceStatus { invoice_id, status } if invoice_id == "inv_1" && status == "paid")
    );
}

#[test]
fn test_status_update_serde_payment_update() {
    let update = StatusUpdate::PaymentUpdate {
        payment_id: "pay_1".to_string(),
        invoice_id: "inv_1".to_string(),
        status: "confirmed".to_string(),
        amount: Some("1.5".to_string()),
    };
    let json = serde_json::to_value(&update).unwrap();
    assert_eq!(json["type"], "payment_update");
    assert_eq!(json["payment_id"], "pay_1");
    assert_eq!(json["amount"], "1.5");

    // amount = None
    let update_no_amount = StatusUpdate::PaymentUpdate {
        payment_id: "pay_2".to_string(),
        invoice_id: "inv_2".to_string(),
        status: "detecting".to_string(),
        amount: None,
    };
    let json2 = serde_json::to_value(&update_no_amount).unwrap();
    assert!(json2.get("amount").unwrap().is_null());
}

#[test]
fn test_status_update_serde_connected_and_ping() {
    let connected_json = serde_json::to_string(&StatusUpdate::Connected).unwrap();
    assert_eq!(connected_json, r#"{"type":"connected"}"#);

    let ping_json = serde_json::to_string(&StatusUpdate::Ping).unwrap();
    assert_eq!(ping_json, r#"{"type":"ping"}"#);

    let parsed: StatusUpdate = serde_json::from_str(&connected_json).unwrap();
    assert!(matches!(parsed, StatusUpdate::Connected));
}

#[test]
fn test_client_message_auth_deserialize() {
    let json = r#"{"type":"auth","token":"abc-123"}"#;
    let msg: ClientMessage = serde_json::from_str(json).unwrap();
    assert!(matches!(msg, ClientMessage::Auth { token } if token == "abc-123"));
}

#[test]
fn test_client_message_missing_type_fails() {
    let json = r#"{"token":"abc-123"}"#;
    assert!(serde_json::from_str::<ClientMessage>(json).is_err());
}

#[test]
fn test_ws_broadcast_send_no_receivers() {
    let broadcast = WsBroadcast::new(16);
    // Should not panic even with no receivers
    broadcast.send(store(), StatusUpdate::Ping);
}

fn paid(invoice_id: &str) -> StatusUpdate {
    StatusUpdate::InvoiceStatus {
        invoice_id: invoice_id.to_string(),
        status: "paid".to_string(),
    }
}

#[tokio::test]
async fn test_ws_broadcast_send_receive() {
    let broadcast = WsBroadcast::new(16);
    let mut rx = broadcast.subscribe_store(store());

    broadcast.send(store(), StatusUpdate::Connected);
    broadcast.send(store(), paid("inv_1"));

    assert!(matches!(rx.recv().await.unwrap(), StatusUpdate::Connected));
    assert!(
        matches!(rx.recv().await.unwrap(), StatusUpdate::InvoiceStatus { invoice_id, .. } if invoice_id == "inv_1")
    );
}

#[tokio::test]
async fn test_ws_broadcast_multiple_subscribers() {
    let broadcast = WsBroadcast::new(16);
    let mut rx1 = broadcast.subscribe_store(store());
    let mut rx2 = broadcast.subscribe_store(store());

    broadcast.send(store(), StatusUpdate::Ping);

    assert!(matches!(rx1.recv().await.unwrap(), StatusUpdate::Ping));
    assert!(matches!(rx2.recv().await.unwrap(), StatusUpdate::Ping));
}

#[tokio::test]
async fn a_store_channel_never_carries_another_stores_update() {
    let broadcast = WsBroadcast::new(16);
    let other = StoreId(uuid::Uuid::from_bytes([8; 16]));
    let mut mine = broadcast.subscribe_store(store());
    let mut theirs = broadcast.subscribe_store(other);

    broadcast.send(other, paid("inv_other"));
    broadcast.send(store(), paid("inv_mine"));

    assert!(
        matches!(mine.try_recv().unwrap(), StatusUpdate::InvoiceStatus { invoice_id, .. } if invoice_id == "inv_mine")
    );
    assert!(mine.try_recv().is_err(), "nothing else was routed here");
    assert!(
        matches!(theirs.try_recv().unwrap(), StatusUpdate::InvoiceStatus { invoice_id, .. } if invoice_id == "inv_other")
    );
    assert!(theirs.try_recv().is_err());
}

#[tokio::test]
async fn an_invoice_channel_carries_only_that_invoice() {
    let broadcast = WsBroadcast::new(16);
    let mut rx = broadcast.subscribe_invoice("inv_a");

    // Same store, different invoice: still not for this channel.
    broadcast.send(store(), paid("inv_b"));
    broadcast.send(store(), paid("inv_a"));

    assert!(
        matches!(rx.try_recv().unwrap(), StatusUpdate::InvoiceStatus { invoice_id, .. } if invoice_id == "inv_a")
    );
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn the_admin_channel_carries_every_store() {
    let broadcast = WsBroadcast::new(16);
    let mut rx = broadcast.subscribe_topic(Topic::Admin);
    broadcast.send(store(), paid("inv_1"));
    broadcast.send(StoreId(uuid::Uuid::from_bytes([8; 16])), paid("inv_2"));
    assert!(rx.try_recv().is_ok());
    assert!(rx.try_recv().is_ok());
}

#[tokio::test]
async fn test_ws_broadcast_capacity_overflow_lags_receiver() {
    let broadcast = WsBroadcast::new(2);
    let mut rx = broadcast.subscribe_store(store());

    // Send more messages than the channel capacity
    broadcast.send(store(), StatusUpdate::Ping);
    broadcast.send(store(), StatusUpdate::Connected);
    broadcast.send(store(), StatusUpdate::Ping);

    // The receiver should report lagged (missed messages)
    let result = rx.recv().await;
    assert!(
        matches!(result, Err(broadcast::error::RecvError::Lagged(count)) if count > 0),
        "expected Lagged error, got {result:?}"
    );

    // After the lag error, the remaining buffered messages are still receivable
    assert!(matches!(rx.recv().await.unwrap(), StatusUpdate::Connected));
    assert!(matches!(rx.recv().await.unwrap(), StatusUpdate::Ping));
}

/// Helper handler for transport tests — upgrades to WebSocket and delegates
/// to `handle_socket_forwarding` with an entitlement to the one test store.
/// Which stores a socket may see is covered through the real `/ws` handler
/// in `server/tests/ws_store_scope.rs`.
async fn test_upgrade(
    ws: WebSocketUpgrade,
    axum::extract::State(bc): axum::extract::State<WsBroadcast>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| {
        let (sender, receiver) = socket.split();
        let entitled: Revalidate = std::sync::Arc::new(|| {
            Box::pin(async {
                Some(Entitlement {
                    topics: [Topic::Store(store())].into_iter().collect(),
                })
            })
        });
        handle_socket_forwarding(sender, receiver, bc, entitled)
    })
}

/// Spin up a one-shot axum server that exposes `handle_socket` at `/ws`.
/// Returns the server address and the `WsBroadcast` sender.
async fn spawn_test_ws_server() -> (std::net::SocketAddr, WsBroadcast) {
    let broadcast = WsBroadcast::new(16);
    let app = axum::Router::new()
        .route("/ws", routing::get(test_upgrade))
        .with_state(broadcast.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    (addr, broadcast)
}

#[tokio::test]
async fn test_handle_socket_sends_connected_on_open() {
    let (addr, _broadcast) = spawn_test_ws_server().await;

    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws"))
        .await
        .expect("client connect failed");

    // First message must be the Connected acknowledgement
    let msg = tokio::time::timeout(std::time::Duration::from_secs(5), ws.next())
        .await
        .expect("timed out waiting for Connected")
        .unwrap()
        .unwrap();
    let update: StatusUpdate = serde_json::from_str(msg.to_text().unwrap()).unwrap();
    assert!(matches!(update, StatusUpdate::Connected));
}

#[tokio::test]
async fn test_handle_socket_forwards_broadcast() {
    let timeout = std::time::Duration::from_secs(5);
    let (addr, broadcast) = spawn_test_ws_server().await;

    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws"))
        .await
        .expect("client connect failed");

    // Consume the Connected message
    tokio::time::timeout(timeout, ws.next())
        .await
        .expect("timed out waiting for Connected")
        .unwrap()
        .unwrap();

    // Broadcast a status update
    broadcast.send(
        store(),
        StatusUpdate::InvoiceStatus {
            invoice_id: "inv_42".to_string(),
            status: "paid".to_string(),
        },
    );

    let msg = tokio::time::timeout(timeout, ws.next())
        .await
        .expect("timed out waiting for broadcast")
        .unwrap()
        .unwrap();
    let update: StatusUpdate = serde_json::from_str(msg.to_text().unwrap()).unwrap();
    assert!(
        matches!(update, StatusUpdate::InvoiceStatus { ref invoice_id, ref status }
            if invoice_id == "inv_42" && status == "paid")
    );
}

#[tokio::test]
async fn test_handle_socket_client_close() {
    let (addr, broadcast) = spawn_test_ws_server().await;

    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws"))
        .await
        .expect("client connect failed");

    // Consume Connected
    tokio::time::timeout(std::time::Duration::from_secs(5), ws.next())
        .await
        .expect("timed out waiting for Connected")
        .unwrap()
        .unwrap();

    // Client sends close frame
    ws.close(None).await.unwrap();

    // Server should handle the close gracefully — sending after close
    // should not panic (the broadcast just goes nowhere).
    broadcast.send(store(), StatusUpdate::Ping);
}

/// Verify the exact JSON contract that the client crate relies on.
/// Both server and client define identical `StatusUpdate` enums. This test
/// asserts the canonical JSON so any serde-attribute drift is caught.
#[test]
fn test_status_update_json_contract() {
    // Connected
    assert_eq!(
        serde_json::to_string(&StatusUpdate::Connected).unwrap(),
        r#"{"type":"connected"}"#,
    );

    // Ping
    assert_eq!(
        serde_json::to_string(&StatusUpdate::Ping).unwrap(),
        r#"{"type":"ping"}"#,
    );

    // InvoiceStatus
    let invoice = StatusUpdate::InvoiceStatus {
        invoice_id: "inv_1".to_string(),
        status: "paid".to_string(),
    };
    let json = serde_json::to_value(&invoice).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "type": "invoice_status",
            "invoice_id": "inv_1",
            "status": "paid"
        })
    );

    // PaymentUpdate with amount
    let payment = StatusUpdate::PaymentUpdate {
        payment_id: "pay_1".to_string(),
        invoice_id: "inv_1".to_string(),
        status: "confirmed".to_string(),
        amount: Some("1.5".to_string()),
    };
    let json = serde_json::to_value(&payment).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "type": "payment_update",
            "payment_id": "pay_1",
            "invoice_id": "inv_1",
            "status": "confirmed",
            "amount": "1.5"
        })
    );

    // PaymentUpdate without amount
    let payment_no_amt = StatusUpdate::PaymentUpdate {
        payment_id: "pay_2".to_string(),
        invoice_id: "inv_2".to_string(),
        status: "detecting".to_string(),
        amount: None,
    };
    let json = serde_json::to_value(&payment_no_amt).unwrap();
    // Use .get().unwrap().is_null() instead of json["amount"] == Null
    // so this assertion catches a future skip_serializing_if annotation
    // that would omit the key entirely.
    assert!(json.get("amount").unwrap().is_null());
}

/// Membership stub: `Memberships(stores)` belongs to exactly `stores`.
/// Only the membership listing is exercised by `entitlement_of`.
struct Memberships(Vec<StoreId>);

#[async_trait::async_trait]
impl auth::repository::StoreRepository for Memberships {
    async fn create_store(&self, _: &auth::Store) -> auth::Result<()> {
        unimplemented!("not exercised by entitlement_of")
    }

    async fn get_store(&self, _: StoreId) -> auth::Result<Option<auth::Store>> {
        unimplemented!("not exercised by entitlement_of")
    }

    async fn get_stores_for_user(&self, user_id: auth::UserId) -> auth::Result<Vec<auth::Store>> {
        Ok(self
            .0
            .iter()
            .map(|s| auth::Store {
                id: *s,
                name: format!("store-{}", s.0),
                website: None,
                owner_id: user_id,
                archived: false,
                created_at: chrono::Utc::now(),
            })
            .collect())
    }

    async fn get_stores_owned_by(&self, _: auth::UserId) -> auth::Result<Vec<auth::Store>> {
        unimplemented!("not exercised by entitlement_of")
    }

    async fn update_store(&self, _: &auth::Store) -> auth::Result<()> {
        unimplemented!("not exercised by entitlement_of")
    }

    async fn archive_store(&self, _: StoreId) -> auth::Result<()> {
        unimplemented!("not exercised by entitlement_of")
    }

    async fn delete_store(&self, _: StoreId) -> auth::Result<()> {
        unimplemented!("not exercised by entitlement_of")
    }
}

#[async_trait::async_trait]
impl UserStoreRepository for Memberships {
    async fn get_user_stores(
        &self,
        user_id: auth::UserId,
    ) -> auth::Result<Vec<auth::store::UserStore>> {
        Ok(self
            .0
            .iter()
            .map(|s| {
                auth::store::UserStore::new(
                    user_id,
                    *s,
                    auth::store::StoreRoleId(uuid::Uuid::nil()),
                )
            })
            .collect())
    }
    async fn get_user_store(
        &self,
        _: auth::UserId,
        _: StoreId,
    ) -> auth::Result<Option<auth::store::UserStore>> {
        unimplemented!("not exercised by entitlement_of")
    }
    async fn add_user_to_store(&self, _: &auth::store::UserStore) -> auth::Result<()> {
        unimplemented!("not exercised by entitlement_of")
    }
    async fn get_store_users(&self, _: StoreId) -> auth::Result<Vec<auth::store::UserStore>> {
        unimplemented!("not exercised by entitlement_of")
    }
    async fn update_user_store(&self, _: &auth::store::UserStore) -> auth::Result<()> {
        unimplemented!("not exercised by entitlement_of")
    }
    async fn remove_user_from_store(&self, _: auth::UserId, _: StoreId) -> auth::Result<()> {
        unimplemented!("not exercised by entitlement_of")
    }
    async fn user_has_store_permission(
        &self,
        _: auth::UserId,
        _: StoreId,
        _: &str,
    ) -> auth::Result<bool> {
        unimplemented!("not exercised by entitlement_of")
    }
    async fn get_user_store_info(
        &self,
        _: auth::UserId,
        _: StoreId,
    ) -> auth::Result<Option<auth::store::UserStoreInfo>> {
        unimplemented!("not exercised by entitlement_of")
    }
    async fn get_user_store_infos(
        &self,
        _: auth::UserId,
    ) -> auth::Result<Vec<auth::store::UserStoreInfo>> {
        unimplemented!("not exercised by entitlement_of")
    }
}

fn user_with_role(role: auth::Role) -> auth::UserInfo {
    auth::UserInfo {
        id: auth::UserId(uuid::Uuid::from_bytes([9; 16])),
        email: None,
        primary_wallet_address: None,
        created_at: chrono::Utc::now(),
        last_login_at: None,
        role,
    }
}

#[tokio::test]
async fn entitlement_depends_on_the_user_passed_in() {
    let memberships = Memberships(vec![store()]);
    let member = entitlement_of(&memberships, &user_with_role(auth::Role::User))
        .await
        .unwrap();
    let admin = entitlement_of(&memberships, &user_with_role(auth::Role::ServerAdmin))
        .await
        .unwrap();

    assert_eq!(member.topics, [Topic::Store(store())].into_iter().collect());
    assert_eq!(admin.topics, [Topic::Admin].into_iter().collect());
    assert_ne!(member, admin);
}
