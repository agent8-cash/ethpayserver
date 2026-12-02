//! Message and routing types shared by the `/ws` endpoint.

use serde::{Deserialize, Serialize};
use types::StoreId;

/// Client-to-server messages.
#[derive(Debug, Deserialize)]
#[serde(tag = "type")]
pub(super) enum ClientMessage {
    /// Authentication message — must be the first frame after connection.
    #[serde(rename = "auth")]
    Auth { token: String },
}

/// Status update sent to WebSocket clients.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum StatusUpdate {
    /// Invoice status changed.
    #[serde(rename = "invoice_status")]
    InvoiceStatus { invoice_id: String, status: String },
    /// Payment received or updated.
    #[serde(rename = "payment_update")]
    PaymentUpdate {
        payment_id: String,
        invoice_id: String,
        status: String,
        amount: Option<String>,
    },
    /// Connection acknowledged.
    #[serde(rename = "connected")]
    Connected,
    /// Server-sent ping.
    #[serde(rename = "ping")]
    Ping,
}

/// Which channel a socket is listening to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Topic {
    /// Every store on the server. Server admins only.
    Admin,
    /// One store.
    Store(StoreId),
}

/// What one authenticated socket is entitled to listen to right now.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Entitlement {
    pub(super) topics: std::collections::HashSet<Topic>,
}
