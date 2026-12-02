//! Status-update fanout: per-store, per-invoice and admin broadcast channels.

use tokio::sync::broadcast;
use types::{InvoiceId, InvoiceReader, StoreId};

use super::types::{StatusUpdate, Topic};

/// Broadcast channels keyed by what they carry. A channel exists only while
/// someone listens to it.
struct Channels<K> {
    capacity: usize,
    map: std::sync::Mutex<std::collections::HashMap<K, broadcast::Sender<StatusUpdate>>>,
}

impl<K: std::hash::Hash + Eq + Clone> Channels<K> {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            map: Default::default(),
        }
    }

    fn lock(
        &self,
    ) -> std::sync::MutexGuard<'_, std::collections::HashMap<K, broadcast::Sender<StatusUpdate>>>
    {
        self.map.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn subscribe(&self, key: &K) -> broadcast::Receiver<StatusUpdate> {
        let mut map = self.lock();
        // Drop channels nobody listens to any more, so keys that were
        // subscribed once and never published to do not accumulate.
        map.retain(|_, tx| tx.receiver_count() > 0);
        map.entry(key.clone())
            .or_insert_with(|| broadcast::channel(self.capacity).0)
            .subscribe()
    }

    fn publish(&self, key: &K, update: &StatusUpdate) {
        let mut map = self.lock();
        if let Some(tx) = map.get(key)
            && tx.send(update.clone()).is_err()
        {
            // `send` only fails when there are no receivers.
            map.remove(key);
        }
    }
}

/// Status updates, routed so that a listener only ever holds a channel that
/// carries what it may see.
///
/// There is one channel per store, one per invoice (for the public checkout
/// socket, where the invoice id is the capability), and one for server admins.
/// An update is published to the channels of its own store and invoice and to
/// nothing else, so a socket that never subscribed to a store has no way to
/// receive its events: the data does not reach it, rather than reaching it
/// and being discarded.
#[derive(Clone)]
pub struct WsBroadcast {
    stores: std::sync::Arc<Channels<StoreId>>,
    invoices: std::sync::Arc<Channels<String>>,
    admins: std::sync::Arc<Channels<()>>,
    pub(super) revalidate_interval: std::time::Duration,
    pub(super) send_deadline: std::time::Duration,
    pub(super) keepalive_interval: std::time::Duration,
}

/// How often an open `/ws` socket re-derives which channels it subscribes to.
///
/// This is upkeep, not the access decision: that is made per event, just
/// before each send. It bounds only how long a store joined mid-connection
/// goes unsubscribed, and how long an unentitled channel stays subscribed
/// while delivering nothing.
pub const DEFAULT_REVALIDATE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

/// How long one frame may take to reach a client before its socket is closed.
///
/// A client that stops reading applies backpressure through the kernel buffers
/// back to the server's send. Waiting on that without a bound would let a peer
/// suspend the forwarding loop, and with it the per-event authorization check,
/// for as long as it declines to read; a revoked member could then hold its
/// subscription open simply by not reading. The wait is therefore bounded and
/// a client that exceeds it loses its socket: backpressure terminates access
/// instead of extending it. A live client acknowledges a frame of a few
/// hundred bytes far inside this; one that does not is gone, and reconnects
/// and refetches.
pub const DEFAULT_SEND_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

/// How often an otherwise idle socket is sent a protocol-level ping.
///
/// An expiry or a payment can come minutes after the last frame, and a reverse
/// proxy in front of the server closes a connection that carries no traffic
/// for its read timeout (60s by default), silently: the client sees nothing
/// and is never told. A ping every so often keeps the connection open through
/// that, and being a control frame it is answered by the browser itself and
/// never reaches the application.
pub const KEEPALIVE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(20);

impl WsBroadcast {
    /// Create broadcast channels with the given per-channel capacity.
    pub fn new(capacity: usize) -> Self {
        Self {
            stores: std::sync::Arc::new(Channels::new(capacity)),
            invoices: std::sync::Arc::new(Channels::new(capacity)),
            admins: std::sync::Arc::new(Channels::new(capacity)),
            revalidate_interval: DEFAULT_REVALIDATE_INTERVAL,
            send_deadline: DEFAULT_SEND_DEADLINE,
            keepalive_interval: KEEPALIVE_INTERVAL,
        }
    }

    /// Set how often an open socket re-derives its subscriptions. This bounds
    /// how long a store joined mid-connection goes unheard; it does not bound
    /// revocation, which takes effect on the next event.
    pub fn with_revalidate_interval(mut self, interval: std::time::Duration) -> Self {
        self.revalidate_interval = interval;
        self
    }

    /// Set how long a single send may block on a client before its socket is
    /// closed. See [`DEFAULT_SEND_DEADLINE`].
    pub fn with_send_deadline(mut self, deadline: std::time::Duration) -> Self {
        self.send_deadline = deadline;
        self
    }

    /// Set how often an idle socket is pinged. See [`KEEPALIVE_INTERVAL`].
    pub fn with_keepalive_interval(mut self, interval: std::time::Duration) -> Self {
        self.keepalive_interval = interval;
        self
    }

    /// Publish a status update for `store_id`.
    ///
    /// The store is required, not optional: an update with no store would have
    /// no channel it could safely go to.
    pub fn send(&self, store_id: StoreId, update: StatusUpdate) {
        let invoice_id = match &update {
            StatusUpdate::InvoiceStatus { invoice_id, .. }
            | StatusUpdate::PaymentUpdate { invoice_id, .. } => Some(invoice_id.clone()),
            StatusUpdate::Connected | StatusUpdate::Ping => None,
        };
        self.stores.publish(&store_id, &update);
        self.admins.publish(&(), &update);
        if let Some(invoice_id) = invoice_id {
            self.invoices.publish(&invoice_id, &update);
        }
    }

    /// Publish a status update for an invoice whose store the caller does not
    /// already hold, looking the store up from the invoice.
    ///
    /// If the store cannot be determined - the lookup fails, or the invoice is
    /// gone - nothing is published: an update that cannot be attributed to a
    /// store cannot be shown to anyone.
    pub async fn send_for_invoice<R>(
        &self,
        reader: &R,
        invoice_id: &InvoiceId,
        update: StatusUpdate,
    ) where
        R: InvoiceReader + ?Sized,
    {
        match reader.get(invoice_id).await {
            Ok(Some(invoice)) => self.send(invoice.store_id, update),
            Ok(None) => tracing::warn!(
                invoice_id = %invoice_id.as_str(),
                "status update dropped: invoice not found, so its store is unknown"
            ),
            Err(e) => tracing::warn!(
                invoice_id = %invoice_id.as_str(),
                error = %e,
                "status update dropped: invoice lookup failed, so its store is unknown"
            ),
        }
    }

    /// Subscribe to the updates of one store.
    pub fn subscribe_store(&self, store_id: StoreId) -> broadcast::Receiver<StatusUpdate> {
        self.stores.subscribe(&store_id)
    }

    /// Subscribe to the updates of one invoice.
    pub fn subscribe_invoice(&self, invoice_id: &str) -> broadcast::Receiver<StatusUpdate> {
        self.invoices.subscribe(&invoice_id.to_string())
    }

    pub(super) fn subscribe_topic(&self, topic: Topic) -> broadcast::Receiver<StatusUpdate> {
        match topic {
            Topic::Admin => self.admins.subscribe(&()),
            Topic::Store(id) => self.subscribe_store(id),
        }
    }
}
