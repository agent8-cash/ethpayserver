//! WebSocket endpoint for real-time invoice and payment status updates.
//!
//! Clients connect to `/ws` and authenticate by sending an auth message as the
//! first frame: `{"type":"auth","token":"SESSION_ID"}`. The server validates
//! the session and then forwards JSON-encoded status updates.
//!
//! Every update is tied to the store it happened in and is published only to
//! that store's channel (and its invoice's, and the server admins'). A socket
//! subscribes to the channels of the stores its user may see - all of them for
//! a server admin - so another store's update never reaches it, rather than
//! reaching it and being filtered.
//!
//! Routing decides what can arrive; it does not decide what may be sent. The
//! authorization decision is made per event, against the database, immediately
//! before each send - not read from the subscription map, which a timer keeps
//! up to date. A membership removed, a role lost or a session ended since the
//! update was queued stops it on that event, whatever any loop is doing. A
//! logged-out or revoked session, or a user that no longer exists, closes the
//! socket; anything that prevents the decision (a database error) closes it
//! too: it fails closed.
//!
//! A client that stops reading must not be able to hold its access open by
//! declining to read. Each send is bounded by [`DEFAULT_SEND_DEADLINE`] and a
//! client that exceeds it loses its socket, so backpressure ends access rather
//! than extending it - and the per-event check cannot be stalled by a peer.
//!
//! The periodic re-derivation is subscription upkeep, not the control: it adds
//! channels for stores newly joined and drops those no longer allowed.

mod broadcast;
mod handler;
mod types;

pub use broadcast::{
    DEFAULT_REVALIDATE_INTERVAL, DEFAULT_SEND_DEADLINE, KEEPALIVE_INTERVAL, WsBroadcast,
};
pub use handler::ws_handler;
pub use types::StatusUpdate;

#[cfg(test)]
#[path = "_tests.rs"]
mod tests;
