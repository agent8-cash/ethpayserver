//! The `/ws` upgrade handler and per-socket forwarding loop.

use axum::{
    extract::{
        State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    response::IntoResponse,
};
use futures::{SinkExt, StreamExt, future::BoxFuture};
use tokio::sync::broadcast;

use auth::{
    SessionService,
    repository::{StoreRepository, UserStoreRepository},
};

use super::broadcast::WsBroadcast;
use super::types::{ClientMessage, Entitlement, StatusUpdate, Topic};
use crate::api::invoices::{StoreScope, verify_store_access_for_query};
use crate::state::PgAppState;

/// Re-derives, for one socket, whether its session is still valid and which
/// topics its user may listen to. `None` means the socket must be closed.
pub(super) type Revalidate =
    std::sync::Arc<dyn Fn() -> BoxFuture<'static, Option<Entitlement>> + Send + Sync>;

/// The topics `user` may listen to: everything for a server admin, else
/// the stores they are a member of.
///
/// `user` is the one session validation just produced, so a demotion takes
/// effect at the next re-validation, and the scope is the one the REST list
/// endpoints use. Fails closed: any membership read error answers `None`.
///
/// REQUIRES a role-authoritative `user`. This used to re-read the user row
/// itself and so could not be wrong about the role; trusting the caller's
/// `UserInfo` saves that read but moves the decision onto an implicit
/// contract of `SessionService::validate_session`, which the real
/// implementation honours (it reads the row and builds the `UserInfo` from
/// it) and which nothing in the trait states. That is not hypothetical: the
/// websocket harness's own session double returned a `UserInfo` fixed at
/// setup with `Role::User` for everyone, and a seeded server admin
/// subscribed to no topics and silently received nothing. Any
/// `SessionService` whose `UserInfo` can carry a stale role changes who is
/// sent a tenant's live payment events, so a new implementation must read
/// the role afresh or this function must go back to reading it.
pub(crate) async fn entitlement_of<D>(
    data_service: &D,
    user: &auth::UserInfo,
) -> Option<Entitlement>
where
    D: StoreRepository + UserStoreRepository + ?Sized,
{
    let topics = match verify_store_access_for_query(data_service, user, None).await {
        Ok(StoreScope::All) => [Topic::Admin].into_iter().collect(),
        Ok(StoreScope::Membership(stores)) => stores.into_iter().map(Topic::Store).collect(),
        Ok(StoreScope::One(_)) => return None,
        Err(status) => {
            tracing::warn!(%status, "ws: could not read memberships; closing the socket");
            return None;
        }
    };
    Some(Entitlement { topics })
}

/// WebSocket upgrade handler.
///
/// Accepts the upgrade immediately. Authentication happens inside the
/// WebSocket session: the client must send `{"type":"auth","token":"..."}` as
/// the first frame. This avoids leaking the session token in URL query
/// parameters (browser history, proxy logs, server access logs).
pub async fn ws_handler<A>(
    ws: WebSocketUpgrade,
    State(state): State<PgAppState<A>>,
) -> impl IntoResponse
where
    A: SessionService + 'static,
{
    // In deployments without WS configured, return 503 rather than panicking
    // the handler task.
    let Some(ws_broadcast) = state.ws_broadcast.as_ref() else {
        return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let broadcast = ws_broadcast.as_ref().clone();
    let auth_service = state.auth_service.clone();
    let data_service = state.data_service.clone();

    ws.on_upgrade(move |socket| handle_socket(socket, broadcast, auth_service, data_service))
        .into_response()
}

/// Maximum time to wait for the auth message before closing the connection.
pub(super) const AUTH_TIMEOUT_SECS: u64 = 10;

/// Handle an individual WebSocket connection.
///
/// Waits for the client to send an auth message, validates the session,
/// then forwards the updates of the channels the user is entitled to.
pub(super) async fn handle_socket<A: SessionService + 'static>(
    socket: WebSocket,
    broadcast: WsBroadcast,
    auth_service: std::sync::Arc<A>,
    data_service: std::sync::Arc<data_service::PgDataService>,
) {
    let (mut sender, mut receiver) = socket.split();

    // Wait for auth message from client
    let auth_result = tokio::time::timeout(
        std::time::Duration::from_secs(AUTH_TIMEOUT_SECS),
        receiver.next(),
    )
    .await;

    let token = match auth_result {
        Ok(Some(Ok(Message::Text(text)))) => match serde_json::from_str::<ClientMessage>(&text) {
            Ok(ClientMessage::Auth { token }) => token,
            Err(_) => {
                let _ = sender.close().await;
                return;
            }
        },
        _ => {
            let _ = sender.close().await;
            return;
        }
    };

    // Validate session token
    let session_id = match uuid::Uuid::parse_str(&token) {
        Ok(uuid) => auth::SessionId(uuid),
        Err(_) => {
            let _ = sender.close().await;
            return;
        }
    };

    // The session is checked again on every tick, not just here: a logged-out
    // or revoked session must not keep an open socket.
    let revalidate: Revalidate = std::sync::Arc::new(move || {
        let auth_service = auth_service.clone();
        let data_service = data_service.clone();
        Box::pin(async move {
            // An error here may be the backend failing rather than a revoked
            // session; either way the socket closes, but say which.
            let (user, _session) = match auth_service.validate_session(session_id).await {
                Ok(v) => v,
                Err(e) => {
                    tracing::info!(error = %e, "ws: session no longer valid or unreadable; closing the socket");
                    return None;
                }
            };
            entitlement_of(&*data_service, &user).await
        })
    });

    handle_socket_forwarding(sender, receiver, broadcast, revalidate).await;
}

/// Aborts its task when dropped, so a socket's listeners die with it.
pub(super) struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Make `listeners` match `entitlement`: start a listener for each topic newly
/// allowed, and drop (and so abort) the listener of each topic no longer
/// allowed.
pub(super) fn sync_listeners(
    broadcast: &WsBroadcast,
    entitlement: &Entitlement,
    listeners: &mut std::collections::HashMap<Topic, AbortOnDrop>,
    out: &tokio::sync::mpsc::Sender<(Topic, StatusUpdate)>,
    lagged: &tokio::sync::mpsc::Sender<()>,
) {
    listeners.retain(|topic, _| entitlement.topics.contains(topic));
    for topic in &entitlement.topics {
        if listeners.contains_key(topic) {
            continue;
        }
        let mut rx = broadcast.subscribe_topic(*topic);
        let out = out.clone();
        let lagged = lagged.clone();
        let topic = *topic;
        let task = tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(update) => {
                        if out.send((topic, update)).await.is_err() {
                            break;
                        }
                    }
                    // Dropped updates may include a payment confirmation and
                    // the client cannot know it missed one, so the socket is
                    // closed and the client resyncs on reconnect.
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        let _ = lagged.try_send(());
                        break;
                    }
                    // A channel that closed under a live listener would leave
                    // the socket connected but deaf; fail closed instead.
                    Err(broadcast::error::RecvError::Closed) => {
                        let _ = lagged.try_send(());
                        break;
                    }
                }
            }
        });
        listeners.insert(topic, AbortOnDrop(task));
    }
}

/// Send one frame, waiting at most `deadline` for the client to take it.
///
/// `false` means the socket must be closed: the write failed, or the client
/// did not accept the frame in time. The deadline is what stops a peer that
/// has stopped reading from parking the caller - and so the per-event
/// authorization check - for as long as it likes. See
/// [`DEFAULT_SEND_DEADLINE`].
pub(super) async fn send_within(
    sender: &mut futures::stream::SplitSink<WebSocket, Message>,
    msg: Message,
    deadline: std::time::Duration,
) -> bool {
    match tokio::time::timeout(deadline, sender.send(msg)).await {
        Ok(Ok(())) => true,
        Ok(Err(_)) => false,
        Err(_) => {
            tracing::info!(
                "ws: the client did not accept a frame within the send deadline; closing the socket"
            );
            false
        }
    }
}

/// Forward updates to an authenticated WebSocket client, until it closes or
/// its session or entitlement can no longer be established.
pub(super) async fn handle_socket_forwarding(
    mut sender: futures::stream::SplitSink<WebSocket, Message>,
    mut receiver: futures::stream::SplitStream<WebSocket>,
    broadcast: WsBroadcast,
    revalidate: Revalidate,
) {
    let Some(entitlement) = revalidate().await else {
        let _ = sender.close().await;
        return;
    };
    let (out, mut updates) = tokio::sync::mpsc::channel::<(Topic, StatusUpdate)>(256);
    let (lagged, mut lagged_rx) = tokio::sync::mpsc::channel::<()>(1);
    let mut listeners = std::collections::HashMap::new();
    // Subscribe before acknowledging, so nothing published after the client
    // sees `connected` can be missed.
    sync_listeners(&broadcast, &entitlement, &mut listeners, &out, &lagged);

    // Send connected acknowledgement. Serialising a unit-variant is infallible.
    #[allow(
        clippy::unwrap_used,
        reason = "serde_json of unit variant is infallible"
    )]
    let connected = serde_json::to_string(&StatusUpdate::Connected).unwrap();
    let send_deadline = broadcast.send_deadline;
    if !send_within(&mut sender, Message::Text(connected.into()), send_deadline).await {
        return;
    }

    let interval = broadcast.revalidate_interval;
    let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let keepalive_interval = broadcast.keepalive_interval;
    let mut keepalive = tokio::time::interval_at(
        tokio::time::Instant::now() + keepalive_interval,
        keepalive_interval,
    );
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            Some((topic, update)) = updates.recv() => {
                // The access decision is made here, on this event, from the
                // database - not read back from `listeners`, which a timer
                // refreshes. An entitlement withdrawn since this update was
                // queued, or since the last tick, stops it now.
                let Some(entitlement) = revalidate().await else { break };
                sync_listeners(&broadcast, &entitlement, &mut listeners, &out, &lagged);
                if !entitlement.topics.contains(&topic) {
                    continue;
                }
                let Ok(msg) = serde_json::to_string(&update) else { continue };
                // A client that will not take the frame loses the socket, so
                // declining to read cannot suspend the check above.
                if !send_within(&mut sender, Message::Text(msg.into()), send_deadline).await {
                    break;
                }
            }
            Some(()) = lagged_rx.recv() => break,
            _ = keepalive.tick() => {
                if !send_within(&mut sender, Message::Ping(Vec::new().into()), send_deadline).await {
                    break;
                }
            }
            // Upkeep, on a socket that happens to be idle: pick up a store
            // joined since the last pass, and stop holding a channel whose
            // entitlement is gone. Delivery is decided above, per event.
            _ = ticker.tick() => match revalidate().await {
                Some(entitlement) => sync_listeners(&broadcast, &entitlement, &mut listeners, &out, &lagged),
                None => break,
            },
            incoming = receiver.next() => match incoming {
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                Some(Ok(_)) => {}
            },
        }
    }
    // The close handshake is a write too, so it gets the same deadline: a peer
    // that reads nothing must not keep this task alive either.
    let _ = tokio::time::timeout(send_deadline, sender.close()).await;
}
