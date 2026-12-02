//! Drives `RpcBlockSource` through its real public `subscribe_blocks()` path
//! against hand-rolled WS JSON-RPC servers, the way `http_rpc_failover.rs` is
//! the acceptance test for #664's `HttpProviderPool` rather than a unit test
//! that never makes a real connection. This is the equivalent for the WS
//! subscription side: one `ws_url` with no fallback meant that once that
//! provider's subscription went silently stale, every resubscribe just
//! reconnected to the same broken endpoint, forever (the failure mode this
//! guards: a half-open socket that subscribes fine, then silently stops
//! delivering blocks with no error).
//!
//! No mock-WS crate is in this workspace's dep tree for this, so each server
//! is a minimal hand-rolled one (same `tokio_tungstenite` pattern as
//! `ws_pubsub_retry_escalation.rs`), implementing just enough JSON-RPC to
//! answer `eth_chainId` and `eth_subscribe("newHeads")`, then push
//! `eth_subscription` notifications on demand.
//!
//! `ChainMonitor`/`MockBlockSource` (`monitor_recovery.rs`'s pattern) is
//! deliberately not used here: `MockBlockSource` is one abstract source with
//! no concept of multiple underlying providers, so it cannot exercise the
//! real `WsProviderPool` failover logic under test - it would only prove
//! that a hand-built imitation of failover works, not the real thing. Driving
//! `RpcBlockSource` directly, as `http_rpc_failover.rs` already does for the
//! HTTP side of this exact same multi-provider shape, is the real test.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use evm::monitor::{BlockSource, RpcBlockSource, RpcSourceConfig};
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tracing_subscriber::layer::SubscriberExt;

const CHAIN_ID: u64 = 11155111;

/// A full, validly-shaped `eth_subscription` block header for block `number`.
/// Field values beyond `number`/`timestamp` don't matter to these tests -
/// only that the real `alloy_rpc_types::Header` schema deserializes it, the
/// same schema a real provider's `newHeads` push uses.
fn header_json(number: u64) -> serde_json::Value {
    let inner = alloy::consensus::Header {
        number,
        timestamp: 1_700_000_000 + number * 12,
        ..Default::default()
    };
    let header = alloy::rpc::types::Header::new(inner);
    serde_json::to_value(&header).expect("a freshly built Header always serializes")
}

async fn recv_json(ws: &mut WebSocketStream<TcpStream>) -> serde_json::Value {
    loop {
        match ws.next().await {
            Some(Ok(Message::Text(text))) => {
                return serde_json::from_str(&text).expect("valid JSON-RPC request");
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            other => panic!("expected a text frame, got {other:?}"),
        }
    }
}

async fn send_json(ws: &mut WebSocketStream<TcpStream>, body: serde_json::Value) {
    ws.send(Message::Text(body.to_string().into()))
        .await
        .expect("send over ws");
}

async fn send_subscription_result(ws: &mut WebSocketStream<TcpStream>, id: &serde_json::Value) {
    send_json(
        ws,
        serde_json::json!({"jsonrpc": "2.0", "id": id, "result": "0x1"}),
    )
    .await;
}

async fn send_block(ws: &mut WebSocketStream<TcpStream>, number: u64) {
    send_json(
        ws,
        serde_json::json!({
            "jsonrpc": "2.0",
            "method": "eth_subscription",
            "params": {"subscription": "0x1", "result": header_json(number)},
        }),
    )
    .await;
}

/// Accept one connection on `listener` and answer `eth_chainId` then
/// `eth_subscribe` - the handshake every provider in these tests must get
/// through before the test's own scenario (deliver blocks, go silent, etc)
/// takes over.
async fn accept_and_subscribe(listener: &TcpListener) -> WebSocketStream<TcpStream> {
    let (socket, _) = listener.accept().await.expect("accept");
    let mut ws = tokio_tungstenite::accept_async(socket)
        .await
        .expect("ws handshake");

    let req = recv_json(&mut ws).await;
    assert_eq!(req["method"], "eth_chainId");
    send_json(
        &mut ws,
        serde_json::json!({"jsonrpc": "2.0", "id": req["id"], "result": format!("{CHAIN_ID:#x}")}),
    )
    .await;

    let req = recv_json(&mut ws).await;
    assert_eq!(req["method"], "eth_subscribe");
    send_subscription_result(&mut ws, &req["id"]).await;

    ws
}

/// A minimal HTTP JSON-RPC stub that only answers `eth_chainId` - enough to
/// satisfy `HttpProviderPool::connect`'s eager startup check in
/// `RpcBlockSource::new`. None of these tests exercise HTTP failover; they
/// only need construction to succeed so `subscribe_blocks()` can be driven.
async fn spawn_http_chain_id_stub() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind http stub");
    let addr = listener.local_addr().expect("http stub addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = socket
                    .read(&mut chunk)
                    .await
                    .expect("read http stub request");
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let req: serde_json::Value = {
                let body_start = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                // No request body beyond the headers is expected for
                // `eth_chainId` (GET-sized JSON-RPC bodies are tiny and
                // arrive in the same read); if alloy ever sends more, this
                // stub only needs enough to answer the one method it does.
                serde_json::from_slice(&buf[body_start..]).unwrap_or(serde_json::json!({"id": 1}))
            };
            let result = serde_json::json!({"jsonrpc": "2.0", "id": req["id"], "result": format!("{CHAIN_ID:#x}")});
            let body = result.to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(response.as_bytes()).await;
            let _ = socket.shutdown().await;
        }
    });
    addr
}

/// A WS listener that accepts every connection and immediately drops it
/// without a handshake - a provider that is simply down. Returns the address
/// and a counter of how many connections it accepted, so a test can assert a
/// *bounded* number of attempts rather than just "it failed".
async fn spawn_rejecting_ws_server() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind rejecting server");
    let addr = listener.local_addr().expect("rejecting server addr");
    let count = Arc::new(AtomicUsize::new(0));
    let count_clone = Arc::clone(&count);
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            count_clone.fetch_add(1, Ordering::SeqCst);
            drop(socket);
        }
    });
    (addr, count)
}

#[tokio::test(flavor = "current_thread")]
async fn a_silently_stalled_subscription_fails_over_with_no_gap_or_duplicate() {
    let http_addr = spawn_http_chain_id_stub().await;

    let a_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind a");
    let a_addr = a_listener.local_addr().expect("addr a");
    let b_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind b");
    let b_addr = b_listener.local_addr().expect("addr b");

    // Provider A: subscribes fine, delivers block 100, then goes silent -
    // the silent-stall shape (socket stays open, no error, nothing further
    // ever arrives).
    tokio::spawn(async move {
        let mut ws = accept_and_subscribe(&a_listener).await;
        send_block(&mut ws, 100).await;
        tokio::time::sleep(Duration::from_secs(30)).await;
    });

    // Provider B: subscribes fine, delivers the blocks that should have kept
    // coming after A went silent.
    tokio::spawn(async move {
        let mut ws = accept_and_subscribe(&b_listener).await;
        send_block(&mut ws, 101).await;
        send_block(&mut ws, 102).await;
        tokio::time::sleep(Duration::from_secs(30)).await;
    });

    let config = RpcSourceConfig::with_websocket(
        format!("ws://{a_addr}"),
        format!("http://{http_addr}"),
        CHAIN_ID,
    )
    .with_ws_fallbacks([format!("ws://{b_addr}")]);

    let source = RpcBlockSource::new(config)
        .await
        .expect("http stub answers eth_chainId, so construction succeeds");

    // First subscribe: lands on A (the primary), delivers block 100.
    let mut stream_a = source
        .subscribe_blocks()
        .await
        .expect("provider A answers the handshake, so the first subscribe succeeds");
    let first = tokio::time::timeout(Duration::from_secs(2), stream_a.next())
        .await
        .expect("block 100 arrives before the timeout")
        .expect("stream yields an item")
        .expect("block 100 is not an error");
    assert_eq!(first.number, 100);

    // A has gone silent (no close, no error - exactly what a stalled WS
    // looks like). `ChainMonitor::resubscribe_if_stalled` would detect this
    // via `last_block_at` and call `subscribe_blocks()` again; this test
    // exercises that same resubscribe call directly, since the stall-timing
    // decision itself is already covered by `monitor_recovery.rs`.
    let mut stream_b = source
        .subscribe_blocks()
        .await
        .expect("the resubscribe must fail over to provider B, not error out");

    let second = tokio::time::timeout(Duration::from_secs(2), stream_b.next())
        .await
        .expect("block 101 arrives before the timeout")
        .expect("stream yields an item")
        .expect("block 101 is not an error");
    let third = tokio::time::timeout(Duration::from_secs(2), stream_b.next())
        .await
        .expect("block 102 arrives before the timeout")
        .expect("stream yields an item")
        .expect("block 102 is not an error");

    assert_eq!(
        [first.number, second.number, third.number],
        [100, 101, 102],
        "every block number across the provider switch must appear exactly once, in order - no gap, no duplicate"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn startup_succeeds_on_the_first_reachable_ws_provider() {
    let http_addr = spawn_http_chain_id_stub().await;

    // First configured WS provider is simply down.
    let (dead_addr, dead_count) = spawn_rejecting_ws_server().await;

    let good_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind good");
    let good_addr = good_listener.local_addr().expect("addr good");
    tokio::spawn(async move {
        let mut ws = accept_and_subscribe(&good_listener).await;
        send_block(&mut ws, 1).await;
        tokio::time::sleep(Duration::from_secs(30)).await;
    });

    let config = RpcSourceConfig::with_websocket(
        format!("ws://{dead_addr}"),
        format!("http://{http_addr}"),
        CHAIN_ID,
    )
    .with_ws_fallbacks([format!("ws://{good_addr}")]);

    let source = RpcBlockSource::new(config)
        .await
        .expect("http stub answers eth_chainId, so construction succeeds");

    let mut stream = source
        .subscribe_blocks()
        .await
        .expect("the first provider is unreachable, but the second one must still succeed");

    let block = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .expect("block 1 arrives before the timeout")
        .expect("stream yields an item")
        .expect("block 1 is not an error");
    assert_eq!(block.number, 1);

    assert!(
        dead_count.load(Ordering::SeqCst) >= 1,
        "the dead primary must actually have been tried, not skipped"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn every_provider_down_fails_closed_after_a_bounded_number_of_attempts() {
    let http_addr = spawn_http_chain_id_stub().await;
    let (a_addr, a_count) = spawn_rejecting_ws_server().await;
    let (b_addr, b_count) = spawn_rejecting_ws_server().await;

    let mut config = RpcSourceConfig::with_websocket(
        format!("ws://{a_addr}"),
        format!("http://{http_addr}"),
        CHAIN_ID,
    )
    .with_ws_fallbacks([format!("ws://{b_addr}")]);
    // Disabled so the WS failure actually surfaces here instead of being
    // swallowed into the HTTP-polling fallback - that fallback path is
    // covered separately; this test is about the WS pool's own failure
    // shape.
    config.fallback_to_polling = false;

    let source = RpcBlockSource::new(config)
        .await
        .expect("http stub answers eth_chainId, so construction succeeds");

    let err = match source.subscribe_blocks().await {
        Ok(_) => panic!("every configured WS provider is down and polling is disabled"),
        Err(e) => e,
    };
    assert!(
        err.to_string().contains("WS provider"),
        "error should say what failed: {err}"
    );

    // One `subscribe_blocks()` call against a fresh pool (nothing in cooldown
    // yet) runs the same two-pass scan `HttpProviderPool::with_failover`
    // does: pass 0 tries every provider once (nothing to skip yet), pass 1
    // ignores cooldowns (set by pass 0's failures) and tries every provider
    // again, since a genuine total outage still deserves one real retry
    // rather than failing forever on a stale cooldown. That's exactly 2
    // attempts per provider for this one call - bounded, not an unbounded
    // retry storm.
    assert_eq!(a_count.load(Ordering::SeqCst), 2);
    assert_eq!(b_count.load(Ordering::SeqCst), 2);
}

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<String>>>);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Capture {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        struct Rec(String);
        impl tracing::field::Visit for Rec {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0.push_str(&format!(" {}={:?}", field.name(), value));
            }
        }
        let mut rec = Rec(String::new());
        event.record(&mut rec);
        self.0.lock().expect("lock poisoned").push(rec.0);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn no_configured_ws_url_leaks_into_logs_during_a_failover_sequence() {
    let http_addr = spawn_http_chain_id_stub().await;
    let (a_addr, _a_count) = spawn_rejecting_ws_server().await;
    let (b_addr, _b_count) = spawn_rejecting_ws_server().await;

    // Secret-shaped path segments, the same way a real provider embeds an
    // API key in its URL - these must never appear in a captured log line.
    let a_secret = "wsprovider_a_do_not_leak_me";
    let b_secret = "wsprovider_b_do_not_leak_me";

    let mut config = RpcSourceConfig::with_websocket(
        format!("ws://{a_addr}/v2/{a_secret}"),
        format!("http://{http_addr}"),
        CHAIN_ID,
    )
    .with_ws_fallbacks([format!("ws://{b_addr}/v2/{b_secret}")]);
    config.fallback_to_polling = false;

    let capture = Capture::default();
    let subscriber = tracing_subscriber::registry().with(capture.clone());
    let _guard = tracing::subscriber::set_default(subscriber);

    let source = RpcBlockSource::new(config)
        .await
        .expect("http stub answers eth_chainId, so construction succeeds");

    let err = match source.subscribe_blocks().await {
        Ok(_) => panic!("every configured WS provider is down and polling is disabled"),
        Err(e) => e,
    };

    let events = capture.0.lock().expect("lock poisoned").clone();
    let haystack = format!("{events:?} {err}");
    assert!(
        !haystack.contains(a_secret) && !haystack.contains(b_secret),
        "a configured WS URL leaked into a log line or error message: {haystack}"
    );
    assert!(
        haystack.contains("WS provider unavailable") || haystack.contains("127.0.0.1"),
        "sanity: capture actually recorded something, got {haystack}"
    );
}
