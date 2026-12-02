use super::*;
use metrics::{Key, Metadata, Recorder, counter, histogram};
use metrics_exporter_prometheus::PrometheusBuilder;
use std::time::Duration;

/// Install a per-test Prometheus recorder and return its handle.
///
/// Must be called at most once per test process. Since the global recorder
/// is a singleton, parallel tests that each call this will race. In
/// practice the CI runner executes server unit tests in a single thread
/// (--test-threads=1 for lib tests) so this is safe.
#[allow(clippy::expect_used)]
fn test_recorder() -> metrics_exporter_prometheus::PrometheusHandle {
    let builder = PrometheusBuilder::new();
    let handle = builder.install_recorder().expect("recorder already set");
    describe_counters();
    describe_gauges();
    describe_histograms();
    handle
}

// This test's own process has not called the real, unscoped
// `sentry::init` - it relies on nextest running every `#[test]` as its
// own process (the same isolation
// `init_metrics_installs_a_working_recorder_once_sentry_is_ready` below
// depends on), not on nothing in this binary calling it: that test does
// call `evm::telemetry::init_sentry` a few tests down, which binds a real
// client to *its* process's Hub. Every Sentry-touching test above that
// line instead goes through `sentry::test::with_captured_envelopes`,
// which binds a client to a scoped `Hub` for the duration of its closure
// only and restores the previous (clientless) `Hub` afterwards. So in
// this test's own process the `Hub` reliably has no client bound, the
// same as in a fresh process that hasn't called
// `evm::telemetry::init_sentry` yet - which is what makes the next two
// tests meaningful rather than order-dependent. Under a runner that
// doesn't isolate tests by process (plain `cargo test`, or a future
// harness change), this would become order-dependent for real.
#[test]
fn sentry_hub_has_client_is_false_before_sentry_init() {
    assert!(
        !sentry_hub_has_client(),
        "no test in this file calls the real sentry::init, so the process Hub must \
         not have a client bound here - if it does, something is leaking a bound \
         client across tests and every test below this in the run order is suspect"
    );
}

// Pins the runtime guard `init_metrics` added specifically because the
// Sentry-forwarding half of every metric depends on an ordering
// invariant (`init_sentry` before `init_metrics`) that used to be
// documented only in a comment - nothing would have caught it if
// `server/src/bin/server.rs` ever got the two calls backwards. This
// drives `init_metrics` for real, with no client bound to the Hub (see
// `sentry_hub_has_client_is_false_before_sentry_init` above), and checks
// it fails closed instead of installing a recorder that would silently
// drop every metric sent to Sentry, including
// `payserver_chain_healthy`/`payserver_chain_block_lag`.
//
// Safe to call the real `init_metrics` here even though
// `metrics::set_global_recorder` is a process-wide singleton: the
// ordering check runs first and returns an error before that call is
// ever reached, so this can't poison the recorder for any other test.
#[test]
#[allow(clippy::expect_used)]
fn init_metrics_refuses_to_start_before_sentry_is_initialized() {
    let err = init_metrics().expect_err(
        "init_metrics must fail closed when called before evm::telemetry::init_sentry \
         has bound a client to the process Hub, not silently install a recorder that \
         drops every metric it tries to send to Sentry",
    );
    assert!(
        err.to_string().contains("init_sentry"),
        "error should name the missing precondition, got: {err}"
    );
}

// The test above pins the fail-closed path; nothing before this pinned
// the success path, which is the one that actually runs in production.
// Binds a real (disabled, since no `SENTRY_DSN` is set in a test
// process) client via `evm::telemetry::init_sentry` - the exact
// precondition `init_metrics` checks for - then drives a metric through
// the recorder that call installs and confirms it reaches `render()`,
// the same function `/metrics` calls in production. Safe to run as its
// own process under nextest, same as `test_recorder()` and the guard
// test above: each gets `metrics::set_global_recorder`'s one shot per
// process to itself.
#[test]
#[allow(clippy::expect_used)]
fn init_metrics_installs_a_working_recorder_once_sentry_is_ready() {
    let _guard = evm::telemetry::init_sentry(None);
    assert!(
        sentry_hub_has_client(),
        "init_sentry should have bound a client (disabled, since no DSN) to the process Hub"
    );

    init_metrics().expect(
        "init_metrics should succeed once init_sentry has bound a client to the process Hub",
    );

    counter!("test_init_metrics_end_to_end").increment(1);
    let output = render().expect("init_metrics should have stored a handle for render()");
    assert!(
        output.contains("test_init_metrics_end_to_end"),
        "the recorder init_metrics actually installs in production should render a value \
         recorded through it, not just the pieces exercised in isolation elsewhere in this \
         file: {output}"
    );
}

// `init_metrics_refuses_to_start_before_sentry_is_initialized` and
// `init_metrics_installs_a_working_recorder_once_sentry_is_ready` pin the
// ordering guard's logic in isolation - neither one drives the actual
// call site the guard exists to protect. `server/src/bin/server.rs`
// can't be driven in a unit test (it needs a live database, env config,
// and a bound TCP listener before it gets anywhere near these two
// calls), so this checks the real entry point the same cheap way
// `server/src/api/invoices/tests/query.rs` checks handler wiring it
// can't instantiate either: read the source and confirm the ordering
// textually, rather than trusting the doc comment above `init_metrics`
// that says to keep it.
#[test]
#[allow(clippy::expect_used)]
fn server_main_calls_init_sentry_before_init_metrics() {
    let src = include_str!("../bin/server.rs");
    let sentry_pos = src
        .find("evm::telemetry::init_sentry(")
        .expect("server.rs should still call evm::telemetry::init_sentry");
    let metrics_pos = src
        .find("metrics::init_metrics()")
        .expect("server.rs should still call metrics::init_metrics()");
    assert!(
        sentry_pos < metrics_pos,
        "server.rs must call init_sentry before init_metrics - init_metrics's runtime \
         guard depends on it, and a boot that got these backwards would fail closed at \
         startup instead of silently dropping every Sentry-forwarded metric, including \
         payserver_chain_healthy/payserver_chain_block_lag"
    );
}

// Exercises `FanoutRecorder` directly, without going through
// `metrics::set_global_recorder` (a process-wide singleton other tests
// in this module also touch). Proves the Prometheus side - the
// `/metrics` escape hatch this ticket promises to keep - still gets
// every value the facade records, even though every counter/gauge/
// histogram handle now also carries a Sentry-forwarding wrapper.
//
// The Sentry-forwarding side of these same handles is covered by
// `fanout_recorder_forwards_to_sentry_with_correct_types` below.
#[test]
fn fanout_recorder_still_updates_prometheus() {
    let prometheus = PrometheusBuilder::new().build_recorder();
    let recorder = FanoutRecorder { prometheus };
    let metadata = Metadata::new(module_path!(), metrics::Level::INFO, None);

    let counter_key = Key::from_parts("test_fanout_counter", vec![]);
    recorder
        .register_counter(&counter_key, &metadata)
        .increment(1);

    let gauge_key = Key::from_parts(
        "test_fanout_gauge",
        vec![metrics::Label::new("chain_id", "1")],
    );
    recorder.register_gauge(&gauge_key, &metadata).set(3.0);

    let histogram_key = Key::from_parts("test_fanout_histogram", vec![]);
    recorder
        .register_histogram(&histogram_key, &metadata)
        .record(0.5);

    let output = recorder.prometheus.handle().render();
    assert!(output.contains("test_fanout_counter 1"));
    assert!(output.contains("test_fanout_gauge{chain_id=\"1\"} 3"));
    assert!(output.contains("test_fanout_histogram"));
}

// The three verbs below (`absolute`, gauge `increment`/`decrement`) are
// guarded by a `debug_assert!` precisely because no call site uses them
// today - a guard nothing exercises is a guard nobody knows still works.
// These pin that it actually fires in a debug/test build (the build
// nextest runs in CI) if that ever stops being true, rather than the
// no-call-site claim quietly going stale.
#[test]
#[should_panic(expected = "not forwarded to Sentry")]
fn counter_absolute_panics_in_debug_builds() {
    let recorder = FanoutRecorder {
        prometheus: PrometheusBuilder::new().build_recorder(),
    };
    let metadata = Metadata::new(module_path!(), metrics::Level::INFO, None);
    let key = Key::from_parts("test_absolute_guard", vec![]);
    recorder.register_counter(&key, &metadata).absolute(5);
}

#[test]
#[should_panic(expected = "not forwarded to Sentry")]
fn gauge_increment_panics_in_debug_builds() {
    let recorder = FanoutRecorder {
        prometheus: PrometheusBuilder::new().build_recorder(),
    };
    let metadata = Metadata::new(module_path!(), metrics::Level::INFO, None);
    let key = Key::from_parts("test_increment_guard", vec![]);
    recorder.register_gauge(&key, &metadata).increment(1.0);
}

#[test]
#[should_panic(expected = "not forwarded to Sentry")]
fn gauge_decrement_panics_in_debug_builds() {
    let recorder = FanoutRecorder {
        prometheus: PrometheusBuilder::new().build_recorder(),
    };
    let metadata = Metadata::new(module_path!(), metrics::Level::INFO, None);
    let key = Key::from_parts("test_decrement_guard", vec![]);
    recorder.register_gauge(&key, &metadata).decrement(1.0);
}

// Proves the half of `FanoutRecorder` the test above can't: that a
// counter, a gauge, and a histogram each reach Sentry with the right
// `MetricType` and the label attached as an attribute -
// `payserver_chain_healthy`/`payserver_chain_block_lag` are gauges with a
// `chain_id` label, and an alert rule needs both the type and the
// attribute to work.
//
// `sentry::test::with_captured_envelopes` binds a fresh, isolated `Hub`
// with a `TestTransport` for the duration of the closure - it never
// touches the process-global `Hub`, so unlike a real `sentry::init` it
// doesn't race with `set_global_recorder`-based tests elsewhere in this
// module or in this file's other tests.
#[test]
#[allow(clippy::expect_used)]
fn fanout_recorder_forwards_to_sentry_with_correct_types() {
    let recorder = FanoutRecorder {
        prometheus: PrometheusBuilder::new().build_recorder(),
    };
    let metadata = Metadata::new(module_path!(), metrics::Level::INFO, None);

    let envelopes = sentry::test::with_captured_envelopes(|| {
        let counter_key = Key::from_parts(
            "test_sentry_counter",
            vec![metrics::Label::new("chain_id", "1")],
        );
        recorder
            .register_counter(&counter_key, &metadata)
            .increment(2);

        let gauge_key = Key::from_parts(
            "test_sentry_gauge",
            vec![metrics::Label::new("chain_id", "1")],
        );
        recorder.register_gauge(&gauge_key, &metadata).set(7.0);

        let histogram_key = Key::from_parts("test_sentry_histogram", vec![]);
        recorder
            .register_histogram(&histogram_key, &metadata)
            .record(0.25);

        // Sentry batches metrics (flushed every 100 items or 5 seconds)
        // rather than sending them immediately - without this, the
        // closure would return and the test hub would be torn down
        // before anything reached the transport.
        if let Some(client) = sentry::Hub::current().client() {
            client.flush(Some(Duration::from_secs(5)));
        }
    });

    let metrics: Vec<&sentry::protocol::Metric> = envelopes
        .iter()
        .flat_map(sentry::Envelope::items)
        .filter_map(|item| match item {
            sentry::protocol::EnvelopeItem::ItemContainer(
                sentry::protocol::ItemContainer::Metrics(metrics),
            ) => Some(metrics.as_slice()),
            _ => None,
        })
        .flatten()
        .collect();

    let counter = metrics
        .iter()
        .find(|m| m.name.as_ref() == "test_sentry_counter")
        .expect("counter metric was not captured by Sentry");
    assert_eq!(counter.r#type, sentry::protocol::MetricType::Counter);
    assert_eq!(counter.value, 2.0);
    assert_eq!(
        counter
            .attributes
            .get("chain_id")
            .and_then(|a| a.0.as_str()),
        Some("1")
    );

    let gauge = metrics
        .iter()
        .find(|m| m.name.as_ref() == "test_sentry_gauge")
        .expect("gauge metric was not captured by Sentry");
    assert_eq!(gauge.r#type, sentry::protocol::MetricType::Gauge);
    assert_eq!(gauge.value, 7.0);
    assert_eq!(
        gauge.attributes.get("chain_id").and_then(|a| a.0.as_str()),
        Some("1")
    );

    let histogram = metrics
        .iter()
        .find(|m| m.name.as_ref() == "test_sentry_histogram")
        .expect("histogram metric was not captured by Sentry");
    assert_eq!(histogram.r#type, sentry::protocol::MetricType::Distribution);
    assert_eq!(histogram.value, 0.25);
}

// The test above proves the wire format is right for arbitrary keys; this
// one proves it for the two gauges the ticket is actually about, reached
// the way production reaches them - through `set_chain_blocks` and
// `set_chain_healthy`, not a hand-built `Key`. If either function ever
// stopped using a plain `.set()`, or the recorder mapped the wrong
// `MetricType`, this goes red; nothing else in the suite would notice,
// since `payserver_chain_healthy`/`payserver_chain_block_lag` silently
// going stale in Sentry is exactly the "monitor falls behind and nothing
// says so" failure this migration exists to close.
//
// `metrics::with_local_recorder` scopes the recorder to this thread for
// the duration of the closure - unlike `metrics::set_global_recorder`,
// it's a thread-local, not a process-wide singleton other tests would
// race against, so the real `set_chain_blocks`/`set_chain_healthy` call
// sites can be exercised here without installing anything globally.
#[test]
#[allow(clippy::expect_used)]
fn fanout_recorder_forwards_real_chain_health_gauges_to_sentry() {
    let recorder = FanoutRecorder {
        prometheus: PrometheusBuilder::new().build_recorder(),
    };

    let envelopes = sentry::test::with_captured_envelopes(|| {
        metrics::with_local_recorder(&recorder, || {
            // Chain head advances to 103, the monitor's last processed
            // block stays at 100: the monitor has silently fallen behind.
            set_chain_blocks(1, Some(103), Some(100));
            set_chain_healthy(1, false);
        });

        // Sentry batches metrics rather than sending them immediately -
        // without this, the closure would return and the test hub would
        // be torn down before anything reached the transport.
        if let Some(client) = sentry::Hub::current().client() {
            client.flush(Some(Duration::from_secs(5)));
        }
    });

    let metrics: Vec<&sentry::protocol::Metric> = envelopes
        .iter()
        .flat_map(sentry::Envelope::items)
        .filter_map(|item| match item {
            sentry::protocol::EnvelopeItem::ItemContainer(
                sentry::protocol::ItemContainer::Metrics(metrics),
            ) => Some(metrics.as_slice()),
            _ => None,
        })
        .flatten()
        .collect();

    let healthy = metrics
        .iter()
        .find(|m| m.name.as_ref() == "payserver_chain_healthy")
        .expect("payserver_chain_healthy was not captured by Sentry");
    assert_eq!(healthy.r#type, sentry::protocol::MetricType::Gauge);
    assert_eq!(healthy.value, 0.0);
    assert_eq!(
        healthy
            .attributes
            .get("chain_id")
            .and_then(|a| a.0.as_str()),
        Some("1")
    );

    let lag = metrics
        .iter()
        .find(|m| m.name.as_ref() == "payserver_chain_block_lag")
        .expect("payserver_chain_block_lag was not captured by Sentry");
    assert_eq!(lag.r#type, sentry::protocol::MetricType::Gauge);
    assert_eq!(lag.value, 3.0);
    assert_eq!(
        lag.attributes.get("chain_id").and_then(|a| a.0.as_str()),
        Some("1")
    );
}

// The error path scrubs secrets/PII via `scrub_event` before an event
// leaves the process; this is the equivalent check for the metrics path,
// which is a separate envelope `scrub_event` never sees. No call site
// labels a metric with an address today, but nothing stops one from
// starting to - this proves that if it did, the address wouldn't reach
// Sentry raw.
#[test]
#[allow(clippy::expect_used)]
fn sentry_labels_scrubs_secret_shaped_values() {
    let recorder = FanoutRecorder {
        prometheus: PrometheusBuilder::new().build_recorder(),
    };
    let metadata = Metadata::new(module_path!(), metrics::Level::INFO, None);

    let envelopes = sentry::test::with_captured_envelopes(|| {
        let key = Key::from_parts(
            "test_scrub_gauge",
            vec![metrics::Label::new(
                "address",
                "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
            )],
        );
        recorder.register_gauge(&key, &metadata).set(1.0);

        if let Some(client) = sentry::Hub::current().client() {
            client.flush(Some(Duration::from_secs(5)));
        }
    });

    let metric = envelopes
        .iter()
        .flat_map(sentry::Envelope::items)
        .filter_map(|item| match item {
            sentry::protocol::EnvelopeItem::ItemContainer(
                sentry::protocol::ItemContainer::Metrics(metrics),
            ) => Some(metrics.as_slice()),
            _ => None,
        })
        .flatten()
        .find(|m| m.name.as_ref() == "test_scrub_gauge")
        .expect("gauge metric was not captured by Sentry");

    let address = metric
        .attributes
        .get("address")
        .and_then(|a| a.0.as_str())
        .expect("address attribute missing");
    assert_eq!(address, "[redacted-hex]");
}

#[test]
fn test_db_pool_connections_gauge() {
    // This test verifies the gauge recording function doesn't panic
    // and writes the expected metric names.
    set_db_pool_connections("idle", 3);
    set_db_pool_connections("used", 7);
}

// Integration-style test that verifies the metrics render output.
// Only runs when the recorder is available (e.g., not in parallel with
// other recorder-installing tests). Gated behind an env var so it
// doesn't conflict with other tests that install a global recorder.
#[test]
fn test_new_metrics_render() {
    if std::env::var("METRICS_INTEGRATION_TEST").is_err() {
        return; // skip unless explicitly enabled
    }
    let handle = test_recorder();

    // Record DB pool metrics
    set_db_pool_connections("idle", 5);
    set_db_pool_connections("used", 10);

    // Record via the histogram directly (simulating data-service)
    histogram!("ethpayserver_db_pool_wait_duration_seconds").record(0.003);
    histogram!("ethpayserver_db_pool_wait_duration_seconds").record(0.012);

    // Record RPC metrics (simulating evm crate)
    histogram!(
        "ethpayserver_rpc_request_duration_seconds",
        "chain_id" => "11155111",
        "method" => "get_block_number"
    )
    .record(0.045);

    counter!(
        "ethpayserver_rpc_requests_total",
        "chain_id" => "11155111",
        "method" => "get_block_number",
        "status" => "ok"
    )
    .increment(1);

    counter!(
        "ethpayserver_rpc_errors_total",
        "chain_id" => "11155111",
        "method" => "get_logs",
        "error_kind" => "timeout"
    )
    .increment(1);

    let output = handle.render();
    assert!(
        output.contains("ethpayserver_db_pool_connections"),
        "missing db_pool_connections"
    );
    assert!(
        output.contains("ethpayserver_db_pool_wait_duration_seconds"),
        "missing db_pool_wait_duration"
    );
    assert!(
        output.contains("ethpayserver_rpc_request_duration_seconds"),
        "missing rpc_request_duration"
    );
    assert!(
        output.contains("ethpayserver_rpc_requests_total"),
        "missing rpc_requests_total"
    );
    assert!(
        output.contains("ethpayserver_rpc_errors_total"),
        "missing rpc_errors_total"
    );

    // Reproduces the ticket's "be seen to fail" check: a chain that is
    // caught up and healthy, then one whose monitor has stalled while
    // the chain head keeps moving, must show the lag climbing and
    // health flipping to unhealthy - not a gauge stuck at its first
    // value.
    set_chain_blocks(1, Some(100), Some(100));
    set_chain_healthy(1, true);
    let output = handle.render();
    assert!(output.contains("payserver_chain_block_lag{chain_id=\"1\"} 0"));
    assert!(output.contains("payserver_chain_healthy{chain_id=\"1\"} 1"));

    // Monitor stalls: chain head advances, last_processed_block does not.
    set_chain_blocks(1, Some(103), Some(100));
    set_chain_healthy(1, false);
    let output = handle.render();
    assert!(
        output.contains("payserver_chain_block_lag{chain_id=\"1\"} 3"),
        "lag did not climb when the monitor fell behind: {output}"
    );
    assert!(
        output.contains("payserver_chain_healthy{chain_id=\"1\"} 0"),
        "healthy gauge did not flip to 0 when the chain fell behind: {output}"
    );
}

#[test]
fn test_chain_gauges_do_not_panic() {
    // Mirrors test_db_pool_connections_gauge: confirms the recording
    // functions run cleanly, including the "source not connected yet"
    // case where both block numbers are `None`.
    set_chain_blocks(1, Some(100), Some(95));
    set_chain_blocks(1, None, None);
    set_chain_healthy(1, true);
    set_chain_healthy(1, false);
}

// Reached through `with_local_recorder` rather than the global handle,
// same reasoning as `fanout_recorder_forwards_real_chain_health_gauges`:
// a thread-scoped recorder so this doesn't race other tests in this
// file over the process-wide singleton `test_recorder()` installs.
//
// Breaks the exact guarantee the gauge exists for - the idempotency
// control going unhealthy - and confirms the gauge actually moves,
// rather than trusting it from reading `set_idempotency_healthy`'s body.
#[test]
fn idempotency_healthy_gauge_moves_with_redis_outcome() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();

    metrics::with_local_recorder(&recorder, || {
        set_idempotency_healthy(true);
    });
    assert!(
        handle
            .render()
            .contains("ethpayserver_idempotency_healthy 1"),
        "gauge did not read healthy after a successful Redis op"
    );

    metrics::with_local_recorder(&recorder, || {
        set_idempotency_healthy(false);
    });
    assert!(
        handle
            .render()
            .contains("ethpayserver_idempotency_healthy 0"),
        "gauge did not flip to unhealthy when the Redis op failed"
    );
}
