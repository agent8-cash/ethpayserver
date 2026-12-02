//! The [`FanoutRecorder`] that forwards every metric to both Prometheus and Sentry.

use metrics::{
    Counter, CounterFn, Gauge, GaugeFn, Histogram, HistogramFn, Key, KeyName, Metadata, Recorder,
    SharedString, Unit,
};
use metrics_exporter_prometheus::PrometheusRecorder;
use std::sync::Arc;

/// Whether `sentry::init` has already bound a client to the process `Hub`.
///
/// `sentry::init` calls `Hub::current().bind_client(Some(client))`
/// unconditionally - even with no `SENTRY_DSN` set, it binds a client that's
/// simply disabled (drops events instead of sending them) rather than
/// leaving the client slot empty. So this distinguishes "`init_sentry` ran"
/// from "`init_sentry` has not run yet", not "a DSN is configured" - exactly
/// the distinction [`init_metrics`] needs, since a disabled client still
/// makes `sentry::metrics::*().capture()` a safe no-op, while no client at
/// all means the call silently vanishes with no client to even be disabled.
pub(super) fn sentry_hub_has_client() -> bool {
    sentry::Hub::current().client().is_some()
}

/// Forwards every counter/gauge/histogram registration to the wrapped
/// Prometheus recorder - so `/metrics` renders exactly as before - and, on
/// every recorded value, also captures the same observation through Sentry's
/// metrics API. The Sentry side is vendor-specific and lives only here; every
/// call site still goes through the vendor-neutral `metrics` facade.
pub(super) struct FanoutRecorder {
    pub(super) prometheus: PrometheusRecorder,
}

impl Recorder for FanoutRecorder {
    fn describe_counter(&self, key: KeyName, unit: Option<Unit>, description: SharedString) {
        self.prometheus.describe_counter(key, unit, description);
    }

    fn describe_gauge(&self, key: KeyName, unit: Option<Unit>, description: SharedString) {
        self.prometheus.describe_gauge(key, unit, description);
    }

    fn describe_histogram(&self, key: KeyName, unit: Option<Unit>, description: SharedString) {
        self.prometheus.describe_histogram(key, unit, description);
    }

    fn register_counter(&self, key: &Key, metadata: &Metadata<'_>) -> Counter {
        let prometheus = self.prometheus.register_counter(key, metadata);
        Counter::from_arc(Arc::new(SentryCounter {
            prometheus,
            key: key.clone(),
        }))
    }

    fn register_gauge(&self, key: &Key, metadata: &Metadata<'_>) -> Gauge {
        let prometheus = self.prometheus.register_gauge(key, metadata);
        Gauge::from_arc(Arc::new(SentryGauge {
            prometheus,
            key: key.clone(),
        }))
    }

    fn register_histogram(&self, key: &Key, metadata: &Metadata<'_>) -> Histogram {
        let prometheus = self.prometheus.register_histogram(key, metadata);
        Histogram::from_arc(Arc::new(SentryHistogram {
            prometheus,
            key: key.clone(),
        }))
    }
}

/// Sends a metric to Sentry with the key's labels attached as attributes, so
/// e.g. `payserver_chain_healthy{chain_id="1"}` can be filtered/alerted on
/// per chain in Sentry the same way it can be queried per chain in Prometheus.
///
/// Values go through the same secret/PII scrubber the error path uses
/// ([`evm::telemetry::redact_secrets`]). The error path's `before_send` hook
/// only runs on error events - this is a separate envelope - so without this
/// a call site that labels a metric with an address, tx hash, or email would
/// leak it to Sentry with none of the protection `scrub_event` gives
/// everything else.
fn sentry_labels(key: &Key) -> impl Iterator<Item = (String, String)> + '_ {
    key.labels().map(|label| {
        (
            label.key().to_string(),
            evm::telemetry::redact_secrets(label.value()),
        )
    })
}

struct SentryCounter {
    prometheus: Counter,
    key: Key,
}

impl CounterFn for SentryCounter {
    fn increment(&self, value: u64) {
        // `value as f64` is lossy above 2^53 - fine for every counter today
        // (each is an event count, not an asset-denominated total - see the
        // module doc), but this trait boundary has no way to stop a future
        // counter from carrying wei/satoshi volume instead, at which point
        // Prometheus would stay exact while this silently rounds. Sentry's
        // counter API is `f64`-only, so there is no lossless alternative
        // here - a call site that starts recording amounts through a
        // `Counter` needs to keep the exact total in Prometheus and treat
        // the Sentry side as an approximation, not the other way round.
        self.prometheus.increment(value);
        let metric = sentry_labels(&self.key).fold(
            sentry::metrics::counter(self.key.name().to_string(), value as f64),
            |metric, (k, v)| metric.attribute(k, v),
        );
        metric.capture();
    }

    fn absolute(&self, value: u64) {
        // No call site sets a counter to an absolute value today, and Sentry
        // counters are delta-additive with no "set to X" verb to translate
        // this into - forward to Prometheus, which does support it, only.
        // Warn (release builds too, unlike debug_assert) so a future call
        // site that starts doing this doesn't silently diverge Sentry from
        // Prometheus with no signal at all - same treatment as the gauge
        // increment()/decrement() case below.
        tracing::warn!(
            metric = %self.key.name(),
            "counter.absolute() is not forwarded to Sentry - only increment() is"
        );
        debug_assert!(
            false,
            "counter {} called absolute() - not forwarded to Sentry",
            self.key.name()
        );
        self.prometheus.absolute(value);
    }
}

struct SentryGauge {
    prometheus: Gauge,
    key: Key,
}

impl GaugeFn for SentryGauge {
    fn increment(&self, value: f64) {
        // No call site increments/decrements a gauge today (every gauge here
        // is `.set()`); Sentry gauges take a point-in-time value, and a bare
        // delta can't be turned into one without duplicating the Prometheus
        // atomic here, so only `set` is forwarded to Sentry. Warn rather than
        // silently diverge if that ever changes - a gauge feeding a threshold
        // alert (e.g. `payserver_chain_healthy`) would go stale in Sentry
        // while `/metrics` kept moving, with nothing else to say so.
        tracing::warn!(
            metric = %self.key.name(),
            "gauge.increment() is not forwarded to Sentry - only set() is"
        );
        debug_assert!(
            false,
            "gauge {} called increment() - not forwarded to Sentry",
            self.key.name()
        );
        self.prometheus.increment(value);
    }

    fn decrement(&self, value: f64) {
        tracing::warn!(
            metric = %self.key.name(),
            "gauge.decrement() is not forwarded to Sentry - only set() is"
        );
        debug_assert!(
            false,
            "gauge {} called decrement() - not forwarded to Sentry",
            self.key.name()
        );
        self.prometheus.decrement(value);
    }

    fn set(&self, value: f64) {
        self.prometheus.set(value);
        let metric = sentry_labels(&self.key).fold(
            sentry::metrics::gauge(self.key.name().to_string(), value),
            |metric, (k, v)| metric.attribute(k, v),
        );
        metric.capture();
    }
}

struct SentryHistogram {
    prometheus: Histogram,
    key: Key,
}

impl HistogramFn for SentryHistogram {
    fn record(&self, value: f64) {
        self.prometheus.record(value);
        let metric = sentry_labels(&self.key).fold(
            sentry::metrics::distribution(self.key.name().to_string(), value),
            |metric, (k, v)| metric.attribute(k, v),
        );
        metric.capture();
    }
}
