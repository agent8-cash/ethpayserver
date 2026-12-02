//! Application metrics for ethpayserver.
//!
//! Provides application-level metrics for monitoring invoice processing,
//! payment detection, webhook delivery, and service health. Every metric goes
//! through the vendor-neutral `metrics` facade and is recorded to both
//! Prometheus (`/metrics`, scraped from outside the process) and Sentry
//! (pushed from inside, so it can raise threshold alerts) - see
//! [`FanoutRecorder`].
//!
//! ## Alerting on a gauge in Sentry
//!
//! Sentry buckets metric points over a flush window and exposes the bucket
//! through an aggregation (min/max/avg/sum/...), not the raw last-write value
//! Prometheus's `/metrics` shows. Picking the wrong aggregation for a health
//! alert can hide the exact failure it exists to catch: `avg` on
//! `payserver_chain_healthy` (1/0) would only dip below 1, not hit 0, while
//! the chain is unhealthy for part of a window. The alert rule on
//! `payserver_chain_healthy` should use `min` (catches any 0 in the window);
//! the rule on `payserver_chain_block_lag` should use `max` (catches the
//! worst lag in the window, not one smoothed by a moment of catching up).
//! This is configured where the alert rule itself lives, in Sentry, not in
//! this module - there is nothing here to set.
//!
//! **Verification status: the SDK-level contract is confirmed, the alert
//! itself is not.** `fanout_recorder_forwards_real_chain_health_gauges_to_sentry`
//! (in this module's tests) proves `payserver_chain_healthy` and
//! `payserver_chain_block_lag` reach Sentry as `Gauge`-typed points with the
//! right value and `chain_id` attribute, through the real
//! `set_chain_healthy`/`set_chain_blocks` call sites - everything this
//! process controls. Whether a threshold alert rule configured against that
//! gauge actually fires is a property of the Sentry project the rule lives
//! in, not of this code, and there is no test-double for "does the alert
//! fire" - it needs a live Sentry project to check by creating the rule and
//! triggering it. That check was not done: no live Sentry project was
//! available in this change. Per the ticket that added this module, an
//! unconfirmed alert is the one finding that decides whether metrics also
//! ship to a second vendor (Grafana) as a fallback alerting path - treat
//! this as unconfirmed, not as working, until someone with access to the
//! real Sentry project creates the two rules and watches one fire. That
//! check has been split out into its own follow-up for whoever has that
//! access, rather than left to be rediscovered here on every future change
//! to this module. It is deliberately not cited by ticket ID here - this
//! is a public repository, and this codebase's convention (see the repo's
//! own contributor docs) is that tracker references never go in source,
//! only in commit messages and PR titles. The absence of an ID in this
//! comment is that policy applied, not an unlinked or forgotten follow-up.
//!
//! ## Volume cost before mainnet
//!
//! Sentry bills metrics ingest at $0.50/GB beyond a 5GB/month included quota
//! (sentry.io/pricing, checked 2026-09-22). Serializing an actual captured
//! [`sentry::protocol::Metric`] gives the per-point wire size:
//!
//! - A `payserver_chain_healthy`/`payserver_chain_block_lag` gauge (one
//!   `chain_id` attribute) is ~200 bytes. At the default 15s poll
//!   (`CHAIN_HEALTH_METRICS_INTERVAL_SECS`), [`set_chain_blocks`] and
//!   [`set_chain_healthy`] together emit 4 gauges per poll per chain: 5760
//!   polls/day * 4 * ~200B ≈ 4.4MB/day, ~130MB/month, per configured chain -
//!   negligible even with a dozen chains watched.
//! - [`record_http_request`] fires unconditionally on every HTTP request via
//!   middleware: a counter + a histogram observation, each carrying
//!   `method`/`path`/`status`, ~300 bytes apiece, ~600B/request. That reaches
//!   the free tier's line at ~8.9M requests/month, and every request past
//!   that costs ~$0.28/million. This is the metric worth sizing against real
//!   mainnet traffic before launch - not the two gauges this ticket is
//!   actually about, which cost nothing by comparison.

use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use std::sync::OnceLock;

/// Global metrics handle for rendering.
static METRICS_HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();

mod describe;
mod record;
mod recorder;

pub use record::*;

use describe::{describe_counters, describe_gauges, describe_histograms};
use recorder::{FanoutRecorder, sentry_hub_has_client};

/// Initialize the metrics recorder: Prometheus for `/metrics`, and Sentry's
/// Application Metrics API alongside it so gauges like
/// `payserver_chain_healthy` can raise threshold alerts.
///
/// `metrics::set_global_recorder` accepts only one recorder per process, so
/// [`FanoutRecorder`] wraps the Prometheus recorder rather than the two being
/// installed side by side - every one of the ~69 call sites across the
/// codebase keeps using the same `metrics` facade macros unchanged.
///
/// Must be called once at startup, and after `evm::telemetry::init_sentry` -
/// `sentry::metrics::*().capture()` writes to `Hub::current()`, so a call
/// here before Sentry has configured the process Hub would silently capture
/// against a disabled client. `server/src/bin/server.rs` calls `init_sentry`
/// first for this reason; keep that order if this call site ever moves.
///
/// That ordering is checked at runtime, not just documented: this refuses to
/// install the recorder (returning an error rather than a panic, since a
/// misordered boot should fail the same way any other startup precondition
/// does) unless [`sentry_hub_has_client`] confirms `init_sentry` already ran.
/// Panics if called twice.
pub fn init_metrics() -> anyhow::Result<()> {
    anyhow::ensure!(
        sentry_hub_has_client(),
        "init_metrics called before evm::telemetry::init_sentry - every metric captured \
         to Sentry from this point on would write to a Hub with no client bound and be \
         silently dropped, including payserver_chain_healthy/payserver_chain_block_lag"
    );

    let prometheus = PrometheusBuilder::new().build_recorder();
    let handle = prometheus.handle();
    metrics::set_global_recorder(FanoutRecorder { prometheus })
        .map_err(|_| anyhow::anyhow!("metrics recorder already installed"))?;

    // Store handle globally - panic if already set (programming error)
    if METRICS_HANDLE.set(handle).is_err() {
        panic!("init_metrics called twice");
    }

    // Describe all metrics
    describe_counters();
    describe_gauges();
    describe_histograms();

    Ok(())
}

/// Render metrics in Prometheus format.
///
/// Returns None if metrics were not initialized.
pub fn render() -> Option<String> {
    METRICS_HANDLE.get().map(|h| h.render())
}

#[cfg(test)]
#[path = "metrics_tests.rs"]
mod tests;
