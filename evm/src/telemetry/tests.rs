use super::*;

#[test]
fn redacts_eth_private_key_and_address() {
    let pk = "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    let addr = "0x71C7656EC7ab88b098defB751B7401B5f6d8976F";
    let out = redact_secrets(&format!("signing with {pk} to {addr}"));
    assert!(!out.contains("deadbeefdead"), "private key leaked: {out}");
    assert!(!out.contains("71C7656E"), "address leaked: {out}");
    assert!(out.contains("[redacted-hex]"));
}

#[test]
fn redacts_bare_64_hex_private_key() {
    let pk = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    let out = redact_secrets(&format!("key={pk}"));
    assert!(!out.contains(pk), "bare key leaked: {out}");
}

/// An xpub derives every address a merchant is paid to, so it is scrubbed
/// the same way a spending key is - even though, unlike an `xprv`, it cannot
/// sign anything.
#[test]
fn redacts_xpub() {
    let xpub = "xpub6DCoCpSuQZB2jawqnGMEPS63ePKWkwWPH4TU45Q7LPXWuNd8TMtVxRrgjtEshuqpK3mdhaWHPFsBngh5GFZaM6si3yZdUsT8ddYM3PwnATt";
    let out = redact_secrets(&format!("failed to parse wallet key {xpub}"));
    assert!(!out.contains("DCoCpSuQZB2jawqn"), "xpub leaked: {out}");
    assert!(out.contains("[redacted-extended-key]"));
}

/// The other three SLIP-132 single-sig public prefixes this redaction rule
/// names, and the `xprv` counterpart as a defence-in-depth check - the
/// server already refuses an `xprv` on its version byte before it is ever
/// stored, so this is belt-and-suspenders, not the primary guard.
#[test]
fn redacts_extended_key_variants() {
    let tpub = "tpub6DCoCpSuQZB2jawqnGMEPS63ePKWkwWPH4TU45Q7LPXWuNd8TMtVxRrgjtEshuqpK3mdhaWHPFsBngh5GFZaM6si3yZdUsT8ddYM3PwnATt";
    let vpub = "vpub6DCoCpSuQZB2jawqnGMEPS63ePKWkwWPH4TU45Q7LPXWuNd8TMtVxRrgjtEshuqpK3mdhaWHPFsBngh5GFZaM6si3yZdUsT8ddYM3PwnATt";
    let upub = "upub6DCoCpSuQZB2jawqnGMEPS63ePKWkwWPH4TU45Q7LPXWuNd8TMtVxRrgjtEshuqpK3mdhaWHPFsBngh5GFZaM6si3yZdUsT8ddYM3PwnATt";
    let xprv = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
    for key in [tpub, vpub, upub, xprv] {
        let out = redact_secrets(key);
        assert!(!out.contains(key), "{key} leaked: {out}");
        assert!(
            out.contains("[redacted-extended-key]"),
            "{key} not redacted: {out}"
        );
    }
}

/// The bare field name must survive - this codebase's own error messages say
/// things like "invalid xpub depth" and "failed to parse wallet key xpub"
/// constantly, and the length floor is the only thing standing between this
/// rule and redacting every one of them into illegibility.
#[test]
fn the_bare_field_name_is_not_redacted() {
    let out = redact_secrets("invalid xpub: failed to parse wallet key tpub, got depth error");
    assert_eq!(
        out,
        "invalid xpub: failed to parse wallet key tpub, got depth error"
    );
}

#[test]
fn redacts_jwt() {
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.dozjgNryP4J3jVmNHl0w5N";
    let out = redact_secrets(&format!("auth failed for {jwt}"));
    assert!(!out.contains("eyJ"), "jwt leaked: {out}");
    assert!(out.contains("[redacted-jwt]"));
}

#[test]
fn redacts_mnemonic() {
    let m = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let out = redact_secrets(&format!("loaded wallet: {m}"));
    assert!(!out.contains("sausage"), "mnemonic leaked: {out}");
    assert!(out.contains("[redacted: 12+ word run]"));
}

/// The placeholder must say what matched, not what it guesses the text was.
/// A shape rule fires on 12+-word prose exactly as readily as on a real
/// mnemonic, so a label that says "mnemonic" is read as "a secret was here" —
/// which is how an ordinary log sentence became a false incident: a 17-word
/// fail-open alert matched this same rule and `[redacted-mnemonic]` was taken
/// as proof a seed phrase had leaked, triggering a wallet-rotation escalation
/// over a sentence that never contained one.
#[test]
fn placeholder_states_the_shape_not_the_secret_kind() {
    let alert = "invoice creation allowed on a standing that was never received or is older than the freshness bound";
    let out = redact_secrets(alert);
    assert_eq!(out, "[redacted: 12+ word run]");
    assert!(!out.contains("mnemonic"));
}

/// Capitalisation and non-ASCII letters must not be a way around the shape
/// rule: `[a-z]+` only ever saw lowercase ASCII, so a capitalised phrase or
/// one in a BIP-39 language that is not English passed in clear.
#[test]
fn redacts_mnemonic_regardless_of_case_or_script() {
    let capitalised = "Legal Winner Thank Year Wave Sausage Worth Useful Legal Winner Thank Yellow";
    assert!(
        redact_secrets(capitalised).contains("[redacted: 12+ word run]"),
        "capitalised phrase survived: {}",
        redact_secrets(capitalised)
    );

    // Twelve words of accented/non-ASCII letters - what a non-English BIP-39
    // wordlist (Spanish, Portuguese, Czech...) looks like.
    let non_ascii = "ábaco ábaco ábaco ábaco ábaco ábaco ábaco ábaco ábaco ábaco ábaco ábaco";
    assert!(
        redact_secrets(non_ascii).contains("[redacted: 12+ word run]"),
        "non-ASCII phrase survived: {}",
        redact_secrets(non_ascii)
    );
}

/// Measured against the previous rule: a zero-width space or the invisible
/// separator U+2063 between words reads as whitespace to a human looking at
/// a rendered page (or copy-pasted from one) but matched no `\s`, so a real
/// mnemonic pasted with either survived in the clear. `\s` itself already
/// covers the non-breaking space case.
#[test]
fn redacts_mnemonic_separated_by_invisible_characters() {
    let words = [
        "legal", "winner", "thank", "year", "wave", "sausage", "worth", "useful", "legal",
        "winner", "thank", "yellow",
    ];
    for sep in ["\u{00A0}", "\u{200B}", "\u{2063}", " \u{2063}"] {
        let phrase = words.join(sep);
        let out = redact_secrets(&phrase);
        assert!(
            out.contains("[redacted: 12+ word run]"),
            "phrase joined with {sep:?} survived: {out}"
        );
    }
}

#[test]
fn redacts_email() {
    let out = redact_secrets("customer alice@example.com paid invoice");
    assert!(!out.contains("alice@example.com"), "email leaked: {out}");
}

#[test]
fn redacts_keyed_secrets() {
    for input in [
        "api_key=sk_live_abc123def456",
        "Authorization: Bearer abc.def.ghi",
        "password = hunter2",
        "mnemonic: somesecretvalue",
    ] {
        let out = redact_secrets(input);
        assert!(out.contains("[redacted]"), "not redacted: {input} -> {out}");
        assert!(!out.contains("hunter2") || !input.contains("hunter2"));
    }
    let out = redact_secrets("password = hunter2");
    assert!(!out.contains("hunter2"), "password leaked: {out}");
}

#[test]
fn redacts_api_key_in_rpc_url_path() {
    for url in [
        "https://eth-sepolia.g.alchemy.com/v2/alch_EPqFizwy30wuSFY4ewmD-",
        "wss://eth-sepolia.g.alchemy.com/v2/alch_EPqFizwy30wuSFY4ewmD-",
        "https://mainnet.infura.io/v3/0123456789abcdef0123456789abcdef",
    ] {
        let out = redact_secrets(url);
        assert!(
            out.contains("[redacted-rpc-key]"),
            "not redacted: {url} -> {out}"
        );
        assert!(
            !out.contains("alch_EPqFizwy30wuSFY4ewmD-"),
            "key leaked: {out}"
        );
        assert!(!out.contains("0123456789abcdef"), "key leaked: {out}");
    }
}

#[test]
fn redacts_rpc_key_inside_a_provider_error_string() {
    // The shape alloy produces when a connection fails.
    let msg = "error sending request for url \
               (https://eth-sepolia.g.alchemy.com/v2/alch_EPqFizwy30wuSFY4ewmD-)";
    let out = redact_secrets(msg);
    assert!(
        !out.contains("alch_EPqFizwy30wuSFY4ewmD-"),
        "key leaked: {out}"
    );
    assert!(
        out.contains("eth-sepolia.g.alchemy.com"),
        "host should survive for diagnosis: {out}"
    );
}

#[test]
fn keeps_keyless_rpc_urls_readable() {
    for url in [
        "https://eth.llamarpc.com",
        "https://polygon-rpc.com/",
        "http://192.168.1.10:8545/",
        "https://api.coingecko.com/api/v3/simple/price",
        "https://api.coingecko.com/api/v3/coins/ethereum/market_chart",
        "https://api.kraken.com/0/public/Ticker",
    ] {
        assert_eq!(redact_secrets(url), url, "over-redacted: {url}");
    }
}

#[test]
fn scrub_event_redacts_logentry_params_and_frame_vars() {
    use sentry::protocol::{Exception, Frame, LogEntry, Stacktrace};

    let mut event = Event {
        logentry: Some(LogEntry {
            message: "connecting to %s".to_string(),
            params: vec![Value::String(
                "https://eth-sepolia.g.alchemy.com/v2/alch_supersecretkey".to_string(),
            )],
        }),
        ..Default::default()
    };
    let mut frame = Frame::default();
    frame
        .vars
        .insert("password".to_string(), Value::String("hunter2".to_string()));
    event.exception.values.push(Exception {
        stacktrace: Some(Stacktrace {
            frames: vec![frame],
            ..Default::default()
        }),
        ..Default::default()
    });

    let scrubbed = scrub_event(event).expect("event passes through");
    let params = &scrubbed.logentry.as_ref().unwrap().params;
    assert!(
        !format!("{params:?}").contains("alch_supersecretkey"),
        "logentry param leaked: {params:?}"
    );
    let vars = &scrubbed.exception.values[0]
        .stacktrace
        .as_ref()
        .unwrap()
        .frames[0]
        .vars;
    assert!(
        !format!("{vars:?}").contains("hunter2"),
        "frame var leaked: {vars:?}"
    );
}

#[test]
fn keeps_innocuous_text() {
    let msg = "failed to connect to database after 3 retries";
    assert_eq!(redact_secrets(msg), msg);
}

fn test_log(body: &str) -> Log {
    Log {
        level: sentry::protocol::LogLevel::Info,
        body: body.to_string(),
        trace_id: None,
        timestamp: std::time::SystemTime::now(),
        severity_number: None,
        attributes: Default::default(),
    }
}

#[test]
fn scrub_log_redacts_secret_shaped_body() {
    let pk = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    let log = test_log(&format!("loaded key {pk}"));

    let scrubbed = scrub_log(log).expect("log passes through");
    assert!(!scrubbed.body.contains(pk), "key leaked: {}", scrubbed.body);
}

#[test]
fn scrub_log_redacts_sensitive_keyed_attribute_regardless_of_shape() {
    use sentry::protocol::LogAttribute;

    let mut log = test_log("connecting");
    log.attributes.insert(
        "mnemonic".to_string(),
        LogAttribute(Value::String("not-shaped-like-a-secret".to_string())),
    );

    let scrubbed = scrub_log(log).expect("log passes through");
    let value = &scrubbed.attributes.get("mnemonic").unwrap().0;
    assert_eq!(value, &Value::String("[redacted]".to_string()));
}

#[test]
fn scrub_log_redacts_secret_shaped_attribute_under_an_innocuous_key() {
    use sentry::protocol::LogAttribute;

    let mut log = test_log("connecting");
    log.attributes.insert(
        "context".to_string(),
        LogAttribute(Value::String("token=sk_live_supersecret".to_string())),
    );

    let scrubbed = scrub_log(log).expect("log passes through");
    let value = &scrubbed.attributes.get("context").unwrap().0;
    assert!(
        !format!("{value:?}").contains("supersecret"),
        "attribute leaked: {value:?}"
    );
}

#[test]
fn scrub_log_leaves_benign_attributes_unredacted() {
    use sentry::protocol::LogAttribute;

    let mut log = test_log("connecting");
    log.attributes.insert(
        "retry_count".to_string(),
        LogAttribute(Value::Number(3.into())),
    );
    log.attributes.insert(
        "status".to_string(),
        LogAttribute(Value::String("connected".to_string())),
    );

    let scrubbed = scrub_log(log).expect("log passes through");
    assert_eq!(
        scrubbed.attributes.get("retry_count").unwrap().0,
        Value::Number(3.into()),
        "benign attribute should survive scrub_log unchanged"
    );
    assert_eq!(
        scrubbed.attributes.get("status").unwrap().0,
        Value::String("connected".to_string()),
        "benign attribute should survive scrub_log unchanged"
    );
}

/// Collects the `Log` items out of a batch of captured envelopes.
///
/// `pub(super)`: `reporting_tests` (telemetry's other test child module) needs
/// it too, and sibling modules don't share private items the way a parent and
/// child do.
pub(super) fn captured_logs(envelopes: &[sentry::Envelope]) -> Vec<Log> {
    envelopes
        .iter()
        .flat_map(|envelope| envelope.items())
        .filter_map(|item| match item {
            sentry::protocol::EnvelopeItem::ItemContainer(
                sentry::protocol::ItemContainer::Logs(logs),
            ) => Some(logs.iter().cloned()),
            _ => None,
        })
        .flatten()
        .collect()
}

/// Proves the wiring, not just the pure function: emits a `tracing::info!`
/// carrying a secret through the exact layer construction `server.rs` and
/// `evmmonitor/main.rs` use — `sentry_tracing::layer().event_filter(
/// sentry_log_event_filter(min_level))` — and a real `sentry::Client`
/// built from [`client_options`], the same function [`init_sentry`]
/// calls, so a later edit that drops `enable_logs`/`before_send_log`
/// from production breaks this test too. `scrub_log_redacts_secret_shaped_body`
/// above calls `scrub_log` directly, which proves the function redacts
/// but not that the SDK actually routes logs through it before sending —
/// this is the end-to-end check the ticket's "Check before shipping"
/// section asked for.
#[test]
fn scrub_log_redacts_a_secret_through_the_real_capture_pipeline() {
    use tracing_subscriber::prelude::*;

    let _dispatcher = tracing_subscriber::registry()
        .with(sentry_tracing::layer().event_filter(sentry_log_event_filter(tracing::Level::INFO)))
        .set_default();

    let pk = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";

    let envelopes = sentry::test::with_captured_envelopes_options(
        || {
            tracing::info!("loaded key {pk}");
        },
        client_options(None, None, "test".to_string(), 0.0),
    );

    let logs = captured_logs(&envelopes);
    assert!(
        !logs.is_empty(),
        "expected at least one structured log to reach the envelope"
    );
    for log in &logs {
        assert!(
            !log.body.contains(pk),
            "key survived the real subscriber -> sentry_tracing -> \
             before_send_log pipeline: {}",
            log.body
        );
    }
}

#[cfg(test)]
mod capture_tests;
#[cfg(test)]
mod event_filter_tests;
#[cfg(test)]
mod transport_factory_tests;

// --- ported from this branch's inline `mod tests`, which testnet moved out
// into this file. De-indented deliberately: this file's contents sit at
// column 0, and pasting an indented block here nests it inside whatever
// precedes it, which compiles and silently never runs.

/// Restores an env var to its pre-test value on drop, so a mid-test
/// panic (an assertion failing partway through a multi-step test) can't
/// leave the var set for every later test in the same process — env vars
/// are process-global and `cargo test`/`nextest` run tests in threads of
/// the same process, not one process per test.
struct RestoreEnvVar {
    name: &'static str,
    previous: Option<String>,
}

impl RestoreEnvVar {
    fn capture(name: &'static str) -> Self {
        Self {
            name,
            previous: std::env::var(name).ok(),
        }
    }
}

impl Drop for RestoreEnvVar {
    fn drop(&mut self) {
        // SAFETY: the env vars this guard restores are only ever touched
        // by the single test that owns it.
        unsafe {
            match &self.previous {
                Some(value) => std::env::set_var(self.name, value),
                None => std::env::remove_var(self.name),
            }
        }
    }
}

#[test]
fn scrub_transaction_drops_request_user_server_name_and_redacts_free_text() {
    use sentry::protocol::{Request, Span, Transaction, User};

    let mut span = Span {
        description: Some(
            "connecting to https://eth-sepolia.g.alchemy.com/v2/alch_supersecretkey".to_string(),
        ),
        ..Default::default()
    };
    span.tags
        .insert("note".to_string(), "password = hunter2".to_string());
    span.data.insert(
        "detail".to_string(),
        Value::String("token=sk_live_supersecret".to_string()),
    );

    let mut transaction = Transaction {
        name: Some("GET /api/invoices/{id}".to_string()),
        request: Some(Request::default()),
        user: Some(User::default()),
        server_name: Some("payserver-prod-01".into()),
        spans: vec![span],
        ..Default::default()
    };
    transaction
        .tags
        .insert("path".to_string(), "email alice@example.com".to_string());
    transaction.extra.insert(
        "ctx".to_string(),
        Value::String("token=sk_live_supersecret".to_string()),
    );

    scrub_transaction(&mut transaction);

    assert!(transaction.request.is_none());
    assert!(transaction.user.is_none());
    assert!(transaction.server_name.is_none());
    assert_eq!(
        transaction.name.as_deref(),
        Some("GET /api/invoices/{id}"),
        "a route pattern must survive redaction unchanged"
    );
    assert!(!transaction.tags["path"].contains("alice@example.com"));
    let extra = transaction
        .extra
        .get("ctx")
        .and_then(Value::as_str)
        .unwrap();
    assert!(!extra.contains("supersecret"), "extra leaked: {extra}");
    let span = &transaction.spans[0];
    assert!(
        !span
            .description
            .as_ref()
            .unwrap()
            .contains("supersecretkey"),
        "span description leaked: {:?}",
        span.description
    );
    assert!(!span.tags["note"].contains("hunter2"));
    let span_detail = span.data.get("detail").and_then(Value::as_str).unwrap();
    assert!(
        !span_detail.contains("supersecret"),
        "span data leaked: {span_detail}"
    );
}

fn poisoned_contexts() -> Map<String, Context> {
    use sentry::protocol::{ResponseContext, RuntimeContext, TraceContext};

    let mut contexts = Map::new();
    let mut runtime = RuntimeContext {
        name: Some("rustc".to_string()),
        ..Default::default()
    };
    runtime
        .other
        .insert("token".to_string(), Value::String("sk_live_x".to_string()));
    contexts.insert("runtime".to_string(), Context::Runtime(Box::new(runtime)));
    contexts.insert(
        "response".to_string(),
        Context::Response(Box::new(ResponseContext {
            cookies: Some("session=abc123".to_string()),
            data: Some(Value::String("body".to_string())),
            ..Default::default()
        })),
    );
    let mut other = Map::new();
    other.insert("password".to_string(), Value::String("hunter2".to_string()));
    contexts.insert("plugin".to_string(), Context::Other(other));
    let mut trace = TraceContext {
        description: Some("token=sk_live_x".to_string()),
        ..Default::default()
    };
    trace
        .data
        .insert("secret".to_string(), Value::String("hunter2".to_string()));
    contexts.insert("trace".to_string(), Context::Trace(Box::new(trace)));
    contexts
}

fn assert_context_containers_are_clean(contexts: &Map<String, Context>) {
    let Context::Runtime(runtime) = &contexts["runtime"] else {
        panic!("expected runtime context")
    };
    assert_eq!(
        runtime.other.get("token").and_then(Value::as_str),
        Some("[redacted]"),
        "runtime.other leaked a secret key"
    );
    let Context::Response(response) = &contexts["response"] else {
        panic!("expected response context")
    };
    assert!(response.cookies.is_none());
    assert!(response.data.is_none());
    let Context::Other(plugin) = &contexts["plugin"] else {
        panic!("expected other context")
    };
    assert_eq!(
        plugin.get("password").and_then(Value::as_str),
        Some("[redacted]")
    );
    let Context::Trace(trace) = &contexts["trace"] else {
        panic!("expected trace context")
    };
    let description = trace.description.as_ref().unwrap();
    assert!(
        !description.contains("sk_live_x"),
        "trace.description leaked a secret: {description}"
    );
    assert_eq!(
        trace.data.get("secret").and_then(Value::as_str),
        Some("[redacted]"),
        "trace.data leaked a secret key"
    );
}

#[test]
fn scrub_event_and_transaction_redact_contexts() {
    use sentry::protocol::Transaction;

    let event = Event {
        contexts: poisoned_contexts(),
        ..Default::default()
    };
    let scrubbed = scrub_event(event).expect("event passes through");
    assert_context_containers_are_clean(&scrubbed.contexts);

    let mut transaction = Transaction {
        contexts: poisoned_contexts(),
        ..Default::default()
    };
    scrub_transaction(&mut transaction);
    assert_context_containers_are_clean(&transaction.contexts);
}

#[test]
fn scrubbing_transport_scrubs_transactions_before_forwarding() {
    use std::sync::Mutex;

    use sentry::Transport;
    use sentry::protocol::{Envelope, EnvelopeItem, Event, Request, Transaction};

    #[derive(Default)]
    struct RecordingTransport {
        envelopes: Mutex<Vec<Envelope>>,
    }

    impl Transport for RecordingTransport {
        fn send_envelope(&self, envelope: Envelope) {
            self.envelopes.lock().unwrap().push(envelope);
        }
    }

    let recorder = Arc::new(RecordingTransport::default());
    let scrubber = ScrubbingTransport {
        inner: recorder.clone(),
    };

    let mut envelope = Envelope::new();
    envelope.add_item(Transaction {
        request: Some(Request::default()),
        ..Default::default()
    });
    envelope.add_item(Event::default());
    scrubber.send_envelope(envelope);

    let forwarded = recorder.envelopes.lock().unwrap();
    assert_eq!(
        forwarded.len(),
        1,
        "the envelope itself must still be forwarded"
    );
    let mut saw_transaction = false;
    for item in forwarded[0].items() {
        match item {
            EnvelopeItem::Transaction(transaction) => {
                saw_transaction = true;
                assert!(
                    transaction.request.is_none(),
                    "transaction request must be scrubbed before forwarding"
                );
            }
            EnvelopeItem::Event(_) => {}
            other => panic!("unexpected envelope item: {other:?}"),
        }
    }
    assert!(
        saw_transaction,
        "the transaction item must be forwarded, not dropped"
    );
}

/// Asserts the dependency-free scanners in payserver-commons `scrub` produce
/// byte-identical output to the regex table above, across a corpus chosen to
/// hit every rule plus the boundaries between them (rule ordering, adjacent
/// matches, non-ASCII neighbours, empty and truncated inputs).
///
/// This is the only place both can be compiled. If it fails, the two
/// implementations have diverged and the browser is redacting differently
/// from the servers — fix `scrub`, do not delete the case.

#[test]
fn resolve_traces_sample_rate_defaults_to_zero() {
    // Owns SENTRY_TRACES_SAMPLE_RATE for the duration of the test;
    // restored on drop (including on panic) since this is a
    // process-global var and no other test touches it.
    let _restore = RestoreEnvVar::capture("SENTRY_TRACES_SAMPLE_RATE");

    // SAFETY: no other test reads or writes SENTRY_TRACES_SAMPLE_RATE.
    unsafe {
        std::env::remove_var("SENTRY_TRACES_SAMPLE_RATE");
    }
    assert_eq!(
        resolve_traces_sample_rate(),
        0.0,
        "unset must default to 0.0"
    );

    // SAFETY: see above.
    unsafe {
        std::env::set_var("SENTRY_TRACES_SAMPLE_RATE", "not-a-number");
    }
    assert_eq!(
        resolve_traces_sample_rate(),
        0.0,
        "unparseable must fall back to 0.0, not panic"
    );

    // SAFETY: see above.
    unsafe {
        std::env::set_var("SENTRY_TRACES_SAMPLE_RATE", "0.1");
    }
    assert_eq!(resolve_traces_sample_rate(), 0.1);

    // SAFETY: see above.
    unsafe {
        std::env::set_var("SENTRY_TRACES_SAMPLE_RATE", "10");
    }
    assert_eq!(
        resolve_traces_sample_rate(),
        1.0,
        "a parseable but out-of-range value (e.g. \"10\" typed for \"0.1\") must clamp, not pass through"
    );

    // SAFETY: see above.
    unsafe {
        std::env::set_var("SENTRY_TRACES_SAMPLE_RATE", "-3");
    }
    assert_eq!(
        resolve_traces_sample_rate(),
        0.0,
        "a negative value must clamp to 0.0, not go negative"
    );

    // SAFETY: see above.
    unsafe {
        std::env::set_var("SENTRY_TRACES_SAMPLE_RATE", "nan");
    }
    assert_eq!(
        resolve_traces_sample_rate(),
        0.0,
        "\"nan\" parses to f32::NAN, which clamp() passes through unchanged; must fall back to 0.0 instead"
    );
}

#[test]
fn client_options_carry_the_sample_rate_and_the_scrubbing_transport() {
    let options = client_options(None, None, "testnet".to_string(), 0.42);
    // 0.49 keeps the rate inside a sampling *strategy* rather than a plain
    // field, so this reads the strategy back. `FixedRate` specifically:
    // `Disabled` and `FixedRate(0.0)` both sample nothing, and asserting only
    // on the effect would not tell them apart.
    assert!(
        matches!(
            options.traces_sampling_strategy,
            sentry::TracesSamplingStrategy::FixedRate(rate) if rate == 0.42
        ),
        "resolved sample rate must reach the options sentry::init actually receives; got {:?}",
        options.traces_sampling_strategy
    );
    assert!(
        options.transport.is_some(),
        "ScrubbingTransportFactory must be wired in, or performance transactions ship unscrubbed"
    );
    assert!(
        options.before_send.is_some(),
        "scrub_event must be wired in, or error events ship unscrubbed"
    );
}

/// The six keys that are also ordinary English words must need an explicit
/// `:` or `=` before they redact anything. Without that requirement the rule
/// eats the log line instead of a secret — "auth failed for user" becomes
/// "auth [redacted]" and the alert that told us which user stops saying so.
#[test]
fn everyday_key_words_need_an_explicit_separator() {
    for sentence in [
        "auth failed for user",
        "session expired",
        "signature mismatch on block 42",
        "cookie jar empty",
        "credential store unreachable",
        "dsn unreachable, reporting disabled",
    ] {
        assert_eq!(
            redact_secrets(sentence),
            sentence,
            "over-redacted: {sentence}"
        );
    }

    // The same words WITH a separator do introduce a value, and it goes.
    assert_eq!(redact_secrets("dsn: https://k@h/1"), "dsn: [redacted]");
    assert_eq!(redact_secrets("dsn=https://k@h/1"), "dsn=[redacted]");
}

/// Every key the shared crate treats as sensitive must be sensitive here too,
/// in BOTH directions: `is_sensitive_key` for structured attributes, and the
/// free-text table for a key interpolated into a panic message. The two lists
/// drifted apart once already — `dsn`, `credential`, `session`, `cookie` and
/// `signature` reached the shared crate and only some of them reached this
/// mirror, so a Sentry DSN written into free-text server prose shipped in the
/// clear while the browser redacted it. `parity_with_shared_scrubber` did not
/// catch that, because its corpus held no case for any of the five.
#[test]
fn every_sensitive_key_is_redacted_with_an_explicit_separator() {
    for key in scrub::SENSITIVE_KEYS {
        assert!(
            is_sensitive_key(&key.to_uppercase()),
            "{key} is sensitive in the shared crate but not here"
        );
        let out = redact_secrets(&format!("{key}=hunter2value"));
        assert!(!out.contains("hunter2value"), "{key} not redacted: {out}");
    }
    assert!(!is_sensitive_key("merchant_name"));
}
