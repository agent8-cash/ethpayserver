# Testnet Launch Checklist — target 2026-11-28

## 🟢 0. testnet.agent8.cash outage — FIXED, DEPLOYED, confirmed live
**Fix:** [PR #647](https://github.com/agent8-cash/ethpayserver/pull/647) — merged
2026-11-24, deploy confirmed via `/api/health/deep`: postgres/redis/rpc/monitor
all `ok`, `data_fresh: true`. Confirmed independently by Gus too.

One unrelated red check surfaced in the same deploy run: `E2E payment flow
(post-merge, testnet)` failed on "Spender ... holds 0 SepoliaETH ... Refill
it from a faucet" — the test's own funding wallet ran dry. Not a code issue,
not blocking, but needs Gus to refill it from a Sepolia faucet.

Discovered ~11:10 UTC today as every `/api/*` route 502ing while `/`
(static) stayed up. Got AWS access (SSM, account 793168138643) and
diagnosed it directly on the live host instead of guessing:

- `ethpayserver_testnet_server` and `ethpayserver_testnet_evmmonitor` have
  been crash-looping (`Restarting (127)`) since the #643 deploy, ~19h
  before I found it. Postgres/Redis/client are genuinely healthy — isolated
  to these two binaries.
- `docker logs`: `error while loading shared libraries: libssl.so.3: cannot
  open shared object file`. `ldd` on the deployed binary confirms
  `libssl.so.3`/`libcrypto.so.3` both missing.
- Root cause: `docker/{ethpayserver,evmmonitor}.Dockerfile` both use
  `FROM archlinux:base` (unpinned, rolling release) and only install
  `ca-certificates`. Arch's `openssl` package moved to **4.x** (ships
  `.so.4`, not `.so.3`) at some point; the binaries are built on
  `ubuntu-24.04` and need OpenSSL 3.x. No code here changed — the base
  image moved under it.
- Fix: install `openssl-3` (Arch's own maintained 3.5 LTS compat package).
  **Verified against the real failure**: extracted the actual deployed
  binary from the crash-looping image, rebuilt it with the fix, confirmed
  it now runs past the library error into normal startup.

**Not deployed yet.** `deploy-testnet.yml` refuses to deploy anything not
cosign-verified, so there's no way to hand-push a fix around CI. Need
**both #642 and #647 merged** (either order) — whichever merges second
triggers the deploy that actually carries the fix. Not a sensitive path
(Docker base image only), so I can merge #647 myself once green, same as
#641/#643 — but it's gated on the same expired-waiver Audit failure as #642
until that merges.

---

Working doc, not committed (this repo is public and some of this is
sensitive-adjacent). Local only — do not `git add` this file.

Status key: 🔴 blocking · 🟠 needs a decision · 🟡 in progress · ⚪ backlog/later

---

## 🟢 1. E2E has zero real payment coverage for 5+ days — FIXED, MERGED
**Issue:** [#635](https://github.com/agent8-cash/ethpayserver/issues/635) — `launch` `prio:urgent` `needs-detailed-review`
**Fix:** [PR #641](https://github.com/agent8-cash/ethpayserver/pull/641) — merged 2026-11-23

**Watch the next scheduled run** (daily) to confirm `Playwright vs
testnet` and `Synthetic payment (Sepolia)` actually run and go green —
haven't seen a post-merge run yet.

**Root cause found (not a credential issue):** `testnet.random.cash` was
decommissioned when the project renamed to `agent8.cash`. The guard job's
`$E2E_API_URL` hardcoded the dead domain, which 404s on every route — so
the real Playwright/Sepolia-payment jobs never ran, not because of a bad
credential. Verified live: `testnet.random.cash` 404s everywhere,
`testnet.agent8.cash` is healthy (200 on `/health/deep`, 401 on an
unauthenticated admin call as expected). This also turned out to be the
same root cause as #636 below — one fix for both.

Fixed every stale reference across workflows/docs/scripts/e2e fixtures/the
health-response test. Build/fmt/test all verified clean locally. Watching
CI on PR #641 now; will merge once green (not sensitive — pure config/CI
fix, no auth/crypto/money-movement code touched).

`Scheduled E2E (testnet)` has failed every day since 2026-11-18, dying at
"the admin credential must still resolve" in the first guard job. Because
that job gates the rest, `Playwright vs testnet` and the synthetic Sepolia
payment test are **skipped**, not run — meaning no real payment has been
proven end-to-end on testnet in 5+ days, with the launch date 5 days out.

The server itself is healthy (`/api/health/deep` returns 200, postgres/redis/
Sepolia RPC all ok) — this is a broken test credential, not an outage.

**Acceptance criteria (from the issue):**
- [ ] Root cause named: expired/rotated secret, renamed GH secret, wiped test
      account, or changed env — pick one and say which.
- [ ] `Scheduled E2E (testnet)` completes with both gated jobs **run**, not
      skipped.
- [ ] Two consecutive scheduled runs green.
- [ ] If the fix needs a credential only Gus can mint, stop and name exactly
      which one — do not weaken the guard to force green.

**Next step:** dig into the GH Actions secret/credential this guard checks —
Claude can trace the failure to its root cause; only Gus can rotate/mint
whatever credential turns out to be stale.

---

## 🟢 2. Audit gate cliff: crypto-bigint waiver — RENEWED, MERGED
**File:** `.cargo/audit.toml`, `RUSTSEC-2026-0387`
**Fix:** [PR #642](https://github.com/agent8-cash/ethpayserver/pull/642) — merged 2026-11-24 by Gus

Renewed `EXPIRES` to 2026-12-23. No real dependency-bump option exists today
(`crypto-bigint 0.7.6` yanked, `alloy-primitives` and our own `k256 "^0.13"`
pin both anchor `crypto-bigint 0.5.5`) — confirmed, not assumed. A follow-up
commit also corrected two inaccuracies in the waiver's own exploitability
argument the code review caught (see PR comments): the real reason it's
safe is that the deployed server binary never constructs an `HdWallet` with
real key material at all, not that one caller happens to be feature-gated.

---

## 🟢 3. Deep-health monitor reports failure while the endpoint returns 200 — FIXED, MERGED
**Issue:** [#636](https://github.com/agent8-cash/ethpayserver/issues/636) — `launch` `prio:high` `state:in-progress`
**Fix:** [PR #641](https://github.com/agent8-cash/ethpayserver/pull/641) (same PR as #635) — merged

Same root cause: `health-monitor.yml`'s `HEALTH_URL` pointed at the dead
`testnet.random.cash`. Fixed in the same PR. Next scheduled run (every 5
min) should confirm green.

---

## 🟢 4. `wallets.xpub` stored in plaintext — FIXED, MERGED
**Issue:** [#581](https://github.com/agent8-cash/ethpayserver/issues/581) — `launch` `payments` `state:in-progress`
**Fix:** [PR #657](https://github.com/agent8-cash/ethpayserver/pull/657) — merged 2026-11-25/26 into `testnet` after clearing 3 CI gate failures (stale schema doc, a gitleaks false-positive on a test fixture key, a genuine `aws-sdk-kms` transitive TLS-stack vuln).

Key custody decided: KMS, but not KMS-only — this is open source and has
to run on any VPS. Built a pluggable `XpubKeyProvider`: `StaticKeyProvider`
(plain secret, any VPS) and `KmsKeyProvider` (AWS KMS envelope encryption),
picked by `XPUB_ENCRYPTION_PROVIDER` at startup, fail-closed like
`SENTRY_DSN` — no plaintext fallback exists.

Encryption reuses `crypto::symmetric` (already in this codebase for auth's
client-side blobs) — no new crypto primitive. A deterministic HMAC
fingerprint stands in for the plaintext in every uniqueness check/lock,
since encryption's random IV means ciphertext can never be compared across
rows. Migration adds nullable encrypted columns + relaxes `xpub` to
nullable; `migrate_postgres` backfills existing rows and drops the
plaintext column right after — plain SQL has no key to encrypt with, so
that binary is the only place the backfill can run. New test proves the
raw column isn't readable as an xpub (direct `SELECT`, not a round-trip).

**Already staged on testnet:** a freshly generated `XPUB_ENCRYPTION_KEY`
is in testnet's `.env` now (generated on the host over SSM, never left
it) — see [central-infrastructure PR #327](https://github.com/agent8-cash/central-infrastructure/pull/327),
also open, also needs your merge. Both need to land (either order) for
the next deploy to pick this up.

**Residual gap, filed as tech debt, not blocking:** [#658](https://github.com/agent8-cash/ethpayserver/issues/658)
— `wallet_rotations.previous_xpub`/`new_xpub` (a separate audit-trail
table) are still plaintext.

---

## 🟡 5. Root cause of the block-stream stall still unknown — Sentry now wired, no data yet
**Issue:** [#607](https://github.com/agent8-cash/ethpayserver/issues/607) — `launch` `prio:high` `payments` `needs-refine`

Explicitly parked by the ticket itself: *"this AC cannot be built from the
repo alone — it needs live evidence: current Sentry event payloads/
frequency for ETHPAYSERVER-C on testnet, the RPC provider's documented
idle-connection/ping timeout, and whether `evm/src/monitor/source/rpc.rs`'s
WS client sends/handles pings at all."* Checked that last part from the
repo: our own code implements no ping/pong logic — it only configures
*reconnect* behavior for when alloy's own internal WS keepalive misses a
pong and drops (see the doc comment on `ws_connection_config`). So the
real open question is whether alloy's library-level keepalive is even
adequate for this provider's cadence, which isn't something the repo alone
can answer — that alone isn't acceptance either; the ticket explicitly
says *"not a guess-and-fix ticket."*

Given readonly Sentry API access this session: the `ethpayserver` project
(org `random-labs-lda`) had received **zero events ever**
(`firstEvent: null`) — not "the rate dropped", genuinely nothing, because
`SENTRY_DSN` was empty on the live testnet container the whole time (both
binaries fail-closed to *no reporting* when unset, by design, rather than
silently no-op). That's the real reason "~2-4/day" couldn't be confirmed
or refuted from Sentry — there was never a pipe.

**Fixed:** `SENTRY_DSN` was already correctly wired in
`central-infrastructure`'s testnet `docker-compose.yml` for both `server`
and `evmmonitor` (one of the three precedent fixes already made for this
"compose only forwards a variable it names" trap) — no central-infra PR
needed. Pulled the project's DSN from the Sentry API, appended
`SENTRY_DSN` to the live host's `.env`
(`/home/deploy/deploy/ethpayserver/testnet/.env`, over SSM), and
force-recreated `server`+`evmmonitor` with the same pinned image digests
already running (`.deployed-digests`) so nothing else changed. Confirmed
both containers now have `SENTRY_DSN` set, `/api/health/deep` still green
post-restart.

**Still open:** zero events have landed yet (expected — nothing's errored
since the restart). This becomes workable once real Sentry events
accumulate; didn't force a synthetic error into the live testnet service
just to test the pipe. **Can't re-check right now** — the readonly Sentry
API token used earlier wasn't persisted and isn't available this session.

---

## 🟢 16. Alchemy free tier exhausted — FIXED, all 5 testnet chains now live with real HTTP failover
**Fix (code):** [PR #664](https://github.com/agent8-cash/ethpayserver/pull/664) — ordered per-chain HTTP
provider list with failover, merged. [PR #667](https://github.com/agent8-cash/ethpayserver/pull/667) —
idle chains now make zero RPC calls when nothing's pending/watched (was ~8.6M CU/month idling
across 5 chains alone), merged.

Root cause of the original burn: testnet had exactly one RPC URL per chain (single point of failure),
plus the idle-chain polling bug. Both fixed and merged before any further expansion, per an explicit
safety precondition before going further.

**2026-11-27 evening — expanded from Sepolia-only to all 5 testnet chains** (Sepolia, Polygon Amoy,
Arbitrum Sepolia, Optimism Sepolia, Base Sepolia), each with a primary + 1-2 HTTP fallback providers
(Ankr/BlockPI/QuickNode). Verified live via `/api/health/deep`: all 5 chains `ok`, monitor data fresh.

**Same evening — self-inflicted Infura outage, found and fixed:**
- Wiring Infura as primary across all 5 chains' **WebSocket** connections triggered a burst-rate-limit
  the instant all 5 opened simultaneously at startup. Our WS layer has no failover and no backoff — it
  just retries the same endpoint every 5s forever (see #548 below) — so the 429 became a sustained
  reconnect storm (85 failed attempts counted in 5 minutes), which burned Infura's account-level quota
  from a cold start to 85%, then to 100%.
- First recovery attempt (rotate the Infura key, restore WS on all 5 chains with the new key)
  **repeated the exact same mistake** — rotating the key doesn't reset an account-level quota, and
  re-opening 5 simultaneous WS connections re-triggered the same burst limit. This is almost certainly
  what finished off the quota.
- **Real fix:** removed Infura entirely from every chain (primary and fallback) and disabled WebSocket
  across the board — all 5 chains now run on Ankr/BlockPI primaries, **HTTP-polling only**. Verified
  stable for several minutes post-fix: zero reconnect/429 events, all 5 chains healthy. Trade-off:
  ~12s polling latency instead of push, in exchange for zero risk of repeating this failure mode.
  Base Sepolia's health status flaps between `ok`/"N blocks behind" under polling (it produces blocks
  very fast) — cosmetic, confirmed still advancing, not a stuck poller.
- **Infura: do not re-enable until its quota resets on its own.** Account-level limit, not per-key —
  rotating the key again will not help.
- **Left as a decision point, not yet acted on:** whether to re-enable WebSocket on the slower-blocktime
  chains (Sepolia/Arbitrum/Optimism, not Base) via Ankr/BlockPI's real WS endpoints — holding off
  rather than guess at another provider's WS URL format mid-incident. [#548](https://github.com/agent8-cash/ethpayserver/issues/548)
  (WS failover) should land before WS is turned back on anywhere, so a single provider's rate limit
  can't repeat this outage.

---

## 🟢 17. Dashboard stuck on "Reconnecting" — FIXED, MERGED
**Fix:** [central-infrastructure PR #329](https://github.com/agent8-cash/central-infrastructure/pull/329) — merged

Unrelated to the RPC work above. Origin nginx's `location /` block set `proxy_http_version 1.1` but
never forwarded the client's `Upgrade`/`Connection` headers, so every WebSocket handshake (the
dashboard's live-status socket, `/checkout/ws`) silently degraded to a plain HTTP request and the
upstream rejected it with 400 — shown in the browser as a permanent yellow "Reconnecting" badge.
Verified end-to-end: `GET /ws` now returns `101` both hitting the origin directly and through
Cloudflare. Applied live first to stop the active outage, then landed in the source script
(`configure-origin-nginx.sh`, which reruns on every deploy) so the fix survives the next deploy.

---

## 🟢 6. Bounced-email visibility at volume — FIXED, MERGED
**Issue:** [#590](https://github.com/agent8-cash/ethpayserver/issues/590) — `launch` `infra` `state:in-progress`

Code was already done (PR #514, `X-SES-CONFIGURATION-SET` header). Investigated
live before touching anything, since Gus remembered configuring this already —
and found it was half-done: a configuration set existed
(`my-first-configuration-set`) but had **zero event destinations**, and the
live container never had `SES_CONFIGURATION_SET` set, so no outgoing mail was
even tagged with it. Account-level suppression list was already correctly on
(`BOUNCE`+`COMPLAINT`).

Done this session:
- [x] Added a CloudWatch event destination to the configuration set for
      `SEND`/`BOUNCE`/`COMPLAINT`/`DELIVERY`.
- [x] Two CloudWatch alarms on **rate**, not count:
      `ses-testnet-bounce-rate-high` (`Reputation.BounceRate` > 5%,
      AWS's own review threshold) and `ses-testnet-complaint-rate-high`
      (`Reputation.ComplaintRate` > 0.1%). Both exist, `INSUFFICIENT_DATA`
      until real traffic flows.
- [x] Set `SES_CONFIGURATION_SET=my-first-configuration-set` in the
      persistent testnet `.env` on the deploy host.
- [x] Found and fixed the reason it was never live: `docker-compose.yml`
      never *named* `SES_CONFIGURATION_SET` on the `server` service —
      same "compose only forwards variables a service actually names" trap
      already hit three times in this file for `WEBAUTHN_*`/`SENTRY_*`/
      `LOG_FORMAT`. Fixed in [central-infrastructure PR #326](https://github.com/agent8-cash/central-infrastructure/pull/326)
      (private repo).

PR #326 merged by Gus. Next testnet deploy picks it up.

**Left:**
- [ ] Once live: confirm `docker exec ethpayserver_testnet_server env |
      grep SES_CONFIGURATION_SET` shows the value, then test with SES's
      mailbox simulator addresses (exercises bounce/complaint without
      touching real reputation).

---

## ⚪ 7. Benchmark real RPC volume before buying mainnet endpoints — tooling done, real measurement not started
**Issue:** [#595](https://github.com/agent8-cash/ethpayserver/issues/595) — `launch` `infra` `state:in-progress`
**Not a 28 Nov testnet blocker** — this decides the *mainnet* RPC provider
(Alchemy vs QuickNode), and the issue itself already flags its own timeline
risk ("do not let this ticket become the reason mainnet has no RPC
credentials in launch week").

PR #525 merged: built the instrumentation + a synthetic benchmarking
harness (`docs/RPC_BENCHMARKING.md`, `cargo test --test
rpc_volume_benchmark`). But checked the doc — its example output is from a
**made-up sample** (1 address, 10 blocks; a separate scenario uses 50
addresses, 20 blocks), not real traffic.

**Still needed, per the issue's own acceptance criteria — a real
measurement, not more tooling:**
- [ ] A genuine **7-day steady-state sample from testnet**, stating which
      chains were watched and how many addresses, during that window.
- [ ] Break it down by RPC method (not priced alike — `eth_getLogs` and a
      subscription aren't `eth_blockNumber`).
- [ ] Project to six mainnets with the scale-up assumption stated.
- [ ] State projected monthly cost under both providers, name the cheaper
      one.
- [ ] The issue's own suggested mitigation: open an Alchemy free-tier
      account **now** regardless of the eventual answer — it costs nothing,
      needs no approval, and can run the real benchmark against real
      mainnet endpoints while serving as the launch starting point if
      Alchemy wins anyway.

---

## ⚪ 8. Redis events subscription ended unexpectedly — NOT a launch blocker
**Issue:** [#596](https://github.com/agent8-cash/ethpayserver/issues/596) — `bug` `needs-refine` `post-launch` `prio:urgent` `state:backlog`

Checked: explicitly labeled `post-launch`. No real description (a bare
Linear-migration stub, zero detail beyond the title, originally assigned
to Gus). Not actionable as-is and not blocking 28 Nov. Leave in backlog
until refined.

---

## 🟢 9. Scheduled audit cron used a different (noisier) check than the PR gate — FIXED, MERGED
**Workflow:** `.github/workflows/audit-scheduled.yml`, issue [#304](https://github.com/agent8-cash/ethpayserver/issues/304)
**Fix:** [PR #643](https://github.com/agent8-cash/ethpayserver/pull/643) — merged 2026-11-23

Found while re-sweeping all scheduled workflows for red runs. The daily
"Scheduled audit" cron ran plain `cargo audit`, which fails on anything in
the lockfile regardless of reachability — unlike the PR-gating `Audit` job,
which uses `scripts/audit-build-graph.sh` (only fails on advisories in a
crate actually reachable from the build). Been failing every day since at
least 2026-11-21 on 4 advisories already known lockfile-only, burying any
real new finding in the same long-lived issue (#304) that's carried that
noise for weeks — exactly the failure mode this cron exists to catch.

Also found and deliberately avoided: `scripts/check-advisory-expires.sh`
is itself orphaned (wired into nothing anywhere before this), and
disagrees with `check-advisory-ignores.sh`'s own already-integrated expiry
check on a same-day boundary case. Left it out rather than wiring in a
second, inconsistent expiry check.

Not sensitive, not auth/crypto — safe for me to merge once green.

## 🟢 10. Load Test cron has had zero real credentials since 2026-11-01 — FIXED, secrets set + real bug found and fixed
**Workflow:** `.github/workflows/loadtest.yml` (name: "Load Test")

Found in the same sweep. Was green for months, then started failing daily
on 2026-11-01: all four required secrets (`LOADTEST_HOST`,
`LOADTEST_API_KEY`, `LOADTEST_STORE_ID`, `LOADTEST_WS_URL`) read back
**completely empty**, not stale — this isn't a wrong value, the secrets
themselves are gone from the repo. Correlates with the same window as the
`random.cash` → `agent8.cash` migration.

Provisioned live on testnet.agent8.cash this session: a dedicated throwaway
account, store, disposable xpub-only wallet, a Sepolia-ETH payment method,
and an API key scoped to just `cancreateinvoice`+`canviewinvoices`. Verified
it both creates and lists invoices for real.

**Left:** my `gh` token can't write repo secrets (403, not a scope it has).
Secrets set by Gus 2026-11-25. Workflow run triggered — passed, but
"passed" was misleading: write-path scenarios (`/invoices` create/list,
webhook burst) were silently hitting `testnet.agent8.cash`'s SPA route
instead of `/api/invoices`, a WHATWG URL-join quirk (an absolute request
path drops `LOADTEST_HOST`'s own `/api` segment) — reads false-passed,
writes 100% failed under the hood with no visible error. Fixed in
[PR #661](https://github.com/agent8-cash/ethpayserver/pull/661) — merged.
`LOADTEST_HOST` also simplified to a bare origin so this can't recur if a
future scenario uses a relative path.

---

## 🟢 11. Security audit finding: payout endpoints had no permission/scope check — FIXED, MERGED
**File:** `server/src/api/payouts.rs`
**Fix:** [PR #644](https://github.com/agent8-cash/ethpayserver/pull/644) — SENSITIVE, flagged for human review, not auto-merged. **CI fully green including integration tests.**

Found by a full-codebase security audit run this session (requested ahead of
the launch). All five payout handlers (`create`/`list`/`get`/`settle`/
`abandon`) checked only bare store membership — no permission string, and
`AuthenticatedUser` carries no API-key scope at all. No payout permission
exists in the schema. Verified directly in the code (not just trusting the
audit agent): a store member with **any role down to Guest** (explicitly
read-only per its own migration comment), or any API key regardless of
scope, could create a payout that claims the store's invoices, settle a
pending payout with a fabricated `tx_hash`, or abandon someone else's
payout.

**Not a fund-custody risk** — server holds no spending key, never signs or
broadcasts — but a real broken-access-control bug affecting the merchant's
own bookkeeping and payout flow integrity.

Fix reuses two permissions that already exist (no commons change, no
migration): `canmodifyinvoices` for the 3 writes, `canviewpayments` for the
2 reads. Added 5 new tests pinning the boundary in both directions.
Couldn't run the integration tests locally (no Postgres on this host) —
watching CI closely before assuming green.

**Merged** 2026-11-24, fully green including integration tests against real
Postgres.

The rest of the audit (auth extractors, webhook signing, key derivation,
signature verification, invoice idempotency, SQL construction) came back
clean — no other launch-blocking findings.

**Follow-up:** a second fork systematically checked every other
`AuthenticatedUser`-extractor handler for the same pattern. Found 4 more
with the identical gap, same severity class:

## 🟢 12. Same gap in refunds + webhook-delivery endpoints — FIXED, MERGED
**Files:** `server/src/api/refunds.rs` (`list_refunds`),
`server/src/api/webhook_deliveries.rs` (`list_deliveries_for_invoice`,
`list_deliveries_for_store`, `replay_delivery`)
**Fix:** [PR #645](https://github.com/agent8-cash/ethpayserver/pull/645) — merged 2026-11-25

Same bug, same root cause: bare membership through `AuthenticatedUser`, no
permission check, no API-key-scope awareness. `replay_delivery` is the one
write — any Guest or any API key could re-trigger an outbound webhook
delivery with zero authorization check. Fix reuses `canviewpayments` (for
`list_refunds`) and `canmanagewebhooks` (for all 3 webhook-delivery
handlers, including reads) — both already exist, no commons/migration
change. 8 new tests added. Needed a real merge-conflict resolution against
#644 (both PRs independently appended key-scope tests to the same shared
test file) plus one real integration-test bug the merge surfaced: the
seeded test webhook payload didn't satisfy `WebhookPayload`'s required
fields, so `replay_delivery`'s own deserialize step 500'd before ever
reaching the permission check the test meant to exercise — fixed by
building the payload the way production code does instead of hand-rolling
JSON.

## 🟢 13. Same gap, lower severity: owner-check was correct, key-scope was missing — FIXED, MERGED
**Files:** `server/src/api/stores/crud.rs` (`delete_store`, `unarchive_store`),
`server/src/api/users/wallet_rotations.rs` (`get_wallet_rotations`)
**Fix:** [PR #646](https://github.com/agent8-cash/ethpayserver/pull/646) — merged 2026-11-24

The follow-up fork's two narrower-risk findings, now fixed. Unlike #644/#645,
the role check here was already correct (owner-id equality, stricter than
any permission string) — the only gap was that a narrowly-scoped API key
belonging to the real owner could still delete/unarchive the store or read
its wallet-rotation history regardless of what the key was scoped to.
Fix adds a `canmodifystoresettings` key-scope check (already Owner-exclusive
in the schema) on top of the existing owner check. `get_store` has the same
gap but is deliberately left alone — it's open to any member, not owner-only,
and picking the right permission for it is a product call (does Guest see
store metadata?), not a mechanical fix.

All five security-audit findings (#644, #645, #646, plus the two prerequisite
fixes #642 and #647 that unblocked the Audit gate) are now merged. Review
findings that weren't correctness bugs were filed as tech-debt issues
([#649](https://github.com/agent8-cash/ethpayserver/issues/649)–[#654](https://github.com/agent8-cash/ethpayserver/issues/654))
rather than blocking the merges, per your standing instruction: fix what's
broken, file debt for the rest, keep moving.

---

## 🟢 14. Billing must not touch testnet — CONFIRMED, already true
Checked live on the testnet host (SSM): `SIGNUP_SERVICE_URL`/`SECRET`/`AUDIENCE`
are all empty strings in the running `ethpayserver_testnet_server` container
(`SIGNUP_SERVICE_SECRET` length confirmed 0), so `signup_service::from_env()`
resolves to `None` and no merchant-subscription billing is active. Also
checked `installed_plugins` directly in testnet's Postgres: 0 rows — no
plugin of any kind installed, billing included. Nothing to change; this was
already a free environment. Also confirmed by reading every env template in
`central-infrastructure` (testnet `.env.example`, the agent8 overlay, even
mainnet's) — none of them ever set these vars, so billing was never wired
into the deploy templates in the first place.

---

## 🟢 15. Self-driven regression pass (API-level) — FIXED, MERGED
Found and fixed while exploring testnet as a real user would, API-level
(no browser tool available):
- Stale branding: tab title + favicon still read "Random Cash" (pre-rename).
  Replaced with "agent8.cash" and the real landing-page mark.
  [payserver-client#132](https://github.com/agent8-cash/payserver-client/pull/132)
  — merged. Also fixed a stale CI title check and a repo-wide `url` crate
  CVE (RUSTSEC-2026-0592) that had been failing every PR to that repo
  since ~Nov 20, unrelated to branding but blocking regardless.
- `cancel_invoice`'s OpenAPI doc pointed at `/admin/invoices/{id}/cancel`,
  which 404s live — real route is `/invoices/{id}/cancel`.
  [PR #662](https://github.com/agent8-cash/ethpayserver/pull/662) — merged.

**Filed, non-blocking:** [#663](https://github.com/agent8-cash/ethpayserver/issues/663)
— the entire payouts API plus refunds/webhook-deliveries have zero OpenAPI
docs, despite working correctly live.

Checked and fine: API-key scope enforcement, invoice create→status
lifecycle, health endpoints, cross-store access controls. The "sepolia
refund limit" item that came up (from autocomplete, unconfirmed) turned up
nothing — refunds are hard-disabled (`501`) by design; no limit logic
exists to have a bug in.

---

## Already clear (confirmed this session)
- External-contributor PR #638 (ledger CSV export): reviewed, approved,
  CI green, **merged to testnet 2026-11-24** (admin-merged — branch was
  only 2 unrelated commits behind, both CI/domain config).
- `payserver-commons` PR queue: empty.
- No other advisory gaps found in `cargo audit` beyond the crypto-bigint one
  above (the `url`/`cookie`/`wasmtime`/9-advisory-batch ones from earlier
  today are all fixed and merged).

---

## Suggested order of attack
1. **#635** (E2E credential) — trace root cause now; flag exactly what Gus
   needs to rotate.
2. **#2 crypto-bigint waiver** — get Gus's call on renew-vs-bump today,
   before it blocks the gate tomorrow.
3. **#636** (health monitor false negative) — check existing PR status,
   finish if abandoned.
4. **#590 / #595** — quick status checks, likely near-done.
5. **#596** (Redis subscription) — triage.
6. **#607** (block-stream stall) and **#581** (xpub encryption) — both
   need human input/refinement before engineering work can start; flag to
   Gus, don't block on them.
