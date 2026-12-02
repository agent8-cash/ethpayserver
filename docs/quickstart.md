# Testnet Quickstart

Zero to a received test payment on `testnet.agent8.cash`, in order, with
nothing to edit except your own API key. Every `curl` below is real and
copy-pasteable as written.

**This is testnet. No real money moves at any step.** Mainnet billing is not
open yet — this page has no pricing, plans, or signup limits; that content
lives elsewhere once mainnet ships.

For field-level detail beyond this walkthrough, see
[merchant-api-guide.md](merchant-api-guide.md), [app-flow.md](app-flow.md),
and the OpenAPI spec at `GET /api-docs/openapi.json`.

```bash
export BASE=https://testnet.agent8.cash/api
```

## 1. Get an API key

The one step that isn't `curl`, because account creation needs a WebAuthn
ceremony a terminal can't do:

1. Open <https://testnet.agent8.cash>, sign up with a passkey (Touch ID,
   Windows Hello, or a security key — any FIDO2 authenticator your browser
   offers).
2. Open **Settings → API Keys → Create key**. Copy it.

```bash
export API_KEY=<paste the key here>
```

Every command below sends `Authorization: Bearer $API_KEY`.

## 2. Create a store

```bash
STORE_ID=$(curl -s -X POST "$BASE/stores" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"name": "Quickstart store"}' | jq -r '.id')
echo "store: $STORE_ID"
```

## 3. Register a receiving wallet

An xpub derives the addresses customers pay into — it cannot spend, so
pasting the wrong line (an `xprv`) is refused outright. The server rejects
an xpub that's already registered to a different account, so there's no
shared demo key to copy-paste here — generate your own, offline, in
seconds, from this repo's `evm/` directory:

```bash
cargo run --bin derive-xpub -- generate
```

It prints a mnemonic (write it down, never type it anywhere else — this
wallet is for receiving testnet payments only), an xpub, and its first
three addresses. Use the xpub below.

```bash
export MY_XPUB=<paste the xpub derive-xpub printed>

WALLET_ID=$(curl -s -X POST "$BASE/wallets" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d "{\"xpub\": \"$MY_XPUB\", \"name\": \"quickstart\"}" | jq -r '.id')

curl -s -X PUT "$BASE/stores/$STORE_ID/wallet" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d "{\"wallet_id\": \"$WALLET_ID\"}"
```

## 4. Add a payment method

Native Sepolia ETH — `eip155:11155111` is this deployment's testnet chain:

```bash
curl -s -X POST "$BASE/stores/$STORE_ID/payment-methods" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"chain_id": "eip155:11155111", "asset_symbol": "ETH", "decimals": 18}'
```

## 5. Create an invoice

Invoicing directly in the asset (`"currency": "ETH"`) skips any fiat
conversion, which is exactly what you want for a test payment:

```bash
INVOICE=$(curl -s -X POST "$BASE/invoices" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: quickstart-$(date +%s)" \
  -d "{\"store_id\": \"$STORE_ID\", \"amount\": \"0.0001\", \"currency\": \"ETH\"}")
INVOICE_ID=$(echo "$INVOICE" | jq -r '.id')
PAY_TO=$(echo "$INVOICE" | jq -r '.payment_options[0].payment_address')
echo "invoice: $INVOICE_ID"
echo "pay \$0.0001 ETH to: $PAY_TO"
```

`payment_options[].amount` in the raw JSON is the smallest unit (wei for
ETH) — `jq`'s view above reads the invoice's own `amount`/`currency`
instead, which is the human-readable figure to actually send.

## 6. Get Sepolia ETH and pay it

If you don't already have testnet ETH, get some free from a faucet:

- [Alchemy's Sepolia faucet](https://www.alchemy.com/faucets/ethereum-sepolia)
- [Google Cloud Web3 faucet](https://cloud.google.com/application/web3/faucet/ethereum/sepolia)

Send **0.0001 ETH** to the `$PAY_TO` address printed above, from any wallet
on Sepolia.

## 7. Watch it settle

No webhook needed to see this work — poll the invoice:

```bash
until [ "$(curl -s "$BASE/invoices/$INVOICE_ID/status" -H "Authorization: Bearer $API_KEY" | jq -r '.status')" = "paid" ]; do
  sleep 5
done
echo "paid"
```

It moves `pending` → `processing` (payment seen on-chain, unconfirmed) →
`paid` (confirmed). For production, configure a webhook once with
`PUT /stores/{store_id}/webhook` instead of polling — see
[app-flow.md](app-flow.md#8-webhook-delivery) for the full signature-
verification flow.

---

That's the whole loop: key → store → wallet → payment method → invoice →
paid. Everything past step 1 is real, running `curl` against the live
testnet deployment.
