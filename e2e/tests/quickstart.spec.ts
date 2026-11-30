/**
 * Proves `docs/quickstart.md` still works, command for command.
 *
 * The quickstart promises every `curl` is copy-pasteable as written against
 * live testnet. This test runs the same request bodies (steps 2-5 of the
 * doc; step 1, getting an API key, needs a real WebAuthn ceremony and is
 * replaced here by the wallet-signature synthetic-account flow the rest of
 * this suite already uses; step 3's xpub is generated fresh per run, the
 * same way the doc tells a reader to generate their own with `derive-xpub`
 * - the server rejects an xpub already registered to a different account,
 * so there is no shared constant to register twice) and asserts the
 * response fields the doc shows a reader, so a backend change that would
 * silently break a copy-pasted command fails this instead of a stranger's
 * terminal.
 *
 * Deliberately does not send a real Sepolia payment: that happy path
 * (invoice -> pay -> settle) is already covered end-to-end by
 * `payment-flow-postmerge.spec.ts` and the nightly `synthetic-payment.spec.ts`,
 * both of which depend on a funded spender wallet. This test's job is
 * narrower and doesn't need one: catch the API shape drifting out from
 * under the doc, independent of whether a funded wallet is available.
 *
 * Run:
 *   E2E_REMOTE=true npx playwright test tests/quickstart.spec.ts
 */
import { HDKey } from '@scure/bip32';
import { generateMnemonic, mnemonicToSeedSync } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { test, expect } from '@playwright/test';

import { api } from '../fixtures/api';
import { registerSyntheticAccount } from '../fixtures/synthetic-account';

const CHAIN_ID = 'eip155:11155111';

// The exact invoice amount the doc tells a reader to create and pay.
const QUICKSTART_INVOICE_AMOUNT_ETH = '0.0001';
const QUICKSTART_INVOICE_AMOUNT_WEI = '100000000000000';

/**
 * Same account-level xpub `derive-xpub generate` (the tool docs/quickstart.md
 * step 3 tells readers to run) produces: a fresh BIP-39 mnemonic, derived to
 * `m/44'/60'/0'`. Freshly generated per run rather than a fixed constant,
 * because the server refuses to register an xpub already claimed by a
 * different account - the same reason the doc itself doesn't publish a
 * shared demo key.
 */
function generateQuickstartXpub(): string {
  const mnemonic = generateMnemonic(wordlist);
  const seed = mnemonicToSeedSync(mnemonic);
  return HDKey.fromMasterSeed(seed).derive("m/44'/60'/0'").publicExtendedKey;
}

interface Wallet {
  id: string;
  verification_addresses: { address: string; index: number }[];
}

interface PaymentOption {
  payment_address: string;
  amount: string;
}

interface Invoice {
  id: string;
  status: string;
  payment_options: PaymentOption[];
}

interface InvoiceStatus {
  status: string;
  is_paid: boolean;
}

test('quickstart doc commands still produce what the doc shows', async () => {
  const label = `quickstart-check-${Date.now()}`;
  const account = await registerSyntheticAccount(label);
  const token = account.token;

  const store = await api<{ id: string }>('/stores', {
    method: 'POST',
    token,
    body: { name: label },
  });

  // Step 3: register a fresh xpub, the same shape `derive-xpub generate`
  // produces, and capture the first address the doc tells a reader to
  // expect their invoice to quote.
  const xpub = generateQuickstartXpub();
  const wallet = await api<Wallet>('/wallets', {
    method: 'POST',
    token,
    body: { xpub, name: 'quickstart' },
  });
  const firstAddress = wallet.verification_addresses[0]?.address;
  expect(firstAddress, 'wallet creation must return at least one verification address').toBeTruthy();

  await api(`/stores/${store.id}/wallet`, {
    method: 'PUT',
    token,
    body: { wallet_id: wallet.id },
  });

  // Step 4: the exact payment-method body the doc shows.
  await api(`/stores/${store.id}/payment-methods`, {
    method: 'POST',
    token,
    body: { chain_id: CHAIN_ID, asset_symbol: 'ETH', decimals: 18 },
  });

  // Step 5: the exact invoice body the doc shows, with the exact amount.
  const invoice = await api<Invoice>('/invoices', {
    method: 'POST',
    token,
    headers: { 'Idempotency-Key': label },
    body: { store_id: store.id, amount: QUICKSTART_INVOICE_AMOUNT_ETH, currency: 'ETH' },
  });
  const option = invoice.payment_options[0];
  expect(
    option?.payment_address,
    "the invoice must quote the wallet's own first verification address - this is the comparison docs/quickstart.md and docs/xpub-onboarding.md both tell a reader to make",
  ).toBe(firstAddress);
  expect(
    option?.amount,
    'payment_options[].amount is in wei - the doc tells readers to send 0.0001 ETH, so this must still be the wei equivalent it prints',
  ).toBe(QUICKSTART_INVOICE_AMOUNT_WEI);

  // Step 7: the exact polling endpoint the doc tells readers to use.
  const status = await api<InvoiceStatus>(`/invoices/${invoice.id}/status`, { token });
  expect(status.status).toBe('pending');
  expect(status.is_paid).toBe(false);
});
