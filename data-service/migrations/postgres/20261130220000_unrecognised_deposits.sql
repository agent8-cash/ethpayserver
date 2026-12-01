-- A customer who sends the wrong token to a watched invoice address lands
-- funds on a derived address that nothing records: the ERC-20 Transfer log
-- doesn't match the invoice's own `(address, token)` watch, so it was
-- dropped without a trace. Detection only - this table is never read by
-- payment/invoice state, and nothing here ever marks an invoice paid.
--
-- Deduped by `(chain_id, tx_hash, log_index)`: the monitor's own backfill and
-- resubscribe paths can replay the same block more than once, and a replay
-- must not create a second row for a transfer already recorded.
CREATE TABLE unrecognised_deposits (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    invoice_id VARCHAR(64) NOT NULL REFERENCES invoices(id) ON DELETE CASCADE,
    chain_id caip2 NOT NULL,
    to_address VARCHAR(42) NOT NULL,
    token_address VARCHAR(42) NOT NULL,
    amount NUMERIC(78, 0) NOT NULL,
    tx_hash VARCHAR(66) NOT NULL,
    log_index INTEGER NOT NULL,
    from_address VARCHAR(42) NOT NULL,
    detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT unique_unrecognised_deposit_log UNIQUE (chain_id, tx_hash, log_index)
);

CREATE INDEX idx_unrecognised_deposits_invoice_id ON unrecognised_deposits(invoice_id);
