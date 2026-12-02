-- Per-store value caps, opt-in. NULL in either column means no limit, and a
-- store with no row has no limits at all, so nothing changes until a store
-- sets one. Amounts are in the store's invoice currency. The API refuses
-- zero, negative and non-decimal values; the CHECKs are the backstop.
CREATE TABLE IF NOT EXISTS store_limits (
    store_id            UUID PRIMARY KEY REFERENCES stores(id) ON DELETE CASCADE,
    max_invoice_amount  NUMERIC(78,18) CHECK (max_invoice_amount > 0),
    daily_volume_cap    NUMERIC(78,18) CHECK (daily_volume_cap > 0),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
