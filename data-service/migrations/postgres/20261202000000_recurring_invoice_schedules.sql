-- Per-store recurring invoice schedules: who to bill, how much, how often and
-- when next. Push-only: the server never pulls funds, it only issues an
-- invoice each cycle for the customer to pay. Rows are inert until the
-- scheduler that generates invoices from them lands.
--
-- Every CHECK ceiling below matches the validation in
-- `server/src/api/stores/recurring_schedules.rs`, which refuses rather than
-- clamps; the CHECKs are the backstop.
CREATE TABLE IF NOT EXISTS store_recurring_invoice_schedules (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    store_id        UUID NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
    customer_email  VARCHAR(320) NOT NULL,
    amount          NUMERIC(78,18) NOT NULL CHECK (amount > 0),
    currency        VARCHAR(10) NOT NULL,
    period          VARCHAR(16) NOT NULL
        CHECK (period IN ('weekly', 'monthly', 'quarterly', 'yearly')),
    next_due_at     TIMESTAMPTZ NOT NULL,
    lead_days       SMALLINT NOT NULL DEFAULT 3 CHECK (lead_days BETWEEN 0 AND 30),
    -- 'cancelled' is a soft delete: the row stays for the store's records.
    status          VARCHAR(16) NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'paused', 'cancelled')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_recurring_schedules_store
    ON store_recurring_invoice_schedules (store_id);

-- The scheduler's scan: only active schedules are ever due.
CREATE INDEX IF NOT EXISTS idx_recurring_schedules_due
    ON store_recurring_invoice_schedules (next_due_at) WHERE status = 'active';
