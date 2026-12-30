ALTER TABLE runtime_settings
    ADD COLUMN IF NOT EXISTS account_rest_policy_json JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE TABLE IF NOT EXISTS account_rest_states (
    provider_account_id TEXT PRIMARY KEY REFERENCES provider_accounts(id) ON DELETE CASCADE,
    rest_until TIMESTAMPTZ,
    rest_reason TEXT,
    rest_group_id TEXT,
    rest_started_at TIMESTAMPTZ,
    last_rest_ended_at TIMESTAMPTZ,
    sessions_24h INTEGER NOT NULL DEFAULT 0,
    requests_24h INTEGER NOT NULL DEFAULT 0,
    usd_24h_micros BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_account_rest_states_rest_until
    ON account_rest_states (rest_until)
    WHERE rest_until IS NOT NULL;
