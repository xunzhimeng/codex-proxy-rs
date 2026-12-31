ALTER TABLE account_rest_states
    ADD COLUMN IF NOT EXISTS breathing_grace_until TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS breathing_grace_kind TEXT;
