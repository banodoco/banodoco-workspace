-- ============================================================
-- ArtCompute Modal Compute Grants — Wave 1 schema (slice 120000)
-- ------------------------------------------------------------
-- Purely additive & idempotent. Nothing here drops or rewrites
-- legacy grant data, so a clean-DB replay and a replay on top of
-- the live database both succeed.
--
-- Object creation order is dependency-correct:
--   server_config columns -> enforce_writable_server_guild()
--   -> pool/accounts -> grant_applications columns
--   -> compute_reup_requests -> compute_sessions -> compute_ledger
-- compute_sessions MUST exist before compute_ledger (ledger FKs it).
--
-- RPCs (20261218120100_*) and public views (20261218120200_*) are
-- intentionally NOT defined here.
-- ============================================================

-- ============================================================
-- 1. Canonicalize public.grant_delivery_updates
-- ============================================================
-- Mirrors brain-of-bndc/scripts/sql/20261027_grant_delivery_updates.sql
-- so a clean replay of this repo alone produces the same table.

CREATE TABLE IF NOT EXISTS public.grant_delivery_updates (
    guild_id BIGINT NOT NULL,
    message_id BIGINT NOT NULL,
    thread_id BIGINT NOT NULL,
    applicant_id BIGINT NOT NULL,
    content TEXT NOT NULL DEFAULT '',
    source_url TEXT,
    evidence JSONB NOT NULL DEFAULT '[]'::jsonb,
    assessment JSONB,
    state TEXT NOT NULL DEFAULT 'pending'
        CHECK (state IN ('processing', 'pending', 'assessed', 'acknowledged', 'ignored')),
    ack_message_id BIGINT,
    lease_owner TEXT,
    lease_until TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (guild_id, message_id)
);

CREATE INDEX IF NOT EXISTS grant_delivery_updates_thread_history_idx
    ON public.grant_delivery_updates (guild_id, thread_id, created_at);

CREATE INDEX IF NOT EXISTS grant_delivery_updates_work_idx
    ON public.grant_delivery_updates (state, lease_until)
    WHERE state IN ('pending', 'processing', 'assessed');

ALTER TABLE public.grant_delivery_updates ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON public.grant_delivery_updates FROM anon, authenticated;
GRANT ALL ON public.grant_delivery_updates TO service_role;

DROP POLICY IF EXISTS grant_delivery_updates_service_role ON public.grant_delivery_updates;
CREATE POLICY grant_delivery_updates_service_role
    ON public.grant_delivery_updates
    FOR ALL
    TO service_role
    USING (true)
    WITH CHECK (true);

-- ============================================================
-- 2. Treasury / compute settings on public.server_config
-- ============================================================

ALTER TABLE public.server_config
    ADD COLUMN IF NOT EXISTS compute_daily_usd_cap_micros BIGINT NOT NULL DEFAULT 500000000,
    ADD COLUMN IF NOT EXISTS compute_idle_nudge_minutes INT NOT NULL DEFAULT 45,
    ADD COLUMN IF NOT EXISTS compute_volume_retention_days INT NOT NULL DEFAULT 30,
    ADD COLUMN IF NOT EXISTS compute_rescue_minutes INT NOT NULL DEFAULT 30,
    ADD COLUMN IF NOT EXISTS compute_rescue_max_minutes_per_window INT NOT NULL DEFAULT 90,
    ADD COLUMN IF NOT EXISTS solana_donation_wallet TEXT
        DEFAULT 'FBXSuVueW9Z1U2RmgmYazAX1GGdzay75AKHD9ijJpszq';

-- ============================================================
-- 3. Settlement bypass in public.enforce_writable_server_guild()
-- ============================================================
-- Metering / finalization / reup settlement must be able to close out an
-- already-running session even if the guild was disabled mid-run, or the
-- session would run unbilled forever.
--
-- `app.compute_settlement_bypass` is a *custom* GUC, and a custom GUC can be
-- set by ANY session (set_config() needs no privilege for an unclaimed prefix).
-- So `current_setting(...) = 'on'` is a *request*, never proof of authority.
-- The bypass is honoured ONLY when BOTH hold:
--
--   1. the row being written belongs to a settlement-relevant table, and
--   2. the effective user is a trusted settlement principal:
--        * `postgres` / `service_role`, or any role that is a MEMBER of
--          `service_role`, or
--        * the owner of this very trigger function. Every settlement RPC is
--          SECURITY DEFINER, so while such an RPC runs `current_user` is its
--          owner; the RPC enables the bypass with a *function-level*
--          `SET app.compute_settlement_bypass = 'on'`, which PostgreSQL resets
--          automatically on function exit (including early RETURN). A
--          transaction-scoped `set_config(..., true)` would instead survive the
--          call and leak the bypass into every later statement of the same
--          transaction — the exact defect the Gate #1 review (finding #6)
--          flagged.
--
CREATE OR REPLACE FUNCTION public.enforce_writable_server_guild()
RETURNS TRIGGER AS $$
DECLARE
    guild_is_writable BOOLEAN;
    bypass_authorized BOOLEAN;
    trigger_owner NAME;
BEGIN
    IF current_setting('app.compute_settlement_bypass', true) = 'on' THEN
        SELECT pg_get_userbyid(p.proowner)
        INTO trigger_owner
        FROM pg_proc p
        WHERE p.oid = 'public.enforce_writable_server_guild()'::regprocedure;

        bypass_authorized :=
            TG_TABLE_NAME IN (
                'compute_pool_state',
                'compute_sessions',
                'compute_ledger',
                'grant_applications'
            )
            AND (
                current_user IN ('postgres', 'service_role')
                OR pg_has_role(current_user, 'service_role', 'MEMBER')
                OR current_user = trigger_owner
            );

        IF bypass_authorized THEN
            RETURN NEW;
        END IF;
    END IF;

    IF NEW.guild_id IS NULL THEN
        RAISE EXCEPTION 'guild_id is required for writes to %', TG_TABLE_NAME;
    END IF;

    SELECT (enabled AND write_enabled)
    INTO guild_is_writable
    FROM public.server_config
    WHERE guild_id = NEW.guild_id;

    IF guild_is_writable IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION 'Writes are disabled for guild % on table %', NEW.guild_id, TG_TABLE_NAME;
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- ============================================================
-- 4. Shared updated_at trigger function
-- ============================================================

CREATE OR REPLACE FUNCTION public.set_compute_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = now();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- ============================================================
-- 5. public.compute_pool_state — one treasury row per guild
-- ============================================================

CREATE TABLE IF NOT EXISTS public.compute_pool_state (
    guild_id BIGINT PRIMARY KEY REFERENCES public.server_config(guild_id),
    treasury_funded_usd_micros BIGINT NOT NULL DEFAULT 0,
    active_reserved_usd_micros BIGINT NOT NULL DEFAULT 0
        CHECK (active_reserved_usd_micros >= 0),
    org_overhead_usd_micros BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE public.compute_pool_state ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON public.compute_pool_state FROM anon, authenticated;
GRANT ALL ON public.compute_pool_state TO service_role;

DROP POLICY IF EXISTS compute_pool_state_service_role ON public.compute_pool_state;
CREATE POLICY compute_pool_state_service_role
    ON public.compute_pool_state
    FOR ALL
    TO service_role
    USING (true)
    WITH CHECK (true);

-- ============================================================
-- 6. public.compute_accounts — per-artist volume / rescue / ban state
-- ============================================================

CREATE TABLE IF NOT EXISTS public.compute_accounts (
    guild_id BIGINT NOT NULL REFERENCES public.server_config(guild_id),
    discord_user_id BIGINT NOT NULL,
    modal_volume_name TEXT NOT NULL UNIQUE,
    ssh_public_key TEXT,
    rescue_minutes_used INT NOT NULL DEFAULT 0,
    rescue_window_reset_at TIMESTAMPTZ,
    volume_last_used_at TIMESTAMPTZ,
    volume_warned_23d_at TIMESTAMPTZ,
    volume_deleted_at TIMESTAMPTZ,
    volume_deletion_lease_until TIMESTAMPTZ,
    banned_at TIMESTAMPTZ,
    ban_reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (guild_id, discord_user_id)
);

ALTER TABLE public.compute_accounts ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON public.compute_accounts FROM anon, authenticated;
GRANT ALL ON public.compute_accounts TO service_role;

DROP POLICY IF EXISTS compute_accounts_service_role ON public.compute_accounts;
CREATE POLICY compute_accounts_service_role
    ON public.compute_accounts
    FOR ALL
    TO service_role
    USING (true)
    WITH CHECK (true);

-- ============================================================
-- 7. public.grant_applications — compute-mode columns
-- ============================================================
-- Backward compatible: every column is nullable-with-default or null-safe,
-- so all legacy (grant_mode = 'legacy_sol') rows keep working untouched.

ALTER TABLE public.grant_applications
    ADD COLUMN IF NOT EXISTS grant_mode TEXT NOT NULL DEFAULT 'legacy_sol'
        CHECK (grant_mode IN ('legacy_sol', 'modal_compute')),
    ADD COLUMN IF NOT EXISTS initial_credit_usd_micros BIGINT
        CHECK (initial_credit_usd_micros IS NULL OR initial_credit_usd_micros > 0),
    ADD COLUMN IF NOT EXISTS auto_reup_used_usd_micros BIGINT NOT NULL DEFAULT 0
        CHECK (auto_reup_used_usd_micros >= 0),
    ADD COLUMN IF NOT EXISTS admin_reup_used_usd_micros BIGINT NOT NULL DEFAULT 0
        CHECK (admin_reup_used_usd_micros >= 0),
    ADD COLUMN IF NOT EXISTS compute_spent_usd_micros BIGINT NOT NULL DEFAULT 0
        CHECK (compute_spent_usd_micros >= 0),
    ADD COLUMN IF NOT EXISTS compute_activated_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS compute_depleted_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT now();

-- status CHECK: added NOT VALID on purpose.
-- A NOT VALID constraint still enforces every new INSERT/UPDATE, but it does
-- not scan (and therefore cannot fail on) pre-existing legacy rows whose status
-- predates this list. The guarded block below validates it only when the live
-- table is already clean, so a replay never bricks on an unexpected old value.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conrelid = 'public.grant_applications'::regclass
          AND conname = 'grant_applications_status_check'
    ) THEN
        ALTER TABLE public.grant_applications
            ADD CONSTRAINT grant_applications_status_check
            CHECK (status IN (
                'reviewing',
                'needs_info',
                'needs_review',
                'rejected',
                'cancelled',
                'awaiting_wallet',
                'payment_requested',
                'paid',
                'active',
                'depleted',
                'completed'
            )) NOT VALID;
    END IF;
END $$;

DO $$
DECLARE
    offender RECORD;
BEGIN
    SELECT status, count(*) AS rows
    INTO offender
    FROM public.grant_applications
    WHERE status IS NULL
       OR status NOT IN (
            'reviewing',
            'needs_info',
            'needs_review',
            'rejected',
            'cancelled',
            'awaiting_wallet',
            'payment_requested',
            'paid',
            'active',
            'depleted',
            'completed'
       )
    GROUP BY status
    ORDER BY count(*) DESC
    LIMIT 1;

    IF offender IS NULL THEN
        ALTER TABLE public.grant_applications
            VALIDATE CONSTRAINT grant_applications_status_check;
    ELSE
        RAISE WARNING
            'grant_applications_status_check left NOT VALID: legacy status % (%) must be migrated before VALIDATE CONSTRAINT',
            coalesce(offender.status, '<NULL>'),
            offender.rows;
    END IF;
END $$;

-- ============================================================
-- 8. public.compute_reup_requests — auto/admin reup escalation rows
-- ============================================================

CREATE TABLE IF NOT EXISTS public.compute_reup_requests (
    id BIGSERIAL PRIMARY KEY,
    guild_id BIGINT NOT NULL REFERENCES public.server_config(guild_id),
    grant_id BIGINT NOT NULL REFERENCES public.grant_applications(id),
    thread_id BIGINT NOT NULL,
    request_message_id BIGINT NOT NULL,
    requested_by BIGINT NOT NULL,
    gpu_type TEXT NOT NULL,
    requested_hours NUMERIC NOT NULL CHECK (requested_hours > 0),
    computed_usd_micros BIGINT NOT NULL CHECK (computed_usd_micros > 0),
    evidence_message_id BIGINT,
    state TEXT NOT NULL CHECK (state IN ('pending_admin', 'approved_auto', 'approved_admin', 'rejected')),
    escalation_reason TEXT,
    decided_by BIGINT,
    decided_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (guild_id, request_message_id)
);

-- Evidence replay guard: one evidence message can fund at most one approval.
CREATE UNIQUE INDEX IF NOT EXISTS uq_compute_reup_evidence_once
    ON public.compute_reup_requests (guild_id, evidence_message_id)
    WHERE evidence_message_id IS NOT NULL
      AND state IN ('approved_auto', 'approved_admin');

CREATE INDEX IF NOT EXISTS idx_compute_reup_requests_guild_state
    ON public.compute_reup_requests (guild_id, state, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_compute_reup_requests_grant
    ON public.compute_reup_requests (grant_id, created_at DESC);

ALTER TABLE public.compute_reup_requests ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON public.compute_reup_requests FROM anon, authenticated;
REVOKE ALL ON SEQUENCE public.compute_reup_requests_id_seq FROM anon, authenticated;
GRANT ALL ON public.compute_reup_requests TO service_role;
GRANT ALL ON SEQUENCE public.compute_reup_requests_id_seq TO service_role;

DROP POLICY IF EXISTS compute_reup_requests_service_role ON public.compute_reup_requests;
CREATE POLICY compute_reup_requests_service_role
    ON public.compute_reup_requests
    FOR ALL
    TO service_role
    USING (true)
    WITH CHECK (true);

-- ============================================================
-- 9. public.compute_sessions — one metered sandbox session
-- ============================================================
-- Created BEFORE compute_ledger: the ledger holds an FK to this table.

CREATE TABLE IF NOT EXISTS public.compute_sessions (
    id BIGSERIAL PRIMARY KEY,
    session_uuid UUID NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    guild_id BIGINT NOT NULL REFERENCES public.server_config(guild_id),
    grant_id BIGINT NOT NULL REFERENCES public.grant_applications(id),
    discord_user_id BIGINT NOT NULL,
    modal_sandbox_id TEXT UNIQUE,
    modal_sandbox_name TEXT NOT NULL,
    gpu_type TEXT NOT NULL,
    image_name TEXT NOT NULL,
    is_rescue BOOLEAN NOT NULL DEFAULT FALSE,
    rate_usd_micros_per_sec BIGINT NOT NULL CHECK (rate_usd_micros_per_sec >= 0),
    reserved_usd_micros BIGINT NOT NULL DEFAULT 0 CHECK (reserved_usd_micros >= 0),
    funded_timeout_seconds INT NOT NULL
        CHECK (funded_timeout_seconds > 0 AND funded_timeout_seconds <= 86400),
    provisioning_lease_until TIMESTAMPTZ NOT NULL,
    ssh_host TEXT,
    ssh_port INT,
    ssh_pubkey_fingerprint TEXT,
    host_key_fingerprint TEXT,
    state TEXT NOT NULL CHECK (state IN ('provisioning', 'running', 'stopping', 'terminated', 'failed')),
    started_at TIMESTAMPTZ,
    ended_at TIMESTAMPTZ,
    hard_deadline_at TIMESTAMPTZ,
    last_metered_at TIMESTAMPTZ,
    billed_usd_micros BIGINT NOT NULL DEFAULT 0 CHECK (billed_usd_micros >= 0),
    warned_3h_at TIMESTAMPTZ,
    warned_1h_at TIMESTAMPTZ,
    warned_23h_at TIMESTAMPTZ,
    idle_since_at TIMESTAMPTZ,
    warned_idle_at TIMESTAMPTZ,
    termination_reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- One live machine per artist per guild.
CREATE UNIQUE INDEX IF NOT EXISTS uq_compute_sessions_one_active_per_user
    ON public.compute_sessions (guild_id, discord_user_id)
    WHERE state IN ('provisioning', 'running', 'stopping');

CREATE INDEX IF NOT EXISTS idx_compute_sessions_guild_state
    ON public.compute_sessions (guild_id, state, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_compute_sessions_grant
    ON public.compute_sessions (grant_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_compute_sessions_lease
    ON public.compute_sessions (provisioning_lease_until)
    WHERE state = 'provisioning';

ALTER TABLE public.compute_sessions ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON public.compute_sessions FROM anon, authenticated;
REVOKE ALL ON SEQUENCE public.compute_sessions_id_seq FROM anon, authenticated;
GRANT ALL ON public.compute_sessions TO service_role;
GRANT ALL ON SEQUENCE public.compute_sessions_id_seq TO service_role;

DROP POLICY IF EXISTS compute_sessions_service_role ON public.compute_sessions;
CREATE POLICY compute_sessions_service_role
    ON public.compute_sessions
    FOR ALL
    TO service_role
    USING (true)
    WITH CHECK (true);

-- ============================================================
-- 10. public.compute_ledger — append-only money movement
-- ============================================================

CREATE TABLE IF NOT EXISTS public.compute_ledger (
    id BIGSERIAL PRIMARY KEY,
    guild_id BIGINT NOT NULL REFERENCES public.server_config(guild_id),
    grant_id BIGINT REFERENCES public.grant_applications(id),
    discord_user_id BIGINT,
    session_id BIGINT REFERENCES public.compute_sessions(id),
    reup_request_id BIGINT REFERENCES public.compute_reup_requests(id),
    entry_type TEXT NOT NULL CHECK (entry_type IN (
        'treasury_credit',
        'initial_grant',
        'auto_reup',
        'admin_reup',
        'session_debit',
        'reconciliation_adj',
        'org_overhead',
        'admin_adjustment',
        'refund'
    )),
    amount_usd_micros BIGINT NOT NULL CHECK (amount_usd_micros <> 0),
    idempotency_key TEXT NOT NULL,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (entry_type, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_compute_ledger_guild_created
    ON public.compute_ledger (guild_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_compute_ledger_guild_entry_type
    ON public.compute_ledger (guild_id, entry_type, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_compute_ledger_session
    ON public.compute_ledger (session_id)
    WHERE session_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_compute_ledger_grant
    ON public.compute_ledger (grant_id)
    WHERE grant_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_compute_ledger_reup_request
    ON public.compute_ledger (reup_request_id)
    WHERE reup_request_id IS NOT NULL;

-- Append-only: corrections are new reconciliation_adj rows, never edits.
CREATE OR REPLACE FUNCTION public.compute_ledger_append_only()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'compute_ledger is append-only: % is not permitted', TG_OP;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_compute_ledger_append_only ON public.compute_ledger;
CREATE TRIGGER trg_compute_ledger_append_only
    BEFORE UPDATE OR DELETE ON public.compute_ledger
    FOR EACH ROW EXECUTE FUNCTION public.compute_ledger_append_only();

ALTER TABLE public.compute_ledger ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON public.compute_ledger FROM anon, authenticated;
REVOKE ALL ON SEQUENCE public.compute_ledger_id_seq FROM anon, authenticated;
GRANT ALL ON public.compute_ledger TO service_role;
GRANT ALL ON SEQUENCE public.compute_ledger_id_seq TO service_role;

DROP POLICY IF EXISTS compute_ledger_service_role ON public.compute_ledger;
CREATE POLICY compute_ledger_service_role
    ON public.compute_ledger
    FOR ALL
    TO service_role
    USING (true)
    WITH CHECK (true);

-- ============================================================
-- 11. Attach repo-standard triggers to every new guild-scoped table
-- ============================================================
-- Same naming convention as 20260320170000_db_backed_server_settings.sql,
-- which sweeps every public table carrying guild_id. These tables are created
-- after that sweep, so they are wired up explicitly here.

DROP TRIGGER IF EXISTS trg_enforce_writable_server_grant_delivery_updates ON public.grant_delivery_updates;
CREATE TRIGGER trg_enforce_writable_server_grant_delivery_updates
    BEFORE INSERT OR UPDATE ON public.grant_delivery_updates
    FOR EACH ROW EXECUTE FUNCTION public.enforce_writable_server_guild();

DROP TRIGGER IF EXISTS trg_enforce_writable_server_compute_pool_state ON public.compute_pool_state;
CREATE TRIGGER trg_enforce_writable_server_compute_pool_state
    BEFORE INSERT OR UPDATE ON public.compute_pool_state
    FOR EACH ROW EXECUTE FUNCTION public.enforce_writable_server_guild();

DROP TRIGGER IF EXISTS trg_enforce_writable_server_compute_accounts ON public.compute_accounts;
CREATE TRIGGER trg_enforce_writable_server_compute_accounts
    BEFORE INSERT OR UPDATE ON public.compute_accounts
    FOR EACH ROW EXECUTE FUNCTION public.enforce_writable_server_guild();

DROP TRIGGER IF EXISTS trg_enforce_writable_server_compute_reup_requests ON public.compute_reup_requests;
CREATE TRIGGER trg_enforce_writable_server_compute_reup_requests
    BEFORE INSERT OR UPDATE ON public.compute_reup_requests
    FOR EACH ROW EXECUTE FUNCTION public.enforce_writable_server_guild();

DROP TRIGGER IF EXISTS trg_enforce_writable_server_compute_sessions ON public.compute_sessions;
CREATE TRIGGER trg_enforce_writable_server_compute_sessions
    BEFORE INSERT OR UPDATE ON public.compute_sessions
    FOR EACH ROW EXECUTE FUNCTION public.enforce_writable_server_guild();

DROP TRIGGER IF EXISTS trg_enforce_writable_server_compute_ledger ON public.compute_ledger;
CREATE TRIGGER trg_enforce_writable_server_compute_ledger
    BEFORE INSERT OR UPDATE ON public.compute_ledger
    FOR EACH ROW EXECUTE FUNCTION public.enforce_writable_server_guild();

-- updated_at maintenance (only on tables that actually carry updated_at;
-- compute_reup_requests uses decided_at and compute_ledger is append-only).

DROP TRIGGER IF EXISTS trg_compute_pool_state_updated_at ON public.compute_pool_state;
CREATE TRIGGER trg_compute_pool_state_updated_at
    BEFORE UPDATE ON public.compute_pool_state
    FOR EACH ROW EXECUTE FUNCTION public.set_compute_updated_at();

DROP TRIGGER IF EXISTS trg_compute_accounts_updated_at ON public.compute_accounts;
CREATE TRIGGER trg_compute_accounts_updated_at
    BEFORE UPDATE ON public.compute_accounts
    FOR EACH ROW EXECUTE FUNCTION public.set_compute_updated_at();

DROP TRIGGER IF EXISTS trg_compute_sessions_updated_at ON public.compute_sessions;
CREATE TRIGGER trg_compute_sessions_updated_at
    BEFORE UPDATE ON public.compute_sessions
    FOR EACH ROW EXECUTE FUNCTION public.set_compute_updated_at();
