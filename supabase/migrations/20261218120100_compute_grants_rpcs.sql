-- ============================================================================
-- 20261218120100_compute_grants_rpcs.sql
--
-- ArtCompute Modal Compute Grants — Wave 1 RPC layer.
--
-- Depends on 20261218120000_compute_grants_schema.sql (tables, columns,
-- indexes and the `app.compute_settlement_bypass` escape hatch inside
-- enforce_writable_server_guild()).
--
-- Every function below is SECURITY DEFINER with `SET search_path = public,
-- pg_temp`, and is revoked from PUBLIC / anon / authenticated and granted
-- only to service_role. The bot (brain-of-bndc) is the sole caller.
--
-- LOCK ORDERING (global, deadlock-safe — every function takes locks in this
-- relative order and never in reverse):
--
--     compute_pool_state -> compute_accounts -> grant_applications -> compute_sessions
--
-- The trusted settlement RPCs raise `app.compute_settlement_bypass` at RUNTIME
-- instead of via a function-level `SET` clause. Supabase Cloud's migration role
-- is not a raw Postgres superuser, and creating a function that carries
-- `SET app.compute_settlement_bypass = 'on'` then fails with SQLSTATE 42501
-- (permission denied to set parameter). Every writing RPC is therefore a thin
-- save/restore wrapper around a `public._*_impl()` body helper: the wrapper
-- raises the GUC, calls the helper, and restores the caller's EXACT prior value
-- on EVERY exit path -- normal return, early return and error -- so the bypass
-- can never leak into a later statement of the surrounding transaction (see
-- enforce_writable_server_guild()). meter_compute_session() and
-- finalize_compute_session() write nothing of their own: they delegate every
-- write to _settle_session_to(), whose wrapper owns their bypass for them.
--
-- MONEY UNITS: every *_usd_micros value is micro-USD (1e-6 USD) as BIGINT.
-- Rates are micro-USD per second.
-- ============================================================================


-- ============================================================================
-- approve_initial_modal_grant
--
-- Flips an existing grant application into a funded modal_compute grant and
-- records the one-time `initial_grant` ledger credit. Serializes on the
-- guild's compute_pool_state row (lock order: compute_pool_state ->
-- grant_applications) and refuses the credit unless the unallocated pool
-- actually covers it. Idempotent: an initial credit that already exists is
-- reported back untouched, whatever the grant's current status is.
-- ============================================================================
CREATE OR REPLACE FUNCTION public.approve_initial_modal_grant(
    p_guild_id BIGINT,
    p_thread_id BIGINT,
    p_gpu_type TEXT,
    p_hours NUMERIC,
    p_credit_usd_micros BIGINT,
    p_actor_id BIGINT
) RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_cfg            public.server_config%ROWTYPE;
    v_pool           public.compute_pool_state%ROWTYPE;
    v_grant          public.grant_applications%ROWTYPE;
    v_now            TIMESTAMPTZ := now();
    v_volume_name    TEXT;
    v_allocated      BIGINT;
    v_unallocated    BIGINT;
BEGIN
    IF p_guild_id IS NULL OR p_guild_id <= 0 OR p_thread_id IS NULL THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'invalid_arguments');
    END IF;

    SELECT * INTO v_cfg FROM public.server_config WHERE guild_id = p_guild_id;
    IF NOT FOUND THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'guild_not_configured');
    END IF;
    IF v_cfg.enabled IS DISTINCT FROM TRUE OR v_cfg.write_enabled IS DISTINCT FROM TRUE THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'guild_not_writable');
    END IF;

    -- ------------------------------------------------------------------
    -- Lock 1/2: compute_pool_state. Every credit issuer (this RPC,
    -- submit_compute_reup, resolve_admin_reup) serializes here, so the
    -- unallocated-pool equation below can never be raced.
    -- ------------------------------------------------------------------
    SELECT * INTO v_pool
      FROM public.compute_pool_state
     WHERE guild_id = p_guild_id
       FOR UPDATE;
    IF NOT FOUND THEN
        INSERT INTO public.compute_pool_state (guild_id)
        VALUES (p_guild_id)
        ON CONFLICT (guild_id) DO NOTHING;
        SELECT * INTO v_pool
          FROM public.compute_pool_state
         WHERE guild_id = p_guild_id
           FOR UPDATE;
    END IF;

    -- Lock 2/2: grant_applications
    SELECT * INTO v_grant
      FROM public.grant_applications
     WHERE guild_id = p_guild_id
       AND thread_id = p_thread_id
       FOR UPDATE;
    IF NOT FOUND THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'grant_not_found');
    END IF;

    v_volume_name := 'artcompute-g' || p_guild_id || '-u' || v_grant.applicant_id;

    -- Idempotency (finding #9): an initial credit that already exists is
    -- IMMUTABLE, whatever the grant's current status happens to be. Replaying
    -- an approval of a `depleted`/`completed` grant must never re-fund it nor
    -- overwrite the credit the surviving `initial_grant` ledger row records.
    IF v_grant.initial_credit_usd_micros IS NOT NULL THEN
        RETURN jsonb_build_object(
            'ok', TRUE,
            'error', NULL::TEXT,
            'grant_id', v_grant.id,
            'status', v_grant.status,
            'initial_credit_usd_micros', v_grant.initial_credit_usd_micros,
            'modal_volume_name', v_volume_name,
            'already_active', TRUE
        );
    END IF;

    IF p_hours IS NULL OR p_hours <= 0 THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'invalid_hours');
    END IF;
    IF p_credit_usd_micros IS NULL OR p_credit_usd_micros <= 0 THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'invalid_credit');
    END IF;
    IF p_gpu_type IS NULL OR btrim(p_gpu_type) = '' THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'invalid_gpu_type');
    END IF;

    -- ------------------------------------------------------------------
    -- Solvency (finding #3): the SAME equation public_pool_view publishes
    -- must hold before any credit is issued.
    --     unallocated = treasury_funded
    --                   - sum(credits already allocated to modal grants)
    --                   - org_overhead
    -- An unfunded pool (treasury_funded = 0) therefore REJECTS instead of
    -- silently disabling the check. The pending credit is not yet part of
    -- the sum, because this grant's initial_credit is still NULL here.
    -- ------------------------------------------------------------------
    SELECT COALESCE(SUM(COALESCE(ga.initial_credit_usd_micros, 0)
                      + COALESCE(ga.auto_reup_used_usd_micros, 0)
                      + COALESCE(ga.admin_reup_used_usd_micros, 0)), 0)
      INTO v_allocated
      FROM public.grant_applications ga
     WHERE ga.guild_id = p_guild_id
       AND ga.grant_mode = 'modal_compute';

    v_unallocated := COALESCE(v_pool.treasury_funded_usd_micros, 0)
                     - v_allocated
                     - COALESCE(v_pool.org_overhead_usd_micros, 0);

    IF v_unallocated < p_credit_usd_micros THEN
        RETURN jsonb_build_object(
            'ok', FALSE, 'error', 'pool_insufficient_funds',
            'treasury_funded_usd_micros', COALESCE(v_pool.treasury_funded_usd_micros, 0),
            'allocated_usd_micros', v_allocated,
            'org_overhead_usd_micros', COALESCE(v_pool.org_overhead_usd_micros, 0),
            'unallocated_usd_micros', v_unallocated,
            'requested_credit_usd_micros', p_credit_usd_micros);
    END IF;

    UPDATE public.grant_applications
       SET grant_mode                = 'modal_compute',
           status                    = 'active',
           gpu_type                  = p_gpu_type,
           recommended_hours         = p_hours,
           initial_credit_usd_micros = p_credit_usd_micros,
           compute_activated_at      = COALESCE(compute_activated_at, v_now),
           compute_depleted_at       = NULL,
           approved_at               = COALESCE(approved_at, v_now),
           updated_at                = v_now
     WHERE id = v_grant.id;

    -- Append-only audit credit; keyed on the grant so replays are inert.
    INSERT INTO public.compute_ledger (
        guild_id, grant_id, discord_user_id, entry_type,
        amount_usd_micros, idempotency_key, metadata
    ) VALUES (
        p_guild_id, v_grant.id, v_grant.applicant_id, 'initial_grant',
        p_credit_usd_micros, 'grant:' || v_grant.id,
        jsonb_build_object(
            'approved_by', p_actor_id,
            'gpu_type', p_gpu_type,
            'hours', p_hours
        )
    )
    ON CONFLICT (entry_type, idempotency_key) DO NOTHING;

    RETURN jsonb_build_object(
        'ok', TRUE,
        'error', NULL::TEXT,
        'grant_id', v_grant.id,
        'status', 'active',
        'initial_credit_usd_micros', p_credit_usd_micros,
        'modal_volume_name', v_volume_name,
        'already_active', FALSE
    );
END;
$$;


-- ============================================================================
-- reserve_compute_session
--
-- Reserves compute for one user. Serializes on compute_pool_state so the
-- rolling-24h cap and the pool solvency check are race-free, upserts the
-- per-user volume account, then writes a `provisioning` session row.
--
-- Funding (paid lane — findings #3, #4, #10):
--   reserved = LEAST(grant_balance, daily_headroom, 86400 * rate,
--                    remaining treasury cash), and at least 60s of runtime
--              must be funded or the reservation is refused.
--   rescue   : reserved = 0 (artist rate 0); consumes the rescue window budget
--
-- `daily_headroom` counts rolling-24h NET debits plus the UNBILLED part of
-- live reservations (see _settle_session_to), so metered spend is counted
-- exactly once. funded_timeout_seconds is always clamped into [60, 86400].
-- ============================================================================
CREATE OR REPLACE FUNCTION public.reserve_compute_session(
    p_guild_id BIGINT,
    p_grant_id BIGINT,
    p_discord_user_id BIGINT,
    p_gpu_type TEXT,
    p_image_name TEXT,
    p_rate_usd_micros_per_sec BIGINT,
    p_is_rescue BOOLEAN DEFAULT FALSE,
    p_lease_seconds INT DEFAULT 420
) RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_cfg           public.server_config%ROWTYPE;
    v_pool          public.compute_pool_state%ROWTYPE;
    v_account       public.compute_accounts%ROWTYPE;
    v_grant         public.grant_applications%ROWTYPE;
    v_now           TIMESTAMPTZ := now();
    v_is_rescue     BOOLEAN := COALESCE(p_is_rescue, FALSE);
    v_rate          BIGINT;
    v_volume_name   TEXT;
    v_session_uuid  UUID;
    v_session_id    BIGINT;
    v_sandbox_name  TEXT;
    v_grant_balance BIGINT;
    v_daily_cap     BIGINT;
    v_spent_24h     BIGINT;
    v_headroom      BIGINT;
    v_pool_avail    BIGINT;
    v_reservable    BIGINT;
    v_cash_spent    BIGINT;
    v_funded_secs   BIGINT;
    v_reserved      BIGINT := 0;
    v_timeout       INTEGER := 60;
    v_rescue_used   INTEGER;
    v_rescue_min    INTEGER;
    v_rescue_max    INTEGER;
    v_lease_secs    INTEGER;
BEGIN
    IF p_guild_id IS NULL OR p_guild_id <= 0
       OR p_grant_id IS NULL OR p_discord_user_id IS NULL THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'invalid_arguments');
    END IF;
    IF p_gpu_type IS NULL OR btrim(p_gpu_type) = ''
       OR p_image_name IS NULL OR btrim(p_image_name) = '' THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'invalid_spec');
    END IF;

    -- ------------------------------------------------------------------
    -- Rescue lane integrity (finding #7). The GPU/image is taken from the
    -- supplied spec while the billing lane is chosen by p_is_rescue, so the
    -- two must agree: a rescue reservation is ALWAYS the zero-rate
    -- RESCUE_CPU lane, and a paid reservation may never masquerade as one.
    -- ------------------------------------------------------------------
    IF v_is_rescue THEN
        IF p_gpu_type IS DISTINCT FROM 'RESCUE_CPU'
           OR p_rate_usd_micros_per_sec IS DISTINCT FROM 0 THEN
            RETURN jsonb_build_object('ok', FALSE, 'error', 'invalid_rescue_gpu_type',
                                      'gpu_type', p_gpu_type,
                                      'rate_usd_micros_per_sec', p_rate_usd_micros_per_sec,
                                      'is_rescue', TRUE);
        END IF;
    ELSIF p_gpu_type = 'RESCUE_CPU' THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'invalid_rescue_gpu_type',
                                  'gpu_type', p_gpu_type,
                                  'is_rescue', FALSE);
    END IF;

    SELECT * INTO v_cfg FROM public.server_config WHERE guild_id = p_guild_id;
    IF NOT FOUND THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'guild_not_configured');
    END IF;
    IF v_cfg.enabled IS DISTINCT FROM TRUE OR v_cfg.write_enabled IS DISTINCT FROM TRUE THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'guild_not_writable');
    END IF;

    -- ------------------------------------------------------------------
    -- Lock 1/4: compute_pool_state (create the default row when absent).
    -- ------------------------------------------------------------------
    SELECT * INTO v_pool
      FROM public.compute_pool_state
     WHERE guild_id = p_guild_id
       FOR UPDATE;
    IF NOT FOUND THEN
        INSERT INTO public.compute_pool_state (guild_id)
        VALUES (p_guild_id)
        ON CONFLICT (guild_id) DO NOTHING;
        SELECT * INTO v_pool
          FROM public.compute_pool_state
         WHERE guild_id = p_guild_id
           FOR UPDATE;
    END IF;

    -- ------------------------------------------------------------------
    -- Lock 2/4: compute_accounts (upsert the canonical volume name).
    -- ------------------------------------------------------------------
    v_volume_name := 'artcompute-g' || p_guild_id || '-u' || p_discord_user_id;

    SELECT * INTO v_account
      FROM public.compute_accounts
     WHERE guild_id = p_guild_id
       AND discord_user_id = p_discord_user_id
       FOR UPDATE;

    IF NOT FOUND THEN
        INSERT INTO public.compute_accounts (
            guild_id, discord_user_id, modal_volume_name, volume_last_used_at, updated_at
        ) VALUES (
            p_guild_id, p_discord_user_id, v_volume_name, v_now, v_now
        )
        ON CONFLICT (guild_id, discord_user_id) DO UPDATE
            SET modal_volume_name  = EXCLUDED.modal_volume_name,
                volume_last_used_at = EXCLUDED.volume_last_used_at,
                updated_at          = v_now
        RETURNING * INTO v_account;
    ELSE
        UPDATE public.compute_accounts
           SET modal_volume_name   = v_volume_name,
               volume_last_used_at = v_now,
               updated_at          = v_now
         WHERE guild_id = p_guild_id
           AND discord_user_id = p_discord_user_id
         RETURNING * INTO v_account;
    END IF;

    -- ------------------------------------------------------------------
    -- Lock 3/4: grant_applications
    -- ------------------------------------------------------------------
    SELECT * INTO v_grant
      FROM public.grant_applications
     WHERE id = p_grant_id
       FOR UPDATE;
    IF NOT FOUND THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'grant_not_found');
    END IF;
    IF v_grant.guild_id IS DISTINCT FROM p_guild_id THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'grant_guild_mismatch');
    END IF;
    IF v_grant.grant_mode IS DISTINCT FROM 'modal_compute' THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'grant_not_modal_compute');
    END IF;
    IF v_grant.status NOT IN ('active', 'depleted') THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'grant_not_active',
                                  'status', v_grant.status);
    END IF;
    IF v_grant.applicant_id IS DISTINCT FROM p_discord_user_id THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'owner_mismatch');
    END IF;

    IF v_account.banned_at IS NOT NULL THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'account_banned',
                                  'banned_at', v_account.banned_at,
                                  'ban_reason', v_account.ban_reason);
    END IF;
    IF v_account.volume_deletion_lease_until IS NOT NULL
       AND v_account.volume_deletion_lease_until > v_now THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'volume_deletion_lease_active',
                                  'volume_deletion_lease_until',
                                  v_account.volume_deletion_lease_until);
    END IF;

    -- One live machine per (guild, user). The partial unique index
    -- uq_compute_sessions_one_active_per_user is the real guard; this is the
    -- friendly pre-check and the INSERT below catches the race.
    IF EXISTS (
        SELECT 1
          FROM public.compute_sessions
         WHERE guild_id = p_guild_id
           AND discord_user_id = p_discord_user_id
           AND state IN ('provisioning', 'running', 'stopping')
    ) THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'active_session_exists');
    END IF;

    v_grant_balance := COALESCE(v_grant.initial_credit_usd_micros, 0)
                     + COALESCE(v_grant.auto_reup_used_usd_micros, 0)
                     + COALESCE(v_grant.admin_reup_used_usd_micros, 0)
                     - COALESCE(v_grant.compute_spent_usd_micros, 0);

    v_lease_secs := GREATEST(30, COALESCE(p_lease_seconds, 420));

    IF v_is_rescue THEN
        -- ----------------------------------------------------------------
        -- Rescue lane: artist rate is 0; the budget is minutes, not dollars.
        -- ----------------------------------------------------------------
        v_rate := 0;
        v_rescue_min := GREATEST(1, COALESCE(v_cfg.compute_rescue_minutes, 30));
        v_rescue_max := GREATEST(v_rescue_min,
                                 COALESCE(v_cfg.compute_rescue_max_minutes_per_window, 90));

        IF v_account.rescue_window_reset_at IS NULL
           OR v_account.rescue_window_reset_at <= v_now - INTERVAL '24 hours' THEN
            v_rescue_used := 0;
        ELSE
            v_rescue_used := COALESCE(v_account.rescue_minutes_used, 0);
        END IF;

        IF v_rescue_used + v_rescue_min > v_rescue_max THEN
            RETURN jsonb_build_object(
                'ok', FALSE, 'error', 'rescue_window_exceeded',
                'rescue_minutes_used', v_rescue_used,
                'rescue_minutes_remaining', GREATEST(0, v_rescue_max - v_rescue_used));
        END IF;

        UPDATE public.compute_accounts
           SET rescue_minutes_used    = v_rescue_used + v_rescue_min,
               rescue_window_reset_at = v_now,
               updated_at             = v_now
         WHERE guild_id = p_guild_id
           AND discord_user_id = p_discord_user_id
         RETURNING * INTO v_account;

        v_reserved := 0;
        v_timeout  := LEAST(86400, GREATEST(60, v_rescue_min * 60));
    ELSE
        -- ----------------------------------------------------------------
        -- Paid lane.
        -- ----------------------------------------------------------------
        IF p_rate_usd_micros_per_sec IS NULL OR p_rate_usd_micros_per_sec <= 0 THEN
            RETURN jsonb_build_object('ok', FALSE, 'error', 'invalid_rate');
        END IF;
        v_rate := p_rate_usd_micros_per_sec;

        IF v_grant_balance <= 0 THEN
            RETURN jsonb_build_object('ok', FALSE, 'error', 'insufficient_balance',
                                      'grant_balance_usd_micros', v_grant_balance);
        END IF;

        v_daily_cap := COALESCE(v_cfg.compute_daily_usd_cap_micros, 500000000);

        -- Rolling 24h NET debits (finding #4). `session_debit` rows store the
        -- positive delta of metered spend and `reconciliation_adj` rows store a
        -- positive refund handed back, so net = debits - refunds, floored at 0.
        SELECT GREATEST(0, COALESCE(SUM(
                   CASE WHEN l.entry_type = 'reconciliation_adj'
                        THEN -l.amount_usd_micros
                        ELSE l.amount_usd_micros
                   END), 0))
          INTO v_spent_24h
          FROM public.compute_ledger l
         WHERE l.guild_id = p_guild_id
           AND l.entry_type IN ('session_debit', 'reconciliation_adj')
           AND l.created_at > v_now - INTERVAL '24 hours';

        -- `active_reserved_usd_micros` holds ONLY the unbilled remainder of
        -- live reservations (see _settle_session_to), so net debits plus
        -- reservations can never count the same metered dollars twice.
        v_headroom := GREATEST(0,
            v_daily_cap
            - v_spent_24h
            - COALESCE(v_pool.active_reserved_usd_micros, 0));

        IF v_headroom <= 0 THEN
            RETURN jsonb_build_object('ok', FALSE, 'error', 'daily_cap_exceeded',
                                      'daily_cap_usd_micros', v_daily_cap,
                                      'spent_24h_usd_micros', v_spent_24h);
        END IF;

        -- Cash solvency (finding #3): finished spend is NEVER re-spendable.
        -- Remaining cash = treasury_funded - net cash spent - still reserved.
        SELECT GREATEST(0, COALESCE(SUM(
                   CASE WHEN l.entry_type = 'reconciliation_adj'
                        THEN -l.amount_usd_micros
                        ELSE l.amount_usd_micros
                   END), 0))
          INTO v_cash_spent
          FROM public.compute_ledger l
         WHERE l.guild_id = p_guild_id
           AND l.entry_type IN ('session_debit', 'reconciliation_adj', 'org_overhead');

        v_pool_avail := COALESCE(v_pool.treasury_funded_usd_micros, 0)
                        - v_cash_spent
                        - COALESCE(v_pool.active_reserved_usd_micros, 0);

        v_reservable := LEAST(
            v_grant_balance,
            v_headroom,
            86400::BIGINT * v_rate,
            GREATEST(0, v_pool_avail)
        );

        -- Minimum funded runtime (finding #10, mirrors catalog.py's 60s floor).
        -- An unfunded pool (treasury_funded = 0) lands here and is rejected
        -- instead of silently disabling the solvency check.
        v_funded_secs := v_reservable / v_rate;
        IF v_funded_secs < 60 THEN
            RETURN jsonb_build_object(
                'ok', FALSE,
                'error', CASE WHEN v_pool_avail <= 0
                              THEN 'pool_insufficient_funds'
                              ELSE 'insufficient_balance' END,
                'grant_balance_usd_micros', v_grant_balance,
                'reservable_usd_micros', v_reservable,
                'treasury_funded_usd_micros', COALESCE(v_pool.treasury_funded_usd_micros, 0),
                'cash_spent_usd_micros', v_cash_spent,
                'active_reserved_usd_micros', COALESCE(v_pool.active_reserved_usd_micros, 0),
                'pool_available_usd_micros', v_pool_avail);
        END IF;

        v_timeout := v_funded_secs::INTEGER;
        IF v_timeout > 86400 THEN
            v_timeout := 86400;
        END IF;

        -- Re-derive the reservation from the whole-second timeout so that
        -- billed_usd_micros can never exceed reserved_usd_micros, then assert
        -- the cash floor for the reservation actually being taken.
        v_reserved := v_timeout::BIGINT * v_rate;
        IF v_reserved > v_pool_avail THEN
            RETURN jsonb_build_object(
                'ok', FALSE, 'error', 'pool_insufficient_funds',
                'treasury_funded_usd_micros', COALESCE(v_pool.treasury_funded_usd_micros, 0),
                'cash_spent_usd_micros', v_cash_spent,
                'active_reserved_usd_micros', COALESCE(v_pool.active_reserved_usd_micros, 0),
                'pool_available_usd_micros', v_pool_avail,
                'requested_reserved_usd_micros', v_reserved);
        END IF;
    END IF;

    -- ------------------------------------------------------------------
    -- Insert the session (Lock 4/4 is implicit: brand new row).
    -- ------------------------------------------------------------------
    v_session_uuid := gen_random_uuid();
    -- Finding #2: Modal/Python cap sandbox names at 63 chars. A canonical UUID
    -- has 32 hex digits, so `ac-<32 hex>` is 35 chars and globally unique.
    v_sandbox_name := 'ac-' || replace(v_session_uuid::text, '-', '');

    BEGIN
        INSERT INTO public.compute_sessions (
            session_uuid, guild_id, grant_id, discord_user_id, modal_sandbox_name,
            gpu_type, image_name, is_rescue, rate_usd_micros_per_sec,
            reserved_usd_micros, funded_timeout_seconds, provisioning_lease_until,
            state, created_at, updated_at
        ) VALUES (
            v_session_uuid, p_guild_id, p_grant_id, p_discord_user_id, v_sandbox_name,
            p_gpu_type, p_image_name, v_is_rescue, v_rate,
            v_reserved, v_timeout, v_now + make_interval(secs => v_lease_secs),
            'provisioning', v_now, v_now
        )
        RETURNING id INTO v_session_id;
    EXCEPTION WHEN unique_violation THEN
        -- uq_compute_sessions_one_active_per_user lost the race (or
        -- modal_sandbox_name collided — both mean "try again later").
        RETURN jsonb_build_object('ok', FALSE, 'error', 'active_session_exists');
    END;

    UPDATE public.compute_pool_state
       SET active_reserved_usd_micros = COALESCE(active_reserved_usd_micros, 0) + v_reserved,
           updated_at = v_now
     WHERE guild_id = p_guild_id;

    RETURN jsonb_build_object(
        'ok', TRUE,
        'error', NULL::TEXT,
        'session_id', v_session_id,
        'session_uuid', v_session_uuid,
        'modal_sandbox_name', v_sandbox_name,
        'modal_volume_name', v_volume_name,
        'funded_timeout_seconds', v_timeout,
        'reserved_usd_micros', v_reserved,
        'grant_balance_usd_micros', v_grant_balance,
        'ssh_public_key', v_account.ssh_public_key
    );
END;
$$;


-- ============================================================================
-- bind_compute_sandbox
--
-- Records the Modal sandbox id immediately after Sandbox.create(), BEFORE the
-- readiness wait, so a crashed provisioner can still find the sandbox.
-- ============================================================================
CREATE OR REPLACE FUNCTION public.bind_compute_sandbox(
    p_session_id BIGINT,
    p_modal_sandbox_id TEXT
) RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_session public.compute_sessions%ROWTYPE;
    v_now     TIMESTAMPTZ := now();
BEGIN
    IF p_session_id IS NULL OR p_modal_sandbox_id IS NULL
       OR btrim(p_modal_sandbox_id) = '' THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'invalid_arguments');
    END IF;

    SELECT * INTO v_session
      FROM public.compute_sessions
     WHERE id = p_session_id
       FOR UPDATE;
    IF NOT FOUND THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'session_not_found');
    END IF;

    IF v_session.modal_sandbox_id = p_modal_sandbox_id THEN
        RETURN jsonb_build_object(
            'ok', TRUE, 'error', NULL::TEXT,
            'session_id', v_session.id,
            'modal_sandbox_id', v_session.modal_sandbox_id,
            'state', v_session.state);
    END IF;

    IF v_session.modal_sandbox_id IS NOT NULL THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'sandbox_already_bound',
                                  'modal_sandbox_id', v_session.modal_sandbox_id);
    END IF;

    IF v_session.state <> 'provisioning' THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'invalid_state_transition',
                                  'state', v_session.state);
    END IF;

    BEGIN
        UPDATE public.compute_sessions
           SET modal_sandbox_id = btrim(p_modal_sandbox_id),
               updated_at       = v_now
         WHERE id = p_session_id
         RETURNING * INTO v_session;
    EXCEPTION WHEN unique_violation THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'sandbox_already_bound');
    END;

    RETURN jsonb_build_object(
        'ok', TRUE, 'error', NULL::TEXT,
        'session_id', v_session.id,
        'modal_sandbox_id', v_session.modal_sandbox_id,
        'state', v_session.state);
END;
$$;


-- ============================================================================
-- activate_compute_session
--
-- provisioning -> running. The caller-supplied hard deadline is clamped to the
-- session's funded timeout so a buggy caller can never bill past the
-- reservation.
-- ============================================================================
CREATE OR REPLACE FUNCTION public.activate_compute_session(
    p_session_id BIGINT,
    p_ssh_host TEXT,
    p_ssh_port INT,
    p_ssh_pubkey_fp TEXT,
    p_host_key_fp TEXT,
    p_started_at TIMESTAMPTZ,
    p_hard_deadline_at TIMESTAMPTZ
) RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_session public.compute_sessions%ROWTYPE;
    v_now     TIMESTAMPTZ := now();
    v_started TIMESTAMPTZ;
    v_deadline TIMESTAMPTZ;
    v_max_deadline TIMESTAMPTZ;
BEGIN
    IF p_session_id IS NULL THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'invalid_arguments');
    END IF;

    SELECT * INTO v_session
      FROM public.compute_sessions
     WHERE id = p_session_id
       FOR UPDATE;
    IF NOT FOUND THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'session_not_found');
    END IF;

    IF v_session.state = 'running' AND v_session.started_at IS NOT NULL THEN
        RETURN jsonb_build_object(
            'ok', TRUE, 'error', NULL::TEXT,
            'session_id', v_session.id,
            'state', v_session.state,
            'started_at', v_session.started_at,
            'hard_deadline_at', v_session.hard_deadline_at,
            'already_running', TRUE);
    END IF;

    IF v_session.state <> 'provisioning' THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'invalid_state_transition',
                                  'state', v_session.state);
    END IF;

    v_started := COALESCE(p_started_at, v_now);
    v_max_deadline := v_started
                      + make_interval(secs => v_session.funded_timeout_seconds);
    v_deadline := LEAST(COALESCE(p_hard_deadline_at, v_max_deadline), v_max_deadline);
    IF v_deadline < v_started THEN
        v_deadline := v_started;
    END IF;

    UPDATE public.compute_sessions
       SET state                  = 'running',
           ssh_host               = COALESCE(p_ssh_host, ssh_host),
           ssh_port               = COALESCE(p_ssh_port, ssh_port),
           ssh_pubkey_fingerprint = COALESCE(p_ssh_pubkey_fp, ssh_pubkey_fingerprint),
           host_key_fingerprint   = COALESCE(p_host_key_fp, host_key_fingerprint),
           started_at             = v_started,
           hard_deadline_at       = v_deadline,
           last_metered_at        = v_started,
           updated_at             = v_now
     WHERE id = p_session_id
     RETURNING * INTO v_session;

    RETURN jsonb_build_object(
        'ok', TRUE, 'error', NULL::TEXT,
        'session_id', v_session.id,
        'state', v_session.state,
        'started_at', v_session.started_at,
        'hard_deadline_at', v_session.hard_deadline_at,
        'already_running', FALSE);
END;
$$;


-- ============================================================================
-- fail_compute_session
--
-- Terminal path for a session that never started billing (provisioning
-- failure). Releases the whole reservation back to the pool. Idempotent.
--
-- Finding #5: this is the ONLY terminal path that skips final billing, so it
-- is restricted to never-started `provisioning` rows. Anything that reached
-- `running`/`stopping` MUST go through finalize_compute_session() — otherwise
-- its metered time would be silently written off.
-- ============================================================================
CREATE OR REPLACE FUNCTION public.fail_compute_session(
    p_session_id BIGINT,
    p_reason TEXT
) RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_prev   TEXT;
    v_result JSONB;
BEGIN
    -- Raise the settlement bypass at runtime: a function-level `SET` clause is
    -- rejected with SQLSTATE 42501 on Supabase Cloud's non-superuser role.
    -- Restore the caller's exact prior value on every exit path below.
    v_prev := COALESCE(current_setting('app.compute_settlement_bypass', TRUE), '');
    PERFORM set_config('app.compute_settlement_bypass', 'on', TRUE);
    BEGIN
        v_result := public._fail_compute_session_impl(p_session_id, p_reason);
    EXCEPTION WHEN OTHERS THEN
        PERFORM set_config('app.compute_settlement_bypass', v_prev, TRUE);
        RAISE;
    END;
    PERFORM set_config('app.compute_settlement_bypass', v_prev, TRUE);
    RETURN v_result;
END;
$$;


-- ============================================================================
-- _fail_compute_session_impl  (internal)
--
-- Body of fail_compute_session(); the only half that touches the database.
-- Split out so the public wrapper above can own the GUC save/restore.
-- ============================================================================
CREATE OR REPLACE FUNCTION public._fail_compute_session_impl(
    p_session_id BIGINT,
    p_reason TEXT
) RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_session  public.compute_sessions%ROWTYPE;
    v_now      TIMESTAMPTZ := now();
    v_released BIGINT := 0;
BEGIN

    IF p_session_id IS NULL THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'invalid_arguments');
    END IF;

    -- Discover the guild without locking, then take locks in global order:
    -- compute_pool_state -> compute_sessions.
    SELECT * INTO v_session FROM public.compute_sessions WHERE id = p_session_id;
    IF NOT FOUND THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'session_not_found');
    END IF;

    PERFORM 1
       FROM public.compute_pool_state
      WHERE guild_id = v_session.guild_id
        FOR UPDATE;
    IF NOT FOUND THEN
        INSERT INTO public.compute_pool_state (guild_id)
        VALUES (v_session.guild_id)
        ON CONFLICT (guild_id) DO NOTHING;
    END IF;

    SELECT * INTO v_session
      FROM public.compute_sessions
     WHERE id = p_session_id
       FOR UPDATE;
    IF NOT FOUND THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'session_not_found');
    END IF;

    IF v_session.state IN ('failed', 'terminated') THEN
        RETURN jsonb_build_object(
            'ok', TRUE, 'error', NULL::TEXT,
            'session_id', v_session.id,
            'state', v_session.state,
            'released_usd_micros', 0,
            'already_failed', TRUE,
            'termination_reason', v_session.termination_reason);
    END IF;

    -- Finding #5: a started session can never be "failed" — it is finalized
    -- so its metered usage is billed instead of vanishing.
    IF v_session.state IN ('running', 'stopping') THEN
        RETURN jsonb_build_object('ok', FALSE,
                                  'error', 'session_already_started_use_finalize',
                                  'state', v_session.state,
                                  'session_id', v_session.id);
    END IF;

    IF v_session.state <> 'provisioning' OR v_session.started_at IS NOT NULL THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'invalid_state_transition',
                                  'state', v_session.state);
    END IF;

    v_released := COALESCE(v_session.reserved_usd_micros, 0);

    UPDATE public.compute_sessions
       SET state                = 'failed',
           reserved_usd_micros  = 0,
           ended_at             = COALESCE(v_session.ended_at, v_session.started_at, v_now),
           termination_reason   = COALESCE(p_reason, 'provisioning_failed'),
           updated_at           = v_now
     WHERE id = p_session_id
     RETURNING * INTO v_session;

    IF v_released > 0 THEN
        UPDATE public.compute_pool_state
           SET active_reserved_usd_micros =
                   GREATEST(0, COALESCE(active_reserved_usd_micros, 0) - v_released),
               updated_at = v_now
         WHERE guild_id = v_session.guild_id;
    END IF;

    RETURN jsonb_build_object(
        'ok', TRUE, 'error', NULL::TEXT,
        'session_id', v_session.id,
        'state', v_session.state,
        'released_usd_micros', v_released,
        'already_failed', FALSE,
        'termination_reason', v_session.termination_reason);
END;
$$;


-- ============================================================================
-- _settle_session_to  (internal)
--
-- Single source of truth for money movement on a session.
--
--   p_is_final = FALSE -> provisional meter tick; debt can only grow. The
--                         billed portion of the pool reservation is retired
--                         here (finding #4) so the rolling-24h cap can never
--                         count the same metered dollars twice.
--   p_is_final = TRUE  -> final settlement; refunds any over-charge with a
--                         positive `reconciliation_adj`, releases the whole
--                         remaining reservation, terminates the session and
--                         flips the grant to `depleted` when the balance is
--                         exhausted.
--
-- The billed figure is a *cumulative deterministic target* derived from the
-- session clock, so replays are naturally idempotent.
--
-- Lock order: compute_pool_state -> grant_applications -> compute_sessions.
-- ============================================================================
CREATE OR REPLACE FUNCTION public._settle_session_to(
    p_session_id BIGINT,
    p_billable_end TIMESTAMPTZ,
    p_is_final BOOLEAN,
    p_termination_reason TEXT
) RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_prev   TEXT;
    v_result JSONB;
BEGIN
    -- Runtime bypass (a function-level `SET` is 42501 on Supabase Cloud).
    v_prev := COALESCE(current_setting('app.compute_settlement_bypass', TRUE), '');
    PERFORM set_config('app.compute_settlement_bypass', 'on', TRUE);
    BEGIN
        v_result := public._settle_session_to_impl(
            p_session_id, p_billable_end, p_is_final, p_termination_reason);
    EXCEPTION WHEN OTHERS THEN
        PERFORM set_config('app.compute_settlement_bypass', v_prev, TRUE);
        RAISE;
    END;
    PERFORM set_config('app.compute_settlement_bypass', v_prev, TRUE);
    RETURN v_result;
END;
$$;


-- ============================================================================
-- _settle_session_to_impl  (internal)
--
-- Body of _settle_session_to(); performs every settlement write. Split out so
-- the wrapper above can own the GUC save/restore.
-- ============================================================================
CREATE OR REPLACE FUNCTION public._settle_session_to_impl(
    p_session_id BIGINT,
    p_billable_end TIMESTAMPTZ,
    p_is_final BOOLEAN,
    p_termination_reason TEXT
) RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_pre           public.compute_sessions%ROWTYPE;
    v_session       public.compute_sessions%ROWTYPE;
    v_pool          public.compute_pool_state%ROWTYPE;
    v_grant         public.grant_applications%ROWTYPE;
    v_now           TIMESTAMPTZ := now();
    v_is_final      BOOLEAN := COALESCE(p_is_final, FALSE);
    v_is_rescue     BOOLEAN;
    v_rate          BIGINT;
    v_clamped_end   TIMESTAMPTZ;
    v_target        BIGINT := 0;
    v_delta         BIGINT := 0;
    v_applied       BIGINT := 0;
    v_billed        BIGINT := 0;
    v_released      BIGINT := 0;
    v_unbilled      BIGINT := 0;
    v_grant_spent   BIGINT;
    v_grant_balance BIGINT;
    v_grant_status  TEXT;
    v_ledger_rows   INTEGER := 0;
BEGIN

    IF p_session_id IS NULL THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'invalid_arguments');
    END IF;

    SELECT * INTO v_pre FROM public.compute_sessions WHERE id = p_session_id;
    IF NOT FOUND THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'session_not_found');
    END IF;

    -- ------------------------------------------------------------------
    -- Lock 1/3: compute_pool_state
    -- ------------------------------------------------------------------
    SELECT * INTO v_pool
      FROM public.compute_pool_state
     WHERE guild_id = v_pre.guild_id
       FOR UPDATE;
    IF NOT FOUND THEN
        INSERT INTO public.compute_pool_state (guild_id)
        VALUES (v_pre.guild_id)
        ON CONFLICT (guild_id) DO NOTHING;
        SELECT * INTO v_pool
          FROM public.compute_pool_state
         WHERE guild_id = v_pre.guild_id
           FOR UPDATE;
    END IF;

    -- ------------------------------------------------------------------
    -- Lock 2/3: grant_applications
    -- ------------------------------------------------------------------
    SELECT * INTO v_grant
      FROM public.grant_applications
     WHERE id = v_pre.grant_id
       FOR UPDATE;
    IF NOT FOUND THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'grant_not_found');
    END IF;

    -- ------------------------------------------------------------------
    -- Lock 3/3: compute_sessions
    -- ------------------------------------------------------------------
    SELECT * INTO v_session
      FROM public.compute_sessions
     WHERE id = p_session_id
       FOR UPDATE;
    IF NOT FOUND THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'session_not_found');
    END IF;

    v_is_rescue := COALESCE(v_session.is_rescue, FALSE);
    v_rate      := COALESCE(v_session.rate_usd_micros_per_sec, 0);
    v_billed    := COALESCE(v_session.billed_usd_micros, 0);

    v_grant_balance := COALESCE(v_grant.initial_credit_usd_micros, 0)
                     + COALESCE(v_grant.auto_reup_used_usd_micros, 0)
                     + COALESCE(v_grant.admin_reup_used_usd_micros, 0)
                     - COALESCE(v_grant.compute_spent_usd_micros, 0);
    v_grant_spent := COALESCE(v_grant.compute_spent_usd_micros, 0);

    -- Non-billable: a failed session never accrued debt (its reservation was
    -- released by fail_compute_session()).
    IF v_session.state = 'failed' THEN
        RETURN jsonb_build_object(
            'ok', FALSE, 'error', 'session_not_billable',
            'state', v_session.state,
            'already_terminated', FALSE,
            'is_final', v_is_final,
            'billed_usd_micros', v_billed,
            'target_billed_usd_micros', v_billed,
            'delta_usd_micros', 0,
            'released_usd_micros', 0,
            'grant_id', v_session.grant_id,
            'grant_status', v_grant.status,
            'grant_balance_usd_micros', v_grant_balance);
    END IF;

    -- Already settled: report the stored truth and change nothing.
    IF v_session.state = 'terminated' THEN
        RETURN jsonb_build_object(
            'ok', TRUE, 'error', NULL::TEXT,
            'state', v_session.state,
            'already_terminated', TRUE,
            'is_final', v_is_final,
            'billed_usd_micros', v_billed,
            'target_billed_usd_micros', v_billed,
            'delta_usd_micros', 0,
            'released_usd_micros', 0,
            'grant_id', v_session.grant_id,
            'grant_status', v_grant.status,
            'grant_balance_usd_micros', v_grant_balance);
    END IF;

    -- ------------------------------------------------------------------
    -- Deterministic cumulative target.
    -- ------------------------------------------------------------------
    IF v_session.started_at IS NULL THEN
        v_target := 0;
        v_clamped_end := COALESCE(v_session.ended_at, v_now);
    ELSE
        v_clamped_end := LEAST(COALESCE(p_billable_end, v_now), v_now);
        IF v_session.hard_deadline_at IS NOT NULL THEN
            v_clamped_end := LEAST(v_clamped_end, v_session.hard_deadline_at);
        END IF;
        IF v_clamped_end < v_session.started_at THEN
            v_clamped_end := v_session.started_at;
        END IF;

        IF v_is_rescue THEN
            v_target := 0;  -- rescue is free at the artist rate
        ELSE
            v_target := FLOOR(
                GREATEST(0, EXTRACT(EPOCH FROM (v_clamped_end - v_session.started_at)))
                * v_rate
            )::BIGINT;
        END IF;
    END IF;

    -- Never bill past the session's own reservation.
    IF v_target > COALESCE(v_session.reserved_usd_micros, 0) THEN
        v_target := COALESCE(v_session.reserved_usd_micros, 0);
    END IF;

    v_delta := v_target - v_billed;

    -- ==================================================================
    -- Provisional tick
    -- ==================================================================
    IF NOT v_is_final THEN
        IF v_delta < 0 THEN
            RETURN jsonb_build_object(
                'ok', FALSE, 'error', 'non_monotonic_metering',
                'state', v_session.state,
                'already_terminated', FALSE,
                'is_final', FALSE,
                'billed_usd_micros', v_billed,
                'target_billed_usd_micros', v_target,
                'delta_usd_micros', v_delta,
                'released_usd_micros', 0,
                'grant_id', v_session.grant_id,
                'grant_status', v_grant.status,
                'grant_balance_usd_micros', v_grant_balance);
        END IF;

        IF v_delta > 0 THEN
            -- The idempotency key encodes the cumulative target, so an
            -- accidental replay of the same tick is inert.
            INSERT INTO public.compute_ledger (
                guild_id, grant_id, discord_user_id, session_id, entry_type,
                amount_usd_micros, idempotency_key, metadata
            ) VALUES (
                v_session.guild_id, v_session.grant_id, v_session.discord_user_id,
                v_session.id, 'session_debit', v_delta,
                'session:' || v_session.id || ':target:' || v_target,
                jsonb_build_object(
                    'is_final', FALSE,
                    'target_billed_usd_micros', v_target,
                    'clamped_end', v_clamped_end,
                    'is_rescue', v_is_rescue)
            )
            ON CONFLICT (entry_type, idempotency_key) DO NOTHING;
            GET DIAGNOSTICS v_ledger_rows = ROW_COUNT;

            IF v_ledger_rows > 0 THEN
                v_applied := v_delta;

                -- Finding #4: retire the just-billed part of this session's
                -- pool reservation in the SAME lock. The rolling-24h cap adds
                -- net debits to `active_reserved_usd_micros`, so the metered
                -- dollars must leave the reservation as they are billed.
                v_unbilled := LEAST(COALESCE(v_session.reserved_usd_micros, 0), v_delta);

                UPDATE public.compute_sessions
                   SET billed_usd_micros   = v_target,
                       reserved_usd_micros = GREATEST(0, COALESCE(reserved_usd_micros, 0)
                                                         - v_unbilled),
                       last_metered_at     = v_now,
                       updated_at          = v_now
                 WHERE id = v_session.id
                 RETURNING * INTO v_session;

                IF v_unbilled > 0 THEN
                    UPDATE public.compute_pool_state
                       SET active_reserved_usd_micros =
                               GREATEST(0, COALESCE(active_reserved_usd_micros, 0)
                                           - v_unbilled),
                           updated_at = v_now
                     WHERE guild_id = v_session.guild_id;
                END IF;

                v_grant_spent := v_grant_spent + v_delta;
                v_grant_balance := v_grant_balance - v_delta;

                UPDATE public.grant_applications
                   SET compute_spent_usd_micros = v_grant_spent,
                       updated_at = v_now
                 WHERE id = v_grant.id;
            END IF;
        END IF;

        RETURN jsonb_build_object(
            'ok', TRUE, 'error', NULL::TEXT,
            'state', v_session.state,
            'already_terminated', FALSE,
            'is_final', FALSE,
            'billed_usd_micros', v_session.billed_usd_micros,
            'target_billed_usd_micros', v_target,
            'delta_usd_micros', v_applied,
            'released_usd_micros', 0,
            'grant_id', v_session.grant_id,
            'grant_status', v_grant.status,
            'grant_balance_usd_micros', v_grant_balance);
    END IF;

    -- ==================================================================
    -- Final settlement
    -- ==================================================================
    IF v_delta > 0 THEN
        INSERT INTO public.compute_ledger (
            guild_id, grant_id, discord_user_id, session_id, entry_type,
            amount_usd_micros, idempotency_key, metadata
        ) VALUES (
            v_session.guild_id, v_session.grant_id, v_session.discord_user_id,
            v_session.id, 'session_debit', v_delta,
            'session:' || v_session.id || ':target:' || v_target,
            jsonb_build_object(
                'is_final', TRUE,
                'target_billed_usd_micros', v_target,
                'clamped_end', v_clamped_end,
                'termination_reason', p_termination_reason,
                'is_rescue', v_is_rescue)
        )
        ON CONFLICT (entry_type, idempotency_key) DO NOTHING;
        GET DIAGNOSTICS v_ledger_rows = ROW_COUNT;
        IF v_ledger_rows > 0 THEN
            v_applied := v_delta;
            v_grant_spent := v_grant_spent + v_delta;
            v_grant_balance := v_grant_balance - v_delta;
        END IF;

    ELSIF v_delta < 0 THEN
        -- The session was metered past its true billable window: return the
        -- over-charge as a positive reconciliation entry and un-spend it.
        INSERT INTO public.compute_ledger (
            guild_id, grant_id, discord_user_id, session_id, entry_type,
            amount_usd_micros, idempotency_key, metadata
        ) VALUES (
            v_session.guild_id, v_session.grant_id, v_session.discord_user_id,
            v_session.id, 'reconciliation_adj', -v_delta,
            'session:' || v_session.id || ':recon:' || v_target,
            jsonb_build_object(
                'is_final', TRUE,
                'target_billed_usd_micros', v_target,
                'billed_usd_micros_before', v_billed,
                'refund_usd_micros', -v_delta,
                'termination_reason', p_termination_reason)
        )
        ON CONFLICT (entry_type, idempotency_key) DO NOTHING;
        GET DIAGNOSTICS v_ledger_rows = ROW_COUNT;
        IF v_ledger_rows > 0 THEN
            v_applied := v_delta;
            v_grant_spent := GREATEST(0, v_grant_spent + v_delta);
            v_grant_balance := v_grant_balance - v_delta;  -- v_delta < 0 -> grows
        END IF;
    END IF;

    -- Release whatever is left of this session's pool reservation. Earlier
    -- provisional ticks already retired the portion they billed (finding #4),
    -- and a `v_delta < 0` refund retires nothing, so this releases exactly the
    -- still-unbilled remainder of the original reservation.
    v_released := COALESCE(v_session.reserved_usd_micros, 0);
    IF v_released > 0 THEN
        UPDATE public.compute_pool_state
           SET active_reserved_usd_micros =
                   GREATEST(0, COALESCE(active_reserved_usd_micros, 0) - v_released),
               updated_at = v_now
         WHERE guild_id = v_session.guild_id;
    END IF;

    UPDATE public.compute_sessions
       SET state               = 'terminated',
           ended_at            = v_clamped_end,
           termination_reason  = COALESCE(p_termination_reason, v_session.termination_reason),
           billed_usd_micros   = v_target,
           reserved_usd_micros = 0,
           last_metered_at     = v_now,
           updated_at          = v_now
     WHERE id = v_session.id
     RETURNING * INTO v_session;

    -- Grant depletion flip (rescue lanes never deplete a grant).
    v_grant_status := v_grant.status;

    IF v_grant_balance <= 0
       AND NOT v_is_rescue
       AND v_grant.status NOT IN ('completed', 'depleted') THEN
        UPDATE public.grant_applications
           SET compute_spent_usd_micros = v_grant_spent,
               status                   = 'depleted',
               compute_depleted_at      = COALESCE(compute_depleted_at, v_now),
               updated_at               = v_now
         WHERE id = v_grant.id;
        v_grant_status := 'depleted';
    ELSE
        UPDATE public.grant_applications
           SET compute_spent_usd_micros = v_grant_spent,
               updated_at               = v_now
         WHERE id = v_grant.id;
    END IF;

    RETURN jsonb_build_object(
        'ok', TRUE, 'error', NULL::TEXT,
        'state', v_session.state,
        'already_terminated', FALSE,
        'is_final', TRUE,
        'billed_usd_micros', v_session.billed_usd_micros,
        'target_billed_usd_micros', v_target,
        'delta_usd_micros', v_applied,
        'released_usd_micros', v_released,
        'grant_id', v_session.grant_id,
        'grant_status', v_grant_status,
        'grant_balance_usd_micros', v_grant_balance);
END;
$$;


-- ============================================================================
-- meter_compute_session
--
-- One metering tick: settles provisionally, then reports the remaining budget
-- and which warnings are DUE. It deliberately does NOT mark warned_*_at — the
-- bot calls mark_session_warning_sent() only after Discord delivery succeeds.
-- ============================================================================
CREATE OR REPLACE FUNCTION public.meter_compute_session(
    p_session_id BIGINT,
    p_now TIMESTAMPTZ
) RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_settle          JSONB;
    v_session         public.compute_sessions%ROWTYPE;
    v_now             TIMESTAMPTZ := COALESCE(p_now, now());
    v_remaining       BIGINT;
    v_remaining_hours NUMERIC;
    v_elapsed_hours   NUMERIC;
BEGIN
    IF p_session_id IS NULL THEN
        RETURN jsonb_build_object(
            'ok', FALSE, 'error', 'invalid_arguments', 'state', NULL::TEXT,
            'billed_usd_micros', NULL::BIGINT, 'delta_usd_micros', 0::BIGINT,
            'remaining_usd_micros', NULL::BIGINT, 'remaining_hours', NULL::NUMERIC,
            'should_warn_3h', FALSE, 'should_warn_1h', FALSE,
            'should_warn_23h', FALSE, 'should_cutoff', FALSE);
    END IF;

    v_settle := public._settle_session_to(p_session_id, v_now, FALSE, NULL);

    IF COALESCE((v_settle->>'ok')::BOOLEAN, FALSE) IS NOT TRUE THEN
        RETURN jsonb_build_object(
            'ok', FALSE,
            'error', v_settle->>'error',
            'state', v_settle->>'state',
            'billed_usd_micros', NULLIF(v_settle->>'billed_usd_micros', '')::BIGINT,
            'delta_usd_micros', 0::BIGINT,
            'remaining_usd_micros', NULL::BIGINT,
            'remaining_hours', NULL::NUMERIC,
            'should_warn_3h', FALSE,
            'should_warn_1h', FALSE,
            'should_warn_23h', FALSE,
            'should_cutoff', v_settle->>'error' = 'session_not_billable');
    END IF;

    SELECT * INTO v_session FROM public.compute_sessions WHERE id = p_session_id;
    IF NOT FOUND THEN
        RETURN jsonb_build_object(
            'ok', FALSE, 'error', 'session_not_found', 'state', NULL::TEXT,
            'billed_usd_micros', NULL::BIGINT, 'delta_usd_micros', 0::BIGINT,
            'remaining_usd_micros', NULL::BIGINT, 'remaining_hours', NULL::NUMERIC,
            'should_warn_3h', FALSE, 'should_warn_1h', FALSE,
            'should_warn_23h', FALSE, 'should_cutoff', FALSE);
    END IF;

    v_remaining := GREATEST(0, COALESCE((v_settle->>'grant_balance_usd_micros')::BIGINT, 0));

    IF v_session.rate_usd_micros_per_sec IS NULL
       OR v_session.rate_usd_micros_per_sec <= 0 THEN
        v_remaining_hours := NULL;  -- rescue lane is not dollar-metered
    ELSE
        v_remaining_hours := ROUND(
            v_remaining::NUMERIC
            / (v_session.rate_usd_micros_per_sec::NUMERIC * 3600),
            4);
    END IF;

    IF v_session.started_at IS NULL THEN
        v_elapsed_hours := 0;
    ELSE
        v_elapsed_hours := EXTRACT(EPOCH FROM (v_now - v_session.started_at)) / 3600;
    END IF;

    RETURN jsonb_build_object(
        'ok', TRUE,
        'error', NULL::TEXT,
        'state', v_session.state,
        'billed_usd_micros', v_session.billed_usd_micros,
        'delta_usd_micros', COALESCE((v_settle->>'delta_usd_micros')::BIGINT, 0),
        'remaining_usd_micros', v_remaining,
        'remaining_hours', v_remaining_hours,
        'should_warn_3h', (v_session.state = 'running'
                           AND v_session.warned_3h_at IS NULL
                           AND v_remaining_hours IS NOT NULL
                           AND v_remaining_hours <= 3),
        'should_warn_1h', (v_session.state = 'running'
                           AND v_session.warned_1h_at IS NULL
                           AND v_remaining_hours IS NOT NULL
                           AND v_remaining_hours <= 1),
        'should_warn_23h', (v_session.state = 'running'
                            AND v_session.warned_23h_at IS NULL
                            AND v_elapsed_hours >= 23),
        'should_cutoff', (v_remaining <= 0
                          OR (v_session.hard_deadline_at IS NOT NULL
                              AND v_now >= v_session.hard_deadline_at))
    );
END;
$$;


-- ============================================================================
-- mark_session_warning_sent
--
-- Records that a warning was actually delivered. Write-once per kind.
-- ============================================================================
CREATE OR REPLACE FUNCTION public.mark_session_warning_sent(
    p_session_id BIGINT,
    p_kind TEXT,
    p_sent_at TIMESTAMPTZ
) RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_prev   TEXT;
    v_result JSONB;
BEGIN
    -- Runtime bypass (a function-level `SET` is 42501 on Supabase Cloud).
    v_prev := COALESCE(current_setting('app.compute_settlement_bypass', TRUE), '');
    PERFORM set_config('app.compute_settlement_bypass', 'on', TRUE);
    BEGIN
        v_result := public._mark_session_warning_sent_impl(p_session_id, p_kind, p_sent_at);
    EXCEPTION WHEN OTHERS THEN
        PERFORM set_config('app.compute_settlement_bypass', v_prev, TRUE);
        RAISE;
    END;
    PERFORM set_config('app.compute_settlement_bypass', v_prev, TRUE);
    RETURN v_result;
END;
$$;


-- ============================================================================
-- _mark_session_warning_sent_impl  (internal)
--
-- Body of mark_session_warning_sent(). Split out so the wrapper above can own
-- the GUC save/restore.
-- ============================================================================
CREATE OR REPLACE FUNCTION public._mark_session_warning_sent_impl(
    p_session_id BIGINT,
    p_kind TEXT,
    p_sent_at TIMESTAMPTZ
) RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_session public.compute_sessions%ROWTYPE;
    v_now     TIMESTAMPTZ := now();
    v_sent    TIMESTAMPTZ;
    v_kind    TEXT := lower(btrim(COALESCE(p_kind, '')));
BEGIN
    IF p_session_id IS NULL THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'invalid_arguments',
                                  'kind', p_kind, 'warned_at', NULL::TIMESTAMPTZ);
    END IF;

    IF v_kind NOT IN ('3h', '1h', '23h', 'idle') THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'invalid_kind',
                                  'kind', p_kind, 'warned_at', NULL::TIMESTAMPTZ);
    END IF;

    SELECT * INTO v_session
      FROM public.compute_sessions
     WHERE id = p_session_id
       FOR UPDATE;
    IF NOT FOUND THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'session_not_found',
                                  'kind', v_kind, 'warned_at', NULL::TIMESTAMPTZ);
    END IF;

    v_sent := COALESCE(p_sent_at, v_now);

    IF v_kind = '3h' THEN
        UPDATE public.compute_sessions
           SET warned_3h_at = COALESCE(warned_3h_at, v_sent), updated_at = v_now
         WHERE id = v_session.id
         RETURNING * INTO v_session;
        v_sent := v_session.warned_3h_at;
    ELSIF v_kind = '1h' THEN
        UPDATE public.compute_sessions
           SET warned_1h_at = COALESCE(warned_1h_at, v_sent), updated_at = v_now
         WHERE id = v_session.id
         RETURNING * INTO v_session;
        v_sent := v_session.warned_1h_at;
    ELSIF v_kind = '23h' THEN
        UPDATE public.compute_sessions
           SET warned_23h_at = COALESCE(warned_23h_at, v_sent), updated_at = v_now
         WHERE id = v_session.id
         RETURNING * INTO v_session;
        v_sent := v_session.warned_23h_at;
    ELSE
        UPDATE public.compute_sessions
           SET warned_idle_at = COALESCE(warned_idle_at, v_sent), updated_at = v_now
         WHERE id = v_session.id
         RETURNING * INTO v_session;
        v_sent := v_session.warned_idle_at;
    END IF;

    RETURN jsonb_build_object(
        'ok', TRUE, 'error', NULL::TEXT,
        'session_id', v_session.id,
        'kind', v_kind,
        'warned_at', v_sent);
END;
$$;


-- ============================================================================
-- finalize_compute_session
--
-- Idempotent terminal settle. Returns the over-charge refund via
-- `delta_usd_micros` (negative) when the final target is below what was
-- already billed.
-- ============================================================================
CREATE OR REPLACE FUNCTION public.finalize_compute_session(
    p_session_id BIGINT,
    p_ended_at TIMESTAMPTZ,
    p_termination_reason TEXT
) RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_settle JSONB;
BEGIN
    IF p_session_id IS NULL THEN
        RETURN jsonb_build_object(
            'ok', FALSE, 'error', 'invalid_arguments',
            'already_terminated', FALSE,
            'final_billed_usd_micros', 0::BIGINT,
            'delta_usd_micros', 0::BIGINT,
            'grant_balance_usd_micros', NULL::BIGINT,
            'grant_status', NULL::TEXT);
    END IF;

    v_settle := public._settle_session_to(p_session_id, p_ended_at, TRUE, p_termination_reason);

    IF COALESCE((v_settle->>'ok')::BOOLEAN, FALSE) IS NOT TRUE THEN
        RETURN jsonb_build_object(
            'ok', FALSE,
            'error', v_settle->>'error',
            'already_terminated',
                COALESCE((v_settle->>'already_terminated')::BOOLEAN, FALSE),
            'final_billed_usd_micros',
                COALESCE(NULLIF(v_settle->>'billed_usd_micros', '')::BIGINT, 0),
            'delta_usd_micros', 0::BIGINT,
            'grant_balance_usd_micros',
                NULLIF(v_settle->>'grant_balance_usd_micros', '')::BIGINT,
            'grant_status', v_settle->>'grant_status');
    END IF;

    RETURN jsonb_build_object(
        'ok', TRUE,
        'error', NULL::TEXT,
        'already_terminated',
            COALESCE((v_settle->>'already_terminated')::BOOLEAN, FALSE),
        'final_billed_usd_micros',
            COALESCE(NULLIF(v_settle->>'billed_usd_micros', '')::BIGINT, 0),
        'delta_usd_micros',
            COALESCE((v_settle->>'delta_usd_micros')::BIGINT, 0),
        'grant_balance_usd_micros',
            NULLIF(v_settle->>'grant_balance_usd_micros', '')::BIGINT,
        'grant_status', v_settle->>'grant_status');
END;
$$;


-- ============================================================================
-- submit_compute_reup
--
-- Auto-approves a top-up when the applicant has delivered verified progress,
-- the evidence message is theirs, and the auto-reup headroom (bounded by the
-- grant's initial credit) plus the daily/pool caps all allow it. Otherwise the
-- request is parked as `pending_admin` and NO credit is written.
-- ============================================================================
CREATE OR REPLACE FUNCTION public.submit_compute_reup(
    p_guild_id BIGINT,
    p_thread_id BIGINT,
    p_request_message_id BIGINT,
    p_requested_by BIGINT,
    p_gpu_type TEXT,
    p_requested_hours NUMERIC,
    p_computed_usd_micros BIGINT,
    p_evidence_message_id BIGINT,
    p_has_verified_progress BOOLEAN
) RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_cfg           public.server_config%ROWTYPE;
    v_pool          public.compute_pool_state%ROWTYPE;
    v_grant         public.grant_applications%ROWTYPE;
    v_now           TIMESTAMPTZ := now();
    v_grant_balance BIGINT;
    v_auto_headroom BIGINT;
    v_daily_cap     BIGINT;
    v_spent_24h     BIGINT;
    v_pool_avail    BIGINT;
    v_auto_ok       BOOLEAN := FALSE;
    v_reason        TEXT;
    v_evidence_ok   BOOLEAN;
    v_state         TEXT;
    v_request_id    BIGINT;
BEGIN
    IF p_guild_id IS NULL OR p_guild_id <= 0
       OR p_thread_id IS NULL
       OR p_request_message_id IS NULL
       OR p_requested_by IS NULL THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'invalid_arguments');
    END IF;

    IF p_requested_hours IS NULL OR p_requested_hours <= 0
       OR p_computed_usd_micros IS NULL OR p_computed_usd_micros <= 0 THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'invalid_amount');
    END IF;

    IF p_gpu_type IS NULL OR btrim(p_gpu_type) = '' THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'invalid_gpu_type');
    END IF;

    SELECT * INTO v_cfg FROM public.server_config WHERE guild_id = p_guild_id;
    IF NOT FOUND THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'guild_not_configured');
    END IF;
    IF v_cfg.enabled IS DISTINCT FROM TRUE OR v_cfg.write_enabled IS DISTINCT FROM TRUE THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'guild_not_writable');
    END IF;

    -- ------------------------------------------------------------------
    -- Lock order: compute_pool_state -> grant_applications
    -- ------------------------------------------------------------------
    SELECT * INTO v_pool
      FROM public.compute_pool_state
     WHERE guild_id = p_guild_id
       FOR UPDATE;
    IF NOT FOUND THEN
        INSERT INTO public.compute_pool_state (guild_id)
        VALUES (p_guild_id)
        ON CONFLICT (guild_id) DO NOTHING;
        SELECT * INTO v_pool
          FROM public.compute_pool_state
         WHERE guild_id = p_guild_id
           FOR UPDATE;
    END IF;

    SELECT * INTO v_grant
      FROM public.grant_applications
     WHERE guild_id = p_guild_id
       AND thread_id = p_thread_id
       FOR UPDATE;
    IF NOT FOUND THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'grant_not_found');
    END IF;

    IF v_grant.grant_mode IS DISTINCT FROM 'modal_compute' THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'grant_not_modal_compute');
    END IF;
    IF v_grant.status NOT IN ('active', 'depleted') THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'grant_not_active',
                                  'status', v_grant.status);
    END IF;
    IF v_grant.applicant_id IS DISTINCT FROM p_requested_by THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'owner_mismatch');
    END IF;

    v_grant_balance := COALESCE(v_grant.initial_credit_usd_micros, 0)
                     + COALESCE(v_grant.auto_reup_used_usd_micros, 0)
                     + COALESCE(v_grant.admin_reup_used_usd_micros, 0)
                     - COALESCE(v_grant.compute_spent_usd_micros, 0);
    v_auto_headroom := GREATEST(0,
        COALESCE(v_grant.initial_credit_usd_micros, 0)
        - COALESCE(v_grant.auto_reup_used_usd_micros, 0));

    -- Evidence must be a delivery update this applicant actually filed in
    -- this very thread.
    IF p_evidence_message_id IS NOT NULL THEN
        SELECT EXISTS (
            SELECT 1
              FROM public.grant_delivery_updates gdu
             WHERE gdu.guild_id = p_guild_id
               AND gdu.message_id = p_evidence_message_id
               AND gdu.applicant_id = p_requested_by
               AND gdu.thread_id = p_thread_id
        ) INTO v_evidence_ok;

        IF NOT v_evidence_ok THEN
            RETURN jsonb_build_object('ok', FALSE, 'error', 'evidence_not_owned',
                                      'evidence_message_id', p_evidence_message_id,
                                      'auto_headroom_usd_micros', v_auto_headroom,
                                      'grant_balance_usd_micros', v_grant_balance);
        END IF;
    END IF;

    -- Replay of the same request message (mirrors UNIQUE (guild_id,
    -- request_message_id)) — reported precisely so the bot can dedupe.
    IF EXISTS (
        SELECT 1
          FROM public.compute_reup_requests r
         WHERE r.guild_id = p_guild_id
           AND r.request_message_id = p_request_message_id
    ) THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'duplicate_reup_request',
                                  'request_message_id', p_request_message_id,
                                  'auto_headroom_usd_micros', v_auto_headroom,
                                  'grant_balance_usd_micros', v_grant_balance);
    END IF;

    -- One evidence message funds at most one credit (mirrors
    -- uq_compute_reup_evidence_once); refuse up-front rather than parking a
    -- request that could never be approved. Race-safe: the pool row for this
    -- guild is locked above, so concurrent submits serialize here.
    IF p_evidence_message_id IS NOT NULL
       AND EXISTS (
           SELECT 1
             FROM public.compute_reup_requests r
            WHERE r.guild_id = p_guild_id
              AND r.evidence_message_id = p_evidence_message_id
              AND r.state IN ('approved_auto', 'approved_admin')
       ) THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'evidence_already_redeemed',
                                  'evidence_message_id', p_evidence_message_id,
                                  'auto_headroom_usd_micros', v_auto_headroom,
                                  'grant_balance_usd_micros', v_grant_balance);
    END IF;

    -- ------------------------------------------------------------------
    -- Auto-approval gate. Every failure degrades to `pending_admin`.
    -- ------------------------------------------------------------------
    IF p_evidence_message_id IS NULL THEN
        v_auto_ok := FALSE;
        v_reason := 'missing_evidence';
    ELSIF COALESCE(p_has_verified_progress, FALSE) IS NOT TRUE THEN
        v_auto_ok := FALSE;
        v_reason := 'no_verified_progress';
    ELSIF COALESCE(v_grant.auto_reup_used_usd_micros, 0) + p_computed_usd_micros
              > COALESCE(v_grant.initial_credit_usd_micros, 0) THEN
        v_auto_ok := FALSE;
        v_reason := 'auto_reup_cap_reached';
    ELSE
        v_daily_cap := COALESCE(v_cfg.compute_daily_usd_cap_micros, 500000000);

        -- Rolling 24h NET debits (finding #4): metered `session_debit` rows are
        -- positive spend deltas, `reconciliation_adj` rows are positive refunds,
        -- and `active_reserved_usd_micros` holds only the unbilled remainder.
        SELECT GREATEST(0, COALESCE(SUM(
                   CASE WHEN l.entry_type = 'reconciliation_adj'
                        THEN -l.amount_usd_micros
                        ELSE l.amount_usd_micros
                   END), 0))
          INTO v_spent_24h
          FROM public.compute_ledger l
         WHERE l.guild_id = p_guild_id
           AND l.entry_type IN ('session_debit', 'reconciliation_adj')
           AND l.created_at > v_now - INTERVAL '24 hours';

        -- Solvency (finding #3): unallocated = treasury_funded - credits
        -- already allocated to modal grants - org_overhead. A credit may only
        -- be issued while that equation still covers it; an unfunded pool
        -- (treasury_funded = 0) now rejects instead of disabling the check.
        v_pool_avail := COALESCE(v_pool.treasury_funded_usd_micros, 0)
                        - COALESCE((
                              SELECT SUM(COALESCE(ga.initial_credit_usd_micros, 0)
                                       + COALESCE(ga.auto_reup_used_usd_micros, 0)
                                       + COALESCE(ga.admin_reup_used_usd_micros, 0))
                                FROM public.grant_applications ga
                               WHERE ga.guild_id = p_guild_id
                                 AND ga.grant_mode = 'modal_compute'
                          ), 0)
                        - COALESCE(v_pool.org_overhead_usd_micros, 0);

        IF v_spent_24h
           + COALESCE(v_pool.active_reserved_usd_micros, 0)
           + p_computed_usd_micros > v_daily_cap THEN
            v_auto_ok := FALSE;
            v_reason := 'daily_cap_exceeded';
        ELSIF v_pool_avail < p_computed_usd_micros THEN
            v_auto_ok := FALSE;
            v_reason := 'pool_insufficient_funds';
        ELSE
            v_auto_ok := TRUE;
            v_reason := NULL;
        END IF;
    END IF;

    v_state := CASE WHEN v_auto_ok THEN 'approved_auto' ELSE 'pending_admin' END;

    BEGIN
        INSERT INTO public.compute_reup_requests (
            guild_id, grant_id, thread_id, request_message_id, requested_by,
            gpu_type, requested_hours, computed_usd_micros, evidence_message_id,
            state, escalation_reason, decided_by, decided_at, created_at
        ) VALUES (
            p_guild_id, v_grant.id, p_thread_id, p_request_message_id, p_requested_by,
            p_gpu_type, p_requested_hours, p_computed_usd_micros, p_evidence_message_id,
            v_state,
            CASE WHEN v_auto_ok THEN NULL::TEXT ELSE v_reason END,
            CASE WHEN v_auto_ok THEN p_requested_by ELSE NULL::BIGINT END,
            CASE WHEN v_auto_ok THEN v_now ELSE NULL::TIMESTAMPTZ END,
            v_now
        )
        RETURNING id INTO v_request_id;
    EXCEPTION WHEN unique_violation THEN
        IF EXISTS (
            SELECT 1 FROM public.compute_reup_requests r
             WHERE r.guild_id = p_guild_id
               AND r.request_message_id = p_request_message_id
        ) THEN
            RETURN jsonb_build_object('ok', FALSE, 'error', 'duplicate_reup_request');
        END IF;
        RETURN jsonb_build_object('ok', FALSE, 'error', 'evidence_already_redeemed');
    END;

    IF v_auto_ok THEN
        INSERT INTO public.compute_ledger (
            guild_id, grant_id, discord_user_id, reup_request_id, entry_type,
            amount_usd_micros, idempotency_key, metadata
        ) VALUES (
            p_guild_id, v_grant.id, v_grant.applicant_id, v_request_id, 'auto_reup',
            p_computed_usd_micros, 'reup:' || v_request_id,
            jsonb_build_object(
                'gpu_type', p_gpu_type,
                'requested_hours', p_requested_hours,
                'evidence_message_id', p_evidence_message_id)
        )
        ON CONFLICT (entry_type, idempotency_key) DO NOTHING;

        UPDATE public.grant_applications
           SET auto_reup_used_usd_micros =
                   COALESCE(auto_reup_used_usd_micros, 0) + p_computed_usd_micros,
               status = CASE WHEN status = 'depleted' THEN 'active' ELSE status END,
               compute_depleted_at = CASE
                   WHEN status = 'depleted' THEN NULL
                   ELSE compute_depleted_at
               END,
               updated_at = v_now
         WHERE id = v_grant.id
         RETURNING * INTO v_grant;

        v_grant_balance := COALESCE(v_grant.initial_credit_usd_micros, 0)
                         + COALESCE(v_grant.auto_reup_used_usd_micros, 0)
                         + COALESCE(v_grant.admin_reup_used_usd_micros, 0)
                         - COALESCE(v_grant.compute_spent_usd_micros, 0);
    END IF;

    v_auto_headroom := GREATEST(0,
        COALESCE(v_grant.initial_credit_usd_micros, 0)
        - COALESCE(v_grant.auto_reup_used_usd_micros, 0));

    RETURN jsonb_build_object(
        'ok', TRUE,
        'error', NULL::TEXT,
        'request_id', v_request_id,
        'state', v_state,
        'approved', v_auto_ok,
        'requires_admin', NOT v_auto_ok,
        'escalation_reason', CASE WHEN v_auto_ok THEN NULL::TEXT ELSE v_reason END,
        'auto_headroom_usd_micros', v_auto_headroom,
        'grant_balance_usd_micros', v_grant_balance);
END;
$$;


-- ============================================================================
-- resolve_admin_reup
--
-- Consumes a `pending_admin` reup exactly once, approving (+credit) or
-- rejecting it. A second call on the same row is a clean no-op error.
-- ============================================================================
CREATE OR REPLACE FUNCTION public.resolve_admin_reup(
    p_request_id BIGINT,
    p_admin_id BIGINT,
    p_approve BOOLEAN
) RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_cfg    public.server_config%ROWTYPE;
    v_pool   public.compute_pool_state%ROWTYPE;
    v_req    public.compute_reup_requests%ROWTYPE;
    v_grant  public.grant_applications%ROWTYPE;
    v_now    TIMESTAMPTZ := now();
    v_balance BIGINT;
    v_state  TEXT;
    v_pool_avail BIGINT;
BEGIN
    IF p_request_id IS NULL THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'invalid_arguments');
    END IF;

    -- Peek (unlocked) to discover the guild/grant for lock ordering.
    SELECT * INTO v_req FROM public.compute_reup_requests WHERE id = p_request_id;
    IF NOT FOUND THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'request_not_found');
    END IF;
    IF v_req.state <> 'pending_admin' THEN
        RETURN jsonb_build_object(
            'ok', FALSE, 'error', 'request_not_pending', 'state', v_req.state,
            'request_id', v_req.id, 'thread_id', v_req.thread_id,
            'requested_by', v_req.requested_by);
    END IF;

    SELECT * INTO v_cfg FROM public.server_config WHERE guild_id = v_req.guild_id;
    IF NOT FOUND THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'guild_not_configured');
    END IF;
    IF v_cfg.enabled IS DISTINCT FROM TRUE OR v_cfg.write_enabled IS DISTINCT FROM TRUE THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'guild_not_writable');
    END IF;

    -- Lock order: compute_pool_state -> grant_applications -> compute_reup_requests
    SELECT * INTO v_pool
      FROM public.compute_pool_state
     WHERE guild_id = v_req.guild_id
       FOR UPDATE;
    IF NOT FOUND THEN
        INSERT INTO public.compute_pool_state (guild_id)
        VALUES (v_req.guild_id)
        ON CONFLICT (guild_id) DO NOTHING;
        SELECT * INTO v_pool
          FROM public.compute_pool_state
         WHERE guild_id = v_req.guild_id
           FOR UPDATE;
    END IF;

    SELECT * INTO v_grant
      FROM public.grant_applications
     WHERE id = v_req.grant_id
       FOR UPDATE;
    IF NOT FOUND THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'grant_not_found');
    END IF;

    SELECT * INTO v_req
      FROM public.compute_reup_requests
     WHERE id = p_request_id
       AND state = 'pending_admin'
       FOR UPDATE;
    IF NOT FOUND THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'request_not_pending');
    END IF;

    IF COALESCE(p_approve, FALSE) THEN
        -- One evidence message funds at most one credit: approving this row
        -- would otherwise trip uq_compute_reup_evidence_once. Race-safe — the
        -- guild's pool row is locked above, so concurrent resolves serialize.
        IF v_req.evidence_message_id IS NOT NULL
           AND EXISTS (
               SELECT 1
                 FROM public.compute_reup_requests r
                WHERE r.guild_id = v_req.guild_id
                  AND r.evidence_message_id = v_req.evidence_message_id
                  AND r.id <> v_req.id
                  AND r.state IN ('approved_auto', 'approved_admin')
           ) THEN
            RETURN jsonb_build_object(
                'ok', FALSE, 'error', 'evidence_already_redeemed',
                'request_id', v_req.id,
                'state', v_req.state,
                'grant_balance_usd_micros',
                    COALESCE(v_grant.initial_credit_usd_micros, 0)
                    + COALESCE(v_grant.auto_reup_used_usd_micros, 0)
                    + COALESCE(v_grant.admin_reup_used_usd_micros, 0)
                    - COALESCE(v_grant.compute_spent_usd_micros, 0),
                'thread_id', v_req.thread_id,
                'requested_by', v_req.requested_by);
        END IF;

        -- Solvency (finding #3): an admin approval issues a credit, so the
        -- unallocated-pool equation must still cover it — treasury_funded
        -- minus credits already allocated to modal grants minus org_overhead.
        -- An unfunded pool rejects instead of silently disabling the check.
        v_pool_avail := COALESCE(v_pool.treasury_funded_usd_micros, 0)
                        - COALESCE((
                              SELECT SUM(COALESCE(ga.initial_credit_usd_micros, 0)
                                       + COALESCE(ga.auto_reup_used_usd_micros, 0)
                                       + COALESCE(ga.admin_reup_used_usd_micros, 0))
                                FROM public.grant_applications ga
                               WHERE ga.guild_id = v_req.guild_id
                                 AND ga.grant_mode = 'modal_compute'
                          ), 0)
                        - COALESCE(v_pool.org_overhead_usd_micros, 0);

        IF v_pool_avail < v_req.computed_usd_micros THEN
            RETURN jsonb_build_object(
                'ok', FALSE, 'error', 'pool_insufficient_funds',
                'request_id', v_req.id,
                'state', v_req.state,
                'treasury_funded_usd_micros', COALESCE(v_pool.treasury_funded_usd_micros, 0),
                'org_overhead_usd_micros', COALESCE(v_pool.org_overhead_usd_micros, 0),
                'unallocated_usd_micros', v_pool_avail,
                'requested_credit_usd_micros', v_req.computed_usd_micros,
                'thread_id', v_req.thread_id,
                'requested_by', v_req.requested_by);
        END IF;

        -- Credit and state flip are one atomic unit: a unique_violation must
        -- never leave the ledger credited while the request stays pending.
        BEGIN
            INSERT INTO public.compute_ledger (
                guild_id, grant_id, discord_user_id, reup_request_id, entry_type,
                amount_usd_micros, idempotency_key, metadata
            ) VALUES (
                v_req.guild_id, v_req.grant_id, v_grant.applicant_id, v_req.id, 'admin_reup',
                v_req.computed_usd_micros, 'reup:' || v_req.id,
                jsonb_build_object(
                    'decided_by', p_admin_id,
                    'gpu_type', v_req.gpu_type,
                    'requested_hours', v_req.requested_hours,
                    'escalation_reason', v_req.escalation_reason)
            )
            ON CONFLICT (entry_type, idempotency_key) DO NOTHING;

            UPDATE public.grant_applications
               SET admin_reup_used_usd_micros =
                       COALESCE(admin_reup_used_usd_micros, 0) + v_req.computed_usd_micros,
                   status = CASE WHEN status = 'depleted' THEN 'active' ELSE status END,
                   compute_depleted_at = CASE
                       WHEN status = 'depleted' THEN NULL
                       ELSE compute_depleted_at
                   END,
                   updated_at = v_now
             WHERE id = v_grant.id
             RETURNING * INTO v_grant;

            UPDATE public.compute_reup_requests
               SET state = 'approved_admin', decided_by = p_admin_id, decided_at = v_now
             WHERE id = v_req.id;
        EXCEPTION WHEN unique_violation THEN
            -- Belt-and-braces: the whole approval rolled back, so re-read the
            -- grant and report the truthful, unchanged balance.
            SELECT * INTO v_grant
              FROM public.grant_applications
             WHERE id = v_req.grant_id;
            RETURN jsonb_build_object(
                'ok', FALSE, 'error', 'evidence_already_redeemed',
                'request_id', v_req.id,
                'state', v_req.state,
                'grant_balance_usd_micros',
                    COALESCE(v_grant.initial_credit_usd_micros, 0)
                    + COALESCE(v_grant.auto_reup_used_usd_micros, 0)
                    + COALESCE(v_grant.admin_reup_used_usd_micros, 0)
                    - COALESCE(v_grant.compute_spent_usd_micros, 0),
                'thread_id', v_req.thread_id,
                'requested_by', v_req.requested_by);
        END;

        v_state := 'approved_admin';
    ELSE
        UPDATE public.compute_reup_requests
           SET state = 'rejected', decided_by = p_admin_id, decided_at = v_now
         WHERE id = v_req.id;

        v_state := 'rejected';
    END IF;

    v_balance := COALESCE(v_grant.initial_credit_usd_micros, 0)
               + COALESCE(v_grant.auto_reup_used_usd_micros, 0)
               + COALESCE(v_grant.admin_reup_used_usd_micros, 0)
               - COALESCE(v_grant.compute_spent_usd_micros, 0);

    RETURN jsonb_build_object(
        'ok', TRUE,
        'error', NULL::TEXT,
        'request_id', v_req.id,
        'state', v_state,
        'grant_balance_usd_micros', v_balance,
        'thread_id', v_req.thread_id,
        'requested_by', v_req.requested_by);
END;
$$;


-- ============================================================================
-- record_treasury_conversion
--
-- Records an on-chain SOL -> compute-pool conversion exactly once (keyed on
-- the transaction signature) and grows the pool's treasury funding.
-- ============================================================================
CREATE OR REPLACE FUNCTION public.record_treasury_conversion(
    p_guild_id BIGINT,
    p_sol_tx_sig TEXT,
    p_sol_amount NUMERIC,
    p_usd_micros BIGINT,
    p_admin_id BIGINT
) RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_cfg       public.server_config%ROWTYPE;
    v_pool      public.compute_pool_state%ROWTYPE;
    v_now       TIMESTAMPTZ := now();
    v_sig       TEXT;
    v_rows      INTEGER := 0;
    v_ledger_id BIGINT;
BEGIN
    IF p_guild_id IS NULL OR p_guild_id <= 0 THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'invalid_guild');
    END IF;

    v_sig := btrim(COALESCE(p_sol_tx_sig, ''));
    IF v_sig = '' THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'invalid_tx_sig');
    END IF;

    -- Finding #12: a positive, finite SOL amount must accompany the credit.
    IF p_sol_amount IS NULL
       OR p_sol_amount <= 0
       OR p_sol_amount IN ('Infinity'::NUMERIC, 'NaN'::NUMERIC) THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'invalid_sol_amount',
                                  'sol_amount', p_sol_amount,
                                  'sol_tx_sig', v_sig);
    END IF;

    IF p_usd_micros IS NULL OR p_usd_micros <= 0 THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'invalid_amount');
    END IF;

    SELECT * INTO v_cfg FROM public.server_config WHERE guild_id = p_guild_id;
    IF NOT FOUND THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'guild_not_configured');
    END IF;
    IF v_cfg.enabled IS DISTINCT FROM TRUE OR v_cfg.write_enabled IS DISTINCT FROM TRUE THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'guild_not_writable');
    END IF;

    -- Lock order: compute_pool_state only.
    SELECT * INTO v_pool
      FROM public.compute_pool_state
     WHERE guild_id = p_guild_id
       FOR UPDATE;
    IF NOT FOUND THEN
        INSERT INTO public.compute_pool_state (guild_id)
        VALUES (p_guild_id)
        ON CONFLICT (guild_id) DO NOTHING;
        SELECT * INTO v_pool
          FROM public.compute_pool_state
         WHERE guild_id = p_guild_id
           FOR UPDATE;
    END IF;

    INSERT INTO public.compute_ledger (
        guild_id, entry_type, amount_usd_micros, idempotency_key, metadata
    ) VALUES (
        p_guild_id, 'treasury_credit', p_usd_micros, v_sig,
        jsonb_build_object(
            'sol_tx_sig', v_sig,
            'sol_amount', p_sol_amount,
            'admin_id', p_admin_id)
    )
    ON CONFLICT (entry_type, idempotency_key) DO NOTHING;
    GET DIAGNOSTICS v_rows = ROW_COUNT;

    IF v_rows > 0 THEN
        UPDATE public.compute_pool_state
           SET treasury_funded_usd_micros =
                   COALESCE(treasury_funded_usd_micros, 0) + p_usd_micros,
               updated_at = v_now
         WHERE guild_id = p_guild_id
         RETURNING * INTO v_pool;
    END IF;

    SELECT l.id INTO v_ledger_id
      FROM public.compute_ledger l
     WHERE l.entry_type = 'treasury_credit'
       AND l.idempotency_key = v_sig;

    RETURN jsonb_build_object(
        'ok', TRUE,
        'error', NULL::TEXT,
        'already_recorded', v_rows = 0,
        'ledger_id', v_ledger_id,
        'treasury_funded_usd_micros', COALESCE(v_pool.treasury_funded_usd_micros, 0),
        'sol_tx_sig', v_sig,
        'sol_amount', p_sol_amount,
        'usd_micros', p_usd_micros);
END;
$$;

COMMENT ON FUNCTION public.approve_initial_modal_grant(bigint, bigint, text, numeric, bigint, bigint) IS
    'Funds an existing grant application as a modal_compute grant (idempotent).';
COMMENT ON FUNCTION public.reserve_compute_session(bigint, bigint, bigint, text, text, bigint, boolean, integer) IS
    'Reserves pool + grant budget and creates a provisioning compute session. Requires >= 60s of funded runtime for paid lanes and enforces treasury solvency; rescue lanes must be RESCUE_CPU at rate 0.';
COMMENT ON FUNCTION public.bind_compute_sandbox(bigint, text) IS
    'Binds a Modal sandbox id to a provisioning session.';
COMMENT ON FUNCTION public.activate_compute_session(bigint, text, integer, text, text, timestamptz, timestamptz) IS
    'Moves a session provisioning -> running and clamps the hard deadline to the funded timeout.';
COMMENT ON FUNCTION public.fail_compute_session(bigint, text) IS
    'Terminal failure path for a never-started (provisioning) session; releases its pool reservation. Started sessions must be finalized instead.';
COMMENT ON FUNCTION public._settle_session_to(bigint, timestamptz, boolean, text) IS
    'Internal cumulative money settlement for a compute session (provisional and final).';
COMMENT ON FUNCTION public.meter_compute_session(bigint, timestamptz) IS
    'Meters a running session and reports remaining budget plus due warnings (never marks them sent).';
COMMENT ON FUNCTION public.mark_session_warning_sent(bigint, text, timestamptz) IS
    'Write-once record that a 3h/1h/23h/idle warning was delivered.';
COMMENT ON FUNCTION public.finalize_compute_session(bigint, timestamptz, text) IS
    'Idempotent final settlement: bills, refunds over-charges, releases the reservation and terminates.';
COMMENT ON FUNCTION public.submit_compute_reup(bigint, bigint, bigint, bigint, text, numeric, bigint, bigint, boolean) IS
    'Submits a compute top-up: auto-approves within headroom, otherwise parks for admin.';
COMMENT ON FUNCTION public.resolve_admin_reup(bigint, bigint, boolean) IS
    'Consumes a pending_admin top-up request exactly once (approve or reject).';
COMMENT ON FUNCTION public.record_treasury_conversion(bigint, text, numeric, bigint, bigint) IS
    'Idempotently records a SOL -> pool treasury conversion keyed on the tx signature.';

-- ============================================================================
-- Privileges: service_role only. PUBLIC / anon / authenticated get nothing —
-- every entry point is reachable exclusively through the bot's service client.
-- (A SECURITY DEFINER owner keeps its own implicit EXECUTE right, so the
-- internal _settle_session_to stays callable from the RPCs above.)
-- ============================================================================

REVOKE ALL ON FUNCTION public.approve_initial_modal_grant(bigint, bigint, text, numeric, bigint, bigint) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.reserve_compute_session(bigint, bigint, bigint, text, text, bigint, boolean, integer) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.bind_compute_sandbox(bigint, text) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.activate_compute_session(bigint, text, integer, text, text, timestamptz, timestamptz) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.fail_compute_session(bigint, text) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public._settle_session_to(bigint, timestamptz, boolean, text) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.meter_compute_session(bigint, timestamptz) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.mark_session_warning_sent(bigint, text, timestamptz) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.finalize_compute_session(bigint, timestamptz, text) FROM PUBLIC, anon, authenticated;
-- Internal body helpers: owner-only (reached solely through the SECURITY DEFINER
-- wrapper of the same name) — no EXECUTE for anon / authenticated / service_role.
REVOKE ALL ON FUNCTION public._fail_compute_session_impl(bigint, text) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public._settle_session_to_impl(bigint, timestamptz, boolean, text) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public._mark_session_warning_sent_impl(bigint, text, timestamptz) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.submit_compute_reup(bigint, bigint, bigint, bigint, text, numeric, bigint, bigint, boolean) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.resolve_admin_reup(bigint, bigint, boolean) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.record_treasury_conversion(bigint, text, numeric, bigint, bigint) FROM PUBLIC, anon, authenticated;

GRANT EXECUTE ON FUNCTION public.approve_initial_modal_grant(bigint, bigint, text, numeric, bigint, bigint) TO service_role;
GRANT EXECUTE ON FUNCTION public.reserve_compute_session(bigint, bigint, bigint, text, text, bigint, boolean, integer) TO service_role;
GRANT EXECUTE ON FUNCTION public.bind_compute_sandbox(bigint, text) TO service_role;
GRANT EXECUTE ON FUNCTION public.activate_compute_session(bigint, text, integer, text, text, timestamptz, timestamptz) TO service_role;
GRANT EXECUTE ON FUNCTION public.fail_compute_session(bigint, text) TO service_role;
GRANT EXECUTE ON FUNCTION public._settle_session_to(bigint, timestamptz, boolean, text) TO service_role;
GRANT EXECUTE ON FUNCTION public.meter_compute_session(bigint, timestamptz) TO service_role;
GRANT EXECUTE ON FUNCTION public.mark_session_warning_sent(bigint, text, timestamptz) TO service_role;
GRANT EXECUTE ON FUNCTION public.finalize_compute_session(bigint, timestamptz, text) TO service_role;
GRANT EXECUTE ON FUNCTION public.submit_compute_reup(bigint, bigint, bigint, bigint, text, numeric, bigint, bigint, boolean) TO service_role;
GRANT EXECUTE ON FUNCTION public.resolve_admin_reup(bigint, bigint, boolean) TO service_role;
GRANT EXECUTE ON FUNCTION public.record_treasury_conversion(bigint, text, numeric, bigint, bigint) TO service_role;
