-- ============================================================================
-- 20261218120400_pilot_budget_caps.sql
--
-- ArtCompute Modal Compute Grants — §1,000 pilot-budget + Restricted
-- `artcompute` Environment deltas.
--
-- Builds on 20261218120000_compute_grants_schema.sql (tables/columns),
-- 20261218120100_compute_grants_rpcs.sql (RPC layer) and
-- 20261218120200_compute_grants_public_views.sql (public read surface).
--
-- What this migration adds
-- ------------------------
-- 1. A hard *autonomous* ceiling on how much credit is ever handed out
--    without an explicit admin override:
--        server_config.compute_max_initial_grant_usd_micros = 75_000_000 ($75)
--    The exploratory pilot caps its no-questions-asked spend at $75 per
--    grant; a larger figure is only ever reachable through an explicit
--    admin override on approve_initial_modal_grant. The daily cap default
--    drops from $500/day to $150/day and the live BNDC guild is moved off
--    the stale $500 default (only if it is still exactly at it).
--
-- 2. An operational kill-switch on the pool row:
--        compute_pool_state.admissions_paused            BOOLEAN NOT NULL
--        compute_pool_state.admissions_paused_reason     TEXT
--    When set, every credit/admission RPC refuses with
--    `{ok:false, error:'admissions_paused', reason:...}` — EXCEPT the
--    rescue lane, which must keep working so an artist can always claw a
--    stalled machine back. Metering/finalization are untouched: a paused
--    pool still settles everything already running.
--
-- 3. Three admin RPCs the pilot needs and never had:
--        seed_pilot_appropriation(...)      funds the pool from the pilot
--                                           appropriation (idempotent on the
--                                           appropriation key).
--        record_org_overhead(...)           moves overhead money into BOTH the
--                                           append-only ledger and the pool
--                                           column in one lock, so the
--                                           allocation equation (pool column)
--                                           and the reservation equation
--                                           (ledger sum) can never disagree.
--        set_compute_admissions_paused(...) flips the kill-switch.
--
-- Everything is idempotent: a clean-DB replay and a replay on top of the live
-- database both succeed, and re-applying the file is a no-op.
--
-- Public read surface: public.public_pool_view is intentionally LEFT
-- UNTOUCHED — it keeps its existing 8 columns so the artcompute.org SPA stays
-- byte-for-byte compatible. Nothing here leaks pool state to anon.
--
-- MONEY UNITS: every *_usd_micros value is micro-USD (1e-6 USD) as BIGINT.
-- ============================================================================


-- ============================================================================
-- 1. public.server_config — pilot ceilings
-- ============================================================================

ALTER TABLE public.server_config
    ADD COLUMN IF NOT EXISTS compute_max_initial_grant_usd_micros BIGINT NOT NULL
        DEFAULT 75000000;   -- $75 autonomous ceiling ($75 * 1e6 micro-USD)

-- Pilot daily ceiling: $150/day rather than the exploratory $500/day.
ALTER TABLE public.server_config
    ALTER COLUMN compute_daily_usd_cap_micros SET DEFAULT 150000000;

-- Move the live BNDC guild onto the new pilot default, but ONLY if it is still
-- sitting exactly on the stale $500 default — an operator who already chose a
-- different cap keeps it.
UPDATE public.server_config
   SET compute_daily_usd_cap_micros = 150000000
 WHERE guild_id = 1076117621407223829
   AND compute_daily_usd_cap_micros = 500000000;


-- ============================================================================
-- 2. public.compute_pool_state — admissions kill-switch
-- ============================================================================

ALTER TABLE public.compute_pool_state
    ADD COLUMN IF NOT EXISTS admissions_paused BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS admissions_paused_reason TEXT;


-- ============================================================================
-- 3. approve_initial_modal_grant  (now 7-arg: p_is_admin_override)
--
-- Same contract as 120100, plus:
--   * refuses while the pool's admissions kill-switch is on;
--   * refuses a credit above server_config.compute_max_initial_grant_usd_micros
--     UNLESS the caller passes p_is_admin_override = TRUE.
--
-- The old 6-argument function is DROPPED so that a 6-argument call still
-- resolves — to this definition, via the trailing DEFAULT — and therefore
-- still gets the $75 cap check. (A bare CREATE OR REPLACE would instead leave
-- the old 6-arg overload in place, silently un-capped.)
-- ============================================================================

DROP FUNCTION IF EXISTS public.approve_initial_modal_grant(bigint, bigint, text, numeric, bigint, bigint);

CREATE OR REPLACE FUNCTION public.approve_initial_modal_grant(
    p_guild_id BIGINT,
    p_thread_id BIGINT,
    p_gpu_type TEXT,
    p_hours NUMERIC,
    p_credit_usd_micros BIGINT,
    p_actor_id BIGINT,
    p_is_admin_override BOOLEAN DEFAULT FALSE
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
    v_max_initial    BIGINT;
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

    v_max_initial := COALESCE(v_cfg.compute_max_initial_grant_usd_micros, 75000000);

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

    -- ------------------------------------------------------------------
    -- Pilot kill-switch: no NEW credit while admissions are paused.
    --
    -- This is deliberately checked AFTER the immutable-replay shortcut above:
    -- replaying an approval of an ALREADY-FUNDED grant must stay idempotent
    -- (returning its existing success payload with already_active = TRUE) even
    -- mid-freeze, so a retried approval can never surface a spurious
    -- `admissions_paused` failure after the credit is already on the books.
    -- The pause still gates every path that would issue credit for the first
    -- time, because a never-funded grant has initial_credit_usd_micros IS NULL
    -- and therefore falls through the replay shortcut to here.
    -- ------------------------------------------------------------------
    IF COALESCE(v_pool.admissions_paused, FALSE) IS TRUE THEN
        RETURN jsonb_build_object(
            'ok', FALSE,
            'error', 'admissions_paused',
            'reason', v_pool.admissions_paused_reason);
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
    -- Autonomous pilot ceiling. A larger initial grant is only reachable
    -- through an explicit admin override; the default path is capped at
    -- server_config.compute_max_initial_grant_usd_micros ($75).
    -- ------------------------------------------------------------------
    IF COALESCE(p_is_admin_override, FALSE) IS NOT TRUE
       AND p_credit_usd_micros > v_max_initial THEN
        RETURN jsonb_build_object(
            'ok', FALSE,
            'error', 'exceeds_max_initial_grant_cap',
            'credit_usd_micros', p_credit_usd_micros,
            'max_initial_grant_usd_micros', v_max_initial);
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
            'hours', p_hours,
            'is_admin_override', COALESCE(p_is_admin_override, FALSE)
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
-- Same contract as 120100, plus a pilot kill-switch: while the pool's
-- admissions are paused, a paid reservation is refused — but the rescue lane
-- (p_is_rescue = TRUE) still works, because an artist must always be able to
-- recover a stalled machine even when new spend is frozen.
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

    -- Pilot kill-switch: freeze NEW paid machines while admissions are paused,
    -- but never the rescue lane.
    IF COALESCE(v_pool.admissions_paused, FALSE) IS TRUE AND NOT v_is_rescue THEN
        RETURN jsonb_build_object(
            'ok', FALSE,
            'error', 'admissions_paused',
            'reason', v_pool.admissions_paused_reason);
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

        v_daily_cap := COALESCE(v_cfg.compute_daily_usd_cap_micros, 150000000);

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
        -- `org_overhead` is netted here exactly as it is deducted from the
        -- pool column in the allocation RPCs, so both equations agree once
        -- record_org_overhead() has moved the money.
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
-- submit_compute_reup
--
-- Same contract as 120100, plus:
--   * refuses while the pool's admissions kill-switch is on;
--   * the AUTONOMOUS re-up ceiling is
--         LEAST(grant initial credit, server_config.compute_max_initial_grant)
--     so that even a manually overridden (e.g. $200) initial grant can only
--     auto-top-up up to the $75 pilot ceiling; anything larger parks for an
--     admin.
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
    v_auto_ceiling  BIGINT;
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

    -- Pilot kill-switch: no new credit while admissions are paused.
    IF COALESCE(v_pool.admissions_paused, FALSE) IS TRUE THEN
        RETURN jsonb_build_object(
            'ok', FALSE,
            'error', 'admissions_paused',
            'reason', v_pool.admissions_paused_reason);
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

    -- The autonomous ceiling is the SMALLER of the grant's own initial credit
    -- and the pilot cap. An admin can hand out more than $75 on the initial
    -- grant, but that never lifts the *automatic* re-up ceiling.
    v_auto_ceiling := LEAST(
        COALESCE(v_grant.initial_credit_usd_micros, 0),
        COALESCE(v_cfg.compute_max_initial_grant_usd_micros, 75000000));
    v_auto_headroom := GREATEST(0,
        v_auto_ceiling - COALESCE(v_grant.auto_reup_used_usd_micros, 0));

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
              > v_auto_ceiling THEN
        v_auto_ok := FALSE;
        v_reason := 'auto_reup_cap_reached';
    ELSE
        v_daily_cap := COALESCE(v_cfg.compute_daily_usd_cap_micros, 150000000);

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
        v_auto_ceiling - COALESCE(v_grant.auto_reup_used_usd_micros, 0));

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
-- Same contract as 120100, plus the pilot kill-switch: while admissions are
-- paused, a queued request cannot be resolved (it stays pending) so no credit
-- is issued from a paused pool.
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

    -- Pilot kill-switch: a paused pool may not resolve queued re-ups.
    IF COALESCE(v_pool.admissions_paused, FALSE) IS TRUE THEN
        RETURN jsonb_build_object(
            'ok', FALSE,
            'error', 'admissions_paused',
            'reason', v_pool.admissions_paused_reason,
            'request_id', v_req.id,
            'state', v_req.state,
            'thread_id', v_req.thread_id,
            'requested_by', v_req.requested_by);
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
-- seed_pilot_appropriation
--
-- Funds the pool from the §1,000 pilot appropriation exactly once per
-- (guild, appropriation key). Writes a `treasury_credit` ledger row with
-- metadata.source = 'pilot_appropriation' and grows
-- compute_pool_state.treasury_funded_usd_micros in the same lock so a replay
-- is inert. Equivalent to record_treasury_conversion, minus the on-chain
-- amount and with an audit note.
-- ============================================================================
CREATE OR REPLACE FUNCTION public.seed_pilot_appropriation(
    p_guild_id BIGINT,
    p_appropriation_key TEXT,
    p_allocatable_usd_micros BIGINT,
    p_note TEXT,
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
    v_key       TEXT;
    v_rows      INTEGER := 0;
    v_ledger_id BIGINT;
BEGIN
    IF p_guild_id IS NULL OR p_guild_id <= 0 THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'invalid_guild');
    END IF;

    v_key := btrim(COALESCE(p_appropriation_key, ''));
    IF v_key = '' THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'invalid_appropriation_key');
    END IF;

    IF p_allocatable_usd_micros IS NULL OR p_allocatable_usd_micros <= 0 THEN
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
        p_guild_id, 'treasury_credit', p_allocatable_usd_micros, v_key,
        jsonb_build_object(
            'source', 'pilot_appropriation',
            'note', p_note,
            'admin_id', p_admin_id)
    )
    ON CONFLICT (entry_type, idempotency_key) DO NOTHING;
    GET DIAGNOSTICS v_rows = ROW_COUNT;

    IF v_rows > 0 THEN
        UPDATE public.compute_pool_state
           SET treasury_funded_usd_micros =
                   COALESCE(treasury_funded_usd_micros, 0) + p_allocatable_usd_micros,
               updated_at = v_now
         WHERE guild_id = p_guild_id
         RETURNING * INTO v_pool;
    END IF;

    SELECT l.id INTO v_ledger_id
      FROM public.compute_ledger l
     WHERE l.entry_type = 'treasury_credit'
       AND l.idempotency_key = v_key;

    RETURN jsonb_build_object(
        'ok', TRUE,
        'error', NULL::TEXT,
        'already_recorded', v_rows = 0,
        'ledger_id', v_ledger_id,
        'appropriation_key', v_key,
        'allocatable_usd_micros', p_allocatable_usd_micros,
        'treasury_funded_usd_micros', COALESCE(v_pool.treasury_funded_usd_micros, 0));
END;
$$;


-- ============================================================================
-- record_org_overhead
--
-- Moves organisation overhead out of the pool exactly once per
-- (guild, idempotency key). The append-only `org_overhead` ledger row and the
-- compute_pool_state.org_overhead_usd_micros column are updated in ONE lock,
-- so the two equations that spend against the pool always agree:
--
--   allocation  (approve_initial_modal_grant / submit_compute_reup /
--                resolve_admin_reup):
--       unallocated = treasury_funded - allocated_credits - org_overhead_usd_micros
--
--   reservation (reserve_compute_session):
--       cash_spent  = SUM(ledger session_debit + reconciliation_adj + org_overhead)
--       pool_avail  = treasury_funded - cash_spent - active_reserved
--
-- Because both the ledger row and the pool column move together, overhead is
-- never counted twice and never missed.
-- ============================================================================
CREATE OR REPLACE FUNCTION public.record_org_overhead(
    p_guild_id BIGINT,
    p_idempotency_key TEXT,
    p_usd_micros BIGINT,
    p_category TEXT,
    p_note TEXT,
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
    v_key       TEXT;
    v_rows      INTEGER := 0;
    v_ledger_id BIGINT;
BEGIN
    IF p_guild_id IS NULL OR p_guild_id <= 0 THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'invalid_guild');
    END IF;

    v_key := btrim(COALESCE(p_idempotency_key, ''));
    IF v_key = '' THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'invalid_idempotency_key');
    END IF;

    -- compute_ledger enforces amount_usd_micros <> 0; overhead is a positive
    -- deduction.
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

    -- Lock order: compute_pool_state only. The ledger insert and the pool
    -- column update happen under this one lock, so they can never diverge.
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
        p_guild_id, 'org_overhead', p_usd_micros, v_key,
        jsonb_build_object(
            'category', p_category,
            'note', p_note,
            'admin_id', p_admin_id)
    )
    ON CONFLICT (entry_type, idempotency_key) DO NOTHING;
    GET DIAGNOSTICS v_rows = ROW_COUNT;

    IF v_rows > 0 THEN
        UPDATE public.compute_pool_state
           SET org_overhead_usd_micros =
                   COALESCE(org_overhead_usd_micros, 0) + p_usd_micros,
               updated_at = v_now
         WHERE guild_id = p_guild_id
         RETURNING * INTO v_pool;
    END IF;

    SELECT l.id INTO v_ledger_id
      FROM public.compute_ledger l
     WHERE l.entry_type = 'org_overhead'
       AND l.idempotency_key = v_key;

    RETURN jsonb_build_object(
        'ok', TRUE,
        'error', NULL::TEXT,
        'already_recorded', v_rows = 0,
        'ledger_id', v_ledger_id,
        'idempotency_key', v_key,
        'usd_micros', p_usd_micros,
        'org_overhead_usd_micros', COALESCE(v_pool.org_overhead_usd_micros, 0));
END;
$$;


-- ============================================================================
-- set_compute_admissions_paused
--
-- Flips the pool's admissions kill-switch. Idempotent; the reason is stored
-- only while paused and cleared on resume. `enabled`/`write_enabled` are not
-- touched — settlement stays available either way.
-- ============================================================================
CREATE OR REPLACE FUNCTION public.set_compute_admissions_paused(
    p_guild_id BIGINT,
    p_paused BOOLEAN,
    p_reason TEXT,
    p_admin_id BIGINT
) RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_cfg    public.server_config%ROWTYPE;
    v_pool   public.compute_pool_state%ROWTYPE;
    v_now    TIMESTAMPTZ := now();
    v_paused BOOLEAN := COALESCE(p_paused, FALSE);
BEGIN
    IF p_guild_id IS NULL OR p_guild_id <= 0 THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'invalid_guild');
    END IF;

    SELECT * INTO v_cfg FROM public.server_config WHERE guild_id = p_guild_id;
    IF NOT FOUND THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'guild_not_configured');
    END IF;
    IF v_cfg.enabled IS DISTINCT FROM TRUE OR v_cfg.write_enabled IS DISTINCT FROM TRUE THEN
        RETURN jsonb_build_object('ok', FALSE, 'error', 'guild_not_writable');
    END IF;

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

    UPDATE public.compute_pool_state
       SET admissions_paused = v_paused,
           admissions_paused_reason = CASE
               WHEN v_paused THEN NULLIF(btrim(COALESCE(p_reason, '')), '')
               ELSE NULL
           END,
           updated_at = v_now
     WHERE guild_id = p_guild_id
     RETURNING * INTO v_pool;

    RETURN jsonb_build_object(
        'ok', TRUE,
        'error', NULL::TEXT,
        'admissions_paused', v_pool.admissions_paused,
        'admissions_paused_reason', v_pool.admissions_paused_reason,
        'paused_by', p_admin_id);
END;
$$;


-- ============================================================================
-- Comments
-- ============================================================================

COMMENT ON FUNCTION public.approve_initial_modal_grant(bigint, bigint, text, numeric, bigint, bigint, boolean) IS
    'Funds an existing grant application as a modal_compute grant (idempotent). Refuses while pool admissions are paused and, without p_is_admin_override, above server_config.compute_max_initial_grant_usd_micros.';
COMMENT ON FUNCTION public.reserve_compute_session(bigint, bigint, bigint, text, text, bigint, boolean, integer) IS
    'Reserves pool + grant budget and creates a provisioning compute session. Requires >= 60s of funded runtime for paid lanes and enforces treasury solvency; rescue lanes must be RESCUE_CPU at rate 0 and bypass the admissions pause.';
COMMENT ON FUNCTION public.submit_compute_reup(bigint, bigint, bigint, bigint, text, numeric, bigint, bigint, boolean) IS
    'Submits a compute top-up: auto-approves within LEAST(initial credit, pilot cap), otherwise parks for admin. Refuses while admissions are paused.';
COMMENT ON FUNCTION public.resolve_admin_reup(bigint, bigint, boolean) IS
    'Consumes a pending_admin top-up request exactly once (approve or reject). Refuses while admissions are paused.';
COMMENT ON FUNCTION public.seed_pilot_appropriation(bigint, text, bigint, text, bigint) IS
    'Idempotently funds the compute pool from the pilot appropriation, keyed on the appropriation key.';
COMMENT ON FUNCTION public.record_org_overhead(bigint, text, bigint, text, text, bigint) IS
    'Idempotently records organisation overhead in BOTH the append-only ledger and the pool column, in one lock, so allocation and reservation see the same overhead.';
COMMENT ON FUNCTION public.set_compute_admissions_paused(bigint, boolean, text, bigint) IS
    'Flips the pool admissions kill-switch (never touches enabled/write_enabled; settlement stays available).';


-- ============================================================================
-- Privileges: service_role only. PUBLIC / anon / authenticated get nothing —
-- every entry point is reachable exclusively through the bot's service client.
-- ============================================================================

REVOKE ALL ON FUNCTION public.approve_initial_modal_grant(bigint, bigint, text, numeric, bigint, bigint, boolean) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.reserve_compute_session(bigint, bigint, bigint, text, text, bigint, boolean, integer) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.submit_compute_reup(bigint, bigint, bigint, bigint, text, numeric, bigint, bigint, boolean) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.resolve_admin_reup(bigint, bigint, boolean) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.seed_pilot_appropriation(bigint, text, bigint, text, bigint) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.record_org_overhead(bigint, text, bigint, text, text, bigint) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.set_compute_admissions_paused(bigint, boolean, text, bigint) FROM PUBLIC, anon, authenticated;

GRANT EXECUTE ON FUNCTION public.approve_initial_modal_grant(bigint, bigint, text, numeric, bigint, bigint, boolean) TO service_role;
GRANT EXECUTE ON FUNCTION public.reserve_compute_session(bigint, bigint, bigint, text, text, bigint, boolean, integer) TO service_role;
GRANT EXECUTE ON FUNCTION public.submit_compute_reup(bigint, bigint, bigint, bigint, text, numeric, bigint, bigint, boolean) TO service_role;
GRANT EXECUTE ON FUNCTION public.resolve_admin_reup(bigint, bigint, boolean) TO service_role;
GRANT EXECUTE ON FUNCTION public.seed_pilot_appropriation(bigint, text, bigint, text, bigint) TO service_role;
GRANT EXECUTE ON FUNCTION public.record_org_overhead(bigint, text, bigint, text, text, bigint) TO service_role;
GRANT EXECUTE ON FUNCTION public.set_compute_admissions_paused(bigint, boolean, text, bigint) TO service_role;
