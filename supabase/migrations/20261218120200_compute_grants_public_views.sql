-- ============================================================================
-- 20261218120200_compute_grants_public_views.sql
-- ArtCompute Modal Compute Grants — P2 public read surface.
--
-- Serves the public artcompute.org SPA (A/src/GrantsPage.tsx and A/src/App.tsx).
-- The browser (sb_publishable_ key => role `anon`) never reads
-- public.grant_applications directly any more; it reads these two views.
--
-- OWNER-RIGHTS ON PURPOSE: these views are created WITHOUT
-- `security_invoker = true`. Supabase's P3 lockdown migration
-- (20261218120300_lockdown_grant_applications_rls.sql) revokes anon SELECT on
-- public.grant_applications; an owner-rights view keeps working after that
-- because it executes with the privileges of the view owner, not the caller.
-- NEVER flip these to security_invoker — the public grants page would go dark.
--
-- Row-shape guarantee: strictly ONE ROW PER GRANT. Every 1:N table
-- (public.compute_sessions, public.compute_reup_requests,
-- public.grant_delivery_updates) is pre-aggregated in its own subquery keyed by
-- the join column before it is joined, so no cartesian fanout is possible.
-- ============================================================================


-- ----------------------------------------------------------------------------
-- redact_grant_assessment(raw_text TEXT) -> TEXT
--
-- Extracts ONLY the applicant-facing `response` field from the stored LLM
-- assessment JSON blob. The internal `reasoning` field (chain-of-thought) and
-- every other key are dropped. Parse failure / empty / non-object payload
-- returns NULL instead of raising, so one malformed legacy row can never break
-- the public page.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.redact_grant_assessment(raw_text TEXT)
RETURNS TEXT
LANGUAGE plpgsql
IMMUTABLE
PARALLEL SAFE
AS $$
DECLARE
    parsed JSONB;
BEGIN
    IF raw_text IS NULL OR btrim(raw_text) = '' THEN
        RETURN NULL;
    END IF;

    -- Parsing must never propagate: any malformed JSON degrades to NULL.
    BEGIN
        parsed := raw_text::jsonb;
    EXCEPTION WHEN others THEN
        RETURN NULL;
    END;

    IF parsed IS NULL OR jsonb_typeof(parsed) <> 'object' THEN
        RETURN NULL;
    END IF;

    -- Only the public `response` key survives; `reasoning` is never exposed.
    RETURN parsed ->> 'response';
END;
$$;

COMMENT ON FUNCTION public.redact_grant_assessment(TEXT) IS
    'Returns only the public `response` key of a stored grant assessment JSON blob (drops `reasoning`); NULL on malformed/unparseable input.';

-- EXECUTE is granted to anon/authenticated on purpose.
--
-- An owner-rights view runs its *table* accesses as the view owner, but
-- PostgreSQL still checks a function's EXECUTE privilege against the role
-- running the query. public_grants_view calls redact_grant_assessment() in its
-- SELECT list, so without this grant every anonymous reader gets
-- `permission denied for function redact_grant_assessment` the moment any
-- visible row carries a non-NULL llm_assessment — the exact regression the
-- Gemini Gate #1 review (finding #1) caught. The function is IMMUTABLE,
-- PARALLEL SAFE, reads no tables and returns only the public `response` key,
-- so exposing it is safe.
REVOKE ALL ON FUNCTION public.redact_grant_assessment(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.redact_grant_assessment(TEXT)
    TO service_role, anon, authenticated;


-- ----------------------------------------------------------------------------
-- public.public_grants_view — the public grant feed (one row per grant).
--
-- Only statuses that are already public information are exposed. `rejected`,
-- `reviewing`, `needs_info`, `needs_review` and `cancelled` are filtered out
-- here and can never leak through this view.
-- ----------------------------------------------------------------------------
DROP VIEW IF EXISTS public.public_grants_view;

CREATE VIEW public.public_grants_view AS
WITH visible_grants AS (
    SELECT
        ga.id,
        ga.thread_id,
        ga.applicant_id,
        ga.guild_id,
        ga.grant_mode,
        ga.status,
        ga.gpu_type,
        ga.recommended_hours,
        ga.gpu_rate_usd,
        ga.total_cost_usd,
        ga.sol_amount,
        ga.tx_signature,
        ga.thread_content,
        ga.llm_assessment,
        ga.attachment_urls,
        ga.created_at,
        ga.approved_at,
        ga.paid_at,
        ga.compute_activated_at,
        ga.compute_depleted_at,
        COALESCE(ga.initial_credit_usd_micros, 0) AS initial_credit_micros,
        COALESCE(ga.auto_reup_used_usd_micros, 0)
            + COALESCE(ga.admin_reup_used_usd_micros, 0) AS reup_credit_micros,
        COALESCE(ga.compute_spent_usd_micros, 0) AS spent_micros,
        COALESCE(ga.initial_credit_usd_micros, 0)
            + COALESCE(ga.auto_reup_used_usd_micros, 0)
            + COALESCE(ga.admin_reup_used_usd_micros, 0) AS allocated_micros
    FROM public.grant_applications ga
    WHERE ga.status IN (
        'active',
        'depleted',
        'completed',
        'paid',
        'awaiting_wallet',
        'payment_requested'
    )
),
-- 1:N -> 1 row per grant. `machine_state` is 'running' while ANY session for the
-- grant is provisioning/running/stopping, otherwise 'idle'.
session_rollup AS (
    SELECT
        cs.grant_id,
        CASE
            WHEN COUNT(*) FILTER (
                WHERE cs.state IN ('provisioning', 'running', 'stopping')
            ) > 0
            THEN 'running'
            ELSE 'idle'
        END AS machine_state,
        COALESCE(
            GREATEST(
                0,
                SUM(
                    CASE
                        -- Metered machine hours: finished sessions use the real
                        -- end, live sessions run up to now(), abandoned rows that
                        -- never started (or failed before starting) count 0.
                        WHEN cs.started_at IS NULL THEN 0
                        WHEN cs.ended_at IS NOT NULL
                            THEN EXTRACT(EPOCH FROM (cs.ended_at - cs.started_at))
                        WHEN cs.state IN ('provisioning', 'running', 'stopping')
                            THEN EXTRACT(EPOCH FROM (now() - cs.started_at))
                        ELSE 0
                    END
                )
            ),
            0
        ) / 3600.0 AS total_billed_hours
    FROM public.compute_sessions cs
    GROUP BY cs.grant_id
),
-- 1:N -> 1 row per grant. Only credit-granting re-up decisions count.
reup_rollup AS (
    SELECT
        crr.grant_id,
        COUNT(*)::INT AS reup_count
    FROM public.compute_reup_requests crr
    WHERE crr.state IN ('approved_auto', 'approved_admin')
    GROUP BY crr.grant_id
),
-- 1:N -> 1 row per (guild, thread). Latest assessed/acknowledged update wins.
delivery_rollup AS (
    SELECT
        gdu.guild_id,
        gdu.thread_id,
        COUNT(*)::INT AS delivery_update_count,
        (ARRAY_AGG(
            gdu.state
            ORDER BY gdu.updated_at DESC NULLS LAST, gdu.message_id DESC
        ))[1] AS latest_delivery_status
    FROM public.grant_delivery_updates gdu
    WHERE gdu.state IN ('assessed', 'acknowledged')
    GROUP BY gdu.guild_id, gdu.thread_id
)
SELECT
    ga.id::TEXT                                       AS id,
    ga.thread_id::TEXT                                AS thread_id,
    ga.applicant_id::TEXT                             AS applicant_id,
    ga.guild_id::TEXT                                 AS guild_id,
    ga.grant_mode                                      AS grant_mode,
    ga.status                                          AS status,
    ga.gpu_type                                        AS gpu_type,
    ga.recommended_hours                               AS recommended_hours,
    ga.gpu_rate_usd                                    AS gpu_rate_usd,
    ga.total_cost_usd                                  AS total_cost_usd,
    ROUND(ga.initial_credit_micros::NUMERIC / 1000000.0, 2)
                                                       AS initial_credit_usd,
    ROUND(ga.reup_credit_micros::NUMERIC / 1000000.0, 2)
                                                       AS reup_credit_usd,
    ROUND(ga.spent_micros::NUMERIC / 1000000.0, 2)
                                                       AS spent_usd,
    ROUND(
        GREATEST(0, ga.allocated_micros - ga.spent_micros)::NUMERIC / 1000000.0,
        2
    )                                                  AS remaining_usd,
    -- Hours are credit / GPU hourly rate; legacy rows without credit fall back
    -- to the requested hours recorded on the application.
    CASE
        WHEN COALESCE(ga.gpu_rate_usd, 0) > 0 AND ga.allocated_micros > 0
            THEN ROUND(
                (ga.allocated_micros::NUMERIC / 1000000.0) / ga.gpu_rate_usd,
                2
            )
        ELSE ga.recommended_hours
    END                                                AS hours_granted,
    -- Prefer real metered session hours, fall back to ledger-derived hours.
    COALESCE(
        ROUND(NULLIF(sess.total_billed_hours, 0), 2),
        CASE
            WHEN COALESCE(ga.gpu_rate_usd, 0) > 0
                THEN ROUND(
                    (ga.spent_micros::NUMERIC / 1000000.0) / ga.gpu_rate_usd,
                    2
                )
        END,
        0
    )                                                  AS hours_used,
    CASE
        WHEN COALESCE(ga.gpu_rate_usd, 0) > 0
            THEN ROUND(
                (
                    GREATEST(0, ga.allocated_micros - ga.spent_micros)::NUMERIC
                    / 1000000.0
                ) / ga.gpu_rate_usd,
                2
            )
    END                                                AS hours_remaining,
    COALESCE(rr.reup_count, 0)::INT                    AS reup_count,
    COALESCE(sess.machine_state, 'idle')::TEXT         AS machine_state,
    COALESCE(du.delivery_update_count, 0)::INT         AS delivery_update_count,
    du.latest_delivery_status                          AS latest_delivery_status,
    COALESCE(m.global_name, m.username)                AS display_name,
    COALESCE(m.stored_avatar_url, m.avatar_url)        AS avatar_url,
    ga.thread_content                                  AS thread_content,
    public.redact_grant_assessment(ga.llm_assessment)  AS public_response,
    COALESCE(ga.attachment_urls, '[]'::JSONB)          AS attachment_urls,
    -- Solana settlement detail is legacy-only; modal_compute grants expose NULL.
    CASE
        WHEN ga.grant_mode = 'legacy_sol' THEN ga.sol_amount
    END                                                AS sol_amount,
    CASE
        WHEN ga.grant_mode = 'legacy_sol' THEN ga.tx_signature
    END                                                AS tx_signature,
    ga.created_at                                      AS created_at,
    ga.approved_at                                     AS approved_at,
    ga.paid_at                                         AS paid_at,
    ga.compute_activated_at                            AS compute_activated_at,
    ga.compute_depleted_at                             AS compute_depleted_at
FROM visible_grants ga
LEFT JOIN public.members m
    ON m.member_id = ga.applicant_id
LEFT JOIN session_rollup sess
    ON sess.grant_id = ga.id
LEFT JOIN reup_rollup rr
    ON rr.grant_id = ga.id
LEFT JOIN delivery_rollup du
    ON du.guild_id = ga.guild_id
   AND du.thread_id = ga.thread_id;

COMMENT ON VIEW public.public_grants_view IS
    'Public grant feed for artcompute.org. Owner-rights (NOT security_invoker) so it survives the P3 anon revoke on public.grant_applications. One row per grant; only public statuses; assessment `reasoning` redacted.';


-- ----------------------------------------------------------------------------
-- public.public_pool_view — live compute pool aggregate.
--
-- One row per guild that actually runs ArtCompute: `sc.enabled = TRUE AND
-- sc.solana_donation_wallet IS NOT NULL`. Rows are ordered deterministically
-- with the BNDC guild pinned first (see ORDER BY below), so a caller that
-- fetches a single row always gets the same pool.
--
-- No snapshot table: the numbers are computed live from
-- public.compute_pool_state (treasury credits / org overhead),
-- public.grant_applications (artist allocations) and public.compute_sessions
-- (machines + hours delivered).
--
-- Unallocated pool equation (matches the reservation RPCs in
-- 20261218120100_compute_grants_rpcs.sql):
--     credits_available_micros =
--         GREATEST(0, treasury_funded_usd_micros
--                     - total_artist_grants_allocated_usd_micros
--                     - org_overhead_usd_micros)
-- where total_artist_grants_allocated is the sum over modal_compute grants of
-- (initial_credit + approved auto/admin re-up credit).
-- ----------------------------------------------------------------------------
DROP VIEW IF EXISTS public.public_pool_view;

CREATE VIEW public.public_pool_view AS
WITH pool AS (
    SELECT
        sc.guild_id,
        sc.solana_donation_wallet,
        COALESCE(cps.treasury_funded_usd_micros, 0) AS treasury_funded_micros,
        COALESCE(cps.org_overhead_usd_micros, 0)    AS org_overhead_micros
    FROM public.server_config sc
    LEFT JOIN public.compute_pool_state cps
        ON cps.guild_id = sc.guild_id
    -- Only guilds that actually run ArtCompute are public pools: the guild must
    -- be enabled and must have a donation wallet configured. This keeps
    -- public_pool_view from ever advertising an unconfigured guild.
    WHERE sc.enabled IS TRUE
      AND sc.solana_donation_wallet IS NOT NULL
),
-- 1:N -> 1 row per guild.
grant_allocations AS (
    SELECT
        ga.guild_id,
        SUM(
            COALESCE(ga.initial_credit_usd_micros, 0)
            + COALESCE(ga.auto_reup_used_usd_micros, 0)
            + COALESCE(ga.admin_reup_used_usd_micros, 0)
        ) AS allocated_micros,
        COUNT(*) FILTER (
            WHERE ga.grant_mode = 'modal_compute'
              AND ga.status IN (
                  'active',
                  'depleted',
                  'completed',
                  'paid',
                  'awaiting_wallet',
                  'payment_requested'
              )
        )::INT AS total_grants_modal
    FROM public.grant_applications ga
    GROUP BY ga.guild_id
),
-- 1:N -> 1 row per guild.
session_rollup AS (
    SELECT
        cs.guild_id,
        COUNT(*) FILTER (
            WHERE cs.state IN ('provisioning', 'running', 'stopping')
        )::INT AS active_machines,
        COALESCE(
            GREATEST(
                0,
                SUM(
                    CASE
                        WHEN cs.started_at IS NULL THEN 0
                        WHEN cs.ended_at IS NOT NULL
                            THEN EXTRACT(EPOCH FROM (cs.ended_at - cs.started_at))
                        WHEN cs.state IN ('provisioning', 'running', 'stopping')
                            THEN EXTRACT(EPOCH FROM (now() - cs.started_at))
                        ELSE 0
                    END
                )
            ),
            0
        ) / 3600.0 AS delivered_hours
    FROM public.compute_sessions cs
    GROUP BY cs.guild_id
),
combined AS (
    SELECT
        pool.guild_id,
        pool.solana_donation_wallet,
        pool.treasury_funded_micros,
        pool.org_overhead_micros,
        COALESCE(ga_alloc.allocated_micros, 0)    AS allocated_micros,
        COALESCE(ga_alloc.total_grants_modal, 0)  AS total_grants_modal,
        COALESCE(sess.active_machines, 0)         AS active_machines,
        COALESCE(sess.delivered_hours, 0)         AS delivered_hours
    FROM pool
    LEFT JOIN grant_allocations ga_alloc
        ON ga_alloc.guild_id = pool.guild_id
    LEFT JOIN session_rollup sess
        ON sess.guild_id = pool.guild_id
)
SELECT
    combined.guild_id::TEXT AS guild_id,
    ROUND(combined.treasury_funded_micros::NUMERIC / 1000000.0, 2)
        AS treasury_funded_usd,
    ROUND(
        GREATEST(
            0,
            combined.treasury_funded_micros
                - combined.allocated_micros
                - combined.org_overhead_micros
        )::NUMERIC / 1000000.0,
        2
    ) AS credits_available_usd,
    -- H100 reference price: 5.8140 USD/hour = 5_814_000 micro-USD/hour (catalog).
    ROUND(
        GREATEST(
            0,
            combined.treasury_funded_micros
                - combined.allocated_micros
                - combined.org_overhead_micros
        )::NUMERIC / 5814000.0,
        2
    ) AS h100_hours_available,
    combined.active_machines::INT      AS active_machines,
    combined.total_grants_modal::INT   AS total_grants_modal,
    ROUND(combined.delivered_hours, 2) AS total_hours_delivered,
    combined.solana_donation_wallet    AS solana_donation_wallet
FROM combined
-- Deterministic public ordering (Gate #1 finding #13). The BNDC ArtCompute
-- guild is pinned first, then the busiest / best-funded pools. App.tsx also
-- pins guild_id=eq.1076117621407223829 explicitly, so an unordered
-- `limit=1` read can never surface the wrong guild.
ORDER BY
    (combined.guild_id = 1076117621407223829) DESC,
    combined.total_grants_modal DESC,
    combined.treasury_funded_micros DESC,
    combined.guild_id ASC;

COMMENT ON VIEW public.public_pool_view IS
    'Live public compute-pool aggregate (one row per enabled, ArtCompute-configured guild): treasury funding, unallocated credits, H100-equivalent hours, active machines and delivered hours. Owner-rights view; deterministic ordering pins the BNDC guild first.';


-- ----------------------------------------------------------------------------
-- Public read access. This is the ONLY sanctioned anon/authenticated read path
-- for grant data (see the P3 lockdown migration for the base-table revoke).
-- ----------------------------------------------------------------------------
GRANT SELECT ON public.public_grants_view, public.public_pool_view TO anon, authenticated;
