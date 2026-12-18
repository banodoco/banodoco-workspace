-- ============================================================================
-- 20261218120300_lockdown_grant_applications_rls.sql
-- ArtCompute Modal Compute Grants — P3 base-table lockdown.
--
-- *** DO NOT APPLY UNTIL artcompute.org IS LIVE ON public.public_grants_view ***
--
-- Until now the SPA read public.grant_applications directly under the
-- "Allow public read access to grant_applications" policy (added in
-- 20260309300000_fix_grants_rls.sql). That policy exposes internal columns to
-- the whole world: the raw LLM assessment (including `reasoning`), wallet
-- addresses, and every non-public status (`reviewing`, `needs_info`,
-- `needs_review`, `rejected`, `cancelled`).
--
-- 20261218120200_compute_grants_public_views.sql ships owner-rights replacement
-- views. Once the deployed site queries those views instead, this migration
-- closes the direct path:
--   1. drops the permissive anon read policy, and
--   2. revokes table-level SELECT from anon/authenticated.
-- service_role is untouched and keeps full access (it bypasses RLS).
--
-- Rollback: re-create the policy and re-grant, i.e.
--   CREATE POLICY "Allow public read access to grant_applications"
--       ON public.grant_applications FOR SELECT USING (true);
--   GRANT SELECT ON public.grant_applications TO anon, authenticated;
-- ============================================================================

DROP POLICY IF EXISTS "Allow public read access to grant_applications" ON public.grant_applications;

REVOKE SELECT ON public.grant_applications FROM anon, authenticated;

-- Re-assert the sanctioned public read path (owner-rights views; they execute
-- with the owner's privileges for table access, so the revoke above does not
-- affect them).
GRANT SELECT ON public.public_grants_view, public.public_pool_view TO anon, authenticated;

-- ...and re-assert the redaction helper's public EXECUTE. public_grants_view
-- calls public.redact_grant_assessment(llm_assessment) in its SELECT list, and
-- PostgreSQL checks a function's EXECUTE privilege against the querying role
-- even for a non-security_invoker view. Without this grant every anonymous read
-- of public_grants_view blows up on the first row that carries an assessment,
-- which would black out artcompute.org the moment this migration is applied.
GRANT EXECUTE ON FUNCTION public.redact_grant_assessment(TEXT)
    TO anon, authenticated, service_role;
