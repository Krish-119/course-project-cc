-- Migration 009: Transactional Notification Deduplication, Worker Grants & Approval Invalidation Trigger
-- Strictly additive & idempotent; preserves 66-table invariant and FND-06 least-privilege DB boundaries.

-- 1. Outbox deduplication key + unique delivery pair per (event_id, channel_id)
ALTER TABLE outbox_events
    ADD COLUMN IF NOT EXISTS dedupe_key VARCHAR(160);

CREATE UNIQUE INDEX IF NOT EXISTS uq_outbox_events_dedupe_key
    ON outbox_events (dedupe_key)
    WHERE dedupe_key IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS uq_notification_deliveries_event_channel
    ON notification_deliveries (event_id, channel_id);

-- 2. Revoke un-executed approvals cleanly when observer/worker supersedes a recommendation (FR-035)
-- Runs under ops_migrator via SECURITY DEFINER so ops_worker retains zero direct grant on approval_bindings/permits.
CREATE OR REPLACE FUNCTION fn_revoke_approvals_on_superseded_rec()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    IF NEW.status = 'SUPERSEDED' AND COALESCE(OLD.status, '') <> 'SUPERSEDED' THEN
        UPDATE approval_bindings
        SET status = 'REVOKED',
            revoked_at_utc = NOW(),
            version = version + 1
        WHERE recommendation_id = NEW.recommendation_id
          AND status IN ('PENDING', 'APPROVED');

        UPDATE authorization_reservations
        SET state = 'INVALIDATED'
        WHERE approval_id IN (
            SELECT approval_id FROM approval_bindings WHERE recommendation_id = NEW.recommendation_id
        )
          AND state IN ('RESERVED', 'AUTHORIZED_FOR_DISPATCH');
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_revoke_approvals_on_superseded_rec ON recommendations;
CREATE TRIGGER trg_revoke_approvals_on_superseded_rec
    AFTER UPDATE OF status ON recommendations
    FOR EACH ROW
    EXECUTE FUNCTION fn_revoke_approvals_on_superseded_rec();

-- 3. Least-privilege notification queue/delivery grants for ops_worker (notifications only, no approvals/permits)
GRANT SELECT ON TABLE notification_channels TO ops_worker;
GRANT SELECT, INSERT, UPDATE ON TABLE notification_deliveries TO ops_worker;
