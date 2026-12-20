-- Workload Database: app_db (PostgreSQL 16)
-- Exact DDL from docs/10_DATABASE_DESIGN.md §10.2
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS seats (
    event_id        VARCHAR(64)  NOT NULL,
    seat_id         VARCHAR(32)  NOT NULL,
    status          VARCHAR(16)  NOT NULL DEFAULT 'AVAILABLE'
                    CHECK (status IN ('AVAILABLE', 'RESERVED')),
    updated_at_utc  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    PRIMARY KEY (event_id, seat_id)
);

CREATE TABLE IF NOT EXISTS reservations (
    reservation_id  UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    event_id        VARCHAR(64)  NOT NULL,
    seat_id         VARCHAR(32)  NOT NULL,
    operation_key   VARCHAR(128) NOT NULL,
    payload_hash    CHAR(64)     NOT NULL,
    customer_ref    VARCHAR(64)  NOT NULL,
    created_at_utc  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_reservations_event_seat UNIQUE (event_id, seat_id),
    CONSTRAINT uq_reservations_op_key     UNIQUE (operation_key),
    CONSTRAINT fk_reservations_seat FOREIGN KEY (event_id, seat_id)
        REFERENCES seats (event_id, seat_id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_reservations_created ON reservations (created_at_utc DESC);

-- Read-only view granted ONLY to recovery-verifier / app_reader (zero raw customer PII)
CREATE OR REPLACE VIEW vw_seat_integrity AS
SELECT
    COUNT(*) AS total_reservations,
    COUNT(DISTINCT (event_id, seat_id)) AS unique_seats_reserved,
    (COUNT(*) - COUNT(DISTINCT (event_id, seat_id))) AS duplicate_seat_count,
    (SELECT COUNT(*) FROM seats s
      WHERE s.status = 'RESERVED'
        AND NOT EXISTS (
            SELECT 1 FROM reservations r
            WHERE r.event_id = s.event_id AND r.seat_id = s.seat_id
        )) AS orphan_reserved_seats
FROM reservations;

-- Read-only aggregate DB wait view granted ONLY to intelligence-worker / app_reader (no SQL query literals!)
CREATE OR REPLACE VIEW vw_db_waits AS
SELECT
    NOW() AS observed_at_utc,
    (SELECT setting::INT FROM pg_settings WHERE name = 'max_connections') AS max_connections,
    COUNT(*) FILTER (WHERE state = 'active') AS active_connections,
    COUNT(*) FILTER (WHERE state IN ('active', 'idle in transaction')) AS busy_connections,
    COUNT(*) FILTER (WHERE wait_event_type = 'Lock') AS lock_waiting_sessions,
    COALESCE(MAX(EXTRACT(EPOCH FROM (NOW() - query_start)) * 1000)
             FILTER (WHERE wait_event_type = 'Lock'), 0)::BIGINT AS max_lock_wait_ms,
    COUNT(*) FILTER (WHERE cardinality(pg_blocking_pids(pid)) > 0) AS blocked_sessions
FROM pg_stat_activity
WHERE datname = current_database();

-- Least-privilege read-only role for availability-service, intelligence-worker, and recovery-verifier
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_reader') THEN
        CREATE ROLE app_reader LOGIN PASSWORD 'dev_app_reader_change_me';
    END IF;
END
$$;

GRANT CONNECT ON DATABASE app_db TO app_reader;
GRANT USAGE ON SCHEMA public TO app_reader;
GRANT SELECT ON TABLE seats, reservations, vw_seat_integrity, vw_db_waits TO app_reader;
GRANT pg_read_all_stats TO app_reader;

-- Seed 2,000 synthetic seats across events evt-001..evt-004 (500 seats per event)
INSERT INTO seats (event_id, seat_id, status)
SELECT evt, 'S-' || LPAD(num::TEXT, 3, '0'), 'AVAILABLE'
FROM unnest(ARRAY['evt-001', 'evt-002', 'evt-003', 'evt-004']) AS evt
CROSS JOIN generate_series(1, 500) AS num
ON CONFLICT (event_id, seat_id) DO NOTHING;
