-- Migration 006: Allow NULL last_seen_utc for newly onboarded UNOBSERVED services (UI-01)
ALTER TABLE services
    ALTER COLUMN last_seen_utc DROP NOT NULL;
