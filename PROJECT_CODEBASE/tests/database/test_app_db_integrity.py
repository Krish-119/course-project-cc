"""Independent Live PostgreSQL Tests for app_db (Workload Business Integrity & Diagnostic Views).

Verifies: FR-02, FR-14, BR-24, C5, docs/10 §10.2.
"""

from __future__ import annotations

import asyncio
import hashlib
import uuid

import asyncpg
import pytest


async def _connect_or_skip(dsn: str) -> asyncpg.Connection:
    try:
        return await asyncpg.connect(dsn=dsn, timeout=2.5)
    except Exception as exc:
        pytest.skip(f"app_db not reachable at {dsn}: {exc}")


@pytest.mark.live_db
@pytest.mark.req("FR-02, FR-14, BR-24, docs/10 §10.2")
def test_app_db_schema_and_views_without_sql_literals(app_db_dsn: str) -> None:
    """Verify seats, reservations, vw_seat_integrity, and vw_db_waits exist; vw_db_waits exposes no raw SQL text."""

    async def _run() -> None:
        conn = await _connect_or_skip(app_db_dsn)
        try:
            tables = {
                r["table_name"]
                for r in await conn.fetch(
                    "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'"
                )
            }
            assert {"seats", "reservations"} <= tables, f"Missing app_db tables: {tables}"

            views = {
                r["table_name"]
                for r in await conn.fetch(
                    "SELECT table_name FROM information_schema.views WHERE table_schema = 'public'"
                )
            }
            assert {"vw_seat_integrity", "vw_db_waits"} <= views, f"Missing app_db views: {views}"

            integrity = await conn.fetchrow("SELECT * FROM vw_seat_integrity")
            assert integrity is not None
            for col in ("total_reservations", "unique_seats_reserved", "duplicate_seat_count", "orphan_reserved_seats"):
                assert col in integrity, f"vw_seat_integrity missing column '{col}'"
            assert integrity["duplicate_seat_count"] == 0, "Existing duplicate seat violation in app_db!"

            waits = await conn.fetchrow("SELECT * FROM vw_db_waits")
            assert waits is not None
            for col in (
                "observed_at_utc",
                "max_connections",
                "active_connections",
                "busy_connections",
                "lock_waiting_sessions",
                "max_lock_wait_ms",
                "blocked_sessions",
            ):
                assert col in waits, f"vw_db_waits missing column '{col}'"
            assert "query" not in waits, "SECURITY DEFECT (NFR-10): vw_db_waits must NEVER expose raw SQL text!"
        finally:
            await conn.close()

    asyncio.run(_run())


@pytest.mark.live_db
@pytest.mark.req("BR-24, C5, FT-01, docs/10 §10.2")
def test_c5_concurrent_same_seat_and_operation_key_uniqueness(app_db_dsn: str) -> None:
    """10 concurrent inserts for the same seat yield exactly 1 commit, 9 UniqueViolationErrors,
    and 0 duplicate seats in vw_seat_integrity; duplicate operation_key also rejected."""

    async def _run() -> None:
        setup_conn = await _connect_or_skip(app_db_dsn)
        event_id = f"qa-evt-{uuid.uuid4().hex[:8]}"
        seat_id = "QA-A01"
        seat_id_2 = "QA-A02"
        try:
            await setup_conn.execute(
                "INSERT INTO seats (event_id, seat_id, status) VALUES ($1, $2, 'AVAILABLE'), ($1, $3, 'AVAILABLE')",
                event_id,
                seat_id,
                seat_id_2,
            )

            async def _attempt_reserve(idx: int) -> str:
                c = await asyncpg.connect(dsn=app_db_dsn, timeout=5.0)
                try:
                    op_key = f"qa-op-{event_id}-{idx}"
                    phash = hashlib.sha256(f"{event_id}:{seat_id}:cust-{idx}".encode()).hexdigest()
                    async with c.transaction():
                        await c.fetchrow(
                            "SELECT status FROM seats WHERE event_id=$1 AND seat_id=$2 FOR UPDATE",
                            event_id,
                            seat_id,
                        )
                        await c.execute(
                            """
                            INSERT INTO reservations (event_id, seat_id, operation_key, payload_hash, customer_ref)
                            VALUES ($1, $2, $3, $4, $5)
                            """,
                            event_id,
                            seat_id,
                            op_key,
                            phash,
                            f"cust-{idx}",
                        )
                        await c.execute(
                            "UPDATE seats SET status = 'RESERVED', updated_at_utc = NOW() WHERE event_id=$1 AND seat_id=$2",
                            event_id,
                            seat_id,
                        )
                    return "COMMITTED"
                except asyncpg.UniqueViolationError:
                    return "CONFLICT"
                finally:
                    await c.close()

            outcomes = await asyncio.gather(*(_attempt_reserve(i) for i in range(10)))
            assert outcomes.count("COMMITTED") == 1, f"Expected exactly 1 commit, got {outcomes}"
            assert outcomes.count("CONFLICT") == 9, f"Expected exactly 9 conflicts, got {outcomes}"

            # Duplicate operation_key on a DIFFERENT seat must also violate uq_reservations_op_key
            winning_key = await setup_conn.fetchval(
                "SELECT operation_key FROM reservations WHERE event_id=$1 AND seat_id=$2",
                event_id,
                seat_id,
            )
            with pytest.raises(asyncpg.UniqueViolationError):
                await setup_conn.execute(
                    """
                    INSERT INTO reservations (event_id, seat_id, operation_key, payload_hash, customer_ref)
                    VALUES ($1, $2, $3, $4, 'cust-replay-mismatch')
                    """,
                    event_id,
                    seat_id_2,
                    winning_key,
                    "f" * 64,
                )

            integrity = await setup_conn.fetchrow("SELECT duplicate_seat_count, orphan_reserved_seats FROM vw_seat_integrity")
            assert integrity["duplicate_seat_count"] == 0
            assert integrity["orphan_reserved_seats"] == 0
        finally:
            await setup_conn.execute("DELETE FROM reservations WHERE event_id=$1", event_id)
            await setup_conn.execute("DELETE FROM seats WHERE event_id=$1", event_id)
            await setup_conn.close()

    asyncio.run(_run())
