"""BR-013/014, W11. A healthy scrape alone cannot qualify recovery."""
from datetime import datetime, timedelta, timezone
import json
from unittest.mock import AsyncMock

import httpx
import pytest

from verifier.observations import measure_recovery


@pytest.mark.asyncio
@pytest.mark.parametrize("condition", ["fresh", "stale", "missing", "wrong_replica_count", "paused"])
async def test_queue_clearance_requires_three_complete_windows(monkeypatch, condition):
    monkeypatch.setenv("PROMETHEUS_URL", "http://metrics.invalid")
    db = AsyncMock()
    db.fetchrow.return_value = {
        "proposed_diff_json": json.dumps({"target_entity":"order-processor","catalogue_id":"TRF-03"}),
        "created_at_utc": datetime.now(timezone.utc) - timedelta(minutes=4),
        "evidence_items_json": json.dumps([{"entity_uid":"order-processor","measure":"rps","value":1}]),
    }
    db.fetchval.return_value = 1
    async def read(self, url, params):
        q = params["query"]
        assert 'service="order-processor"' in q
        value = 60
        if "histogram_quantile" in q:
            value = 100
        elif "time()-" in q:
            value = 60 if condition == "stale" else 5
        elif "count by" in q:
            value = 2 if condition == "wrong_replica_count" else 1
        elif "min_over_time" in q:
            value = 1
        elif "max_over_time" in q:
            value = 1 if condition == "paused" else 0
        samples = [[ts,str(value)] for ts in range(params["start"],params["end"]+1,60)]
        if condition == "missing":
            samples.pop()
        return httpx.Response(200,request=httpx.Request("GET",url),json={"data":{"result":[{"values":samples}]}})
    monkeypatch.setattr(httpx.AsyncClient,"get",read)
    if condition=="missing":
        with pytest.raises(ValueError,match="Incomplete"):
            await measure_recovery(db,"inc","job","order-processor",True)
        return
    result = await measure_recovery(db,"inc","job","order-processor",True)
    if condition in ("stale","wrong_replica_count"):
        assert result is None
    else:
        assert result["cleared"] == (condition=="fresh")
        assert len(result["windows"])==3
