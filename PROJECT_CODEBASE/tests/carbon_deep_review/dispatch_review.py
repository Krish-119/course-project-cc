"""FR-036/037 concurrent dispatch with synchronous snapshot reads and a recording receiver."""
import asyncio
from pathlib import Path
import sys
from unittest.mock import patch
import httpx
import asyncpg
sys.path.insert(0,str(Path("platform").resolve()))
from api.routers.generalized import dispatch_pending_notifications

async def run():
    db = await asyncpg.connect(host="127.0.0.1",port=56783,user="postgres",
                               password="disposable_carbon_local",database="postgres")
    await db.execute("""
        CREATE TEMP TABLE notification_deliveries(delivery_id int,event_id int,incident_id int,attempts int,
        status text,channel_id int,created_at_utc timestamp,updated_at_utc timestamp,last_response text,error_class text);
        CREATE TEMP TABLE notification_channels(channel_id int,target_ref text,channel_type text,enabled bool);
        CREATE TEMP TABLE outbox_events(event_id int,event_type text,payload_json jsonb,status text,attempts int,dispatched_utc timestamp);
        INSERT INTO notification_deliveries VALUES(1,1,1,0,'QUEUED',1,now());
        INSERT INTO notification_channels VALUES(1,'https://receiver.invalid','WEBHOOK',true);
        INSERT INTO outbox_events VALUES(1,'OPEN','{}','PENDING',0);
    """)
    arrived = asyncio.Event()
    receipts = []
    async def record(client,url,**kwargs):
        receipts.append(kwargs['json']['event_id'])
        if len(receipts)==2:
            arrived.set()
        await asyncio.wait_for(arrived.wait(),2)
        return httpx.Response(200,request=httpx.Request("POST",url))
    lock = asyncio.Lock()
    class Serialized:
        def __getattr__(self,name):
            async def call(*args):
                async with lock:
                    return await getattr(db,name)(*args)
            return call
    with patch.object(httpx.AsyncClient,'post',record):
        await asyncio.gather(*(dispatch_pending_notifications(db=Serialized()) for _ in range(2)))
    row = await db.fetchrow("SELECT status,attempts FROM notification_deliveries")
    print('receiver events',receipts,'persisted',dict(row))
    await db.close()
    assert len(receipts)==row['attempts']==1
asyncio.run(run())
