"""FR-016 W8. Replay the repo's offline scenario with a real local endpoint."""
import asyncio, runpy, json
from unittest.mock import patch
from time import monotonic
import httpx

fixture = runpy.run_path("tests/unit/test_w8_rag_and_agent_safety.py")
agent = fixture["BoundedInvestigationAgent"]
investigate = agent.investigate
url = "http://127.0.0.1:11473"
records = []

async def replay(self, **kwargs):
    for model in (None, "qwen2.5-coder:7b", "qwen2.5-coder:7b"):
        instance = self if not model else agent(enabled=True, model_name=model, ollama_url=url)
        start = monotonic()
        result = await investigate(instance, **kwargs)
        records.append(dict(model=model, status=result.agent_status, reason=result.fallback_reason,
            valid=result.citations_valid, audit=result.citation_audit, tools=result.tool_calls_used,
            hypotheses=len(result.hypotheses_json), seconds=round(monotonic()-start, 3)))
        if not model:
            offline = result
    return offline

with httpx.Client(trust_env=False) as client:
    print([m["name"] for m in client.get(url+"/api/tags").json()["models"]])
    print(client.post(url+"/api/generate",json={"model":"qwen2.5-coder:7b","stream":False}, timeout=90).json())
    with patch.object(agent, "investigate", replay):
        asyncio.run(fixture["test_w8_ollama_offline_fallback_never_blocks_diagnosis"]())
    print(json.dumps(records))
    client.post(url+"/api/generate",json={"model":"qwen2.5-coder:7b","keep_alive":0})
