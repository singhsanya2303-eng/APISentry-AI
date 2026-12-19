"""Optional signed Studio webhook ingress. No registration API or default provider."""
import asyncio
import re
import time
from fastapi import FastAPI, HTTPException, Request
from push_adapter import PushAdapter


def build(path, signing_keys, provider):
    adapter = PushAdapter(path, signing_keys, provider)
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None, redirect_slashes=False)

    @app.post("/v1/alerts/{workspace}")
    async def receive(workspace: str, request: Request):
        if request.url.scheme != "https" or request.headers.get("content-type") != "application/json":
            raise HTTPException(400)
        headers = {}
        for name, pattern in (("Idempotency-Key", "[a-f0-9]{64}"),
                              ("X-APISentry-Signature", "sha256=[a-f0-9]{64}")):
            values = request.headers.getlist(name)
            if len(values) != 1 or not re.fullmatch(pattern,values[0]):
                raise HTTPException(403)
            headers[name] = values[0]
        body = bytearray()
        async for chunk in request.stream():
            if len(body)+len(chunk) > 16384:
                raise HTTPException(413)
            body.extend(chunk)
        try:
            await asyncio.to_thread(adapter.receive, workspace, bytes(body), headers, int(time.time()))
        except (ValueError, TypeError, AttributeError, RecursionError):
            raise HTTPException(403) from None
        # A signed webhook was processed. Delivery receipts remain private.
        return {"processed": True}

    return app
