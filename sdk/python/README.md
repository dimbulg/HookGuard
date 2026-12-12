# HookGuard Python SDK

Zero-dependency Python 3.10+ SDK for the HookGuard control plane and Standard Webhooks v1.0 verification.

## Install

```bash
pip install ./sdk/python
```

## Verify Outbound Webhooks in FastAPI

```python
import os
from fastapi import FastAPI, Request, HTTPException
from hookguard import verify_standard_webhook, WebhookVerificationError

app = FastAPI()

@app.post("/webhooks")
async def receive_webhook(request: Request):
    raw_body = await request.body()
    try:
        verified = verify_standard_webhook(
            raw_body,
            request.headers,
            os.environ["HOOKGUARD_OUTBOUND_SECRET"],
        )
    except WebhookVerificationError as err:
        raise HTTPException(status_code=401, detail=str(err))
    return {"ok": True, "webhook_id": verified.webhook_id}
```

## Control Plane Client

```python
import os
from hookguard import HookGuardClient

client = HookGuardClient("http://localhost:3000", api_key=os.environ["HOOKGUARD_API_KEY"])
endpoint = client.create_endpoint({
    "target_url": "https://api.yourapp.com/webhooks/stripe",
    "ingress_provider": "stripe",
    "ingress_hmac_secret": os.environ["STRIPE_WEBHOOK_SECRET"],
    "outbound_signing_secret": os.environ["HOOKGUARD_OUTBOUND_SECRET"],
})
```
