from fastapi import FastAPI, Request, HTTPException
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding
import base64
import time

app = FastAPI()

AUTHORIZED_KEYS = {
    "E7:6C:DB:15:1A:96:E4:77:7E:12:FB:5B:D2:58:C8:FE:CF:B4:C1:AE:B2:CC:DD:94:7E:45:46:17:FA:C4:B0:FA" : "service_a_public.pem"
}

TIME_WINDOW = 30  # allow max 30 seconds difference


@app.get("/product/getAll")
async def get_all_products(request: Request):

    headers = request.headers
    fingerprint = headers.get("x-public-key-fingerprint")
    signature_b64 = headers.get("x-signature")

    if not fingerprint or fingerprint not in AUTHORIZED_KEYS:
        raise HTTPException(403, "Unauthorized fingerprint")

    if not signature_b64:
        raise HTTPException(403, "Missing signature")

    body = await request.body()
    print(body)
    # load public key
    public_key_path = AUTHORIZED_KEYS[fingerprint]
    with open(public_key_path, "rb") as f:
        public_key = serialization.load_pem_public_key(f.read())

    # decode signature
    signature = base64.b64decode(signature_b64)

    # verify signature
    try:
        public_key.verify(
            signature,
            body,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
    except Exception:
        raise HTTPException(403, "Invalid signature")

    # parse timestamp
    import json
    payload = json.loads(body)
    timestamp = payload.get("timestamp")

    if not timestamp:
        raise HTTPException(403, "Missing timestamp")

    # check replay
    if abs(time.time() - timestamp) > TIME_WINDOW:
        raise HTTPException(403, "Expired or replayed request")

    return [
        {"id": 1, "name": "Product A"},
        {"id": 2, "name": "Product B"}
    ]
